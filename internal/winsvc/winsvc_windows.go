//go:build windows

package winsvc

import (
	"context"
	"errors"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// Errors a caller explains to the user.
var (
	ErrNeedAdmin    = errors.New("this needs an administrator: open PowerShell with \"Run as administrator\" and try again")
	ErrNotInstalled = errors.New("the service is not installed")
	ErrExists       = errors.New("the service is already installed")
	ErrStopped      = errors.New("the service stopped right after starting")
)

// Config describes a service to install.
type Config struct {
	Name, Display, Description string
	Exe                        string   // the program the service manager starts
	Args                       []string // its arguments
	Account                    string   // e.g. `NT AUTHORITY\LocalService`
}

func connect() (*mgr.Mgr, error) {
	m, err := mgr.Connect()
	if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		return nil, ErrNeedAdmin
	}
	return m, err
}

func open(name string) (*mgr.Mgr, *mgr.Service, error) {
	m, err := connect()
	if err != nil {
		return nil, nil, err
	}
	s, err := m.OpenService(name)
	if err != nil {
		_ = m.Disconnect()
		return nil, nil, ErrNotInstalled
	}
	return m, s, nil
}

// Install registers the service: automatic (delayed) start, restart after a failure (5 s, 30 s,
// then every minute; the count resets after a day).
func Install(c Config) error {
	m, err := connect()
	if err != nil {
		return err
	}
	defer m.Disconnect() //nolint:errcheck // nothing to do on failure
	if s, err := m.OpenService(c.Name); err == nil {
		_ = s.Close()
		return ErrExists
	}
	s, err := m.CreateService(c.Name, c.Exe, mgr.Config{
		DisplayName:      c.Display,
		Description:      c.Description,
		StartType:        mgr.StartAutomatic,
		DelayedAutoStart: true,
		ServiceStartName: c.Account,
		ErrorControl:     mgr.ErrorNormal,
	}, c.Args...)
	if err != nil {
		return err
	}
	defer s.Close() //nolint:errcheck // nothing to do on failure
	_ = s.SetRecoveryActions([]mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 30 * time.Second},
		{Type: mgr.ServiceRestart, Delay: time.Minute},
	}, uint32((24 * time.Hour).Seconds()))
	return s.SetRecoveryActionsOnNonCrashFailures(true)
}

// Start starts the service and waits for it to be running, and still running a moment later
// (a bad option fails a second or two after "running").
func Start(name string, limit time.Duration) error {
	m, s, err := open(name)
	if err != nil {
		return err
	}
	defer m.Disconnect() //nolint:errcheck // nothing to do on failure
	defer s.Close()      //nolint:errcheck // nothing to do on failure
	if err := s.Start(); err != nil {
		return err
	}
	deadline := time.Now().Add(limit)
	for time.Now().Before(deadline) {
		st, err := s.Query()
		if err != nil {
			return err
		}
		switch st.State {
		case svc.Running:
			time.Sleep(2 * time.Second)
			if st, err = s.Query(); err == nil && st.State == svc.Running {
				return nil
			}
			return ErrStopped
		case svc.Stopped:
			return ErrStopped
		}
		time.Sleep(300 * time.Millisecond)
	}
	return ErrStopped
}

// Stop asks the service to stop and waits up to limit for it.
func Stop(name string, limit time.Duration) error {
	m, s, err := open(name)
	if err != nil {
		return err
	}
	defer m.Disconnect() //nolint:errcheck // nothing to do on failure
	defer s.Close()      //nolint:errcheck // nothing to do on failure
	return stop(s, limit)
}

func stop(s *mgr.Service, limit time.Duration) error {
	st, err := s.Control(svc.Stop)
	if err != nil {
		if errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) {
			return nil
		}
		return err
	}
	for deadline := time.Now().Add(limit); st.State != svc.Stopped && time.Now().Before(deadline); {
		time.Sleep(200 * time.Millisecond)
		if st, err = s.Query(); err != nil {
			return err
		}
	}
	return nil
}

// Remove stops the service (if running) and deletes it.
func Remove(name string) error {
	m, s, err := open(name)
	if err != nil {
		return err
	}
	defer m.Disconnect() //nolint:errcheck // nothing to do on failure
	_ = stop(s, 10*time.Second)
	err = s.Delete()
	_ = s.Close()
	return err
}

// Status is what Query reports.
type Status struct {
	State   string // running, stopped, starting, stopping, …
	Running bool
	Command string   // the command line the service manager runs
	Args    []string // Command split into the program and its arguments
}

// Query reads the service's state and command line with the least access, so it needs no
// administrator.
func Query(name string) (Status, error) {
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return Status{}, err
	}
	defer windows.CloseServiceHandle(scm) //nolint:errcheck // nothing to do on failure
	h, err := windows.OpenService(scm, windows.StringToUTF16Ptr(name), windows.SERVICE_QUERY_STATUS|windows.SERVICE_QUERY_CONFIG)
	if err != nil {
		return Status{}, ErrNotInstalled
	}
	s := &mgr.Service{Name: name, Handle: h}
	defer s.Close() //nolint:errcheck // nothing to do on failure
	st, err := s.Query()
	if err != nil {
		return Status{}, err
	}
	cfg, _ := s.Config()
	args, _ := windows.DecomposeCommandLine(cfg.BinaryPathName)
	state := map[svc.State]string{svc.Stopped: "stopped", svc.StartPending: "starting", svc.StopPending: "stopping",
		svc.Running: "running", svc.ContinuePending: "resuming", svc.PausePending: "pausing", svc.Paused: "paused"}[st.State]
	return Status{State: state, Running: st.State == svc.Running, Command: cfg.BinaryPathName, Args: args}, nil
}

// CommandLine joins a program and its arguments into a command line, quoted the way the service
// manager splits it.
func CommandLine(args []string) string { return windows.ComposeCommandLine(args) }

// SetArgs changes the arguments the service manager starts the service with, keeping its program
// and the rest of its configuration.
func SetArgs(name string, args []string) error {
	m, s, err := open(name)
	if err != nil {
		return err
	}
	defer m.Disconnect() //nolint:errcheck // nothing to do on failure
	defer s.Close()      //nolint:errcheck // nothing to do on failure
	cfg, err := s.Config()
	if err != nil {
		return err
	}
	old, err := windows.DecomposeCommandLine(cfg.BinaryPathName)
	if err != nil {
		return err
	}
	if len(old) == 0 {
		return errors.New("the service has no command line")
	}
	cmd, err := windows.UTF16PtrFromString(CommandLine(append([]string{old[0]}, args...)))
	if err != nil {
		return err
	}
	return windows.ChangeServiceConfig(s.Handle, windows.SERVICE_NO_CHANGE, windows.SERVICE_NO_CHANGE, windows.SERVICE_NO_CHANGE,
		cmd, nil, nil, nil, nil, nil, nil)
}

// A service's secrets live in the Secrets subkey of its registry key, never in its arguments: the
// service's own key, command line included, is readable by every local user (sc qc, regedit).
const (
	servicesKey      = `SYSTEM\CurrentControlSet\Services\`
	secretsKey       = "Secrets"
	regCreatedNewKey = 1 // REG_CREATED_NEW_KEY
)

var procRegCreateKeyExW = windows.NewLazySystemDLL("advapi32.dll").NewProc("RegCreateKeyExW")

// SetSecret stores value as the string name in the service's Secrets key, replacing the key and
// anything in it. The key is deleted and created anew with the protected DACL in sddl in the same
// call that creates it, so no handle opened under any other permissions can read the value.
func SetSecret(service, name, value, sddl string) error {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return err
	}
	parent, err := openServiceKey(service)
	if err != nil {
		return err
	}
	defer parent.Close() //nolint:errcheck // nothing to do on failure
	if err := deleteSecrets(parent); err != nil {
		return err
	}
	sub, err := windows.UTF16PtrFromString(secretsKey)
	if err != nil {
		return err
	}
	sa := windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(sa))
	var h windows.Handle
	var disposition uint32
	r, _, _ := procRegCreateKeyExW.Call(uintptr(parent), uintptr(unsafe.Pointer(sub)), 0, 0, 0, uintptr(registry.SET_VALUE), uintptr(unsafe.Pointer(&sa)), uintptr(unsafe.Pointer(&h)), uintptr(unsafe.Pointer(&disposition))) //nolint:gosec // audited: a NUL-terminated name we own, our own security attributes, OS out-parameters
	if r != 0 {
		return needAdmin(windows.Errno(r))
	}
	k := registry.Key(h)
	defer k.Close() //nolint:errcheck // nothing to do on failure
	if disposition != regCreatedNewKey {
		return errors.New("the service's Secrets key was created again by another program while it was being replaced")
	}
	return k.SetStringValue(name, value)
}

// Secret reads the string name from the service's Secrets key: "" when there is none. The account
// the service runs as needs read access in SetSecret's sddl.
func Secret(service, name string) (string, error) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, servicesKey+service+`\`+secretsKey, registry.QUERY_VALUE)
	if errors.Is(err, registry.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	defer k.Close() //nolint:errcheck // read only
	v, _, err := k.GetStringValue(name)
	if errors.Is(err, registry.ErrNotExist) {
		return "", nil
	}
	return v, err
}

// DeleteSecrets removes the service's Secrets key, if it has one.
func DeleteSecrets(service string) error {
	parent, err := openServiceKey(service)
	if err != nil {
		return err
	}
	defer parent.Close() //nolint:errcheck // nothing to do on failure
	return deleteSecrets(parent)
}

func openServiceKey(service string) (registry.Key, error) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, servicesKey+service, registry.CREATE_SUB_KEY)
	if errors.Is(err, registry.ErrNotExist) {
		return 0, ErrNotInstalled
	}
	return k, needAdmin(err)
}

func deleteSecrets(parent registry.Key) error {
	if err := registry.DeleteKey(parent, secretsKey); err != nil && !errors.Is(err, registry.ErrNotExist) {
		return needAdmin(err)
	}
	return nil
}

func needAdmin(err error) error {
	if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		return ErrNeedAdmin
	}
	return err
}

// IsService reports whether the service manager started this process.
func IsService() (bool, error) { return svc.IsWindowsService() }

// Run hands the process to the service manager. serve runs until its context is cancelled
// (Windows asked the service to stop or the machine is shutting down) or it returns by itself;
// a non-zero result is reported as a failure, so the recovery actions restart the service.
func Run(name string, serve func(context.Context) int) (int, error) {
	h := &handler{serve: serve}
	err := svc.Run(name, h)
	return h.code, err
}

type handler struct {
	serve func(context.Context) int
	code  int
}

// Execute is called by the service manager (svc.Handler).
func (h *handler) Execute(_ []string, req <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan int, 1)
	go func() { done <- h.serve(ctx) }()
	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case code := <-done: // ended by itself: a bad option or a fatal error, already logged
			h.code = code
			if code != 0 {
				return true, 1 // service-specific failure: the recovery actions apply
			}
			return false, 0
		case c := <-req:
			switch c.Cmd {
			case svc.Interrogate:
				status <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending, WaitHint: 20000}
				cancel()
				select {
				case h.code = <-done:
				case <-time.After(20 * time.Second):
				}
				return false, 0
			}
		}
	}
}

// LockDown replaces dir's permissions with the protected DACL in sddl (inherited below it).
func LockDown(dir, sddl string) error {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
}
