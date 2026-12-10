//go:build windows

package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/offsetsecurity/cipherhorizon/internal/winsvc"
)

// The Windows service (docs/engineering/INSTALL.md). It runs "cipherhorizon serve" under the
// low-privilege LocalService account, from a copy of the program in Program Files (an account
// that is not you cannot read files in your user folder, Downloads included), with its database
// and log in ProgramData, a folder only SYSTEM, Administrators and the service can open.
// internal/winsvc does the talking to Windows.
const (
	serviceName    = "CipherHorizon"
	serviceDisplay = "CipherHorizon"
	serviceDesc    = "Post-quantum readiness for TLS and SSH: the CipherHorizon web interface and API."
	serviceAccount = `NT AUTHORITY\LocalService`
	// Protected DACL, inherited by everything below: SYSTEM and Administrators full control,
	// LocalService modify (read, write, create, delete its own files), nobody else.
	serviceDataSDDL = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;LS)"
	// The automation token (--token) is kept in the service's Secrets registry key, under this
	// protected DACL: SYSTEM and Administrators full control, LocalService read, nobody else. Never
	// in the service's command line, which every local user can read.
	serviceKeySDDL   = "D:P(A;CI;KA;;;SY)(A;CI;KA;;;BA)(A;CI;KR;;;LS)"
	serviceTokenName = "Token"
	serviceLogLimit  = 10 << 20
	// serviceTokenMarker stands in the service's command line for a token kept in the registry.
	// "service run" takes it out and refuses to start when the registry has no token, and a
	// program from before the token moved (0.10.0 and earlier, which reads no token from the
	// registry) refuses it as an unknown option. Either way a service installed with a token
	// never runs without one, as it would if the old program were put back.
	serviceTokenMarker = "--token-from-registry" //nolint:gosec // G101: an option name, not a credential
)

// serviceTokenMissing is said when the service's command line says its token is in the registry
// but the registry has none.
const serviceTokenMissing = "the service was installed with an automation token, but there is none in the registry, " +
	"so it does not start without one. As administrator, uninstall, then install with --token"

// serviceTokenExposed is said when the service's command line still holds an automation token, as
// earlier versions put it there.
const serviceTokenExposed = "the automation token is in the service's command line, where any local user can read it. " +
	"As administrator, run cipherhorizon service stop, then cipherhorizon service start, to move it; " +
	"then replace it (uninstall, then install with a new --token), since it was readable until then"

func serviceDirs() (programDir, dataDir string) {
	pf := os.Getenv("ProgramFiles")
	if pf == "" {
		pf = `C:\Program Files`
	}
	pd := os.Getenv("ProgramData")
	if pd == "" {
		pd = `C:\ProgramData`
	}
	return filepath.Join(pf, "CipherHorizon"), filepath.Join(pd, "CipherHorizon")
}

func serviceLogPath(dataDir string) string {
	return filepath.Join(dataDir, "logs", "cipherhorizon.log")
}

func serviceCmd(_ context.Context, args []string, env Env) int {
	if len(args) == 0 {
		_, _ = fmt.Fprint(env.Stderr, serviceUsage)
		return ExitFatal
	}
	switch args[0] {
	case "install":
		return serviceInstall(args[1:], env)
	case "uninstall", "remove":
		return serviceUninstall(env)
	case "start":
		return serviceStart(env)
	case "stop":
		if err := moveServiceToken(env); err != nil {
			return serviceFail(env, "stopping", err)
		}
		if err := winsvc.Stop(serviceName, 20*time.Second); err != nil {
			return serviceFail(env, "stopping", err)
		}
		_, _ = fmt.Fprintln(env.Stdout, "stopped")
		return ExitOK
	case "status":
		return serviceStatus(env)
	case "run":
		return serviceRun(args[1:], env)
	default:
		_, _ = fmt.Fprint(env.Stderr, serviceUsage)
		return ExitFatal
	}
}

const serviceUsage = `usage: cipherhorizon service <command>

  install [serve options]   install and start the Windows service (run as administrator). Options are
                            passed to "serve", e.g.  --sign-in on  or  --addr 0.0.0.0:8443 --tls-cert C:\certs\ch.pem --tls-key C:\certs\ch.key
                            (--token is kept in the registry, readable only by the service and administrators)
  status                    is it installed and running; where its data and log are
  start | stop              start or stop it
  uninstall                 stop and remove it (the database is kept)
`

// serviceFail reports err, naming the log when the service itself failed.
func serviceFail(env Env, doing string, err error) int {
	_, dataDir := serviceDirs()
	switch {
	case errors.Is(err, winsvc.ErrNotInstalled):
		return fatalf(env, "the %s service is not installed (cipherhorizon service install)", serviceName)
	case errors.Is(err, winsvc.ErrStopped):
		return fatalf(env, "the service stopped right after starting; the reason is at the end of %s", serviceLogPath(dataDir))
	case errors.Is(err, winsvc.ErrNeedAdmin):
		return fatalf(env, "%v", err)
	}
	return fatalf(env, "%s: %v", doing, err)
}

func serviceInstall(serveArgs []string, env Env) int {
	for _, a := range serveArgs {
		if a == "--db" || strings.HasPrefix(a, "--db=") || a == "-db" || strings.HasPrefix(a, "-db=") {
			return fatalf(env, "the service keeps its database in ProgramData; leave out --db")
		}
	}
	serveArgs, token, _ := splitServiceToken(serveArgs, nil)
	if st, err := winsvc.Query(serviceName); err == nil {
		return fatalf(env, "the %s service is already installed (%s); cipherhorizon service uninstall first, to change its options", serviceName, st.State)
	}
	programDir, dataDir := serviceDirs()
	exe, err := installProgram(programDir)
	if err != nil {
		if errors.Is(err, os.ErrPermission) {
			return fatalf(env, "%v", winsvc.ErrNeedAdmin)
		}
		return fatalf(env, "copying the program to %s: %v", programDir, err)
	}
	if err := os.MkdirAll(filepath.Join(dataDir, "logs"), 0o700); err != nil {
		return fatalf(env, "creating %s: %v", dataDir, err)
	}
	if err := winsvc.LockDown(dataDir, serviceDataSDDL); err != nil {
		return fatalf(env, "restricting %s: %v", dataDir, err)
	}
	svcArgs := []string{"service", "run", "--db", filepath.Join(dataDir, "cipherhorizon.db")}
	if token != "" {
		svcArgs = append(svcArgs, serviceTokenMarker)
	}
	err = winsvc.Install(winsvc.Config{
		Name: serviceName, Display: serviceDisplay, Description: serviceDesc, Account: serviceAccount,
		Exe:  exe,
		Args: append(svcArgs, serveArgs...),
	})
	if err != nil {
		return serviceFail(env, "creating the service", err)
	}
	if err := storeServiceToken(token); err != nil {
		_ = winsvc.Remove(serviceName)
		return serviceFail(env, "storing the automation token", err)
	}
	_, _ = fmt.Fprintf(env.Stdout, "installed the %s service: program %s, data %s\n", serviceName, exe, dataDir)
	if err := winsvc.Start(serviceName, 15*time.Second); err != nil {
		return serviceFail(env, "starting the service", err)
	}
	_, _ = fmt.Fprintf(env.Stdout, "it is running and starts with Windows. Open %s\n", serviceURL(serveArgs))
	_, _ = fmt.Fprintf(env.Stdout, "log: %s   status: cipherhorizon service status\n", serviceLogPath(dataDir))
	return ExitOK
}

// splitServiceToken takes each --token option out of serve options, in every form serve accepts
// ("--token v", "-token v", "--token=v", "-token=v"), putting replacement in its place. It returns
// the token serve would use (the last one given) and whether there was one. After "--" nothing is
// an option to serve, so the rest is kept as it is.
func splitServiceToken(args, replacement []string) (rest []string, token string, found bool) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--":
			return append(rest, args[i:]...), token, found
		case (a == "--token" || a == "-token") && i+1 < len(args):
			token, found = args[i+1], true
			i++
		case strings.HasPrefix(a, "--token=") || strings.HasPrefix(a, "-token="):
			token, found = a[strings.IndexByte(a, '=')+1:], true
		default:
			rest = append(rest, a)
			continue
		}
		rest = append(rest, replacement...)
	}
	return rest, token, found
}

// movedServiceArgs is a service command line (without the program) once its automation token has
// moved to the registry: every --token option is taken out, and serviceTokenMarker stands where
// the first one was, unless the token serve would have used is empty ("--token=" sets none).
func movedServiceArgs(args []string) (rest []string, token string, found bool) {
	marked, token, found := splitServiceToken(args, []string{serviceTokenMarker})
	if !found {
		return args, "", false
	}
	keep := token != ""
	for i, a := range marked {
		if a == "--" {
			return append(rest, marked[i:]...), token, true
		}
		if a == serviceTokenMarker {
			if !keep {
				continue
			}
			keep = false
		}
		rest = append(rest, a)
	}
	return rest, token, true
}

// takeTokenMarker takes serviceTokenMarker out of serve options (before any "--") and says
// whether it was there.
func takeTokenMarker(args []string) (rest []string, marked bool) {
	for i, a := range args {
		switch a {
		case "--":
			return append(rest, args[i:]...), marked
		case serviceTokenMarker:
			marked = true
		default:
			rest = append(rest, a)
		}
	}
	return rest, marked
}

// storeServiceToken keeps the service's automation token in its Secrets registry key, readable
// only as serviceKeySDDL allows, or removes it when there is none.
func storeServiceToken(token string) error {
	if token == "" {
		return winsvc.DeleteSecrets(serviceName)
	}
	return winsvc.SetSecret(serviceName, serviceTokenName, token, serviceKeySDDL)
}

// moveServiceToken moves an automation token that an earlier version put in the service's
// command line into its Secrets registry key. "service stop" and "service start" call it, so the
// documented upgrade (stop, copy the program, start) moves it. Only needing an administrator is
// returned, as stop and start need one too; any other failure is reported and leaves the token
// where it was.
func moveServiceToken(env Env) error {
	st, err := winsvc.Query(serviceName)
	if err != nil || len(st.Args) == 0 {
		return nil // stop or start says what is wrong
	}
	rest, token, found := movedServiceArgs(st.Args[1:])
	if !found {
		return nil
	}
	if err = storeServiceToken(token); err == nil {
		err = winsvc.SetArgs(serviceName, rest)
	}
	switch {
	case errors.Is(err, winsvc.ErrNeedAdmin):
		return err
	case err != nil:
		_, _ = fmt.Fprintf(env.Stderr, "moving the automation token: %v; %s\n", err, serviceTokenExposed)
	default:
		_, _ = fmt.Fprintln(env.Stdout, "moved the automation token out of the service's command line, where any local user could read it, "+
			"into the registry, where only the service and administrators can. Replace it (uninstall, then install with a new --token), "+
			"since it was readable until now")
	}
	return nil
}

// installProgram copies this executable into programDir (unless it already runs from there)
// and returns the installed path. It inherits Program Files' permissions (readable by all,
// writable by administrators); the mode bits below only matter on other systems.
func installProgram(programDir string) (string, error) {
	self, err := os.Executable()
	if err != nil {
		return "", err
	}
	if self, err = filepath.EvalSymlinks(self); err != nil {
		return "", err
	}
	dst := filepath.Join(programDir, "cipherhorizon.exe")
	if strings.EqualFold(filepath.Clean(self), filepath.Clean(dst)) {
		return dst, nil
	}
	if err := os.MkdirAll(programDir, 0o750); err != nil {
		return "", err
	}
	in, err := os.Open(self) // #nosec G304 -- our own executable
	if err != nil {
		return "", err
	}
	defer in.Close() //nolint:errcheck // read only
	tmp := dst + ".new"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return "", err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		_ = os.Remove(tmp)
		return "", err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(tmp)
		return "", err
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return "", err
	}
	return dst, nil
}

// serviceURL is where the installed service can be opened, from its --addr and --port, by the
// same rules as serve (default loopback).
func serviceURL(serveArgs []string) string {
	addr, port, scheme := "", -1, "http"
	addrSet, portSet := false, false
	for i, a := range serveArgs {
		switch {
		case (a == "--addr" || a == "-addr") && i+1 < len(serveArgs):
			addr, addrSet = serveArgs[i+1], true
		case strings.HasPrefix(a, "--addr="):
			addr, addrSet = strings.TrimPrefix(a, "--addr="), true
		case (a == "--port" || a == "-port") && i+1 < len(serveArgs):
			if n, err := strconv.Atoi(serveArgs[i+1]); err == nil {
				port, portSet = n, true
			}
		case strings.HasPrefix(a, "--port="):
			if n, err := strconv.Atoi(strings.TrimPrefix(a, "--port=")); err == nil {
				port, portSet = n, true
			}
		case a == "--tls-cert" || strings.HasPrefix(a, "--tls-cert="):
			scheme = "https"
		}
	}
	// A service does not see this shell's environment, so only its own arguments count.
	listen, err := listenAddr(addr, port, addrSet, portSet, func(string) string { return "" })
	if err != nil {
		listen = net.JoinHostPort(defaultHost, strconv.Itoa(defaultPort))
	}
	return scheme + "://" + loopbackFor(listen)
}

func serviceStart(env Env) int {
	if err := moveServiceToken(env); err != nil {
		return serviceFail(env, "starting", err)
	}
	if err := winsvc.Start(serviceName, 15*time.Second); err != nil {
		return serviceFail(env, "starting", err)
	}
	_, _ = fmt.Fprintln(env.Stdout, "started")
	return ExitOK
}

func serviceUninstall(env Env) int {
	if err := winsvc.Remove(serviceName); err != nil {
		return serviceFail(env, "removing the service", err)
	}
	_ = winsvc.DeleteSecrets(serviceName) // usually already gone with the service's key
	programDir, dataDir := serviceDirs()
	_ = os.Remove(filepath.Join(programDir, "cipherhorizon.exe")) // fails harmlessly if this is the running copy
	_ = os.Remove(programDir)
	_, _ = fmt.Fprintf(env.Stdout, "removed the %s service. The database and log are kept in %s; delete that folder to remove them.\n", serviceName, dataDir)
	return ExitOK
}

func serviceStatus(env Env) int {
	st, err := winsvc.Query(serviceName)
	if errors.Is(err, winsvc.ErrNotInstalled) {
		_, _ = fmt.Fprintf(env.Stdout, "the %s service is not installed\n", serviceName)
		return ExitFatal
	}
	if err != nil {
		return fatalf(env, "querying the service: %v", err)
	}
	_, dataDir := serviceDirs()
	command, exposed := st.Command, false
	if len(st.Args) > 0 {
		var shown []string
		if shown, _, exposed = splitServiceToken(st.Args[1:], []string{"--token=(hidden)"}); exposed {
			command = winsvc.CommandLine(append([]string{st.Args[0]}, shown...))
		}
	}
	_, _ = fmt.Fprintf(env.Stdout, "%s: %s\n  command  %s\n  data     %s\n  log      %s\n", serviceName, st.State,
		command, dataDir, serviceLogPath(dataDir))
	if exposed {
		_, _ = fmt.Fprintf(env.Stdout, "warning: %s\n", serviceTokenExposed)
	}
	if !st.Running {
		return ExitFatal
	}
	return ExitOK
}

// serviceRun is what the service manager starts. It runs "serve" with its output in the log
// file, and stops it cleanly when Windows asks.
func serviceRun(serveArgs []string, env Env) int {
	if isSvc, err := winsvc.IsService(); err != nil || !isSvc {
		return fatalf(env, "\"service run\" is started by Windows; use \"cipherhorizon serve\" to run in this window")
	}
	_, dataDir := serviceDirs()
	logFile, err := openServiceLog(serviceLogPath(dataDir))
	if err != nil {
		return ExitFatal
	}
	defer logFile.Close() //nolint:errcheck // exiting
	env.Stdout, env.Stderr = logFile, logFile
	serveArgs, marked := takeTokenMarker(serveArgs)
	code, err := winsvc.Run(serviceName, func(ctx context.Context) int {
		if _, _, exposed := splitServiceToken(serveArgs, nil); exposed {
			_, _ = fmt.Fprintf(logFile, "service: warning: %s\n", serviceTokenExposed)
		}
		// The token is handed to serve here, in memory; it is in no command line.
		token, err := winsvc.Secret(serviceName, serviceTokenName)
		if err != nil {
			_, _ = fmt.Fprintf(logFile, "service: reading the automation token: %v\n", err)
			return ExitFatal
		}
		if marked && token == "" {
			_, _ = fmt.Fprintf(logFile, "service: %s\n", serviceTokenMissing)
			return ExitFatal
		}
		args := serveArgs
		if token != "" {
			args = append([]string{"--token=" + token}, serveArgs...)
		}
		return serveCmd(ctx, args, env)
	})
	if err != nil {
		_, _ = fmt.Fprintf(logFile, "service: %v\n", err)
		return ExitFatal
	}
	return code
}

// openServiceLog appends to the log, first moving a log past serviceLogLimit to ".1".
func openServiceLog(path string) (*os.File, error) {
	if fi, err := os.Stat(path); err == nil && fi.Size() > serviceLogLimit {
		_ = os.Rename(path, path+".1")
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600) // #nosec G304 -- fixed path under ProgramData
	if err != nil {
		return nil, err
	}
	_, _ = fmt.Fprintf(f, "\n---- %s service starting\n", time.Now().UTC().Format(time.RFC3339))
	return f, nil
}
