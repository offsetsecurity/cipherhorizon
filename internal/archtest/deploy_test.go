package archtest

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// PRD-007 REQ-DP-3: the systemd unit runs the server unprivileged and sandboxed.
func TestSystemdUnitIsSandboxed(t *testing.T) {
	b, err := os.ReadFile("../../deploy/cipherhorizon.service")
	if err != nil {
		t.Fatal(err)
	}
	unit := map[string][]string{}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "[") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if ok {
			unit[k] = append(unit[k], v)
		}
	}
	for key, want := range map[string]string{
		"DynamicUser": "yes", "NoNewPrivileges": "yes", "CapabilityBoundingSet": "", "AmbientCapabilities": "",
		"ProtectSystem": "strict", "ProtectHome": "yes", "PrivateTmp": "yes", "PrivateDevices": "yes",
		"ProtectKernelTunables": "yes", "ProtectKernelModules": "yes", "ProtectControlGroups": "yes",
		"RestrictAddressFamilies": "AF_INET AF_INET6 AF_UNIX", "RestrictNamespaces": "yes", "RestrictSUIDSGID": "yes",
		"MemoryDenyWriteExecute": "yes", "LockPersonality": "yes", "SystemCallArchitectures": "native",
		"StateDirectory": "cipherhorizon", "StateDirectoryMode": "0700", "UMask": "0077",
	} {
		got := unit[key]
		if len(got) != 1 || got[0] != want {
			t.Errorf("%s = %q, want %q", key, got, want)
		}
	}
	exec := strings.Join(unit["ExecStart"], " ")
	// The host alone (PRD-009 REQ-PORT-4): the port is 8080 unless CIPHERHORIZON_OPTS says --port.
	if !strings.Contains(exec, "--addr 127.0.0.1 ") || !strings.Contains(exec, "/var/lib/cipherhorizon/") || strings.Contains(exec, "--no-login") {
		t.Errorf("ExecStart = %q: it must listen on loopback, keep its database in the state directory and require sign-in", exec)
	}
	if len(unit["User"]) > 0 {
		t.Error("a fixed User= defeats DynamicUser")
	}
}

// A container listens on 0.0.0.0, where other containers on its network and every process on the host
// reach it whatever port is published: the image's default command, and the Quadlet unit's command
// (which runs whatever image tag it pins), require sign-in and never accept an open server.
func TestContainerCommandsRequireSignIn(t *testing.T) {
	check := func(where string, args []string) {
		t.Helper()
		if len(args) == 0 || args[0] != "serve" {
			t.Errorf("%s: the command %q does not run serve", where, args)
			return
		}
		signInOn := false
		for i, a := range args {
			switch {
			case a == "--open-network" || strings.HasPrefix(a, "--open-network="):
				t.Errorf("%s: %q accepts an open server on 0.0.0.0", where, args)
			case a == "--no-login" || strings.HasPrefix(a, "--no-login="):
				t.Errorf("%s: %q turns sign-in off", where, args)
			case a == "--sign-in" && i+1 < len(args):
				signInOn = args[i+1] == "on"
			case strings.HasPrefix(a, "--sign-in="):
				signInOn = a == "--sign-in=on"
			}
		}
		if !signInOn {
			t.Errorf("%s: the command %q does not require sign-in (--sign-in on)", where, args)
		}
	}

	b, err := os.ReadFile("../../Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	var cmds [][]string
	for _, line := range strings.Split(string(b), "\n") {
		// The top-level instruction only: the HEALTHCHECK's own CMD is indented on its continuation line.
		if rest, ok := strings.CutPrefix(line, "CMD "); ok {
			var args []string
			if err := json.Unmarshal([]byte(strings.TrimSpace(rest)), &args); err != nil {
				t.Fatalf("Dockerfile: CMD is not in exec form (a JSON list): %v", err)
			}
			cmds = append(cmds, args)
		}
	}
	if len(cmds) != 1 {
		t.Fatalf("Dockerfile: %d top-level CMD instructions, want 1", len(cmds))
	}
	check("Dockerfile CMD", cmds[0])

	b, err = os.ReadFile("../../deploy/cipherhorizon.container")
	if err != nil {
		t.Fatal(err)
	}
	var execs []string
	section := ""
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") {
			section = line
			continue
		}
		if k, v, ok := strings.Cut(line, "="); ok && section == "[Container]" && k == "Exec" {
			execs = append(execs, v)
		}
	}
	if len(execs) != 1 {
		t.Fatalf("deploy/cipherhorizon.container: %d Exec= lines in [Container], want 1 (without one it runs the pinned image's own command)", len(execs))
	}
	check("deploy/cipherhorizon.container Exec", strings.Fields(execs[0]))
}

// REQ-DP-2 (audit L-13): both compose files run the container read-only, without capabilities and
// without the means to gain privileges; only Caddy is published in the Caddy variant.
func TestComposeFilesAreHardened(t *testing.T) {
	for _, f := range []string{"../../docker-compose.yml", "../../deploy/compose-caddy.yml"} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		s := string(b)
		start := strings.Index(s, "  cipherhorizon:")
		if start < 0 {
			t.Fatalf("%s has no cipherhorizon service", f)
		}
		svc := s[start:]
		if i := strings.Index(svc[1:], "\n  caddy:"); i > 0 {
			svc = svc[:i]
		}
		if i := strings.Index(svc, "\nvolumes:"); i > 0 {
			svc = svc[:i]
		}
		if i := strings.Index(svc, "\nnetworks:"); i > 0 {
			svc = svc[:i]
		}
		for _, want := range []string{"read_only: true", "no-new-privileges:true", "pids_limit:", "mem_limit:", "/tmp:"} {
			if !strings.Contains(svc, want) {
				t.Errorf("%s: the cipherhorizon service lacks %q", f, want)
			}
		}
		if !strings.Contains(svc, "cap_drop:\n      - ALL") && !strings.Contains(svc, "cap_drop: [ALL]") {
			t.Errorf("%s: capabilities are not all dropped", f)
		}
		if strings.Contains(f, "caddy") {
			if strings.Contains(svc, "ports:") {
				t.Errorf("%s: cipherhorizon is published on a host port; only Caddy should be", f)
			}
			if !strings.Contains(svc, "--trusted-proxy") {
				t.Errorf("%s: without --trusted-proxy every client looks like Caddy", f)
			}
			if !strings.Contains(svc, `"--sign-in", "on"`) {
				t.Errorf("%s: a server reachable from the internet must require sign-in", f)
			}
		} else if !strings.Contains(svc, `"127.0.0.1:8080:8080"`) {
			t.Errorf("%s: the port must be published on loopback only", f)
		}
	}
}
