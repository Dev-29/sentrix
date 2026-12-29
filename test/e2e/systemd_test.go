//go:build e2e

package e2e

import (
	"context"
	"encoding/json/v2"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"sentrix/internal/config"
	"sentrix/internal/schema"
	"sentrix/internal/testenv"
	"sentrix/test/stack"
)

// TestAgentUnderSystemd installs the agent as the README describes, on a Debian
// host whose rsyslog writes auth.log. The host is a container that runs systemd.
func TestAgentUnderSystemd(t *testing.T) {
	t.Parallel()
	const image = "siem-systemd-test"
	docker := func(stdin string, args ...string) (string, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, "docker", args...)
		cmd.Stdin = strings.NewReader(stdin)
		out, err := cmd.CombinedOutput()
		return strings.TrimSpace(string(out)), err
	}
	must := func(stdin string, args ...string) string {
		t.Helper()
		out, err := docker(stdin, args...)
		if err != nil {
			t.Fatalf("docker %s: %v\n%s", strings.Join(args, " "), err, out)
		}
		return out
	}

	s := stack.Start(t)
	server := s.Serve(t)
	must("", "build", "--quiet", "--tag", image, "../systemd")
	// systemd has to mount file systems, but gets no other extra privilege. The
	// host's network is needed to reach the gateway on 127.0.0.1.
	host := must("", "run", "--detach", "--cgroupns=private", "--network=host", "--cap-add=SYS_ADMIN",
		"--security-opt=apparmor=unconfined", "--security-opt=seccomp=unconfined", "--tmpfs=/run", "--tmpfs=/tmp", image)
	t.Cleanup(func() {
		if t.Failed() {
			out, _ := docker("", "exec", host, "journalctl", "--no-pager", "-u", "siem-agent")
			t.Logf("journal:\n%s", out)
		}
		if out, err := docker("", "rm", "--force", "--volumes", host); err != nil {
			t.Errorf("remove container: %v\n%s", err, out)
		}
	})
	sh := func(stdin, script string) string {
		t.Helper()
		return must(stdin, "exec", "--interactive", "--workdir=/root", host, "sh", "-euc", script)
	}
	testenv.Eventually(t, 30*time.Second, "systemd has started", func() bool {
		out, _ := docker("", "exec", host, "systemctl", "is-system-running")
		return out == "running"
	})

	// Install.
	cfg, err := json.Marshal(config.Agent{
		LogLevel: "info", MetricsAddr: "127.0.0.1:0", ServerURL: s.GatewayURL, HostName: "web01", StateDir: "/var/lib/siem-agent", BufferMaxMB: 500,
		Inputs: []config.Input{{Path: "/var/log/auth.log", SourceType: "linux.auth", Timezone: "UTC"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	sh(string(cfg), "mkdir bin deploy; cat > agent.json")
	must("", "cp", "../../bin/siem-agent", host+":/root/bin/")
	must("", "cp", "../../deploy/siem-agent.service", host+":/root/deploy/")
	sh("", readmeBlock(t, "useradd"))
	token, fingerprint := s.Token(t, time.Minute)
	out := sh(token+"\n", "sudo -u siem-agent siem-agent enroll --config /etc/siem-agent/agent.json --server "+s.EnrolmentURL()+" --ca-fingerprint "+fingerprint)
	_, agentID, _ := strings.Cut(out, "enrolled as ")
	sh("", "systemctl enable --now siem-agent")

	// sshd's messages go through rsyslog into a file that only root and adm can read.
	attempt := func(user string) {
		t.Helper()
		sh("", "logger -p authpriv.info -t 'sshd[811]' 'Failed password for "+user+" from 203.0.113.9 port 52144 ssh2'")
	}
	arrives := func(user string) {
		t.Helper()
		var found schema.Event
		testenv.Eventually(t, 40*time.Second, user+"'s failed login is stored", func() bool {
			for _, e := range all(t, s) {
				if e.UserName == user {
					found = e
				}
			}
			return found.Raw != ""
		})
		if found.AgentID != agentID || found.ParseStatus != "ok" {
			t.Errorf("stored as %+v, want agent %q", found, agentID)
		}
	}
	attempt("alice")
	arrives("alice")
	if got := sh("", "stat -c '%U:%G %a' /var/log/auth.log"); got != "root:adm 640" {
		t.Errorf("auth.log is %s, so this proves nothing", got)
	}
	if out, err := docker("", "exec", host, "sudo", "-u", "nobody", "cat", "/var/log/auth.log"); err == nil {
		t.Errorf("anyone can read auth.log, so this proves nothing: %s", out)
	}

	status := sh("", `grep -E '^(Uid|Groups|CapEff|CapBnd|NoNewPrivs|Seccomp):' /proc/$(systemctl show -P MainPID siem-agent)/status`)
	t.Logf("the running agent (uid of siem-agent: %s, gid of adm: %s)\n%s", sh("", "id -u siem-agent"), sh("", "getent group adm"), status)
	fields := map[string][]string{}
	for line := range strings.Lines(status) {
		name, value, _ := strings.Cut(line, ":")
		fields[name] = strings.Fields(value)
	}
	if fields["Uid"][0] == "0" || fields["Uid"][0] != sh("", "id -u siem-agent") {
		t.Errorf("the agent runs as user %s", fields["Uid"][0])
	}
	for name, want := range map[string]string{"CapEff": "0000000000000000", "CapBnd": "0000000000000000", "NoNewPrivs": "1", "Seccomp": "2"} {
		if got := strings.Join(fields[name], " "); got != want {
			t.Errorf("%s is %s, want %s", name, got, want)
		}
	}
	modes := sh("", "stat -c '%n %U %a' /var/lib/siem-agent /var/lib/siem-agent/*")
	t.Logf("state\n%s", modes)
	if want := "/var/lib/siem-agent siem-agent 700\n/var/lib/siem-agent/agent.db siem-agent 600\n/var/lib/siem-agent/identity.pem siem-agent 600"; modes != want {
		t.Errorf("state files:\n%s\nwant:\n%s", modes, want)
	}

	// systemd restarts it after a crash, and stops it cleanly.
	sh("", "systemctl kill --signal=KILL siem-agent")
	attempt("bob")
	arrives("bob")
	sh("", "systemctl stop siem-agent")
	if got := sh("", "systemctl show -P Result -P ExecMainStatus siem-agent"); got != "success\n0" {
		t.Errorf("stopped with %q", got)
	}
	if code := server.Stop(t); code != 0 {
		t.Errorf("server exit code = %d", code)
	}
}

// readmeBlock returns the code block in the README that contains text, so that the
// documented commands are the tested ones.
func readmeBlock(t *testing.T, text string) string {
	t.Helper()
	readme, err := os.ReadFile(filepath.Join("..", "..", "README.md"))
	if err != nil {
		t.Fatal(err)
	}
	for i, block := range strings.Split(string(readme), "```") {
		if i%2 == 1 && strings.Contains(block, text) {
			return strings.TrimPrefix(block, "sh\n")
		}
	}
	t.Fatalf("no code block in the README contains %q", text)
	return ""
}
