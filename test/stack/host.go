//go:build e2e || chaos || load

package stack

import (
	"context"
	"encoding/json/v2"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"sentrix/internal/config"
	"sentrix/internal/testenv"
)

// HostImage is the image that StartHost runs, built from test/systemd.
const HostImage = "siem-systemd-test"

// Host is a Debian host that runs systemd, in a container.
type Host struct{ id string }

// Docker runs a docker command and returns what it printed.
func Docker(stdin string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute) // the first build downloads packages
	defer cancel()
	cmd := exec.CommandContext(ctx, "docker", args...)
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	if err != nil {
		err = fmt.Errorf("docker %s: %w\n%s", strings.Join(args, " "), err, out)
	}
	return strings.TrimSpace(string(out)), err
}

// StartHost starts a host and waits until systemd is running. It is removed when
// the test ends.
func (s *Stack) StartHost(t *testing.T) *Host {
	t.Helper()
	if _, err := Docker("", "build", "--quiet", "--tag", HostImage, filepath.Join(s.repo, "test/systemd")); err != nil {
		t.Fatal(err)
	}
	// systemd has to mount file systems. journald has to see which program wrote an
	// entry, as it does outside of a container. There are no other extra privileges.
	// The host's network is needed to reach the gateway on 127.0.0.1.
	id, err := Docker("", "run", "--detach", "--cgroupns=private", "--network=host", "--cap-add=SYS_ADMIN", "--cap-add=SYS_PTRACE",
		"--security-opt=apparmor=unconfined", "--security-opt=seccomp=unconfined", "--tmpfs=/run", "--tmpfs=/tmp", HostImage)
	if err != nil {
		t.Fatal(err)
	}
	h := &Host{id: id}
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("the agent's messages:\n%s", h.AgentLog())
		}
		if _, err := Docker("", "rm", "--force", "--volumes", id); err != nil {
			t.Error(err)
		}
	})
	testenv.Eventually(t, 60*time.Second, "systemd has started", func() bool {
		out, _ := Docker("", "exec", id, "systemctl", "is-system-running")
		return out == "running"
	})
	return h
}

// Try runs a shell script as root and returns what it printed.
func (h *Host) Try(stdin, script string) (string, error) {
	return Docker(stdin, "exec", "--interactive", "--workdir=/root", h.id, "sh", "-euc", script)
}

// Run is Try, but the test fails if the script does.
func (h *Host) Run(t *testing.T, stdin, script string) string {
	t.Helper()
	out, err := h.Try(stdin, script)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// Command returns a command that isn't started yet.
func (h *Host) Command(args ...string) *exec.Cmd {
	return exec.CommandContext(context.Background(), "docker", append([]string{"exec", "--interactive", h.id}, args...)...)
}

// AgentLog returns what the agent has logged so far.
func (h *Host) AgentLog() string {
	out, _ := h.Try("", "journalctl --no-pager -o cat -u siem-agent")
	return out
}

// InstallAgent installs the agent as the README describes, enrols it, starts it and
// returns its ID. The gateway must be running.
func (h *Host) InstallAgent(t *testing.T, s *Stack, inputs ...config.Input) (agentID string, p *Process) {
	t.Helper()
	cfg := config.Agent{
		LogLevel: "info", MetricsAddr: FreeAddr(t), ServerURL: s.GatewayURL, HostName: "web01", StateDir: "/var/lib/siem-agent", BufferMaxMB: 500,
		Inputs: inputs,
	}
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	h.Run(t, string(data), "mkdir bin deploy; cat > agent.json")
	for from, to := range map[string]string{"bin/siem-agent": "bin/", "deploy/siem-agent.service": "deploy/"} {
		if _, err := Docker("", "cp", filepath.Join(s.repo, from), h.id+":/root/"+to); err != nil {
			t.Fatal(err)
		}
	}
	h.Run(t, "", ReadmeBlock(t, "useradd"))
	token, fingerprint := s.Token(t, time.Minute)
	out := h.Run(t, token+"\n", "sudo -u siem-agent siem-agent enroll --config /etc/siem-agent/agent.json --server "+s.EnrolmentURL()+" --ca-fingerprint "+fingerprint)
	_, agentID, _ = strings.Cut(out, "enrolled as ")
	h.Run(t, "", "systemctl enable --now siem-agent")
	return agentID, &Process{metrics: cfg.MetricsAddr}
}

// ReadmeBlock returns the code block in the README that contains text, so that the
// documented commands are the tested ones.
func ReadmeBlock(t *testing.T, text string) string {
	t.Helper()
	readme, err := os.ReadFile(filepath.Join("..", "..", "README.md"))
	if err != nil {
		t.Fatal(err)
	}
	for i, block := range strings.Split(string(readme), "```") {
		if i%2 == 1 && strings.Contains(block, text) {
			_, block, _ = strings.Cut(block, "\n") // the language
			return block
		}
	}
	t.Fatalf("no code block in the README contains %q", text)
	return ""
}
