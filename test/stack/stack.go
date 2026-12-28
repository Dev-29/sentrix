//go:build e2e || chaos

// Package stack runs the real binaries against their own throwaway copy of the
// Compose environment, with its own ports, credentials and certificates. It
// never touches the development stack.
package stack

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json/v2"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"sentrix/internal/config"
	"sentrix/internal/store/clickhouse"
	"sentrix/internal/testenv"
)

// AgentID is the identity in the agent certificate.
const AgentID = "e2e-agent"

// Stack is one isolated environment.
type Stack struct {
	Dir        string // holds certs/, logs and agent state
	GatewayURL string
	Events     *clickhouse.Events
	ClickHouse config.ClickHouse
	PostgreSQL string // its DSN

	repo, project, gatewayAddr string
	env                        map[string]string
}

// Start brings up the services and applies the migrations. Everything is removed
// when the test ends.
func Start(t *testing.T) *Stack {
	t.Helper()
	repo, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	s := &Stack{
		Dir:         t.TempDir(),
		repo:        repo,
		project:     "siem-e2e-" + strings.ToLower(rand.Text()[:8]),
		gatewayAddr: freeAddr(t),
		env:         map[string]string{},
	}
	s.GatewayURL = "https://" + s.gatewayAddr
	certs := filepath.Join(s.Dir, "certs")
	s.script(t, "dev-certs.sh", []string{"AGENT_ID=" + AgentID}, certs)
	s.script(t, "dev-secrets.sh", []string{
		"CERT_DIR=" + certs, "NATS_PORT=" + freePort(t), "CLICKHOUSE_PORT=" + freePort(t), "POSTGRES_PORT=" + freePort(t),
	}, s.envFile())
	data, err := os.ReadFile(s.envFile())
	if err != nil {
		t.Fatal(err)
	}
	for line := range strings.Lines(string(data)) {
		if name, value, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
			s.env[name] = value
		}
	}
	s.env["SIEM_GATEWAY_ADDR"] = s.gatewayAddr
	s.PostgreSQL = s.env["SIEM_POSTGRES_DSN"]
	s.ClickHouse = config.ClickHouse{
		Addr: s.env["SIEM_CLICKHOUSE_ADDR"], Database: s.env["SIEM_CLICKHOUSE_DATABASE"],
		User: s.env["SIEM_CLICKHOUSE_USER"], Password: s.env["SIEM_CLICKHOUSE_PASSWORD"],
	}

	t.Cleanup(func() {
		if out, err := s.Compose("down", "--volumes", "--timeout", "2"); err != nil {
			t.Errorf("remove stack %s: %v\n%s", s.project, err, out)
		}
	})
	if out, err := s.Compose("up", "--detach", "--wait", "--wait-timeout", "120"); err != nil {
		t.Fatalf("start stack: %v\n%s", err, out)
	}
	if out, err := s.Siem("migrate"); err != nil {
		t.Fatalf("migrate: %v\n%s", err, out)
	}
	if s.Events, err = clickhouse.OpenEvents(s.ClickHouse); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Events.Close() })
	return s
}

func (s *Stack) envFile() string { return filepath.Join(s.Dir, "env") }

// Cert returns the path of a file that dev-certs.sh wrote.
func (s *Stack) Cert(name string) string { return filepath.Join(s.Dir, "certs", name) }

func (s *Stack) script(t *testing.T, name string, env []string, args ...string) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), filepath.Join(s.repo, "deploy", name), args...)
	cmd.Env = append(os.Environ(), env...)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%s: %v\n%s", name, err, out)
	}
}

// Compose runs a docker compose command on this stack only.
func (s *Stack) Compose(args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	args = append([]string{"compose", "-p", s.project, "--env-file", s.envFile(), "-f", filepath.Join(s.repo, "deploy/compose.yaml")}, args...)
	out, err := exec.CommandContext(ctx, "docker", args...).CombinedOutput()
	return string(out), err
}

func (s *Stack) environ() []string {
	env := os.Environ()
	for k, v := range s.env {
		env = append(env, k+"="+v)
	}
	return env
}

// Siem runs a siem command to completion and returns everything it printed.
func (s *Stack) Siem(args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, filepath.Join(s.repo, "bin/siem"), args...)
	cmd.Env = s.environ()
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// Process is a running siem or siem-agent.
type Process struct {
	metrics string // address of its metrics listener
	cmd     *exec.Cmd
	output  *lockedBuffer
	exited  chan struct{}
}

// Serve starts the server and waits until the gateway accepts connections.
func (s *Stack) Serve(t *testing.T) *Process {
	t.Helper()
	p := s.Role(t, "gateway,processor")
	testenv.Eventually(t, 20*time.Second, "the gateway accepts connections", func() bool {
		conn, err := (&net.Dialer{Timeout: time.Second}).DialContext(t.Context(), "tcp", s.gatewayAddr)
		if err != nil {
			return false
		}
		conn.Close()
		return true
	})
	return p
}

// Role starts a server with the given roles and doesn't wait for it.
func (s *Stack) Role(t *testing.T, roles string) *Process {
	t.Helper()
	metrics := freeAddr(t)
	return s.start(t, metrics, []string{"SIEM_METRICS_ADDR=" + metrics}, "siem", "serve", "--roles="+roles)
}

// Agent starts an agent that follows one file, with its state kept in Dir.
// change can adjust its configuration.
func (s *Stack) Agent(t *testing.T, logFile, timezone string, change ...func(*config.Agent)) *Process {
	t.Helper()
	cfg := config.Agent{
		LogLevel: "info", MetricsAddr: freeAddr(t), ServerURL: s.GatewayURL, HostName: "web01",
		CAFile: s.Cert("ca.pem"), CertFile: s.Cert("agent.pem"), KeyFile: s.Cert("agent.key"),
		StateDir: filepath.Join(s.Dir, "agent-state"), BufferMaxMB: 500,
		Inputs: []config.Input{{Path: logFile, SourceType: "linux.auth", Timezone: timezone}},
	}
	for _, f := range change {
		f(&cfg)
	}
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(s.Dir, "agent.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return s.start(t, cfg.MetricsAddr, nil, "siem-agent", "run", "--config", path)
}

// start runs a binary until the test t ends. In a subtest, pass the parent's t
// if the process must outlive it.
func (s *Stack) start(t *testing.T, metrics string, env []string, binary string, args ...string) *Process {
	t.Helper()
	p := &Process{metrics: metrics, output: &lockedBuffer{}, exited: make(chan struct{})}
	// Not t.Context(), which ends before the cleanup functions run.
	p.cmd = exec.CommandContext(context.Background(), filepath.Join(s.repo, "bin", binary), args...)
	p.cmd.Env = append(s.environ(), env...)
	p.cmd.Stdout, p.cmd.Stderr = p.output, p.output
	if err := p.cmd.Start(); err != nil {
		t.Fatalf("start %s (run make build): %v", binary, err)
	}
	go func() {
		_ = p.cmd.Wait()
		close(p.exited)
	}()
	t.Cleanup(func() {
		p.Kill()
		if t.Failed() {
			t.Logf("%s output:\n%s", binary, p.Output())
		}
	})
	return p
}

// PID returns the process ID.
func (p *Process) PID() int { return p.cmd.Process.Pid }

// Exited returns a channel that is closed when the process has ended.
func (p *Process) Exited() <-chan struct{} { return p.exited }

// Metric returns the value of a metric without labels, or false if the process
// doesn't answer.
func (p *Process) Metric(ctx context.Context, name string) (float64, bool) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+p.metrics+"/metrics", nil)
	if err != nil {
		return 0, false
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, false
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return 0, false
	}
	for line := range strings.Lines(string(body)) {
		if value, ok := strings.CutPrefix(line, name+" "); ok {
			v, err := strconv.ParseFloat(strings.TrimSpace(value), 64)
			return v, err == nil
		}
	}
	return 0, false
}

// Kill ends the process at once, as kill -9 does, and waits for it.
func (p *Process) Kill() {
	_ = p.cmd.Process.Kill()
	<-p.exited
}

// Stop asks the process to end, waits for it and returns its exit code.
func (p *Process) Stop(t *testing.T) int {
	t.Helper()
	if err := p.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case <-p.exited:
	case <-time.After(30 * time.Second):
		t.Fatalf("%s didn't stop within 30 seconds", p.cmd.Path)
	}
	return p.cmd.ProcessState.ExitCode()
}

// Output returns what the process has printed so far.
func (p *Process) Output() string { return p.output.String() }

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func freeAddr(t *testing.T) string {
	t.Helper()
	l, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

func freePort(t *testing.T) string {
	t.Helper()
	_, port, err := net.SplitHostPort(freeAddr(t))
	if err != nil {
		t.Fatal(fmt.Errorf("free port: %w", err))
	}
	return port
}
