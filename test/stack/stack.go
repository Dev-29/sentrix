//go:build e2e || chaos || load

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
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"sentrix/internal/config"
	"sentrix/internal/store/clickhouse"
	"sentrix/internal/testenv"
)

// Stack is one isolated environment.
type Stack struct {
	Dir        string // holds logs, agent state and Config
	Config     string // what is /etc/siem on an installed server
	GatewayURL string
	APIURL     string // for browsers
	AgentID    string // of the agent that is enrolled from the start
	StateDir   string // its state directory
	Events     *clickhouse.Events
	ClickHouse config.ClickHouse
	PostgreSQL string // its DSN

	repo, project              string
	gatewayAddr, enrolmentAddr string
	enrolmentURL               string
	env                        map[string]string
	serverArgs                 []string
}

// Start brings up the services, applies the migrations and enrols an agent.
// Everything is removed when the test ends.
func Start(t *testing.T) *Stack {
	t.Helper()
	repo, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	s := &Stack{
		Dir:           t.TempDir(),
		repo:          repo,
		project:       "siem-e2e-" + strings.ToLower(rand.Text()[:8]),
		gatewayAddr:   FreeAddr(t),
		enrolmentAddr: FreeAddr(t),
		env:           map[string]string{},
	}
	s.GatewayURL, s.enrolmentURL = "https://"+s.gatewayAddr, "https://"+s.enrolmentAddr
	s.StateDir, s.Config = filepath.Join(s.Dir, "agent-state"), filepath.Join(s.Dir, "config")
	certs := filepath.Join(s.Config, "certs")
	if out, err := s.Script(nil, "certs.sh", certs); err != nil {
		t.Fatalf("create certificates: %v\n%s", err, out)
	}
	if out, err := s.Script([]string{
		"CERT_DIR=" + certs, "NATS_PORT=" + freePort(t), "CLICKHOUSE_PORT=" + freePort(t), "POSTGRES_PORT=" + freePort(t),
	}, "secrets.sh", s.envFile()); err != nil {
		t.Fatalf("create credentials: %v\n%s", err, out)
	}
	data, err := os.ReadFile(s.envFile())
	if err != nil {
		t.Fatal(err)
	}
	for line := range strings.Lines(string(data)) {
		if name, value, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
			s.env[name] = value
		}
	}
	s.env["SIEM_GATEWAY_ADDR"], s.env["SIEM_GATEWAY_ENROLMENT_ADDR"] = s.gatewayAddr, s.enrolmentAddr
	s.env["SIEM_API_ADDR"] = FreeAddr(t)
	s.APIURL = "https://" + s.env["SIEM_API_ADDR"]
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
	gateway := s.serve(t, "gateway")
	s.AgentID = s.Enrol(t, s.StateDir)
	gateway.Kill()
	return s
}

// Setenv sets an environment variable for the siem processes that start later.
func (s *Stack) Setenv(name, value string) { s.env[name] = value }

// Configure gives the servers that start later a configuration file.
func (s *Stack) Configure(t *testing.T, content string) {
	t.Helper()
	path := filepath.Join(s.Config, "siem.json")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	s.serverArgs = []string{"--config", path}
}

// EnrolmentURL is where new agents enrol.
func (s *Stack) EnrolmentURL() string { return s.enrolmentURL }

// MoveFrom makes it look as if the server had the address old before. Agents that start
// later know only that one, and so does the server's certificate. The servers that start
// later listen on all addresses, and none of them is old.
func (s *Stack) MoveFrom(t *testing.T, old string) {
	t.Helper()
	if out, err := s.Script(nil, "certs.sh", filepath.Join(s.Config, "certs"), old); err != nil {
		t.Fatalf("create certificate: %v\n%s", err, out)
	}
	for _, listener := range []struct {
		setting, addr string
		url           *string
	}{
		{"SIEM_GATEWAY_ADDR", s.gatewayAddr, &s.GatewayURL}, {"SIEM_GATEWAY_ENROLMENT_ADDR", s.enrolmentAddr, &s.enrolmentURL},
	} {
		_, port, err := net.SplitHostPort(listener.addr)
		if err != nil {
			t.Fatal(err)
		}
		s.env[listener.setting], *listener.url = ":"+port, "https://"+net.JoinHostPort(old, port)
	}
}

// Token creates an enrolment token with the siem command.
func (s *Stack) Token(t *testing.T, ttl time.Duration) (token, fingerprint string) {
	t.Helper()
	out, err := s.Siem("admin", "token", "create", "--ttl", ttl.String())
	if err != nil {
		t.Fatalf("create token: %v\n%s", err, out)
	}
	if _, err := fmt.Sscanf(out, "Token: %s\nCA fingerprint: %s\n", &token, &fingerprint); err != nil {
		t.Fatalf("read token: %v\n%s", err, out)
	}
	return token, fingerprint
}

// Enroll runs siem-agent enroll for the agent with this state directory. The
// gateway must be running.
func (s *Stack) Enroll(t *testing.T, stateDir, token, fingerprint string) (output string, err error) {
	t.Helper()
	path := s.writeConfig(t, s.agentConfig(t, filepath.Join(s.Dir, "auth.log"), "UTC", stateDir))
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, filepath.Join(s.repo, "bin/siem-agent"), "enroll", "--config", path,
		"--server", s.EnrolmentURL(), "--ca-fingerprint", fingerprint)
	cmd.Stdin = strings.NewReader(token + "\n")
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// Enrol gives the agent with this state directory an identity and returns its ID.
func (s *Stack) Enrol(t *testing.T, stateDir string) (agentID string) {
	t.Helper()
	token, fingerprint := s.Token(t, time.Minute)
	out, err := s.Enroll(t, stateDir, token, fingerprint)
	if err != nil {
		t.Fatalf("enrol: %v\n%s", err, out)
	}
	_, id, ok := strings.Cut(out, "enrolled as ")
	if !ok {
		t.Fatalf("enrol: no agent ID in %q", out)
	}
	return strings.TrimSpace(id)
}

func (s *Stack) envFile() string { return filepath.Join(s.Config, "siem.env") }

// Cert returns the path of a file that certs.sh wrote.
func (s *Stack) Cert(name string) string { return filepath.Join(s.Config, "certs", name) }

// Script runs a script from deploy/ for this stack and returns what it printed. The
// script must leave its input alone: when someone pastes several commands into a
// terminal, the next ones are there.
func (s *Stack) Script(env []string, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, filepath.Join(s.repo, "deploy", name), args...)
	cmd.Env = append(os.Environ(), "COMPOSE_PROJECT_NAME="+s.project, "SIEM_CONFIG_DIR="+s.Config)
	cmd.Env = append(cmd.Env, env...)
	const next = "the next command"
	path := filepath.Join(s.Dir, "input")
	if err := os.WriteFile(path, []byte(next), 0o600); err != nil {
		return "", err
	}
	input, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer input.Close()
	cmd.Stdin = input // the script moves the position of this very file
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), err
	}
	left, err := io.ReadAll(input)
	if err == nil && string(left) != next {
		err = fmt.Errorf("%s has read its input, %q is left", name, left)
	}
	return string(out), err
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

// ServeWithAPI starts the server and waits until browsers can connect too.
func (s *Stack) ServeWithAPI(t *testing.T) *Process {
	t.Helper()
	p := s.serve(t, "gateway,processor,api")
	testenv.Eventually(t, 20*time.Second, "the API accepts connections", func() bool {
		conn, err := (&net.Dialer{Timeout: time.Second}).DialContext(t.Context(), "tcp", s.env["SIEM_API_ADDR"])
		if err != nil {
			return false
		}
		conn.Close()
		return true
	})
	return p
}

// Serve starts the server and waits until the gateway accepts connections.
func (s *Stack) Serve(t *testing.T) *Process {
	t.Helper()
	return s.serve(t, "gateway,processor")
}

func (s *Stack) serve(t *testing.T, roles string) *Process {
	t.Helper()
	p := s.Role(t, roles)
	testenv.Eventually(t, 20*time.Second, "the gateway accepts connections", func() bool {
		for _, addr := range []string{s.gatewayAddr, s.enrolmentAddr} {
			conn, err := (&net.Dialer{Timeout: time.Second}).DialContext(t.Context(), "tcp", addr)
			if err != nil {
				return false
			}
			conn.Close()
		}
		return true
	})
	return p
}

// Role starts a server with the given roles and doesn't wait for it.
func (s *Stack) Role(t *testing.T, roles string) *Process {
	t.Helper()
	metrics := FreeAddr(t)
	return s.start(t, metrics, []string{"SIEM_METRICS_ADDR=" + metrics}, "siem", append([]string{"serve", "--roles=" + roles}, s.serverArgs...)...)
}

// Agent starts the enrolled agent, which follows one file. change can adjust its
// configuration, for example to run another agent.
func (s *Stack) Agent(t *testing.T, logFile, timezone string, change ...func(*config.Agent)) *Process {
	t.Helper()
	cfg := s.agentConfig(t, logFile, timezone, s.StateDir)
	for _, f := range change {
		f(&cfg)
	}
	return s.start(t, cfg.MetricsAddr, nil, "siem-agent", "run", "--config", s.writeConfig(t, cfg))
}

func (s *Stack) agentConfig(t *testing.T, logFile, timezone, stateDir string) config.Agent {
	t.Helper()
	return config.Agent{
		LogLevel: "info", MetricsAddr: FreeAddr(t), ServerURL: s.GatewayURL, HostName: "web01", StateDir: stateDir, BufferMaxMB: 500,
		Inputs: []config.Input{{Path: logFile, SourceType: "linux.auth", Timezone: timezone}},
	}
}

func (s *Stack) writeConfig(t *testing.T, cfg config.Agent) (path string) {
	t.Helper()
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	path = cfg.StateDir + ".json"
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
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

// Metric returns the value of a metric, or false if the process doesn't answer. If
// the metric has labels, name includes them, such as x_total{reason="full"}.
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

var portsTried atomic.Int64

// FreeAddr returns an address to listen on later. The port is below those that the
// system gives to outgoing connections, so nothing takes it by chance until then.
func FreeAddr(t *testing.T) string {
	t.Helper()
	for range 100 {
		// Tests in other processes start elsewhere.
		addr := fmt.Sprintf("127.0.0.1:%d", 20000+(int64(os.Getpid())*101+portsTried.Add(1))%12000)
		if l, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", addr); err == nil {
			_ = l.Close()
			return addr
		}
	}
	t.Fatal("no free port")
	return ""
}

func freePort(t *testing.T) string {
	t.Helper()
	_, port, err := net.SplitHostPort(FreeAddr(t))
	if err != nil {
		t.Fatal(fmt.Errorf("free port: %w", err))
	}
	return port
}
