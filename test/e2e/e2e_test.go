//go:build e2e

// Package e2e proves the full path: log file, agent, gateway, queue, processor,
// ClickHouse and search, using the built binaries and real services.
package e2e

import (
	"bytes"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"

	"sentrix/internal/agent/enroll"
	"sentrix/internal/schema"
	"sentrix/internal/store/clickhouse"
	"sentrix/internal/store/postgres"
	"sentrix/internal/testenv"
	"sentrix/test/stack"
)

const zone = "Asia/Dubai"

func TestOneLogEndToEnd(t *testing.T) {
	t.Parallel()
	whole := t // for processes that outlive the subtest that starts them
	s := stack.Start(t)
	server := s.Serve(t)
	logFile := filepath.Join(s.Dir, "auth.log")
	appendTo(t, logFile, "")
	agent := s.Agent(t, logFile, zone)

	loc, err := time.LoadLocation(zone)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Now().Truncate(time.Second)
	stamp := at.In(loc).Format("Jan _2 15:04:05")
	line := func(message string) string { return stamp + " web01 sshd[811]: " + message }
	unparseable := "\x1b[2J\xff not a syslog line <script>alert(1)</script>"

	t.Run("sample lines arrive parsed", func(t *testing.T) {
		samples := []struct{ raw, outcome, user, ip, method string }{
			{line("Failed password for root from 203.0.113.9 port 52144 ssh2"), "failure", "root", "203.0.113.9", "password"},
			{line("Failed password for invalid user admin from 203.0.113.9 port 52145 ssh2"), "failure", "admin", "203.0.113.9", "password"},
			{line("Accepted password for alice from 203.0.113.9 port 52146 ssh2"), "success", "alice", "203.0.113.9", "password"},
			{line("Accepted publickey for bob from 2001:db8::7 port 52147 ssh2: ED25519 SHA256:q1Yx0w3J"), "success", "bob", "2001:db8::7", "publickey"},
		}
		for _, sample := range samples {
			appendTo(t, logFile, sample.raw+"\n")
		}
		events := waitFor(t, s, len(samples))
		for _, sample := range samples {
			i := slices.IndexFunc(events, func(e schema.Event) bool { return e.Raw == sample.raw })
			if i < 0 {
				t.Errorf("missing: %s", sample.raw)
				continue
			}
			e := events[i]
			if e.ParseStatus != "ok" || e.EventCategory != "authentication" || e.EventOutcome != sample.outcome ||
				e.UserName != sample.user || e.SourceIP.Unmap().String() != sample.ip || e.Attributes["ssh.auth_method"] != sample.method {
				t.Errorf("wrongly parsed: %+v", e)
			}
			if !e.Timestamp.Equal(at) || e.TimestampSuspect {
				t.Errorf("timestamp = %s (suspect: %v), want %s", e.Timestamp, e.TimestampSuspect, at.UTC())
			}
			if e.AgentID != s.AgentID || e.HostName != "web01" {
				t.Errorf("identity = %s on %s", e.AgentID, e.HostName)
			}
		}
	})

	t.Run("an unparseable line is kept", func(t *testing.T) {
		appendTo(t, logFile, unparseable+"\n")
		events := waitFor(t, s, 5)
		i := slices.IndexFunc(events, func(e schema.Event) bool { return e.ParseStatus == "failed" })
		if i < 0 || events[i].Raw != unparseable {
			t.Errorf("no failed event with the original bytes: %+v", events)
		}
	})

	t.Run("the search command finds events and prints them safely", func(t *testing.T) {
		out, err := s.Siem("admin", "search", "--last", "15m", "--field", "source.ip=203.0.113.9")
		t.Logf("siem admin search --last 15m --field source.ip=203.0.113.9\n%s", out)
		if err != nil || strings.Count(out, "source.ip=203.0.113.9") != 3 || !strings.Contains(out, "3 events") {
			t.Errorf("unexpected result: %v", err)
		}
		out, err = s.Siem("admin", "search", "--field", "parse_status=failed")
		if err != nil || strings.Contains(out, "\x1b") || !strings.Contains(out, `\x1b[2J\xff not a syslog line`) {
			t.Errorf("unsafe or missing output: %v\n%q", err, out)
		}
	})

	t.Run("a client without a valid certificate is refused", func(t *testing.T) {
		for name, certs := range map[string][]tls.Certificate{
			"no certificate":            nil,
			"the gateway's certificate": {load(t, s.Cert("gateway.pem"), s.Cert("gateway.key"))},
		} {
			tlsConfig := identity(t, s.StateDir).TLS()
			tlsConfig.Certificates = certs
			status, err := post(t, s, tlsConfig, "{}\n")
			t.Logf("%s: %v", name, err)
			if err == nil {
				t.Errorf("%s: got status %d, want a refused handshake", name, status)
			}
		}
	})

	t.Run("a forged agent_id has no effect", func(t *testing.T) {
		tlsConfig := identity(t, s.StateDir).TLS()
		body := fmt.Sprintf(`{"agent_id":"victim","received_at":"2001-01-01T00:00:00Z","event_id":%q,"source_type":"linux.auth",`+
			`"source_id":"/forged","host_name":"h","timezone":"UTC","collected_at":%q,"truncated":false,"raw":"forged"}`+"\n",
			strings.Repeat("ab", 32), time.Now().UTC().Format(time.RFC3339))
		if status, err := post(t, s, tlsConfig, body); err != nil || status != http.StatusOK {
			t.Fatalf("status %d, %v", status, err)
		}
		events := waitFor(t, s, 6)
		i := slices.IndexFunc(events, func(e schema.Event) bool { return e.Raw == "forged" })
		if i < 0 || events[i].AgentID != s.AgentID || events[i].ReceivedAt.Year() == 2001 {
			t.Errorf("forged event stored as %+v", events)
		}
	})

	t.Run("killing the agent neither loses nor repeats events", func(t *testing.T) {
		agent.Kill()
		appendTo(t, logFile, line("Failed password for root from 198.51.100.4 port 1 ssh2")+"\n")
		agent = s.Agent(whole, logFile, zone)
		appendTo(t, logFile, line("Failed password for root from 198.51.100.4 port 2 ssh2")+"\n")
		waitFor(t, s, 8)
	})

	t.Run("the agent reports its state", func(t *testing.T) {
		db, err := postgres.OpenDB(s.PostgreSQL)
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		var host, version string
		var limit int64
		var seen, lastEvent time.Time
		row := db.QueryRowContext(t.Context(), `SELECT host_name, version, buffer_max_bytes, last_seen_at, last_event_at FROM agents WHERE agent_id = $1`, s.AgentID)
		if err := row.Scan(&host, &version, &limit, &seen, &lastEvent); err != nil {
			t.Fatal(err)
		}
		if host != "web01" || version == "" || limit != 500<<20 || time.Since(seen) > time.Minute || time.Since(lastEvent) > 5*time.Minute {
			t.Errorf("agent recorded as host %q, version %q, limit %d, seen %s, last event %s", host, version, limit, seen, lastEvent)
		}
	})

	t.Run("events arrive while PostgreSQL is down", func(t *testing.T) {
		if out, err := s.Compose("stop", "--timeout", "5", "postgres"); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		appendTo(t, logFile, line("Failed password for root from 198.51.100.4 port 3 ssh2")+"\n")
		waitFor(t, s, 9)
	})

	t.Run("both processes stop cleanly", func(t *testing.T) {
		if code := agent.Stop(t); code != 0 {
			t.Errorf("agent exit code = %d", code)
		}
		if code := server.Stop(t); code != 0 {
			t.Errorf("server exit code = %d", code)
		}
		if got := all(t, s); len(got) != 9 {
			t.Errorf("%d events at the end, want 9", len(got))
		}
	})
}

func all(t *testing.T, s *stack.Stack) []schema.Event {
	t.Helper()
	var events []schema.Event
	q := clickhouse.Query{From: time.Now().Add(-time.Hour), To: time.Now().Add(time.Hour), Limit: 1000}
	for {
		page, err := s.Events.Search(t.Context(), q)
		if err != nil {
			t.Fatal(err)
		}
		events = append(events, page.Events...)
		if page.Next == (clickhouse.Cursor{}) {
			return events
		}
		q.After = page.Next
	}
}

// waitFor waits until exactly n distinct events are stored.
func waitFor(t *testing.T, s *stack.Stack, n int) []schema.Event {
	t.Helper()
	var events []schema.Event
	testenv.Eventually(t, 20*time.Second, fmt.Sprintf("%d events are stored", n), func() bool {
		events = all(t, s)
		return len(events) >= n
	})
	if len(events) != n {
		t.Fatalf("%d events are stored, want %d", len(events), n)
	}
	return events
}

func appendTo(t *testing.T, path, s string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString(s); err != nil {
		t.Fatal(err)
	}
}

func identity(t *testing.T, stateDir string) *enroll.Identity {
	t.Helper()
	i, err := enroll.Load(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	return i
}

func load(t *testing.T, cert, key string) tls.Certificate {
	t.Helper()
	c, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func post(t *testing.T, s *stack.Stack, tlsConfig *tls.Config, body string) (int, error) {
	t.Helper()
	enc, err := zstd.NewWriter(nil)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, s.GatewayURL+"/v1/batches", bytes.NewReader(enc.EncodeAll([]byte(body), nil)))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Encoding", "zstd")
	c := &http.Client{Transport: &http.Transport{TLSClientConfig: tlsConfig}, Timeout: 10 * time.Second}
	resp, err := c.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode, nil
}
