//go:build e2e

package e2e

import (
	"bytes"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptrace"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"crypto/x509"

	"github.com/klauspost/compress/zstd"

	"sentrix/internal/config"
	"sentrix/internal/pki"
	"sentrix/internal/testenv"
	"sentrix/test/stack"
)

func TestAgentIdentity(t *testing.T) {
	t.Parallel()
	whole := t
	s := stack.Start(t)
	server := s.Serve(t)
	states := 0
	newState := func() string {
		states++
		return filepath.Join(s.Dir, fmt.Sprintf("state-%d", states))
	}

	t.Run("a token works once", func(t *testing.T) {
		token, fingerprint := s.Token(t, time.Minute)
		out, err := s.Enroll(t, newState(), token, fingerprint)
		t.Logf("first use: %v\n%s", err, out)
		if err != nil {
			t.Error("the first use was refused")
		}
		out, err = s.Enroll(t, newState(), token, fingerprint)
		t.Logf("second use: %v\n%s", err, out)
		if err == nil || !strings.Contains(out, "status 403") {
			t.Error("the second use wasn't refused")
		}
	})

	t.Run("an expired token is refused", func(t *testing.T) {
		token, fingerprint := s.Token(t, time.Second)
		time.Sleep(1100 * time.Millisecond) // the lifetime itself is under test
		out, err := s.Enroll(t, newState(), token, fingerprint)
		t.Logf("%v\n%s", err, out)
		if err == nil || !strings.Contains(out, "status 403") {
			t.Error("it wasn't refused")
		}
	})

	t.Run("two simultaneous uses enrol one agent", func(t *testing.T) {
		for range 5 {
			token, fingerprint := s.Token(t, time.Minute)
			results := make(chan error, 2)
			for range 2 {
				state := newState()
				go func() {
					out, err := s.Enroll(t, state, token, fingerprint)
					if err != nil && !strings.Contains(out, "status 403") {
						t.Errorf("failed for another reason: %s", out)
					}
					results <- err
				}()
			}
			if first, second := <-results, <-results; (first == nil) == (second == nil) {
				t.Errorf("results: %v and %v, want one success", first, second)
			}
		}
	})

	t.Run("a wrong CA fingerprint stops enrolment before the token is sent", func(t *testing.T) {
		token, fingerprint := s.Token(t, time.Minute)
		state, before := newState(), len(server.Output())
		out, err := s.Enroll(t, state, token, "sha256:"+strings.Repeat("0", 64))
		t.Logf("%v\n%s", err, out)
		if err == nil || !strings.Contains(out, "the token was not sent") {
			t.Error("it wasn't stopped")
		}
		if log := server.Output()[before:]; strings.Contains(log, "enrol") {
			t.Errorf("the server received a request:\n%s", log)
		}
		if out, err := s.Enroll(t, state, token, fingerprint); err != nil {
			t.Errorf("the token doesn't work any more: %s", out)
		}
	})

	t.Run("the server chooses the agent ID", func(t *testing.T) {
		if s.AgentID == "" || strings.Contains(s.AgentID, "web01") || identity(t, s.StateDir).AgentID != s.AgentID {
			t.Errorf("agent ID %q", s.AgentID)
		}
	})

	line := func(user string) string {
		return time.Now().UTC().Format("Jan _2 15:04:05") + " web01 sshd[811]: Failed password for " + user + " from 203.0.113.9 port 1 ssh2\n"
	}
	stored := func(user string) func() bool {
		return func() bool {
			for _, e := range all(t, s) {
				if e.UserName == user {
					return true
				}
			}
			return false
		}
	}

	t.Run("a certificate is renewed after 60 days, over mTLS", func(t *testing.T) {
		log, state := filepath.Join(s.Dir, "renew.log"), newState()
		id := s.Enrol(t, state)
		old := age(t, s, state, 61*24*time.Hour)
		appendTo(t, log, line("before"))
		agent := s.Agent(whole, log, "UTC", func(c *config.Agent) { c.StateDir = state })
		testenv.Eventually(t, 20*time.Second, "the certificate is renewed", func() bool {
			return identity(t, state).Expires().After(old)
		})
		renewed := identity(t, state)
		t.Logf("expired %s, now %s", old.UTC().Format(time.DateOnly), renewed.Expires().UTC().Format(time.DateOnly))
		if left := time.Until(renewed.Expires()); renewed.AgentID != id || left < 89*24*time.Hour || left > 90*24*time.Hour {
			t.Errorf("agent %s has %s left, want agent %s with 90 days", renewed.AgentID, left, id)
		}
		appendTo(t, log, line("after"))
		testenv.Eventually(t, 20*time.Second, "both lines are stored", func() bool { return stored("before")() && stored("after")() })
		if code := agent.Stop(t); code != 0 {
			t.Errorf("exit code %d", code)
		}
	})

	t.Run("an agent with an expired certificate says so", func(t *testing.T) {
		state := newState()
		s.Enrol(t, state)
		expires := age(t, s, state, pki.Lifetime-time.Second)
		testenv.Eventually(t, 5*time.Second, "the certificate has expired", func() bool { return time.Now().After(expires) })
		agent := s.Agent(whole, filepath.Join(s.Dir, "expired.log"), "UTC", func(c *config.Agent) { c.StateDir = state })
		testenv.Eventually(t, 10*time.Second, "the agent reports it", func() bool {
			return strings.Contains(agent.Output(), "certificate has expired, no logs are being delivered: enrol this host again")
		})
		if code := agent.Stop(t); code != 0 { // until then it keeps running and buffers
			t.Errorf("exit code %d", code)
		}
	})

	t.Run("state files are private", func(t *testing.T) {
		files, err := filepath.Glob(filepath.Join(s.Dir, "state-*", "*"))
		if err != nil || len(files) < 5 {
			t.Fatalf("found %v, %v", files, err)
		}
		for _, f := range files {
			if info, err := os.Stat(f); err != nil || info.Mode() != 0o600 {
				t.Errorf("%s: mode %s, %v", f, info.Mode(), err)
			}
		}
	})

	t.Run("a revoked agent is blocked within 30 seconds, also on an open connection", func(t *testing.T) {
		log := filepath.Join(s.Dir, "auth.log")
		appendTo(t, log, line("allowed"))
		agent := s.Agent(whole, log, "UTC")
		testenv.Eventually(t, 20*time.Second, "the agent delivers", stored("allowed"))

		c := &http.Client{Transport: &http.Transport{TLSClientConfig: identity(t, s.StateDir).TLS(), ForceAttemptHTTP2: true}, Timeout: 10 * time.Second}
		if status, _ := sendEvent(t, s, c); status != http.StatusOK {
			t.Fatalf("status %d before the agent is revoked", status)
		}
		out, err := s.Siem("admin", "agent", "revoke", s.AgentID)
		revoked := time.Now()
		t.Logf("siem admin agent revoke %s\n%s", s.AgentID, out)
		if err != nil {
			t.Fatal(err)
		}
		var reused bool
		testenv.Eventually(t, 30*time.Second, "the open connection is refused", func() bool {
			var status int
			status, reused = sendEvent(t, s, c)
			return status == http.StatusForbidden
		})
		t.Logf("refused after %s", time.Since(revoked).Round(100*time.Millisecond))
		if !reused {
			t.Error("the refusal came on a new connection, so this proves nothing about open ones")
		}
		if status, _ := sendEvent(t, s, c); status != http.StatusForbidden {
			t.Errorf("a new connection got status %d", status)
		}

		// The agent itself stops sending, keeps the events and says why.
		appendTo(t, log, line("blocked"))
		testenv.Eventually(t, 20*time.Second, "the agent buffers", func() bool {
			n, ok := agent.Metric(t.Context(), "agent_buffer_bytes")
			return ok && n > 0 && strings.Contains(agent.Output(), "the gateway refuses this agent's identity")
		})
		if stored("blocked")() {
			t.Error("an event of the revoked agent was stored")
		}
		if out, err := s.Siem("admin", "agent", "revoke", "nobody"); err == nil || !strings.Contains(out, "no agent has this ID") {
			t.Errorf("revoking an unknown agent: %v, %s", err, out)
		}
	})
}

// age replaces an agent's certificate with one that was issued some time ago and
// returns when that one ends.
func age(t *testing.T, s *stack.Stack, stateDir string, by time.Duration) time.Time {
	t.Helper()
	ca, err := pki.LoadCA(s.Cert("ca.pem"), s.Cert("ca.key"))
	if err != nil {
		t.Fatal(err)
	}
	key, csr, err := pki.NewRequest()
	if err != nil {
		t.Fatal(err)
	}
	cert, err := ca.Issue(identity(t, stateDir).AgentID, csr, time.Now().Add(-by))
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	data := append(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), append(cert, pki.EncodeCertificate(ca.Certificate)...)...)
	if err := os.WriteFile(filepath.Join(stateDir, "identity.pem"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	return identity(t, stateDir).Expires()
}

// sendEvent posts one event and reports whether the connection was open before.
func sendEvent(t *testing.T, s *stack.Stack, c *http.Client) (status int, reused bool) {
	t.Helper()
	enc, err := zstd.NewWriter(nil)
	if err != nil {
		t.Fatal(err)
	}
	body := fmt.Sprintf(`{"event_id":%q,"source_type":"linux.auth","source_id":"/direct","host_name":"h","timezone":"UTC","collected_at":%q,"truncated":false,"raw":"direct"}`+"\n",
		strings.Repeat("cd", 32), time.Now().UTC().Format(time.RFC3339))
	ctx := httptrace.WithClientTrace(t.Context(), &httptrace.ClientTrace{GotConn: func(i httptrace.GotConnInfo) { reused = i.Reused }})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.GatewayURL+"/v1/batches", bytes.NewReader(enc.EncodeAll([]byte(body), nil)))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Encoding", "zstd")
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode, reused
}
