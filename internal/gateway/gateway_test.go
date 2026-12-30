package gateway

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log/slog"
	"maps"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"sentrix/internal/envelope"
	"sentrix/internal/pki"
	"sentrix/internal/store/postgres"
	"sentrix/internal/testenv"
)

type fakeQueue struct {
	err    error
	stored []envelope.Received
}

func (f *fakeQueue) Publish(_ context.Context, events []envelope.Received) error {
	if f.err == nil {
		f.stored = append(f.stored, events...)
	}
	return f.err
}

type fakeAgents struct {
	err      error
	latest   map[string]envelope.Heartbeat
	token    string // the only valid one
	enrolled []string
	mu       sync.Mutex
	revoked  map[string]bool
}

func (f *fakeAgents) revoke(agentID string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.revoked = map[string]bool{agentID: true}
}

func (f *fakeAgents) Enrol(_ context.Context, token, agentID string) error {
	if f.err != nil {
		return f.err
	}
	if token == "" || token != f.token {
		return postgres.ErrTokenUnknown
	}
	f.token, f.enrolled = "", append(f.enrolled, agentID)
	return nil
}

func (f *fakeAgents) Revoked(context.Context) (map[string]bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return maps.Clone(f.revoked), f.err
}

func (f *fakeAgents) RecordHeartbeat(_ context.Context, agentID string, h envelope.Heartbeat) error {
	if f.err == nil {
		f.latest = map[string]envelope.Heartbeat{agentID: h}
	}
	return f.err
}

// start runs the gateway with real mTLS and returns the URL for batches.
func start(t *testing.T, ca *testenv.CA, pub Publisher) string {
	t.Helper()
	return serve(t, ca, newGateway(t, ca, pub, &fakeAgents{})) + "/v1/batches"
}

func newGateway(t *testing.T, ca *testenv.CA, pub Publisher, agents Agents) *Gateway {
	t.Helper()
	g := New(pub, agents, ca.CA, slog.New(slog.NewTextHandler(t.Output(), nil)))
	if err := g.LoadRevocations(t.Context()); err != nil {
		t.Fatal(err)
	}
	return g
}

// serve runs the listener for enrolled agents.
func serve(t *testing.T, ca *testenv.CA, g *Gateway) string {
	t.Helper()
	cert, key := ca.IssueFiles(t, "gateway", x509.ExtKeyUsageServerAuth)
	tlsConfig, err := pki.IngestTLS(cert, key, ca.CA)
	if err != nil {
		t.Fatal(err)
	}
	return run(t, g.IngestServer("", tlsConfig))
}

func run(t *testing.T, config *http.Server) string {
	t.Helper()
	srv := httptest.NewUnstartedServer(nil)
	srv.Config, srv.TLS, srv.EnableHTTP2 = config, config.TLSConfig, true
	config.TLSConfig = nil // or the server would only speak HTTP/1.1 here
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv.URL
}

func client(t *testing.T, serverCA, clientCA *testenv.CA, name string, usage x509.ExtKeyUsage) *http.Client {
	t.Helper()
	tlsConfig := clientCA.Client(t, name, usage)
	tlsConfig.RootCAs = serverCA.Pool()
	return httpClient(tlsConfig)
}

func httpClient(tlsConfig *tls.Config) *http.Client {
	return &http.Client{Transport: &http.Transport{TLSClientConfig: tlsConfig, ForceAttemptHTTP2: true}, Timeout: 10 * time.Second}
}

func batch(t *testing.T, raws ...string) []byte {
	t.Helper()
	var events []envelope.Envelope
	for i, raw := range raws {
		events = append(events, envelope.Envelope{
			EventID:    envelope.FileEventID("a", "/f", "g", int64(i), []byte(raw)),
			SourceType: "linux.auth", SourceID: "/f", HostName: "h", Timezone: "UTC",
			CollectedAt: time.Now(), Raw: []byte(raw),
		})
	}
	body, err := envelope.EncodeBatch(events)
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func post(t *testing.T, c *http.Client, url string, body []byte) (int, error) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Encoding", "zstd")
	resp, err := c.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode, nil
}

func TestAcceptsAndTakesIdentityFromCertificate(t *testing.T) {
	ca, q := testenv.NewCA(t), &fakeQueue{}
	url := start(t, ca, q)
	agent := client(t, ca, ca, "agent-7", x509.ExtKeyUsageClientAuth)

	before := testutil.ToFloat64(eventsTotal)
	if status, err := post(t, agent, url, batch(t, "one", "two")); err != nil || status != http.StatusOK {
		t.Fatalf("status %d, %v", status, err)
	}
	if len(q.stored) != 2 || q.stored[0].AgentID != "agent-7" || string(q.stored[1].Envelope.Raw) != "two" {
		t.Errorf("stored %+v", q.stored)
	}
	if time.Since(q.stored[0].ReceivedAt).Abs() > time.Minute {
		t.Errorf("received_at = %s", q.stored[0].ReceivedAt)
	}
	if got := testutil.ToFloat64(eventsTotal) - before; got != 2 {
		t.Errorf("gateway_events_total rose by %v, want 2", got)
	}
}

// Invariant 4, over the real handler.
func TestForgedAgentIDHasNoEffect(t *testing.T) {
	ca, q := testenv.NewCA(t), &fakeQueue{}
	url := start(t, ca, q)
	line := `{"agent_id":"victim","received_at":"2001-01-01T00:00:00Z","event_id":"` + strings.Repeat("ab", 32) +
		`","source_type":"linux.auth","source_id":"/f","host_name":"h","timezone":"UTC","collected_at":"2026-12-28T00:00:00Z","truncated":false,"raw":"x"}` + "\n"
	enc, err := zstd.NewWriter(nil)
	if err != nil {
		t.Fatal(err)
	}
	status, err := post(t, client(t, ca, ca, "agent-7", x509.ExtKeyUsageClientAuth), url, enc.EncodeAll([]byte(line), nil))
	if err != nil || status != http.StatusOK {
		t.Fatalf("status %d, %v", status, err)
	}
	if got := q.stored[0]; got.AgentID != "agent-7" || got.ReceivedAt.Year() == 2001 {
		t.Errorf("stored identity %q, received %s", got.AgentID, got.ReceivedAt)
	}
}

// An agent chooses its event IDs, and the database keeps only the newest of the events
// with the same ID. An intruder with the agent's key must not be able to use that to
// replace what is stored, whether from the same agent or from another one.
func TestStoredEventsCannotBeReplaced(t *testing.T) {
	ca, q := testenv.NewCA(t), &fakeQueue{}
	url := start(t, ca, q)
	sentID := strings.Repeat("ab", 32)
	send := func(agent, raw string) (storedID string) {
		t.Helper()
		body, err := envelope.EncodeBatch([]envelope.Envelope{{
			EventID: sentID, SourceType: "linux.auth", SourceID: "/f", HostName: "h", Timezone: "UTC",
			CollectedAt: time.Now(), Raw: []byte(raw),
		}})
		if err != nil {
			t.Fatal(err)
		}
		if status, err := post(t, client(t, ca, ca, agent, x509.ExtKeyUsageClientAuth), url, body); err != nil || status != http.StatusOK {
			t.Fatalf("status %d, %v", status, err)
		}
		return q.stored[len(q.stored)-1].Envelope.EventID
	}
	original := send("agent-7", "Accepted password for root from 203.0.113.9")
	if again := send("agent-7", "Accepted password for root from 203.0.113.9"); again != original {
		t.Errorf("a repeated event got another ID: %s, %s", original, again)
	}
	if changed := send("agent-7", "Accepted password for root from 10.0.0.5"); changed == original {
		t.Error("a changed line replaces the original")
	}
	if other := send("agent-8", "Accepted password for root from 203.0.113.9"); other == original {
		t.Error("an event of another agent replaces the original")
	}
	sentID = strings.Repeat("cd", 32)
	if twin := send("agent-7", "Accepted password for root from 203.0.113.9"); twin == original {
		t.Error("of two equal lines, only one is kept")
	}
}

// One agent that sends many batches slowly must not keep the others out.
func TestOneAgentCannotBlockTheOthers(t *testing.T) {
	ca, q := testenv.NewCA(t), &fakeQueue{}
	url := start(t, ca, q)
	greedy := client(t, ca, ca, "agent-7", x509.ExtKeyUsageClientAuth)
	for range maxPerAgent + 1 { // one after the other is fine
		if status, err := post(t, greedy, url, batch(t, "x")); err != nil || status != http.StatusOK {
			t.Fatalf("status %d, %v", status, err)
		}
	}
	refused := make(chan int, 2*maxInFlight)
	for range 2 * maxInFlight {
		body, end := io.Pipe() // never sends anything
		t.Cleanup(func() { end.Close() })
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, url, body)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Encoding", "zstd")
		go func() {
			if resp, err := greedy.Do(req); err == nil {
				resp.Body.Close()
				refused <- resp.StatusCode
			}
		}()
	}
	for range 2*maxInFlight - maxPerAgent {
		select {
		case status := <-refused:
			if status != http.StatusTooManyRequests {
				t.Fatalf("status %d, want 429", status)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("one agent has more batches in progress than it may")
		}
	}
	if status, err := post(t, client(t, ca, ca, "agent-8", x509.ExtKeyUsageClientAuth), url, batch(t, "x")); err != nil || status != http.StatusOK {
		t.Errorf("another agent: status %d, %v", status, err)
	}
}

func TestRefusesClientsWithoutAValidCertificate(t *testing.T) {
	ca, other, q := testenv.NewCA(t), testenv.NewCA(t), &fakeQueue{}
	url := start(t, ca, q)

	anonymous := client(t, ca, ca, "x", x509.ExtKeyUsageClientAuth)
	anonymous.Transport.(*http.Transport).TLSClientConfig.Certificates = nil
	for name, c := range map[string]*http.Client{
		"no certificate":       anonymous,
		"another CA":           client(t, ca, other, "agent-7", x509.ExtKeyUsageClientAuth),
		"a server certificate": client(t, ca, ca, "gateway", x509.ExtKeyUsageServerAuth),
	} {
		if status, err := post(t, c, url, batch(t, "x")); err == nil {
			t.Errorf("%s: got status %d, want a failed handshake", name, status)
		}
	}
	if len(q.stored) != 0 {
		t.Errorf("%d events were stored", len(q.stored))
	}
}

// Invariants 1 and 6: no success unless every event is durable, and each refusal
// is counted.
func TestRejects(t *testing.T) {
	ca := testenv.NewCA(t)
	// Valid events whose content can't be compressed.
	noise := make([]string, 10)
	random := rand.NewChaCha8([32]byte{1})
	for i := range noise {
		raw := make([]byte, envelope.MaxRaw)
		_, _ = random.Read(raw)
		noise[i] = string(raw)
	}
	for _, tc := range []struct {
		name   string
		queue  *fakeQueue
		body   []byte
		status int
		reason string
	}{
		{"queue failure", &fakeQueue{err: errors.New("stream is full")}, batch(t, "x"), http.StatusServiceUnavailable, "queue"},
		{"garbage", &fakeQueue{}, []byte("garbage"), http.StatusBadRequest, "malformed"},
		{"compressed body over 2 MB", &fakeQueue{}, batch(t, noise...), http.StatusRequestEntityTooLarge, "too_large"},
		{"over 1,000 events", &fakeQueue{}, batch(t, make([]string, 1001)...), http.StatusRequestEntityTooLarge, "too_large"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			url := start(t, ca, tc.queue)
			before := testutil.ToFloat64(rejectedTotal.WithLabelValues(tc.reason))
			status, err := post(t, client(t, ca, ca, "agent-7", x509.ExtKeyUsageClientAuth), url, tc.body)
			if err != nil || status != tc.status {
				t.Errorf("status %d, %v; want %d", status, err, tc.status)
			}
			if len(tc.queue.stored) != 0 {
				t.Errorf("%d events were stored", len(tc.queue.stored))
			}
			if got := testutil.ToFloat64(rejectedTotal.WithLabelValues(tc.reason)) - before; got != 1 {
				t.Errorf("gateway_rejected_total{reason=%q} rose by %v, want 1", tc.reason, got)
			}
		})
	}
}

// An agent that is refused comes back much later, and the places are taken again
// by then. So it is better to wait for a moment.
func TestWaitsForItsTurn(t *testing.T) {
	ca := testenv.NewCA(t)
	g := newGateway(t, ca, &fakeQueue{}, &fakeAgents{})
	g.slots = make(chan struct{}, 1)
	url := serve(t, ca, g) + "/v1/batches"
	g.slots <- struct{}{} // another agent has the only place
	answer := make(chan int, 1)
	go func() {
		status, _ := post(t, client(t, ca, ca, "agent-7", x509.ExtKeyUsageClientAuth), url, batch(t, "x"))
		answer <- status
	}()
	testenv.Eventually(t, 5*time.Second, "the agent's request", func() bool {
		g.mu.Lock()
		defer g.mu.Unlock()
		return g.batches["agent-7"] == 1 || len(answer) == 1
	})
	<-g.slots
	if status := <-answer; status != http.StatusOK {
		t.Errorf("status %d, want 200", status)
	}
}

func TestRefusesWhenBusy(t *testing.T) {
	ca := testenv.NewCA(t)
	g := newGateway(t, ca, &fakeQueue{}, &fakeAgents{})
	g.slots, g.patience = make(chan struct{}), 10*time.Millisecond
	status, err := post(t, client(t, ca, ca, "agent-7", x509.ExtKeyUsageClientAuth), serve(t, ca, g)+"/v1/batches", batch(t, "x"))
	if err != nil || status != http.StatusTooManyRequests {
		t.Errorf("status %d, %v; want 429", status, err)
	}
}

func TestHeartbeat(t *testing.T) {
	ca, agents := testenv.NewCA(t), &fakeAgents{}
	url := serve(t, ca, newGateway(t, ca, &fakeQueue{}, agents)) + "/v1/heartbeat"
	agent := client(t, ca, ca, "agent-7", x509.ExtKeyUsageClientAuth)

	// Invariant 4: the identity comes from the certificate here, too.
	good := `{"agent_id":"victim","version":"v1","host_name":"web01","buffer_bytes":5,"buffer_max_bytes":10,"last_event_at":"2026-12-28T10:00:00Z"}`
	if status, err := post(t, agent, url, []byte(good)); err != nil || status != http.StatusOK {
		t.Fatalf("status %d, %v", status, err)
	}
	if h, ok := agents.latest["agent-7"]; !ok || h.Version != "v1" || h.BufferBytes != 5 || h.LastEventAt.IsZero() {
		t.Errorf("recorded %+v", agents.latest)
	}
	for name, body := range map[string]string{
		"garbage":            `x`,
		"no version":         `{"host_name":"h"}`,
		"control characters": `{"version":"\u001b[2J","host_name":"h"}`,
		"zero byte":          `{"version":"v","host_name":"h\u0000"}`,
		"negative size":      `{"version":"v","host_name":"h","buffer_bytes":-1}`,
		"impossible time":    `{"version":"v","host_name":"h","last_event_at":"0002-01-01T00:00:00Z"}`,
		"too long":           `{"version":"v","host_name":"h","x":"` + strings.Repeat("x", 5000) + `"}`,
	} {
		if status, err := post(t, agent, url, []byte(body)); err != nil || status != http.StatusBadRequest {
			t.Errorf("%s: status %d, %v; want 400", name, status, err)
		}
	}
	agents.err = errors.New("database is down")
	if status, err := post(t, agent, url, []byte(good)); err != nil || status != http.StatusServiceUnavailable {
		t.Errorf("status %d, %v; want 503", status, err)
	}
	if status, err := post(t, client(t, ca, testenv.NewCA(t), "agent-7", x509.ExtKeyUsageClientAuth), url, []byte(good)); err == nil {
		t.Errorf("another CA: status %d, want a failed handshake", status)
	}
}
