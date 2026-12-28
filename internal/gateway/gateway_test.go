package gateway

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"sentrix/internal/envelope"
	"sentrix/internal/pki"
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

// start runs the gateway with real mTLS and returns its URL.
func start(t *testing.T, ca *testenv.CA, pub Publisher) string {
	t.Helper()
	cert, key := ca.Issue(t, "gateway", x509.ExtKeyUsageServerAuth)
	tlsConfig, err := pki.ServerTLS(cert, key, ca.File)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(nil)
	srv.Config = NewServer("", tlsConfig, pub, slog.New(slog.DiscardHandler))
	srv.TLS = tlsConfig
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv.URL + "/v1/batches"
}

func client(t *testing.T, serverCA, clientCA *testenv.CA, name string, usage x509.ExtKeyUsage) *http.Client {
	t.Helper()
	cert, key := clientCA.Issue(t, name, usage)
	tlsConfig, _, err := pki.ClientTLS(cert, key, serverCA.File)
	if err != nil {
		t.Fatal(err)
	}
	return &http.Client{Transport: &http.Transport{TLSClientConfig: tlsConfig}, Timeout: 10 * time.Second}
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

func TestRefusesWhenBusy(t *testing.T) {
	g := &gateway{pub: &fakeQueue{}, log: slog.New(slog.DiscardHandler), slots: make(chan struct{})}
	ca := testenv.NewCA(t)
	cert, key := ca.Issue(t, "gateway", x509.ExtKeyUsageServerAuth)
	tlsConfig, err := pki.ServerTLS(cert, key, ca.File)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(g.ingest))
	srv.TLS = tlsConfig
	srv.StartTLS()
	defer srv.Close()
	status, err := post(t, client(t, ca, ca, "agent-7", x509.ExtKeyUsageClientAuth), srv.URL, batch(t, "x"))
	if err != nil || status != http.StatusTooManyRequests {
		t.Errorf("status %d, %v; want 429", status, err)
	}
}
