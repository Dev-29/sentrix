package sender

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"sentrix/internal/envelope"
	"sentrix/internal/locate"
	"sentrix/internal/testenv"
)

func newSender(url string, config *tls.Config) *Sender {
	log := slog.New(slog.DiscardHandler)
	return New(url, config, locate.NewDialer("sha256:00", log), log)
}

func event(raw string) envelope.Envelope {
	return envelope.Envelope{
		EventID: envelope.FileEventID("a", "/f", "g", 0, []byte(raw)), SourceType: "linux.auth", SourceID: "/f",
		HostName: "h", Timezone: "UTC", CollectedAt: time.Now(), Raw: []byte(raw),
	}
}

// harness runs a gateway whose answer is chosen by status, and records what it
// accepted.
type harness struct {
	t        *testing.T
	sender   *Sender
	mu       sync.Mutex
	accepted []string
	requests int
}

func newHarness(t *testing.T, status func(request int, raws []string) int) *harness {
	t.Helper()
	h := &harness{t: t}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/batches", func(w http.ResponseWriter, r *http.Request) {
		events, err := envelope.DecodeBatch(r.Body)
		if err != nil || r.Header.Get("Content-Encoding") != "zstd" {
			t.Errorf("sender sent a bad batch: %v", err)
		}
		_, _ = io.Copy(io.Discard, r.Body)
		var raws []string
		for _, e := range events {
			raws = append(raws, string(e.Raw))
		}
		h.mu.Lock()
		defer h.mu.Unlock()
		h.requests++
		code := status(h.requests, raws)
		if code == http.StatusOK {
			h.accepted = append(h.accepted, raws...)
		}
		w.WriteHeader(code)
	})
	mux.HandleFunc("POST /v1/heartbeat", func(w http.ResponseWriter, r *http.Request) {
		beat, err := envelope.DecodeHeartbeat(r.Body)
		if err != nil {
			t.Errorf("sender sent a bad heartbeat: %v", err)
		}
		h.accepted = append(h.accepted, beat.Version)
		w.WriteHeader(status(1, nil))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	h.sender = newSender(srv.URL, nil)
	h.sender.base, h.sender.max = time.Millisecond, 5*time.Millisecond
	return h
}

// send sends lines as one batch and returns the refused ones.
func (h *harness) send(ctx context.Context, raws ...string) ([]string, error) {
	h.t.Helper()
	var events []envelope.Envelope
	for _, raw := range raws {
		events = append(events, event(raw))
	}
	body, err := envelope.EncodeBatch(events)
	if err != nil {
		h.t.Fatal(err)
	}
	bad, err := h.sender.Send(ctx, body)
	var refused []string
	for _, e := range bad {
		refused = append(refused, string(e.Raw))
	}
	return refused, err
}

func TestRetriesUntilTheGatewayAccepts(t *testing.T) {
	codes := []int{503, 429, 500, 401, 403, 302, 204, 200}
	h := newHarness(t, func(n int, _ []string) int { return codes[n-1] })
	refused, err := h.send(t.Context(), "a", "b")
	if err != nil {
		t.Fatal(err)
	}
	if h.requests != len(codes) || !slices.Equal(h.accepted, []string{"a", "b"}) || refused != nil {
		t.Errorf("%d requests, accepted %v, refused %v", h.requests, h.accepted, refused)
	}
}

func TestSplitsAwayTheBadEvent(t *testing.T) {
	for _, code := range []int{http.StatusBadRequest, http.StatusRequestEntityTooLarge} {
		h := newHarness(t, func(_ int, raws []string) int {
			if slices.Contains(raws, "bad") {
				return code
			}
			return http.StatusOK
		})
		refused, err := h.send(t.Context(), "a", "b", "bad", "c", "d")
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(h.accepted, []string{"a", "b", "c", "d"}) || !slices.Equal(refused, []string{"bad"}) {
			t.Errorf("status %d: accepted %v, refused %v", code, h.accepted, refused)
		}
	}
}

func TestSendStopsWithItsContext(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	h := newHarness(t, func(int, []string) int { cancel(); return http.StatusServiceUnavailable })
	h.sender.base, h.sender.max = time.Hour, time.Hour
	if _, err := h.send(ctx, "a"); err == nil {
		t.Error("Send reported success for an event that was never accepted")
	}
}

func TestHeartbeat(t *testing.T) {
	code := http.StatusOK
	h := newHarness(t, func(int, []string) int { return code })
	beat := envelope.Heartbeat{Version: "v1", HostName: "h"}
	if err := h.sender.Heartbeat(t.Context(), beat); err != nil || !slices.Equal(h.accepted, []string{"v1"}) {
		t.Errorf("%v, accepted %v", err, h.accepted)
	}
	code = http.StatusServiceUnavailable
	if err := h.sender.Heartbeat(t.Context(), beat); err == nil {
		t.Error("a refused heartbeat was reported as delivered")
	}
}

func TestBackoffIsBounded(t *testing.T) {
	s := newSender("https://x", nil)
	for attempt := range 100 {
		limit := time.Minute
		if attempt < 6 {
			limit = time.Second << attempt
		}
		for range 50 {
			if got := s.backoff(attempt); got < 0 || got >= limit {
				t.Fatalf("backoff(%d) = %s, want below %s", attempt, got, limit)
			}
		}
	}
}

// After a renewal the old certificate must not stay in use on an open connection.
func TestSetTLSTakesEffectAtOnce(t *testing.T) {
	ca := testenv.NewCA(t)
	var seen []string
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.TLS.PeerCertificates[0].Subject.CommonName)
	}))
	cert, err := tls.LoadX509KeyPair(ca.IssueFiles(t, "gateway", x509.ExtKeyUsageServerAuth))
	if err != nil {
		t.Fatal(err)
	}
	srv.EnableHTTP2 = true
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: ca.Pool()}
	srv.StartTLS()
	defer srv.Close()
	s := newSender(srv.URL, ca.Client(t, "old", x509.ExtKeyUsageClientAuth))
	for i := range 4 {
		if i == 2 {
			s.SetTLS(ca.Client(t, "new", x509.ExtKeyUsageClientAuth))
		}
		if err := s.Heartbeat(t.Context(), envelope.Heartbeat{Version: "v", HostName: "h"}); err != nil {
			t.Fatal(err)
		}
	}
	if want := []string{"old", "old", "new", "new"}; !slices.Equal(seen, want) {
		t.Errorf("certificates used: %v, want %v", seen, want)
	}
}

// After one of the two has moved to another network, nothing arrives on the open
// connection any more, and nobody closes it.
func TestLeavesADeadConnection(t *testing.T) {
	ca := testenv.NewCA(t)
	var protocol atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { protocol.Store(int32(r.ProtoMajor)) }))
	cert, err := tls.LoadX509KeyPair(ca.IssueFiles(t, "gateway", x509.ExtKeyUsageServerAuth))
	if err != nil {
		t.Fatal(err)
	}
	srv.EnableHTTP2 = true
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	defer srv.Close()

	// The way to the gateway: connections from before the move lead nowhere.
	way, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer way.Close()
	var place, connections atomic.Int32
	go func() {
		for {
			agent, err := way.Accept()
			if err != nil {
				return
			}
			gateway, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", srv.Listener.Addr().String())
			if err != nil {
				return
			}
			connections.Add(1)
			from := place.Load()
			forward := func(to, source net.Conn) {
				data := make([]byte, 32<<10)
				for {
					n, err := source.Read(data)
					if err != nil {
						_ = to.Close()
						return
					}
					if place.Load() == from {
						_, _ = to.Write(data[:n])
					}
				}
			}
			go forward(agent, gateway)
			go forward(gateway, agent)
		}
	}()

	s := newSender("https://"+way.Addr().String(), nil)
	s.silence = 100 * time.Millisecond
	s.SetTLS(ca.Client(t, "agent-7", x509.ExtKeyUsageClientAuth))
	beat := func(ctx context.Context) error {
		return s.Heartbeat(ctx, envelope.Heartbeat{Version: "v", HostName: "h"})
	}
	for range 2 {
		if err := beat(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if protocol.Load() != 2 || connections.Load() != 1 {
		t.Errorf("HTTP/%d over %d connections, want HTTP/2 over 1", protocol.Load(), connections.Load())
	}
	place.Add(1)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	if err := beat(ctx); err == nil {
		t.Error("the dead connection works, so this proves nothing")
	}
	if err := beat(ctx); err != nil {
		t.Errorf("after the move: %v", err)
	}
}
