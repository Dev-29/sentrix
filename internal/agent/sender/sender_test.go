package sender

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
	"time"

	"sentrix/internal/envelope"
)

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
	h.sender = New(srv.URL, nil, slog.New(slog.DiscardHandler))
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
	s := New("https://x", nil, slog.New(slog.DiscardHandler))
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
