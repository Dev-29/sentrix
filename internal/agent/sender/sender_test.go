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
// accepted and what the sender quarantined.
type harness struct {
	sender                *Sender
	mu                    sync.Mutex
	accepted, quarantined []string
	requests              int
}

func newHarness(t *testing.T, status func(request int, raws []string) int) *harness {
	t.Helper()
	h := &harness{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		events, err := envelope.DecodeBatch(r.Body)
		if err != nil {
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
	}))
	t.Cleanup(srv.Close)
	h.sender = New(srv.URL, nil, func(e envelope.Envelope) error {
		h.quarantined = append(h.quarantined, string(e.Raw))
		return nil
	}, slog.New(slog.DiscardHandler))
	h.sender.base, h.sender.max = time.Millisecond, 5*time.Millisecond
	return h
}

func TestRetriesUntilTheGatewayAccepts(t *testing.T) {
	codes := []int{503, 429, 500, 401, 403, 302, 204, 200}
	h := newHarness(t, func(n int, _ []string) int { return codes[n-1] })
	if err := h.sender.Send(t.Context(), []envelope.Envelope{event("a"), event("b")}); err != nil {
		t.Fatal(err)
	}
	if h.requests != len(codes) || !slices.Equal(h.accepted, []string{"a", "b"}) || h.quarantined != nil {
		t.Errorf("%d requests, accepted %v, quarantined %v", h.requests, h.accepted, h.quarantined)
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
		if err := h.sender.Send(t.Context(), []envelope.Envelope{event("a"), event("b"), event("bad"), event("c"), event("d")}); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(h.accepted, []string{"a", "b", "c", "d"}) || !slices.Equal(h.quarantined, []string{"bad"}) {
			t.Errorf("status %d: accepted %v, quarantined %v", code, h.accepted, h.quarantined)
		}
	}
}

func TestSendStopsWithItsContext(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	h := newHarness(t, func(int, []string) int { cancel(); return http.StatusServiceUnavailable })
	h.sender.base, h.sender.max = time.Hour, time.Hour
	if err := h.sender.Send(ctx, []envelope.Envelope{event("a")}); err == nil {
		t.Error("Send reported success for an event that was never accepted")
	}
}

func TestBackoffIsBounded(t *testing.T) {
	s := New("https://x", nil, nil, slog.New(slog.DiscardHandler))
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
