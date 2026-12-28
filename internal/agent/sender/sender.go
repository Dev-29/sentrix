package sender

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"

	"sentrix/internal/envelope"
)

var quarantined = promauto.NewCounter(prometheus.CounterOpts{
	Name: "agent_events_quarantined_total",
	Help: "Events the gateway refused for good. They are kept in the agent's state file.",
})

// Sender delivers batches to the gateway.
type Sender struct {
	url        string
	client     *http.Client
	quarantine func(envelope.Envelope) error
	log        *slog.Logger
	base, max  time.Duration
}

// New returns a sender. It hands events the gateway refuses for good to
// quarantine.
func New(serverURL string, tlsConfig *tls.Config, quarantine func(envelope.Envelope) error, log *slog.Logger) *Sender {
	return &Sender{
		url: serverURL + "/v1/batches",
		client: &http.Client{
			Transport:     &http.Transport{TLSClientConfig: tlsConfig, ForceAttemptHTTP2: true, IdleConnTimeout: time.Minute},
			Timeout:       90 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		quarantine: quarantine,
		log:        log,
		base:       time.Second,
		max:        time.Minute,
	}
}

// Send returns nil once the gateway has confirmed that every event is durable,
// or refused it for good and it is quarantined. Until then it blocks and
// retries, which is what stops the agent from reading more.
func (s *Sender) Send(ctx context.Context, events []envelope.Envelope) error {
	body, err := envelope.EncodeBatch(events)
	if err != nil {
		return err
	}
	for attempt := 0; ; attempt++ {
		status, err := s.post(ctx, body)
		wait := s.backoff(attempt)
		switch {
		case ctx.Err() != nil:
			return ctx.Err()
		case err != nil:
			s.log.Warn("can't reach the gateway, will retry", "error", err, "wait", wait.String())
		case status == http.StatusOK:
			return nil
		case status == http.StatusBadRequest || status == http.StatusRequestEntityTooLarge:
			return s.split(ctx, events, status)
		case status == http.StatusUnauthorized || status == http.StatusForbidden:
			wait = s.max
			s.log.Error("the gateway refuses this agent's identity, no logs are being delivered", "status", status, "wait", wait.String())
		default:
			s.log.Warn("the gateway is overloaded, will retry", "status", status, "wait", wait.String())
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait):
		}
	}
}

// split halves a refused batch until the bad event is alone.
func (s *Sender) split(ctx context.Context, events []envelope.Envelope, status int) error {
	if len(events) == 1 {
		e := events[0]
		s.log.Error("the gateway refuses an event, quarantining it", "event_id", e.EventID, "source_id", e.SourceID, "status", status)
		if err := s.quarantine(e); err != nil {
			return err
		}
		quarantined.Inc()
		return nil
	}
	half := len(events) / 2
	if err := s.Send(ctx, events[:half]); err != nil {
		return err
	}
	return s.Send(ctx, events[half:])
}

func (s *Sender) post(ctx context.Context, body []byte) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.url, bytes.NewReader(body))
	if err != nil {
		return 0, fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-ndjson")
	req.Header.Set("Content-Encoding", "zstd")
	resp, err := s.client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close() //nolint:errcheck // the status is all that matters
	_, _ = io.CopyN(io.Discard, resp.Body, 4096)
	return resp.StatusCode, nil
}

// backoff grows exponentially with full jitter, so that many agents don't
// return at the same moment after an outage.
func (s *Sender) backoff(attempt int) time.Duration {
	limit := s.max
	if attempt < 16 {
		limit = min(s.max, s.base<<attempt)
	}
	return rand.N(limit) //nolint:gosec // jitter needs no secure randomness
}
