package sender

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json/v2"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"time"

	"sentrix/internal/envelope"
)

// Sender talks to the gateway.
type Sender struct {
	url       string
	client    *http.Client
	log       *slog.Logger
	base, max time.Duration
}

// New returns a sender for the gateway at serverURL.
func New(serverURL string, tlsConfig *tls.Config, log *slog.Logger) *Sender {
	return &Sender{
		url: serverURL,
		client: &http.Client{
			Transport:     &http.Transport{TLSClientConfig: tlsConfig, ForceAttemptHTTP2: true, IdleConnTimeout: time.Minute},
			Timeout:       90 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		log:  log,
		base: time.Second,
		max:  time.Minute,
	}
}

// Send delivers a compressed batch. It returns nil once the gateway has confirmed
// that every event is durable, except for the returned ones, which it refused for
// good. Until then it blocks and retries.
func (s *Sender) Send(ctx context.Context, batch []byte) (refused []envelope.Envelope, err error) {
	for attempt := 0; ; attempt++ {
		status, err := s.post(ctx, "/v1/batches", "application/x-ndjson", "zstd", batch)
		wait := s.backoff(attempt)
		switch {
		case ctx.Err() != nil:
			return nil, ctx.Err()
		case err != nil:
			s.log.Warn("can't reach the gateway, will retry", "error", err, "wait", wait.String())
		case status == http.StatusOK:
			return nil, nil
		case status == http.StatusBadRequest || status == http.StatusRequestEntityTooLarge:
			return s.split(ctx, batch, status)
		case status == http.StatusUnauthorized || status == http.StatusForbidden:
			wait = s.max
			s.log.Error("the gateway refuses this agent's identity, no logs are being delivered", "status", status, "wait", wait.String())
		default:
			s.log.Warn("the gateway is overloaded, will retry", "status", status, "wait", wait.String())
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(wait):
		}
	}
}

// split halves a refused batch until the bad event is alone.
func (s *Sender) split(ctx context.Context, batch []byte, status int) (refused []envelope.Envelope, err error) {
	events, err := envelope.DecodeBatch(bytes.NewReader(batch))
	if err != nil {
		return nil, fmt.Errorf("read refused batch: %w", err)
	}
	if len(events) == 1 {
		s.log.Error("the gateway refuses an event, quarantining it",
			"event_id", events[0].EventID, "source_id", events[0].SourceID, "status", status)
		return events, nil
	}
	half := len(events) / 2
	for _, part := range [][]envelope.Envelope{events[:half], events[half:]} {
		body, err := envelope.EncodeBatch(part)
		if err != nil {
			return nil, err
		}
		bad, err := s.Send(ctx, body)
		if err != nil {
			return nil, err
		}
		refused = append(refused, bad...)
	}
	return refused, nil
}

// Heartbeat reports the agent's state once.
func (s *Sender) Heartbeat(ctx context.Context, h envelope.Heartbeat) error {
	body, err := json.Marshal(h)
	if err != nil {
		return err
	}
	status, err := s.post(ctx, "/v1/heartbeat", "application/json", "", body)
	if err == nil && status != http.StatusOK {
		err = fmt.Errorf("the gateway answered with status %d", status)
	}
	return err
}

func (s *Sender) post(ctx context.Context, path, contentType, encoding string, body []byte) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.url+path, bytes.NewReader(body))
	if err != nil {
		return 0, fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Content-Type", contentType)
	if encoding != "" {
		req.Header.Set("Content-Encoding", encoding)
	}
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
