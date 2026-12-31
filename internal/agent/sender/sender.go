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
	"sync/atomic"
	"time"

	"sentrix/internal/envelope"
	"sentrix/internal/locate"
)

// Sender talks to the gateway.
type Sender struct {
	url       string
	dialer    *locate.Dialer
	client    atomic.Pointer[http.Client]
	log       *slog.Logger
	base, max time.Duration
	silence   time.Duration // after which a connection has to show that it still works
}

// New returns a sender for the gateway at serverURL, or wherever dialer finds it.
func New(serverURL string, tlsConfig *tls.Config, dialer *locate.Dialer, log *slog.Logger) *Sender {
	s := &Sender{url: serverURL, dialer: dialer, log: log, base: time.Second, max: time.Minute, silence: 15 * time.Second}
	s.SetTLS(tlsConfig)
	return s
}

// SetTLS makes all further requests use a new connection with tlsConfig. Requests
// that are running finish on the old one.
func (s *Sender) SetTLS(tlsConfig *tls.Config) {
	tlsConfig = tlsConfig.Clone()
	if tlsConfig != nil {
		tlsConfig.NextProtos = []string{"h2", "http/1.1"} // http.Transport adds it only if it connects itself
	}
	old := s.client.Swap(&http.Client{
		Transport: &http.Transport{
			DialTLSContext: s.dialer.DialTLS(tlsConfig), ForceAttemptHTTP2: true, IdleConnTimeout: time.Minute,
			// If one of the two has moved to another network, nobody closes the connection.
			HTTP2: &http.HTTP2Config{SendPingTimeout: s.silence, PingTimeout: s.silence},
		},
		Timeout:       90 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	})
	if old != nil {
		old.CloseIdleConnections()
	}
}

// Send delivers a compressed batch. It returns nil once the gateway has confirmed
// that every event is durable, except for the returned ones, which it refused for
// good. Until then it blocks and retries.
func (s *Sender) Send(ctx context.Context, batch []byte) (refused []envelope.Envelope, err error) {
	for attempt := 0; ; attempt++ {
		status, _, err := s.post(ctx, "/v1/batches", "application/x-ndjson", "zstd", batch)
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
	status, _, err := s.post(ctx, "/v1/heartbeat", "application/json", "", body)
	if err == nil && status != http.StatusOK {
		err = fmt.Errorf("the gateway answered with status %d", status)
	}
	return err
}

// Renew asks for a new certificate for the identity in use.
func (s *Sender) Renew(ctx context.Context, request envelope.CertificateRequest) (certificate string, err error) {
	body, err := json.Marshal(request)
	if err != nil {
		return "", err
	}
	status, answer, err := s.post(ctx, "/v1/renew", "application/json", "", body)
	if err != nil {
		return "", err
	}
	if status != http.StatusOK {
		return "", fmt.Errorf("the gateway answered with status %d", status)
	}
	var response envelope.CertificateResponse
	if err := json.Unmarshal(answer, &response); err != nil {
		return "", fmt.Errorf("read the gateway's answer: %w", err)
	}
	return response.Certificate, nil
}

func (s *Sender) post(ctx context.Context, path, contentType, encoding string, body []byte) (status int, answer []byte, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.url+path, bytes.NewReader(body))
	if err != nil {
		return 0, nil, fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Content-Type", contentType)
	if encoding != "" {
		req.Header.Set("Content-Encoding", encoding)
	}
	resp, err := s.client.Load().Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close() //nolint:errcheck // read-only
	// The status alone decides, so a broken body only matters to Renew, which
	// can't parse it then.
	answer, _ = io.ReadAll(io.LimitReader(resp.Body, envelope.MaxEnrolment))
	return resp.StatusCode, answer, nil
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
