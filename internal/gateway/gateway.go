package gateway

import (
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"

	"sentrix/internal/envelope"
	"sentrix/internal/pki"
)

const (
	// maxInFlight bounds memory: each request may hold 16 MB. It stays below
	// JetStream's limit of 50 open atomic batches per stream.
	maxInFlight    = 32
	publishTimeout = 15 * time.Second
	recordTimeout  = 5 * time.Second
)

var (
	eventsTotal = promauto.NewCounter(prometheus.CounterOpts{
		Name: "gateway_events_total",
		Help: "Events accepted from agents and stored in the queue.",
	})
	rejectedTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "gateway_rejected_total",
		Help: "Requests refused, by reason. The agent keeps the events of a refused batch.",
	}, []string{"reason"})
)

// Publisher stores events durably. It returns nil only when all of them are.
type Publisher interface {
	Publish(ctx context.Context, events []envelope.Received) error
}

// Heartbeats keeps the latest report of each agent.
type Heartbeats interface {
	RecordHeartbeat(ctx context.Context, agentID string, h envelope.Heartbeat) error
}

// NewServer returns the ingest server for addr. tlsConfig must require and
// verify client certificates.
func NewServer(addr string, tlsConfig *tls.Config, pub Publisher, beats Heartbeats, log *slog.Logger) *http.Server {
	g := &gateway{pub: pub, beats: beats, log: log, slots: make(chan struct{}, maxInFlight)}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/batches", g.identified(g.ingest))
	mux.HandleFunc("POST /v1/heartbeat", g.identified(g.heartbeat))
	return &http.Server{
		Addr:              addr,
		Handler:           mux,
		TLSConfig:         tlsConfig,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    16 << 10,
		ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelWarn),
	}
}

type gateway struct {
	pub   Publisher
	beats Heartbeats
	log   *slog.Logger
	slots chan struct{}
}

// identified passes on the agent's identity. It comes from the verified
// certificate and nowhere else.
func (g *gateway) identified(next func(w http.ResponseWriter, r *http.Request, agentID string)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
			g.reject(w, http.StatusUnauthorized, "identity", "a verified client certificate is required")
			return
		}
		agentID, err := pki.AgentID(r.TLS.VerifiedChains[0][0])
		if err != nil {
			g.reject(w, http.StatusUnauthorized, "identity", err.Error())
			return
		}
		next(w, r, agentID)
	}
}

func (g *gateway) heartbeat(w http.ResponseWriter, r *http.Request, agentID string) {
	h, err := envelope.DecodeHeartbeat(r.Body)
	if err != nil {
		g.log.Warn("heartbeat refused", "agent_id", agentID, "error", err)
		g.reject(w, http.StatusBadRequest, "malformed", err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), recordTimeout)
	defer cancel()
	if err := g.beats.RecordHeartbeat(ctx, agentID, h); err != nil {
		g.log.Error("can't record heartbeat", "agent_id", agentID, "error", err)
		g.reject(w, http.StatusServiceUnavailable, "database", "the heartbeat can't be stored right now")
		return
	}
	w.WriteHeader(http.StatusOK)
}

func (g *gateway) ingest(w http.ResponseWriter, r *http.Request, agentID string) {
	select {
	case g.slots <- struct{}{}:
		defer func() { <-g.slots }()
	default:
		g.reject(w, http.StatusTooManyRequests, "busy", "too many batches in progress")
		return
	}

	if r.Header.Get("Content-Encoding") != "zstd" {
		g.reject(w, http.StatusBadRequest, "malformed", "Content-Encoding must be zstd")
		return
	}
	events, err := envelope.DecodeBatch(http.MaxBytesReader(w, r.Body, envelope.MaxCompressed))
	var tooBig *http.MaxBytesError
	if errors.Is(err, envelope.ErrTooLarge) || errors.As(err, &tooBig) {
		g.log.Warn("batch refused", "agent_id", agentID, "error", err)
		g.reject(w, http.StatusRequestEntityTooLarge, "too_large", err.Error())
		return
	}
	if err != nil {
		g.log.Warn("batch refused", "agent_id", agentID, "error", err)
		g.reject(w, http.StatusBadRequest, "malformed", err.Error())
		return
	}

	now := time.Now().UTC()
	received := make([]envelope.Received, len(events))
	for i, e := range events {
		received[i] = envelope.Received{AgentID: agentID, ReceivedAt: now, Envelope: e}
	}
	ctx, cancel := context.WithTimeout(r.Context(), publishTimeout)
	defer cancel()
	if err := g.pub.Publish(ctx, received); err != nil {
		g.log.Error("can't queue batch, the agent will retry", "agent_id", agentID, "events", len(events), "error", err)
		g.reject(w, http.StatusServiceUnavailable, "queue", "events can't be stored right now")
		return
	}
	eventsTotal.Add(float64(len(events)))
	w.WriteHeader(http.StatusOK)
}

func (g *gateway) reject(w http.ResponseWriter, status int, reason, message string) {
	rejectedTotal.WithLabelValues(reason).Inc()
	http.Error(w, message, status)
}
