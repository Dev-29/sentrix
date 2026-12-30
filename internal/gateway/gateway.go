package gateway

import (
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"net/http"
	"sync"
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
	maxPerAgent    = 4 // an agent sends one at a time, but an interrupted one can still be running
	slotPatience   = 5 * time.Second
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

// Agents keeps the state of each agent. Enrol returns one of the ErrToken errors
// of package postgres if the token isn't valid.
type Agents interface {
	RecordHeartbeat(ctx context.Context, agentID string, h envelope.Heartbeat) error
	Enrol(ctx context.Context, token, agentID string) error
	Revoked(ctx context.Context) (map[string]bool, error)
}

// Gateway handles all requests from agents.
type Gateway struct {
	pub        Publisher
	agents     Agents
	ca         *pki.CA
	log        *slog.Logger
	revoked    revocations
	slots      chan struct{}
	patience   time.Duration // how long a batch waits for a slot
	enrolments chan struct{}

	mu      sync.Mutex
	batches map[string]int // in progress, by agent
}

// New returns a gateway. Call LoadRevocations before running a server from it.
func New(pub Publisher, agents Agents, ca *pki.CA, log *slog.Logger) *Gateway {
	return &Gateway{
		pub: pub, agents: agents, ca: ca, log: log,
		slots: make(chan struct{}, maxInFlight), enrolments: make(chan struct{}, maxEnrolments), batches: map[string]int{}, patience: slotPatience,
	}
}

// IngestServer returns the server for enrolled agents. tlsConfig must require and
// verify client certificates.
func (g *Gateway) IngestServer(addr string, tlsConfig *tls.Config) *http.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/batches", g.identified(g.ingest))
	mux.HandleFunc("POST /v1/heartbeat", g.identified(g.heartbeat))
	mux.HandleFunc("POST /v1/renew", g.identified(g.renew))
	return g.server(addr, tlsConfig, mux)
}

func (g *Gateway) server(addr string, tlsConfig *tls.Config, handler http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		TLSConfig:         tlsConfig,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    16 << 10,
		ErrorLog:          slog.NewLogLogger(g.log.Handler(), slog.LevelWarn),
	}
}

// identified passes on the agent's identity. It comes from the verified
// certificate and nowhere else. The checks run for every request, because a
// connection can stay open after the certificate has expired or was revoked.
func (g *Gateway) identified(next func(w http.ResponseWriter, r *http.Request, agentID string)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
			g.reject(w, http.StatusUnauthorized, "identity", "a verified client certificate is required")
			return
		}
		cert := r.TLS.VerifiedChains[0][0]
		agentID, err := pki.AgentID(cert)
		if err != nil {
			g.reject(w, http.StatusUnauthorized, "identity", err.Error())
			return
		}
		if time.Now().After(cert.NotAfter) {
			w.Header().Set("Connection", "close")
			g.reject(w, http.StatusUnauthorized, "identity", "the certificate has expired")
			return
		}
		if g.refuseRevoked(w, agentID) {
			return
		}
		next(w, r, agentID)
	}
}

// refuseRevoked answers a revoked agent and closes its connection.
func (g *Gateway) refuseRevoked(w http.ResponseWriter, agentID string) bool {
	if !g.revoked.contains(agentID) {
		return false
	}
	g.log.Warn("revoked agent refused", "agent_id", agentID)
	w.Header().Set("Connection", "close")
	g.reject(w, http.StatusForbidden, "revoked", "this agent is revoked")
	return true
}

func (g *Gateway) heartbeat(w http.ResponseWriter, r *http.Request, agentID string) {
	h, err := envelope.DecodeHeartbeat(r.Body)
	if err != nil {
		g.log.Warn("heartbeat refused", "agent_id", agentID, "error", err)
		g.reject(w, http.StatusBadRequest, "malformed", err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), recordTimeout)
	defer cancel()
	if err := g.agents.RecordHeartbeat(ctx, agentID, h); err != nil {
		g.log.Error("can't record heartbeat", "agent_id", agentID, "error", err)
		g.reject(w, http.StatusServiceUnavailable, "database", "the heartbeat can't be stored right now")
		return
	}
	w.WriteHeader(http.StatusOK)
}

// begin reserves one of the batches that an agent may have in progress.
func (g *Gateway) begin(agentID string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.batches[agentID] >= maxPerAgent {
		return false
	}
	g.batches[agentID]++
	return true
}

func (g *Gateway) end(agentID string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.batches[agentID]--; g.batches[agentID] == 0 {
		delete(g.batches, agentID)
	}
}

// waitForSlot takes the next free slot. Agents get theirs in the order in which they
// came. One that is refused comes back much later, when others have the slots again.
func (g *Gateway) waitForSlot(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(ctx, g.patience)
	defer cancel()
	select {
	case g.slots <- struct{}{}:
		return true
	case <-ctx.Done():
		return false
	}
}

func (g *Gateway) ingest(w http.ResponseWriter, r *http.Request, agentID string) {
	if !g.begin(agentID) {
		g.log.Warn("batch refused, the agent has too many in progress", "agent_id", agentID)
		g.reject(w, http.StatusTooManyRequests, "agent_busy", "this agent has too many batches in progress")
		return
	}
	defer g.end(agentID)
	if !g.waitForSlot(r.Context()) {
		g.reject(w, http.StatusTooManyRequests, "busy", "too many batches in progress")
		return
	}
	defer func() { <-g.slots }()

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

	// The agent may have been revoked while it was still sending.
	if g.refuseRevoked(w, agentID) {
		return
	}
	now := time.Now().UTC()
	received := make([]envelope.Received, len(events))
	for i, e := range events {
		received[i] = envelope.Accept(agentID, now, e)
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

func (g *Gateway) reject(w http.ResponseWriter, status int, reason, message string) {
	rejectedTotal.WithLabelValues(reason).Inc()
	http.Error(w, message, status)
}
