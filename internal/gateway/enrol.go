package gateway

import (
	"context"
	"crypto/tls"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/http"
	"sync/atomic"
	"time"
	"uuid"

	"sentrix/internal/envelope"
	"sentrix/internal/pki"
	"sentrix/internal/store/postgres"
)

const (
	// maxEnrolments bounds what clients without an identity can keep busy.
	maxEnrolments = 8
	// revocationInterval keeps well below the 30 seconds within which a revoked
	// agent must be blocked.
	revocationInterval = 10 * time.Second
)

// EnrolmentServer returns the server that new agents get their certificate from.
// Its clients have no certificate, so it offers nothing else.
func (g *Gateway) EnrolmentServer(addr string, tlsConfig *tls.Config) *http.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/enrol", g.enrol)
	srv := g.server(addr, tlsConfig, mux)
	srv.ReadTimeout, srv.WriteTimeout, srv.IdleTimeout = 10*time.Second, 20*time.Second, 10*time.Second
	return srv
}

// enrol trades a token for a certificate with a new agent ID.
func (g *Gateway) enrol(w http.ResponseWriter, r *http.Request) {
	select {
	case g.enrolments <- struct{}{}:
		defer func() { <-g.enrolments }()
	default:
		g.reject(w, http.StatusTooManyRequests, "busy", "too many enrolments in progress")
		return
	}
	// Sign first: a request that can't be signed must not use up the token. The
	// certificate leaves this function only if the token is valid.
	agentID := uuid.NewV4().String()
	request, certificate, ok := g.sign(w, r, agentID)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), recordTimeout)
	defer cancel()
	switch err := g.agents.Enrol(ctx, request.Token, agentID); {
	case errors.Is(err, postgres.ErrTokenUnknown), errors.Is(err, postgres.ErrTokenUsed), errors.Is(err, postgres.ErrTokenExpired):
		// The log says which one it is, the client isn't told.
		g.log.Warn("enrolment refused", "remote_addr", r.RemoteAddr, "reason", err)
		g.reject(w, http.StatusForbidden, "token", "the token is unknown, expired or already used")
		return
	case err != nil:
		g.log.Error("can't enrol an agent", "remote_addr", r.RemoteAddr, "error", err)
		g.reject(w, http.StatusServiceUnavailable, "database", "agents can't enrol right now")
		return
	}
	g.log.Info("agent enrolled", "agent_id", agentID, "remote_addr", r.RemoteAddr)
	g.answer(w, certificate)
}

// renew gives an agent a new certificate for the ID in its current one.
func (g *Gateway) renew(w http.ResponseWriter, r *http.Request, agentID string) {
	_, certificate, ok := g.sign(w, r, agentID)
	if !ok {
		return
	}
	g.log.Info("agent certificate renewed", "agent_id", agentID)
	g.answer(w, certificate)
}

// sign reads a certificate request and signs it. If that fails, it answers the
// client itself and returns false.
func (g *Gateway) sign(w http.ResponseWriter, r *http.Request, agentID string) (request envelope.CertificateRequest, certificate []byte, ok bool) {
	request, err := envelope.DecodeCertificateRequest(r.Body)
	if err == nil {
		certificate, err = g.ca.Issue(agentID, []byte(request.CSR), time.Now())
	}
	switch {
	case errors.Is(err, envelope.ErrMalformed), errors.Is(err, pki.ErrBadRequest):
		g.log.Warn("certificate request refused", "remote_addr", r.RemoteAddr, "error", err)
		g.reject(w, http.StatusBadRequest, "malformed", err.Error())
	case err != nil:
		g.log.Error("can't issue a certificate", "error", err)
		g.reject(w, http.StatusInternalServerError, "ca", "the certificate can't be issued")
	}
	return request, certificate, err == nil
}

func (g *Gateway) answer(w http.ResponseWriter, certificate []byte) {
	w.Header().Set("Content-Type", "application/json")
	if err := json.MarshalWrite(w, envelope.CertificateResponse{Certificate: string(certificate)}); err != nil {
		g.log.Warn("can't send a certificate", "error", err)
	}
}

// revocations is a copy of the list in the database. Every request is checked
// against it, so that events don't depend on the database.
type revocations struct {
	ids atomic.Pointer[map[string]bool]
}

func (r *revocations) contains(agentID string) bool { return (*r.ids.Load())[agentID] }

// LoadRevocations reads the list of revoked agents. It must succeed once before
// a server from this gateway runs.
func (g *Gateway) LoadRevocations(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, recordTimeout)
	defer cancel()
	ids, err := g.agents.Revoked(ctx)
	if err != nil {
		return fmt.Errorf("load revoked agents: %w", err)
	}
	g.revoked.ids.Store(&ids)
	return nil
}

// WatchRevocations reloads the list until ctx is done. While that fails, the last
// one stays in use: agents can't be revoked then either.
func (g *Gateway) WatchRevocations(ctx context.Context) {
	tick := time.NewTicker(revocationInterval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		if err := g.LoadRevocations(ctx); err != nil && ctx.Err() == nil {
			g.log.Error("still using the previous list of revoked agents", "error", err)
		}
	}
}
