// Package locate lets an agent find its server again after the server's address has
// changed, for example because both have moved to another Wi-Fi.
//
// The agent asks all computers in its local networks over UDP, on the port that it
// can't reach over TCP. Its server answers, and the answer's sender is where to try
// next. Neither message says who the agent or the server is, and an answer proves
// nothing: the agent connects as always, over TLS, and only the server has the
// certificate that it accepts there.
package locate

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

// A question is a nonce with its code, and the answer is another code for the same
// nonce. The answer is the shorter one, so nobody can use a server to flood others.
const (
	nonceSize    = 16
	questionSize = nonceSize + sha256.Size
	answerSize   = sha256.Size
)

const (
	question = "where is the server"
	answer   = "here is the server"
)

var answered = promauto.NewCounter(prometheus.CounterOpts{
	Name: "gateway_searches_answered_total",
	Help: "Questions of agents that couldn't reach this server at the address they know.",
})

// code shows that a message is about the server whose CA has this fingerprint, without
// naming it to those who don't know the fingerprint. It isn't a secret.
func code(fingerprint, kind string, nonce []byte) []byte {
	mac := hmac.New(sha256.New, []byte(fingerprint))
	mac.Write([]byte(kind))
	mac.Write(nonce)
	return mac.Sum(nil)
}

// ErrOneAddress means that a server listens on a certain address only. It would have to
// be configured anew to be reached at another one.
var ErrOneAddress = errors.New("it doesn't listen on all addresses")

// Server answers the agents that search for it.
type Server struct {
	conn        *net.UDPConn
	fingerprint string
	log         *slog.Logger
}

// Listen returns a server for the agents that connect to addr over TCP and trust the CA
// with this fingerprint.
func Listen(ctx context.Context, addr, fingerprint string, log *slog.Logger) (*Server, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	if ip, err := netip.ParseAddr(host); host != "" && (err != nil || !ip.IsUnspecified()) {
		return nil, ErrOneAddress
	}
	// IPv6 has no broadcasts.
	conn, err := (&net.ListenConfig{}).ListenPacket(ctx, "udp4", net.JoinHostPort("", port))
	if err != nil {
		return nil, err
	}
	return &Server{conn: conn.(*net.UDPConn), fingerprint: fingerprint, log: log}, nil
}

// Run answers until ctx is done. It says nothing to a message that isn't a question for
// this server.
func (s *Server) Run(ctx context.Context) {
	defer context.AfterFunc(ctx, func() { _ = s.conn.Close() })()
	message := make([]byte, questionSize+1) // so that a longer one doesn't look right
	for {
		n, from, err := s.conn.ReadFromUDPAddrPort(message)
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			s.log.Warn("can't read the questions of agents that search for this server, will retry", "error", err)
			select {
			case <-ctx.Done():
			case <-time.After(time.Second):
			}
			continue
		}
		nonce := message[:nonceSize]
		if n != questionSize || !bytes.Equal(message[nonceSize:n], code(s.fingerprint, question, nonce)) {
			continue
		}
		if _, err := s.conn.WriteToUDPAddrPort(code(s.fingerprint, answer, nonce), from); err == nil {
			answered.Inc()
		}
	}
}
