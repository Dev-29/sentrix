package syslog

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"golang.org/x/sync/errgroup"

	"sentrix/internal/config"
	"sentrix/internal/envelope"
	"sentrix/internal/processor/parsers"
)

// AgentID stands in for the ID of an agent in events that came by syslog. Real
// agents have a UUID.
const AgentID = "syslog"

// flushTimeout is how long events in memory may take to get into the queue after
// the server has been told to stop.
const flushTimeout = 10 * time.Second

var (
	eventsTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "syslog_events_total",
		Help: "Events received by syslog and stored in the queue.",
	}, []string{"transport"})
	droppedTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "syslog_dropped_total",
		Help: "Events received by syslog and lost, by reason. The kernel tells about its drops with the next datagram.",
	}, []string{"reason"})
	truncatedTotal = promauto.NewCounter(prometheus.CounterOpts{
		Name: "syslog_truncated_total",
		Help: "Events received by syslog of which a part is missing: they were too long or the connection broke.",
	})
	refusedTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "syslog_connections_refused_total",
		Help: "Syslog connections closed by the server, by reason.",
	}, []string{"reason"})
	bufferBytes = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "syslog_buffer_bytes",
		Help: "Size of the events in memory that aren't in the queue yet. At 32 MB, UDP drops and TCP waits.",
	}, []string{"transport"})
	publishFailures = promauto.NewCounter(prometheus.CounterOpts{
		Name: "syslog_publish_failures_total",
		Help: "Batches that the queue didn't accept. They are sent again.",
	})
)

// Reasons for drops and refusals. They are set to 0 at the start, so that a query
// can tell none from unknown.
const (
	bufferFull    = "buffer_full"
	inKernel      = "kernel"
	unknownSender = "unknown_sender"
	atShutdown    = "shutdown"
	tooMany       = "too_many"
	badHandshake  = "handshake"
	badFraming    = "framing"
)

// source is what the configuration says about a network.
type source struct {
	network                    netip.Prefix
	sourceType, timezone, host string
}

// Server receives syslog.
type Server struct {
	sources []source // the smallest network first
	log     *slog.Logger
	warned  quiet

	udp     *net.UDPConn // nil if it is off
	udpPipe *pipe
	streams []*stream
	conns   conns

	flushTimeout, handshakeTimeout time.Duration
}

// Listen checks the configuration and opens the ports.
func Listen(ctx context.Context, cfg config.Syslog, publish Publish, log *slog.Logger) (*Server, error) {
	s := &Server{
		log: log, warned: quiet{next: map[string]time.Time{}}, conns: conns{open: map[net.Conn]netip.Addr{}},
		flushTimeout: flushTimeout, handshakeTimeout: handshakeTimeout,
	}
	for _, c := range cfg.Sources {
		p, err := c.Prefix()
		if err != nil {
			return nil, err
		}
		if !parsers.Known(c.SourceType) {
			return nil, fmt.Errorf("syslog source %s: there is no parser for source_type %q", c.Network, c.SourceType)
		}
		s.sources = append(s.sources, source{p, c.SourceType, c.Timezone, c.HostName})
	}
	slices.SortStableFunc(s.sources, func(a, b source) int { return cmp.Compare(b.network.Bits(), a.network.Bits()) })

	if err := s.open(ctx, cfg, publish); err != nil {
		s.close()
		return nil, err
	}
	for _, reason := range []string{bufferFull, inKernel, unknownSender, atShutdown} {
		droppedTotal.WithLabelValues(reason)
	}
	for _, reason := range []string{unknownSender, tooMany, badHandshake, badFraming} {
		refusedTotal.WithLabelValues(reason)
	}
	return s, nil
}

func (s *Server) open(ctx context.Context, cfg config.Syslog, publish Publish) error {
	if cfg.UDPAddr != "" {
		addr, err := net.ResolveUDPAddr("udp", cfg.UDPAddr)
		if err != nil {
			return fmt.Errorf("syslog over UDP: %w", err)
		}
		if s.udp, err = net.ListenUDP("udp", addr); err != nil {
			return fmt.Errorf("syslog over UDP: %w", err)
		}
		s.udpPipe = newPipe("udp", pipeBytes, publish, s.log)
		s.prepareUDP()
	}
	listen := func(name, addr string, tlsConfig *tls.Config) error {
		l, err := (&net.ListenConfig{}).Listen(ctx, "tcp", addr)
		if err != nil {
			return fmt.Errorf("syslog over %s: %w", strings.ToUpper(name), err)
		}
		s.streams = append(s.streams, &stream{listener: l, tls: tlsConfig, pipe: newPipe(name, pipeBytes, publish, s.log)})
		return nil
	}
	if cfg.TCPAddr != "" {
		if err := listen("tcp", cfg.TCPAddr, nil); err != nil {
			return err
		}
	}
	if cfg.TLSAddr != "" && cfg.CertFile != "" {
		cert, err := tls.LoadX509KeyPair(cfg.CertFile, cfg.KeyFile)
		if err != nil {
			return fmt.Errorf("read the certificate for syslog: %w", err)
		}
		// Many devices can't do TLS 1.3 yet.
		if err := listen("tls", cfg.TLSAddr, &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}); err != nil {
			return err
		}
	}
	return nil
}

// Addrs returns the open ports by transport.
func (s *Server) Addrs() map[string]string {
	addrs := map[string]string{}
	if s.udp != nil {
		addrs["udp"] = s.udp.LocalAddr().String()
	}
	for _, st := range s.streams {
		addrs[st.pipe.name] = st.listener.Addr().String()
	}
	return addrs
}

// Run receives events until ctx is done. Then it closes the ports and puts what it
// already has into the queue.
func (s *Server) Run(ctx context.Context) error {
	flush, giveUp := context.WithCancel(context.WithoutCancel(ctx))
	defer giveUp()

	var publishers sync.WaitGroup
	for _, p := range s.pipes() {
		publishers.Go(func() {
			if lost := p.run(flush); lost > 0 {
				droppedTotal.WithLabelValues(atShutdown).Add(float64(lost))
				s.log.Error("syslog events are lost, the queue didn't take them before the server stopped", "transport", p.name, "events", lost)
			}
		})
	}

	readers, ctx := errgroup.WithContext(ctx)
	defer context.AfterFunc(ctx, func() {
		s.close()
		time.AfterFunc(s.flushTimeout, giveUp)
	})()
	if s.udp != nil {
		readers.Go(s.readUDP)
	}
	for _, st := range s.streams {
		readers.Go(func() error { return s.accept(ctx, flush, st) })
	}
	err := readers.Wait()

	for _, p := range s.pipes() {
		p.close()
	}
	publishers.Wait()
	return err
}

func (s *Server) pipes() (all []*pipe) {
	if s.udp != nil {
		all = append(all, s.udpPipe)
	}
	for _, st := range s.streams {
		all = append(all, st.pipe)
	}
	return all
}

// close closes all ports and connections.
func (s *Server) close() {
	if s.udp != nil {
		_ = s.udp.Close()
	}
	for _, st := range s.streams {
		_ = st.listener.Close()
	}
	s.conns.closeAll()
}

// source finds out who sent something. It returns false if the configuration
// doesn't name the sender.
func (s *Server) source(from netip.Addr) (netip.Addr, source, bool) {
	from = from.Unmap().WithZone("")
	for _, src := range s.sources {
		if src.network.Contains(from) {
			return from, src, true
		}
	}
	return from, source{}, false
}

// warn logs that something from a sender wasn't accepted. The sender decides how
// often that happens, so it logs each reason once a minute. The metrics count all.
func (s *Server) warn(reason, transport string, from netip.Addr, err error) {
	if !s.warned.allows(reason, time.Now()) {
		return
	}
	args := []any{"reason", reason, "transport", transport, "address", from.String()}
	if err != nil {
		args = append(args, "error", err)
	}
	s.log.Warn("syslog not accepted", args...)
}

// event wraps a message. Syslog has no position that stays the same if a message is
// sent again, so its ID is random. The ID is made once, before the first attempt to
// queue the event.
func (src *source) event(from netip.Addr, transport string, message []byte, truncated bool) envelope.Received {
	var id [32]byte
	_, _ = rand.Read(id[:]) // never fails
	if truncated {
		truncatedTotal.Inc()
	}
	now := time.Now().UTC()
	return envelope.Received{
		AgentID: AgentID, ReceivedAt: now, Sender: from,
		Envelope: envelope.Envelope{
			EventID: hex.EncodeToString(id[:]), SourceType: src.sourceType, SourceID: transport,
			HostName: cmp.Or(src.host, from.String()), Timezone: src.timezone, CollectedAt: now,
			Truncated: truncated, Raw: message,
		},
	}
}

// quiet lets one message a minute through for each reason.
type quiet struct {
	mu   sync.Mutex
	next map[string]time.Time
}

func (q *quiet) allows(reason string, now time.Time) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	if now.Before(q.next[reason]) {
		return false
	}
	q.next[reason] = now.Add(time.Minute)
	return true
}

func closed(err error) bool { return errors.Is(err, net.ErrClosed) }
