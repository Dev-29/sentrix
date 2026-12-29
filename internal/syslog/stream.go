package syslog

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"
)

const (
	maxConns          = 1000
	maxConnsPerSender = 100 // one device can't use up all of them
	handshakeTimeout  = 10 * time.Second
	acceptRetry       = time.Second
)

// stream is a listener for connections.
type stream struct {
	listener net.Listener
	tls      *tls.Config // nil for plain TCP
	pipe     *pipe
}

// accept serves connections until the listener is closed, and waits for them to end.
// Events can still be queued until flush ends.
func (s *Server) accept(ctx, flush context.Context, st *stream) error {
	var serving sync.WaitGroup
	defer serving.Wait()
	for {
		conn, err := st.listener.Accept()
		if closed(err) {
			return nil
		}
		if err != nil { // such as too many open files, which passes
			s.log.Error("can't accept a syslog connection", "transport", st.pipe.name, "error", err)
			select {
			case <-ctx.Done():
			case <-time.After(acceptRetry):
			}
			continue
		}
		from, src, ok := s.source(remote(conn))
		if !ok {
			s.refuse(unknownSender, st, from, nil)
			_ = conn.Close()
			continue
		}
		if st.tls != nil {
			conn = tls.Server(conn, st.tls) // closing it tells the sender so
		}
		if !s.conns.add(conn, from) {
			s.refuse(tooMany, st, from, nil)
			_ = conn.Close()
			continue
		}
		serving.Go(func() {
			defer s.conns.remove(conn)
			s.receive(flush, st, conn, from, src)
		})
	}
}

func (s *Server) refuse(reason string, st *stream, from netip.Addr, err error) {
	refusedTotal.WithLabelValues(reason).Inc()
	s.warn(reason, st.pipe.name, from, err)
}

func remote(conn net.Conn) netip.Addr {
	if a, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
		return a.AddrPort().Addr()
	}
	return netip.Addr{}
}

// receive reads messages until the connection ends. While the pipe is full it reads
// nothing, so TCP makes the sender wait.
func (s *Server) receive(flush context.Context, st *stream, conn net.Conn, from netip.Addr, src source) {
	if secure, ok := conn.(*tls.Conn); ok {
		ctx, cancel := context.WithTimeout(flush, s.handshakeTimeout)
		err := secure.HandshakeContext(ctx)
		cancel()
		if err != nil {
			s.refuse(badHandshake, st, from, err)
			return
		}
	}
	messages := newFrames(conn)
	for {
		message, cut, err := messages.next()
		if len(message) > 0 && !st.pipe.add(flush, src.event(from, st.pipe.name, message, cut)) {
			droppedTotal.WithLabelValues(atShutdown).Inc()
			return
		}
		if errors.Is(err, errFraming) {
			s.refuse(badFraming, st, from, err)
		}
		if err != nil {
			return
		}
	}
}

// conns keeps track of the open connections.
type conns struct {
	mu     sync.Mutex
	open   map[net.Conn]netip.Addr
	closed bool
}

// add returns false if there are too many connections already.
func (c *conns) add(conn net.Conn, from netip.Addr) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	same := 0
	for _, a := range c.open {
		if a == from {
			same++
		}
	}
	if c.closed || len(c.open) >= maxConns || same >= maxConnsPerSender {
		return false
	}
	c.open[conn] = from
	return true
}

func (c *conns) remove(conn net.Conn) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.open, conn)
	_ = conn.Close()
}

func (c *conns) closeAll() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	for conn := range c.open {
		_ = conn.Close()
	}
}
