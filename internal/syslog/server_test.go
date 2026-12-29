package syslog

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"sentrix/internal/config"
	"sentrix/internal/envelope"
	"sentrix/internal/testenv"
)

// fakeQueue takes events in place of the queue. The integration tests use the real one.
type fakeQueue struct {
	mu       sync.Mutex
	events   []envelope.Received
	attempts int
	refuse   func(attempt int) error // may also wait
}

func (s *fakeQueue) publish(_ context.Context, events []envelope.Received) error {
	s.mu.Lock()
	s.attempts++
	attempt, refuse := s.attempts, s.refuse
	s.mu.Unlock()
	if refuse != nil {
		if err := refuse(attempt); err != nil {
			return err
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.events = append(s.events, events...)
	return nil
}

func (s *fakeQueue) all() []envelope.Received {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]envelope.Received(nil), s.events...)
}

func (s *fakeQueue) wait(t *testing.T, n int) []envelope.Received {
	t.Helper()
	testenv.Eventually(t, 20*time.Second, fmt.Sprintf("%d events are stored", n), func() bool { return len(s.all()) >= n })
	if got := s.all(); len(got) != n {
		t.Fatalf("%d events are stored, want %d", len(got), n)
	}
	return s.all()
}

type output struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (o *output) Write(p []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.b.Write(p)
}

func (o *output) String() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.b.String()
}

// open starts a server on free ports. Only 127.0.0.1, which is fw01, and
// 127.0.1.0/24 may send.
func open(t *testing.T, publish Publish, change func(*config.Syslog)) (*Server, *output) {
	t.Helper()
	log := &output{}
	cfg := config.Syslog{
		UDPAddr: "127.0.0.1:0", TCPAddr: "127.0.0.1:0", TLSAddr: "127.0.0.1:0",
		Sources: []config.SyslogSource{
			{Network: "127.0.1.0/24", SourceType: "syslog", Timezone: "UTC"},
			{Network: "127.0.0.1", SourceType: "linux.auth", Timezone: "Asia/Dubai", HostName: "fw01"},
		},
	}
	if change != nil {
		change(&cfg)
	}
	s, err := Listen(t.Context(), cfg, publish, slog.New(slog.NewTextHandler(log, nil)))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range s.pipes() {
		p.retry = 10 * time.Millisecond
	}
	t.Cleanup(s.close)
	return s, log
}

// run runs the server until stop is called or the test ends.
func run(t *testing.T, s *Server) (stop func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	stop = sync.OnceFunc(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("Run: %v", err)
			}
			for _, p := range s.pipes() {
				if !p.room.TryAcquire(pipeBytes) {
					t.Errorf("the pipe for %s is empty, but has no room for %d bytes", p.name, pipeBytes)
				}
			}
		case <-time.After(20 * time.Second):
			t.Error("the server didn't stop")
		}
	})
	t.Cleanup(stop)
	return stop
}

func dial(t *testing.T, s *Server, transport, from string) net.Conn {
	t.Helper()
	conn, err := dialer(from, transport).DialContext(t.Context(), transport, s.Addrs()[transport])
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

func dialer(from, transport string) *net.Dialer {
	ip := net.ParseIP(from)
	if transport == "udp" {
		return &net.Dialer{LocalAddr: &net.UDPAddr{IP: ip}}
	}
	return &net.Dialer{LocalAddr: &net.TCPAddr{IP: ip}}
}

func send(t *testing.T, conn io.Writer, text string) {
	t.Helper()
	if _, err := io.WriteString(conn, text); err != nil {
		t.Fatal(err)
	}
}

// counted returns how much a counter has grown since the call.
func counted(read func() float64) func() int {
	before := read()
	return func() int { return int(read() - before) }
}

func droppedFor(reason string) func() int {
	return counted(func() float64 { return testutil.ToFloat64(droppedTotal.WithLabelValues(reason)) })
}

func refusedFor(reason string) func() int {
	return counted(func() float64 { return testutil.ToFloat64(refusedTotal.WithLabelValues(reason)) })
}

func storedBy(transport string) func() int {
	return counted(func() float64 { return testutil.ToFloat64(eventsTotal.WithLabelValues(transport)) })
}

func held(transport string) int {
	return int(testutil.ToFloat64(bufferBytes.WithLabelValues(transport)))
}

// secured returns the settings for a certificate, and what a client needs to trust it.
func secured(t *testing.T) (change func(*config.Syslog), client *tls.Config) {
	t.Helper()
	ca := testenv.NewCA(t)
	cert, key := ca.IssueFiles(t, "siem", x509.ExtKeyUsageServerAuth)
	return func(c *config.Syslog) { c.CertFile, c.KeyFile = cert, key }, &tls.Config{RootCAs: ca.Pool(), ServerName: "localhost"}
}

func TestReceivesOverEachTransport(t *testing.T) {
	var st fakeQueue
	change, client := secured(t)
	s, _ := open(t, st.publish, change)
	run(t, s)
	udp, tcp, overTLS := storedBy("udp"), storedBy("tcp"), storedBy("tls")

	send(t, dial(t, s, "udp", "127.0.0.1"), "<38>by udp\n")
	st.wait(t, 1)
	send(t, dial(t, s, "tcp", "127.0.1.7"), "<38>by tcp\n<38>again\n")
	st.wait(t, 3)
	conn, err := (&tls.Dialer{NetDialer: dialer("127.0.0.1", "tcp"), Config: client}).DialContext(t.Context(), "tcp", s.Addrs()["tls"])
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	send(t, conn, "10 <38>by tls")
	got := st.wait(t, 4)

	ids := map[string]bool{}
	for i, want := range []struct{ raw, transport, sender, host, sourceType, timezone string }{
		{"<38>by udp\n", "udp", "127.0.0.1", "fw01", "linux.auth", "Asia/Dubai"},
		{"<38>by tcp", "tcp", "127.0.1.7", "127.0.1.7", "syslog", "UTC"},
		{"<38>again", "tcp", "127.0.1.7", "127.0.1.7", "syslog", "UTC"},
		{"<38>by tls", "tls", "127.0.0.1", "fw01", "linux.auth", "Asia/Dubai"},
	} {
		g, e := got[i], got[i].Envelope
		if string(e.Raw) != want.raw || e.SourceID != want.transport || g.Sender.String() != want.sender || e.HostName != want.host ||
			e.SourceType != want.sourceType || e.Timezone != want.timezone || g.AgentID != AgentID || e.Truncated {
			t.Errorf("event %d is %+v, want %+v", i, g, want)
		}
		if err := e.Validate(); err != nil {
			t.Errorf("event %d: %v", i, err)
		}
		if g.ReceivedAt.IsZero() || !g.ReceivedAt.Equal(e.CollectedAt) || time.Since(g.ReceivedAt) > time.Minute {
			t.Errorf("event %d was received at %s and collected at %s", i, g.ReceivedAt, e.CollectedAt)
		}
		ids[e.EventID] = true
	}
	if len(ids) != 4 {
		t.Errorf("%d different event IDs, want 4", len(ids))
	}
	if udp() != 1 || tcp() != 2 || overTLS() != 1 {
		t.Errorf("counted %d over UDP, %d over TCP and %d over TLS", udp(), tcp(), overTLS())
	}
}

func TestSmallestNetworkWins(t *testing.T) {
	s, _ := open(t, nil, func(c *config.Syslog) {
		c.Sources = []config.SyslogSource{
			{Network: "0.0.0.0/0", SourceType: "syslog", Timezone: "UTC", HostName: ""},
			{Network: "192.0.2.7", SourceType: "json", Timezone: "UTC", HostName: "one"},
			{Network: "192.0.2.0/24", SourceType: "linux.auth", Timezone: "UTC"},
			{Network: "2001:db8::/32", SourceType: "nginx.access", Timezone: "UTC"},
			{Network: "fe80::/10", SourceType: "json", Timezone: "UTC"},
		}
	})
	for from, want := range map[string]string{
		"192.0.2.7": "json", "::ffff:192.0.2.7": "json", "192.0.2.8": "linux.auth", "198.51.100.1": "syslog",
		"2001:db8::1": "nginx.access", "2001:db9::1": "", "fe80::1%eth0": "json",
	} {
		addr, src, ok := s.source(netip.MustParseAddr(from))
		if src.sourceType != want || ok != (want != "") || strings.ContainsAny(addr.String(), "%") || addr.Is4In6() {
			t.Errorf("%s is %s with type %q, want %q", from, addr, src.sourceType, want)
		}
	}
}

func TestRefusesUnknownSenders(t *testing.T) {
	var st fakeQueue
	change, client := secured(t)
	s, log := open(t, st.publish, change)
	run(t, s)
	dropped, refused := droppedFor(unknownSender), refusedFor(unknownSender)

	stranger := dial(t, s, "udp", "127.0.0.2")
	for range 20 {
		send(t, stranger, "<38>secret-of-a-stranger")
	}
	testenv.Eventually(t, 10*time.Second, "the datagrams are counted", func() bool { return dropped() == 20 })
	for range 3 {
		conn := dial(t, s, "tcp", "127.0.0.2")
		_, _ = io.WriteString(conn, "<38>secret-of-a-stranger\n") // the server may be faster
		if err := ended(conn); err != nil {
			t.Error(err)
		}
	}
	if _, err := (&tls.Dialer{NetDialer: dialer("127.0.0.2", "tcp"), Config: client}).DialContext(t.Context(), "tcp", s.Addrs()["tls"]); err == nil {
		t.Error("a stranger got as far as a TLS connection")
	}
	testenv.Eventually(t, 10*time.Second, "the connections are counted", func() bool { return refused() == 4 })

	send(t, dial(t, s, "udp", "127.0.0.1"), "<38>known")
	if got := st.wait(t, 1); string(got[0].Envelope.Raw) != "<38>known" {
		t.Errorf("stored %q", got[0].Envelope.Raw)
	}
	if n := strings.Count(log.String(), "127.0.0.2"); n != 1 || strings.Contains(log.String(), "secret") {
		t.Errorf("the log has %d lines about the stranger, want 1 without the message:\n%s", n, log.String())
	}
}

// ended waits until the other side has closed the connection.
func ended(conn net.Conn) error {
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	_, err := conn.Read(make([]byte, 1))
	if err == nil || timedOut(err) {
		return errors.New("the connection is still open")
	}
	return nil
}

func timedOut(err error) bool {
	var e net.Error
	return errors.As(err, &e) && e.Timeout()
}

func TestLimitsConnections(t *testing.T) {
	var st fakeQueue
	s, _ := open(t, st.publish, nil)
	run(t, s)
	refused := refusedFor(tooMany)
	first := dial(t, s, "tcp", "127.0.0.1")
	send(t, first, "<38>x\n")
	for range maxConnsPerSender - 1 {
		send(t, dial(t, s, "tcp", "127.0.0.1"), "<38>x\n")
	}
	st.wait(t, maxConnsPerSender) // so the server has all connections
	if err := ended(dial(t, s, "tcp", "127.0.0.1")); err != nil || refused() != 1 {
		t.Errorf("one connection too many: %v, %d refused", err, refused())
	}
	send(t, dial(t, s, "tcp", "127.0.1.1"), "<38>others can still connect\n")
	st.wait(t, maxConnsPerSender+1)

	first.Close()
	testenv.Eventually(t, 10*time.Second, "there is room again", func() bool {
		conn := dial(t, s, "tcp", "127.0.0.1")
		_, _ = io.WriteString(conn, "<38>y\n")
		_ = conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		_, err := conn.Read(make([]byte, 1))
		return timedOut(err)
	})

	c := conns{open: map[net.Conn]netip.Addr{}}
	for i := range maxConns {
		if !c.add(&net.TCPConn{}, netip.AddrFrom4([4]byte{10, 0, byte(i >> 8), byte(i)})) {
			t.Fatalf("connection %d was refused", i+1)
		}
	}
	if c.add(&net.TCPConn{}, netip.MustParseAddr("192.0.2.1")) {
		t.Errorf("connection %d was accepted", maxConns+1)
	}
}

func TestClosesBrokenConnections(t *testing.T) {
	var st fakeQueue
	change, client := secured(t)
	s, log := open(t, st.publish, change)
	s.handshakeTimeout = 200 * time.Millisecond
	run(t, s)
	framing, handshake := refusedFor(badFraming), refusedFor(badHandshake)

	conn := dial(t, s, "tcp", "127.0.0.1")
	send(t, conn, "9 <38>first<38>the length is missing")
	if err := ended(conn); err != nil || framing() != 1 {
		t.Errorf("without a length: %v, %d refused", err, framing())
	}
	st.wait(t, 1)

	for name, talk := range map[string]func(net.Conn){
		"plain text": func(c net.Conn) { _, _ = io.WriteString(c, "<38>not encrypted\n") },
		"silence":    func(net.Conn) {},
		"TLS 1.1": func(c net.Conn) {
			old := client.Clone()
			old.MinVersion, old.MaxVersion = tls.VersionTLS10, tls.VersionTLS11
			if err := tls.Client(c, old).HandshakeContext(t.Context()); err == nil {
				t.Error("the server accepted TLS 1.1")
			}
		},
	} {
		before := handshake()
		conn, err := dialer("127.0.0.1", "tcp").DialContext(t.Context(), "tcp", s.Addrs()["tls"])
		if err != nil {
			t.Fatal(err)
		}
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		talk(conn)
		if _, err := io.Copy(io.Discard, conn); timedOut(err) { // an alert may come first
			t.Errorf("%s: the server keeps the connection open", name)
		}
		conn.Close()
		testenv.Eventually(t, 10*time.Second, name+" is counted", func() bool { return handshake() == before+1 })
	}
	if got := st.all(); len(got) != 1 || strings.Contains(log.String(), "not encrypted") {
		t.Errorf("stored %d events; log:\n%s", len(got), log.String())
	}
}

func TestMarksTruncatedMessages(t *testing.T) {
	var st fakeQueue
	s, _ := open(t, st.publish, nil)
	run(t, s)
	truncated := counted(func() float64 { return testutil.ToFloat64(truncatedTotal) })
	conn := dial(t, s, "tcp", "127.0.0.1")
	send(t, conn, strings.Repeat("a", envelope.MaxRaw+1)+"\n<38>whole\n")
	got := st.wait(t, 2)
	if len(got[0].Envelope.Raw) != envelope.MaxRaw || !got[0].Envelope.Truncated || got[1].Envelope.Truncated || truncated() != 1 {
		t.Errorf("lengths %d and %d, flags %t and %t, counted %d", len(got[0].Envelope.Raw), len(got[1].Envelope.Raw),
			got[0].Envelope.Truncated, got[1].Envelope.Truncated, truncated())
	}
}

// Each datagram is either stored or counted as dropped, also those that the kernel
// drops because the server hasn't read them.
func TestCountsEveryDatagram(t *testing.T) {
	const beforeStart, total = 3000, 60_000
	works := make(chan struct{})
	st := fakeQueue{refuse: func(int) error { <-works; return nil }}
	s, log := open(t, st.publish, nil)
	if err := s.udp.SetReadBuffer(64 << 10); err != nil {
		t.Fatal(err)
	}
	kernel, buffer, stored := droppedFor(inKernel), droppedFor(bufferFull), storedBy("udp")

	// Nobody reads yet, so the kernel's buffer overflows.
	conn := dial(t, s, "udp", "127.0.0.1")
	padding := strings.Repeat("x", 1000)
	sent := 0
	sendNext := func() {
		t.Helper()
		send(t, conn, fmt.Sprintf("<38>%06d %s", sent, padding))
		sent++
	}
	for sent < beforeStart {
		sendNext()
	}
	run(t, s)
	// The queue takes nothing, so the pipe overflows too.
	for sent < total {
		sendNext()
	}
	testenv.Eventually(t, 20*time.Second, "the pipe has overflowed", func() bool { return buffer() > 0 })
	close(works)
	// The kernel tells about its last drops with the next datagram.
	testenv.Eventually(t, 20*time.Second, "every datagram is accounted for", func() bool {
		sendNext()
		time.Sleep(20 * time.Millisecond)
		return stored()+kernel()+buffer() == sent
	})
	t.Logf("sent %d: %d stored, %d dropped by the kernel, %d by the full buffer", sent, stored(), kernel(), buffer())
	if len(st.all()) != stored() || kernel() < 1000 || buffer() < 1000 {
		t.Errorf("%d are really stored", len(st.all()))
	}
	last := -1
	for _, e := range st.all() {
		var n int
		if _, err := fmt.Sscanf(string(e.Envelope.Raw), "<38>%06d "+padding, &n); err != nil || n <= last || len(e.Envelope.Raw) != 1011 {
			t.Fatalf("%.20q is stored after number %d", e.Envelope.Raw, last)
		}
		last = n
	}
	if n := strings.Count(log.String(), "buffer_full"); n != 1 {
		t.Errorf("%d log lines about the full buffer, want 1", n)
	}
}

// Invariant 7: if the queue takes nothing, the sender has to wait. Later everything
// arrives, in order.
func TestSlowQueueStopsTheSender(t *testing.T) {
	queueWorks := make(chan struct{})
	st := fakeQueue{refuse: func(int) error {
		select {
		case <-queueWorks:
			return nil
		default:
			return errors.New("queue is down")
		}
	}}
	s, _ := open(t, st.publish, nil)
	run(t, s)
	conn := dial(t, s, "tcp", "127.0.0.1")
	padding := strings.Repeat("x", 10_000)
	sent := 0
	line := func() string { return fmt.Sprintf("<38>%06d %s\n", sent, padding) }
	for ; ; sent++ {
		_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
		n, err := io.WriteString(conn, line())
		if timedOut(err) {
			t.Logf("the sender had to wait after %d messages", sent)
			close(queueWorks)
			_ = conn.SetWriteDeadline(time.Time{})
			send(t, conn, line()[n:])
			sent++
			break
		} else if err != nil {
			t.Fatal(err)
		}
		if sent > 20_000 {
			t.Fatal("the server took 200 MB")
		}
	}
	for i, e := range st.wait(t, sent) {
		if want := fmt.Sprintf("<38>%06d %s", i, padding); string(e.Envelope.Raw) != want || e.Envelope.Truncated {
			t.Fatalf("event %d is %.20q", i, e.Envelope.Raw)
		}
	}
}

// Invariant 2: the queue recognises an event that it gets twice by its ID.
func TestRepeatsBatchWithTheSameIDs(t *testing.T) {
	var mu sync.Mutex
	var attempts [][]envelope.Received
	s, log := open(t, func(_ context.Context, events []envelope.Received) error {
		mu.Lock()
		defer mu.Unlock()
		attempts = append(attempts, events)
		if len(attempts) < 3 {
			return errors.New("no answer")
		}
		return nil
	}, nil)
	run(t, s)
	send(t, dial(t, s, "tcp", "127.0.0.1"), "<38>a\n<38>b\n")
	testenv.Eventually(t, 10*time.Second, "the third attempt", func() bool { mu.Lock(); defer mu.Unlock(); return len(attempts) == 3 })
	for _, a := range attempts[1:] {
		if len(a) != len(attempts[0]) || a[0].Envelope.EventID != attempts[0][0].Envelope.EventID {
			t.Errorf("attempts differ: %+v and %+v", attempts[0], a)
		}
	}
	testenv.Eventually(t, 10*time.Second, "one error and the end of it are logged", func() bool {
		return strings.Count(log.String(), "will keep trying") == 1 && strings.Count(log.String(), "accepts syslog again") == 1
	})
}

func TestStopKeepsWhatItHas(t *testing.T) {
	t.Run("the queue works", func(t *testing.T) {
		slow := make(chan struct{})
		st := fakeQueue{refuse: func(int) error { <-slow; return nil }}
		s, _ := open(t, st.publish, nil)
		stop := run(t, s)
		lost := droppedFor(atShutdown)
		conn := dial(t, s, "tcp", "127.0.0.1")
		size := 0
		for i := range 5000 {
			message := fmt.Sprintf("<38>%d", i)
			send(t, conn, message+"\n")
			size += len(message)
		}
		size += 5000 * eventOverhead
		testenv.Eventually(t, 10*time.Second, "the server has read everything", func() bool { return held("tcp") == size })
		time.AfterFunc(100*time.Millisecond, func() { close(slow) })
		stop()
		if got := len(st.all()); got != 5000 || lost() != 0 {
			t.Errorf("%d events are stored and %d counted as lost, want 5000 and 0", got, lost())
		}
	})
	t.Run("the queue is down", func(t *testing.T) {
		st := fakeQueue{refuse: func(int) error { return errors.New("queue is down") }}
		s, log := open(t, st.publish, nil)
		s.flushTimeout = 300 * time.Millisecond
		stop := run(t, s)
		lost := droppedFor(atShutdown)
		conn := dial(t, s, "udp", "127.0.0.1")
		for range 50 {
			send(t, conn, "<38>x")
		}
		testenv.Eventually(t, 10*time.Second, "the server has everything", func() bool {
			return held("udp") == 50*(5+eventOverhead)
		})
		stop()
		if lost() != 50 || !strings.Contains(log.String(), "events=50") {
			t.Errorf("counted %d lost events, want 50; log:\n%s", lost(), log.String())
		}
	})
}

func TestListenRefuses(t *testing.T) {
	taken, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer taken.Close()
	for name, tc := range map[string]struct {
		change func(*config.Syslog)
		want   string
	}{
		"a port in use":       {func(c *config.Syslog) { c.TCPAddr = taken.Addr().String() }, "in use"},
		"a missing file":      {func(c *config.Syslog) { c.CertFile, c.KeyFile = "/nonexistent", "/nonexistent" }, "certificate"},
		"an unknown type":     {func(c *config.Syslog) { c.Sources[0].SourceType = "cisco.asa" }, `"cisco.asa"`},
		"a wrong UDP address": {func(c *config.Syslog) { c.UDPAddr = "127.0.0.1" }, "UDP"},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := config.Syslog{
				UDPAddr: "127.0.0.1:0", TLSAddr: "127.0.0.1:0", Sources: []config.SyslogSource{{Network: "127.0.0.1", SourceType: "syslog", Timezone: "UTC"}},
			}
			tc.change(&cfg)
			s, err := Listen(t.Context(), cfg, nil, slog.New(slog.DiscardHandler))
			if err == nil {
				s.close()
				t.Fatal("Listen accepted it")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("got %q, want it to contain %q", err, tc.want)
			}
		})
	}
}

func TestLogsEachReasonOnceAMinute(t *testing.T) {
	q := quiet{next: map[string]time.Time{}}
	now := time.Now()
	for _, step := range []struct {
		reason string
		after  time.Duration
		want   bool
	}{{"a", 0, true}, {"a", time.Second, false}, {"b", time.Second, true}, {"a", 59 * time.Second, false}, {"a", time.Minute, true}} {
		if got := q.allows(step.reason, now.Add(step.after)); got != step.want {
			t.Errorf("%s after %s: %t", step.reason, step.after, got)
		}
	}
}
