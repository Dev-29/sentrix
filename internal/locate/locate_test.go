package locate

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"sentrix/internal/pki"
	"sentrix/internal/testenv"
)

var quiet = slog.New(slog.DiscardHandler)

// computer is one of several in the network of a test, with an address of its own. It
// answers questions, whoever it is, and greets those who trust its certificate.
type computer struct {
	addr     string
	greeted  atomic.Int32 // completed handshakes
	reached  atomic.Int32 // connections
	listener net.Listener
	udp      *net.UDPConn
}

// startComputer uses any port if port is 0. Without a certificate, it accepts connections
// and never says a word.
func startComputer(t *testing.T, ip, port, fingerprint string, certificate *tls.Config) *computer {
	t.Helper()
	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", net.JoinHostPort(ip, port))
	if err != nil {
		t.Fatal(err)
	}
	c := &computer{addr: listener.Addr().String(), listener: listener}
	conn, err := (&net.ListenConfig{}).ListenPacket(t.Context(), "udp4", c.addr)
	if err != nil {
		t.Fatal(err)
	}
	c.udp = conn.(*net.UDPConn)
	server := &Server{conn: c.udp, fingerprint: fingerprint, log: quiet}
	done := make(chan struct{})
	ctx, cancel := context.WithCancel(context.Background())
	go func() { server.Run(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done; c.off() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			c.reached.Add(1)
			t.Cleanup(func() { conn.Close() })
			if certificate == nil {
				continue
			}
			go func() {
				secured := tls.Server(conn, certificate)
				if secured.HandshakeContext(ctx) != nil {
					conn.Close()
					return
				}
				c.greeted.Add(1)
				_, _ = io.WriteString(secured, "hello from "+ip)
				secured.Close()
			}()
		}
	}()
	return c
}

// off makes the computer unreachable.
func (c *computer) off() {
	_ = c.listener.Close()
	_ = c.udp.Close()
}

func serverConfig(t *testing.T, issuer, clients *testenv.CA, usage x509.ExtKeyUsage) *tls.Config {
	t.Helper()
	cert, err := tls.LoadX509KeyPair(issuer.IssueFiles(t, "gateway", usage))
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}, ClientAuth: tls.RequireAnyClientCert, ClientCAs: clients.Pool()}
}

// network is what a dialer can reach in a test: it asks these computers.
func network(d *Dialer, ips ...string) *atomic.Int32 {
	var rounds atomic.Int32
	d.networks = func() []netip.Addr {
		rounds.Add(1)
		var all []netip.Addr
		for _, ip := range ips {
			all = append(all, netip.MustParseAddr(ip))
		}
		return all
	}
	return &rounds
}

func greeting(t *testing.T, d *Dialer, agent *tls.Config, addr string) (string, error) {
	t.Helper()
	conn, err := d.DialTLS(agent)(t.Context(), "tcp", addr)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	text, err := io.ReadAll(conn)
	if err != nil {
		t.Errorf("read: %v", err)
	}
	return string(text), nil
}

// The certificate in these tests is for 127.0.0.1, the address that the agent knows.
func TestFindsAServerThatMoved(t *testing.T) {
	t.Parallel()
	ca := testenv.NewCA(t)
	fingerprint, agent := pki.Fingerprint(ca.Certificate), ca.Client(t, "agent-7", x509.ExtKeyUsageClientAuth)
	certificate := serverConfig(t, ca, ca, x509.ExtKeyUsageServerAuth)

	moved := startComputer(t, "127.0.0.2", "0", fingerprint, certificate)
	_, port, _ := net.SplitHostPort(moved.addr)
	known := "127.0.0.1:" + port
	d := NewDialer(fingerprint, quiet)
	searches := network(d, "127.0.0.2", "127.0.0.4")

	for try := range 2 {
		if got, err := greeting(t, d, agent, known); err != nil || got != "hello from 127.0.0.2" {
			t.Fatalf("try %d: %q, %v", try, got, err)
		}
	}
	first := searches.Load()
	if first == 0 || first > rounds {
		t.Errorf("asked %d times", first)
	}

	// It moves again, and then back to where it was at first.
	moved.off()
	again := startComputer(t, "127.0.0.4", port, fingerprint, certificate)
	if got, err := greeting(t, d, agent, known); err != nil || got != "hello from 127.0.0.4" {
		t.Fatalf("after another move: %q, %v", got, err)
	}
	if searches.Load() == first {
		t.Error("it didn't ask again")
	}
	again.off()
	startComputer(t, "127.0.0.1", port, fingerprint, certificate)
	last := searches.Load()
	for range 2 {
		if got, err := greeting(t, d, agent, known); err != nil || got != "hello from 127.0.0.1" {
			t.Fatalf("back at its address: %q, %v", got, err)
		}
	}
	if d.moved != "" || searches.Load() != last {
		t.Errorf("remembers %q, asked %d times", d.moved, searches.Load()-last)
	}
}

// Anyone in the network can answer. The agent must not show its certificate to anyone
// but its server, and a false answer must not keep it from the right one.
func TestFalseServersAreRefused(t *testing.T) {
	t.Parallel()
	ca, attacker := testenv.NewCA(t), testenv.NewCA(t)
	fingerprint, agent := pki.Fingerprint(ca.Certificate), ca.Client(t, "agent-7", x509.ExtKeyUsageClientAuth)
	other := startComputer(t, "127.0.0.2", "0", fingerprint, serverConfig(t, attacker, ca, x509.ExtKeyUsageServerAuth))
	_, port, _ := net.SplitHostPort(other.addr)
	stolen := startComputer(t, "127.0.0.3", port, fingerprint, serverConfig(t, ca, ca, x509.ExtKeyUsageClientAuth))
	silent := startComputer(t, "127.0.0.4", port, fingerprint, nil)
	known := "127.0.0.1:" + port

	d := NewDialer(fingerprint, quiet)
	network(d, "127.0.0.2", "127.0.0.3")
	if got, err := greeting(t, d, agent, known); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Errorf("without the server: %q, %v", got, err)
	}

	startComputer(t, "127.0.0.5", port, fingerprint, serverConfig(t, ca, ca, x509.ExtKeyUsageServerAuth))
	d = NewDialer(fingerprint, quiet)
	network(d, "127.0.0.4", "127.0.0.3", "127.0.0.2", "127.0.0.5")
	start := time.Now()
	if got, err := greeting(t, d, agent, known); err != nil || got != "hello from 127.0.0.5" {
		t.Errorf("with the server: %q, %v", got, err)
	}
	if took := time.Since(start); took > connectTime/2 {
		t.Errorf("the silent one held it up for %s", took)
	}
	for name, c := range map[string]*computer{"another CA": other, "a stolen agent certificate": stolen, "silence": silent} {
		if c.reached.Load() == 0 {
			t.Errorf("%s was never tried, so this proves nothing", name)
		}
		if n := c.greeted.Load(); n != 0 {
			t.Errorf("%s: %d handshakes were completed", name, n)
		}
	}
	// A certificate for another name doesn't count either, wherever the server is.
	d = NewDialer(fingerprint, quiet)
	network(d, "127.0.0.5")
	if got, err := greeting(t, d, agent, "127.0.0.9:"+port); err == nil {
		t.Errorf("accepted for another address: %q", got)
	}
}

func TestAnswersOnlyItsOwnAgents(t *testing.T) {
	t.Parallel()
	ca, other := testenv.NewCA(t), testenv.NewCA(t)
	fingerprint := pki.Fingerprint(ca.Certificate)
	server, err := Listen(t.Context(), ":0", fingerprint, quiet)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	ctx, cancel := context.WithCancel(t.Context())
	go func() { server.Run(ctx); close(done) }()
	port := server.conn.LocalAddr().(*net.UDPAddr).Port

	conn, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	nonce := bytes.Repeat([]byte{7}, nonceSize)
	right := append(bytes.Clone(nonce), code(fingerprint, question, nonce)...)
	for _, wrong := range [][]byte{
		{}, {0}, nonce, right[:len(right)-1], append(bytes.Clone(right), 0), bytes.Repeat(right, 100),
		append(bytes.Clone(nonce), code(pki.Fingerprint(other.Certificate), question, nonce)...),
		append(bytes.Clone(nonce), code(fingerprint, answer, nonce)...), // two servers must not talk to each other
		append(bytes.Repeat([]byte{8}, nonceSize), code(fingerprint, question, nonce)...),
	} {
		if _, err := conn.Write(wrong); err != nil {
			t.Fatal(err)
		}
	}
	// Messages between two sockets of one computer stay in order, so the first answer
	// would be to one of the wrong ones.
	if _, err := conn.Write(right); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 2000)
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, err := conn.Read(got)
	if err != nil || !bytes.Equal(got[:n], code(fingerprint, answer, nonce)) {
		t.Errorf("answer: %x, %v", got[:n], err)
	}
	if n >= len(right) {
		t.Errorf("%d bytes for a question of %d: this can flood others", n, len(right))
	}
	_ = conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if n, err := conn.Read(got); err == nil {
		t.Errorf("a second answer: %x", got[:n])
	}
	for _, message := range [][]byte{right, got[:n]} {
		if bytes.Contains(message, []byte(fingerprint)) || bytes.Contains(message, ca.Certificate.Raw[:16]) {
			t.Errorf("%x names the CA", message)
		}
	}

	// A broadcast reaches it as well.
	d := NewDialer(fingerprint, quiet)
	network(d, "127.255.255.255")
	socket, err := net.ListenUDP("udp4", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	var found []netip.Addr
	for from := range d.ask(socket, port) {
		found = append(found, from)
	}
	if len(found) != 1 || !found[0].IsLoopback() {
		t.Errorf("found %v", found)
	}

	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Error("it doesn't stop")
	}
}

func TestListensOnlyWhereTheGatewayDoes(t *testing.T) {
	for addr, want := range map[string]bool{
		":0": true, "0.0.0.0:0": true, "[::]:0": true,
		"127.0.0.1:0": false, "[::1]:0": false, "192.0.2.10:0": false, "siem.example:0": false,
	} {
		server, err := Listen(t.Context(), addr, "sha256:00", quiet)
		if err == nil {
			server.conn.Close()
		}
		if (err == nil) != want || err != nil && !errors.Is(err, ErrOneAddress) {
			t.Errorf("%s: %v", addr, err)
		}
	}
	if _, err := Listen(t.Context(), "8443", "sha256:00", quiet); err == nil || errors.Is(err, ErrOneAddress) {
		t.Errorf("without a port: %v", err)
	}
}

// Someone answers in the name of every address there is.
func TestAnswersAreLimited(t *testing.T) {
	t.Parallel()
	const fingerprint = "sha256:00"
	d := NewDialer(fingerprint, quiet)
	var ips []string
	port := "0"
	for i := range maxAnswers + 10 {
		ip := netip.AddrFrom4([4]byte{127, 0, 1, byte(i + 1)}).String()
		conn, err := (&net.ListenConfig{}).ListenPacket(t.Context(), "udp4", net.JoinHostPort(ip, port))
		if err != nil {
			t.Fatal(err)
		}
		_, port, _ = net.SplitHostPort(conn.LocalAddr().String())
		server := &Server{conn: conn.(*net.UDPConn), fingerprint: fingerprint, log: quiet}
		go server.Run(t.Context())
		ips = append(ips, ip)
	}
	network(d, ips...)
	socket, err := net.ListenUDP("udp4", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	number, err := strconv.Atoi(port)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for range d.ask(socket, number) {
		n++
	}
	if n != maxAnswers {
		t.Errorf("%d answers count, want %d", n, maxAnswers)
	}
}

func TestBroadcastAddrs(t *testing.T) {
	for _, addr := range broadcastAddrs() {
		if !addr.Is4() || addr.IsLoopback() {
			t.Errorf("asks %s", addr)
		}
		t.Log(addr)
	}
}
