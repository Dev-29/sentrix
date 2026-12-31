package locate

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"time"
)

const (
	connectTime = 10 * time.Second
	rounds      = 3 // a broadcast is easily lost, above all over Wi-Fi
	roundTime   = 700 * time.Millisecond
	// maxAnswers bounds what an attacker can cause by answering in many names.
	maxAnswers = 32
)

// Dialer connects an agent to its server, wherever that is at the moment.
type Dialer struct {
	fingerprint string
	log         *slog.Logger
	networks    func() []netip.Addr // tests have their own

	mu    sync.Mutex
	moved string // where the server was last, if not at the address that the agent knows
}

// NewDialer returns a dialer for the server whose CA has this fingerprint.
func NewDialer(fingerprint string, log *slog.Logger) *Dialer {
	return &Dialer{fingerprint: fingerprint, log: log, networks: broadcastAddrs}
}

// DialTLS returns a function for http.Transport. It connects to the given address or, if
// the server can't be reached there, to where it finds the server in the local networks.
// Wherever that is, the certificate must be valid for the given name or address.
func (d *Dialer) DialTLS(config *tls.Config) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, _, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		config := config.Clone()
		config.ServerName = host

		d.mu.Lock()
		moved := d.moved
		d.mu.Unlock()
		if moved != "" {
			if conn, err := connect(ctx, moved, config); err == nil {
				return conn, nil
			}
		}
		conn, err := connect(ctx, addr, config)
		if err == nil {
			d.remember(addr, "")
			return conn, nil
		}
		if conn := d.search(ctx, port, config); conn != nil {
			d.remember(addr, conn.RemoteAddr().String())
			return conn, nil
		}
		return nil, fmt.Errorf("%w (the server wasn't found in the local network either)", err)
	}
}

func (d *Dialer) remember(addr, moved string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.moved == moved {
		return
	}
	d.moved = moved
	if moved == "" {
		d.log.Info("the server is back at its address", "address", addr)
	} else {
		d.log.Info("found the server at another address", "address", moved, "before", addr)
	}
}

func connect(ctx context.Context, addr string, config *tls.Config) (*tls.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, connectTime)
	defer cancel()
	conn, err := (&tls.Dialer{Config: config}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	return conn.(*tls.Conn), nil
}

// search asks for the server and tries every computer that answers, all at once, so that
// a false answer doesn't hold up the right one. It returns nil if none is the server.
func (d *Dialer) search(ctx context.Context, port string, config *tls.Config) *tls.Conn {
	number, err := strconv.Atoi(port)
	if err != nil {
		return nil
	}
	socket, err := net.ListenUDP("udp4", nil)
	if err != nil {
		return nil
	}
	defer socket.Close() //nolint:errcheck // nothing to flush
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	servers := make(chan *tls.Conn)
	go func() {
		var tries sync.WaitGroup
		for from := range d.ask(socket, number) {
			tries.Go(func() {
				conn, err := connect(ctx, net.JoinHostPort(from.String(), port), config)
				if err != nil {
					return
				}
				select {
				case servers <- conn:
				case <-ctx.Done():
					_ = conn.Close()
				}
			})
		}
		tries.Wait()
		close(servers)
	}()
	return <-servers
}

// ask yields each address that gives the right answer, until the time is over or the
// socket is closed.
func (d *Dialer) ask(socket *net.UDPConn, port int) func(yield func(netip.Addr) bool) {
	nonce := make([]byte, nonceSize)
	_, _ = rand.Read(nonce) // never fails
	message := slices.Concat(nonce, code(d.fingerprint, question, nonce))
	want := code(d.fingerprint, answer, nonce)
	return func(yield func(netip.Addr) bool) {
		seen := map[netip.Addr]bool{}
		got := make([]byte, answerSize+1)
		for range rounds {
			for _, network := range d.networks() {
				_, _ = socket.WriteToUDP(message, &net.UDPAddr{IP: network.AsSlice(), Port: port})
			}
			_ = socket.SetReadDeadline(time.Now().Add(roundTime))
			for {
				n, from, err := socket.ReadFromUDPAddrPort(got)
				if err != nil {
					break // the round is over
				}
				if addr := from.Addr().Unmap(); bytes.Equal(got[:n], want) && !seen[addr] {
					seen[addr] = true
					if len(seen) > maxAnswers || !yield(addr) {
						return
					}
				}
			}
		}
	}
}

// broadcastAddrs returns the addresses that reach all computers in each network that
// this one is in.
func broadcastAddrs() []netip.Addr {
	var all []netip.Addr
	interfaces, _ := net.Interfaces()
	for _, i := range interfaces {
		if i.Flags&net.FlagUp == 0 || i.Flags&net.FlagBroadcast == 0 {
			continue
		}
		addrs, _ := i.Addrs()
		for _, addr := range addrs {
			network, ok := addr.(*net.IPNet)
			if !ok {
				continue
			}
			ip := network.IP.To4()
			if ones, bits := network.Mask.Size(); ip == nil || bits != 32 || ones > 30 {
				continue
			}
			last := [4]byte{}
			for b := range last {
				last[b] = ip[b] | ^network.Mask[b]
			}
			all = append(all, netip.AddrFrom4(last))
		}
	}
	return all
}
