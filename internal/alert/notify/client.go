package notify

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const sendTimeout = 15 * time.Second

// newClient returns an HTTP client that connects only to public addresses and to
// the allowed networks. Otherwise whoever can set a target, or its DNS records,
// could make the server send requests into its own network.
//
// The check happens for each connection, on the address that DNS returned. There
// is no proxy, because the proxy would do that part.
func newClient(allowed []netip.Prefix) *http.Client {
	dialer := &net.Dialer{Timeout: 5 * time.Second, Control: func(_, address string, _ syscall.RawConn) error {
		target, err := netip.ParseAddrPort(address)
		if err != nil {
			return fmt.Errorf("unexpected address %q", address)
		}
		return checkTarget(target.Addr(), allowed)
	}}
	return &http.Client{
		Timeout: sendTimeout,
		Transport: &http.Transport{
			Proxy: nil, DialContext: dialer.DialContext, TLSHandshakeTimeout: 5 * time.Second,
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
			MaxIdleConns:    2, IdleConnTimeout: time.Minute, MaxResponseHeaderBytes: 64 << 10,
		},
		// The answer is a redirect, which counts as a failure.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// notPublic lists special ranges that Go's own checks don't cover.
var notPublic = func() (all []netip.Prefix) {
	for _, p := range []string{
		"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "198.18.0.0/15", "198.51.100.0/24",
		"203.0.113.0/24", "240.0.0.0/4",
		"2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20", // protocols, documentation, and addresses that contain an IPv4 address
	} {
		all = append(all, netip.MustParsePrefix(p))
	}
	return all
}()

var globalIPv6 = netip.MustParsePrefix("2000::/3")

func checkTarget(ip netip.Addr, allowed []netip.Prefix) error {
	ip = ip.Unmap().WithZone("")
	within := func(networks []netip.Prefix) bool {
		for _, p := range networks {
			if p.Contains(ip) {
				return true
			}
		}
		return false
	}
	if within(allowed) {
		return nil
	}
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || within(notPublic) || ip.Is6() && !globalIPv6.Contains(ip) {
		return fmt.Errorf("%s isn't a public address; if this is right, add it to notify.allowed_networks", ip)
	}
	return nil
}

// failure says why a notification wasn't accepted.
type failure struct {
	reason string
	// refused is set if the receiver works but doesn't accept this message. Others
	// may still get through.
	refused    bool
	retryAfter time.Duration // what the receiver asked for
}

func (f *failure) Error() string { return f.reason }

// post sends a JSON body. An error never contains the URL, because that is a secret.
func post(ctx context.Context, client *http.Client, target string, header map[string]string, body []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return &failure{reason: "the URL can't be used"}
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "sentrix-siem")
	for name, value := range header {
		req.Header.Set(name, value)
	}
	resp, err := client.Do(req)
	if err != nil {
		var u *url.Error
		if errors.As(err, &u) {
			err = u.Err
		}
		return &failure{reason: err.Error()}
	}
	defer resp.Body.Close() //nolint:errcheck // nothing to do about it
	answer, _ := io.ReadAll(io.LimitReader(resp.Body, 100))
	if resp.StatusCode/100 == 2 {
		return nil
	}
	f := &failure{reason: "HTTP status " + strconv.Itoa(resp.StatusCode)}
	if text := strings.TrimSpace(string(answer)); text != "" {
		f.reason += fmt.Sprintf(": %q", text)
	}
	switch resp.StatusCode {
	case http.StatusBadRequest, http.StatusRequestEntityTooLarge, http.StatusUnprocessableEntity:
		f.refused = true
	}
	if resp.StatusCode/100 == 3 {
		f.reason += ": redirects aren't followed, so set the final URL"
	}
	if seconds, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && seconds > 0 {
		f.retryAfter = time.Duration(min(seconds, int(maxRetryAfter.Seconds()))) * time.Second
	}
	return f
}
