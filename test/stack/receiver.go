//go:build e2e || chaos || load

package stack

import (
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

// Receiver stands in for Slack and for the receiver of a webhook.
type Receiver struct {
	mu   sync.Mutex
	down bool
	got  map[string][]string // bodies by path
}

// Receiver starts a server for notifications and configures the siem processes
// that start later to use it.
func (s *Stack) Receiver(t *testing.T) *Receiver {
	t.Helper()
	cert, err := tls.LoadX509KeyPair(s.Cert("gateway.pem"), s.Cert("gateway.key"))
	if err != nil {
		t.Fatal(err)
	}
	r := &Receiver{got: map[string][]string{}}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		body, _ := io.ReadAll(req.Body)
		r.mu.Lock()
		defer r.mu.Unlock()
		if r.down {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		r.got[req.URL.Path] = append(r.got[req.URL.Path], string(body))
		fmt.Fprint(w, "ok")
	}))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}
	server.StartTLS()
	t.Cleanup(server.Close)
	s.Setenv("SSL_CERT_FILE", s.Cert("ca.pem"))
	s.Setenv("SIEM_NOTIFY_SLACK_URL", server.URL+"/slack")
	s.Setenv("SIEM_NOTIFY_WEBHOOK_URL", server.URL+"/webhook")
	s.Setenv("SIEM_NOTIFY_WEBHOOK_SECRET", "whsec_c2VudHJpeC10ZXN0LWtleS1vZi0zMi1ieXRlcy1vayE=")
	s.Setenv("SIEM_NOTIFY_ALLOWED_NETWORKS", "127.0.0.0/8")
	return r
}

// SetDown makes the receiver refuse everything, or accept it again.
func (r *Receiver) SetDown(down bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.down = down
}

// Slack returns the messages that were accepted.
func (r *Receiver) Slack() []string { return r.messages("/slack") }

// Webhook returns the messages that were accepted.
func (r *Receiver) Webhook() []string { return r.messages("/webhook") }

func (r *Receiver) messages(path string) []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string{}, r.got[path]...)
}
