package enroll

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json/v2"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"sentrix/internal/envelope"
	"sentrix/internal/pki"
	"sentrix/internal/testenv"
)

// server answers enrolments with certificates from ca, and counts the requests
// and connections.
type server struct {
	url                   string
	requests, connections atomic.Int32
}

func start(t *testing.T, ca *testenv.CA, certificate tls.Certificate) *server {
	t.Helper()
	return startOn(t, "127.0.0.1", ca, certificate)
}

func startOn(t *testing.T, host string, ca *testenv.CA, certificate tls.Certificate) *server {
	t.Helper()
	s := &server{}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.requests.Add(1)
		request, err := envelope.DecodeCertificateRequest(r.Body)
		if err != nil || request.Token != "secret-token" || r.URL.Path != "/v1/enrol" {
			http.Error(w, "bad token\x1b[2J", http.StatusForbidden)
			return
		}
		cert, err := ca.Issue("agent-7", []byte(request.CSR), time.Now())
		if err != nil {
			t.Error(err)
		}
		_ = json.MarshalWrite(w, envelope.CertificateResponse{Certificate: string(cert)})
	}))
	srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			s.connections.Add(1)
		}
	}
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{certificate}}
	if host != "127.0.0.1" {
		listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", host+":0")
		if err != nil {
			t.Fatal(err)
		}
		srv.Listener.Close()
		srv.Listener = listener
	}
	srv.Config.ErrorLog = slog.NewLogLogger(slog.DiscardHandler, 0)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	s.url = srv.URL
	return s
}

// chain returns a certificate from issuer that is presented along with further CAs.
func chain(t *testing.T, issuer *testenv.CA, usage x509.ExtKeyUsage, cas ...*testenv.CA) tls.Certificate {
	t.Helper()
	cert, err := tls.LoadX509KeyPair(issuer.IssueFiles(t, "gateway", usage))
	if err != nil {
		t.Fatal(err)
	}
	for _, ca := range cas {
		cert.Certificate = append(cert.Certificate, ca.Certificate.Raw)
	}
	return cert
}

func TestEnrollSaveAndLoad(t *testing.T) {
	ca := testenv.NewCA(t)
	s := start(t, ca, chain(t, ca, x509.ExtKeyUsageServerAuth, ca))
	dir := filepath.Join(t.TempDir(), "state")
	if _, err := Load(dir); !errors.Is(err, ErrNotEnrolled) {
		t.Errorf("before enrolment: %v", err)
	}
	if err := Prepare(dir); err != nil {
		t.Fatal(err)
	}
	identity, err := Enroll(t.Context(), s.url, strings.ToUpper(pki.Fingerprint(ca.Certificate)), "secret-token")
	if err != nil {
		t.Fatal(err)
	}
	if err := identity.Save(dir); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.AgentID != "agent-7" || !loaded.key.Equal(identity.key) || !loaded.cert.Equal(identity.cert) || !loaded.ca.Equal(ca.Certificate) {
		t.Errorf("loaded %+v, want %+v", loaded, identity)
	}
	if err := Prepare(dir); err == nil || !strings.Contains(err.Error(), "already enrolled as agent-7") {
		t.Errorf("enrolling twice: %v", err)
	}
	// Only the owner can read the key, and nothing else is left behind.
	files, err := os.ReadDir(dir)
	if err != nil || len(files) != 1 {
		t.Fatalf("files: %v, %v", files, err)
	}
	info, err := files[0].Info()
	if err != nil || runtime.GOOS != "windows" && info.Mode() != 0o600 {
		t.Errorf("mode %s, %v", info.Mode(), err)
	}
}

func TestTokenIsSentOnlyToTheRightServer(t *testing.T) {
	ca, attacker := testenv.NewCA(t), testenv.NewCA(t)
	right := pki.Fingerprint(ca.Certificate)
	good := chain(t, ca, x509.ExtKeyUsageServerAuth, ca)
	for name, tc := range map[string]struct {
		certificate tls.Certificate
		fingerprint string
		host        string
	}{
		"another CA's fingerprint":           {good, pki.Fingerprint(attacker.Certificate), "127.0.0.1"},
		"the server certificate's own":       {good, pki.Fingerprint(good.Leaf), "127.0.0.1"},
		"an attacker's server":               {chain(t, attacker, x509.ExtKeyUsageServerAuth, attacker), right, "127.0.0.1"},
		"an attacker showing the real CA":    {chain(t, attacker, x509.ExtKeyUsageServerAuth, ca), right, "127.0.0.1"},
		"an attacker showing both CAs":       {chain(t, attacker, x509.ExtKeyUsageServerAuth, attacker, ca), right, "127.0.0.1"},
		"a stolen agent certificate":         {chain(t, ca, x509.ExtKeyUsageClientAuth, ca), right, "127.0.0.1"},
		"a server certificate without a CA":  {chain(t, ca, x509.ExtKeyUsageServerAuth), right, "127.0.0.1"},
		"the right CA, but for another host": {good, right, "127.0.0.2"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel() // each of them also searches the local network
			s := startOn(t, tc.host, ca, tc.certificate)
			if _, err := Enroll(t.Context(), s.url, tc.fingerprint, "secret-token"); err == nil || !strings.Contains(err.Error(), "token was not sent") {
				t.Errorf("got %v", err)
			}
			if s.connections.Load() == 0 {
				t.Error("the server was never reached, so this proves nothing")
			}
			if n := s.requests.Load(); n != 0 {
				t.Errorf("the server received %d requests", n)
			}
		})
	}
}

func TestEnrollReportsARefusal(t *testing.T) {
	ca := testenv.NewCA(t)
	s := start(t, ca, chain(t, ca, x509.ExtKeyUsageServerAuth, ca))
	_, err := Enroll(t.Context(), s.url, pki.Fingerprint(ca.Certificate), "wrong")
	if err == nil || !strings.Contains(err.Error(), "403") || strings.ContainsAny(err.Error(), "\x1b\n") {
		t.Errorf("got %q", err)
	}
	for _, tc := range [][2]string{{"http://127.0.0.1", pki.Fingerprint(ca.Certificate)}, {s.url, "sha256:abc"}, {s.url, ""}} {
		if _, err := Enroll(t.Context(), tc[0], tc[1], "secret-token"); err == nil {
			t.Errorf("accepted %q", tc)
		}
	}
}

// Certificates start a few minutes early, so here before the CA itself.
func TestEnrollWithABrandNewCA(t *testing.T) {
	ca := testenv.NewCASince(t, time.Now())
	issue(t, ca, "agent-7", time.Now())
}

// issue returns an identity whose certificate was issued at the given time.
func issue(t *testing.T, ca *testenv.CA, id string, at time.Time) *Identity {
	t.Helper()
	key, csr, err := pki.NewRequest()
	if err != nil {
		t.Fatal(err)
	}
	data, err := ca.Issue(id, csr, at)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := pki.ParseCertificate(data)
	if err != nil {
		t.Fatal(err)
	}
	i, err := newIdentity(key, cert, ca.Certificate)
	if err != nil {
		t.Fatal(err)
	}
	return i
}

func TestRenew(t *testing.T) {
	ca := testenv.NewCA(t)
	start := time.Now().Add(-100 * 24 * time.Hour)
	old := issue(t, ca, "agent-7", start)
	if days := old.RenewAt().Sub(start).Hours() / 24; days < 59.9 || days > 60.1 {
		t.Errorf("renewed after %.1f days, want 60", days)
	}
	send := func(id string, from *testenv.CA) func(context.Context, envelope.CertificateRequest) (string, error) {
		return func(_ context.Context, r envelope.CertificateRequest) (string, error) {
			data, err := from.Issue(id, []byte(r.CSR), time.Now())
			return string(data), err
		}
	}
	renewed, err := old.Renew(t.Context(), send("agent-7", ca))
	if err != nil {
		t.Fatal(err)
	}
	if renewed.AgentID != "agent-7" || !renewed.Expires().After(old.Expires()) || renewed.key.Equal(old.key) {
		t.Errorf("renewed %+v", renewed)
	}
	for name, f := range map[string]func(context.Context, envelope.CertificateRequest) (string, error){
		"another ID": send("agent-8", ca),
		"another CA": send("agent-7", testenv.NewCA(t)),
		"another key": func(context.Context, envelope.CertificateRequest) (string, error) {
			return string(pki.EncodeCertificate(old.cert)), nil
		},
		"no certificate":    func(context.Context, envelope.CertificateRequest) (string, error) { return "", nil },
		"an unusable reply": func(context.Context, envelope.CertificateRequest) (string, error) { return "", errors.New("503") },
	} {
		if _, err := old.Renew(t.Context(), f); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestDamagedIdentityIsNotReplaced(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, fileName)
	if err := os.WriteFile(path, []byte("half a file"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(dir); err == nil || errors.Is(err, ErrNotEnrolled) {
		t.Errorf("got %v", err)
	}
	if err := Prepare(dir); err == nil {
		t.Error("enrolment would replace it")
	}
}

// An enrolled agent sends logs only to a server with a certificate from its own CA.
func TestLogsAreSentOnlyToTheRightServer(t *testing.T) {
	ca, attacker := testenv.NewCA(t), testenv.NewCA(t)
	agent := issue(t, ca, "agent-7", time.Now())
	for name, tc := range map[string]struct {
		certificate tls.Certificate
		host        string
		right       bool
	}{
		"the gateway":                     {chain(t, ca, x509.ExtKeyUsageServerAuth), "127.0.0.1", true},
		"an attacker's server":            {chain(t, attacker, x509.ExtKeyUsageServerAuth), "127.0.0.1", false},
		"an attacker showing the real CA": {chain(t, attacker, x509.ExtKeyUsageServerAuth, ca), "127.0.0.1", false},
		"a stolen agent certificate":      {chain(t, ca, x509.ExtKeyUsageClientAuth), "127.0.0.1", false},
		"the gateway at another address":  {chain(t, ca, x509.ExtKeyUsageServerAuth), "127.0.0.2", false},
	} {
		t.Run(name, func(t *testing.T) {
			s := startOn(t, tc.host, ca, tc.certificate)
			client := &http.Client{Transport: &http.Transport{TLSClientConfig: agent.TLS()}, Timeout: 5 * time.Second}
			req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, s.url+"/v1/batches", strings.NewReader("logs"))
			if err != nil {
				t.Fatal(err)
			}
			resp, err := client.Do(req)
			if err == nil {
				resp.Body.Close()
			}
			if reached := s.requests.Load() == 1; reached != tc.right || (err == nil) != tc.right {
				t.Errorf("the server got %d requests, %v", s.requests.Load(), err)
			}
			if s.connections.Load() == 0 {
				t.Error("the server was never reached, so this proves nothing")
			}
		})
	}
}
