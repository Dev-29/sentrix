package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json/v2"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"sentrix/internal/envelope"
	"sentrix/internal/pki"
	"sentrix/internal/testenv"
)

func TestRun(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	good := write("good.json", fmt.Sprintf(`{"server_url": "https://127.0.0.1:8443", "state_dir": %q,
		"inputs": [{"path": "/l", "source_type": "linux.auth", "timezone": "UTC"}]}`, filepath.Join(dir, "state")))
	fingerprint := "sha256:" + strings.Repeat("ab", 32)
	bad := write("bad.json", `{"unknown": true}`)

	for _, tc := range []struct {
		name           string
		args           []string
		code           int
		stdout, stderr string
	}{
		{"version", []string{"version"}, 0, "siem-agent ", ""},
		{"no command", nil, 2, "", "Usage:"},
		{"unknown command", []string{"explode"}, 2, "", `unknown command "explode"`},
		{"good config", []string{"check-config", "--config", good}, 0, "config OK", ""},
		{"bad config", []string{"check-config", "--config", bad}, 1, "", "unknown"},
		{"run before enrolment", []string{"run", "--config", good}, 1, "", "siem-agent enroll"},
		{"enrol without a server", []string{"enroll", "--config", good}, 1, "", "--server"},
		{"enrol without a token", []string{"enroll", "--config", good, "--server", "https://127.0.0.1:1", "--ca-fingerprint", fingerprint}, 1, "", "no token"},
		{"a server for run", []string{"run", "--config", good, "--server", "x"}, 2, "", "-server"},
		{"no config given", []string{"check-config"}, 2, "", "--config"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			if code := run(t.Context(), tc.args, strings.NewReader("\n"), &stdout, &stderr); code != tc.code {
				t.Errorf("exit code = %d, want %d (stderr: %s)", code, tc.code, stderr.String())
			}
			if !strings.Contains(stdout.String(), tc.stdout) {
				t.Errorf("stdout = %q, want it to contain %q", stdout.String(), tc.stdout)
			}
			if !strings.Contains(stderr.String(), tc.stderr) {
				t.Errorf("stderr = %q, want it to contain %q", stderr.String(), tc.stderr)
			}
		})
	}
}

// Someone who installs an agent mistypes the token, or takes an old one. They can go
// on with the right one, without starting again.
func TestEnrolAsksAgainForTheToken(t *testing.T) {
	ca := testenv.NewCA(t)
	cert, err := tls.LoadX509KeyPair(ca.IssueFiles(t, "gateway", x509.ExtKeyUsageServerAuth))
	if err != nil {
		t.Fatal(err)
	}
	cert.Certificate = append(cert.Certificate, ca.Certificate.Raw)
	var tokens []string
	down := false
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		request, err := envelope.DecodeCertificateRequest(r.Body)
		if err != nil {
			t.Error(err)
		}
		tokens = append(tokens, request.Token)
		switch {
		case down:
			http.Error(w, "agents can't enrol right now", http.StatusServiceUnavailable)
			return
		case request.Token != "right":
			http.Error(w, "the token isn't valid", http.StatusForbidden)
			return
		}
		cert, err := ca.Issue("agent-7", []byte(request.CSR), time.Now())
		if err != nil {
			t.Error(err)
		}
		_ = json.MarshalWrite(w, envelope.CertificateResponse{Certificate: string(cert)})
	}))
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	defer srv.Close()

	const again = "The server doesn't accept this token"
	for _, tc := range []struct {
		name, input string
		down        bool
		code        int
		sent        []string
		asked       int
		stderr      string
	}{
		{"right at once", "right\n", false, 0, []string{"right"}, 1, ""},
		{"wrong, empty, then right", "wrong\r\n\n  right \nnot read\n", false, 0, []string{"wrong", "right"}, 3, again},
		{"without a new line at the end", "right", false, 0, []string{"right"}, 1, ""},
		{"only a wrong one", "wrong\n", false, 1, []string{"wrong"}, 2, "status 403"},
		{"nothing", "", false, 1, nil, 1, "no token"},
		// Another token wouldn't help.
		{"another problem", "right\nright\n", true, 1, []string{"right"}, 1, "status 503"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tokens, down = nil, tc.down
			dir := t.TempDir()
			config := filepath.Join(dir, "agent.json")
			if err := os.WriteFile(config, fmt.Appendf(nil, `{"server_url": "https://127.0.0.1:8443", "state_dir": %q,
				"inputs": [{"path": "/l", "source_type": "linux.auth", "timezone": "UTC"}]}`, filepath.Join(dir, "state")), 0o600); err != nil {
				t.Fatal(err)
			}
			var stdout, stderr bytes.Buffer
			code := run(t.Context(), []string{"enroll", "--config", config, "--server", srv.URL, "--ca-fingerprint", pki.Fingerprint(ca.Certificate)},
				strings.NewReader(tc.input), &stdout, &stderr)
			if code != tc.code || (code == 0) != (stdout.String() == "enrolled as agent-7\n") {
				t.Errorf("exit code %d, want %d, and printed %q", code, tc.code, stdout.String())
			}
			if !slices.Equal(tokens, tc.sent) {
				t.Errorf("sent %q, want %q", tokens, tc.sent)
			}
			if asked := strings.Count(stderr.String(), "Enrolment token: "); asked != tc.asked || !strings.Contains(stderr.String(), tc.stderr) {
				t.Errorf("asked %d times, want %d, and %q in\n%s", asked, tc.asked, tc.stderr, stderr.String())
			}
			if strings.Contains(stderr.String(), again) != slices.Contains(tokens, "wrong") {
				t.Errorf("does it say why it asks again?\n%s", stderr.String())
			}
		})
	}
}
