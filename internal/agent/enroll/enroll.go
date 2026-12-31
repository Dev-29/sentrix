package enroll

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"sentrix/internal/envelope"
	"sentrix/internal/locate"
	"sentrix/internal/pki"
)

const timeout = 30 * time.Second

// ErrToken means that the server doesn't accept the token. Another one can work.
var ErrToken = errors.New("the server refused the token")

var fingerprintFormat = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// Prepare makes sure that an identity can be saved in stateDir, before a token is
// spent on it. It never replaces an existing one.
func Prepare(stateDir string) error {
	switch old, err := Load(stateDir); {
	case err == nil:
		return fmt.Errorf("this host is already enrolled as %s: to enrol it again, stop the agent and delete %s in %s first", old.AgentID, fileName, stateDir)
	case !errors.Is(err, ErrNotEnrolled):
		return err
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return fmt.Errorf("create state directory: %w", err)
	}
	f, err := os.CreateTemp(stateDir, fileName+".*")
	if err != nil {
		return fmt.Errorf("can't write to the state directory: %w", err)
	}
	return errors.Join(f.Close(), os.Remove(f.Name()))
}

// Enroll trades a token for a new identity at the server's enrolment address, or where
// it finds the server in the local network. It sends the token only to a server whose CA
// has the given fingerprint.
func Enroll(ctx context.Context, serverURL, fingerprint, token string) (*Identity, error) {
	server, err := url.Parse(serverURL)
	if err != nil || server.Scheme != "https" || server.Hostname() == "" {
		return nil, errors.New("the server must look like https://host:port")
	}
	if fingerprint = strings.ToLower(fingerprint); !fingerprintFormat.MatchString(fingerprint) {
		return nil, errors.New("the CA fingerprint must be sha256: followed by 64 hex digits")
	}
	key, csr, err := pki.NewRequest()
	if err != nil {
		return nil, err
	}
	body, err := json.Marshal(envelope.CertificateRequest{Token: token, CSR: string(csr)})
	if err != nil {
		return nil, err
	}

	dialer := locate.NewDialer(fingerprint, slog.New(slog.DiscardHandler))
	client := &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{DisableKeepAlives: true, DialTLSContext: dialer.DialTLS(&tls.Config{
			MinVersion: tls.VersionTLS13,
			// The CA isn't known yet, only its fingerprint. VerifyConnection does the
			// whole check before anything is sent.
			InsecureSkipVerify: true, //nolint:gosec // see above
			VerifyConnection: func(state tls.ConnectionState) error {
				_, err := verify(state.PeerCertificates, server.Hostname(), fingerprint)
				return err
			},
		})},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, server.JoinPath("/v1/enrol").String(), bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close() //nolint:errcheck // read-only
	answer, err := io.ReadAll(io.LimitReader(resp.Body, envelope.MaxEnrolment))
	if err != nil {
		return nil, fmt.Errorf("read the server's answer: %w", err)
	}
	switch text := strings.TrimSpace(string(answer)); resp.StatusCode {
	case http.StatusOK:
	case http.StatusForbidden:
		return nil, fmt.Errorf("%w with status 403: %q", ErrToken, text)
	default:
		return nil, fmt.Errorf("the server refused with status %d: %q", resp.StatusCode, text)
	}
	var response envelope.CertificateResponse
	if err := json.Unmarshal(answer, &response); err != nil {
		return nil, fmt.Errorf("read the server's answer: %w", err)
	}
	cert, err := pki.ParseCertificate([]byte(response.Certificate))
	if err != nil {
		return nil, fmt.Errorf("read the server's answer: %w", err)
	}
	ca, err := verify(resp.TLS.PeerCertificates, server.Hostname(), fingerprint)
	if err != nil {
		return nil, err
	}
	return newIdentity(key, cert, ca)
}

// verify checks the server's certificates against the fingerprint of the CA, and
// returns the CA.
func verify(chain []*x509.Certificate, host, fingerprint string) (*x509.Certificate, error) {
	i := slices.IndexFunc(chain, func(c *x509.Certificate) bool { return c.IsCA && pki.Fingerprint(c) == fingerprint })
	if i < 0 {
		return nil, errors.New("the server's CA doesn't have the expected fingerprint, so the token was not sent")
	}
	pool := x509.NewCertPool()
	pool.AddCert(chain[i])
	if _, err := chain[0].Verify(x509.VerifyOptions{Roots: pool, DNSName: host}); err != nil {
		return nil, fmt.Errorf("the token was not sent: %w", err)
	}
	return chain[i], nil
}

// Renew obtains a certificate for a new key through send, which must identify the
// agent by its current certificate.
func (i *Identity) Renew(ctx context.Context, send func(context.Context, envelope.CertificateRequest) (string, error)) (*Identity, error) {
	key, csr, err := pki.NewRequest()
	if err != nil {
		return nil, err
	}
	answer, err := send(ctx, envelope.CertificateRequest{CSR: string(csr)})
	if err != nil {
		return nil, err
	}
	cert, err := pki.ParseCertificate([]byte(answer))
	if err != nil {
		return nil, fmt.Errorf("read the server's answer: %w", err)
	}
	renewed, err := newIdentity(key, cert, i.ca)
	if err != nil {
		return nil, err
	}
	if renewed.AgentID != i.AgentID {
		return nil, fmt.Errorf("the server sent a certificate for %s", renewed.AgentID)
	}
	return renewed, nil
}
