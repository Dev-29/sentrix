package gateway

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"sentrix/internal/envelope"
	"sentrix/internal/pki"
	"sentrix/internal/store/postgres"
	"sentrix/internal/testenv"
)

func enrolmentURL(t *testing.T, ca *testenv.CA, g *Gateway) string {
	t.Helper()
	cert, key := ca.IssueFiles(t, "gateway", x509.ExtKeyUsageServerAuth)
	tlsConfig, err := pki.EnrolmentTLS(cert, key, ca.CA)
	if err != nil {
		t.Fatal(err)
	}
	return run(t, g.EnrolmentServer("", tlsConfig))
}

func csr(t *testing.T) string {
	t.Helper()
	_, request, err := pki.NewRequest()
	if err != nil {
		t.Fatal(err)
	}
	return string(request)
}

// ask sends a certificate request and returns the certificate, if there is one.
func ask(t *testing.T, c *http.Client, url string, request any) (int, *x509.Certificate, string) {
	t.Helper()
	body, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	answer, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		return resp.StatusCode, nil, string(answer)
	}
	var got envelope.CertificateResponse
	if err := json.Unmarshal(answer, &got); err != nil {
		t.Fatal(err)
	}
	cert, err := pki.ParseCertificate([]byte(got.Certificate))
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, cert, ""
}

func TestEnrol(t *testing.T) {
	ca, agents := testenv.NewCA(t), &fakeAgents{token: "good"}
	url := enrolmentURL(t, ca, newGateway(t, ca, &fakeQueue{}, agents))
	c := httpClient(&tls.Config{RootCAs: ca.Pool()}) // no certificate

	before := testutil.ToFloat64(rejectedTotal.WithLabelValues("token"))
	if status, _, message := ask(t, c, url+"/v1/enrol", envelope.CertificateRequest{Token: "bad", CSR: csr(t)}); status != http.StatusForbidden || strings.Contains(message, "bad") {
		t.Errorf("wrong token: status %d, %q", status, message)
	}
	if got := testutil.ToFloat64(rejectedTotal.WithLabelValues("token")) - before; got != 1 {
		t.Errorf("gateway_rejected_total{reason=token} rose by %v, want 1", got)
	}
	// A request that can't be signed must not cost the token.
	if status, _, _ := ask(t, c, url+"/v1/enrol", envelope.CertificateRequest{Token: "good", CSR: "x"}); status != http.StatusBadRequest {
		t.Errorf("bad request: status %d", status)
	}
	if status, _, _ := ask(t, c, url+"/v1/enrol", strings.Repeat("x", 20_000)); status != http.StatusBadRequest {
		t.Errorf("too large: status %d", status)
	}
	agents.err = errors.New("database is down")
	if status, _, message := ask(t, c, url+"/v1/enrol", envelope.CertificateRequest{Token: "good", CSR: csr(t)}); status != http.StatusServiceUnavailable || strings.Contains(message, "database") {
		t.Errorf("database down: status %d, %q", status, message)
	}
	agents.err = nil

	status, cert, _ := ask(t, c, url+"/v1/enrol", map[string]string{"token": "good", "csr": csr(t), "agent_id": "victim"})
	if status != http.StatusOK {
		t.Fatalf("status %d", status)
	}
	id, err := pki.AgentID(cert)
	if err != nil || id == "victim" || !slices.Equal(agents.enrolled, []string{id}) {
		t.Errorf("certificate for %q, %v; registered %q", id, err, agents.enrolled)
	}
	if status, _, _ := ask(t, c, url+"/v1/enrol", envelope.CertificateRequest{Token: "good", CSR: csr(t)}); status != http.StatusForbidden {
		t.Errorf("token used again: status %d", status)
	}
	// Nothing else is offered without a certificate.
	for _, path := range []string{"/v1/batches", "/v1/heartbeat", "/v1/renew", "/metrics"} {
		if status, _, _ := ask(t, c, url+path, envelope.CertificateRequest{CSR: csr(t)}); status != http.StatusNotFound {
			t.Errorf("%s: status %d, want 404", path, status)
		}
	}
}

// Strangers can reach the port for enrolment. The answer doesn't tell them why a token
// is refused, and they can keep only a few places busy.
func TestEnrolmentTellsStrangersNothing(t *testing.T) {
	ca, agents := testenv.NewCA(t), &fakeAgents{}
	g := newGateway(t, ca, &fakeQueue{}, agents)
	url := enrolmentURL(t, ca, g) + "/v1/enrol"
	c := httpClient(&tls.Config{RootCAs: ca.Pool()})
	answers := map[string]bool{}
	for _, agents.err = range []error{postgres.ErrTokenUnknown, postgres.ErrTokenUsed, postgres.ErrTokenExpired} {
		status, _, message := ask(t, c, url, envelope.CertificateRequest{Token: "x", CSR: csr(t)})
		answers[fmt.Sprint(status, message)] = true
	}
	if len(answers) != 1 {
		t.Errorf("the answers differ: %v", answers)
	}
	for range maxEnrolments {
		g.enrolments <- struct{}{}
	}
	if status, _, _ := ask(t, c, url, envelope.CertificateRequest{Token: "x", CSR: csr(t)}); status != http.StatusTooManyRequests {
		t.Errorf("status %d with all places taken, want 429", status)
	}
}

// Invariant 4: a renewed certificate has the same ID as the current one.
func TestRenew(t *testing.T) {
	ca, agents := testenv.NewCA(t), &fakeAgents{token: "unused", revoked: map[string]bool{"agent-8": true}}
	url := serve(t, ca, newGateway(t, ca, &fakeQueue{}, agents)) + "/v1/renew"
	forged := map[string]string{"csr": csr(t), "agent_id": "victim", "token": "unused"}
	status, cert, _ := ask(t, client(t, ca, ca, "agent-7", x509.ExtKeyUsageClientAuth), url, forged)
	if status != http.StatusOK {
		t.Fatalf("status %d", status)
	}
	if id, err := pki.AgentID(cert); err != nil || id != "agent-7" {
		t.Errorf("certificate for %q, %v", id, err)
	}
	if status, _, _ := ask(t, client(t, ca, ca, "agent-8", x509.ExtKeyUsageClientAuth), url, forged); status != http.StatusForbidden {
		t.Errorf("a revoked agent got status %d", status)
	}
	if len(agents.enrolled) != 0 || agents.token == "" {
		t.Error("a renewal used a token")
	}
}

func TestRevokedAgentIsBlockedOnAnOpenConnection(t *testing.T) {
	ca, q, agents := testenv.NewCA(t), &fakeQueue{}, &fakeAgents{}
	g := newGateway(t, ca, q, agents)
	url := serve(t, ca, g) + "/v1/batches"
	agent, other := client(t, ca, ca, "agent-7", x509.ExtKeyUsageClientAuth), client(t, ca, ca, "agent-8", x509.ExtKeyUsageClientAuth)

	send := func(c *http.Client) (status int, reused bool) {
		t.Helper()
		ctx := httptrace.WithClientTrace(t.Context(), &httptrace.ClientTrace{GotConn: func(i httptrace.GotConnInfo) { reused = i.Reused }})
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(batch(t, "x")))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Encoding", "zstd")
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, resp.Body)
		return resp.StatusCode, reused
	}
	if status, _ := send(agent); status != http.StatusOK {
		t.Fatalf("status %d", status)
	}
	agents.revoke("agent-7")
	if err := g.LoadRevocations(t.Context()); err != nil {
		t.Fatal(err)
	}
	if status, reused := send(agent); status != http.StatusForbidden || !reused {
		t.Errorf("status %d on a connection that was open before: %v", status, reused)
	}
	if status, reused := send(agent); status != http.StatusForbidden || reused {
		t.Errorf("status %d; the connection stayed open: %v", status, reused)
	}
	if status, _ := send(other); status != http.StatusOK || len(q.stored) != 2 {
		t.Errorf("another agent got status %d; %d events stored, want 2", status, len(q.stored))
	}
	// The database fails: the list stays in use.
	agents.err = errors.New("database is down")
	if err := g.LoadRevocations(t.Context()); err == nil {
		t.Error("the failure wasn't reported")
	}
	if status, _ := send(agent); status != http.StatusForbidden {
		t.Errorf("status %d while the database is down", status)
	}
}

// An agent that starts a batch before it is revoked can't finish it afterwards.
func TestRevokedWhileSending(t *testing.T) {
	ca, q, agents := testenv.NewCA(t), &fakeQueue{}, &fakeAgents{}
	g := newGateway(t, ca, q, agents)
	url := serve(t, ca, g) + "/v1/batches"
	body := batch(t, "x")
	reader, writer := io.Pipe()
	go func() {
		defer writer.Close()
		_, _ = writer.Write(body[:len(body)/2])
		// The gateway has let the request in and is reading the body.
		for deadline := time.Now().Add(5 * time.Second); len(g.slots) == 0; time.Sleep(time.Millisecond) {
			if time.Now().After(deadline) {
				t.Error("the gateway never started to read the batch")
				return
			}
		}
		agents.revoke("agent-7")
		if err := g.LoadRevocations(context.Background()); err != nil {
			t.Error(err)
		}
		_, _ = writer.Write(body[len(body)/2:])
	}()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, url, reader)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Encoding", "zstd")
	resp, err := client(t, ca, ca, "agent-7", x509.ExtKeyUsageClientAuth).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || len(q.stored) != 0 {
		t.Errorf("status %d, %d events stored", resp.StatusCode, len(q.stored))
	}
}

func TestRevocationsAreReloadedInTime(t *testing.T) {
	ca := testenv.NewCA(t)
	synctest.Test(t, func(t *testing.T) {
		agents := &fakeAgents{}
		g := newGateway(t, ca, &fakeQueue{}, agents)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go g.WatchRevocations(ctx)
		synctest.Wait()
		agents.revoke("agent-7")
		time.Sleep(15 * time.Second)
		synctest.Wait()
		if !g.revoked.contains("agent-7") {
			t.Error("not blocked after 15 seconds")
		}
	})
}

func TestExpiredCertificateOnAnOpenConnection(t *testing.T) {
	ca := testenv.NewCA(t)
	g := newGateway(t, ca, &fakeQueue{}, &fakeAgents{})
	_, request, err := pki.NewRequest()
	if err != nil {
		t.Fatal(err)
	}
	data, err := ca.Issue("agent-7", request, time.Now().Add(-pki.Lifetime-time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	cert, err := pki.ParseCertificate(data)
	if err != nil {
		t.Fatal(err)
	}
	// TLS refuses such a certificate only when the connection is opened.
	w := httptest.NewRecorder()
	r := &http.Request{TLS: &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{cert}}}}
	g.identified(func(http.ResponseWriter, *http.Request, string) { t.Error("accepted") })(w, r)
	if w.Code != http.StatusUnauthorized {
		t.Errorf("status %d, want 401", w.Code)
	}
}
