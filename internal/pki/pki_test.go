package pki_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"testing"
	"time"

	"sentrix/internal/pki"
	"sentrix/internal/testenv"
)

func request(t *testing.T, template *x509.CertificateRequest, key crypto.Signer) []byte {
	t.Helper()
	der, err := x509.CreateCertificateRequest(rand.Reader, template, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
}

// Invariant 4: whatever the request asks for, the server decides.
func TestIssueTakesOnlyTheKeyFromTheRequest(t *testing.T) {
	ca := testenv.NewCA(t)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	csr := request(t, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: "victim", Organization: []string{"admins"}},
		DNSNames: []string{"siem.example"},
		ExtraExtensions: []pkix.Extension{ // basicConstraints: CA:TRUE
			{Id: []int{2, 5, 29, 19}, Critical: true, Value: []byte{0x30, 0x03, 0x01, 0x01, 0xff}},
		},
	}, key)
	now := time.Now()
	data, err := ca.Issue("agent-7", csr, now)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := pki.ParseCertificate(data)
	if err != nil {
		t.Fatal(err)
	}
	if id, err := pki.AgentID(cert); err != nil || id != "agent-7" {
		t.Errorf("agent ID %q, %v", id, err)
	}
	if !key.PublicKey.Equal(cert.PublicKey) {
		t.Error("the certificate is for another key")
	}
	if cert.IsCA || len(cert.DNSNames) > 0 || len(cert.Subject.Organization) > 0 || cert.KeyUsage != x509.KeyUsageDigitalSignature {
		t.Errorf("the request had an effect: %+v", cert)
	}
	if _, err := cert.Verify(x509.VerifyOptions{Roots: ca.Pool(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Errorf("not valid for an agent: %v", err)
	}
	if _, err := cert.Verify(x509.VerifyOptions{Roots: ca.Pool()}); err == nil {
		t.Error("an agent could pose as the server")
	}
	// The test CA ends within an hour, and no certificate may outlive its CA.
	if !cert.NotAfter.Equal(ca.Certificate.NotAfter) {
		t.Errorf("valid until %s, the CA until %s", cert.NotAfter, ca.Certificate.NotAfter)
	}
	early, err := ca.Issue("agent-7", csr, now.Add(-2*pki.Lifetime))
	if err != nil {
		t.Fatal(err)
	}
	if cert, err = pki.ParseCertificate(early); err != nil || cert.NotAfter.Sub(now.Add(-2*pki.Lifetime)).Round(time.Minute) != 90*24*time.Hour {
		t.Errorf("valid until %s, %v; want 90 days", cert.NotAfter, err)
	}
}

func TestIssueRefuses(t *testing.T) {
	ca := testenv.NewCA(t)
	weak, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	other, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, good, err := pki.NewRequest()
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(good)
	block.Bytes[len(block.Bytes)-1] ^= 1 // breaks the proof that the sender has the key
	for name, csr := range map[string][]byte{
		"nothing":        nil,
		"garbage":        []byte("garbage"),
		"RSA key":        request(t, &x509.CertificateRequest{}, weak),
		"another curve":  request(t, &x509.CertificateRequest{}, other),
		"bad signature":  pem.EncodeToMemory(block),
		"a certificate":  pki.EncodeCertificate(ca.Certificate),
		"truncated data": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: block.Bytes[:40]}),
	} {
		if _, err := ca.Issue("agent-7", csr, time.Now()); !errors.Is(err, pki.ErrBadRequest) {
			t.Errorf("%s: %v, want %v", name, err, pki.ErrBadRequest)
		}
	}
	for _, id := range []string{"", "a b", "../x", "-x", "a\n"} {
		if _, err := ca.Issue(id, good, time.Now()); err == nil {
			t.Errorf("issued a certificate for the ID %q", id)
		}
	}
}

func TestRefusesWrongFiles(t *testing.T) {
	ca, other := testenv.NewCA(t), testenv.NewCA(t)
	cert, key := ca.IssueFiles(t, "gateway", x509.ExtKeyUsageServerAuth)
	if _, err := pki.LoadCA(cert, key); err == nil {
		t.Error("loaded an ordinary certificate as a CA")
	}
	if _, err := pki.LoadCA(ca.File, other.KeyFile); err == nil {
		t.Error("loaded a CA with the key of another one")
	}
	if _, err := pki.IngestTLS(cert, key, other.CA); err == nil {
		t.Error("accepted a server certificate that no agent would trust")
	}
	clientCert, clientKey := ca.IssueFiles(t, "agent-7", x509.ExtKeyUsageClientAuth)
	if _, err := pki.EnrolmentTLS(clientCert, clientKey, ca.CA); err == nil {
		t.Error("accepted an agent's certificate for the server")
	}
}
