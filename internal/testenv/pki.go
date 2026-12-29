// Package testenv holds helpers shared by the tests of several packages.
package testenv

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"sentrix/internal/pki"
)

// CA issues certificates for a test, including ones that the real CA never would.
type CA struct {
	*pki.CA
	File, KeyFile string // PEM
	key           *ecdsa.PrivateKey
}

// NewCA creates a certificate authority that is a year old and ends in an hour.
func NewCA(t *testing.T) *CA {
	t.Helper()
	return NewCASince(t, time.Now().AddDate(-1, 0, 0))
}

// NewCASince creates a certificate authority that is valid from start.
func NewCASince(t *testing.T, start time.Time) *CA {
	t.Helper()
	ca := &CA{}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"},
		NotBefore: start, NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	ca.key = newKey(t)
	der, err := x509.CreateCertificate(rand.Reader, template, template, &ca.key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	ca.File, ca.KeyFile = writePEM(t, dir, "ca.pem", "CERTIFICATE", der), writeKey(t, dir, ca.key)
	if ca.CA, err = pki.LoadCA(ca.File, ca.KeyFile); err != nil {
		t.Fatal(err)
	}
	return ca
}

// Client returns a TLS config with a certificate for the common name that trusts
// this CA.
func (ca *CA) Client(t *testing.T, commonName string, usage x509.ExtKeyUsage) *tls.Config {
	t.Helper()
	cert, err := tls.LoadX509KeyPair(ca.IssueFiles(t, commonName, usage))
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: ca.Pool(), Certificates: []tls.Certificate{cert}}
}

// IssueFiles creates a certificate for the common name, valid for localhost and
// 127.0.0.1, and returns the paths of the certificate and its key.
func (ca *CA) IssueFiles(t *testing.T, commonName string, usage x509.ExtKeyUsage) (certFile, keyFile string) {
	t.Helper()
	key := newKey(t)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: commonName},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage},
		DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca.Certificate, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	return writePEM(t, dir, "cert.pem", "CERTIFICATE", der), writeKey(t, dir, key)
}

func writeKey(t *testing.T, dir string, key *ecdsa.PrivateKey) string {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return writePEM(t, dir, "key.pem", "PRIVATE KEY", der)
}

func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func writePEM(t *testing.T, dir, name, kind string, der []byte) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}
