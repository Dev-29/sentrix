// Package pki issues agent certificates, loads certificates and reads the agent
// identity from them.
package pki

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"regexp"
)

const (
	certificateBlock = "CERTIFICATE"
	requestBlock     = "CERTIFICATE REQUEST"
)

var agentID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// ValidAgentID reports whether id can be the common name of an agent certificate.
func ValidAgentID(id string) bool { return agentID.MatchString(id) }

// AgentID returns the agent ID a client certificate was issued for: its common
// name. The caller must have verified the certificate.
func AgentID(cert *x509.Certificate) (string, error) {
	if !ValidAgentID(cert.Subject.CommonName) {
		return "", errors.New("certificate common name is not a valid agent ID")
	}
	return cert.Subject.CommonName, nil
}

// Fingerprint identifies a certificate by all of its bytes.
func Fingerprint(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// ReadCertificate returns the first certificate in a PEM file.
func ReadCertificate(path string) (*x509.Certificate, error) {
	data, err := os.ReadFile(path) //nolint:gosec // the operator chooses the path
	if err != nil {
		return nil, fmt.Errorf("read certificate: %w", err)
	}
	cert, err := ParseCertificate(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return cert, nil
}

// ParseCertificate returns the first certificate in PEM data.
func ParseCertificate(data []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(data)
	if block == nil || block.Type != certificateBlock {
		return nil, errors.New("no PEM certificate found")
	}
	return x509.ParseCertificate(block.Bytes)
}

// EncodeCertificate returns a certificate as PEM.
func EncodeCertificate(cert *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: certificateBlock, Bytes: cert.Raw})
}

// IngestTLS returns the config of the listener for agents. It refuses every
// client without a certificate signed by the CA.
func IngestTLS(certFile, keyFile string, ca *CA) (*tls.Config, error) {
	cert, err := serverCertificate(certFile, keyFile, ca)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    ca.Pool(),
	}, nil
}

// EnrolmentTLS returns the config of the listener for new agents, which have no
// certificate yet. It presents the CA certificate too, so that they can compare
// its fingerprint.
func EnrolmentTLS(certFile, keyFile string, ca *CA) (*tls.Config, error) {
	cert, err := serverCertificate(certFile, keyFile, ca)
	if err != nil {
		return nil, err
	}
	cert.Certificate = [][]byte{cert.Certificate[0], ca.Certificate.Raw}
	return &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}}, nil
}

// serverCertificate loads the gateway's certificate. Agents trust only the CA, so
// one from anywhere else would lock all of them out.
func serverCertificate(certFile, keyFile string, ca *CA) (tls.Certificate, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("load server certificate: %w", err)
	}
	if _, err := cert.Leaf.Verify(x509.VerifyOptions{Roots: ca.Pool()}); err != nil {
		return tls.Certificate{}, fmt.Errorf("the server certificate must be signed by the agents' CA: %w", err)
	}
	return cert, nil
}
