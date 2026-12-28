// Package pki loads certificates and reads the agent identity from them.
package pki

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"regexp"
)

var agentID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// AgentID returns the agent ID a client certificate was issued for: its common
// name. The caller must have verified the certificate.
func AgentID(cert *x509.Certificate) (string, error) {
	if !agentID.MatchString(cert.Subject.CommonName) {
		return "", errors.New("certificate common name is not a valid agent ID")
	}
	return cert.Subject.CommonName, nil
}

// ServerTLS returns a config that refuses every client without a certificate
// signed by the CA in clientCAFile.
func ServerTLS(certFile, keyFile, clientCAFile string) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("load server certificate: %w", err)
	}
	pool, err := loadPool(clientCAFile)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    pool,
	}, nil
}

// ClientTLS returns a config that trusts only the CA in caFile, along with the
// agent ID from the client certificate.
func ClientTLS(certFile, keyFile, caFile string) (*tls.Config, string, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, "", fmt.Errorf("load agent certificate: %w", err)
	}
	id, err := AgentID(cert.Leaf)
	if err != nil {
		return nil, "", err
	}
	pool, err := loadPool(caFile)
	if err != nil {
		return nil, "", err
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		RootCAs:      pool,
	}, id, nil
}

func loadPool(path string) (*x509.CertPool, error) {
	pem, err := os.ReadFile(path) //nolint:gosec // the operator chooses the path
	if err != nil {
		return nil, fmt.Errorf("read CA certificate: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("%s holds no PEM certificate", path)
	}
	return pool, nil
}
