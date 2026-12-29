package pki

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"time"
)

const (
	// Lifetime is how long an agent certificate is valid.
	Lifetime = 90 * 24 * time.Hour
	// clockSkew lets an agent whose clock is a little slow use its certificate
	// at once.
	clockSkew = 5 * time.Minute
)

// ErrBadRequest means that a certificate request can't be accepted.
var ErrBadRequest = errors.New("unacceptable certificate request")

// CA signs agent certificates.
type CA struct {
	Certificate *x509.Certificate
	key         crypto.PrivateKey
}

// LoadCA reads the CA certificate and its key.
func LoadCA(certFile, keyFile string) (*CA, error) {
	pair, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("load CA: %w", err)
	}
	if !pair.Leaf.IsCA || pair.Leaf.KeyUsage&x509.KeyUsageCertSign == 0 {
		return nil, fmt.Errorf("load CA: %s is not a CA certificate", certFile)
	}
	return &CA{Certificate: pair.Leaf, key: pair.PrivateKey}, nil
}

// Pool returns a pool that holds only this CA.
func (ca *CA) Pool() *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(ca.Certificate)
	return pool
}

// Issue signs a client certificate for an agent. It takes nothing from the
// request (PEM) but the public key: not the name, nor any extension.
func (ca *CA) Issue(agentID string, request []byte, now time.Time) (certificate []byte, err error) {
	if !ValidAgentID(agentID) {
		return nil, fmt.Errorf("%q is not a valid agent ID", agentID)
	}
	key, err := requestedKey(request)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrBadRequest, err)
	}
	template := &x509.Certificate{
		Subject:               pkix.Name{CommonName: agentID},
		NotBefore:             now.Add(-clockSkew),
		NotAfter:              now.Add(Lifetime),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	if template.NotAfter.After(ca.Certificate.NotAfter) {
		template.NotAfter = ca.Certificate.NotAfter
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca.Certificate, key, ca.key)
	if err != nil {
		return nil, fmt.Errorf("sign certificate: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: certificateBlock, Bytes: der}), nil
}

// requestedKey checks that the sender of a request has the private key. Agents
// use P-256, so nothing else is accepted, such as a short RSA key.
func requestedKey(request []byte) (*ecdsa.PublicKey, error) {
	block, _ := pem.Decode(request)
	if block == nil || block.Type != requestBlock {
		return nil, errors.New("no PEM certificate request found")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, err
	}
	key, ok := csr.PublicKey.(*ecdsa.PublicKey)
	if !ok || key.Curve != elliptic.P256() {
		return nil, errors.New("the key is not ECDSA P-256")
	}
	return key, csr.CheckSignature()
}

// NewRequest creates a private key and a certificate request for it, in PEM. The
// request names nothing, because the server chooses the agent ID.
func NewRequest() (key *ecdsa.PrivateKey, request []byte, err error) {
	key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("create key: %w", err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		return nil, nil, fmt.Errorf("create certificate request: %w", err)
	}
	return key, pem.EncodeToMemory(&pem.Block{Type: requestBlock, Bytes: der}), nil
}
