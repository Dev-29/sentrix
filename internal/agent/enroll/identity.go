// Package enroll obtains, stores and renews the agent's client certificate. The
// private key is created here and never leaves the host.
package enroll

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"sentrix/internal/pki"
)

const fileName = "identity.pem"

// ErrNotEnrolled means that this host has no identity yet.
var ErrNotEnrolled = errors.New("this host isn't enrolled yet, run siem-agent enroll")

// Identity is an agent's key and certificate, along with the CA it trusts. It
// never changes; a renewal returns a new one.
type Identity struct {
	AgentID string
	key     *ecdsa.PrivateKey
	cert    *x509.Certificate
	ca      *x509.Certificate
}

// newIdentity checks that the three parts belong together.
func newIdentity(key *ecdsa.PrivateKey, cert, ca *x509.Certificate) (*Identity, error) {
	if !key.PublicKey.Equal(cert.PublicKey) {
		return nil, errors.New("the certificate is for another key")
	}
	id, err := pki.AgentID(cert)
	if err != nil {
		return nil, err
	}
	i := &Identity{AgentID: id, key: key, cert: cert, ca: ca}
	// Checked as of its last moment, not now: an expired certificate is still worth
	// loading, to say so clearly. Its first moment can be before that of a new CA.
	_, err = cert.Verify(x509.VerifyOptions{
		Roots: i.pool(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, CurrentTime: cert.NotAfter,
	})
	if err != nil {
		return nil, fmt.Errorf("the certificate wasn't issued by the CA: %w", err)
	}
	return i, nil
}

func (i *Identity) pool() *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(i.ca)
	return pool
}

// TLS returns a config that identifies the agent and trusts only its CA.
func (i *Identity) TLS() *tls.Config {
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		RootCAs:      i.pool(),
		Certificates: []tls.Certificate{{Certificate: [][]byte{i.cert.Raw}, PrivateKey: i.key, Leaf: i.cert}},
	}
}

// CAFingerprint identifies the CA, and with it the server.
func (i *Identity) CAFingerprint() string { return pki.Fingerprint(i.ca) }

// Expires returns when the certificate ends.
func (i *Identity) Expires() time.Time { return i.cert.NotAfter }

// RenewAt returns when to ask for a new certificate: after two thirds of its
// lifetime, which is 60 of 90 days.
func (i *Identity) RenewAt() time.Time {
	return i.cert.NotBefore.Add(i.cert.NotAfter.Sub(i.cert.NotBefore) * 2 / 3)
}

// Load reads the identity from the agent's state directory. It returns
// ErrNotEnrolled if there is none.
func Load(stateDir string) (*Identity, error) {
	path := filepath.Join(stateDir, fileName)
	data, err := os.ReadFile(path) //nolint:gosec // the operator chooses the directory
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ErrNotEnrolled
	}
	if err != nil {
		return nil, fmt.Errorf("read identity: %w", err)
	}
	i, err := parse(data)
	if err != nil {
		return nil, fmt.Errorf("%s is damaged: %w", path, err)
	}
	return i, nil
}

func parse(data []byte) (*Identity, error) {
	keyBlock, rest := pem.Decode(data)
	certBlock, rest := pem.Decode(rest)
	caBlock, _ := pem.Decode(rest)
	if keyBlock == nil || certBlock == nil || caBlock == nil {
		return nil, errors.New("it must hold a key and two certificates")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	if err != nil {
		return nil, err
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("the key is not an ECDSA key")
	}
	cert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return nil, err
	}
	ca, err := x509.ParseCertificate(caBlock.Bytes)
	if err != nil {
		return nil, err
	}
	return newIdentity(key, cert, ca)
}

// Save writes the identity to the state directory, readable only by its owner. It
// replaces the file in one step, so that a crash leaves either the old identity or
// the new one.
func (i *Identity) Save(stateDir string) error {
	der, err := x509.MarshalPKCS8PrivateKey(i.key)
	if err != nil {
		return fmt.Errorf("save identity: %w", err)
	}
	data := bytes.Join([][]byte{
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}),
		pki.EncodeCertificate(i.cert), pki.EncodeCertificate(i.ca),
	}, nil)
	if err := replaceFile(filepath.Join(stateDir, fileName), data); err != nil {
		return fmt.Errorf("save identity: %w", err)
	}
	return nil
}

func replaceFile(path string, data []byte) (err error) {
	f, err := os.CreateTemp(filepath.Dir(path), fileName+".*") // mode 0600
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = f.Close()
			_ = os.Remove(f.Name())
		}
	}()
	if _, err := f.Write(data); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(f.Name(), path); err != nil {
		return err
	}
	return syncDir(filepath.Dir(path))
}
