package envelope

import (
	"encoding/json/v2"
	"fmt"
	"io"
)

// MaxEnrolment is the largest enrolment or renewal message, in bytes.
const MaxEnrolment = 16 << 10

// CertificateRequest asks for an agent certificate. A new agent sends a token. An
// agent that renews its certificate is known by its current one.
type CertificateRequest struct {
	Token string `json:"token,omitzero"`
	CSR   string `json:"csr"` // PEM
}

// CertificateResponse is the answer to a CertificateRequest.
type CertificateResponse struct {
	Certificate string `json:"certificate"` // PEM
}

// DecodeCertificateRequest reads a request from an untrusted client. Errors wrap
// ErrMalformed and don't quote the token.
func DecodeCertificateRequest(body io.Reader) (CertificateRequest, error) {
	var r CertificateRequest
	if err := json.UnmarshalRead(io.LimitReader(body, MaxEnrolment), &r); err != nil {
		return CertificateRequest{}, fmt.Errorf("%w: not a valid certificate request", ErrMalformed)
	}
	return r, nil
}
