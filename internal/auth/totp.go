package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // RFC 6238; authenticator apps support nothing else reliably
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"time"
)

const stepLength = 30 * time.Second

// NewSecret returns a secret for one-time codes.
func NewSecret() []byte {
	secret := make([]byte, 20) // the size of a SHA-1 hash, as RFC 4226 recommends
	_, _ = rand.Read(secret)   // never fails
	return secret
}

// SecretText returns the form of a secret that people type into an app.
func SecretText(secret []byte) string {
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(secret)
}

// SecretURL returns the form of a secret that apps read from a QR code.
func SecretURL(user string, secret []byte) string {
	return "otpauth://totp/Sentrix:" + url.PathEscape(user) + "?issuer=Sentrix&secret=" + SecretText(secret)
}

// CheckCode returns the time step that a code of six digits belongs to. It accepts
// the current step and the ones next to it, because clocks differ. The caller must
// not accept a step twice.
func CheckCode(secret []byte, code string, now time.Time) (step int64, ok bool) {
	current := now.Unix() / int64(stepLength.Seconds())
	for _, s := range []int64{current - 1, current, current + 1} {
		if subtle.ConstantTimeCompare([]byte(codeAt(secret, s)), []byte(code)) == 1 {
			step, ok = s, true
		}
	}
	return step, ok
}

func codeAt(secret []byte, step int64) string {
	mac := hmac.New(sha1.New, secret)
	_ = binary.Write(mac, binary.BigEndian, step) // a hash never fails
	sum := mac.Sum(nil)
	n := binary.BigEndian.Uint32(sum[sum[len(sum)-1]&0xf:]) & 0x7fffffff
	return fmt.Sprintf("%06d", n%1_000_000)
}
