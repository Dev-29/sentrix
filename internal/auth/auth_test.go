package auth

import (
	"strings"
	"testing"
	"time"
)

func TestPasswords(t *testing.T) {
	hash := HashPassword("correct horse battery")
	if !strings.HasPrefix(hash, "$argon2id$v=19$m=65536,t=3,p=4$") || hash == HashPassword("correct horse battery") {
		t.Errorf("hash %s", hash)
	}
	if !CheckPassword(hash, "correct horse battery") {
		t.Error("the right password is refused")
	}
	for _, password := range []string{"", "Correct horse battery", "correct horse battery "} {
		if CheckPassword(hash, password) {
			t.Errorf("%q is accepted", password)
		}
	}
	for _, bad := range []string{"", "x", "$argon2id$v=19$m=65536,t=3,p=4$$", "$argon2i" + hash[len("$argon2id"):], strings.Replace(hash, "v=19", "v=16", 1), hash[:len(hash)-4]} {
		if CheckPassword(bad, "correct horse battery") {
			t.Errorf("hash %q accepts the password", bad)
		}
	}
}

// Whoever finds the password behind the decoy still isn't a user.
func TestDecoyIsNobodysPassword(t *testing.T) {
	old := decoy
	defer func() { decoy = old }()
	decoy = HashPassword("correct horse battery")
	if CheckPassword("", "correct horse battery") {
		t.Error("a user without a password can log in")
	}
}

// The answer for an unknown user must not come sooner.
func TestUnknownUserTakesAsLong(t *testing.T) {
	hash := HashPassword("correct horse battery")
	fastest := func(hash string) time.Duration {
		best := time.Hour
		for range 5 {
			start := time.Now()
			CheckPassword(hash, "wrong")
			best = min(best, time.Since(start))
		}
		return best
	}
	known, unknown := fastest(hash), fastest("")
	if unknown < known/2 || known < time.Millisecond {
		t.Errorf("%s for a known user, %s for an unknown one", known, unknown)
	}
}

func TestNewPasswords(t *testing.T) {
	for password, ok := range map[string]bool{
		"four random words here": true, "ünïcödé pässwörd": true, NewPassword(): true,
		"14 characters!": false, "aaaaaaaaaaaaaaaaaaaa": false, "abcabcabcabcabcabc": false,
		"alice and her cat 7": false, "ALICE and her cat 7": false, "Sentrix is a nice SIEM": false, strings.Repeat("abcdefgh", 33): false,
	} {
		if err := CheckNewPassword("alice", password); (err == nil) != ok {
			t.Errorf("%q: %v, want accepted = %v", password, err, ok)
		}
	}
}

// The values are from appendix B of RFC 6238, shortened to six digits.
func TestCodes(t *testing.T) {
	secret := []byte("12345678901234567890")
	for at, code := range map[int64]string{59: "287082", 1111111109: "081804", 1111111111: "050471", 1234567890: "005924", 2000000000: "279037", 20000000000: "353130"} {
		now := time.Unix(at, 0)
		for _, d := range []time.Duration{-30 * time.Second, 0, 30 * time.Second} {
			if step, ok := CheckCode(secret, code, now.Add(d)); !ok || step != at/30 {
				t.Errorf("code of %d at %s: step %d, %v", at, d, step, ok)
			}
		}
		for _, d := range []time.Duration{-60 * time.Second, 60 * time.Second} {
			if _, ok := CheckCode(secret, code, now.Add(d)); ok && at > 60 { // there is no time before 1970
				t.Errorf("code of %d is still accepted after %s", at, d)
			}
		}
	}
	for _, code := range []string{"", "28708", "2870820", "287083", " 287082"} {
		if _, ok := CheckCode(secret, code, time.Unix(59, 0)); ok {
			t.Errorf("code %q is accepted", code)
		}
	}
	if u := SecretURL("alice", secret); u != "otpauth://totp/Sentrix:alice?issuer=Sentrix&secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" {
		t.Error(u)
	}
}
