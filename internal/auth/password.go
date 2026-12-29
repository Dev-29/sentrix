// Package auth checks passwords and one-time codes.
package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

// The second recommended option of RFC 9106: 64 MiB of memory.
const (
	argonTime    = 3
	argonMemory  = 64 * 1024 // KiB
	argonThreads = 4
	saltBytes    = 16
	keyBytes     = 32
)

const (
	minPassword = 15 // characters; what NIST asks for if there is no second factor
	maxPassword = 256
)

// slots limits how much memory simultaneous logins can take.
var slots = make(chan struct{}, 4)

func derive(password, salt []byte, time, memory uint32, threads uint8, length uint32) []byte {
	slots <- struct{}{}
	defer func() { <-slots }()
	return argon2.IDKey(password, salt, time, memory, threads, length)
}

// HashPassword returns the Argon2id hash of a password in the usual text form,
// which contains the parameters.
func HashPassword(password string) string {
	salt := make([]byte, saltBytes)
	_, _ = rand.Read(salt) // never fails
	key := derive([]byte(password), salt, argonTime, argonMemory, argonThreads, keyBytes)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, argonMemory, argonTime, argonThreads,
		base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(key))
}

// decoy is compared with if there is no such user, so that the answer takes as long.
var decoy = HashPassword(rand.Text())

// CheckPassword reports whether the password belongs to the hash. An empty hash
// belongs to no password, but takes as long to check.
func CheckPassword(hash, password string) bool {
	known := hash != ""
	if !known {
		hash = decoy
	}
	parts := strings.Split(hash, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false
	}
	var version int
	var memory, time uint32
	var threads uint8
	if _, err := fmt.Sscanf(parts[2]+" "+parts[3], "v=%d m=%d,t=%d,p=%d", &version, &memory, &time, &threads); err != nil || version != argon2.Version {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return false
	}
	want, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(want) != keyBytes {
		return false
	}
	return subtle.ConstantTimeCompare(derive([]byte(password), salt, time, memory, threads, keyBytes), want) == 1 && known
}

// NewPassword returns a random password for someone else, who has to change it.
func NewPassword() string { return strings.ToLower(rand.Text()) }

// CheckNewPassword returns an error if a user must not choose this password. Its
// text is for the user.
func CheckNewPassword(user, password string) error {
	different := map[rune]bool{}
	for _, r := range password {
		different[r] = true
	}
	lower := strings.ToLower(password)
	switch {
	case utf8.RuneCountInString(password) < minPassword:
		return fmt.Errorf("the password needs at least %d characters; a few random words are easy to remember", minPassword)
	case len(password) > maxPassword:
		return fmt.Errorf("the password is longer than %d bytes", maxPassword)
	case len(different) < 6:
		return errors.New("the password repeats too few characters")
	case strings.Contains(lower, user) || strings.Contains(lower, "sentrix"):
		return errors.New("the password must not contain the user name or the name of this product")
	}
	return nil
}
