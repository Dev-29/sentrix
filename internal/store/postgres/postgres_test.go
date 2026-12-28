package postgres

import (
	"strings"
	"testing"
)

// The error reaches the logs, so it must not carry the password.
func TestOpenDBErrorHidesPassword(t *testing.T) {
	for _, dsn := range []string{
		"postgres://siem:hunter2@127.0.0.1:notaport/siem",
		"host=127.0.0.1 port=notaport user=siem password=hunter2",
	} {
		_, err := OpenDB(dsn)
		if err == nil {
			t.Fatalf("want an error for %q", dsn)
		}
		if strings.Contains(err.Error(), "hunter2") {
			t.Errorf("error leaks the password: %v", err)
		}
	}
}
