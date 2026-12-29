package main

import (
	"bytes"
	"strings"
	"testing"
	"unicode"
)

func TestRun(t *testing.T) {
	for _, tc := range []struct {
		name           string
		args           []string
		code           int
		stdout, stderr string
	}{
		{"version", []string{"version"}, 0, "siem ", ""},
		{"no command", nil, 2, "", "Usage:"},
		{"admin without a command", []string{"admin"}, 2, "", "Usage:"},
		{"incomplete command", []string{"admin", "token"}, 2, "", `unknown command "admin token"`},
		{"token without config", []string{"admin", "token", "create"}, 1, "", "SIEM_GATEWAY_CLIENT_CA_FILE"},
		{"token that lasts too long", []string{"admin", "token", "create", "--ttl", "25h"}, 2, "", "--ttl"},
		{"token that never works", []string{"admin", "token", "create", "--ttl", "0s"}, 2, "", "--ttl"},
		{"revoke nobody", []string{"admin", "agent", "revoke"}, 2, "", "revoke <id>"},
		{"revoke two at once", []string{"admin", "agent", "revoke", "a", "b"}, 2, "", "revoke <id>"},
		{"revoke a wrong ID", []string{"admin", "agent", "revoke", "a b"}, 2, "", "revoke <id>"},
		{"revoke without config", []string{"admin", "agent", "revoke", "a"}, 1, "", "SIEM_POSTGRES_DSN"},
		{"import without a file", []string{"admin", "assets", "import"}, 2, "", "give one CSV file"},
		{"import a missing file", []string{"admin", "assets", "import", "/nonexistent.csv"}, 1, "", "no such file"},
		{"import threats without a feed", []string{"admin", "threats", "import", "import_test.go"}, 1, "", "--feed"},
		{"import a file that isn't CSV", []string{"admin", "threats", "import", "--feed", "f", "import_test.go"}, 1, "", "unknown or repeated column"},
		{"unknown command", []string{"explode"}, 2, "", `unknown command "explode"`},
		{"migrate without config", []string{"migrate"}, 1, "", "SIEM_POSTGRES_DSN"},
		{"migrate with stray argument", []string{"migrate", "now"}, 2, "", `"now"`},
		{"serve without config", []string{"serve"}, 1, "", "SIEM_GATEWAY_CERT_FILE"},
		{"processor needs no certificate", []string{"serve", "--roles=processor"}, 1, "", "SIEM_CLICKHOUSE_ADDR"},
		{"unknown role", []string{"serve", "--roles=gateway,magic"}, 2, "", `unknown role "magic"`},
		{"role from a later phase", []string{"serve", "--roles=detector"}, 2, "", "isn't built yet"},
		{"search unknown field", []string{"admin", "search", "--field", "source_ip=1"}, 2, "", "unknown field"},
		{"search bad value", []string{"admin", "search", "--field", "source.ip=1' OR 1=1"}, 2, "", "not an IP address"},
		{"search bad limit", []string{"admin", "search", "--limit", "0"}, 2, "", "--limit"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			c := cli{lookupEnv: func(string) (string, bool) { return "", false }, stdout: &stdout, stderr: &stderr}
			if code := c.run(t.Context(), tc.args); code != tc.code {
				t.Errorf("exit code = %d, want %d (stderr: %s)", code, tc.code, stderr.String())
			}
			if !strings.Contains(stdout.String(), tc.stdout) {
				t.Errorf("stdout = %q, want it to contain %q", stdout.String(), tc.stdout)
			}
			if !strings.Contains(stderr.String(), tc.stderr) {
				t.Errorf("stderr = %q, want it to contain %q", stderr.String(), tc.stderr)
			}
		})
	}
}

func TestPrintableIsSafeForATerminal(t *testing.T) {
	for in, want := range map[string]string{
		"root":               "root",
		"":                   `""`,
		"two words":          `"two words"`,
		`say "hi"`:           `"say \"hi\""`,
		`back\slash`:         `back\\slash`,
		"\x1b[2Jgone":        `\x1b[2Jgone`,
		"a\nb\rc\x00\x7f":    `a\nb\rc\x00\x7f`,
		"bad\xffbyte":        `bad\xffbyte`,
		"c1\u009bcontrol":    `c1\u009bcontrol`,
		"bidi\u202eoverride": `bidi\u202eoverride`,
		"zero\u200bwidth":    `zero\u200bwidth`,
		"مرحبا":              "مرحبا",
	} {
		got := printable(in)
		if got != want {
			t.Errorf("printable(%q) = %s, want %s", in, got, want)
		}
		for _, r := range got {
			if r != ' ' && !unicode.IsPrint(r) {
				t.Errorf("printable(%q) contains %U", in, r)
			}
		}
	}
}
