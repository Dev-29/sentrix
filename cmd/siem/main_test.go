package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
	"unicode"

	"golang.org/x/sync/errgroup"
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
		{"package for no system", []string{"admin", "agent", "package"}, 2, "", "linux or windows"},
		{"package without config", []string{"admin", "agent", "package", "linux"}, 1, "", "SIEM_GATEWAY_CERT_FILE"},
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
		{"syslog without config", []string{"serve", "--roles=syslog"}, 1, "", "SIEM_NATS_URL"},
		{"browsers need a certificate", []string{"serve", "--roles=api"}, 1, "", "SIEM_API_CERT_FILE"},
		{"create nobody", []string{"admin", "user", "create", "--role", "admin"}, 2, "", "give the name of a user"},
		{"create a user without a role", []string{"admin", "user", "create", "eve"}, 2, "", "--role is required"},
		{"change to no role", []string{"admin", "user", "role", "eve"}, 2, "", "--role is required"},
		{"create a user without config", []string{"admin", "user", "create", "eve", "--role", "admin"}, 1, "", "SIEM_POSTGRES_DSN"},
		{"reset nobody", []string{"admin", "user", "reset"}, 2, "", "give the name of a user"},
		{"detector needs the queue", []string{"serve", "--roles=detector"}, 1, "", "SIEM_NATS_URL"},
		{"import no rules", []string{"admin", "rule", "import"}, 2, "", "give rule files"},
		{"import missing rules", []string{"admin", "rule", "import", "/nonexistent"}, 1, "", "no such file"},
		{"import a folder without rules", []string{"admin", "rule", "import", "."}, 1, "", "no .yml files"},
		{"import something else as a rule", []string{"admin", "rule", "import", "main.go"}, 1, "", "main.go: "},
		{"rules without config", []string{"admin", "rule", "import", "../../rules"}, 1, "", "SIEM_POSTGRES_DSN"},
		{"enable no rule", []string{"admin", "rule", "enable"}, 2, "", "give the ID of a rule"},
		{"test a rule without events", []string{"admin", "rule", "test", "r.yml"}, 2, "", "--events is required"},
		{"test a missing rule", []string{"admin", "rule", "test", "r.yml", "--events", "e"}, 1, "", "r.yml"},
		{"test a rule without config", []string{"admin", "rule", "test", "--events",
			"../../test/testdata/rules/web_scan.match.ndjson", "../../rules/native/web_scan.yml"}, 1, "", "SIEM_CLICKHOUSE_ADDR"},
		{"show no alert", []string{"admin", "alert", "show"}, 2, "", "give the number of an alert"},
		{"show a wrong alert", []string{"admin", "alert", "show", "x"}, 2, "", "whole number"},
		{"list alerts with a wrong status", []string{"admin", "alert", "list", "--status", "old"}, 2, "", "--status"},
		{"investigate no alert", []string{"admin", "alert", "investigate"}, 2, "", "give the number of an alert"},
		{"investigate without config", []string{"admin", "alert", "investigate", "#1"}, 1, "", "SIEM_POSTGRES_DSN"},
		{"close without a reason", []string{"admin", "alert", "close", "1"}, 2, "", "--reason must be one of"},
		{"close with a wrong reason", []string{"admin", "alert", "close", "1", "--reason", "boring"}, 2, "", "--reason must be one of"},
		{"an empty note", []string{"admin", "alert", "note", "1"}, 2, "", "--text is required"},
		{"suppress without an owner", []string{"admin", "suppression", "add", "--rule", "r", "--condition", "user.name: a", "--reason", "x", "--days", "1"}, 2, "", "--owner"},
		{"suppress without an end", []string{"admin", "suppression", "add", "--rule", "r", "--condition", "user.name: a", "--reason", "x", "--owner", "a"}, 2, "", "--days"},
		{"suppress with a wrong condition", []string{"admin", "suppression", "add", "--rule", "r", "--condition", "user: a", "--reason", "x", "--owner", "a", "--days", "1"}, 1, "", "unknown field"},
		{"suppress everything", []string{"admin", "suppression", "add", "--rule", "r", "--condition", "user.name: '*'", "--reason", "x", "--owner", "a", "--days", "1"}, 1, "", "fits everything"},
		{"suppress without config", []string{"admin", "suppression", "add", "--rule", "r", "--condition", "user.name: a", "--reason", "x", "--owner", "a", "--days", "1"}, 1, "", "SIEM_POSTGRES_DSN"},
		{"end no suppression", []string{"admin", "suppression", "end"}, 2, "", "give the number of a suppression"},
		{"list too many alerts", []string{"admin", "alert", "list", "--limit", "0"}, 2, "", "--limit"},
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

func TestReadRules(t *testing.T) {
	rules, err := readRules([]string{"../../rules"})
	if err != nil || len(rules) != 94 {
		t.Fatalf("read %d rules, %v; want the 94 starter rules", len(rules), err)
	}
	if r := rules[0]; r.ID == "" || r.Title == "" || r.Level == "" || r.Format != "native" || !strings.Contains(r.Source, r.Title) {
		t.Errorf("first rule: %+v", r)
	}

	dir := t.TempDir()
	write := func(name, content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("a.yml", rules[0].Source)
	write("b.yaml", rules[0].Source)
	write("c.yml", "title: \"\\e[2J\"\nid: [\"\\e[2J\"]\ntype: threshold\n")
	write("notes.txt", "no rule")
	rules, err = readRules([]string{dir})
	if err == nil || len(rules) != 1 {
		t.Fatalf("got %d rules and %v, want errors for b.yaml and c.yml", len(rules), err)
	}
	for _, want := range []string{"b.yaml: has the same id as ", "c.yml: "} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the error doesn't say %q: %v", want, err)
		}
	}
	var stderr bytes.Buffer
	cli{lookupEnv: os.LookupEnv, stderr: &stderr}.newCommand("x").fail(err)
	if strings.Contains(stderr.String(), "\x1b") || strings.Count(stderr.String(), "\n") < 2 {
		t.Errorf("the error isn't safe or readable: %q", stderr.String())
	}
}

func TestNameBehindSudo(t *testing.T) {
	root, alice := &user.User{Uid: "0", Username: "root"}, &user.User{Uid: "1000", Username: "alice"}
	for _, c := range []struct {
		user           *user.User
		sudoUser, want string
	}{{root, "alice", "alice"}, {root, "", "root"}, {alice, "", "alice"}, {alice, "bob", "alice"}} {
		if got := behindSudo(c.user, c.sudoUser); got != c.want {
			t.Errorf("%s with SUDO_USER=%q is %q, want %q", c.user.Username, c.sudoUser, got, c.want)
		}
	}
}

// A part that can't listen stops the ones that are still starting. Only its error
// tells what to do.
func TestStartErrorNamesTheCause(t *testing.T) {
	inUse, missing := errors.New("address already in use"), errors.New("no such file")
	group, failed := errgroup.WithContext(t.Context())
	group.Go(func() error { return inUse })
	<-failed.Done()
	for _, tc := range []struct {
		name      string
		ctx       context.Context
		err, want error
	}{
		{"stopped by another part", failed, fmt.Errorf("load revoked agents: %w", context.Canceled), inUse},
		{"its own error", failed, missing, missing},
		{"nothing else failed", t.Context(), missing, missing},
	} {
		if got := startError(tc.ctx, tc.err); !errors.Is(got, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}

// siem-admin names the installed settings in SIEM_CONFIG. Without them, a command would
// take the defaults, such as a gateway that only this computer reaches.
func TestSettingsFromTheEnvironment(t *testing.T) {
	path := filepath.Join(t.TempDir(), "siem.json")
	if err := os.WriteFile(path, []byte(`{"gateway": {"addr": ":8443"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	c := cli{stderr: &bytes.Buffer{}, lookupEnv: func(name string) (string, bool) { return path, name == "SIEM_CONFIG" }}
	for _, tc := range []struct {
		args []string
		want string
	}{{nil, ":8443"}, {[]string{"--config", ""}, "127.0.0.1:8443"}} {
		cmd := c.newCommand("x")
		if !cmd.parse(tc.args) {
			t.Fatal("the flags are refused")
		}
		if cfg, _, err := cmd.load(); err != nil || cfg.Gateway.Addr != tc.want {
			t.Errorf("%q: gateway.addr is %q, want %q (%v)", tc.args, cfg.Gateway.Addr, tc.want, err)
		}
	}
}
