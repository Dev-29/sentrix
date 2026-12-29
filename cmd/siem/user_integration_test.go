//go:build integration

package main

import (
	"bytes"
	"errors"
	"log/slog"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"testing"

	"sentrix/internal/auth"
	"sentrix/internal/store"
	"sentrix/internal/store/postgres"
	"sentrix/internal/testenv"
)

func TestCommandsAreAudited(t *testing.T) {
	t.Parallel()
	cfg := testenv.Databases(t)
	if _, err := store.Migrate(t.Context(), cfg, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	db, err := postgres.OpenDB(cfg.Postgres.DSN)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	users, audit := postgres.NewUsers(db), postgres.NewAudit(db)
	me, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	write := func(name, text string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	run := func(want int, args ...string) (stdout, stderr string) {
		t.Helper()
		var out, errs bytes.Buffer
		c := cli{stdout: &out, stderr: &errs, lookupEnv: func(name string) (string, bool) {
			v, ok := map[string]string{"SIEM_POSTGRES_DSN": cfg.Postgres.DSN}[name]
			return v, ok
		}}
		if code := c.run(t.Context(), args); code != want {
			t.Fatalf("%q: exit code %d, want %d: %s", args, code, want, &errs)
		}
		return out.String(), errs.String()
	}
	audited := func(action, target, detail, result string) {
		t.Helper()
		entries, err := audit.Entries(t.Context(), 0, "", "", 1)
		if err != nil || len(entries) != 1 {
			t.Fatalf("audit log: %v, %v", entries, err)
		}
		e := entries[0]
		if e.Actor != "cli:"+me.Username || e.Address.IsValid() || e.Action != action || e.Target != target || !strings.Contains(e.Detail, detail) || !strings.HasPrefix(e.Result, result) {
			t.Errorf("audit log: %+v, want %s %s %q %s", e, action, target, detail, result)
		}
	}
	find := func() postgres.Credentials {
		t.Helper()
		c, err := users.Find(t.Context(), "eve")
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	password := func(out string) string { return strings.TrimSpace(strings.TrimPrefix(out, "Password: ")) }

	out, _ := run(0, "admin", "user", "create", "Eve", "--role", "admin")
	audited("user.create", "eve", "admin", "done")
	if c := find(); !auth.CheckPassword(c.PasswordHash, password(out)) || c.Role != postgres.RoleAdmin || !c.MustChange {
		t.Errorf("eve: %+v with %q", c, out)
	}
	_, errs := run(1, "admin", "user", "create", "eve", "--role", "admin")
	audited("user.create", "eve", "admin", "failed: there is a user named eve already")
	if !strings.Contains(errs, "already") {
		t.Errorf("stderr: %s", errs)
	}
	run(1, "admin", "user", "create", "bob", "--role", "root")
	run(0, "admin", "user", "role", "eve", "--role", "viewer")
	audited("user.role", "eve", "viewer", "done")
	run(0, "admin", "user", "disable", "eve")
	audited("user.disable", "eve", "", "done")
	if list, _ := run(0, "admin", "user", "list"); list != "eve role=viewer state=disabled codes=false\n" {
		t.Errorf("list: %q", list)
	}
	run(0, "admin", "user", "enable", "eve")
	audited("user.enable", "eve", "", "done")
	out, _ = run(0, "admin", "user", "reset", "eve")
	audited("user.reset", "eve", "", "done")
	if c := find(); !auth.CheckPassword(c.PasswordHash, password(out)) || !c.DisabledAt.IsZero() || c.Role != postgres.RoleViewer {
		t.Errorf("eve: %+v with %q", c, out)
	}
	run(1, "admin", "user", "disable", "nobody")
	audited("user.disable", "nobody", "", "failed: no user has this name")

	const ruleID = "8b0cfeba-ac59-4c59-ac88-a53827af4506"
	run(0, "admin", "rule", "import", "../../rules/native/ssh_brute_force.yml")
	audited("rule.save", "", "1 rules: SSH brute force", "done")
	run(0, "admin", "rule", "disable", strings.ToUpper(ruleID))
	audited("rule.disable", ruleID, "", "done")
	run(0, "admin", "rule", "enable", ruleID)
	audited("rule.enable", ruleID, "", "done")
	run(0, "admin", "suppression", "add", "--rule", ruleID, "--condition", "source.ip: 10.0.0.5", "--owner", "ana", "--reason", "scanner", "--days", "3")
	audited("suppression.add", ruleID, "3 days; ana; scanner; source.ip: 10.0.0.5", "done")
	run(0, "admin", "suppression", "end", "1")
	audited("suppression.end", "1", "", "done")
	run(1, "admin", "alert", "investigate", "7", "--by", "ana")
	audited("alert.investigate", "7", "as ana", "failed: no alert has this ID")
	run(1, "admin", "alert", "close", "7", "--reason", "benign")
	audited("alert.close", "7", "benign", "failed: no alert")
	run(1, "admin", "alert", "note", "7", "--text", "x")
	audited("alert.note", "7", "", "failed: no alert")
	run(1, "admin", "agent", "revoke", "a-1")
	audited("agent.revoke", "a-1", "", "failed: no agent")
	run(0, "admin", "assets", "import", write("assets.csv", "host_name,criticality\nweb-1,high\n"))
	audited("assets.import", "", "1 assets", "done")
	run(0, "admin", "threats", "import", "--feed", "f", write("threats.csv", "indicator\n203.0.113.7\n"))
	audited("indicators.import", "f", "1 indicators", "done")
	certFile, _ := testenv.NewCA(t).IssueFiles(t, "x", 0)
	c := cli{stdout: &bytes.Buffer{}, stderr: os.Stderr, lookupEnv: func(name string) (string, bool) {
		v, ok := map[string]string{"SIEM_POSTGRES_DSN": cfg.Postgres.DSN, "SIEM_GATEWAY_CLIENT_CA_FILE": certFile}[name]
		return v, ok
	}}
	if code := c.run(t.Context(), []string{"admin", "token", "create", "--ttl", "5m"}); code != 0 {
		t.Fatalf("exit code %d", code)
	}
	audited("agent.token", "", "5m0s", "done")

	// What can't be recorded doesn't happen.
	if _, err := db.ExecContext(t.Context(), `ALTER TABLE audit_log RENAME TO gone`); err != nil {
		t.Fatal(err)
	}
	run(1, "admin", "user", "create", "zoe", "--role", "admin")
	if _, err := users.Find(t.Context(), "zoe"); !errors.Is(err, postgres.ErrNoUser) {
		t.Errorf("a user was created without a trace: %v", err)
	}
}
