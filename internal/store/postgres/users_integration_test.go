//go:build integration

package postgres_test

import (
	"errors"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"sentrix/internal/store/postgres"
)

func TestUsersAndSessions(t *testing.T) {
	t.Parallel()
	_, db := newAlerts(t)
	users, ctx := postgres.NewUsers(db), t.Context()
	var input postgres.InputError
	for _, name := range []string{"", "Alice", "a b", "-a", "a\x00", "a'--", strings.Repeat("a", 65), "älice"} {
		if err := users.Create(ctx, name, postgres.RoleViewer, "h"); !errors.As(err, &input) {
			t.Errorf("create %q: %v", name, err)
		}
	}
	if err := users.Create(ctx, "alice", "root", "h"); !errors.As(err, &input) {
		t.Errorf("unknown role: %v", err)
	}
	if err := users.Create(ctx, "alice", postgres.RoleAdmin, "h1"); err != nil {
		t.Fatal(err)
	}
	if err := users.Create(ctx, "alice", postgres.RoleViewer, "h2"); !errors.As(err, &input) {
		t.Errorf("create twice: %v", err)
	}
	find := func() postgres.Credentials {
		t.Helper()
		c, err := users.Find(ctx, "ALICE")
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	alice := find()
	if alice.PasswordHash != "h1" || alice.Role != postgres.RoleAdmin || !alice.MustChange || alice.Ready() {
		t.Errorf("alice: %+v", alice)
	}
	if _, err := users.Find(ctx, "bob\x00"); !errors.Is(err, postgres.ErrNoUser) {
		t.Errorf("find bob: %v", err)
	}

	start := func() string {
		t.Helper()
		token, err := users.StartSession(ctx, alice.ID)
		if err != nil || len(token) < 40 {
			t.Fatalf("token %q, %v", token, err)
		}
		return token
	}
	valid := func(what string, token string, want bool) {
		t.Helper()
		u, err := users.Session(ctx, token)
		if err != nil && !errors.Is(err, postgres.ErrNoSession) || (err == nil) != want || want && u.Name != "alice" {
			t.Errorf("%s: %+v, %v; want valid = %v", what, u, err, want)
		}
	}
	one, two := start(), start()
	valid("a session", one, true)
	valid("no token", "", false)
	valid("another token", one[1:]+"A", false)
	var stored int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM sessions WHERE encode(token_hash, 'escape') LIKE '%' || $1 || '%'`, one).Scan(&stored); err != nil || stored != 0 {
		t.Errorf("the token itself is stored: %d, %v", stored, err)
	}
	if err := users.SetPassword(ctx, "alice", "h3", one); err != nil {
		t.Fatal(err)
	}
	valid("the session that changed the password", one, true)
	valid("another session after that", two, false)
	if c := find(); c.MustChange || c.PasswordHash != "h3" || c.Ready() {
		t.Errorf("after the change: %+v", c)
	}
	if err := users.StartTOTP(ctx, "alice", []byte("secret")); err != nil {
		t.Fatal(err)
	}
	if c := find(); c.HasTOTP || string(c.NewTOTPSecret) != "secret" {
		t.Errorf("a secret counts without a first code: %+v", c)
	}
	if err := users.ConfirmTOTP(ctx, "alice", 100, one); err != nil {
		t.Fatal(err)
	}
	if c := find(); !c.HasTOTP || string(c.TOTPSecret) != "secret" || c.NewTOTPSecret != nil || !c.Ready() {
		t.Errorf("after the first code: %+v", c)
	}
	if again, err := users.UseStep(ctx, alice.ID, 100); again || err != nil {
		t.Errorf("the first code works again: %v, %v", again, err)
	}
	var used atomic.Int32
	var wg sync.WaitGroup
	for range 5 {
		wg.Go(func() {
			if fresh, err := users.UseStep(ctx, alice.ID, 101); err != nil {
				t.Error(err)
			} else if fresh {
				used.Add(1)
			}
		})
	}
	wg.Wait()
	if again, err := users.UseStep(ctx, alice.ID, 100); used.Load() != 1 || again || err != nil {
		t.Errorf("one code worked %d times, an older one %v, %v", used.Load(), again, err)
	}

	age := func(column string, d time.Duration) {
		t.Helper()
		if _, err := db.ExecContext(ctx, `UPDATE sessions SET `+column+` = now() - $1 * interval '1 second'`, d.Seconds()); err != nil {
			t.Fatal(err)
		}
	}
	age("last_used_at", postgres.SessionIdle-time.Minute)
	valid("almost idle for too long", one, true)
	var fresh bool
	if err := db.QueryRowContext(ctx, `SELECT bool_and(last_used_at > now() - interval '1 minute') FROM sessions`).Scan(&fresh); err != nil || !fresh {
		t.Errorf("a request doesn't keep the session alive: %v", err)
	}
	age("created_at", postgres.SessionLength-time.Minute)
	valid("almost too old", one, true)
	age("last_used_at", postgres.SessionIdle+time.Minute)
	valid("idle for too long", one, false)
	age("last_used_at", 0)
	age("created_at", postgres.SessionLength+time.Minute)
	valid("too old", one, false)

	one = start()
	if err := users.SetRole(ctx, "alice", postgres.RoleViewer); err != nil {
		t.Fatal(err)
	}
	if u, err := users.Session(ctx, one); err != nil || u.Role != postgres.RoleViewer {
		t.Errorf("a new role in an open session: %+v, %v", u, err)
	}
	if err := users.SetDisabled(ctx, "alice", true); err != nil {
		t.Fatal(err)
	}
	valid("a disabled user", one, false)
	before := one
	one = start()
	valid("a session of a disabled user", one, false)
	if err := users.SetDisabled(ctx, "alice", false); err != nil {
		t.Fatal(err)
	}
	valid("enabled again", one, true)
	valid("a session from before the user was disabled", before, false)
	if err := users.Reset(ctx, "alice", "h4"); err != nil {
		t.Fatal(err)
	}
	valid("after a reset", one, false)
	if c := find(); !c.MustChange || c.HasTOTP || c.PasswordHash != "h4" {
		t.Errorf("after a reset: %+v", c)
	}
	one = start()
	if err := users.EndSession(ctx, one); err != nil {
		t.Fatal(err)
	}
	valid("after the logout", one, false)
	if err := users.SetRole(ctx, "nobody", postgres.RoleViewer); !errors.Is(err, postgres.ErrNoUser) {
		t.Errorf("change nobody: %v", err)
	}
}

func TestAuditLog(t *testing.T) {
	t.Parallel()
	_, db := newAlerts(t)
	audit, ctx := postgres.NewAudit(db), t.Context()
	add := func(address, action, target, result string) int64 {
		t.Helper()
		id, err := audit.Start(ctx, postgres.AuditEntry{Actor: "alice", Address: netip.MustParseAddr(address), Action: action, Target: target, Detail: "zero \x00 \xff"})
		if err == nil && result != "" {
			err = audit.Finish(ctx, id, result)
		}
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	first := add("::ffff:192.0.2.1", postgres.ActionLogin, "alice", postgres.AuditDone)
	add("192.0.2.1", postgres.ActionLogin, "alice", "failed: wrong password")
	add("192.0.2.1", postgres.ActionLogin, "", "failed: no such user")
	add("192.0.2.2", postgres.ActionLogin, "alice", postgres.ResultWrongCode)
	add("192.0.2.1", postgres.ActionLogin, "alice", "") // still running
	add("192.0.2.1", "search", "alice", "failed: x")
	add("192.0.2.1", postgres.ActionLogin, "alice", "refused: too many failed logins")
	if _, err := db.ExecContext(ctx, `
		INSERT INTO audit_log (at, actor, address, action, target, result)
		VALUES (now() - interval '61 seconds', 'alice', '192.0.2.1', 'login', 'alice', 'failed: wrong password')`); err != nil {
		t.Fatal(err)
	}
	add("2001:db8::1", postgres.ActionLogin, "bob", "failed: wrong password")
	add("2001:db8::ffff:1", postgres.ActionLogin, "bob", "failed: wrong password")

	for _, tc := range []struct {
		network, user string
		want          postgres.LoginFailures
	}{
		{"192.0.2.1/32", "alice", postgres.LoginFailures{Address: 3, User: 3, Codes: 1}},
		{"2001:db8::/64", "nobody", postgres.LoginFailures{Address: 2}},
		{"192.0.2.3/32", "", postgres.LoginFailures{}},
	} {
		if got, err := audit.LoginFailures(ctx, netip.MustParsePrefix(tc.network), tc.user, time.Minute); err != nil || got != tc.want {
			t.Errorf("%s, %s: %+v, %v; want %+v", tc.network, tc.user, got, err, tc.want)
		}
	}
	entries, err := audit.Entries(ctx, 0, "", "", 3)
	if err != nil || len(entries) != 3 || entries[0].Target != "bob" || entries[0].Detail != "zero \ufffd \ufffd" || entries[0].Address.String() != "2001:db8::ffff:1" {
		t.Fatalf("entries %+v, %v", entries, err)
	}
	entries, err = audit.Entries(ctx, entries[1].ID, "alice", postgres.ActionLogin, 100)
	if err != nil || len(entries) != 7 || entries[6].ID != first || entries[6].Address.String() != "192.0.2.1" || entries[2].Result != postgres.AuditStarted {
		t.Errorf("entries %+v, %v", entries, err)
	}

	if older, err := audit.Entries(ctx, first, "", "", 100); err != nil || len(older) != 0 {
		t.Errorf("before the first entry: %+v, %v", older, err)
	}

	// The past stays as it is.
	for _, query := range []string{
		`DELETE FROM audit_log`, `TRUNCATE audit_log`, `UPDATE audit_log SET actor = 'bob' WHERE result = 'started'`,
		`UPDATE audit_log SET result = 'done' WHERE result LIKE 'failed%'`, `UPDATE audit_log SET result = 'x', target = 'y' WHERE result = 'started'`,
	} {
		if _, err := db.ExecContext(ctx, query); err == nil {
			t.Errorf("possible: %s", query)
		}
	}
}

func TestFindAlerts(t *testing.T) {
	t.Parallel()
	d, db := newAlerts(t)
	raise(t, d, 25)
	if _, err := db.ExecContext(t.Context(), `UPDATE alerts SET risk_score = alert_id % 4, level = CASE alert_id % 2 WHEN 0 THEN 'low' ELSE 'high' END`); err != nil {
		t.Fatal(err)
	}
	for _, byRisk := range []bool{false, true} {
		q := postgres.AlertQuery{Statuses: []postgres.Status{postgres.StatusNew}, RuleID: ruleID, ByRisk: byRisk, Limit: 4}
		var all []postgres.Alert
		for {
			page, err := d.FindAlerts(t.Context(), q)
			if err != nil {
				t.Fatal(err)
			}
			all = append(all, page...)
			if len(page) < q.Limit {
				break
			}
			q.After = page[len(page)-1]
		}
		if len(all) != 25 {
			t.Errorf("by risk %v: %d alerts, want 25", byRisk, len(all))
		}
		for i := range len(all) - 1 {
			a, b := all[i], all[i+1]
			if ordered := a.ID > b.ID; !byRisk && !ordered || byRisk && (a.RiskScore < b.RiskScore || a.RiskScore == b.RiskScore && !ordered) {
				t.Errorf("by risk %v: #%d (%d) comes before #%d (%d)", byRisk, a.ID, a.RiskScore, b.ID, b.RiskScore)
			}
		}
	}
	for want, q := range map[int]postgres.AlertQuery{
		12: {Statuses: []postgres.Status{postgres.StatusNew}, Level: "low", Limit: 100},
		0:  {Statuses: []postgres.Status{postgres.StatusClosed}, Limit: 100},
	} {
		if got, err := d.FindAlerts(t.Context(), q); err != nil || len(got) != want {
			t.Errorf("%+v: %d alerts, want %d, %v", q, len(got), want, err)
		}
	}
	if got, err := d.FindAlerts(t.Context(), postgres.AlertQuery{Statuses: []postgres.Status{postgres.StatusNew}, RuleID: "x' OR 1=1", Limit: 9}); err != nil || len(got) != 0 {
		t.Errorf("a hostile rule ID: %d alerts, %v", len(got), err)
	}
}
