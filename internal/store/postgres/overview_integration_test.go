//go:build integration

package postgres_test

import (
	"slices"
	"strings"
	"testing"
	"time"

	"sentrix/internal/store/postgres"
)

func TestOverview(t *testing.T) {
	t.Parallel()
	d, db := newAlerts(t)
	ctx := t.Context()
	if w, err := d.Work(ctx); err != nil || w.Open != 0 || !w.LastRunAt.IsZero() {
		t.Errorf("before any rule ran: %+v, %v", w, err)
	}
	now := time.Now().UTC()
	at := now.Truncate(time.Millisecond)
	add := func(level, status string, risk int, age time.Duration, group ...string) {
		t.Helper()
		a := postgres.Alert{RuleID: ruleID, Title: level + " alert", Level: level, FirstEventAt: at, LastEventAt: at,
			Evidence: []postgres.Evidence{{EventID: strings.Join(append(group, level, status), "/"), Time: at}}}
		for i := 0; i < len(group); i += 2 {
			a.Group = append(a.Group, postgres.GroupValue{Field: group[i], Value: group[i+1]})
		}
		created, err := save(ctx, d, a)
		if err != nil || len(created) != 1 {
			t.Fatalf("%d alerts, %v", len(created), err)
		}
		if _, err := db.ExecContext(ctx, `
			UPDATE alerts SET status = $2, close_reason = CASE $2 WHEN 'closed' THEN 'benign' END, risk_score = $3, created_at = $4 WHERE alert_id = $1`,
			created[0].ID, status, risk, now.Add(-age)); err != nil {
			t.Fatal(err)
		}
	}
	add("high", "new", 65, 0, "host.name", "web-1", "user.name", `o'neil"`)
	add("critical", "investigating", 92, time.Minute, "host.name", "web-1", "source.ip", "203.0.113.7")
	add("low", "new", 21, 3*24*time.Hour, "host.name", "db-1")
	add("critical", "closed", 99, 8*24*time.Hour, "host.name", "gone")

	w, err := d.Work(ctx)
	if err != nil || w.Open != 3 || w.New != 2 || w.Failing != 0 || time.Since(w.LastRunAt) > time.Minute {
		t.Errorf("work: %+v, %v", w, err)
	}
	if err := d.RecordRuleError(ctx, postgres.RuleArchive, "it broke"); err != nil {
		t.Fatal(err)
	}
	if after, err := d.Work(ctx); err != nil || after.Failing != 1 || !after.LastRunAt.Equal(w.LastRunAt) {
		t.Errorf("a health check isn't a run of the rules: %+v, %v", after, err)
	}
	open, err := d.OpenAlerts(ctx)
	if want := []postgres.OpenAlerts{{RuleID: ruleID, Level: "critical", Alerts: 1}, {RuleID: ruleID, Level: "high", Alerts: 1}, {RuleID: ruleID, Level: "low", Alerts: 1}}; err != nil || !slices.Equal(open, want) {
		t.Errorf("open alerts: %+v, %v", open, err)
	}
	hosts, err := d.RiskBy(ctx, "host.name", 5)
	if err != nil || len(hosts) != 2 || hosts[0].Name != "web-1" || hosts[0].Score != 92 || hosts[0].Level != "critical" || hosts[0].Title != "critical alert" ||
		hosts[0].Alerts != 2 || !hosts[0].LastEventAt.Equal(at) || hosts[1].Name != "db-1" {
		t.Errorf("hosts: %+v, %v", hosts, err)
	}
	if users, err := d.RiskBy(ctx, "user.name", 5); err != nil || len(users) != 1 || users[0].Name != `o'neil"` || users[0].Score != 65 {
		t.Errorf("users: %+v, %v", users, err)
	}
	if hosts, err := d.RiskBy(ctx, "host.name", 1); err != nil || len(hosts) != 1 {
		t.Errorf("with a limit: %+v, %v", hosts, err)
	}
	raised, err := d.Raised(ctx, now.Add(-24*time.Hour), 10)
	if err != nil || len(raised) != 2 || raised[0].Level != "critical" || raised[0].RiskScore != 92 || raised[0].Status != postgres.StatusInvestigating || time.Since(raised[0].CreatedAt) < time.Minute {
		t.Errorf("raised: %+v, %v", raised, err)
	}
	days, err := d.AlertsPerDay(ctx, now, 7)
	want := make([]int, 7)
	for _, age := range []time.Duration{0, time.Minute, 3 * 24 * time.Hour} {
		day := now.Truncate(24*time.Hour).Sub(now.Add(-age).Truncate(24*time.Hour)) / (24 * time.Hour)
		want[6-day]++
	}
	if err != nil || len(days) != 1 || !slices.Equal(days[ruleID], want) {
		t.Errorf("alerts per day: %v, want %v, %v", days, want, err)
	}

	// The filter by host.
	for host, want := range map[string]int{"web-1": 2, "db-1": 1, "WEB-1": 0, `o'neil"`: 0, "": 3} {
		q := postgres.AlertQuery{Statuses: []postgres.Status{postgres.StatusNew, postgres.StatusInvestigating}, Host: host, Limit: 10}
		if got, err := d.FindAlerts(ctx, q); err != nil || len(got) != want || want > 0 && got[0].CreatedAt.IsZero() {
			t.Errorf("host %q: %+v, want %d, %v", host, got, want, err)
		}
	}
}

func TestAuditDay(t *testing.T) {
	t.Parallel()
	_, db := newAlerts(t)
	start := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -1)
	for _, e := range []struct {
		actor, action string
		after         time.Duration
	}{
		{"alice", "login", 0}, {"alice", "search", 90 * time.Minute}, {"cli:dev", "agent.token", 24*time.Hour - time.Second}, {"", "login", time.Hour},
		{"bob", "login", -time.Second}, {"bob", "login", 24 * time.Hour},
	} {
		if _, err := db.ExecContext(t.Context(), `INSERT INTO audit_log (at, actor, action) VALUES ($1, $2, $3)`, start.Add(e.after), e.actor, e.action); err != nil {
			t.Fatal(err)
		}
	}
	audit := postgres.NewAudit(db)
	for _, c := range []struct {
		actor, action string
		want          postgres.AuditDay
	}{
		{"", "", postgres.AuditDay{People: 2, Hours: [24]int{0: 1, 1: 2, 23: 1}}},
		{"alice", "", postgres.AuditDay{People: 1, Hours: [24]int{0: 1, 1: 1}}},
		{"", "login", postgres.AuditDay{People: 1, Hours: [24]int{0: 1, 1: 1}}},
		{"' OR 1=1", "", postgres.AuditDay{}},
	} {
		if got, err := audit.Day(t.Context(), start, c.actor, c.action); err != nil || got != c.want {
			t.Errorf("%q %q: %+v, want %+v, %v", c.actor, c.action, got, c.want, err)
		}
	}
}
