//go:build integration

package postgres_test

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"sentrix/internal/store"
	"sentrix/internal/store/postgres"
	"sentrix/internal/testenv"
)

const ruleID = "11111111-2222-4333-8444-555555555555"

// newAlerts returns a database with one rule.
func newAlerts(t *testing.T, channels ...string) (*postgres.Detections, *sql.DB) {
	t.Helper()
	cfg := testenv.Databases(t)
	if _, err := store.Migrate(t.Context(), cfg, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	db, err := postgres.OpenDB(cfg.Postgres.DSN)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	d := postgres.NewDetections(db, channels...)
	if _, err := d.ImportRules(t.Context(), []postgres.Rule{{ID: ruleID, Format: "native", Title: "T", Level: "high", Source: "x"}}); err != nil {
		t.Fatal(err)
	}
	return d, db
}

// save stores matches of one rule as a run of the detector does.
func save(ctx context.Context, d *postgres.Detections, found ...postgres.Alert) (created []postgres.Alert, err error) {
	rules, err := d.Rules(ctx)
	if err != nil {
		return nil, err
	}
	for _, r := range rules {
		if r.ID == found[0].RuleID {
			return d.SaveRun(ctx, r.ID, r.Checkpoint, r.Checkpoint.Add(time.Millisecond), found)
		}
	}
	return nil, postgres.ErrNoRule
}

// raise stores n alerts of different groups.
func raise(t *testing.T, d *postgres.Detections, n int) []postgres.Alert {
	t.Helper()
	var found []postgres.Alert
	at := time.Now().Truncate(time.Millisecond)
	for i := range n {
		name := fmt.Sprintf("user-%d", i)
		found = append(found, postgres.Alert{
			RuleID: ruleID, Title: "T", Level: "high", Group: []postgres.GroupValue{{Field: "user.name", Value: name}},
			FirstEventAt: at, LastEventAt: at, Evidence: []postgres.Evidence{{EventID: name, Time: at}},
		})
	}
	created, err := save(t.Context(), d, found...)
	if err != nil || len(created) != n {
		t.Fatalf("created %d alerts, want %d: %v", len(created), n, err)
	}
	return created
}

// Events can arrive late. They belong to the alert that is nearest in time, and an
// alert never becomes less important.
func TestLaterMatches(t *testing.T) {
	t.Parallel()
	d, _ := newAlerts(t)
	start := time.Now().Add(-5 * time.Hour).Truncate(time.Millisecond)
	for i, tc := range []struct {
		minute      int
		criticality string
		threat      bool
		want        string // "events risk first-last minute" of each alert, oldest first
	}{
		{0, "critical", true, "1 60 0-0"},
		{90, "", false, "1 60 0-0, 1 25 90-90"},
		{35, "", false, "2 60 0-35, 1 25 90-90"},
		{85, "high", false, "2 60 0-35, 2 35 85-90"},
		{80, "low", true, "2 60 0-35, 3 50 80-90"},
		{75, "medium", false, "2 60 0-35, 4 50 75-90"},
	} {
		at := start.Add(time.Duration(tc.minute) * time.Minute)
		if _, err := save(t.Context(), d, postgres.Alert{
			RuleID: ruleID, Title: "T", Level: "low", Group: []postgres.GroupValue{{Field: "user.name", Value: "a"}},
			FirstEventAt: at, LastEventAt: at, AssetCriticality: tc.criticality, ThreatMatch: tc.threat,
			Evidence: []postgres.Evidence{{EventID: fmt.Sprint("event-", i), Time: at}},
		}); err != nil {
			t.Fatal(err)
		}
		all, err := d.Alerts(t.Context(), 10, postgres.StatusNew)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, a := range slices.Backward(all) {
			got = append(got, fmt.Sprintf("%d %d %.0f-%.0f", a.Events, a.RiskScore, a.FirstEventAt.Sub(start).Minutes(), a.LastEventAt.Sub(start).Minutes()))
		}
		if strings.Join(got, ", ") != tc.want {
			t.Errorf("after the event of minute %d: alerts %q, want %q", tc.minute, got, tc.want)
		}
	}
}

// Two rules can find the same events. Each has its own alert.
func TestRulesDontShareAlerts(t *testing.T) {
	t.Parallel()
	d, _ := newAlerts(t)
	const other = "22222222-2222-4333-8444-555555555555"
	if _, err := d.ImportRules(t.Context(), []postgres.Rule{{ID: other, Format: "native", Title: "U", Level: "low", Source: "x"}}); err != nil {
		t.Fatal(err)
	}
	a := raise(t, d, 1)[0]
	a.RuleID = other
	for i, want := range []int{1, 0} {
		if created, err := save(t.Context(), d, a); err != nil || len(created) != want {
			t.Errorf("run %d of the other rule: %d new alerts, want %d: %v", i+1, len(created), want, err)
		}
	}
}

// A closed or suppressed alert that is full doesn't know the events it had no room
// for. Those after its end are news even if a match can't list them either.
func TestEventsAfterAFullAlert(t *testing.T) {
	t.Parallel()
	for _, suppressed := range []bool{false, true} {
		t.Run(fmt.Sprint("suppressed ", suppressed), func(t *testing.T) { testFullAlert(t, suppressed) })
	}
}

func testFullAlert(t *testing.T, suppressed bool) {
	t.Parallel()
	d, _ := newAlerts(t)
	at := time.Now().Add(-time.Hour).Truncate(time.Millisecond)
	match := postgres.Alert{
		RuleID: ruleID, Title: "T", Level: "high", Group: []postgres.GroupValue{{Field: "user.name", Value: "a"}},
		FirstEventAt: at, LastEventAt: at.Add(2 * time.Second), EvidenceTruncated: true,
	}
	for i := range 1000 {
		match.Evidence = append(match.Evidence, postgres.Evidence{EventID: fmt.Sprint("event-", i), Time: at.Add(time.Duration(i) * time.Millisecond)})
	}
	run := func(what string, want int) (created []postgres.Alert) {
		t.Helper()
		created, err := save(t.Context(), d, match)
		if err != nil || len(created) != want {
			t.Fatalf("%s: %d new alerts, want %d: %v", what, len(created), want, err)
		}
		return created
	}
	if suppressed {
		id, err := d.AddSuppression(t.Context(), postgres.Suppression{RuleID: ruleID, Condition: "x", Owner: "a", Reason: "b", ExpiresAt: time.Now().Add(time.Hour)})
		if err != nil {
			t.Fatal(err)
		}
		match.SuppressionID = id
		run("while it is suppressed", 1)
		match.SuppressionID = 0 // the suppression has ended
	} else {
		id := run("the first time", 1)[0].ID
		if err := errors.Join(d.Investigate(t.Context(), id, "a"), d.Close(t.Context(), id, "benign", "a", "")); err != nil {
			t.Fatal(err)
		}
	}
	run("the same events", 0)
	match.LastEventAt = match.LastEventAt.Add(time.Second)
	run("more events after them", 1)
}

// While an analyst closes an alert, the detector waits. The new event then belongs
// to a new alert, because nobody would look at it in the closed one.
func TestDetectorWaitsForAnalyst(t *testing.T) {
	t.Parallel()
	d, db := newAlerts(t)
	a := raise(t, d, 1)[0]
	closing, err := db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer closing.Rollback() // does nothing after a commit
	if _, err := closing.ExecContext(t.Context(), `UPDATE alerts SET status = 'closed', close_reason = 'benign' WHERE alert_id = $1`, a.ID); err != nil {
		t.Fatal(err)
	}
	var created []postgres.Alert
	saved := make(chan error, 1)
	go func() {
		next := a
		next.Evidence = []postgres.Evidence{{EventID: "another", Time: a.LastEventAt}}
		var err error
		created, err = save(t.Context(), d, next)
		saved <- err
	}()
	testenv.Eventually(t, 20*time.Second, "the detector waits", func() bool {
		var waiting int
		err := db.QueryRowContext(t.Context(), `
			SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'`).Scan(&waiting)
		return err == nil && waiting == 1
	})
	if err := closing.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := <-saved; err != nil {
		t.Fatal(err)
	}
	old, err := d.Alert(t.Context(), a.ID)
	if err != nil || old.Events != 1 || len(created) != 1 {
		t.Errorf("%d new alerts, the closed one has %d events, want 1 and 1: %v", len(created), old.Events, err)
	}
}

func TestLifecycle(t *testing.T) {
	t.Parallel()
	d, db := newAlerts(t)
	ctx := t.Context()
	id := raise(t, d, 1)[0].ID
	refused := func(what string, err error, text string) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), text) {
			t.Errorf("%s: error %v, want %q", what, err, text)
		}
	}
	refused("close a new alert", d.Close(ctx, id, "benign", "alice", ""), "the alert is new")
	refused("no author", d.Investigate(ctx, id, " "), "author")
	refused("unknown alert", d.Investigate(ctx, 999, "alice"), postgres.ErrNoAlert.Error())
	refused("note on an unknown alert", d.AddNote(ctx, 999, "alice", "x"), postgres.ErrNoAlert.Error())
	if err := d.Investigate(ctx, id, "alice"); err != nil {
		t.Fatal(err)
	}
	refused("investigate twice", d.Investigate(ctx, id, "bob"), "the alert is investigating")
	refused("no reason", d.Close(ctx, id, "", "alice", ""), "reason must be one of")
	refused("wrong reason", d.Close(ctx, id, "boring", "alice", ""), "reason must be one of")
	refused("a huge note", d.AddNote(ctx, id, "alice", strings.Repeat("x", 10_001)), "a note needs")
	if err := d.AddNote(ctx, id, "bob\x00", "zero \x00 and \xff"); err != nil {
		t.Fatal(err)
	}
	if err := d.Close(ctx, id, "false_positive", "alice", "a test"); err != nil {
		t.Fatal(err)
	}
	refused("close twice", d.Close(ctx, id, "benign", "alice", ""), "the alert is closed")
	refused("reopen", d.Investigate(ctx, id, "alice"), "the alert is closed")

	a, err := d.Alert(ctx, id)
	if err != nil || a.Status != postgres.StatusClosed || a.CloseReason != "false_positive" {
		t.Errorf("alert %+v, %v", a, err)
	}
	notes, err := d.Notes(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, n := range notes {
		got = append(got, n.Author+": "+n.Text)
	}
	want := "alice: started to investigate|bob\ufffd: zero \ufffd and \ufffd|alice: closed as false positive: a test"
	if strings.Join(got, "|") != want {
		t.Errorf("notes %q, want %q", got, want)
	}
	// Whatever writes to the table, a closed alert has a reason.
	if _, err := db.ExecContext(ctx, `UPDATE alerts SET close_reason = NULL`); err == nil {
		t.Error("the database accepts a closed alert without a reason")
	}
}

func TestOnlyOneAnalystTakesAnAlert(t *testing.T) {
	t.Parallel()
	d, _ := newAlerts(t)
	for _, a := range raise(t, d, 10) {
		var took atomic.Int32
		var wg sync.WaitGroup
		for i := range 5 {
			wg.Go(func() {
				if d.Investigate(t.Context(), a.ID, fmt.Sprint("analyst ", i)) == nil {
					took.Add(1)
				}
			})
		}
		wg.Wait()
		if notes, err := d.Notes(t.Context(), a.ID); err != nil || took.Load() != 1 || len(notes) != 1 {
			t.Errorf("%d analysts took the alert, %d notes, %v", took.Load(), len(notes), err)
		}
	}
}

func TestSuppressionNeeds(t *testing.T) {
	t.Parallel()
	d, db := newAlerts(t)
	good := postgres.Suppression{RuleID: ruleID, Condition: "user.name: a", Owner: "alice", Reason: "scanner", ExpiresAt: time.Now().Add(time.Hour)}
	for _, tc := range []struct {
		change func(*postgres.Suppression)
		err    string
	}{
		{func(s *postgres.Suppression) { s.Owner = " " }, "owner"},
		{func(s *postgres.Suppression) { s.Reason = "" }, "reason"},
		{func(s *postgres.Suppression) { s.ExpiresAt = time.Time{} }, "must end within 365 days"},
		{func(s *postgres.Suppression) { s.ExpiresAt = time.Now().Add(-time.Second) }, "must end within 365 days"},
		{func(s *postgres.Suppression) { s.ExpiresAt = time.Now().AddDate(0, 0, 366) }, "must end within 365 days"},
		{func(s *postgres.Suppression) { s.RuleID = "nonsense" }, postgres.ErrNoRule.Error()},
		{func(s *postgres.Suppression) { s.RuleID = postgres.RuleAgentStopped }, postgres.ErrBuiltInRule.Error()},
	} {
		s := good
		tc.change(&s)
		if _, err := d.AddSuppression(t.Context(), s); err == nil || !strings.Contains(err.Error(), tc.err) {
			t.Errorf("%+v: error %v, want %q", s, err, tc.err)
		}
	}
	id, err := d.AddSuppression(t.Context(), good)
	if err != nil {
		t.Fatal(err)
	}
	active := func() int {
		all, err := d.ActiveSuppressions(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return len(all[ruleID])
	}
	if active() != 1 {
		t.Error("the suppression isn't active")
	}
	if err := d.EndSuppression(t.Context(), id); err != nil || active() != 0 {
		t.Errorf("after its end %d suppressions are active, %v", active(), err)
	}
	if err := d.EndSuppression(t.Context(), id); !errors.Is(err, postgres.ErrNoSuppression) {
		t.Errorf("end it twice: %v", err)
	}
	if _, err := d.AddSuppression(t.Context(), good); err != nil || active() != 1 {
		t.Errorf("%d suppressions are active, want the new one: %v", active(), err)
	}
	if _, err := db.ExecContext(t.Context(), `UPDATE suppressions SET expires_at = now()`); err != nil {
		t.Fatal(err)
	}
	if active() != 0 {
		t.Error("the suppression is active after its time")
	}
}

func TestBuiltInRulesCannotBeReplaced(t *testing.T) {
	t.Parallel()
	d, _ := newAlerts(t)
	_, err := d.ImportRules(t.Context(), []postgres.Rule{{ID: postgres.RuleQueueLag, Format: "native", Title: "X", Level: "low", Source: "x"}})
	if !errors.Is(err, postgres.ErrBuiltInRule) {
		t.Errorf("error %v, want %v", err, postgres.ErrBuiltInRule)
	}
	rules, err := d.Rules(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]bool{}
	for _, r := range rules {
		if r.Format == postgres.FormatHealth && r.Enabled {
			found[r.ID] = true
		}
	}
	for _, id := range []string{postgres.RuleAgentStopped, postgres.RuleSourceSilent, postgres.RuleParseFailures, postgres.RuleQueueLag} {
		if !found[id] {
			t.Errorf("the migration didn't create %s", id)
		}
	}
}

func TestOutbox(t *testing.T) {
	t.Parallel()
	d, db := newAlerts(t, "slack", "webhook")
	alerts := raise(t, d, 20)
	ctx := t.Context()

	// Two senders at a time send each notification once.
	var mu sync.Mutex
	sent := map[int64]int{}
	var wg sync.WaitGroup
	for range 2 {
		wg.Go(func() {
			for {
				found, err := d.SendNext(ctx, "slack", func(n postgres.Notification) (time.Duration, error) {
					time.Sleep(2 * time.Millisecond) // the time in which the other sender must not take it
					mu.Lock()
					defer mu.Unlock()
					sent[n.Alert.ID]++
					return 0, nil
				})
				if err != nil {
					t.Error(err)
				}
				if !found {
					return
				}
			}
		})
	}
	wg.Wait()
	for _, a := range alerts {
		if sent[a.ID] != 1 {
			t.Errorf("alert %d was sent %d times", a.ID, sent[a.ID])
		}
	}

	// A failed one comes again, but not before its time, and doesn't hold up the others.
	var order []int64
	next := func(wait time.Duration, err error) bool {
		t.Helper()
		found, dbErr := d.SendNext(ctx, "webhook", func(n postgres.Notification) (time.Duration, error) {
			order = append(order, n.Alert.ID)
			return wait, err
		})
		if dbErr != nil {
			t.Fatal(dbErr)
		}
		return found
	}
	next(time.Hour, errors.New("not now \x00"))
	next(0, nil)
	if order[0] != alerts[0].ID || order[1] != alerts[1].ID {
		t.Errorf("sent %v, want the oldest first", order)
	}
	states, err := d.Deliveries(ctx, alerts[0].ID)
	if err != nil || len(states) != 2 || states[0].SentAt.IsZero() || !states[1].SentAt.IsZero() || states[1].Attempts != 1 || states[1].LastError != "not now \ufffd" {
		t.Errorf("deliveries %+v, %v", states, err)
	}
	if _, err := db.ExecContext(ctx, `UPDATE notification_outbox SET next_attempt_at = now() WHERE attempts > 0`); err != nil {
		t.Fatal(err)
	}
	next(0, nil)
	if order[2] != alerts[0].ID {
		t.Errorf("sent %v, want the failed one again", order)
	}
	for next(0, nil) {
	}
	if len(order) != 21 {
		t.Errorf("%d attempts, want 21", len(order))
	}
}

func TestHealthAlerts(t *testing.T) {
	t.Parallel()
	d, db := newAlerts(t, "slack")
	ctx := t.Context()
	if _, err := db.ExecContext(ctx, `INSERT INTO assets (host_name, criticality) VALUES ('web01', 'critical')`); err != nil {
		t.Fatal(err)
	}
	count := 0
	find := func(what string, since time.Time, wantNew bool) {
		t.Helper()
		created, err := d.SaveHealth(ctx, postgres.RuleAgentStopped, []postgres.Finding{{
			Group: []postgres.GroupValue{{Field: "agent.id", Value: "a\x00"}, {Field: "host.name", Value: "WEB01"}}, Since: since, Detail: "gone",
		}})
		if err != nil || (len(created) == 1) != wantNew {
			t.Fatalf("%s: %d new alerts, %v", what, len(created), err)
		}
		count += len(created)
	}
	// back sets the time of the last look at the trouble.
	back := func(ago time.Duration) {
		t.Helper()
		if _, err := db.ExecContext(ctx, `UPDATE alerts SET last_event_at = now() - $1 * interval '1 second'`, ago.Seconds()); err != nil {
			t.Fatal(err)
		}
	}
	closeLast := func() {
		t.Helper()
		all, err := d.Alerts(ctx, 1, postgres.StatusNew)
		if err != nil || len(all) != 1 {
			t.Fatalf("%d new alerts, %v", len(all), err)
		}
		if err := errors.Join(d.Investigate(ctx, all[0].ID, "a"), d.Close(ctx, all[0].ID, "benign", "a", "")); err != nil {
			t.Fatal(err)
		}
	}
	start := time.Now().Add(-5 * time.Hour)
	find("trouble", start, true)
	find("the same trouble", start, false)
	closeLast()
	find("the same trouble after closing", start, false)
	back(10 * time.Minute)
	find("the same trouble after closing and a pause of the checks", start, false)
	back(10 * time.Minute)
	find("new trouble after closing", time.Now().Add(-5*time.Minute), true)
	back(50 * time.Minute)
	find("new trouble soon after", time.Now().Add(-5*time.Minute), false)
	back(70 * time.Minute)
	find("new trouble much later", time.Now().Add(-5*time.Minute), true)

	all, err := d.Alerts(ctx, 10, postgres.StatusNew, postgres.StatusClosed)
	if err != nil || len(all) != count || count != 3 {
		t.Fatalf("%d alerts, counted %d, %v", len(all), count, err)
	}
	if a := all[0]; a.Level != "high" || a.RiskScore != 85 || a.Detail != "gone" || a.Title != "Agent stopped reporting" {
		t.Errorf("alert %+v", a)
	}
	for _, a := range all {
		if states, err := d.Deliveries(ctx, a.ID); err != nil || len(states) != 1 {
			t.Errorf("alert %d: %d notifications, %v", a.ID, len(states), err)
		}
	}
	if err := d.SetRuleEnabled(ctx, postgres.RuleAgentStopped, false); err != nil {
		t.Fatal(err)
	}
	back(5 * time.Hour)
	find("while the check is off", time.Now(), false)
}
