//go:build integration

package detect

import (
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"sentrix/internal/schema"
	"sentrix/internal/store/postgres"
)

const anyFailure = "id: 11111111-2222-4333-8444-555555555555\ntitle: T\nlevel: medium\ntype: threshold\ngroup_by: [source.ip]\nwindow: 5m\nmin_count: 1\nwhere: { event.outcome: failure }\n"

// all returns the alerts with every status, oldest first.
func (e *env) all() []postgres.Alert {
	e.t.Helper()
	all, err := e.store.Alerts(e.t.Context(), 1000, everyStatus...)
	if err != nil {
		e.t.Fatal(err)
	}
	slices.Reverse(all)
	return all
}

// states returns "status events" of each alert, oldest first.
func (e *env) states() (states []string) {
	e.t.Helper()
	for _, a := range e.all() {
		states = append(states, fmt.Sprint(a.Status, " ", a.Events))
	}
	return states
}

// notified returns the numbers of the alerts with a notification for each channel.
func (e *env) notified() (ids []int64) {
	e.t.Helper()
	for _, a := range e.all() {
		deliveries, err := e.store.Deliveries(e.t.Context(), a.ID)
		if err != nil {
			e.t.Fatal(err)
		}
		switch len(deliveries) {
		case 0:
		case 2:
			ids = append(ids, a.ID)
		default:
			e.t.Errorf("alert %d has %d notifications", a.ID, len(deliveries))
		}
	}
	return ids
}

// rescan makes the detector look at everything again.
func (e *env) rescan() {
	e.t.Helper()
	e.exec(`UPDATE rule_state SET checkpoint = now() - interval '3 hours'`)
	e.detector.round(e.t.Context())
}

func (e *env) close(id int64) {
	e.t.Helper()
	if err := e.store.Investigate(e.t.Context(), id, "alice"); err != nil {
		e.t.Fatal(err)
	}
	if err := e.store.Close(e.t.Context(), id, "benign", "alice", ""); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) wantStates(what string, want ...string) {
	e.t.Helper()
	if got := e.states(); !slices.Equal(got, want) {
		e.t.Errorf("%s: alerts %q, want %q", what, got, want)
	}
	for _, r := range e.rules() {
		if r.LastError != "" {
			e.t.Errorf("%s: %s", what, r.LastError)
		}
	}
}

// The acceptance test of the phase: 500 repeats of one attack within an hour.
func TestRepeatedAttackIsOneAlert(t *testing.T) {
	t.Parallel()
	e := newEnv(t, bruteForceRule(t))
	const repeats, rounds = 500, 10
	start := time.Now().Add(-time.Hour)
	var events []schema.Event
	for i := range repeats {
		at := start.Add(time.Duration(i) * time.Hour / repeats)
		for j := range 20 {
			events = append(events, login(fmt.Sprintf("%d-f%d", i, j), "203.0.113.9", at.Add(time.Duration(j)*300*time.Millisecond), "failure"))
		}
		events = append(events, login(fmt.Sprintf("%d-s", i), "203.0.113.9", at.Add(6*time.Second), "success"))
		if (i+1)%(repeats/rounds) == 0 {
			e.insert(events...)
			events = nil
			e.detector.round(t.Context())
		}
	}
	e.rescan()
	all := e.all()
	if len(all) != 1 || len(e.notified()) != 1 {
		t.Fatalf("%d alerts and %d notified, want one of each", len(all), len(e.notified()))
	}
	a := all[0]
	if length := a.LastEventAt.Sub(a.FirstEventAt); length < 59*time.Minute || a.Events != 1000+repeats || !a.EvidenceTruncated {
		t.Errorf("the alert covers %s and has %d events: %+v", length, a.Events, a)
	}
}

func TestPauseOfAnHour(t *testing.T) {
	t.Parallel()
	e := newEnv(t, anyFailure)
	first := time.Now().Add(-150 * time.Minute)
	second := first.Add(59 * time.Minute)
	third := second.Add(61 * time.Minute)
	e.insert(login("1", "203.0.113.9", first, "failure"))
	e.detector.round(t.Context())
	e.insert(login("2", "203.0.113.9", second, "failure"))
	e.detector.round(t.Context())
	e.wantStates("after 59 minutes", "new 2")
	e.insert(login("3", "203.0.113.9", third, "failure"))
	e.detector.round(t.Context())
	e.wantStates("after another 61 minutes", "new 2", "new 1")
	e.insert(login("4", "203.0.113.9", second.Add(10*time.Minute), "failure"))
	e.detector.round(t.Context())
	e.rescan()
	e.insert(login("0", "203.0.113.9", first.Add(-59*time.Minute), "failure"))
	e.detector.round(t.Context())
	e.wantStates("two late events next to the first alert", "new 4", "new 1")
	if got := e.notified(); len(got) != 2 {
		t.Errorf("notified %v, want both alerts", got)
	}
}

func TestClosedAlert(t *testing.T) {
	t.Parallel()
	e := newEnv(t, bruteForceRule(t))
	events := attack("203.0.113.9", time.Now().Add(-30*time.Minute), 20)
	e.insert(events...)
	e.detector.round(t.Context())
	e.close(e.all()[0].ID)
	closed := e.all()[0]
	e.wantStates("after closing", "closed 21")

	e.rescan()
	e.insert(events...) // delivered again
	e.detector.round(t.Context())
	e.wantStates("no new evidence", "closed 21")

	e.insert(login("again", "203.0.113.9", time.Now().Add(-26*time.Minute), "success"))
	e.detector.round(t.Context())
	e.rescan()
	e.wantStates("one new event", "closed 21", "new 22")
	if got := e.all()[0]; got.LastEventAt != closed.LastEventAt || got.CloseReason != "benign" {
		t.Errorf("the closed alert changed from %+v to %+v", closed, got)
	}
	if got := e.notified(); len(got) != 2 {
		t.Errorf("notified %v, want both alerts", got)
	}
}

// An alert keeps 1,000 events per step, so it doesn't know all events it was about.
func TestFullAlertStaysClosed(t *testing.T) {
	t.Parallel()
	e := newEnv(t, bruteForceRule(t))
	start := time.Now().Add(-40 * time.Minute)
	var events []schema.Event
	for i := range 1500 {
		events = append(events, login(fmt.Sprint(i), "203.0.113.9", start.Add(time.Duration(i)*200*time.Millisecond), "failure"))
	}
	success := func(id string, second int) {
		e.insert(login(id, "203.0.113.9", start.Add(time.Duration(second)*time.Second), "success"))
	}
	e.insert(events...)
	success("end", 300)
	success("start", 30)
	e.detector.round(t.Context())
	if a := e.all()[0]; !a.EvidenceTruncated {
		t.Fatalf("the test needs a full alert, not %+v", a)
	}
	count := e.all()[0].Events
	closed := fmt.Sprint("closed ", count)
	e.close(e.all()[0].ID)
	e.rescan()
	e.wantStates("after closing", closed)

	// The most important event of all comes late.
	success("late", 150)
	e.detector.round(t.Context())
	if got := e.states(); len(got) != 2 || got[0] != closed {
		t.Errorf("after a late success: %q, want a second alert", got)
	}
}

func (e *env) suppress(condition string) int64 {
	e.t.Helper()
	id, err := e.store.AddSuppression(e.t.Context(), postgres.Suppression{
		RuleID: bruteForceID, Condition: condition, Owner: "alice", Reason: "scanner", ExpiresAt: time.Now().Add(time.Hour),
	})
	if err != nil {
		e.t.Fatal(err)
	}
	return id
}

func TestSuppression(t *testing.T) {
	t.Parallel()
	e := newEnv(t, bruteForceRule(t))
	e.suppress("user.name: nobody")
	id := e.suppress("{source.ip|cidr: 203.0.113.0/29, user.name: ALICE}")
	start := time.Now().Add(-30 * time.Minute)
	e.insert(attack("203.0.113.1", start, 20)...)
	e.insert(attack("203.0.113.9", start, 20)...) // another network
	mixed := attack("203.0.113.2", start, 20)
	mixed[7].UserName = "root" // one event that the condition doesn't describe
	e.insert(mixed...)
	e.detector.round(t.Context())
	e.rescan()

	var got []string
	for _, a := range e.all() {
		got = append(got, fmt.Sprintf("%s %s %d", a.Group[1].Value, a.Status, a.SuppressionID))
	}
	slices.Sort(got)
	want := []string{fmt.Sprint("203.0.113.1 suppressed ", id), "203.0.113.2 new 0", "203.0.113.9 new 0"}
	if !slices.Equal(got, want) {
		t.Errorf("alerts %q, want %q", got, want)
	}
	if n := e.notified(); len(n) != 2 {
		t.Errorf("notified %v, want the two alerts that aren't suppressed", n)
	}
	list, err := e.store.Suppressions(t.Context())
	if err != nil || len(list) != 2 || list[0].Alerts != 1 || list[0].LastAlertAt.IsZero() || list[1].Alerts != 0 {
		t.Errorf("suppressions %+v, %v", list, err)
	}

	// Once it has ended, what it held back stays held back, but the next event counts.
	if err := e.store.EndSuppression(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	e.rescan()
	if n := len(e.all()); n != 3 {
		t.Errorf("%d alerts after the end, want still 3", n)
	}
	e.insert(login("new", "203.0.113.1", start.Add(4*time.Minute), "success"))
	e.detector.round(t.Context())
	if all := e.all(); len(all) != 4 || all[3].Status != postgres.StatusNew || all[3].Events != 22 || len(e.notified()) != 3 {
		t.Errorf("after a new event: %+v", all)
	}
}

// The number of comparisons is limited so that this works.
func TestManySuppressions(t *testing.T) {
	t.Parallel()
	e := newEnv(t, bruteForceRule(t))
	var names []string
	for i := range maxSuppressionSize - 1 {
		names = append(names, fmt.Sprintf("'%d-%s'", i, strings.Repeat("x", 50)))
	}
	for range 49 {
		e.suppress("user.name|contains: [" + strings.Join(names, ", ") + ", x]")
	}
	id := e.suppress("user.name: alice")
	if _, err := e.store.AddSuppression(t.Context(), postgres.Suppression{
		RuleID: bruteForceID, Condition: "user.name: a", Owner: "a", Reason: "a", ExpiresAt: time.Now().Add(time.Hour),
	}); err == nil {
		t.Error("a rule can have 51 suppressions")
	}
	e.insert(attack("203.0.113.9", time.Now().Add(-30*time.Minute), 20)...)
	e.detector.round(t.Context())
	e.wantStates("with 50 suppressions", "suppressed 21")
	if a := e.all(); len(a) == 1 && a[0].SuppressionID != id {
		t.Errorf("suppressed by %d, want %d", a[0].SuppressionID, id)
	}
}

// A suppression that can't be used must not hide anything or stop the rule.
func TestBrokenSuppression(t *testing.T) {
	t.Parallel()
	e := newEnv(t, bruteForceRule(t))
	e.exec(`INSERT INTO suppressions (rule_id, condition, owner, reason, expires_at) VALUES ('` + bruteForceID + `', 'gone.field: x', 'a', 'b', now() + interval '1 day')`)
	id := e.suppress("source.ip: 203.0.113.1")
	e.insert(attack("203.0.113.1", time.Now().Add(-30*time.Minute), 20)...)
	e.insert(attack("203.0.113.9", time.Now().Add(-30*time.Minute), 20)...)
	e.detector.round(t.Context())
	var by []int64
	for _, a := range e.all() {
		by = append(by, a.SuppressionID)
	}
	slices.Sort(by)
	if !slices.Equal(by, []int64{0, id}) {
		t.Errorf("suppressed by %v, want 0 and %d", by, id)
	}
}

func TestRiskOfAnAlert(t *testing.T) {
	t.Parallel()
	e := newEnv(t, anyFailure)
	at := time.Now().Add(-30 * time.Minute)
	send := func(id, criticality string, threat bool) postgres.Alert {
		t.Helper()
		ev := login(id, "203.0.113.9", at, "failure")
		ev.AssetCriticality, ev.ThreatMatch = criticality, threat
		e.insert(ev)
		e.detector.round(t.Context())
		all := e.all()
		if len(all) != 1 {
			t.Fatalf("%d alerts, want 1", len(all))
		}
		return all[0]
	}
	for _, tc := range []struct {
		id, criticality string
		threat          bool
		want            int
	}{{"1", "", false, 45}, {"2", "high", false, 55}, {"3", "low", true, 70}, {"4", "critical", false, 80}, {"5", "", false, 80}} {
		if a := send(tc.id, tc.criticality, tc.threat); a.RiskScore != tc.want {
			t.Errorf("after event %s: risk %d, want %d", tc.id, a.RiskScore, tc.want)
		}
	}
	// The alert keeps the level it was created with.
	e.importRules(strings.Replace(anyFailure, "medium", "low", 1))
	if a := send("6", "", false); a.RiskScore != 80 || a.Level != "medium" {
		t.Errorf("after the rule changed: %+v", a)
	}
}

// An analyst closes alerts at the same moment as the detector finds more events.
// No event may get lost in between.
func TestCloseWhileDetecting(t *testing.T) {
	t.Parallel()
	e := newEnv(t, anyFailure)
	before, after := 0, 0
	var length time.Duration // of the last round
	for i := range 40 {
		ip := fmt.Sprintf("203.0.113.%d", i)
		at := time.Now().Add(-10 * time.Minute)
		e.insert(login(ip+"-1", ip, at, "failure"))
		e.detector.round(t.Context())
		all := e.all()
		id := all[len(all)-1].ID
		if err := e.store.Investigate(t.Context(), id, "alice"); err != nil {
			t.Fatal(err)
		}
		e.insert(login(ip+"-2", ip, at.Add(time.Second), "failure"))
		var wg sync.WaitGroup
		began, delay := time.Now(), length*time.Duration(i%10)/8 // at another moment each time
		wg.Go(func() { e.detector.round(t.Context()); length = time.Since(began) })
		wg.Go(func() {
			time.Sleep(delay)
			if err := e.store.Close(t.Context(), id, "benign", "alice", ""); err != nil {
				t.Error(err)
			}
		})
		wg.Wait()
		switch states := e.states()[len(all)-1:]; {
		case slices.Equal(states, []string{"closed 2"}):
			after++
		case slices.Equal(states, []string{"closed 1", "new 2"}):
			before++
		default:
			t.Errorf("alerts %q", states)
		}
	}
	t.Logf("closed %d times before the detector was done, %d times after", before, after)
	if before == 0 || after == 0 {
		t.Error("the test never saw both orders")
	}
	if n := len(e.notified()); n != 40+before {
		t.Errorf("%d alerts notified, want %d", n, 40+before)
	}
}
