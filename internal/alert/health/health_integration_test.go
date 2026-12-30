//go:build integration

package health

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"sentrix/internal/envelope"
	"sentrix/internal/schema"
	"sentrix/internal/store"
	"sentrix/internal/store/clickhouse"
	"sentrix/internal/store/postgres"
	"sentrix/internal/testenv"
)

type env struct {
	t       *testing.T
	monitor *Monitor
	events  *clickhouse.Events
	agents  *postgres.Agents
	archive *postgres.Archive
	exec    func(string, ...any)
	pending uint64
	broken  error
}

func newEnv(t *testing.T) *env {
	t.Helper()
	cfg := testenv.Databases(t)
	log := slog.New(slog.DiscardHandler)
	if _, err := store.Migrate(t.Context(), cfg, log); err != nil {
		t.Fatal(err)
	}
	db, err := postgres.OpenDB(cfg.Postgres.DSN)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	e := &env{t: t, agents: postgres.NewAgents(db)}
	if e.events, err = clickhouse.OpenEvents(cfg.ClickHouse); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { e.events.Close() })
	e.exec = func(query string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(t.Context(), query, args...); err != nil {
			t.Fatal(err)
		}
	}
	e.archive = postgres.NewArchive(db)
	e.monitor = New(Options{
		Alerts: postgres.NewDetections(db), Agents: e.agents, Events: e.events, Archive: e.archive, Log: log,
		Pending: func(context.Context) (uint64, error) { return e.pending, e.broken },
	})
	return e
}

// send stores one event for each time in ago.
func (e *env) send(agent, sourceType, status string, ago ...time.Duration) {
	e.t.Helper()
	var events []schema.Event
	for i, d := range ago {
		at := time.Now().Add(-d).UTC()
		events = append(events, schema.Event{
			EventID: fmt.Sprint(agent, sourceType, status, d, i), Timestamp: at, CollectedAt: at, ReceivedAt: at, IngestedAt: at, AgentID: agent,
			HostName: agent, SourceType: sourceType, ParseStatus: status, EventCount: 1, Attributes: map[string]string{},
		})
	}
	if err := e.events.Insert(e.t.Context(), events); err != nil {
		e.t.Fatal(err)
	}
}

// each returns times from first to last with the same step, as time ago.
func each(first, last, step time.Duration) (ago []time.Duration) {
	for d := first; d >= last; d -= step {
		ago = append(ago, d)
	}
	return ago
}

// check runs one check twice and returns what it has raised, as agent.id and the
// other values of the group.
func (e *env) check(ruleID string, worksSince time.Time) []string {
	e.t.Helper()
	i := slices.IndexFunc(e.monitor.checks(), func(c check) bool { return c.ruleID == ruleID })
	for range 2 { // the second one changes nothing
		if err := e.monitor.run(e.t.Context(), e.monitor.checks()[i], worksSince); err != nil {
			e.t.Fatal(err)
		}
	}
	all, err := e.monitor.alerts.Alerts(e.t.Context(), 1000, postgres.StatusNew)
	if err != nil {
		e.t.Fatal(err)
	}
	found := []string{}
	for _, a := range all {
		if a.RuleID != ruleID {
			continue
		}
		var values []string
		for _, g := range a.Group {
			if g.Field != "host.name" {
				values = append(values, g.Value)
			}
		}
		found = append(found, strings.Join(values, " "))
	}
	slices.Sort(found)
	return found
}

func (e *env) want(what, ruleID string, worksSince time.Time, want ...string) {
	e.t.Helper()
	if got := e.check(ruleID, worksSince); !slices.Equal(got, want) {
		e.t.Errorf("%s: alerts about %q, want %q", what, got, want)
	}
}

var longAgo = time.Now().Add(-time.Hour)

func TestStoppedAgents(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	for agent, seen := range map[string]string{"ok": "30 seconds", "late": "70 seconds", "gone": "80 seconds", "revoked": "1 day"} {
		if err := e.agents.RecordHeartbeat(t.Context(), agent, envelope.Heartbeat{HostName: agent}); err != nil {
			t.Fatal(err)
		}
		e.exec(`UPDATE agents SET last_seen_at = now() - $1::interval WHERE agent_id = $2`, seen, agent)
	}
	e.exec(`UPDATE agents SET revoked_at = now() WHERE agent_id = 'revoked'`)
	e.exec(`INSERT INTO agents (agent_id) VALUES ('never-started')`)
	e.want("right after a start", postgres.RuleAgentStopped, time.Now())
	e.want("later", postgres.RuleAgentStopped, longAgo, "gone")
}

func TestSilentSources(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	const day, hour, minute = 24 * time.Hour, time.Hour, time.Minute
	for _, agent := range []string{"a", "stopped", "revoked"} {
		if err := e.agents.RecordHeartbeat(t.Context(), agent, envelope.Heartbeat{HostName: agent}); err != nil {
			t.Fatal(err)
		}
	}
	e.exec(`UPDATE agents SET last_seen_at = now() - interval '1 hour' WHERE agent_id = 'stopped'`)
	e.exec(`UPDATE agents SET revoked_at = now() WHERE agent_id = 'revoked'`)

	e.send("a", "busy", "ok", each(3*day, 0, 10*minute)...)
	e.send("a", "short_break", "ok", each(3*day, 50*minute, 10*minute)...)
	e.send("a", "silent", "ok", each(3*day, 70*minute, 10*minute)...)
	e.send("a", "hourly", "ok", each(3*day-10*minute, 110*minute, hour)...)
	e.send("a", "hourly_silent", "ok", each(3*day+15*minute, 135*minute, hour)...)
	e.send("a", "nightly_break", "ok", append(each(3*day, 2*day, 10*minute), each(2*day-10*hour, 15*hour, 10*minute)...)...)
	e.send("a", "new", "ok", each(20*hour, 3*hour, 10*minute)...)
	e.send("a", "once", "ok", 2*day)
	e.send("a", "forgotten", "ok", each(12*day, 9*day, hour)...)
	e.send("stopped", "silent", "ok", each(3*day, 3*hour, 10*minute)...)
	e.send("revoked", "silent", "ok", each(3*day, 3*hour, 10*minute)...)
	e.send("syslog", "silent", "ok", each(3*day, 3*hour, 10*minute)...) // from a device, so no agent reports for it
	e.want("right after a start", postgres.RuleSourceSilent, time.Now())
	e.want("later", postgres.RuleSourceSilent, longAgo, "a hourly_silent", "a silent", "syslog silent")
}

func TestParseFailures(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	const minute = time.Minute
	e.send("a", "good", "ok", each(50*minute, 0, 10*time.Second)...)
	e.send("a", "partial", schema.ParsePartial, each(50*minute, 0, 10*time.Second)...)
	e.send("a", "few", "ok", each(50*minute, 0, 10*time.Second)...)
	e.send("a", "few", schema.ParseFailed, each(15*minute, 1*minute, minute)...) // 15 of 316: 4.7%
	e.send("a", "more", "ok", each(50*minute, 0, 10*time.Second)...)
	e.send("a", "more", schema.ParseFailed, each(17*minute, 1*minute, minute)...) // 17 of 318: 5.3%
	e.send("a", "small", schema.ParseFailed, each(9*minute, 1*minute, minute)...) // 9 lines
	e.send("a", "all", schema.ParseFailed, each(10*minute, 1*minute, minute)...)
	e.send("a", "over", schema.ParseFailed, each(100*minute, 70*minute, minute)...)
	e.want("parse failures", postgres.RuleParseFailures, time.Now(), "a all", "a more")
	all, err := e.monitor.alerts.Alerts(t.Context(), 10, postgres.StatusNew)
	if err != nil {
		t.Fatal(err)
	}
	var details []string
	for _, a := range all {
		details = append(details, a.Detail)
	}
	if !slices.Contains(details, "17 of 318 events in the last hour, or 5.3%") {
		t.Errorf("details %q", details)
	}
}

// A check that fails must not disturb the others, and starts over afterwards.
func TestMonitorRuns(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	if err := e.agents.RecordHeartbeat(t.Context(), "gone", envelope.Heartbeat{HostName: "gone"}); err != nil {
		t.Fatal(err)
	}
	e.exec(`UPDATE agents SET last_seen_at = now() - interval '1 hour'`)
	e.broken = errors.New("the queue is down")
	e.monitor.every, e.monitor.settle = 10*time.Millisecond, time.Second
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	began := time.Now()
	go func() { e.monitor.Run(ctx); close(done) }()
	testenv.Eventually(t, 20*time.Second, "an alert about the agent", func() bool {
		all, err := e.monitor.alerts.Alerts(t.Context(), 10, postgres.StatusNew)
		return err == nil && len(all) == 1
	})
	if waited := time.Since(began); waited < time.Second {
		t.Errorf("the alert came after %s, before the agents had time to report", waited)
	}
	cancel()
	<-done
}

func TestDaysThatCannotBeArchived(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	day := func(ago int) time.Time { return time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -ago) }
	fail := func(ago int, since string) {
		t.Helper()
		if err := e.archive.Failed(t.Context(), day(ago), errors.New("the bucket is gone")); err != nil {
			t.Fatal(err)
		}
		e.exec(`UPDATE archived_days SET failed_since = now() - $1::interval WHERE day = $2`, since, day(ago).Format(time.DateOnly))
	}
	fail(2, "23 hours")
	fail(40, "10 days") // its events are gone
	e.want("a short failure", postgres.RuleArchive, longAgo)
	fail(3, "25 hours")
	fail(4, "26 hours")
	e.want("a long failure of two days", postgres.RuleArchive, longAgo, "")
	all, err := e.monitor.alerts.Alerts(t.Context(), 1, postgres.StatusNew)
	if err != nil {
		t.Fatal(err)
	}
	want := fmt.Sprintf("2 days; the oldest is %s, whose events are deleted from %s on: the bucket is gone",
		day(4).Format(time.DateOnly), day(-26).Format(time.DateOnly))
	if all[0].Detail != want {
		t.Errorf("detail %q, want %q", all[0].Detail, want)
	}
}

func TestExpiringCertificates(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	path := filepath.Join(t.TempDir(), "server.pem")
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	expiresIn := func(d time.Duration) {
		t.Helper()
		template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(d)}
		der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	e.monitor.certs = []string{path}
	expiresIn(31 * 24 * time.Hour)
	e.want("31 days left", postgres.RuleCertificate, longAgo)
	expiresIn(29 * 24 * time.Hour)
	e.want("29 days left", postgres.RuleCertificate, longAgo, path)
}

func TestCertificatesAreCheckedOnce(t *testing.T) {
	if got := New(Options{Certificates: []string{"b", "", "a", "b"}}).certs; !slices.Equal(got, []string{"a", "b"}) {
		t.Errorf("certificates: %q", got)
	}
}
