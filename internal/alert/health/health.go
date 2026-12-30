// Package health raises alerts about the SIEM itself: agents and sources that have
// gone quiet, lines that can't be parsed, a queue that isn't keeping up, days that
// can't be archived and certificates that are about to expire.
package health

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"

	"sentrix/internal/alert"
	"sentrix/internal/archive"
	"sentrix/internal/pki"
	"sentrix/internal/store/clickhouse"
	"sentrix/internal/store/postgres"
)

const (
	every        = 15 * time.Second
	checkTimeout = 10 * time.Second
	// AgentSilence is how long an agent may be quiet. It reports every 30 seconds, so
	// this is two missed heartbeats and some time to spare.
	AgentSilence = 75 * time.Second

	lagEvents = 10_000 // more than the processor has in hand when it keeps up
	lagTime   = 5 * time.Minute

	// Days are archived every hour. Storage may be away for a day without an alert,
	// because there are 28 more to try again.
	archiveFailure = 24 * time.Hour
	// expiry is how long before the end of a certificate someone is told.
	expiry = 30 * 24 * time.Hour
)

var checkFailures = promauto.NewCounter(prometheus.CounterOpts{
	Name: "health_check_failures_total",
	Help: "Health checks that couldn't run. They are repeated after 15 seconds.",
})

// Monitor runs the checks.
type Monitor struct {
	alerts  *postgres.Detections
	agents  *postgres.Agents
	events  *clickhouse.Events
	archive *postgres.Archive
	certs   []string
	pending func(context.Context) (uint64, error)
	log     *slog.Logger
	every   time.Duration
	settle  time.Duration
}

// Options says what a monitor watches.
type Options struct {
	Alerts       *postgres.Detections
	Agents       *postgres.Agents
	Events       *clickhouse.Events
	Archive      *postgres.Archive
	Certificates []string                              // files; empty names and repetitions are ignored
	Pending      func(context.Context) (uint64, error) // the number of events in the queue
	Log          *slog.Logger
}

// New returns a monitor.
func New(o Options) *Monitor {
	certs := slices.DeleteFunc(slices.Compact(slices.Sorted(slices.Values(o.Certificates))), func(path string) bool { return path == "" })
	return &Monitor{
		alerts: o.Alerts, agents: o.Agents, events: o.Events, archive: o.Archive, certs: certs, pending: o.Pending, log: o.Log,
		every: every, settle: AgentSilence,
	}
}

type check struct {
	ruleID string
	find   func(ctx context.Context, now time.Time) ([]postgres.Finding, error)
	// After the SIEM itself was down, everything looks quiet until the agents have
	// had time to report. Such a check has to work for a while before it counts.
	settles bool
}

// Run runs each check until ctx is done. They don't wait for each other, because
// one database may be down.
func (m *Monitor) Run(ctx context.Context) {
	var wg sync.WaitGroup
	for _, c := range m.checks() {
		wg.Go(func() { m.repeat(ctx, c) })
	}
	wg.Wait()
}

func (m *Monitor) checks() []check {
	var lag lagTracker
	return []check{
		{postgres.RuleAgentStopped, m.stoppedAgents, true},
		{postgres.RuleSourceSilent, m.silentSources, true},
		{postgres.RuleParseFailures, m.unparsedSources, false},
		{postgres.RuleQueueLag, func(ctx context.Context, now time.Time) ([]postgres.Finding, error) {
			pending, err := m.pending(ctx)
			if err != nil {
				return nil, err
			}
			return lag.add(now, pending), nil
		}, false},
		{postgres.RuleArchive, m.unarchivedDays, false},
		{postgres.RuleCertificate, m.expiringCertificates, false},
	}
}

func (m *Monitor) repeat(ctx context.Context, c check) {
	tick := time.NewTicker(m.every)
	defer tick.Stop()
	worksSince := time.Now()
	for {
		if err := m.run(ctx, c, worksSince); err != nil && ctx.Err() == nil {
			checkFailures.Inc()
			m.log.Error("health check failed, will retry", "rule_id", c.ruleID, "error", err)
			worksSince = time.Now()
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func (m *Monitor) run(ctx context.Context, c check, worksSince time.Time) error {
	ctx, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()
	now := time.Now()
	found, err := c.find(ctx, now)
	if err != nil {
		return err
	}
	if c.settles && now.Sub(worksSince) < m.settle {
		found = nil
	}
	created, err := m.alerts.SaveHealth(ctx, c.ruleID, found)
	for _, a := range created {
		alert.Created(a.Level)
		m.log.Warn("new health alert", "alert_id", a.ID, "rule_id", a.RuleID)
	}
	return err
}

func (m *Monitor) stoppedAgents(ctx context.Context, _ time.Time) (found []postgres.Finding, err error) {
	stopped, err := m.agents.StoppedAgents(ctx, AgentSilence)
	for _, a := range stopped {
		found = append(found, postgres.Finding{
			Group:  []postgres.GroupValue{{Field: "agent.id", Value: a.ID}, {Field: "host.name", Value: a.HostName}},
			Since:  a.LastSeenAt,
			Detail: "the last heartbeat came at " + stamp(a.LastSeenAt),
		})
	}
	return found, err
}

func (m *Monitor) silentSources(ctx context.Context, now time.Time) (found []postgres.Finding, err error) {
	silent, err := m.events.SilentSources(ctx, now)
	if err != nil || len(silent) == 0 {
		return nil, err
	}
	// If the agent is gone, there is an alert about that already, or it was revoked.
	unwatched, err := m.agents.UnwatchedAgents(ctx, AgentSilence)
	for _, s := range silent {
		if !unwatched[s.AgentID] {
			found = append(found, postgres.Finding{Group: group(s.Source), Since: s.LastAt, Detail: "the last event came at " + stamp(s.LastAt)})
		}
	}
	return found, err
}

func (m *Monitor) unparsedSources(ctx context.Context, now time.Time) (found []postgres.Finding, err error) {
	unparsed, err := m.events.UnparsedSources(ctx, now)
	for _, s := range unparsed {
		found = append(found, postgres.Finding{
			Group: group(s.Source), Since: s.Since,
			Detail: fmt.Sprintf("%d of %d events in the last hour, or %.1f%%", s.Failed, s.Events, 100*float64(s.Failed)/float64(s.Events)),
		})
	}
	return found, err
}

func (m *Monitor) unarchivedDays(ctx context.Context, now time.Time) ([]postgres.Finding, error) {
	days, err := m.archive.Days(ctx, now.AddDate(0, 0, -archive.Retention))
	if err != nil {
		return nil, err
	}
	days = slices.DeleteFunc(days, func(d postgres.ArchivedDay) bool {
		return d.FailedSince.IsZero() || now.Sub(d.FailedSince) < archiveFailure
	})
	if len(days) == 0 {
		return nil, nil
	}
	// One alert for all, because they usually have the same cause.
	oldest := days[0]
	return []postgres.Finding{{
		Since: slices.MinFunc(days, func(a, b postgres.ArchivedDay) int { return a.FailedSince.Compare(b.FailedSince) }).FailedSince,
		Detail: fmt.Sprintf("%d days; the oldest is %s, whose events are deleted from %s on: %s", len(days), oldest.Day.Format(time.DateOnly),
			oldest.Day.AddDate(0, 0, archive.Retention).Format(time.DateOnly), oldest.LastError),
	}}, nil
}

func (m *Monitor) expiringCertificates(_ context.Context, now time.Time) (found []postgres.Finding, err error) {
	for _, path := range m.certs {
		cert, err := pki.ReadCertificate(path)
		if err != nil {
			return nil, err
		}
		if since := cert.NotAfter.Add(-expiry); now.After(since) {
			found = append(found, postgres.Finding{
				Group: []postgres.GroupValue{{Field: "file.path", Value: path}}, Since: since, Detail: "it is valid until " + stamp(cert.NotAfter),
			})
		}
	}
	return found, nil
}

func group(s clickhouse.Source) []postgres.GroupValue {
	return []postgres.GroupValue{{Field: "agent.id", Value: s.AgentID}, {Field: "host.name", Value: s.HostName}, {Field: "source_type", Value: s.SourceType}}
}

func stamp(t time.Time) string { return t.UTC().Format("2006-01-02 15:04:05 UTC") }

// lagTracker remembers how full the queue was.
type lagTracker struct {
	since   time.Time // when the queue passed lagEvents, or zero
	samples []lagSample
}

type lagSample struct {
	at      time.Time
	pending uint64
}

// add notes how many events wait now. It returns a finding if there have been too
// many for lagTime and they haven't become fewer in that time.
func (l *lagTracker) add(now time.Time, pending uint64) []postgres.Finding {
	if pending < lagEvents {
		*l = lagTracker{}
		return nil
	}
	if l.since.IsZero() {
		l.since = now
	}
	l.samples = append(l.samples, lagSample{now, pending})
	for len(l.samples) > 1 && now.Sub(l.samples[1].at) >= lagTime {
		l.samples = l.samples[1:]
	}
	if before := l.samples[0]; now.Sub(before.at) < lagTime || pending < before.pending {
		return nil
	}
	return []postgres.Finding{{Since: l.since, Detail: fmt.Sprintf("%d events are waiting", pending)}}
}
