package detect

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"golang.org/x/sync/errgroup"

	"sentrix/internal/store/clickhouse"
	"sentrix/internal/store/postgres"
)

const (
	interval = time.Minute
	// An event is searchable only a while after its ingested_at, because the insert
	// takes time. The processor gives up on an insert after 30 seconds.
	overlap = 2 * time.Minute
	// After an outage a rule catches up in steps, and saves each one.
	maxStep     = 10 * time.Minute
	stepTimeout = 45 * time.Second
	parallel    = 4
)

var (
	runSeconds = promauto.NewHistogram(prometheus.HistogramOpts{
		Name:    "rule_run_seconds",
		Help:    "Time that one run of one rule took.",
		Buckets: []float64{.01, .025, .05, .1, .25, .5, 1, 2.5, 5, 10, 30, 60},
	})
	ruleFailures = promauto.NewCounter(prometheus.CounterOpts{
		Name: "rule_failures_total",
		Help: "Runs of rules that failed. They are repeated a minute later and miss nothing.",
	})
	alertsTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "alerts_total",
		Help: "New alerts, by the level of their rule.",
	}, []string{"level"})
	matchesDropped = promauto.NewCounter(prometheus.CounterOpts{
		Name: "rule_matches_dropped_total",
		Help: "Matches that didn't become an alert because one run of a rule found too many.",
	})
)

// Detector runs the enabled rules once a minute.
type Detector struct {
	events *clickhouse.Events
	store  *postgres.Detections
	log    *slog.Logger
	idle   bool // no rule is enabled, and the log says so
}

// New returns a detector.
func New(events *clickhouse.Events, store *postgres.Detections, log *slog.Logger) *Detector {
	return &Detector{events: events, store: store, log: log}
}

// Run runs the rules now and then once a minute until ctx is done. If a round
// takes longer than that, the next one starts late.
func (d *Detector) Run(ctx context.Context) {
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		d.round(ctx)
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func (d *Detector) round(ctx context.Context) {
	listCtx, cancel := context.WithTimeout(ctx, stepTimeout)
	defer cancel()
	rules, err := d.store.Rules(listCtx)
	if err != nil {
		if ctx.Err() == nil {
			ruleFailures.Inc()
			d.log.Error("can't read the rules, will retry", "error", err)
		}
		return
	}
	var group errgroup.Group
	group.SetLimit(parallel)
	enabled := 0
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		enabled++
		group.Go(func() error {
			d.run(ctx, r)
			return nil
		})
	}
	_ = group.Wait() // run handles its errors
	if enabled == 0 && !d.idle {
		d.log.Warn("no detection rule is enabled; import some with: siem admin rule import")
	}
	d.idle = enabled == 0
}

// run brings one rule up to date.
func (d *Detector) run(ctx context.Context, stored postgres.Rule) {
	start := time.Now()
	err := d.catchUp(ctx, stored)
	runSeconds.Observe(time.Since(start).Seconds())
	switch {
	case err == nil || ctx.Err() != nil:
		return
	case errors.Is(err, postgres.ErrCheckpointMoved):
		d.log.Warn("another detector is running the same rules; one is enough", "rule_id", stored.ID)
		return
	}
	ruleFailures.Inc()
	d.log.Error("rule failed, will retry", "rule_id", stored.ID, "error", err)
	noteCtx, cancel := context.WithTimeout(ctx, stepTimeout)
	defer cancel()
	if err := d.store.RecordRuleError(noteCtx, stored.ID, err.Error()); err != nil {
		d.log.Warn("can't record the rule's error", "rule_id", stored.ID, "error", err)
	}
}

func (d *Detector) catchUp(ctx context.Context, stored postgres.Rule) error {
	rule, err := Parse([]byte(stored.Source))
	if err != nil {
		return fmt.Errorf("the stored rule can't be used: %w", err)
	}
	checkpoint := stored.Checkpoint
	for start := time.Now(); time.Since(start) < interval; {
		now := time.Now()
		from := checkpoint
		if from.After(now) { // the clock was set back
			from = now
		}
		to := from.Add(maxStep)
		last := !to.Before(now)
		if last {
			to = now
		}
		to = to.Truncate(time.Millisecond) // both databases can hold it
		if err := d.step(ctx, rule, checkpoint, from.Add(-overlap), to); err != nil {
			return err
		}
		checkpoint = to
		if last {
			return nil
		}
	}
	return nil // the rest follows in the next round
}

// step searches the events that were stored after since and until to, and saves
// the alerts together with the new checkpoint.
func (d *Detector) step(ctx context.Context, rule Rule, checkpoint, since, to time.Time) error {
	ctx, cancel := context.WithTimeout(ctx, stepTimeout)
	defer cancel()
	matches, dropped, err := find(ctx, d.events, rule, since, to)
	if err != nil {
		return err
	}
	alerts := make([]postgres.Alert, len(matches))
	for i, m := range matches {
		alerts[i] = rule.alert(m)
	}
	created, err := d.store.SaveRun(ctx, rule.ID, checkpoint, to, alerts)
	if err != nil {
		return err
	}
	for _, a := range created {
		alertsTotal.WithLabelValues(a.Level).Inc()
		d.log.Info("new alert", "alert_id", a.ID, "rule_id", a.RuleID, "level", a.Level, "events", len(a.Evidence))
	}
	if dropped > 0 {
		matchesDropped.Add(float64(dropped))
		d.log.Error("a rule found too many matches in one run; make it narrower", "rule_id", rule.ID, "dropped", dropped)
	}
	return nil
}

func (r Rule) alert(m Match) postgres.Alert {
	a := postgres.Alert{
		RuleID: r.ID, Title: r.Title, Level: r.Level, Group: r.GroupValues(m),
		FirstEventAt: m.First, LastEventAt: m.Last, EvidenceTruncated: m.Truncated,
	}
	for _, e := range m.Evidence {
		a.Evidence = append(a.Evidence, postgres.Evidence(e))
	}
	return a
}

// GroupValues returns what the events of a match have in common.
func (r Rule) GroupValues(m Match) []postgres.GroupValue {
	var values []postgres.GroupValue
	for i, f := range r.groupBy {
		v := m.Group[i]
		if v == "" {
			continue
		}
		if ip, err := netip.ParseAddr(v); err == nil && f.Type == "IPv6" {
			v = ip.Unmap().String() // the table holds IPv4 addresses as ::ffff:203.0.113.9
		}
		values = append(values, postgres.GroupValue{Field: f.Name, Value: v})
	}
	return values
}
