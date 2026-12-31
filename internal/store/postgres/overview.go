package postgres

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

// Work says in a few numbers what there is to do.
type Work struct {
	Open, New int // alerts; the open ones include the new ones
	Failing   int // rules that are on and whose last run failed
	// LastRunAt is when any detection rule ran. The health checks don't count, because
	// they are a different part of the server.
	LastRunAt time.Time
}

// Work returns the numbers at this moment.
func (d *Detections) Work(ctx context.Context) (w Work, err error) {
	var last sql.Null[time.Time]
	err = d.db.QueryRowContext(ctx, `
		SELECT (SELECT count(*) FROM alerts WHERE status IN ('new', 'investigating')),
			(SELECT count(*) FROM alerts WHERE status = 'new'),
			count(*) FILTER (WHERE last_error <> ''), max(last_run_at) FILTER (WHERE format <> 'health')
		FROM rules JOIN rule_state USING (rule_id) WHERE enabled`).Scan(&w.Open, &w.New, &w.Failing, &last)
	if err != nil {
		return w, fmt.Errorf("count alerts: %w", err)
	}
	w.LastRunAt = last.V
	return w, nil
}

// OpenAlerts is how many alerts with a level a rule has that nobody has closed.
type OpenAlerts struct {
	RuleID, Level string
	Alerts        int
}

// OpenAlerts returns the rules that have open alerts.
func (d *Detections) OpenAlerts(ctx context.Context) ([]OpenAlerts, error) {
	return readAll(ctx, d.db, `
		SELECT rule_id, level, count(*) FROM alerts WHERE status IN ('new', 'investigating') GROUP BY rule_id, level ORDER BY rule_id, level`,
		func(rows *sql.Rows, o *OpenAlerts) error { return rows.Scan(&o.RuleID, &o.Level, &o.Alerts) })
}

// Risk is a host or a user with open alerts.
type Risk struct {
	Name         string
	Score        int // the highest of the alerts
	Level, Title string
	Alerts       int
	LastEventAt  time.Time
}

// RiskBy returns the values of a field that the most dangerous open alerts have in
// common. Alerts of rules that don't group by the field aren't in it.
func (d *Detections) RiskBy(ctx context.Context, field string, limit int) ([]Risk, error) {
	return readAll(ctx, d.db, `
		SELECT group_fields->>$1 AS name, max(risk_score) AS score, (array_agg(level ORDER BY risk_score DESC, alert_id DESC))[1],
			(array_agg(title ORDER BY risk_score DESC, alert_id DESC))[1], count(*) AS alerts, max(last_event_at) AS last
		FROM alerts WHERE status IN ('new', 'investigating') AND group_fields->>$1 <> ''
		GROUP BY name ORDER BY score DESC, alerts DESC, last DESC, name LIMIT $2`,
		func(rows *sql.Rows, r *Risk) error {
			return rows.Scan(&r.Name, &r.Score, &r.Level, &r.Title, &r.Alerts, &r.LastEventAt)
		}, field, limit)
}

// Raised returns the newest alerts that were created since the given time, without
// the suppressed ones.
func (d *Detections) Raised(ctx context.Context, since time.Time, limit int) ([]Alert, error) {
	return readAll(ctx, d.db, `
		SELECT alert_id, title, level, status, risk_score, created_at FROM alerts
		WHERE created_at >= $1 AND status <> 'suppressed' ORDER BY alert_id DESC LIMIT $2`,
		func(rows *sql.Rows, a *Alert) error {
			return rows.Scan(&a.ID, &a.Title, &a.Level, &a.Status, &a.RiskScore, &a.CreatedAt)
		}, since, limit)
}

// AlertsPerDay returns how many alerts each rule has created on each of the last days
// in UTC, without the suppressed ones. Today is the last. Rules without any are missing.
func (d *Detections) AlertsPerDay(ctx context.Context, now time.Time, days int) (map[string][]int, error) {
	type count struct {
		rule      string
		day, many int
	}
	const day = 24 * time.Hour
	first := now.UTC().Truncate(day).Add(-time.Duration(days-1) * day)
	counts, err := readAll(ctx, d.db, `
		SELECT rule_id, floor(extract(epoch FROM created_at - $1::timestamptz) / 86400)::int AS day, count(*) FROM alerts
		WHERE created_at >= $1 AND status <> 'suppressed' GROUP BY rule_id, day`,
		func(rows *sql.Rows, c *count) error { return rows.Scan(&c.rule, &c.day, &c.many) }, first)
	all := map[string][]int{}
	for _, c := range counts {
		if all[c.rule] == nil {
			all[c.rule] = make([]int, days)
		}
		all[c.rule][min(c.day, days-1)] += c.many // the clocks of the server and the database can differ
	}
	return all, err
}

// AuditDay sums the audit log up.
type AuditDay struct {
	People int
	Hours  [24]int // how many things happened in each hour
}

// Day returns what happened on the day in UTC that starts at the given time. Actor
// and action select entries as in Entries.
func (a *Audit) Day(ctx context.Context, start time.Time, actor, action string) (d AuditDay, err error) {
	type count struct {
		actor      string
		hour, many int
	}
	counts, err := readAll(ctx, a.db, `
		SELECT actor, floor(extract(epoch FROM at - $1::timestamptz) / 3600)::int AS hour, count(*) FROM audit_log
		WHERE at >= $1 AND at < $1::timestamptz + interval '24 hours' AND ($2 = '' OR actor = $2) AND ($3 = '' OR action = $3)
		GROUP BY actor, hour`,
		func(rows *sql.Rows, c *count) error { return rows.Scan(&c.actor, &c.hour, &c.many) }, start, storable(actor), storable(action))
	people := map[string]bool{}
	for _, c := range counts {
		d.Hours[c.hour] += c.many
		if c.actor != "" { // someone who isn't a user tried to log in
			people[c.actor] = true
		}
	}
	d.People = len(people)
	return d, err
}
