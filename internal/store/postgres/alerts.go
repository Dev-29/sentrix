package postgres

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/json/v2"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"sentrix/internal/alert"
)

// maxEvidence is how many events of one step an alert keeps. An attacker decides
// how many events there are.
const maxEvidence = 1000

// sameAlert is how long an attack may pause and still belong to its open alert.
const sameAlert = time.Hour

// Status is where an alert is in its life: new, then investigating, then closed.
// A suppressed alert only records what a suppression held back.
type Status string

// Values of Status.
const (
	StatusNew           Status = "new"
	StatusInvestigating Status = "investigating"
	StatusClosed        Status = "closed"
	StatusSuppressed    Status = "suppressed"
)

// Alert is something a rule found.
type Alert struct {
	ID                        int64 // set by the database, like Status, CloseReason and RiskScore
	RuleID, Title, Level      string
	Status                    Status
	CloseReason               string
	RiskScore                 int
	Group                     []GroupValue
	Detail                    string // what a health check saw, or who wrote the rule
	FirstEventAt, LastEventAt time.Time
	CreatedAt                 time.Time  // set by the database
	AssetCriticality          string     // the highest of all events
	ThreatMatch               bool       // of any event
	SuppressionID             int64      // 0 if nothing held the alert back
	Events                    int        // how many the alert keeps
	Evidence                  []Evidence // only for SaveRun
	EvidenceTruncated         bool       // there were more events than an alert keeps
}

// GroupValue is a field that all events of an alert have in common.
type GroupValue struct{ Field, Value string }

// Evidence is an event that belongs to an alert.
type Evidence struct {
	EventID string
	Time    time.Time
	Step    string
}

// ErrCheckpointMoved means that another detector has run the rule in the meantime.
var ErrCheckpointMoved = errors.New("another detector ran the rule at the same time")

// SaveRun stores what a rule found together with its new checkpoint and the
// notifications, or nothing at all. It returns the alerts that are new.
//
// Nothing happens if all events of a match are known, so the same events can be
// searched again. Otherwise the match belongs to the open alert of the same rule
// and group that is nearest in time and at most an hour away, or becomes a new one.
func (d *Detections) SaveRun(ctx context.Context, ruleID string, from, to time.Time, found []Alert) (created []Alert, err error) {
	tx, err := d.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("save alerts: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck // does nothing after a commit

	// This row lock also keeps other detectors away from the rule's alerts.
	var checkpoint time.Time
	if err := tx.QueryRowContext(ctx, `SELECT checkpoint FROM rule_state WHERE rule_id = $1 FOR UPDATE`, ruleID).Scan(&checkpoint); err != nil {
		return nil, fmt.Errorf("read checkpoint: %w", err)
	}
	if !checkpoint.Equal(from) {
		return nil, ErrCheckpointMoved
	}
	for _, a := range found {
		isNew, err := d.saveAlert(ctx, tx, &a)
		if err != nil {
			return nil, fmt.Errorf("save alert: %w", err)
		}
		if isNew {
			created = append(created, a)
		}
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE rule_state SET checkpoint = $2, last_run_at = now(), last_error = '' WHERE rule_id = $1`, ruleID, to); err != nil {
		return nil, fmt.Errorf("save checkpoint: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("save alerts: %w", err)
	}
	return created, nil
}

func (d *Detections) saveAlert(ctx context.Context, tx *sql.Tx, a *Alert) (isNew bool, err error) {
	hash := groupHash(a.Group)
	if known, err := allKnown(ctx, tx, a, hash); err != nil || known {
		return false, err
	}
	// The lock keeps an analyst from closing the alert until this is done.
	level, criticality, threat := a.Level, "", false
	err = tx.QueryRowContext(ctx, `
		SELECT alert_id, level, asset_criticality, threat_match FROM alerts
		WHERE rule_id = $1 AND group_hash = $2 AND status <> 'closed' AND coalesce(suppression_id, 0) = $3
			AND first_event_at <= $5 AND last_event_at >= $4
		ORDER BY greatest(first_event_at - $7, $6 - last_event_at, interval '0'), alert_id DESC LIMIT 1 FOR UPDATE`,
		a.RuleID, hash, a.SuppressionID, a.FirstEventAt.Add(-sameAlert), a.LastEventAt.Add(sameAlert), a.FirstEventAt, a.LastEventAt).
		Scan(&a.ID, &level, &criticality, &threat)
	isNew = errors.Is(err, sql.ErrNoRows)
	if isNew {
		err = d.createAlert(ctx, tx, a, hash)
	}
	if err != nil {
		return false, err
	}
	truncated, err := addEvidence(ctx, tx, a)
	if err != nil {
		return false, err
	}
	a.AssetCriticality, a.ThreatMatch = alert.Higher(a.AssetCriticality, criticality), a.ThreatMatch || threat
	a.RiskScore = alert.RiskScore(level, a.AssetCriticality, a.ThreatMatch)
	_, err = tx.ExecContext(ctx, `
		UPDATE alerts SET first_event_at = least(first_event_at, $2), last_event_at = greatest(last_event_at, $3),
			evidence_truncated = evidence_truncated OR $4, asset_criticality = $5, threat_match = $6,
			risk_score = $7, updated_at = now()
		WHERE alert_id = $1`,
		a.ID, a.FirstEventAt, a.LastEventAt, truncated || a.EvidenceTruncated, a.AssetCriticality, a.ThreatMatch, a.RiskScore)
	return isNew, err
}

// createAlert stores a new alert without its evidence, along with a notification
// for each channel. A suppressed alert has no notifications.
func (d *Detections) createAlert(ctx context.Context, tx *sql.Tx, a *Alert, hash []byte) error {
	group := map[string]string{}
	for _, g := range a.Group {
		group[displayText(g.Field)] = displayText(g.Value)
	}
	fields, err := json.Marshal(group)
	if err != nil {
		return err
	}
	a.Status = StatusNew
	if a.SuppressionID != 0 {
		a.Status = StatusSuppressed
	}
	a.RiskScore = alert.RiskScore(a.Level, a.AssetCriticality, a.ThreatMatch)
	err = tx.QueryRowContext(ctx, `
		INSERT INTO alerts (rule_id, title, level, status, suppression_id, group_fields, group_hash, first_event_at, last_event_at,
			asset_criticality, threat_match, risk_score, detail)
		VALUES ($1, $2, $3, $4, nullif($5, 0), $6, $7, $8, $9, $10, $11, $12, $13) RETURNING alert_id`,
		a.RuleID, a.Title, a.Level, a.Status, a.SuppressionID, string(fields), hash, a.FirstEventAt, a.LastEventAt,
		a.AssetCriticality, a.ThreatMatch, a.RiskScore, a.Detail).Scan(&a.ID)
	if err != nil || a.Status == StatusSuppressed {
		return err
	}
	_, err = tx.ExecContext(ctx, `
		INSERT INTO notification_outbox (alert_id, channel) SELECT $1, unnest($2::text[])`, a.ID, d.channels)
	return err
}

// allKnown reports whether the rule has seen all events of the match before, also
// if their alert has been closed since or was suppressed.
//
// An alert that is full doesn't know all of its events. So an event also counts as
// known if it falls into the time of such an alert that isn't open any more.
func allKnown(ctx context.Context, tx *sql.Tx, a *Alert, hash []byte) (known bool, err error) {
	ids, times, steps := make([]string, len(a.Evidence)), make([]time.Time, len(a.Evidence)), make([]string, len(a.Evidence))
	for i, e := range a.Evidence {
		ids[i], times[i], steps[i] = e.EventID, e.Time, e.Step
	}
	err = tx.QueryRowContext(ctx, `
		WITH full_steps AS (
			SELECT step, first_event_at, last_event_at FROM alerts JOIN alert_evidence USING (alert_id)
			WHERE rule_id = $1 AND group_hash = $2 AND evidence_truncated AND status IN ('closed', 'suppressed')
			GROUP BY alert_id, step HAVING count(*) >= $6
		)
		SELECT NOT EXISTS (
			SELECT 1 FROM unnest($3::text[], $4::timestamptz[], $5::text[]) AS event (id, at, step)
			WHERE NOT EXISTS (SELECT 1 FROM alert_evidence JOIN alerts USING (alert_id) WHERE rule_id = $1 AND event_id = event.id)
				AND NOT EXISTS (SELECT 1 FROM full_steps f WHERE f.step = event.step AND event.at BETWEEN first_event_at AND last_event_at)
		) AND (NOT $7 OR EXISTS (SELECT 1 FROM full_steps WHERE last_event_at >= $8))`,
		a.RuleID, hash, ids, times, steps, maxEvidence, a.EvidenceTruncated, a.LastEventAt).Scan(&known)
	return known, err
}

// addEvidence adds the events that the alert doesn't have yet, as long as there is
// room. It returns whether there wasn't enough.
func addEvidence(ctx context.Context, tx *sql.Tx, a *Alert) (truncated bool, err error) {
	have, kept := map[string]bool{}, map[string]int{}
	rows, err := tx.QueryContext(ctx, `SELECT event_id, step FROM alert_evidence WHERE alert_id = $1`, a.ID)
	if err != nil {
		return false, err
	}
	defer rows.Close() //nolint:errcheck // rows.Err reports failures
	for rows.Next() {
		var id, step string
		if err := rows.Scan(&id, &step); err != nil {
			return false, err
		}
		have[id] = true
		kept[step]++
	}
	if err := rows.Err(); err != nil {
		return false, err
	}
	var ids, steps []string
	var times []time.Time
	for _, e := range a.Evidence {
		if have[e.EventID] {
			continue
		}
		if kept[e.Step] >= maxEvidence {
			truncated = true
			continue
		}
		have[e.EventID] = true
		kept[e.Step]++
		ids, times, steps = append(ids, e.EventID), append(times, e.Time), append(steps, e.Step)
	}
	if len(ids) == 0 {
		return truncated, nil
	}
	_, err = tx.ExecContext(ctx, `
		INSERT INTO alert_evidence (alert_id, event_id, event_time, step)
		SELECT $1, * FROM unnest($2::text[], $3::timestamptz[], $4::text[])`, a.ID, ids, times, steps)
	return truncated, err
}

// groupHash identifies a group. Each part is length-prefixed, so two different
// groups can't run together.
func groupHash(group []GroupValue) []byte {
	h := sha256.New()
	for _, g := range group {
		for _, part := range []string{g.Field, g.Value} {
			var n [8]byte
			binary.BigEndian.PutUint64(n[:], uint64(len(part)))
			h.Write(n[:])
			h.Write([]byte(part))
		}
	}
	return h.Sum(nil)
}

// storable returns s without what PostgreSQL refuses to store: an attacker could
// otherwise stop a rule with a zero byte or invalid UTF-8.
func storable(s string) string {
	return strings.ReplaceAll(strings.ToValidUTF8(s, "\ufffd"), "\x00", "\ufffd")
}

// displayText returns a short form of s that can be stored.
func displayText(s string) string {
	const limit = 1000
	if len(s) > limit {
		return storable(s[:limit]) + "…"
	}
	return storable(s)
}

// ErrNoAlert means that no alert has the given ID.
var ErrNoAlert = errors.New("no alert has this ID")

const selectAlerts = `
	SELECT alert_id, rule_id, title, level, status, coalesce(close_reason, ''), risk_score, group_fields, detail, first_event_at, last_event_at,
		asset_criticality, threat_match, coalesce(suppression_id, 0), evidence_truncated, created_at,
		(SELECT count(*) FROM alert_evidence e WHERE e.alert_id = alerts.alert_id)
	FROM alerts `

// Alerts returns the newest alerts with one of the statuses, newest first.
func (d *Detections) Alerts(ctx context.Context, limit int, statuses ...Status) ([]Alert, error) {
	return readAll(ctx, d.db, selectAlerts+`WHERE status = ANY($2) ORDER BY alert_id DESC LIMIT $1`, scanAlert, limit, statuses)
}

// AlertQuery selects alerts. Empty fields select nothing in particular.
type AlertQuery struct {
	Statuses []Status
	Level    string
	RuleID   string
	Host     string // that all events of the alert have in common
	ByRisk   bool   // highest risk score first, instead of newest first
	After    Alert  // continue after this one: only ID and RiskScore count
	Limit    int
}

// FindAlerts returns the alerts that a query selects.
func (d *Detections) FindAlerts(ctx context.Context, q AlertQuery) ([]Alert, error) {
	order, after := `alert_id DESC`, `alert_id < $4 AND $5::int IS NOT NULL` // each parameter needs a use
	if q.ByRisk {
		order, after = `risk_score DESC, alert_id DESC`, `(risk_score, alert_id) < ($5, $4)`
	}
	return readAll(ctx, d.db, selectAlerts+`
		WHERE status = ANY($1) AND ($2 = '' OR level = $2) AND ($3 = '' OR rule_id::text = $3)
			AND ($7 = '' OR group_fields->>'host.name' = $7) AND ($4 = 0 OR `+after+`)
		ORDER BY `+order+` LIMIT $6`, scanAlert, q.Statuses, q.Level, q.RuleID, q.After.ID, q.After.RiskScore, q.Limit, displayText(q.Host))
}

// Alert returns one alert, or ErrNoAlert.
func (d *Detections) Alert(ctx context.Context, id int64) (Alert, error) {
	return oneAlert(ctx, d.db, id)
}

func oneAlert(ctx context.Context, db querier, id int64) (Alert, error) {
	found, err := readAll(ctx, db, selectAlerts+`WHERE alert_id = $1`, scanAlert, id)
	if err != nil {
		return Alert{}, err
	}
	if len(found) == 0 {
		return Alert{}, ErrNoAlert
	}
	return found[0], nil
}

// Evidence returns the events of an alert in time order.
func (d *Detections) Evidence(ctx context.Context, alertID int64) ([]Evidence, error) {
	return readAll(ctx, d.db, `
		SELECT event_id, event_time, step FROM alert_evidence WHERE alert_id = $1 ORDER BY event_time, event_id`,
		func(rows *sql.Rows, e *Evidence) error { return rows.Scan(&e.EventID, &e.Time, &e.Step) }, alertID)
}

func scanAlert(rows *sql.Rows, a *Alert) error {
	var fields []byte
	if err := rows.Scan(&a.ID, &a.RuleID, &a.Title, &a.Level, &a.Status, &a.CloseReason, &a.RiskScore, &fields, &a.Detail,
		&a.FirstEventAt, &a.LastEventAt, &a.AssetCriticality, &a.ThreatMatch, &a.SuppressionID, &a.EvidenceTruncated, &a.CreatedAt, &a.Events); err != nil {
		return err
	}
	var group map[string]string
	if err := json.Unmarshal(fields, &group); err != nil {
		return err
	}
	for _, name := range slices.Sorted(maps.Keys(group)) {
		a.Group = append(a.Group, GroupValue{name, group[name]})
	}
	return nil
}
