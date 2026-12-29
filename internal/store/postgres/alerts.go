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
)

// maxEvidence is how many events of one step an alert keeps. An attacker decides
// how many events there are.
const maxEvidence = 1000

// Alert is something a rule found.
type Alert struct {
	ID                        int64 // set by the database
	RuleID, Title, Level      string
	Group                     []GroupValue
	FirstEventAt, LastEventAt time.Time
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

// SaveRun stores what a rule found together with its new checkpoint, or neither.
// It returns the alerts that are new. A match belongs to an earlier alert if the
// rule and the group are the same and their times overlap, so the same events can
// be searched again without a second alert.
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
		isNew, err := saveAlert(ctx, tx, &a)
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

func saveAlert(ctx context.Context, tx *sql.Tx, a *Alert) (isNew bool, err error) {
	hash := groupHash(a.Group)
	err = tx.QueryRowContext(ctx, `
		SELECT alert_id FROM alerts
		WHERE rule_id = $1 AND group_hash = $2 AND first_event_at <= $4 AND last_event_at >= $3
		ORDER BY alert_id LIMIT 1`, a.RuleID, hash, a.FirstEventAt, a.LastEventAt).Scan(&a.ID)
	if errors.Is(err, sql.ErrNoRows) {
		if known, err := allKnown(ctx, tx, a); err != nil || known {
			return false, err
		}
		isNew = true
		group := map[string]string{}
		for _, g := range a.Group {
			group[displayText(g.Field)] = displayText(g.Value)
		}
		fields, err := json.Marshal(group)
		if err != nil {
			return false, err
		}
		err = tx.QueryRowContext(ctx, `
			INSERT INTO alerts (rule_id, title, level, group_fields, group_hash, first_event_at, last_event_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING alert_id`,
			a.RuleID, a.Title, a.Level, string(fields), hash, a.FirstEventAt, a.LastEventAt).Scan(&a.ID)
		if err != nil {
			return false, err
		}
	} else if err != nil {
		return false, err
	}
	truncated, err := addEvidence(ctx, tx, a)
	if err != nil {
		return false, err
	}
	_, err = tx.ExecContext(ctx, `
		UPDATE alerts SET first_event_at = least(first_event_at, $2), last_event_at = greatest(last_event_at, $3),
			evidence_truncated = evidence_truncated OR $4, updated_at = now()
		WHERE alert_id = $1 AND (first_event_at > $2 OR last_event_at < $3 OR evidence_truncated < $4)`,
		a.ID, a.FirstEventAt, a.LastEventAt, truncated || a.EvidenceTruncated)
	return isNew, err
}

// allKnown reports whether all events belong to earlier alerts of the rule. That
// happens if a copy of an event has another time than the first one had.
func allKnown(ctx context.Context, tx *sql.Tx, a *Alert) (known bool, err error) {
	ids := make([]string, len(a.Evidence))
	for i, e := range a.Evidence {
		ids[i] = e.EventID
	}
	err = tx.QueryRowContext(ctx, `
		SELECT NOT EXISTS (
			SELECT 1 FROM unnest($2::text[]) AS event (id) WHERE NOT EXISTS (
				SELECT 1 FROM alert_evidence JOIN alerts USING (alert_id) WHERE rule_id = $1 AND event_id = event.id))`,
		a.RuleID, ids).Scan(&known)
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

// displayText returns s in a form that PostgreSQL can store: an attacker could
// otherwise stop a rule with a zero byte, invalid UTF-8 or a huge value.
func displayText(s string) string {
	const limit = 1000
	cut := len(s) > limit
	if cut {
		s = s[:limit]
	}
	s = strings.ReplaceAll(strings.ToValidUTF8(s, "\ufffd"), "\x00", "\ufffd")
	if cut {
		s += "…"
	}
	return s
}

// ErrNoAlert means that no alert has the given ID.
var ErrNoAlert = errors.New("no alert has this ID")

const alertColumns = `alert_id, rule_id, title, level, group_fields, first_event_at, last_event_at, evidence_truncated`

// Alerts returns the newest alerts, newest first.
func (d *Detections) Alerts(ctx context.Context, limit int) ([]Alert, error) {
	return readAll(ctx, d.db, `SELECT `+alertColumns+` FROM alerts ORDER BY alert_id DESC LIMIT $1`, scanAlert, limit)
}

// Alert returns one alert, or ErrNoAlert.
func (d *Detections) Alert(ctx context.Context, id int64) (Alert, error) {
	found, err := readAll(ctx, d.db, `SELECT `+alertColumns+` FROM alerts WHERE alert_id = $1`, scanAlert, id)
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
	if err := rows.Scan(&a.ID, &a.RuleID, &a.Title, &a.Level, &fields, &a.FirstEventAt, &a.LastEventAt, &a.EvidenceTruncated); err != nil {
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
