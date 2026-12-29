package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	maxName = 256 // bytes, of a person
	// MaxSuppressionTime is how long a suppression can last. After that someone has
	// to decide again.
	MaxSuppressionTime = 365 * 24 * time.Hour
	// maxSuppressions limits those that are active for one rule at a time, because
	// each one makes the rule's query longer.
	maxSuppressions = 50
)

// Suppression keeps a rule from raising alerts about events that fit a condition.
type Suppression struct {
	ID                   int64
	RuleID, RuleTitle    string
	Condition            string // YAML
	Owner, Reason        string
	CreatedAt, ExpiresAt time.Time
	Alerts               int       // how many it has held back
	LastAlertAt          time.Time // when the last of their events happened, or zero
}

// ErrNoSuppression means that no active suppression has the given ID.
var ErrNoSuppression = errors.New("no active suppression has this ID")

// AddSuppression stores a suppression and returns its ID. The caller has checked
// the condition.
func (d *Detections) AddSuppression(ctx context.Context, s Suppression) (id int64, err error) {
	for _, text := range []string{s.Owner, s.Reason} {
		if strings.TrimSpace(text) == "" || len(text) > maxNote {
			return 0, errors.New("a suppression needs an owner and a reason")
		}
	}
	if d := time.Until(s.ExpiresAt); d <= 0 || d > MaxSuppressionTime {
		return 0, fmt.Errorf("a suppression must end within %d days", int(MaxSuppressionTime.Hours()/24))
	}
	tx, err := d.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("add suppression: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck // does nothing after a commit
	var format string
	var active int
	err = tx.QueryRowContext(ctx, `SELECT format FROM rules WHERE rule_id::text = $1 FOR UPDATE`, s.RuleID).Scan(&format)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return 0, ErrNoRule
	case err != nil:
		return 0, fmt.Errorf("add suppression: %w", err)
	case format == FormatHealth:
		return 0, fmt.Errorf("%w: it looks at no events that a condition could describe, but you can disable it", ErrBuiltInRule)
	}
	if err := tx.QueryRowContext(ctx, `
		SELECT count(*) FROM suppressions WHERE rule_id = $1 AND expires_at > now()`, s.RuleID).Scan(&active); err != nil {
		return 0, fmt.Errorf("add suppression: %w", err)
	}
	if active >= maxSuppressions {
		return 0, fmt.Errorf("the rule already has %d active suppressions; change the rule instead", active)
	}
	if err := tx.QueryRowContext(ctx, `
		INSERT INTO suppressions (rule_id, condition, owner, reason, expires_at) VALUES ($1, $2, $3, $4, $5) RETURNING suppression_id`,
		s.RuleID, s.Condition, storable(s.Owner), storable(s.Reason), s.ExpiresAt).Scan(&id); err != nil {
		return 0, fmt.Errorf("add suppression: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("add suppression: %w", err)
	}
	return id, nil
}

// EndSuppression lets a suppression expire now. It stays in the list.
func (d *Detections) EndSuppression(ctx context.Context, id int64) error {
	result, err := d.db.ExecContext(ctx, `
		UPDATE suppressions SET expires_at = now() WHERE suppression_id = $1 AND expires_at > now()`, id)
	if err != nil {
		return fmt.Errorf("end suppression: %w", err)
	}
	if n, err := result.RowsAffected(); err != nil || n == 0 {
		return errors.Join(err, ErrNoSuppression)
	}
	return nil
}

// ActiveSuppressions returns those that haven't expired, by rule and oldest first.
func (d *Detections) ActiveSuppressions(ctx context.Context) (map[string][]Suppression, error) {
	all, err := d.suppressions(ctx, `WHERE expires_at > now() ORDER BY suppression_id`)
	byRule := map[string][]Suppression{}
	for _, s := range all {
		byRule[s.RuleID] = append(byRule[s.RuleID], s)
	}
	return byRule, err
}

// Suppressions returns all suppressions, also expired ones, newest first.
func (d *Detections) Suppressions(ctx context.Context) ([]Suppression, error) {
	return d.suppressions(ctx, `ORDER BY suppression_id DESC`)
}

func (d *Detections) suppressions(ctx context.Context, which string) ([]Suppression, error) {
	return readAll(ctx, d.db, `
		SELECT suppression_id, rule_id, title, condition, owner, reason, suppressions.created_at, expires_at, alerts, last_alert_at
		FROM suppressions JOIN rules USING (rule_id) CROSS JOIN LATERAL (
			SELECT count(*) AS alerts, max(last_event_at) AS last_alert_at FROM alerts a WHERE a.suppression_id = suppressions.suppression_id
		) AS held_back `+which,
		func(rows *sql.Rows, s *Suppression) error {
			var last sql.Null[time.Time]
			err := rows.Scan(&s.ID, &s.RuleID, &s.RuleTitle, &s.Condition, &s.Owner, &s.Reason, &s.CreatedAt, &s.ExpiresAt, &s.Alerts, &last)
			s.LastAlertAt = last.V
			return err
		})
}
