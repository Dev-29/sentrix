package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// Rule is a stored detection rule.
type Rule struct {
	ID, Format, Title, Level string
	Source                   string // YAML
	Enabled                  bool
	Checkpoint               time.Time // events stored until then have been searched
	LastRunAt                time.Time // zero if it never ran
	LastError                string    // of the last run, empty if it worked
}

// ErrNoRule means that no rule has the given ID.
var ErrNoRule = errors.New("no rule has this ID")

// ErrBuiltInRule means that a rule is one of the SIEM's own health checks.
var ErrBuiltInRule = errors.New("this is the ID of a built-in health rule")

// FormatHealth is the format of the built-in rules. They have no source.
const FormatHealth = "health"

// Detections stores rules and what they found.
type Detections struct {
	db       *sql.DB
	channels []string
}

// NewDetections returns the rules and alerts in db. Each new alert is announced
// on these channels.
func NewDetections(db *sql.DB, channels ...string) *Detections {
	return &Detections{db, append([]string{}, channels...)} // not nil, which would be NULL
}

// ImportRules stores all rules or none. A new rule is enabled, and looks at events
// that arrive from now on. A known one keeps its state.
func (d *Detections) ImportRules(ctx context.Context, rules []Rule) (added int, err error) {
	tx, err := d.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("import rules: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck // does nothing after a commit
	for _, r := range rules {
		var builtIn bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM rules WHERE rule_id = $1 AND format = 'health')`, r.ID).Scan(&builtIn); err != nil {
			return 0, fmt.Errorf("import rule %s: %w", r.ID, err)
		}
		if builtIn {
			return 0, fmt.Errorf("import rule %s: %w", r.ID, ErrBuiltInRule)
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO rules (rule_id, format, title, level, source) VALUES ($1, $2, $3, $4, $5)
			ON CONFLICT (rule_id) DO UPDATE SET format = excluded.format, title = excluded.title, level = excluded.level,
				source = excluded.source, updated_at = now()
			WHERE rules.source <> excluded.source`,
			r.ID, r.Format, r.Title, r.Level, r.Source); err != nil {
			return 0, fmt.Errorf("import rule %s: %w", r.ID, err)
		}
		result, err := tx.ExecContext(ctx, `
			INSERT INTO rule_state (rule_id, checkpoint) VALUES ($1, now()) ON CONFLICT DO NOTHING`, r.ID)
		if err != nil {
			return 0, fmt.Errorf("import rule %s: %w", r.ID, err)
		}
		n, err := result.RowsAffected()
		if err != nil {
			return 0, fmt.Errorf("import rule %s: %w", r.ID, err)
		}
		added += int(n)
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("import rules: %w", err)
	}
	return added, nil
}

// SetRuleEnabled turns a rule on or off. A rule that is turned on again skips what
// arrived in the meantime. It returns ErrNoRule if the ID is unknown.
func (d *Detections) SetRuleEnabled(ctx context.Context, id string, enabled bool) error {
	tx, err := d.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("change rule: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck // does nothing after a commit
	var before bool
	err = tx.QueryRowContext(ctx, `SELECT enabled FROM rules WHERE rule_id::text = $1 FOR UPDATE`, id).Scan(&before)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNoRule
	}
	if err != nil {
		return fmt.Errorf("change rule: %w", err)
	}
	if before == enabled {
		return nil
	}
	if _, err := tx.ExecContext(ctx, `UPDATE rules SET enabled = $2, updated_at = now() WHERE rule_id = $1`, id, enabled); err != nil {
		return fmt.Errorf("change rule: %w", err)
	}
	if enabled {
		if _, err := tx.ExecContext(ctx, `UPDATE rule_state SET checkpoint = now() WHERE rule_id = $1`, id); err != nil {
			return fmt.Errorf("change rule: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("change rule: %w", err)
	}
	return nil
}

// Rules returns all rules, ordered by title.
func (d *Detections) Rules(ctx context.Context) ([]Rule, error) {
	return readAll(ctx, d.db, selectRules+`ORDER BY title, rule_id`, scanRule)
}

// Rule returns one rule, or ErrNoRule.
func (d *Detections) Rule(ctx context.Context, id string) (Rule, error) {
	found, err := readAll(ctx, d.db, selectRules+`WHERE rule_id::text = $1`, scanRule, storable(id))
	if err != nil {
		return Rule{}, err
	}
	if len(found) == 0 {
		return Rule{}, ErrNoRule
	}
	return found[0], nil
}

const selectRules = `
	SELECT rule_id, format, title, level, source, enabled, checkpoint, last_run_at, last_error
	FROM rules JOIN rule_state USING (rule_id) `

func scanRule(rows *sql.Rows, r *Rule) error {
	var lastRun sql.Null[time.Time]
	err := rows.Scan(&r.ID, &r.Format, &r.Title, &r.Level, &r.Source, &r.Enabled, &r.Checkpoint, &lastRun, &r.LastError)
	r.LastRunAt = lastRun.V
	return err
}

// RecordRuleError notes why a run of the rule failed. Its checkpoint stays.
func (d *Detections) RecordRuleError(ctx context.Context, id, message string) error {
	if _, err := d.db.ExecContext(ctx, `
		UPDATE rule_state SET last_run_at = now(), last_error = $2 WHERE rule_id = $1`, id, displayText(message)); err != nil {
		return fmt.Errorf("record rule error: %w", err)
	}
	return nil
}
