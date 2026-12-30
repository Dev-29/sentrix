package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// IDs of the built-in health rules, which a migration creates.
const (
	RuleAgentStopped  = "5e000000-0000-4000-8000-000000000001"
	RuleSourceSilent  = "5e000000-0000-4000-8000-000000000002"
	RuleParseFailures = "5e000000-0000-4000-8000-000000000003"
	RuleQueueLag      = "5e000000-0000-4000-8000-000000000004"
	RuleArchive       = "5e000000-0000-4000-8000-000000000005"
	RuleCertificate   = "5e000000-0000-4000-8000-000000000006"
)

// Finding is trouble that a health check sees right now.
type Finding struct {
	Group  []GroupValue // what has the trouble
	Since  time.Time    // when it began
	Detail string
}

// SaveHealth stores what a health check found, and returns the alerts that are new.
//
// Trouble that goes on belongs to the same alert for as long as it lasts, also if
// that alert has been closed. New trouble belongs to an open alert that is at most
// an hour old, or becomes a new one. A check that is disabled stores nothing.
func (d *Detections) SaveHealth(ctx context.Context, ruleID string, findings []Finding) (created []Alert, err error) {
	tx, err := d.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("save health alerts: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck // does nothing after a commit
	var title, level string
	var enabled bool
	var now time.Time
	if err := tx.QueryRowContext(ctx, `
		SELECT title, level, enabled, clock_timestamp() FROM rules JOIN rule_state USING (rule_id)
		WHERE rule_id = $1 AND format = 'health' FOR UPDATE OF rule_state`, ruleID).Scan(&title, &level, &enabled, &now); err != nil {
		return nil, fmt.Errorf("read health rule: %w", err)
	}
	if !enabled {
		return nil, nil
	}
	for _, f := range findings {
		a := Alert{RuleID: ruleID, Title: title, Level: level, Group: f.Group, Detail: f.Detail, FirstEventAt: f.Since, LastEventAt: now}
		isNew, err := d.saveFinding(ctx, tx, &a)
		if err != nil {
			return nil, fmt.Errorf("save health alert: %w", err)
		}
		if isNew {
			created = append(created, a)
		}
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE rule_state SET checkpoint = $2, last_run_at = $2, last_error = '' WHERE rule_id = $1`, ruleID, now); err != nil {
		return nil, fmt.Errorf("save health alerts: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("save health alerts: %w", err)
	}
	return created, nil
}

func (d *Detections) saveFinding(ctx context.Context, tx *sql.Tx, a *Alert) (isNew bool, err error) {
	hash := groupHash(a.Group)
	err = tx.QueryRowContext(ctx, `
		SELECT alert_id FROM alerts
		WHERE rule_id = $1 AND group_hash = $2 AND (last_event_at >= $3 OR status <> 'closed' AND last_event_at >= $4)
		ORDER BY alert_id DESC LIMIT 1 FOR UPDATE`, a.RuleID, hash, a.FirstEventAt, a.FirstEventAt.Add(-sameAlert)).Scan(&a.ID)
	if err == nil {
		_, err = tx.ExecContext(ctx, `UPDATE alerts SET last_event_at = $2, updated_at = now() WHERE alert_id = $1`, a.ID, a.LastEventAt)
		return false, err
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}
	for _, g := range a.Group {
		if g.Field != "host.name" {
			continue
		}
		err := tx.QueryRowContext(ctx, `SELECT criticality FROM assets WHERE host_name = $1`, storable(strings.ToLower(g.Value))).Scan(&a.AssetCriticality)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return false, err
		}
	}
	return true, d.createAlert(ctx, tx, a, hash)
}

// StoppedAgent is an agent that doesn't send heartbeats any more.
type StoppedAgent struct {
	ID, HostName string
	LastSeenAt   time.Time
}

// StoppedAgents returns the agents that have reported before, but not for the
// given time. Revoked agents don't count.
func (a *Agents) StoppedAgents(ctx context.Context, silent time.Duration) ([]StoppedAgent, error) {
	return readAll(ctx, a.db, `
		SELECT agent_id, host_name, last_seen_at FROM agents
		WHERE revoked_at IS NULL AND last_seen_at < now() - $1 * interval '1 millisecond' ORDER BY agent_id`,
		func(rows *sql.Rows, s *StoppedAgent) error { return rows.Scan(&s.ID, &s.HostName, &s.LastSeenAt) }, silent.Milliseconds())
}

// UnwatchedAgents returns the IDs of the agents that are revoked or have stopped.
// Nobody expects logs from them.
func (a *Agents) UnwatchedAgents(ctx context.Context, silent time.Duration) (map[string]bool, error) {
	ids, err := readAll(ctx, a.db, `
		SELECT agent_id FROM agents WHERE revoked_at IS NOT NULL OR last_seen_at < now() - $1 * interval '1 millisecond'`,
		func(rows *sql.Rows, id *string) error { return rows.Scan(id) }, silent.Milliseconds())
	unwatched := map[string]bool{}
	for _, id := range ids {
		unwatched[id] = true
	}
	return unwatched, err
}
