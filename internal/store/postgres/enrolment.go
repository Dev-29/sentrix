package postgres

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// Reasons why an enrolment token is refused.
var (
	ErrTokenUnknown = errors.New("the token is unknown")
	ErrTokenUsed    = errors.New("the token was used before")
	ErrTokenExpired = errors.New("the token has expired")
)

// ErrNoAgent means that no agent has the given ID.
var ErrNoAgent = errors.New("no agent has this ID")

func hashToken(token string) []byte {
	sum := sha256.Sum256([]byte(token))
	return sum[:]
}

// CreateToken returns a new token that lets one agent enrol within ttl. Only its
// hash is stored. The database's clock decides, here and in Enrol.
func (a *Agents) CreateToken(ctx context.Context, ttl time.Duration) (token string, expires time.Time, err error) {
	token = rand.Text()
	err = a.db.QueryRowContext(ctx, `
		INSERT INTO enrolment_tokens (token_hash, expires_at)
		VALUES ($1, now() + make_interval(secs => $2)) RETURNING expires_at`,
		hashToken(token), ttl.Seconds()).Scan(&expires)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("store token: %w", err)
	}
	return token, expires, nil
}

// Enrol uses up a token and registers a new agent, or does neither. If the token
// isn't valid, it returns one of the ErrToken errors.
func (a *Agents) Enrol(ctx context.Context, token, agentID string) error {
	tx, err := a.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("enrol agent: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck // does nothing after a commit

	// The row lock makes a second, simultaneous use wait for the first one.
	var used, expired bool
	err = tx.QueryRowContext(ctx, `
		SELECT used_at IS NOT NULL, expires_at <= now()
		FROM enrolment_tokens WHERE token_hash = $1 FOR UPDATE`, hashToken(token)).Scan(&used, &expired)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return ErrTokenUnknown
	case err != nil:
		return fmt.Errorf("look up token: %w", err)
	case used:
		return ErrTokenUsed
	case expired:
		return ErrTokenExpired
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO agents (agent_id) VALUES ($1)`, agentID); err != nil {
		return fmt.Errorf("register agent: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE enrolment_tokens SET used_at = now(), agent_id = $2 WHERE token_hash = $1`, hashToken(token), agentID); err != nil {
		return fmt.Errorf("use up token: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("enrol agent: %w", err)
	}
	return nil
}

// Revoke blocks an agent for good and returns since when it is blocked. It
// returns ErrNoAgent if the ID is unknown.
func (a *Agents) Revoke(ctx context.Context, agentID string) (since time.Time, err error) {
	err = a.db.QueryRowContext(ctx, `
		UPDATE agents SET revoked_at = coalesce(revoked_at, now()) WHERE agent_id = $1 RETURNING revoked_at`,
		agentID).Scan(&since)
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, ErrNoAgent
	}
	if err != nil {
		return time.Time{}, fmt.Errorf("revoke agent: %w", err)
	}
	return since, nil
}

// Revoked returns the IDs of all revoked agents.
func (a *Agents) Revoked(ctx context.Context) (map[string]bool, error) {
	rows, err := a.db.QueryContext(ctx, `SELECT agent_id FROM agents WHERE revoked_at IS NOT NULL`)
	if err != nil {
		return nil, fmt.Errorf("list revoked agents: %w", err)
	}
	defer rows.Close() //nolint:errcheck // rows.Err reports failures
	revoked := map[string]bool{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("list revoked agents: %w", err)
		}
		revoked[id] = true
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list revoked agents: %w", err)
	}
	return revoked, nil
}
