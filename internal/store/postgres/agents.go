package postgres

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"sentrix/internal/envelope"
)

// Agents stores what is known about each agent.
type Agents struct {
	db *sql.DB
}

// NewAgents returns a handle on the agents table.
func NewAgents(db *sql.DB) *Agents { return &Agents{db} }

// RecordHeartbeat saves an agent's latest report. last_seen_at comes from this
// server's side, because the agent's clock can be wrong.
func (a *Agents) RecordHeartbeat(ctx context.Context, agentID string, h envelope.Heartbeat) error {
	lastEvent := sql.Null[time.Time]{V: h.LastEventAt, Valid: !h.LastEventAt.IsZero()}
	_, err := a.db.ExecContext(ctx, `
		INSERT INTO agents (agent_id, host_name, version, buffer_bytes, buffer_max_bytes, last_event_at, last_seen_at)
		VALUES ($1, $2, $3, $4, $5, $6, now())
		ON CONFLICT (agent_id) DO UPDATE SET
			host_name = excluded.host_name, version = excluded.version,
			buffer_bytes = excluded.buffer_bytes, buffer_max_bytes = excluded.buffer_max_bytes,
			last_event_at = excluded.last_event_at, last_seen_at = excluded.last_seen_at`,
		agentID, h.HostName, h.Version, h.BufferBytes, h.BufferMaxBytes, lastEvent)
	if err != nil {
		return fmt.Errorf("record heartbeat: %w", err)
	}
	return nil
}
