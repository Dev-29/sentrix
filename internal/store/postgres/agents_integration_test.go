//go:build integration

package postgres_test

import (
	"database/sql"
	"log/slog"
	"testing"
	"time"

	"sentrix/internal/envelope"
	"sentrix/internal/store"
	"sentrix/internal/store/postgres"
	"sentrix/internal/testenv"
)

func TestRecordHeartbeat(t *testing.T) {
	cfg := testenv.Databases(t)
	if _, err := store.Migrate(t.Context(), cfg, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	db, err := postgres.OpenDB(cfg.Postgres.DSN)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	agents := postgres.NewAgents(db)

	lastEvent := time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC)
	for _, h := range []envelope.Heartbeat{
		{Version: "v1", HostName: "old-name"},
		{Version: "v2", HostName: `new'); DROP TABLE agents; --`, BufferBytes: 5, BufferMaxBytes: 10, LastEventAt: lastEvent},
	} {
		if err := agents.RecordHeartbeat(t.Context(), "agent-7", h); err != nil {
			t.Fatal(err)
		}
		var got envelope.Heartbeat
		var event sql.Null[time.Time]
		var seen time.Time
		row := db.QueryRowContext(t.Context(), `SELECT version, host_name, buffer_bytes, buffer_max_bytes, last_event_at, last_seen_at
			FROM agents WHERE agent_id = 'agent-7'`)
		if err := row.Scan(&got.Version, &got.HostName, &got.BufferBytes, &got.BufferMaxBytes, &event, &seen); err != nil {
			t.Fatal(err)
		}
		if event.Valid {
			got.LastEventAt = event.V.UTC()
		}
		if got != h || time.Since(seen).Abs() > time.Minute {
			t.Errorf("stored %+v, seen %s; want %+v", got, seen, h)
		}
	}
}
