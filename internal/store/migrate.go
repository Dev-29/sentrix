// Package store holds what the two databases share.
package store

import (
	"context"
	"database/sql"
	"fmt"
	"io/fs"
	"log/slog"

	"github.com/pressly/goose/v3"

	"sentrix/internal/config"
	"sentrix/internal/store/clickhouse"
	"sentrix/internal/store/postgres"
	"sentrix/migrations"
)

// migrateLock is the PostgreSQL advisory lock key that serialises Migrate runs.
// The value is arbitrary but must never change.
const migrateLock = 0x7369656d // "siem"

// Migrate applies all pending migrations to PostgreSQL, then to ClickHouse, and
// returns how many it applied. ClickHouse has no locks of its own, so a
// PostgreSQL advisory lock covers the whole run.
func Migrate(ctx context.Context, cfg config.Server, log *slog.Logger) (applied int, err error) {
	pg, err := postgres.OpenDB(cfg.Postgres.DSN)
	if err != nil {
		return 0, err
	}
	defer pg.Close() //nolint:errcheck // nothing to flush

	lock, err := pg.Conn(ctx)
	if err != nil {
		return 0, fmt.Errorf("connect to postgres: %w", err)
	}
	// Closing pg ends this session, which also releases the lock.
	defer lock.Close() //nolint:errcheck // nothing to flush
	if _, err := lock.ExecContext(ctx, "SELECT pg_advisory_lock($1)", migrateLock); err != nil {
		return 0, fmt.Errorf("take migration lock: %w", err)
	}

	n, err := up(ctx, log, goose.DialectPostgres, pg, "postgres")
	applied += n
	if err != nil {
		return applied, err
	}

	ch := clickhouse.OpenDB(cfg.ClickHouse)
	defer ch.Close() //nolint:errcheck // nothing to flush
	n, err = up(ctx, log, goose.DialectClickHouse, ch, "clickhouse")
	applied += n
	if err != nil {
		return applied, err
	}
	if cfg.ClickHouse.APIUser == "" {
		log.Info("clickhouse.api_user isn't set, so no user for the API was created")
		return applied, nil
	}
	return applied, clickhouse.CreateReader(ctx, ch, cfg.ClickHouse.APIUser, cfg.ClickHouse.APIPassword)
}

func up(ctx context.Context, log *slog.Logger, dialect goose.Dialect, db *sql.DB, name string) (int, error) {
	files, err := fs.Sub(migrations.FS, name)
	if err != nil {
		return 0, err
	}
	provider, err := goose.NewProvider(dialect, db, files)
	if err != nil {
		return 0, fmt.Errorf("load %s migrations: %w", name, err)
	}
	results, err := provider.Up(ctx)
	if err != nil {
		return len(results), fmt.Errorf("migrate %s: %w", name, err)
	}
	for _, r := range results {
		log.Info("migration applied", "database", name, "file", r.Source.Path, "duration", r.Duration.String())
	}
	return len(results), nil
}
