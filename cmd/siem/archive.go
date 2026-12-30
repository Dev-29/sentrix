package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"sentrix/internal/archive"
	"sentrix/internal/config"
	"sentrix/internal/store/clickhouse"
	"sentrix/internal/store/postgres"
)

func newArchiver(cfg config.Server, events *clickhouse.Events, db *sql.DB, log *slog.Logger) *archive.Archiver {
	bucket := clickhouse.Bucket{URL: cfg.Archive.URL, AccessKey: cfg.Archive.AccessKey, SecretKey: cfg.Archive.SecretKey}
	return archive.New(events, postgres.NewArchive(db), bucket, log)
}

// runArchive copies all days that are due now, instead of within an hour.
func (c cli) runArchive(ctx context.Context, args []string) int {
	cmd := c.newCommand("admin archive run")
	if !cmd.parse(args) {
		return 2
	}
	cfg, log, err := cmd.load(config.NeedsPostgres, config.NeedsClickHouse, config.NeedsArchive)
	if err != nil {
		return cmd.fail(err)
	}
	events, err := clickhouse.OpenEvents(cfg.ClickHouse)
	if err != nil {
		return cmd.fail(err)
	}
	defer events.Close() //nolint:errcheck // nothing to flush
	db, err := postgres.OpenDB(cfg.Postgres.DSN)
	if err != nil {
		return cmd.fail(err)
	}
	defer db.Close() //nolint:errcheck // nothing to flush
	n, err := newArchiver(cfg, events, db, log).Pass(ctx, time.Now())
	_, _ = fmt.Fprintf(c.stdout, "%d days archived\n", n)
	if err != nil {
		return cmd.fail(err)
	}
	return 0
}

// listArchive shows what is known about the days that ClickHouse still has.
func (c cli) listArchive(ctx context.Context, args []string) int {
	cmd := c.newCommand("admin archive list")
	if !cmd.parse(args) {
		return 2
	}
	cfg, _, err := cmd.load(config.NeedsPostgres)
	if err != nil {
		return cmd.fail(err)
	}
	db, err := postgres.OpenDB(cfg.Postgres.DSN)
	if err != nil {
		return cmd.fail(err)
	}
	defer db.Close() //nolint:errcheck // nothing to flush
	days, err := postgres.NewArchive(db).Days(ctx, time.Now().AddDate(0, 0, -archive.Retention))
	if err != nil {
		return cmd.fail(err)
	}
	failed := false
	for _, d := range days {
		_, _ = fmt.Fprint(c.stdout, d.Day.Format(time.DateOnly))
		if !d.ArchivedAt.IsZero() {
			_, _ = fmt.Fprintf(c.stdout, " events=%d archived=%s", d.Events, d.ArchivedAt.Format(time.RFC3339))
		}
		if !d.FailedSince.IsZero() {
			failed = true
			_, _ = fmt.Fprintf(c.stdout, " failed_since=%s error=%s", d.FailedSince.Format(time.RFC3339), printable(d.LastError))
		}
		_, _ = fmt.Fprintln(c.stdout)
	}
	if failed {
		return cmd.fail(errors.New("some days could not be archived"))
	}
	return 0
}
