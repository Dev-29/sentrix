//go:build integration

package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"sentrix/internal/config"
	"sentrix/internal/store/clickhouse"
	"sentrix/internal/store/postgres"
)

const allMigrations = 2

// throwaway returns a config pointing at new, empty databases on the running
// services. They are dropped when the test ends.
func throwaway(t *testing.T) config.Server {
	t.Helper()
	cfg, err := config.LoadServer("", os.LookupEnv)
	if err != nil {
		t.Fatalf("integration tests need the services: run `make up`, then `make test-integration`: %v", err)
	}
	name := "test_" + strings.ToLower(rand.Text())

	pg, err := postgres.OpenDB(cfg.Postgres.DSN)
	if err != nil {
		t.Fatal(err)
	}
	ch := clickhouse.OpenDB(cfg.ClickHouse)
	exec := func(db *sql.DB, stmt string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if _, err := db.ExecContext(ctx, stmt); err != nil {
			t.Errorf("%s: %v", stmt, err)
		}
	}
	exec(pg, "CREATE DATABASE "+name)
	exec(ch, "CREATE DATABASE "+name)
	t.Cleanup(func() {
		exec(pg, "DROP DATABASE "+name+" WITH (FORCE)")
		exec(ch, "DROP DATABASE "+name)
		_ = pg.Close()
		_ = ch.Close()
	})

	dsn, err := url.Parse(cfg.Postgres.DSN)
	if err != nil {
		t.Fatal(err)
	}
	dsn.Path = "/" + name
	cfg.Postgres.DSN = dsn.String()
	cfg.ClickHouse.Database = name
	return cfg
}

// snapshot describes the schema and migration history of both databases.
func snapshot(t *testing.T, cfg config.Server) []string {
	t.Helper()
	pg, err := postgres.OpenDB(cfg.Postgres.DSN)
	if err != nil {
		t.Fatal(err)
	}
	defer pg.Close()
	ch := clickhouse.OpenDB(cfg.ClickHouse)
	defer ch.Close()

	var out []string
	collect := func(db *sql.DB, query string) {
		t.Helper()
		rows, err := db.QueryContext(t.Context(), query)
		if err != nil {
			t.Fatalf("%s: %v", query, err)
		}
		defer rows.Close()
		for rows.Next() {
			var s string
			if err := rows.Scan(&s); err != nil {
				t.Fatal(err)
			}
			out = append(out, s)
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
	}
	collect(pg, `SELECT concat_ws(' ', table_name, column_name, data_type, is_nullable, column_default)
		FROM information_schema.columns WHERE table_schema = 'public' ORDER BY table_name, ordinal_position`)
	collect(pg, `SELECT indexdef FROM pg_indexes WHERE schemaname = 'public' ORDER BY indexname`)
	collect(pg, `SELECT concat_ws(' ', id, version_id, is_applied, tstamp) FROM goose_db_version ORDER BY id`)
	collect(ch, `SELECT concat(create_table_query, ' ', toString(metadata_modification_time))
		FROM system.tables WHERE database = currentDatabase() ORDER BY name`)
	collect(ch, `SELECT concat(toString(version_id), ' ', toString(is_applied), ' ', toString(tstamp))
		FROM goose_db_version ORDER BY version_id`)
	return out
}

func TestMigrateTwiceChangesNothing(t *testing.T) {
	cfg := throwaway(t)

	first, err := Migrate(t.Context(), cfg, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	if first != allMigrations {
		t.Errorf("first run applied %d migrations, want %d", first, allMigrations)
	}
	before := snapshot(t, cfg)
	if all := strings.Join(before, "\n"); !strings.Contains(all, "agents agent_id text NO") || !strings.Contains(all, "ReplacingMergeTree(ingested_at)") {
		t.Fatalf("snapshot is missing the expected tables:\n%s", all)
	}

	second, err := Migrate(t.Context(), cfg, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	if second != 0 {
		t.Errorf("second run applied %d migrations, want 0", second)
	}
	if after := snapshot(t, cfg); !slices.Equal(before, after) {
		t.Errorf("second run changed the schema.\nbefore:\n%s\nafter:\n%s", strings.Join(before, "\n"), strings.Join(after, "\n"))
	}
}

func TestConcurrentMigrateAppliesEachOnce(t *testing.T) {
	cfg := throwaway(t)

	const runs = 4
	var wg sync.WaitGroup
	applied := make([]int, runs)
	errs := make([]error, runs)
	for i := range runs {
		wg.Go(func() { applied[i], errs[i] = Migrate(t.Context(), cfg, slog.New(slog.DiscardHandler)) })
	}
	wg.Wait()

	total := 0
	for i := range runs {
		if errs[i] != nil {
			t.Errorf("run %d: %v", i, errs[i])
		}
		total += applied[i]
	}
	if total != allMigrations {
		t.Errorf("runs applied %v = %d migrations in total, want %d", applied, total, allMigrations)
	}
}

func TestMigrateReportsUnreachableDatabase(t *testing.T) {
	cfg := throwaway(t)
	cfg.ClickHouse.Addr = "127.0.0.1:1"
	if _, err := Migrate(t.Context(), cfg, slog.New(slog.DiscardHandler)); err == nil || !strings.Contains(err.Error(), "clickhouse") {
		t.Errorf("want an error naming clickhouse, got %v", err)
	}
	cfg.Postgres.DSN = fmt.Sprintf("postgres://siem:hunter2@127.0.0.1:1/%s", cfg.ClickHouse.Database)
	_, err := Migrate(t.Context(), cfg, slog.New(slog.DiscardHandler))
	if err == nil || !strings.Contains(err.Error(), "postgres") {
		t.Errorf("want an error naming postgres, got %v", err)
	}
	if err != nil && strings.Contains(err.Error(), "hunter2") {
		t.Errorf("error leaks the password: %v", err)
	}
}

// Racing runs only collide sometimes, so this proves the lock directly: while
// another session holds it, Migrate must wait and apply nothing.
func TestMigrateWaitsForTheLock(t *testing.T) {
	cfg := throwaway(t)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	pg, err := postgres.OpenDB(cfg.Postgres.DSN)
	if err != nil {
		t.Fatal(err)
	}
	defer pg.Close()
	holder, err := pg.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Close()
	if _, err := holder.ExecContext(ctx, "SELECT pg_advisory_lock($1)", migrateLock); err != nil {
		t.Fatal(err)
	}

	type result struct {
		applied int
		err     error
	}
	done := make(chan result, 1)
	go func() {
		applied, err := Migrate(ctx, cfg, slog.New(slog.DiscardHandler))
		done <- result{applied, err}
	}()

	for blocked := false; !blocked; {
		select {
		case r := <-done:
			t.Fatalf("Migrate didn't wait for the lock: applied %d, error %v", r.applied, r.err)
		case <-time.After(10 * time.Millisecond):
		}
		if err := pg.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM pg_locks
			WHERE locktype = 'advisory' AND NOT granted
			AND database = (SELECT oid FROM pg_database WHERE datname = current_database()))`).Scan(&blocked); err != nil {
			t.Fatal(err)
		}
	}
	var tables int
	if err := pg.QueryRowContext(ctx, "SELECT count(*) FROM pg_tables WHERE schemaname = 'public'").Scan(&tables); err != nil {
		t.Fatal(err)
	}
	if tables != 0 {
		t.Errorf("Migrate created %d tables while it was waiting", tables)
	}

	if _, err := holder.ExecContext(ctx, "SELECT pg_advisory_unlock($1)", migrateLock); err != nil {
		t.Fatal(err)
	}
	if r := <-done; r.err != nil || r.applied != allMigrations {
		t.Errorf("after the lock was released: applied %d, error %v", r.applied, r.err)
	}
}
