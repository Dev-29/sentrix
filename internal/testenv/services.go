//go:build integration

package testenv

import (
	"context"
	"crypto/rand"
	"database/sql"
	"log/slog"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/nats.go/jetstream"

	"sentrix/internal/config"
	"sentrix/internal/queue"
	"sentrix/internal/store/clickhouse"
	"sentrix/internal/store/postgres"
)

func load(t testing.TB) config.Server {
	t.Helper()
	cfg, err := config.LoadServer("", os.LookupEnv)
	if err == nil {
		err = cfg.Require(config.NeedsPostgres, config.NeedsClickHouse, config.NeedsNATS)
	}
	if err != nil {
		t.Fatalf("integration tests need the services: run `make dev-secrets up`, then `make test-integration`: %v", err)
	}
	return cfg
}

// Databases returns a config pointing at new, empty databases on the running
// services. They are dropped when the test ends.
func Databases(t *testing.T) config.Server {
	t.Helper()
	cfg := load(t)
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

// Queue returns a queue with its own streams, along with direct access to
// JetStream and the stream name. The streams are deleted when the test ends.
func Queue(t testing.TB, maxBytes int64) (*queue.Queue, jetstream.JetStream, string) {
	t.Helper()
	nc, err := queue.Connect(load(t).NATS, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(nc.Close)
	namespace := "test_" + strings.ToLower(rand.Text())
	js, err := jetstream.New(nc)
	if err != nil {
		t.Fatal(err)
	}
	q, err := queue.Open(t.Context(), nc, queue.Options{Namespace: namespace, MaxBytes: maxBytes, DLQMaxBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	stream := namespace + "_EVENTS"
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		for _, name := range []string{stream, stream + "_DLQ"} {
			if err := js.DeleteStream(ctx, name); err != nil {
				t.Errorf("delete stream %s: %v", name, err)
			}
		}
	})
	return q, js, stream
}

// Eventually waits until condition holds and fails the test after timeout.
func Eventually(t *testing.T, timeout time.Duration, what string, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for !condition() {
		if time.Now().After(deadline) {
			t.Fatalf("not within %s: %s", timeout, what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
