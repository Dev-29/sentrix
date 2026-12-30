//go:build integration

package main

import (
	"bytes"
	"log/slog"
	"regexp"
	"strings"
	"testing"
	"time"

	"sentrix/internal/schema"
	"sentrix/internal/store"
	"sentrix/internal/store/clickhouse"
	"sentrix/internal/testenv"
)

func TestArchiveCommands(t *testing.T) {
	t.Parallel()
	cfg := testenv.Databases(t)
	if _, err := store.Migrate(t.Context(), cfg, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	events, err := clickhouse.OpenEvents(cfg.ClickHouse)
	if err != nil {
		t.Fatal(err)
	}
	defer events.Close()
	at := time.Now().UTC().AddDate(0, 0, -3)
	e := schema.Event{EventID: "a", Timestamp: at, CollectedAt: at, ReceivedAt: at, IngestedAt: at, EventCount: 1, Attributes: map[string]string{}, Raw: "x"}
	if err := events.Insert(t.Context(), []schema.Event{e}); err != nil {
		t.Fatal(err)
	}
	bucket := testenv.Bucket(t)
	env := map[string]string{
		"SIEM_POSTGRES_DSN": cfg.Postgres.DSN, "SIEM_CLICKHOUSE_ADDR": cfg.ClickHouse.Addr, "SIEM_CLICKHOUSE_DATABASE": cfg.ClickHouse.Database,
		"SIEM_CLICKHOUSE_USER": cfg.ClickHouse.User, "SIEM_CLICKHOUSE_PASSWORD": cfg.ClickHouse.Password,
	}
	run := func(want int, args ...string) string {
		t.Helper()
		var out, errs bytes.Buffer
		c := cli{stdout: &out, stderr: &errs, lookupEnv: func(name string) (string, bool) { v, ok := env[name]; return v, ok }}
		if code := c.run(t.Context(), args); code != want {
			t.Fatalf("%q: exit code %d, want %d: %s", args, code, want, &errs)
		}
		return out.String() + errs.String()
	}
	if out := run(1, "admin", "archive", "run"); !strings.Contains(out, "archive.url is required (or set SIEM_ARCHIVE_URL)") {
		t.Errorf("without settings: %s", out)
	}
	day := at.Format(time.DateOnly)
	env["SIEM_ARCHIVE_URL"], env["SIEM_ARCHIVE_ACCESS_KEY"], env["SIEM_ARCHIVE_SECRET_KEY"] = bucket.URL, bucket.AccessKey, "wrong"
	if out := run(1, "admin", "archive", "run"); !strings.Contains(out, "0 days archived") || !strings.Contains(out, day+": write the file") || strings.Contains(out, "wrong") {
		t.Errorf("with a wrong key: %s", out)
	}
	if out := run(1, "admin", "archive", "list"); !regexp.MustCompile(`^` + day + ` failed_since=\S+ error="write the file: `).MatchString(out) {
		t.Errorf("list after a failure: %s", out)
	}
	env["SIEM_ARCHIVE_URL"], env["SIEM_ARCHIVE_SECRET_KEY"] = bucket.URL, bucket.SecretKey
	if out := run(0, "admin", "archive", "run"); !strings.HasPrefix(out, "1 days archived\n") {
		t.Errorf("run: %s", out)
	}
	if out := run(0, "admin", "archive", "list"); !regexp.MustCompile(`^` + day + ` events=1 archived=\S+Z\n$`).MatchString(out) {
		t.Errorf("list: %s", out)
	}
}
