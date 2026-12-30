//go:build integration

package archive

import (
	"encoding/base64"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2"

	"sentrix/internal/schema"
	"sentrix/internal/store"
	events "sentrix/internal/store/clickhouse"
	"sentrix/internal/store/postgres"
	"sentrix/internal/testenv"
)

func TestArchive(t *testing.T) {
	t.Parallel()
	cfg := testenv.Databases(t)
	log := slog.New(slog.DiscardHandler)
	if _, err := store.Migrate(t.Context(), cfg, log); err != nil {
		t.Fatal(err)
	}
	db, err := postgres.OpenDB(cfg.Postgres.DSN)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	stored, err := events.OpenEvents(cfg.ClickHouse)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stored.Close() })
	direct := events.OpenDB(cfg.ClickHouse)
	t.Cleanup(func() { direct.Close() })
	bucket := testenv.Bucket(t)
	days := postgres.NewArchive(db)
	archiver := New(stored, days, bucket, log)

	now := time.Now().UTC().Truncate(24 * time.Hour).Add(12 * time.Hour)
	day := func(ago int) time.Time { return now.Truncate(24*time.Hour).AddDate(0, 0, -ago) }
	insert := func(at time.Time, storedAt time.Time, ids ...string) {
		t.Helper()
		var list []schema.Event
		for i, id := range ids {
			ip, port := schema.StoredIP(netip.MustParseAddr("203.0.113.9")), uint16(22)
			e := schema.Event{
				EventID: id, Timestamp: at.Add(time.Duration(i) * time.Second), CollectedAt: at, ReceivedAt: at, IngestedAt: storedAt,
				AgentID: "a", HostName: "web01", SourceType: "linux.auth", ParseStatus: "ok", EventCount: 1,
				UserName: "alice", SourceIP: &ip, SourcePort: &port, Attributes: map[string]string{"k": "v"}, Raw: "line " + id,
			}
			switch {
			case strings.HasPrefix(id, "bytes"):
				e.Raw, e.UserName, e.Attributes = "bad \xff\x00 line "+id, "u\xff", map[string]string{"k\xfe": "v\xfd"}
			case strings.HasPrefix(id, "v6"):
				ip = netip.MustParseAddr("2001:db8::7")
			case strings.HasPrefix(id, "none"):
				e.SourceIP, e.SourcePort = nil, nil
			}
			list = append(list, e)
		}
		if err := stored.Insert(t.Context(), list); err != nil {
			t.Fatal(err)
		}
	}
	// read returns raw, source_ip, user_name and the attribute of each event in the file.
	read := func(ago int) map[string]string {
		t.Helper()
		ctx := clickhouse.Context(t.Context(), clickhouse.WithParameters(clickhouse.Parameters{
			"url": bucket.URL + "/events-" + day(ago).Format(time.DateOnly) + ".parquet", "key": bucket.AccessKey, "secret": bucket.SecretKey,
		}))
		rows, err := direct.QueryContext(ctx, `SELECT event_id, raw, raw_base64, ifNull(source_ip, 'none'), user_name, toString(attributes), toString(timestamp)
			FROM s3({url:String}, {key:String}, {secret:String}, 'Parquet')`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		found := map[string]string{}
		for rows.Next() {
			var id, raw, encoded, ip, user, attributes, at string
			if err := rows.Scan(&id, &raw, &encoded, &ip, &user, &attributes, &at); err != nil {
				t.Fatal(err)
			}
			if encoded != "" {
				original, err := base64.StdEncoding.DecodeString(encoded)
				if err != nil || raw != "" {
					t.Errorf("%s: raw %q, raw_base64 %q: %v", id, raw, encoded, err)
				}
				raw = string(original)
			}
			if found[id] != "" {
				t.Errorf("%s is in the file twice", id)
			}
			found[id] = fmt.Sprintf("%q %s %s %s", raw, ip, user, attributes)
			if !strings.HasPrefix(at, day(ago).Format(time.DateOnly)) {
				t.Errorf("%s from %s is in the file of another day", id, at)
			}
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		return found
	}
	pass := func(at time.Time, want int) {
		t.Helper()
		if n, err := archiver.Pass(t.Context(), at); n != want || err != nil {
			t.Fatalf("%d days archived, %v; want %d", n, err, want)
		}
	}

	insert(day(0).Add(time.Hour), now, "today")
	insert(day(2).Add(time.Hour), day(2).Add(time.Hour), "one", "v6", "none", "bytes")
	insert(day(2).Add(time.Hour), day(2).Add(2*time.Hour), "one") // delivered twice
	insert(day(1).Add(-2*time.Second), day(1), "a second before midnight", "last second")
	insert(day(1), day(1), "midnight")
	pass(now, 2)
	got := read(2)
	for id, want := range map[string]string{
		"one":                      `"line one" 203.0.113.9 alice {'k':'v'}`,
		"v6":                       `"line v6" 2001:db8::7 alice {'k':'v'}`,
		"none":                     `"line none" none alice {'k':'v'}`,
		"bytes":                    `"bad \xff\x00 line bytes" 203.0.113.9 u` + "\ufffd {'k\ufffd':'v\ufffd'}",
		"a second before midnight": `"line a second before midnight" 203.0.113.9 alice {'k':'v'}`,
		"last second":              `"line last second" 203.0.113.9 alice {'k':'v'}`,
	} {
		if got[id] != want {
			t.Errorf("%s in the archive: %s\nwant %s", id, got[id], want)
		}
	}
	if len(got) != 6 || len(read(1)) != 1 {
		t.Errorf("the files have %d and %d events, want 6 and 1", len(got), len(read(1)))
	}
	pass(now, 0) // nothing new

	// Late events reach the archive a day later.
	insert(day(2).Add(3*time.Hour), now.Add(time.Hour), "late")
	pass(now.Add(23*time.Hour), 1) // only what is today now
	if n := len(read(2)); n != 6 {
		t.Errorf("the file has %d events, although a day hasn't passed", n)
	}
	pass(now.Add(25*time.Hour), 1)
	if got := read(2); len(got) != 7 || got["late"] == "" {
		t.Errorf("the new file has %d events: %v", len(got), got)
	}

	// If someone deletes events in ClickHouse, the archive keeps them.
	if _, err := direct.ExecContext(t.Context(), "DELETE FROM events WHERE event_id = 'one'"); err != nil {
		t.Fatal(err)
	}
	insert(day(2).Add(4*time.Hour), now.Add(26*time.Hour), "later") // "one" and "last second" are gone, so this doesn't make up for them
	if _, err := direct.ExecContext(t.Context(), "DELETE FROM events WHERE event_id = 'last second'"); err != nil {
		t.Fatal(err)
	}
	insert(day(1).Add(time.Hour), now.Add(26*time.Hour), "late too") // the next day is copied nevertheless
	if n, err := archiver.Pass(t.Context(), now.Add(50*time.Hour)); n != 1 || err == nil || !strings.Contains(err.Error(), "only 6 events, but the archive has 7") {
		t.Errorf("%d days archived, %v; want one and a refusal", n, err)
	}
	if len(read(2)) != 7 {
		t.Error("the archive was replaced")
	}

	// A failure is noted, and forgotten once it works.
	insert(day(3).Add(time.Hour), day(3).Add(time.Hour), "older")
	broken := bucket
	broken.URL = strings.Replace(bucket.URL, "/logs/", "/missing/", 1)
	var since time.Time
	for range 2 {
		if n, err := New(stored, days, broken, log).Pass(t.Context(), now); n != 0 || err == nil || !strings.Contains(err.Error(), "does not exist") {
			t.Errorf("%d days archived without a bucket, %v", n, err)
		}
		list, err := days.Days(t.Context(), day(3))
		if err != nil {
			t.Fatal(err)
		}
		if !since.IsZero() && !list[0].FailedSince.Equal(since) {
			t.Errorf("failing since %s, and after another attempt since %s", since, list[0].FailedSince)
		}
		since = list[0].FailedSince
	}
	state := func() (failed []string) {
		t.Helper()
		list, err := days.Days(t.Context(), day(5))
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range list {
			if !d.FailedSince.IsZero() {
				failed = append(failed, d.Day.Format(time.DateOnly)+" "+d.LastError)
			}
		}
		return failed
	}
	if failed := state(); len(failed) != 2 || !strings.Contains(failed[0], day(3).Format(time.DateOnly)+" write the file") {
		t.Errorf("failed days: %q", failed)
	}
	pass(now, 1)
	if failed := state(); len(failed) != 1 {
		t.Errorf("failed days after it worked again: %q", failed)
	}

	// ClickHouse's own log must not have the key.
	if _, err := direct.ExecContext(t.Context(), "SYSTEM FLUSH LOGS"); err != nil {
		t.Fatal(err)
	}
	var queries, leaks int
	if err := direct.QueryRowContext(t.Context(), `SELECT count(), countIf(position(toString(tuple(*)), ?) > 0) FROM system.query_log
		WHERE event_time > now() - 600 AND query LIKE '%s3(%' AND query NOT LIKE '%query_log%'`, bucket.SecretKey).Scan(&queries, &leaks); err != nil {
		t.Fatal(err)
	}
	if queries == 0 || leaks > 0 {
		t.Errorf("%d of %d entries of the query log have the secret key", leaks, queries)
	}
}

// However large a day is, archiving it must leave enough memory for everything else
// on a server with 4 GB.
func TestArchiveNeedsLittleMemory(t *testing.T) {
	t.Parallel()
	cfg := testenv.Databases(t)
	if _, err := store.Migrate(t.Context(), cfg, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	stored, err := events.OpenEvents(cfg.ClickHouse)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stored.Close() })
	db := events.OpenDB(cfg.ClickHouse)
	t.Cleanup(func() { db.Close() })
	const count = 1_200_000
	day := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -1)
	if _, err := db.ExecContext(t.Context(), `INSERT INTO events (event_id, timestamp, collected_at, received_at, ingested_at, agent_id, host_name, source_type, parse_status, raw)
		SELECT lower(hex(SHA256(toString(number)))), fromUnixTimestamp64Milli(?) + number % 86400 AS at, at, at, at, 'a', 'web01', 'nginx.access', 'ok', repeat(toString(cityHash64(number)), 10)
		FROM numbers(?) SETTINGS max_threads = 2`, day.UnixMilli(), count); err != nil {
		t.Fatal(err)
	}
	if n, err := stored.ArchiveDay(t.Context(), day, testenv.Bucket(t), 0); err != nil || n != count {
		t.Fatalf("archived %d events: %v", n, err)
	}
	if _, err := db.ExecContext(t.Context(), "SYSTEM FLUSH LOGS query_log"); err != nil {
		t.Fatal(err)
	}
	var megabytes float64
	if err := db.QueryRowContext(t.Context(), `SELECT max(memory_usage) / 1e6 FROM system.query_log
		WHERE type = 'QueryFinish' AND current_database = currentDatabase() AND query LIKE 'INSERT INTO FUNCTION s3(%'`).Scan(&megabytes); err != nil {
		t.Fatal(err)
	}
	t.Logf("ClickHouse needed %.0f MB", megabytes)
	if megabytes < 10 || megabytes > 600 {
		t.Errorf("ClickHouse needed %.0f MB, want less than 600", megabytes)
	}
}
