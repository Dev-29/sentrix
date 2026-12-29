//go:build integration

package clickhouse_test

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"

	"sentrix/internal/config"
	"sentrix/internal/schema"
	"sentrix/internal/store/clickhouse"
)

// reader opens the same database as the user of the API.
func reader(t *testing.T, cfg config.Server) *clickhouse.Events {
	t.Helper()
	r, err := clickhouse.OpenReader(cfg.ClickHouse)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close() })
	return r
}

func condition(t *testing.T, op clickhouse.Op, name, value string) clickhouse.Condition {
	t.Helper()
	return clickhouse.Condition{Op: op, Field: filter(t, name, value).Field, Value: value}
}

// Reading page by page gives the same events as one plain sort, whatever the size
// of a page, also with duplicates and with many events in the same millisecond.
func TestSearchPages(t *testing.T) {
	t.Parallel()
	events, cfg := openEvents(t)
	db := clickhouse.OpenDB(cfg.ClickHouse)
	defer db.Close()
	if _, err := db.ExecContext(t.Context(), "SYSTEM STOP MERGES events"); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Millisecond)
	from, to := now.Add(-20*24*time.Hour), now
	rnd := rand.New(rand.NewPCG(1, 2))
	var all []schema.Event
	for i := range 300 {
		ev := event(fmt.Sprintf("%064x", rnd.Uint64()))
		switch i % 3 {
		case 0:
			ev.Timestamp = now.Add(-time.Duration(rnd.IntN(3600)) * time.Second)
		case 1:
			ev.Timestamp = now.Add(-30 * time.Hour) // all at once
		default:
			ev.Timestamp = now.Add(-time.Duration(rnd.IntN(25*24*3600)) * time.Second)
		}
		ev.UserName = []string{"root", "Root", "alice"}[rnd.IntN(3)]
		all = append(all, ev)
	}
	edge := event("at the start")
	edge.Timestamp = from
	end := event("at the end")
	end.Timestamp = to
	all = append(all, edge, end)
	for _, part := range [][]schema.Event{all, all[50:250]} { // the second part arrives twice
		if err := events.Insert(t.Context(), part); err != nil {
			t.Fatal(err)
		}
	}
	r := reader(t, cfg)
	for _, tc := range []struct {
		name  string
		query clickhouse.Query
		want  func(schema.Event) bool
	}{
		{"everything", clickhouse.Query{}, func(schema.Event) bool { return true }},
		{"exactly root", clickhouse.Query{Filters: []clickhouse.Filter{filter(t, "user.name", "root")}}, func(e schema.Event) bool { return e.UserName == "root" }},
		{"not root", clickhouse.Query{Filters: []clickhouse.Filter{{Field: filter(t, "user.name", "").Field, Value: "root", Not: true}}}, func(e schema.Event) bool { return e.UserName != "root" }},
		{"no such address", clickhouse.Query{Filters: []clickhouse.Filter{{Field: filter(t, "source.ip", "").Field, Value: "203.0.113.9", Not: true}}}, func(schema.Event) bool { return true }},
		{"contains OO", clickhouse.Query{Where: []clickhouse.Condition{condition(t, clickhouse.Contains, "user.name", "OO")}}, func(e schema.Event) bool { return strings.EqualFold(e.UserName, "root") }},
	} {
		var want []string
		sorted := slices.Clone(all)
		slices.SortFunc(sorted, func(a, b schema.Event) int {
			if c := b.Timestamp.Compare(a.Timestamp); c != 0 {
				return c
			}
			return strings.Compare(b.EventID, a.EventID)
		})
		for _, ev := range sorted {
			if !ev.Timestamp.Before(from) && ev.Timestamp.Before(to) && tc.want(ev) {
				want = append(want, ev.EventID)
			}
		}
		for _, size := range []int{1000, 50, 13} {
			q := tc.query
			q.From, q.To, q.Limit = from, to, size
			var got []string
			for pages := 0; ; pages++ {
				page, err := r.Search(t.Context(), q)
				if err != nil {
					t.Fatalf("%s: %v", tc.name, err)
				}
				for _, ev := range page.Events {
					got = append(got, ev.EventID)
				}
				if q.After = page.Next; q.After == (clickhouse.Cursor{}) {
					break
				}
				if page.Unfinished || len(page.Events) > size || pages > len(all) {
					t.Fatalf("%s: page %d: %d events, unfinished %v", tc.name, pages, len(page.Events), page.Unfinished)
				}
			}
			if !slices.Equal(got, want) {
				t.Errorf("%s, %d per page: %d events, want %d in the same order", tc.name, size, len(got), len(want))
			}
		}
	}
}

// The user of the API can only read events, and can't change its limits.
func TestReaderCanOnlyRead(t *testing.T) {
	t.Parallel()
	events, cfg := openEvents(t)
	if err := events.Insert(t.Context(), []schema.Event{event("a")}); err != nil {
		t.Fatal(err)
	}
	r := reader(t, cfg)
	if got := search(t, r); len(got) != 1 {
		t.Errorf("the reader sees %d events, want 1", len(got))
	}
	if err := r.Insert(t.Context(), []schema.Event{event("b")}); err == nil {
		t.Error("the reader can write")
	}
	own := cfg.ClickHouse
	own.User, own.Password = own.APIUser, own.APIPassword
	db := clickhouse.OpenDB(own)
	defer db.Close()
	for _, query := range []string{
		"SELECT * FROM events SETTINGS max_execution_time = 0",
		"SELECT * FROM events SETTINGS readonly = 0",
		"SET max_rows_to_read = 0",
		"SELECT * FROM system.query_log",
		"SELECT * FROM goose_db_version",
		"SELECT * FROM url('http://127.0.0.1:1/', CSV, 'a String')",
		"SELECT * FROM file('/etc/passwd', CSV, 'a String')",
		"INSERT INTO events (event_id) VALUES ('c')",
		"ALTER TABLE events DELETE WHERE 1",
		"DROP TABLE events",
		"CREATE TABLE x (a String) ENGINE = Memory",
		"CREATE USER x",
	} {
		if _, err := db.ExecContext(t.Context(), query); err == nil {
			t.Errorf("the reader can run: %s", query)
		}
	}
	var limit string
	if err := db.QueryRowContext(t.Context(), "SELECT getSetting('max_rows_to_read')").Scan(&limit); err != nil || limit != "1000000000" {
		t.Errorf("max_rows_to_read = %q, %v", limit, err)
	}
	if got := search(t, events); len(got) != 1 {
		t.Errorf("%d events at the end, want 1", len(got))
	}

	for _, tc := range [][2]string{{"a b", "a long enough password"}, {"x IDENTIFIED BY 'y'", "a long enough password"}, {"", "a long enough password"}, {"x", "short"}} {
		admin := clickhouse.OpenDB(cfg.ClickHouse)
		if err := clickhouse.CreateReader(t.Context(), admin, tc[0], tc[1]); err == nil || !strings.HasPrefix(err.Error(), "clickhouse.api_") {
			t.Errorf("a user named %q with password %q got as far as the database: %v", tc[0], tc[1], err)
		}
		admin.Close()
	}
	err := clickhouse.CreateReader(t.Context(), db, "another", "a long enough password")
	if err == nil || strings.Contains(err.Error(), "BY '") {
		t.Errorf("the reader creates a user: error %v", err)
	}
}

// A search that hits a limit says so. If it has got somewhere, it returns that and
// can go on.
func TestSearchLimits(t *testing.T) {
	t.Parallel()
	events, cfg := openEvents(t)
	db := clickhouse.OpenDB(cfg.ClickHouse)
	defer db.Close()
	exec := func(query string) {
		t.Helper()
		if _, err := db.ExecContext(t.Context(), query); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now().UTC().Truncate(time.Millisecond)
	recent := event("recent")
	recent.Timestamp = now.Add(-time.Minute)
	if err := events.Insert(t.Context(), []schema.Event{recent}); err != nil {
		t.Fatal(err)
	}
	// 200,000 events within one hour, two days ago
	exec(`INSERT INTO events (event_id, timestamp, host_name, source_type) SELECT toString(number), now64(3) - INTERVAL 2 DAY + INTERVAL number MILLISECOND, 'h', 'linux.auth' FROM numbers(200000)`)
	exec(`ALTER USER ` + cfg.ClickHouse.APIUser + ` SETTINGS readonly = 1, max_rows_to_read = 50000, max_execution_time = 25`)
	r := reader(t, cfg)
	q := clickhouse.Query{From: now.Add(-30 * 24 * time.Hour), To: now, Limit: 100}
	page, err := r.Search(t.Context(), q)
	if err != nil || len(page.Events) != 1 || !page.Unfinished || page.Next.Time.Before(now.Add(-49*time.Hour)) || page.Next.Time.After(now.Add(-24*time.Hour)) {
		t.Fatalf("%d events, next %v, unfinished %v, %v", len(page.Events), page.Next, page.Unfinished, err)
	}
	q.After = page.Next
	if page, err = r.Search(t.Context(), q); !errors.Is(err, clickhouse.ErrTooMuch) {
		t.Errorf("the next page: %d events, unfinished %v, error %v", len(page.Events), page.Unfinished, err)
	}
	exec(`ALTER USER ` + cfg.ClickHouse.APIUser + ` SETTINGS readonly = 1, max_execution_time = 25`)
	if page, err = r.Search(t.Context(), q); err != nil || len(page.Events) != 100 || page.Unfinished {
		t.Errorf("without the limit: %d events, unfinished %v, error %v", len(page.Events), page.Unfinished, err)
	}
}
