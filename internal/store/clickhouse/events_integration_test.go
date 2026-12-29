//go:build integration

package clickhouse_test

import (
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"testing"
	"time"

	"sentrix/internal/config"
	"sentrix/internal/schema"
	"sentrix/internal/store"
	"sentrix/internal/store/clickhouse"
	"sentrix/internal/testenv"
)

func openEvents(t *testing.T) (*clickhouse.Events, config.Server) {
	t.Helper()
	cfg := testenv.Databases(t)
	if _, err := store.Migrate(t.Context(), cfg, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	events, err := clickhouse.OpenEvents(cfg.ClickHouse)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { events.Close() })
	return events, cfg
}

func event(id string) schema.Event {
	now := time.Now().UTC().Truncate(time.Millisecond)
	return schema.Event{EventID: id, Timestamp: now, CollectedAt: now, ReceivedAt: now, IngestedAt: now,
		HostName: "h", SourceType: "linux.auth", ParseStatus: schema.ParseOK, EventCount: 1, Attributes: map[string]string{}}
}

func filter(t *testing.T, name, value string) clickhouse.Filter {
	t.Helper()
	f, ok := schema.Lookup(name)
	if !ok {
		t.Fatalf("unknown field %s", name)
	}
	return clickhouse.Filter{Field: f, Value: value}
}

func search(t *testing.T, events *clickhouse.Events, filters ...clickhouse.Filter) []schema.Event {
	t.Helper()
	got, err := events.Search(t.Context(), clickhouse.Query{From: time.Now().Add(-time.Hour), To: time.Now().Add(time.Hour), Filters: filters, Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	return got.Events
}

func TestSchemaMatchesTheTable(t *testing.T) {
	_, cfg := openEvents(t)
	db := clickhouse.OpenDB(cfg.ClickHouse)
	defer db.Close()
	rows, err := db.QueryContext(t.Context(), "SELECT name FROM system.columns WHERE database = currentDatabase() AND table = 'events' ORDER BY position")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var got []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatal(err)
		}
		got = append(got, name)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	var want []string
	for _, f := range schema.Fields {
		want = append(want, f.Column)
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("table has %v\nschema has %v", got, want)
	}
	var settings string
	if err := db.QueryRowContext(t.Context(), "SELECT create_table_query FROM system.tables WHERE database = currentDatabase() AND name = 'events'").Scan(&settings); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"fsync_after_insert = 1", "fsync_part_directory = 1"} {
		if !strings.Contains(settings, s) {
			t.Errorf("events table lacks %q: %s", s, settings)
		}
	}
}

func TestInsertAndSearchRoundTrip(t *testing.T) {
	events, _ := openEvents(t)
	v4, v6 := schema.StoredIP(netip.MustParseAddr("203.0.113.9")), netip.MustParseAddr("2001:db8::7")
	port, pid := uint16(52144), uint32(811)
	in := event("a")
	in.SourceIP, in.DestinationIP, in.SourcePort, in.ProcessPID = &v4, &v6, &port, &pid
	in.Raw, in.Truncated, in.TimestampSuspect = "bytes \xff\x00\x1b[0m \\ ' \" \n end", true, true
	in.Attributes = map[string]string{"k": "v"}
	if err := events.Insert(t.Context(), []schema.Event{in, event("b")}); err != nil {
		t.Fatal(err)
	}
	got := search(t, events, filter(t, "source.ip", "203.0.113.9"))
	if len(got) != 1 {
		t.Fatalf("found %d events, want 1", len(got))
	}
	out := got[0]
	if out.Raw != in.Raw || !out.Truncated || !out.TimestampSuspect || !out.Timestamp.Equal(in.Timestamp) || out.Attributes["k"] != "v" {
		t.Errorf("event changed: %+v", out)
	}
	if out.SourceIP.Unmap().String() != "203.0.113.9" || *out.DestinationIP != v6 || *out.SourcePort != port || *out.ProcessPID != pid || out.DestinationPort != nil {
		t.Errorf("addresses changed: %+v", out)
	}
	if n := len(search(t, events, filter(t, "destination.ip", "2001:db8::7"), filter(t, "source.port", "52144"), filter(t, "truncated", "true"))); n != 1 {
		t.Errorf("combined filters found %d events, want 1", n)
	}
}

// Invariant 2: a second delivery must not show up as a second event.
func TestSearchReturnsDuplicatesOnce(t *testing.T) {
	events, _ := openEvents(t)
	first, second := event("dup"), event("dup")
	second.Timestamp = second.Timestamp.Add(time.Second) // so that ClickHouse itself can't merge them
	for _, e := range []schema.Event{first, second, first} {
		if err := events.Insert(t.Context(), []schema.Event{e}); err != nil {
			t.Fatal(err)
		}
	}
	if got := search(t, events); len(got) != 1 {
		t.Errorf("found %d events, want 1", len(got))
	}
}

// Invariant 8: a value is only ever a value.
func TestHostileFilterValuesAreData(t *testing.T) {
	events, _ := openEvents(t)
	hostile := []string{
		"' OR 1=1 --", `\' OR 1=1 --`, `\`, `\\`, `\n`, "\n", "a\tb", "'; DROP TABLE events; --", "{limit:UInt32}", `\N`,
		"NULL", "%", "\x00", "\u2028", `"`, "`",
	}
	var in []schema.Event
	for i, v := range hostile {
		e := event(fmt.Sprintf("h%d", i))
		e.UserName = v
		in = append(in, e)
	}
	if err := events.Insert(t.Context(), in); err != nil {
		t.Fatal(err)
	}
	for _, v := range hostile {
		if got := search(t, events, filter(t, "user.name", v)); len(got) != 1 || got[0].UserName != v {
			t.Errorf("search for %q found %d events", v, len(got))
		}
	}
	if got := search(t, events, filter(t, "user.name", "' OR ''='")); len(got) != 0 {
		t.Errorf("an injected condition matched %d events", len(got))
	}
	if n := len(search(t, events)); n != len(hostile) {
		t.Errorf("table now holds %d events, want %d", n, len(hostile))
	}
}
