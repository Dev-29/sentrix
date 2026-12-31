//go:build integration

package clickhouse_test

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"testing"
	"time"

	"sentrix/internal/schema"
	"sentrix/internal/store/clickhouse"
)

// The counts are the same whether they come from the events or from their activity.
func TestCounts(t *testing.T) {
	t.Parallel()
	events, cfg := openEvents(t)
	now := time.Now().UTC()
	var all []schema.Event
	add := func(id, host string, age time.Duration) {
		e := event(id)
		e.HostName, e.SourceType, e.IngestedAt = host, "test", now.Add(-age)
		all = append(all, e)
	}
	for i := range 30 {
		add(fmt.Sprintf("busy-%d", i), "busy", time.Duration(i)*time.Minute)
	}
	add("quiet", "quiet", 0)
	add("old", "old", 40*24*time.Hour)
	add("last month", "busy", 29*24*time.Hour)
	if err := events.Insert(t.Context(), all); err != nil {
		t.Fatal(err)
	}
	r := reader(t, cfg)
	for _, c := range []struct {
		steps clickhouse.Steps
		busy  uint64
	}{
		{clickhouse.StepsUntil(now, time.Minute, 60), 30},
		{clickhouse.StepsUntil(now, time.Minute, 10), 10},
		{clickhouse.StepsUntil(now, time.Hour, 24), 30},
		{clickhouse.StepsUntil(now, 24*time.Hour, 30), 31},
	} {
		got, err := r.Counts(t.Context(), c.steps)
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 2 || got[0].HostName != "busy" || got[1].HostName != "quiet" {
			t.Fatalf("%v: %+v", c.steps, got)
		}
		for i, want := range []uint64{c.busy, 1} {
			if n := total(got[i].Events); n != want || len(got[i].Events) != c.steps.N {
				t.Errorf("%v: %s has %d events in %d steps, want %d", c.steps, got[i].HostName, n, len(got[i].Events), want)
			}
		}
		if last := got[1].Events[c.steps.N-1]; last != 1 {
			t.Errorf("%v: the event of now isn't in the last step: %v", c.steps, got[1].Events)
		}
	}
}

func total(counts []uint64) (n uint64) {
	for _, c := range counts {
		n += c
	}
	return n
}

func TestSummarise(t *testing.T) {
	t.Parallel()
	events, cfg := openEvents(t)
	now := time.Now().UTC().Truncate(time.Millisecond)
	var all []schema.Event
	for i := range 100 {
		e := event(fmt.Sprint(i))
		e.Timestamp = now.Add(-time.Duration(i) * 10 * time.Minute)
		e.HostName, e.UserName, e.SourceIP, e.Attributes = "h", []string{"", "root", `it's \ "x"`, "root"}[i%4], nil, map[string]string{}
		if i%10 == 0 {
			ip := schema.StoredIP(netip.MustParseAddr("203.0.113.7"))
			e.SourceIP = &ip
			e.Attributes["process.tty"] = "pts/1"
		}
		all = append(all, e)
	}
	all[0].Timestamp = now.Add(time.Hour) // a clock that is wrong
	if err := events.Insert(t.Context(), all); err != nil {
		t.Fatal(err)
	}
	q := clickhouse.Query{From: now.Add(-24 * time.Hour), To: now.Add(24 * time.Hour), Limit: 1}
	r := reader(t, cfg)
	s, err := r.Summarise(t.Context(), q, now)
	if err != nil {
		t.Fatal(err)
	}
	if s.Total != 100 || total(s.Count) != 100 || s.Steps.Length != time.Hour || s.Steps.N != 25 || len(s.Count) != 25 || s.Count[24] == 0 || s.Count[0] != 0 {
		t.Errorf("summary: %+v", s)
	}
	top := map[string]clickhouse.Top{}
	for _, x := range s.Top {
		top[x.Field] = x
	}
	for field, want := range map[string]struct {
		values []string
		counts []uint64
	}{
		"host.name":              {[]string{"h"}, []uint64{100}},
		"user.name":              {[]string{"root", `it's \ "x"`}, []uint64{50, 25}},
		"source.ip":              {[]string{"203.0.113.7"}, []uint64{10}},
		"attributes.process.tty": {[]string{"pts/1"}, []uint64{10}},
	} {
		if got := top[field]; !slices.Equal(got.Values, want.values) || !slices.Equal(got.Counts, want.counts) {
			t.Errorf("%s: %+v, want %+v", field, got, want)
		}
	}
	// The filters and the range count, but not the page.
	q.Filters = []clickhouse.Filter{filter(t, "user.name", "root")}
	q.Where = []clickhouse.Condition{condition(t, clickhouse.InNetwork, "source.ip", "203.0.113.0/24")}
	q.After = clickhouse.Cursor{Time: now.Add(-10 * time.Hour)}
	if s, err = r.Summarise(t.Context(), q, now); err != nil || s.Total != 0 {
		t.Errorf("root at an even number: %+v, %v", s, err)
	}
	q.Where = nil
	if s, err = r.Summarise(t.Context(), q, now); err != nil || s.Total != 50 {
		t.Errorf("root: %+v, %v", s, err)
	}
	q.From, q.To = now.Add(-2*time.Hour), now.Add(-time.Hour)
	if s, err = r.Summarise(t.Context(), q, now); err != nil || s.Total != 3 || s.Steps.Length != 2*time.Minute {
		t.Errorf("root in an earlier hour: %+v, %v", s, err)
	}
	q.From, q.To = time.UnixMilli(0), time.UnixMilli(0).AddDate(80, 0, 0)
	if s, err = r.Summarise(t.Context(), q, now); err != nil || s.Total != 50 || s.Steps.N > 32 {
		t.Errorf("root at any time: %+v, %v", s, err)
	}
}

func TestSummaryBeyondTheLimits(t *testing.T) {
	t.Parallel()
	_, cfg := openEvents(t)
	db := clickhouse.OpenDB(cfg.ClickHouse)
	defer db.Close()
	for _, query := range []string{
		`INSERT INTO events (event_id, timestamp, host_name) SELECT toString(number), now64(3) - INTERVAL 1 HOUR, 'h' FROM numbers(200000)`,
		`ALTER USER ` + cfg.ClickHouse.APIUser + ` SETTINGS readonly = 1, max_rows_to_read = 50000`,
	} {
		if _, err := db.ExecContext(t.Context(), query); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now()
	if _, err := reader(t, cfg).Summarise(t.Context(), clickhouse.Query{From: now.Add(-24 * time.Hour), To: now}, now); !errors.Is(err, clickhouse.ErrTooMany) {
		t.Errorf("error %v, want %v", err, clickhouse.ErrTooMany)
	}
}
