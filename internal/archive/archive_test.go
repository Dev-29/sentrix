package archive

import (
	"testing"
	"time"

	"sentrix/internal/store/clickhouse"
	"sentrix/internal/store/postgres"
)

func TestDue(t *testing.T) {
	at := func(s string) time.Time {
		t.Helper()
		if s == "" {
			return time.Time{}
		}
		v, err := time.Parse("2006-01-02 15:04", s)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	for _, c := range []struct {
		name, now, day   string
		stored, archived string
		want             bool
	}{
		{"today", "2026-12-30 23:59", "2026-12-30", "2026-12-30 23:00", "", false},
		{"yesterday, just after midnight", "2026-12-30 01:59", "2026-12-29", "2026-12-30 00:10", "", false},
		{"yesterday, two hours after midnight", "2026-12-30 02:00", "2026-12-29", "2026-12-30 00:10", "", true},
		{"nothing new", "2026-12-30 02:00", "2026-12-28", "2026-12-28 23:59", "2026-12-29 02:00", false},
		{"stored before the copy, but maybe not in it", "2026-12-30 02:00", "2026-12-28", "2026-12-29 01:30", "2026-12-29 02:00", true},
		{"late events", "2026-12-30 02:00", "2026-12-28", "2026-12-29 12:00", "2026-12-29 02:00", true},
		{"late events, a day after the last copy", "2026-12-30 01:00", "2026-12-28", "2026-12-29 12:00", "2026-12-29 02:00", false},
		{"the last whole day", "2026-12-30 23:59", "2026-12-01", "2026-12-01 12:00", "", true},
		{"a day that is being deleted", "2026-12-31 00:00", "2026-12-01", "2026-12-01 12:00", "", false},
	} {
		d := clickhouse.EventDay{Day: at(c.day + " 00:00"), LastStored: at(c.stored)}
		if got := due(at(c.now), d, postgres.ArchivedDay{ArchivedAt: at(c.archived)}); got != c.want {
			t.Errorf("%s: due is %v, want %v", c.name, got, c.want)
		}
	}
}
