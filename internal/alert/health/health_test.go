package health

import (
	"testing"
	"time"
)

func TestQueueLag(t *testing.T) {
	const step = 15 * time.Second
	start := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name    string
		pending func(minute float64) uint64
		first   time.Duration // when it is reported, or 0 if never
	}{
		{"empty", func(float64) uint64 { return 0 }, 0},
		{"busy but keeping up", func(float64) uint64 { return lagEvents - 1 }, 0},
		{"growing", func(m float64) uint64 { return uint64(m * 10_000) }, 6 * time.Minute},
		{"full", func(float64) uint64 { return 4_000_000 }, 5 * time.Minute},
		{"catching up", func(m float64) uint64 { return 4_000_000 - uint64(m*50_000) }, 0},
		{"short peaks", func(m float64) uint64 { return uint64(int(m)%4) * 100_000 }, 0},
	} {
		var lag lagTracker
		var first time.Duration
		for at := time.Duration(0); at <= 30*time.Minute; at += step {
			found := lag.add(start.Add(at), tc.pending(at.Minutes()))
			if len(found) == 1 && first == 0 {
				first = at
				if since := start.Add(tc.first - lagTime); !found[0].Since.Equal(since) {
					t.Errorf("%s: since %s, want %s", tc.name, found[0].Since, since)
				}
			}
		}
		if first != tc.first {
			t.Errorf("%s: reported after %s, want %s", tc.name, first, tc.first)
		}
		if len(lag.samples) > int(lagTime/step)+2 {
			t.Errorf("%s: keeps %d samples", tc.name, len(lag.samples))
		}
	}
}
