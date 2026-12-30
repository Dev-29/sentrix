package loggen

import (
	"net/netip"
	"testing"
	"time"

	"sentrix/internal/envelope"
	"sentrix/internal/processor/parsers"
	"sentrix/internal/schema"
)

// The load test only measures something real if the parsers understand every line.
func TestLinesAreParsed(t *testing.T) {
	now := time.Date(2026, 12, 30, 10, 0, 0, 123e6, time.UTC)
	g := New("web01", 1)
	categories := map[string]int{}
	check := func(sourceType, line string) schema.Event {
		t.Helper()
		ev, err := parsers.Parse(envelope.Envelope{SourceType: sourceType, Raw: []byte(line[:len(line)-1]), CollectedAt: now})
		if err != nil {
			t.Fatalf("%v: %s", err, line)
		}
		categories[ev.EventCategory+" "+ev.EventAction+" "+ev.EventOutcome]++
		return ev
	}
	for range 20_000 {
		if ev := check("nginx.access", g.Access(now)); !ev.Timestamp.Equal(now.Truncate(time.Second)) || !ev.SourceIP.IsValid() {
			t.Fatalf("access line has the time %s and the address %s", ev.Timestamp, ev.SourceIP)
		}
		for _, line := range g.Session(now) {
			if ev := check("linux.auth", line); ev.Timestamp.Sub(now) > time.Millisecond || ev.Timestamp.Before(now) {
				t.Fatalf("auth line has the time %s", ev.Timestamp)
			}
		}
	}
	for _, line := range g.Attack(now, netip.MustParseAddr("203.0.113.1")) {
		check("linux.auth", line)
	}
	t.Log(categories)
	for _, want := range []string{"authentication ssh_login success", "authentication ssh_login failure", "web http_request success", "web http_request failure"} {
		if categories[want] == 0 {
			t.Errorf("there is no event %q", want)
		}
	}
}
