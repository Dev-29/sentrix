package processor

import (
	"errors"
	"testing"
	"time"

	"sentrix/internal/envelope"
	"sentrix/internal/schema"
)

func TestEventTime(t *testing.T) {
	received := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	ago := func(d time.Duration) time.Time { return received.Add(-d) }
	const day = 24 * time.Hour
	collected := ago(time.Second)
	for _, tc := range []struct {
		name              string
		logged, collected time.Time
		maxAge            time.Duration
		want              time.Time
		suspect           bool
	}{
		{"normal", ago(2 * time.Second), collected, liveMaxAge, ago(2 * time.Second), false},
		{"no time in the line", time.Time{}, collected, liveMaxAge, collected, false},
		{"just inside 7 days", ago(7 * day), collected, liveMaxAge, ago(7 * day), false},
		{"over 7 days old", ago(7*day + time.Second), collected, liveMaxAge, collected, true},
		{"just inside 1 hour ahead", ago(-time.Hour), collected, liveMaxAge, ago(-time.Hour), false},
		{"over 1 hour ahead", ago(-time.Hour - time.Second), collected, liveMaxAge, collected, true},
		{"forged year", time.Date(1970, 1, 1, 0, 0, 0, 0, time.UTC), collected, liveMaxAge, collected, true},
		{"backfill accepts 20 days", ago(20 * day), collected, retainedAge, ago(20 * day), false},
		{"backfill refuses what the TTL would delete", ago(31 * day), collected, retainedAge, collected, true},
		{"agent was offline for 10 days", ago(10 * day), ago(10 * day), liveMaxAge, ago(10 * day), true},
		{"agent clock is wrong too", ago(400 * day), ago(400 * day), liveMaxAge, received, true},
		{"agent clock is wrong, no time in the line", time.Time{}, ago(-400 * day), liveMaxAge, received, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, suspect := eventTime(tc.logged, tc.collected, received, tc.maxAge)
			if !got.Equal(tc.want) || suspect != tc.suspect {
				t.Errorf("got %s suspect=%v, want %s suspect=%v", got, suspect, tc.want, tc.suspect)
			}
		})
	}
}

func TestNormaliseKeepsWhatDidNotParse(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	rec := envelope.Received{AgentID: "a1", ReceivedAt: now, Envelope: envelope.Envelope{
		EventID: "id", SourceType: "linux.auth", HostName: "h", CollectedAt: now, Truncated: true, Raw: []byte("\xff junk"),
	}}
	ev := normalise(rec, schema.Event{UserName: "half-parsed"}, errors.New("no match"), now, liveMaxAge)
	if ev.ParseStatus != schema.ParseFailed || ev.Raw != "\xff junk" || ev.UserName != "" {
		t.Errorf("unexpected event: %+v", ev)
	}
	if ev.AgentID != "a1" || !ev.Truncated || ev.EventCount != 1 || !ev.Timestamp.Equal(now) {
		t.Errorf("metadata is wrong: %+v", ev)
	}
}

func TestNormaliseKeepsWhatWasPartlyUnderstood(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	rec := envelope.Received{AgentID: "a1", ReceivedAt: now, Envelope: envelope.Envelope{CollectedAt: now}}
	ev := normalise(rec, schema.Event{ParseStatus: schema.ParsePartial, ProcessName: "cron", Timestamp: now.Add(-time.Minute)}, nil, now, liveMaxAge)
	if ev.ParseStatus != schema.ParsePartial || ev.ProcessName != "cron" || !ev.Timestamp.Equal(now.Add(-time.Minute)) {
		t.Errorf("unexpected event: %+v", ev)
	}
	if ev = normalise(rec, schema.Event{}, nil, now, liveMaxAge); ev.ParseStatus != schema.ParseOK {
		t.Errorf("status = %q, want ok", ev.ParseStatus)
	}
}
