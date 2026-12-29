package processor

import (
	"time"

	"sentrix/internal/envelope"
	"sentrix/internal/schema"
)

const (
	liveMaxAge  = 7 * 24 * time.Hour
	retainedAge = 29 * 24 * time.Hour // just inside the table's 30-day TTL
	maxAhead    = time.Hour
)

// normalise combines what the parser found with what is known about the event.
// A line that didn't parse keeps its raw text and gets the collection time.
func normalise(rec envelope.Received, ev schema.Event, parseErr error, now time.Time, maxAge time.Duration) schema.Event {
	if ev.ParseStatus == "" {
		ev.ParseStatus = schema.ParseOK
	}
	if parseErr != nil {
		ev = schema.Event{ParseStatus: schema.ParseFailed}
	}
	e := rec.Envelope
	ev.EventID = e.EventID
	ev.AgentID = rec.AgentID
	ev.HostName = e.HostName
	ev.SourceType = e.SourceType
	ev.Truncated = e.Truncated
	ev.Raw = string(e.Raw)
	ev.Timestamp, ev.TimestampSuspect = eventTime(ev.Timestamp, e.CollectedAt, rec.ReceivedAt, maxAge)
	ev.CollectedAt = e.CollectedAt
	if y := e.CollectedAt.Year(); y < 1970 || y > 2200 { // outside what the column can hold
		ev.CollectedAt = rec.ReceivedAt
	}
	ev.ReceivedAt = rec.ReceivedAt
	ev.IngestedAt = now
	if ev.EventCount == 0 {
		ev.EventCount = 1
	}
	if ev.Attributes == nil {
		ev.Attributes = map[string]string{}
	}
	if rec.Sender.IsValid() {
		ev.Attributes[schema.SenderAttribute] = rec.Sender.String()
	}
	return ev
}

// eventTime decides which time an event is stored under and whether that is
// suspect. The time in a log line is attacker-controlled: a forged one could
// create endless partitions or make the TTL delete the event at once. The
// agent's clock can be wrong too, so it is only trusted within the retention
// period. That still covers an agent that was offline for weeks.
func eventTime(logged, collected, received time.Time, maxAge time.Duration) (time.Time, bool) {
	plausible := func(t time.Time, maxAge time.Duration) bool {
		return !t.Before(received.Add(-maxAge)) && !t.After(received.Add(maxAhead))
	}
	switch {
	case !logged.IsZero() && plausible(logged, maxAge):
		return logged, false
	case plausible(collected, retainedAge):
		return collected, !logged.IsZero()
	default:
		return received, true
	}
}
