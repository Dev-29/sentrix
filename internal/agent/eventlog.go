package agent

import (
	"context"
	"log/slog"
	"strconv"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"sentrix/internal/agent/eventlog"
)

const windowsEventlog = "windows.eventlog" // the source type; the source ID is the channel

// eventlogSource reads one channel of the Windows Event Log.
type eventlogSource struct {
	channel string
	events  eventlog.Log
	log     *slog.Logger
	gaps    prometheus.Counter
}

func (s *eventlogSource) read(ctx context.Context, cursor string, since time.Time, emit func(record)) error {
	return eventlog.Follow(ctx, s.events, cursor, since, func(r eventlog.Record) {
		if r.Restarted {
			s.gaps.Inc()
			s.log.Warn("the channel numbers its events from the start again, so events can be missing", "input", s.channel)
		} else if r.Missed > 0 {
			s.gaps.Inc()
			s.log.Warn("events were deleted before the agent had read them, or can't be read", "input", s.channel, "events", r.Missed)
		}
		emit(record{
			id: strconv.FormatUint(r.Number, 10), cursor: r.Cursor,
			raw: r.XML, truncated: r.Truncated, restarted: r.Restarted,
		})
	})
}
