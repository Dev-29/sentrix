package agent

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"sentrix/internal/agent/journal"
)

const journald = "journald" // both the source type and the source ID

// journalSource reads the journal of systemd.
type journalSource struct {
	command string // journalctl
	log     *slog.Logger
	gaps    prometheus.Counter
}

// read runs journalctl once and reads what it prints until it ends, which it only
// does after an error.
func (j *journalSource) read(ctx context.Context, cursor string, since time.Time, emit func(record)) error {
	reader, err := journal.Open(ctx, j.command, cursor, since, j.log)
	if err != nil {
		return err
	}
	last, first := cursor, cursor != "" // journalctl prints the last entry of the previous run first
	for {
		e, err := reader.Next()
		if err != nil {
			return fmt.Errorf("journalctl has ended: %w", errors.Join(err, reader.Close()))
		}
		if e.Cursor == "" {
			j.gaps.Inc()
			j.log.Error("journalctl printed a line that isn't an entry, leaving it out")
			continue
		}
		resumed := first
		first = false
		if resumed && e.Cursor == last {
			continue
		}
		j.checkGap(last, e.Cursor, resumed)
		last = e.Cursor
		emit(record{id: e.Cursor, cursor: e.Cursor, raw: e.Raw, truncated: e.Truncated})
	}
}

// checkGap counts a gap if entries are missing between the last one and the next.
// journald numbers them. After a restart, the last one can be gone together with
// its numbers. Then nobody knows whether there were more.
func (j *journalSource) checkGap(last, next string, resumed bool) {
	missed, known := journal.Missed(last, next)
	switch {
	case missed > 0:
		j.log.Warn("journal entries were deleted before the agent had read them", "entries", missed)
	case resumed && !known:
		j.log.Warn("the journal no longer has the last entry that was read, so later ones can be missing too")
	default:
		return
	}
	j.gaps.Inc()
}
