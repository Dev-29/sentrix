package agent

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"
	"uuid"

	"github.com/prometheus/client_golang/prometheus"

	"sentrix/internal/agent/buffer"
	"sentrix/internal/agent/journal"
	"sentrix/internal/envelope"
)

const (
	journald = "journald" // both the source type and the source ID
	// journalHistory is how far back the first start reads. A journal can hold
	// months.
	journalHistory = 24 * time.Hour
)

// journalFollower reads the journal of systemd into the disk buffer.
type journalFollower struct {
	agentID, hostName string
	command           string // journalctl
	store             *buffer.Store
	log               *slog.Logger
	gaps              prometheus.Counter
	timing            timing
}

// run follows the journal until ctx is done. Any error is logged and retried.
func (j *journalFollower) run(ctx context.Context) {
	for ctx.Err() == nil {
		if err := j.follow(ctx); ctx.Err() == nil {
			j.log.Error("can't read the journal, will retry", "error", err)
			sleep(ctx, j.timing.rescan)
		}
	}
}

// bookmark returns where to go on. Where the first start begins is saved before
// anything is read, so that a crash doesn't move it.
func (j *journalFollower) bookmark() (buffer.Bookmark, error) {
	marks, _, err := j.store.Bookmarks(journald)
	if err != nil {
		return buffer.Bookmark{}, err
	}
	if len(marks) > 0 {
		return marks[0], nil
	}
	mark := buffer.Bookmark{GenerationID: uuid.NewV4().String(), Since: time.Now().Add(-journalHistory).UTC().Truncate(time.Second)}
	return mark, j.store.UpdateBookmarks(journald, []buffer.Bookmark{mark}, nil)
}

// follow runs journalctl once and reads what it prints until it ends, which it
// only does after an error.
func (j *journalFollower) follow(ctx context.Context) error {
	mark, err := j.bookmark()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	reader, err := journal.Open(ctx, j.command, mark.Cursor, mark.Since, j.log)
	if err != nil {
		return err
	}
	entries := make(chan journal.Entry)
	ended := make(chan error, 1)
	go func() {
		defer close(entries)
		for {
			e, err := reader.Next()
			if err != nil {
				ended <- errors.Join(err, reader.Close())
				return
			}
			select {
			case entries <- e:
			case <-ctx.Done():
			}
		}
	}()
	err = j.collect(ctx, entries, mark)
	cancel()
	for range entries { //nolint:revive // wait until journalctl has ended
	}
	if err == nil {
		err = fmt.Errorf("journalctl has ended: %w", <-ended)
	}
	return err
}

// collect saves the entries in batches until there are no more.
func (j *journalFollower) collect(ctx context.Context, entries <-chan journal.Entry, mark buffer.Bookmark) error {
	var (
		batch []envelope.Envelope
		size  int
		due   <-chan time.Time
	)
	save := func() error {
		if len(batch) == 0 {
			return nil
		}
		if err := save(ctx, j.store, j.log, journald, batch, mark, j.timing.rescan, func() {}); err != nil {
			return err
		}
		batch, size, due = nil, 0, nil
		return nil
	}
	resumed := mark.Cursor != "" // journalctl prints the last entry of the previous run first
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-due:
			if err := save(); err != nil {
				return err
			}
		case e, ok := <-entries:
			if !ok {
				return save()
			}
			if e.Cursor == "" {
				j.gaps.Inc()
				j.log.Error("journalctl printed a line that isn't an entry, leaving it out")
				continue
			}
			first := resumed
			resumed = false
			if first && e.Cursor == mark.Cursor {
				continue
			}
			j.checkGap(mark.Cursor, e.Cursor, first)
			if len(batch) == 0 {
				due = time.After(j.timing.batchAge)
			}
			batch = append(batch, j.envelope(e, mark.GenerationID))
			size += len(e.Raw)
			mark.Cursor = e.Cursor
			if len(batch) == maxBatch || size >= maxBatchBytes {
				if err := save(); err != nil {
					return err
				}
			}
		}
	}
}

// checkGap counts a gap if entries are missing between the last one and the next.
// journald numbers them. After a restart, the last one can be gone together with
// its numbers. Then nobody knows whether there were more.
func (j *journalFollower) checkGap(last, next string, resumed bool) {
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

func (j *journalFollower) envelope(e journal.Entry, generationID string) envelope.Envelope {
	if e.Truncated {
		truncatedEvents.Inc()
	}
	return envelope.Envelope{
		EventID:     envelope.RecordEventID(j.agentID, journald, generationID, e.Cursor),
		SourceType:  journald,
		SourceID:    journald,
		HostName:    j.hostName,
		Timezone:    "UTC",
		CollectedAt: time.Now().UTC(),
		Truncated:   e.Truncated,
		Raw:         e.Raw,
	}
}
