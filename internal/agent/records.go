package agent

import (
	"context"
	"log/slog"
	"time"
	"uuid"

	"sentrix/internal/agent/buffer"
	"sentrix/internal/envelope"
)

const (
	// recordHistory is how far back the first start reads. A journal can hold
	// months.
	recordHistory = 24 * time.Hour
	// An error that stays the same is logged only this often.
	repeatError = time.Hour
)

// record is one event of a source that names its events itself. The lines of a file
// have no names.
type record struct {
	id        string // unique in the source and the generation
	cursor    string // where to go on after it
	raw       []byte
	truncated bool
	restarted bool // from here on, the source can use the same IDs again
}

type recordSource interface {
	// read calls emit with the events after the cursor, and with new ones as they
	// are written. Without a cursor it starts at the given time. It returns when ctx
	// is done or something fails. emit waits while there is no room for more.
	read(ctx context.Context, cursor string, since time.Time, emit func(record)) error
}

// recordFollower reads one source into the disk buffer.
type recordFollower struct {
	agentID, hostName    string
	sourceType, sourceID string
	source               recordSource
	store                *buffer.Store
	log                  *slog.Logger
	timing               timing
}

// run follows the source until ctx is done. Any error is logged and retried.
func (f *recordFollower) run(ctx context.Context) {
	var (
		last   string
		logged time.Time
	)
	for ctx.Err() == nil {
		err := f.follow(ctx)
		if ctx.Err() != nil {
			return
		}
		if text := err.Error(); text != last || time.Since(logged) >= repeatError {
			f.log.Error("can't read the input, will retry", "input", f.sourceID, "error", err)
			last, logged = text, time.Now()
		}
		sleep(ctx, f.timing.rescan)
	}
}

// bookmark returns where to go on. Where the first start begins is saved before
// anything is read, so that a crash doesn't move it.
func (f *recordFollower) bookmark() (buffer.Bookmark, error) {
	marks, _, err := f.store.Bookmarks(f.sourceID)
	if err != nil {
		return buffer.Bookmark{}, err
	}
	if len(marks) > 0 {
		return marks[0], nil
	}
	mark := buffer.Bookmark{GenerationID: uuid.NewV4().String(), Since: time.Now().Add(-recordHistory).UTC().Truncate(time.Second)}
	return mark, f.store.UpdateBookmarks(f.sourceID, []buffer.Bookmark{mark}, nil)
}

// follow reads the source until that fails.
func (f *recordFollower) follow(ctx context.Context) error {
	mark, err := f.bookmark()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	records := make(chan record)
	ended := make(chan error, 1)
	go func() {
		defer close(records)
		ended <- f.source.read(ctx, mark.Cursor, mark.Since, func(r record) {
			select {
			case records <- r:
			case <-ctx.Done():
			}
		})
	}()
	err = f.collect(ctx, records, mark)
	cancel()
	for range records { //nolint:revive // wait until the source has stopped
	}
	if err == nil {
		err = <-ended
	}
	return err
}

// collect saves the records in batches until there are no more.
func (f *recordFollower) collect(ctx context.Context, records <-chan record, mark buffer.Bookmark) error {
	var (
		batch []envelope.Envelope
		size  int
		due   <-chan time.Time
	)
	save := func() error {
		if len(batch) == 0 {
			return nil
		}
		if err := save(ctx, f.store, f.log, f.sourceID, batch, mark, f.timing.rescan, func() {}); err != nil {
			return err
		}
		batch, size, due = nil, 0, nil
		return nil
	}
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-due:
			if err := save(); err != nil {
				return err
			}
		case r, ok := <-records:
			if !ok {
				return save()
			}
			if r.restarted {
				mark.GenerationID = uuid.NewV4().String()
			}
			if len(batch) == 0 {
				due = time.After(f.timing.batchAge)
			}
			batch = append(batch, f.envelope(r, mark.GenerationID))
			size += len(r.raw)
			mark.Cursor = r.cursor
			if len(batch) == maxBatch || size >= maxBatchBytes {
				if err := save(); err != nil {
					return err
				}
			}
		}
	}
}

func (f *recordFollower) envelope(r record, generationID string) envelope.Envelope {
	if r.truncated {
		truncatedEvents.Inc()
	}
	return envelope.Envelope{
		EventID:     envelope.RecordEventID(f.agentID, f.sourceID, generationID, r.id),
		SourceType:  f.sourceType,
		SourceID:    f.sourceID,
		HostName:    f.hostName,
		Timezone:    "UTC",
		CollectedAt: time.Now().UTC(),
		Truncated:   r.truncated,
		Raw:         r.raw,
	}
}
