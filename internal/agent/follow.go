package agent

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"sentrix/internal/agent/buffer"
	"sentrix/internal/agent/input"
	"sentrix/internal/config"
	"sentrix/internal/envelope"
)

// auditLog is the source type of the log of auditd. It is the only one whose events have
// several lines.
const auditLog = "linux.audit"

// follower reads one log, through all its rotations, into the disk buffer.
type follower struct {
	agentID, hostName string
	input             config.Input
	store             *buffer.Store
	log               *slog.Logger
	gaps              prometheus.Counter
	timing            timing
}

type timing struct {
	poll     time.Duration // between two looks at a file
	batchAge time.Duration // how long a batch may wait for more lines
	// settle is how long a rotated file must be quiet before it counts as
	// finished. The writer keeps using it until it opens the new one.
	settle time.Duration
	// rescan is the time between two looks at the whole directory, which finds
	// rotated files that were missed or written to later. It is also how long a
	// rotated file that is never quiet can hold up the next one, and the delay
	// after an error.
	rescan time.Duration
}

var normalTiming = timing{poll: 250 * time.Millisecond, batchAge: 2 * time.Second, settle: 2 * time.Second, rescan: 10 * time.Second}

// run follows the input until ctx is done. Any error is logged and retried: a
// full disk or a missing permission can be fixed while the agent runs.
func (f *follower) run(ctx context.Context) {
	waiting := false
	for ctx.Err() == nil {
		delay := f.timing.poll
		targets, err := f.scan("")
		if errors.Is(err, input.ErrMoved) {
			sleep(ctx, f.timing.poll)
			continue
		}
		if err != nil {
			f.log.Error("can't look for log files, will retry", "input", f.input.Path, "error", err)
			delay = f.timing.rescan
		} else if len(targets) == 0 && !waiting {
			f.log.Warn("the log file doesn't exist, waiting for it", "input", f.input.Path)
		}
		waiting = len(targets) == 0
		for _, t := range targets {
			err := f.follow(ctx, t)
			if ctx.Err() != nil {
				return // what wasn't saved is read again at the next start
			}
			if err != nil && !errors.Is(err, input.ErrMoved) && !errors.Is(err, input.ErrChanged) {
				f.log.Error("can't read a log file, will retry", "file", t.file.Path, "error", err)
				delay = f.timing.rescan
			}
		}
		sleep(ctx, delay)
	}
}

func sleep(ctx context.Context, d time.Duration) {
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}

// outcome says why collect returned.
type outcome int

const (
	more      outcome = iota // the batch is ready, and the file goes on
	finished                 // the file was rotated away and read to its end
	truncated                // the file was emptied or overwritten
)

// follow reads one file until it is finished or truncated. It leaves the file at
// the followed path earlier if there is an older one to read first.
func (f *follower) follow(ctx context.Context, t target) error {
	file, err := input.Open(t.file.Path, t.mark)
	if err != nil {
		return err
	}
	defer file.Close() //nolint:errcheck // read-only file

	r := reading{follower: f, target: t, open: file, nextScan: time.Now().Add(f.timing.rescan)}
	if f.input.SourceType == auditLog {
		r.join = &input.Joiner{}
	}
	for {
		batch, state, err := r.collect(ctx)
		if err != nil {
			return err
		}
		mark := r.join.Bookmark(file.Bookmark())
		// After a truncation, leave the bookmark open if text is known to be
		// missing. The next scan then finds the copy or counts the gap.
		mark.Finished = state == finished || state == truncated && !file.Unread()
		if len(batch) > 0 {
			err = f.save(ctx, batch, mark)
		} else if state != more {
			err = f.store.UpdateBookmarks(f.input.Path, []buffer.Bookmark{mark}, nil)
		}
		if err != nil {
			return err
		}
		if state == truncated {
			f.log.Info("a log file was truncated, starting at its beginning", "input", f.input.Path)
		}
		if state != more {
			return nil
		}
		if r.scanDue() {
			targets, err := f.scan(mark.GenerationID)
			if errors.Is(err, input.ErrMoved) {
				continue
			}
			if err != nil {
				return err
			}
			if slices.ContainsFunc(targets, func(o target) bool { return !o.file.Current && o.mark.GenerationID != mark.GenerationID }) {
				return nil
			}
			r.nextScan = time.Now().Add(f.timing.rescan)
		}
	}
}

// reading is one file being read.
type reading struct {
	*follower
	target
	open     *input.File
	join     *input.Joiner // nil if every line is an event
	nextScan time.Time
	goneAt   time.Time // when the file was first seen to be rotated away
}

func (r *reading) scanDue() bool { return r.file.Current && !time.Now().Before(r.nextScan) }

// collect returns once the batch is full or old enough, the file ends for good,
// or the next scan is due. The batch can be empty.
func (r *reading) collect(ctx context.Context) (batch []envelope.Envelope, state outcome, err error) {
	var size int
	var deadline time.Time
	add := func(records []input.Record) {
		now := time.Now().UTC()
		if len(batch) == 0 {
			deadline = now.Add(r.timing.batchAge)
		}
		for _, rec := range records {
			if rec.Truncated {
				truncatedEvents.Inc()
			}
			batch = append(batch, envelope.Envelope{
				EventID:     envelope.FileEventID(r.agentID, r.input.Path, r.mark.GenerationID, rec.Offset, rec.Raw),
				SourceType:  r.input.SourceType,
				SourceID:    r.input.Path,
				HostName:    r.hostName,
				Timezone:    r.input.Timezone,
				CollectedAt: now,
				Truncated:   rec.Truncated,
				Raw:         rec.Raw,
			})
			size += len(rec.Raw)
		}
	}
	for {
		var before buffer.Bookmark
		if r.join != nil {
			before = r.open.Bookmark()
		}
		rec, ok, err := r.open.Next()
		if errors.Is(err, input.ErrTruncated) {
			add(r.join.Flush())
			return batch, truncated, nil
		}
		if err != nil {
			return nil, more, err
		}
		if ok {
			add(r.join.Add(rec, before))
		} else if done, err := r.done(); err != nil {
			return nil, more, err
		} else if done {
			if rec, ok := r.open.Rest(); ok {
				add(r.join.Add(rec, before))
			}
			add(r.join.Flush())
			return batch, finished, nil
		} else if r.join.Held(r.timing.batchAge) {
			add(r.join.Flush())
		}
		if len(batch) >= maxBatch || size >= maxBatchBytes || len(batch) > 0 && !time.Now().Before(deadline) || r.scanDue() {
			return batch, more, nil
		}
		if !ok {
			sleep(ctx, r.timing.poll)
			if ctx.Err() != nil {
				return nil, more, ctx.Err()
			}
		}
	}
}

// done reports, at the end of the file, whether nobody writes to it any more.
func (r *reading) done() (bool, error) {
	if r.goneAt.IsZero() {
		if r.file.Current {
			if replaced, err := r.open.Replaced(r.input.Path); !replaced || err != nil {
				return false, err
			}
		}
		r.goneAt = time.Now()
	}
	if r.open.Idle(r.timing.settle) {
		return true, nil
	}
	// One of several writers may stay with the old file. Don't let it hold up the
	// new one: the next scans find what it adds.
	return time.Since(r.goneAt) >= r.timing.rescan && !r.open.InLine(), nil
}

// save puts a batch in the disk buffer. While that is full, it takes note of files
// that are created and rotated, so that one that is deleted before it can be read is
// counted as a gap.
func (f *follower) save(ctx context.Context, batch []envelope.Envelope, mark buffer.Bookmark) error {
	return save(ctx, f.store, f.log, f.input.Path, batch, mark, f.timing.rescan, func() {
		if _, err := f.scan(mark.GenerationID); err != nil && !errors.Is(err, input.ErrMoved) {
			f.log.Error("can't look for log files, will retry", "input", f.input.Path, "error", err)
		}
	})
}

// save puts a batch in the disk buffer. While that is full it waits, which is what
// stops the agent from reading more, and calls waiting at every interval.
func save(ctx context.Context, store *buffer.Store, log *slog.Logger, source string, batch []envelope.Envelope, mark buffer.Bookmark, interval time.Duration, waiting func()) error {
	body, err := envelope.EncodeBatch(batch)
	if err != nil {
		return err
	}
	for paused := false; ; paused = true {
		changed := store.Changed()
		err := store.Append(body, batch[len(batch)-1].CollectedAt, source, mark)
		if !errors.Is(err, buffer.ErrFull) {
			return err
		}
		if !paused {
			log.Warn("the disk buffer is full, not reading until the server accepts events", "input", source)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-changed:
		case <-time.After(interval):
			waiting()
		}
	}
}
