package agent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"sentrix/internal/agent/buffer"
	"sentrix/internal/config"
	"sentrix/internal/envelope"
)

type fixture struct {
	t         *testing.T
	path, dir string
	batches   chan []envelope.Envelope
	answers   chan error
}

func newFixture(t *testing.T) *fixture {
	dir := t.TempDir()
	return &fixture{t: t, path: filepath.Join(dir, "auth.log"), dir: filepath.Join(dir, "state"),
		batches: make(chan []envelope.Envelope), answers: make(chan error)}
}

func (f *fixture) write(s string) {
	f.t.Helper()
	file, err := os.OpenFile(f.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		f.t.Fatal(err)
	}
	defer file.Close()
	if _, err := file.WriteString(s); err != nil {
		f.t.Fatal(err)
	}
}

// start runs a follower. Each batch it sends waits for an answer. The returned
// function stops it, as a crash would, and closes the state file.
func (f *fixture) start() (stop func()) {
	f.t.Helper()
	store, err := buffer.Open(f.dir)
	if err != nil {
		f.t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(f.t.Context())
	fl := &follower{agentID: "a1", hostName: "h", store: store, batchAge: 100 * time.Millisecond,
		input: config.Input{Path: f.path, SourceType: "linux.auth", Timezone: "UTC"},
		send: func(ctx context.Context, batch []envelope.Envelope) error {
			select {
			case f.batches <- batch:
			case <-ctx.Done():
				return ctx.Err()
			}
			select {
			case err := <-f.answers:
				return err
			case <-ctx.Done():
				return ctx.Err()
			}
		}}
	done := make(chan error, 1)
	go func() { done <- fl.run(ctx) }()
	return func() {
		f.t.Helper()
		cancel()
		if err := <-done; err != nil {
			f.t.Errorf("follower: %v", err)
		}
		if err := store.Close(); err != nil {
			f.t.Error(err)
		}
	}
}

func (f *fixture) next() []envelope.Envelope {
	f.t.Helper()
	select {
	case b := <-f.batches:
		return b
	case <-time.After(10 * time.Second):
		f.t.Fatal("no batch within 10 seconds")
		return nil
	}
}

// Invariants 1 and 3: the bookmark moves only after the gateway confirms, and
// reading the same lines again gives the same event IDs.
func TestCrashBeforeConfirmationResendsTheSameEvents(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.write("one\ntwo\n")

	stop := f.start()
	first := f.next()
	stop() // no answer was given

	f.write("three\n")
	stop = f.start()
	second := f.next()
	if len(first) != 2 || len(second) != 3 {
		t.Fatalf("batches of %d and %d events, want 2 and 3", len(first), len(second))
	}
	for i := range first {
		if first[i].EventID != second[i].EventID || string(first[i].Raw) != string(second[i].Raw) {
			t.Errorf("event %d changed: %+v became %+v", i, first[i], second[i])
		}
	}
	f.answers <- nil

	// Confirmed events aren't sent again.
	f.write("four\n")
	third := f.next()
	if len(third) != 1 || string(third[0].Raw) != "four" {
		t.Errorf("third batch = %+v", third)
	}
	f.answers <- nil
	stop()
	f.write("five\n")
	stop = f.start()
	if b := f.next(); len(b) != 1 || string(b[0].Raw) != "five" {
		t.Errorf("after a restart: %+v", b)
	}
	stop()
}

// Invariant 7: while a batch waits, nothing more is read.
func TestStopsReadingWhileABatchWaits(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.write(strings.Repeat("x\n", maxBatch*3))
	stop := f.start()
	defer stop()
	if b := f.next(); len(b) != maxBatch {
		t.Fatalf("batch of %d events, want %d", len(b), maxBatch)
	}
	select {
	case <-f.batches:
		t.Fatal("a second batch was sent before the first was confirmed")
	case <-time.After(4 * pollInterval): // nothing may happen, so there is no condition to wait for
	}
	f.answers <- nil
	if b := f.next(); len(b) != maxBatch {
		t.Errorf("batch of %d events after recovery, want %d", len(b), maxBatch)
	}
}

func TestBatchLimitedByBytes(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	line := strings.Repeat("y", 200_000)
	f.write(strings.Repeat(line+"\n", 8))
	defer f.start()()
	if b := f.next(); len(b) != 6 { // the first count at or over 1 MB
		t.Errorf("batch of %d events of 200 KB, want 6", len(b))
	}
}

func TestFollowerFailsOnShrunkFile(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.write("one\n")
	store, err := buffer.Open(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := store.Save(f.path, buffer.Bookmark{GenerationID: "g", Offset: 100}); err != nil {
		t.Fatal(err)
	}
	fl := &follower{store: store, input: config.Input{Path: f.path}, send: func(context.Context, []envelope.Envelope) error { return nil }}
	if err := fl.run(t.Context()); err == nil || errors.Is(err, context.Canceled) {
		t.Errorf("error = %v, want one about the file", fmt.Sprint(err))
	}
}
