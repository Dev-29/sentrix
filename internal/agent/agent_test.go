package agent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"sentrix/internal/agent/buffer"
	"sentrix/internal/agent/input"
	"sentrix/internal/config"
	"sentrix/internal/envelope"
	"sentrix/internal/testenv"
)

var fast = timing{poll: 2 * time.Millisecond, batchAge: 10 * time.Millisecond, settle: 30 * time.Millisecond, rescan: 50 * time.Millisecond}

// fixture is one log with an agent that can be stopped and started.
type fixture struct {
	t         *testing.T
	path, dir string
	source    string
	maxBytes  int64
	store     *buffer.Store
	received  []envelope.Envelope
	timing    timing
	gaps      prometheus.Counter
	log       *slog.Logger
}

func newFixture(t *testing.T) *fixture {
	t.Parallel()
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "log"), 0o700); err != nil {
		t.Fatal(err)
	}
	return &fixture{t: t, path: filepath.Join(dir, "log", "auth.log"), dir: filepath.Join(dir, "state"), source: "linux.auth", maxBytes: 100 << 20, timing: fast,
		gaps: prometheus.NewCounter(prometheus.CounterOpts{Name: "gaps"}), log: slog.New(slog.DiscardHandler)}
}

func (f *fixture) must(err error) {
	f.t.Helper()
	if err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) append(path, s string) {
	f.t.Helper()
	file, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	f.must(err)
	_, err = file.WriteString(s)
	f.must(errors.Join(err, file.Close()))
}

func (f *fixture) write(s string) { f.t.Helper(); f.append(f.path, s) }

// rotate renames auth.log to auth.log.1, auth.log.1 to auth.log.2 and so on.
func (f *fixture) rotate() {
	f.t.Helper()
	n := 1
	for ; ; n++ {
		if _, err := os.Stat(fmt.Sprintf("%s.%d", f.path, n)); err != nil {
			break
		}
	}
	for ; n > 1; n-- {
		f.must(os.Rename(fmt.Sprintf("%s.%d", f.path, n-1), fmt.Sprintf("%s.%d", f.path, n)))
	}
	f.must(os.Rename(f.path, f.path+".1"))
}

// start runs the reading half of the agent. Its batches stay in the buffer
// until drain is called. The returned function stops it and closes the store.
func (f *fixture) start() (stop func()) {
	f.t.Helper()
	return f.begin(func(ctx context.Context) {
		fl := &follower{agentID: "a1", hostName: "h", store: f.store, log: f.log, gaps: f.gaps, timing: f.timing,
			input: config.Input{Path: f.path, SourceType: f.source, Timezone: "UTC"}}
		fl.run(ctx)
	})
}

// scanned waits until the agent knows which files there are. It skips those that were
// rotated before.
func (f *fixture) scanned() {
	f.t.Helper()
	testenv.Eventually(f.t, 10*time.Second, "the first scan is done", func() bool {
		_, known, err := f.store.Bookmarks(f.path)
		return known && err == nil
	})
}

func (f *fixture) begin(run func(context.Context)) (stop func()) {
	f.t.Helper()
	store, err := buffer.Open(f.dir, f.maxBytes)
	f.must(err)
	f.store = store
	ctx, cancel := context.WithCancel(f.t.Context())
	done := make(chan struct{})
	go func() { run(ctx); close(done) }()
	stopped := false
	stop = func() {
		if stopped {
			return
		}
		stopped = true
		cancel()
		<-done
		if err := store.Close(); err != nil {
			f.t.Error(err)
		}
	}
	f.t.Cleanup(stop)
	return stop
}

// drain empties the buffer as the gateway would.
func (f *fixture) drain() {
	f.t.Helper()
	for {
		id, body, err := f.store.Oldest()
		f.must(err)
		if body == nil {
			return
		}
		events, err := envelope.DecodeBatch(bytes.NewReader(body))
		f.must(err)
		size := 0
		for _, e := range events {
			size += len(e.Raw)
		}
		if size >= maxBatchBytes+envelope.MaxRaw || len(events) > maxBatch {
			f.t.Errorf("a batch has %d events with %d bytes", len(events), size)
		}
		f.received = append(f.received, events...)
		f.must(f.store.Remove(id, nil))
	}
}

// expect waits until exactly these lines have arrived, in this order.
func (f *fixture) expect(want ...string) {
	f.t.Helper()
	testenv.Eventually(f.t, 30*time.Second, fmt.Sprintf("%d lines have arrived", len(want)), func() bool {
		f.drain()
		return len(f.received) >= len(want)
	})
	f.never("another line arrived")
	var got []string
	ids := map[string]bool{}
	for _, e := range f.received {
		got = append(got, string(e.Raw))
		ids[e.EventID] = true
	}
	for i := range max(len(got), len(want)) {
		if i >= len(got) || i >= len(want) || got[i] != want[i] {
			f.t.Fatalf("%d lines, want %d; the first difference is at %d: %.100q, want %.100q",
				len(got), len(want), i, got[i:min(i+1, len(got))], want[i:min(i+1, len(want))])
		}
	}
	if len(ids) != len(want) {
		f.t.Fatalf("%d different event IDs for %d lines", len(ids), len(want))
	}
}

// never gives the agent time for several scans and fails if more events arrive.
func (f *fixture) never(what string) {
	f.t.Helper()
	n := len(f.received)
	time.Sleep(3 * fast.rescan) // nothing may happen, so there is no condition to wait for
	if f.drain(); len(f.received) != n {
		f.t.Fatalf("%s: %q", what, f.received[n].Raw)
	}
}

func (f *fixture) expectGaps(want float64) {
	f.t.Helper()
	if n := testutil.ToFloat64(f.gaps); n != want {
		f.t.Errorf("%v gaps were counted, want %v", n, want)
	}
}

// Invariants 1 and 3: a batch and its bookmark are saved together, so a restart
// neither loses nor repeats a line, and the same line keeps its ID.
func TestRestartContinuesWhereItStopped(t *testing.T) {
	f := newFixture(t)
	f.write("one\ntwo\nthr")
	stop := f.start()
	f.expect("one", "two")
	stop()
	f.write("ee\nfour\n")
	stop = f.start()
	f.expect("one", "two", "three", "four")
	stop()
	f.start()
	f.never("a line was repeated after a restart")
}

func TestUnsavedLinesKeepTheirIDs(t *testing.T) {
	f := newFixture(t)
	f.write("one\n")
	read := func() string {
		store, err := buffer.Open(f.dir, 1<<20)
		f.must(err)
		defer store.Close()
		fl := &follower{agentID: "a1", hostName: "h", store: store, log: slog.New(slog.DiscardHandler), gaps: f.gaps, timing: fast, input: config.Input{Path: f.path}}
		targets, err := fl.scan("")
		f.must(err)
		// The process dies here, after reading the line and before saving it.
		return envelope.FileEventID("a1", f.path, targets[0].mark.GenerationID, 0, []byte("one"))
	}
	if a, b := read(), read(); a != b {
		t.Errorf("the ID changed from %s to %s", a, b)
	}
}

func TestReadsTheOldFileBeforeTheNewOne(t *testing.T) {
	f := newFixture(t)
	f.write("one\n")
	f.start()
	f.expect("one")
	f.write("two\n")
	f.rotate()
	f.write("four\n")
	f.append(f.path+".1", "three\n") // the writer hasn't opened the new file yet
	f.expect("one", "two", "three", "four")
	f.expectGaps(0)
}

func TestFindsFilesRotatedWhileStopped(t *testing.T) {
	f := newFixture(t)
	f.write("one\n")
	stop := f.start()
	f.expect("one")
	stop()
	want := []string{"one"}
	for i := range 4 { // the agent never saw the files in between
		line := fmt.Sprintf("line %d", i)
		f.write(line + "\n")
		want = append(want, line)
		at := time.Now().Add(time.Duration(i-10) * time.Second)
		f.must(os.Chtimes(f.path, at, at))
		f.rotate()
	}
	f.write("last\n")
	f.start()
	f.expect(append(want, "last")...)
}

func TestIgnoresFilesRotatedBeforeTheFirstStart(t *testing.T) {
	f := newFixture(t)
	f.write("ancient\n")
	f.rotate()
	f.write("one\n")
	stop := f.start()
	f.expect("one")
	stop()
	f.start()
	f.rotate()
	f.write("two\n")
	f.expect("one", "two")
}

func TestKeepsAnUnfinishedLastLine(t *testing.T) {
	f := newFixture(t)
	f.write("one\ncut o")
	f.start()
	f.expect("one")
	f.rotate()
	f.write("two\n")
	f.expect("one", "cut o", "two")
	// The writer continues with the old file after all.
	f.append(f.path+".1", "ff\nlate\n")
	f.expect("one", "cut o", "two", "ff", "late")
}

// A rename in the middle of a scan must never cost a file its bookmark: it would
// be read again from the start, under new event IDs.
func TestScanDuringRenames(t *testing.T) {
	f := newFixture(t)
	f.write("current\n")
	f.append(f.path+".1", "a\n")
	f.append(f.path+".2", "b\n")
	store, err := buffer.Open(f.dir, 1<<20)
	f.must(err)
	defer store.Close()
	fl := &follower{store: store, log: slog.New(slog.DiscardHandler), gaps: f.gaps, input: config.Input{Path: f.path}}
	generations := func() (ids []string) {
		marks, _, err := store.Bookmarks(f.path)
		f.must(err)
		for _, m := range marks {
			ids = append(ids, m.GenerationID)
			if !m.MissingSince.IsZero() {
				t.Fatal("a file that was only renamed counts as missing")
			}
		}
		return ids // sorted, because they are the keys
	}
	_, err = fl.scan("")
	f.must(err)
	want := generations()

	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		for {
			for _, names := range [][2]string{{".1", ".3"}, {".2", ".1"}, {".3", ".2"}, {"", ".3"}, {".3", ""}} {
				if err := os.Rename(f.path+names[0], f.path+names[1]); err != nil {
					t.Error(err)
				}
				time.Sleep(time.Duration(rand.IntN(300)) * time.Microsecond)
			}
			select {
			case <-stop:
				return
			default:
			}
		}
	}()
	complete := 0
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); {
		if _, err := fl.scan(""); err == nil {
			complete++
		}
	}
	close(stop)
	<-done
	if got := generations(); !slices.Equal(got, want) || complete == 0 {
		t.Errorf("%d bookmarks after %d complete scans, want the first %d unchanged", len(got), complete, len(want))
	}
	f.expectGaps(0)
}

// A process that never opens the new file must not hold it up.
func TestBusyOldFileDoesNotBlockTheNewOne(t *testing.T) {
	f := newFixture(t)
	f.write("one\n")
	f.start()
	f.expect("one")
	f.rotate()
	f.write("new\n")
	old := 0
	arrived := func(line string) bool {
		f.drain()
		return slices.ContainsFunc(f.received, func(e envelope.Envelope) bool { return string(e.Raw) == line })
	}
	testenv.Eventually(t, 10*time.Second, "the new file is read", func() bool {
		old++
		f.append(f.path+".1", fmt.Sprintf("old %d\n", old))
		return arrived("new")
	})
	testenv.Eventually(t, 10*time.Second, "the old file is read, too", func() bool { return arrived(fmt.Sprintf("old %d", old)) })
	if len(f.received) != old+2 {
		t.Errorf("%d lines, want %d", len(f.received), old+2)
	}
}

func TestDeletedFileIsReadToItsEnd(t *testing.T) {
	f := newFixture(t)
	f.write("one\n")
	f.start()
	f.expect("one")
	old, err := os.OpenFile(f.path, os.O_APPEND|os.O_WRONLY, 0)
	f.must(err)
	defer old.Close()
	f.must(os.Remove(f.path))
	time.Sleep(2 * fast.rescan) // let a scan notice
	_, err = old.WriteString("two\n")
	f.must(err)
	f.expect("one", "two")
	f.write("three\n")
	f.expect("one", "two", "three")
	f.expectGaps(0)
}

func TestTruncationStartsANewGeneration(t *testing.T) {
	f := newFixture(t)
	f.write("same\n")
	f.start()
	f.expect("same")
	f.must(os.Truncate(f.path, 0))
	testenv.Eventually(t, 10*time.Second, "the agent notices", func() bool {
		marks, _, err := f.store.Bookmarks(f.path)
		return err == nil && len(marks) == 2
	})
	f.write("same\n") // the same bytes at the same offset are still another event
	f.expect("same", "same")
	f.expectGaps(0)
}

// logrotate's copytruncate copies the file and then empties the original.
func TestCopyTruncate(t *testing.T) {
	for _, stopped := range []bool{false, true} {
		t.Run(fmt.Sprintf("agent stopped=%v", stopped), func(t *testing.T) {
			f := newFixture(t)
			f.write("one\ntwo\n")
			stop := f.start()
			f.expect("one", "two")
			if stopped {
				stop()
				f.write("three\n")
			}
			data, err := os.ReadFile(f.path)
			f.must(err)
			f.append(f.path+".1", string(data))
			if !stopped {
				f.never("the copy was read as a new file")
			}
			f.must(os.Truncate(f.path, 0))
			f.write("four\n")
			want := []string{"one", "two", "four"}
			if stopped {
				want = []string{"one", "two", "three", "four"}
				f.start()
			}
			f.expect(want...)
			f.rotate()
			f.write("five\n")
			f.expect(append(want, "five")...)
			f.expectGaps(0)
		})
	}
}

// Invariant 6: a file that is gone before it was read to its end is counted.
func TestCountsGaps(t *testing.T) {
	t.Run("deleted while stopped", func(t *testing.T) {
		f := newFixture(t)
		f.write("one\n")
		stop := f.start()
		f.expect("one")
		stop()
		f.write("lost\n")
		f.must(os.Remove(f.path))
		f.write("a new file, which may get the same inode number\n")
		f.start()
		f.expect("one", "a new file, which may get the same inode number")
		f.expectGaps(1)
	})
	t.Run("truncated with unread text", func(t *testing.T) {
		f := newFixture(t)
		f.write("one\nunfin")
		f.start()
		f.expect("one")
		f.must(os.Truncate(f.path, 0))
		f.write("two\n")
		f.expect("one", "two")
		f.expectGaps(1)
	})
	t.Run("deleted after it was read", func(t *testing.T) {
		f := newFixture(t)
		f.write("one\n")
		f.start()
		f.expect("one")
		f.rotate()
		f.write("two\n")
		f.expect("one", "two")
		f.must(os.Remove(f.path + ".1"))
		f.never("a line was repeated")
		f.expectGaps(0)
	})
}

// A log directory on a disk that isn't mounted yet looks empty.
func TestFilesThatComeBackAreNotReadAgain(t *testing.T) {
	f := newFixture(t)
	f.write("one\n")
	stop := f.start()
	f.expect("one")
	stop()
	logs := filepath.Dir(f.path)
	f.must(os.Rename(logs, logs+".away"))
	f.must(os.Mkdir(logs, 0o700))
	f.start()
	f.never("a line appeared from nowhere")
	f.must(os.Remove(logs))
	f.must(os.Rename(logs+".away", logs))
	f.write("two\n")
	f.expect("one", "two")
}

func TestWaitsForAFileThatDoesNotExistYet(t *testing.T) {
	f := newFixture(t)
	f.start()
	f.never("a line appeared from nowhere")
	f.write("one\n")
	f.expect("one")
}

// An old file that can't be read must not hold up the current one.
func TestUnreadableRotatedFile(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read everything")
	}
	f := newFixture(t)
	f.write("one\n")
	stop := f.start()
	f.expect("one")
	stop()
	f.write("two\n")
	f.rotate()
	f.must(os.Chmod(f.path+".1", 0))
	f.write("three\n")
	f.start()
	f.expect("one", "three")
	f.must(os.Chmod(f.path+".1", 0o600))
	f.expect("one", "three", "two")
}

// Invariant 7: with a full buffer nothing more is read, and nothing is lost,
// even if the file is rotated meanwhile.
// logWatch notices when a text is logged.
type logWatch struct {
	text string
	seen atomic.Bool
}

func (w *logWatch) Write(p []byte) (int, error) {
	if bytes.Contains(p, []byte(w.text)) {
		w.seen.Store(true)
	}
	return len(p), nil
}

func TestFullBufferStopsReading(t *testing.T) {
	f := newFixture(t)
	f.maxBytes = 1 << 20
	full := &logWatch{text: "the disk buffer is full"}
	f.log = slog.New(slog.NewTextHandler(full, nil))
	random := rand.New(rand.NewPCG(1, 2))
	line := func() string { // doesn't compress well
		b := make([]byte, 1000)
		for i := range b {
			b[i] = byte('0' + random.IntN(75))
		}
		return string(b)
	}
	var want []string
	add := func(n int) {
		var text strings.Builder
		for range n {
			want = append(want, line())
			text.WriteString(want[len(want)-1] + "\n")
		}
		f.write(text.String())
	}
	position := func() int64 {
		marks, _, err := f.store.Bookmarks(f.path)
		f.must(err)
		var offset int64
		for _, m := range marks {
			offset += m.Offset
		}
		return offset
	}
	// fill adds more lines than fit, waits until the agent notices, and checks that
	// it reads nothing while something else happens.
	fill := func(meanwhile func()) {
		t.Helper()
		full.seen.Store(false)
		add(2000)
		testenv.Eventually(t, 10*time.Second, "the buffer is full", full.seen.Load)
		stopped := position()
		if size := f.store.Bytes(); size > f.maxBytes || size == 0 {
			t.Fatalf("buffered %d bytes with a limit of %d", size, f.maxBytes)
		}
		meanwhile()
		if now := position(); now != stopped {
			t.Errorf("read on from %d to %d with a full buffer", stopped, now)
		}
	}

	stop := f.start()
	fill(func() { time.Sleep(4 * fast.rescan) }) // nothing may happen, so there is no condition to wait for
	f.expect(want...)                            // from the same agent, as soon as there is room
	fill(func() {
		for range 3 {
			f.rotate()
			add(5)
			time.Sleep(2 * fast.rescan)
		}
	})
	stop()
	f.start()
	f.expect(want...)
}

func TestBatchLimitedByBytes(t *testing.T) {
	f := newFixture(t)
	f.timing.batchAge, f.timing.rescan = time.Minute, time.Minute
	f.write(strings.Repeat(strings.Repeat("y", 200_000)+"\n", 8))
	f.start()
	testenv.Eventually(t, 10*time.Second, "a batch is buffered", func() bool { return f.store.Bytes() > 0 })
	_, body, err := f.store.Oldest()
	f.must(err)
	events, err := envelope.DecodeBatch(bytes.NewReader(body))
	f.must(err)
	if len(events) != 6 { // the first count at or over 1 MB
		t.Errorf("batch of %d events of 200 KB, want 6", len(events))
	}
}

// TestRandomRotationsAndRestarts writes numbered lines in random pieces while
// the file is rotated and the agent restarted at random moments.
func TestRandomRotationsAndRestarts(t *testing.T) {
	seed := uint64(time.Now().UnixNano())
	t.Logf("seed %d", seed)
	random := rand.New(rand.NewPCG(seed, 0))
	const total = 5000
	f := newFixture(t)
	f.write("")
	stop := f.start()
	f.scanned()
	var text strings.Builder
	for i := range total {
		fmt.Fprintf(&text, "line %d %s\n", i, strings.Repeat("x", random.IntN(200)))
	}
	for rest := text.String(); rest != ""; {
		n := min(1+random.IntN(8000), len(rest))
		f.write(rest[:n])
		complete := rest[n-1] == '\n'
		rest = rest[n:]
		if !complete { // a writer rotates only between lines
			i := strings.IndexByte(rest, '\n') + 1
			f.write(rest[:i])
			rest = rest[i:]
		}
		switch random.IntN(8) {
		case 0, 1:
			f.rotate()
		case 2:
			stop()
			if random.IntN(2) == 0 {
				f.rotate()
				f.write("")
			}
			stop = f.start()
		case 3:
			f.drain()
		case 4:
			time.Sleep(time.Duration(random.IntN(100)) * time.Millisecond)
		}
	}
	testenv.Eventually(t, 60*time.Second, "all lines have arrived", func() bool { f.drain(); return len(f.received) >= total })
	f.never("a line was repeated")
	ids, numbers := map[string]bool{}, map[string]bool{}
	for _, e := range f.received {
		ids[e.EventID] = true
		numbers[strings.Fields(string(e.Raw))[1]] = true
	}
	if len(f.received) != total || len(ids) != total || len(numbers) != total {
		t.Errorf("%d events, %d event IDs and %d line numbers, want %d of each", len(f.received), len(ids), len(numbers), total)
	}
}

func auditLine(kind string, number int) string {
	return fmt.Sprintf("type=%s msg=audit(1798710468.085:%d): pid=1 \x1dUID=\"root\"\n", kind, number)
}

// joined is what the agent sends for whole lines of one event.
func joined(lines ...string) string { return strings.TrimSuffix(strings.Join(lines, ""), "\n") }

func TestJoinsTheLinesOfAuditd(t *testing.T) {
	f := newFixture(t)
	f.source = auditLog
	a := auditLine
	f.write(a("SYSCALL", 1) + a("SYSCALL", 2) + a("CWD", 1) + a("PROCTITLE", 1))
	stop := f.start()
	f.expect(joined(a("SYSCALL", 1), a("CWD", 1), a("PROCTITLE", 1)), joined(a("SYSCALL", 2))) // nothing more came in time
	stop()

	// Event 3 is saved while the lines of event 4 are held back. When the agent stops
	// then, it has to read them again.
	f.timing.batchAge = time.Hour
	stop = f.start()
	f.write(a("SYSCALL", 3) + a("PROCTITLE", 3) + a("SYSCALL", 4) + a("CWD", 4))
	testenv.Eventually(t, 10*time.Second, "event 3 has arrived", func() bool { f.drain(); return len(f.received) == 3 })
	stop()
	f.write(a("PROCTITLE", 4))
	f.start()
	f.expect(joined(a("SYSCALL", 1), a("CWD", 1), a("PROCTITLE", 1)), joined(a("SYSCALL", 2)),
		joined(a("SYSCALL", 3), a("PROCTITLE", 3)), joined(a("SYSCALL", 4), a("CWD", 4), a("PROCTITLE", 4)))
	f.expectGaps(0)
}

func TestAuditEventSplitByARotation(t *testing.T) {
	f := newFixture(t)
	f.source = auditLog
	f.timing.batchAge = time.Hour // nothing is sent because of its age
	a := auditLine
	f.write(a("SYSCALL", 1) + a("CWD", 1))
	f.start()
	f.scanned()
	f.rotate()
	f.write(a("PROCTITLE", 1))
	f.rotate()
	f.write("")
	f.expect(joined(a("SYSCALL", 1), a("CWD", 1)), joined(a("PROCTITLE", 1)))
	f.expectGaps(0)
}

func TestHeldLinesSurviveATruncation(t *testing.T) {
	f := newFixture(t)
	f.write(auditLine("SYSCALL", 1) + auditLine("CWD", 1))
	store, err := buffer.Open(f.dir, 1<<20)
	f.must(err)
	defer store.Close()
	fl := &follower{agentID: "a1", hostName: "h", store: store, log: f.log, gaps: f.gaps, timing: fast, input: config.Input{Path: f.path, SourceType: auditLog}}
	targets, err := fl.scan("")
	f.must(err)
	file, err := input.Open(f.path, targets[0].mark)
	f.must(err)
	defer file.Close()
	// As the next scan is always due, each call reads only one line.
	r := reading{follower: fl, target: targets[0], open: file, join: &input.Joiner{}}
	for range 2 {
		if batch, state, err := r.collect(t.Context()); len(batch) != 0 || state != more || err != nil {
			t.Fatalf("got %d events, state %d, error %v while the event isn't complete", len(batch), state, err)
		}
	}
	f.must(os.Truncate(f.path, 0))
	batch, state, err := r.collect(t.Context())
	f.must(err)
	if want := joined(auditLine("SYSCALL", 1), auditLine("CWD", 1)); state != truncated || len(batch) != 1 || string(batch[0].Raw) != want {
		t.Errorf("state %d with %d events, want the two lines", state, len(batch))
	}
}

// TestAuditLinesSurviveRotationsAndRestarts writes the lines of eight events at a time
// in a random order, as the kernel does when it is busy. auditd rotates its log between
// any two lines.
func TestAuditLinesSurviveRotationsAndRestarts(t *testing.T) {
	seed := uint64(time.Now().UnixNano())
	t.Logf("seed %d", seed)
	random := rand.New(rand.NewPCG(seed, 0))
	const events = 1500
	f := newFixture(t)
	f.source = auditLog
	f.write("")
	stop := f.start()
	f.scanned()
	written, total := map[string]bool{}, 0
	for first := 0; first < events; first += 8 {
		var queues [][]string
		for n := first; n < first+8; n++ {
			lines := []string{auditLine("SYSCALL", n), auditLine("CWD", n)}
			for item := range random.IntN(4) {
				lines = append(lines, strings.Replace(auditLine("PATH", n), "pid=1", fmt.Sprint("item=", item), 1))
			}
			queues = append(queues, append(lines, auditLine("PROCTITLE", n)))
		}
		for len(queues) > 0 {
			i := random.IntN(len(queues))
			f.write(queues[i][0])
			written[strings.TrimSuffix(queues[i][0], "\n")] = true
			total++
			if queues[i] = queues[i][1:]; len(queues[i]) == 0 {
				queues = slices.Delete(queues, i, i+1)
			}
			switch random.IntN(100) {
			case 0:
				f.rotate()
			case 1:
				stop()
				stop = f.start()
			case 2:
				f.drain()
			case 3, 4, 5: // so that the agent saves something between the restarts
				time.Sleep(time.Duration(random.IntN(15)) * time.Millisecond)
			}
		}
	}
	count := func() (lines int) {
		f.drain()
		for _, e := range f.received {
			lines += 1 + bytes.Count(e.Raw, []byte("\n"))
		}
		return lines
	}
	testenv.Eventually(t, 60*time.Second, "all lines have arrived", func() bool { return count() >= total })
	f.never("a line was repeated")
	ids, whole := map[string]bool{}, 0
	for _, e := range f.received {
		ids[e.EventID] = true
		lines := strings.Split(string(e.Raw), "\n")
		number := lines[0][strings.Index(lines[0], "msg="):strings.Index(lines[0], "): ")]
		for _, line := range lines {
			if !written[line] {
				t.Fatalf("a line arrived twice or was changed: %q", line)
			}
			delete(written, line)
			if !strings.Contains(line, number+"): ") {
				t.Fatalf("lines of different events were joined: %q", e.Raw)
			}
		}
		if strings.HasPrefix(lines[0], "type=SYSCALL") && strings.HasPrefix(lines[len(lines)-1], "type=PROCTITLE") {
			whole++
		}
	}
	if count() != total || len(written) != 0 || len(ids) != len(f.received) {
		t.Errorf("%d lines of %d, %d missing, %d IDs for %d events", count(), total, len(written), len(ids), len(f.received))
	}
	t.Logf("%d of %d events arrived whole", whole, events)
	f.expectGaps(0)
}

func TestDeliver(t *testing.T) {
	t.Parallel()
	store, err := buffer.Open(t.TempDir(), 1000)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	var sent []string
	ctx, cancel := context.WithCancel(t.Context())
	before := testutil.ToFloat64(quarantined)
	done := make(chan struct{})
	go func() {
		defer close(done)
		deliver(ctx, store, func(_ context.Context, batch []byte) ([]envelope.Envelope, error) {
			sent = append(sent, string(batch))
			if string(batch) == "second" {
				return []envelope.Envelope{{EventID: "bad", Raw: []byte("bad")}}, nil
			}
			if string(batch) == "third" { // shut down before an answer arrived
				cancel()
				return nil, ctx.Err()
			}
			return nil, nil
		}, slog.New(slog.DiscardHandler))
	}()
	for i, body := range []string{"first", "second", "third"} {
		if err := store.Append([]byte(body), time.Now(), "/f", buffer.Bookmark{GenerationID: "g", Offset: int64(i)}); err != nil {
			t.Fatal(err)
		}
	}
	<-done
	if !slices.Equal(sent, []string{"first", "second", "third"}) {
		t.Errorf("sent %q", sent)
	}
	if _, body, err := store.Oldest(); string(body) != "third" || err != nil {
		t.Errorf("oldest batch = %q, %v; an unconfirmed batch must stay", body, err)
	}
	if n := testutil.ToFloat64(quarantined) - before; n != 1 {
		t.Errorf("%v events were quarantined, want 1", n)
	}
}
