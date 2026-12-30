package agent

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"sentrix/internal/agent/buffer"
	"sentrix/internal/envelope"
	"sentrix/internal/testenv"
)

// fakeJournalctl prints the lines of the file "journal" from the cursor on, and
// follows it. It notes its arguments in the file "calls". The file "script", if
// there is one, runs before it prints anything.
const fakeJournalctl = `#!/bin/sh
cd "${0%/*}"
echo "$* colors=$SYSTEMD_COLORS" >> calls
start=1
for a in "$@"; do
	case $a in --cursor=*)
		n=$(grep -nF "\"${a#--cursor=}\"" journal | cut -d: -f1)
		start=${n:-1};;
	esac
done
if [ -e script ]; then . ./script; fi
exec tail -n "+$start" -f journal
`

type journalFixture struct {
	*fixture
	bin string
	out *output
}

// output is a log that a test can read while it is written.
type output struct {
	mu   sync.Mutex
	text strings.Builder
}

func (o *output) Write(p []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.text.Write(p)
}

func (o *output) String() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.text.String()
}

func newJournalFixture(t *testing.T) *journalFixture {
	f := &journalFixture{fixture: newFixture(t), bin: t.TempDir(), out: &output{}}
	f.log = slog.New(slog.NewTextHandler(f.out, nil))
	f.must(os.WriteFile(f.file("journalctl"), []byte(fakeJournalctl), 0o700))
	f.must(os.WriteFile(f.file("journal"), nil, 0o600))
	return f
}

func (f *journalFixture) file(name string) string { return filepath.Join(f.bin, name) }

// read returns nothing if the file doesn't exist yet.
func (f *journalFixture) read(name string) string {
	data, _ := os.ReadFile(f.file(name))
	return string(data)
}

func (f *journalFixture) start() (stop func()) {
	f.t.Helper()
	return f.begin(func(ctx context.Context) {
		r := &recordFollower{agentID: "a1", hostName: "h", sourceType: journald, sourceID: journald, store: f.store, log: f.log, timing: f.timing,
			source: &journalSource{command: f.file("journalctl"), log: f.log, gaps: f.gaps}}
		r.run(ctx)
	})
}

// entry is what journalctl prints for the n-th entry.
func entry(n int) string {
	return fmt.Sprintf(`{"MESSAGE":"entry %d","__CURSOR":"s=1;i=%x;b=2;x=%x"}`, n, n, n*7)
}

func entries(from, to int) (all []string) {
	for n := from; n <= to; n++ {
		all = append(all, entry(n))
	}
	return all
}

func (f *journalFixture) write(from, to int) {
	f.t.Helper()
	f.append(f.file("journal"), strings.Join(entries(from, to), "\n")+"\n")
}

// Invariant 3, and the bookmark: after each restart it goes on behind the last
// entry it saved, with the IDs an entry had before.
func TestJournalGoesOnAfterRestart(t *testing.T) {
	f := newJournalFixture(t)
	f.write(1, 1200)
	before := time.Now()
	stop := f.start()
	f.expect(entries(1, 1200)...)
	stop()
	f.write(1201, 1203)
	stop = f.start()
	f.expect(entries(1, 1203)...)
	f.write(1204, 1204)
	f.expect(entries(1, 1204)...)
	stop()
	f.expectGaps(0)

	calls := strings.Split(strings.TrimSpace(f.read("calls")), "\n")
	if len(calls) != 2 {
		t.Fatalf("journalctl ran %d times: %q", len(calls), calls)
	}
	id, err := os.ReadFile("/etc/machine-id")
	f.must(err)
	since := before.Add(-24 * time.Hour).Unix()
	const args = "--follow --merge --lines=all --output=json --all %s _MACHINE_ID=%s colors=0"
	if first := func(s int64) string {
		return fmt.Sprintf(args, fmt.Sprintf("--since=@%d", s), strings.TrimSpace(string(id)))
	}; calls[0] != first(since) && calls[0] != first(since+1) {
		t.Errorf("first call: %s", calls[0])
	}
	if want := fmt.Sprintf(args, "--cursor=s=1;i=4b0;b=2;x=20d0", strings.TrimSpace(string(id))); calls[1] != want {
		t.Errorf("second call: %s\nwant: %s", calls[1], want)
	}
	for _, e := range f.received[:1] {
		if e.SourceType != "journald" || e.SourceID != "journald" || e.HostName != "h" || e.Timezone != "UTC" || time.Since(e.CollectedAt) > time.Minute {
			t.Errorf("envelope %+v", e)
		}
	}
}

// Everything that was read but not saved has to come again, with the same IDs.
func TestJournalSameIDs(t *testing.T) {
	f := newJournalFixture(t)
	f.write(1, 10)
	stop := f.start()
	f.expect(entries(1, 10)...)
	marks, _, err := f.store.Bookmarks("journald")
	f.must(err)
	first := f.received
	mark := marks[0]
	if want := envelope.RecordEventID("a1", "journald", mark.GenerationID, "s=1;i=1;b=2;x=7"); mark.GenerationID == "" || first[0].EventID != want {
		t.Errorf("event ID %s, want %s", first[0].EventID, want)
	}
	mark.Cursor = "s=1;i=4;b=2;x=1c"
	f.must(f.store.UpdateBookmarks("journald", []buffer.Bookmark{mark}, nil)) // as before a power failure
	stop()

	f.received = nil
	f.start()
	f.expect(entries(5, 10)...)
	for i, e := range f.received {
		if e.EventID != first[i+4].EventID {
			t.Errorf("%s has another ID now", e.Raw)
		}
	}
}

// The first start reads one day back. A crash before the first entry must not
// move that.
func TestJournalStartIsSaved(t *testing.T) {
	f := newJournalFixture(t)
	for range 2 {
		stop := f.start()
		calls := len(strings.Split(f.read("calls"), "\n"))
		testenv.Eventually(t, 10*time.Second, "journalctl runs", func() bool { return len(strings.Split(f.read("calls"), "\n")) > calls })
		stop()
		time.Sleep(1100 * time.Millisecond) // the time has a resolution of one second
	}
	if calls := strings.Split(strings.TrimSpace(f.read("calls")), "\n"); len(calls) != 2 || calls[0] != calls[1] {
		t.Errorf("calls: %q", calls)
	}
}

// journalctl may crash, end or print anything. Every entry still arrives once.
func TestJournalctlFails(t *testing.T) {
	for name, script := range map[string]string{
		"crashes in an entry": `tail -n "+$start" journal | head -n 4; printf '{"MESSAGE":"ent'; kill -9 $$`, // each time
		"ends without error":  `if [ $(wc -l < calls) -lt 4 ]; then exit 0; fi`,
		"has no permission":   `if [ $(wc -l < calls) -lt 4 ]; then echo "No journal files were opened due to insufficient permissions." >&2; exit 1; fi`,
	} {
		t.Run(name, func(t *testing.T) {
			f := newJournalFixture(t)
			f.write(1, 20)
			f.must(os.WriteFile(f.file("script"), []byte(script), 0o600))
			f.start()
			f.expect(entries(1, 20)...)
			f.expectGaps(0)
			if out := f.out.String(); !strings.Contains(out, "can't read the input, will retry") ||
				strings.Contains(script, "permission") && !strings.Contains(out, "No journal files were opened due to insufficient permissions.") {
				t.Errorf("log:\n%s", out)
			}
		})
	}
}

// What journalctl says is logged, but not without end.
func TestJournalctlTalks(t *testing.T) {
	f := newJournalFixture(t)
	f.write(1, 1)
	f.must(os.WriteFile(f.file("script"), []byte(`for i in $(seq 200); do echo "hint $i" >&2; sleep 0.001; done`), 0o600))
	f.start()
	f.expect(entry(1))
	if out := f.out.String(); !strings.Contains(out, "hint 1") || strings.Count(out, "message from journalctl") > 20 {
		t.Errorf("log:\n%s", out)
	}
}

// Invariant 6: whatever is missing is counted, and nothing else is.
func TestJournalGaps(t *testing.T) {
	for name, c := range map[string]struct {
		journal func(*journalFixture) // while the agent is stopped after entry 5
		want    []string
		gaps    float64
		says    string
	}{
		"nothing happened": {func(f *journalFixture) {}, nil, 0, ""},
		"read entries deleted": {func(f *journalFixture) {
			f.must(os.WriteFile(f.file("journal"), nil, 0o600))
			f.write(6, 7)
		}, entries(6, 7), 0, ""},
		"unread entries deleted": {func(f *journalFixture) {
			f.must(os.WriteFile(f.file("journal"), nil, 0o600))
			f.write(9, 10)
		}, entries(9, 10), 1, "entries=3"},
		"another journal": {func(f *journalFixture) {
			f.must(os.WriteFile(f.file("journal"), []byte(`{"__CURSOR":"s=2;i=6"}`+"\n"), 0o600))
		}, []string{`{"__CURSOR":"s=2;i=6"}`}, 1, "no longer has the last entry"},
		"deleted between two entries": {func(f *journalFixture) {
			f.write(6, 6)
			f.write(8, 8)
		}, []string{entry(6), entry(8)}, 1, "entries=1"},
		"not an entry": {func(f *journalFixture) {
			f.append(f.file("journal"), "secret text\n")
			f.write(6, 6)
		}, entries(6, 6), 1, "isn't an entry"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newJournalFixture(t)
			f.write(1, 5)
			stop := f.start()
			f.expect(entries(1, 5)...)
			stop()
			c.journal(f)
			f.start()
			f.expect(append(entries(1, 5), c.want...)...)
			f.expectGaps(c.gaps)
			if out := f.out.String(); !strings.Contains(out, c.says) || strings.Contains(out, "secret") {
				t.Errorf("log:\n%s", out)
			}
		})
	}
}

// Invariant 7: a full buffer stops the reading, and nothing is lost by it.
func TestJournalWaitsForRoom(t *testing.T) {
	f := newJournalFixture(t)
	f.maxBytes = 100_000 // room for a few batches
	f.write(1, 4000)
	f.start()
	testenv.Eventually(t, 20*time.Second, "the buffer is full", func() bool { return strings.Contains(f.out.String(), "the disk buffer is full") })
	if n := f.store.Bytes(); n > f.maxBytes || n < f.maxBytes/2 {
		t.Errorf("%d bytes buffered", n)
	}
	marks, _, err := f.store.Bookmarks("journald")
	f.must(err)
	time.Sleep(10 * f.timing.rescan) // nothing may happen
	if again, _, err := f.store.Bookmarks("journald"); err != nil || again[0].Cursor != marks[0].Cursor {
		t.Errorf("the bookmark went from %s to %s, %v", marks[0].Cursor, again[0].Cursor, err)
	}
	f.expect(entries(1, 4000)...)
	f.expectGaps(0)
}

// The gateway refuses a batch over 16 MB for good. drain checks the size.
func TestJournalBatchSize(t *testing.T) {
	f := newJournalFixture(t)
	f.timing.batchAge = time.Second // or else that ends the batches
	var long []string
	for n := range 20 {
		long = append(long, fmt.Sprintf(`{"__CURSOR":"s=1;i=%x","MESSAGE":"%s"}`, n+1, strings.Repeat("x", 200_000)))
	}
	f.append(f.file("journal"), strings.Join(long, "\n")+"\n")
	f.start()
	f.expect(long...)
}

// A cut entry says so, and journalctl's process ends with the agent.
func TestJournalLongEntryAndStop(t *testing.T) {
	f := newJournalFixture(t)
	f.must(os.WriteFile(f.file("script"), []byte(`echo $$ > pid`), 0o600))
	before := testutil.ToFloat64(truncatedEvents)
	long := `{"__CURSOR":"s=1;i=1","MESSAGE":"` + strings.Repeat("x", 2*envelope.MaxRaw) + `"}`
	f.append(f.file("journal"), long+"\n")
	stop := f.start()
	f.expect(long[:envelope.MaxRaw])
	if !f.received[0].Truncated || testutil.ToFloat64(truncatedEvents) == before {
		t.Error("the entry isn't marked and counted as truncated")
	}
	pid := strings.TrimSpace(f.read("pid"))
	if cmdline, err := os.ReadFile("/proc/" + pid + "/cmdline"); err != nil || !bytes.Contains(cmdline, []byte("tail")) {
		t.Fatalf("process %s is %q, %v", pid, cmdline, err)
	}
	stop()
	if _, err := os.Stat("/proc/" + pid); err == nil {
		t.Error("journalctl still runs")
	}
}
