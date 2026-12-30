package agent

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"sentrix/internal/agent/buffer"
	"sentrix/internal/agent/eventlog"
	"sentrix/internal/envelope"
	"sentrix/internal/testenv"
)

// fakeChannel stands in for a channel of the Windows Event Log. It behaves as
// Microsoft documents it.
type fakeChannel struct {
	mu      sync.Mutex
	events  []eventlog.Event // oldest first
	next    uint64           // the number of the next event
	fail    error            // what every call returns
	queries []string
	// before runs once, just before events are read.
	before func()
}

func (c *fakeChannel) Find(query string, newest bool) (*eventlog.Event, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.queries = append(c.queries, query); c.fail != nil {
		return nil, c.fail
	}
	events := slices.Clone(c.events)
	if newest {
		slices.Reverse(events)
	}
	for _, e := range events {
		var number uint64
		var since string
		switch {
		case query == "*":
		case scan(query, "*[System[EventRecordID=%d]]", &number):
			if e.Number != number {
				continue
			}
		case scan(query, "*[System[TimeCreated[@SystemTime>='%24s']]]", &since):
			if e.Time.Format("2006-01-02T15:04:05.000Z") < since {
				continue
			}
		default:
			return nil, fmt.Errorf("the specified query is invalid: %s", query)
		}
		return &e, nil
	}
	return nil, nil
}

func scan(text, format string, value any) bool {
	_, err := fmt.Sscanf(text, format, value)
	return err == nil
}

func (c *fakeChannel) Read(ctx context.Context, bookmark string, handle func(eventlog.Event)) error {
	c.mu.Lock()
	before := c.before
	c.before = nil
	c.mu.Unlock()
	if before != nil {
		before()
	}
	var last eventlog.Event
	c.mu.Lock()
	if bookmark != "" {
		i := slices.IndexFunc(c.events, func(e eventlog.Event) bool { return e.Bookmark == bookmark })
		if i < 0 {
			c.mu.Unlock()
			return errors.New("element not found")
		}
		last = c.events[i]
	}
	c.mu.Unlock()
	for ctx.Err() == nil {
		c.mu.Lock()
		if c.fail != nil {
			c.mu.Unlock()
			return c.fail
		}
		// The events are sorted by number, unless the channel is a new one.
		i, found := slices.BinarySearchFunc(c.events, last.Number, func(e eventlog.Event, n uint64) int { return cmp.Compare(e.Number, n) })
		if found && c.events[i].Time.Equal(last.Time) {
			i++
		} else {
			i = 0
		}
		var event *eventlog.Event
		if i < len(c.events) {
			event = &c.events[i]
			last = *event
		}
		c.mu.Unlock()
		switch {
		case event != nil && strings.Contains(string(event.XML), "can't be rendered"):
			handle(eventlog.Event{})
		case event != nil:
			handle(*event)
		default:
			sleep(ctx, time.Millisecond)
		}
	}
	return ctx.Err()
}

// write adds events with these texts and returns their XML.
func (c *fakeChannel) write(when time.Time, texts ...string) (all []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, text := range texts {
		c.next++
		xml := fmt.Sprintf(`<Event><System><TimeCreated SystemTime='%s'/><EventRecordID>%d</EventRecordID></System><EventData><Data>%s</Data></EventData></Event>`,
			when.UTC().Add(time.Duration(c.next)*100).Format("2006-01-02T15:04:05.0000000Z"), c.next, text)
		c.events = append(c.events, eventlog.NewEvent(xml, "bookmark of "+strconv.FormatUint(c.next, 10)))
		all = append(all, xml)
	}
	return all
}

func texts(name string, n int) (all []string) {
	for i := range n {
		all = append(all, fmt.Sprintf("%s %d", name, i))
	}
	return all
}

// clear deletes all events, as Clear-EventLog does. The numbers go on.
func (c *fakeChannel) clear() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.events = nil
}

// drop deletes the oldest events, as Windows does when the channel is full.
func (c *fakeChannel) drop(n int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.events = c.events[min(n, len(c.events)):]
}

// recreate is what happens if the file of the channel is deleted.
func (c *fakeChannel) recreate() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.events, c.next = nil, 0
}

type eventlogFixture struct {
	*fixture
	channel *fakeChannel
	out     *output
}

func newEventlogFixture(t *testing.T) *eventlogFixture {
	f := &eventlogFixture{fixture: newFixture(t), channel: &fakeChannel{next: 1000}, out: &output{}}
	f.log = slog.New(slog.NewTextHandler(f.out, nil))
	return f
}

func (f *eventlogFixture) start() (stop func()) {
	f.t.Helper()
	return f.begin(func(ctx context.Context) {
		r := &recordFollower{agentID: "a1", hostName: "h", sourceType: windowsEventlog, sourceID: "Security", store: f.store, log: f.log, timing: f.timing,
			source: &eventlogSource{channel: "Security", events: f.channel, log: f.log, gaps: f.gaps}}
		r.run(ctx)
	})
}

func (f *eventlogFixture) mark() buffer.Bookmark {
	f.t.Helper()
	marks, _, err := f.store.Bookmarks("Security")
	f.must(err)
	if len(marks) != 1 {
		f.t.Fatalf("%d bookmarks", len(marks))
	}
	return marks[0]
}

// Invariant 3, and the bookmark: after each restart it goes on behind the last event
// it saved, and an event that comes again has the same ID.
func TestEventlogGoesOnAfterRestart(t *testing.T) {
	f := newEventlogFixture(t)
	want := f.channel.write(time.Now(), texts("first", 1200)...)
	stop := f.start()
	f.expect(want...)
	first, mark := slices.Clone(f.received), f.mark()
	if id := envelope.RecordEventID("a1", "Security", mark.GenerationID, "1001"); mark.GenerationID == "" || first[0].EventID != id {
		t.Errorf("event ID %s, want %s", first[0].EventID, id)
	}
	if e := first[0]; e.SourceType != "windows.eventlog" || e.SourceID != "Security" || e.HostName != "h" || e.Timezone != "UTC" || e.Truncated {
		t.Errorf("envelope %+v", e)
	}
	stop()

	want = append(want, f.channel.write(time.Now(), "while it was stopped")...)
	stop = f.start()
	want = append(want, f.channel.write(time.Now(), "while it runs")...)
	f.expect(want...)
	f.must(f.store.UpdateBookmarks("Security", []buffer.Bookmark{{GenerationID: mark.GenerationID, Cursor: `{"number":2195,"time":` +
		strconv.Quote(f.channel.events[1194].Time.Format(time.RFC3339Nano)) + `,"bookmark":"bookmark of 2195"}`}}, nil)) // as before a power failure
	stop()

	f.received = nil
	f.start()
	f.expect(want[1195:]...)
	for i, e := range f.received[:5] {
		if e.EventID != first[1195+i].EventID {
			t.Errorf("%s has another ID now", e.Raw)
		}
	}
	f.expectGaps(0)
}

// The first start reads one day back, also if it crashes before the first event.
func TestEventlogFirstStart(t *testing.T) {
	const day = 24 * time.Hour
	for name, c := range map[string]struct {
		old, recent int
		meanwhile   int // events written between the search and the reading
	}{
		"empty channel":       {0, 0, 0},
		"first event ever":    {0, 0, 3},
		"only old events":     {5, 0, 0},
		"old, then new ones":  {5, 0, 3},
		"some are recent":     {5, 5, 3},
		"all are recent":      {0, 5, 0},
		"many, then new ones": {800, 700, 1},
	} {
		t.Run(name, func(t *testing.T) {
			f := newEventlogFixture(t)
			f.channel.write(time.Now().Add(-day-time.Hour), texts("old", c.old)...)
			want := f.channel.write(time.Now().Add(-day+time.Hour), texts("recent", c.recent)...)
			f.channel.before = func() { want = append(want, f.channel.write(time.Now(), texts("meanwhile", c.meanwhile)...)...) }
			stop := f.start()
			testenv.Eventually(t, 10*time.Second, "it reads", func() bool {
				f.channel.mu.Lock()
				defer f.channel.mu.Unlock()
				return f.channel.before == nil && len(f.channel.queries) == 2
			})
			mark := f.mark()
			if since := time.Until(mark.Since.Add(day)); since < -10*time.Second || since > 0 {
				t.Errorf("it starts at %s", mark.Since)
			}
			stop()
			want = append(want, f.channel.write(time.Now(), "while it was stopped")...)
			f.start()
			f.expect(want...)
			f.expectGaps(0)
		})
	}
}

// Invariant 6: whatever is missing is counted, and nothing else is.
func TestEventlogGaps(t *testing.T) {
	for name, c := range map[string]struct {
		happens func(*eventlogFixture) (more []string) // after five events were read
		gaps    float64
		says    string
	}{
		"nothing": {func(f *eventlogFixture) []string { return nil }, 0, ""},
		"cleared after reading": {func(f *eventlogFixture) []string {
			f.channel.clear()
			return f.channel.write(time.Now(), "log cleared")
		}, 0, ""},
		"cleared before reading": {func(f *eventlogFixture) []string {
			f.channel.write(time.Now(), texts("lost", 3)...)
			f.channel.clear()
			return f.channel.write(time.Now(), "log cleared")
		}, 1, "events=3"},
		"overwritten after reading": {func(f *eventlogFixture) []string {
			more := f.channel.write(time.Now(), "a", "b")
			f.channel.drop(5)
			return more
		}, 0, ""},
		"overwritten before reading": {func(f *eventlogFixture) []string {
			more := f.channel.write(time.Now(), "a", "b", "c")
			f.channel.drop(7)
			return more[2:]
		}, 1, "events=2"},
		"new file with fewer events": {func(f *eventlogFixture) []string {
			f.channel.recreate()
			return f.channel.write(time.Now(), "a", "b")
		}, 1, "from the start again"},
		"new file with more events": {func(f *eventlogFixture) []string {
			f.channel.recreate()
			return f.channel.write(time.Now().Add(time.Second), texts("new", 1020)...)
		}, 1, "from the start again"},
		"an event that can't be read": {func(f *eventlogFixture) []string {
			more := f.channel.write(time.Now(), "a", "can't be rendered", "c")
			return []string{more[0], more[2]}
		}, 1, "events=1"},
	} {
		for _, running := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, running %t", name, running), func(t *testing.T) {
				if running && (strings.Contains(name, "before reading") || strings.Contains(name, "more events")) {
					t.Skip("it depends on the moment whether the agent has read them")
				}
				f := newEventlogFixture(t)
				want := f.channel.write(time.Now(), texts("first", 5)...)
				stop := f.start()
				f.expect(want...)
				if !running {
					stop()
				}
				want = append(want, c.happens(f)...)
				if !running {
					f.start()
				}
				f.expect(want...)
				f.expectGaps(c.gaps)
				if out := f.out.String(); !strings.Contains(out, c.says) || strings.Contains(out, "log cleared") {
					t.Errorf("log:\n%s", out)
				}
				ids := map[string]bool{}
				for _, e := range f.received {
					ids[e.EventID] = true
				}
				if len(ids) != len(want) {
					t.Errorf("%d events have only %d IDs", len(want), len(ids))
				}
			})
		}
	}
}

// The channel can be cleared in the moment between the search and the reading.
func TestEventlogClearedWhileStarting(t *testing.T) {
	f := newEventlogFixture(t)
	want := f.channel.write(time.Now(), texts("first", 5)...)
	stop := f.start()
	f.expect(want...)
	stop()
	f.channel.before = func() {
		f.channel.clear()
		want = append(want, f.channel.write(time.Now(), "log cleared")...)
	}
	f.start()
	testenv.Eventually(t, 10*time.Second, "it tries again", func() bool { return strings.Contains(f.out.String(), "element not found") })
	f.expect(want...)
	f.expectGaps(0)
}

// A channel can be missing, such as Sysmon's before it is installed. That is logged
// once and not every time.
func TestEventlogMissingChannel(t *testing.T) {
	f := newEventlogFixture(t)
	f.channel.fail = errors.New("the specified channel could not be found")
	f.start()
	calls := func() int {
		f.channel.mu.Lock()
		defer f.channel.mu.Unlock()
		return len(f.channel.queries)
	}
	testenv.Eventually(t, 10*time.Second, "it tried 5 times", func() bool { return calls() >= 5 })
	if out := f.out.String(); strings.Count(out, "can't read the input, will retry") != 1 || !strings.Contains(out, "could not be found") || !strings.Contains(out, "input=Security") {
		t.Errorf("log:\n%s", out)
	}
	f.channel.mu.Lock()
	f.channel.fail = nil
	f.channel.mu.Unlock()
	f.expect(f.channel.write(time.Now(), "installed")...)
}

// Invariant 7: a full buffer stops the reading, and nothing is lost by it.
func TestEventlogWaitsForRoom(t *testing.T) {
	f := newEventlogFixture(t)
	f.maxBytes = 100_000 // room for a few batches
	want := f.channel.write(time.Now(), texts("text", 4000)...)
	f.start()
	testenv.Eventually(t, 20*time.Second, "the buffer is full", func() bool { return strings.Contains(f.out.String(), "the disk buffer is full") })
	if n := f.store.Bytes(); n > f.maxBytes || n < f.maxBytes/2 {
		t.Errorf("%d bytes buffered", n)
	}
	before := f.mark().Cursor
	time.Sleep(10 * f.timing.rescan) // nothing may happen
	if after := f.mark().Cursor; after != before {
		t.Errorf("the bookmark went from %s to %s", before, after)
	}
	f.expect(want...)
	f.expectGaps(0)
}

func TestEventlogLongEvent(t *testing.T) {
	f := newEventlogFixture(t)
	before := testutil.ToFloat64(truncatedEvents)
	long := f.channel.write(time.Now(), strings.Repeat("x", envelope.MaxRaw))[0]
	f.start()
	f.expect(long[:envelope.MaxRaw])
	if !f.received[0].Truncated || testutil.ToFloat64(truncatedEvents) == before {
		t.Error("the event isn't marked and counted as truncated")
	}
}

// The agent stops at any moment and the channel is cleared now and then, always after
// everything in it was read. Every event must arrive once.
func TestEventlogRandomFaults(t *testing.T) {
	f := newEventlogFixture(t)
	seed := rand.Uint64()
	t.Logf("seed %d", seed)
	r := rand.New(rand.NewPCG(seed, 0))
	var want []string
	for round := range 40 {
		stop := f.start()
		for range 1 + r.IntN(4) {
			want = append(want, f.channel.write(time.Now(), texts(fmt.Sprintf("round %d", round), r.IntN(700))...)...)
			time.Sleep(time.Duration(r.IntN(8)) * time.Millisecond)
		}
		if round%8 == 7 {
			f.expect(want...)
			f.channel.clear()
		}
		f.drain()
		stop()
	}
	f.start()
	f.expect(want...)
	f.expectGaps(0)
}
