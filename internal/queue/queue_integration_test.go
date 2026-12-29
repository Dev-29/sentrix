//go:build integration

package queue_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/nats.go/jetstream"

	"sentrix/internal/envelope"
	"sentrix/internal/queue"
	"sentrix/internal/testenv"
)

func batch(from, to int, raw string) []envelope.Received {
	var out []envelope.Received
	for i := from; i < to; i++ {
		out = append(out, envelope.Received{AgentID: "a", ReceivedAt: time.Now(), Envelope: envelope.Envelope{
			EventID:    envelope.FileEventID("a", "/f", "g", int64(i), []byte(raw)),
			SourceType: "linux.auth", SourceID: "/f", HostName: "h", Timezone: "UTC", CollectedAt: time.Now(), Raw: []byte(raw),
		}})
	}
	return out
}

func pending(t *testing.T, q *queue.Queue) uint64 {
	t.Helper()
	n, err := q.Pending(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// stored returns how many events the stream holds, finished or not.
func stored(t *testing.T, js jetstream.JetStream, name string) uint64 {
	t.Helper()
	s, err := js.Stream(t.Context(), name)
	if err != nil {
		t.Fatal(err)
	}
	return s.CachedInfo().State.Msgs
}

// fetch takes n events off the queue without finishing them.
func fetch(t *testing.T, q *queue.Queue, n int) []jetstream.Msg {
	t.Helper()
	batch, err := q.Consumer().Fetch(n, jetstream.FetchMaxWait(5*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	var msgs []jetstream.Msg
	for m := range batch.Messages() {
		msgs = append(msgs, m)
	}
	if batch.Error() != nil || len(msgs) != n {
		t.Fatalf("fetched %d events, want %d: %v", len(msgs), n, batch.Error())
	}
	return msgs
}

func ack(t *testing.T, msgs []jetstream.Msg) {
	t.Helper()
	for _, m := range msgs {
		if err := m.DoubleAck(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
}

func trim(t *testing.T, q *queue.Queue) {
	t.Helper()
	if err := q.Trim(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func TestStreamNeverDropsUnprocessedEvents(t *testing.T) {
	_, js, name := testenv.Queue(t, 1<<20)
	stream, err := js.Stream(t.Context(), name)
	if err != nil {
		t.Fatal(err)
	}
	c := stream.CachedInfo().Config
	if c.Storage != jetstream.FileStorage || c.Retention != jetstream.LimitsPolicy || c.Discard != jetstream.DiscardNew || c.MaxAge != 0 || c.MaxMsgs > 0 {
		t.Errorf("unsafe stream config: %+v", c)
	}
}

// Invariant 2: the agent resends a batch whenever a confirmation is lost.
func TestPublishIsIdempotent(t *testing.T) {
	q, _, _ := testenv.Queue(t, 10<<20)
	for _, b := range [][]envelope.Received{
		batch(0, 500, "x"),    // new
		batch(0, 500, "x"),    // all stored already
		batch(400, 1000, "x"), // partly stored
		batch(0, 1000, "x"),   // the largest batch
	} {
		if err := q.Publish(t.Context(), b); err != nil {
			t.Fatal(err)
		}
	}
	if n := pending(t, q); n != 1000 {
		t.Errorf("queue holds %d events, want 1000", n)
	}
}

func TestPublishLargestEvents(t *testing.T) {
	q, _, _ := testenv.Queue(t, 64<<20)
	for _, raw := range []string{strings.Repeat("\x01", envelope.MaxRaw), strings.Repeat(`"`, envelope.MaxRaw)} {
		if err := q.Publish(t.Context(), batch(0, 5, raw)); err != nil {
			t.Fatal(err)
		}
	}
	if n := pending(t, q); n != 10 {
		t.Errorf("queue holds %d events, want 10", n)
	}
}

// Invariants 1 and 7: a full queue refuses new events and keeps the old ones.
func TestFullQueueRefusesNewEvents(t *testing.T) {
	q, _, _ := testenv.Queue(t, 1<<20)
	raw := strings.Repeat("x", 1000)
	var accepted int
	var err error
	for i := 0; i < 40 && err == nil; i++ {
		if err = q.Publish(t.Context(), batch(i*100, (i+1)*100, raw)); err == nil {
			accepted += 100
		}
	}
	if err == nil {
		t.Fatal("a 1 MB queue accepted 4 MB")
	}
	n := pending(t, q)
	if accepted == 0 || n < uint64(accepted) {
		t.Fatalf("queue holds %d events after accepting %d", n, accepted)
	}

	// Once the processor catches up, the refused batch goes through.
	ack(t, fetch(t, q, int(n)))
	trim(t, q)
	if err := q.Publish(t.Context(), batch(accepted, accepted+100, raw)); err != nil {
		t.Errorf("publish after draining: %v", err)
	}
}

// Invariant 1: an event is deleted only when it and all events before it are
// finished. One that is waiting, on its way or put back stays.
func TestTrimKeepsUnfinishedEvents(t *testing.T) {
	q, js, name := testenv.Queue(t, 10<<20)
	trim(t, q) // nothing there yet
	if err := q.Publish(t.Context(), batch(0, 300, "x")); err != nil {
		t.Fatal(err)
	}
	trim(t, q)
	check := func(when string, wantStored, wantPending uint64) {
		t.Helper()
		if s, p := stored(t, js, name), pending(t, q); s != wantStored || p != wantPending {
			t.Errorf("%s: %d events stored and %d pending, want %d and %d", when, s, p, wantStored, wantPending)
		}
	}
	check("nothing delivered", 300, 300)

	msgs := fetch(t, q, 200)
	trim(t, q)
	check("200 delivered", 300, 300)

	ack(t, msgs[:50])
	ack(t, msgs[51:])
	trim(t, q)
	check("all but the 51st finished", 250, 101)

	if err := msgs[50].NakWithDelay(time.Millisecond); err != nil {
		t.Fatal(err)
	}
	trim(t, q)
	check("the 51st put back", 250, 101)

	again := fetch(t, q, 101)
	if !slices.ContainsFunc(again, func(m jetstream.Msg) bool { return string(m.Data()) == string(msgs[50].Data()) }) {
		t.Error("the event that was put back didn't come again")
	}
	ack(t, again)
	trim(t, q)
	check("all finished", 0, 0)

	// The agent resends a batch whose confirmation was lost, but which was
	// processed and deleted since.
	if err := q.Publish(t.Context(), batch(0, 300, "x")); err != nil {
		t.Fatal(err)
	}
	check("sent again", 0, 0)
}

// BenchmarkPublish reports events per second with every batch flushed to disk
// before it is acknowledged.
func BenchmarkPublish(b *testing.B) {
	raw := "Dec 28 20:41:07 web01 sshd[811]: Failed password for root from 203.0.113.9 port 52144 ssh2"
	q, _, _ := testenv.Queue(b, 1<<30)
	for n := 0; b.Loop(); n++ {
		if err := q.Publish(b.Context(), batch(n*500, (n+1)*500, raw)); err != nil {
			b.Fatal(fmt.Errorf("batch %d: %w", n, err))
		}
	}
	b.ReportMetric(float64(b.N*500)/b.Elapsed().Seconds(), "events/s")
}
