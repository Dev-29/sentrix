//go:build integration

package processor

import (
	"context"
	"encoding/json/v2"
	"fmt"
	"log/slog"
	"testing"
	"time"

	"github.com/nats-io/nats.go/jetstream"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"sentrix/internal/config"
	"sentrix/internal/envelope"
	"sentrix/internal/processor/parsers"
	"sentrix/internal/queue"
	"sentrix/internal/schema"
	"sentrix/internal/store"
	"sentrix/internal/store/clickhouse"
	"sentrix/internal/testenv"
)

const sshLine = "Dec 28 20:41:07 web01 sshd[811]: Failed password for root from 203.0.113.9 port 52144 ssh2"

func received(offset int64, raw string) envelope.Received {
	now := time.Now().UTC()
	return envelope.Received{AgentID: "agent-1", ReceivedAt: now, Envelope: envelope.Envelope{
		EventID:    envelope.FileEventID("agent-1", "/f", "g", offset, []byte(raw)),
		SourceType: "linux.auth", SourceID: "/f", HostName: "web01", Timezone: "UTC", CollectedAt: now, Raw: []byte(raw),
	}}
}

func openEvents(t *testing.T, cfg config.ClickHouse) *clickhouse.Events {
	t.Helper()
	events, err := clickhouse.OpenEvents(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { events.Close() })
	return events
}

func migrated(t *testing.T) config.Server {
	t.Helper()
	cfg := testenv.Databases(t)
	if _, err := store.Migrate(t.Context(), cfg, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	return cfg
}

// run starts a processor and returns a function that stops it and waits.
func run(t *testing.T, q *queue.Queue, events *clickhouse.Events, change func(*Processor)) (stop func()) {
	t.Helper()
	p := New(q, events, slog.New(slog.DiscardHandler), false)
	p.retry = 200 * time.Millisecond
	if change != nil {
		change(p)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- p.Run(ctx) }()
	return func() {
		t.Helper()
		cancel()
		if err := <-done; err != nil {
			t.Errorf("processor: %v", err)
		}
	}
}

func all(t *testing.T, events *clickhouse.Events) []schema.Event {
	t.Helper()
	got, err := events.Search(t.Context(), clickhouse.Query{Since: time.Now().Add(-8 * 24 * time.Hour), Limit: 10_000})
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func waitEmpty(t *testing.T, q *queue.Queue) {
	t.Helper()
	testenv.Eventually(t, 20*time.Second, "the queue is empty", func() bool {
		n, err := q.Pending(t.Context())
		return err == nil && n == 0
	})
}

func dlqCount(t *testing.T, js jetstream.JetStream, stream string) uint64 {
	t.Helper()
	s, err := js.Stream(t.Context(), stream+"_DLQ")
	if err != nil {
		t.Fatal(err)
	}
	return s.CachedInfo().State.Msgs
}

func TestStoresParsedFailedAndDeadLetters(t *testing.T) {
	cfg := migrated(t)
	q, js, stream := testenv.Queue(t, 10<<20)
	events := openEvents(t, cfg.ClickHouse)
	okBefore := testutil.ToFloat64(eventsTotal.WithLabelValues("linux.auth", "ok"))
	failedBefore := testutil.ToFloat64(eventsTotal.WithLabelValues("linux.auth", "failed"))
	dlqBefore := testutil.ToFloat64(dlqMessages)

	line := time.Now().UTC().Format("Jan _2 15:04:05") + sshLine[len("Dec 28 20:41:07"):]
	if err := q.Publish(t.Context(), []envelope.Received{received(1, line), received(2, "\xffunparseable\x1b"), received(3, "crash the parser")}); err != nil {
		t.Fatal(err)
	}
	subject := q.Subject("linux.auth")
	if _, err := js.Publish(t.Context(), subject, []byte("{not an event")); err != nil {
		t.Fatal(err)
	}

	defer run(t, q, events, func(p *Processor) {
		p.parse = func(e envelope.Envelope) (schema.Event, error) {
			if string(e.Raw) == "crash the parser" {
				panic(string(e.Raw))
			}
			return parsers.Parse(e)
		}
	})()
	waitEmpty(t, q)

	byRaw := map[string]schema.Event{}
	for _, e := range all(t, events) {
		byRaw[e.Raw] = e
	}
	if len(byRaw) != 2 {
		t.Fatalf("stored %d events, want 2: %v", len(byRaw), byRaw)
	}
	if e := byRaw[line]; e.ParseStatus != "ok" || e.UserName != "root" || e.AgentID != "agent-1" || e.HostName != "web01" || e.TimestampSuspect {
		t.Errorf("parsed event: %+v", e)
	}
	if e := byRaw["\xffunparseable\x1b"]; e.ParseStatus != "failed" || e.AgentID != "agent-1" {
		t.Errorf("unparseable event: %+v", e)
	}
	if n := dlqCount(t, js, stream); n != 2 {
		t.Errorf("dead-letter stream holds %d messages, want 2", n)
	}
	// Invariant 6: each outcome is counted.
	for name, got := range map[string]float64{
		"ok":     testutil.ToFloat64(eventsTotal.WithLabelValues("linux.auth", "ok")) - okBefore,
		"failed": testutil.ToFloat64(eventsTotal.WithLabelValues("linux.auth", "failed")) - failedBefore,
		"dlq":    (testutil.ToFloat64(dlqMessages) - dlqBefore) / 2,
	} {
		if got != 1 {
			t.Errorf("%s count rose by %v", name, got)
		}
	}
}

// Invariant 1: events stay queued while ClickHouse is down, none of them goes to
// the dead-letter stream, and they are stored once it is back.
func TestClickHouseOutageLosesNothing(t *testing.T) {
	cfg := migrated(t)
	q, js, stream := testenv.Queue(t, 10<<20)
	const count = 300
	var batch []envelope.Received
	for i := range count {
		batch = append(batch, received(int64(i), fmt.Sprintf("line %d", i)))
	}
	if err := q.Publish(t.Context(), batch); err != nil {
		t.Fatal(err)
	}

	down := cfg.ClickHouse
	down.Addr = "127.0.0.1:1"
	before := testutil.ToFloat64(insertFailures)
	stop := run(t, q, openEvents(t, down), nil)
	testenv.Eventually(t, 20*time.Second, "three failed inserts", func() bool {
		return testutil.ToFloat64(insertFailures) >= before+3
	})
	stop()
	if n, err := q.Pending(t.Context()); err != nil || n != count {
		t.Errorf("queue holds %d events during the outage, want %d (%v)", n, count, err)
	}

	events := openEvents(t, cfg.ClickHouse)
	defer run(t, q, events, nil)()
	waitEmpty(t, q)
	if got := all(t, events); len(got) != count {
		t.Errorf("stored %d events, want %d", len(got), count)
	}
	if n := dlqCount(t, js, stream); n != 0 {
		t.Errorf("%d messages went to the dead-letter stream", n)
	}
}

// Invariant 2, past the point where JetStream itself removes duplicates.
func TestRedeliveredEventIsStoredOnce(t *testing.T) {
	cfg := migrated(t)
	q, js, _ := testenv.Queue(t, 10<<20)
	data, err := json.Marshal(received(1, "same event"))
	if err != nil {
		t.Fatal(err)
	}
	for range 3 { // no message ID, so all three are queued
		if _, err := js.Publish(t.Context(), q.Subject("linux.auth"), data); err != nil {
			t.Fatal(err)
		}
	}
	events := openEvents(t, cfg.ClickHouse)
	defer run(t, q, events, nil)()
	waitEmpty(t, q)
	if got := all(t, events); len(got) != 1 {
		t.Errorf("found %d events, want 1", len(got))
	}
}
