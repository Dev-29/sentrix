//go:build integration

package processor

import (
	"context"
	"encoding/json/v2"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/nats.go/jetstream"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"sentrix/internal/config"
	"sentrix/internal/envelope"
	"sentrix/internal/processor/enrich"
	"sentrix/internal/processor/parsers"
	"sentrix/internal/queue"
	"sentrix/internal/schema"
	"sentrix/internal/store"
	"sentrix/internal/store/clickhouse"
	"sentrix/internal/store/postgres"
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
	p := New(q, events, func(*schema.Event) {}, slog.New(slog.DiscardHandler), false)
	p.retry = 200 * time.Millisecond
	if change != nil {
		change(p)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		p.Run(ctx)
		close(done)
	}()
	return func() {
		cancel()
		<-done
	}
}

func all(t *testing.T, events *clickhouse.Events) []schema.Event {
	t.Helper()
	got, err := events.Search(t.Context(), clickhouse.Query{From: time.Now().Add(-8 * 24 * time.Hour), To: time.Now().Add(48 * time.Hour), Limit: 10_000})
	if err != nil {
		t.Fatal(err)
	}
	return got.Events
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
	return streamCount(t, js, stream+"_DLQ")
}

func streamCount(t *testing.T, js jetstream.JetStream, stream string) uint64 {
	t.Helper()
	s, err := js.Stream(t.Context(), stream)
	if err != nil {
		t.Fatal(err)
	}
	return s.CachedInfo().State.Msgs
}

// Not parallel, because it compares counters that every processor increments.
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
	t.Parallel()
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
		t.Errorf("%d events are pending during the outage, want %d (%v)", n, count, err)
	}
	if n := streamCount(t, js, stream); n != count {
		t.Errorf("queue holds %d events during the outage, want %d", n, count)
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

// Enrichment can fail in any way without stopping, delaying or losing an event.
func TestBrokenEnrichmentDoesNotStopIngestion(t *testing.T) {
	t.Parallel()
	cfg := migrated(t)
	q, js, stream := testenv.Queue(t, 10<<20)
	events := openEvents(t, cfg.ClickHouse)
	db, err := postgres.OpenDB(cfg.Postgres.DSN)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	lists := postgres.NewLists(db)
	if _, err := lists.ReplaceAssets(t.Context(), []postgres.Asset{{HostName: "web01", Criticality: "high"}}); err != nil {
		t.Fatal(err)
	}
	countries := filepath.Join(t.TempDir(), "country.mmdb")
	testenv.WriteCountries(t, countries, map[string]string{"203.0.113.0/24": "AE"})
	files := config.Enrichment{GeoIPCountryFile: countries, GeoIPASNFile: "/nonexistent.mmdb"}

	next := int64(0)
	send := func(n int) {
		t.Helper()
		var batch []envelope.Received
		for range n {
			next++
			line := fmt.Sprintf("%s web01 sshd[%d]: Failed password for root from 203.0.113.9 port 52144 ssh2", time.Now().UTC().Format("Jan _2 15:04:05"), next)
			batch = append(batch, received(next, line))
		}
		if err := q.Publish(t.Context(), batch); err != nil {
			t.Fatal(err)
		}
	}
	// finish stores what was sent, and returns how many events have a country and
	// a criticality.
	finish := func(enrichment func(*schema.Event)) (withCountry, withCriticality int) {
		t.Helper()
		defer run(t, q, events, func(p *Processor) { p.enrich = enrichment })()
		waitEmpty(t, q)
		found := all(t, events)
		if len(found) != int(next) {
			t.Fatalf("stored %d events, want %d", len(found), next)
		}
		for _, e := range found {
			if e.ParseStatus != schema.ParseOK || e.UserName != "root" {
				t.Errorf("event was damaged: %+v", e)
			}
			if e.SourceGeoCountry == "AE" {
				withCountry++
			}
			if e.AssetCriticality == "high" {
				withCriticality++
			}
		}
		return withCountry, withCriticality
	}

	working := enrich.New(files, lists, slog.New(slog.DiscardHandler)) // but without an ASN file
	working.Start(t.Context())
	send(100)
	if a, b := finish(working.Apply); a != 100 || b != 100 {
		t.Errorf("%d events have a country and %d a criticality, want 100 each", a, b)
	}

	// Both sources break while they are in use. What was loaded stays in use.
	if err := os.WriteFile(countries, []byte("not a database"), 0o600); err != nil {
		t.Fatal(err)
	}
	db.Close()
	send(100)
	if a, b := finish(working.Apply); a != 200 || b != 200 {
		t.Errorf("%d events have a country and %d a criticality, want 200 each", a, b)
	}

	// And they are broken from the start.
	broken := enrich.New(files, lists, slog.New(slog.DiscardHandler))
	broken.Start(t.Context())
	send(100)
	if a, b := finish(broken.Apply); a != 200 || b != 200 {
		t.Errorf("%d events have a country and %d a criticality, want 200 each", a, b)
	}
	if n := dlqCount(t, js, stream); n != 0 {
		t.Errorf("%d messages went to the dead-letter stream", n)
	}
}

// Invariant 2, past the point where JetStream itself removes duplicates.
func TestRedeliveredEventIsStoredOnce(t *testing.T) {
	t.Parallel()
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

// Finished events leave the queue, or it would fill up and stay full.
func TestFinishedEventsAreDeleted(t *testing.T) {
	t.Parallel()
	cfg := migrated(t)
	q, js, stream := testenv.Queue(t, 1<<20)
	events := openEvents(t, cfg.ClickHouse)
	raw := strings.Repeat("x", 1000)
	var offset int64
	batch := func() []envelope.Received {
		var out []envelope.Received
		for range 100 {
			out = append(out, received(offset, raw))
			offset++
		}
		return out
	}

	// Fill the queue, then finish everything without deleting it, as a processor
	// does that crashes in between. No new event can arrive to wake up the next one.
	var refused []envelope.Received
	for refused == nil {
		if b := batch(); q.Publish(t.Context(), b) != nil {
			refused = b
		}
	}
	full := streamCount(t, js, stream)
	msgs, err := q.Consumer().Fetch(int(full), jetstream.FetchMaxWait(5*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	for m := range msgs.Messages() {
		if err := m.DoubleAck(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if n := streamCount(t, js, stream); n != full || n == 0 {
		t.Fatalf("queue holds %d events, want %d", n, full)
	}

	defer run(t, q, events, nil)()
	testenv.Eventually(t, 20*time.Second, "the refused batch is accepted", func() bool {
		return q.Publish(t.Context(), refused) == nil
	})
	// More than twice the size of the queue goes through it.
	for range 20 {
		b := batch()
		testenv.Eventually(t, 20*time.Second, "the batch is accepted", func() bool { return q.Publish(t.Context(), b) == nil })
	}
	waitEmpty(t, q)
	testenv.Eventually(t, 20*time.Second, "every event is deleted", func() bool { return streamCount(t, js, stream) == 0 })
	if got, want := len(all(t, events)), len(refused)+20*100; got != want {
		t.Errorf("stored %d events, want %d", got, want)
	}
}
