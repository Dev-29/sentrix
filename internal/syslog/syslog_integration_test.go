//go:build integration

package syslog

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"sentrix/internal/envelope"
	"sentrix/internal/processor"
	"sentrix/internal/schema"
	"sentrix/internal/store"
	"sentrix/internal/store/clickhouse"
	"sentrix/internal/testenv"
)

// From the network through the real queue and the processor into ClickHouse. The
// queue's first answer gets lost, so every event is sent to it twice.
func TestStoresEachMessageOnce(t *testing.T) {
	cfg := testenv.Databases(t)
	log := slog.New(slog.DiscardHandler)
	if _, err := store.Migrate(t.Context(), cfg, log); err != nil {
		t.Fatal(err)
	}
	events, err := clickhouse.OpenEvents(cfg.ClickHouse)
	if err != nil {
		t.Fatal(err)
	}
	defer events.Close()
	q, js, stream := testenv.Queue(t, 64<<20)

	var mu sync.Mutex
	repeated := map[string]bool{} // by the first ID
	change, client := secured(t)
	s, _ := open(t, func(ctx context.Context, batch []envelope.Received) error {
		if err := q.Publish(ctx, batch); err != nil {
			return err
		}
		mu.Lock()
		defer mu.Unlock()
		if id := batch[0].Envelope.EventID; !repeated[id] {
			repeated[id] = true
			return errors.New("the answer got lost")
		}
		return nil
	}, change)
	run(t, s)

	conn, err := (&tls.Dialer{NetDialer: dialer("127.0.1.7", "tcp"), Config: client}).DialContext(t.Context(), "tcp", s.Addrs()["tls"])
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	now := time.Now().UTC().Truncate(time.Second)
	raws := map[string]bool{}
	var all strings.Builder
	message := func(text string) {
		raw := "<14>1 " + now.Format(time.RFC3339) + " claimed app 7 - - " + text
		raws[raw[:min(len(raw), envelope.MaxRaw)]] = true
		fmt.Fprintf(&all, "%d %s", len(raw), raw)
	}
	for i := range 2500 {
		message(fmt.Sprintf("message %d", i))
	}
	message("bytes \x00\x01\x1b[2J\xff\xfe\r\n\t' OR 1=1 --")
	message("long " + strings.Repeat("é", envelope.MaxRaw/2))
	if _, err := io.WriteString(conn, all.String()); err != nil {
		t.Fatal(err)
	}

	// A source with a type gets the parser of that type, without the header.
	auth := dial(t, s, "udp", "127.0.0.1")
	send(t, auth, "<38>1 "+now.Format(time.RFC3339)+" claimed sshd 811 - - Failed password for alice from 203.0.113.9 port 52144 ssh2")

	p := processor.New(q, events, func(*schema.Event) {}, log, false)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go p.Run(ctx)
	stored := func() []schema.Event {
		page, err := events.Search(t.Context(), clickhouse.Query{From: now.Add(-time.Hour), To: now.Add(time.Hour), Limit: 10_000})
		if err != nil {
			t.Fatal(err)
		}
		return page.Events
	}
	testenv.Eventually(t, 30*time.Second, "all messages are stored", func() bool { return len(stored()) >= len(raws)+1 })
	testenv.Eventually(t, 30*time.Second, "the queue is empty", func() bool { n, err := q.Pending(t.Context()); return err == nil && n == 0 })

	got := stored()
	truncated := 0
	for _, e := range got {
		if e.SourceType == "linux.auth" {
			if e.HostName != "fw01" || e.UserName != "alice" || e.EventOutcome != "failure" || e.ParseStatus != "ok" {
				t.Errorf("stored as %+v", e)
			}
			continue
		}
		if !raws[e.Raw] {
			t.Fatalf("%.100q was never sent, or is stored twice", e.Raw)
		}
		delete(raws, e.Raw)
		if e.Truncated {
			truncated++
		}
		if e.AgentID != AgentID || e.HostName != "127.0.1.7" || e.SourceType != "syslog" || e.ParseStatus != "ok" || !e.Timestamp.Equal(now) ||
			e.ProcessName != "app" || e.Attributes[schema.SenderAttribute] != "127.0.1.7" || e.Attributes["log.syslog.hostname"] != "claimed" {
			t.Fatalf("stored as %.500s", fmt.Sprintf("%+v", e))
		}
	}
	if len(raws) != 0 || truncated != 1 || len(repeated) < 3 {
		t.Errorf("%d messages are missing, %d truncated, %d batches repeated", len(raws), truncated, len(repeated))
	}
	info, err := js.Stream(t.Context(), stream)
	if err != nil {
		t.Fatal(err)
	}
	if last := info.CachedInfo().State.LastSeq; last != uint64(len(got)) {
		t.Errorf("the queue took %d messages for %d events", last, len(got))
	}
}
