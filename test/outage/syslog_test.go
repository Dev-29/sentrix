//go:build chaos

package outage

import (
	"context"
	"database/sql"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"sentrix/internal/store/clickhouse"
	"sentrix/internal/testenv"
	"sentrix/test/stack"
)

// Invariant 7 for syslog over TCP: NATS and ClickHouse are killed while a device
// sends. The server keeps the messages and then lets the device wait. Nothing is lost
// or stored twice.
func TestSyslogDuringOutages(t *testing.T) {
	t.Parallel()
	const lines, perSecond = 120_000, 6000
	s := stack.Start(t)
	addr := stack.FreeAddr(t)
	s.Setenv("SIEM_SYSLOG_TCP_ADDR", addr)
	s.Configure(t, `{"syslog": {"sources": [{"network": "127.0.0.1", "source_type": "linux.auth", "timezone": "UTC"}]}}`)
	receiver := s.Role(t, "syslog")
	// Without the queue it ends, and systemd would start it again.
	processors := []*stack.Process{s.Role(t, "processor")}
	testenv.Eventually(t, 20*time.Second, "the server receives syslog", func() bool { return strings.Contains(receiver.Output(), "receiving syslog") })

	conn, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	sent := make(chan error, 1)
	began := time.Now()
	go func() {
		for n := 0; n < lines; n += 100 {
			var text strings.Builder
			for i := n; i < n+100; i++ {
				line := fmt.Sprintf("<38>%s web01 sshd[811]: Failed password for seq%06d from 203.0.113.9 port 52144 ssh2", time.Now().UTC().Format(time.Stamp), i)
				fmt.Fprintf(&text, "%d %s", len(line), line)
			}
			if _, err := io.WriteString(conn, text.String()); err != nil {
				sent <- err
				return
			}
			time.Sleep(time.Until(began.Add(time.Duration(n) * time.Second / perSecond)))
		}
		sent <- nil
	}()
	outage := func(name string, down func()) {
		t.Helper()
		if out, err := s.Compose("kill", name); err != nil {
			t.Fatalf("kill %s: %v\n%s", name, err, out)
		}
		down()
		if out, err := s.Compose("start", name); err != nil {
			t.Fatalf("start %s: %v\n%s", name, err, out)
		}
	}
	held := func() float64 {
		n, _ := receiver.Metric(t.Context(), `syslog_buffer_bytes{transport="tcp"}`)
		return n
	}
	time.Sleep(time.Second)
	outage("nats", func() {
		testenv.Eventually(t, 30*time.Second, "the memory is full, so the device waits", func() bool { return held() > 31<<20 })
	})
	time.Sleep(2 * time.Second)
	outage("clickhouse", func() { time.Sleep(5 * time.Second) })
	outage("nats", func() { time.Sleep(time.Second) })
	select {
	case <-sent:
		t.Error("the device was done before the last outage")
	default:
	}
	if err := <-sent; err != nil {
		t.Fatalf("the device couldn't send everything: %v", err)
	}

	db := clickhouse.OpenDB(s.ClickHouse)
	defer db.Close()
	testenv.Eventually(t, 2*time.Minute, fmt.Sprintf("%d messages are stored", lines), func() bool {
		select {
		case <-processors[len(processors)-1].Exited():
			processors = append(processors, s.Role(t, "processor"))
		default:
		}
		return count(t, db, "uniqExact(user_name)", true) >= lines
	})
	testenv.Eventually(t, time.Minute, "nothing is on its way", func() bool {
		pending, ok := receiver.Metric(t.Context(), "queue_pending")
		return ok && pending == 0 && held() == 0
	})
	failures, _ := receiver.Metric(t.Context(), "syslog_publish_failures_total")
	rows, ids, unparsed := count(t, db, "count()", false), count(t, db, "uniqExact(event_id)", false), count(t, db, "countIf(parse_status != 'ok')", false)
	t.Logf("%d rows, %d event IDs, %d not parsed, all sent and stored after %s; the queue refused %.0f batches", rows, ids, unparsed,
		time.Since(began).Round(time.Second), failures)
	if sequences := count(t, db, "uniqExact(user_name)", false); sequences != lines || ids != lines || unparsed != 0 {
		t.Errorf("%d different messages, want %d", sequences, lines)
	}
	if failures == 0 {
		t.Error("the queue refused nothing, so this proves too little")
	}
}

func count(t *testing.T, db *sql.DB, what string, retry bool) int {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	var n uint64
	if err := db.QueryRowContext(ctx, "SELECT "+what+" FROM events").Scan(&n); err != nil && !retry {
		t.Fatal(err)
	}
	return int(n)
}
