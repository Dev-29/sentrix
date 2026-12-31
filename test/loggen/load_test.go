//go:build load

// The load test: 50 agents follow the logs of web servers that together write 5,000
// lines per second for 10 minutes. The server runs with all roles and rules on its
// own throwaway stack. The test fails if a line is lost or changed, if an attack in
// between doesn't become an alert, or if the server falls behind. It reports what it
// measured, which means little without the hardware it ran on.
//
// LOAD_RATE, LOAD_DURATION and LOAD_AGENTS change the defaults.
package loggen

import (
	"context"
	"database/sql"
	"encoding/json/v2"
	"fmt"
	"hash/crc32"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"sentrix/internal/config"
	"sentrix/internal/store/clickhouse"
	"sentrix/internal/store/postgres"
	"sentrix/internal/testenv"
	"sentrix/test/stack"
)

func setting[T any](t *testing.T, name, fallback string, parse func(string) (T, error)) T {
	t.Helper()
	text := os.Getenv(name)
	if text == "" {
		text = fallback
	}
	v, err := parse(text)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return v
}

// host is a web server. Only one goroutine writes its logs.
type host struct {
	name         string
	generator    *Generator
	access, auth *os.File
	lines, bytes int64
	sum          uint64 // of the CRC-32 of all lines
	extra        chan []string
}

func newHost(t *testing.T, dir string, n int) *host {
	t.Helper()
	h := &host{name: fmt.Sprintf("web%02d", n), extra: make(chan []string, 10)}
	h.generator = New(h.name, uint64(n))
	open := func(name string) *os.File {
		f, err := os.OpenFile(filepath.Join(dir, h.name+"-"+name), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { f.Close() })
		return f
	}
	h.access, h.auth = open("access.log"), open("auth.log")
	return h
}

func (h *host) write(f *os.File, lines ...string) error {
	for _, line := range lines {
		h.lines++
		h.sum += uint64(crc32.ChecksumIEEE([]byte(strings.TrimSuffix(line, "\n"))))
	}
	text := strings.Join(lines, "")
	h.bytes += int64(len(text))
	_, err := f.WriteString(text)
	return err
}

// run writes the lines that are due every 100 milliseconds: four of the web server
// for each one in auth.log, and what is in extra. It ends after a certain number of lines.
func (h *host) run(rate float64, total int64) error {
	began := time.Now()
	for h.lines < total {
		var access, auth []string
		due := min(total, int64(time.Since(began).Seconds()*rate)) - h.lines
		for now := time.Now(); int64(len(access)+len(auth)) < due; {
			if len(auth)*4 < len(access) {
				auth = append(auth, h.generator.Session(now)...)
			} else {
				access = append(access, h.generator.Access(now))
			}
		}
		select {
		case lines := <-h.extra:
			auth = append(auth, lines...)
		default:
		}
		if err := h.write(h.access, access...); err != nil {
			return err
		}
		if err := h.write(h.auth, auth...); err != nil {
			return err
		}
		time.Sleep(100 * time.Millisecond)
	}
	return nil
}

func TestLoad(t *testing.T) {
	rate := setting(t, "LOAD_RATE", "5000", strconv.Atoi)
	duration := setting(t, "LOAD_DURATION", "10m", time.ParseDuration)
	agents := setting(t, "LOAD_AGENTS", "50", strconv.Atoi)
	perHost := float64(rate) / float64(agents)

	s := stack.Start(t)
	db, alerts := clickhouse.OpenDB(s.ClickHouse), openPostgres(t, s.PostgreSQL)
	defer db.Close()
	if out, err := s.Siem("admin", "rule", "import", "../../rules"); err != nil {
		t.Fatalf("import the rules: %v\n%s", err, out)
	}
	server := s.Role(t, "gateway,processor,detector,api")
	testenv.Eventually(t, 30*time.Second, "the server has started", func() bool { return strings.Contains(server.Output(), "server started") })

	var hosts []*host
	var programs []*stack.Process
	for n := range agents {
		h := newHost(t, s.Dir, n+1)
		state := filepath.Join(s.Dir, h.name)
		s.Enrol(t, state)
		hosts = append(hosts, h)
		programs = append(programs, s.Agent(t, "", "", func(c *config.Agent) {
			c.HostName, c.StateDir = h.name, state
			c.Inputs = []config.Input{
				{Path: h.access.Name(), SourceType: "nginx.access", Timezone: "UTC"},
				{Path: h.auth.Name(), SourceType: "linux.auth", Timezone: "UTC"},
			}
		}))
	}
	for i, p := range programs {
		testenv.Eventually(t, 30*time.Second, hosts[i].name+" has started", func() bool { return strings.Contains(p.Output(), "agent started") })
	}

	began := time.Now()
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	var background, writers sync.WaitGroup
	defer background.Wait()
	defer stop()
	use := &usage{}
	background.Go(func() { use.watch(ctx, t, s, server, programs) })
	var searchable delays
	background.Go(func() { searchable.probe(ctx, t, db, hosts[0]) })
	var attacks atomic.Int64
	background.Go(func() {
		for ctx.Err() == nil && time.Since(began) < duration-5*time.Second {
			n := int(attacks.Add(1))
			h := hosts[n%len(hosts)]
			h.extra <- h.generator.Attack(time.Now(), netip.AddrFrom4([4]byte{203, 0, 113, byte(n)}))
			wait(ctx, 47*time.Second) // not in step with the detector, which runs every minute
		}
	})
	perHostTotal := int64(perHost * duration.Seconds())
	for _, h := range hosts {
		writers.Go(func() {
			if err := h.run(perHost, perHostTotal); err != nil {
				t.Errorf("write the logs of %s: %v", h.name, err)
			}
		})
	}
	writers.Wait()
	written := time.Since(began)

	var lines, bytes int64
	for _, h := range hosts {
		lines, bytes = lines+h.lines, bytes+h.bytes
	}
	last := time.Now()
	testenv.Eventually(t, 30*time.Minute, fmt.Sprintf("%d lines are stored", lines), func() bool {
		if time.Since(last) < 200*time.Millisecond {
			return false
		}
		last = time.Now()
		var n int64
		for _, count := range []string{"count()", "uniqExact(event_id)"} { // the first is much quicker
			if err := db.QueryRowContext(ctx, "SELECT "+count+" FROM events").Scan(&n); err != nil {
				t.Fatal(err)
			}
			if n < lines {
				return false
			}
		}
		return true
	})
	stored := time.Since(began)
	testenv.Eventually(t, 90*time.Second, "all attacks are alerts", func() bool {
		var n int64
		if err := alerts.QueryRowContext(ctx, "SELECT count(*) FROM alerts").Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n >= attacks.Load()
	})
	stop()
	background.Wait()

	t.Logf("%d agents wrote %d lines (%.0f MB) in %s, %.0f per second. All were stored %s after the last one.",
		agents, lines, float64(bytes)/1e6, written.Round(time.Second), float64(lines)/written.Seconds(), (stored - written).Round(100*time.Millisecond))
	if behind := stored - written; behind > 10*time.Second {
		t.Errorf("the server fell behind: it stored %.0f events per second", float64(lines)/stored.Seconds())
	}
	checkLines(t, db, hosts, lines)
	checkAlerts(t, alerts, attacks.Load())
	checkMetrics(t, server, programs)
	if busy, ok := server.Metric(t.Context(), `gateway_rejected_total{reason="busy"}`); ok {
		t.Logf("the gateway put off %.0f batches because it was busy", busy)
	}
	use.report(t)
	reportDelay(t, db)
	t.Logf("from writing a line until a search found it: %s (%d samples)", searchable.quantiles(), len(searchable.seconds))
	reportDisk(t, db, float64(bytes), float64(lines))
}

func wait(ctx context.Context, d time.Duration) {
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}

func openPostgres(t *testing.T, dsn string) *sql.DB {
	t.Helper()
	db, err := postgres.OpenDB(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

// checkLines compares what each host has written with what is stored for it.
func checkLines(t *testing.T, db *sql.DB, hosts []*host, lines int64) {
	t.Helper()
	var rows, events, wrong int64
	if err := db.QueryRowContext(t.Context(), "SELECT count() FROM events").Scan(&rows); err != nil {
		t.Fatal(err)
	}
	for _, h := range hosts {
		var n, bad int64
		var sum uint64
		if err := db.QueryRowContext(t.Context(), `SELECT count(), sum(CRC32(raw)), countIf(parse_status != 'ok' OR truncated OR timestamp_suspect)
			FROM events FINAL WHERE host_name = ?`, h.name).Scan(&n, &sum, &bad); err != nil {
			t.Fatal(err)
		}
		if n != h.lines || sum != h.sum {
			t.Errorf("%s: stored %d lines with checksum %d, but wrote %d with %d", h.name, n, sum, h.lines, h.sum)
		}
		events, wrong = events+n, wrong+bad
	}
	if wrong != 0 {
		t.Errorf("%d events weren't parsed, were truncated or have a suspect time", wrong)
	}
	t.Logf("lost %d lines; %d were delivered twice", lines-events, rows-events)
}

// checkAlerts expects one alert for each attack, and nothing else.
func checkAlerts(t *testing.T, db *sql.DB, attacks int64) {
	t.Helper()
	rows, err := db.QueryContext(t.Context(), `SELECT title, extract(epoch FROM created_at - last_event_at), (SELECT count(*) FROM alert_evidence e WHERE e.alert_id = a.alert_id)
		FROM alerts a`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var found delays
	for rows.Next() {
		var title string
		var seconds float64
		var evidence int
		if err := rows.Scan(&title, &seconds, &evidence); err != nil {
			t.Fatal(err)
		}
		if title != "Brute force followed by successful login" || evidence != 21 {
			t.Errorf("alert %q with %d events", title, evidence)
		}
		found.seconds = append(found.seconds, seconds)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if int64(len(found.seconds)) != attacks {
		t.Errorf("%d alerts, want %d", len(found.seconds), attacks)
	}
	t.Logf("%d attacks and %d alerts, created %s after the last login", attacks, len(found.seconds), found.quantiles())
}

func checkMetrics(t *testing.T, server *stack.Process, agents []*stack.Process) {
	t.Helper()
	for i, p := range append(slices.Clone(agents), server) {
		names := []string{"agent_events_truncated_total", "agent_events_quarantined_total", "agent_file_gaps_total", "agent_buffer_bytes"}
		if i == len(agents) {
			names = []string{"processor_insert_failures_total", "dlq_messages_total", "rule_failures_total", "rule_matches_dropped_total", "queue_pending"}
		}
		for _, name := range names {
			if v, ok := p.Metric(t.Context(), name); !ok || v != 0 {
				t.Errorf("%s = %v (%t), want 0", name, v, ok)
			}
		}
	}
	sum, _ := server.Metric(t.Context(), "rule_run_seconds_sum")
	runs, _ := server.Metric(t.Context(), "rule_run_seconds_count")
	t.Logf("%.0f runs of rules, %.3f s each on average", runs, sum/max(runs, 1))
}

// delays is a list of times in seconds.
type delays struct{ seconds []float64 }

func (d *delays) quantiles() string {
	if len(d.seconds) == 0 {
		return "never"
	}
	sorted := slices.Sorted(slices.Values(d.seconds))
	at := func(q float64) float64 { return sorted[int(q*float64(len(sorted)-1))] }
	return fmt.Sprintf("p50 %.2f s, p99 %.2f s, longest %.2f s", at(0.5), at(0.99), at(1))
}

// probe has a host write a line for a new user every second, and measures how long it
// takes until a search finds it.
func (d *delays) probe(ctx context.Context, t *testing.T, db *sql.DB, h *host) {
	for n := 0; ctx.Err() == nil; n++ {
		user, began := fmt.Sprintf("probe%06d", n), time.Now()
		line := fmt.Sprintf("%s %s sshd-session[1]: Disconnected from user %s 198.18.0.1 port 1\n", began.UTC().Format("2006-01-02T15:04:05.000000-07:00"), h.name, user)
		select {
		case h.extra <- []string{line}:
		default: // the host has stopped writing
			return
		}
		for found := 0; found == 0; {
			wait(ctx, 20*time.Millisecond)
			if err := db.QueryRowContext(ctx, "SELECT count() FROM events WHERE source_type = 'linux.auth' AND host_name = ? AND timestamp >= fromUnixTimestamp64Milli(?) AND user_name = ?",
				h.name, began.UnixMilli(), user).Scan(&found); err != nil {
				if ctx.Err() == nil {
					t.Errorf("search for a probe: %v", err)
				}
				return
			}
		}
		d.seconds = append(d.seconds, time.Since(began).Seconds())
		wait(ctx, time.Until(began.Add(time.Second)))
	}
}

// reportDelay shows the time from writing a line until its insert began, for all events.
func reportDelay(t *testing.T, db *sql.DB) {
	t.Helper()
	const delay = `WITH if(source_type = 'nginx.access', toInt64(extract(raw, '[?]t=([0-9]+)&')), toUnixTimestamp64Milli(timestamp)) AS written
		SELECT (toUnixTimestamp64Milli(ingested_at) - written) / 1000 AS delay, intDiv(written - min(written) OVER (), 60000) AS minute FROM events`
	var p50, p99, longest float64
	if err := db.QueryRowContext(t.Context(), "SELECT quantileExact(0.5)(delay), quantileExact(0.99)(delay), max(delay) FROM ("+delay+")").Scan(&p50, &p99, &longest); err != nil {
		t.Fatal(err)
	}
	var minutes []float64 // shows whether it was slow all the time or only once
	if err := db.QueryRowContext(t.Context(), "SELECT groupArray(p99) FROM (SELECT round(quantileExact(0.99)(delay), 1) AS p99 FROM ("+delay+") GROUP BY minute ORDER BY minute)").Scan(&minutes); err != nil {
		t.Fatal(err)
	}
	t.Logf("from writing a line until the server inserted it: p50 %.2f s, p99 %.2f s, longest %.2f s (all events); p99 in each minute: %v", p50, p99, longest, minutes)
}

// reportDisk shows how much space the events take, as they are and after ClickHouse
// has merged them, which it does by itself in time.
func reportDisk(t *testing.T, db *sql.DB, written, lines float64) {
	t.Helper()
	size := func() (bytes float64, parts int) {
		if err := db.QueryRowContext(t.Context(), "SELECT toFloat64(sum(bytes_on_disk)), toInt64(count()) FROM system.parts WHERE active AND database = currentDatabase() AND table = 'events'").Scan(&bytes, &parts); err != nil {
			t.Fatal(err)
		}
		return bytes, parts
	}
	before, parts := size()
	if _, err := db.ExecContext(t.Context(), "OPTIMIZE TABLE events FINAL"); err != nil {
		t.Fatal(err)
	}
	merged, _ := size()
	perMillion := func(bytes float64) float64 { return bytes / lines } // bytes per event are MB per million
	t.Logf("disk per million events: %.1f MB in %d parts at the end, %.1f MB once merged; the logs themselves have %.1f MB",
		perMillion(before), parts, perMillion(merged), perMillion(written))
}

// usage collects how much memory and processor time each part takes.
type usage struct {
	memory  map[string]float64 // the most, in MB
	cpu     map[string]float64 // seconds since the first sample
	first   map[string]float64
	started time.Time
	seconds float64
	queue   float64 // the most events that waited
}

func (u *usage) watch(ctx context.Context, t *testing.T, s *stack.Stack, server *stack.Process, agents []*stack.Process) {
	u.memory, u.cpu, u.first, u.started = map[string]float64{}, map[string]float64{}, map[string]float64{}, time.Now()
	containers := map[string]string{}
	for _, name := range []string{"clickhouse", "nats", "postgres"} {
		id, err := s.Compose("ps", "--quiet", "--no-trunc", name)
		if err != nil {
			t.Errorf("find the container %s: %v\n%s", name, err, id)
			return
		}
		containers[name] = strings.TrimSpace(id)
	}
	for ctx.Err() == nil {
		u.add("server", process(server.PID()))
		var all sample
		for _, a := range agents {
			one := process(a.PID())
			all.memory, all.cpu = all.memory+one.memory, all.cpu+one.cpu
			u.memory["one agent"] = max(u.memory["one agent"], one.memory)
		}
		u.add("all agents", all)
		for name, id := range containers {
			u.add(name, container(ctx, id))
		}
		u.seconds = time.Since(u.started).Seconds()
		if n, ok := server.Metric(ctx, "queue_pending"); ok {
			u.queue = max(u.queue, n)
		}
		wait(ctx, 5*time.Second)
	}
}

func (u *usage) add(name string, s sample) {
	if s.cpu == 0 { // it could not be read
		return
	}
	if _, ok := u.first[name]; !ok {
		u.first[name] = s.cpu
	}
	u.memory[name], u.cpu[name] = max(u.memory[name], s.memory), s.cpu-u.first[name]
}

func (u *usage) report(t *testing.T) {
	t.Helper()
	for _, name := range []string{"server", "clickhouse", "nats", "postgres", "all agents"} {
		if u.memory[name] == 0 {
			t.Errorf("the memory of %s is unknown", name)
		}
		t.Logf("%-10s  at most %5.0f MB of memory, %.2f processor cores on average", name, u.memory[name], u.cpu[name]/u.seconds)
	}
	t.Logf("the largest agent had %.0f MB; at most %.0f events waited in the queue", u.memory["one agent"], u.queue)
}

// sample is memory in MB and processor time in seconds.
type sample struct{ memory, cpu float64 }

// process reads the resident memory and the processor time of a process.
func process(pid int) (s sample) {
	status, _ := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	for line := range strings.Lines(string(status)) {
		var kb float64
		if n, _ := fmt.Sscanf(line, "VmRSS: %f kB", &kb); n == 1 {
			s.memory = kb / 1000
		}
	}
	stat, _ := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if fields := strings.Fields(string(stat)); len(fields) > 14 { // the name has no spaces
		user, _ := strconv.ParseFloat(fields[13], 64)
		system, _ := strconv.ParseFloat(fields[14], 64)
		s.cpu = (user + system) / 100 // clock ticks
	}
	return s
}

var docker = http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
	return (&net.Dialer{}).DialContext(ctx, "unix", "/var/run/docker.sock")
}}}

// container asks Docker, whose memory figure leaves out what the system can take back.
func container(ctx context.Context, id string) (s sample) {
	var state struct {
		CPU struct {
			Usage struct {
				Total float64 `json:"total_usage"`
			} `json:"cpu_usage"`
		} `json:"cpu_stats"`
		Memory struct {
			Usage float64            `json:"usage"`
			Stats map[string]float64 `json:"stats"`
		} `json:"memory_stats"`
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker/containers/"+id+"/stats?stream=false&one-shot=true", nil)
	if err != nil {
		return s
	}
	resp, err := docker.Do(req)
	if err != nil {
		return s
	}
	defer resp.Body.Close()
	if json.UnmarshalRead(resp.Body, &state) != nil {
		return s
	}
	return sample{(state.Memory.Usage - state.Memory.Stats["inactive_file"]) / 1e6, state.CPU.Usage.Total / 1e9}
}
