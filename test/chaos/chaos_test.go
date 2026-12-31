//go:build chaos

// Package chaos proves that no line is lost or stored under two IDs while every
// part of the pipeline fails at random. It runs the built binaries on their own
// throwaway stack.
//
// CHAOS_RUNS, CHAOS_SEED and CHAOS_LINES change the defaults. The seed fixes the
// schedule of the faults, but not the exact moment each one hits.
package chaos

import (
	"context"
	"database/sql"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"sentrix/internal/config"
	"sentrix/internal/store/clickhouse"
	"sentrix/internal/testenv"
	"sentrix/test/stack"
)

func setting(t *testing.T, name string, fallback uint64) uint64 {
	t.Helper()
	text := os.Getenv(name)
	if text == "" {
		return fallback
	}
	n, err := strconv.ParseUint(text, 10, 64)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return n
}

func TestNothingIsLost(t *testing.T) { runs(t, newFileSource) }

func TestNothingIsLostFromAuditd(t *testing.T) { runs(t, newAuditSource) }

func TestNothingIsLostFromJournald(t *testing.T) { runs(t, newJournalSource) }

func runs(t *testing.T, newSource func(*testing.T, *stack.Stack, func(uint64) *rand.Rand) source) {
	t.Parallel()
	seed := setting(t, "CHAOS_SEED", uint64(time.Now().Unix()))
	lines := int(setting(t, "CHAOS_LINES", 100_000))
	for i := range setting(t, "CHAOS_RUNS", 5) {
		t.Run(fmt.Sprintf("run=%d,seed=%d", i+1, seed+i), func(t *testing.T) {
			t.Parallel()
			run(t, seed+i, lines, newSource)
		})
	}
}

// source is a log with the agent that reads it.
type source interface {
	// supervise keeps the agent running until alive ends, and kills it at random
	// until faults ends.
	supervise(alive, faults context.Context)
	kills() int64
	output() string // of the agent
	metric(ctx context.Context, name string) (float64, bool)
	// fill writes the lines with these numbers at about 2,500 per second. Meanwhile it
	// rotates the log at random, and returns how often.
	fill(t *testing.T, from, to int) (rotations int)
	// query counts what is stored, see count.
	query() string
}

func run(t *testing.T, seed uint64, lines int, newSource func(*testing.T, *stack.Stack, func(uint64) *rand.Rand) source) {
	began := time.Now()
	s := stack.Start(t)

	// Everything runs until alive ends. Faults stop earlier, when the last line
	// has been written.
	alive, stopAll := context.WithCancel(t.Context())
	faults, stopFaults := context.WithCancel(alive)
	defer stopFaults()
	var group sync.WaitGroup
	defer group.Wait()
	defer stopAll()
	random := func(stream uint64) *rand.Rand { return rand.New(rand.NewPCG(seed, stream)) }

	agent := newSource(t, s, random)
	gateway := &service{name: "gateway", start: func() *stack.Process { return s.Role(t, "gateway") },
		up: between{4000, 12000}, down: between{0, 5000}, random: random(2), kill: func(r *rand.Rand) bool { return r.IntN(2) == 0 }}
	processor := &service{name: "processor", start: func() *stack.Process { return s.Role(t, "processor") }}
	nats := &container{name: "nats", up: between{6000, 15000}, down: between{0, 3000}, random: random(3)}
	clickHouse := &container{name: "clickhouse", up: between{6000, 15000}, down: between{1000, 8000}, random: random(4)}
	group.Go(func() { gateway.supervise(alive, faults) })
	group.Go(func() { processor.supervise(alive, faults) })
	group.Go(func() { agent.supervise(alive, faults) })
	// The agent takes files that were rotated before its first start as old ones.
	testenv.Eventually(t, 30*time.Second, "the agent has started", func() bool {
		return strings.Contains(agent.output(), "agent started")
	})
	agent.fill(t, 0, 1)
	db := clickhouse.OpenDB(s.ClickHouse)
	defer db.Close()
	testenv.Eventually(t, 60*time.Second, "the first line has arrived", func() bool { return count(t, db, agent.query(), true).sequences == 1 })

	group.Go(func() { nats.disturb(t, s, faults) })
	group.Go(func() { clickHouse.disturb(t, s, faults) })
	rotations := agent.fill(t, 1, lines)
	written := time.Since(began)
	stopFaults()

	last := time.Now()
	testenv.Eventually(t, 5*time.Minute, fmt.Sprintf("%d lines are stored", lines), func() bool {
		if time.Since(last) < time.Second {
			return false
		}
		last = time.Now()
		return count(t, db, agent.query(), true).sequences >= lines
	})
	// Nothing may still be on its way when the final count is taken.
	testenv.Eventually(t, 3*time.Minute, "the buffer and the queue are empty", func() bool {
		buffered, ok1 := agent.metric(alive, "agent_buffer_bytes")
		queued, ok2 := processor.metric(alive, "queue_pending")
		return ok1 && ok2 && buffered == 0 && queued == 0
	})
	got := count(t, db, agent.query(), false)
	t.Logf("seed %d: %d agent kills, %d gateway stops, %d NATS restarts, %d ClickHouse stops, %d rotations; "+
		"written in %s, all stored after %s; %d rows, %d distinct sequence numbers, %d distinct event IDs",
		seed, agent.kills(), gateway.faults.Load(), nats.faults.Load(), clickHouse.faults.Load(), rotations,
		written.Round(time.Second), time.Since(began).Round(time.Second), got.rows, got.sequences, got.ids)
	if got.sequences != lines || got.ids != lines || got.lines != lines || got.unparsed != 0 {
		t.Errorf("stored %+v, want exactly %d sequence numbers, event IDs and different lines, all parsed", got, lines)
	}
	if first, final := fmt.Sprintf("seq%06d", 0), fmt.Sprintf("seq%06d", lines-1); got.first != first || got.last != final {
		t.Errorf("sequence numbers from %s to %s, want %s to %s", got.first, got.last, first, final)
	}
	for _, gap := range []string{"lines may be lost", "deleted before the agent", "no longer has the last entry", "isn't an entry"} {
		if strings.Contains(agent.output(), gap) {
			t.Errorf("the agent reported a gap (%s), but every line has arrived", gap)
		}
	}
	for name, n := range map[string]int64{"agent": agent.kills(), "gateway": gateway.faults.Load(),
		"nats": nats.faults.Load(), "clickhouse": clickHouse.faults.Load(), "rotation": int64(rotations)} {
		if n == 0 && lines >= 100_000 {
			t.Errorf("%s was never disturbed, so this run proves too little", name)
		}
	}
}

// text is what sshd writes about the attempt with this number.
func text(n int) string {
	return fmt.Sprintf("Failed password for seq%06d from 203.0.113.9 port 52144 ssh2\n", n)
}

// fileSource is a log file with an agent that is restarted as systemd would do it.
type fileSource struct {
	*service
	log    *logFile
	random *rand.Rand
}

func newFileSource(t *testing.T, s *stack.Stack, random func(uint64) *rand.Rand) source {
	return followed(t, s, random, &logFile{path: filepath.Join(s.Dir, "auth.log"), next: authLines}, "linux.auth")
}

// followed returns a log with the agent that follows it.
func followed(t *testing.T, s *stack.Stack, random func(uint64) *rand.Rand, log *logFile, sourceType string) *fileSource {
	log.write(t, "")
	agent := &service{name: "agent", start: func() *stack.Process {
		return s.Agent(t, log.path, "UTC", func(c *config.Agent) { c.Inputs[0].SourceType = sourceType })
	},
		up: between{1000, 6000}, down: between{0, 2000}, random: random(1), kill: func(*rand.Rand) bool { return true }}
	return &fileSource{service: agent, log: log, random: random(5)}
}

func (f *fileSource) kills() int64 { return f.faults.Load() }

func (f *fileSource) query() string { return everyLine }

func (f *fileSource) fill(t *testing.T, from, to int) int { return f.log.fill(t, f.random, from, to) }

// logFile is a log with a single writer that rotates it by renaming.
type logFile struct {
	path string
	// next returns some of the lines from number n on, and the first number that is left.
	next func(random *rand.Rand, n, to int) (string, int)
}

func authLines(random *rand.Rand, n, to int) (string, int) {
	var lines strings.Builder
	for range min(1+random.IntN(100), to-n) {
		lines.WriteString(time.Now().UTC().Format("Jan _2 15:04:05") + " web01 sshd[811]: " + text(n))
		n++
	}
	return lines.String(), n
}

func (l *logFile) write(t *testing.T, s string) {
	t.Helper()
	f, err := os.OpenFile(l.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString(s); err != nil {
		t.Fatal(err)
	}
}

// fill often writes a line in two pieces.
func (l *logFile) fill(t *testing.T, random *rand.Rand, from, to int) (rotations int) {
	t.Helper()
	rotateAt := time.Now().Add(between{500, 5000}.pick(random))
	began := time.Now()
	for n := from; n < to; {
		var lines string
		lines, n = l.next(random, n, to)
		cut := random.IntN(len(lines))
		l.write(t, lines[:cut])
		if random.IntN(4) == 0 {
			time.Sleep(between{0, 50}.pick(random))
		}
		l.write(t, lines[cut:])
		if time.Now().After(rotateAt) {
			rotations++
			for i := rotations; i > 1; i-- {
				rename(t, fmt.Sprintf("%s.%d", l.path, i-1), fmt.Sprintf("%s.%d", l.path, i))
			}
			rename(t, l.path, l.path+".1")
			time.Sleep(between{0, 50}.pick(random)) // no file at the path for a moment
			rotateAt = time.Now().Add(between{500, 5000}.pick(random))
		}
		time.Sleep(time.Until(began.Add(time.Duration(n-from) * time.Second / 2500)))
	}
	return rotations
}

func rename(t *testing.T, from, to string) {
	t.Helper()
	if err := os.Rename(from, to); err != nil {
		t.Fatal(err)
	}
}

// between is a range in milliseconds.
type between struct{ min, max int }

func (b between) pick(random *rand.Rand) time.Duration {
	return time.Duration(b.min+random.IntN(b.max-b.min+1)) * time.Millisecond
}

// service keeps a process running, as systemd would, and stops it at random.
type service struct {
	name     string
	start    func() *stack.Process
	up, down between
	random   *rand.Rand // nil means that it is never disturbed
	kill     func(*rand.Rand) bool
	faults   atomic.Int64

	mu      sync.Mutex
	current *stack.Process
	outputs []func() string
}

func (s *service) supervise(alive, faults context.Context) {
	for alive.Err() == nil {
		p := s.start()
		s.mu.Lock()
		s.current = p
		s.outputs = append(s.outputs, p.Output)
		s.mu.Unlock()
		var disturb <-chan time.Time
		if s.random != nil && faults.Err() == nil {
			disturb = time.After(s.up.pick(s.random))
		}
		select {
		case <-alive.Done():
			return
		case <-p.Exited(): // for example because NATS is down
			time.Sleep(200 * time.Millisecond)
		case <-disturb:
			if faults.Err() != nil {
				select {
				case <-alive.Done():
					return
				case <-p.Exited():
				}
				continue
			}
			s.faults.Add(1)
			if s.kill(s.random) {
				p.Kill()
			} else {
				_ = syscall.Kill(p.PID(), syscall.SIGTERM)
				<-p.Exited()
			}
			time.Sleep(s.down.pick(s.random))
		}
	}
}

func (s *service) output() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var all strings.Builder
	for _, output := range s.outputs {
		all.WriteString(output())
	}
	return all.String()
}

func (s *service) metric(ctx context.Context, name string) (float64, bool) {
	s.mu.Lock()
	p := s.current
	s.mu.Unlock()
	return p.Metric(ctx, name)
}

// container stops and starts one of the Compose services at random.
type container struct {
	name     string
	up, down between
	random   *rand.Rand
	faults   atomic.Int64
}

func (c *container) disturb(t *testing.T, s *stack.Stack, faults context.Context) {
	for {
		select {
		case <-faults.Done():
			return
		case <-time.After(c.up.pick(c.random)):
		}
		stop := []string{"stop", "--timeout", "5", c.name}
		if c.random.IntN(2) == 0 {
			stop = []string{"kill", c.name}
		}
		if out, err := s.Compose(stop...); err != nil {
			t.Errorf("stop %s: %v\n%s", c.name, err, out)
		}
		time.Sleep(c.down.pick(c.random))
		if out, err := s.Compose("start", c.name); err != nil {
			t.Errorf("start %s: %v\n%s", c.name, err, out)
		}
		c.faults.Add(1)
	}
}

type totals struct {
	rows, sequences, ids, lines, unparsed int
	first, last                           string
}

const everyLine = `SELECT count(), uniqExact(user_name), uniqExact(event_id), uniqExact(raw),
	countIf(parse_status != 'ok'), min(user_name), max(user_name) FROM events
	WHERE source_type != 'journald' OR process_name = 'sshd'` // the journal also has entries of other programs

// count reads the totals from ClickHouse. If retry is set, a failed query counts
// as nothing stored yet.
func count(t *testing.T, db *sql.DB, query string, retry bool) (n totals) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	var rows, sequences, ids, lines, unparsed uint64
	err := db.QueryRowContext(ctx, query).
		Scan(&rows, &sequences, &ids, &lines, &unparsed, &n.first, &n.last)
	if err != nil && !retry {
		t.Fatal(err)
	}
	n.rows, n.sequences, n.ids, n.lines, n.unparsed = int(rows), int(sequences), int(ids), int(lines), int(unparsed)
	return n
}

// Invariant 7: while the gateway is away and the buffer is full, the agent stops
// reading. Afterwards everything arrives.
func TestFullBuffer(t *testing.T) {
	t.Parallel()
	const lines, width, limitMB = 20_000, 1000, 4
	s := stack.Start(t)
	log := &logFile{path: filepath.Join(s.Dir, "auth.log")}
	random := rand.New(rand.NewPCG(setting(t, "CHAOS_SEED", 1), 0))
	written := 0
	write := func(n int) {
		var text strings.Builder
		for range n {
			b := []byte(fmt.Sprintf("%06d ", written)) // the rest doesn't compress well
			for len(b) < width {
				b = append(b, byte('0'+random.IntN(75)))
			}
			text.Write(append(b, '\n'))
			written++
		}
		log.write(t, text.String())
	}
	write(lines / 2)
	agent := s.Agent(t, log.path, "UTC", func(c *config.Agent) { c.BufferMaxMB = limitMB })
	buffered := func() float64 {
		n, _ := agent.Metric(t.Context(), "agent_buffer_bytes")
		return n
	}
	testenv.Eventually(t, 30*time.Second, "the buffer is full", func() bool {
		return strings.Contains(agent.Output(), "the disk buffer is full")
	})

	// More lines arrive and the file is rotated twice, while nothing may be read.
	full, read := buffered(), bytesRead(t, agent.PID())
	for i := range 2 {
		write(lines / 4)
		rename(t, log.path, fmt.Sprintf("%s.%d", log.path, 2-i))
	}
	log.write(t, "")
	time.Sleep(12 * time.Second) // nothing may happen, for longer than the agent's rescan interval
	more := bytesRead(t, agent.PID()) - read
	t.Logf("limit %d MB: %d MB written, %.1f MB buffered, then only %d KB read in 12 seconds",
		limitMB, written*(width+1)>>20, full/(1<<20), more>>10)
	if now := buffered(); now != full || full > limitMB<<20 || full < limitMB<<19 {
		t.Errorf("buffer went from %.0f to %.0f bytes with a limit of %d", full, now, limitMB<<20)
	}
	if more > 1<<20 {
		t.Errorf("the agent read %d bytes with a full buffer", more)
	}

	s.Serve(t)
	db := clickhouse.OpenDB(s.ClickHouse)
	defer db.Close()
	testenv.Eventually(t, 3*time.Minute, "every line is stored", func() bool { return count(t, db, everyLine, true).lines >= written })
	testenv.Eventually(t, time.Minute, "the buffer is empty", func() bool { return buffered() == 0 })
	if got := count(t, db, everyLine, false); got.lines != written || got.ids != written {
		t.Errorf("stored %d different lines and %d event IDs, want %d", got.lines, got.ids, written)
	}
}

// bytesRead returns how much the process has read from anywhere so far.
func bytesRead(t *testing.T, pid int) int {
	t.Helper()
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/io", pid))
	if err != nil {
		t.Fatal(err)
	}
	var n int
	if _, err := fmt.Sscanf(string(data), "rchar: %d", &n); err != nil {
		t.Fatal(err)
	}
	return n
}
