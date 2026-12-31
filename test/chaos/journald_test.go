//go:build chaos

package chaos

import (
	"context"
	"io"
	"math/rand/v2"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"sentrix/internal/config"
	"sentrix/internal/testenv"
	"sentrix/test/stack"
)

// journalSource is a host whose journal gets the lines. The agent runs there under
// systemd, which restarts it.
type journalSource struct {
	*stack.Host
	agent          *stack.Process
	killing, other *rand.Rand
	killed         atomic.Int64
}

func newJournalSource(t *testing.T, s *stack.Stack, random func(uint64) *rand.Rand) source {
	host := s.StartHost(t)
	// The unit waits 10 seconds before a restart, which would leave little to test.
	host.Run(t, "", `mkdir -p /etc/systemd/system/siem-agent.service.d
printf '[Service]\nRestartSec=500ms\n' > /etc/systemd/system/siem-agent.service.d/fast.conf`)
	server := s.Serve(t)
	_, agent := host.InstallAgent(t, s, config.Input{Type: config.InputJournald})
	server.Kill()
	return &journalSource{Host: host, agent: agent, killing: random(1), other: random(5)}
}

func (j *journalSource) kills() int64   { return j.killed.Load() }
func (j *journalSource) output() string { return j.AgentLog() }
func (j *journalSource) query() string  { return everyLine }

func (j *journalSource) metric(ctx context.Context, name string) (float64, bool) {
	return j.agent.Metric(ctx, name)
}

func (j *journalSource) supervise(_, faults context.Context) {
	for {
		select {
		case <-faults.Done():
			return
		case <-time.After(between{1000, 6000}.pick(j.killing)):
		}
		// The agent alone, or together with journalctl.
		whom := []string{"main", "all"}[j.killing.IntN(2)]
		if _, err := j.Try("", "systemctl kill --signal=KILL --kill-whom="+whom+" siem-agent"); err == nil {
			j.killed.Add(1)
		}
	}
}

// fill writes the lines with a single logger. It rotates the journal's files, and
// restarts journald, while that goes on.
func (j *journalSource) fill(t *testing.T, from, to int) (rotations int) {
	t.Helper()
	logger := j.Command("logger", "-p", "authpriv.info", "-t", "sshd[811]")
	in, err := logger.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := logger.Start(); err != nil {
		t.Fatal(err)
	}
	done, finished := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(finished)
		for {
			select {
			case <-done:
				return
			case <-time.After(between{500, 5000}.pick(j.other)):
			}
			// systemd allows five starts in ten seconds.
			script := []string{"journalctl --rotate", "journalctl --rotate", "systemctl restart systemd-journald"}[j.other.IntN(3)]
			if _, err := j.Try("", script); err != nil {
				t.Error(err)
			}
			rotations++
		}
	}()
	began := time.Now()
	for n := from; n < to; {
		var lines strings.Builder
		for range min(100, to-n) {
			lines.WriteString(text(n))
			n++
		}
		if _, err := io.WriteString(in, lines.String()); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Until(began.Add(time.Duration(n-from) * time.Second / 2500)))
	}
	close(done)
	<-finished
	if err := in.Close(); err != nil {
		t.Fatal(err)
	}
	if err := logger.Wait(); err != nil {
		t.Fatalf("logger: %v", err)
	}
	// What journald itself loses is not the agent's fault, but then this test proves
	// nothing.
	testenv.Eventually(t, time.Minute, "journald has every line", func() bool {
		out, err := j.Try("", "journalctl --sync; journalctl --no-pager -o cat -t sshd | sort -u | wc -l")
		return err == nil && out == strconv.Itoa(to)
	})
	return rotations
}
