//go:build e2e

package e2e

import (
	"fmt"
	"math/rand/v2"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"sentrix/internal/testenv"
	"sentrix/test/stack"
)

// The reference scenario: an attacker fails to log in 20 times from one address and
// then succeeds. The lines come 12 minutes late and the detector is killed again
// and again, but there is exactly one alert with all 21 events.
func TestReferenceScenario(t *testing.T) {
	t.Parallel()
	s := stack.Start(t)
	siem := func(args ...string) string {
		t.Helper()
		out, err := s.Siem(args...)
		if err != nil {
			t.Fatalf("siem %s: %v\n%s", strings.Join(args, " "), err, out)
		}
		return out
	}
	receiver := s.Receiver(t)
	t.Logf("siem admin rule import ../../rules\n%s", siem("admin", "rule", "import", "../../rules"))
	s.Serve(t) // gateway and processor
	log := filepath.Join(s.Dir, "auth.log")
	appendTo(t, log, "")
	s.Agent(t, log, "UTC")

	start := time.Now().UTC().Add(-12 * time.Minute)
	line := func(second int, result, ip string) string {
		return fmt.Sprintf("%s web01 sshd[811]: %s password for alice from %s port 52144 ssh2\n",
			start.Add(time.Duration(second)*time.Second).Format("Jan _2 15:04:05"), result, ip)
	}
	total := 0
	write := func(lines ...string) {
		t.Helper()
		appendTo(t, log, strings.Join(lines, ""))
		total += len(lines)
		waitFor(t, s, total)
	}
	// Each start of the detector begins with a run of all rules.
	detector := s.Role(t, "detector")
	restart := func() {
		detector.Kill()
		detector = s.Role(t, "detector")
	}
	var attack, nearly []string
	for i := range 20 {
		attack = append(attack, line(i*10, "Failed", "203.0.113.9"))
		if i > 0 {
			nearly = append(nearly, line(i*10, "Failed", "198.51.100.7"))
		}
	}
	nearly = append(nearly, line(205, "Accepted", "198.51.100.7")) // after only 19 failures

	write(append(nearly, attack[:12]...)...)
	restart()
	write(attack[12:]...)
	restart()
	write(line(210, "Accepted", "203.0.113.9"))
	for range 6 {
		restart()
		// Not waiting for anything: it should be killed at any point of a run.
		time.Sleep(time.Duration(rand.IntN(400)) * time.Millisecond)
	}
	restart()
	var alerts string
	testenv.Eventually(t, 30*time.Second, "an alert", func() bool {
		alerts = siem("admin", "alert", "list")
		return strings.Contains(alerts, "#")
	})
	restart()
	testenv.Eventually(t, 30*time.Second, "another run of all rules", func() bool {
		n, ok := detector.Metric(t.Context(), "rule_run_seconds_count")
		return ok && n >= 10
	})
	alerts = siem("admin", "alert", "list")
	t.Logf("siem admin alert list\n%s", alerts)
	if strings.Count(alerts, "#") != 1 || !strings.Contains(alerts, `high "SSH brute force followed by successful login"`) ||
		!strings.Contains(alerts, "source.ip=203.0.113.9") {
		t.Error("want exactly one high alert for 203.0.113.9")
	}
	number := strings.TrimPrefix(strings.Fields(alerts)[0], "#")
	shown := siem("admin", "alert", "show", number)
	t.Logf("siem admin alert show %s\n%s", number, shown)
	if strings.Count(shown, "[failures] ") != 20 || strings.Count(shown, "[success] ") != 1 || !strings.Contains(shown, "21 events") {
		t.Error("want 20 failures and 1 success as evidence")
	}
	if slack, webhook := len(receiver.Slack()), len(receiver.Webhook()); slack != 1 || webhook != 1 {
		t.Errorf("%d messages to Slack and %d to the webhook, want one each", slack, webhook)
	}
	if out := siem("admin", "rule", "list"); strings.Count(out, " on  ") != 14 || strings.Contains(out, "error=") || strings.Contains(out, "never") {
		t.Errorf("rules:\n%s", out)
	}
}
