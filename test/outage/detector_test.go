//go:build chaos

// Package outage takes a database, Slack or an agent away from the detector. The
// tests mostly wait for its next run, so they have their own package, which runs
// next to the chaos tests.
package outage

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"sentrix/internal/testenv"
	"sentrix/test/stack"
)

// While a database is away the detector can't run its rules. It goes on by itself
// afterwards, and an attack that ended in the meantime still becomes one alert.
func TestDetectorAfterOutage(t *testing.T) {
	t.Parallel()
	for _, service := range []string{"clickhouse", "postgres"} {
		t.Run(service, func(t *testing.T) {
			t.Parallel()
			s := stack.Start(t)
			run := func(what string, do func(...string) (string, error), args ...string) string {
				t.Helper()
				out, err := do(args...)
				if err != nil {
					t.Fatalf("%s: %v\n%s", what, err, out)
				}
				return out
			}
			run("import rules", s.Siem, "admin", "rule", "import", "../../rules")
			s.Serve(t) // gateway and processor
			path := filepath.Join(s.Dir, "auth.log")
			log, err := os.Create(path)
			if err != nil {
				t.Fatal(err)
			}
			defer log.Close()
			write := func(text string) {
				t.Helper()
				if _, err := log.WriteString(text); err != nil {
					t.Fatal(err)
				}
			}
			agent := s.Agent(t, path, "UTC")
			delivered := func() bool {
				n, ok := agent.Metric(t.Context(), "agent_buffer_bytes")
				return ok && n == 0
			}
			line := func(result string) string {
				return fmt.Sprintf("%s web01 sshd[811]: %s password for alice from 203.0.113.9 port 52144 ssh2\n",
					time.Now().UTC().Format("Jan _2 15:04:05"), result)
			}
			write(strings.Repeat(line("Failed"), 20))
			testenv.Eventually(t, 30*time.Second, "the failures are stored", func() bool {
				return strings.Contains(run("search", s.Siem, "admin", "search", "--last", "15m"), "20 events")
			})

			detector := s.Role(t, "detector")
			metric := func(name string) float64 {
				n, _ := detector.Metric(t.Context(), name)
				return n
			}
			testenv.Eventually(t, 30*time.Second, "a run of all rules", func() bool { return metric("rule_run_seconds_count") >= 10 })
			if n := metric("rule_failures_total"); n != 0 {
				t.Fatalf("%v runs failed before the outage", n)
			}

			run("stop "+service, s.Compose, "stop", service)
			write(line("Accepted"))
			testenv.Eventually(t, 90*time.Second, "a failed run", func() bool { return metric("rule_failures_total") > 0 })
			run("start "+service, s.Compose, "up", "--detach", "--wait", service)
			testenv.Eventually(t, time.Minute, "the agent delivers everything", delivered)

			var alerts string
			testenv.Eventually(t, 3*time.Minute, "an alert", func() bool {
				alerts = run("list alerts", s.Siem, "admin", "alert", "list")
				return strings.Contains(alerts, "#")
			})
			if strings.Count(alerts, "#") != 1 || !strings.Contains(alerts, `high "SSH brute force followed by successful login"`) {
				t.Errorf("want one alert about the brute force:\n%s", alerts)
			}
			if shown := run("show the alert", s.Siem, "admin", "alert", "show", "1"); !strings.Contains(shown, "21 events") {
				t.Errorf("want 21 events:\n%s", shown)
			}
		})
	}
}
