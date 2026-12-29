//go:build chaos

package outage

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"sentrix/internal/testenv"
	"sentrix/test/stack"
)

// An agent stops while Slack is down. There is an alert within two minutes, and the
// message arrives once Slack is back.
func TestStoppedAgentDuringSlackOutage(t *testing.T) {
	t.Parallel()
	s := stack.Start(t)
	receiver := s.Receiver(t)
	s.Serve(t) // gateway and processor
	detector := s.Role(t, "detector")
	started := time.Now()
	agent := s.Agent(t, filepath.Join(s.Dir, "auth.log"), "UTC")
	alerts := func() string {
		t.Helper()
		out, err := s.Siem("admin", "alert", "list")
		if err != nil {
			t.Fatalf("list alerts: %v\n%s", err, out)
		}
		return out
	}
	// The checks of the detector need to have settled, as they have in real life.
	testenv.Eventually(t, 2*time.Minute, "the detector has run for a while", func() bool { return time.Since(started) > 80*time.Second })
	if out := alerts(); strings.Contains(out, "#") {
		t.Fatalf("alerts about an agent that works:\n%s", out)
	}
	receiver.SetDown(true)
	agent.Kill()
	stopped := time.Now()
	testenv.Eventually(t, 2*time.Minute, "a health alert", func() bool { return strings.Contains(alerts(), "#") })
	t.Logf("the alert came %s after the agent stopped:\n%s", time.Since(stopped).Round(time.Second), alerts())
	testenv.Eventually(t, 30*time.Second, "failed attempts", func() bool { return strings.Contains(detector.Output(), "notification not sent") })
	if n := len(receiver.Slack()); n != 0 {
		t.Fatalf("%d messages during the outage", n)
	}
	receiver.SetDown(false)
	testenv.Eventually(t, time.Minute, "the message", func() bool { return len(receiver.Slack()) == 1 && len(receiver.Webhook()) == 1 })
	if m := receiver.Slack()[0]; !strings.Contains(m, "Agent stopped reporting") || !strings.Contains(m, s.AgentID) {
		t.Errorf("message %s", m)
	}
	if out := alerts(); strings.Count(out, "#") != 1 || !strings.Contains(out, `new risk=65 high "Agent stopped reporting"`) {
		t.Errorf("alerts:\n%s", out)
	}
}
