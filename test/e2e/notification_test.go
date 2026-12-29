//go:build e2e

package e2e

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"sentrix/internal/config"
	"sentrix/internal/testenv"
	"sentrix/test/stack"
)

// An attacker picks a user name that would ping everyone in the Slack channel. The
// name goes the whole way from the log to the messages. Then an analyst works on
// the alert with the commands.
func TestAlertFromNotificationToEnd(t *testing.T) {
	t.Parallel()
	s := stack.Start(t)
	receiver := s.Receiver(t)
	siem := func(args ...string) string {
		t.Helper()
		out, err := s.Siem(args...)
		if err != nil {
			t.Fatalf("siem %s: %v\n%s", strings.Join(args, " "), err, out)
		}
		return out
	}
	refused := func(want string, args ...string) {
		t.Helper()
		if out, err := s.Siem(args...); err == nil || !strings.Contains(out, want) {
			t.Errorf("siem %s: %v, want %q in\n%s", strings.Join(args, " "), err, want, out)
		}
	}
	const ruleID = "11111111-2222-4333-8444-555555555555"
	rule := filepath.Join(s.Dir, "rule.yml")
	if err := os.WriteFile(rule, []byte("id: "+ruleID+"\ntitle: Login failed\nlevel: low\ntype: threshold\ngroup_by: [user.name]\nwindow: 1m\nmin_count: 1\nwhere: { event.outcome: failure }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	siem("admin", "rule", "import", rule)
	server := s.Serve(t)
	log := filepath.Join(s.Dir, "app.log")
	appendTo(t, log, "")
	s.Agent(t, log, "UTC", func(c *config.Agent) { c.Inputs[0].SourceType = "json" })
	fail := func(user string) string {
		return fmt.Sprintf(`{"@timestamp":"%s","user.name":"%s","event.outcome":"failure"}`+"\n", time.Now().UTC().Format(time.RFC3339Nano), user)
	}
	appendTo(t, log, fail(`<!channel> <https://evil.example|click>\nrisk: none`))
	waitFor(t, s, 1)
	detector := s.Role(t, "detector")
	testenv.Eventually(t, 30*time.Second, "both notifications", func() bool { return len(receiver.Slack()) == 1 && len(receiver.Webhook()) == 1 })
	slack := receiver.Slack()[0]
	t.Logf("Slack got %s", slack)
	t.Logf("the webhook got %s", receiver.Webhook()[0])
	if strings.ContainsAny(slack, "<>") || strings.Contains(slack, `\u003c`) || !strings.Contains(slack, "user.name: &lt;!channel&gt; &lt;https://evil.example|click&gt;\ufffdrisk: none") {
		t.Error("the user name isn't escaped")
	}

	refused("the alert is new", "admin", "alert", "close", "1", "--reason", "benign")
	siem("admin", "alert", "investigate", "1", "--by", "alice")
	siem("admin", "alert", "note", "1", "--by", "alice", "--text", "\x1b[2Jasked the owner")
	siem("admin", "alert", "close", "#1", "--by", "alice", "--reason", "false_positive", "--note", "a scanner")
	refused("the alert is closed", "admin", "alert", "close", "1", "--reason", "benign")
	shown := siem("admin", "alert", "show", "1")
	t.Logf("siem admin alert show 1\n%s", shown)
	for _, want := range []string{"#1 closed=false_positive risk=25 low", `by=alice "\x1b[2Jasked the owner"`, `"closed as false positive: a scanner"`, "notification slack sent=", "notification webhook sent="} {
		if !strings.Contains(shown, want) {
			t.Errorf("want %q", want)
		}
	}

	refused("unknown field", "admin", "suppression", "add", "--rule", ruleID, "--condition", "user: x", "--owner", "alice", "--reason", "x", "--days", "1")
	siem("admin", "suppression", "add", "--rule", ruleID, "--condition", "user.name|startswith: scanner-", "--owner", "alice", "--reason", "weekly scan", "--days", "30")
	appendTo(t, log, fail("scanner-1")+fail("mallory"))
	waitFor(t, s, 3)
	detector.Kill()
	s.Role(t, "detector")
	testenv.Eventually(t, 30*time.Second, "a second message", func() bool { return len(receiver.Slack()) == 2 && len(receiver.Webhook()) == 2 })
	if !strings.Contains(receiver.Slack()[1], "mallory") {
		t.Errorf("Slack got %s", receiver.Slack()[1])
	}
	list := siem("admin", "suppression", "list")
	t.Logf("siem admin suppression list\n%s", list)
	if !strings.Contains(list, "#1 active") || !strings.Contains(list, "alerts=1") {
		t.Error("want one suppressed alert")
	}
	if held := siem("admin", "alert", "list", "--status", "suppressed"); !strings.Contains(held, "scanner-1") || !strings.Contains(held, "suppression=1") {
		t.Errorf("suppressed alerts:\n%s", held)
	}
	if open := siem("admin", "alert", "list", "--status", "open"); strings.Count(open, "#") != 1 || !strings.Contains(open, "mallory") {
		t.Errorf("open alerts:\n%s", open)
	}
	siem("admin", "suppression", "end", "1")
	if list := siem("admin", "suppression", "list"); !strings.Contains(list, "#1 ended") {
		t.Errorf("suppressions:\n%s", list)
	}
	for _, p := range []*stack.Process{server, detector} {
		if out := p.Output(); strings.Contains(out, "evil.example") || strings.Contains(out, "/slack") {
			t.Errorf("the server's log has log content or the Slack URL:\n%s", out)
		}
	}
}
