//go:build e2e

package e2e

import (
	"encoding/json/v2"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"sentrix/internal/config"
	"sentrix/internal/testenv"
	"sentrix/test/stack"
)

// A real browser uses the interface of a real server. An attacker has put HTML in
// everything that they can choose. What the browser does is in web/test.
//
// It runs before the parallel tests and not next to them. When those start or stop
// containers, the network changes, and Chromium then drops its connections.
func TestInterface(t *testing.T) {
	s := stack.Start(t)
	const (
		hostile  = `<img src=x onerror=alert(1)>`
		attacker = "203.0.113.7"
	)
	siem := func(args ...string) string {
		t.Helper()
		out, err := s.Siem(args...)
		if err != nil {
			t.Fatalf("siem %s: %v\n%s", strings.Join(args, " "), err, out)
		}
		return out
	}
	const ruleID = "11111111-2222-4333-8444-555555555555"
	rule := filepath.Join(s.Dir, "rule.yml")
	if err := os.WriteFile(rule, fmt.Appendf(nil, `id: %s
title: "Login failed %s"
level: high
type: threshold
group_by: [source.ip, user.name]
window: 5m
min_count: 3
where: { event.outcome: failure }
`, ruleID, hostile), 0o600); err != nil {
		t.Fatal(err)
	}
	siem("admin", "rule", "import", rule, "../../rules")
	siem("admin", "suppression", "add", "--rule", ruleID, "--condition", "user.name: '"+hostile+"x'", "--owner", hostile, "--reason", hostile, "--days", "3")
	passwords := map[string]string{}
	for _, role := range []string{"viewer", "analyst", "admin"} {
		out := siem("admin", "user", "create", "test-"+role, "--role", role)
		if _, err := fmt.Sscanf(out, "Password: %s", new(string)); err != nil {
			t.Fatalf("read the password: %v", err)
		}
		_, _ = fmt.Sscanf(out, "Password: %s", &out)
		passwords[role] = out
	}

	server := s.ServeWithAPI(t)
	log := filepath.Join(s.Dir, "app.log")
	appendTo(t, log, "")
	s.Agent(t, log, "UTC", func(c *config.Agent) { c.HostName, c.Inputs[0].SourceType = hostile, "json" })
	start := time.Now().Add(-time.Minute).UTC()
	event := func(second int, ip, user, outcome string) string {
		data, err := json.Marshal(map[string]string{
			"@timestamp": start.Add(time.Duration(second) * time.Second).Format(time.RFC3339Nano), "source.ip": ip, "user.name": user, "event.outcome": outcome,
			"event.action": hostile, "process.name": hostile, "process.command_line": hostile, "note" + hostile: hostile + "\u202e\x1b[31m" + strings.Repeat("long ", 300),
		})
		if err != nil {
			t.Fatal(err)
		}
		return string(data) + "\n"
	}
	// Three events make the alert. Two others from the same address belong to the
	// activity that the analyst has to find, and one comes from elsewhere.
	appendTo(t, log, event(0, attacker, hostile, "failure")+event(1, attacker, hostile, "failure")+event(2, attacker, hostile, "failure")+
		event(20, attacker, "bob", "success")+event(30, attacker, "eve", "success")+event(5, "198.51.100.9", "carol", "success"))
	waitFor(t, s, 6)
	s.Role(t, "detector") // it looks for matches when it starts
	testenv.Eventually(t, 30*time.Second, "an alert", func() bool {
		return strings.Contains(siem("admin", "alert", "list", "--status", "open"), attacker)
	})

	setup, err := json.Marshal(map[string]any{"url": s.APIURL, "passwords": passwords, "hostile": hostile, "attacker": attacker, "rule": ruleID, "agent": s.AgentID})
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), "npx", "--no-install", "playwright", "test", "--output", filepath.Join(s.Dir, "browser"))
	cmd.Dir = "../../web"
	cmd.Env = append(os.Environ(), "SIEM_UI_TEST="+string(setup), "CHROMIUM="+chromium())
	out, err := cmd.CombinedOutput()
	t.Logf("browser tests:\n%s", out)
	if err != nil {
		t.Errorf("browser tests: %v", err)
		// What the page showed when a test failed
		states, _ := filepath.Glob(filepath.Join(s.Dir, "browser", "*", "error-context.md"))
		for _, path := range states {
			state, err := os.ReadFile(path)
			t.Logf("%s: %v\n%s", path, err, state)
		}
	}
	if out := server.Output(); strings.Contains(out, "onerror") {
		t.Errorf("the server's log has log content:\n%s", out)
	}
}

// chromium returns the path of an installed browser. If it is empty, Playwright
// takes the one that `npx playwright install chromium` has downloaded.
func chromium() string {
	for _, name := range []string{"chromium", "chromium-browser", "google-chrome"} {
		if path, err := exec.LookPath(name); err == nil {
			return path
		}
	}
	return ""
}
