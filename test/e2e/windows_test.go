//go:build e2e

package e2e

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"sentrix/internal/config"
	"sentrix/internal/testenv"
	"sentrix/test/stack"
)

// Someone guesses a password on a Windows host and then clears its Security log. The
// agent reads the events from a file, because there is no event log here. Everything
// behind that is what a Windows host would use.
func TestWindowsLogCleared(t *testing.T) {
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
	siem("admin", "rule", "import", "../../rules")
	s.Serve(t)
	log := filepath.Join(s.Dir, "events.xml")

	number := 4000
	event := func(id int, provider, content string) string {
		number++
		return fmt.Sprintf("<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-%s'/><EventID>%d</EventID>"+
			"<TimeCreated SystemTime='%s'/><EventRecordID>%d</EventRecordID><Channel>Security</Channel><Computer>DC01</Computer></System>%s</Event>\n",
			provider, id, time.Now().UTC().Format("2006-01-02T15:04:05.0000000Z"), number, content)
	}
	logon := func(id int) string {
		return event(id, "Security-Auditing", "<EventData><Data Name='TargetUserName'>Administrator</Data><Data Name='LogonType'>10</Data><Data Name='IpAddress'>203.0.113.9</Data></EventData>")
	}
	var lines []string
	for range 20 {
		lines = append(lines, logon(4625))
	}
	lines = append(lines, logon(4624), event(1102, "Eventlog", "<UserData><LogFileCleared xmlns='http://manifests.microsoft.com/win/2004/08/windows/eventlog'>"+
		"<SubjectUserName>Administrator</SubjectUserName><SubjectDomainName>DC01</SubjectDomainName></LogFileCleared></UserData>"))
	appendTo(t, log, strings.Join(lines, ""))
	s.Agent(t, log, "UTC", func(cfg *config.Agent) { cfg.Inputs[0].SourceType = "windows.eventlog" })
	waitFor(t, s, len(lines))
	s.Role(t, "detector")

	var alerts string
	testenv.Eventually(t, time.Minute, "two alerts", func() bool {
		alerts = siem("admin", "alert", "list")
		return strings.Count(alerts, "#") >= 2
	})
	t.Logf("siem admin alert list\n%s", alerts)
	if strings.Count(alerts, "#") != 2 || !strings.Contains(alerts, `high "Windows event log cleared"`) || !strings.Contains(alerts, `high "Brute force followed by successful login"`) {
		t.Error("want one alert about the cleared log and one about the guessed password")
	}
	found := siem("admin", "search", "--last", "15m", "--field", "event.action=log_cleared")
	t.Logf("siem admin search --last 15m --field event.action=log_cleared\n%s", found)
	if !strings.Contains(found, "Administrator") {
		t.Error("the event doesn't say who cleared the log")
	}
}
