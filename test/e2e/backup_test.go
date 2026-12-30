//go:build e2e

package e2e

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"sentrix/internal/testenv"
	"sentrix/test/stack"
)

// Everything of the server is lost but its backup. The restored one has the same
// events, alerts and users, the agent goes on without enrolling again, and the
// reference attack raises its alert.
func TestBackupAndRestore(t *testing.T) {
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
	siem("admin", "user", "create", "alice", "--role", "analyst")
	server := s.Serve(t)
	log := filepath.Join(s.Dir, "auth.log")
	appendTo(t, log, "")
	s.Agent(t, log, "UTC")

	attack := func(ip string) (alert string) {
		t.Helper()
		start := time.Now().UTC().Add(-5 * time.Minute)
		for i := range 21 {
			result := "Failed"
			if i == 20 {
				result = "Accepted"
			}
			appendTo(t, log, fmt.Sprintf("%s web01 sshd[811]: %s password for alice from %s port 52144 ssh2\n",
				start.Add(time.Duration(i)*time.Second).Format("Jan _2 15:04:05"), result, ip))
		}
		testenv.Eventually(t, 30*time.Second, "the attack is stored", func() bool {
			n := 0
			for _, e := range all(t, s) {
				if strings.Contains(e.Raw, " from "+ip+" ") {
					n++
				}
			}
			return n == 21
		})
		detector := s.Role(t, "detector") // begins with a run of all rules
		defer detector.Kill()
		testenv.Eventually(t, 30*time.Second, "an alert about "+ip, func() bool {
			for line := range strings.Lines(siem("admin", "alert", "list")) {
				if strings.Contains(line, "source.ip="+ip) {
					alert, _, _ = strings.Cut(strings.TrimPrefix(line, "#"), " ")
				}
			}
			return alert != ""
		})
		return alert
	}
	numbered := func(ctx context.Context, name string) (written int) {
		for ; ctx.Err() == nil; written++ {
			appendTo(t, log, fmt.Sprintf("%s web01 test[1]: %s line %d\n", time.Now().UTC().Format("Jan _2 15:04:05"), name, written))
			time.Sleep(5 * time.Millisecond) // the pace of the writer
		}
		return written
	}
	stored := func(name string) int {
		n := 0
		for _, e := range all(t, s) {
			if strings.Contains(e.Raw, "]: "+name+" line ") {
				n++
			}
		}
		return n
	}
	state := func(alert string) string {
		return siem("admin", "alert", "list") + siem("admin", "alert", "show", alert) + siem("admin", "user", "list") +
			regexp.MustCompile(` last_run=\S+`).ReplaceAllString(siem("admin", "rule", "list"), "")
	}

	first := attack("203.0.113.9")
	siem("admin", "alert", "investigate", first)
	siem("admin", "alert", "note", first, "--text", "a note to keep")

	// The backup is made while events arrive.
	before, stop := context.WithCancel(t.Context())
	done := make(chan int)
	go func() { done <- numbered(before, "early") }()
	testenv.Eventually(t, 30*time.Second, "some lines are stored", func() bool { return stored("early") > 100 })
	least := stored("early")
	backups := filepath.Join(s.Dir, "backups")
	out, err := s.Script(nil, "backup.sh", backups)
	t.Logf("backup.sh: %v\n%s", err, out)
	if err != nil {
		t.FailNow()
	}
	backup, _, _ := strings.Cut(strings.TrimSpace(out), ": ")
	stop()
	early, want := <-done, state(first)

	server.Kill()
	during, stop := context.WithTimeout(t.Context(), 2*time.Second)
	defer stop()
	late := numbered(during, "late") // the agent has to keep these

	restore := func() (string, error) {
		return s.Script([]string{"SIEM=../../bin/siem"}, "restore.sh", backup)
	}
	refused := func(why string) {
		t.Helper()
		if out, err := restore(); err == nil || !strings.Contains(out, why) {
			t.Fatalf("restore.sh: %v\n%s\nwant a refusal: %s", err, out, why)
		}
	}
	lose := func() {
		t.Helper()
		if err := os.RemoveAll(s.Config); err != nil {
			t.Fatal(err)
		}
	}
	refused("this host has a SIEM already")
	lose()
	dump := filepath.Join(backup, "postgres.dump")
	appendTo(t, dump, "x")
	refused("the backup is damaged")
	info, err := os.Stat(dump)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(dump, info.Size()-1); err != nil {
		t.Fatal(err)
	}
	refused("the databases aren't empty")
	if out, err := s.Compose("down", "--volumes", "--timeout", "2"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	lose()

	out, err = restore()
	t.Logf("restore.sh: %v\n%s", err, out)
	if err != nil {
		t.FailNow()
	}
	if got := state(first); got != want {
		t.Errorf("after the restore:\n%s\nbefore:\n%s", got, want)
	}
	if n := stored("early"); n < least {
		t.Errorf("%d early lines, but %d were stored before the backup began", n, least)
	} else {
		t.Logf("%d of %d early lines are in the backup, the others were written later", n, early)
	}

	s.Serve(t)
	testenv.Eventually(t, 90*time.Second, "the lines that the agent has kept", func() bool { return stored("late") == late })
	t.Logf("all %d lines that were written while there was no server have arrived", late)

	second := attack("198.51.100.7")
	list, shown := siem("admin", "alert", "list"), siem("admin", "alert", "show", second)
	t.Logf("siem admin alert list\n%s", list)
	if strings.Count(list, "#") != 2 || strings.Count(shown, "[failures] ") != 20 || strings.Count(shown, "[success] ") != 1 {
		t.Errorf("want one alert for each attack, with 21 events:\n%s", shown)
	}
}
