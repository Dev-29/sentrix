//go:build e2e

package e2e

import (
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"sentrix/internal/config"
	"sentrix/internal/schema"
	"sentrix/internal/testenv"
	"sentrix/test/stack"
)

// The agent reads the journal inside the sandbox of its unit. Someone guesses a
// password of a real sshd, which becomes one alert. A local user who writes the same
// messages gets none.
func TestJournald(t *testing.T) {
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
	host := s.StartHost(t)
	sh := func(script string) { t.Helper(); host.Run(t, "", script) }

	// sshd is reachable from this computer only, and the password is new each time. By
	// default it would soon refuse the address of the attacker. With Type=notify, systemctl
	// waits until it is ready.
	_, port, _ := net.SplitHostPort(stack.FreeAddr(t))
	sh(`useradd --create-home --shell /bin/bash alice; useradd --create-home mallory
head -c 18 /dev/urandom | base64 > password; echo "alice:$(cat password)" | chpasswd
mkdir -p /run/sshd
printf '[Service]\nType=notify\nExecStart=/usr/sbin/sshd -D -o ListenAddress=127.0.0.1 -o MaxStartups=100 -o PerSourcePenalties=no -p ` + port + `\n' > /etc/systemd/system/test-sshd.service
systemctl daemon-reload; systemctl start test-sshd`)
	const login = `sshpass -p "$password" ssh -n -q -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o PreferredAuthentications=password -o NumberOfPasswordPrompts=1 -p %s alice@127.0.0.1 %s`
	attempts := func(n int) {
		t.Helper()
		sh(fmt.Sprintf("password=wrong; for i in $(seq %d); do "+login+" & done; wait", n, port, "true"))
	}

	attempts(5) // before the agent is installed
	agentID, agent := host.InstallAgent(t, s, config.Input{Type: config.InputJournald})
	find := func(what string, fits func(schema.Event) bool) (found []schema.Event) {
		t.Helper()
		testenv.Eventually(t, 60*time.Second, what, func() bool {
			found = nil
			for _, e := range all(t, s) {
				if fits(e) {
					found = append(found, e)
				}
			}
			return len(found) > 0
		})
		return found
	}
	failed := func(e schema.Event) bool { return e.EventAction == "ssh_login" && e.EventOutcome == "failure" }
	testenv.Eventually(t, 60*time.Second, "the attempts from before the installation are stored", func() bool {
		return len(find("a failed login", failed)) == 5
	})

	// A user can write what sshd writes. auth.log would show no difference.
	sh(`sudo -u mallory sh -c 'for i in $(seq 30); do logger -p authpriv.info -t "sshd[811]" "Failed password for root from 198.51.100.7 port 50022 ssh2"; done
logger -p authpriv.info -t "sshd[811]" "Accepted password for root from 198.51.100.7 port 50022 ssh2"'`)
	attempts(15)
	sh(fmt.Sprintf(`password=$(cat password); `+login, port, `"logger -t shell '<script>alert(1)</script>'; su -c true mallory || true"`))
	sh("sudo useradd eve")
	// linPEAS, a script that searches for ways to become root, does this. sudo lets alice
	// in, so it logs nothing.
	sh(`echo "alice ALL=(ALL) NOPASSWD: ALL" >/etc/sudoers.d/alice
runuser -u alice -- sh -c "crontab -l; crontab -l -u alice; echo '' | sudo -S -l"; journalctl --sync`)

	for _, e := range find("the failed su", func(e schema.Event) bool { return e.EventAction == "su" }) {
		if e.UserName != "alice" || e.Attributes["user.target.name"] != "mallory" || e.EventOutcome != "failure" || e.ProcessExecutable != "/usr/bin/su" {
			t.Errorf("su is stored as %+v", e)
		}
	}
	for _, e := range find("the accepted login", func(e schema.Event) bool { return e.EventAction == "ssh_login" && e.EventOutcome == "success" }) {
		t.Logf("a login as it is stored\n%s", e.Raw)
		if e.AgentID != agentID || e.HostName != "web01" || e.SourceType != "journald" || e.ParseStatus != "ok" || e.UserName != "alice" ||
			e.SourceIP.Unmap().String() != "127.0.0.1" || e.ProcessName != "sshd-session" || e.ProcessPID == nil || e.TimestampSuspect ||
			time.Since(e.Timestamp).Abs() > 2*time.Minute || e.Attributes["systemd.unit"] != "test-sshd.service" || e.Attributes["journald.uid"] != "0" {
			t.Errorf("the login is stored as %+v", e)
		}
	}
	if e := find("the text of a shell", func(e schema.Event) bool { return e.ProcessName == "shell" })[0]; e.Attributes["message"] != "<script>alert(1)</script>" {
		t.Errorf("stored as %+v", e)
	}
	testenv.Eventually(t, 60*time.Second, "all entries that mallory wrote are stored", func() bool {
		return len(find("a forged login", func(e schema.Event) bool { return strings.Contains(e.Raw, "198.51.100.7") })) >= 31
	})
	for _, e := range all(t, s) {
		if strings.Contains(e.Raw, "from 198.51.100.7") && e.ProcessName == "sshd" && (e.EventCategory != "" || e.SourceIP != nil || e.ParseStatus != "partial") {
			t.Fatalf("a forged login counts: %+v", e)
		}
	}
	if n := len(find("the failed logins", failed)); n != 20 {
		t.Errorf("%d failed logins are stored, want 20", n)
	}

	s.Role(t, "detector") // it runs all rules when it starts
	// Rules read the journal like auth.log. The second alert is about the new user, and
	// there is none about the installation of the agent, which also creates one.
	var alerts string
	testenv.Eventually(t, 90*time.Second, "all alerts", func() bool {
		alerts = siem("admin", "alert", "list")
		return strings.Contains(alerts, "successful login") && strings.Contains(alerts, "changed with sudo") && strings.Contains(alerts, "ways to become root")
	})
	t.Logf("siem admin alert list\n%s", alerts)
	if strings.Count(alerts, "#") != 3 {
		t.Error("want exactly three alerts")
	}
	for line := range strings.Lines(alerts) {
		if number, _, _ := strings.Cut(line, " "); strings.Contains(line, "changed with sudo") {
			if shown := siem("admin", "alert", "show", strings.TrimPrefix(number, "#")); !strings.Contains(shown, "/usr/sbin/useradd eve") {
				t.Errorf("the alert isn't about the new user:\n%s", shown)
			}
		}
	}

	// A reboot while the agent is stopped: the journal then has entries of two boots.
	// Only the new kernel would have a new ID, so another one is put in its place.
	sh(`systemctl stop siem-agent; logger -t test before-the-reboot; journalctl --sync
cat /proc/sys/kernel/random/uuid > boot; mount --bind boot /proc/sys/kernel/random/boot_id
systemctl restart systemd-journald; logger -t test after-the-reboot; journalctl --sync; systemctl start siem-agent`)
	message := func(text string) func(schema.Event) bool {
		return func(e schema.Event) bool { return e.Attributes["message"] == text }
	}
	before, after := find("the entry from before the reboot", message("before-the-reboot")), find("the entry from after it", message("after-the-reboot"))
	if len(before) != 1 || len(after) != 1 {
		t.Errorf("%d and %d entries, want one each", len(before), len(after))
	}
	boot := func(e schema.Event) string {
		_, id, _ := strings.Cut(e.Raw, `"_BOOT_ID":"`)
		return id[:32]
	}
	if boot(before[0]) == boot(after[0]) {
		t.Error("both entries are from the same boot, so this proves nothing")
	}
	gaps, ok := agent.Metric(t.Context(), "agent_journal_gaps_total")
	if own := len(find("the agent's own messages", func(e schema.Event) bool { return e.Attributes["systemd.unit"] == "siem-agent.service" })); !ok || gaps != 0 || own > 20 {
		t.Errorf("%v gaps, %v; the agent's own messages became %d events", gaps, ok, own)
	}
}
