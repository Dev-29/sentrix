//go:build e2e

package e2e

import (
	"strings"
	"testing"
	"time"

	"sentrix/internal/config"
	"sentrix/internal/schema"
	"sentrix/internal/testenv"
	"sentrix/test/stack"
)

// TestAgentUnderSystemd installs the agent as the README describes, on a Debian
// host whose rsyslog writes auth.log.
func TestAgentUnderSystemd(t *testing.T) {
	t.Parallel()
	s := stack.Start(t)
	server := s.Serve(t)
	host := s.StartHost(t)
	agentID, _ := host.InstallAgent(t, s, config.Input{Path: "/var/log/auth.log", SourceType: "linux.auth", Timezone: "UTC"})
	sh := func(script string) string { t.Helper(); return host.Run(t, "", script) }

	// sshd's messages go through rsyslog into a file that only root and adm can read.
	attempt := func(user string) {
		t.Helper()
		sh("logger -p authpriv.info -t 'sshd[811]' 'Failed password for " + user + " from 203.0.113.9 port 52144 ssh2'")
	}
	arrives := func(user string) {
		t.Helper()
		var found schema.Event
		testenv.Eventually(t, 40*time.Second, user+"'s failed login is stored", func() bool {
			for _, e := range all(t, s) {
				if e.UserName == user {
					found = e
				}
			}
			return found.Raw != ""
		})
		if found.AgentID != agentID || found.ParseStatus != "ok" {
			t.Errorf("stored as %+v, want agent %q", found, agentID)
		}
	}
	attempt("alice")
	arrives("alice")
	if got := sh("stat -c '%U:%G %a' /var/log/auth.log"); got != "root:adm 640" {
		t.Errorf("auth.log is %s, so this proves nothing", got)
	}
	if out, err := host.Try("", "sudo -u nobody cat /var/log/auth.log"); err == nil {
		t.Errorf("anyone can read auth.log, so this proves nothing: %s", out)
	}

	status := sh(`grep -E '^(Uid|Groups|CapEff|CapBnd|NoNewPrivs|Seccomp):' /proc/$(systemctl show -P MainPID siem-agent)/status`)
	t.Logf("the running agent (uid of siem-agent: %s, gid of adm: %s)\n%s", sh("id -u siem-agent"), sh("getent group adm"), status)
	fields := map[string][]string{}
	for line := range strings.Lines(status) {
		name, value, _ := strings.Cut(line, ":")
		fields[name] = strings.Fields(value)
	}
	if fields["Uid"][0] == "0" || fields["Uid"][0] != sh("id -u siem-agent") {
		t.Errorf("the agent runs as user %s", fields["Uid"][0])
	}
	for name, want := range map[string]string{"CapEff": "0000000000000000", "CapBnd": "0000000000000000", "NoNewPrivs": "1", "Seccomp": "2"} {
		if got := strings.Join(fields[name], " "); got != want {
			t.Errorf("%s is %s, want %s", name, got, want)
		}
	}
	modes := sh("stat -c '%n %U %a' /var/lib/siem-agent /var/lib/siem-agent/*")
	t.Logf("state\n%s", modes)
	if want := "/var/lib/siem-agent siem-agent 700\n/var/lib/siem-agent/agent.db siem-agent 600\n/var/lib/siem-agent/identity.pem siem-agent 600"; modes != want {
		t.Errorf("state files:\n%s\nwant:\n%s", modes, want)
	}

	// systemd restarts it after a crash, and stops it cleanly.
	sh("systemctl kill --signal=KILL siem-agent")
	attempt("bob")
	arrives("bob")
	sh("systemctl stop siem-agent")
	if got := sh("systemctl show -P Result -P ExecMainStatus siem-agent"); got != "success\n0" {
		t.Errorf("stopped with %q", got)
	}
	if code := server.Stop(t); code != 0 {
		t.Errorf("server exit code = %d", code)
	}
}
