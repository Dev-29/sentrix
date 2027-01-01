//go:build e2e

package e2e

import (
	"crypto/sha256"
	"encoding/json/v2"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"sentrix/internal/config"
	"sentrix/internal/schema"
	"sentrix/internal/testenv"
	"sentrix/test/stack"
)

// TestAgentUnderSystemd installs the agent with the script from the package, on a
// Debian host whose rsyslog writes auth.log.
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

// Someone installs the package that `siem admin agent package` makes. An earlier try
// didn't get to its end, the token is mistyped, and later they run the package again.
func TestAgentPackage(t *testing.T) {
	t.Parallel()
	s := stack.Start(t)
	s.Serve(t)
	host := s.StartHost(t)
	sh := func(script string) string { t.Helper(); return host.Run(t, "", script) }
	pack := func(name, address string) (sum string) {
		t.Helper()
		path := filepath.Join(s.Dir, name)
		out, err := s.Siem("admin", "agent", "package", "linux", "--address", address, "--output", path)
		t.Logf("siem admin agent package linux --address %s\n%s", address, out)
		if err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if sum = fmt.Sprintf("%x", sha256.Sum256(data)); !strings.Contains(out, "SHA-256: "+sum) || !strings.Contains(out, "only on this computer") {
			t.Errorf("want the checksum %s, and that the gateway of this test can't be reached from elsewhere", sum)
		}
		host.Copy(t, path, "/root/"+name)
		return sum
	}
	const file, install = "sentrix-agent-linux.sh", "sh sentrix-agent-linux.sh"
	sum := pack(file, "127.0.0.1")
	if got := sh("sha256sum " + file); !strings.HasPrefix(got, sum) {
		t.Errorf("another file arrived: %s", got)
	}

	// Nothing is changed if something is wrong.
	installed := "ls -d /etc/siem-agent /var/lib/siem-agent /usr/local/bin/siem-agent /etc/systemd/system/siem-agent.service /tmp/tmp.* 2>/dev/null || true; id siem-agent 2>/dev/null || true"
	for name, script := range map[string]string{
		"root rights":           "cp " + file + " /tmp/file.sh; chmod 644 /tmp/file.sh; sudo -u nobody sh /tmp/file.sh",
		"damaged or incomplete": "head -c 5000000 " + file + " >part.sh; sh part.sh",
		"Usage: sudo sh ":       install + " --audti",
		// auditd belongs to the kernel, which this host shares. test/install/auditd.sh tests the rest.
		"this is a container": install + " --audit",
	} {
		if out, err := host.Try("", script); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("want an error about %q, got %v\n%s", name, err, out)
		}
		if left := sh(installed); left != "" {
			t.Errorf("%q, but this is there now:\n%s", name, left)
		}
	}

	// The settings of the earlier try have another address, and changes that must stay.
	// The host uses this computer's network, so the usual port for metrics can be taken.
	metrics := stack.FreeAddr(t)
	host.Run(t, `{"host_name": "web09", "server_url": "https://old.example:8443", "metrics_addr": "`+metrics+`",
		"state_dir": "/var/lib/siem-agent", "inputs": [{"type": "journald"}]}`, "mkdir /etc/siem-agent; cat >/etc/siem-agent/agent.json")
	settings := func() (c config.Agent) {
		t.Helper()
		if err := json.Unmarshal([]byte(sh("cat /etc/siem-agent/agent.json")), &c); err != nil {
			t.Fatal(err)
		}
		return c
	}
	out, err := host.Try("wrong\n", install)
	t.Logf("with a wrong token only: %v", err)
	if err == nil || !strings.Contains(err.Error(), "has no identity yet") || sh("systemctl is-active siem-agent || true") != "inactive" {
		t.Errorf("want that it stops before the agent runs\n%s", out)
	}
	if c := settings(); c.ServerURL != s.GatewayURL || c.HostName != "web09" || c.MetricsAddr != metrics {
		t.Errorf("settings %+v", c)
	}
	token, _ := s.Token(t, time.Minute)
	out = host.Run(t, "wrong\n"+token+"\n", install)
	t.Logf("with a wrong token first:\n%s", out)
	agentID := stack.EnrolledAs(t, out)
	if !strings.Contains(out, "doesn't accept this token") || !strings.Contains(out, "Done: siem-agent ") {
		t.Error("want that it asks again and then finishes")
	}
	arrives := func(user, hostName string) {
		t.Helper()
		sh("logger -p authpriv.info -t 'sshd[811]' 'Failed password for " + user + " from 203.0.113.9 port 52144 ssh2'")
		testenv.Eventually(t, 40*time.Second, "a message of "+hostName+" about "+user, func() bool {
			for _, e := range all(t, s) {
				if strings.Contains(e.Raw, "Failed password for "+user) && e.AgentID == agentID && e.HostName == hostName {
					return true
				}
			}
			return false
		})
	}
	arrives("alice", "web09")

	// Again: the program is replaced, and everything else stays. It needs no token.
	sh("sed -i s/web09/web10/ /etc/siem-agent/agent.json; cp /usr/local/bin/siem-agent before; echo old >/usr/local/bin/new; mv /usr/local/bin/new /usr/local/bin/siem-agent")
	// The unit isn't even written again, because the SIEM reports changed services.
	kept := "sha256sum /etc/siem-agent/agent.json /var/lib/siem-agent/identity.pem; stat -c '%n %U %a' /var/lib/siem-agent /var/lib/siem-agent/*; stat -c '%n %y' /etc/systemd/system/siem-agent.service"
	before, pid := sh(kept), sh("systemctl show -P MainPID siem-agent")
	out = sh(install)
	t.Logf("again:\n%s", out)
	if !strings.Contains(out, "Updated: siem-agent ") || strings.Contains(out, "token") || strings.Contains(out, "NOTE") {
		t.Error("want an update without a question")
	}
	if after := sh(kept); after != before {
		t.Errorf("before:\n%s\nafter:\n%s", before, after)
	}
	sh("cmp before /usr/local/bin/siem-agent")
	if sh("systemctl show -P MainPID siem-agent") == pid || sh("systemctl is-enabled siem-agent") != "enabled" {
		t.Error("the new agent doesn't run, or wouldn't after a restart")
	}
	arrives("bob", "web10")

	// With --web, it also reads the logs of web servers, as far as it may.
	line := func(path string) string {
		return `203.0.113.9 - - [` + time.Now().UTC().Format("02/Jan/2006:15:04:05 -0700") + `] "GET ` + path + ` HTTP/1.1" 200 3 "-" "x"`
	}
	caddy := fmt.Sprintf(`{"ts":%d,"logger":"http.log.access","request":{"remote_ip":"203.0.113.9","method":"GET","uri":"/of%%2Dcaddy"},"status":200}`, time.Now().Unix())
	for path, text := range map[string]string{
		"nginx/access.log": line("/of%2Dnginx"), "nginx/shop.access.log": line("/of%2Dshop"), "nginx/error.log": "x", "nginx/access.log.1": line("/old"),
		"nginx/secret_access.log": line("/secret"), "nginx/a b_access.log": line("/blank"),
		"apache2/other_vhosts_access.log": "shop.example:80 " + line("/of%2Dapache"), "caddy/access.log": caddy,
	} {
		host.Run(t, text+"\n", `umask 027; f="/var/log/`+path+`"; mkdir -p -m 755 "${f%/*}"; cat >"$f"; chgrp adm "$f"`)
	}
	sh("chmod 600 /var/log/nginx/secret_access.log")
	logs := []string{"/var/log/nginx/access.log", "/var/log/nginx/shop.access.log", "/var/log/apache2/other_vhosts_access.log", "/var/log/caddy/access.log"}
	out = sh(install + " --web")
	t.Logf("with --web:\n%s", out)
	for _, want := range []string{
		"web server from: " + strings.Join(logs, " "), "may not open it: /var/log/nginx/secret_access.log\n", "characters in its name: /var/log/nginx/a b_access.log\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("want %q", want)
		}
	}
	var read []string
	for _, in := range settings().Inputs {
		read = append(read, in.Path)
	}
	slices.Sort(read)
	if want := append([]string{""}, slices.Sorted(slices.Values(logs))...); !slices.Equal(read, want) { // the first is the journal
		t.Errorf("inputs %q, want %q", read, want)
	}
	for _, server := range []string{"nginx", "shop", "apache", "caddy"} {
		testenv.Eventually(t, 40*time.Second, "a request to "+server, func() bool {
			return slices.ContainsFunc(all(t, s), func(e schema.Event) bool {
				return e.EventCategory == "web" && e.Attributes["url.decoded"] == "/of-"+server
			})
		})
	}
	before = sh(kept)
	if sh(install + " --web"); sh(kept) != before {
		t.Error("the same again changed something")
	}

	// An agent that works isn't moved to another address by accident.
	pack("other.sh", "localhost")
	if out = sh("sh other.sh"); !strings.Contains(out, "goes on sending to "+s.GatewayURL) || sh(kept) != before {
		t.Errorf("want a note and the same settings:\n%s", out)
	}
	if left := sh("ls -d /tmp/tmp.* 2>/dev/null || true"); left != "" {
		t.Errorf("left behind: %s", left)
	}
}
