//go:build e2e

package e2e

import (
	"context"
	"fmt"
	"io"
	"net"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	"sentrix/internal/schema"
	"sentrix/internal/testenv"
	"sentrix/test/stack"
)

// A Linux host sends its logins with rsyslog over TLS, as the README describes, and a
// firewall sends over UDP. An attack on the host becomes one alert, as if an agent had
// read the log.
func TestSyslog(t *testing.T) {
	t.Parallel()
	const image = "siem-systemd-test"
	docker := func(args ...string) string {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		out, err := exec.CommandContext(ctx, "docker", args...).CombinedOutput()
		if err != nil {
			t.Fatalf("docker %s: %v\n%s", strings.Join(args, " "), err, out)
		}
		return strings.TrimSpace(string(out))
	}
	s := stack.Start(t)
	siem := func(args ...string) string {
		t.Helper()
		out, err := s.Siem(args...)
		if err != nil {
			t.Fatalf("siem %s: %v\n%s", strings.Join(args, " "), err, out)
		}
		return out
	}

	// The example in the README, with other addresses. 127.0.0.2 is the firewall.
	udp, tcp, overTLS := stack.FreeAddr(t), stack.FreeAddr(t), stack.FreeAddr(t)
	s.Configure(t, strings.NewReplacer("192.0.2.10:514", udp, "192.0.2.10:6514", overTLS, "10.1.2.1", "127.0.0.2", "10.1.3.0/24", "127.0.0.1").
		Replace(strings.TrimPrefix(readmeBlock(t, `"udp_addr"`), "json\n")))
	s.Setenv("SIEM_SYSLOG_TCP_ADDR", tcp)
	siem("admin", "rule", "import", "../../rules")
	const roles = "syslog,processor"
	server := s.Role(t, roles)
	receiving := func() {
		t.Helper()
		testenv.Eventually(t, 20*time.Second, "the server receives syslog", func() bool { return strings.Contains(server.Output(), "receiving syslog") })
	}
	receiving()

	_, port, _ := net.SplitHostPort(overTLS)
	conf := strings.NewReplacer(`target="siem.example"`, `target="127.0.0.1"`, "6514", port, `Peers="siem.example"`, `Peers="localhost"`,
		"queue.type", `action.resumeInterval="1" queue.type`).
		Replace(readmeBlock(t, "omfwd"))
	docker("build", "--quiet", "--tag", image, "../systemd")
	host := docker("run", "--detach", "--network=host", "--volume="+s.Cert("ca.pem")+":/etc/ssl/siem-ca.pem:ro", image,
		"sh", "-euc", `printf '%s' "$0" > /etc/rsyslog.d/90-siem.conf; rsyslogd -N1; exec rsyslogd -n`, conf)
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("rsyslog:\n%s", docker("logs", host))
		}
		docker("rm", "--force", "--volumes", host)
	})
	testenv.Eventually(t, 20*time.Second, "rsyslog has started", func() bool {
		return exec.CommandContext(t.Context(), "docker", "exec", host, "test", "-S", "/dev/log").Run() == nil
	})
	logger := func(times int, args ...string) {
		t.Helper()
		docker(append([]string{"exec", host, "sh", "-euc", `n=$0; for i in $(seq $n); do logger "$@"; done`, fmt.Sprint(times)}, args...)...)
	}
	attempts := func(n int, result, user string) {
		t.Helper()
		logger(n, "-p", "authpriv.info", "-t", "sshd[811]", result+" password for "+user+" from 203.0.113.9 port 52144 ssh2")
	}

	attempts(20, "Failed", "alice")
	attempts(1, "Accepted", "alice")
	logger(1, "-p", "daemon.info", "-t", "other", "not a login, so rsyslog doesn't send it")
	for _, e := range waitFor(t, s, 21) {
		if e.AgentID != "syslog" || e.HostName != "127.0.0.1" || e.SourceType != "linux.auth" || e.ParseStatus != "ok" || e.UserName != "alice" ||
			e.SourceIP.Unmap().String() != "203.0.113.9" || e.ProcessName != "sshd" || *e.ProcessPID != 811 || time.Since(e.Timestamp).Abs() > time.Minute ||
			e.Attributes[schema.SenderAttribute] != "127.0.0.1" || e.Attributes["log.syslog.facility.name"] != "authpriv" {
			t.Fatalf("stored as %+v", e)
		}
	}
	s.Role(t, "detector") // it runs all rules when it starts
	var alerts string
	testenv.Eventually(t, 90*time.Second, "an alert", func() bool {
		alerts = siem("admin", "alert", "list")
		return strings.Contains(alerts, "successful login")
	})
	t.Logf("siem admin alert list\n%s", alerts)
	if strings.Count(alerts, "#") != 1 {
		t.Error("want exactly one alert")
	}
	shown := siem("admin", "alert", "show", strings.TrimPrefix(strings.Fields(alerts)[0], "#"))
	if strings.Count(shown, "[failures] ") != 20 || strings.Count(shown, "[success] ") != 1 {
		t.Errorf("want 20 failures and 1 success as evidence:\n%s", shown)
	}

	// The firewall has its own name, type and time zone.
	find := func(what string, fits func(schema.Event) bool) (found schema.Event) {
		t.Helper()
		testenv.Eventually(t, 20*time.Second, what, func() bool {
			for _, e := range all(t, s) {
				if fits(e) {
					found = e
				}
			}
			return found.EventID != ""
		})
		return found
	}
	from := func(ip, addr, text string) {
		t.Helper()
		conn, err := (&net.Dialer{LocalAddr: &net.UDPAddr{IP: net.ParseIP(ip)}}).DialContext(t.Context(), "udp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if _, err := io.WriteString(conn, text); err != nil {
			t.Fatal(err)
		}
	}
	dubai, err := time.LoadLocation("Asia/Dubai")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Truncate(time.Second)
	sent := "<166>" + now.In(dubai).Format(time.Stamp) + " web01 : %ASA-6-302013: Built \x1b[2J\xff connection"
	from("127.0.0.2", udp, sent)
	fw := find("the firewall's message", func(e schema.Event) bool { return e.SourceType == "syslog" })
	if fw.HostName != "fw01" || fw.Raw != sent || !fw.Timestamp.Equal(now) || fw.TimestampSuspect ||
		fw.Attributes[schema.SenderAttribute] != "127.0.0.2" || fw.Attributes["log.syslog.hostname"] != "web01" {
		t.Errorf("stored as %+v, want it from fw01 at %s", fw, now.UTC())
	}

	// Other formats of a common sender.
	for program, args := range map[string][]string{
		"udp3164": {"-P", portOf(udp), "-d", "--rfc3164"},
		"udp5424": {"-P", portOf(udp), "-d", "--rfc5424"},
		"tcp3164": {"-P", portOf(tcp), "-T", "--rfc3164"},
		"tcp5424": {"-P", portOf(tcp), "-T", "--rfc5424", "--octet-count"},
	} {
		logger(1, append(args, "-n", "127.0.0.1", "-t", program, "pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)")...)
		if e := find(program, func(e schema.Event) bool { return e.ProcessName == program }); e.ParseStatus != "ok" || e.UserName != "root" ||
			e.TimestampSuspect || time.Since(e.Timestamp).Abs() > time.Minute {
			t.Errorf("%s: stored as %+v", program, e)
		}
	}

	// Strangers can send nothing.
	from("127.0.0.3", udp, "<38>stranger")
	testenv.Eventually(t, 10*time.Second, "the stranger is counted", func() bool {
		n, ok := server.Metric(t.Context(), `syslog_dropped_total{reason="unknown_sender"}`)
		return ok && n == 1
	})

	// rsyslog keeps what it can't send, and sends it later. But over TLS it doesn't
	// notice that the server has closed the connection. The first message after that
	// is lost, and others may come twice.
	if code := server.Stop(t); code != 0 {
		t.Errorf("server exit code = %d", code)
	}
	for _, user := range []string{"first", "second", "third", "fourth"} {
		attempts(1, "Failed", user)
	}
	server = s.Role(t, roles)
	receiving()
	for _, user := range []string{"second", "third", "fourth"} {
		testenv.Eventually(t, 90*time.Second, "the "+user+" message from the meantime", func() bool {
			return slices.ContainsFunc(all(t, s), func(e schema.Event) bool { return e.UserName == user })
		})
	}
}

func portOf(addr string) string {
	_, port, _ := net.SplitHostPort(addr)
	return port
}
