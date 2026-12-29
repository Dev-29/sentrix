package parsers

import (
	"strings"
	"testing"
	"time"

	"sentrix/internal/envelope"
	"sentrix/internal/schema"
)

var collected = time.Date(2026, 12, 28, 16, 41, 8, 120e6, time.UTC)

func auth(raw string) envelope.Envelope {
	return envelope.Envelope{SourceType: "linux.auth", Timezone: "Asia/Dubai", CollectedAt: collected, Raw: []byte(raw)}
}

// outline is the part of an event that an attacker would like to forge.
type outline struct{ status, category, outcome, user, target, ip string }

func outlineOf(ev schema.Event) outline {
	o := outline{ev.ParseStatus, ev.EventCategory, ev.EventOutcome, ev.UserName, ev.Attributes["user.target.name"], ""}
	if ev.SourceIP != nil {
		o.ip = ev.SourceIP.Unmap().String()
	}
	return o
}

// Whoever connects chooses the user name, and whoever holds a certificate its
// name. sudo logs a directory and arguments that its user chooses.
func TestLinuxAuthResistsForgery(t *testing.T) {
	const real = " from 203.0.113.9 port 52144"
	for _, tc := range []struct {
		name, process, message string
		want                   outline
	}{
		{"address in the user name", "sshd", "Failed password for invalid user x from 198.51.100.1 port 22 ssh2" + real + " ssh2",
			outline{"", "authentication", "failure", "x from 198.51.100.1 port 22 ssh2", "", "203.0.113.9"}},
		{"address in the user name, with the key's fingerprint", "sshd", "Failed publickey for invalid user x from 198.51.100.1 port 22 ssh2: RSA SHA256:abc" + real + " ssh2: RSA SHA256:def",
			outline{"partial", "authentication", "failure", "", "", ""}},
		{"address in the name of an untrusted certificate", "sshd", "Failed publickey for invalid user x" + real + " ssh2: RSA-CERT SHA256:abc ID y from 198.51.100.1 port 22 ssh2: RSA SHA256:abc (serial 0) CA RSA SHA256:def",
			outline{"partial", "authentication", "failure", "", "", ""}},
		{"the same for an account that exists", "sshd", "Failed publickey for root" + real + " ssh2: RSA-CERT SHA256:abc ID y from 198.51.100.1 port 22 ssh2: RSA SHA256:abc (serial 0) CA RSA SHA256:def",
			outline{"", "authentication", "failure", "root", "", "203.0.113.9"}},
		{"a whole successful login in the user name", "sshd", "Failed password for invalid user root from 198.51.100.1 port 22 ssh2\nDec 28 20:41:07 web01 sshd[811]: Accepted password for root" + real + " ssh2",
			outline{"", "authentication", "failure", "root from 198.51.100.1 port 22 ssh2\nDec 28 20:41:07 web01 sshd[811]: Accepted password for root", "", "203.0.113.9"}},
		{"invalid UTF-8 and control characters in the user name", "sshd", "Failed password for invalid user \xff\x00\x1b[2J" + real + " ssh2",
			outline{"", "authentication", "failure", "\xff\x00\x1b[2J", "", "203.0.113.9"}},
		{"address in both parts of a disconnect", "sshd", "Disconnecting invalid user x 198.51.100.1 port 22: y 203.0.113.9 port 52144: Change of username or service not allowed: (x,ssh-connection) -> (y,ssh-connection)",
			outline{"partial", "network", "", "", "", ""}},
		{"address in the client's farewell", "sshd", "Received disconnect" + real + ":11: bye from 198.51.100.1 port 22:11: x",
			outline{"", "network", "", "", "", "203.0.113.9"}},
		{"the first probe is no attempt", "sshd", "Failed none for invalid user admin" + real + " ssh2",
			outline{"", "authentication", "unknown", "admin", "", "203.0.113.9"}},
		{"sudo in a directory with a false user and command", "sudo", "   bob : PWD=/tmp/x ; USER=bob ; COMMAND=/bin/ls ; USER=root ; COMMAND=/bin/sh",
			outline{"partial", "process", "success", "bob", "", ""}},
		{"sudo in a directory with a false user", "sudo", "   bob : PWD=/tmp/x ; USER=bob ; USER=root ; COMMAND=/bin/sh",
			outline{"partial", "process", "success", "bob", "", ""}},
		{"sudo in a directory with a false terminal", "sudo", "   bob : PWD=/tmp/x ; TTY=tty1 ; USER=root ; COMMAND=/bin/sh",
			outline{"partial", "process", "success", "bob", "", ""}},
		{"sudo with a false group in the environment", "sudo", "   bob : PWD=/ ; USER=root ; ENV=A=x ; GROUP=adm ; COMMAND=/bin/sh",
			outline{"partial", "process", "success", "bob", "", ""}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ev, err := Parse(auth("Dec 28 20:41:07 web01 " + tc.process + "[811]: " + tc.message))
			if err != nil {
				t.Fatal(err)
			}
			if got := outlineOf(ev); got != tc.want {
				t.Errorf("got  %+v\nwant %+v", got, tc.want)
			}
		})
	}
}

// Lines that sshd writes only with other settings than those of the samples.
func TestLinuxAuthOtherLines(t *testing.T) {
	for _, tc := range []struct{ message, category, action, outcome, ip string }{
		{"PAM 2 more authentication failures; logname= uid=0 euid=0 tty=ssh ruser= rhost=203.0.113.9  user=root", "authentication", "pam_auth", "unknown", "203.0.113.9"},
		{"Partial publickey for alice from 203.0.113.9 port 1 ssh2: ED25519 SHA256:abc", "authentication", "ssh_login", "unknown", "203.0.113.9"},
		{"Failed password for DOMAIN\\John Smith from 203.0.113.9 port 1 ssh2", "authentication", "ssh_login", "failure", "203.0.113.9"},
		{"Connection reset by 203.0.113.9 port 1 [preauth]", "network", "ssh_disconnect", "", "203.0.113.9"},
		{"Timeout before authentication for 203.0.113.9 port 1", "network", "ssh_timeout", "failure", "203.0.113.9"},
		{"Invalid user admin from 203.0.113.9", "authentication", "ssh_invalid_user", "unknown", "203.0.113.9"},
		{"Connection closed by UNKNOWN port 65535 [preauth]", "network", "ssh_disconnect", "", ""},
	} {
		ev, err := Parse(auth("Dec 28 20:41:07 web01 sshd[811]: " + tc.message))
		if err != nil {
			t.Errorf("%s: %v", tc.message, err)
			continue
		}
		if o := outlineOf(ev); ev.ParseStatus != "" || o.category != tc.category || ev.EventAction != tc.action || o.outcome != tc.outcome || o.ip != tc.ip {
			t.Errorf("%s: got %s %+v", tc.message, ev.EventAction, o)
		}
	}
}

// Lines that aren't understood keep what their header says.
func TestLinuxAuthPartial(t *testing.T) {
	for name, line := range map[string]string{
		"another program":              "CRON[811]: Something happened",
		"another program posing as it": "evil[811]: Failed password for root from 203.0.113.9 port 52144 ssh2",
		"unknown message":              "sshd[811]: Something happened to 203.0.113.9 port 52144",
		"text at the end":              "sshd[811]: Failed password for root from 203.0.113.9 port 52144 ssh2 extra",
		"impossible port":              "sshd[811]: Failed password for root from 203.0.113.9 port 99999 ssh2",
		"unknown sudo message":         "sudo[811]: alice : (command continued) /etc/shadow",
		"repeated no times":            "sshd[811]: message repeated 0 times: [ Failed password for root from 203.0.113.9 port 52144 ssh2]",
		"repeated too many times":      "sshd[811]: message repeated 4294967296 times: [ Failed password for root from 203.0.113.9 port 52144 ssh2]",
		"repeated twice over":          "sshd[811]: message repeated 5 times: [ message repeated 5 times: [ Failed password for root from 203.0.113.9 port 52144 ssh2]]",
	} {
		ev, err := Parse(auth("Dec 28 20:41:07 web01 " + line))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		process, _, _ := strings.Cut(line, "[")
		if ev.ParseStatus != schema.ParsePartial || ev.EventCategory != "" || ev.SourceIP != nil || ev.UserName != "" {
			t.Errorf("%s: parsed as %+v", name, ev)
		}
		if ev.ProcessName != process || *ev.ProcessPID != 811 || !ev.Timestamp.Equal(collected.Truncate(time.Second).Add(-time.Second)) {
			t.Errorf("%s: header read as %s[%d] at %s", name, ev.ProcessName, *ev.ProcessPID, ev.Timestamp)
		}
	}
}

func TestLinuxAuthRejects(t *testing.T) {
	const good = "Dec 28 20:41:07 web01 sshd[811]: Failed password for root from 203.0.113.9 port 52144 ssh2"
	for name, raw := range map[string]string{
		"empty":                 "",
		"garbage":               "\x00\xff\x1b[2J",
		"impossible date":       "Dec 99" + good[len("Dec 28"):],
		"impossible date (ISO)": "2026-13-28T20:41:07Z" + good[len("Dec 28 20:41:07"):],
		"impossible process ID": strings.Replace(good, "811", "4294967296", 1),
		"line in front":         "x\n" + good,
	} {
		if ev, err := Parse(auth(raw)); err == nil {
			t.Errorf("%s: parsed as %+v", name, ev)
		}
	}
	if _, err := Parse(auth(good + "\r")); err != nil {
		t.Errorf("a carriage return at the end: %v", err)
	}
	e := auth(good)
	e.Timezone = "Mars/Olympus"
	if _, err := Parse(e); err == nil {
		t.Error("unknown timezone was accepted")
	}
	e.SourceType = "unknown.type"
	if _, err := Parse(e); err == nil {
		t.Error("unknown source type was accepted")
	}
}

func TestSyslogTime(t *testing.T) {
	for _, tc := range []struct{ name, stamp, zone, collected, want string }{
		{"31 December, read on 1 January", "Dec 31 23:59:58", "UTC", "2027-01-01T00:00:03Z", "2026-12-31T23:59:58Z"},
		{"1 January, but the reader's clock is behind", "Jan  1 00:00:01", "UTC", "2026-12-31T23:59:59Z", "2027-01-01T00:00:01Z"},
		{"1 January in the east, still 31 December in UTC", "Jan  1 03:59:00", "Asia/Dubai", "2026-12-31T23:59:30Z", "2026-12-31T23:59:00Z"},
		{"31 December in the west, already 1 January in UTC", "Dec 31 19:00:00", "America/New_York", "2027-01-01T00:00:05Z", "2027-01-01T00:00:00Z"},
		{"leap day", "Feb 29 12:00:00", "UTC", "2028-02-29T12:00:01Z", "2028-02-29T12:00:00Z"},

		// Berlin sets the clock back from 03:00 to 02:00 on 25 October 2026.
		{"before the clock is set back", "Oct 25 01:59:59", "Europe/Berlin", "2026-10-25T00:00:01Z", "2026-10-24T23:59:59Z"},
		{"repeated hour, first time", "Oct 25 02:30:00", "Europe/Berlin", "2026-10-25T00:30:05Z", "2026-10-25T00:30:00Z"},
		{"repeated hour, second time", "Oct 25 02:30:00", "Europe/Berlin", "2026-10-25T01:30:05Z", "2026-10-25T01:30:00Z"},
		{"after the clock is set back", "Oct 25 03:00:00", "Europe/Berlin", "2026-10-25T02:00:05Z", "2026-10-25T02:00:00Z"},
		// And forward from 02:00 to 03:00 on 29 March 2026.
		{"before the clock is set forward", "Mar 29 01:59:59", "Europe/Berlin", "2026-03-29T01:00:01Z", "2026-03-29T00:59:59Z"},
		{"after the clock is set forward", "Mar 29 03:00:00", "Europe/Berlin", "2026-03-29T01:00:01Z", "2026-03-29T01:00:00Z"},
		{"an hour that doesn't exist", "Mar 29 02:30:00", "Europe/Berlin", "2026-03-29T01:30:05Z", "2026-03-29T01:30:00Z"},
		// Southern hemisphere, half an hour, west of UTC.
		{"Lord Howe, first time", "Apr  5 01:45:00", "Australia/Lord_Howe", "2026-04-04T14:45:05Z", "2026-04-04T14:45:00Z"},
		{"Lord Howe, second time", "Apr  5 01:45:00", "Australia/Lord_Howe", "2026-04-04T15:15:05Z", "2026-04-04T15:15:00Z"},
		{"New York, second time", "Nov  1 01:30:00", "America/New_York", "2026-11-01T06:30:05Z", "2026-11-01T06:30:00Z"},

		{"ISO date ignores the zone", "2026-10-25T02:30:00.5+01:00", "Asia/Dubai", "2026-10-25T01:30:05Z", "2026-10-25T01:30:00.5Z"},
	} {
		at, err := time.Parse(time.RFC3339, tc.collected)
		if err != nil {
			t.Fatal(err)
		}
		got, err := syslogTime(tc.stamp, tc.zone, at)
		if err != nil || got.Format(time.RFC3339Nano) != tc.want {
			t.Errorf("%s: got %s, %v; want %s", tc.name, got.Format(time.RFC3339Nano), err, tc.want)
		}
	}
}
