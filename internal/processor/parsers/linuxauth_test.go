package parsers

import (
	"testing"
	"time"

	"sentrix/internal/envelope"
)

var collected = time.Date(2026, 12, 28, 16, 41, 8, 120e6, time.UTC)

func auth(raw string) envelope.Envelope {
	return envelope.Envelope{SourceType: "linux.auth", Timezone: "Asia/Dubai", CollectedAt: collected, Raw: []byte(raw)}
}

func TestLinuxAuth(t *testing.T) {
	const at = "2026-12-28T16:41:07Z"
	for _, tc := range []struct {
		name, raw                              string
		time, outcome, user, ip, method, extra string
		port                                   uint16
		pid                                    uint32
	}{
		{"failed password", "Dec 28 20:41:07 web01 sshd[811]: Failed password for root from 203.0.113.9 port 52144 ssh2",
			at, "failure", "root", "203.0.113.9", "password", "", 52144, 811},
		{"failed password, invalid user", "Dec 28 20:41:07 web01 sshd[811]: Failed password for invalid user admin from 203.0.113.9 port 52144 ssh2",
			at, "failure", "admin", "203.0.113.9", "password", "true", 52144, 811},
		{"accepted password", "Dec 28 20:41:07 web01 sshd[811]: Accepted password for alice from 203.0.113.9 port 52144 ssh2",
			at, "success", "alice", "203.0.113.9", "password", "", 52144, 811},
		{"accepted publickey", "Dec 28 20:41:07 web01 sshd[811]: Accepted publickey for alice from 203.0.113.9 port 52144 ssh2: ED25519 SHA256:q1Yx0w3J",
			at, "success", "alice", "203.0.113.9", "publickey", "", 52144, 811},
		{"RFC 3339 timestamp and sshd-session", "2026-12-28T20:41:07.250000+04:00 web01 sshd-session[90211]: Failed password for root from 2001:db8::7 port 22 ssh2",
			"2026-12-28T16:41:07.25Z", "failure", "root", "2001:db8::7", "password", "", 22, 90211},
		{"day padded with a space", "Dec  8 20:41:07 web01 sshd[1]: Failed password for root from 203.0.113.9 port 1 ssh2",
			"2026-12-08T16:41:07Z", "failure", "root", "203.0.113.9", "password", "", 1, 1},
		{"attacker puts a false address in the user name", "Dec 28 20:41:07 web01 sshd[811]: Failed password for invalid user x from 198.51.100.1 port 22 ssh2 from 203.0.113.9 port 52144 ssh2",
			at, "failure", "x from 198.51.100.1 port 22 ssh2", "203.0.113.9", "password", "true", 52144, 811},
		{"empty user name", "Dec 28 20:41:07 web01 sshd[811]: Failed password for invalid user  from 203.0.113.9 port 52144 ssh2",
			at, "failure", "", "203.0.113.9", "password", "true", 52144, 811},
		{"carriage return at the end", "Dec 28 20:41:07 web01 sshd[811]: Failed password for root from 203.0.113.9 port 52144 ssh2\r",
			at, "failure", "root", "203.0.113.9", "password", "", 52144, 811},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ev, err := Parse(auth(tc.raw))
			if err != nil {
				t.Fatal(err)
			}
			if got := ev.Timestamp.Format(time.RFC3339Nano); got != tc.time {
				t.Errorf("timestamp = %s, want %s", got, tc.time)
			}
			if ev.EventCategory != "authentication" || ev.EventAction != "ssh_login" || ev.EventOutcome != tc.outcome {
				t.Errorf("event = %s/%s/%s, want outcome %s", ev.EventCategory, ev.EventAction, ev.EventOutcome, tc.outcome)
			}
			if ev.UserName != tc.user {
				t.Errorf("user = %q, want %q", ev.UserName, tc.user)
			}
			if ev.SourceIP.Unmap().String() != tc.ip || *ev.SourcePort != tc.port || *ev.ProcessPID != tc.pid {
				t.Errorf("source = %s:%d, pid = %d", ev.SourceIP, *ev.SourcePort, *ev.ProcessPID)
			}
			if ev.Attributes["ssh.auth_method"] != tc.method || ev.Attributes["ssh.invalid_user"] != tc.extra {
				t.Errorf("attributes = %v", ev.Attributes)
			}
		})
	}
}

func TestSyslogTimePicksTheClosestYear(t *testing.T) {
	for _, tc := range []struct{ stamp, zone, collected, want string }{
		{"Dec 31 23:59:58", "UTC", "2027-01-01T00:00:03Z", "2026-12-31T23:59:58Z"},
		{"Jan  1 00:00:01", "UTC", "2026-12-31T23:59:59Z", "2027-01-01T00:00:01Z"}, // the host clock runs ahead
		{"Jan  1 03:59:00", "Asia/Dubai", "2026-12-31T23:59:30Z", "2026-12-31T23:59:00Z"},
		{"Feb 29 12:00:00", "UTC", "2028-02-29T12:00:01Z", "2028-02-29T12:00:00Z"},
	} {
		at, err := time.Parse(time.RFC3339, tc.collected)
		if err != nil {
			t.Fatal(err)
		}
		got, err := syslogTime(tc.stamp, tc.zone, at)
		if err != nil || got.Format(time.RFC3339) != tc.want {
			t.Errorf("syslogTime(%q, %s, %s) = %s, %v; want %s", tc.stamp, tc.zone, tc.collected, got, err, tc.want)
		}
	}
}

func TestLinuxAuthRejects(t *testing.T) {
	for name, raw := range map[string]string{
		"empty":           "",
		"garbage":         "\x00\xff\x1b[2J",
		"other process":   "Dec 28 20:41:07 web01 evil[1]: Failed password for root from 203.0.113.9 port 52144 ssh2",
		"other message":   "Dec 28 20:41:07 web01 sshd[811]: Connection closed by 203.0.113.9 port 52144",
		"bad address":     "Dec 28 20:41:07 web01 sshd[811]: Failed password for root from example.com port 52144 ssh2",
		"bad port":        "Dec 28 20:41:07 web01 sshd[811]: Failed password for root from 203.0.113.9 port 99999 ssh2",
		"bad date":        "Dec 99 20:41:07 web01 sshd[811]: Failed password for root from 203.0.113.9 port 52144 ssh2",
		"text at the end": "Dec 28 20:41:07 web01 sshd[811]: Failed password for root from 203.0.113.9 port 52144 ssh2 extra",
	} {
		if ev, err := Parse(auth(raw)); err == nil {
			t.Errorf("%s: parsed as %+v", name, ev)
		}
	}
	e := auth("Dec 28 20:41:07 web01 sshd[811]: Failed password for root from 203.0.113.9 port 52144 ssh2")
	e.Timezone = "Mars/Olympus"
	if _, err := Parse(e); err == nil {
		t.Error("unknown timezone was accepted")
	}
	e.SourceType = "unknown.type"
	if _, err := Parse(e); err == nil {
		t.Error("unknown source type was accepted")
	}
}
