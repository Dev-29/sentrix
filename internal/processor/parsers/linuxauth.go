package parsers

import (
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"

	"sentrix/internal/envelope"
	"sentrix/internal/schema"
)

var (
	// Classic syslog timestamps ("Dec 28 20:41:07") and the RFC 3339 ones that
	// newer rsyslog defaults write.
	syslogLine = regexp.MustCompile(`^([A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d|\d{4}-\d\d-\d\dT\S+) \S+ ([^\s\[:]+)(?:\[(\d+)\])?: (.*)$`)

	// An unknown user name is chosen by the attacker and may itself contain
	// " from 198.51.100.1 port 22 ssh2". The greedy user group and the $ anchor
	// make the address come from the end of the line, which sshd writes.
	sshFailed = regexp.MustCompile(`^Failed password for (invalid user )?(.*) from (\S+) port (\d+) ssh2$`)
	// An accepted user exists on the host, so the name has no spaces.
	sshAccepted = regexp.MustCompile(`^Accepted (password|publickey) for (\S+) from (\S+) port (\d+) ssh2(?:: .+)?$`)
)

func linuxAuth(e envelope.Envelope) (schema.Event, error) {
	m := syslogLine.FindStringSubmatch(strings.TrimSuffix(string(e.Raw), "\r"))
	if m == nil {
		return schema.Event{}, errFormat
	}
	stamp, process, pid, message := m[1], m[2], m[3], m[4]
	// OpenSSH 9.8 and later log sessions as sshd-session.
	if process != "sshd" && process != "sshd-session" {
		return schema.Event{}, errFormat
	}

	ev := schema.Event{
		EventCategory: "authentication",
		EventAction:   "ssh_login",
		ProcessName:   process,
		Attributes:    map[string]string{},
	}
	var ip, port string
	if m := sshFailed.FindStringSubmatch(message); m != nil {
		ev.EventOutcome, ev.UserName, ip, port = "failure", m[2], m[3], m[4]
		ev.Attributes["ssh.auth_method"] = "password"
		if m[1] != "" {
			ev.Attributes["ssh.invalid_user"] = "true"
		}
	} else if m := sshAccepted.FindStringSubmatch(message); m != nil {
		ev.EventOutcome, ev.UserName, ip, port = "success", m[2], m[3], m[4]
		ev.Attributes["ssh.auth_method"] = m[1]
	} else {
		return schema.Event{}, errFormat
	}

	var err error
	if ev.Timestamp, err = syslogTime(stamp, e.Timezone, e.CollectedAt); err != nil {
		return schema.Event{}, err
	}
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return schema.Event{}, fmt.Errorf("source address: %w", errFormat)
	}
	addr = schema.StoredIP(addr)
	ev.SourceIP = &addr
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		return schema.Event{}, fmt.Errorf("source port: %w", errFormat)
	}
	p := uint16(n)
	ev.SourcePort = &p
	if pid != "" {
		n, err := strconv.ParseUint(pid, 10, 32)
		if err != nil {
			return schema.Event{}, fmt.Errorf("process ID: %w", errFormat)
		}
		p := uint32(n)
		ev.ProcessPID = &p
	}
	return ev, nil
}

// syslogTime parses either timestamp form. The classic one has no year or zone:
// it is read in timezone, in the year that brings it closest to collectedAt.
func syslogTime(stamp, timezone string, collectedAt time.Time) (time.Time, error) {
	if stamp[0] >= '0' && stamp[0] <= '9' {
		t, err := time.Parse(time.RFC3339Nano, stamp)
		if err != nil {
			return time.Time{}, fmt.Errorf("timestamp: %w", errFormat)
		}
		return t.UTC(), nil
	}
	loc, err := time.LoadLocation(timezone)
	if err != nil {
		return time.Time{}, fmt.Errorf("timezone: %w", errFormat)
	}
	var best time.Time
	year := collectedAt.In(loc).Year()
	for _, y := range []int{year - 1, year, year + 1} {
		// 29 February doesn't exist in most years, so an error only rules out y.
		t, err := time.ParseInLocation("2006 Jan _2 15:04:05", strconv.Itoa(y)+" "+stamp, loc)
		if err == nil && (best.IsZero() || t.Sub(collectedAt).Abs() < best.Sub(collectedAt).Abs()) {
			best = t
		}
	}
	if best.IsZero() {
		return time.Time{}, fmt.Errorf("timestamp: %w", errFormat)
	}
	return best.UTC(), nil
}
