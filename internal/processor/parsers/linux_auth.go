package parsers

import (
	"fmt"
	"regexp"
	"strings"

	"sentrix/internal/envelope"
	"sentrix/internal/schema"
)

var (
	// Classic syslog timestamps ("Dec 28 20:41:07") and the RFC 3339 ones that
	// newer rsyslog defaults write.
	syslogLine = regexp.MustCompile(`(?s)^([A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d|\d{4}-\d\d-\d\dT\S+) \S+ ([^\s\[:]+)(?:\[(\d+)\])?: (.*)$`)
	// rsyslog writes this instead of the same message several times.
	repeated = message(`message repeated (\d+) times: \[(.*)\]`)
)

// linuxAuth parses auth.log or secure. The program that wrote the line decides
// how its message is read. Lines from other programs keep their time, program
// and process ID.
func linuxAuth(e envelope.Envelope) (schema.Event, error) {
	m := syslogLine.FindStringSubmatch(strings.TrimSuffix(string(e.Raw), "\r"))
	if m == nil {
		return schema.Event{}, errFormat
	}
	at, err := syslogTime(m[1], e.Timezone, e.CollectedAt)
	if err != nil {
		return schema.Event{}, err
	}
	ev := schema.Event{Timestamp: at, ProcessName: m[2]}
	if m[3] != "" {
		if ev.ProcessPID = parseUint[uint32](m[3]); ev.ProcessPID == nil {
			return schema.Event{}, fmt.Errorf("process ID: %w", errFormat)
		}
	}
	authText(&ev, m[4])
	return ev, nil
}

// authText reads what stands behind the program and its process ID.
func authText(ev *schema.Event, text string) {
	text, ok := unrepeat(ev, text)
	if !ok || !authMessage(ev, strings.TrimLeft(text, " ")) {
		ev.ParseStatus = schema.ParsePartial
	}
}

// unrepeat returns the inner message if rsyslog has replaced several equal ones,
// and sets the count. It returns false if the number makes no sense.
func unrepeat(ev *schema.Event, text string) (string, bool) {
	r := repeated.FindStringSubmatch(text)
	if r == nil {
		return text, true
	}
	count := parseUint[uint32](r[1])
	if count == nil || *count == 0 {
		return "", false
	}
	ev.EventCount = *count
	return r[2], true
}

func authMessage(ev *schema.Event, text string) bool {
	if match(ev, pamPatterns, text) {
		return true
	}
	switch ev.ProcessName {
	case "sshd", "sshd-session", "sshd-auth": // OpenSSH split sshd up in 9.8 and 10
		return sshd(ev, text)
	case "sudo":
		return sudo(ev, text)
	case "su":
		return match(ev, suPatterns, text)
	}
	return false
}

// PAM writes these lines in the name of the program that uses it. The program
// itself logs whether the login worked.
var pamPatterns = []pattern{
	{re: message(`pam_\w+\([^)]*:session\): session opened for user (?P<user>.+?)(?:\(uid=\d+\))? by (?P<by>\S*?)\(uid=(?P<byuid>\d+)\)`),
		category: session, action: "session_start", outcome: success},
	{re: message(`pam_\w+\([^)]*:session\): session closed for user (?P<user>.+)`),
		category: session, action: "session_end", outcome: success},
	{re: message(`(?:pam_\w+\([^)]*:auth\): authentication failure|PAM \d+ more authentication failures?); logname=\S* uid=\d+ euid=\d+ tty=(?P<tty>\S*) ruser=(?P<by>\S*) rhost=(?P<ip>\S*) *(?:user=(?P<user>.*))?`),
		category: authentication, action: "pam_auth", outcome: unknown},
	{re: message(`pam_\w+\([^)]*:auth\): (?P<reason>check pass; user unknown)`),
		category: authentication, action: "pam_auth", outcome: unknown},
	{re: message(`pam_\w+\([^)]*:auth\): (?P<reason>auth could not identify password) for \[(?P<user>.*)\]`),
		category: authentication, action: "pam_auth", outcome: unknown},
}

// Whoever runs su is user.name, and the account they want is user.target.name.
var suPatterns = []pattern{
	// util-linux: Debian 10 and later, Red Hat
	{re: message(`FAILED SU \(to (?P<target>.*)\) (?P<user>\S+) on (?P<tty>\S+)`), category: authentication, action: "su", outcome: failure},
	{re: message(`\(to (?P<target>.*)\) (?P<user>\S+) on (?P<tty>\S+)`), category: authentication, action: "su", outcome: success},
	// shadow: older Debian and Ubuntu
	{re: message(`FAILED su for (?P<target>.*) by (?P<user>\S+)`), category: authentication, action: "su", outcome: failure},
	{re: message(`Successful su for (?P<target>.*) by (?P<user>\S+)`), category: authentication, action: "su", outcome: success},
	{re: message(`[+-] (?P<tty>\S+) (?P<user>[^\s:]+):(?P<target>.*)`), category: authentication, action: "su", outcome: unknown},
}
