package parsers

import (
	"errors"
	"net/netip"
	"regexp"
	"strconv"

	"sentrix/internal/envelope"
	"sentrix/internal/schema"
)

// A parser is a pure function. It fills in only what the log line says; the
// processor adds the rest. If it understood only part of the line, it sets
// ParseStatus to schema.ParsePartial. Error texts must not quote the line.
type parser func(envelope.Envelope) (schema.Event, error)

var bySourceType = map[string]parser{
	"linux.auth":    linuxAuth,
	"nginx.access":  nginxAccess,
	"apache.access": apacheAccess,
	"caddy.access":  caddyAccess,
	"json":          jsonLine,
	"syslog":        syslogRecord,
	"journald":      journaldEntry,
	"linux.audit":   auditEvent,

	"windows.eventlog": windowsEvent,
}

var (
	errNoParser = errors.New("no parser for this source type")
	errFormat   = errors.New("line doesn't match a known format")
)

// Known reports whether there is a parser for sourceType.
func Known(sourceType string) bool {
	_, ok := bySourceType[sourceType]
	return ok
}

// Parse runs the parser for the envelope's source type.
func Parse(e envelope.Envelope) (schema.Event, error) {
	parse, ok := bySourceType[e.SourceType]
	if !ok {
		return schema.Event{}, errNoParser
	}
	return parse(e)
}

// Event categories. A login attempt often leaves several lines. Exactly one of
// them has the category authentication with the outcome success or failure, so
// that rules can count attempts. The others have the outcome unknown.
const (
	authentication = "authentication"
	configuration  = "configuration"
	file           = "file"
	malware        = "malware"
	network        = "network"
	process        = "process"
	session        = "session"
	web            = "web"

	success = "success"
	failure = "failure"
	unknown = "unknown"
)

// A pattern recognises one kind of message. Its named groups fill in the event.
type pattern struct {
	re                        *regexp.Regexp
	category, action, outcome string
	// forgeable is set if text from the sender can stand on both sides of the
	// address. A second address in the message then makes it impossible to tell
	// which one the program wrote.
	forgeable bool
}

// message compiles an expression for a whole message, which may contain newlines.
func message(expr string) *regexp.Regexp { return regexp.MustCompile(`(?s)^(?:` + expr + `)$`) }

var anyAddress = regexp.MustCompile(`\S+ port \d+`)

// match fills in ev from the first pattern that fits the text. It returns false
// if none does.
func match(ev *schema.Event, patterns []pattern, text string) bool {
	for _, p := range patterns {
		m := p.re.FindStringSubmatch(text)
		if m == nil {
			continue
		}
		found := *ev
		found.Attributes = map[string]string{}
		found.EventCategory, found.EventAction, found.EventOutcome = p.category, p.action, p.outcome
		if p.forgeable && len(anyAddress.FindAllStringIndex(text, 2)) > 1 {
			found.ParseStatus = schema.ParsePartial
			*ev = found
			return true
		}
		for i, name := range p.re.SubexpNames() {
			if name != "" && m[i] != "" && !set(&found, name, m[i]) {
				return false
			}
		}
		*ev = found
		return true
	}
	return false
}

// attributes maps the names of groups that have no column to attribute names.
var attributes = map[string]string{
	"by":     "pam.by",
	"byuid":  "pam.by_uid",
	"method": "ssh.auth_method",
	"reason": "event.reason",
	"target": "user.target.name",
	"tty":    "process.tty",
}

// set stores the value of a named group. It returns false if the value can't be
// what the group stands for.
func set(ev *schema.Event, group, value string) bool {
	switch group {
	case "user":
		ev.UserName = value
	case "invalid":
		ev.Attributes["ssh.invalid_user"] = "true"
	case "ip":
		if ev.SourceIP = parseIP(value); ev.SourceIP == nil {
			ev.Attributes["source.address"] = value // a host name, or what nginx calls "unix:"
		}
	case "port":
		ev.SourcePort = parseUint[uint16](value)
		return ev.SourcePort != nil
	case "dstip":
		ev.DestinationIP = parseIP(value)
		return ev.DestinationIP != nil
	case "dstport":
		ev.DestinationPort = parseUint[uint16](value)
		return ev.DestinationPort != nil
	default:
		ev.Attributes[attributes[group]] = value
	}
	return true
}

func parseIP(s string) *netip.Addr {
	ip, err := netip.ParseAddr(s)
	if err != nil {
		return nil
	}
	ip = schema.StoredIP(ip)
	return &ip
}

func parseUint[T uint16 | uint32](s string) *T {
	n, err := strconv.ParseUint(s, 10, 32)
	if v := T(n); err == nil && uint64(v) == n {
		return &v
	}
	return nil
}
