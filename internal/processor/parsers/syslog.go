package parsers

import (
	"regexp"
	"strconv"
	"strings"
	"time"

	"sentrix/internal/envelope"
	"sentrix/internal/schema"
)

var (
	syslogPriority = regexp.MustCompile(`^<(\d{1,3})>`)
	// RFC 5424: version, time, host, program, process ID, message ID.
	syslogNew = regexp.MustCompile(`(?s)^1 (\S+) (\S+) (\S+) (\S+) (\S+) (.*)$`)
	// RFC 3164, also with the RFC 3339 time that newer rsyslog versions send.
	syslogOld = regexp.MustCompile(`(?s)^([A-Z][a-z]{2} {1,2}\d{1,2} \d\d:\d\d:\d\d(?:\.\d{1,9})?|\d{4}-\d\d-\d\dT\S+) (.*)$`)
	// Some devices leave out the host. A word that ends in a colon isn't one.
	syslogTag  = regexp.MustCompile(`(?s)^(?:(\S*[^\s:]) )?([^\s\[:]+)(?:\[([^\]\s]*)\])?:(?: (.*))?$`)
	syslogHost = regexp.MustCompile(`(?s)^(\S+) (.*)$`)
	// One parameter of RFC 5424's structured data, such as iut="3".
	syslogParam = regexp.MustCompile(`(?s)^ ([^\s="\]]+)="((?:[^"\\\]]|\\.)*)"`)
	syslogID    = regexp.MustCompile(`^\[([^\s="\]]+)`)
)

var (
	syslogFacilities = []string{
		"kern", "user", "mail", "daemon", "auth", "syslog", "lpr", "news", "uucp", "cron", "authpriv", "ftp", "ntp", "audit", "alert", "clock",
		"local0", "local1", "local2", "local3", "local4", "local5", "local6", "local7",
	}
	syslogSeverities = []string{"emergency", "alert", "critical", "error", "warning", "notice", "informational", "debug"}
)

// syslogHeader is what stands before the message. Parts that are missing are empty.
type syslogHeader struct {
	at                 time.Time
	program, processID string
	attributes         map[string]string
	partial            bool // something in it couldn't be read
	text               string
}

// readSyslog splits a record into its header and the message. It returns false if
// there is no header at all.
func readSyslog(raw, timezone string, collectedAt time.Time) (h syslogHeader, ok bool) {
	h.attributes = map[string]string{}
	h.text = strings.TrimRight(raw, "\r\n\x00") // some senders end a message with these
	if m := syslogPriority.FindStringSubmatch(h.text); m != nil {
		if n, err := strconv.Atoi(m[1]); err == nil && n < 8*len(syslogFacilities) {
			h.attributes["log.syslog.facility.name"], h.attributes["log.syslog.severity.name"] = syslogFacilities[n/8], syslogSeverities[n%8]
			h.text, ok = h.text[len(m[0]):], true
		}
	}
	if m := syslogNew.FindStringSubmatch(h.text); m != nil && ok {
		h.readNew(m, timezone, collectedAt)
		return h, true
	}
	m := syslogOld.FindStringSubmatch(h.text)
	if m == nil {
		h.partial = true
		return h, ok
	}
	at, err := syslogTime(m[1], timezone, collectedAt)
	if err != nil {
		h.partial = true
		return h, ok
	}
	h.at, h.text = at, m[2]
	if t := syslogTag.FindStringSubmatch(h.text); t != nil {
		setPresent(h.attributes, "log.syslog.hostname", t[1])
		h.program, h.processID, h.text = t[2], t[3], t[4]
	} else if t := syslogHost.FindStringSubmatch(h.text); t != nil {
		h.attributes["log.syslog.hostname"], h.text = t[1], t[2]
	}
	return h, true
}

// readNew takes the parts of an RFC 5424 record. A hyphen stands for a missing one.
func (h *syslogHeader) readNew(m []string, timezone string, collectedAt time.Time) {
	present := func(s string) string {
		if s == "-" {
			return ""
		}
		return s
	}
	if at := present(m[1]); at != "" {
		var err error
		if h.at, err = syslogTime(at, timezone, collectedAt); err != nil {
			h.partial = true
		}
	}
	setPresent(h.attributes, "log.syslog.hostname", m[2])
	setPresent(h.attributes, "log.syslog.msgid", m[5])
	h.program, h.processID = present(m[3]), present(m[4])
	h.text = m[6]
	if rest, ok := h.readData(h.text); ok {
		// The standard marks UTF-8 with a byte order mark. rsyslog sends a second
		// space instead.
		rest = strings.TrimPrefix(rest, " ")
		h.text = strings.TrimPrefix(strings.TrimPrefix(rest, "\ufeff"), " ")
	} else {
		h.partial = true
	}
}

// readData reads the structured data and returns what follows it.
func (h *syslogHeader) readData(s string) (rest string, ok bool) {
	if rest, ok := strings.CutPrefix(s, "-"); ok {
		return rest, rest == "" || rest[0] == ' '
	}
	found := map[string]string{}
	for strings.HasPrefix(s, "[") {
		id := syslogID.FindStringSubmatch(s)
		if id == nil {
			return "", false
		}
		s = s[len(id[0]):]
		for p := syslogParam.FindStringSubmatch(s); p != nil; p = syslogParam.FindStringSubmatch(s) {
			s = s[len(p[0]):]
			name := "log.syslog.structured_data." + id[1] + "." + p[1]
			if len(found) >= maxAttributes/2 || len(name) > maxAttributeName {
				h.partial = true
				continue
			}
			found[name] = unescapeParam(p[2])
		}
		if s, ok = strings.CutPrefix(s, "]"); !ok {
			return "", false
		}
	}
	if !ok || s != "" && s[0] != ' ' {
		return "", false
	}
	for name, value := range found {
		h.attributes[name] = value
	}
	return s, true
}

// unescapeParam removes the backslash before a quote, a backslash and a bracket.
// Before anything else it is an ordinary character.
func unescapeParam(s string) string {
	return strings.NewReplacer(`\\`, `\`, `\"`, `"`, `\]`, `]`).Replace(s)
}

// add puts what the header says into the event, where the message says nothing.
func (h *syslogHeader) add(ev *schema.Event) {
	if ev.Timestamp.IsZero() {
		ev.Timestamp = h.at
	}
	if ev.ProcessName == "" {
		ev.ProcessName = h.program
	}
	if ev.Attributes == nil {
		ev.Attributes = map[string]string{}
	}
	if ev.ProcessPID == nil && h.processID != "" {
		if ev.ProcessPID = parseUint[uint32](h.processID); ev.ProcessPID == nil {
			ev.Attributes["log.syslog.procid"] = h.processID
		}
	}
	for name, value := range h.attributes {
		ev.Attributes[name] = value
	}
	if h.partial {
		ev.ParseStatus = schema.ParsePartial
	}
}

// syslogRecord parses records of any program, from a file or from the network. It
// understands the header only.
func syslogRecord(e envelope.Envelope) (schema.Event, error) {
	h, ok := readSyslog(string(e.Raw), e.Timezone, e.CollectedAt)
	if !ok {
		return schema.Event{}, errFormat
	}
	var ev schema.Event
	if _, ok := unrepeat(&ev, h.text); !ok {
		ev.ParseStatus = schema.ParsePartial
	}
	h.add(&ev)
	return ev, nil
}

// ParseSyslog parses an event that came by syslog. The parser for its source type
// gets the message without the header. If it doesn't understand the message, the
// event still has what the header says.
func ParseSyslog(e envelope.Envelope) (schema.Event, error) {
	if e.SourceType == "syslog" {
		return syslogRecord(e)
	}
	h, ok := readSyslog(string(e.Raw), e.Timezone, e.CollectedAt)
	e.Raw = []byte(h.text)
	if !ok {
		return Parse(e) // perhaps the device sends the bare message
	}
	var ev schema.Event
	if e.SourceType == "linux.auth" {
		// Its lines have the same header, which is gone now.
		ev.ProcessName = h.program
		authText(&ev, h.text)
	} else {
		var err error
		if ev, err = Parse(e); err != nil {
			ev = schema.Event{ParseStatus: schema.ParsePartial}
		} else {
			h.partial = false // a message that is understood needs no complete header
		}
	}
	h.add(&ev)
	return ev, nil
}
