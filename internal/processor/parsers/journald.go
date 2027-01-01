package parsers

import (
	"bytes"
	"cmp"
	"encoding/json/jsontext"
	"errors"
	"io"
	"math"
	"path"
	"strconv"
	"strings"
	"time"

	"sentrix/internal/envelope"
	"sentrix/internal/schema"
)

// journaldAttributes are the fields that become attributes as they are. Names that
// start with an underscore are written by journald itself.
var journaldAttributes = map[string]string{
	"MESSAGE":       "message",
	"_SYSTEMD_UNIT": "systemd.unit",
	"_TRANSPORT":    "systemd.transport",
	"_UID":          "journald.uid",
}

// journaldEntry parses an entry of the journal of systemd, in the format of
// journalctl -o json. Messages about logins are read as in auth.log.
func journaldEntry(e envelope.Envelope) (schema.Event, error) {
	fields, complete := journaldFields(e.Raw)
	if len(fields) == 0 {
		return schema.Event{}, errFormat
	}
	ev := schema.Event{ProcessName: cmp.Or(fields["SYSLOG_IDENTIFIER"], fields["_COMM"])}
	understood := journaldGenuine(fields, ev.ProcessName) && authMessage(&ev, strings.TrimLeft(fields["MESSAGE"], " "))
	// Docker says which container an entry is from. Others could write these fields too.
	container := fields["_UID"] == "0" && fields["_TRANSPORT"] == "journal" && fields["CONTAINER_NAME"] != ""
	isRequest := false
	if container || fields["_SYSTEMD_UNIT"] == "caddy.service" {
		isRequest = webMessage(&ev, fields["MESSAGE"])
	}
	if !complete || !understood && authPrograms[ev.ProcessName] {
		ev.ParseStatus = schema.ParsePartial
	}
	if micros, err := strconv.ParseInt(fields["__REALTIME_TIMESTAMP"], 10, 64); err == nil && micros > 0 {
		ev.Timestamp = time.UnixMicro(micros).UTC()
	} else {
		ev.ParseStatus = schema.ParsePartial
	}
	ev.ProcessPID = parseUint[uint32](cmp.Or(fields["_PID"], fields["SYSLOG_PID"]))
	if ev.ProcessCommandLine == "" { // otherwise it is what sudo ran
		ev.ProcessExecutable, ev.ProcessCommandLine = fields["_EXE"], fields["_CMDLINE"]
	}

	if ev.Attributes == nil {
		ev.Attributes = map[string]string{}
	}
	for field, name := range journaldAttributes {
		if name != "message" || !isRequest { // whose parts are attributes already
			setPresent(ev.Attributes, name, fields[field])
		}
	}
	if container {
		setPresent(ev.Attributes, "container.name", fields["CONTAINER_NAME"])
		setPresent(ev.Attributes, "container.image.name", fields["IMAGE_NAME"])
	}
	if n := parseUint[uint16](fields["SYSLOG_FACILITY"]); n != nil && int(*n) < len(syslogFacilities) {
		ev.Attributes["log.syslog.facility.name"] = syslogFacilities[*n]
	}
	if n := parseUint[uint16](fields["PRIORITY"]); n != nil && int(*n) < len(syslogSeverities) {
		ev.Attributes["log.syslog.severity.name"] = syslogSeverities[*n]
	}
	return ev, nil
}

// webMessage reads what web servers in containers, and Caddy as a service, write to the
// journal. Only a whole line of an access log is a request.
func webMessage(ev *schema.Event, text string) bool {
	parse := apacheAccess // knows the lines of nginx too
	if strings.HasPrefix(text, "{") {
		parse = caddyAccess
	}
	request, err := parse(envelope.Envelope{Raw: []byte(text)})
	if err != nil || request.SourceIP == nil { // other text can stand in front of a line
		return false
	}
	request.ProcessName = ev.ProcessName
	*ev = request
	return true
}

// authPrograms run with more rights than the user who started them, and journald
// notes that user. Those with true have messages that authMessage knows.
var authPrograms = map[string]bool{
	"sshd": true, "sshd-session": true, "sshd-auth": true, "sudo": true, "su": true,
	"pkexec": false, "polkit-agent-helper-1": false,
}

// journaldGenuine reports whether an entry about a login is from the program that it
// names. That name can be any text, so it has to fit what journald found out about the
// process. auth.log has only the name, so there any user can write as sshd.
func journaldGenuine(fields map[string]string, program string) bool {
	// These programs use syslog(3). The other ways also carry what containers and
	// services print, whoever wrote it.
	if fields["_TRANSPORT"] != "syslog" {
		return false
	}
	if fields["_UID"] == "0" {
		return true
	}
	if _, ok := authPrograms[program]; !ok {
		return false
	}
	// The path is missing if the process ended before journald looked at it. That is
	// normal for a forgery with logger, but wasn't seen with sudo and su.
	dir, name := path.Split(fields["_EXE"])
	system := strings.HasPrefix(dir, "/usr/") || strings.HasPrefix(dir, "/bin/") || strings.HasPrefix(dir, "/sbin/")
	return system && name == program
}

// journaldFields returns the fields with their texts. If the entry was cut or isn't
// valid JSON, it returns those before that place and false.
func journaldFields(raw []byte) (fields map[string]string, complete bool) {
	dec := jsontext.NewDecoder(bytes.NewReader(raw))
	if dec.PeekKind() != '{' {
		return nil, false
	}
	if _, err := dec.ReadToken(); err != nil {
		return nil, false
	}
	fields = map[string]string{}
	for dec.PeekKind() == '"' {
		token, err := dec.ReadToken()
		if err != nil {
			return fields, false
		}
		name := token.String()
		value, err := dec.ReadValue()
		if err != nil {
			return fields, false
		}
		fields[name] = journaldText(value)
	}
	if _, err := dec.ReadToken(); err != nil {
		return fields, false
	}
	_, err := dec.ReadToken()
	return fields, errors.Is(err, io.EOF)
}

// journaldText returns the text of a field. A text with control characters is a list
// of its bytes. Several fields of the same name are a list of texts, which become
// lines.
func journaldText(value jsontext.Value) string {
	var text []byte
	items := 0
	dec := jsontext.NewDecoder(bytes.NewReader(value))
	for {
		token, err := dec.ReadToken()
		if err != nil {
			return string(text)
		}
		kind, depth := token.Kind(), dec.StackDepth()
		if kind == '"' && depth == 1 || kind == '[' && depth == 2 {
			if items++; items > 1 {
				text = append(text, '\n')
			}
		}
		switch kind {
		case '"':
			text = append(text, token.String()...)
		case '0':
			if n, err := token.Uint(); err == nil && n <= math.MaxUint8 {
				text = append(text, byte(n))
			}
		}
	}
}
