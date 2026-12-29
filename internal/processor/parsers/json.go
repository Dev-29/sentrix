package parsers

import (
	"bytes"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	"sentrix/internal/envelope"
	"sentrix/internal/schema"
)

// Limits for one line of JSON or syslog. JSON names repeat for every nested value,
// so without them a small line could become a huge event.
const (
	maxAttributes    = 200
	maxAttributeName = 256
	maxJSONDepth     = 8 // deeper objects are kept as JSON text
)

// jsonColumns are the fields that a JSON line may set. The others, such as
// agent.id or threat.match, are for the SIEM to decide.
var jsonColumns = map[string]func(*schema.Event, string) bool{
	"event.category": func(ev *schema.Event, s string) bool { ev.EventCategory = s; return true },
	"event.action":   func(ev *schema.Event, s string) bool { ev.EventAction = s; return true },
	"event.outcome":  func(ev *schema.Event, s string) bool { ev.EventOutcome = s; return true },
	"user.name":      func(ev *schema.Event, s string) bool { ev.UserName = s; return true },
	"source.ip":      func(ev *schema.Event, s string) bool { ev.SourceIP = parseIP(s); return ev.SourceIP != nil },
	"source.port": func(ev *schema.Event, s string) bool {
		ev.SourcePort = parseUint[uint16](s)
		return ev.SourcePort != nil
	},
	"destination.ip": func(ev *schema.Event, s string) bool { ev.DestinationIP = parseIP(s); return ev.DestinationIP != nil },
	"destination.port": func(ev *schema.Event, s string) bool {
		ev.DestinationPort = parseUint[uint16](s)
		return ev.DestinationPort != nil
	},
	"process.name": func(ev *schema.Event, s string) bool { ev.ProcessName = s; return true },
	"process.pid": func(ev *schema.Event, s string) bool {
		ev.ProcessPID = parseUint[uint32](s)
		return ev.ProcessPID != nil
	},
	"process.executable":   func(ev *schema.Event, s string) bool { ev.ProcessExecutable = s; return true },
	"process.command_line": func(ev *schema.Event, s string) bool { ev.ProcessCommandLine = s; return true },
	"process.parent.name":  func(ev *schema.Event, s string) bool { ev.ProcessParentName = s; return true },
}

// jsonTimes are the names that a line's time may have, best first.
var jsonTimes = []string{"@timestamp", "timestamp", "time", "ts"}

// jsonLine parses one JSON object. Nested names are joined with dots, so
// {"user":{"name":"x"}} and {"user.name":"x"} mean the same. Values that have no
// column become attributes.
func jsonLine(e envelope.Envelope) (schema.Event, error) {
	r := jsonReader{
		// By default the decoder refuses duplicate names and invalid UTF-8.
		dec:   jsontext.NewDecoder(bytes.NewReader(e.Raw)),
		ev:    schema.Event{Attributes: map[string]string{}},
		seen:  map[string]bool{},
		times: map[string]jsontext.Value{},
	}
	if r.dec.PeekKind() != '{' {
		return schema.Event{}, errFormat
	}
	if err := r.object("", 1); err != nil {
		return schema.Event{}, errFormat // the decoder's own error can quote the line
	}
	if _, err := r.dec.ReadToken(); !errors.Is(err, io.EOF) {
		return schema.Event{}, fmt.Errorf("text after the object: %w", errFormat)
	}
	for _, name := range jsonTimes {
		value, ok := r.times[name]
		if !ok {
			continue
		}
		if r.ev.Timestamp.IsZero() {
			if r.ev.Timestamp = jsonTime(value, e.Timezone, e.CollectedAt); !r.ev.Timestamp.IsZero() {
				continue
			}
		}
		r.attribute(name, jsonText(value))
	}
	if r.ev.Timestamp.IsZero() && len(r.times) > 0 {
		r.ev.ParseStatus = schema.ParsePartial
	}
	return r.ev, nil
}

type jsonReader struct {
	dec   *jsontext.Decoder
	ev    schema.Event
	seen  map[string]bool
	times map[string]jsontext.Value
}

// object reads one object in the order of the line, so that the same line always
// gives the same event, even if it goes over a limit.
func (r *jsonReader) object(prefix string, depth int) error {
	if _, err := r.dec.ReadToken(); err != nil {
		return err
	}
	for r.dec.PeekKind() == '"' {
		token, err := r.dec.ReadToken()
		if err != nil {
			return err
		}
		name := prefix + token.String()
		if r.dec.PeekKind() == '{' && depth < maxJSONDepth && len(name) <= maxAttributeName {
			if err := r.object(name+".", depth+1); err != nil {
				return err
			}
			continue
		}
		value, err := r.dec.ReadValue()
		if err != nil {
			return err
		}
		if err := r.value(name, value); err != nil {
			return err
		}
	}
	_, err := r.dec.ReadToken()
	return err
}

func (r *jsonReader) value(name string, value jsontext.Value) error {
	if value.Kind() == 'n' {
		return nil
	}
	if len(name) > maxAttributeName {
		r.ev.ParseStatus = schema.ParsePartial
		return nil
	}
	// "a.b" and {"a":{"b"}} are the same name. Don't guess which value is meant.
	if r.seen[name] {
		return errFormat
	}
	r.seen[name] = true
	if slices.Contains(jsonTimes, name) {
		r.times[name] = value.Clone()
		return nil
	}
	text := jsonText(value)
	if setColumn, ok := jsonColumns[name]; ok {
		if value.Kind() != '[' && value.Kind() != '{' && setColumn(&r.ev, text) {
			return nil
		}
		r.ev.ParseStatus = schema.ParsePartial
	}
	r.attribute(name, text)
	return nil
}

func (r *jsonReader) attribute(name, text string) {
	if len(r.ev.Attributes) >= maxAttributes {
		r.ev.ParseStatus = schema.ParsePartial
		return
	}
	// The SIEM adds attributes of its own with these names.
	if strings.HasPrefix(name, schema.ThreatPrefix) || name == schema.SenderAttribute {
		name = "json." + name
	}
	r.ev.Attributes[name] = text
}

// jsonText returns the content of a string, and the JSON text of anything else.
func jsonText(value jsontext.Value) string {
	if value.Kind() == '"' {
		if text, err := jsontext.AppendUnquote(nil, value); err == nil {
			return string(text)
		}
	}
	return string(value)
}

// jsonTime reads a date with or without a zone, or the seconds, milliseconds,
// microseconds or nanoseconds since 1970. It returns the zero time for others.
func jsonTime(value jsontext.Value, timezone string, collectedAt time.Time) time.Time {
	text := jsonText(value)
	if n, err := strconv.ParseFloat(text, 64); err == nil {
		// 1e11 seconds is the year 5138, and 1e11 milliseconds is 1973. So for any
		// date a log can have, only the right unit gives a number below 1e11.
		for range 4 {
			if n >= 0 && n < 1e11 {
				seconds, fraction := math.Modf(n)
				return time.Unix(int64(seconds), int64(fraction*1e9)).UTC().Round(time.Microsecond)
			}
			n /= 1000
		}
		return time.Time{}
	}
	for _, layout := range []string{time.RFC3339, "2006-01-02T15:04:05Z0700", "2006-01-02 15:04:05Z07:00", "2006-01-02 15:04:05Z0700"} {
		if t, err := time.Parse(layout, text); err == nil {
			return t.UTC()
		}
	}
	for _, layout := range []string{"2006-01-02T15:04:05", "2006-01-02 15:04:05"} {
		clock, err := time.Parse(layout, text)
		if err != nil {
			continue
		}
		if loc, err := time.LoadLocation(timezone); err == nil {
			return localTime(clock, loc, collectedAt)
		}
	}
	return time.Time{}
}
