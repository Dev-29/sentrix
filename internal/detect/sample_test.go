package detect

import (
	"strings"
	"testing"
)

func TestReadSample(t *testing.T) {
	events, err := ReadSample(strings.NewReader(`
{"source_type":"linux.auth","host.name":"web01","timezone":"Asia/Dubai","collected_at":"2026-12-29T08:00:00Z","raw":"Dec 29 12:00:00 web01 sshd[1]: message repeated 5 times: [ Failed password for root from 203.0.113.9 port 1 ssh2]","threat.match":true,"user.name":"other"}

{"@timestamp":"2026-12-29T10:00:00Z","event.id":"x","source.ip":"2001:db8::1","source.port":22,"attributes.a.b":7,"event.count":3}`))
	if err != nil || len(events) != 2 {
		t.Fatalf("got %d events, %v", len(events), err)
	}
	a, b := events[0], events[1]
	if a.EventID != "line-2" || a.EventCount != 5 || a.EventOutcome != "failure" || !a.ThreatMatch || a.UserName != "other" ||
		a.SourceIP.Unmap().String() != "203.0.113.9" || a.Timestamp.Format("15:04") != "08:00" || a.HostName != "web01" {
		t.Errorf("parsed event: %+v", a)
	}
	if b.EventID != "x" || b.SourceIP.String() != "2001:db8::1" || *b.SourcePort != 22 || b.Attributes["a.b"] != "7" || b.EventCount != 3 {
		t.Errorf("event from fields: %+v", b)
	}
}

func TestBadSamplesAreRefused(t *testing.T) {
	const at = `"@timestamp":"2026-12-29T10:00:00Z"`
	for line, want := range map[string]string{
		`{`:                                             "not a JSON object",
		`[1]`:                                           "not a JSON object",
		`{` + at + `,` + at + `}`:                       "each name once",
		`{"user.name":"a"}`:                             "no time",
		`{` + at + `,"user":"a"}`:                       `"user" isn't a field`,
		`{` + at + `,"attributes":{}}`:                  `"attributes" isn't a field`,
		`{` + at + `,"ingested_at":"x"}`:                `"ingested_at" isn't a field`,
		`{` + at + `,"source.ip":"x"}`:                  "not an IP address",
		`{` + at + `,"source.port":"22"}`:               "doesn't fit",
		`{` + at + `,"source.port":-1}`:                 "doesn't fit",
		`{` + at + `,"user.name":null}`:                 "doesn't fit",
		`{` + at + `,"attributes.a":[1]}`:               "want text",
		`{"source_type":"linux.auth","raw":"nonsense"}`: "doesn't understand raw",
	} {
		if _, err := ReadSample(strings.NewReader(line)); err == nil || !strings.Contains(err.Error(), "line 1: ") || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", line, err, want)
		}
	}
}
