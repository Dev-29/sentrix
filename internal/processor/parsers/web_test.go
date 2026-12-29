package parsers

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"sentrix/internal/envelope"
	"sentrix/internal/schema"
)

func parse(t *testing.T, sourceType, raw string) schema.Event {
	t.Helper()
	ev, err := Parse(envelope.Envelope{SourceType: sourceType, Timezone: "Europe/Berlin", CollectedAt: collected, Raw: []byte(raw)})
	if err != nil {
		t.Fatalf("%.200q: %v", raw, err)
	}
	return ev
}

func rejected(t *testing.T, sourceType string, lines map[string]string) {
	t.Helper()
	for name, raw := range lines {
		if ev, err := Parse(envelope.Envelope{SourceType: sourceType, Timezone: "UTC", CollectedAt: collected, Raw: []byte(raw)}); err == nil {
			t.Errorf("%s: parsed as %+v", name, ev)
		}
	}
}

func TestNginxAccess(t *testing.T) {
	ev := parse(t, "nginx.access", `2001:db8::7 - a [27/Dec/2026:00:00:00 +0000] b [28/Dec/2026:20:41:07 +0400] `+
		`"GET /?a=1?b HTTP/1.1" 404 - "-" "\xff" "198.51.100.1"`+"\r")
	if got, want := outlineOf(ev), (outline{"", "web", "failure", "a [27/Dec/2026:00:00:00 +0000] b", "", "2001:db8::7"}); got != want {
		t.Errorf("got %+v, want %+v", got, want)
	}
	if !ev.Timestamp.Equal(time.Date(2026, 12, 28, 16, 41, 7, 0, time.UTC)) || ev.Attributes["url.query"] != "a=1?b" {
		t.Errorf("time %s, attributes %q", ev.Timestamp, ev.Attributes)
	}
	const rest = ` [28/Dec/2026:20:41:07 +0400] "GET / HTTP/1.1" 200 3 "-" "x"`
	rejected(t, "nginx.access", map[string]string{
		"empty":                   "",
		"unescaped quote":         `203.0.113.9 - -` + rest[:len(rest)-1] + `" 1 "y"`,
		"no time":                 `203.0.113.9 - - "GET / HTTP/1.1" 200 3`,
		"impossible time":         `203.0.113.9 - -` + strings.Replace(rest, "28/Dec", "32/Dec", 1),
		"status isn't a number":   `203.0.113.9 - -` + strings.Replace(rest, "200", "2x0", 1),
		"another line at the end": `203.0.113.9 - -` + rest + "\n203.0.113.9 - -" + rest,
	})
}

func TestJSON(t *testing.T) {
	t.Run("limits", func(t *testing.T) {
		var b strings.Builder
		b.WriteString(`{"user.name":"alice"`)
		for i := range 1000 {
			fmt.Fprintf(&b, `,"k%d":%d`, i, i)
		}
		ev := parse(t, "json", b.String()+"}")
		if len(ev.Attributes) != maxJSONAttributes || ev.Attributes["k199"] != "199" || ev.ParseStatus != schema.ParsePartial || ev.UserName != "alice" {
			t.Errorf("%d attributes, status %q, user %q", len(ev.Attributes), ev.ParseStatus, ev.UserName)
		}
		// 100 KB of name in front of 10,000 values would become 1 GB.
		ev = parse(t, "json", `{"`+strings.Repeat("n", 100_000)+`":{"a":1},"b":1}`)
		if len(ev.Attributes) != 1 || ev.ParseStatus != schema.ParsePartial {
			t.Errorf("long name: %d attributes, status %q", len(ev.Attributes), ev.ParseStatus)
		}
		deep := strings.Repeat(`{"a":`, 9000) + "1" + strings.Repeat("}", 9000)
		ev = parse(t, "json", deep)
		if text := ev.Attributes["a.a.a.a.a.a.a.a"]; len(ev.Attributes) != 1 || len(text) != len(deep)-8*len(`{"a":}`) || ev.ParseStatus != "" {
			t.Errorf("deep nesting: attributes %.300q", ev.Attributes)
		}
	})
	t.Run("the SIEM's own fields", func(t *testing.T) {
		ev := parse(t, "json", `{"event":{"id":"x","count":1000000},"agent.id":"victim","host.name":"victim","raw":"x","ingested_at":"x","timestamp_suspect":true,`+
			`"threat.match":true,"threat.feed":"x","asset.criticality":"low","source.geo.country":"XX","source.asn":1,"truncated":true,"parse_status":"failed"}`)
		attributes := len(ev.Attributes)
		ev.Attributes = nil
		if d := describe(ev, nil); d != "" || attributes != 14 {
			t.Errorf("a line set these fields (and %d attributes):\n%s", attributes, d)
		}
	})
	t.Run("values keep their bytes", func(t *testing.T) {
		ev := parse(t, "json", `{"user.name":"a\nb\u0000\u001b[2J","message":"line 1\nline 2","n":1e400,"list":[1, {"a":null}],"none":null,"":"no name"}`)
		if ev.UserName != "a\nb\x00\x1b[2J" || ev.Attributes["message"] != "line 1\nline 2" || ev.Attributes["n"] != "1e400" ||
			ev.Attributes["list"] != `[1, {"a":null}]` || ev.Attributes[""] != "no name" || len(ev.Attributes) != 4 {
			t.Errorf("user %q, attributes %q", ev.UserName, ev.Attributes)
		}
	})
	rejected(t, "json", map[string]string{
		"empty":                   "",
		"not an object":           `["a"]`,
		"cut off":                 `{"a":1,"b":`,
		"text at the end":         `{"a":1} x`,
		"two objects":             `{"a":1}{"b":2}`,
		"a name twice":            `{"user.name":"alice","user.name":"bob"}`,
		"a name twice, nested":    `{"user.name":"alice","user":{"name":"bob"}}`,
		"invalid UTF-8":           "{\"a\":\"\xff\"}",
		"unescaped newline":       "{\"a\":\"x\ny\"}",
		"invalid UTF-8 in a name": "{\"\xff\":1}",
	})
}

func TestJSONTime(t *testing.T) {
	for value, want := range map[string]string{
		`"2026-12-28T16:41:07Z"`:         "2026-12-28T16:41:07Z",
		`"2026-12-28T20:41:07.25+04:00"`: "2026-12-28T16:41:07.25Z",
		`"2026-12-28T20:41:07.25+0400"`:  "2026-12-28T16:41:07.25Z",
		`"2026-12-28 16:41:07Z"`:         "2026-12-28T16:41:07Z",
		`"2026-12-28 17:41:07,125"`:      "2026-12-28T16:41:07.125Z", // no zone: the log's own, Berlin
		`"2026-10-25T02:30:00"`:          "2026-10-25T01:30:00Z",     // repeated hour, collected later
		`1798476067`:                     "2026-12-28T16:41:07Z",
		`1798476067.123`:                 "2026-12-28T16:41:07.123Z",
		`1798476067123`:                  "2026-12-28T16:41:07.123Z",
		`1798476067123456`:               "2026-12-28T16:41:07.123456Z",
		`1798476067123456789`:            "2026-12-28T16:41:07.123457Z",
		`"1798476067"`:                   "2026-12-28T16:41:07Z",
		`"yesterday"`:                    "0001-01-01T00:00:00Z",
		`"NaN"`:                          "0001-01-01T00:00:00Z",
		`-1`:                             "0001-01-01T00:00:00Z",
		`1e300`:                          "0001-01-01T00:00:00Z",
		`true`:                           "0001-01-01T00:00:00Z",
		`["2026-12-28T16:41:07Z"]`:       "0001-01-01T00:00:00Z",
	} {
		ev := parse(t, "json", `{"time":`+value+`}`)
		if got := ev.Timestamp.Format(time.RFC3339Nano); got != want {
			t.Errorf("%s = %s, want %s", value, got, want)
		}
		if _, kept := ev.Attributes["time"]; kept != ev.Timestamp.IsZero() || (ev.ParseStatus == schema.ParsePartial) != kept {
			t.Errorf("%s: kept as an attribute: %v, status %q", value, kept, ev.ParseStatus)
		}
	}
}
