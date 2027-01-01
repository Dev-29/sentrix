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

// Quotes, brackets and names from the client can't change what the other parts are.
func TestApacheAccess(t *testing.T) {
	const at, rest = `[01/Jan/2027:10:00:00 +0000]`, ` "GET /a HTTP/1.1" 200 3`
	for line, want := range map[string]string{ // site, address, user, method, path, agent
		`203.0.113.9 - - ` + at + rest:                                "|203.0.113.9||GET|/a|",
		`shop.example:80 203.0.113.9 - bob ` + at + rest + ` "-" "x"`: "shop.example|203.0.113.9|bob|GET|/a|x",
		`2001:db8::7 - a b ` + at + rest:                              "|2001:db8::7|a b|GET|/a|",
		`203.0.113.9 - x\" ` + at + `\" ` + at + rest:                 `|203.0.113.9|x\" ` + at + `\"|GET|/a|`,
		`203.0.113.9 - - ` + at + rest + ` "-" "x\" \"y\\"`:           `|203.0.113.9||GET|/a|x\" \"y\\`,
		`203.0.113.9 - - ` + at + ` "GET /a\" 200 3 HTTP/1.1" 404 3`:  `|203.0.113.9||GET|/a\" 200 3|`,
	} {
		ev := parse(t, "apache.access", line)
		a := ev.Attributes
		if got := strings.Join([]string{a["url.domain"], ev.SourceIP.Unmap().String(), ev.UserName, a["http.request.method"], a["url.path"], a["user_agent.original"]}, "|"); got != want {
			t.Errorf("%s\n got %s\nwant %s", line, got, want)
		}
	}
	rejected(t, "apache.access", map[string]string{
		"empty":                   "",
		"only a site":             "shop.example:80 ",
		"unescaped quote":         `203.0.113.9 - - ` + at + rest + ` "-" "x" y"`,
		"backslash at the end":    `203.0.113.9 - - ` + at + rest + ` "-" "x\"`,
		"another line at the end": `203.0.113.9 - - ` + at + rest + "\n203.0.113.9 - - " + at + rest,
	})
}

// Docker and the unit of Caddy can't be forged, but any user can write the other fields.
func TestWebServersInTheJournal(t *testing.T) {
	const (
		line   = `203.0.113.9 - - [01/Jan/2027:10:00:00 +0000] \"GET /a HTTP/1.1\" 200 3`
		caddy  = `{\"ts\":1,\"logger\":\"http.log.access\",\"request\":{\"remote_ip\":\"203.0.113.9\",\"method\":\"GET\",\"uri\":\"/a\"},\"status\":200}`
		docker = `"_UID":"0","_TRANSPORT":"journal","CONTAINER_NAME":"shop"`
	)
	for name, tc := range map[string]struct {
		fields, message string
		request         bool
	}{
		"container":                    {docker, line, true},
		"Caddy in a container":         {docker, caddy, true},
		"Caddy as a service":           {`"_UID":"996","_TRANSPORT":"stdout","_SYSTEMD_UNIT":"caddy.service"`, caddy, true},
		"another user":                 {strings.Replace(docker, `"0"`, `"1000"`, 1), line, false},
		"a service that prints it":     {`"_UID":"0","_TRANSPORT":"stdout","CONTAINER_NAME":"shop"`, line, false},
		"another unit":                 {`"_UID":"996","_TRANSPORT":"stdout","_SYSTEMD_UNIT":"app.service"`, caddy, false},
		"text before it":               {docker, "saw " + line, false},
		"text after it":                {docker, line + " x", false},
		"another message in JSON":      {docker, `{\"status\":200}`, false},
		"another program that is root": {`"_UID":"0","_TRANSPORT":"journal"`, line, false},
	} {
		ev := parse(t, "journald", `{`+tc.fields+`,"__REALTIME_TIMESTAMP":"1798797600000001","MESSAGE":"`+tc.message+`"}`)
		if got := ev.EventCategory == web; got != tc.request {
			t.Errorf("%s: a request = %v, want %v", name, got, tc.request)
		}
		// The journal's own time counts, and the text isn't stored twice.
		if _, kept := ev.Attributes["message"]; kept == tc.request || ev.Timestamp.UnixMicro() != 1798797600000001 || (ev.SourceIP != nil) != tc.request {
			t.Errorf("%s: %s", name, describe(ev, nil))
		}
	}
}

func TestDecodedAddress(t *testing.T) {
	for address, want := range map[string]string{
		"/a?b=c":                                  "/a?b=c",
		"/a+b?c+d=e%2Bf":                          "/a+b?c d=e+f", // a plus is a blank only behind the question mark
		"/%75nion?q=%27%20OR%201%3D1":             "/union?q=' OR 1=1",
		"/?q=%2527":                               "/?q='",
		"/?q=%25252527":                           "/?q=%27", // after three times it ends
		"/?q=UNION/**/SELECT":                     "/?q=UNION SELECT",
		"/?q=UNION/*x*/SELECT/*y*/1":              "/?q=UNION SELECT 1 x y",
		"/?q=/*<script>*/":                        "/?q= <script>", // nothing can hide in a comment
		"/?q=/*!50000UNION*/+SELECT":              "/?q= UNION SELECT",
		"/?q=UNION--%0aSELECT%23x%0a1":            "/?q=UNION SELECT 1 x",
		"/?q=UNION%0d%0a%09%00SELECT%a0":          "/?q=UNION SELECT\xa0",
		"/?q=/*open":                              "/?q=/*open",
		"/a/*/b":                                  "/a/*/b",
		"/100%?a=%zz%4":                           "/100%?a=%zz%4",
		"/%c3%a4%ff":                              "/ä\xff",
		"/%2e%2e%2f%2e%2e/etc/passwd":             "/../../etc/passwd",
		"/x?q=" + strings.Repeat("%25", 5) + "41": "/x?q=%%%%A",
	} {
		if got := decodedAddress(address); got != want {
			t.Errorf("%q: got %q, want %q", address, got, want)
		}
	}
}

func FuzzDecodedAddress(f *testing.F) {
	for _, s := range []string{"/?q=UNION/*x*/SELECT%2527", "/a+b?c+d--%0a", "%23%0a/*!1*/", "%2f**%2f", "#0\n0"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, address string) {
		got := decodedAddress(address)
		if len(got) > len(address) {
			t.Errorf("%q became longer: %q", address, got)
		}
		for i := range len(got) {
			if got[i] < ' ' || got[i] == 0x7f {
				t.Errorf("%q has a control character", got)
			}
		}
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
		if len(ev.Attributes) != maxAttributes || ev.Attributes["k199"] != "199" || ev.ParseStatus != schema.ParsePartial || ev.UserName != "alice" {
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
