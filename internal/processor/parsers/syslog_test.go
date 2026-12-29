package parsers

import (
	"fmt"
	"maps"
	"strings"
	"testing"
	"time"

	"sentrix/internal/envelope"
	"sentrix/internal/schema"
)

func bySyslog(sourceType, raw string) envelope.Envelope {
	return envelope.Envelope{
		SourceType: sourceType, Timezone: "UTC", Raw: []byte(raw), CollectedAt: time.Date(2026, 12, 29, 6, 20, 0, 0, time.UTC),
	}
}

// withoutHeader removes what only an event that came by syslog has.
func withoutHeader(ev schema.Event) schema.Event {
	ev.Attributes = maps.Clone(ev.Attributes)
	maps.DeleteFunc(ev.Attributes, func(name, _ string) bool { return strings.HasPrefix(name, "log.syslog.") })
	if len(ev.Attributes) == 0 {
		ev.Attributes = nil
	}
	return ev
}

// A line means the same whether an agent reads it from a file or a device sends it.
func TestSyslogGivesTheSameEventAsAFile(t *testing.T) {
	compare := func(t *testing.T, sourceType, line, sent string) {
		t.Helper()
		want, err := Parse(bySyslog(sourceType, line))
		if err != nil {
			t.Fatalf("%q: %v", line, err)
		}
		got, err := ParseSyslog(bySyslog(sourceType, sent))
		if err != nil {
			t.Fatalf("%q: %v", sent, err)
		}
		if want.ProcessName == "" {
			want.ProcessName = "nginx" // the header adds it
		}
		if got.Attributes["log.syslog.facility.name"] != "authpriv" {
			t.Errorf("%q: attributes %v", sent, got.Attributes)
		}
		if g, w := describe(withoutHeader(got), nil), describe(withoutHeader(want), nil); g != w {
			t.Errorf("%q\n gave\n%s\n and from a file\n%s", sent, g, w)
		}
	}
	for _, file := range []string{"sshd", "sudo", "su"} {
		t.Run(file, func(t *testing.T) {
			compared := 0
			for _, line := range sampleLines(t, file) {
				m := syslogLine.FindStringSubmatch(line)
				if m == nil {
					continue
				}
				compared++
				compare(t, "linux.auth", line, "<86>"+line)
				compare(t, "linux.auth", line, "<86>"+line+"\n")
				at, err := syslogTime(m[1], "UTC", time.Date(2026, 12, 29, 6, 20, 0, 0, time.UTC))
				if err != nil {
					t.Fatal(err)
				}
				pid := m[3]
				if pid == "" {
					pid = "-"
				}
				header := fmt.Sprintf("<86>1 %s web01 %s %s - ", at.Format(time.RFC3339Nano), m[2], pid)
				compare(t, "linux.auth", line, header+"- "+m[4])
				compare(t, "linux.auth", line, header+"-  "+m[4]) // as rsyslog does
				compare(t, "linux.auth", line, header+`[x@1 a="b"] `+"\ufeff"+m[4])
			}
			if compared < 5 {
				t.Errorf("compared only %d lines", compared)
			}
		})
	}
	for file, sourceType := range map[string]string{"nginx_access": "nginx.access", "json": "json"} {
		t.Run(file, func(t *testing.T) {
			for _, line := range sampleLines(t, file) {
				if ev, err := Parse(bySyslog(sourceType, line)); err != nil || ev.Timestamp.IsZero() {
					continue // the header would add the time
				}
				compare(t, sourceType, line, "<86>Dec 29 06:19:59 web01 nginx: "+line)
				compare(t, sourceType, line, "<86>1 2026-12-29T06:19:59Z web01 nginx - - - "+line)
			}
		})
	}
}

func TestParseSyslogKeepsTheHeader(t *testing.T) {
	const time164 = "2026-12-29T06:19:59Z"
	for _, tc := range []struct {
		name, sourceType, raw string
		status                string
		program, at, host     string
	}{
		{"unknown message of sshd", "linux.auth", "<38>Dec 29 06:19:59 fw sshd[1]: something new", schema.ParsePartial, "sshd", time164, "fw"},
		{"message that isn't JSON", "json", "<14>Dec 29 06:19:59 fw app: plain text", schema.ParsePartial, "app", time164, "fw"},
		{"JSON without a time", "json", `<14>Dec 29 06:19:59 fw app: {"message":"x"}`, "", "app", time164, "fw"},
		{"JSON behind a priority only", "json", `<14>{"message":"x"}`, "", "", "", ""},
		{"JSON without any header", "json", `{"message":"x"}`, "", "", "", ""},
		{"nginx without a host", "nginx.access", "<14>Dec 29 06:19:59 nginx: broken", schema.ParsePartial, "nginx", time164, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ev, err := ParseSyslog(bySyslog(tc.sourceType, tc.raw))
			if err != nil {
				t.Fatal(err)
			}
			at := ""
			if !ev.Timestamp.IsZero() {
				at = ev.Timestamp.Format(time.RFC3339Nano)
			}
			if ev.ParseStatus != tc.status || ev.ProcessName != tc.program || at != tc.at || ev.Attributes["log.syslog.hostname"] != tc.host {
				t.Errorf("got\n%s", describe(ev, nil))
			}
		})
	}
	for sourceType, raw := range map[string]string{
		"syslog": "no header", "json": "no header", "nginx.access": "", "linux.auth": "<38>", "other": "<14>Dec 29 06:19:59 fw app: x",
	} {
		if ev, err := ParseSyslog(bySyslog(sourceType, raw)); err == nil && ev.ParseStatus != schema.ParsePartial {
			t.Errorf("%s: %q was understood as\n%s", sourceType, raw, describe(ev, nil))
		}
	}
}

// Only the SIEM knows who sent an event. The message can't say it.
func TestSyslogCannotForgeTheSender(t *testing.T) {
	for raw, sourceType := range map[string]string{
		`<14>Dec 29 06:19:59 fw app: {"log.source.address":"192.0.2.1"}`:           "json",
		`<14>Dec 29 06:19:59 fw app: {"log":{"source":{"address":"192.0.2.1"}}}`:   "json",
		`<14>1 2026-12-29T06:19:59Z fw app - - [log source.address="192.0.2.1"] x`: "syslog",
	} {
		ev, err := ParseSyslog(bySyslog(sourceType, raw))
		if err != nil {
			t.Fatal(err)
		}
		if got, ok := ev.Attributes[schema.SenderAttribute]; ok {
			t.Errorf("%s: the message set the sender to %s", sourceType, got)
		}
		if len(ev.Attributes) < 4 {
			t.Errorf("%s: what the message claims should be kept under another name: %v", sourceType, ev.Attributes)
		}
	}
}

func TestSyslogLimitsAttributes(t *testing.T) {
	raw := "<14>1 2026-12-29T06:19:59Z fw app - - [x"
	for i := range 2 * maxAttributes {
		raw += fmt.Sprintf(` p%d="v"`, i)
	}
	ev, err := ParseSyslog(bySyslog("syslog", raw+"] the message"))
	if err != nil || ev.ParseStatus != schema.ParsePartial || len(ev.Attributes) > maxAttributes || len(ev.Attributes) < 10 {
		t.Errorf("%d attributes, status %q, %v", len(ev.Attributes), ev.ParseStatus, err)
	}
}
