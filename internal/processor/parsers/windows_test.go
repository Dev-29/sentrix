package parsers

import (
	"fmt"
	"strings"
	"testing"

	"sentrix/internal/envelope"
	"sentrix/internal/schema"
)

func windowsSample(t testing.TB, content string) schema.Event {
	t.Helper()
	raw := `<Event><System><EventID>7</EventID><TimeCreated SystemTime='2026-12-30T10:00:00Z'/></System>` + content + `</Event>`
	ev, err := Parse(envelope.Envelope{SourceType: "windows.eventlog", Raw: []byte(raw)})
	if err != nil {
		t.Fatal(err)
	}
	return ev
}

func TestWindowsValues(t *testing.T) {
	ev := windowsSample(t, "<EventData><Data Name='Script'>line 1\r\nline 2\n\n</Data><Data Name='Empty'/><Data Name='None'>-</Data>"+
		"<Data Name='References'>&#xE9;&#233;&#x10;&#16;&#xD800;&#99999999999;&#9;</Data><Data>a</Data><Data Name='Bold'>x<b>y</b>z</Data></EventData><UserData><A><B><C>deep</C></B><D>d</D></A></UserData><RenderingInfo><Message>m</Message></RenderingInfo>")
	want := map[string]string{
		"winlog.event_id":              "7",
		"winlog.event_data.Script":     "line 1\nline 2\n\n", // XML has no carriage returns
		"winlog.event_data.param1":     "a",
		"winlog.event_data.References": "éé\ufffd\ufffd\ufffd\ufffd\t",
		"winlog.event_data.b":          "y",
		"winlog.user_data.C":           "deep",
		"winlog.user_data.D":           "d",
	}
	if fmt.Sprint(ev.Attributes) != fmt.Sprint(want) || ev.ParseStatus != "" {
		t.Errorf("status %q, attributes %q\nwant %q", ev.ParseStatus, ev.Attributes, want)
	}
}

func TestWindowsLimits(t *testing.T) {
	var many strings.Builder
	for i := range 300 {
		fmt.Fprintf(&many, "<Data Name='n%d'>x</Data>", i)
	}
	for name, c := range map[string]struct {
		content string
		partial bool
		kept    int // attributes, with the event's ID
	}{
		"few":           {"<EventData><Data Name='a'>x</Data></EventData>", false, 2},
		"longest name":  {"<EventData><Data Name='" + strings.Repeat("n", 256-len(windowsEventData)) + "'>x</Data></EventData>", false, 2},
		"name too long": {"<EventData><Data Name='" + strings.Repeat("n", 257-len(windowsEventData)) + "'>x</Data><Data Name='a'>x</Data></EventData>", true, 2},
		"many":          {"<EventData>" + many.String() + "</EventData>", true, maxAttributes},
		"nested":        {"<UserData>" + strings.Repeat("<a>", 20_000) + strings.Repeat("</a>", 20_000) + "</UserData>", false, 1},
	} {
		ev := windowsSample(t, c.content)
		if (ev.ParseStatus == schema.ParsePartial) != c.partial || len(ev.Attributes) != c.kept {
			t.Errorf("%s: status %q, %d attributes", name, ev.ParseStatus, len(ev.Attributes))
		}
	}
}

func BenchmarkWindows(b *testing.B) {
	e := envelope.Envelope{SourceType: "windows.eventlog", Raw: []byte(sampleLines(b, "windows")[0])}
	for b.Loop() {
		if _, err := Parse(e); err != nil {
			b.Fatal(err)
		}
	}
}
