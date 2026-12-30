package eventlog

import (
	"strings"
	"testing"
	"time"

	"sentrix/internal/envelope"
)

func TestNewEvent(t *testing.T) {
	const start = `<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='P'/><EventID>1102</EventID>`
	when := time.Date(2026, 12, 30, 10, 0, 0, 123_456_700, time.UTC)
	for name, c := range map[string]struct {
		xml    string
		number uint64
		time   time.Time
	}{
		"Windows 10":      {start + `<TimeCreated SystemTime='2026-12-30T10:00:00.1234567Z'/><EventRecordID>77</EventRecordID></System></Event>`, 77, when},
		"nine digits":     {start + `<TimeCreated SystemTime='2026-12-30T10:00:00.123456700Z'/><EventRecordID>77</EventRecordID></System></Event>`, 77, when},
		"double quotes":   {start + `<TimeCreated SystemTime="2026-12-30T10:00:00.1234567Z"/><EventRecordID>77</EventRecordID></System></Event>`, 77, when},
		"no time":         {start + `<TimeCreated/><EventRecordID>77</EventRecordID></System></Event>`, 77, time.Time{}},
		"no number":       {start + `<TimeCreated SystemTime='2026-12-30T10:00:00.1234567Z'/></System></Event>`, 0, when},
		"number too long": {start + `<EventRecordID>99999999999999999999</EventRecordID></System></Event>`, 0, time.Time{}},
		"text of the author": {start + `<TimeCreated SystemTime='2026-12-30T10:00:00.1234567Z'/><EventRecordID>77</EventRecordID></System><EventData><Data>` +
			`<TimeCreated SystemTime='2001-01-01T00:00:00Z'/><EventRecordID>1</EventRecordID></Data></EventData></Event>`, 77, when},
	} {
		e := NewEvent(c.xml, "mark")
		if e.Number != c.number || !e.Time.Equal(c.time) || e.Bookmark != "mark" || string(e.XML) != c.xml || e.Truncated {
			t.Errorf("%s: number %d, time %s, bookmark %q, truncated %t", name, e.Number, e.Time, e.Bookmark, e.Truncated)
		}
	}
	long := start + `<EventRecordID>77</EventRecordID></System><EventData><Data>` + strings.Repeat("x", envelope.MaxRaw)
	if e := NewEvent(long, ""); e.Number != 77 || !e.Truncated || string(e.XML) != long[:envelope.MaxRaw] {
		t.Errorf("a long event: number %d, %d bytes, truncated %t", e.Number, len(e.XML), e.Truncated)
	}
}
