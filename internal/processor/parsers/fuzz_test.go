package parsers

import (
	"reflect"
	"testing"
	"time"

	"sentrix/internal/envelope"
	"sentrix/internal/schema"
)

func FuzzSSHD(f *testing.F)   { fuzzMessage(f, "sshd") }
func FuzzSudo(f *testing.F)   { fuzzMessage(f, "sudo") }
func FuzzSu(f *testing.F)     { fuzzMessage(f, "su") }
func FuzzNginx(f *testing.F)  { fuzzLine(f, "nginx_access", "nginx.access") }
func FuzzApache(f *testing.F) { fuzzLine(f, "apache_access", "apache.access") }
func FuzzCaddy(f *testing.F)  { fuzzLine(f, "caddy_access", "caddy.access") }
func FuzzJSON(f *testing.F)   { fuzzLine(f, "json", "json") }

func FuzzJournald(f *testing.F) { fuzzLine(f, "journald", "journald") }
func FuzzWindows(f *testing.F)  { fuzzLine(f, "windows", "windows.eventlog") }
func FuzzAudit(f *testing.F)    { fuzzLine(f, "audit", "linux.audit") }

// FuzzSyslog gives each parser what stands behind a syslog header. Both the header and
// the message can have attributes.
func FuzzSyslog(f *testing.F) {
	for file, sourceType := range map[string]string{"syslog": "syslog", "sshd": "linux.auth", "nginx_access": "nginx.access", "json": "json"} {
		for _, line := range sampleLines(f, file) {
			f.Add(sourceType, []byte(line), "Europe/Berlin", int64(1_798_524_862))
			if file != "syslog" {
				f.Add(sourceType, []byte("<14>1 2026-12-29T06:19:59Z web01 app 7 - - "+line), "UTC", int64(1_798_524_862))
			}
		}
	}
	f.Fuzz(func(t *testing.T, sourceType string, raw []byte, timezone string, collectedAt int64) {
		checkParser(t, ParseSyslog, 2*maxAttributes, sourceType, raw, timezone, collectedAt)
	})
}

// fuzzMessage changes whole lines, and also only the message behind a valid
// header. Otherwise most inputs would already fail at the header.
func fuzzMessage(f *testing.F, program string) {
	for _, line := range sampleLines(f, program) {
		if m := syslogLine.FindStringSubmatch(line); m != nil {
			f.Add([]byte(m[4]), true, "Europe/Berlin", int64(1_798_524_862))
		}
		f.Add([]byte(line), false, "UTC", int64(1_798_675_200))
	}
	f.Fuzz(func(t *testing.T, raw []byte, headerAdded bool, timezone string, collectedAt int64) {
		if headerAdded {
			raw = append([]byte("Dec 31 23:59:59 web01 "+program+"[811]: "), raw...)
		}
		checkParser(t, Parse, maxAttributes, "linux.auth", raw, timezone, collectedAt)
	})
}

func fuzzLine(f *testing.F, file, sourceType string) {
	for _, line := range sampleLines(f, file) {
		f.Add([]byte(line), "Europe/Berlin", int64(1_798_524_862))
	}
	f.Fuzz(func(t *testing.T, raw []byte, timezone string, collectedAt int64) {
		checkParser(t, Parse, maxAttributes, sourceType, raw, timezone, collectedAt)
	})
}

// checkParser fails if a parser crashes, or breaks a promise that holds for any
// input.
func checkParser(t *testing.T, parse parser, mostAttributes int, sourceType string, raw []byte, timezone string, collectedAt int64) {
	// The gateway accepts any time that JSON can hold, which is years 0 to 9999.
	const firstYear, lastYear = -62_167_219_200, 253_402_300_799
	if collectedAt < firstYear || collectedAt > lastYear || len(raw) > envelope.MaxRaw {
		t.Skip()
	}
	e := envelope.Envelope{SourceType: sourceType, Timezone: timezone, CollectedAt: time.Unix(collectedAt, 0).UTC(), Raw: raw}
	original := string(raw)
	ev, err := parse(e)
	if string(e.Raw) != original {
		t.Fatal("the parser changed the raw line")
	}
	again, errAgain := parse(e)
	if !reflect.DeepEqual(ev, again) || (err == nil) != (errAgain == nil) {
		t.Fatalf("the same line gave two results:\n%s\n%s", describe(ev, err), describe(again, errAgain))
	}
	if err != nil {
		return
	}
	if ev.ParseStatus != "" && ev.ParseStatus != schema.ParsePartial {
		t.Errorf("status %q", ev.ParseStatus)
	}
	size := 0
	for name, value := range ev.Attributes {
		size += len(name) + len(value)
	}
	if limit := 4*len(raw) + 2*maxAttributes*maxAttributeName; size > limit || len(ev.Attributes) > mostAttributes {
		t.Errorf("%d bytes of input became %d attributes with %d bytes", len(raw), len(ev.Attributes), size)
	}
	// Only the SIEM may set these. The rest is described by schema.Fields.
	siem := schema.Event{
		EventID: ev.EventID, AgentID: ev.AgentID, HostName: ev.HostName, SourceType: ev.SourceType, Raw: ev.Raw,
		CollectedAt: ev.CollectedAt, ReceivedAt: ev.ReceivedAt, IngestedAt: ev.IngestedAt, TimestampSuspect: ev.TimestampSuspect,
		SourceGeoCountry: ev.SourceGeoCountry, SourceASN: ev.SourceASN, AssetCriticality: ev.AssetCriticality, ThreatMatch: ev.ThreatMatch,
		Truncated: ev.Truncated,
	}
	if !reflect.DeepEqual(siem, schema.Event{}) {
		t.Errorf("the line set a field that belongs to the SIEM:\n%s", describe(ev, nil))
	}
	if ev.ThreatMatch || ev.Attributes[schema.ThreatPrefix+"feed"] != "" {
		t.Error("the line forged a threat match")
	}
	if ev.Attributes[schema.SenderAttribute] != "" {
		t.Error("the line forged the address of the sender")
	}
}
