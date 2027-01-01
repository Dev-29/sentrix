package parsers

import (
	"flag"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"sentrix/internal/envelope"
	"sentrix/internal/schema"
)

var update = flag.Bool("update", false, "rewrite the golden files; review the difference before committing it")

const samples = "../../../test/testdata/parsers"

// The lines in the .log files come from real programs, with changed addresses,
// host names and key fingerprints. The ones with ISO dates are from Debian 13
// (OpenSSH 10.0, sudo 1.9.16, su from util-linux), those with classic dates from
// Ubuntu 18.04 (OpenSSH 7.6, su from shadow). nginx was 1.30, Apache 2.4.72 and Caddy
// 2.11.9. The last four lines in apache_access.log were written by hand, and so were those in
// caddy_access.log from the first with X-Forwarded-For on. The lines in json.log were written by hand in the formats of common loggers. The first seven
// lines in syslog.log were sent by logger, Python and rsyslog, five others are
// examples from RFC 3164 and RFC 5424, and the rest were written by hand. In
// journald.log the entries with a cursor are from systemd 257 on Debian 13, where
// logger and a copy of it called sudo wrote the forged ones. The first five with a
// CONTAINER_NAME are from Docker 28.5, and the last five were written by hand. In
// audit.log, the events before 09:50 are from auditd 4.0 on Debian 13, with other names,
// and the rest were written by hand.
//
// None in windows.log was taken from a computer. The first five are the examples in
// Microsoft's documentation, in the form in which Windows writes XML. The rest were
// written by hand, with the names of the values from there, from the manifests of
// the providers and from a published event of Sysmon.
var golden = []struct{ file, sourceType, timezone string }{
	{"sshd", "linux.auth", "UTC"},
	{"sudo", "linux.auth", "UTC"},
	{"su", "linux.auth", "UTC"},
	{"nginx_access", "nginx.access", "UTC"},
	{"apache_access", "apache.access", "UTC"},
	{"caddy_access", "caddy.access", "UTC"},
	{"json", "json", "Asia/Dubai"},
	{"syslog", "syslog", "UTC"},
	{"journald", "journald", "UTC"},
	{"audit", "linux.audit", "UTC"},
	{"windows", "windows.eventlog", "UTC"},
}

func TestGolden(t *testing.T) {
	for _, g := range golden {
		t.Run(g.file, func(t *testing.T) {
			var out strings.Builder
			for _, line := range sampleLines(t, g.file) {
				ev, err := Parse(envelope.Envelope{
					SourceType: g.sourceType, Timezone: g.timezone, Raw: []byte(line),
					CollectedAt: time.Date(2026, 12, 29, 6, 20, 0, 0, time.UTC),
				})
				fmt.Fprintf(&out, "%s\n%s\n", line, describe(ev, err))
			}
			path := filepath.Join(samples, g.file+".golden")
			if *update {
				if err := os.WriteFile(path, []byte(out.String()), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			got, expected := strings.Split(out.String(), "\n"), strings.Split(string(want), "\n")
			for i := range max(len(got), len(expected)) {
				if i >= len(got) || i >= len(expected) || got[i] != expected[i] {
					t.Fatalf("%s differs from line %d on:\n got: %q\nwant: %q", path, i+1, got[min(i, len(got)):min(i+4, len(got))], expected[min(i, len(expected)):min(i+4, len(expected))])
				}
			}
		})
	}
}

func sampleLines(t testing.TB, file string) []string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(samples, file+".log"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	for i := range lines {
		lines[i] = strings.ReplaceAll(lines[i], "⏎", "\n") // an event with several lines
	}
	return lines
}

// describe lists every field that the parser has set, one per line.
func describe(ev schema.Event, err error) string {
	if err != nil {
		return "  error: " + err.Error() + "\n"
	}
	var b strings.Builder
	v := reflect.ValueOf(ev)
	for i, f := range schema.Fields {
		value := v.Field(i)
		if value.IsZero() {
			continue
		}
		if value.Kind() == reflect.Pointer {
			value = value.Elem()
		}
		switch x := value.Interface().(type) {
		case map[string]string:
			names := make([]string, 0, len(x))
			for name := range x {
				names = append(names, name)
			}
			slices.Sort(names)
			for _, name := range names {
				fmt.Fprintf(&b, "  attributes[%s] = %q\n", name, x[name])
			}
		case time.Time:
			fmt.Fprintf(&b, "  %s = %s\n", f.Name, x.Format(time.RFC3339Nano))
		case netip.Addr:
			fmt.Fprintf(&b, "  %s = %s\n", f.Name, x.Unmap())
		case string:
			fmt.Fprintf(&b, "  %s = %q\n", f.Name, x)
		default:
			fmt.Fprintf(&b, "  %s = %v\n", f.Name, x)
		}
	}
	return b.String()
}
