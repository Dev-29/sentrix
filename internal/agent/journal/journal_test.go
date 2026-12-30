package journal

import (
	"bufio"
	"bytes"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"reflect"
	"strings"
	"testing"

	"sentrix/internal/envelope"
)

func read(t testing.TB, lines string) []Entry {
	t.Helper()
	r := &Reader{in: bufio.NewReader(strings.NewReader(lines))}
	var entries []Entry
	for {
		e, err := r.Next()
		if cap(r.buf) > 4*manyBytes { // journald accepts 32 MB from any user
			t.Fatalf("a buffer of %d bytes", cap(r.buf))
		}
		if errors.Is(err, io.EOF) {
			return entries
		}
		if err != nil {
			t.Fatal(err)
		}
		entries = append(entries, e)
	}
}

// Invariant 3: journalctl prints the fields in another order each time, but the
// same entry has to give the same raw text.
func TestSameEntrySameRaw(t *testing.T) {
	fields := []string{
		`"__CURSOR":"s=1acd;i=4a;b=c38a;m=574;t=663;x=58e0"`, `"_UID":"0"`, `"_PID":"7"`, `"PRIORITY":"6"`, `"LIST":["a, b","}",null,[1,2]]`,
		`"MESSAGE":"quote \" comma , brace } bracket ] backslash \\"`, `"EMPTY":""`, `"BYTES":[98,97,255]`, `"NOTHING":null`, `"FAKE":"\",\"__CURSOR\":\"s=9\""`,
	}
	const want = `{"EMPTY":"","_PID":"7","_UID":"0","NOTHING":null,"PRIORITY":"6","BYTES":[98,97,255],"LIST":["a, b","}",null,[1,2]],` +
		`"FAKE":"\",\"__CURSOR\":\"s=9\"","__CURSOR":"s=1acd;i=4a;b=c38a;m=574;t=663;x=58e0","MESSAGE":"quote \" comma , brace } bracket ] backslash \\"}`
	for range 50 {
		rand.Shuffle(len(fields), func(i, j int) { fields[i], fields[j] = fields[j], fields[i] })
		line := "{" + strings.Join(fields, ",") + "}\n"
		got := read(t, line+line)
		if len(got) != 2 || !reflect.DeepEqual(got[0], got[1]) {
			t.Fatalf("the second entry differs: %+v", got)
		}
		if e := got[0]; string(e.Raw) != want || e.Cursor != "s=1acd;i=4a;b=c38a;m=574;t=663;x=58e0" || e.Truncated {
			t.Fatalf("got  %s\nwant %s\n%+v", e.Raw, want, e)
		}
	}
}

// Invariants 5 and 6: a cut entry is flagged, and keeps everything but its longest
// fields, wherever they stand.
func TestLongEntries(t *testing.T) {
	const small = `"__CURSOR":"s=1;i=2","_UID":"0","_COMM":"sshd"`
	long := func(name string, n int) string { return `"` + name + `":"` + strings.Repeat("x", n) + `"` }
	for name, c := range map[string]struct {
		fields    []string
		truncated bool
		contains  string
	}{
		"one long field":           {[]string{small, long("MESSAGE", 200_000)}, false, `"MESSAGE":"xxx`},
		"just too long":            {[]string{small, long("MESSAGE", envelope.MaxRaw)}, true, `"MESSAGE":"xxx`},
		"long field first":         {[]string{long("A", 40_000_000), small, `"MESSAGE":"hello"`}, true, `"MESSAGE":"hello"`},
		"long list":                {[]string{`"A":[` + strings.Repeat("255,", 5_000_000) + `1]`, small, `"MESSAGE":"hello"`}, true, `"MESSAGE":"hello"`},
		"two that don't fit":       {[]string{long("A", 200_000), long("B", 100_000), small}, true, `"B":"xxx`},
		"many long fields":         {[]string{strings.Repeat(long("A", 300_000)+",", 100) + small, `"MESSAGE":"hello"`}, true, `"MESSAGE":"hello"`},
		"message after them":       {[]string{strings.Repeat(long("A", 300_000)+",", 5) + small, long("MESSAGE", 2000)}, true, `"MESSAGE":"xxx`},
		"too long between escapes": {[]string{small, `"MESSAGE":"` + strings.Repeat(`\"`, envelope.MaxRaw) + `"`}, true, `"MESSAGE":"\"`},
	} {
		t.Run(name, func(t *testing.T) {
			next := `{"__CURSOR":"s=1;i=3"}`
			got := read(t, "{"+strings.Join(c.fields, ",")+"}\n"+next+"\n")
			if len(got) != 2 || string(got[1].Raw) != next || got[1].Truncated {
				t.Fatalf("%d entries, the entry after it is damaged", len(got))
			}
			e := got[0]
			raw := string(e.Raw)
			if e.Cursor != "s=1;i=2" || e.Truncated != c.truncated || len(raw) > envelope.MaxRaw {
				t.Errorf("cursor %q, truncated %v, %d bytes", e.Cursor, e.Truncated, len(raw))
			}
			for _, want := range append(strings.Split(small, ","), c.contains) {
				if !strings.Contains(raw, want) {
					t.Errorf("%s is missing in %.300s", want, raw)
				}
			}
			// A cut entry is the beginning of an object, and nothing follows the cut.
			dec := jsontext.NewDecoder(bytes.NewReader(e.Raw))
			err := error(nil)
			for err == nil {
				_, err = dec.ReadToken()
			}
			if want := map[bool]error{false: io.EOF, true: io.ErrUnexpectedEOF}[c.truncated]; !errors.Is(err, want) {
				t.Errorf("reading it ends with %v, want %v", err, want)
			}
		})
	}
}

// Whatever comes, the entries after it are read, and the end of the output never
// makes half an entry.
func TestOtherLines(t *testing.T) {
	const good = `{"MESSAGE":"x","__CURSOR":"s=1;i=3"}`
	tooMany := `{"__CURSOR":"s=1;i=2"`
	for i := range mostFields + 10 {
		tooMany += fmt.Sprintf(`,"F%d":"1"`, i)
	}
	for _, bad := range []string{
		"", "-- No entries --", "{", "}", "]]]]", `"`, `\`, `{}`, `{"MESSAGE":"no cursor"}`, `{"__CURSOR":""}`, `{"__CURSOR":["s=1"]}`,
		`{"__CURSOR":"--file=/etc/passwd"}`, `{"__CURSOR":"s=1;i=2","MESSAGE":"cut`, `{"__CURSOR":"s=1;i=2"`, `[{"__CURSOR":"s=1;i=2"}]`, `x{"__CURSOR":"s=1;i=2"}`, "\x00\xff", tooMany + "}",
	} {
		got := read(t, bad+"\n"+good+"\n"+good[:20])
		if len(got) != 2 || got[0].Cursor != "" || got[0].Raw != nil || string(got[1].Raw) != good {
			t.Errorf("%.80q gave %+v", bad, got)
		}
	}
}

func TestMissed(t *testing.T) {
	for _, c := range []struct {
		last, next string
		missed     uint64
		known      bool
	}{
		{"s=1a;i=9;b=2", "s=1a;i=a;b=2", 0, true},
		{"s=1a;i=9;b=2", "s=1a;i=a;b=3", 0, true}, // after a reboot
		{"s=1a;i=9;b=2", "s=1a;i=10;b=2", 6, true},
		{"s=1a;i=10;b=2", "s=1a;i=9;b=2", 0, true},
		{"s=1a;i=9;b=2", "s=1a;i=9;b=2", 0, true},
		{"s=1a;i=9;b=2", "s=1b;i=a;b=2", 0, false},
		{"s=1a", "s=1a;i=a", 0, false},
		{"", "s=1a;i=a", 0, false},
		{"s=1a;i=9", "s=1a;i=fffffffffffffffff", 0, false},
	} {
		if missed, known := Missed(c.last, c.next); missed != c.missed || known != c.known {
			t.Errorf("from %s to %s: %d, %v", c.last, c.next, missed, known)
		}
	}
}

func BenchmarkNext(b *testing.B) {
	line := `{"__CURSOR":"s=1acda85431ee469da4bc58d7d09bcd6f;i=47;b=c38aac1057a445feb0547eec3ac18e66;m=574bb1e4e;t=663ca126f621c;x=58e0c663991b68e4"`
	for i := range 25 {
		line += fmt.Sprintf(`,"_FIELD_%d":"%s"`, i, strings.Repeat("value ", i%8))
	}
	text := strings.NewReader(line + "}\n")
	r := &Reader{in: bufio.NewReader(text)}
	b.SetBytes(int64(len(line)))
	for b.Loop() {
		text.Reset(line + "}\n")
		r.in.Reset(text)
		if e, err := r.Next(); err != nil || e.Cursor == "" {
			b.Fatal(e, err)
		}
	}
}
