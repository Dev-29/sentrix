package input

import (
	"bytes"
	"fmt"
	"slices"
	"strings"
	"testing"

	"sentrix/internal/agent/buffer"
	"sentrix/internal/envelope"
)

func auditText(kind string, number int) string {
	return fmt.Sprintf(`type=%s msg=audit(1798710468.085:%d): pid=1`, kind, number)
}

// join passes lines to a Joiner and returns what comes out after each, with the numbers
// of the lines instead of their text.
func join(j *Joiner, lines ...string) (got []string) {
	numbers := map[string]string{}
	for i, line := range lines {
		numbers[line] = fmt.Sprint(i)
	}
	show := func(records []Record) string {
		var all []string
		for _, r := range records {
			var parts []string
			for part := range strings.SplitSeq(string(r.Raw), "\n") {
				parts = append(parts, numbers[part])
			}
			all = append(all, strings.Join(parts, "+"))
		}
		return strings.Join(all, " ")
	}
	for i, line := range lines {
		got = append(got, show(j.Add(Record{Offset: int64(i), Raw: []byte(line)}, buffer.Bookmark{Offset: int64(i)})))
	}
	return append(got, show(j.Flush()))
}

func TestJoiner(t *testing.T) {
	a := auditText
	for name, test := range map[string]struct {
		lines []string
		want  []string // after each line, and in the end
	}{
		"whole events": {
			[]string{a("SYSCALL", 1), a("CWD", 1), a("PROCTITLE", 1), a("SYSCALL", 2), a("PROCTITLE", 2)},
			[]string{"", "", "0+1+2", "", "3+4", ""},
		},
		"events of one line": {
			[]string{a("USER_START", 1), a("USER_END", 2), a("SYSCALL", 3), a("PROCTITLE", 3)},
			[]string{"", "0", "1", "2+3", ""},
		},
		"a line in front of the system call": {
			[]string{a("CONFIG_CHANGE", 1), a("SYSCALL", 1), a("PROCTITLE", 1)},
			[]string{"", "", "0+1+2", ""},
		},
		"mixed lines": {
			[]string{a("SYSCALL", 1), a("SYSCALL", 2), a("CWD", 1), a("USER_END", 3), a("PROCTITLE", 1), a("CWD", 2), a("PROCTITLE", 2)},
			[]string{"", "", "", "", "", "", "0+2+4 1+5+6 3", ""},
		},
		"the end is missing": {
			[]string{a("SYSCALL", 1), a("CWD", 1), a("USER_END", 2)},
			[]string{"", "", "", "0+1 2"},
		},
		"with the name of a host": {
			[]string{"node=web01 " + a("SYSCALL", 1), "node=web01 " + a("PROCTITLE", 1)},
			[]string{"", "0+1", ""},
		},
		"other text": {
			[]string{"one", "", "two " + a("SYSCALL", 1), a("SYSCALL", 1), "three", a("PROCTITLE", 1)},
			[]string{"", "0", "1", "2", "", "3+5 4", ""},
		},
	} {
		t.Run(name, func(t *testing.T) {
			if got := join(&Joiner{}, test.lines...); !slices.Equal(got, test.want) {
				t.Errorf("got  %q\nwant %q", got, test.want)
			}
		})
	}
}

// If an event never ends, the Joiner must neither keep everything nor cut lines.
func TestJoinerLimits(t *testing.T) {
	for name, test := range map[string]struct{ lines, length int }{"many lines": {3 * maxHeldLines, 80}, "long lines": {30, envelope.MaxRaw / 4}, "the longest": {5, envelope.MaxRaw}} {
		t.Run(name, func(t *testing.T) {
			j := &Joiner{}
			var in, out [][]byte
			take := func(records []Record) {
				if len(records) > maxHeldLines {
					t.Errorf("%d records at once", len(records))
				}
				for _, r := range records {
					if len(r.Raw) > envelope.MaxRaw || r.Truncated {
						t.Errorf("a record has %d bytes, truncated %v", len(r.Raw), r.Truncated)
					}
					out = append(out, bytes.Split(r.Raw, []byte("\n"))...)
				}
			}
			for i := range test.lines {
				line := []byte(auditText("SYSCALL", 1) + fmt.Sprint(" ", i, " "))
				line = append(line, bytes.Repeat([]byte("x"), test.length-len(line))...)
				in = append(in, bytes.Clone(line))
				take(j.Add(Record{Raw: line}, buffer.Bookmark{}))
				if j.lines > maxHeldLines || j.size > envelope.MaxRaw+1 {
					t.Errorf("%d lines with %d bytes are held back", j.lines, j.size)
				}
			}
			take(j.Flush())
			if !slices.EqualFunc(in, out, bytes.Equal) {
				t.Errorf("%d lines became %d", len(in), len(out))
			}
		})
	}
}

func TestJoinerBookmark(t *testing.T) {
	j := &Joiner{}
	at := func(offset int64) buffer.Bookmark { return buffer.Bookmark{Offset: offset} }
	for i, step := range []struct {
		line string
		want int64
	}{
		{auditText("SYSCALL", 1), 0},
		{auditText("SYSCALL", 2), 0},
		{auditText("PROCTITLE", 1), 0},
		{auditText("PROCTITLE", 2), 4},
		{auditText("USER_END", 3), 4},
		{auditText("USER_END", 4), 5},
	} {
		j.Add(Record{Raw: []byte(step.line)}, at(int64(i)))
		if got := j.Bookmark(at(int64(i + 1))); got.Offset != step.want {
			t.Errorf("after line %d the bookmark is at %d, want %d", i, got.Offset, step.want)
		}
	}
	if !j.Held(0) || j.Flush() == nil || j.Held(0) || j.Bookmark(at(9)).Offset != 9 {
		t.Error("something is held back after Flush")
	}
}

func TestNoJoiner(t *testing.T) {
	var j *Joiner
	line := Record{Offset: 7, Raw: []byte(auditText("SYSCALL", 1))}
	if got := j.Add(line, buffer.Bookmark{}); len(got) != 1 || got[0].Offset != 7 || j.Flush() != nil || j.Held(0) || j.Bookmark(buffer.Bookmark{Offset: 3}).Offset != 3 {
		t.Error("without a Joiner, every line is a record of its own")
	}
}
