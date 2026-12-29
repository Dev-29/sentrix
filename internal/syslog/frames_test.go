package syslog

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"
	"testing/iotest"

	"sentrix/internal/envelope"
)

// all reads a stream to its end. A message that is cut has the mark "✂" behind it.
func all(r io.Reader) (messages []string, err error) {
	f := newFrames(r)
	for {
		message, cut, err := f.next()
		if len(message) > 0 {
			if cut {
				message = append(message, "✂"...)
			}
			messages = append(messages, string(message))
		}
		if err != nil {
			return messages, err
		}
	}
}

func TestFrames(t *testing.T) {
	long := strings.Repeat("x", envelope.MaxRaw)
	broken := errors.New("connection reset")
	for _, tc := range []struct {
		name, in string
		want     []string
		err      error // how the stream ends; nil means io.EOF
	}{
		{"nothing", "", nil, nil},
		{"lines", "<13>a\n<13>b\n", []string{"<13>a", "<13>b"}, nil},
		{"last line without a newline", "<13>a\n<13>b", []string{"<13>a", "<13>b"}, nil},
		{"carriage returns stay", "<13>a\r\n", []string{"<13>a\r"}, nil},
		{"blank lines", "\n\r\n<13>a\n\n\r\n", []string{"<13>a"}, nil},
		{"NUL instead of a newline", "<13>a\x00<13>b\x00", []string{"<13>a", "<13>b"}, nil},
		{"both", "<13>a\x00\n<13>b\n\x00", []string{"<13>a", "<13>b"}, nil},
		{"line without a priority", "hello world\n", []string{"hello world"}, nil},
		{"a number inside a line stream", "<13>a\n5 <13>b\n", []string{"<13>a", "5 <13>b"}, nil},
		{"line that starts with a year", "2026-12-29T06:19:59Z fw app: x\n", []string{"2026-12-29T06:19:59Z fw app: x"}, nil},
		{"only digits", "123", []string{"123"}, nil},
		{"many digits", "123456789 a\n", []string{"123456789 a"}, nil},
		{"a leading zero", "05 hello\n", []string{"05 hello"}, nil},
		{"a leading space", " 5 hello\n", []string{" 5 hello"}, nil},
		{"longest line", long + "\n<13>b\n", []string{long, "<13>b"}, nil},
		{"line that is too long", long + "yz\n<13>b\n", []string{long + "✂", "<13>b"}, nil},

		{"counted", "5 <13>a5 <13>b", []string{"<13>a", "<13>b"}, nil},
		{"counted with newlines inside", "11 <13>a\n<13>b5 <13>c", []string{"<13>a\n<13>b", "<13>c"}, nil},
		{"counted newline at the end", "6 <13>a\n5 <13>b", []string{"<13>a\n", "<13>b"}, nil},
		{"uncounted newline between", "5 <13>a\n5 <13>b\r\n5 <13>c\n", []string{"<13>a", "<13>b", "<13>c"}, nil},
		{"counted bytes, not letters", "6 <13>é5 <13>b", []string{"<13>é", "<13>b"}, nil},
		{"longest counted", fmt.Sprintf("%d %s5 <13>b", len(long), long), []string{long, "<13>b"}, nil},
		{"counted and too long", fmt.Sprintf("%d %syz5 <13>b", len(long)+2, long), []string{long + "✂", "<13>b"}, nil},
		{"connection ends in a counted message", "20 <13>a", []string{"<13>a✂"}, io.ErrUnexpectedEOF},
		{"connection ends in a long message", fmt.Sprintf("%d %sy", len(long)+2, long), []string{long + "✂"}, io.ErrUnexpectedEOF},
		{"connection ends in a count", "5 <13>a12", []string{"<13>a"}, io.ErrUnexpectedEOF},
		{"count without a message", "5 ", nil, io.ErrUnexpectedEOF},
		{"wrong count", "5 <13>abc\n", []string{"<13>a"}, errFraming},
		{"no count", "5 <13>a <13>b", []string{"<13>a"}, errFraming},
		{"count of zero", "5 <13>a0 5 <13>b", []string{"<13>a"}, errFraming},
		{"count over the limit", "5 <13>a16777217 x", []string{"<13>a"}, errFraming},
		{"endless count", "5 <13>a" + strings.Repeat("9", 100), []string{"<13>a"}, errFraming},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.err == nil {
				tc.err = io.EOF
			}
			// The result must not depend on how the network cuts the stream.
			for name, wrap := range map[string]func(io.Reader) io.Reader{
				"whole": func(r io.Reader) io.Reader { return r }, "in halves": iotest.HalfReader, "by byte": iotest.OneByteReader,
				"end with data": iotest.DataErrReader,
			} {
				got, err := all(wrap(strings.NewReader(tc.in)))
				if !slices.Equal(got, tc.want) || err != tc.err { //nolint:errorlint // the exact error
					t.Errorf("%s: got %.80q and %v, want %.80q and %v", name, got, err, tc.want, tc.err)
				}
			}
		})
	}
	for in, want := range map[string][]string{
		"<13>a\n<13>b":  {"<13>a", "<13>b✂"}, // perhaps more of it was on the way
		"<13>a\n":       {"<13>a"},
		"5 <13>a9 <13>": {"<13>a", "<13>✂"},
		"":              nil,
	} {
		got, err := all(io.MultiReader(strings.NewReader(in), iotest.ErrReader(broken)))
		if !slices.Equal(got, want) || !errors.Is(err, broken) {
			t.Errorf("%q and a broken connection: got %q and %v, want %q", in, got, err, want)
		}
	}
}

// What a sender announces must not decide how much memory the server takes.
func TestFramesTakesNoMemoryForWhatDoesNotCome(t *testing.T) {
	allocated := testing.Benchmark(func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			_, _ = all(strings.NewReader("262144 x"))
		}
	}).AllocedBytesPerOp()
	if allocated > 64<<10 {
		t.Errorf("a message that never came took %d bytes", allocated)
	}
}

func FuzzFrames(f *testing.F) {
	for _, s := range []string{"<13>a\n<13>b\n", "5 <13>a5 <13>b", "5 <13>a\n12 <13>", "<13>a\x00<13>b", "16777216 x"} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, in []byte) {
		got, err := all(bytes.NewReader(in))
		again, errAgain := all(iotest.HalfReader(bytes.NewReader(in)))
		if !slices.Equal(got, again) || err != errAgain { //nolint:errorlint // the exact error
			t.Fatalf("got %q and %v, or in halves %q and %v", got, err, again, errAgain)
		}
		// Each message stands in the stream as it is, in the same order.
		rest := string(in)
		for _, m := range got {
			_, after, ok := strings.Cut(rest, strings.TrimSuffix(m, "✂"))
			if !ok {
				t.Fatalf("%q isn't in the stream any more", m)
			}
			rest = after
		}
	})
}
