package input

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"sentrix/internal/envelope"
)

func tempLog(t *testing.T) (path string, write func(string)) {
	t.Helper()
	path = filepath.Join(t.TempDir(), "test.log")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	return path, func(s string) {
		t.Helper()
		if _, err := f.WriteString(s); err != nil {
			t.Fatal(err)
		}
	}
}

func open(t *testing.T, path string, offset int64) *File {
	t.Helper()
	f, err := OpenFile(path, offset)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	return f
}

func expect(t *testing.T, f *File, raw string, offset, end int64) {
	t.Helper()
	rec, ok, err := f.Next()
	if err != nil || !ok {
		t.Fatalf("Next = %v, %v; want %.40q", ok, err, raw)
	}
	if string(rec.Raw) != raw || rec.Offset != offset || rec.End != end {
		t.Fatalf("got %.40q at %d to %d, want %.40q at %d to %d", rec.Raw, rec.Offset, rec.End, raw, offset, end)
	}
}

func expectNothing(t *testing.T, f *File) {
	t.Helper()
	if rec, ok, err := f.Next(); ok || err != nil {
		t.Fatalf("Next = %.40q, %v, %v; want nothing yet", rec.Raw, ok, err)
	}
}

func TestReadsOnlyCompleteLines(t *testing.T) {
	path, write := tempLog(t)
	f := open(t, path, 0)
	expectNothing(t, f)
	write("first\nsec")
	expect(t, f, "first", 0, 6)
	expectNothing(t, f)
	write("ond")
	expectNothing(t, f)
	write("\r\n\n\xff\x00raw\n")
	expect(t, f, "second\r", 6, 14)
	expect(t, f, "", 14, 15)
	expect(t, f, "\xff\x00raw", 15, 21)
	expectNothing(t, f)

	// Reading again from a bookmark gives the same records.
	expect(t, open(t, path, 14), "", 14, 15)
}

// Invariant 5: an oversized line is cut and flagged, and the next one is intact.
func TestTruncatesOversizedLine(t *testing.T) {
	path, write := tempLog(t)
	f := open(t, path, 0)
	long := strings.Repeat("a", envelope.MaxRaw) + strings.Repeat("b", 100_000)
	write(long[:300_000])
	expectNothing(t, f)
	write(long[300_000:] + "\nnext\n")
	rec, ok, err := f.Next()
	if err != nil || !ok || !rec.Truncated || string(rec.Raw) != long[:envelope.MaxRaw] {
		t.Fatalf("got %d bytes, truncated=%v, %v, %v", len(rec.Raw), rec.Truncated, ok, err)
	}
	end := int64(len(long) + 1)
	if rec.End != end {
		t.Errorf("End = %d, want %d", rec.End, end)
	}
	expect(t, f, "next", end, end+5)

	write(strings.Repeat("c", envelope.MaxRaw) + "\n")
	if rec, ok, _ := f.Next(); !ok || rec.Truncated {
		t.Error("a line at exactly the limit was flagged as truncated")
	}
}

func TestDetectsShrunkFile(t *testing.T) {
	path, write := tempLog(t)
	write("one\ntwo\n")
	f := open(t, path, 0)
	expect(t, f, "one", 0, 4)
	expect(t, f, "two", 4, 8)
	if err := os.Truncate(path, 3); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.Next(); !errors.Is(err, ErrShrunk) {
		t.Errorf("error = %v, want ErrShrunk", err)
	}
	if _, _, err := open(t, path, 8).Next(); !errors.Is(err, ErrShrunk) {
		t.Errorf("after a restart: error = %v, want ErrShrunk", err)
	}
}
