package input

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"sentrix/internal/agent/buffer"
	"sentrix/internal/envelope"
)

func tempLog(t *testing.T) (path string, write func(string)) {
	t.Helper()
	path = filepath.Join(t.TempDir(), "test.log")
	write = func(s string) {
		t.Helper()
		// Not left open: Windows would refuse to rename it.
		f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		_, err = f.WriteString(s)
		if err := errors.Join(err, f.Close()); err != nil {
			t.Fatal(err)
		}
	}
	write("")
	return path, write
}

// start returns a bookmark for the beginning of the file at path.
func start(t *testing.T, path string) buffer.Bookmark {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	id, err := pathID(path, info)
	if err != nil {
		t.Fatal(err)
	}
	return buffer.Bookmark{GenerationID: "g", FileID: id}
}

func open(t *testing.T, path string, mark buffer.Bookmark) *File {
	t.Helper()
	f, err := Open(path, mark)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	return f
}

func expect(t *testing.T, f *File, raw string, offset int64) {
	t.Helper()
	rec, ok, err := f.Next()
	if err != nil || !ok {
		t.Fatalf("Next = %v, %v; want %.40q", ok, err, raw)
	}
	if string(rec.Raw) != raw || rec.Offset != offset {
		t.Fatalf("got %.40q at %d, want %.40q at %d", rec.Raw, rec.Offset, raw, offset)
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
	f := open(t, path, start(t, path))
	expectNothing(t, f)
	write("first\nsec")
	expect(t, f, "first", 0)
	expectNothing(t, f)
	write("ond")
	expectNothing(t, f)
	write("\r\n\n\xff\x00raw\n")
	expect(t, f, "second\r", 6)
	mark := f.Bookmark()
	expect(t, f, "", 14)
	expect(t, f, "\xff\x00raw", 15)
	expectNothing(t, f)
	if _, ok := f.Rest(); ok {
		t.Error("Rest returned something after a complete line")
	}

	// Reading again from a bookmark gives the same records.
	expect(t, open(t, path, mark), "", 14)

	write("unfinished")
	expectNothing(t, f)
	if rec, ok := f.Rest(); !ok || string(rec.Raw) != "unfinished" || rec.Offset != 21 {
		t.Errorf("Rest = %+v, %v", rec, ok)
	}
	if got := f.Bookmark().Offset; got != 31 {
		t.Errorf("offset after Rest = %d, want 31", got)
	}
}

// A bookmark taken after any line must lead back to the same place, whatever the
// line lengths are compared with the fingerprint and the read size.
func TestEveryBookmarkResumes(t *testing.T) {
	path, write := tempLog(t)
	var lines []string
	for i, n := range []int{0, 1, 100, 154, 1, 255, 256, 257, 5000, chunkSize - 1, chunkSize, chunkSize + 1, 3 * chunkSize, 7} {
		lines = append(lines, strings.Repeat(string(rune('a'+i)), n))
	}
	write(strings.Join(lines, "\n") + "\n")
	f := open(t, path, start(t, path))
	var offset int64
	for i, line := range lines {
		expect(t, f, line, offset)
		offset += int64(len(line)) + 1
		mark := f.Bookmark()
		if mark.Offset != offset || mark.FingerprintSize != min(256, offset) {
			t.Fatalf("bookmark after line %d = %+v", i, mark)
		}
		again := open(t, path, mark)
		if again.Bookmark().Offset != offset || string(again.Bookmark().Fingerprint) != string(mark.Fingerprint) {
			t.Errorf("bookmark changed by reopening after line %d", i)
		}
		if i+1 < len(lines) {
			expect(t, again, lines[i+1], offset)
		} else {
			expectNothing(t, again)
		}
	}
	end, err := End(path, start(t, path))
	if err != nil || end.Offset != offset || string(end.Fingerprint) != string(f.Bookmark().Fingerprint) {
		t.Errorf("End = %+v, %v; want %+v", end, err, f.Bookmark())
	}
}

// Invariant 5: an oversized line is cut and flagged, and the next one is intact.
func TestTruncatesOversizedLine(t *testing.T) {
	path, write := tempLog(t)
	f := open(t, path, start(t, path))
	long := strings.Repeat("a", envelope.MaxRaw) + strings.Repeat("b", 100_000)
	write(long[:300_000])
	expectNothing(t, f)
	write(long[300_000:] + "\nnext\n")
	rec, ok, err := f.Next()
	if err != nil || !ok || !rec.Truncated || string(rec.Raw) != long[:envelope.MaxRaw] {
		t.Fatalf("got %d bytes, truncated=%v, %v, %v", len(rec.Raw), rec.Truncated, ok, err)
	}
	open(t, path, f.Bookmark())
	expect(t, f, "next", int64(len(long)+1))

	write(strings.Repeat("c", envelope.MaxRaw) + "\n")
	if rec, ok, _ := f.Next(); !ok || rec.Truncated {
		t.Error("a line at exactly the limit was flagged as truncated")
	}
}

func TestDetectsTruncation(t *testing.T) {
	header := strings.Repeat("same header ", 40) + "\n" // longer than the fingerprint
	for name, tc := range map[string]struct{ before, after string }{
		"emptied":                     {"one\ntwo\n", ""},
		"shorter":                     {"one\ntwo\n", "x\n"},
		"longer":                      {"one\ntwo\n", "three\nfour\nfive\n"},
		"longer with the same header": {header + "one\n", header + "two\nthree\n"},
	} {
		t.Run(name, func(t *testing.T) {
			path, write := tempLog(t)
			write(tc.before)
			f := open(t, path, start(t, path))
			for range strings.Count(tc.before, "\n") {
				if _, ok, err := f.Next(); !ok || err != nil {
					t.Fatal(ok, err)
				}
			}
			if f.Unread() {
				t.Error("Unread before the truncation")
			}
			mark := f.Bookmark()
			if err := os.Truncate(path, 0); err != nil {
				t.Fatal(err)
			}
			write(tc.after)
			if _, ok, err := f.Next(); ok || !errors.Is(err, ErrTruncated) {
				t.Errorf("Next = %v, %v; want ErrTruncated", ok, err)
			}
			if _, err := Open(path, mark); !errors.Is(err, ErrChanged) {
				t.Errorf("after a restart: error = %v, want ErrChanged", err)
			}
		})
	}
}

func TestReplacedAndIdle(t *testing.T) {
	path, write := tempLog(t)
	write("one\n")
	f := open(t, path, start(t, path))
	expect(t, f, "one", 0)
	check := func(want bool, when string) {
		t.Helper()
		if got, err := f.Replaced(path); got != want || err != nil {
			t.Errorf("%s: Replaced = %v, %v; want %v", when, got, err, want)
		}
	}
	check(false, "unchanged")
	if err := os.Rename(path, path+".1"); err != nil {
		t.Fatal(err)
	}
	check(false, "renamed, but nothing took its place")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	check(true, "a new file exists")

	if f.Idle(time.Hour) || !f.Idle(0) {
		t.Error("Idle is wrong for a file that was just written")
	}
	old := time.Now().Add(-2 * time.Hour)
	if err := os.Chtimes(path+".1", old, old); err != nil {
		t.Fatal(err)
	}
	expectNothing(t, f)
	if !f.Idle(time.Hour) {
		t.Error("Idle is false for a file that is two hours old")
	}
}

func TestOpenNoticesAnotherFile(t *testing.T) {
	path, write := tempLog(t)
	write("one\n")
	mark := start(t, path)
	if err := os.Rename(path, path+".1"); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(path, mark); !errors.Is(err, ErrMoved) {
		t.Errorf("nothing at the path: error = %v, want ErrMoved", err)
	}
	if err := os.WriteFile(path, []byte("one\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(path, mark); !errors.Is(err, ErrMoved) {
		t.Errorf("another file at the path: error = %v, want ErrMoved", err)
	}
}

func TestOpenRefusesSpecialFiles(t *testing.T) {
	dir := t.TempDir()
	info, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := pathID(dir, info) // on Windows this fails already
	if _, err := Open(dir, buffer.Bookmark{GenerationID: "g", FileID: id}); err == nil {
		t.Error("a directory was opened as a log")
	}
}
