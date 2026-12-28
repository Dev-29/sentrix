package buffer

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"go.etcd.io/bbolt"

	"sentrix/internal/envelope"
)

const source = "/var/log/auth.log"

func open(t *testing.T, dir string, limit int64) *Store {
	t.Helper()
	s, err := Open(dir, limit)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func mark(generation string, offset int64) Bookmark {
	return Bookmark{GenerationID: generation, FileID: FileID{Device: 1, Inode: 1<<63 + 1}, Offset: offset}
}

func offsets(t *testing.T, s *Store) map[string]int64 {
	t.Helper()
	marks, _, err := s.Bookmarks(source)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]int64{}
	for _, m := range marks {
		got[m.GenerationID] = m.Offset
	}
	return got
}

func TestBatchAndBookmarkSurviveReopening(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	s := open(t, dir, 1000)
	if _, known, err := s.Bookmarks(source); known || err != nil {
		t.Fatalf("a new source is known: %v, %v", known, err)
	}
	at := time.Now().UTC().Truncate(0)
	for i, body := range []string{"first", "second"} {
		if err := s.Append([]byte(body), at, source, mark("g", int64(i+1)*10)); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	s = open(t, dir, 1000)
	marks, known, err := s.Bookmarks(source)
	if err != nil || !known || len(marks) != 1 || marks[0].Offset != 20 || marks[0].FileID.Inode != 1<<63+1 {
		t.Errorf("bookmarks = %+v, %v, %v", marks, known, err)
	}
	if size, limit, last, err := s.Usage(); err != nil || size != 11 || limit != 1000 || !last.Equal(at) {
		t.Errorf("Usage = %d, %d, %s, %v", size, limit, last, err)
	}
	for _, want := range []string{"first", "second", ""} {
		id, body, err := s.Oldest()
		if err != nil || string(body) != want {
			t.Fatalf("oldest batch = %q, %v; want %q", body, err, want)
		}
		if want != "" {
			if err := s.Remove(id, nil); err != nil {
				t.Fatal(err)
			}
		}
	}
	if s.Bytes() != 0 {
		t.Errorf("%d bytes are left", s.Bytes())
	}
}

// Invariant 7: a full buffer takes neither the batch nor its bookmark.
func TestFullBufferChangesNothing(t *testing.T) {
	s := open(t, t.TempDir(), 10)
	if err := s.Append([]byte("12345678"), time.Now(), source, mark("g", 1)); err != nil {
		t.Fatal(err)
	}
	if err := s.Append([]byte("123"), time.Now(), source, mark("g", 2)); !errors.Is(err, ErrFull) {
		t.Fatalf("error = %v, want ErrFull", err)
	}
	if got := offsets(t, s); got["g"] != 1 || s.Bytes() != 8 {
		t.Errorf("bookmark at %d with %d bytes, want 1 and 8", got["g"], s.Bytes())
	}

	changed := s.Changed()
	id, _, err := s.Oldest()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Remove(id, nil); err != nil {
		t.Fatal(err)
	}
	select {
	case <-changed:
	default:
		t.Error("Remove didn't announce the free space")
	}
	if err := s.Append([]byte("123"), time.Now(), source, mark("g", 2)); err != nil {
		t.Error(err)
	}
}

// A failed transaction must leave neither the batch nor the bookmark.
func TestAppendIsAtomic(t *testing.T) {
	s := open(t, t.TempDir(), 1000)
	if err := s.Append([]byte("x"), time.Now(), source, mark("", 5)); err == nil { // bbolt refuses an empty key
		t.Fatal("want an error")
	}
	if _, body, err := s.Oldest(); body != nil || err != nil || s.Bytes() != 0 {
		t.Errorf("a batch was kept without its bookmark: %q, %v, %d bytes", body, err, s.Bytes())
	}

	// Two transactions, in whatever order, would leave a moment for a crash.
	last := func() (id int) {
		_ = s.db.View(func(tx *bbolt.Tx) error { id = tx.ID(); return nil })
		return id
	}
	before := last()
	if err := s.Append([]byte("x"), time.Now(), source, mark("g", 5)); err != nil {
		t.Fatal(err)
	}
	if n := last() - before; n != 1 {
		t.Errorf("Append used %d transactions, want 1", n)
	}
}

func TestRefusedEventsAreQuarantined(t *testing.T) {
	dir := t.TempDir()
	s := open(t, dir, 1000)
	if err := s.Append([]byte("batch"), time.Now(), source, mark("g", 1)); err != nil {
		t.Fatal(err)
	}
	bad := envelope.Envelope{EventID: "id", Raw: []byte("bad")}
	id, _, _ := s.Oldest()
	for range 2 { // the second time as after a crash
		if err := s.Remove(id, []envelope.Envelope{bad}); err != nil {
			t.Fatal(err)
		}
	}
	size := s.Bytes()
	if size == 0 {
		t.Error("quarantined events don't count towards the limit")
	}
	_ = s.Close()
	if s = open(t, dir, 1000); s.Bytes() != size {
		t.Errorf("%d bytes after reopening, want %d", s.Bytes(), size)
	}
}

func TestUpdateBookmarks(t *testing.T) {
	s := open(t, t.TempDir(), 1000)
	if err := s.UpdateBookmarks(source, nil, nil); err != nil {
		t.Fatal(err)
	}
	if _, known, _ := s.Bookmarks(source); !known {
		t.Error("the source isn't known after its first scan")
	}
	if err := s.UpdateBookmarks(source, []Bookmark{mark("a", 1), mark("b", 2)}, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateBookmarks(source, []Bookmark{mark("b", 3)}, []string{"a"}); err != nil {
		t.Fatal(err)
	}
	if got := offsets(t, s); len(got) != 1 || got["b"] != 3 {
		t.Errorf("bookmarks = %v", got)
	}
}

// After an outage the state file must not make every later write slower.
func TestDrainsAndRefills(t *testing.T) {
	s := open(t, t.TempDir(), 4<<20)
	body := []byte(strings.Repeat("x", 64<<10))
	var appended int
	for err := error(nil); err == nil; appended++ {
		err = s.Append(body, time.Now(), source, mark("g", int64(appended)))
		if err != nil && !errors.Is(err, ErrFull) {
			t.Fatal(err)
		}
	}
	var ids []uint64
	for {
		id, body, err := s.Oldest()
		if err != nil {
			t.Fatal(err)
		}
		if body == nil {
			break
		}
		ids = append(ids, id)
		if err := s.Remove(id, nil); err != nil {
			t.Fatal(err)
		}
	}
	if len(ids) != 64 || !slices.IsSorted(ids) || s.Bytes() != 0 {
		t.Errorf("drained %d batches, %d bytes are left", len(ids), s.Bytes())
	}
}

func TestStateFileIsPrivate(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no permission bits")
	}
	dir := filepath.Join(t.TempDir(), "state")
	open(t, dir, 1000)
	for path, want := range map[string]os.FileMode{dir: 0o700, filepath.Join(dir, "agent.db"): 0o600} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != want {
			t.Errorf("%s has mode %o, want %o", path, got, want)
		}
	}
}
