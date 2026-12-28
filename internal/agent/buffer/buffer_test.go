package buffer

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestBookmarkSurvivesReopening(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	first, err := s.Bookmark("/var/log/auth.log")
	if err != nil {
		t.Fatal(err)
	}
	if first.GenerationID == "" || first.Offset != 0 {
		t.Fatalf("new bookmark = %+v", first)
	}
	if other, err := s.Bookmark("/var/log/other.log"); err != nil || other.GenerationID == first.GenerationID {
		t.Errorf("two sources share a generation: %+v, %v", other, err)
	}
	// Nothing was saved explicitly: the generation must be on disk already.
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if s, err = Open(dir); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	again, err := s.Bookmark("/var/log/auth.log")
	if err != nil || again != first {
		t.Errorf("after reopening: %+v, %v; want %+v", again, err, first)
	}
	again.Offset = 42
	if err := s.Save("/var/log/auth.log", again); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Bookmark("/var/log/auth.log"); err != nil || got != again {
		t.Errorf("after saving: %+v, %v; want %+v", got, err, again)
	}
}

func TestStateFileIsPrivate(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no permission bits")
	}
	dir := filepath.Join(t.TempDir(), "state")
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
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
