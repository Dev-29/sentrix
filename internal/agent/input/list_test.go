package input

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
)

func TestIsRotated(t *testing.T) {
	for _, tc := range []struct {
		base, name string
		want       bool
	}{
		{"auth.log", "auth.log.1", true},
		{"auth.log", "auth.log.12", true},
		{"auth.log", "auth.log-20261228", true},
		{"auth.log", "auth.log-20261228-1735400000", true},
		{"auth.log", "auth.log.2026-12-28", true},
		{"auth.log", "auth-20261228.log", true},
		{"auth.log", "auth-2026-12-28T10.log", true},
		{"syslog", "syslog.1", true},
		{"syslog", "syslog-20261228", true},
		{"auth.log", "auth.log", false},
		{"auth.log", "auth.log.1.gz", false},
		{"auth.log", "auth.log-20261228.zst", false},
		{"auth.log", "auth.log.bak", false},
		{"auth.log", "auth.log.swp", false},
		{"auth.log", "auth.log1", false},
		{"worker.log", "worker-2.log", false},
		{"app.log", "app-error.log", false},
		{"syslog", "syslog2", false},
		{"auth.log", "daemon.log.1", false},
	} {
		if got := isRotated(tc.base, tc.name); got != tc.want {
			t.Errorf("isRotated(%q, %q) = %v", tc.base, tc.name, got)
		}
	}
}

func names(t *testing.T, path string) (all []string, current string) {
	t.Helper()
	files, err := List(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		all = append(all, filepath.Base(f.Path))
		if f.Current {
			current += filepath.Base(f.Path)
		}
	}
	return all, current
}

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestList(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "a.log")
	if all, _ := names(t, path); all != nil {
		t.Errorf("an empty directory holds %v", all)
	}
	write(t, path+".1", "old")
	write(t, path, "new")
	write(t, filepath.Join(dir, "other"), "x")
	if err := os.Mkdir(path+".2", 0o700); err != nil {
		t.Fatal(err)
	}
	if all, current := names(t, path); !slices.Equal(all, []string{"a.log", "a.log.1", "other"}) || current != "a.log" {
		t.Errorf("files = %v, current = %q", all, current)
	}
	if _, err := List(filepath.Join(dir, "missing", "a.log")); err == nil {
		t.Error("want an error for a missing directory")
	}
}

// Whoever can write to the log directory must not be able to make the agent
// read, and send away, a file they have no access to.
func TestListIgnoresLinkedSiblings(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating links needs a privilege on Windows")
	}
	secret := filepath.Join(t.TempDir(), "shadow")
	write(t, secret, "root:secret\n")
	path := filepath.Join(t.TempDir(), "a.log")
	write(t, path, "x")
	if err := os.Symlink(secret, path+".1"); err != nil {
		t.Fatal(err)
	}
	if all, _ := names(t, path); !slices.Equal(all, []string{"a.log"}) {
		t.Errorf("files = %v", all)
	}
}

func TestListFollowsTheConfiguredLink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating links needs a privilege on Windows")
	}
	data := t.TempDir()
	link := filepath.Join(t.TempDir(), "link.log")
	if err := os.Symlink(filepath.Join(data, "a.log"), link); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(data, "a.log.1"), "old")
	// The target is missing for a moment while it is rotated.
	if all, current := names(t, link); !slices.Equal(all, []string{"a.log.1"}) || current != "" {
		t.Errorf("without the target: files = %v, current = %q", all, current)
	}
	write(t, filepath.Join(data, "a.log"), "new")
	if all, current := names(t, link); !slices.Equal(all, []string{"a.log", "a.log.1"}) || current != "a.log" {
		t.Errorf("files = %v, current = %q", all, current)
	}
}

func TestSameStart(t *testing.T) {
	dir := t.TempDir()
	file := func(name, content string) Found {
		path := filepath.Join(dir, name)
		write(t, path, content)
		return Found{Path: path, ID: start(t, path).FileID, Size: int64(len(content))}
	}
	log := file("log", "one\ntwo\n")
	for _, tc := range []struct {
		content string
		want    bool
	}{{"one\ntwo\n", true}, {"one\n", true}, {"one\ntwo\nthree\n", true}, {"two\n", false}, {"", false}} {
		if got, err := SameStart(log, file("other", tc.content)); got != tc.want || err != nil {
			t.Errorf("SameStart with %q = %v, %v", tc.content, got, err)
		}
	}
}
