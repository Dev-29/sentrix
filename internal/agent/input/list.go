package input

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"sentrix/internal/agent/buffer"
)

// Found is a file in the directory of a followed log.
type Found struct {
	Path     string
	ID       buffer.FileID
	Size     int64
	Modified time.Time
	Current  bool // it is at the followed path
	Rotated  bool // its name is the followed one plus a number or date
}

var errUnstable = errors.New("the directory keeps changing")

// List returns every regular file in the directory of path, each file once. The
// file at path is among them if it exists, even if path is a symbolic link to
// another directory.
func List(path string) ([]Found, error) {
	// A rename during the listing can hide a file that was there all the time.
	// Two equal listings in a row rule that out.
	previous, err := list(path)
	if err != nil {
		return nil, err
	}
	for range 20 {
		next, err := list(path)
		if err != nil {
			return nil, err
		}
		if slices.EqualFunc(previous, next, func(a, b Found) bool {
			return a.Path == b.Path && a.ID == b.ID && a.Current == b.Current
		}) {
			return next, nil
		}
		previous = next
	}
	return nil, errUnstable
}

func list(path string) ([]Found, error) {
	path, err := resolve(path)
	if err != nil {
		return nil, err
	}
	dir, base := filepath.Split(path)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var files []Found
	seen := map[buffer.FileID]int{}
	for _, entry := range entries {
		// Info doesn't follow links, and only regular files are accepted: whoever
		// can write to the directory could otherwise point the agent at any file.
		info, err := entry.Info()
		if errors.Is(err, os.ErrNotExist) || err == nil && !info.Mode().IsRegular() {
			continue
		}
		if err != nil {
			return nil, err
		}
		found := Found{
			Path: filepath.Join(dir, entry.Name()), Size: info.Size(), Modified: info.ModTime(),
			Current: entry.Name() == base, Rotated: isRotated(base, entry.Name()),
		}
		if found.ID, err = pathID(found.Path, info); err != nil {
			if found.Current && !errors.Is(err, os.ErrNotExist) {
				return nil, err
			}
			continue // on Windows another program may have locked the file
		}
		if i, ok := seen[found.ID]; !ok {
			seen[found.ID] = len(files)
			files = append(files, found)
		} else if found.Current {
			files[i] = found // a hard link to the same file
		}
	}
	return files, nil
}

// resolve follows path if it is a symbolic link. Unlike filepath.EvalSymlinks it
// works while the target is missing, as it is for a moment during rotation.
func resolve(path string) (string, error) {
	for range 40 {
		target, err := os.Readlink(path)
		if err != nil {
			return path, nil //nolint:nilerr // not a link, or nothing there
		}
		if !filepath.IsAbs(target) {
			target = filepath.Dir(path) + string(filepath.Separator) + target
		}
		path = target
	}
	return "", errors.New("too many symbolic links")
}

var (
	numbered = regexp.MustCompile(`^[-._][0-9][-0-9._:TZ]*$`)
	dated    = regexp.MustCompile(`^[-._]20[0-9]{2}[-._]?[0-9]{2}[-._]?[0-9]{2}[-0-9._:TZ]*$`)
)

// isRotated recognises auth.log.1, auth.log-20261228 and auth-20261228.log as
// former versions of auth.log. Compressed files don't match.
func isRotated(base, name string) bool {
	if rest, ok := strings.CutPrefix(name, base); ok && numbered.MatchString(rest) {
		return true
	}
	ext := filepath.Ext(base)
	rest, ok := strings.CutPrefix(name, strings.TrimSuffix(base, ext))
	if !ok || ext == "" {
		return false
	}
	// Without a full date this could be another log, such as worker-2.log.
	rest, ok = strings.CutSuffix(rest, ext)
	return ok && dated.MatchString(rest)
}

// SameStart reports whether the smaller of two files looks like a copy of the
// beginning of the other. It compares up to 64 KB.
func SameStart(a, b Found) (bool, error) {
	n := min(a.Size, b.Size, chunkSize)
	if n == 0 {
		return false, nil
	}
	var starts [2][]byte
	for i, found := range []Found{a, b} {
		f, _, err := openByID(found.Path, found.ID)
		if err != nil {
			return false, err
		}
		starts[i], err = (&File{f: f}).readAt(0, n)
		_ = f.Close()
		if err != nil {
			return false, err
		}
	}
	return bytes.Equal(starts[0], starts[1]), nil
}
