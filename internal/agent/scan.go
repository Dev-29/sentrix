package agent

import (
	"errors"
	"slices"
	"time"
	"uuid"

	"sentrix/internal/agent/buffer"
	"sentrix/internal/agent/input"
)

// forgetAfter is how long the bookmark of a missing file is kept, in case the
// file comes back, for example because its disk wasn't mounted yet.
const forgetAfter = 24 * time.Hour

// target is a file with text the agent may not have read yet.
type target struct {
	file input.Found
	mark buffer.Bookmark
}

// scan matches the files on disk with the saved bookmarks. It returns the
// rotated files that aren't read to their end, oldest first, and then the one at
// the followed path if there is one. held is the generation that is open right
// now, if any: it keeps its bookmark even if the file was deleted.
//
// A new file gets its generation ID saved here, before any line is read, so a
// crash can't lead to different event IDs for the same lines.
//
// If a file is renamed during the scan it returns input.ErrMoved and saves
// nothing. A bookmark must never be given up because of a rename.
func (f *follower) scan(held string) ([]target, error) {
	marks, known, err := f.store.Bookmarks(f.input.Path)
	if err != nil {
		return nil, err
	}
	found, err := input.List(f.input.Path)
	if err != nil {
		return nil, err
	}

	listed := slices.Clone(found)

	var targets []target
	var save []buffer.Bookmark
	take := func(i int, m buffer.Bookmark, changed bool) {
		file := found[i]
		found = slices.Delete(found, i, i+1)
		if !m.MissingSince.IsZero() {
			m.MissingSince, changed = time.Time{}, true
		}
		if !file.Current && !m.Finished && m.Offset == file.Size && m.GenerationID != held {
			m.Finished, changed = true, true
		}
		if changed {
			save = append(save, m)
		}
		targets = append(targets, target{file, m})
	}

	// The same file, perhaps under another name.
	var unmatched []buffer.Bookmark
	for _, m := range marks {
		i := slices.IndexFunc(found, func(file input.Found) bool { return file.ID == m.FileID })
		same := m.GenerationID == held
		if i >= 0 && !same {
			same, err = matches(found[i], m)
			if errors.Is(err, input.ErrMoved) {
				return nil, err
			}
			// If it can't be read now, assume it is the same. Opening it to read on
			// checks again.
			same = same || err != nil
		}
		switch {
		case same && i >= 0:
			take(i, m, false)
		case !same:
			unmatched = append(unmatched, m)
		}
	}

	// The same text in another file: copytruncate made a copy before it emptied
	// the original, or the disk has a new device number after a reboot.
	var missing []buffer.Bookmark
	for _, m := range unmatched {
		moved := false
		for i := 0; i < len(found) && m.Offset > 0 && !moved; i++ {
			if !found[i].Current && !found[i].Rotated {
				continue
			}
			copied := m
			copied.FileID = found[i].ID
			if moved, err = matches(found[i], copied); errors.Is(err, input.ErrMoved) {
				return nil, err
			}
			if moved {
				take(i, copied, true)
			}
		}
		if !moved {
			missing = append(missing, m)
		}
	}

	// Files never seen before.
	matched := slices.Clone(targets)
	for len(found) > 0 {
		file := found[0]
		m := buffer.Bookmark{GenerationID: uuid.NewV4().String(), FileID: file.ID}
		if !file.Current {
			skip := !file.Rotated || file.Size == 0
			if !skip && known {
				// Created and rotated since the last scan, unless copytruncate is
				// just copying a file that is still being followed.
				skip, err = copyOfAny(file, matched)
			} else if !skip {
				// Rotated before the agent was installed: skip what it holds now.
				m, err = input.End(file.Path, m)
				m.Finished = true
			}
			if errors.Is(err, input.ErrMoved) {
				return nil, err
			}
			if err != nil {
				f.log.Warn("can't read a rotated log file, will retry", "file", file.Path, "error", err)
			}
			if skip || err != nil {
				found, err = found[1:], nil
				continue
			}
		}
		take(0, m, true)
	}

	if err := f.confirmMissing(missing, listed); err != nil {
		return nil, err
	}
	var forget []string
	for _, m := range missing {
		switch {
		case m.MissingSince.IsZero():
			m.MissingSince = time.Now().UTC()
			save = append(save, m)
		case time.Since(m.MissingSince) > forgetAfter:
			forget = append(forget, m.GenerationID)
		}
	}
	if len(save) > 0 || len(forget) > 0 || !known {
		if err := f.store.UpdateBookmarks(f.input.Path, save, forget); err != nil {
			return nil, err
		}
	}
	for _, m := range save {
		if !m.MissingSince.IsZero() && !m.Finished {
			f.gaps.Inc()
			f.log.Warn("a log file disappeared before it was read to its end, lines may be lost",
				"input", f.input.Path, "read_bytes", m.Offset)
		}
	}

	targets = slices.DeleteFunc(targets, func(t target) bool { return !t.file.Current && t.file.Size <= t.mark.Offset })
	slices.SortStableFunc(targets, func(a, b target) int {
		if a.file.Current != b.file.Current {
			if a.file.Current {
				return 1
			}
			return -1
		}
		return a.file.Modified.Compare(b.file.Modified)
	})
	return targets, nil
}

// matches reports whether a file still holds the text before the bookmark.
func matches(file input.Found, m buffer.Bookmark) (bool, error) {
	open, err := input.Open(file.Path, m)
	if errors.Is(err, input.ErrChanged) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, open.Close()
}

// confirmMissing looks once more for files that seem to have disappeared since
// the last scan. It returns input.ErrMoved if one was only being renamed.
func (f *follower) confirmMissing(missing []buffer.Bookmark, listed []input.Found) error {
	has := func(files []input.Found, id buffer.FileID) bool {
		return slices.ContainsFunc(files, func(file input.Found) bool { return file.ID == id })
	}
	missing = slices.DeleteFunc(slices.Clone(missing), func(m buffer.Bookmark) bool {
		return !m.MissingSince.IsZero() || has(listed, m.FileID)
	})
	if len(missing) == 0 {
		return nil
	}
	time.Sleep(10 * time.Millisecond) // a rotation is several renames in a row
	again, err := input.List(f.input.Path)
	if err != nil {
		return err
	}
	if slices.ContainsFunc(missing, func(m buffer.Bookmark) bool { return has(again, m.FileID) }) {
		return input.ErrMoved
	}
	return nil
}

// copyOfAny reports whether file looks like a copy of one of the others.
func copyOfAny(file input.Found, others []target) (bool, error) {
	for _, t := range others {
		if same, err := input.SameStart(file, t.file); same || err != nil {
			return same, err
		}
	}
	return false, nil
}
