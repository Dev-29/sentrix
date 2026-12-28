package input

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"sentrix/internal/agent/buffer"
	"sentrix/internal/envelope"
)

var (
	// ErrMoved means that another file is at the path now, or none. The one that
	// was meant can still exist under another name.
	ErrMoved = errors.New("the file was moved")
	// ErrChanged means that the file no longer holds what was already read.
	ErrChanged = errors.New("the file was overwritten")
	// ErrTruncated means the file was emptied or overwritten while it was open.
	ErrTruncated = errors.New("the file was truncated")
)

const (
	fingerprintSize = 256
	chunkSize       = 64 << 10
)

// Record is one line.
type Record struct {
	Offset    int64 // where the line starts
	Raw       []byte
	Truncated bool
}

// File reads complete lines from a file that is still being written.
type File struct {
	f     *os.File
	mark  buffer.Bookmark // its offset is where the current line starts
	chunk []byte
	buf   []byte // the part of chunk that wasn't used yet

	line      []byte // the current line so far, at most envelope.MaxRaw
	length    int64  // how much of the current line was read, with its newline
	truncated bool

	head   []byte // the first bytes of the file
	recent []byte // the last bytes that were used, up to the current position
	tail   []byte // the same, but up to mark.Offset

	seen     int64 // the largest size the file is known to have had
	grownAt  time.Time
	modified time.Time
}

// Open continues reading a file at its bookmark. It returns ErrMoved or
// ErrChanged if that isn't possible.
func Open(path string, mark buffer.Bookmark) (*File, error) {
	f, info, err := openByID(path, mark.FileID)
	if err != nil {
		return nil, err
	}
	file := &File{
		f: f, mark: mark, chunk: make([]byte, chunkSize),
		seen: info.Size(), modified: info.ModTime(), grownAt: time.Now(),
	}
	if err := file.resume(); err != nil {
		_ = f.Close()
		return nil, err
	}
	return file, nil
}

// openByID opens path if it still leads to the file with the given ID.
func openByID(path string, want buffer.FileID) (*os.File, os.FileInfo, error) {
	f, err := openShared(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil, ErrMoved
	}
	if err != nil {
		return nil, nil, err
	}
	info, err := f.Stat()
	if err == nil {
		var id buffer.FileID
		if id, err = openID(f, info); err == nil && id != want {
			err = ErrMoved
		}
	}
	if err == nil && !info.Mode().IsRegular() {
		err = fmt.Errorf("%s is not a regular file", path)
	}
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	return f, info, nil
}

func (f *File) resume() (err error) {
	if f.seen < f.mark.Offset {
		return ErrChanged
	}

	n := f.mark.FingerprintSize
	if n != min(fingerprintSize, f.mark.Offset) {
		return fmt.Errorf("bookmark for %s has a fingerprint of %d bytes at offset %d", f.f.Name(), n, f.mark.Offset)
	}
	if f.head, err = f.readAt(0, n); err != nil {
		return err
	}
	if f.recent, err = f.readAt(f.mark.Offset-n, n); err != nil {
		return err
	}
	f.tail = f.recent
	if n > 0 && !bytes.Equal(fingerprint(f.head, f.tail), f.mark.Fingerprint) {
		return ErrChanged
	}
	return nil
}

// readAt returns up to n bytes at offset, or fewer if the file ends there.
func (f *File) readAt(offset, n int64) ([]byte, error) {
	b := make([]byte, n)
	got, err := f.f.ReadAt(b, offset)
	if errors.Is(err, io.EOF) {
		err = nil
	}
	return b[:got], err
}

// End returns the bookmark for the current end of a file that has none yet.
func End(path string, mark buffer.Bookmark) (buffer.Bookmark, error) {
	mark.Offset, mark.FingerprintSize = 0, 0
	f, err := Open(path, mark)
	if err != nil {
		return buffer.Bookmark{}, err
	}
	defer f.Close() //nolint:errcheck // read-only file
	f.mark.Offset = f.seen
	n := min(fingerprintSize, f.seen)
	if f.head, err = f.readAt(0, n); err != nil {
		return buffer.Bookmark{}, err
	}
	if f.tail, err = f.readAt(f.seen-n, n); err != nil {
		return buffer.Bookmark{}, err
	}
	if int64(len(f.head)) < n || int64(len(f.tail)) < n {
		return buffer.Bookmark{}, ErrTruncated
	}
	return f.Bookmark(), nil
}

func fingerprint(head, tail []byte) []byte {
	h := sha256.New()
	h.Write(head)
	h.Write(tail)
	return h.Sum(nil)
}

// Close closes the file.
func (f *File) Close() error { return f.f.Close() }

// Bookmark returns the position after the last record.
func (f *File) Bookmark() buffer.Bookmark {
	mark := f.mark
	mark.FingerprintSize = min(fingerprintSize, mark.Offset)
	mark.Fingerprint = fingerprint(f.head[:mark.FingerprintSize], f.tail)
	mark.Finished, mark.MissingSince = false, time.Time{}
	return mark
}

// Next returns the next line without its newline. It returns false if there is
// no complete line yet; call it again later. A line over envelope.MaxRaw is cut
// and flagged, and only that much of it is ever held in memory.
func (f *File) Next() (Record, bool, error) {
	for {
		if i := bytes.IndexByte(f.buf, '\n'); i >= 0 {
			f.use(i + 1)
			return f.end(), true, nil
		}
		f.use(len(f.buf))
		if n, err := f.fill(); n == 0 || err != nil {
			return Record{}, false, err
		}
	}
}

// Rest returns the text after the last newline, if there is any. Call it once
// nobody writes to the file any more, so that an unfinished last line is kept.
func (f *File) Rest() (Record, bool) {
	if f.length == 0 {
		return Record{}, false
	}
	return f.end(), true
}

// use moves the next n bytes of buf to the current line. Only the last one can
// be a newline.
func (f *File) use(n int) {
	part := f.buf[:n]
	f.buf = f.buf[n:]
	f.length += int64(n)
	if room := fingerprintSize - len(f.head); room > 0 {
		f.head = append(f.head, part[:min(room, n)]...)
	}
	if n >= fingerprintSize {
		f.recent = bytes.Clone(part[n-fingerprintSize:])
	} else if n > 0 {
		keep := min(len(f.recent), fingerprintSize-n)
		f.recent = append(bytes.Clone(f.recent[len(f.recent)-keep:]), part...)
	}

	part = bytes.TrimSuffix(part, []byte("\n"))
	if room := envelope.MaxRaw - len(f.line); len(part) > room {
		part = part[:room]
		f.truncated = true
	}
	f.line = append(f.line, part...)
}

func (f *File) end() Record {
	rec := Record{Offset: f.mark.Offset, Raw: f.line, Truncated: f.truncated}
	f.mark.Offset += f.length
	f.tail = f.recent
	f.line, f.length, f.truncated = nil, 0, false
	return rec
}

// fill reads the next chunk. It returns 0 at the end of the file.
func (f *File) fill() (int, error) {
	pos := f.mark.Offset + f.length
	n, err := f.f.ReadAt(f.chunk, pos)
	if err != nil && !errors.Is(err, io.EOF) {
		return 0, err
	}
	// Check after reading. If the file was replaced before the read, these bytes
	// don't follow the ones before them.
	info, err := f.f.Stat()
	if err != nil {
		return 0, err
	}
	f.modified = info.ModTime()
	f.seen = max(f.seen, info.Size(), pos+int64(n))
	if info.Size() < pos+int64(n) {
		return 0, ErrTruncated
	}
	head, err := f.readAt(0, int64(len(f.head)))
	if err != nil {
		return 0, err
	}
	recent, err := f.readAt(pos-int64(len(f.recent)), int64(len(f.recent)))
	if err != nil {
		return 0, err
	}
	if !bytes.Equal(head, f.head) || !bytes.Equal(recent, f.recent) {
		return 0, ErrTruncated
	}
	if n > 0 {
		f.grownAt = time.Now()
	}
	f.buf = f.chunk[:n]
	return n, nil
}

// InLine reports whether the file ends in the middle of a line.
func (f *File) InLine() bool { return f.length > 0 }

// Unread reports whether the file is known to have held more than what was
// returned as records.
func (f *File) Unread() bool { return f.seen > f.mark.Offset }

// Idle reports whether nothing was written for at least d.
func (f *File) Idle(d time.Duration) bool {
	return time.Since(f.grownAt) >= d || time.Since(f.modified) >= d
}

// Replaced reports whether path now leads to a different file. It returns false
// while nothing exists there, because the writer may still use the old file.
func (f *File) Replaced(path string) (bool, error) {
	info, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	id, err := pathID(path, info)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return err == nil && id != f.mark.FileID, err
}
