package input

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"

	"sentrix/internal/envelope"
)

// ErrShrunk means the file is shorter than what was already read. Handling
// rotation and truncation is part of Phase 2.
var ErrShrunk = errors.New("file is shorter than the position already read")

// Record is one complete line.
type Record struct {
	Offset    int64 // where the line starts
	End       int64 // where the next line starts
	Raw       []byte
	Truncated bool
}

// File reads complete lines from a file that is still being written.
type File struct {
	f         *os.File
	r         *bufio.Reader
	start     int64 // where the current line starts
	length    int64 // how much of it has been read
	partial   []byte
	truncated bool
}

// OpenFile starts reading path at offset.
func OpenFile(path string, offset int64) (*File, error) {
	f, err := os.Open(path) //nolint:gosec // the operator chooses the log files
	if err != nil {
		return nil, err
	}
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("seek in %s: %w", path, err)
	}
	return &File{f: f, r: bufio.NewReaderSize(f, 64<<10), start: offset}, nil
}

// Close closes the file.
func (f *File) Close() error { return f.f.Close() }

// Next returns the next line without its newline. It returns false if there is
// no complete line yet; call it again later. A line over envelope.MaxRaw is cut
// and flagged, and only that much of it is ever held in memory.
func (f *File) Next() (Record, bool, error) {
	for {
		chunk, err := f.r.ReadSlice('\n')
		f.length += int64(len(chunk))
		complete := err == nil
		if complete {
			chunk = chunk[:len(chunk)-1]
		}
		if room := envelope.MaxRaw - len(f.partial); len(chunk) > room {
			chunk = chunk[:room]
			f.truncated = true
		}
		f.partial = append(f.partial, chunk...)

		switch {
		case complete:
			rec := Record{Offset: f.start, End: f.start + f.length, Raw: f.partial, Truncated: f.truncated}
			f.start, f.length, f.partial, f.truncated = rec.End, 0, nil, false
			return rec, true, nil
		case errors.Is(err, bufio.ErrBufferFull):
			// The line continues.
		case errors.Is(err, io.EOF):
			info, err := f.f.Stat()
			if err != nil {
				return Record{}, false, err
			}
			if info.Size() < f.start+f.length {
				return Record{}, false, ErrShrunk
			}
			return Record{}, false, nil
		default:
			return Record{}, false, err
		}
	}
}
