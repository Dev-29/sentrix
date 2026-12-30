// Package journal reads the journal of systemd through journalctl, which needs
// no C library.
package journal

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"sentrix/internal/envelope"
)

const (
	machineID = "/etc/machine-id"
	// Of an entry with this much text, only the beginning of each further field is
	// kept. Any user can write an entry of 32 MB.
	manyBytes  = 1 << 20
	fewBytes   = 1 << 10
	mostFields = 4096 // journald itself accepts 1024

	messagesLogged = 20
)

// Entry is one entry of the journal.
type Entry struct {
	// Cursor is journald's name for the entry. It is empty if journalctl printed a
	// line that isn't a complete entry.
	Cursor string
	// Raw is the entry as journalctl prints it, except that the shortest fields
	// come first. journalctl itself changes their order from run to run.
	Raw       []byte
	Truncated bool
}

// Reader runs journalctl and reads what it prints.
type Reader struct {
	cmd *exec.Cmd
	in  *bufio.Reader
	buf []byte // the line being read
}

// Open starts journalctl, which prints the entry at the cursor, all later ones,
// and then new ones as they are written. If the entry is gone, it starts with the
// next one there is. Without a cursor it starts at the given time. It runs until
// ctx is done.
func Open(ctx context.Context, command, cursor string, since time.Time, log *slog.Logger) (*Reader, error) {
	id, err := os.ReadFile(machineID)
	if err != nil {
		return nil, fmt.Errorf("find out whose journal to read: %w", err)
	}
	start := "--cursor=" + cursor
	if cursor == "" {
		start = "--since=@" + strconv.FormatInt(since.Unix(), 10)
	}
	// Without --merge, --follow leaves out what was written before the last boot.
	// With it, journalctl also reads the journals of other machines that are stored
	// here, so the entries have to be from this one.
	cmd := exec.CommandContext(ctx, command, "--follow", "--merge", "--lines=all", "--output=json", "--all", start, //nolint:gosec // the cursor is journald's
		"_MACHINE_ID="+strings.TrimSpace(string(id)))
	cmd.Env = append(os.Environ(), "SYSTEMD_COLORS=0")
	cmd.Stderr = &messages{log: log}
	cmd.WaitDelay = time.Second
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	return &Reader{cmd: cmd, in: bufio.NewReaderSize(out, 64<<10)}, nil
}

// Close waits for journalctl to end and says how it did. Next must have returned an
// error before, or ctx must be done.
func (r *Reader) Close() error { return r.cmd.Wait() }

// messages logs what journalctl has to say, such as that it lacks a permission.
// That is never the text of an entry.
type messages struct {
	log   *slog.Logger
	count int
}

func (m *messages) Write(p []byte) (int, error) {
	if m.count++; m.count <= messagesLogged {
		m.log.Warn("message from journalctl", "message", string(bytes.TrimSpace(p[:min(len(p), 1000)])))
	}
	return len(p), nil
}

// field is one name with its value, such as "_UID":"0".
type field struct {
	text []byte // only the beginning, if the field is too long
	size int    // of the whole field
}

var cursorField = regexp.MustCompile(`^"__CURSOR":"([0-9a-z=;]{1,512})"$`)

var numberedCursor = regexp.MustCompile(`^s=([0-9a-f]+);i=([0-9a-f]+)(?:;|$)`)

// Missed returns how many entries journald wrote between two that follow each other
// in the output. It returns false if that can't be told, because the numbers of the
// two have nothing to do with each other.
func Missed(last, next string) (n uint64, known bool) {
	a, b := numberedCursor.FindStringSubmatch(last), numberedCursor.FindStringSubmatch(next)
	if a == nil || b == nil || a[1] != b[1] {
		return 0, false
	}
	from, err1 := strconv.ParseUint(a[2], 16, 64)
	to, err2 := strconv.ParseUint(b[2], 16, 64)
	if err1 != nil || err2 != nil {
		return 0, false
	}
	if to <= from {
		return 0, true
	}
	return to - from - 1, true
}

// Next returns the next entry. It fails when journalctl has ended. The entry that
// was being printed is not lost then: the next journalctl prints it again.
func (r *Reader) Next() (Entry, error) {
	fields, err := r.fields()
	if err != nil {
		return Entry{}, err
	}
	var e Entry
	size := len("{}")
	for _, f := range fields {
		size += len(f.text) + len(",")
		if m := cursorField.FindSubmatch(f.text); m != nil {
			e.Cursor = string(m[1])
		}
	}
	if e.Cursor == "" {
		return Entry{}, nil
	}
	// This way an entry that is too long keeps all but its longest fields.
	slices.SortFunc(fields, func(a, b field) int {
		return cmp.Or(cmp.Compare(a.size, b.size), bytes.Compare(a.text, b.text))
	})
	e.Raw = append(make([]byte, 0, min(size, envelope.MaxRaw)), '{')
	for i, f := range fields {
		if i > 0 {
			e.Raw = append(e.Raw, ',')
		}
		e.Raw = append(e.Raw, f.text[:min(len(f.text), envelope.MaxRaw-len(e.Raw))]...)
		if len(f.text) < f.size || len(e.Raw) == envelope.MaxRaw {
			e.Truncated = true
			return e, nil
		}
	}
	e.Raw = append(e.Raw, '}')
	return e, nil
}

// fields reads one line and splits it into its fields. It returns none if the line
// isn't a complete object. However long the line is, it uses little memory. The
// texts are valid until the next call.
func (r *Reader) fields() ([]field, error) {
	var (
		fields  []field
		size    int // of the current field
		start   int // where its text starts in the buffer
		depth   int
		quoted  bool // inside a string
		escaped bool // after a backslash
	)
	r.buf = r.buf[:0]
	limit := envelope.MaxRaw
	end := func() {
		if len(fields) <= mostFields {
			fields = append(fields, field{text: r.buf[start:], size: size})
		}
		if start, size = len(r.buf), 0; start >= manyBytes {
			limit = fewBytes
		}
	}
	for {
		c, err := r.in.ReadByte()
		if err != nil {
			return nil, err
		}
		switch {
		case c == '\n': // inside a value it is written as \n
			if depth != 0 || quoted || len(fields) > mostFields {
				return nil, nil
			}
			return fields, nil
		case escaped:
			escaped = false
		case quoted:
			quoted, escaped = c != '"', c == '\\'
		case c == '"':
			quoted = true
		case c == '{', c == '[':
			if depth++; depth == 1 {
				continue
			}
		case c == '}', c == ']':
			if depth--; depth == 0 {
				end()
				continue
			}
		case c == ',' && depth == 1:
			end()
			continue
		}
		if size++; len(r.buf)-start < limit && len(fields) <= mostFields {
			r.buf = append(r.buf, c)
		}
	}
}
