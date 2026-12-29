package syslog

import (
	"bufio"
	"bytes"
	"errors"
	"io"

	"sentrix/internal/envelope"
)

// maxFrame is the longest message that is read to its end, to find the next one.
// Only the first envelope.MaxRaw bytes are kept.
const maxFrame = 16 << 20

var errFraming = errors.New("the length of a message is missing or too large")

// frames splits a stream into messages, as RFC 6587 describes: either each message
// starts with its length and a space, or each one ends with a newline. Some senders,
// such as Python's logging module, end it with a NUL instead.
//
// The first message decides for the whole connection. Otherwise a line in a message
// that happens to start with a number could swallow the messages after it.
type frames struct {
	r       *bufio.Reader
	decided bool
	counted bool
}

func newFrames(r io.Reader) *frames { return &frames{r: bufio.NewReaderSize(r, 16<<10)} }

// next returns the next message that isn't blank. It can return one together with an
// error, if the stream ends in it. cut is set if a part of the message is missing.
func (f *frames) next() (message []byte, cut bool, err error) {
	if !f.decided {
		if f.counted, err = f.startsWithLength(); err != nil {
			return nil, false, err
		}
		f.decided = true
	}
	for {
		if f.counted {
			message, cut, err = f.nextCounted()
		} else {
			message, cut, err = f.nextLine()
		}
		if blank(message) {
			message = nil
		}
		if err != nil || message != nil {
			return message, cut, err
		}
	}
}

func blank(message []byte) bool { return len(bytes.Trim(message, "\r\n\x00")) == 0 }

// startsWithLength looks at the first bytes without taking them.
func (f *frames) startsWithLength() (bool, error) {
	for n := 1; ; n++ {
		b, err := f.r.Peek(n)
		if len(b) < n {
			if n > 1 && errors.Is(err, io.EOF) {
				return false, nil // a few digits and nothing else
			}
			return false, err
		}
		switch c := b[n-1]; {
		case c == ' ':
			return n > 1, nil
		case c < '0' || c > '9' || n == 1 && c == '0' || n > 8:
			return false, nil
		}
	}
}

func (f *frames) nextCounted() (message []byte, cut bool, err error) {
	length := 0
	for digits := 0; ; digits++ {
		c, err := f.r.ReadByte()
		if err != nil {
			if digits > 0 && errors.Is(err, io.EOF) {
				err = io.ErrUnexpectedEOF
			}
			return nil, false, err
		}
		if digits == 0 && (c == '\n' || c == '\r' || c == 0) {
			digits-- // some senders end the message with a newline that they don't count
			continue
		}
		if c == ' ' && digits > 0 {
			break
		}
		if c < '0' || c > '9' || digits == 0 && c == '0' {
			return nil, false, errFraming
		}
		if length = 10*length + int(c-'0'); length > maxFrame {
			return nil, false, errFraming
		}
	}
	// The buffer grows with what arrives, not with what the sender announces.
	var b bytes.Buffer
	keep := min(length, envelope.MaxRaw)
	if _, err := io.CopyN(&b, f.r, int64(keep)); err != nil {
		return b.Bytes(), true, unexpected(err)
	}
	if _, err := f.r.Discard(length - keep); err != nil {
		return b.Bytes(), true, unexpected(err)
	}
	return b.Bytes(), length > keep, nil
}

// unexpected marks an end of the stream inside a message.
func unexpected(err error) error {
	if errors.Is(err, io.EOF) {
		return io.ErrUnexpectedEOF
	}
	return err
}

func (f *frames) nextLine() (message []byte, cut bool, err error) {
	for {
		if _, err := f.r.Peek(1); err != nil {
			// Some programs send one message without a newline and close. That is a
			// whole message, unless the connection broke.
			return message, cut || !errors.Is(err, io.EOF), err
		}
		part, _ := f.r.Peek(f.r.Buffered())
		end := bytes.IndexAny(part, "\n\x00")
		used := end + 1
		if end < 0 {
			end, used = len(part), len(part)
		}
		keep := min(end, envelope.MaxRaw-len(message))
		message, cut = append(message, part[:keep]...), cut || end > keep
		_, _ = f.r.Discard(used) // it is in the buffer
		if end < used {
			return message, cut, nil
		}
	}
}
