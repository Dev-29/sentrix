// Package eventlog reads a channel of the Windows Event Log.
package eventlog

import (
	"context"
	"encoding/json/v2"
	"fmt"
	"regexp"
	"strconv"
	"time"

	"sentrix/internal/envelope"
)

// Log is one channel, such as Security.
type Log interface {
	// Find returns the oldest or the newest event that fits an XPath query, or nil if
	// there is none.
	Find(query string, newest bool) (*Event, error)
	// Read calls handle with all events after the bookmark and then with new ones, as
	// they are written. Without a bookmark it starts with the oldest event. It fails if
	// the event of the bookmark is gone, and otherwise runs until ctx is done.
	Read(ctx context.Context, bookmark string, handle func(Event)) error
}

// Event is one event of a channel.
type Event struct {
	Position
	XML       []byte
	Truncated bool
}

// Position says where an event is in its channel.
type Position struct {
	// Number is the event's EventRecordID. A channel numbers its events without gaps
	// and goes on after it was cleared. It starts again if its file was deleted.
	Number uint64 `json:"number"`
	// Time tells events apart that have the same number.
	Time time.Time `json:"time"`
	// Bookmark is what Windows needs to go on after the event.
	Bookmark string `json:"bookmark"`
}

// Windows writes the System element first and escapes the values in it, so the first
// match is never text from the event's author.
var (
	eventNumber = regexp.MustCompile(`<EventRecordID>([0-9]{1,20})</EventRecordID>`)
	eventTime   = regexp.MustCompile(`<TimeCreated SystemTime=['"]([^'"]{1,64})['"]`)
)

// NewEvent makes an event from the XML that Windows renders.
func NewEvent(xml, bookmark string) Event {
	e := Event{Position: Position{Bookmark: bookmark}, Truncated: len(xml) > envelope.MaxRaw}
	e.XML = []byte(xml[:min(len(xml), envelope.MaxRaw)])
	if m := eventNumber.FindSubmatch(e.XML); m != nil {
		if n, err := strconv.ParseUint(string(m[1]), 10, 64); err == nil {
			e.Number = n
		}
	}
	if m := eventTime.FindSubmatch(e.XML); m != nil {
		e.Time, _ = time.Parse(time.RFC3339Nano, string(m[1])) // zero if it is something else
	}
	return e
}

// Record is an event together with what its number says about the ones before it.
type Record struct {
	Event
	Cursor string // where to go on after it
	Missed uint64 // how many events between the last one and this one are missing
	// Restarted says that the channel started to number its events again. Nobody
	// knows how many are missing then, and old numbers come again.
	Restarted bool
}

// Follow calls handle with all events after the cursor and then with new ones.
// Without a cursor, it starts with the first event since the given time. It returns
// when ctx is done or something fails.
func Follow(ctx context.Context, log Log, cursor string, since time.Time, handle func(Record)) error {
	f := follower{handle: handle}
	bookmark, err := f.start(log, cursor, since)
	if err != nil {
		return err
	}
	return log.Read(ctx, bookmark, f.event)
}

type follower struct {
	handle     func(Record)
	last       *Position
	renumbered bool // there is another event with the number of the last one
}

// start finds the bookmark to read from. It is empty if that is the oldest event.
func (f *follower) start(log Log, cursor string, since time.Time) (bookmark string, err error) {
	if cursor == "" {
		// The newest event first: what is written in the meantime comes after it.
		newest, err := log.Find("*", true)
		if err != nil {
			return "", err
		}
		first, err := log.Find("*[System[TimeCreated[@SystemTime>='"+since.UTC().Format("2006-01-02T15:04:05.000Z")+"']]]", false)
		switch {
		case err != nil:
			return "", err
		case first != nil:
			f.event(*first)
		case newest != nil:
			f.last = &newest.Position
		default:
			return "", nil
		}
		return f.last.Bookmark, nil
	}

	f.last = &Position{}
	if err := json.Unmarshal([]byte(cursor), f.last); err != nil {
		return "", fmt.Errorf("read the saved position: %w", err)
	}
	found, err := log.Find("*[System[EventRecordID="+strconv.FormatUint(f.last.Number, 10)+"]]", true)
	switch {
	case err != nil:
		return "", err
	case found == nil: // the numbers that come now say why
		return "", nil
	case !found.Time.Equal(f.last.Time):
		f.renumbered = true
		return "", nil
	}
	return f.last.Bookmark, nil
}

func (f *follower) event(e Event) {
	if e.Number == 0 {
		return // it couldn't be read, so it is missing when the next one comes
	}
	r := Record{Event: e}
	if last := f.last; last != nil {
		switch {
		case e.Number == last.Number && e.Time.Equal(last.Time):
			return
		case e.Number <= last.Number || f.renumbered:
			r.Restarted = true
		default:
			r.Missed = e.Number - last.Number - 1
		}
	}
	cursor, err := json.Marshal(e.Position)
	if err != nil {
		return // only a time after the year 9999 can't be written
	}
	r.Cursor, f.last, f.renumbered = string(cursor), &e.Position, false
	f.handle(r)
}
