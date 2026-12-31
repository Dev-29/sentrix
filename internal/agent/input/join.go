package input

import (
	"regexp"
	"slices"
	"time"

	"sentrix/internal/agent/buffer"
	"sentrix/internal/envelope"
)

// maxHeldLines limits how many lines a Joiner holds back. An event of auditd usually
// has 4 to 8.
const maxHeldLines = 400

// Joiner makes one record of the lines that auditd writes about one action. The kernel
// hands them over one by one. While several processors are busy, those of different
// actions come mixed, so the Joiner holds lines back until no action lacks its end.
// All that it returns at once starts where the lines before ended, so a bookmark never
// lies within an event.
//
// If the end doesn't come, the lines are returned in several records. None is lost,
// and all have the number that the kernel gave the action.
//
// A nil Joiner returns every line as it is.
type Joiner struct {
	events      []joined
	lines, size int
	start       buffer.Bookmark // in front of the first line that is held back
	since       time.Time
}

type joined struct {
	Record
	id   string
	open bool // the line that the kernel writes last is missing
}

var auditLine = regexp.MustCompile(`^(?:node=\S+ )?type=(\S+) msg=audit\((\d+\.\d+:\d+)\):`)

// Add takes the next line, and the bookmark in front of it. It returns the records that
// are complete now.
func (j *Joiner) Add(line Record, before buffer.Bookmark) []Record {
	if j == nil {
		return []Record{line}
	}
	var kind, id string
	if m := auditLine.FindSubmatch(line.Raw); m != nil {
		kind, id = string(m[1]), string(m[2])
	}
	i := slices.IndexFunc(j.events, func(e joined) bool { return id != "" && e.id == id })
	var ready []Record
	if i < 0 && !j.open() || j.lines == maxHeldLines || j.size+len(line.Raw) > envelope.MaxRaw {
		ready, i = j.Flush(), -1
	}
	if i < 0 {
		if len(j.events) == 0 {
			j.start, j.since = before, time.Now()
		}
		i = len(j.events)
		j.events = append(j.events, joined{Record: line, id: id})
	} else {
		e := &j.events[i]
		e.Raw = append(append(e.Raw, '\n'), line.Raw...)
		e.Truncated = e.Truncated || line.Truncated
	}
	j.lines++
	j.size += len(line.Raw) + 1
	switch kind {
	case "SYSCALL":
		j.events[i].open = true
	case "PROCTITLE":
		j.events[i].open = false
		if !j.open() {
			ready = append(ready, j.Flush()...)
		}
	}
	return ready
}

func (j *Joiner) open() bool {
	return slices.ContainsFunc(j.events, func(e joined) bool { return e.open })
}

// Flush returns all that is held back.
func (j *Joiner) Flush() []Record {
	if j == nil {
		return nil
	}
	var all []Record
	for _, e := range j.events {
		all = append(all, e.Record)
	}
	*j = Joiner{}
	return all
}

// Held reports whether a line has been held back for at least d.
func (j *Joiner) Held(d time.Duration) bool {
	return j != nil && len(j.events) > 0 && time.Since(j.since) >= d
}

// Bookmark returns the position after the last record that was returned. now is the
// bookmark after the last line that was read.
func (j *Joiner) Bookmark(now buffer.Bookmark) buffer.Bookmark {
	if j == nil || len(j.events) == 0 {
		return now
	}
	return j.start
}
