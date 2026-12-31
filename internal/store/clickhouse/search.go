package clickhouse

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2"

	"sentrix/internal/schema"
)

// SearchTime is how long one search may take.
const SearchTime = 20 * time.Second

// firstWindow is how much of the time range a search looks at first. Each further
// window is four times as long. So a search for recent events is fast, however long
// its range is.
const firstWindow = time.Hour

var (
	// ErrTooMuch means that a search hit a limit before it had looked at anything.
	ErrTooMuch = errors.New("this search has to read too much: choose a shorter time range, or add a filter such as source.ip")
	// ErrBusy means that too many searches run at the same time.
	ErrBusy = errors.New("too many searches are running: try again in a moment")
)

// Filter keeps events whose field equals a value exactly, or with Not those whose
// field doesn't. It can use an index, unlike a Condition.
type Filter struct {
	Field schema.Field
	Value string
	Not   bool
}

// Cursor is a place in the results, which are ordered from new to old.
type Cursor struct {
	Time time.Time
	ID   string // of the last event before the place, or empty if it is before all events at Time
}

// Query selects events that pass all filters and conditions.
type Query struct {
	From, To time.Time // To isn't part of the range
	Filters  []Filter
	Where    []Condition
	After    Cursor // continue here, if it isn't zero
	Limit    int
}

// Page is one part of the results.
type Page struct {
	Events []schema.Event // newest first, without duplicates
	// Next continues the search. It is zero if there are no more results.
	Next Cursor
	// Unfinished is set if the time ran out before the page was full. There may be
	// more results before Next, but nobody has looked yet.
	Unfinished bool
}

// Search returns the newest matching events. An event that was delivered more than
// once is returned once.
func (e *Events) Search(ctx context.Context, q Query) (Page, error) {
	ctx, cancel := context.WithTimeout(ctx, SearchTime)
	defer cancel()
	var page Page
	seen := map[string]bool{}
	end := q.To
	if !q.After.Time.IsZero() && q.After.Time.Before(end) {
		end = q.After.Time.Add(time.Millisecond) // more events can have the same time
	}
	window, growth, finished := firstWindow, time.Duration(4), false
	for end.After(q.From) {
		start := end.Add(-window)
		if start.Before(q.From) {
			start = q.From
		}
		found, last, err := e.window(ctx, q, start, end, q.Limit-len(page.Events), seen)
		if errors.Is(err, ErrTooMuch) && ctx.Err() == nil && window > firstWindow {
			window, growth = window/4, 1 // smaller steps get there too
			continue
		}
		if errors.Is(err, ErrTooMuch) && finished {
			// What was found so far is still right, and the next request goes on.
			page.Next, page.Unfinished = Cursor{Time: end}, true
			return page, nil
		}
		if err != nil {
			return Page{}, err
		}
		page.Events = append(page.Events, found...)
		if len(page.Events) >= q.Limit || last != (Cursor{}) {
			page.Next = last
			return page, nil
		}
		end, window, finished = start, growth*window, true
	}
	return page, nil
}

// window searches one part of the range and leaves out what was seen before. more is
// where the next page starts, if the limit was reached.
func (e *Events) window(ctx context.Context, q Query, from, to time.Time, limit int, seen map[string]bool) (found []schema.Event, more Cursor, err error) {
	b := newBuilder()
	where, err := b.where(q, from, to)
	if err != nil {
		return nil, Cursor{}, err
	}
	if !q.After.Time.IsZero() {
		where += " AND (timestamp, event_id) < (" + b.time(q.After.Time) + ", " + b.text(q.After.ID) + ")"
	}
	// Only the IDs first: sorting whole events would need a lot of memory.
	rows, err := e.conn.Query(e.context(ctx, b), `
		SELECT toUnixTimestamp64Milli(timestamp), event_id FROM `+e.table+`
		WHERE `+where+`
		ORDER BY timestamp DESC, event_id DESC LIMIT `+b.bind("UInt32", fmt.Sprint(limit)))
	if err != nil {
		return nil, Cursor{}, searchError(ctx, err)
	}
	defer rows.Close() //nolint:errcheck // rows.Err reports failures
	var ids []string
	var first, last time.Time
	n := 0
	for rows.Next() {
		var at int64
		var id string
		if err := rows.Scan(&at, &id); err != nil {
			return nil, Cursor{}, searchError(ctx, err)
		}
		last = time.UnixMilli(at).UTC()
		if n++; n == 1 {
			first = last
		}
		if more = (Cursor{Time: last, ID: id}); !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, Cursor{}, searchError(ctx, err)
	}
	for part := range slices.Chunk(ids, 1000) {
		events, err := e.Get(ctx, part, TimeRange{From: last, To: first})
		if err != nil {
			return nil, Cursor{}, err
		}
		found = append(found, events...)
	}
	slices.SortFunc(found, func(a, b schema.Event) int {
		if c := b.Timestamp.Compare(a.Timestamp); c != 0 {
			return c
		}
		return strings.Compare(b.EventID, a.EventID)
	})
	if n < limit {
		more = Cursor{} // that was all
	}
	return found, more, nil
}

// where returns SQL for the events in a time range that pass all filters and
// conditions of q.
func (b *builder) where(q Query, from, to time.Time) (string, error) {
	all := []string{"timestamp >= " + b.time(from), "timestamp < " + b.time(to)}
	for _, f := range q.Filters {
		value, err := b.value(f.Field, f.Value)
		if err != nil {
			return "", err
		}
		test := b.field(f.Field) + " = " + value
		if f.Not {
			test = "NOT ifNull(" + test + ", false)"
		}
		all = append(all, test)
	}
	for _, c := range q.Where {
		test, err := b.condition(c)
		if err != nil {
			return "", err
		}
		all = append(all, test)
	}
	return strings.Join(all, " AND "), nil
}

// searchError turns the limits into an error that tells the user what to do.
func searchError(ctx context.Context, err error) error {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return ErrTooMuch
	}
	var e *clickhouse.Exception
	if errors.As(err, &e) {
		switch e.Code {
		case codeTooManyRows, codeTimeout, codeMemoryLimit, codeTooManyBytes, codeQueryWasStopped:
			return ErrTooMuch
		case codeTooManyQueries:
			return ErrBusy
		}
	}
	return fmt.Errorf("read events: %w", err)
}
