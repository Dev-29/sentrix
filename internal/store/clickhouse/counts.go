package clickhouse

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"sentrix/internal/schema"
)

// Steps divides a time range into equal parts. They start at whole multiples of
// their length, in UTC.
type Steps struct {
	From   time.Time
	Length time.Duration
	N      int
}

// StepsUntil returns n steps, of which now is in the last one.
func StepsUntil(now time.Time, length time.Duration, n int) Steps {
	return Steps{now.UTC().Truncate(length).Add(-time.Duration(n-1) * length), length, n}
}

// maxSummarySteps is how many bars a chart has room for.
const maxSummarySteps = 31

// summarySteps returns the shortest steps that a chart of the range has room for.
func summarySteps(from, to time.Time) Steps {
	const day = 24 * time.Hour
	for _, length := range []time.Duration{
		30 * time.Second, time.Minute, 2 * time.Minute, 5 * time.Minute, 10 * time.Minute, 15 * time.Minute, 30 * time.Minute,
		time.Hour, 2 * time.Hour, 3 * time.Hour, 6 * time.Hour, 12 * time.Hour, day, 2 * day, 7 * day, 30 * day, 365 * day,
	} {
		start := from.UTC().Truncate(length)
		if n := int((to.Sub(start) + length - 1) / length); n <= maxSummarySteps {
			return Steps{start, length, max(n, 1)}
		}
	}
	return Steps{from.UTC(), to.Sub(from)/maxSummarySteps + time.Second, maxSummarySteps}
}

// step returns SQL for the number of the step that a time is in. A time after the
// last one counts as in it.
func (b *builder) step(s Steps, column string) string {
	return fmt.Sprintf("toUInt32(least(intDiv(toUnixTimestamp(%s) - %s, %s), %s))", column,
		b.bind("Int64", fmt.Sprint(s.From.Unix())), b.bind("Int64", fmt.Sprint(int64(s.Length/time.Second))), b.bind("Int64", fmt.Sprint(s.N-1)))
}

// spread returns the counts of all steps, given those that aren't zero.
func (s Steps) spread(steps []uint32, counts []uint64) []uint64 {
	all := make([]uint64, s.N)
	for i, step := range steps {
		if int(step) < s.N {
			all[step] += counts[i]
		}
	}
	return all
}

// SourceCounts is how many events of a source were stored in each step.
type SourceCounts struct {
	Source
	Events []uint64
}

// Counts returns the sources that sent something since the first step. Steps of less
// than five minutes need a search in the events themselves, so they are for short ranges.
func (e *Events) Counts(ctx context.Context, s Steps) ([]SourceCounts, error) {
	b := newBuilder()
	from, column, count := "source_activity", "bucket", "events"
	if s.Length < 5*time.Minute {
		from, column, count = e.table, "ingested_at", "toUInt64(1)"
	}
	rows, err := e.conn.Query(e.context(ctx, b), `
		WITH sumMap([`+b.step(s, column)+`], [`+count+`]) AS counts
		SELECT agent_id, host_name, source_type, counts.1, counts.2
		FROM `+from+` WHERE `+column+` >= `+b.time(s.From)+`
		GROUP BY agent_id, host_name, source_type ORDER BY arraySum(counts.2) DESC, agent_id, host_name, source_type
		LIMIT `+b.bind("UInt32", fmt.Sprint(maxSources)))
	return readSources(rows, err, func(rows scanner, c *SourceCounts) error {
		var steps []uint32
		var counts []uint64
		err := rows.Scan(&c.AgentID, &c.HostName, &c.SourceType, &steps, &counts)
		c.Events = s.spread(steps, counts)
		return err
	})
}

// SummaryTime is how long a summary may take. It is an extra, so nobody should have
// to wait for it.
const SummaryTime = 3 * time.Second

// ErrTooMany means that there wasn't enough time to count all events.
var ErrTooMany = errors.New("there are too many events to count them all")

// summaryFields are the fields whose most frequent values help to narrow a search down.
var summaryFields = fields("host.name", "source_type", "event.action", "event.outcome", "user.name", "source.ip", "process.executable",
	"attributes.process.tty", "attributes.user.target.name")

func fields(names ...string) []schema.Field {
	all := make([]schema.Field, len(names))
	for i, name := range names {
		f, ok := schema.Lookup(name)
		if !ok {
			panic("there is no field " + name)
		}
		all[i] = f
	}
	return all
}

// Summary describes all events that a search finds. An event that was delivered
// twice counts twice until ClickHouse has removed one of them.
type Summary struct {
	Total uint64
	Steps Steps
	Count []uint64 // of each step
	Top   []Top
}

// Top has the most frequent values of a field, without the empty one. The most
// frequent is first.
type Top struct {
	Field  string
	Values []string
	Counts []uint64
}

// Summarise counts the events between from and to that a search finds, wherever its
// page starts. Events after now, whose clock is wrong, count as in the last step.
func (e *Events) Summarise(ctx context.Context, q Query, now time.Time) (Summary, error) {
	ctx, cancel := context.WithTimeout(ctx, SummaryTime)
	defer cancel()
	end := q.To
	if now.After(q.From) && now.Before(end) {
		end = now
	}
	s := Summary{Steps: summarySteps(q.From, end)}
	b := newBuilder()
	where, err := b.where(q, q.From, q.To)
	if err != nil {
		return Summary{}, err
	}
	// Everything is a list inside one row, so that one pass over the events is enough.
	with := []string{"sumMap([" + b.step(s.Steps, "timestamp") + "], [toUInt64(1)]) AS counts"}
	columns := []string{"count()", "counts.1", "counts.2"}
	var steps []uint32
	var counts []uint64
	into := []any{&s.Total, &steps, &counts}
	s.Top = make([]Top, len(summaryFields))
	for i, f := range summaryFields {
		s.Top[i].Field = f.Name
		value := b.field(f)
		if f.Type == "IPv6" {
			value = "replaceOne(ifNull(toString(" + value + "), ''), '::ffff:', '')" // as in all answers
		}
		// It keeps track of 1000 values, so the counts are only estimates if there are
		// many more. A value that is too long for a filter doesn't help here.
		name := fmt.Sprintf("top%d", i)
		with = append(with, fmt.Sprintf("approx_top_kIf(5, 1000)(toString(%s), length(%[1]s) BETWEEN 1 AND 1000) AS %s", value, name))
		columns = append(columns, "arrayMap(x -> x.1, "+name+")", "arrayMap(x -> x.2, "+name+")")
		into = append(into, &s.Top[i].Values, &s.Top[i].Counts)
	}
	err = e.conn.QueryRow(e.context(ctx, b), "WITH "+strings.Join(with, ", ")+
		" SELECT "+strings.Join(columns, ", ")+" FROM "+e.table+" WHERE "+where).Scan(into...)
	if err != nil {
		if err = searchError(ctx, err); errors.Is(err, ErrTooMuch) {
			err = ErrTooMany
		}
		return Summary{}, err
	}
	s.Count = s.Steps.spread(steps, counts)
	return s, nil
}
