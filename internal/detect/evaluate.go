package detect

import (
	"context"
	"slices"
	"time"

	"sentrix/internal/alert"
	"sentrix/internal/store/clickhouse"
)

const (
	maxEvidence = 1000 // events that a match keeps per step
	maxMatches  = 1000 // matches that one search returns
)

// Match is an attack that a rule found: one group, and all windows that overlap.
type Match struct {
	Group       []string // values of the rule's groupBy fields
	First, Last time.Time
	Evidence    []Evidence
	Truncated   bool // there was more evidence than a match keeps

	// These take every event into account, also those that aren't kept.
	Fits        []bool // for each suppression, whether all events fit its condition
	Criticality string // of the most critical host
	ThreatMatch bool
}

// Evidence is an event that is part of a match.
type Evidence struct {
	EventID string
	Time    time.Time
	Step    string
}

// find returns the matches that an event stored after since and until until is
// part of, and which of the suppressions they fit. If there are too many it
// returns the first ones and how many are missing.
func find(ctx context.Context, events *clickhouse.Events, rule Rule, suppressions []clickhouse.Condition, since, until time.Time) (matches []Match, dropped int, err error) {
	q := clickhouse.RuleQuery{
		Counted: rule.counted.where, Final: rule.final.where, MinCount: rule.minCount,
		GroupBy: rule.groupBy, PartialGroups: rule.partialGroups, Distinct: rule.distinct,
		Suppressions: suppressions, Since: since, Until: until,
	}
	news, err := events.NewEventTimes(ctx, q)
	if err != nil {
		return nil, 0, err
	}
	for _, r := range around(news, rule.window) {
		e := evaluator{rule: rule, room: maxMatches - len(matches)}
		if err := events.Hits(ctx, q, r, e.add); err != nil {
			return nil, 0, err
		}
		found, d := e.finish()
		matches, dropped = append(matches, found...), dropped+d
	}
	return matches, dropped, nil
}

// around returns the times that a new event can be in one window with, without
// overlaps. The new event may be the last of a window or, if it came late, any
// other one.
func around(news []clickhouse.TimeRange, window time.Duration) []clickhouse.TimeRange {
	var all []clickhouse.TimeRange
	for _, r := range news {
		r.From, r.To = r.From.Add(-window), r.To.Add(window)
		if n := len(all); n > 0 && !r.From.After(all[n-1].To) {
			all[n-1].To = r.To
			continue
		}
		all = append(all, r)
	}
	return all
}

// evaluator finds the matches in events that come ordered by group and time.
//
// At the time T of an event that can complete a match, the events that count and
// happened from T-window to T must reach the rule's minimum. All events with the
// time T are included, because logs often have only whole seconds and don't tell
// which one was first.
type evaluator struct {
	rule Rule
	room int // for more matches

	group  []string
	now    []clickhouse.Hit // the events with the latest time
	recent []clickhouse.Hit // the counted events before that, from the window's start
	count  uint64           // the sum of recent, or how many values it has
	values map[string]int   // how often recent has each value, if the rule counts them
	added  int              // so many of recent are evidence of a match already
	match  *Match
	kept   map[string]int // evidence of match by step
	until  time.Time      // when match was last completed

	matches []Match
	dropped int
}

func (e *evaluator) add(h clickhouse.Hit) {
	sameGroup := slices.Equal(h.Group, e.group)
	if len(e.now) > 0 && (!sameGroup || !h.Time.Equal(e.now[0].Time)) {
		e.step()
	}
	if !sameGroup {
		e.endMatch()
		e.group, e.recent, e.count, e.values, e.added = h.Group, nil, 0, map[string]int{}, 0
	}
	e.now = append(e.now, h)
}

// step handles all events of the group with the same time.
func (e *evaluator) step() {
	now := e.now[0].Time
	start := now.Add(-e.rule.window)
	old := 0
	for old < len(e.recent) && e.recent[old].Time.Before(start) {
		e.weigh(e.recent[old], false)
		old++
	}
	e.recent, e.added = e.recent[old:], max(0, e.added-old)

	final := false
	for _, h := range e.now {
		if h.Counted {
			e.weigh(h, true)
		}
		final = final || h.Final
	}
	complete := final && e.count >= e.rule.minCount
	if complete {
		if e.match != nil && e.until.Before(start) {
			e.endMatch()
		}
		if e.match == nil {
			e.match, e.kept = &Match{Group: e.group, First: now}, map[string]int{}
		}
		e.until = now
		for _, h := range e.now {
			if h.Final {
				e.keep(h, e.rule.final.name)
			}
		}
		for _, h := range e.recent[e.added:] {
			e.keep(h, e.rule.counted.name)
		}
	}
	for _, h := range e.now {
		if !h.Counted {
			continue
		}
		e.recent = append(e.recent, h)
		if complete && !h.Final {
			e.keep(h, e.rule.counted.name)
		}
	}
	if complete {
		e.added = len(e.recent)
	}
	e.now = e.now[:0]
}

// weigh adds an event to the count, or takes away one that was added before.
func (e *evaluator) weigh(h clickhouse.Hit, isNew bool) {
	switch {
	case e.rule.distinct == nil && isNew:
		e.count += uint64(h.Count)
		return
	case e.rule.distinct == nil:
		e.count -= uint64(h.Count)
		return
	case isNew:
		e.values[h.Value]++
	default:
		if e.values[h.Value]--; e.values[h.Value] == 0 {
			delete(e.values, h.Value)
		}
	}
	e.count = uint64(len(e.values))
}

func (e *evaluator) keep(h clickhouse.Hit, step string) {
	if e.match.Fits == nil {
		e.match.Fits = slices.Clone(h.Fits)
	}
	for i, fits := range h.Fits {
		e.match.Fits[i] = e.match.Fits[i] && fits
	}
	e.match.Criticality = alert.Higher(e.match.Criticality, h.Criticality)
	e.match.ThreatMatch = e.match.ThreatMatch || h.ThreatMatch
	if h.Time.Before(e.match.First) {
		e.match.First = h.Time
	}
	if h.Time.After(e.match.Last) {
		e.match.Last = h.Time
	}
	if e.kept[step] == maxEvidence {
		e.match.Truncated = true
		return
	}
	e.kept[step]++
	e.match.Evidence = append(e.match.Evidence, Evidence{h.EventID, h.Time, step})
}

func (e *evaluator) endMatch() {
	switch {
	case e.match == nil:
	case len(e.matches) < e.room:
		e.matches = append(e.matches, *e.match)
	default:
		e.dropped++
	}
	e.match = nil
}

// finish returns the matches, and how many there was no room for.
func (e *evaluator) finish() (matches []Match, dropped int) {
	if len(e.now) > 0 {
		e.step()
	}
	e.endMatch()
	return e.matches, e.dropped
}
