package detect

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"testing"
	"time"

	"sentrix/internal/schema"
	"sentrix/internal/store/clickhouse"
)

var t0 = time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)

func sequence(window time.Duration, minCount uint64) Rule {
	return Rule{window: window, minCount: minCount, counted: step{name: "failures"}, final: step{name: "success"}}
}

func run(r Rule, room int, hits []clickhouse.Hit) ([]Match, int) {
	e := evaluator{rule: r, room: room}
	for _, h := range hits {
		e.add(h)
	}
	return e.finish()
}

// hits builds events of one group from "second kind" pairs: f is counted, s is
// final, b is both. A number after the kind is how often the event happened.
func hits(group string, events ...string) []clickhouse.Hit {
	var all []clickhouse.Hit
	for i, text := range events {
		var second int
		var kind string
		count := uint32(1)
		if _, err := fmt.Sscanf(text, "%d %1s%d", &second, &kind, &count); err != nil && kind == "" {
			panic(text)
		}
		all = append(all, clickhouse.Hit{
			EventID: fmt.Sprintf("%s%d", group, i), Time: t0.Add(time.Duration(second) * time.Second), Count: count,
			Group: []string{group}, Counted: kind != "s", Final: kind != "f",
		})
	}
	return all
}

func TestSequence(t *testing.T) {
	three := sequence(10*time.Second, 3)
	for name, tc := range map[string]struct {
		events []string
		want   []int // events of each match
	}{
		"failures, then success":                 {[]string{"0 f", "1 f", "2 f", "3 s"}, []int{4}},
		"one failure too few":                    {[]string{"0 f", "1 f", "3 s"}, nil},
		"success first":                          {[]string{"0 s", "1 f", "2 f", "3 f"}, nil},
		"no success":                             {[]string{"1 f", "2 f", "3 f"}, nil},
		"all in one second":                      {[]string{"5 s", "5 f", "5 f", "5 f"}, []int{4}},
		"exactly the window":                     {[]string{"0 f", "1 f", "2 f", "10 s"}, []int{4}},
		"just past the window":                   {[]string{"0 f", "1 f", "2 f", "11 s"}, nil},
		"a repeated message counts":              {[]string{"0 f2", "1 f", "3 s"}, []int{3}},
		"older failures are no evidence":         {[]string{"0 f", "8 f", "9 f", "10 f", "12 s"}, []int{4}},
		"second success joins":                   {[]string{"0 f", "1 f", "2 f", "3 s", "4 s"}, []int{5}},
		"second attack within the window":        {[]string{"0 f", "1 f", "2 f", "3 s", "4 f", "5 f", "6 f", "13 s"}, []int{8}},
		"second attack later":                    {[]string{"0 f", "1 f", "2 f", "3 s", "20 f", "21 f", "22 f", "23 s"}, []int{4, 4}},
		"an early success doesn't become part":   {[]string{"0 f", "1 s", "2 f", "3 f", "4 s"}, []int{4}},
		"events that are both count for a later": {[]string{"0 b", "1 b", "2 b"}, []int{3}},
	} {
		t.Run(name, func(t *testing.T) {
			matches, _ := run(three, 10, hits("a", tc.events...))
			var got []int
			for _, m := range matches {
				got = append(got, len(m.Evidence))
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("got matches with %v events, want %v", got, tc.want)
			}
		})
	}
}

func TestGroupsStaySeparate(t *testing.T) {
	events := slices.Concat(hits("a", "0 f", "1 f"), hits("b", "2 f", "3 s"), hits("c", "0 f", "1 f", "2 f", "3 s"))
	matches, _ := run(sequence(time.Minute, 3), 10, events)
	if len(matches) != 1 || matches[0].Group[0] != "c" || matches[0].First != t0 || matches[0].Last != t0.Add(3*time.Second) {
		t.Errorf("got %+v, want one match for c", matches)
	}
}

func TestLimits(t *testing.T) {
	flood := make([]clickhouse.Hit, 0, 2*maxEvidence)
	for i := range 2 * maxEvidence {
		flood = append(flood, clickhouse.Hit{EventID: fmt.Sprint(i), Time: t0, Count: 1, Group: []string{"a"}, Counted: true})
	}
	flood = append(flood, clickhouse.Hit{EventID: "success", Time: t0.Add(time.Second), Count: 1, Group: []string{"a"}, Final: true})
	matches, _ := run(sequence(time.Minute, 20), 10, flood)
	if len(matches) != 1 || !matches[0].Truncated || len(matches[0].Evidence) != maxEvidence+1 {
		t.Fatalf("got %d matches, want one with %d events that says it is truncated", len(matches), maxEvidence+1)
	}
	if !slices.ContainsFunc(matches[0].Evidence, func(e Evidence) bool { return e.EventID == "success" && e.Step == "success" }) {
		t.Error("the success isn't among the evidence")
	}

	matches, dropped := run(sequence(time.Second, 1), 2, slices.Concat(
		hits("a", "0 b"), hits("b", "0 b"), hits("c", "0 b"), hits("d", "0 b", "9 b")))
	if len(matches) != 2 || dropped != 3 {
		t.Errorf("got %d matches and %d dropped, want 2 and 3", len(matches), dropped)
	}
}

// The evaluator is compared with a slow version that follows the definition: for
// each event that can complete a match, look at every other event.
func TestEvaluatorFollowsTheDefinition(t *testing.T) {
	seed := uint64(time.Now().UnixNano())
	t.Logf("seed %d", seed)
	rnd := rand.New(rand.NewPCG(seed, 0))
	matched := 0
	for range 20_000 {
		rule := sequence(time.Duration(1+rnd.IntN(8))*time.Second, uint64(1+rnd.IntN(6)))
		threshold := rnd.IntN(3) == 0
		if threshold && rnd.IntN(2) == 0 {
			rule.distinct = &schema.Field{}
		}
		var events []clickhouse.Hit
		for g := range 1 + rnd.IntN(3) {
			var group []clickhouse.Hit
			for i := range rnd.IntN(16) {
				h := clickhouse.Hit{
					EventID: fmt.Sprintf("%d-%d", g, i), Time: t0.Add(time.Duration(rnd.IntN(25)) * time.Second), Count: uint32(1 + rnd.IntN(3)/2),
					Group: []string{fmt.Sprint(g)}, Counted: rnd.IntN(4) > 0, Value: string(rune('a' + rnd.IntN(7))),
				}
				h.Final = !h.Counted || threshold || rnd.IntN(6) == 0
				group = append(group, h)
			}
			slices.SortStableFunc(group, func(a, b clickhouse.Hit) int { return a.Time.Compare(b.Time) })
			events = append(events, group...)
		}
		got, _ := run(rule, 1000, events)
		want := byDefinition(rule, events)
		matched += len(want)
		if describe(got) != describe(want) {
			t.Fatalf("window %s, min_count %d, distinct %t, events %+v\ngot  %s\nwant %s", rule.window, rule.minCount, rule.distinct != nil, events, describe(got), describe(want))
		}
	}
	if matched < 10_000 {
		t.Errorf("only %d matches: the test isn't testing much", matched)
	}
}

func byDefinition(rule Rule, events []clickhouse.Hit) []Match {
	var matches []Match
	var until time.Time
	for _, last := range events {
		if !last.Final {
			continue
		}
		count, values := uint64(0), map[string]bool{}
		var window []clickhouse.Hit
		for _, h := range events {
			inside := h.Group[0] == last.Group[0] && !h.Time.After(last.Time) && !h.Time.Before(last.Time.Add(-rule.window))
			if inside && h.Counted {
				count += uint64(h.Count)
				values[h.Value] = true
				window = append(window, h)
			}
		}
		if rule.distinct != nil {
			count = uint64(len(values))
		}
		if count < rule.minCount {
			continue
		}
		n := len(matches)
		if n == 0 || matches[n-1].Group[0] != last.Group[0] || until.Before(last.Time.Add(-rule.window)) {
			matches = append(matches, Match{Group: last.Group, First: last.Time})
			n++
		}
		until = last.Time
		m := &matches[n-1]
		for _, h := range append(window, last) {
			if h.Time.Before(m.First) {
				m.First = h.Time
			}
			m.Last = last.Time
			if !slices.ContainsFunc(m.Evidence, func(e Evidence) bool { return e.EventID == h.EventID }) {
				m.Evidence = append(m.Evidence, Evidence{EventID: h.EventID})
			}
		}
	}
	return matches
}

func describe(matches []Match) string {
	s := ""
	for _, m := range matches {
		var ids []string
		for _, e := range m.Evidence {
			ids = append(ids, e.EventID)
		}
		slices.Sort(ids)
		s += fmt.Sprintf("[%s %s-%s %v]", m.Group[0], m.First.Format("05"), m.Last.Format("05"), ids)
	}
	return s
}

func TestAroundJoinsOverlappingRanges(t *testing.T) {
	r := func(from, to int) clickhouse.TimeRange {
		return clickhouse.TimeRange{From: t0.Add(time.Duration(from) * time.Minute), To: t0.Add(time.Duration(to) * time.Minute)}
	}
	got := around([]clickhouse.TimeRange{r(0, 1), r(8, 9), r(60, 61)}, 5*time.Minute)
	if want := []clickhouse.TimeRange{r(-5, 14), r(55, 66)}; !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}
