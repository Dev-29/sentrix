package parsers

import (
	"fmt"
	"strconv"
	"time"
)

// syslogTime parses either timestamp form. The classic one has no year or zone:
// it is read in timezone, in the year that brings it closest to collectedAt.
func syslogTime(stamp, timezone string, collectedAt time.Time) (time.Time, error) {
	if stamp[0] >= '0' && stamp[0] <= '9' {
		t, err := time.Parse(time.RFC3339Nano, stamp)
		if err != nil {
			return time.Time{}, fmt.Errorf("timestamp: %w", errFormat)
		}
		return t.UTC(), nil
	}
	loc, err := time.LoadLocation(timezone)
	if err != nil {
		return time.Time{}, fmt.Errorf("timezone: %w", errFormat)
	}
	var best time.Time
	year := collectedAt.In(loc).Year()
	for _, y := range []int{year - 1, year, year + 1} {
		// 29 February doesn't exist in most years, so an error only rules out y.
		clock, err := time.Parse("2006 Jan _2 15:04:05", strconv.Itoa(y)+" "+stamp)
		if err != nil {
			continue
		}
		if t := localTime(clock, loc, collectedAt); best.IsZero() || distance(t, collectedAt) < distance(best, collectedAt) {
			best = t
		}
	}
	if best.IsZero() {
		return time.Time{}, fmt.Errorf("timestamp: %w", errFormat)
	}
	return best, nil
}

// localTime returns the moment at which clocks in loc showed the same as clock,
// whose own zone is ignored. When the clocks go back, one hour happens twice.
// The reading closer to collectedAt is then the right one.
func localTime(clock time.Time, loc *time.Location, collectedAt time.Time) time.Time {
	clock = time.Date(clock.Year(), clock.Month(), clock.Day(), clock.Hour(), clock.Minute(), clock.Second(), clock.Nanosecond(), time.UTC)
	var best time.Time
	exists := false
	for _, days := range []int{-1, 1} { // the zone's offset before and after a possible change
		_, offset := clock.AddDate(0, 0, days).In(loc).Zone()
		t := clock.Add(-time.Duration(offset) * time.Second)
		_, actual := t.In(loc).Zone()
		// When the clocks go forward, an hour is skipped and neither reading exists.
		if e := actual == offset; best.IsZero() || e && !exists || e == exists && distance(t, collectedAt) < distance(best, collectedAt) {
			best, exists = t, e
		}
	}
	return best
}

func distance(a, b time.Time) time.Duration { return a.Sub(b).Abs() }
