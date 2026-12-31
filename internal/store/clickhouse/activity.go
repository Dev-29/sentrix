package clickhouse

import (
	"context"
	"fmt"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
)

// Source is a kind of log on one host.
type Source struct{ AgentID, HostName, SourceType string }

// maxSources limits how many sources one check returns. An agent chooses the
// names of its sources.
const maxSources = 1000

// SilentSource is a source that sends nothing any more.
type SilentSource struct {
	Source
	LastAt time.Time // when its last event was stored
}

// SilentSources returns the sources whose silence at the time now is unusual: it
// has lasted for more than an hour, and more than twice as long as their longest
// pause in the last seven days. Sources that have sent logs for less than a day
// aren't judged yet.
func (e *Events) SilentSources(ctx context.Context, now time.Time) ([]SilentSource, error) {
	b := newBuilder()
	rows, err := e.conn.Query(e.context(ctx, b), `
		WITH arraySort(groupUniqArray(toInt64(toUnixTimestamp(bucket)))) AS buckets, max(last_at) AS last
		SELECT agent_id, host_name, source_type, toUnixTimestamp64Milli(last)
		FROM source_activity WHERE bucket >= `+b.time(now.AddDate(0, 0, -7))+`
		GROUP BY agent_id, host_name, source_type
		HAVING buckets[-1] - buckets[1] >= 86400
			AND dateDiff('second', last, `+b.time(now)+`) > greatest(3600, 2 * arrayMax(arrayDifference(buckets)))
		ORDER BY last DESC LIMIT `+b.bind("UInt32", fmt.Sprint(maxSources)))
	return readSources(rows, err, func(rows scanner, s *SilentSource) error {
		var last int64
		err := rows.Scan(&s.AgentID, &s.HostName, &s.SourceType, &last)
		s.LastAt = time.UnixMilli(last).UTC()
		return err
	})
}

// UnparsedSource is a source with many lines that no parser understood.
type UnparsedSource struct {
	Source
	Events, Failed uint64    // in the last hour
	Since          time.Time // start of the five minutes with the first of them
}

// UnparsedSources returns the sources of which more than 5% of the events in the
// hour before now couldn't be parsed, and at least 10.
func (e *Events) UnparsedSources(ctx context.Context, now time.Time) ([]UnparsedSource, error) {
	b := newBuilder()
	rows, err := e.conn.Query(e.context(ctx, b), `
		SELECT agent_id, host_name, source_type, sum(events) AS total, sum(failed) AS bad, toInt64(toUnixTimestamp(minIf(bucket, failed > 0)))
		FROM source_activity WHERE bucket > `+b.time(now.Add(-time.Hour))+`
		GROUP BY agent_id, host_name, source_type
		HAVING bad >= 10 AND bad > 0.05 * total
		ORDER BY bad DESC LIMIT `+b.bind("UInt32", fmt.Sprint(maxSources)))
	return readSources(rows, err, func(rows scanner, s *UnparsedSource) error {
		var since int64
		err := rows.Scan(&s.AgentID, &s.HostName, &s.SourceType, &s.Events, &s.Failed, &since)
		s.Since = time.Unix(since, 0).UTC()
		return err
	})
}

// SourceActivity is what a source has sent in the last hour.
type SourceActivity struct {
	Source
	Events, Failed uint64
	LastAt         time.Time // when its last event was stored
}

// Activity returns the sources of the last seven days, the busiest first.
func (e *Events) Activity(ctx context.Context, now time.Time) ([]SourceActivity, error) {
	b := newBuilder()
	hour := "bucket > " + b.time(now.Add(-time.Hour))
	rows, err := e.conn.Query(e.context(ctx, b), `
		SELECT agent_id, host_name, source_type, sumIf(events, `+hour+`) AS total, sumIf(failed, `+hour+`), toUnixTimestamp64Milli(max(last_at))
		FROM source_activity WHERE bucket >= `+b.time(now.AddDate(0, 0, -7))+`
		GROUP BY agent_id, host_name, source_type ORDER BY total DESC, agent_id, host_name, source_type LIMIT `+b.bind("UInt32", fmt.Sprint(maxSources)))
	return readSources(rows, err, func(rows scanner, s *SourceActivity) error {
		var last int64
		err := rows.Scan(&s.AgentID, &s.HostName, &s.SourceType, &s.Events, &s.Failed, &last)
		s.LastAt = time.UnixMilli(last).UTC()
		return err
	})
}

type scanner interface{ Scan(...any) error }

func readSources[T any](rows driver.Rows, err error, scan func(scanner, *T) error) ([]T, error) {
	if err != nil {
		return nil, fmt.Errorf("check the sources: %w", err)
	}
	defer rows.Close() //nolint:errcheck // rows.Err reports failures
	var all []T
	for rows.Next() {
		var x T
		if err := scan(rows, &x); err != nil {
			return nil, fmt.Errorf("check the sources: %w", err)
		}
		all = append(all, x)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("check the sources: %w", err)
	}
	return all, nil
}
