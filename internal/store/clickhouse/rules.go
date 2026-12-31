package clickhouse

import (
	"context"
	"fmt"
	"strings"
	"time"

	"sentrix/internal/schema"
)

// RuleQuery describes the events that a detection rule looks at.
type RuleQuery struct {
	Counted  Condition // events that count towards MinCount
	Final    Condition // events that can complete a match
	MinCount uint64
	GroupBy  []schema.Field
	// Distinct makes MinCount count the different values of this field instead of events.
	// Events that lack one are left out.
	Distinct *schema.Field
	// PartialGroups includes events that lack a value in one of the GroupBy fields.
	PartialGroups bool
	Suppressions  []Condition // Hit.Fits says which of them an event fits
	// Only events stored after Since and until Until count as new.
	Since, Until time.Time
}

// TimeRange is a range of event times. It includes both ends.
type TimeRange struct{ From, To time.Time }

// Hit is an event that a rule looks at.
type Hit struct {
	EventID        string
	Time           time.Time
	Count          uint32   // how many times it happened
	Group          []string // its values of the GroupBy fields
	Value          string   // of the Distinct field
	Counted, Final bool
	Fits           []bool // for each of the Suppressions
	Criticality    string // of the host
	ThreatMatch    bool
}

// NewEventTimes returns when the new events happened: for each hour that has any,
// the times of the first and the last one, in order.
func (e *Events) NewEventTimes(ctx context.Context, q RuleQuery) ([]TimeRange, error) {
	b := newBuilder()
	matches, err := b.ruleEvents(q)
	if err != nil {
		return nil, err
	}
	rows, err := e.conn.Query(e.context(ctx, b), `
		SELECT toUnixTimestamp64Milli(min(timestamp)) AS first, toUnixTimestamp64Milli(max(timestamp))
		FROM `+e.table+`
		WHERE ingested_at > `+b.time(q.Since)+` AND ingested_at <= `+b.time(q.Until)+` AND `+matches+`
		GROUP BY toStartOfHour(timestamp) ORDER BY first`)
	if err != nil {
		return nil, fmt.Errorf("find new events: %w", err)
	}
	defer rows.Close() //nolint:errcheck // rows.Err reports failures
	var ranges []TimeRange
	for rows.Next() {
		var first, last int64
		if err := rows.Scan(&first, &last); err != nil {
			return nil, fmt.Errorf("find new events: %w", err)
		}
		ranges = append(ranges, TimeRange{time.UnixMilli(first).UTC(), time.UnixMilli(last).UTC()})
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("find new events: %w", err)
	}
	return ranges, nil
}

// Hits calls each for the events of the rule that happened within the range,
// ordered by group and then by time. An event that was delivered more than once
// comes once. Groups without a new event, or with too few events for a match, are
// left out.
func (e *Events) Hits(ctx context.Context, q RuleQuery, r TimeRange, each func(Hit)) error {
	b := newBuilder()
	counted, err := b.condition(q.Counted)
	if err != nil {
		return err
	}
	final, err := b.condition(q.Final)
	if err != nil {
		return err
	}
	matches, err := b.ruleEvents(q)
	if err != nil {
		return err
	}
	fits := make([]string, len(q.Suppressions))
	for i, c := range q.Suppressions {
		if fits[i], err = b.condition(c); err != nil {
			return err
		}
	}
	value, enough := "''", "sumIf(event_count, is_counted)"
	if q.Distinct != nil {
		value, enough = b.asText(*q.Distinct), "uniqExactIf(value, is_counted)"
	}
	rows, err := e.conn.Query(e.context(ctx, b), `
		WITH hits AS (
			SELECT event_id, toUnixTimestamp64Milli(timestamp) AS at, event_count, `+b.group(q)+` AS group_values, `+value+` AS value,
				toBool(`+counted+`) AS is_counted, toBool(`+final+`) AS is_final,
				ingested_at > `+b.time(q.Since)+` AS is_new,
				CAST([`+strings.Join(fits, ", ")+`], 'Array(Bool)') AS fits, asset_criticality, threat_match
			FROM `+e.table+`
			WHERE timestamp >= `+b.time(r.From)+` AND timestamp <= `+b.time(r.To)+` AND `+matches+`
			ORDER BY ingested_at LIMIT 1 BY event_id
		)
		SELECT event_id, at, event_count, group_values, value, is_counted, is_final, fits, asset_criticality, threat_match FROM hits
		WHERE group_values IN (
			SELECT group_values FROM hits GROUP BY group_values
			HAVING `+enough+` >= `+b.bind("UInt64", fmt.Sprint(q.MinCount))+` AND max(is_final) AND max(is_new)
		)
		ORDER BY group_values, at, event_id`)
	if err != nil {
		return fmt.Errorf("read the events of a rule: %w", err)
	}
	defer rows.Close() //nolint:errcheck // rows.Err reports failures
	for rows.Next() {
		var h Hit
		var at int64
		if err := rows.Scan(&h.EventID, &at, &h.Count, &h.Group, &h.Value, &h.Counted, &h.Final, &h.Fits, &h.Criticality, &h.ThreatMatch); err != nil {
			return fmt.Errorf("read the events of a rule: %w", err)
		}
		h.Time = time.UnixMilli(at).UTC()
		each(h)
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("read the events of a rule: %w", err)
	}
	return nil
}

// ruleEvents returns the test for all events that the rule looks at.
func (b *builder) ruleEvents(q RuleQuery) (string, error) {
	sql, err := b.condition(Condition{Op: Any, Args: []Condition{q.Counted, q.Final}})
	if err == nil && !q.PartialGroups {
		sql += " AND NOT has(" + b.group(q) + ", '')"
	}
	if err == nil && q.Distinct != nil {
		sql += " AND " + b.asText(*q.Distinct) + " != ''"
	}
	return sql, err
}

func (b *builder) group(q RuleQuery) string {
	values := make([]string, len(q.GroupBy))
	for i, f := range q.GroupBy {
		values[i] = b.asText(f)
	}
	return "[" + strings.Join(values, ", ") + "]"
}

// asText returns the value of a field as text, which is empty if there is none.
func (b *builder) asText(f schema.Field) string { return "ifNull(toString(" + b.field(f) + "), '')" }
