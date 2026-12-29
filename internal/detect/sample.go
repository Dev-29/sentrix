package detect

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"reflect"
	"slices"
	"time"

	"sentrix/internal/config"
	"sentrix/internal/envelope"
	"sentrix/internal/processor/parsers"
	"sentrix/internal/schema"
	"sentrix/internal/store/clickhouse"
)

const maxSampleEvents = 100_000

// ReadSample reads events to test a rule with, one JSON object per line, with the
// SIEM's field names. If a line has raw and a source_type with a parser, the
// parser fills in the event, and the other fields of the line are set after that.
func ReadSample(r io.Reader) ([]schema.Event, error) {
	in := bufio.NewReader(r)
	var events []schema.Event
	for line := 1; ; line++ {
		text, err := in.ReadBytes('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return nil, err
		}
		if len(bytes.TrimSpace(text)) > 0 {
			ev, err := sampleEvent(text)
			if err != nil {
				return nil, fmt.Errorf("line %d: %w", line, err)
			}
			if ev.EventID == "" {
				ev.EventID = fmt.Sprintf("line-%d", line)
			}
			if events = append(events, ev); len(events) > maxSampleEvents {
				return nil, fmt.Errorf("more than %d events", maxSampleEvents)
			}
		}
		if err != nil {
			return events, nil
		}
	}
}

func sampleEvent(line []byte) (schema.Event, error) {
	var fields map[string]jsontext.Value
	if err := json.Unmarshal(line, &fields); err != nil {
		return schema.Event{}, errors.New("not a JSON object with each name once")
	}
	timezone := "UTC"
	if v, ok := fields["timezone"]; ok {
		if err := json.Unmarshal(v, &timezone); err != nil {
			return schema.Event{}, errors.New("timezone must be text")
		}
		delete(fields, "timezone")
	}
	given := schema.Event{EventCount: 1, ParseStatus: schema.ParseOK}
	if err := setFields(&given, fields); err != nil {
		return schema.Event{}, err
	}
	now := time.Now().UTC().Truncate(time.Millisecond)
	if given.CollectedAt.IsZero() {
		given.CollectedAt = now
	}
	ev := given
	if parsers.Known(given.SourceType) && given.Raw != "" {
		parsed, err := parsers.Parse(envelope.Envelope{
			SourceType: given.SourceType, HostName: given.HostName, Timezone: timezone, CollectedAt: given.CollectedAt, Raw: []byte(given.Raw),
		})
		if err != nil {
			return schema.Event{}, fmt.Errorf("the parser for %s doesn't understand raw: %w", given.SourceType, err)
		}
		ev = parsed
		ev.CollectedAt = given.CollectedAt
		if ev.EventCount == 0 {
			ev.EventCount = 1
		}
		if ev.ParseStatus == "" {
			ev.ParseStatus = schema.ParseOK
		}
		if err := setFields(&ev, fields); err != nil {
			return schema.Event{}, err
		}
	}
	if ev.Timestamp.IsZero() {
		return schema.Event{}, errors.New("the event has no time: give @timestamp, or raw with a source_type")
	}
	if ev.Attributes == nil {
		ev.Attributes = map[string]string{}
	}
	ev.ReceivedAt, ev.IngestedAt = now, now
	return ev, nil
}

func setFields(ev *schema.Event, fields map[string]jsontext.Value) error {
	columns := reflect.ValueOf(ev).Elem()
	for name, value := range fields {
		f, ok := schema.Lookup(name)
		if !ok || slices.Contains([]string{"attributes", "received_at", "ingested_at", "parse_status"}, name) {
			return fmt.Errorf("%q isn't a field that a sample can set", name)
		}
		if key, ok := f.Attribute(); ok {
			text, err := scalar(value)
			if err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
			if ev.Attributes == nil {
				ev.Attributes = map[string]string{}
			}
			ev.Attributes[key] = text
			continue
		}
		column := columns.Field(slices.Index(schema.Fields, f)) // Event has its fields in the same order
		if err := setColumn(column, value); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
	}
	return nil
}

func setColumn(column reflect.Value, value jsontext.Value) error {
	switch p := column.Addr().Interface().(type) {
	case **netip.Addr:
		var ip netip.Addr
		if err := json.Unmarshal(value, &ip); err != nil || !ip.IsValid() {
			return errors.New("not an IP address")
		}
		ip = schema.StoredIP(ip)
		*p = &ip
		return nil
	default:
		if value.Kind() == 'n' || json.Unmarshal(value, p) != nil {
			return errors.New("the value doesn't fit the field")
		}
		return nil
	}
}

// scalar returns a JSON text, number or boolean as text.
func scalar(value jsontext.Value) (string, error) {
	switch value.Kind() {
	case '"':
		var s string
		err := json.Unmarshal(value, &s)
		return s, err
	case '0', 't', 'f':
		return string(value), nil
	default:
		return "", errors.New("want text, a number, true or false")
	}
}

// Test runs a rule against sample events, with the same queries as the detector.
func Test(ctx context.Context, cfg config.ClickHouse, rule Rule, sample []schema.Event) ([]Match, error) {
	events, err := clickhouse.OpenSample(ctx, cfg, sample)
	if err != nil {
		return nil, err
	}
	defer events.Close() //nolint:errcheck // read-only
	matches, _, err := find(ctx, events, rule, nil, time.UnixMilli(0), time.Now().Add(time.Minute))
	return matches, err
}
