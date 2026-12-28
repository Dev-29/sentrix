package clickhouse

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2"
	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"

	"sentrix/internal/config"
	"sentrix/internal/schema"
)

// Events reads and writes the events table.
type Events struct {
	conn driver.Conn
}

// OpenEvents returns a handle that connects on first use.
func OpenEvents(cfg config.ClickHouse) (*Events, error) {
	opts := options(cfg)
	opts.Compression = &clickhouse.Compression{Method: clickhouse.CompressionLZ4}
	opts.DialTimeout = 5 * time.Second
	conn, err := clickhouse.Open(opts)
	if err != nil {
		return nil, fmt.Errorf("open clickhouse: %w", err)
	}
	return &Events{conn}, nil
}

// Close releases the connections.
func (e *Events) Close() error { return e.conn.Close() }

var columns = func() string {
	names := make([]string, len(schema.Fields))
	for i, f := range schema.Fields {
		names[i] = f.Column
	}
	return strings.Join(names, ", ")
}()

// Insert stores events in one block. It returns nil only once ClickHouse has
// accepted all of them.
func (e *Events) Insert(ctx context.Context, events []schema.Event) error {
	// An async insert could be acknowledged from memory.
	ctx = clickhouse.Context(ctx, clickhouse.WithSettings(clickhouse.Settings{"async_insert": 0}))
	batch, err := e.conn.PrepareBatch(ctx, "INSERT INTO events ("+columns+")")
	if err != nil {
		return fmt.Errorf("prepare insert: %w", err)
	}
	defer batch.Close() //nolint:errcheck // a no-op after Send
	for i := range events {
		if err := batch.AppendStruct(&events[i]); err != nil {
			return fmt.Errorf("append event: %w", err)
		}
	}
	if err := batch.Send(); err != nil {
		return fmt.Errorf("insert events: %w", err)
	}
	return nil
}

// Filter keeps events whose field equals a value.
type Filter struct {
	Field schema.Field
	Value string
}

// Query selects events. Filters are combined with AND.
type Query struct {
	Since   time.Time
	Filters []Filter
	Limit   int
}

// textEscaper prepares a string parameter. ClickHouse reads parameters in its
// escaped text format, and the driver leaves that to the caller: without this, a
// value with a backslash fails or matches something else.
var textEscaper = strings.NewReplacer(`\`, `\\`, "\t", `\t`, "\n", `\n`, "\r", `\r`, "\x00", `\0`)

// Search returns matching events, newest first. An event that was delivered
// more than once is returned once.
func (e *Events) Search(ctx context.Context, q Query) ([]schema.Event, error) {
	// Only column names and types from the schema allowlist become SQL text.
	// Every value is sent separately as a server-side parameter.
	sql := "SELECT " + columns + " FROM events WHERE timestamp >= fromUnixTimestamp64Milli({since:Int64})"
	params := clickhouse.Parameters{
		"since": fmt.Sprint(q.Since.UnixMilli()),
		"limit": fmt.Sprint(q.Limit),
	}
	for i, f := range q.Filters {
		value, err := f.Field.ParseValue(f.Value)
		if err != nil {
			return nil, err
		}
		if f.Field.Type == "String" {
			value = textEscaper.Replace(value)
		}
		name := fmt.Sprintf("p%d", i)
		sql += fmt.Sprintf(" AND %s = {%s:%s}", f.Field.Column, name, f.Field.Type)
		params[name] = value
	}
	sql += " ORDER BY timestamp DESC, event_id LIMIT 1 BY event_id LIMIT {limit:UInt32}"

	ctx = clickhouse.Context(ctx, clickhouse.WithParameters(params),
		clickhouse.WithSettings(clickhouse.Settings{"max_execution_time": 30}))
	var out []schema.Event
	if err := e.conn.Select(ctx, &out, sql); err != nil {
		return nil, fmt.Errorf("search events: %w", err)
	}
	return out, nil
}
