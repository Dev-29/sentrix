package clickhouse

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2"
	"github.com/ClickHouse/clickhouse-go/v2/ext"
	"github.com/ClickHouse/clickhouse-go/v2/lib/column"
	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"

	"sentrix/internal/config"
	"sentrix/internal/schema"
)

// Events reads and writes the events table.
type Events struct {
	conn   driver.Conn
	table  string
	sample *ext.Table // takes the place of the table, if set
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
	return &Events{conn: conn, table: "events"}, nil
}

// OpenSample returns a handle whose queries see only these events. Each query
// takes them along, so nothing is stored.
func OpenSample(ctx context.Context, cfg config.ClickHouse, sample []schema.Event) (*Events, error) {
	e, err := OpenEvents(cfg)
	if err != nil {
		return nil, err
	}
	if err := e.useSample(ctx, sample); err != nil {
		_ = e.Close()
		return nil, fmt.Errorf("prepare the sample: %w", err)
	}
	return e, nil
}

func (e *Events) useSample(ctx context.Context, sample []schema.Event) error {
	rows, err := e.conn.Query(ctx, "SELECT name, type FROM system.columns WHERE database = currentDatabase() AND table = 'events' ORDER BY position")
	if err != nil {
		return err
	}
	defer rows.Close() //nolint:errcheck // rows.Err reports failures
	var layout []func(*ext.Table) error
	for rows.Next() {
		var name, typ string
		if err := rows.Scan(&name, &typ); err != nil {
			return err
		}
		layout = append(layout, ext.Column(name, column.Type(typ)))
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if len(layout) != len(schema.Fields) {
		return errors.New("the events table doesn't fit this version; run: siem migrate")
	}
	table, err := ext.NewTable("sample_events", layout...)
	if err != nil {
		return err
	}
	for _, ev := range sample {
		row := reflect.ValueOf(ev)
		values := make([]any, row.NumField()) // a test makes sure that these are the columns in order
		for i := range values {
			values[i] = row.Field(i).Interface()
		}
		if err := table.Append(values...); err != nil {
			return err
		}
	}
	e.table, e.sample = table.Name(), table
	return nil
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

// Search returns matching events, newest first. An event that was delivered
// more than once is returned once.
func (e *Events) Search(ctx context.Context, q Query) ([]schema.Event, error) {
	b := newBuilder()
	sql := "SELECT " + columns + " FROM " + e.table + " WHERE timestamp >= " + b.time(q.Since)
	for _, f := range q.Filters {
		value, err := b.value(f.Field, f.Value)
		if err != nil {
			return nil, err
		}
		sql += " AND " + b.field(f.Field) + " = " + value
	}
	sql += " ORDER BY timestamp DESC, event_id LIMIT 1 BY event_id LIMIT " + b.bind("UInt32", fmt.Sprint(q.Limit))

	ctx = e.context(ctx, b)
	var out []schema.Event
	if err := e.conn.Select(ctx, &out, sql); err != nil {
		return nil, fmt.Errorf("search events: %w", err)
	}
	return out, nil
}

// Get returns the events with these IDs that happened within the range, oldest
// first. The range makes the search fast.
func (e *Events) Get(ctx context.Context, ids []string, r TimeRange) ([]schema.Event, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	b := newBuilder()
	list := make([]string, len(ids))
	for i, id := range ids {
		list[i] = b.text(id)
	}
	sql := "SELECT " + columns + " FROM " + e.table +
		" WHERE timestamp >= " + b.time(r.From) + " AND timestamp <= " + b.time(r.To) +
		" AND event_id IN (" + strings.Join(list, ", ") + ") ORDER BY timestamp, event_id LIMIT 1 BY event_id"
	var out []schema.Event
	if err := e.conn.Select(e.context(ctx, b), &out, sql); err != nil {
		return nil, fmt.Errorf("get events: %w", err)
	}
	return out, nil
}
