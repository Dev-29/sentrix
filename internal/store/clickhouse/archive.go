package clickhouse

import (
	"context"
	"fmt"
	"maps"
	"strings"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2"

	"sentrix/internal/schema"
)

// Bucket is a place in S3-compatible storage. ClickHouse writes to it directly.
type Bucket struct {
	URL                  string // with the name of the bucket, such as https://s3.example/logs/siem
	AccessKey, SecretKey string
}

// EventDay says how many events there are from one day.
type EventDay struct {
	Day        time.Time // its first moment, in UTC
	LastStored time.Time // when the newest of them was stored
}

// EventDays returns the days in a range that have events.
func (e *Events) EventDays(ctx context.Context, r TimeRange) ([]EventDay, error) {
	b := newBuilder()
	rows, err := e.conn.Query(e.context(ctx, b), `
		SELECT toInt64(toUnixTimestamp(toStartOfDay(timestamp))) AS day, toUnixTimestamp64Milli(max(ingested_at))
		FROM events WHERE timestamp >= `+b.time(r.From)+` AND timestamp < `+b.time(r.To)+` GROUP BY day ORDER BY day`)
	if err != nil {
		return nil, fmt.Errorf("list the days with events: %w", err)
	}
	defer rows.Close() //nolint:errcheck // rows.Err reports failures
	var days []EventDay
	for rows.Next() {
		var day, last int64
		if err := rows.Scan(&day, &last); err != nil {
			return nil, fmt.Errorf("list the days with events: %w", err)
		}
		days = append(days, EventDay{time.Unix(day, 0).UTC(), time.UnixMilli(last).UTC()})
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list the days with events: %w", err)
	}
	return days, nil
}

// archiveColumns are the columns of an archive file. Addresses become text, because
// Parquet has no type for them. Many programs refuse a whole file if one text in it
// isn't valid UTF-8, and anyone can log such bytes. So a line with them is in
// raw_base64 instead of raw, as on its way from the agent. In the other columns, a
// replacement character takes their place.
var archiveColumns = func() string {
	var list []string
	for _, f := range schema.Fields {
		column := "e." + f.Column // without the e, it could be a column of this list
		switch {
		case f.Column == "raw":
			column = "if(isValidUTF8(e.raw), e.raw, '')"
		case f.Type == "IPv6":
			column = "replaceRegexpOne(toString(" + column + "), '^::ffff:([0-9.]+)$', '\\\\1')"
		case f.Type == "String":
			column = "toValidUTF8(" + column + ")"
		case f.Column == "attributes":
			column = "mapApply((k, v) -> (toValidUTF8(k), toValidUTF8(v)), e.attributes)"
		}
		list = append(list, column+" AS "+f.Column)
	}
	return strings.Join(append(list, "if(isValidUTF8(e.raw), '', base64Encode(e.raw)) AS raw_base64"), ", ")
}()

// ArchiveDay copies all events of a day to a Parquet file in the bucket and returns
// how many there are. It replaces an earlier file only if there are at least as many
// events as in that one, and returns no error only after it has read the new file and
// counted them.
func (e *Events) ArchiveDay(ctx context.Context, day time.Time, bucket Bucket, earlier uint64) (uint64, error) {
	settings := clickhouse.Settings{
		"max_execution_time": 0, "max_threads": 2, // it has time, and shouldn't slow down anything else
		"s3_truncate_on_insert":                    1,
		"output_format_parquet_compression_method": "zstd",
		"output_format_parquet_row_group_size":     100_000, // all of a group is in memory
	}
	query := func(b *builder, options ...clickhouse.QueryOption) context.Context {
		return clickhouse.Context(ctx, append(options, clickhouse.WithParameters(b.params), clickhouse.WithSettings(maps.Clone(settings)))...)
	}
	count := func(b *builder, from string) (n uint64, err error) {
		err = e.conn.QueryRow(query(b), "SELECT count() FROM "+from).Scan(&n)
		return n, err
	}
	// ClickHouse hides the arguments of s3 in its logs.
	file := func(b *builder) string {
		return "s3(" + b.text(strings.TrimRight(bucket.URL, "/")+"/events-"+day.Format(time.DateOnly)+".parquet") + ", " +
			b.text(bucket.AccessKey) + ", " + b.text(bucket.SecretKey) + ", 'Parquet')"
	}
	// FINAL leaves out events that were delivered twice.
	table := func(b *builder) string {
		return "events AS e FINAL WHERE e.timestamp >= " + b.time(day) + " AND e.timestamp < " + b.time(day.AddDate(0, 0, 1))
	}

	b := newBuilder()
	stored, err := count(b, table(b))
	if err != nil {
		return 0, fmt.Errorf("count the events: %w", err)
	}
	if stored < earlier {
		return 0, fmt.Errorf("there are only %d events, but the archive has %d; it was left as it is", stored, earlier)
	}
	var written uint64
	b = newBuilder()
	if err := e.conn.Exec(query(b, clickhouse.WithProgress(func(p *clickhouse.Progress) { written += p.WroteRows })),
		"INSERT INTO FUNCTION "+file(b)+" SELECT "+archiveColumns+" FROM "+table(b)); err != nil {
		return 0, fmt.Errorf("write the file: %w", err)
	}
	b = newBuilder()
	read, err := count(b, file(b))
	if err != nil {
		return 0, fmt.Errorf("read the file again: %w", err)
	}
	// More events can have arrived in the meantime.
	if read != written || read < stored {
		return 0, fmt.Errorf("the file has %d events, but %d were written and %d are stored", read, written, stored)
	}
	return read, nil
}
