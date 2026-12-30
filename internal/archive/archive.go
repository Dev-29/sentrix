// Package archive copies each day of events to S3-compatible storage, before
// ClickHouse deletes them.
package archive

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"

	"sentrix/internal/store/clickhouse"
	"sentrix/internal/store/postgres"
)

const (
	every = time.Hour
	// Retention is how many days ClickHouse keeps events, as the table's TTL says.
	Retention = 30
	// settle is how long a day has to be over. Most late events have arrived by then.
	settle = 2 * time.Hour
	// pause is the time between two copies of a day that still gets events.
	pause = 24 * time.Hour
	// margin is how long before a copy an event may have got its time of storage and
	// still be missing in it.
	margin = time.Hour
)

var copies = promauto.NewCounterVec(prometheus.CounterOpts{
	Name: "archive_days_total",
	Help: "Attempts to copy a day of events to the archive.",
}, []string{"status"})

func init() {
	for _, status := range []string{"ok", "failed"} {
		copies.WithLabelValues(status) // so that both exist from the start
	}
}

// Archiver copies days of events.
type Archiver struct {
	events *clickhouse.Events
	days   *postgres.Archive
	bucket clickhouse.Bucket
	log    *slog.Logger
}

// New returns an archiver that writes to bucket.
func New(events *clickhouse.Events, days *postgres.Archive, bucket clickhouse.Bucket, log *slog.Logger) *Archiver {
	return &Archiver{events, days, bucket, log}
}

// Run looks every hour whether there is something to copy, until ctx is done.
func (a *Archiver) Run(ctx context.Context) {
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		if _, err := a.Pass(ctx, time.Now()); err != nil && ctx.Err() == nil {
			a.log.Error("events couldn't be archived, will retry in an hour", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// Pass copies the days that are due at the time now and returns how many it has
// copied. If one fails, it goes on with the others.
func (a *Archiver) Pass(ctx context.Context, now time.Time) (done int, err error) {
	first := firstDay(now)
	days, err := a.events.EventDays(ctx, clickhouse.TimeRange{From: first, To: now})
	if err != nil {
		return 0, err
	}
	known, err := a.days.Days(ctx, first)
	if err != nil {
		return 0, err
	}
	copied := map[time.Time]postgres.ArchivedDay{}
	for _, d := range known {
		copied[d.Day] = d
	}
	var errs []error
	for _, d := range days {
		if !due(now, d, copied[d.Day]) {
			continue
		}
		begun := time.Now()
		n, err := a.events.ArchiveDay(ctx, d.Day, a.bucket, uint64(copied[d.Day].Events)) //nolint:gosec // never negative
		if ctx.Err() != nil {
			return done, ctx.Err() // the server stops
		}
		if err != nil {
			copies.WithLabelValues("failed").Inc()
			errs = append(errs, fmt.Errorf("%s: %w", d.Day.Format(time.DateOnly), err), a.days.Failed(ctx, d.Day, err))
			continue
		}
		if err := a.days.Done(ctx, d.Day, n, now); err != nil {
			return done, errors.Join(append(errs, err)...)
		}
		copies.WithLabelValues("ok").Inc()
		done++
		a.log.Info("events archived", "day", d.Day.Format(time.DateOnly), "events", n, "duration", time.Since(begun).Round(time.Millisecond).String())
	}
	return done, errors.Join(errs...)
}

// firstDay returns the oldest day that still has all of its events.
func firstDay(now time.Time) time.Time {
	return now.UTC().Truncate(24*time.Hour).AddDate(0, 0, 1-Retention)
}

// due reports whether a day needs a copy, or another one because it has got events
// since the last one.
func due(now time.Time, d clickhouse.EventDay, last postgres.ArchivedDay) bool {
	if d.Day.Before(firstDay(now)) || now.Before(d.Day.AddDate(0, 0, 1).Add(settle)) {
		return false
	}
	return last.ArchivedAt.IsZero() ||
		d.LastStored.After(last.ArchivedAt.Add(-margin)) && !now.Before(last.ArchivedAt.Add(pause))
}
