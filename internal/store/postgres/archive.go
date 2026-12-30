package postgres

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

// ArchivedDay says what happened to the copy of one day.
type ArchivedDay struct {
	Day         time.Time // its first moment, in UTC
	Events      int64     // in the copy
	ArchivedAt  time.Time // when that copy was begun, or zero if there is none
	FailedSince time.Time // zero if the last attempt worked
	LastError   string
}

// Archive remembers which days have been copied.
type Archive struct{ db *sql.DB }

// NewArchive returns the list of copies in db.
func NewArchive(db *sql.DB) *Archive { return &Archive{db} }

// Days returns all days that have been tried since the given one, oldest first.
func (a *Archive) Days(ctx context.Context, since time.Time) ([]ArchivedDay, error) {
	return readAll(ctx, a.db, `
		SELECT day, events, archived_at, failed_since, last_error FROM archived_days WHERE day >= $1 ORDER BY day`,
		func(rows *sql.Rows, d *ArchivedDay) error {
			var archived, failed sql.Null[time.Time]
			err := rows.Scan(&d.Day, &d.Events, &archived, &failed, &d.LastError)
			d.Day, d.ArchivedAt, d.FailedSince = d.Day.UTC(), archived.V.UTC(), failed.V.UTC()
			return err
		}, since.UTC().Format(time.DateOnly))
}

// Done notes that a day has a new copy, begun at the given time.
func (a *Archive) Done(ctx context.Context, day time.Time, events uint64, begun time.Time) error {
	_, err := a.db.ExecContext(ctx, `
		INSERT INTO archived_days (day, events, archived_at) VALUES ($1, $2, $3)
		ON CONFLICT (day) DO UPDATE SET events = $2, archived_at = $3, failed_since = NULL, last_error = ''`,
		day.UTC().Format(time.DateOnly), int64(events), begun) //nolint:gosec // nobody has that many
	if err != nil {
		return fmt.Errorf("save the archived day: %w", err)
	}
	return nil
}

// Failed notes why a day couldn't be copied. An earlier copy of it still counts.
func (a *Archive) Failed(ctx context.Context, day time.Time, why error) error {
	_, err := a.db.ExecContext(ctx, `
		INSERT INTO archived_days (day, failed_since, last_error) VALUES ($1, now(), $2)
		ON CONFLICT (day) DO UPDATE SET failed_since = coalesce(archived_days.failed_since, now()), last_error = $2`,
		day.UTC().Format(time.DateOnly), displayText(why.Error()))
	if err != nil {
		return fmt.Errorf("save the failure: %w", err)
	}
	return nil
}
