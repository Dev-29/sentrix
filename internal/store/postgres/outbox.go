package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// Notification is an alert that has to be announced on a channel.
type Notification struct {
	ID       int64
	Channel  string
	Attempts int // that failed
	Alert    Alert
}

// Delivery is the state of a notification.
type Delivery struct {
	Channel, LastError string
	Attempts           int       // that failed
	SentAt             time.Time // zero if it hasn't been sent
}

// SendNext gives the oldest notification that is due on the channel to send, and
// records the result: it is sent, or due again after the time that send returns.
// It returns false if none is due.
//
// Nobody else sends the notification in the meantime. If the result can't be
// recorded, the notification is sent again: that is better than losing it.
func (d *Detections) SendNext(ctx context.Context, channel string, send func(Notification) (retryAfter time.Duration, err error)) (found bool, err error) {
	tx, err := d.db.BeginTx(ctx, nil)
	if err != nil {
		return false, fmt.Errorf("read outbox: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck // does nothing after a commit
	n := Notification{Channel: channel}
	var alertID int64
	err = tx.QueryRowContext(ctx, `
		SELECT notification_id, alert_id, attempts FROM notification_outbox
		WHERE channel = $1 AND sent_at IS NULL AND next_attempt_at <= now()
		ORDER BY notification_id LIMIT 1 FOR UPDATE SKIP LOCKED`, channel).Scan(&n.ID, &alertID, &n.Attempts)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err == nil {
		n.Alert, err = oneAlert(ctx, tx, alertID)
	}
	if err != nil {
		return false, fmt.Errorf("read outbox: %w", err)
	}
	if retryAfter, sendErr := send(n); sendErr != nil {
		_, err = tx.ExecContext(ctx, `
			UPDATE notification_outbox SET attempts = attempts + 1, last_error = $2, next_attempt_at = clock_timestamp() + $3 * interval '1 millisecond'
			WHERE notification_id = $1`, n.ID, displayText(sendErr.Error()), retryAfter.Milliseconds())
	} else {
		_, err = tx.ExecContext(ctx, `UPDATE notification_outbox SET sent_at = clock_timestamp(), last_error = '' WHERE notification_id = $1`, n.ID)
	}
	if err == nil {
		err = tx.Commit()
	}
	if err != nil {
		return true, fmt.Errorf("record the result of a notification: %w", err)
	}
	return true, nil
}

// Waiting returns how many notifications haven't been sent, how many of them have
// failed before, and since when the oldest one waits.
func (d *Detections) Waiting(ctx context.Context) (waiting, failing int, since time.Time, err error) {
	var oldest sql.Null[time.Time]
	err = d.db.QueryRowContext(ctx, `
		SELECT count(*), count(*) FILTER (WHERE attempts > 0), min(created_at) FROM notification_outbox WHERE sent_at IS NULL`).
		Scan(&waiting, &failing, &oldest)
	if err != nil {
		return 0, 0, time.Time{}, fmt.Errorf("read outbox: %w", err)
	}
	return waiting, failing, oldest.V, nil
}

// Deliveries returns the state of an alert's notifications.
func (d *Detections) Deliveries(ctx context.Context, alertID int64) ([]Delivery, error) {
	return readAll(ctx, d.db, `
		SELECT channel, last_error, attempts, sent_at FROM notification_outbox WHERE alert_id = $1 ORDER BY channel`,
		func(rows *sql.Rows, x *Delivery) error {
			var sent sql.Null[time.Time]
			err := rows.Scan(&x.Channel, &x.LastError, &x.Attempts, &sent)
			x.SentAt = sent.V
			return err
		}, alertID)
}
