package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// CloseReasons are the results that an investigation can have.
var CloseReasons = []string{"true_positive", "false_positive", "benign"}

// maxNote limits a note, in bytes.
const maxNote = 10_000

// Note is something that a person wrote about an alert, or a change of its status.
type Note struct {
	Author, Text string
	At           time.Time
}

// Investigate marks a new alert as being worked on by author.
func (d *Detections) Investigate(ctx context.Context, id int64, author string) error {
	return d.changeStatus(ctx, id, StatusNew, StatusInvestigating, "", author, "started to investigate")
}

// Close ends the investigation of an alert with one of the CloseReasons. comment
// can be empty.
func (d *Detections) Close(ctx context.Context, id int64, reason, author, comment string) error {
	if !slices.Contains(CloseReasons, reason) {
		return fmt.Errorf("the reason must be one of %s", strings.Join(CloseReasons, ", "))
	}
	text := "closed as " + strings.ReplaceAll(reason, "_", " ")
	if comment != "" {
		text += ": " + comment
	}
	return d.changeStatus(ctx, id, StatusInvestigating, StatusClosed, reason, author, text)
}

// changeStatus makes one step of the lifecycle. If two people try, one gets an error.
func (d *Detections) changeStatus(ctx context.Context, id int64, from, to Status, reason, author, note string) error {
	tx, err := d.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("change alert: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck // does nothing after a commit
	var status Status
	err = tx.QueryRowContext(ctx, `SELECT status FROM alerts WHERE alert_id = $1 FOR UPDATE`, id).Scan(&status)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNoAlert
	}
	if err != nil {
		return fmt.Errorf("change alert: %w", err)
	}
	if status != from {
		return fmt.Errorf("the alert is %s; only one that is %s can become %s", status, from, to)
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE alerts SET status = $2, close_reason = nullif($3, ''), updated_at = now() WHERE alert_id = $1`, id, to, reason); err != nil {
		return fmt.Errorf("change alert: %w", err)
	}
	if err := addNote(ctx, tx, id, author, note); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("change alert: %w", err)
	}
	return nil
}

// AddNote adds a note to an alert, whatever its status is.
func (d *Detections) AddNote(ctx context.Context, id int64, author, text string) error {
	if _, err := d.Alert(ctx, id); err != nil {
		return err
	}
	return addNote(ctx, d.db, id, author, text)
}

type execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

func addNote(ctx context.Context, db execer, id int64, author, text string) error {
	if strings.TrimSpace(author) == "" || strings.TrimSpace(text) == "" || len(author) > maxName || len(text) > maxNote {
		return fmt.Errorf("a note needs an author of at most %d bytes and a text of at most %d", maxName, maxNote)
	}
	if _, err := db.ExecContext(ctx, `
		INSERT INTO alert_notes (alert_id, author, text) VALUES ($1, $2, $3)`, id, storable(author), storable(text)); err != nil {
		return fmt.Errorf("add note: %w", err)
	}
	return nil
}

// Notes returns the notes of an alert, oldest first.
func (d *Detections) Notes(ctx context.Context, alertID int64) ([]Note, error) {
	return readAll(ctx, d.db, `SELECT author, text, created_at FROM alert_notes WHERE alert_id = $1 ORDER BY note_id`,
		func(rows *sql.Rows, n *Note) error { return rows.Scan(&n.Author, &n.Text, &n.At) }, alertID)
}
