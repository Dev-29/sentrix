package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"sentrix/internal/config"
	"sentrix/internal/store/clickhouse"
	"sentrix/internal/store/postgres"
)

const maxAlertLimit = 1000

var alertStatuses = map[string][]postgres.Status{
	"new":           {postgres.StatusNew},
	"investigating": {postgres.StatusInvestigating},
	"closed":        {postgres.StatusClosed},
	"suppressed":    {postgres.StatusSuppressed},
	"open":          {postgres.StatusNew, postgres.StatusInvestigating},
	"all":           {postgres.StatusNew, postgres.StatusInvestigating, postgres.StatusClosed},
}

func (c cli) listAlerts(ctx context.Context, args []string) int {
	cmd := c.newCommand("admin alert list")
	limit := cmd.flags.Int("limit", 20, "most alerts to print")
	which := cmd.flags.String("status", "all", "new, investigating, closed, suppressed, open (the first two) or all (the first three)")
	if !cmd.parse(args) {
		return 2
	}
	if *limit < 1 || *limit > maxAlertLimit {
		cmd.fail(fmt.Errorf("--limit must be from 1 to %d", maxAlertLimit))
		return 2
	}
	statuses, ok := alertStatuses[*which]
	if !ok {
		cmd.fail(fmt.Errorf("--status %q isn't one of new, investigating, closed, suppressed, open and all", *which))
		return 2
	}
	return cmd.withDetections(func(d *postgres.Detections) error {
		alerts, err := d.Alerts(ctx, *limit, statuses...)
		if err != nil {
			return err
		}
		for _, a := range alerts {
			_, _ = fmt.Fprintln(c.stdout, formatAlert(a))
		}
		_, _ = fmt.Fprintf(c.stderr, "%d alerts\n", len(alerts))
		return nil
	})
}

// showAlert prints an alert and the events that belong to it.
func (c cli) showAlert(ctx context.Context, args []string) int {
	cmd := c.newCommand("admin alert show")
	id, ok := cmd.parseNumber(args, "the number of an alert")
	if !ok {
		return 2
	}
	cfg, _, err := cmd.load(config.NeedsPostgres, config.NeedsClickHouse)
	if err != nil {
		return cmd.fail(err)
	}
	events, err := clickhouse.OpenEvents(cfg.ClickHouse)
	if err != nil {
		return cmd.fail(err)
	}
	defer events.Close() //nolint:errcheck // read-only
	return cmd.withDetections(func(d *postgres.Detections) error {
		a, err := d.Alert(ctx, id)
		if err != nil {
			return err
		}
		evidence, err := d.Evidence(ctx, id)
		if err != nil {
			return err
		}
		ids, step := make([]string, len(evidence)), map[string]string{}
		for i, e := range evidence {
			ids[i], step[e.EventID] = e.EventID, e.Step
		}
		found, err := events.Get(ctx, ids, clickhouse.TimeRange{From: a.FirstEventAt, To: a.LastEventAt})
		if err != nil {
			return err
		}
		_, _ = fmt.Fprintln(c.stdout, formatAlert(a))
		for _, e := range found {
			prefix := ""
			if s := step[e.EventID]; s != "" {
				prefix = "[" + printable(s) + "] "
			}
			_, _ = fmt.Fprintln(c.stdout, prefix+formatEvent(e))
		}
		if err := c.printHistory(ctx, d, id); err != nil {
			return err
		}
		_, _ = fmt.Fprintf(c.stderr, "%d events\n", len(found))
		if a.EvidenceTruncated {
			_, _ = fmt.Fprintln(c.stderr, "there were more: search for the same fields and times to see them all")
		}
		if missing := len(evidence) - len(found); missing > 0 {
			_, _ = fmt.Fprintf(c.stderr, "%d events are no longer stored\n", missing)
		}
		return nil
	})
}

// printHistory prints the notes and notifications of an alert.
func (c cli) printHistory(ctx context.Context, d *postgres.Detections, id int64) error {
	notes, err := d.Notes(ctx, id)
	if err != nil {
		return err
	}
	deliveries, err := d.Deliveries(ctx, id)
	if err != nil {
		return err
	}
	for _, n := range notes {
		_, _ = fmt.Fprintf(c.stdout, "note %s by=%s %s\n", formatTime(n.At), printable(n.Author), printable(n.Text))
	}
	for _, x := range deliveries {
		state := "waiting"
		if !x.SentAt.IsZero() {
			state = "sent=" + formatTime(x.SentAt)
		}
		line := fmt.Sprintf("notification %s %s failed_attempts=%d", x.Channel, state, x.Attempts)
		if x.LastError != "" {
			line += " error=" + printable(x.LastError)
		}
		_, _ = fmt.Fprintln(c.stdout, line)
	}
	return nil
}

func formatAlert(a postgres.Alert) string {
	status := string(a.Status)
	if a.CloseReason != "" {
		status += "=" + a.CloseReason
	}
	line := fmt.Sprintf("#%d %s risk=%d %s events=%d", a.ID, status, a.RiskScore, formatMatch(a.Level, a.Title, a.Group, a.FirstEventAt, a.LastEventAt), a.Events)
	if a.Detail != "" {
		line += " detail=" + printable(a.Detail)
	}
	if a.SuppressionID != 0 {
		line += fmt.Sprintf(" suppression=%d", a.SuppressionID)
	}
	return line + " rule_id=" + a.RuleID
}

func (c cli) investigateAlert(ctx context.Context, args []string) int {
	cmd := c.newCommand("admin alert investigate")
	by := cmd.byFlag()
	id, ok := cmd.parseNumber(args, "the number of an alert")
	if !ok {
		return 2
	}
	return cmd.changeAlert(ctx, "alert.investigate", id, *by, "", func(d *postgres.Detections) error { return d.Investigate(ctx, id, *by) })
}

func (c cli) closeAlert(ctx context.Context, args []string) int {
	cmd := c.newCommand("admin alert close")
	by := cmd.byFlag()
	reason := cmd.flags.String("reason", "", strings.Join(postgres.CloseReasons, ", ")+" (required)")
	note := cmd.flags.String("note", "", "what you found out")
	id, ok := cmd.parseNumber(args, "the number of an alert")
	if !ok {
		return 2
	}
	if !slices.Contains(postgres.CloseReasons, *reason) {
		cmd.fail(fmt.Errorf("--reason must be one of %s", strings.Join(postgres.CloseReasons, ", ")))
		return 2
	}
	return cmd.changeAlert(ctx, "alert.close", id, *by, *reason, func(d *postgres.Detections) error { return d.Close(ctx, id, *reason, *by, *note) })
}

func (c cli) noteAlert(ctx context.Context, args []string) int {
	cmd := c.newCommand("admin alert note")
	by := cmd.byFlag()
	text := cmd.flags.String("text", "", "the note (required)")
	id, ok := cmd.parseNumber(args, "the number of an alert")
	if !ok {
		return 2
	}
	if *text == "" {
		cmd.fail(errors.New("--text is required"))
		return 2
	}
	return cmd.changeAlert(ctx, "alert.note", id, *by, "", func(d *postgres.Detections) error { return d.AddNote(ctx, id, *by, *text) })
}

// byFlag asks for the name that the notes of the alert show.
func (c command) byFlag() *string { return c.flags.String("by", osUser(), "your name") }

func (c command) changeAlert(ctx context.Context, action string, id int64, by, detail string, do func(*postgres.Detections) error) int {
	if by != osUser() {
		detail = strings.TrimSpace("as " + by + " " + detail)
	}
	return c.change(ctx, action, strconv.FormatInt(id, 10), detail, func(db *sql.DB) error { return do(postgres.NewDetections(db)) })
}

// parseNumber reads the flags and a number.
func (c command) parseNumber(args []string, what string) (int64, bool) {
	arg, ok := c.parseOne(args, what)
	if !ok {
		return 0, false
	}
	n, err := strconv.ParseInt(strings.TrimPrefix(arg, "#"), 10, 64)
	if err != nil {
		c.fail(fmt.Errorf("%s is a whole number, such as 12", what))
		return 0, false
	}
	return n, true
}
