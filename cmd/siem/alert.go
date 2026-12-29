package main

import (
	"context"
	"errors"
	"fmt"
	"strconv"

	"sentrix/internal/config"
	"sentrix/internal/store/clickhouse"
	"sentrix/internal/store/postgres"
)

const maxAlertLimit = 1000

func (c cli) listAlerts(ctx context.Context, args []string) int {
	cmd := c.newCommand("admin alert list")
	limit := cmd.flags.Int("limit", 20, "most alerts to print")
	if !cmd.parse(args) {
		return 2
	}
	if *limit < 1 || *limit > maxAlertLimit {
		cmd.fail(fmt.Errorf("--limit must be from 1 to %d", maxAlertLimit))
		return 2
	}
	return cmd.withDetections(func(d *postgres.Detections) error {
		alerts, err := d.Alerts(ctx, *limit)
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
	arg, ok := cmd.parseOne(args, "the number of an alert")
	if !ok {
		return 2
	}
	id, err := strconv.ParseInt(arg, 10, 64)
	if err != nil {
		cmd.fail(errors.New("the number of an alert is a whole number, such as 12"))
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

func formatAlert(a postgres.Alert) string {
	return fmt.Sprintf("#%d %s rule_id=%s", a.ID, formatMatch(a.Level, a.Title, a.Group, a.FirstEventAt, a.LastEventAt), a.RuleID)
}
