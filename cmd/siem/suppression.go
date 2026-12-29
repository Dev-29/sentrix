package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"sentrix/internal/detect"
	"sentrix/internal/store/postgres"
)

func (c cli) addSuppression(ctx context.Context, args []string) int {
	cmd := c.newCommand("admin suppression add")
	rule := cmd.flags.String("rule", "", "ID of the rule (required)")
	condition := cmd.flags.String("condition", "", "what all events of an alert must fit, such as 'source.ip: 10.0.0.5' (required)")
	owner := cmd.flags.String("owner", "", "who is responsible for it (required)")
	reason := cmd.flags.String("reason", "", "why these alerts aren't needed (required)")
	days := cmd.flags.Int("days", 0, "for how many days, at most 365 (required)")
	if !cmd.parse(args) {
		return 2
	}
	if *rule == "" || *condition == "" || *owner == "" || *reason == "" || *days < 1 {
		cmd.fail(errors.New("--rule, --condition, --owner, --reason and --days are required"))
		return 2
	}
	if _, err := detect.ParseSuppression(*condition); err != nil {
		return cmd.fail(fmt.Errorf("--condition: %w", err))
	}
	detail := fmt.Sprintf("%d days; %s; %s; %s", *days, *owner, *reason, *condition)
	return cmd.change(ctx, "suppression.add", strings.ToLower(*rule), detail, func(db *sql.DB) error {
		expires := time.Now().Add(time.Duration(min(*days, 100_000)) * 24 * time.Hour)
		id, err := postgres.NewDetections(db).AddSuppression(ctx, postgres.Suppression{
			RuleID: strings.ToLower(*rule), Condition: *condition, Owner: *owner, Reason: *reason, ExpiresAt: expires,
		})
		if err != nil {
			return err
		}
		_, _ = fmt.Fprintf(c.stdout, "added suppression %d, which ends at %s; the detector uses it within a minute\n", id, expires.UTC().Format(time.RFC3339))
		return nil
	})
}

func (c cli) listSuppressions(ctx context.Context, args []string) int {
	cmd := c.newCommand("admin suppression list")
	if !cmd.parse(args) {
		return 2
	}
	return cmd.withDetections(func(d *postgres.Detections) error {
		all, err := d.Suppressions(ctx)
		if err != nil {
			return err
		}
		for _, s := range all {
			state := "active"
			if !s.ExpiresAt.After(time.Now()) {
				state = "ended"
			}
			last := ""
			if !s.LastAlertAt.IsZero() {
				last = " last=" + formatTime(s.LastAlertAt)
			}
			_, _ = fmt.Fprintf(c.stdout, "#%d %s expires=%s rule=%s condition=%s owner=%s reason=%s alerts=%d%s\n",
				s.ID, state, s.ExpiresAt.UTC().Format(time.RFC3339), printable(s.RuleTitle), printable(s.Condition), printable(s.Owner), printable(s.Reason), s.Alerts, last)
		}
		_, _ = fmt.Fprintf(c.stderr, "%d suppressions\n", len(all))
		return nil
	})
}

func (c cli) endSuppression(ctx context.Context, args []string) int {
	cmd := c.newCommand("admin suppression end")
	id, ok := cmd.parseNumber(args, "the number of a suppression")
	if !ok {
		return 2
	}
	return cmd.change(ctx, "suppression.end", strconv.FormatInt(id, 10), "", func(db *sql.DB) error {
		return postgres.NewDetections(db).EndSuppression(ctx, id)
	})
}
