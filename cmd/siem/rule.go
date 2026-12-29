package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"sentrix/internal/config"
	"sentrix/internal/detect"
	"sentrix/internal/store/postgres"
)

// importRules stores the rules in the given files and folders.
func (c cli) importRules(ctx context.Context, args []string) int {
	cmd := c.newCommand("admin rule import")
	if err := cmd.flags.Parse(args); err != nil {
		return 2
	}
	if cmd.flags.NArg() == 0 {
		cmd.fail(errors.New("give rule files or folders with .yml files"))
		return 2
	}
	rules, err := readRules(cmd.flags.Args())
	if err != nil {
		return cmd.fail(fmt.Errorf("nothing was imported:\n%w", err))
	}
	titles := make([]string, len(rules))
	for i, r := range rules {
		titles[i] = r.Title
	}
	return cmd.change(ctx, "rule.save", "", fmt.Sprintf("%d rules: %s", len(rules), strings.Join(titles, ", ")), func(db *sql.DB) error {
		added, err := postgres.NewDetections(db).ImportRules(ctx, rules)
		if err != nil {
			return err
		}
		_, _ = fmt.Fprintf(c.stdout, "imported %d rules, %d of them new; the detector uses them within a minute\n", len(rules), added)
		return nil
	})
}

// readRules returns all rules, or an error that names every file with a mistake.
func readRules(paths []string) ([]postgres.Rule, error) {
	var files []string
	for _, path := range paths {
		err := filepath.WalkDir(path, func(p string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			ext := filepath.Ext(p)
			if !entry.IsDir() && (p == path || ext == ".yml" || ext == ".yaml") {
				files = append(files, p)
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	if len(files) == 0 {
		return nil, errors.New("there are no .yml files")
	}
	var rules []postgres.Rule
	var errs []error
	fileOf := map[string]string{}
	for _, file := range files {
		rule, source, err := readRule(file)
		if other := fileOf[rule.ID]; err == nil && other != "" {
			err = fmt.Errorf("has the same id as %s", other)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", file, err))
			continue
		}
		fileOf[rule.ID] = file
		rules = append(rules, postgres.Rule{ID: rule.ID, Format: rule.Format, Title: rule.Title, Level: rule.Level, Source: source})
	}
	return rules, errors.Join(errs...)
}

func readRule(path string) (rule detect.Rule, source string, err error) {
	data, err := os.ReadFile(path) //nolint:gosec // the operator chooses the file
	if err != nil {
		return detect.Rule{}, "", err
	}
	rule, err = detect.Parse(data)
	return rule, string(data), err
}

func (c cli) listRules(ctx context.Context, args []string) int {
	cmd := c.newCommand("admin rule list")
	if !cmd.parse(args) {
		return 2
	}
	return cmd.withDetections(func(d *postgres.Detections) error {
		rules, err := d.Rules(ctx)
		if err != nil {
			return err
		}
		for _, r := range rules {
			state, lastRun := "off", "never"
			if r.Enabled {
				state = "on"
			}
			if !r.LastRunAt.IsZero() {
				lastRun = r.LastRunAt.UTC().Format(time.RFC3339)
			}
			_, _ = fmt.Fprintf(c.stdout, "%s %-3s %-13s last_run=%s title=%s", r.ID, state, r.Level, lastRun, printable(r.Title))
			if r.LastError != "" {
				_, _ = fmt.Fprintf(c.stdout, " error=%s", printable(r.LastError))
			}
			_, _ = fmt.Fprintln(c.stdout)
		}
		_, _ = fmt.Fprintf(c.stderr, "%d rules\n", len(rules))
		return nil
	})
}

// setRule turns one rule on or off.
func (c cli) setRule(ctx context.Context, args []string, enabled bool) int {
	action := "disable"
	if enabled {
		action = "enable"
	}
	cmd := c.newCommand("admin rule " + action)
	id, ok := cmd.parseOne(args, "the ID of a rule")
	if !ok {
		return 2
	}
	id = strings.ToLower(id)
	return cmd.change(ctx, "rule."+action, id, "", func(db *sql.DB) error {
		if err := postgres.NewDetections(db).SetRuleEnabled(ctx, id, enabled); err != nil {
			return err
		}
		_, _ = fmt.Fprintf(c.stdout, "%sd; the detector follows within a minute\n", action)
		return nil
	})
}

// testRule runs a rule file against sample events. It stores nothing.
func (c cli) testRule(ctx context.Context, args []string) int {
	cmd := c.newCommand("admin rule test")
	eventsPath := cmd.flags.String("events", "", "file with one event as JSON per line (required)")
	path, ok := cmd.parseOne(args, "a rule file")
	if !ok {
		return 2
	}
	if *eventsPath == "" {
		cmd.fail(errors.New("--events is required"))
		return 2
	}
	rule, _, err := readRule(path)
	if err != nil {
		return cmd.fail(fmt.Errorf("%s: %w", path, err))
	}
	f, err := os.Open(*eventsPath)
	if err != nil {
		return cmd.fail(err)
	}
	defer f.Close() //nolint:errcheck // read-only file
	sample, err := detect.ReadSample(f)
	if err != nil {
		return cmd.fail(fmt.Errorf("%s: %w", *eventsPath, err))
	}
	cfg, _, err := cmd.load(config.NeedsClickHouse)
	if err != nil {
		return cmd.fail(err)
	}
	matches, err := detect.Test(ctx, cfg.ClickHouse, rule, sample)
	if err != nil {
		return cmd.fail(err)
	}
	for _, m := range matches {
		_, _ = fmt.Fprintln(c.stdout, "match "+formatMatch(rule.Level, rule.Title, rule.GroupValues(m), m.First, m.Last)+fmt.Sprintf(" events=%d", len(m.Evidence)))
	}
	_, _ = fmt.Fprintf(c.stdout, "%d events, %d alerts\n", len(sample), len(matches))
	return 0
}

func formatMatch(level, title string, group []postgres.GroupValue, first, last time.Time) string {
	parts := []string{level, printable(title)}
	for _, g := range group {
		parts = append(parts, g.Field+"="+printable(g.Value))
	}
	return strings.Join(append(parts, "first="+formatTime(first), "last="+formatTime(last)), " ")
}

func formatTime(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000Z") }

// parseOne reads the flags and one other argument, in any order.
func (c command) parseOne(args []string, what string) (string, bool) {
	var rest []string
	for {
		if err := c.flags.Parse(args); err != nil {
			return "", false
		}
		if c.flags.NArg() == 0 {
			break
		}
		rest = append(rest, c.flags.Arg(0))
		args = c.flags.Args()[1:]
	}
	if len(rest) != 1 {
		c.fail(fmt.Errorf("give %s", what))
		return "", false
	}
	return rest[0], true
}

// withDetections runs f with the stored rules and alerts.
func (c command) withDetections(f func(*postgres.Detections) error) int {
	return c.withDB(func(db *sql.DB) error { return f(postgres.NewDetections(db)) })
}

func (c command) withDB(f func(*sql.DB) error) int {
	cfg, _, err := c.load(config.NeedsPostgres)
	if err != nil {
		return c.fail(err)
	}
	db, err := postgres.OpenDB(cfg.Postgres.DSN)
	if err != nil {
		return c.fail(err)
	}
	defer db.Close() //nolint:errcheck // nothing to flush
	if err := f(db); err != nil {
		return c.fail(err)
	}
	return 0
}
