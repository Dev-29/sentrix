package main

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"sentrix/internal/config"
	"sentrix/internal/schema"
	"sentrix/internal/store/clickhouse"
)

const maxSearchLimit = 10_000

// search prints matching events, one per line, newest first.
func (c cli) search(ctx context.Context, args []string) int {
	cmd := c.newCommand("admin search")
	last := cmd.flags.Duration("last", 15*time.Minute, "how far back to search, by event time")
	limit := cmd.flags.Int("limit", 100, "most events to print")
	var filters []clickhouse.Filter
	cmd.flags.Func("field", "only events with this value, as name=value (repeatable)", func(s string) error {
		name, value, ok := strings.Cut(s, "=")
		if !ok {
			return fmt.Errorf("want name=value")
		}
		field, ok := schema.Lookup(name)
		if !ok {
			return fmt.Errorf("unknown field %q", name)
		}
		if _, err := field.ParseValue(value); err != nil {
			return err
		}
		filters = append(filters, clickhouse.Filter{Field: field, Value: value})
		return nil
	})
	if !cmd.parse(args) {
		return 2
	}
	if *last <= 0 || *limit < 1 || *limit > maxSearchLimit {
		cmd.fail(fmt.Errorf("--last must be positive and --limit from 1 to %d", maxSearchLimit))
		return 2
	}
	cfg, _, err := cmd.load(config.NeedsClickHouse)
	if err != nil {
		return cmd.fail(err)
	}
	events, err := clickhouse.OpenEvents(cfg.ClickHouse)
	if err != nil {
		return cmd.fail(err)
	}
	defer events.Close() //nolint:errcheck // read-only
	now := time.Now()
	page, err := events.Search(ctx, clickhouse.Query{From: now.Add(-*last), To: now.Add(24 * time.Hour), Filters: filters, Limit: *limit})
	if err != nil {
		return cmd.fail(err)
	}
	for _, e := range page.Events {
		_, _ = fmt.Fprintln(c.stdout, formatEvent(e))
	}
	_, _ = fmt.Fprintf(c.stderr, "%d events\n", len(page.Events))
	switch {
	case page.Unfinished:
		_, _ = fmt.Fprintf(c.stderr, "the search took too long and only covers events since %s: narrow it with --last or --field\n", formatTime(page.Next.Time))
	case page.Next != clickhouse.Cursor{}:
		_, _ = fmt.Fprintln(c.stderr, "there may be more: raise --limit or narrow the search")
	}
	return 0
}

func formatEvent(e schema.Event) string {
	parts := []string{e.Timestamp.UTC().Format("2006-01-02T15:04:05.000Z")}
	add := func(name, value string) {
		if value != "" {
			parts = append(parts, name+"="+printable(value))
		}
	}
	add("host.name", e.HostName)
	add("agent.id", e.AgentID)
	add("source_type", e.SourceType)
	add("parse_status", e.ParseStatus)
	add("event.action", e.EventAction)
	add("event.outcome", e.EventOutcome)
	add("user.name", e.UserName)
	if e.SourceIP != nil {
		add("source.ip", e.SourceIP.Unmap().String())
	}
	add("source.geo.country", e.SourceGeoCountry)
	if e.SourceASN != nil {
		add("source.asn", strconv.FormatUint(uint64(*e.SourceASN), 10))
	}
	add("asset.criticality", e.AssetCriticality)
	if e.ThreatMatch {
		add("threat.match", "true")
	}
	if e.EventCount > 1 {
		add("event.count", strconv.FormatUint(uint64(e.EventCount), 10))
	}
	if e.TimestampSuspect {
		add("timestamp_suspect", "true")
	}
	if e.Truncated {
		add("truncated", "true")
	}
	return strings.Join(parts, " ") + " raw=" + printable(e.Raw)
}

// printable makes log content safe to print. Values with spaces or quotes are
// quoted.
func printable(s string) string {
	escaped := escape(s, "")
	if s == "" || strings.ContainsAny(s, ` "=`) {
		return `"` + strings.ReplaceAll(escaped, `"`, `\"`) + `"`
	}
	return escaped
}

// escape shows invisible characters as Go escapes, except for those in keep: a
// terminal acts on escape sequences, and others can disguise text.
func escape(s, keep string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && size == 1:
			fmt.Fprintf(&b, `\x%02x`, s[i])
		case r == '\\':
			b.WriteString(`\\`)
		case r == ' ' || unicode.IsPrint(r) || strings.ContainsRune(keep, r):
			b.WriteRune(r)
		default:
			quoted := strconv.QuoteRuneToASCII(r)
			b.WriteString(quoted[1 : len(quoted)-1])
		}
		i += size
	}
	return b.String()
}
