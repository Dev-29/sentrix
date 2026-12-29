//go:build integration

package clickhouse_test

import (
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"sentrix/internal/config"
	"sentrix/internal/schema"
	"sentrix/internal/store/clickhouse"
)

func openSample(t *testing.T, cfg config.ClickHouse, events ...schema.Event) *clickhouse.Events {
	t.Helper()
	sample, err := clickhouse.OpenSample(t.Context(), cfg, events)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sample.Close() })
	return sample
}

// matching returns the IDs of the events that pass the condition.
func matching(t *testing.T, events *clickhouse.Events, c clickhouse.Condition) (ids []string) {
	t.Helper()
	category, _ := schema.Lookup("event.count")
	q := clickhouse.RuleQuery{Counted: c, Final: c, MinCount: 1, GroupBy: []schema.Field{category}, Until: time.Now().Add(time.Minute)}
	err := events.Hits(t.Context(), q, clickhouse.TimeRange{From: time.Now().Add(-time.Hour), To: time.Now().Add(time.Hour)},
		func(h clickhouse.Hit) { ids = append(ids, h.EventID) })
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(ids)
	return ids
}

func TestConditions(t *testing.T) {
	real_, cfg := openEvents(t)
	v4, v6 := schema.StoredIP(netip.MustParseAddr("10.1.2.3")), netip.MustParseAddr("2001:db8::7")
	port := uint16(22)
	full, other, empty := event("full"), event("other"), event("empty")
	full.UserName, full.SourceIP, full.SourcePort, full.ThreatMatch = "Alice Ünal", &v4, &port, true
	full.Attributes = map[string]string{"url.path": `/A\b%_*'x`}
	other.UserName, other.SourceIP = "bob", &v6
	events := openSample(t, cfg.ClickHouse, full, other, empty)
	if n := len(search(t, real_)); n != 0 {
		t.Fatalf("%d sample events are in the real table", n)
	}

	c := func(op clickhouse.Op, name, value string) clickhouse.Condition {
		f, ok := schema.Lookup(name)
		if !ok {
			t.Fatalf("unknown field %s", name)
		}
		return clickhouse.Condition{Op: op, Field: f, Value: value}
	}
	join := func(op clickhouse.Op, args ...clickhouse.Condition) clickhouse.Condition {
		return clickhouse.Condition{Op: op, Args: args}
	}
	is, contains, starts, ends, in := clickhouse.Is, clickhouse.Contains, clickhouse.StartsWith, clickhouse.EndsWith, clickhouse.InNetwork
	for name, tc := range map[string]struct {
		c    clickhouse.Condition
		want string
	}{
		"text without case":         {c(is, "user.name", "ALICE ünal"), "full"},
		"text is compared whole":    {c(is, "user.name", "alice"), ""},
		"contains":                  {c(contains, "user.name", "CE Ü"), "full"},
		"starts":                    {c(starts, "user.name", "aLi"), "full"},
		"starts, not contains":      {c(starts, "user.name", "lice"), ""},
		"ends":                      {c(ends, "user.name", "ÜNAL"), "full"},
		"ends, not contains":        {c(ends, "user.name", "alice"), ""},
		"attribute":                 {c(is, "attributes.url.path", `/a\B%_*'X`), "full"},
		"percent is no wildcard":    {c(is, "attributes.url.path", `/a%x`), ""},
		"missing attribute":         {c(contains, "attributes.nope", "a"), ""},
		"attribute name has a case": {c(is, "attributes.URL.path", `/a\B%_*'X`), ""},
		"IPv4":                      {c(is, "source.ip", "10.1.2.3"), "full"},
		"IPv6":                      {c(is, "source.ip", "2001:db8:0::7"), "other"},
		"IPv4 network":              {c(in, "source.ip", "10.0.0.0/8"), "full"},
		"other IPv4 network":        {c(in, "source.ip", "11.0.0.0/8"), ""},
		"all of IPv4":               {c(in, "source.ip", "0.0.0.0/0"), "full"},
		"IPv6 network":              {c(in, "source.ip", "2001:db8::/32"), "other"},
		"number":                    {c(is, "source.port", "22"), "full"},
		"boolean":                   {c(is, "threat.match", "true"), "full"},
		"and":                       {join(clickhouse.All, c(is, "source.port", "22"), c(is, "user.name", "bob")), ""},
		"or":                        {join(clickhouse.Any, c(is, "source.port", "22"), c(is, "user.name", "bob")), "full other"},
		// A missing value fits nothing, so it does fit the opposite.
		"not, IP missing":     {join(clickhouse.Not, c(is, "source.ip", "10.1.2.3")), "empty other"},
		"not, network":        {join(clickhouse.Not, c(in, "source.ip", "10.0.0.0/8")), "empty other"},
		"not, number missing": {join(clickhouse.Not, c(is, "source.port", "22")), "empty other"},
		"not, text missing":   {join(clickhouse.Not, c(contains, "user.name", "b")), "empty full"},
		"not and":             {join(clickhouse.Not, join(clickhouse.All, c(is, "source.port", "22"), c(is, "user.name", "bob"))), "empty full other"},
	} {
		if got := strings.Join(matching(t, events, tc.c), " "); got != tc.want {
			t.Errorf("%s: matched %q, want %q", name, got, tc.want)
		}
	}
}

// Bytes that aren't valid UTF-8, line breaks or zero bytes next to the text must
// not hide it from a rule.
func TestBytesAroundTheTextDontHideIt(t *testing.T) {
	_, cfg := openEvents(t)
	noise := func(n int) string {
		b := make([]byte, n)
		for i := range b {
			b[i] = []byte{0xff, 0xfe, 0xc3, 0xe2, 0xf0, 0x80, 0x00, '\n', '%', '\\', 0xed, 0xa0, 'x', byte(rand.IntN(256))}[rand.IntN(14)]
		}
		return string(b)
	}
	const n = 5000
	var all []schema.Event
	for i := range n {
		ev := event(strings.Repeat("0", 1+i%7) + "-" + time.Duration(i).String())
		ev.Raw, ev.ProcessName, ev.UserName = noise(i%6)+"SQLmap"+noise(i%5), "SQLmap"+noise(i%5), noise(i%5)+"SQLmap"
		all = append(all, ev)
	}
	events := openSample(t, cfg.ClickHouse, all...)
	for name, op := range map[string]clickhouse.Op{"raw": clickhouse.Contains, "process.name": clickhouse.StartsWith, "user.name": clickhouse.EndsWith} {
		f, _ := schema.Lookup(name)
		if got := len(matching(t, events, clickhouse.Condition{Op: op, Field: f, Value: "sqlMAP"})); got != n {
			t.Errorf("%s: found %d of %d events", name, got, n)
		}
	}
}
