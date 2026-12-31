package api

import (
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"testing/fstest"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5/pgconn"

	"sentrix/internal/schema"
	"sentrix/internal/store/clickhouse"
)

func TestSpreadsheetsSeeNoFormula(t *testing.T) {
	t.Parallel()
	for _, s := range []string{"=1+1", "+1", "-1", "@SUM(A1)", "\t=1", "\r=1", "\n=1", " =1", "  \t -1", "\u00a0=1", "\u3000=1", "＝1", "＋1", "－1", "＠A", "\tx", `=HYPERLINK("http://x","y")`} {
		if got := harmless(s); got != "\t"+s {
			t.Errorf("%q became %q", s, got)
		}
	}
	for _, s := range []string{"", "root", "1.2.3.4", "2026-12-01T10:00:00.000Z", "a=b", "{\"a\":\"=1\"}", "::1", "\xff"} {
		if got := harmless(s); got != s {
			t.Errorf("%q became %q", s, got)
		}
	}
	// In a cell that isn't quoted, the tab could get lost.
	e := schema.Event{Raw: "=1+1", Attributes: map[string]string{"k": "=1"}}
	row, err := tableRow(e)
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	w := csv.NewWriter(&b)
	if err := w.Write(row); err != nil {
		t.Fatal(err)
	}
	w.Flush()
	if text := b.String(); !strings.HasSuffix(text, ",\"\t=1+1\"\n") || !strings.Contains(text, `"{""k"":""=1""}"`) {
		t.Errorf("row %q", text)
	}
}

func TestLongValuesInLists(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	for _, long := range []string{strings.Repeat("a", 5000), strings.Repeat("é", 2500), "a" + strings.Repeat("😀", 1000)} {
		e := schema.Event{EventID: "x", Timestamp: at, Raw: long, UserName: "root", Attributes: map[string]string{"k": long}}
		short := describeEvent(e, true)
		for _, s := range []string{short.Fields["raw"], short.Attributes["k"]} {
			if len(s) > shortValue+3 || !utf8.ValidString(s) || !strings.HasPrefix(long, strings.TrimSuffix(s, "…")) || !strings.HasSuffix(s, "…") {
				t.Errorf("%d bytes: %q", len(s), s)
			}
		}
		if !short.Shortened || short.Fields["user.name"] != "root" {
			t.Errorf("short: %+v", short)
		}
		if full := describeEvent(e, false); full.Fields["raw"] != long || full.Attributes["k"] != long || full.Shortened {
			t.Error("the full event isn't complete")
		}
	}
	// Bytes that aren't text must not make the loop run away.
	if s := describeEvent(schema.Event{Raw: strings.Repeat("\x80", 5000)}, true).Fields["raw"]; len(s) > shortValue+3 || len(s) < shortValue-4 {
		t.Errorf("%d bytes", len(s))
	}
}

func TestNetwork(t *testing.T) {
	t.Parallel()
	for ip, want := range map[string]string{
		"203.0.113.7": "203.0.113.7/32", "2001:db8:1:2:3:4:5:6": "2001:db8:1:2::/64", "fe80::1%eth0": "fe80::/64",
	} {
		if got := network(netip.MustParseAddr(ip)); got.String() != want {
			t.Errorf("%s: %s, want %s", ip, got, want)
		}
	}
	if got := network(netip.Addr{}); !got.IsValid() {
		t.Error("no address gives no network, which the database would refuse")
	}
}

func TestCursors(t *testing.T) {
	t.Parallel()
	c := clickhouse.Cursor{Time: time.UnixMilli(1764547200123).UTC(), ID: "ab.cd"}
	if got, err := parseCursor(formatCursor(c)); err != nil || got != c {
		t.Errorf("%+v, %v", got, err)
	}
	if formatCursor(clickhouse.Cursor{}) != "" {
		t.Error("the end has a cursor")
	}
	for _, s := range []string{"", "x", "1", "x.y", "-1.a", "0.a", "99999999999999999999.a"} {
		if _, err := parseCursor(s); err == nil {
			t.Errorf("%q is a cursor", s)
		}
	}
}

func TestInterfaceFiles(t *testing.T) {
	t.Parallel()
	built := New(Options{Interface: fstest.MapFS{
		"index.html": {Data: []byte("<!doctype html>page")}, "assets/a-1.js": {Data: []byte("js")}, "icon.svg": {Data: []byte("<svg/>")},
		".gitkeep": {}, "assets/a.map": {Data: []byte("source")}, "assets/f.woff2": {Data: []byte("font")},
	}})
	get := func(h http.Handler, method, target string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), method, target, nil))
		return w
	}
	for _, page := range []string{"/", "/alerts/5", "/search", "/rules/x-y"} {
		w := get(built, "GET", page)
		if w.Code != 200 || w.Body.String() != "<!doctype html>page" || w.Header().Get("Content-Type") != "text/html; charset=utf-8" || w.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("%s: %d %q %v", page, w.Code, w.Body, w.Header())
		}
	}
	w := get(built, "GET", "/assets/a-1.js")
	if w.Body.String() != "js" || w.Header().Get("Content-Type") != "text/javascript; charset=utf-8" || !strings.Contains(w.Header().Get("Cache-Control"), "immutable") {
		t.Errorf("script: %d %q %v", w.Code, w.Body, w.Header())
	}
	if w := get(built, "GET", "/assets/f.woff2"); w.Header().Get("Content-Type") != "font/woff2" {
		t.Errorf("font: %d %v", w.Code, w.Header())
	}
	for target, want := range map[string]int{"/icon.svg": 200, "/.gitkeep": 404, "/assets/a.map": 404, "/assets/none.js": 404, "/none.png": 404, "/api/none": 404, "/api/": 404} {
		if w := get(built, "GET", target); w.Code != want {
			t.Errorf("%s: %d, want %d", target, w.Code, want)
		}
	}
	if w := get(built, "POST", "/"); w.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST /: %d", w.Code)
	}
	if w := get(New(Options{Interface: fstest.MapFS{".gitkeep": {}}}), "GET", "/"); w.Code != 404 || !strings.Contains(w.Body.String(), "make build") {
		t.Errorf("not built: %d %q", w.Code, w.Body)
	}
	// Every answer has the headers, also an error.
	for _, target := range []string{"/", "/assets/a-1.js", "/api/none", "/none.png"} {
		h := get(built, "GET", target).Header()
		csp := h.Get("Content-Security-Policy")
		for _, part := range []string{"default-src 'none'", "script-src 'self';", "style-src 'self';", "font-src 'self';", "frame-ancestors 'none'", "base-uri 'none'", "form-action 'self'", "require-trusted-types-for 'script'"} {
			if !strings.Contains(csp, part) {
				t.Errorf("%s: no %s in %q", target, part, csp)
			}
		}
		if strings.Contains(csp, "unsafe") || h.Get("X-Content-Type-Options") != "nosniff" || h.Get("Referrer-Policy") != "no-referrer" || h.Get("X-Frame-Options") != "DENY" {
			t.Errorf("%s: %v", target, h)
		}
	}
}

func TestSearchRequests(t *testing.T) {
	t.Parallel()
	to := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	from := to.Add(-time.Hour)
	q, text, err := searchRequest{From: from, To: to, After: "1764547200123.x", Filters: []searchFilter{
		{Field: "source.ip", Op: "is", Value: "10.0.0.1"}, {Field: "user.name", Op: "is", Value: "root", Not: true},
		{Field: "raw", Op: "contains", Value: "a\nb", Not: true}, {Field: "source.ip", Op: "in network", Value: "10.0.0.0/8"}, {Field: "attributes.url.path", Op: "starts with", Value: "/a"},
	}}.query()
	if err != nil {
		t.Fatal(err)
	}
	if len(q.Filters) != 2 || q.Filters[0].Not || !q.Filters[1].Not || len(q.Where) != 3 || q.Where[0].Op != clickhouse.Not || q.Where[1].Op != clickhouse.InNetwork || q.After.ID != "x" || q.Limit != eventsPerPage {
		t.Errorf("query: %+v", q)
	}
	if want := `2026-11-30T23:00:00Z to 2026-12-01T00:00:00Z; source.ip is "10.0.0.1"; not user.name is "root"; not raw contains "a\nb"; source.ip in network "10.0.0.0/8"; attributes.url.path starts with "/a"; continued before 2025-12-01T00:00:00Z`; text != want {
		t.Errorf("audit log:\n%s\nwant\n%s", text, want)
	}
	for what, r := range map[string]searchRequest{
		"no range":       {},
		"wrong order":    {From: to, To: from},
		"unknown field":  {From: from, To: to, Filters: []searchFilter{{Field: "raw) OR 1=1 --", Op: "is", Value: "x"}}},
		"column name":    {From: from, To: to, Filters: []searchFilter{{Field: "source_ip", Op: "is", Value: "10.0.0.1"}}},
		"unknown op":     {From: from, To: to, Filters: []searchFilter{{Field: "raw", Op: "=", Value: "x"}}},
		"wrong value":    {From: from, To: to, Filters: []searchFilter{{Field: "source.ip", Op: "is", Value: "x"}}},
		"wrong network":  {From: from, To: to, Filters: []searchFilter{{Field: "source.ip", Op: "in network", Value: "x"}}},
		"op for a text":  {From: from, To: to, Filters: []searchFilter{{Field: "source.ip", Op: "contains", Value: "1"}}},
		"long value":     {From: from, To: to, Filters: []searchFilter{{Field: "raw", Op: "is", Value: strings.Repeat("x", maxFilterValue+1)}}},
		"many filters":   {From: from, To: to, Filters: make([]searchFilter, maxFilters+1)},
		"wrong position": {From: from, To: to, After: "x"},
	} {
		if _, _, err := r.query(); err == nil {
			t.Errorf("%s is accepted", what)
		} else if status, _, _ := describe(err); status != http.StatusBadRequest {
			t.Errorf("%s: %d %v", what, status, err)
		}
	}
}

// Users learn from an error what they can do. The rest is only in the server's log.
func TestErrorsHideDetails(t *testing.T) {
	t.Parallel()
	for _, err := range []error{
		errors.New(`connect to 10.0.0.5: password authentication failed for user "siem"`),
		fmt.Errorf("find user: %w", &pgconn.PgError{Message: `relation "users" does not exist`, Detail: "SELECT password_hash FROM users"}),
		fmt.Errorf("search: %w", context.DeadlineExceeded),
	} {
		w := httptest.NewRecorder()
		writeError(w, err)
		if w.Code < 500 || w.Body.String() != `{"error":"`+errInternal.text+`"}` && w.Body.String() != `{"error":"`+errTimeout.text+`"}` {
			t.Errorf("%v: %d %s", err, w.Code, w.Body)
		}
	}
}
