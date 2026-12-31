package api

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json/v2"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"sentrix/internal/schema"
	"sentrix/internal/store/clickhouse"
)

const (
	eventsPerPage  = 100
	maxFilters     = 20
	maxFilterValue = 1000  // bytes
	shortValue     = 1000  // bytes, of a value in a list
	exportPage     = 1000  // events
	maxExport      = 10000 // events
	maxExportBytes = 50 << 20
)

// eventAnswer is an event with the names that the search takes.
type eventAnswer struct {
	ID         string            `json:"id"`
	Time       time.Time         `json:"time"`
	Fields     map[string]string `json:"fields"` // only those with a value
	Attributes map[string]string `json:"attributes,omitempty"`
	Shortened  bool              `json:"shortened"` // some values aren't complete
}

// describeEvent converts an event. A list has long values only in part, because an
// event can have 64 KB twice.
func describeEvent(e schema.Event, short bool) eventAnswer {
	answer := eventAnswer{ID: e.EventID, Time: e.Timestamp, Fields: map[string]string{}, Attributes: map[string]string{}}
	cut := func(s string) string {
		if !short || len(s) <= shortValue {
			return s
		}
		answer.Shortened = true
		end := shortValue
		for !utf8.RuneStart(s[end]) && end > shortValue-utf8.UTFMax {
			end--
		}
		return s[:end] + "…"
	}
	for i, text := range e.Texts() {
		if text != "" {
			answer.Fields[schema.Fields[i].Name] = cut(text)
		}
	}
	for key, value := range e.Attributes {
		answer.Attributes[key] = cut(value)
	}
	return answer
}

func (a *api) showEvent(r *request) (any, error) {
	at, err := time.Parse(time.RFC3339, r.FormValue("time"))
	if err != nil {
		return nil, bad("give the time of the event")
	}
	found, err := a.Events.Get(r.Context(), []string{r.PathValue("id")}, clickhouse.TimeRange{From: at, To: at})
	if err != nil {
		return nil, eventsError(err)
	}
	if len(found) == 0 {
		return nil, errNoEvent
	}
	return describeEvent(found[0], false), nil
}

func (a *api) listFields(*request) (any, error) {
	type field struct {
		Name string `json:"name"`
		Type string `json:"type"` // text, number, address, time or yes/no
	}
	fields := []field{}
	for _, f := range schema.Fields {
		kind := map[string]string{"String": "text", "IPv6": "address", "Bool": "boolean", "DateTime64(3)": "time"}[f.Type]
		switch {
		case kind == "" && strings.HasPrefix(f.Type, "UInt"):
			kind = "number"
		case kind == "":
			continue // attributes are searched by key
		}
		fields = append(fields, field{f.Name, kind})
	}
	return struct {
		Fields []field `json:"fields"`
	}{fields}, nil
}

type searchFilter struct {
	Field string `json:"field"`
	Op    string `json:"op"`
	Value string `json:"value"`
	Not   bool   `json:"not"`
}

type searchRequest struct {
	From    time.Time      `json:"from"`
	To      time.Time      `json:"to"`
	Filters []searchFilter `json:"filters"`
	After   string         `json:"after"`
	Summary bool           `json:"summary"` // also count all events
}

// The other comparisons read every event in the range, so this one is separate.
const opIs = "is"

var searchOps = map[string]clickhouse.Op{
	"contains": clickhouse.Contains, "starts with": clickhouse.StartsWith, "ends with": clickhouse.EndsWith, "in network": clickhouse.InNetwork,
}

// query checks a request and returns it in the form that the store takes, and as a
// text for the audit log.
func (s searchRequest) query() (q clickhouse.Query, text string, err error) {
	if !s.From.Before(s.To) {
		return q, "", bad("the start of the time range must be before its end")
	}
	q = clickhouse.Query{From: s.From, To: s.To, Limit: eventsPerPage}
	if len(s.Filters) > maxFilters {
		return q, "", bad(fmt.Sprintf("a search has at most %d filters", maxFilters))
	}
	parts := []string{s.From.UTC().Format(time.RFC3339) + " to " + s.To.UTC().Format(time.RFC3339)}
	for _, f := range s.Filters {
		field, ok := schema.Lookup(f.Field)
		if !ok {
			return q, "", bad(fmt.Sprintf("there is no field %q", f.Field))
		}
		if len(f.Value) > maxFilterValue {
			return q, "", bad(fmt.Sprintf("the value for %s is too long", f.Field))
		}
		not := ""
		if f.Not {
			not = "not "
		}
		parts = append(parts, fmt.Sprintf("%s%s %s %q", not, f.Field, f.Op, f.Value))
		if f.Op == opIs {
			if _, err := field.ParseValue(f.Value); err != nil {
				return q, "", bad(err.Error())
			}
			q.Filters = append(q.Filters, clickhouse.Filter{Field: field, Value: f.Value, Not: f.Not})
			continue
		}
		op, ok := searchOps[f.Op]
		if !ok {
			return q, "", bad(fmt.Sprintf("there is no comparison %q", f.Op))
		}
		c := clickhouse.Condition{Op: op, Field: field, Value: f.Value}
		if err := c.Validate(); err != nil {
			return q, "", bad(err.Error())
		}
		if f.Not {
			c = clickhouse.Condition{Op: clickhouse.Not, Args: []clickhouse.Condition{c}}
		}
		q.Where = append(q.Where, c)
	}
	if s.After != "" {
		if q.After, err = parseCursor(s.After); err != nil {
			return q, "", err
		}
		parts = append(parts, "continued before "+q.After.Time.Format(time.RFC3339))
	}
	return q, strings.Join(parts, "; "), nil
}

func formatCursor(c clickhouse.Cursor) string {
	if c == (clickhouse.Cursor{}) {
		return ""
	}
	return strconv.FormatInt(c.Time.UnixMilli(), 10) + "." + c.ID
}

func parseCursor(s string) (clickhouse.Cursor, error) {
	ms, id, ok := strings.Cut(s, ".")
	at, err := strconv.ParseInt(ms, 10, 64)
	if !ok || err != nil || at <= 0 {
		return clickhouse.Cursor{}, bad("the place to continue at is wrong")
	}
	return clickhouse.Cursor{Time: time.UnixMilli(at).UTC(), ID: id}, nil
}

func (a *api) search(r *request) (any, error) {
	var in searchRequest
	if err := r.decode(&in); err != nil {
		return nil, err
	}
	q, text, err := in.query()
	if err != nil {
		return nil, err
	}
	if err := r.record("", text); err != nil {
		return nil, err
	}
	counting := make(chan summaryAnswer, 1)
	if in.Summary {
		ctx, cancel := context.WithCancel(r.Context())
		defer cancel() // if the search fails
		go func() { counting <- a.summary(ctx, q) }()
	}
	page, err := a.Events.Search(r.Context(), q)
	if err != nil {
		return nil, eventsError(err)
	}
	answer := struct {
		Events []eventAnswer `json:"events"`
		Next   string        `json:"next,omitempty"`
		// SearchedTo is set if the time ran out. Nobody has looked at older events.
		SearchedTo time.Time      `json:"searched_to,omitzero"`
		Summary    *summaryAnswer `json:"summary,omitempty"`
	}{Events: each(page.Events, func(e schema.Event) eventAnswer { return describeEvent(e, true) }), Next: formatCursor(page.Next)}
	if page.Unfinished {
		answer.SearchedTo = page.Next.Time
	}
	if in.Summary {
		summary := <-counting
		answer.Summary = &summary
	}
	return answer, nil
}

type summaryAnswer struct {
	// Error is set if there is nothing else, because it would have taken too long.
	Error string `json:"error,omitempty"`
	Total uint64 `json:"total"`
	stepsAnswer
	Counts []uint64   `json:"counts"`
	Fields []topField `json:"fields"`
}

// topField has the most frequent values of a field.
type topField struct {
	Name   string     `json:"name"`
	Values []topValue `json:"values"`
}

type topValue struct {
	Value  string `json:"value"`
	Events uint64 `json:"events"`
}

// summary counts what a search finds. The search is still useful without it.
func (a *api) summary(ctx context.Context, q clickhouse.Query) summaryAnswer {
	s, err := a.Events.Summarise(ctx, q, time.Now())
	if err != nil {
		if !errors.Is(err, clickhouse.ErrTooMany) && !errors.Is(err, clickhouse.ErrBusy) {
			if ctx.Err() == nil {
				a.Log.Warn("can't count the events of a search", "error", err)
			}
			return summaryAnswer{Error: "the events can't be counted"}
		}
		return summaryAnswer{Error: err.Error()}
	}
	return summaryAnswer{Total: s.Total, stepsAnswer: describeSteps(s.Steps), Counts: s.Count, Fields: each(s.Top, func(t clickhouse.Top) topField {
		field := topField{t.Field, make([]topValue, len(t.Values))}
		for i, value := range t.Values {
			field.Values[i] = topValue{value, t.Counts[i]}
		}
		return field
	})}
}

// eventsError keeps the errors that tell the user what to do. The others mean that
// ClickHouse has a problem.
func eventsError(err error) error {
	if errors.Is(err, clickhouse.ErrTooMuch) || errors.Is(err, clickhouse.ErrBusy) {
		return err
	}
	return errors.Join(errEvents, err)
}

// exportEvents returns the newest matching events as a table.
func (a *api) exportEvents(r *request) (any, error) {
	var in searchRequest
	if err := r.decode(&in); err != nil {
		return nil, err
	}
	q, text, err := in.query()
	if err != nil {
		return nil, err
	}
	if err := r.record("", text); err != nil {
		return nil, err
	}
	var b bytes.Buffer
	table := csv.NewWriter(&b)
	header := make([]string, len(schema.Fields))
	for i, f := range schema.Fields {
		header[i] = f.Name
	}
	if err := table.Write(header); err != nil {
		return nil, err
	}
	q.Limit = exportPage
	complete := false
	for n := 0; n < maxExport && b.Len() < maxExportBytes; {
		page, err := a.Events.Search(r.Context(), q)
		if errors.Is(err, clickhouse.ErrTooMuch) && n > 0 {
			break // what is there is right
		}
		if err != nil {
			return nil, eventsError(err)
		}
		for _, e := range page.Events {
			row, err := tableRow(e)
			if err != nil {
				return nil, err
			}
			if err := table.Write(row); err != nil {
				return nil, err
			}
		}
		table.Flush()
		n += len(page.Events)
		if q.After = page.Next; page.Next == (clickhouse.Cursor{}) {
			complete = true
			break
		}
	}
	// The interface tells the user if events are missing.
	r.w.Header().Set("Export-Complete", strconv.FormatBool(complete))
	return file{name: "events-" + time.Now().UTC().Format("20060102-150405") + ".csv", contentType: "text/csv; charset=utf-8", data: b.Bytes()}, table.Error()
}

func tableRow(e schema.Event) ([]string, error) {
	row := e.Texts()
	for i, f := range schema.Fields {
		if f.Name == "attributes" && len(e.Attributes) > 0 {
			text, err := json.Marshal(e.Attributes, json.Deterministic(true), allowInvalidUTF8)
			if err != nil {
				return nil, err
			}
			row[i] = string(text)
		}
		row[i] = harmless(row[i])
	}
	return row, nil
}

// harmless keeps a spreadsheet from taking text for a formula. OWASP recommends the
// tab, because Excel keeps it when it saves the file again.
func harmless(s string) string {
	first, _ := utf8.DecodeRuneInString(strings.TrimLeft(s, " \t\r\n\v\f\u00a0\u3000"))
	if strings.ContainsRune("=+-@＝＋－＠", first) || s != "" && strings.ContainsRune("\t\r\n", rune(s[0])) {
		return "\t" + s
	}
	return s
}
