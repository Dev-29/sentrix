package api

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"sentrix/internal/schema"
	"sentrix/internal/store/clickhouse"
	"sentrix/internal/store/postgres"
)

const alertsPerPage = 50

type alertAnswer struct {
	ID           int64           `json:"id"`
	RuleID       string          `json:"rule_id"`
	Title        string          `json:"title"`
	Level        string          `json:"level"`
	Status       postgres.Status `json:"status"`
	CloseReason  string          `json:"close_reason,omitempty"`
	RiskScore    int             `json:"risk_score"`
	Group        []groupValue    `json:"group"`
	Detail       string          `json:"detail,omitempty"`
	FirstEventAt time.Time       `json:"first_event_at"`
	LastEventAt  time.Time       `json:"last_event_at"`
	CreatedAt    time.Time       `json:"created_at"`
	Criticality  string          `json:"asset_criticality,omitempty"`
	ThreatMatch  bool            `json:"threat_match"`
	Suppression  int64           `json:"suppression_id,omitzero"`
	Events       int             `json:"events"`
	MoreEvents   bool            `json:"more_events"` // than the alert keeps
}

type groupValue struct {
	Field string `json:"field"`
	Value string `json:"value"`
}

func describeAlert(a postgres.Alert) alertAnswer {
	group := make([]groupValue, len(a.Group))
	for i, g := range a.Group {
		group[i] = groupValue(g)
	}
	return alertAnswer{a.ID, a.RuleID, a.Title, a.Level, a.Status, a.CloseReason, a.RiskScore, group, a.Detail, a.FirstEventAt,
		a.LastEventAt, a.CreatedAt, a.AssetCriticality, a.ThreatMatch, a.SuppressionID, a.Events, a.EvidenceTruncated}
}

// each converts the elements of a list.
func each[T, U any](list []T, convert func(T) U) []U {
	converted := make([]U, len(list))
	for i, x := range list {
		converted[i] = convert(x)
	}
	return converted
}

func (a *api) listAlerts(r *request) (any, error) {
	q := postgres.AlertQuery{Level: r.FormValue("level"), RuleID: r.FormValue("rule"), Host: r.FormValue("host"), ByRisk: r.FormValue("sort") == "risk", Limit: alertsPerPage + 1}
	for s := range strings.SplitSeq(r.FormValue("status"), ",") {
		switch status := postgres.Status(s); status {
		case postgres.StatusNew, postgres.StatusInvestigating, postgres.StatusClosed, postgres.StatusSuppressed:
			q.Statuses = append(q.Statuses, status)
		default:
			return nil, bad("the status must be new, investigating, closed or suppressed")
		}
	}
	if after := r.FormValue("after"); after != "" {
		if _, err := fmt.Sscanf(after, "%d.%d", &q.After.ID, &q.After.RiskScore); err != nil {
			return nil, bad("the place to continue at is wrong")
		}
	}
	found, err := a.Alerts.FindAlerts(r.Context(), q)
	if err != nil {
		return nil, err
	}
	answer := struct {
		Alerts []alertAnswer `json:"alerts"`
		Next   string        `json:"next,omitempty"`
	}{}
	if len(found) > alertsPerPage {
		found = found[:alertsPerPage]
		last := found[alertsPerPage-1]
		answer.Next = fmt.Sprintf("%d.%d", last.ID, last.RiskScore)
	}
	answer.Alerts = each(found, describeAlert)
	return answer, nil
}

type noteAnswer struct {
	Author string    `json:"author"`
	Text   string    `json:"text"`
	At     time.Time `json:"at"`
}

type deliveryAnswer struct {
	Channel   string    `json:"channel"`
	SentAt    time.Time `json:"sent_at,omitzero"`
	Attempts  int       `json:"failed_attempts"`
	LastError string    `json:"last_error,omitempty"`
}

func (a *api) showAlert(r *request) (any, error) {
	id, err := r.number()
	if err != nil {
		return nil, err
	}
	found, err := a.Alerts.Alert(r.Context(), id)
	if err != nil {
		return nil, err
	}
	notes, err := a.Alerts.Notes(r.Context(), id)
	if err != nil {
		return nil, err
	}
	deliveries, err := a.Alerts.Deliveries(r.Context(), id)
	if err != nil {
		return nil, err
	}
	return struct {
		alertAnswer
		Notes         []noteAnswer     `json:"notes"`
		Notifications []deliveryAnswer `json:"notifications"`
	}{
		describeAlert(found),
		each(notes, func(n postgres.Note) noteAnswer { return noteAnswer(n) }),
		each(deliveries, func(d postgres.Delivery) deliveryAnswer {
			return deliveryAnswer{d.Channel, d.SentAt, d.Attempts, d.LastError}
		}),
	}, nil
}

// showEvidence returns the events that led to an alert, in the order in which they
// happened.
func (a *api) showEvidence(r *request) (any, error) {
	id, err := r.number()
	if err != nil {
		return nil, err
	}
	if _, err := a.Alerts.Alert(r.Context(), id); err != nil {
		return nil, err
	}
	evidence, err := a.Alerts.Evidence(r.Context(), id)
	if err != nil {
		return nil, err
	}
	events, err := a.events(r.Context(), evidence)
	if err != nil {
		return nil, err
	}
	type item struct {
		EventID string       `json:"event_id"`
		Time    time.Time    `json:"time"`
		Step    string       `json:"step,omitempty"`
		Event   *eventAnswer `json:"event"` // null if it has been deleted because of its age
	}
	return struct {
		Events []item `json:"events"`
	}{each(evidence, func(e postgres.Evidence) item {
		it := item{EventID: e.EventID, Time: e.Time, Step: e.Step}
		if found, ok := events[e.EventID]; ok {
			short := describeEvent(found, true)
			it.Event = &short
		}
		return it
	})}, nil
}

// events reads the events of an alert, which are in time order.
func (a *api) events(ctx context.Context, evidence []postgres.Evidence) (map[string]schema.Event, error) {
	byID := map[string]schema.Event{}
	for part := range slices.Chunk(evidence, 1000) {
		ids := each(part, func(e postgres.Evidence) string { return e.EventID })
		found, err := a.Events.Get(ctx, ids, clickhouse.TimeRange{From: part[0].Time, To: part[len(part)-1].Time})
		if err != nil {
			return nil, eventsError(err)
		}
		for _, e := range found {
			byID[e.EventID] = e
		}
	}
	return byID, nil
}

func (a *api) investigateAlert(r *request) (any, error) {
	id, err := r.number()
	if err != nil {
		return nil, err
	}
	if err := r.record(strconv.FormatInt(id, 10), ""); err != nil {
		return nil, err
	}
	return nil, a.Alerts.Investigate(r.Context(), id, r.user.Name)
}

func (a *api) closeAlert(r *request) (any, error) {
	id, err := r.number()
	if err != nil {
		return nil, err
	}
	var in struct {
		Reason  string `json:"reason"`
		Comment string `json:"comment"`
	}
	if err := r.decode(&in); err != nil {
		return nil, err
	}
	if err := r.record(strconv.FormatInt(id, 10), in.Reason); err != nil {
		return nil, err
	}
	return nil, a.Alerts.Close(r.Context(), id, in.Reason, r.user.Name, in.Comment)
}

func (a *api) addNote(r *request) (any, error) {
	id, err := r.number()
	if err != nil {
		return nil, err
	}
	var in struct {
		Text string `json:"text"`
	}
	if err := r.decode(&in); err != nil {
		return nil, err
	}
	if err := r.record(strconv.FormatInt(id, 10), ""); err != nil {
		return nil, err
	}
	return nil, a.Alerts.AddNote(r.Context(), id, r.user.Name, in.Text)
}
