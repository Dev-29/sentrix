package api

import (
	"slices"
	"time"

	"sentrix/internal/alert/health"
	"sentrix/internal/store/clickhouse"
	"sentrix/internal/store/postgres"
)

const (
	mostAtRisk = 5   // hosts, and users
	mostRaised = 500 // alerts
)

// overviewSteps are the time ranges of the overview.
var overviewSteps = map[string]struct {
	length time.Duration
	n      int
}{
	"1h": {time.Minute, 60}, "24h": {time.Hour, 24}, "7d": {6 * time.Hour, 28}, "30d": {24 * time.Hour, 30},
}

func (r *request) steps() (clickhouse.Steps, error) {
	s, ok := overviewSteps[r.FormValue("range")]
	if !ok {
		return clickhouse.Steps{}, bad("the range must be 1h, 24h, 7d or 30d")
	}
	return clickhouse.StepsUntil(time.Now(), s.length, s.n), nil
}

// stepsAnswer says what time a list of counts is about.
type stepsAnswer struct {
	From time.Time `json:"from"` // of the first one
	Step int64     `json:"step"` // seconds
}

func describeSteps(s clickhouse.Steps) stepsAnswer {
	return stepsAnswer{s.From, int64(s.Length / time.Second)}
}

// status returns what every page shows.
func (a *api) status(r *request) (any, error) {
	work, err := a.Alerts.Work(r.Context())
	if err != nil {
		return nil, err
	}
	stopped, err := a.Agents.StoppedAgents(r.Context(), health.AgentSilence)
	if err != nil {
		return nil, err
	}
	return struct {
		Open          int       `json:"open"`
		New           int       `json:"new"`
		StoppedAgents int       `json:"stopped_agents"`
		FailingRules  int       `json:"failing_rules"`
		LastRunAt     time.Time `json:"last_run_at,omitzero"`
		Now           time.Time `json:"now"` // the clock of the browser can be wrong
	}{work.Open, work.New, len(stopped), work.Failing, work.LastRunAt, time.Now().UTC()}, nil
}

// overview returns the state of the alerts. The events are separate, so that this
// works without their database.
func (a *api) overview(r *request) (any, error) {
	steps, err := r.steps()
	if err != nil {
		return nil, err
	}
	open, err := a.Alerts.OpenAlerts(r.Context())
	if err != nil {
		return nil, err
	}
	hosts, err := a.Alerts.RiskBy(r.Context(), "host.name", mostAtRisk)
	if err != nil {
		return nil, err
	}
	users, err := a.Alerts.RiskBy(r.Context(), "user.name", mostAtRisk)
	if err != nil {
		return nil, err
	}
	// The first bar of the events starts at a full hour or day, the alerts at this time of it.
	since := time.Now().Add(-time.Duration(steps.N) * steps.Length)
	raised, err := a.Alerts.Raised(r.Context(), since, mostRaised)
	if err != nil {
		return nil, err
	}
	slices.Reverse(raised)
	type openAnswer struct {
		RuleID string `json:"rule_id"`
		Level  string `json:"level"`
		Alerts int    `json:"alerts"`
	}
	type risk struct {
		Name        string    `json:"name"`
		Score       int       `json:"risk_score"`
		Level       string    `json:"level"`
		Title       string    `json:"title"` // of the most dangerous alert
		Alerts      int       `json:"alerts"`
		LastEventAt time.Time `json:"last_event_at"`
	}
	type raisedAlert struct {
		ID        int64     `json:"id"`
		Title     string    `json:"title"`
		Level     string    `json:"level"`
		RiskScore int       `json:"risk_score"`
		Open      bool      `json:"open"`
		CreatedAt time.Time `json:"created_at"`
	}
	describeRisk := func(x postgres.Risk) risk { return risk(x) }
	return struct {
		stepsAnswer
		Open   []openAnswer  `json:"open"`
		Hosts  []risk        `json:"hosts"`
		Users  []risk        `json:"users"`
		Raised []raisedAlert `json:"raised"` // in the range, oldest first
	}{
		describeSteps(steps),
		each(open, func(o postgres.OpenAlerts) openAnswer { return openAnswer(o) }),
		each(hosts, describeRisk), each(users, describeRisk),
		each(raised, func(x postgres.Alert) raisedAlert {
			return raisedAlert{x.ID, x.Title, x.Level, x.RiskScore, x.Status != postgres.StatusClosed, x.CreatedAt}
		}),
	}, nil
}

// activity returns how many events each source has sent over time.
func (a *api) activity(r *request) (any, error) {
	steps, err := r.steps()
	if err != nil {
		return nil, err
	}
	counts, err := a.Events.Counts(r.Context(), steps)
	if err != nil {
		return nil, eventsError(err)
	}
	type source struct {
		AgentID  string   `json:"agent_id"`
		HostName string   `json:"host_name"`
		Type     string   `json:"source_type"`
		Events   []uint64 `json:"events"` // in each step
	}
	return struct {
		stepsAnswer
		Sources []source `json:"sources"` // the busiest first
	}{describeSteps(steps), each(counts, func(c clickhouse.SourceCounts) source {
		return source{c.AgentID, c.HostName, c.SourceType, c.Events}
	})}, nil
}
