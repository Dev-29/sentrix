package api

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"sentrix/internal/alert/health"
	"sentrix/internal/auth"
	"sentrix/internal/detect"
	"sentrix/internal/store/clickhouse"
	"sentrix/internal/store/postgres"
)

const (
	entriesPerPage     = 100
	ownEntriesShown    = 10
	maxTokenTTL        = 24 * time.Hour
	healthPartDeadline = 5 * time.Second
)

type ruleAnswer struct {
	ID        string    `json:"id"`
	Format    string    `json:"format"`
	Title     string    `json:"title"`
	Level     string    `json:"level"`
	Enabled   bool      `json:"enabled"`
	LastRunAt time.Time `json:"last_run_at,omitzero"`
	LastError string    `json:"last_error,omitempty"`
	About     string    `json:"description,omitempty"`
	Tags      []string  `json:"tags"`
}

func describeRule(r postgres.Rule) ruleAnswer {
	answer := ruleAnswer{r.ID, r.Format, r.Title, r.Level, r.Enabled, r.LastRunAt, r.LastError, "", []string{}}
	// A health check has no source. Any other was checked before it was stored, but an
	// older version could have accepted what this one doesn't.
	if parsed, err := detect.Parse([]byte(r.Source)); err == nil {
		answer.About, answer.Tags = parsed.Description, append(answer.Tags, parsed.Tags...)
	}
	return answer
}

// ruleDays is for how many days the list of rules shows the number of alerts.
const ruleDays = 7

func (a *api) listRules(r *request) (any, error) {
	rules, err := a.Alerts.Rules(r.Context())
	if err != nil {
		return nil, err
	}
	perDay, err := a.Alerts.AlertsPerDay(r.Context(), time.Now(), ruleDays)
	if err != nil {
		return nil, err
	}
	type rule struct {
		ruleAnswer
		Days []int `json:"days"` // alerts on each of the last days, today last
	}
	return struct {
		Rules []rule `json:"rules"`
	}{each(rules, func(r postgres.Rule) rule {
		days := perDay[r.ID]
		if days == nil {
			days = make([]int, ruleDays)
		}
		return rule{describeRule(r), days}
	})}, nil
}

type suppressionAnswer struct {
	ID        int64     `json:"id"`
	Condition string    `json:"condition"`
	Owner     string    `json:"owner"`
	Reason    string    `json:"reason"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
	Active    bool      `json:"active"`
	Alerts    int       `json:"alerts"`
}

func (a *api) showRule(r *request) (any, error) {
	rule, err := a.Alerts.Rule(r.Context(), strings.ToLower(r.PathValue("id")))
	if err != nil {
		return nil, err
	}
	all, err := a.Alerts.Suppressions(r.Context())
	if err != nil {
		return nil, err
	}
	suppressions := []suppressionAnswer{}
	for _, s := range all {
		if s.RuleID == rule.ID {
			suppressions = append(suppressions, suppressionAnswer{s.ID, s.Condition, s.Owner, s.Reason, s.CreatedAt, s.ExpiresAt, s.ExpiresAt.After(time.Now()), s.Alerts})
		}
	}
	return struct {
		ruleAnswer
		Source       string              `json:"source"`
		Suppressions []suppressionAnswer `json:"suppressions"`
	}{describeRule(rule), rule.Source, suppressions}, nil
}

// saveRule adds a rule, or changes the one with the same ID.
func (a *api) saveRule(r *request) (any, error) {
	var in struct {
		Source string `json:"source"`
	}
	if err := r.decode(&in); err != nil {
		return nil, err
	}
	rule, err := detect.Parse([]byte(in.Source))
	if err != nil {
		return nil, bad(err.Error())
	}
	if err := r.record(rule.ID, rule.Title); err != nil {
		return nil, err
	}
	added, err := a.Alerts.ImportRules(r.Context(), []postgres.Rule{{ID: rule.ID, Format: rule.Format, Title: rule.Title, Level: rule.Level, Source: in.Source}})
	if err != nil {
		return nil, err
	}
	return struct {
		ID    string `json:"id"`
		Added bool   `json:"added"`
	}{rule.ID, added > 0}, nil
}

func (a *api) enableRule(r *request) (any, error)  { return nil, a.setRule(r, true) }
func (a *api) disableRule(r *request) (any, error) { return nil, a.setRule(r, false) }

func (a *api) setRule(r *request, enabled bool) error {
	id := strings.ToLower(r.PathValue("id"))
	if err := r.record(id, ""); err != nil {
		return err
	}
	return a.Alerts.SetRuleEnabled(r.Context(), id, enabled)
}

func (a *api) addSuppression(r *request) (any, error) {
	var in struct {
		RuleID    string `json:"rule_id"`
		Condition string `json:"condition"`
		Reason    string `json:"reason"`
		Days      int    `json:"days"`
	}
	if err := r.decode(&in); err != nil {
		return nil, err
	}
	if _, err := detect.ParseSuppression(in.Condition); err != nil {
		return nil, bad(err.Error())
	}
	if most := int(postgres.MaxSuppressionTime.Hours() / 24); in.Days < 1 || in.Days > most {
		return nil, bad(fmt.Sprintf("a suppression lasts from 1 to %d days", most))
	}
	if err := r.record(in.RuleID, fmt.Sprintf("%d days; %s; %s", in.Days, in.Reason, in.Condition)); err != nil {
		return nil, err
	}
	id, err := a.Alerts.AddSuppression(r.Context(), postgres.Suppression{
		RuleID: strings.ToLower(in.RuleID), Condition: in.Condition, Owner: r.user.Name, Reason: in.Reason,
		ExpiresAt: time.Now().Add(time.Duration(in.Days) * 24 * time.Hour),
	})
	if err != nil {
		return nil, err
	}
	return struct {
		ID int64 `json:"id"`
	}{id}, nil
}

func (a *api) endSuppression(r *request) (any, error) {
	id, err := r.number()
	if err != nil {
		return nil, err
	}
	if err := r.record(strconv.FormatInt(id, 10), ""); err != nil {
		return nil, err
	}
	return nil, a.Alerts.EndSuppression(r.Context(), id)
}

func (a *api) listAgents(r *request) (any, error) {
	agents, err := a.Agents.All(r.Context())
	if err != nil {
		return nil, err
	}
	type agent struct {
		ID             string    `json:"id"`
		HostName       string    `json:"host_name"`
		Version        string    `json:"version"`
		State          string    `json:"state"`
		BufferBytes    int64     `json:"buffer_bytes"`
		BufferMaxBytes int64     `json:"buffer_max_bytes"`
		CreatedAt      time.Time `json:"created_at"`
		LastSeenAt     time.Time `json:"last_seen_at,omitzero"`
		LastEventAt    time.Time `json:"last_event_at,omitzero"`
	}
	return struct {
		Addresses []string `json:"addresses"` // that a package can be for
		OnlyHere  bool     `json:"only_here"` // other computers can't reach the gateway
		Agents    []agent  `json:"agents"`
	}{a.Packages.Addresses(), a.Packages.OnlyHere(), each(agents, func(x postgres.Agent) agent {
		state := "working"
		switch {
		case !x.RevokedAt.IsZero():
			state = "revoked"
		case x.LastSeenAt.IsZero():
			state = "enrolled" // but it hasn't reported yet
		case time.Since(x.LastSeenAt) > health.AgentSilence:
			state = "stopped"
		}
		return agent{x.ID, x.HostName, x.Version, state, x.BufferBytes, x.BufferMaxBytes, x.CreatedAt, x.LastSeenAt, x.LastEventAt}
	})}, nil
}

func (a *api) createToken(r *request) (any, error) {
	var in struct {
		Minutes int `json:"minutes"`
	}
	if err := r.decode(&in); err != nil {
		return nil, err
	}
	ttl := time.Duration(in.Minutes) * time.Minute
	if in.Minutes < 1 || in.Minutes > int(maxTokenTTL.Minutes()) {
		return nil, bad("a token is valid for 1 minute to 24 hours")
	}
	if err := r.record("", ttl.String()); err != nil {
		return nil, err
	}
	token, expires, err := a.Agents.CreateToken(r.Context(), ttl)
	if err != nil {
		return nil, err
	}
	return struct {
		Token       string    `json:"token"`
		Fingerprint string    `json:"fingerprint"`
		ExpiresAt   time.Time `json:"expires_at"`
	}{token, a.Fingerprint, expires}, nil
}

// agentPackage returns the file that installs the agent on another computer.
func (a *api) agentPackage(r *request) (any, error) {
	var in struct {
		System  string `json:"system"`
		Address string `json:"address"`
	}
	if err := r.decode(&in); err != nil {
		return nil, err
	}
	p, err := a.Packages.Build(in.System, in.Address)
	if err != nil {
		return nil, err
	}
	if err := r.record(p.Name, "sha256:"+p.SHA256); err != nil {
		return nil, err
	}
	if err := http.NewResponseController(r.w).SetWriteDeadline(time.Now().Add(packageTimeout)); err != nil {
		return nil, err
	}
	return file{p.Name, "application/octet-stream", p.Data}, nil
}

func (a *api) revokeAgent(r *request) (any, error) {
	if err := r.record(r.PathValue("id"), ""); err != nil {
		return nil, err
	}
	_, err := a.Agents.Revoke(r.Context(), r.PathValue("id"))
	return nil, err
}

// health returns the state of each part. If one can't be read, the others still are.
func (a *api) health(r *request) (any, error) {
	ctx, cancel := context.WithTimeout(r.Context(), healthPartDeadline)
	defer cancel()
	type source struct {
		AgentID  string    `json:"agent_id"`
		HostName string    `json:"host_name"`
		Type     string    `json:"source_type"`
		Events   uint64    `json:"events"` // in the last hour
		Failed   uint64    `json:"failed"`
		LastAt   time.Time `json:"last_at"`
	}
	var answer struct {
		QueueError    string       `json:"queue_error,omitempty"`
		Pending       uint64       `json:"pending"`
		EventsError   string       `json:"events_error,omitempty"`
		Sources       []source     `json:"sources"`
		FailingRules  []ruleAnswer `json:"failing_rules"`
		LastRunAt     time.Time    `json:"last_run_at,omitzero"` // of any detection rule
		Notifications struct {
			Waiting int       `json:"waiting"`
			Failing int       `json:"failing"`
			Since   time.Time `json:"since,omitzero"`
		} `json:"notifications"`
	}
	type activity struct {
		sources []clickhouse.SourceActivity
		err     error
	}
	reading := make(chan activity, 1)
	go func() {
		sources, err := a.Events.Activity(ctx, time.Now())
		reading <- activity{sources, err}
	}()
	pending, err := a.Pending(ctx)
	if answer.Pending = pending; err != nil {
		a.Log.Warn("can't read the state of the queue", "error", err)
		answer.QueueError = "the queue doesn't answer"
	}
	events := <-reading
	if events.err != nil {
		a.Log.Warn("can't read the state of the sources", "error", events.err)
		answer.EventsError = "the event database doesn't answer"
	}
	answer.Sources = each(events.sources, func(s clickhouse.SourceActivity) source {
		return source{s.AgentID, s.HostName, s.SourceType, s.Events, s.Failed, s.LastAt}
	})
	// The user was just read from PostgreSQL, so it works.
	rules, err := a.Alerts.Rules(r.Context())
	if err != nil {
		return nil, err
	}
	for _, rule := range rules {
		if rule.Enabled && rule.LastError != "" {
			answer.FailingRules = append(answer.FailingRules, describeRule(rule))
		}
		if rule.Enabled && rule.Format != postgres.FormatHealth && rule.LastRunAt.After(answer.LastRunAt) {
			answer.LastRunAt = rule.LastRunAt
		}
	}
	n := &answer.Notifications
	n.Waiting, n.Failing, n.Since, err = a.Alerts.Waiting(r.Context())
	return answer, err
}

func (a *api) listUsers(r *request) (any, error) {
	users, err := a.Users.All(r.Context())
	if err != nil {
		return nil, err
	}
	type user struct {
		sessionAnswer
		CreatedAt  time.Time `json:"created_at"`
		LastSeenAt time.Time `json:"last_seen_at,omitzero"`
		Disabled   bool      `json:"disabled"`
	}
	return struct {
		Users []user `json:"users"`
	}{each(users, func(u postgres.User) user {
		return user{describeUser(u), u.CreatedAt, u.LastSeenAt, !u.DisabledAt.IsZero()}
	})}, nil
}

// passwordAnswer has the password for someone else. It isn't shown again.
type passwordAnswer struct {
	Password string `json:"password"`
}

func (a *api) createUser(r *request) (any, error) {
	var in struct {
		Name string        `json:"name"`
		Role postgres.Role `json:"role"`
	}
	if err := r.decode(&in); err != nil {
		return nil, err
	}
	if err := r.record(in.Name, string(in.Role)); err != nil {
		return nil, err
	}
	password := auth.NewPassword()
	return passwordAnswer{password}, a.Users.Create(r.Context(), in.Name, in.Role, auth.HashPassword(password))
}

// other returns the user that a request changes. Admins can't change themselves
// here, so there is always one left.
func (r *request) other(detail string) (name string, err error) {
	name = r.PathValue("name")
	if name == r.user.Name {
		return "", bad("another admin has to do this for you")
	}
	return name, r.record(name, detail)
}

func (a *api) setRole(r *request) (any, error) {
	var in struct {
		Role postgres.Role `json:"role"`
	}
	if err := r.decode(&in); err != nil {
		return nil, err
	}
	name, err := r.other(string(in.Role))
	if err != nil {
		return nil, err
	}
	return nil, a.Users.SetRole(r.Context(), name, in.Role)
}

func (a *api) disableUser(r *request) (any, error) { return nil, a.setDisabled(r, true) }
func (a *api) enableUser(r *request) (any, error)  { return nil, a.setDisabled(r, false) }

func (a *api) setDisabled(r *request, disabled bool) error {
	name, err := r.other("")
	if err != nil {
		return err
	}
	return a.Users.SetDisabled(r.Context(), name, disabled)
}

func (a *api) resetUser(r *request) (any, error) {
	name, err := r.other("")
	if err != nil {
		return nil, err
	}
	password := auth.NewPassword()
	return passwordAnswer{password}, a.Users.Reset(r.Context(), name, auth.HashPassword(password))
}

func (a *api) listAudit(r *request) (any, error) {
	var before int64
	if s := r.FormValue("before"); s != "" {
		var err error
		if before, err = strconv.ParseInt(s, 10, 64); err != nil || before < 1 {
			return nil, bad("the place to continue at is wrong")
		}
	}
	actor, action := r.FormValue("actor"), r.FormValue("action")
	found, err := a.Audit.Entries(r.Context(), before, actor, action, entriesPerPage+1)
	if err != nil {
		return nil, err
	}
	type today struct {
		People int     `json:"people"`
		Hours  [24]int `json:"hours"`
	}
	answer := struct {
		Entries []auditAnswer `json:"entries"`
		Next    int64         `json:"next,omitzero"`
		Today   *today        `json:"today,omitempty"` // in UTC, only on the first page
	}{}
	if before == 0 {
		day, err := a.Audit.Day(r.Context(), time.Now().UTC().Truncate(24*time.Hour), actor, action)
		if err != nil {
			return nil, err
		}
		answer.Today = &today{day.People, day.Hours}
	}
	if len(found) > entriesPerPage {
		found = found[:entriesPerPage]
		answer.Next = found[entriesPerPage-1].ID
	}
	answer.Entries = each(found, describeEntry)
	return answer, nil
}

type auditAnswer struct {
	ID      int64     `json:"id"`
	At      time.Time `json:"at"`
	Actor   string    `json:"actor"`
	Address string    `json:"address,omitempty"`
	Action  string    `json:"action"`
	Target  string    `json:"target"`
	Detail  string    `json:"detail"`
	Result  string    `json:"result"`
}

func describeEntry(e postgres.AuditEntry) auditAnswer {
	address := ""
	if e.Address.IsValid() {
		address = e.Address.String()
	}
	return auditAnswer{e.ID, e.At, e.Actor, address, e.Action, e.Target, e.Detail, e.Result}
}

// ownEntries returns the latest things that the user did, or that someone did with
// their name.
func (a *api) ownEntries(r *request) (any, error) {
	found, err := a.Audit.Entries(r.Context(), 0, r.user.Name, "", ownEntriesShown)
	if err != nil {
		return nil, err
	}
	return struct {
		Entries []auditAnswer `json:"entries"`
	}{each(found, describeEntry)}, nil
}
