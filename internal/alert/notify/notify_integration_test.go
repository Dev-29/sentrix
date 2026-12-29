//go:build integration

package notify

import (
	"context"
	"encoding/json/v2"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"sentrix/internal/config"
	"sentrix/internal/store"
	"sentrix/internal/store/postgres"
	"sentrix/internal/testenv"
)

const ruleID = "11111111-2222-4333-8444-555555555555"

// receiver is a server that notes which alerts arrive.
type receiver struct {
	*httptest.Server
	mu      sync.Mutex
	answer  http.HandlerFunc // nil accepts everything
	arrived map[int64]int
	calls   int
}

func newReceiver(t *testing.T, number func(http.Header, []byte) (int64, error)) *receiver {
	t.Helper()
	r := &receiver{arrived: map[int64]int{}}
	r.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		body, err := io.ReadAll(req.Body)
		if err != nil {
			t.Error(err)
		}
		n, err := number(req.Header, body)
		if err != nil {
			t.Errorf("%v: %s", err, body)
		}
		r.mu.Lock()
		r.calls++
		answer := r.answer
		if answer == nil {
			r.arrived[n]++
		}
		r.mu.Unlock()
		if answer != nil {
			req.Header.Set("Alert", strconv.FormatInt(n, 10))
			answer(w, req)
		}
	}))
	t.Cleanup(r.Close)
	return r
}

func (r *receiver) set(answer http.HandlerFunc) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.answer = answer
}

func (r *receiver) count() (calls, arrived int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.calls, len(r.arrived)
}

func slackNumber(_ http.Header, body []byte) (n int64, err error) {
	var m struct{ Text string }
	if err := json.Unmarshal(body, &m, json.MatchCaseInsensitiveNames(true)); err != nil {
		return 0, err
	}
	_, err = fmt.Sscanf(m.Text, "high alert #%d: T", &n)
	return n, err
}

// webhookNumber checks a message as the receiver should.
func webhookNumber(h http.Header, body []byte) (int64, error) {
	seconds, err := strconv.ParseInt(h.Get("webhook-timestamp"), 10, 64)
	if err != nil || time.Since(time.Unix(seconds, 0)).Abs() > time.Minute {
		return 0, fmt.Errorf("timestamp %q", h.Get("webhook-timestamp"))
	}
	key, err := signingKey(secret)
	if err != nil {
		return 0, err
	}
	if want := sign(key, h.Get("webhook-id"), time.Unix(seconds, 0), body); h.Get("webhook-signature") != want {
		return 0, fmt.Errorf("signature %q, want %q", h.Get("webhook-signature"), want)
	}
	var m webhookBody
	if err := json.Unmarshal(body, &m, json.RejectUnknownMembers(true)); err != nil {
		return 0, err
	}
	if m.Type != "alert.created" || h.Get("webhook-id") != fmt.Sprintf("alert-%d", m.Data.AlertID) || !strings.HasPrefix(m.Data.Group["user.name"], "user-") || m.Data.Events != 1 {
		return 0, fmt.Errorf("unexpected message %+v", m)
	}
	return m.Data.AlertID, nil
}

type outbox struct {
	*postgres.Detections
	from time.Time
	next int
}

func newOutbox(t *testing.T, channels ...string) *outbox {
	t.Helper()
	cfg := testenv.Databases(t)
	if _, err := store.Migrate(t.Context(), cfg, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	db, err := postgres.OpenDB(cfg.Postgres.DSN)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	o := &outbox{Detections: postgres.NewDetections(db, channels...)}
	if _, err := o.ImportRules(t.Context(), []postgres.Rule{{ID: ruleID, Format: "native", Title: "T", Level: "high", Source: "x"}}); err != nil {
		t.Fatal(err)
	}
	rules, err := o.Rules(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rules {
		if r.ID == ruleID {
			o.from = r.Checkpoint
		}
	}
	return o
}

// raise creates n alerts.
func (o *outbox) raise(t *testing.T, n int) (ids []int64) {
	t.Helper()
	to := o.from.Add(time.Millisecond)
	var found []postgres.Alert
	for range n {
		o.next++
		name := fmt.Sprint("user-", o.next)
		found = append(found, postgres.Alert{
			RuleID: ruleID, Title: "T", Level: "high", Group: []postgres.GroupValue{{Field: "user.name", Value: name}},
			FirstEventAt: to, LastEventAt: to, Evidence: []postgres.Evidence{{EventID: name, Time: to}},
		})
	}
	created, err := o.SaveRun(t.Context(), ruleID, o.from, to, found)
	if err != nil || len(created) != n {
		t.Fatalf("%d alerts, %v", len(created), err)
	}
	o.from = to
	for _, a := range created {
		ids = append(ids, a.ID)
	}
	return ids
}

// start runs a sender with short waits, and returns a function that stops it.
func start(t *testing.T, s *Sender, o *outbox) (stop func()) {
	t.Helper()
	s.poll, s.pause, s.retry = 5*time.Millisecond, 0, 10*time.Millisecond
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { s.Run(ctx, o.Detections); close(done) }()
	stop = func() { cancel(); <-done }
	t.Cleanup(stop)
	return stop
}

// The acceptance test of the phase: an outage of Slack delays notifications and
// loses none. The webhook works all the time.
func TestOutage(t *testing.T) {
	t.Parallel()
	slack, hook := newReceiver(t, slackNumber), newReceiver(t, webhookNumber)
	cfg := config.Notify{SlackURL: slack.URL, WebhookURL: hook.URL, WebhookSecret: secret, AllowedNetworks: "127.0.0.0/8"}
	newOne := func() *Sender {
		s := newSender(t, cfg)
		trust(s, slack.Server) // all test servers have the same certificate
		return s
	}
	s := newOne()
	o := newOutbox(t, s.Channels()...)

	hang := make(chan struct{})
	t.Cleanup(func() { close(hang) })
	outages := []http.HandlerFunc{
		func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) },
		func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotFound) },
		func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTooManyRequests) },
		func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }, // the connection breaks
	}
	slack.Config.ErrorLog = nil
	slack.set(outages[0])
	stop := start(t, s, o)
	total := 0
	for _, outage := range outages {
		slack.set(outage)
		o.raise(t, 10)
		total += 10
		before, _ := slack.count()
		testenv.Eventually(t, 20*time.Second, "another attempt during the outage", func() bool { calls, _ := slack.count(); return calls > before })
		testenv.Eventually(t, 20*time.Second, "the webhook gets everything", func() bool { _, n := hook.count(); return n == total })
		stop() // the server restarts in the middle of it
		s = newOne()
		stop = start(t, s, o)
	}
	if _, n := slack.count(); n != 0 {
		t.Fatalf("%d messages arrived during the outage", n)
	}
	slack.set(nil)
	testenv.Eventually(t, 30*time.Second, "Slack gets everything", func() bool { _, n := slack.count(); return n == total })
	stop()
	for name, r := range map[string]*receiver{"slack": slack, "webhook": hook} {
		for id, n := range r.arrived {
			if n != 1 {
				t.Errorf("%s got alert %d %d times", name, id, n)
			}
		}
	}
	calls, _ := slack.count()
	t.Logf("%d alerts, %d failed attempts in 4 outages", total, calls-total)
	if calls-total > 200 {
		t.Error("the sender doesn't wait between its attempts")
	}
}

// How long a channel waits depends on what is wrong.
func TestWaits(t *testing.T) {
	t.Parallel()
	slack := newReceiver(t, slackNumber)
	s := newSender(t, config.Notify{SlackURL: slack.URL, AllowedNetworks: "127.0.0.0/8"})
	trust(s, slack.Server)
	s.retry = time.Minute // no message comes a second time during the test
	o := newOutbox(t, s.Channels()...)
	next := func() time.Duration { return s.next(t.Context(), o.Detections, "slack", s.channels["slack"]) }
	for _, tc := range []struct {
		status     int
		retryAfter string
		want       time.Duration
	}{
		{http.StatusOK, "", s.pause},
		{http.StatusBadRequest, "", s.pause},
		{http.StatusServiceUnavailable, "", time.Minute},
		{http.StatusTooManyRequests, "30", time.Minute},
		{http.StatusTooManyRequests, "600", 10 * time.Minute},
	} {
		slack.set(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Retry-After", tc.retryAfter)
			w.WriteHeader(tc.status)
		})
		o.raise(t, 1)
		if got := next(); got != tc.want {
			t.Errorf("status %d, Retry-After %q: waits %s, want %s", tc.status, tc.retryAfter, got, tc.want)
		}
		if got := next(); got != s.poll {
			t.Errorf("status %d: the message is due again at once", tc.status)
		}
	}
}

// A message that the receiver doesn't accept must not hold up the others.
func TestRefusedMessage(t *testing.T) {
	t.Parallel()
	slack := newReceiver(t, slackNumber)
	s := newSender(t, config.Notify{SlackURL: slack.URL, AllowedNetworks: "127.0.0.0/8"})
	trust(s, slack.Server)
	o := newOutbox(t, s.Channels()...)
	ids := o.raise(t, 10)
	bad := strconv.FormatInt(ids[0], 10)
	var mu sync.Mutex
	accepted := 0
	slack.set(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Alert") == bad {
			http.Error(w, "invalid_payload", http.StatusBadRequest)
			return
		}
		mu.Lock()
		accepted++
		mu.Unlock()
	})
	start(t, s, o)
	testenv.Eventually(t, 20*time.Second, "the other nine arrive", func() bool { mu.Lock(); defer mu.Unlock(); return accepted == 9 })
	states, err := o.Deliveries(t.Context(), ids[0])
	if err != nil || len(states) != 1 || !states[0].SentAt.IsZero() || !strings.Contains(states[0].LastError, "invalid_payload") {
		t.Errorf("state of the refused message: %+v, %v", states, err)
	}
	slack.set(nil)
	testenv.Eventually(t, 20*time.Second, "the refused one arrives later", func() bool { _, n := slack.count(); return n == 1 })
}
