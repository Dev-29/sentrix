//go:build integration

package api

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/binary"
	"encoding/csv"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"sentrix/internal/agentpackage"
	"sentrix/internal/auth"
	"sentrix/internal/config"
	"sentrix/internal/envelope"
	"sentrix/internal/schema"
	"sentrix/internal/store"
	"sentrix/internal/store/clickhouse"
	"sentrix/internal/store/postgres"
	"sentrix/internal/testenv"
)

const testRule = "11111111-1111-4111-8111-111111111111"

// site is a running API with its own databases.
type site struct {
	t      *testing.T
	cfg    config.Server
	db     *sql.DB
	o      Options
	events *clickhouse.Events // may write, unlike the one of the API
	server *httptest.Server
	log    bytes.Buffer
}

func newSite(t *testing.T) *site {
	t.Helper()
	s := &site{t: t, cfg: testenv.Databases(t)}
	if _, err := store.Migrate(t.Context(), s.cfg, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	var err error
	if s.db, err = postgres.OpenDB(s.cfg.Postgres.DSN); err != nil {
		t.Fatal(err)
	}
	if s.events, err = clickhouse.OpenEvents(s.cfg.ClickHouse); err != nil {
		t.Fatal(err)
	}
	reader, err := clickhouse.OpenReader(s.cfg.ClickHouse)
	if err != nil {
		t.Fatal(err)
	}
	s.o = Options{
		Users: postgres.NewUsers(s.db), Audit: postgres.NewAudit(s.db), Alerts: postgres.NewDetections(s.db, "slack"), Agents: postgres.NewAgents(s.db),
		Events: reader, Packages: testPackages(t, []byte("the program")), Pending: func(context.Context) (uint64, error) { return 7, nil }, Fingerprint: "aa:bb",
		Interface: fstest.MapFS{"index.html": {Data: []byte("page")}}, Log: slog.New(slog.NewJSONHandler(&s.log, nil)),
	}
	s.server = httptest.NewTLSServer(New(s.o))
	t.Cleanup(func() {
		s.server.Close()
		_ = reader.Close()
		_ = s.events.Close()
		_ = s.db.Close()
	})
	return s
}

// testPackages makes packages with this program for Linux and none for Windows.
func testPackages(t *testing.T, program []byte) *agentpackage.Packages {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "siem-agent"), program, 0o600); err != nil {
		t.Fatal(err)
	}
	cert, _ := testenv.NewCA(t).IssueFiles(t, "gateway", x509.ExtKeyUsageServerAuth)
	return agentpackage.New(config.Gateway{Addr: "127.0.0.1:8443", EnrolmentAddr: "127.0.0.1:8444", CertFile: cert}, "sha256:"+strings.Repeat("ab", 32), dir)
}

func (s *site) must(err error) {
	s.t.Helper()
	if err != nil {
		s.t.Fatal(err)
	}
}

const testPassword = "correct horse battery"

// hash is slow to compute, and the tests need many users with the same password.
var testHash = auth.HashPassword(testPassword)

// user adds someone who has done what the first login requires. An admin has a
// secret for codes.
func (s *site) user(name string, role postgres.Role) (secret []byte) {
	s.t.Helper()
	ctx := s.t.Context()
	s.must(s.o.Users.Create(ctx, name, role, testHash))
	s.must(s.o.Users.SetPassword(ctx, name, testHash, ""))
	if role == postgres.RoleAdmin {
		secret = auth.NewSecret()
		s.must(s.o.Users.StartTOTP(ctx, name, secret))
		s.must(s.o.Users.ConfirmTOTP(ctx, name, 1, ""))
	}
	return secret
}

// session returns a browser in which the user is logged in.
func (s *site) session(name string) *browser {
	s.t.Helper()
	who, err := s.o.Users.Find(s.t.Context(), name)
	s.must(err)
	token, err := s.o.Users.StartSession(s.t.Context(), who.ID)
	s.must(err)
	return &browser{s, token}
}

type browser struct {
	site  *site
	token string
}

type answer struct {
	status int
	header http.Header
	body   string
}

func (a answer) read(t *testing.T, to any) {
	t.Helper()
	if a.status != http.StatusOK || a.header.Get("Content-Type") != "application/json" {
		t.Fatalf("status %d, %s: %.500s", a.status, a.header.Get("Content-Type"), a.body)
	}
	if err := json.Unmarshal([]byte(a.body), to); err != nil {
		t.Fatalf("%v in %.500s", err, a.body)
	}
}

// do sends a request as the interface does. A body that isn't a string becomes JSON.
func (b *browser) do(method, path string, body any, headers ...string) answer {
	t := b.site.t
	t.Helper()
	text, ok := body.(string)
	if !ok && body != nil {
		data, err := json.Marshal(body)
		b.site.must(err)
		text = string(data)
	}
	req, err := http.NewRequestWithContext(t.Context(), method, b.site.server.URL+path, strings.NewReader(text))
	b.site.must(err)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	if b.token != "" {
		req.AddCookie(&http.Cookie{Name: cookieName, Value: b.token})
	}
	for i := 0; i < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	resp, err := b.site.server.Client().Do(req)
	b.site.must(err)
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	b.site.must(err)
	return answer{resp.StatusCode, resp.Header, string(data)}
}

func (b *browser) want(status int, method, path string, body any) answer {
	b.site.t.Helper()
	a := b.do(method, path, body)
	if a.status != status {
		b.site.t.Fatalf("%s %s: status %d, want %d: %.500s", method, path, a.status, status, a.body)
	}
	return a
}

// audit returns the newest entries of the audit log, newest first.
func (s *site) audit(limit int) []postgres.AuditEntry {
	s.t.Helper()
	entries, err := s.o.Audit.Entries(s.t.Context(), 0, "", "", limit)
	s.must(err)
	return entries
}

func (s *site) rule(id, title string) {
	s.t.Helper()
	_, err := s.o.Alerts.ImportRules(s.t.Context(), []postgres.Rule{{ID: id, Format: "native", Title: title, Level: "high", Source: "title: x"}})
	s.must(err)
}

func testEvent(id string, at time.Time, change func(*schema.Event)) schema.Event {
	e := schema.Event{
		EventID: id, Timestamp: at.UTC().Truncate(time.Millisecond), CollectedAt: at, ReceivedAt: at, IngestedAt: at, AgentID: "agent-1", HostName: "web-1", SourceType: "linux_auth",
		ParseStatus: schema.ParseOK, EventCount: 1, Attributes: map[string]string{}, Raw: "line " + id,
	}
	if change != nil {
		change(&e)
	}
	return e
}

func from(ip string) func(*schema.Event) {
	return func(e *schema.Event) {
		addr := schema.StoredIP(netip.MustParseAddr(ip))
		e.SourceIP = &addr
	}
}

// alert stores an alert about these events.
func (s *site) alert(events ...schema.Event) postgres.Alert {
	s.t.Helper()
	a := postgres.Alert{RuleID: testRule, Title: "Test", Level: "high", Group: []postgres.GroupValue{{Field: "source.ip", Value: "203.0.113.7"}},
		FirstEventAt: events[0].Timestamp, LastEventAt: events[len(events)-1].Timestamp}
	for _, e := range events {
		a.Evidence = append(a.Evidence, postgres.Evidence{EventID: e.EventID, Time: e.Timestamp, Step: "failures"})
	}
	rule, err := s.o.Alerts.Rule(s.t.Context(), testRule)
	s.must(err)
	created, err := s.o.Alerts.SaveRun(s.t.Context(), testRule, rule.Checkpoint, rule.Checkpoint.Add(time.Millisecond), []postgres.Alert{a})
	s.must(err)
	if len(created) != 1 {
		s.t.Fatalf("%d alerts, want 1", len(created))
	}
	return created[0]
}

// lowestRole says who may use each route. It repeats what the routes say, so that a
// change needs two decisions.
var lowestRole = map[string]string{
	"POST /api/login":                   "nobody",
	"POST /api/logout":                  "newcomer",
	"GET /api/session":                  "newcomer",
	"POST /api/account/password":        "newcomer",
	"POST /api/account/codes":           "newcomer",
	"POST /api/account/codes/confirm":   "newcomer",
	"GET /api/account/activity":         "viewer",
	"GET /api/status":                   "viewer",
	"GET /api/overview":                 "viewer",
	"GET /api/activity":                 "viewer",
	"GET /api/alerts":                   "viewer",
	"GET /api/alerts/{id}":              "viewer",
	"GET /api/alerts/{id}/events":       "viewer",
	"POST /api/alerts/{id}/investigate": "analyst",
	"POST /api/alerts/{id}/close":       "analyst",
	"POST /api/alerts/{id}/notes":       "analyst",
	"GET /api/fields":                   "viewer",
	"POST /api/search":                  "viewer",
	"POST /api/search/csv":              "viewer",
	"GET /api/events/{id}":              "viewer",
	"GET /api/rules":                    "viewer",
	"GET /api/rules/{id}":               "viewer",
	"POST /api/rules":                   "admin",
	"POST /api/rules/{id}/enable":       "admin",
	"POST /api/rules/{id}/disable":      "admin",
	"POST /api/suppressions":            "analyst",
	"POST /api/suppressions/{id}/end":   "analyst",
	"GET /api/agents":                   "viewer",
	"POST /api/agents/tokens":           "admin",
	"POST /api/agents/package":          "admin",
	"POST /api/agents/{id}/revoke":      "admin",
	"GET /api/health":                   "viewer",
	"GET /api/users":                    "admin",
	"POST /api/users":                   "admin",
	"POST /api/users/{name}/role":       "admin",
	"POST /api/users/{name}/disable":    "admin",
	"POST /api/users/{name}/enable":     "admin",
	"POST /api/users/{name}/reset":      "admin",
	"GET /api/audit":                    "admin",
}

func TestEveryRouteWithEveryRole(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	for name, role := range map[string]postgres.Role{"viewer": postgres.RoleViewer, "analyst": postgres.RoleAnalyst, "admin": postgres.RoleAdmin} {
		s.user(name, role)
	}
	// Both are admins, but have something to do first.
	s.must(s.o.Users.Create(t.Context(), "newcomer", postgres.RoleAdmin, testHash))
	s.must(s.o.Users.Create(t.Context(), "nocodes", postgres.RoleAdmin, testHash))
	s.must(s.o.Users.SetPassword(t.Context(), "nocodes", testHash, ""))

	if len(routes) != len(lowestRole) {
		t.Errorf("there are %d routes, but %d in this test", len(routes), len(lowestRole))
	}
	order := []string{"nobody", "newcomer", "viewer", "analyst", "admin"}
	users := append([]string{"nocodes", "disabled"}, order...)
	for _, r := range routes {
		method, path, _ := strings.Cut(r.pattern, " ")
		lowest, ok := lowestRole[r.pattern]
		if !ok {
			t.Errorf("%s isn't in this test", r.pattern)
			continue
		}
		if (method == "POST") != (r.action != "") {
			t.Errorf("%s: a route needs a name in the audit log if, and only if, it does something", r.pattern)
		}
		path = strings.NewReplacer("{id}", "999", "{name}", "nobody").Replace(path)
		for _, user := range users {
			b, level := &browser{site: s}, slices.Index(order, user)
			switch user {
			case "nobody":
			case "disabled":
				b.token, level = "a-token-that-does-not-exist", 0
			case "nocodes":
				b, level = s.session(user), 1
			default:
				b = s.session(user)
			}
			before := len(s.audit(1000))
			a := b.do(method, path, "{}")
			recorded := len(s.audit(1000)) - before
			want := "is let through"
			switch {
			case level >= slices.Index(order, lowest):
				// What it answers depends on the request, which is wrong for most routes.
				if a.status == http.StatusUnauthorized && r.pattern != "POST /api/login" || a.status == http.StatusForbidden || a.status >= 500 {
					t.Errorf("%s as %s: %d %s, but it %s", r.pattern, user, a.status, a.body, want)
				}
				continue
			case level == 0:
				if a.status != http.StatusUnauthorized || !strings.Contains(a.body, `"code":"login"`) {
					t.Errorf("%s as %s: %d %s, want 401", r.pattern, user, a.status, a.body)
				}
			case level == 1:
				if a.status != http.StatusForbidden || !strings.Contains(a.body, `"code":"setup"`) {
					t.Errorf("%s as %s: %d %s, want 403 and what to do first", r.pattern, user, a.status, a.body)
				}
			default:
				if a.status != http.StatusForbidden || !strings.Contains(a.body, errRole.text) {
					t.Errorf("%s as %s: %d %s, want 403", r.pattern, user, a.status, a.body)
				}
			}
			if recorded != 0 {
				t.Errorf("%s as %s was refused, but has done something", r.pattern, user)
			}
		}
		// A page elsewhere can make a browser send requests.
		if method == "POST" {
			for _, header := range [][]string{{"Sec-Fetch-Site", "cross-site"}, {"Sec-Fetch-Site", "same-site"}, {"Sec-Fetch-Site", "", "Origin", "https://evil.example"}} {
				before := len(s.audit(1000))
				a := s.session("admin").do(method, path, "{}", header...)
				if a.status != http.StatusForbidden || !strings.Contains(a.body, "another site") || len(s.audit(1000)) != before {
					t.Errorf("%s from another site (%v): %d %s", r.pattern, header, a.status, a.body)
				}
			}
		}
	}
}

func TestLogin(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	s.user("viewer", postgres.RoleViewer)
	s.user("gone", postgres.RoleViewer)
	secret := s.user("admin", postgres.RoleAdmin)
	s.must(s.o.Users.SetDisabled(t.Context(), "gone", true))
	nobody := &browser{site: s}
	type login struct {
		Name     string `json:"name"`
		Password string `json:"password"`
		Code     string `json:"code"`
	}
	// A code can be used once, so the test takes them from different steps. It is only
	// valid for half a minute, so it is made right before its first use.
	none := func() string { return "" }
	first := sync.OnceValue(func() string { return codeAfter(t, secret, 0) })
	next := func() string { return codeAfter(t, secret, 1) }
	for _, c := range []struct {
		what   string
		in     login
		code   func() string
		ok     bool
		result string
		actor  string
	}{
		{"viewer", login{Name: "viewer", Password: testPassword}, none, true, "done", "viewer"},
		{"name in capitals", login{Name: "Viewer", Password: testPassword}, none, true, "done", "viewer"},
		{"wrong password", login{Name: "viewer", Password: testPassword + " "}, none, false, "failed: wrong password", "viewer"},
		{"no password", login{Name: "viewer"}, none, false, "failed: wrong password", "viewer"},
		{"disabled", login{Name: "gone", Password: testPassword}, none, false, "failed: the user is disabled", "gone"},
		{"password as name", login{Name: testPassword, Password: ""}, none, false, "failed: no such user", ""},
		{"nothing", login{}, none, false, "failed: no such user", ""},
		{"no code", login{Name: "admin", Password: testPassword}, none, false, postgres.ResultWrongCode, "admin"},
		{"wrong code", login{Name: "admin", Password: testPassword}, func() string { return "abcdef" }, false, postgres.ResultWrongCode, "admin"},
		{"right code, wrong password", login{Name: "admin", Password: "x"}, first, false, "failed: wrong password", "admin"},
		{"right code", login{Name: "admin", Password: testPassword}, first, true, "done", "admin"},
		{"the same code again", login{Name: "admin", Password: testPassword}, first, false, postgres.ResultWrongCode, "admin"},
		{"the next code", login{Name: "admin", Password: testPassword}, next, true, "done", "admin"},
	} {
		c.in.Code = c.code()
		a := nobody.do("POST", "/api/login", c.in)
		if entry := s.audit(1)[0]; entry.Action != "login" || entry.Result != c.result || entry.Actor != c.actor || !entry.Address.IsLoopback() ||
			strings.Contains(entry.Target+entry.Detail+entry.Actor, testPassword) {
			t.Errorf("%s: audit log %+v", c.what, entry)
		}
		cookies := a.header.Values("Set-Cookie")
		if !c.ok {
			// The same answer in each case, or it would tell which names exist.
			if a.status != http.StatusUnauthorized || a.body != `{"error":"the name, the password or the code is wrong"}` || len(cookies) != 0 {
				t.Errorf("%s: %d %s %v", c.what, a.status, a.body, cookies)
			}
			continue
		}
		if a.status != http.StatusOK || len(cookies) != 1 {
			t.Fatalf("%s: %d %s %v", c.what, a.status, a.body, cookies)
		}
		for _, part := range []string{"__Host-siem-session=", "; Path=/;", "; Max-Age=43200;", "; HttpOnly", "; Secure", "; SameSite=Strict"} {
			if !strings.Contains(cookies[0], part) {
				t.Errorf("no %q in the cookie %s", part, cookies[0])
			}
		}
	}

	// A new login ends the old session of the browser, and a logout ends its own.
	old := s.session("viewer")
	a := old.want(200, "POST", "/api/login", login{Name: "viewer", Password: testPassword})
	old.want(401, "GET", "/api/session", nil)
	cookie, err := http.ParseSetCookie(a.header.Get("Set-Cookie"))
	s.must(err)
	fresh, other := &browser{s, cookie.Value}, s.session("viewer")
	fresh.want(200, "GET", "/api/session", nil)
	a = fresh.want(200, "POST", "/api/logout", nil)
	if !strings.Contains(a.header.Get("Set-Cookie"), "Max-Age=0") {
		t.Errorf("the cookie stays: %v", a.header)
	}
	fresh.want(401, "GET", "/api/session", nil)
	other.want(200, "GET", "/api/session", nil)
}

// codeAfter returns the code of a later time step, which counts already if it is the
// next one. It calculates the code as RFC 6238 says, apart from the server's own code.
func codeAfter(t *testing.T, secret []byte, steps int) string {
	t.Helper()
	mac := hmac.New(sha1.New, secret)
	if err := binary.Write(mac, binary.BigEndian, time.Now().Unix()/30+int64(steps)); err != nil {
		t.Fatal(err)
	}
	sum := mac.Sum(nil)
	at := sum[len(sum)-1] & 0xf
	return fmt.Sprintf("%06d", binary.BigEndian.Uint32(sum[at:at+4])&0x7fffffff%1_000_000)
}

func TestTooManyFailedLogins(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	s.user("viewer", postgres.RoleViewer)
	s.user("other", postgres.RoleViewer)
	s.user("admin", postgres.RoleAdmin)
	fail := func(n int, network, target, result string, age time.Duration) {
		t.Helper()
		_, err := s.db.ExecContext(t.Context(), `
			INSERT INTO audit_log (actor, address, action, target, result, at)
			SELECT $1, $2::inet, 'login', $1, $3, now() - $4 * interval '1 second' FROM generate_series(1, $5)`, target, network, result, age.Seconds(), n)
		s.must(err)
	}
	try := func(name string) int {
		return (&browser{site: s}).do("POST", "/api/login", map[string]string{"name": name, "password": testPassword}).status
	}
	// Old ones, successes and other addresses don't count.
	fail(500, "127.0.0.1", "viewer", "failed: wrong password", failureWindow+time.Minute)
	fail(500, "127.0.0.1", "viewer", "done", time.Minute)
	fail(maxUserFailures-1, "198.51.100.1", "viewer", "failed: wrong password", time.Minute)
	if got := try("viewer"); got != 200 {
		t.Fatalf("a login below the limits: %d", got)
	}
	fail(1, "198.51.100.1", "viewer", "failed: wrong password", time.Minute)
	if got := try("viewer"); got != 429 {
		t.Errorf("after %d failures for the user: %d, want 429", maxUserFailures, got)
	}
	if got := try("other"); got != 200 {
		t.Errorf("another user: %d", got)
	}
	// Someone who tries codes knows the password.
	fail(maxCodeFailures, "198.51.100.1", "admin", postgres.ResultWrongCode, time.Minute)
	if got := try("admin"); got != 429 {
		t.Errorf("after %d wrong codes: %d, want 429", maxCodeFailures, got)
	}
	// Real failures from this address. A refusal isn't recorded, or a flood would
	// fill the database.
	for i := range maxAddressFailures {
		if a := (&browser{site: s}).do("POST", "/api/login", map[string]string{"name": "x", "password": "y"}); a.status != 401 {
			t.Fatalf("failure %d: %d %s", i, a.status, a.body)
		}
	}
	before := s.audit(1)[0].ID
	if got := try("other"); got != 429 {
		t.Errorf("after %d failures from the address: %d, want 429", maxAddressFailures, got)
	}
	if after := s.audit(1)[0].ID; after != before {
		t.Error("the refused login is in the audit log")
	}
	// Other tests count too, so there can be more.
	for _, c := range []struct {
		metric prometheus.Collector
		want   float64
	}{
		{loginsTotal.WithLabelValues("ok"), 2}, {loginsTotal.WithLabelValues("failed"), maxAddressFailures}, {loginsTotal.WithLabelValues("refused"), 3},
		{requestsTotal.WithLabelValues("POST /api/login", "429"), 3},
	} {
		if got := testutil.ToFloat64(c.metric); got < c.want {
			t.Errorf("a metric is %v, want at least %v", got, c.want)
		}
	}
	// The limits also apply to someone with an open session who guesses the password.
	if got := s.session("other").do("POST", "/api/account/password", map[string]string{"current": testPassword, "new": "another long password"}).status; got != 429 {
		t.Errorf("change the password: %d, want 429", got)
	}
}

// Many attempts at the same time don't get past the limit, and don't use up the
// connections of the database.
func TestFailedLoginsAtTheSameTime(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	const attempts = 150 // more than the connections that PostgreSQL accepts
	results := make(chan int, attempts)
	for range attempts {
		go func() {
			req, err := http.NewRequestWithContext(t.Context(), "POST", s.server.URL+"/api/login", strings.NewReader(`{"name":"x","password":"y"}`))
			if err != nil {
				results <- 0
				return
			}
			req.Header.Set("Content-Type", "application/json")
			resp, err := s.server.Client().Do(req)
			if err != nil {
				results <- 0
				return
			}
			_ = resp.Body.Close()
			results <- resp.StatusCode
		}()
	}
	count := map[int]int{}
	for range attempts {
		count[<-results]++
	}
	if count[401] > maxAddressFailures || count[401]+count[429] != attempts {
		t.Errorf("answers by status: %v; at most %d may be checked", count, maxAddressFailures)
	}
}

func TestFirstLogin(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	s.user("boss", postgres.RoleAdmin)
	boss := s.session("boss")
	var created passwordAnswer
	boss.want(200, "POST", "/api/users", map[string]string{"name": "eve", "role": "admin"}).read(t, &created)

	a := (&browser{site: s}).want(200, "POST", "/api/login", map[string]string{"name": "eve", "password": created.Password})
	cookie, err := http.ParseSetCookie(a.header.Get("Set-Cookie"))
	s.must(err)
	eve := &browser{s, cookie.Value}
	var me sessionAnswer
	a.read(t, &me)
	if me != (sessionAnswer{Name: "eve", Role: "admin", MustChange: true}) {
		t.Errorf("after the login: %+v", me)
	}
	for new, want := range map[string]string{"short": "at least 15", "eve eve eve eve 123": "user name", created.Password: "old password", testPassword: ""} {
		if want == "" {
			continue
		}
		if a := eve.want(400, "POST", "/api/account/password", map[string]string{"current": created.Password, "new": new}); !strings.Contains(a.body, want) {
			t.Errorf("password %q: %s", new, a.body)
		}
	}
	eve.want(400, "POST", "/api/account/password", map[string]string{"current": "wrong", "new": testPassword})
	eve.want(200, "POST", "/api/account/password", map[string]string{"current": created.Password, "new": testPassword})
	eve.want(403, "GET", "/api/users", nil) // no codes yet

	eve.want(400, "POST", "/api/account/codes/confirm", map[string]string{"code": "000000"}) // no secret yet
	eve.want(400, "POST", "/api/account/codes", map[string]string{"password": "wrong"})
	var secret struct {
		Secret string `json:"secret"`
		URL    string `json:"url"`
	}
	eve.want(200, "POST", "/api/account/codes", map[string]string{"password": testPassword}).read(t, &secret)
	who, err := s.o.Users.Find(t.Context(), "eve")
	s.must(err)
	if secret.Secret != auth.SecretText(who.NewTOTPSecret) || !strings.Contains(secret.URL, "secret="+secret.Secret) {
		t.Errorf("secret: %+v", secret)
	}
	eve.want(400, "POST", "/api/account/codes/confirm", map[string]string{"code": "abc"})
	eve.want(403, "GET", "/api/users", nil)
	code := codeAfter(t, who.NewTOTPSecret, 0)
	eve.want(200, "POST", "/api/account/codes/confirm", map[string]string{"code": code})
	eve.want(200, "GET", "/api/users", nil)
	eve.want(200, "GET", "/api/session", nil).read(t, &me)
	if !me.Ready || !me.HasCodes || me.MustChange {
		t.Errorf("at the end: %+v", me)
	}
	// The code that proved the secret doesn't work again.
	(&browser{site: s}).want(401, "POST", "/api/login", map[string]string{"name": "eve", "password": testPassword, "code": code})

	// Nothing secret is in the audit log or the log.
	for _, e := range s.audit(1000) {
		fmt.Fprintf(&s.log, "%+v\n", e)
	}
	for _, text := range []string{testPassword, created.Password, secret.Secret, cookie.Value} {
		if strings.Contains(s.log.String(), text) {
			t.Errorf("%q is in a log", text)
		}
	}
}

// Every change does what it says and leaves a complete entry in the audit log.
func TestChanges(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	ctx := t.Context()
	s.user("ana", postgres.RoleAnalyst)
	s.user("boss", postgres.RoleAdmin)
	ana, boss := s.session("ana"), s.session("boss")
	s.rule(testRule, "Test")
	now := time.Now().UTC().Truncate(time.Second)
	first := s.alert(testEvent("e1", now, nil))
	source, err := os.ReadFile("../../rules/native/ssh_brute_force.yml")
	s.must(err)
	const agentID, otherID = "33333333-3333-4333-8333-333333333333", "44444444-4444-4444-8444-444444444444"
	token, _, err := s.o.Agents.CreateToken(ctx, time.Minute)
	s.must(err)
	s.must(s.o.Agents.Enrol(ctx, token, agentID))
	s.must(s.o.Agents.RecordHeartbeat(ctx, agentID, envelope.Heartbeat{HostName: "web-1", Version: "1", BufferMaxBytes: 10}))

	audited := map[string]bool{}
	do := func(b *browser, actor, path string, body any, action, target, detail string) answer {
		t.Helper()
		a := b.want(200, "POST", path, body)
		e := s.audit(1)[0]
		if e.Actor != actor || e.Action != action || e.Target != target || !strings.Contains(e.Detail, detail) || e.Result != "done" || !e.Address.IsLoopback() || time.Since(e.At) > time.Minute {
			t.Errorf("%s: audit log %+v", path, e)
		}
		audited[action] = true
		return a
	}
	number := fmt.Sprint(first.ID)

	do(ana, "ana", "/api/alerts/"+number+"/investigate", nil, "alert.investigate", number, "")
	do(ana, "ana", "/api/alerts/"+number+"/notes", map[string]string{"text": "looks <b>odd</b>"}, "alert.note", number, "")
	do(ana, "ana", "/api/alerts/"+number+"/close", map[string]string{"reason": "benign", "comment": "a test"}, "alert.close", number, "benign")
	var shown struct {
		Status      string       `json:"status"`
		CloseReason string       `json:"close_reason"`
		Notes       []noteAnswer `json:"notes"`
	}
	ana.want(200, "GET", "/api/alerts/"+number, nil).read(t, &shown)
	authors := ""
	for _, n := range shown.Notes {
		authors += n.Author + " "
	}
	if shown.Status != "closed" || shown.CloseReason != "benign" || authors != "ana ana ana " || shown.Notes[1].Text != "looks <b>odd</b>" || shown.Notes[2].Text != "closed as benign: a test" {
		t.Errorf("the alert: %+v", shown)
	}

	var saved struct {
		ID    string `json:"id"`
		Added bool   `json:"added"`
	}
	const ruleID = "8b0cfeba-ac59-4c59-ac88-a53827af4506"
	do(boss, "boss", "/api/rules", map[string]string{"source": string(source)}, "rule.save", ruleID, "SSH brute force").read(t, &saved)
	if saved.ID != ruleID || !saved.Added {
		t.Errorf("a new rule: %+v", saved)
	}
	do(boss, "boss", "/api/rules", map[string]string{"source": string(source)}, "rule.save", ruleID, "SSH brute force").read(t, &saved)
	if saved.Added {
		t.Error("the same rule counts as new")
	}
	enabled := func(want bool) {
		t.Helper()
		if r, err := s.o.Alerts.Rule(ctx, ruleID); err != nil || r.Enabled != want || r.Source != string(source) {
			t.Errorf("enabled = %v, %v; want %v", r.Enabled, err, want)
		}
	}
	do(boss, "boss", "/api/rules/"+ruleID+"/disable", nil, "rule.disable", ruleID, "")
	enabled(false)
	do(boss, "boss", "/api/rules/"+ruleID+"/enable", nil, "rule.enable", ruleID, "")
	enabled(true)

	var suppression struct {
		ID int64 `json:"id"`
	}
	do(ana, "ana", "/api/suppressions", map[string]any{"rule_id": ruleID, "condition": "source.ip: 10.0.0.5", "reason": "scanner", "days": 365},
		"suppression.add", ruleID, "365 days; scanner; source.ip: 10.0.0.5").read(t, &suppression)
	var rule struct {
		Source       string              `json:"source"`
		Suppressions []suppressionAnswer `json:"suppressions"`
	}
	ana.want(200, "GET", "/api/rules/"+ruleID, nil).read(t, &rule)
	if rule.Source != string(source) || len(rule.Suppressions) != 1 || rule.Suppressions[0].Owner != "ana" || !rule.Suppressions[0].Active || rule.Suppressions[0].ID != suppression.ID {
		t.Errorf("rule: %+v", rule)
	}
	do(ana, "ana", fmt.Sprintf("/api/suppressions/%d/end", suppression.ID), nil, "suppression.end", fmt.Sprint(suppression.ID), "")
	ana.want(200, "GET", "/api/rules/"+ruleID, nil).read(t, &rule)
	if rule.Suppressions[0].Active {
		t.Error("the suppression is still active")
	}
	ana.want(200, "GET", "/api/rules/"+testRule, nil).read(t, &rule)
	if len(rule.Suppressions) != 0 {
		t.Error("another rule shows the suppression")
	}

	var enrolment struct {
		Token       string    `json:"token"`
		Fingerprint string    `json:"fingerprint"`
		ExpiresAt   time.Time `json:"expires_at"`
	}
	do(boss, "boss", "/api/agents/tokens", map[string]int{"minutes": 15}, "agent.token", "", "15m").read(t, &enrolment)
	if d := time.Until(enrolment.ExpiresAt); enrolment.Fingerprint != "aa:bb" || d < 13*time.Minute || d > 16*time.Minute {
		t.Errorf("token: %+v", enrolment)
	}
	s.must(s.o.Agents.Enrol(ctx, enrolment.Token, otherID))
	for _, minutes := range []int{-1, 0, 24*60 + 1} {
		boss.want(400, "POST", "/api/agents/tokens", map[string]int{"minutes": minutes})
	}
	pack := do(boss, "boss", "/api/agents/package", map[string]string{"system": "linux", "address": "127.0.0.1"}, "agent.package", "sentrix-agent-linux.sh", "sha256:")
	if sum := fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(pack.body))); s.audit(1)[0].Detail != sum {
		t.Errorf("the audit log has %s, but the package is %s", s.audit(1)[0].Detail, sum)
	}
	if name := pack.header.Get("Content-Disposition"); name != "attachment; filename=sentrix-agent-linux.sh" || !strings.HasPrefix(pack.body, "#!/bin/sh\n") {
		t.Errorf("%s: %.200s", name, pack.body)
	}
	before := len(s.audit(1000))
	for _, wrong := range []map[string]string{{"system": "windows"}, {"system": "beos"}, {"system": "linux", "address": "evil.example"}} {
		boss.want(400, "POST", "/api/agents/package", wrong)
	}
	if n := len(s.audit(1000)) - before; n != 0 {
		t.Errorf("%d entries in the audit log about packages that don't exist", n)
	}

	agents := func() string {
		t.Helper()
		var list struct {
			Agents []struct {
				ID, State string
			} `json:"agents"`
		}
		a := ana.want(200, "GET", "/api/agents", nil)
		if err := json.Unmarshal([]byte(a.body), &list, json.MatchCaseInsensitiveNames(true)); err != nil {
			t.Fatal(err)
		}
		for _, x := range list.Agents {
			if x.ID == agentID {
				return x.State
			}
		}
		return "missing"
	}
	if got := agents(); got != "working" {
		t.Errorf("the agent is %s", got)
	}
	_, err = s.db.ExecContext(ctx, `UPDATE agents SET last_seen_at = now() - interval '2 minutes' WHERE agent_id::text = $1`, agentID)
	s.must(err)
	if got := agents(); got != "stopped" {
		t.Errorf("a silent agent is %s", got)
	}
	do(boss, "boss", "/api/agents/"+agentID+"/revoke", nil, "agent.revoke", agentID, "")
	if got := agents(); got != "revoked" {
		t.Errorf("a revoked agent is %s", got)
	}

	var password passwordAnswer
	do(boss, "boss", "/api/users", map[string]string{"name": "bob", "role": "viewer"}, "user.create", "bob", "viewer").read(t, &password)
	bob := s.session("bob")
	do(bob, "bob", "/api/account/password", map[string]string{"current": password.Password, "new": testPassword}, "account.password", "bob", "")
	bob.want(403, "POST", "/api/alerts/"+number+"/notes", map[string]string{"text": "x"})
	do(boss, "boss", "/api/users/bob/role", map[string]string{"role": "analyst"}, "user.role", "bob", "analyst")
	bob.want(200, "POST", "/api/alerts/"+number+"/notes", map[string]string{"text": "x"}) // at once, in the open session
	do(boss, "boss", "/api/users/bob/disable", nil, "user.disable", "bob", "")
	bob.want(401, "GET", "/api/session", nil)
	do(boss, "boss", "/api/users/bob/enable", nil, "user.enable", "bob", "")
	bob = s.session("bob")
	do(boss, "boss", "/api/users/bob/reset", nil, "user.reset", "bob", "").read(t, &password)
	bob.want(401, "GET", "/api/session", nil)
	if who, err := s.o.Users.Find(ctx, "bob"); err != nil || !auth.CheckPassword(who.PasswordHash, password.Password) || !who.MustChange {
		t.Errorf("after the reset: %+v, %v", who, err)
	}
	for _, change := range []string{"disable", "enable", "reset", "role"} {
		boss.want(400, "POST", "/api/users/boss/"+change, map[string]string{"role": "viewer"})
	}
	var list struct {
		Users []struct {
			sessionAnswer
			Disabled bool `json:"disabled"`
		} `json:"users"`
	}
	boss.want(200, "GET", "/api/users", nil).read(t, &list)
	if len(list.Users) != 3 || list.Users[1].Name != "bob" || !list.Users[1].MustChange || list.Users[1].Disabled {
		t.Errorf("users: %+v", list)
	}

	do(ana, "ana", "/api/search", map[string]any{"from": now.Add(-time.Hour), "to": now, "filters": []searchFilter{{Field: "source.ip", Op: "is", Value: "10.0.0.1"}}}, "search", "", `source.ip is "10.0.0.1"`)
	do(ana, "ana", "/api/search/csv", map[string]any{"from": now.Add(-time.Hour), "to": now}, "search.export", "", " to ")
	s.user("cleo", postgres.RoleViewer)
	cleo := s.session("cleo")
	do(cleo, "cleo", "/api/account/codes", map[string]string{"password": testPassword}, "account.codes.start", "cleo", "")
	c, err := s.o.Users.Find(ctx, "cleo")
	s.must(err)
	do(cleo, "cleo", "/api/account/codes/confirm", map[string]string{"code": codeAfter(t, c.NewTOTPSecret, 0)}, "account.codes.confirm", "cleo", "")
	do(cleo, "cleo", "/api/logout", nil, "logout", "", "")
	audited["login"] = true // in TestLogin
	for _, r := range routes {
		if r.action != "" && !audited[r.action] {
			t.Errorf("this test doesn't try %s", r.pattern)
		}
	}

	// A change that fails says so.
	boss.want(404, "POST", "/api/alerts/999/investigate", nil)
	if e := s.audit(1)[0]; e.Result != "failed: no alert has this ID" {
		t.Errorf("audit log: %+v", e)
	}
	// The log can be read page by page and by user.
	var page struct {
		Entries []struct {
			ID    int64  `json:"id"`
			Actor string `json:"actor"`
		} `json:"entries"`
		Next int64 `json:"next"`
	}
	boss.want(200, "GET", "/api/audit?actor=ana", nil).read(t, &page)
	if len(page.Entries) != 7 || page.Next != 0 {
		t.Errorf("entries of ana: %+v", page)
	}
	for range entriesPerPage {
		_, err := s.o.Audit.Start(ctx, postgres.AuditEntry{Actor: "zoe", Action: "x"})
		s.must(err)
	}
	boss.want(200, "GET", "/api/audit", nil).read(t, &page)
	if len(page.Entries) != entriesPerPage || page.Next != page.Entries[entriesPerPage-1].ID || page.Entries[0].Actor != "zoe" {
		t.Errorf("first page: %d entries, next %d", len(page.Entries), page.Next)
	}
	boss.want(200, "GET", fmt.Sprintf("/api/audit?before=%d", page.Next), nil).read(t, &page)
	if len(page.Entries) == 0 || page.Entries[0].Actor != "boss" {
		t.Errorf("second page: %+v", page)
	}
}

// The audit log has a result also if the browser leaves while something happens.
func TestResultAfterTheBrowserLeft(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	s.user("ana", postgres.RoleAnalyst)
	s.rule(testRule, "Test")
	a := s.alert(testEvent("e1", time.Now(), nil))
	tx, err := s.db.BeginTx(t.Context(), nil)
	s.must(err)
	defer tx.Rollback()
	_, err = tx.ExecContext(t.Context(), `SELECT 1 FROM alerts WHERE alert_id = $1 FOR UPDATE`, a.ID)
	s.must(err)
	ctx, leave := context.WithCancel(t.Context())
	defer leave()
	req, err := http.NewRequestWithContext(ctx, "POST", fmt.Sprintf("%s/api/alerts/%d/investigate", s.server.URL, a.ID), nil)
	s.must(err)
	req.AddCookie(&http.Cookie{Name: cookieName, Value: s.session("ana").token})
	left := make(chan error, 1)
	go func() {
		resp, err := s.server.Client().Do(req)
		if err == nil {
			resp.Body.Close()
		}
		left <- err
	}()
	testenv.Eventually(t, 10*time.Second, "the request waits for the alert", func() bool {
		entries := s.audit(1)
		return len(entries) == 1 && entries[0].Action == "alert.investigate" && entries[0].Result == postgres.AuditStarted
	})
	leave()
	if err := <-left; !errors.Is(err, context.Canceled) {
		t.Errorf("the request ended with %v", err)
	}
	testenv.Eventually(t, 10*time.Second, "the audit log has the result", func() bool { return strings.HasPrefix(s.audit(1)[0].Result, "failed") })
}

// If something can't be recorded, it doesn't happen.
func TestNoChangeWithoutAuditLog(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	s.user("boss", postgres.RoleAdmin)
	s.user("viewer", postgres.RoleViewer)
	s.rule(testRule, "Test")
	a := s.alert(testEvent("e1", time.Now(), nil))
	boss := s.session("boss")
	_, err := s.db.ExecContext(t.Context(), `ALTER TABLE audit_log RENAME TO audit_log_away`)
	s.must(err)
	for path, body := range map[string]any{
		fmt.Sprintf("/api/alerts/%d/investigate", a.ID): nil,
		"/api/rules/" + testRule + "/disable":           nil,
		"/api/users":                                    map[string]string{"name": "bob", "role": "viewer"},
		"/api/search":                                   map[string]any{"from": time.Now().Add(-time.Hour), "to": time.Now()},
		"/api/login":                                    map[string]string{"name": "viewer", "password": testPassword},
	} {
		if got := boss.do("POST", path, body); got.status != 500 || strings.Contains(got.body, "audit_log") || got.header.Get("Set-Cookie") != "" {
			t.Errorf("%s: %d %s", path, got.status, got.body)
		}
	}
	if !strings.Contains(s.log.String(), "audit_log") {
		t.Error("the log doesn't say why")
	}
	if now, err := s.o.Alerts.Alert(t.Context(), a.ID); err != nil || now.Status != postgres.StatusNew {
		t.Errorf("the alert is %s, %v", now.Status, err)
	}
	if r, err := s.o.Alerts.Rule(t.Context(), testRule); err != nil || !r.Enabled {
		t.Errorf("the rule: %+v, %v", r, err)
	}
	if _, err := s.o.Users.Find(t.Context(), "bob"); !errors.Is(err, postgres.ErrNoUser) {
		t.Errorf("bob: %v", err)
	}
}

func TestAlertPages(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	s.user("viewer", postgres.RoleViewer)
	viewer := s.session("viewer")
	s.rule(testRule, "Test")
	now := time.Now().UTC().Truncate(time.Second)
	hostile := testEvent("hostile", now.Add(-2*time.Minute), func(e *schema.Event) {
		from("203.0.113.7")(e)
		e.UserName = `<img src=x onerror=alert(1)>`
		e.Raw = "a\xffb \x1b[31m " + e.UserName + strings.Repeat("x", 2000)
	})
	last := testEvent("last", now, from("203.0.113.7"))
	missing := testEvent("deleted", now.Add(-time.Minute), nil)
	s.must(s.events.Insert(t.Context(), []schema.Event{hostile, last, last}))
	a := s.alert(hostile, missing, last)

	var evidence struct {
		Events []struct {
			EventID string       `json:"event_id"`
			Step    string       `json:"step"`
			Event   *eventAnswer `json:"event"`
		} `json:"events"`
	}
	path := fmt.Sprintf("/api/alerts/%d", a.ID)
	viewer.want(200, "GET", path+"/events", nil).read(t, &evidence)
	if len(evidence.Events) != 3 || evidence.Events[0].EventID != "hostile" || evidence.Events[1].Event != nil || evidence.Events[2].Event == nil || evidence.Events[0].Step != "failures" {
		t.Fatalf("evidence: %+v", evidence)
	}
	e := evidence.Events[0].Event
	if e.Fields["user.name"] != hostile.UserName || !strings.HasPrefix(e.Fields["raw"], "a\ufffdb \x1b[31m <img") || !e.Shortened || e.Fields["source.ip"] != "203.0.113.7" {
		t.Errorf("hostile event: %+v", e)
	}
	var full eventAnswer
	viewer.want(200, "GET", "/api/events/hostile?time="+e.Time.Format(time.RFC3339Nano), nil).read(t, &full)
	if len(full.Fields["raw"]) < 2000 || full.Shortened {
		t.Errorf("full event: %d bytes", len(full.Fields["raw"]))
	}
	viewer.want(404, "GET", "/api/events/hostile?time="+now.Format(time.RFC3339), nil)
	viewer.want(400, "GET", "/api/events/hostile", nil)

	var one struct {
		alertAnswer
		Notifications []deliveryAnswer `json:"notifications"`
	}
	viewer.want(200, "GET", path, nil).read(t, &one)
	if one.ID != a.ID || one.RiskScore != a.RiskScore || one.RiskScore == 0 || one.Events != 3 || len(one.Group) != 1 || one.Group[0].Value != "203.0.113.7" || len(one.Notifications) != 1 || one.Notifications[0].Channel != "slack" {
		t.Errorf("alert: %+v", one)
	}
	for path, want := range map[string]int{"/api/alerts/999": 404, "/api/alerts/999/events": 404, "/api/alerts/x": 404, "/api/alerts/0": 404, "/api/rules/x": 404, "/api/alerts": 400, "/api/alerts?status=x": 400, "/api/alerts?status=new&after=x": 400} {
		if got := viewer.do("GET", path, nil); got.status != want {
			t.Errorf("%s: %d %s, want %d", path, got.status, got.body, want)
		}
	}

	// More alerts than fit on a page, with equal scores.
	_, err := s.db.ExecContext(t.Context(), `
		INSERT INTO alerts (rule_id, title, level, group_fields, group_hash, first_event_at, last_event_at, risk_score)
		SELECT rule_id, title, level, group_fields, decode(lpad(to_hex(n), 8, '0'), 'hex'), first_event_at, last_event_at, n % 3
		FROM alerts, generate_series(1, $1::int) n`, 2*alertsPerPage)
	s.must(err)
	for _, sort := range []string{"", "&sort=risk"} {
		var ids []int64
		seen := map[int64]bool{}
		next, pages := "", 0
		for {
			var list struct {
				Alerts []alertAnswer `json:"alerts"`
				Next   string        `json:"next"`
			}
			viewer.want(200, "GET", "/api/alerts?status=new,closed"+sort+"&after="+next, nil).read(t, &list)
			pages++
			for _, a := range list.Alerts {
				ids = append(ids, a.ID)
				seen[a.ID] = true
			}
			if next = list.Next; next == "" || len(ids) > 1000 {
				break
			}
		}
		if len(ids) != 2*alertsPerPage+1 || len(seen) != len(ids) || pages != 3 {
			t.Errorf("%q: %d alerts, %d different ones on %d pages", sort, len(ids), len(seen), pages)
		}
	}
}

func TestSearch(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	s.user("viewer", postgres.RoleViewer)
	viewer := s.session("viewer")
	now := time.Now().UTC().Truncate(time.Second)
	var events []schema.Event
	for i := range 250 {
		// Spread over 25 days.
		e := testEvent(fmt.Sprintf("e%03d", i), now.Add(-time.Duration(i)*144*time.Minute), from("203.0.113.7"))
		if i%2 == 1 {
			from("198.51.100.1")(&e)
		}
		events = append(events, e)
	}
	events[4].Raw, events[4].UserName, events[4].Attributes["k"] = "=cmd|' /C calc'!A0", "+x\"y\nz", "v"
	s.must(s.events.Insert(t.Context(), events))
	type result struct {
		Events     []eventAnswer `json:"events"`
		Next       string        `json:"next"`
		SearchedTo time.Time     `json:"searched_to"`
	}
	month := searchRequest{From: now.Add(-30 * 24 * time.Hour), To: now.Add(time.Second), Filters: []searchFilter{{Field: "source.ip", Op: "is", Value: "203.0.113.7"}}}
	var ids []string
	r := month
	for {
		var page result
		viewer.want(200, "POST", "/api/search", r).read(t, &page)
		for _, e := range page.Events {
			ids = append(ids, e.ID)
		}
		if !page.SearchedTo.IsZero() {
			t.Error("the search didn't finish")
		}
		if r.After = page.Next; page.Next == "" || len(ids) > 1000 {
			break
		}
	}
	if len(ids) != 125 || !slices.IsSorted(ids) || ids[0] != "e000" {
		t.Errorf("%d events: %v", len(ids), ids)
	}
	for _, c := range []struct {
		filter searchFilter
		want   int
	}{
		{searchFilter{Field: "raw", Op: "contains", Value: "CALC"}, 1},
		{searchFilter{Field: "raw", Op: "starts with", Value: "line e00", Not: true}, 121},
		{searchFilter{Field: "raw", Op: "ends with", Value: "8"}, 25},
		{searchFilter{Field: "source.ip", Op: "in network", Value: "203.0.113.0/24"}, 125},
		{searchFilter{Field: "user.name", Op: "is", Value: "+x\"y\nz"}, 1},
		{searchFilter{Field: "user.name", Op: "is", Value: "+X\"y\nz"}, 0},
		{searchFilter{Field: "attributes.k", Op: "is", Value: "v"}, 1},
	} {
		r, n := month, 0
		r.Filters = append(slices.Clone(month.Filters), c.filter)
		for {
			var page result
			viewer.want(200, "POST", "/api/search", r).read(t, &page)
			n += len(page.Events)
			if r.After = page.Next; page.Next == "" || n > c.want {
				break
			}
		}
		if n != c.want {
			t.Errorf("%+v: %d events, want %d", c.filter, n, c.want)
		}
	}
	const hour = `"from":"2026-01-01T00:00:00Z","to":"2026-01-01T01:00:00Z"`
	viewer.want(200, "POST", "/api/search", "{"+hour+"}")
	for _, body := range []string{`{"from":"x"}`, `[]`, "{" + hour + `,"unknown":1}`, ``, "{" + hour + `} {}`} {
		viewer.want(400, "POST", "/api/search", body)
	}
	viewer.want(413, "POST", "/api/search", `{"after":"`+strings.Repeat("x", maxBody)+`"}`)
	if a := viewer.do("POST", "/api/search", "{}", "Content-Type", "text/plain"); a.status != 415 {
		t.Errorf("a body that isn't JSON: %d", a.status)
	}

	a := viewer.want(200, "POST", "/api/search/csv", month)
	if a.header.Get("Content-Type") != "text/csv; charset=utf-8" || !strings.HasPrefix(a.header.Get("Content-Disposition"), "attachment; filename=events-") || a.header.Get("Export-Complete") != "true" {
		t.Errorf("headers: %v", a.header)
	}
	table, err := csv.NewReader(strings.NewReader(a.body)).ReadAll()
	s.must(err)
	column := func(name string) int { return slices.Index(table[0], name) }
	if len(table) != 126 || table[1][column("event.id")] != "e000" || table[1][column("source.ip")] != "203.0.113.7" {
		t.Fatalf("%d rows, first %q", len(table), table[1])
	}
	if row := table[3]; row[column("raw")] != "\t=cmd|' /C calc'!A0" || row[column("user.name")] != "\t+x\"y\nz" || row[column("attributes")] != `{"k":"v"}` {
		t.Errorf("hostile row: %q", row)
	}

	// Errors in ClickHouse say what to do, but no details.
	db := clickhouse.OpenDB(s.cfg.ClickHouse)
	defer db.Close()
	_, err = db.ExecContext(t.Context(), "RENAME TABLE events TO events_away")
	s.must(err)
	for _, path := range []string{"/api/search", "/api/search/csv"} {
		if a := viewer.want(503, "POST", path, month); a.body != `{"error":"the event database doesn't answer: try again later"}` {
			t.Errorf("%s: %s", path, a.body)
		}
	}
	if e := s.audit(1)[0]; e.Result != "failed: error in the server" {
		t.Errorf("audit log: %+v", e)
	}
}

// A search over 30 days that hits a limit returns what it has found and where it
// stopped, or says what to do.
func TestMonthBeyondTheLimits(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	s.user("viewer", postgres.RoleViewer)
	viewer := s.session("viewer")
	now := time.Now().UTC().Truncate(time.Second)
	s.must(s.events.Insert(t.Context(), []schema.Event{testEvent("recent", now.Add(-time.Minute), nil)}))
	db := clickhouse.OpenDB(s.cfg.ClickHouse)
	defer db.Close()
	for _, query := range []string{
		`INSERT INTO events (event_id, timestamp, host_name) SELECT toString(number), now64(3) - INTERVAL 2 DAY + INTERVAL number MILLISECOND, 'h' FROM numbers(200000)`,
		`ALTER USER ` + s.cfg.ClickHouse.APIUser + ` SETTINGS readonly = 1, max_rows_to_read = 50000`,
	} {
		_, err := db.ExecContext(t.Context(), query)
		s.must(err)
	}
	month := searchRequest{From: now.Add(-30 * 24 * time.Hour), To: now}
	var page struct {
		Events     []eventAnswer `json:"events"`
		Next       string        `json:"next"`
		SearchedTo time.Time     `json:"searched_to"`
	}
	viewer.want(200, "POST", "/api/search", month).read(t, &page)
	if len(page.Events) != 1 || page.Next == "" || page.SearchedTo.Before(now.Add(-49*time.Hour)) || page.SearchedTo.After(now.Add(-24*time.Hour)) {
		t.Errorf("%d events, searched to %v", len(page.Events), page.SearchedTo)
	}
	month.After = page.Next
	for _, path := range []string{"/api/search", "/api/search/csv"} {
		if a := viewer.want(422, "POST", path, month); !strings.Contains(a.body, "this search has to read too much: choose a shorter time range, or add a filter") {
			t.Errorf("%s: %s", path, a.body)
		}
	}
	// The export keeps what it has, and says that it isn't everything.
	month.After = ""
	if a := viewer.want(200, "POST", "/api/search/csv", month); strings.Count(a.body, "\n") != 2 || a.header.Get("Export-Complete") != "false" {
		t.Errorf("export: %.300q, complete: %s", a.body, a.header.Get("Export-Complete"))
	}
}

func TestExportStopsAtItsLimit(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	s.user("viewer", postgres.RoleViewer)
	now := time.Now().UTC().Truncate(time.Second)
	events := make([]schema.Event, maxExport+500)
	for i := range events {
		events[i] = testEvent(fmt.Sprintf("%05d", i), now.Add(-time.Duration(i)*time.Millisecond), nil)
	}
	s.must(s.events.Insert(t.Context(), events))
	a := s.session("viewer").want(200, "POST", "/api/search/csv", searchRequest{From: now.Add(-time.Hour), To: now.Add(time.Hour)})
	if n := strings.Count(a.body, "\n") - 1; n != maxExport || a.header.Get("Export-Complete") != "false" {
		t.Errorf("%d events, complete: %s", n, a.header.Get("Export-Complete"))
	}
}

func TestSearchSummary(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	s.user("viewer", postgres.RoleViewer)
	viewer := s.session("viewer")
	now := time.Now().UTC().Truncate(time.Second)
	events := make([]schema.Event, 150)
	for i := range events {
		events[i] = testEvent(fmt.Sprintf("%03d", i), now.Add(-time.Duration(i)*time.Minute), from("203.0.113.7"))
	}
	events[0].UserName = "a\xff<b>"
	s.must(s.events.Insert(t.Context(), events))
	type result struct {
		Events  []eventAnswer  `json:"events"`
		Summary *summaryAnswer `json:"summary"`
	}
	in := searchRequest{From: now.Add(-24 * time.Hour), To: now.Add(24 * time.Hour), Summary: true}
	var got result
	viewer.want(200, "POST", "/api/search", in).read(t, &got)
	if len(got.Events) != 100 || got.Summary == nil || got.Summary.Error != "" || got.Summary.Total != 150 || got.Summary.Step != 3600 || len(got.Summary.Counts) != 25 {
		t.Fatalf("%d events, summary %+v", len(got.Events), got.Summary)
	}
	top := map[string][]topValue{}
	for _, f := range got.Summary.Fields {
		top[f.Name] = f.Values
	}
	if !slices.Equal(top["source.ip"], []topValue{{"203.0.113.7", 150}}) || !slices.Equal(top["user.name"], []topValue{{"a\ufffd<b>", 1}}) || len(top["process.executable"]) != 0 {
		t.Errorf("fields: %+v", top)
	}
	if n := len(s.audit(100)); n != 1 {
		t.Errorf("one search has %d entries in the audit log", n)
	}
	got, in.Summary = result{}, false
	if viewer.want(200, "POST", "/api/search", in).read(t, &got); got.Summary != nil {
		t.Errorf("a summary that nobody asked for: %+v", got.Summary)
	}

	// Too many events to count: the newest are still there.
	db := clickhouse.OpenDB(s.cfg.ClickHouse)
	defer db.Close()
	for _, query := range []string{
		`INSERT INTO events (event_id, timestamp, host_name) SELECT toString(number), now64(3) - INTERVAL 12 HOUR, 'h' FROM numbers(200000)`,
		`ALTER USER ` + s.cfg.ClickHouse.APIUser + ` SETTINGS readonly = 1, max_rows_to_read = 50000`,
	} {
		_, err := db.ExecContext(t.Context(), query)
		s.must(err)
	}
	limited, err := clickhouse.OpenReader(s.cfg.ClickHouse) // open connections keep the old limit
	s.must(err)
	defer limited.Close()
	s.o.Events = limited
	s.server.Config.Handler = New(s.o)
	got, in.Summary = result{}, true
	if viewer.want(200, "POST", "/api/search", in).read(t, &got); len(got.Events) != 100 || got.Summary == nil || got.Summary.Error != "there are too many events to count them all" {
		t.Errorf("%d events, summary %+v", len(got.Events), got.Summary)
	}
}

func TestOverviewPage(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	s.user("viewer", postgres.RoleViewer)
	s.user("admin", postgres.RoleAdmin)
	viewer := s.session("viewer")
	_, err := s.o.Alerts.ImportRules(t.Context(), []postgres.Rule{{ID: testRule, Format: "native", Title: "Test", Level: "high", Source: `
id: ` + testRule + `
title: Test
description: What it finds.
level: high
tags: [attack.credential_access, attack.t1110.001]
type: threshold
group_by: [source.ip]
window: 1h
where: {event.action: ssh_login}
min_count: 1
`}})
	s.must(err)
	now := time.Now().UTC()
	s.must(s.events.Insert(t.Context(), []schema.Event{testEvent("1", now, nil), testEvent("2", now, nil), testEvent("3", now.Add(-3*24*time.Hour), nil)}))
	a := s.alert(testEvent("1", now, nil))

	var status struct {
		Open      int       `json:"open"`
		New       int       `json:"new"`
		Stopped   int       `json:"stopped_agents"`
		LastRunAt time.Time `json:"last_run_at"`
		Now       time.Time `json:"now"`
	}
	viewer.want(200, "GET", "/api/status", nil).read(t, &status)
	if status.Open != 1 || status.New != 1 || status.Stopped != 0 || time.Since(status.LastRunAt) > time.Minute || time.Since(status.Now) > time.Minute {
		t.Errorf("status: %+v", status)
	}

	for name, c := range map[string]struct {
		steps  int
		events uint64
	}{"1h": {60, 2}, "24h": {24, 2}, "7d": {28, 3}, "30d": {30, 3}} {
		var activity struct {
			stepsAnswer
			Sources []struct {
				HostName string   `json:"host_name"`
				Events   []uint64 `json:"events"`
			} `json:"sources"`
		}
		viewer.want(200, "GET", "/api/activity?range="+name, nil).read(t, &activity)
		if len(activity.Sources) != 1 || activity.Sources[0].HostName != "web-1" || len(activity.Sources[0].Events) != c.steps {
			t.Fatalf("%s: %+v", name, activity)
		}
		var n uint64
		for _, x := range activity.Sources[0].Events {
			n += x
		}
		end := activity.From.Add(time.Duration(activity.Step) * time.Second * time.Duration(c.steps))
		if n != c.events || end.Before(now) || end.Sub(now) > 24*time.Hour {
			t.Errorf("%s: %d events until %v, want %d", name, n, end, c.events)
		}
		var overview struct {
			stepsAnswer
			Open []struct {
				RuleID string `json:"rule_id"`
				Alerts int    `json:"alerts"`
			} `json:"open"`
			Hosts  []struct{} `json:"hosts"`
			Raised []struct {
				ID   int64 `json:"id"`
				Open bool  `json:"open"`
			} `json:"raised"`
		}
		viewer.want(200, "GET", "/api/overview?range="+name, nil).read(t, &overview)
		if overview.stepsAnswer != activity.stepsAnswer || len(overview.Open) != 1 || overview.Open[0].RuleID != testRule || overview.Open[0].Alerts != 1 ||
			overview.Hosts == nil || len(overview.Raised) != 1 || overview.Raised[0].ID != a.ID || !overview.Raised[0].Open {
			t.Errorf("%s: %+v", name, overview)
		}
	}
	for _, path := range []string{"/api/overview", "/api/activity?range=1y"} {
		viewer.want(400, "GET", path, nil)
	}
	// The alerts are those of the last 24 hours, although the first bar starts at a full hour.
	for age, want := range map[time.Duration]int{24*time.Hour - time.Minute: 1, 24*time.Hour + time.Minute: 0} {
		_, err := s.db.ExecContext(t.Context(), "UPDATE alerts SET created_at = $1", time.Now().Add(-age))
		s.must(err)
		var overview struct {
			Raised []struct{} `json:"raised"`
		}
		if viewer.want(200, "GET", "/api/overview?range=24h", nil).read(t, &overview); len(overview.Raised) != want {
			t.Errorf("%d alerts raised %v ago, want %d", len(overview.Raised), age, want)
		}
	}
	_, err = s.db.ExecContext(t.Context(), "UPDATE alerts SET created_at = $1", now)
	s.must(err)

	var rules struct {
		Rules []struct {
			ruleAnswer
			Days []int `json:"days"`
		} `json:"rules"`
	}
	viewer.want(200, "GET", "/api/rules", nil).read(t, &rules)
	for _, r := range rules.Rules {
		switch {
		case len(r.Days) != ruleDays || r.Tags == nil:
			t.Errorf("rule: %+v", r)
		case r.ID == testRule && (r.Days[ruleDays-1] != 1 || r.About != "What it finds." || !slices.Equal(r.Tags, []string{"attack.credential_access", "attack.t1110.001"})):
			t.Errorf("rule: %+v", r)
		}
	}

	// Everyone sees what they did themselves, and nobody else's.
	viewer.want(200, "POST", "/api/search", searchRequest{From: now.Add(-time.Hour), To: now})
	s.session("admin").want(200, "POST", "/api/agents/tokens", map[string]int{"minutes": 15})
	var own struct {
		Entries []auditAnswer `json:"entries"`
	}
	viewer.want(200, "GET", "/api/account/activity", nil).read(t, &own)
	if len(own.Entries) != 1 || own.Entries[0].Action != "search" || own.Entries[0].Actor != "viewer" {
		t.Errorf("own entries: %+v", own.Entries)
	}
	var audit struct {
		Entries []auditAnswer `json:"entries"`
		Today   *struct {
			People int   `json:"people"`
			Hours  []int `json:"hours"`
		} `json:"today"`
	}
	s.session("admin").want(200, "GET", "/api/audit", nil).read(t, &audit)
	if len(audit.Entries) != 2 || audit.Today == nil || audit.Today.People != 2 || len(audit.Today.Hours) != 24 {
		t.Errorf("audit log: %+v", audit)
	}
	audit.Today = nil
	if s.session("admin").want(200, "GET", "/api/audit?before=2", nil).read(t, &audit); len(audit.Entries) != 1 || audit.Today != nil {
		t.Errorf("second page of the audit log: %+v", audit)
	}

	// The alerts are there while the events aren't.
	db := clickhouse.OpenDB(s.cfg.ClickHouse)
	defer db.Close()
	_, err = db.ExecContext(t.Context(), "DROP TABLE source_activity")
	s.must(err)
	viewer.want(503, "GET", "/api/activity?range=24h", nil)
	viewer.want(200, "GET", "/api/overview?range=24h", nil)
}

func TestHealthPage(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	s.user("viewer", postgres.RoleViewer)
	s.rule(testRule, "Test")
	s.must(s.o.Alerts.RecordRuleError(t.Context(), testRule, "it broke"))
	s.alert(testEvent("e1", time.Now(), nil)) // which clears the error
	s.rule("22222222-2222-4222-8222-222222222222", "Broken")
	s.must(s.o.Alerts.RecordRuleError(t.Context(), "22222222-2222-4222-8222-222222222222", "it broke"))
	s.rule("33333333-3333-4333-8333-333333333333", "Broken, but turned off")
	s.must(s.o.Alerts.RecordRuleError(t.Context(), "33333333-3333-4333-8333-333333333333", "it broke"))
	s.must(s.o.Alerts.SetRuleEnabled(t.Context(), "33333333-3333-4333-8333-333333333333", false))
	now := time.Now().UTC()
	s.must(s.events.Insert(t.Context(), []schema.Event{testEvent("1", now, nil), testEvent("2", now, func(e *schema.Event) { e.ParseStatus = schema.ParseFailed })}))
	type state struct {
		QueueError  string `json:"queue_error"`
		EventsError string `json:"events_error"`
		Pending     uint64 `json:"pending"`
		Sources     []struct {
			HostName string `json:"host_name"`
			Events   uint64 `json:"events"`
			Failed   uint64 `json:"failed"`
		} `json:"sources"`
		FailingRules  []ruleAnswer `json:"failing_rules"`
		Notifications struct {
			Waiting int `json:"waiting"`
		} `json:"notifications"`
	}
	var got state
	s.session("viewer").want(200, "GET", "/api/health", nil).read(t, &got)
	if got.Pending != 7 || got.QueueError != "" || got.EventsError != "" || len(got.Sources) != 1 || got.Sources[0].Events != 2 || got.Sources[0].Failed != 1 ||
		len(got.FailingRules) != 1 || got.FailingRules[0].LastError != "it broke" || got.Notifications.Waiting != 1 {
		t.Errorf("health: %+v", got)
	}

	// The page works while other parts don't.
	broken := s.o
	broken.Pending = func(context.Context) (uint64, error) { return 0, errors.New("secret detail") }
	db := clickhouse.OpenDB(s.cfg.ClickHouse)
	defer db.Close()
	_, err := db.ExecContext(t.Context(), "DROP TABLE source_activity")
	s.must(err)
	s.server.Config.Handler = New(broken)
	got = state{}
	a := s.session("viewer").want(200, "GET", "/api/health", nil)
	a.read(t, &got)
	if got.QueueError == "" || got.EventsError == "" || len(got.FailingRules) != 1 || strings.Contains(a.body, "secret detail") {
		t.Errorf("health: %s", a.body)
	}
}

// A package is large, and a branch office can have a slow connection. It may take longer
// than any other answer.
func TestSlowDownloadOfAPackage(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	s.user("boss", postgres.RoleAdmin)
	program := make([]byte, 24<<20) // more than the buffers on the way hold
	_, _ = rand.Read(program)
	s.o.Packages = testPackages(t, program)
	cookie := &http.Cookie{Name: cookieName, Value: s.session("boss").token}
	for _, http2 := range []bool{false, true} {
		t.Run(fmt.Sprintf("HTTP/2 %v", http2), func(t *testing.T) {
			const usual = 5 * time.Second // enough to make the package on a busy computer
			server := httptest.NewUnstartedServer(New(s.o))
			server.EnableHTTP2, server.Config.WriteTimeout = http2, usual
			server.StartTLS()
			defer server.Close()
			start := time.Now()
			req, err := http.NewRequestWithContext(t.Context(), "POST", server.URL+"/api/agents/package", strings.NewReader(`{"system":"linux"}`))
			s.must(err)
			req.Header.Set("Content-Type", "application/json")
			req.AddCookie(cookie)
			resp, err := server.Client().Do(req)
			s.must(err)
			defer resp.Body.Close()
			if (resp.ProtoMajor == 2) != http2 || resp.StatusCode != 200 {
				t.Fatalf("%s, %s", resp.Proto, resp.Status)
			}
			time.Sleep(time.Until(start.Add(usual + time.Second))) // the time itself is under test
			n, err := io.Copy(io.Discard, resp.Body)
			if err != nil || n != resp.ContentLength || n < int64(len(program)) {
				t.Errorf("got %d of %d bytes: %v", n, resp.ContentLength, err)
			}
		})
	}
}
