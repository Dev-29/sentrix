// Package api serves the web interface and the HTTP API behind it, with logins,
// roles and an audit log.
package api

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"io/fs"
	"log/slog"
	"mime"
	"net/http"
	"net/netip"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"

	"sentrix/internal/agentpackage"
	"sentrix/internal/store/clickhouse"
	"sentrix/internal/store/postgres"
)

const (
	maxBody        = 1 << 20
	requestTimeout = 40 * time.Second // longer than a search
	packageTimeout = 15 * time.Minute // for about 10 MB over a slow connection
)

var requestsTotal = promauto.NewCounterVec(prometheus.CounterOpts{
	Name: "api_requests_total",
	Help: "Requests to the API, by route and status.",
}, []string{"route", "status"})

// Options are the parts that the API needs.
type Options struct {
	Users       *postgres.Users
	Audit       *postgres.Audit
	Alerts      *postgres.Detections
	Agents      *postgres.Agents
	Events      *clickhouse.Events
	Packages    *agentpackage.Packages
	Pending     func(context.Context) (uint64, error) // events in the queue
	Fingerprint string                                // of the CA, for new agents
	Interface   fs.FS                                 // the built web interface
	Log         *slog.Logger
}

type api struct{ Options }

// NewServer returns the server that browsers connect to.
func NewServer(addr string, cert tls.Certificate, o Options) *http.Server {
	return &http.Server{
		Addr: addr, Handler: New(o), ErrorLog: slog.NewLogLogger(o.Log.Handler(), slog.LevelDebug),
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}},
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: requestTimeout + 20*time.Second, IdleTimeout: 2 * time.Minute,
		MaxHeaderBytes: 32 << 10,
	}
}

// New returns the handler for everything.
func New(o Options) http.Handler {
	a := &api{o}
	mux := http.NewServeMux()
	for _, r := range routes {
		mux.HandleFunc(r.pattern, a.serve(r))
	}
	mux.HandleFunc("/api/", func(w http.ResponseWriter, _ *http.Request) { writeError(w, errNoRoute) })
	mux.Handle("/", static(o.Interface))
	// Browsers say where a request comes from. The session cookie isn't sent with
	// requests from other sites either.
	origin := http.NewCrossOriginProtection()
	origin.SetDenyHandler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeError(w, &apiError{http.StatusForbidden, "the request comes from another site", ""})
	}))
	return withHeaders(origin.Handler(mux))
}

// withHeaders restricts what a browser does with the answers. The page can load
// only its own files, and can't run a script that got into it some other way.
func withHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; "+
			"form-action 'self'; base-uri 'none'; frame-ancestors 'none'; require-trusted-types-for 'script'; trusted-types 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), geolocation=(), microphone=()")
		h.Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

// access is who may use a route.
type access string

const (
	public   access = "public"
	signedIn access = "signed in" // also before the password has been changed
	viewer          = access(postgres.RoleViewer)
	analyst         = access(postgres.RoleAnalyst)
	admin           = access(postgres.RoleAdmin)
)

type route struct {
	pattern string
	access  access
	action  string // the name in the audit log, if the route changes something or searches
	handle  func(*api, *request) (any, error)
}

// request is one request, with the user who sends it.
type request struct {
	*http.Request
	w      http.ResponseWriter
	route  route
	user   postgres.User // empty if nobody is logged in
	token  string
	source netip.Addr
	audit  *postgres.Audit
	entry  int64 // in the audit log
}

// apiError is an error with its own status.
type apiError struct {
	status int
	text   string
	code   string // tells the interface what to do
}

func (e *apiError) Error() string { return e.text }

var (
	errNoRoute  = &apiError{http.StatusNotFound, "there is nothing here", ""}
	errLogin    = &apiError{http.StatusUnauthorized, "log in first", "login"}
	errSetup    = &apiError{http.StatusForbidden, "choose your own password first, and as an admin also set up one-time codes", "setup"}
	errRole     = &apiError{http.StatusForbidden, "your role doesn't allow this", ""}
	errNotJSON  = &apiError{http.StatusUnsupportedMediaType, "the body must be JSON", ""}
	errInternal = &apiError{http.StatusInternalServerError, "something went wrong; the server's log says what", ""}
	errTimeout  = &apiError{http.StatusServiceUnavailable, "the database doesn't answer: try again later", ""}
	errEvents   = &apiError{http.StatusServiceUnavailable, "the event database doesn't answer: try again later", ""}
	errNoEvent  = &apiError{http.StatusNotFound, "there is no such event; events are deleted when they are old", ""}
)

// Text in a log can have bytes that aren't valid. In JSON they become U+FFFD.
var allowInvalidUTF8 = jsontext.AllowInvalidUTF8(true)

func bad(text string) error { return &apiError{http.StatusBadRequest, text, ""} }

// file is an answer that isn't JSON.
type file struct {
	name, contentType string
	data              []byte
}

func (a *api) serve(rt route) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		ctx, cancel := context.WithTimeout(req.Context(), requestTimeout)
		defer cancel()
		req = req.WithContext(ctx)
		req.Body = http.MaxBytesReader(w, req.Body, maxBody)
		r := &request{Request: req, w: w, route: rt, audit: a.Audit}
		if from, err := netip.ParseAddrPort(req.RemoteAddr); err == nil {
			r.source = from.Addr().Unmap()
		}
		answer, err := a.answer(r)
		if r.entry != 0 {
			// Also if the browser is gone. An entry without a result says enough.
			finish, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			if err := a.Audit.Finish(finish, r.entry, result(err)); err != nil {
				a.Log.Error("can't complete the audit log", "audit_id", r.entry, "error", err)
			}
		}
		status := http.StatusOK
		if err != nil {
			if status = writeError(w, err); status >= 500 && !errors.Is(req.Context().Err(), context.Canceled) {
				a.Log.Error("request failed", "route", rt.pattern, "user", r.user.Name, "error", err)
			}
		} else {
			write(w, answer)
		}
		requestsTotal.WithLabelValues(rt.pattern, strconv.Itoa(status)).Inc()
	}
}

func (a *api) answer(r *request) (any, error) {
	if r.route.access != public {
		if err := a.authorise(r); err != nil {
			return nil, err
		}
	}
	return r.route.handle(a, r)
}

// authorise finds the user and checks that the role allows the route.
func (a *api) authorise(r *request) error {
	cookie, err := r.Cookie(cookieName)
	if err != nil {
		return errLogin
	}
	r.token = cookie.Value
	r.user, err = a.Users.Session(r.Context(), r.token)
	if errors.Is(err, postgres.ErrNoSession) {
		return errLogin
	}
	if err != nil {
		return err
	}
	switch {
	case r.route.access == signedIn:
		return nil
	case !r.user.Ready():
		return errSetup
	case !r.user.Role.Allows(postgres.Role(r.route.access)):
		return errRole
	}
	return nil
}

// record writes to the audit log what is about to happen. If that fails, it must
// not happen.
func (r *request) record(target, detail string) error {
	id, err := r.audit.Start(r.Context(), postgres.AuditEntry{Actor: r.user.Name, Address: r.source, Action: r.route.action, Target: target, Detail: detail})
	if err != nil {
		return err
	}
	r.entry = id
	return nil
}

// result says in the audit log how a request ended.
func result(err error) string {
	if err == nil {
		return postgres.AuditDone
	}
	if status, text, _ := describe(err); status < 500 {
		return "failed: " + text
	}
	return "failed: error in the server"
}

// decode reads the body, which must be JSON.
func (r *request) decode(to any) error {
	if kind, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || kind != "application/json" {
		return errNotJSON
	}
	if err := json.UnmarshalRead(r.Body, to, json.RejectUnknownMembers(true)); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			return &apiError{http.StatusRequestEntityTooLarge, "the request is too large", ""}
		}
		return bad("the request isn't in the expected form")
	}
	return nil
}

// number reads the number in the path.
func (r *request) number() (int64, error) {
	n, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || n < 1 {
		return 0, errNoRoute
	}
	return n, nil
}

func write(w http.ResponseWriter, answer any) {
	if f, ok := answer.(file); ok {
		w.Header().Set("Content-Type", f.contentType)
		w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": f.name}))
		w.Header().Set("Content-Length", strconv.Itoa(len(f.data)))
		_, _ = w.Write(f.data)
		return
	}
	writeJSON(w, http.StatusOK, answer)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	var b bytes.Buffer
	if err := json.MarshalWrite(&b, v, allowInvalidUTF8); err != nil {
		status = http.StatusInternalServerError
		b.Reset()
		b.WriteString(`{"error":"the answer can't be written"}`)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(b.Bytes())
}

func writeError(w http.ResponseWriter, err error) (status int) {
	status, text, code := describe(err)
	writeJSON(w, status, struct {
		Error string `json:"error"`
		Code  string `json:"code,omitempty"`
	}{text, code})
	return status
}

// describe returns what the user learns about an error. Details of errors in the
// server are only in its log.
func describe(err error) (status int, text, code string) {
	var own *apiError
	var input postgres.InputError
	var noPackage agentpackage.Problem
	var connect *pgconn.ConnectError
	switch {
	case errors.As(err, &own):
		return own.status, own.text, own.code
	case errors.As(err, &input), errors.As(err, &noPackage), errors.Is(err, postgres.ErrBuiltInRule):
		return http.StatusBadRequest, err.Error(), ""
	case errors.Is(err, clickhouse.ErrTooMuch):
		return http.StatusUnprocessableEntity, err.Error(), ""
	case errors.Is(err, clickhouse.ErrBusy):
		return http.StatusTooManyRequests, err.Error(), ""
	case errors.Is(err, postgres.ErrNoAlert), errors.Is(err, postgres.ErrNoRule), errors.Is(err, postgres.ErrNoAgent),
		errors.Is(err, postgres.ErrNoUser), errors.Is(err, postgres.ErrNoSuppression):
		return http.StatusNotFound, err.Error(), ""
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &connect):
		return errTimeout.status, errTimeout.text, ""
	default:
		return errInternal.status, errInternal.text, ""
	}
}
