package api

import (
	"errors"
	"net/http"
	"net/netip"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"

	"sentrix/internal/auth"
	"sentrix/internal/store/postgres"
)

// The prefix makes browsers insist on HTTPS and on this host.
const cookieName = "__Host-siem-session"

// Limits for failed logins within failureWindow. A lower one per user would let
// anyone lock out an analyst by guessing.
const (
	failureWindow      = 15 * time.Minute
	maxAddressFailures = 20  // from one address, or one IPv6 network
	maxUserFailures    = 100 // for one user, from anywhere
	maxCodeFailures    = 10  // by someone who knows the password
)

var loginsTotal = promauto.NewCounterVec(prometheus.CounterOpts{
	Name: "logins_total",
	Help: "Attempts to log in, by result (ok, failed, or refused after too many failures).",
}, []string{"result"})

var (
	errWrongLogin = &apiError{http.StatusUnauthorized, "the name, the password or the code is wrong", ""}
	errTooMany    = &apiError{http.StatusTooManyRequests, "too many failed logins: try again in 15 minutes", ""}
)

func (a *api) login(r *request) (any, error) {
	var in struct {
		Name     string `json:"name"`
		Password string `json:"password"`
		Code     string `json:"code"`
	}
	if err := r.decode(&in); err != nil {
		return nil, err
	}
	who, err := a.Users.Find(r.Context(), in.Name)
	if err != nil && !errors.Is(err, postgres.ErrNoUser) {
		return nil, err
	}
	r.user = who.User // for the audit log; an unknown name could be a mistyped password
	if err := a.verify(r, who, in.Password, in.Code, true); err != nil {
		return nil, err
	}
	if old, err := r.Cookie(cookieName); err == nil {
		if err := a.Users.EndSession(r.Context(), old.Value); err != nil {
			return nil, err
		}
	}
	token, err := a.Users.StartSession(r.Context(), who.ID)
	if err != nil {
		return nil, err
	}
	setCookie(r.w, token, int(postgres.SessionLength.Seconds()))
	return describeUser(who.User), nil
}

// verify checks a password, and for a login also the code. Each attempt is a login
// in the audit log, which is also what the limits count.
func (a *api) verify(r *request, who postgres.Credentials, password, code string, login bool) error {
	limited := func(spare int) error {
		f, err := a.Audit.LoginFailures(r.Context(), network(r.source), who.Name, failureWindow)
		if err != nil {
			return err
		}
		if f.Address >= maxAddressFailures+spare || f.User >= maxUserFailures+spare || f.Codes >= maxCodeFailures {
			loginsTotal.WithLabelValues("refused").Inc()
			return errTooMany
		}
		return nil
	}
	// The first time without a record, so that a flood doesn't fill the audit log.
	if err := limited(0); err != nil {
		return err
	}
	detail := ""
	if !login {
		detail = "asked for the password again"
	}
	id, err := a.Audit.Start(r.Context(), postgres.AuditEntry{Actor: who.Name, Address: r.source, Action: postgres.ActionLogin, Target: who.Name, Detail: detail})
	if err != nil {
		return err
	}
	// The second time counts this attempt and those that run at the same time.
	if err := limited(1); err != nil {
		return errors.Join(err, a.Audit.Finish(r.Context(), id, "refused: too many failed logins"))
	}
	reason := ""
	switch right := auth.CheckPassword(who.PasswordHash, password); {
	case who.ID == 0:
		reason = "failed: no such user"
	case !right:
		reason = "failed: wrong password"
	case !who.DisabledAt.IsZero():
		reason = "failed: the user is disabled"
	case login && who.HasTOTP:
		fresh := false
		if step, ok := auth.CheckCode(who.TOTPSecret, code, time.Now()); ok {
			if fresh, err = a.Users.UseStep(r.Context(), who.ID, step); err != nil {
				return err
			}
		}
		if !fresh {
			reason = postgres.ResultWrongCode
		}
	}
	if reason != "" {
		loginsTotal.WithLabelValues("failed").Inc()
		if err := a.Audit.Finish(r.Context(), id, reason); err != nil {
			return err
		}
		return errWrongLogin
	}
	loginsTotal.WithLabelValues("ok").Inc()
	return a.Audit.Finish(r.Context(), id, postgres.AuditDone)
}

// network returns what counts as one address. A home connection has a whole /64.
func network(ip netip.Addr) netip.Prefix {
	bits := 32
	if !ip.IsValid() {
		ip = netip.IPv4Unspecified()
	}
	if ip.Is6() {
		bits = 64
	}
	return netip.PrefixFrom(ip.WithZone(""), bits).Masked()
}

func setCookie(w http.ResponseWriter, token string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name: cookieName, Value: token, Path: "/", MaxAge: maxAge, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode,
	})
}

func (a *api) logout(r *request) (any, error) {
	if err := r.record("", ""); err != nil {
		return nil, err
	}
	setCookie(r.w, "", -1)
	return nil, a.Users.EndSession(r.Context(), r.token)
}

type sessionAnswer struct {
	Name       string        `json:"name"`
	Role       postgres.Role `json:"role"`
	MustChange bool          `json:"must_change_password"`
	HasCodes   bool          `json:"has_codes"`
	Ready      bool          `json:"ready"`
}

func describeUser(u postgres.User) sessionAnswer {
	return sessionAnswer{u.Name, u.Role, u.MustChange, u.HasTOTP, u.Ready()}
}

func (a *api) session(r *request) (any, error) { return describeUser(r.user), nil }

func (a *api) changePassword(r *request) (any, error) {
	var in struct {
		Current string `json:"current"`
		New     string `json:"new"`
	}
	if err := r.decode(&in); err != nil {
		return nil, err
	}
	who, err := a.Users.Find(r.Context(), r.user.Name)
	if err != nil {
		return nil, err
	}
	if err := a.confirm(r, who, in.Current); err != nil {
		return nil, err
	}
	if err := auth.CheckNewPassword(who.Name, in.New); err != nil {
		return nil, bad(err.Error())
	}
	if in.New == in.Current {
		return nil, bad("this is the old password")
	}
	if err := r.record(who.Name, ""); err != nil {
		return nil, err
	}
	return nil, a.Users.SetPassword(r.Context(), who.Name, auth.HashPassword(in.New), r.token)
}

// confirm asks for the password again, so that an open session isn't enough to take
// over the account.
func (a *api) confirm(r *request, who postgres.Credentials, password string) error {
	err := a.verify(r, who, password, "", false)
	if errors.Is(err, errWrongLogin) {
		return bad("your current password is wrong")
	}
	return err
}

func (a *api) startCodes(r *request) (any, error) {
	var in struct {
		Password string `json:"password"`
	}
	if err := r.decode(&in); err != nil {
		return nil, err
	}
	who, err := a.Users.Find(r.Context(), r.user.Name)
	if err != nil {
		return nil, err
	}
	if err := a.confirm(r, who, in.Password); err != nil {
		return nil, err
	}
	if err := r.record(who.Name, ""); err != nil {
		return nil, err
	}
	secret := auth.NewSecret()
	if err := a.Users.StartTOTP(r.Context(), who.Name, secret); err != nil {
		return nil, err
	}
	return struct {
		Secret string `json:"secret"`
		URL    string `json:"url"`
	}{auth.SecretText(secret), auth.SecretURL(who.Name, secret)}, nil
}

func (a *api) confirmCodes(r *request) (any, error) {
	var in struct {
		Code string `json:"code"`
	}
	if err := r.decode(&in); err != nil {
		return nil, err
	}
	who, err := a.Users.Find(r.Context(), r.user.Name)
	if err != nil {
		return nil, err
	}
	if who.NewTOTPSecret == nil {
		return nil, bad("start with a new secret")
	}
	if err := r.record(who.Name, ""); err != nil {
		return nil, err
	}
	step, ok := auth.CheckCode(who.NewTOTPSecret, in.Code, time.Now())
	if !ok {
		return nil, bad("the code is wrong: check that the clock of your phone is right")
	}
	return nil, a.Users.ConfirmTOTP(r.Context(), who.Name, step, r.token)
}
