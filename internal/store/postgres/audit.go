package postgres

import (
	"context"
	"database/sql"
	"fmt"
	"net/netip"
	"time"
)

// AuditEntry says who did what.
type AuditEntry struct {
	ID      int64
	At      time.Time
	Actor   string
	Address netip.Addr // of the browser; not valid for the command line
	Action  string     // such as alert.close
	Target  string     // such as the number of an alert
	Detail  string
	Result  string
}

// Results of an audit entry. Others start with "failed" or "refused".
const (
	AuditStarted = "started" // there is no result: the server may have crashed
	AuditDone    = "done"
)

// ActionLogin is the action of a login. Its target is the name of the user, if there
// is one with that name.
const ActionLogin = "login"

// Audit is the audit log.
type Audit struct{ db *sql.DB }

// NewAudit returns the audit log in db.
func NewAudit(db *sql.DB) *Audit { return &Audit{db} }

// Start records what is about to happen. If it fails, it must not happen.
func (a *Audit) Start(ctx context.Context, e AuditEntry) (id int64, err error) {
	var address sql.Null[string]
	if e.Address.IsValid() {
		address = sql.Null[string]{V: e.Address.Unmap().WithZone("").String(), Valid: true}
	}
	err = a.db.QueryRowContext(ctx, `
		INSERT INTO audit_log (actor, address, action, target, detail) VALUES ($1, $2::inet, $3, $4, $5) RETURNING audit_id`,
		storable(e.Actor), address, e.Action, displayText(e.Target), displayText(e.Detail)).Scan(&id)
	if err != nil {
		return 0, fmt.Errorf("write audit log: %w", err)
	}
	return id, nil
}

// Finish records how it went.
func (a *Audit) Finish(ctx context.Context, id int64, result string) error {
	if _, err := a.db.ExecContext(ctx, `UPDATE audit_log SET result = $2 WHERE audit_id = $1`, id, displayText(result)); err != nil {
		return fmt.Errorf("write audit log: %w", err)
	}
	return nil
}

// Entries returns the newest entries with an ID lower than before, if that isn't 0.
// Actor and action select entries if they aren't empty.
func (a *Audit) Entries(ctx context.Context, before int64, actor, action string, limit int) ([]AuditEntry, error) {
	return readAll(ctx, a.db, `
		SELECT audit_id, at, actor, host(address), action, target, detail, result FROM audit_log
		WHERE ($1 = 0 OR audit_id < $1) AND ($2 = '' OR actor = $2) AND ($3 = '' OR action = $3) ORDER BY audit_id DESC LIMIT $4`,
		func(rows *sql.Rows, e *AuditEntry) error {
			var address sql.Null[string]
			err := rows.Scan(&e.ID, &e.At, &e.Actor, &address, &e.Action, &e.Target, &e.Detail, &e.Result)
			if err == nil && address.Valid {
				e.Address, err = netip.ParseAddr(address.V)
			}
			return err
		}, before, storable(actor), storable(action), limit)
}

// LoginFailures counts recent logins that failed or haven't ended yet.
type LoginFailures struct {
	Address int // from addresses in the network
	User    int // for the user
	Codes   int // for the user, with the right password but a wrong code
}

// ResultWrongCode is the result of a login with the right password and a wrong code.
const ResultWrongCode = "failed: wrong code"

// LoginFailures returns the failures since the given time.
func (a *Audit) LoginFailures(ctx context.Context, network netip.Prefix, user string, since time.Duration) (f LoginFailures, err error) {
	err = a.db.QueryRowContext(ctx, `
		SELECT count(*) FILTER (WHERE address <<= $1::cidr), count(*) FILTER (WHERE target = $2 AND $2 <> ''),
			count(*) FILTER (WHERE target = $2 AND $2 <> '' AND result = $4)
		FROM audit_log WHERE action = 'login' AND (result = 'started' OR result LIKE 'failed%') AND at > now() - $3 * interval '1 second'`,
		network.Masked().String(), user, since.Seconds(), ResultWrongCode).Scan(&f.Address, &f.User, &f.Codes)
	if err != nil {
		return f, fmt.Errorf("count failed logins: %w", err)
	}
	return f, nil
}
