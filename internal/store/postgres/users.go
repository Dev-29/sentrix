package postgres

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Role is what a user may do. Each role may do everything that the ones before it
// may: a viewer reads, an analyst handles alerts, and an admin manages rules,
// agents and users.
type Role string

// Values of Role.
const (
	RoleViewer  Role = "viewer"
	RoleAnalyst Role = "analyst"
	RoleAdmin   Role = "admin"
)

// Roles are ordered from the least to the most powerful.
var Roles = []Role{RoleViewer, RoleAnalyst, RoleAdmin}

// Allows reports whether the role includes another one.
func (r Role) Allows(needed Role) bool {
	return slices.Contains(Roles, r) && slices.Index(Roles, r) >= slices.Index(Roles, needed)
}

const (
	// SessionLength is how long a login lasts.
	SessionLength = 12 * time.Hour
	// SessionIdle is how long a login lasts without a request.
	SessionIdle = time.Hour
)

var (
	// ErrNoUser means that no user has the given name.
	ErrNoUser = errors.New("no user has this name")
	// ErrNoSession means that a session has ended, or never existed.
	ErrNoSession = errors.New("no such session")
)

// User is someone who can log in.
type User struct {
	ID         int64
	Name       string
	Role       Role
	MustChange bool // someone else has set the password
	HasTOTP    bool
	CreatedAt  time.Time
	DisabledAt time.Time // zero if the user can log in
	LastSeenAt time.Time // zero if there is no session
}

// Ready reports whether the user has done what is required before anything else:
// choose a password, and for an admin also set up one-time codes.
func (u User) Ready() bool { return !u.MustChange && (u.HasTOTP || u.Role != RoleAdmin) }

// Credentials is what a login is checked with.
type Credentials struct {
	User
	PasswordHash  string
	TOTPSecret    []byte // nil if the user has none
	NewTOTPSecret []byte // waits for its first code
}

// Users stores users and their sessions.
type Users struct{ db *sql.DB }

// NewUsers returns the users in db.
func NewUsers(db *sql.DB) *Users { return &Users{db} }

var validName = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

func checkRole(role Role) error {
	if !slices.Contains(Roles, role) {
		return invalid("the role must be viewer, analyst or admin")
	}
	return nil
}

// Create adds a user, who has to change the password at the first login.
func (u *Users) Create(ctx context.Context, name string, role Role, passwordHash string) error {
	if !validName.MatchString(name) {
		return invalid("a user name has up to 64 lower-case letters, digits, dots, hyphens and underscores")
	}
	if err := checkRole(role); err != nil {
		return err
	}
	result, err := u.db.ExecContext(ctx, `
		INSERT INTO users (name, role, password_hash) VALUES ($1, $2, $3) ON CONFLICT (name) DO NOTHING`, name, role, passwordHash)
	if err != nil {
		return fmt.Errorf("create user: %w", err)
	}
	if n, err := result.RowsAffected(); err != nil || n == 0 {
		return errors.Join(err, invalid("there is a user named %s already", name))
	}
	return nil
}

const selectUsers = `
	SELECT user_id, name, role, must_change, totp_secret IS NOT NULL, created_at, disabled_at,
		(SELECT max(last_used_at) FROM sessions s WHERE s.user_id = users.user_id), password_hash, totp_secret, totp_new_secret
	FROM users `

func scanUser(rows *sql.Rows, c *Credentials) error {
	var disabled, seen sql.Null[time.Time]
	err := rows.Scan(&c.ID, &c.Name, &c.Role, &c.MustChange, &c.HasTOTP, &c.CreatedAt, &disabled, &seen, &c.PasswordHash, &c.TOTPSecret, &c.NewTOTPSecret)
	c.DisabledAt, c.LastSeenAt = disabled.V, seen.V
	return err
}

// Find returns the user with this name, or ErrNoUser.
func (u *Users) Find(ctx context.Context, name string) (Credentials, error) {
	found, err := readAll(ctx, u.db, selectUsers+`WHERE name = $1`, scanUser, strings.ToLower(storable(name)))
	if err != nil {
		return Credentials{}, err
	}
	if len(found) == 0 {
		return Credentials{}, ErrNoUser
	}
	return found[0], nil
}

// All returns all users by name.
func (u *Users) All(ctx context.Context) ([]User, error) {
	found, err := readAll(ctx, u.db, selectUsers+`ORDER BY name`, scanUser)
	users := make([]User, len(found))
	for i, c := range found {
		users[i] = c.User
	}
	return users, err
}

// change runs one UPDATE on a user, and ends the user's sessions if end is set,
// except for the one with the token keep.
func (u *Users) change(ctx context.Context, name string, end bool, keep, set string, args ...any) error {
	tx, err := u.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("change user: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck // does nothing after a commit
	var id int64
	err = tx.QueryRowContext(ctx, `UPDATE users SET `+set+` WHERE name = $1 RETURNING user_id`, append([]any{name}, args...)...).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNoUser
	}
	if err != nil {
		return fmt.Errorf("change user: %w", err)
	}
	if end {
		if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = $1 AND token_hash <> $2`, id, hashToken(keep)); err != nil {
			return fmt.Errorf("end sessions: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("change user: %w", err)
	}
	return nil
}

// SetRole changes what a user may do, at once and also in open sessions.
func (u *Users) SetRole(ctx context.Context, name string, role Role) error {
	if err := checkRole(role); err != nil {
		return err
	}
	return u.change(ctx, name, false, "", `role = $2`, role)
}

// SetDisabled keeps a user from logging in, and ends all sessions, or allows it again.
func (u *Users) SetDisabled(ctx context.Context, name string, disabled bool) error {
	if disabled {
		return u.change(ctx, name, true, "", `disabled_at = coalesce(disabled_at, now())`)
	}
	return u.change(ctx, name, false, "", `disabled_at = NULL`)
}

// Reset gives a user a new password, which has to be changed, removes the one-time
// codes and ends all sessions.
func (u *Users) Reset(ctx context.Context, name, passwordHash string) error {
	return u.change(ctx, name, true, "", `password_hash = $2, must_change = true, totp_secret = NULL, totp_new_secret = NULL`, passwordHash)
}

// SetPassword stores a password that the user has chosen, and ends the other sessions.
func (u *Users) SetPassword(ctx context.Context, name, passwordHash, token string) error {
	return u.change(ctx, name, true, token, `password_hash = $2, must_change = false`, passwordHash)
}

// StartTOTP stores a secret that counts once ConfirmTOTP is called.
func (u *Users) StartTOTP(ctx context.Context, name string, secret []byte) error {
	return u.change(ctx, name, false, "", `totp_new_secret = $2`, secret)
}

// ConfirmTOTP makes the new secret count. The code of this step was the proof, so
// it can't be used again.
func (u *Users) ConfirmTOTP(ctx context.Context, name string, step int64, token string) error {
	return u.change(ctx, name, true, token,
		`totp_secret = coalesce(totp_new_secret, totp_secret), totp_new_secret = NULL, totp_last_step = $2`, step)
}

// UseStep returns false if a code of this step or a later one was used before.
func (u *Users) UseStep(ctx context.Context, id, step int64) (fresh bool, err error) {
	result, err := u.db.ExecContext(ctx, `UPDATE users SET totp_last_step = $2 WHERE user_id = $1 AND totp_last_step < $2`, id, step)
	if err != nil {
		return false, fmt.Errorf("use one-time code: %w", err)
	}
	n, err := result.RowsAffected()
	return n == 1, err
}

// StartSession returns the token of a new session. Only its hash is stored.
func (u *Users) StartSession(ctx context.Context, userID int64) (token string, err error) {
	if _, err := u.db.ExecContext(ctx, `DELETE FROM sessions WHERE NOT `+sessionValid); err != nil { //nolint:gosec // a constant
		return "", fmt.Errorf("remove old sessions: %w", err)
	}
	token = rand.Text() + rand.Text()
	if _, err := u.db.ExecContext(ctx, `INSERT INTO sessions (token_hash, user_id) VALUES ($1, $2)`, hashToken(token), userID); err != nil {
		return "", fmt.Errorf("start session: %w", err)
	}
	return token, nil
}

var sessionValid = fmt.Sprintf(`(created_at > now() - interval '%d seconds' AND last_used_at > now() - interval '%d seconds')`,
	int(SessionLength.Seconds()), int(SessionIdle.Seconds()))

// Session returns the user that a token belongs to, or ErrNoSession.
func (u *Users) Session(ctx context.Context, token string) (User, error) {
	found, err := readAll(ctx, u.db, selectUsers+`WHERE disabled_at IS NULL AND user_id = (SELECT user_id FROM sessions WHERE token_hash = $1 AND `+
		sessionValid+`)`, scanUser, hashToken(token))
	if err != nil {
		return User{}, err
	}
	if len(found) == 0 {
		return User{}, ErrNoSession
	}
	// Once a minute is enough, and saves most of the writes.
	if _, err := u.db.ExecContext(ctx, `
		UPDATE sessions SET last_used_at = now() WHERE token_hash = $1 AND last_used_at < now() - interval '1 minute'`, hashToken(token)); err != nil {
		return User{}, fmt.Errorf("use session: %w", err)
	}
	return found[0].User, nil
}

// EndSession ends one session.
func (u *Users) EndSession(ctx context.Context, token string) error {
	if _, err := u.db.ExecContext(ctx, `DELETE FROM sessions WHERE token_hash = $1`, hashToken(token)); err != nil {
		return fmt.Errorf("end session: %w", err)
	}
	return nil
}
