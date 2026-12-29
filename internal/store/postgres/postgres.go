// Package postgres stores everything except events.
package postgres

import (
	"database/sql"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

// InputError says what is wrong with a request. Its text is meant for the user.
type InputError struct{ text string }

func (e InputError) Error() string { return e.text }

func invalid(format string, args ...any) error { return InputError{fmt.Sprintf(format, args...)} }

// maxConnections of one pool. PostgreSQL accepts 100 by default, and without a limit
// a flood of logins would take them all. Queries wait for their turn instead.
const maxConnections = 20

// OpenDB returns a connection pool for dsn. It doesn't connect until first use.
func OpenDB(dsn string) (*sql.DB, error) {
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("parse postgres DSN: %w", err)
	}
	db := stdlib.OpenDB(*cfg)
	db.SetMaxOpenConns(maxConnections)
	return db, nil
}
