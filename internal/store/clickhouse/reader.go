package clickhouse

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"regexp"

	"github.com/ClickHouse/clickhouse-go/v2"
)

// The limits of one query by the API. SearchTime in this package is shorter than
// the last one, so that a search normally ends by itself.
const readerLimits = `readonly = 1, max_rows_to_read = 1000000000, max_memory_usage = 2000000000,
	max_concurrent_queries_for_user = 10, max_execution_time = 25`

var userName = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]{0,62}$`)

// CreateReader creates the user that the API searches with, or replaces it. It can
// read the events and nothing else, within limits that it can't change.
func CreateReader(ctx context.Context, db *sql.DB, name, password string) error {
	if !userName.MatchString(name) {
		return errors.New("clickhouse.api_user may only have letters, digits and underscores")
	}
	if len(password) < 16 {
		return errors.New("clickhouse.api_password must have at least 16 characters")
	}
	// ClickHouse takes no parameters here. The name has been checked, and the hash
	// is hexadecimal.
	hash := fmt.Sprintf("%x", sha256.Sum256([]byte(password)))
	for _, query := range []string{
		"CREATE USER OR REPLACE " + name + " IDENTIFIED WITH sha256_hash BY '" + hash + "' SETTINGS " + readerLimits,
		"GRANT SELECT ON events TO " + name,
		"GRANT SELECT ON source_activity TO " + name,
	} {
		if _, err := db.ExecContext(ctx, query); err != nil {
			return fmt.Errorf("create the ClickHouse user for the API: %w", withoutQuery(err))
		}
	}
	return nil
}

// withoutQuery keeps ClickHouse's message if it is about a missing right, and
// otherwise leaves it out, because it can quote the query with the hash.
func withoutQuery(err error) error {
	var e *clickhouse.Exception
	if !errors.As(err, &e) {
		return err
	}
	if e.Code == codeAccessDenied {
		return errors.New("clickhouse.user may not create users; give it access management")
	}
	return fmt.Errorf("ClickHouse error %d", e.Code)
}

// Error codes of ClickHouse.
const (
	codeTooManyRows     = 158
	codeTimeout         = 159
	codeTooManyQueries  = 202
	codeMemoryLimit     = 241
	codeTooManyBytes    = 307
	codeAccessDenied    = 497
	codeQueryWasStopped = 394
)
