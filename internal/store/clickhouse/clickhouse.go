// Package clickhouse stores events.
package clickhouse

import (
	"database/sql"

	"github.com/ClickHouse/clickhouse-go/v2"

	"sentrix/internal/config"
)

// OpenDB returns a connection pool. It doesn't connect until first use.
func OpenDB(cfg config.ClickHouse) *sql.DB {
	return clickhouse.OpenDB(&clickhouse.Options{
		Addr: []string{cfg.Addr},
		Auth: clickhouse.Auth{
			Database: cfg.Database,
			Username: cfg.User,
			Password: cfg.Password,
		},
	})
}
