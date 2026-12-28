// Package clickhouse stores events.
package clickhouse

import (
	"database/sql"

	"github.com/ClickHouse/clickhouse-go/v2"

	"sentrix/internal/config"
)

// OpenDB returns a database/sql pool, which the migrations need. It doesn't
// connect until first use.
func OpenDB(cfg config.ClickHouse) *sql.DB {
	return clickhouse.OpenDB(options(cfg))
}

func options(cfg config.ClickHouse) *clickhouse.Options {
	return &clickhouse.Options{
		Addr: []string{cfg.Addr},
		Auth: clickhouse.Auth{
			Database: cfg.Database,
			Username: cfg.User,
			Password: cfg.Password,
		},
	}
}
