// Package migrations embeds the SQL migrations for both databases.
//
// Files are append-only: never edit one that has been released. There are no
// "down" migrations, because undoing the first one would delete every event.
// ClickHouse has no transactional DDL, so each ClickHouse file must hold exactly
// one statement; otherwise a failure could leave a file half applied.
package migrations

import "embed"

// FS holds clickhouse/*.sql and postgres/*.sql.
//
//go:embed clickhouse/*.sql postgres/*.sql
var FS embed.FS
