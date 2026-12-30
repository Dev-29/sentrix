#!/usr/bin/env bash
# Restores a backup on a host without a SIEM. It brings back the credentials, the
# settings, the certificates and both databases, and leaves the server stopped.
# Usage: restore.sh <directory of the backup>
# SIEM_CONFIG_DIR is the directory for siem.env (default: /etc/siem), and SIEM the
# program (default: the one of this release).
set -euo pipefail

(($# == 1)) || { sed -n 's/^# \(Usage:\)/\1/p' "$0" >&2; exit 2; }
exec </dev/null # docker would swallow what follows in the terminal
here="$(cd "$(dirname "$0")" && pwd)"
config="${SIEM_CONFIG_DIR:-/etc/siem}"
siem="${SIEM:-$here/../bin/siem}"
backup="$(cd "$1" && pwd)"
umask 077

fail() { echo "restore.sh: $*" >&2; exit 1; }
compose() { docker compose --env-file "$config/siem.env" -f "$here/compose.yaml" "$@"; }
in_service() { # service, shell command, further arguments for docker compose exec
  local service="$1" command="$2"
  shift 2
  compose exec -T "$@" "$service" sh -euc "$command"
}
clickhouse='export CLICKHOUSE_PASSWORD; clickhouse client --user "$CLICKHOUSE_USER" --database "$CLICKHOUSE_DB"'
query() { in_service clickhouse "$clickhouse --query \"$1\""; }

[[ -x "$siem" ]] || fail "$siem is missing: set SIEM to the program siem"
[[ ! -e "$config/siem.env" ]] || fail "$config/siem.env exists: this host has a SIEM already"
(cd "$backup" && sha256sum --check --quiet SHA256SUMS) || fail "the backup is damaged"

mkdir -p "$config"
tar -xzf "$backup/config.tar.gz" -C "$config"
compose up --detach --wait --wait-timeout 300
tables="$(in_service postgres 'psql -AtX --username="$POSTGRES_USER" --dbname="$POSTGRES_DB" --command="SELECT count(*) FROM pg_tables WHERE schemaname = '"'public'"'"')"
[[ "$tables" == 0 && "$(query 'SELECT count() FROM system.tables WHERE database = currentDatabase()')" == 0 ]] ||
  fail "the databases aren't empty: remove their volumes first"

in_service postgres 'pg_restore --exit-on-error --single-transaction --username="$POSTGRES_USER" --dbname="$POSTGRES_DB"' <"$backup/postgres.dump"
# Creates the tables of ClickHouse, and updates those of an older version.
(set -a; source "$config/siem.env"; set +a; "$siem" migrate)
# Merging would remove duplicates and make the count below useless.
query 'SYSTEM STOP MERGES events'
in_service clickhouse "clickhouse local --param_columns \"\$COLUMNS\" --query \"SELECT * FROM file('/dev/stdin', 'Native', {columns:String}, 'zstd') FORMAT Native\" |
  { $clickhouse --query 'INSERT INTO events FORMAT Native'; }" --env COLUMNS="$(<"$backup/events.columns")" <"$backup/events.native.zst"
restored="$(query 'SELECT count() FROM events')"
query 'SYSTEM START MERGES events'
[[ "$restored" == "$(<"$backup/events.count")" ]] ||
  fail "$restored events were restored, but the backup has $(<"$backup/events.count")"
echo "restored $restored events and everything in PostgreSQL from $backup"
