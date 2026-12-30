#!/usr/bin/env bash
# Backs up the server while it runs: both databases, the credentials, the settings
# and the certificates. Whoever can read the backup can do anything to the SIEM.
# Usage: backup.sh <directory>
# Creates a new directory in it, whose name is the time. A backup that failed keeps
# the ending .partial.
# SIEM_CONFIG_DIR is the directory with siem.env (default: /etc/siem).
set -euo pipefail

(($# == 1)) || { sed -n 's/^# \(Usage:\)/\1/p' "$0" >&2; exit 2; }
exec </dev/null # docker would swallow what follows in the terminal
here="$(cd "$(dirname "$0")" && pwd)"
config="$(cd "${SIEM_CONFIG_DIR:-/etc/siem}" && pwd)"
mkdir -p "$1"
target="$(cd "$1" && pwd)/siem-$(date -u +%Y%m%dT%H%M%SZ)"
umask 077

in_service() { # service, shell command, further arguments for docker compose exec
  local service="$1" command="$2"
  shift 2
  docker compose --env-file "$config/siem.env" -f "$here/compose.yaml" exec -T "$@" "$service" sh -euc "$command"
}
# The client reads the password from the environment, so that ps doesn't show it.
clickhouse='export CLICKHOUSE_PASSWORD; clickhouse client --user "$CLICKHOUSE_USER" --database "$CLICKHOUSE_DB"'

mkdir "$target.partial"
cd "$target.partial"

tar -czf config.tar.gz -C "$config" --exclude='*.partial' .

# PostgreSQL first. An alert is stored after its events, so this way the backup has
# the events of all its alerts. The detector looks at the later ones again.
in_service postgres 'pg_dump --format=custom --username="$POSTGRES_USER" --dbname="$POSTGRES_DB"' >postgres.dump
in_service postgres 'pg_restore --list >/dev/null' <postgres.dump

in_service clickhouse "$clickhouse --query \"SELECT arrayStringConcat(groupArray(name || ' ' || type), ', ')
  FROM (SELECT name, type FROM system.columns WHERE database = currentDatabase() AND table = 'events' ORDER BY position)\"" >events.columns
in_service clickhouse "$clickhouse --query \"SELECT * FROM events INTO OUTFILE '/dev/stdout' TRUNCATE COMPRESSION 'zstd' FORMAT Native\"" >events.native.zst
# Reading the file again shows that it is complete.
in_service clickhouse "clickhouse local --param_columns \"\$COLUMNS\" --query \"SELECT count() FROM file('/dev/stdin', 'Native', {columns:String}, 'zstd')\"" \
  --env COLUMNS="$(<events.columns)" <events.native.zst >events.count

sha256sum -- * >SHA256SUMS
sync -f SHA256SUMS
mv "$target.partial" "$target"
echo "$target: $(<"$target/events.count") events, $(du -sh "$target" | cut -f1)"
