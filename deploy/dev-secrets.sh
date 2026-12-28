#!/usr/bin/env bash
# Writes random local credentials to deploy/.env. Never overwrites the file,
# because the database volumes keep the passwords they were created with.
# Set NATS_PORT, CLICKHOUSE_PORT or POSTGRES_PORT to change the host ports.
set -euo pipefail

out="$(cd "$(dirname "$0")" && pwd)/.env"
if [[ -e "$out" ]]; then
  echo "$out already exists, leaving it unchanged"
  exit 0
fi

# The prefix matters: NATS can read a value that starts with a digit as a number.
secret() { printf 'dev_%s' "$(openssl rand -hex 24)"; }

nats_password="$(secret)"
clickhouse_password="$(secret)"
postgres_password="$(secret)"
nats_port="${NATS_PORT:-14222}"
clickhouse_port="${CLICKHOUSE_PORT:-19000}"
postgres_port="${POSTGRES_PORT:-15432}"

umask 077
set -o noclobber
cat >"$out" <<ENV
# Local development only. Created by make dev-secrets. Do not commit.
NATS_PORT=$nats_port
NATS_USER=siem
NATS_PASSWORD=$nats_password

CLICKHOUSE_PORT=$clickhouse_port
CLICKHOUSE_DB=siem
CLICKHOUSE_USER=siem
CLICKHOUSE_PASSWORD=$clickhouse_password

POSTGRES_PORT=$postgres_port
POSTGRES_DB=siem
POSTGRES_USER=siem
POSTGRES_PASSWORD=$postgres_password

# Read by the siem binary
SIEM_CLICKHOUSE_ADDR=127.0.0.1:$clickhouse_port
SIEM_CLICKHOUSE_DATABASE=siem
SIEM_CLICKHOUSE_USER=siem
SIEM_CLICKHOUSE_PASSWORD=$clickhouse_password
SIEM_POSTGRES_DSN=postgres://siem:$postgres_password@127.0.0.1:$postgres_port/siem?sslmode=disable
ENV
echo "wrote $out"
