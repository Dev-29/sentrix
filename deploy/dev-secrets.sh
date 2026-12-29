#!/usr/bin/env bash
# Writes random local credentials to a file that only its owner can read.
# Usage: dev-secrets.sh [file]   (default: deploy/.env)
# Safe to run again: it adds settings that are missing and never changes one,
# because the database volumes keep the passwords they were created with.
# Set NATS_PORT, CLICKHOUSE_PORT or POSTGRES_PORT to choose the host ports, and
# CERT_DIR if dev-certs.sh wrote the certificates somewhere else.
set -euo pipefail

deploy="$(cd "$(dirname "$0")" && pwd)"
out="${1:-$deploy/.env}"
certs="${CERT_DIR:-$deploy/certs}"
umask 077
touch "$out"

added=0
add() { # name, value
  if ! grep -q "^$1=" "$out"; then
    printf '%s=%s\n' "$1" "$2" >>"$out"
    added=$((added + 1))
  fi
}
get() { sed -n "s/^$1=//p" "$out"; }
# The prefix matters: NATS can read a value that starts with a digit as a number.
secret() { printf 'dev_%s' "$(openssl rand -hex 24)"; }

for service in NATS:14222 CLICKHOUSE:19000 POSTGRES:15432; do
  name="${service%:*}"
  port="${name}_PORT"
  add "$port" "${!port:-${service#*:}}"
  add "${name}_USER" siem
  add "${name}_PASSWORD" "$(secret)"
done
add CLICKHOUSE_DB siem
add POSTGRES_DB siem

# Read by the siem binary
add SIEM_NATS_URL "nats://127.0.0.1:$(get NATS_PORT)"
add SIEM_NATS_USER "$(get NATS_USER)"
add SIEM_NATS_PASSWORD "$(get NATS_PASSWORD)"
add SIEM_CLICKHOUSE_ADDR "127.0.0.1:$(get CLICKHOUSE_PORT)"
add SIEM_CLICKHOUSE_DATABASE "$(get CLICKHOUSE_DB)"
add SIEM_CLICKHOUSE_USER "$(get CLICKHOUSE_USER)"
add SIEM_CLICKHOUSE_PASSWORD "$(get CLICKHOUSE_PASSWORD)"
add SIEM_CLICKHOUSE_API_USER siem_api
add SIEM_CLICKHOUSE_API_PASSWORD "$(secret)"
add SIEM_POSTGRES_DSN "postgres://$(get POSTGRES_USER):$(get POSTGRES_PASSWORD)@127.0.0.1:$(get POSTGRES_PORT)/$(get POSTGRES_DB)?sslmode=disable"
add SIEM_GATEWAY_CERT_FILE "$certs/gateway.pem"
add SIEM_GATEWAY_KEY_FILE "$certs/gateway.key"
add SIEM_GATEWAY_CLIENT_CA_FILE "$certs/ca.pem"
add SIEM_GATEWAY_CLIENT_CA_KEY_FILE "$certs/ca.key"
add SIEM_SYSLOG_CERT_FILE "$certs/gateway.pem"
add SIEM_SYSLOG_KEY_FILE "$certs/gateway.key"
add SIEM_API_CERT_FILE "$certs/gateway.pem"
add SIEM_API_KEY_FILE "$certs/gateway.key"

echo "$out: added $added settings"
