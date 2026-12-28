# Sentrix SIEM

A self-hosted SIEM for a single node and up to 50 agents. It is being built in phases, described in
[docs/SPEC.md](docs/SPEC.md). **Status: Phase 0 (scaffold).** It doesn't collect logs yet.

## Quick start

You need Go 1.27 or later, Docker with Compose, GNU Make, OpenSSL and, for `make test`, a C compiler.

```sh
make dev-secrets   # writes random local credentials to deploy/.env
make up            # starts NATS, ClickHouse and PostgreSQL, waits until healthy
make migrate       # creates the tables; safe to run again
```

`make down` stops the services and keeps their data. Run `make help` for the other targets.

The services listen on `127.0.0.1` only: NATS on 14222, ClickHouse on 19000, PostgreSQL on 15432.
To use other ports, set them when you create the credentials:

```sh
POSTGRES_PORT=25432 make dev-secrets
```

The databases keep the passwords they were first started with. If you delete `deploy/.env`, you
must also delete the data volumes. **This erases all stored events:**

```sh
docker compose --env-file deploy/.env -f deploy/compose.yaml down --volumes
```

Run that command before deleting `deploy/.env`, because it reads the file.

## Configuration

`siem` reads an optional JSON file given with `--config`, then `SIEM_*` environment variables, which
win. `siem-agent` reads only its JSON file. Unknown keys are errors.

| File key | Environment variable | Default |
|---|---|---|
| `log_level` | `SIEM_LOG_LEVEL` | `info` |
| `postgres.dsn` | `SIEM_POSTGRES_DSN` | required |
| `clickhouse.addr` | `SIEM_CLICKHOUSE_ADDR` | required |
| `clickhouse.database` | `SIEM_CLICKHOUSE_DATABASE` | required |
| `clickhouse.user` | `SIEM_CLICKHOUSE_USER` | required |
| `clickhouse.password` | `SIEM_CLICKHOUSE_PASSWORD` | empty |

The agent file currently has one key, `log_level`. Check a file with
`siem-agent check-config --config agent.json`.
