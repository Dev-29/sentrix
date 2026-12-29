# Sentrix SIEM

A self-hosted SIEM for a single node and up to 50 agents. It is being built in phases, described in
[docs/SPEC.md](docs/SPEC.md). **Status: Phase 2.** An agent
follows log files through rotation, buffers them on disk and sends them over mTLS to the server,
which parses SSH logins and stores everything searchably. There are no detection rules or UI yet.

## Quick start

You need Go 1.27 or later, Docker with Compose, GNU Make, OpenSSL and, for `make test`, a C compiler.

```sh
make dev-secrets   # writes random local credentials to deploy/.env
make up            # starts NATS, ClickHouse and PostgreSQL, waits until healthy
make migrate       # creates the tables; safe to run again
make dev-certs     # creates a local CA, gateway and agent certificate in deploy/certs
make serve         # runs the server in the foreground
```

In a second terminal, follow a log file with the agent. Replace `/path/to/sentrix`, because paths
in the file must be absolute, and set `timezone` to the zone the log's timestamps are written in:

```sh
cat > /tmp/agent.json <<'JSON'
{
  "server_url": "https://127.0.0.1:8443",
  "ca_file": "/path/to/sentrix/deploy/certs/ca.pem",
  "cert_file": "/path/to/sentrix/deploy/certs/agent.pem",
  "key_file": "/path/to/sentrix/deploy/certs/agent.key",
  "state_dir": "/tmp/siem-agent-state",
  "inputs": [{"path": "/tmp/test-auth.log", "source_type": "linux.auth", "timezone": "UTC"}]
}
JSON
echo "$(date -u '+%b %e %T') web01 sshd[811]: Failed password for root from 203.0.113.9 port 52144 ssh2" > /tmp/test-auth.log
bin/siem-agent run --config /tmp/agent.json
```

Then search for it from a third terminal. An event takes about 3 seconds to arrive.

```sh
set -a; source deploy/.env; set +a
bin/siem admin search --last 15m --field source.ip=203.0.113.9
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
| `metrics_addr` | `SIEM_METRICS_ADDR` | `127.0.0.1:9464` |
| `postgres.dsn` | `SIEM_POSTGRES_DSN` | |
| `clickhouse.addr` | `SIEM_CLICKHOUSE_ADDR` | |
| `clickhouse.database` | `SIEM_CLICKHOUSE_DATABASE` | |
| `clickhouse.user` | `SIEM_CLICKHOUSE_USER` | |
| `clickhouse.password` | `SIEM_CLICKHOUSE_PASSWORD` | |
| `nats.url` | `SIEM_NATS_URL` | |
| `nats.user` | `SIEM_NATS_USER` | |
| `nats.password` | `SIEM_NATS_PASSWORD` | |
| `gateway.addr` | `SIEM_GATEWAY_ADDR` | `127.0.0.1:8443` |
| `gateway.cert_file` | `SIEM_GATEWAY_CERT_FILE` | |
| `gateway.key_file` | `SIEM_GATEWAY_KEY_FILE` | |
| `gateway.client_ca_file` | `SIEM_GATEWAY_CLIENT_CA_FILE` | |

Each command asks only for the settings it needs. The gateway role needs PostgreSQL for agent
heartbeats, but events keep flowing while PostgreSQL is down. The metrics listeners have no authentication, so
keep them on a private address. The agent's is `127.0.0.1:9465` unless its file sets `metrics_addr`.

Check an agent file with `siem-agent check-config --config agent.json`.

## How the agent avoids losing logs

- **Disk buffer.** Events are saved in `agent.db` in the `state_dir` together with the position in the
  log, and deleted only after the server has stored them. `buffer_max_mb` (default 500, at least 4)
  limits the compressed events. When the buffer is full the agent stops reading the logs, and goes on
  once the server accepts events again. The file can be about 3% larger than the limit, and it doesn't
  shrink afterwards: the space is used again.
- **Rotation.** The agent finishes a rotated file before it starts the new one. It recognises files by
  inode and content, so it also finds those that were rotated while it was stopped. New rotated files
  must be in the same directory and be named like `auth.log.1`, `auth.log-20261228` or
  `auth-20261228.log`.
- **First start.** The agent reads the current file from its beginning, and skips files that were
  rotated before.
- **Heartbeat.** Every 30 seconds each agent reports its version, buffer usage and last event time to
  the `agents` table in PostgreSQL.

`make chaos` tests this: it writes 100,000 numbered lines while it kills the agent, stops the gateway
and ClickHouse, restarts NATS and rotates the log, and checks that each line is stored under exactly
one event ID. It does so 5 times, 3 at once, and takes about 3 minutes. `CHAOS_RUNS`, `CHAOS_PARALLEL`,
`CHAOS_SEED` and `CHAOS_LINES` change that.

Watch these agent metrics: `agent_buffer_bytes`, `agent_file_gaps_total` (a log file disappeared or was
truncated before the agent is known to have read all of it), `agent_events_truncated_total` and
`agent_events_quarantined_total`.

## Known limits

- With logrotate's `copytruncate`, lines written between its copy and truncate steps are lost. Prefer
  the default, which renames the file.
- A rotated file that is compressed, deleted or moved to another directory before the agent has read it
  is lost. The agent counts a gap if it knew the file. It can't know about one that was created and
  removed while it was stopped.
- If a log is truncated and then filled again with the same first and last 256 bytes before the agent
  looks, the agent can't tell. Lines with timestamps make this practically impossible.
- Events the server refuses for good are kept in `agent.db` and count towards the buffer limit. There
  is no command to inspect or remove them yet.
- Throughput has only been measured in short runs: about 23,000 events per second on a laptop. The
  10-minute load test is still to come. The figures are in [docs/DECISIONS.md](docs/DECISIONS.md).
- Agent certificates are created by a script until Phase 3 adds enrolment and revocation.
- Only SSH password and public key logins are parsed. Other lines are stored with
  `parse_status=failed` and their original text.
