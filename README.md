# Sentrix SIEM

A self-hosted SIEM for a single node and up to 50 agents. It is being built in phases, described in
[docs/SPEC.md](docs/SPEC.md). **Status: Phase 3.** An agent
enrols with a single-use token, follows log files through rotation, buffers them on disk and sends them
over mTLS to the server, which parses SSH logins and stores everything searchably. There are no
detection rules or UI yet.

## Quick start

You need Go 1.27 or later, Docker with Compose, GNU Make, OpenSSL and, for `make test`, a C compiler.

```sh
make dev-secrets   # writes random local credentials to deploy/.env
make up            # starts NATS, ClickHouse and PostgreSQL, waits until healthy
make migrate       # creates the tables; safe to run again
make dev-certs     # creates a local CA and gateway certificate in deploy/certs
make serve         # runs the server in the foreground
```

In a second terminal, create a token for the agent:

```sh
set -a; source deploy/.env; set +a
bin/siem admin token create --ttl 15m
```

Then enrol the agent with it. Use the fingerprint that was printed, and paste the token when you are
asked for it. Set `timezone` to the zone the log's timestamps are written in:

```sh
cat > /tmp/agent.json <<'JSON'
{
  "server_url": "https://127.0.0.1:8443",
  "state_dir": "/tmp/siem-agent-state",
  "inputs": [{"path": "/tmp/test-auth.log", "source_type": "linux.auth", "timezone": "UTC"}]
}
JSON
bin/siem-agent enroll --config /tmp/agent.json --server https://127.0.0.1:8444 --ca-fingerprint sha256:...
```

Follow a log file:

```sh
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
| `gateway.enrolment_addr` | `SIEM_GATEWAY_ENROLMENT_ADDR` | `127.0.0.1:8444` |
| `gateway.cert_file` | `SIEM_GATEWAY_CERT_FILE` | |
| `gateway.key_file` | `SIEM_GATEWAY_KEY_FILE` | |
| `gateway.client_ca_file` | `SIEM_GATEWAY_CLIENT_CA_FILE` | |
| `gateway.client_ca_key_file` | `SIEM_GATEWAY_CLIENT_CA_KEY_FILE` | |

Each command asks only for the settings it needs. The gateway role needs PostgreSQL for agent
heartbeats, but events keep flowing while PostgreSQL is down. The metrics listeners have no authentication, so
keep them on a private address. The agent's is `127.0.0.1:9465` unless its file sets `metrics_addr`.

Check an agent file with `siem-agent check-config --config agent.json`.

## Agent identity

- **Enrolment.** `siem admin token create` prints a token that enrols one agent, within 15 minutes unless
  you set `--ttl` (at most 24 hours). It also prints the fingerprint of the CA. `siem-agent enroll` connects
  to `gateway.enrolment_addr` and compares the fingerprint before it sends the token. The server chooses
  the agent's ID.
- **State.** The agent keeps its key, its certificate and the CA certificate in `identity.pem` in the
  `state_dir`. The key is created there and never leaves the host. Files in that directory are readable
  only by the agent's user.
- **Renewal.** Certificates last 90 days. The agent replaces its own after 60, without a restart. If it was
  off for so long that the certificate has expired, enrol the host again: stop the agent, delete
  `identity.pem` and use a new token. Buffered events are kept.
- **Revocation.** `siem admin agent revoke <id>` blocks an agent for good, within 30 seconds and also on open
  connections. Its logs stay in its buffer. To find the ID, run
  `siem admin search --field host.name=web01` and look for `agent.id`. While PostgreSQL is down, the gateway
  uses the last list of revoked agents, and it doesn't start without one.

The server needs the CA key to sign certificates. Whoever gets that key can pose as any agent, so protect
the file and keep a copy offline.

## Install the agent on a Linux host

The agent runs under systemd as the user `siem-agent`, not as root. That user is in the group `adm`, which may
read `/var/log/auth.log` on Debian and Ubuntu. Write an `agent.json` as in the quick start, with
`"state_dir": "/var/lib/siem-agent"` and the server's address. Then run this in the repository:

```sh
sudo useradd --system --user-group --no-create-home --shell /usr/sbin/nologin --groups adm siem-agent
sudo install -d -m 0700 -o siem-agent -g siem-agent /var/lib/siem-agent
sudo install -D -m 0755 bin/siem-agent /usr/local/bin/siem-agent
sudo install -D -m 0644 agent.json /etc/siem-agent/agent.json
sudo install -D -m 0644 deploy/siem-agent.service /etc/systemd/system/siem-agent.service
sudo systemctl daemon-reload
```

Create a token on the server, enrol the host as the agent's user, and start the service:

```sh
sudo -u siem-agent siem-agent enroll --config /etc/siem-agent/agent.json \
  --server https://siem.example:8444 --ca-fingerprint sha256:...
sudo systemctl enable --now siem-agent
```

The unit gives the agent no privileges and lets it write only to its state directory. It can't read home
directories. `journalctl -u siem-agent` shows its messages.

`make dev-certs` creates a gateway certificate for `localhost` and `127.0.0.1` only. For agents on other
hosts you need one from the same CA that names the server, and `gateway.addr` and `gateway.enrolment_addr`
must listen on an address they can reach.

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
- There is no command yet that lists agents, replaces the CA or creates a gateway certificate for a real
  host name.
- Only SSH password and public key logins are parsed. Other lines are stored with
  `parse_status=failed` and their original text.
