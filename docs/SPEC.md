# SIEM build plan

You are Claude Code, building a self-hosted SIEM from an empty repository. This file is the specification. Work through the phases in order and prove each one with its acceptance tests before starting the next.

## 1. Working rules

1. **One phase at a time.** At the end of each phase, run its acceptance tests, show the real output, commit, then stop and wait for approval.
2. **Plan before coding.** Start each phase with a short plan: files to create, interfaces, tests, and any open question.
3. **Never fake a result.** No stubbed success paths, skipped tests or invented benchmark numbers. If something fails or can't be tested here, say so.
4. **Stay in scope.** Do not build items from "Out of scope" or a later phase. Record ideas in `docs/BACKLOG.md`.
5. **Record decisions.** If you need to deviate from this plan, explain why, get approval, then add a short entry to `docs/DECISIONS.md`.
6. **Check library APIs.** Use the latest stable version of each dependency, read its current docs instead of relying on memory, and pin it.
7. **Prefer simple code.** Standard library first. Add an interface only where there are two implementations or a test needs one.
8. **Treat all log content as hostile** at every layer: parser, database, API, UI, notifications and terminal output.

Before Phase 0, create a `CLAUDE.md` of under 60 lines containing these rules, the invariants from section 4, and the common `make` commands. Point it to this file for detail.

## 2. Goal and scope

**Goal:** collect logs from Linux, Windows and network devices, normalise them to one schema, store them searchably, run detection rules, and give an analyst an alert queue to investigate.

**Reference scenario (must work end to end):** an attacker fails SSH login 20 times from one IP within 5 minutes, then succeeds. The SIEM raises exactly one high-severity alert with all 21 events attached as evidence.

**Target size:** single node, up to 50 agents, 30 days of searchable retention. The throughput goal is 5,000 events per second sustained for 10 minutes. Measure it and report the actual figure and hardware.

**Out of scope for v1**
- Remote command execution on agents, in any form
- Automated response (SOAR), machine-learning anomaly detection
- Multi-tenancy, clustering, Kubernetes
- EDR features. Keep the agent's `Input` interface clean so EDR telemetry can be added later.

## 3. Architecture

```text
Linux/Windows agent --mTLS--> gateway --+
Syslog devices ------> syslog listener -+--> NATS JetStream --> processor --> ClickHouse
                                                 |                                |
                                                 +--> dead-letter stream          v
Browser <--> API + UI <--> PostgreSQL <-- alerts <-- detector <-- scheduled queries
```

| Part | Technology | Notes |
|---|---|---|
| Agent and server | Go, `CGO_ENABLED=0` | Two static binaries |
| Agent local state | bbolt | Bookmarks and disk buffer in one transactional file |
| Queue | NATS JetStream | File storage |
| Event storage | ClickHouse | Events only |
| Other state | PostgreSQL | Agents, rules, alerts, users, audit log |
| UI | React, TypeScript, Vite | Built files embedded with `go:embed` |
| Metrics | Prometheus format | `/metrics` on a private listener |
| Local environment | Docker Compose | Ports bound to `127.0.0.1` |

Build a **modular monolith**, not microservices:
- `siem serve --roles=gateway,syslog,processor,detector,api` runs any mix of roles in one process.
- `siem migrate` applies migrations. `siem admin ...` handles tokens, users, search and alerts.
- `siem-agent` is the endpoint binary.

### Repository layout

```text
cmd/siem/              server entry point
cmd/siem-agent/        agent entry point
internal/agent/        input/ buffer/ sender/ enroll/
internal/envelope/     shared wire format and event ID
internal/gateway/      ingest and enrolment HTTP handlers
internal/syslog/       network listeners
internal/queue/        JetStream setup, publish, consume
internal/processor/    pipeline, parsers/, enrich/
internal/schema/       normalised event and field allowlist
internal/store/        clickhouse/ postgres/
internal/detect/       rule loader, compiler, scheduler
internal/alert/        dedupe, lifecycle, notify/
internal/api/          handlers, auth, RBAC, audit
migrations/            clickhouse/ postgres/
rules/                 sigma/ native/
web/                   React app
test/                  e2e/ chaos/ loggen/ testdata/
deploy/                compose file, systemd units
docs/                  DECISIONS, BACKLOG, OPERATIONS, THREAT_MODEL
```

## 4. Invariants

These must stay true in every phase. Each needs at least one automated test.

1. **Acknowledge only after durable storage.** The gateway returns success only after JetStream has acknowledged every event in the batch. The processor acknowledges a message only after ClickHouse accepts the insert.
2. **Delivery is at least once.** Duplicates are expected, so every consumer must be idempotent.
3. **Event IDs are repeatable.** Re-reading the same bytes from the same file produces the same ID.
4. **Identity comes from the certificate.** `agent_id` is taken from the client certificate, never from the request body.
5. **Raw is never altered.** Always keep the original log, even when parsing fails. The only exception is truncating an oversized event, which must be flagged.
6. **Nothing is lost silently.** Every drop, truncation, parse failure and detected gap increments a metric.
7. **Backpressure reaches the source.** ClickHouse down → queue fills → gateway returns 503 → agent buffers → agent stops reading files.
8. **No SQL built from user or rule values.** Values are bound parameters. Field names come from an allowlist.

## 5. Data contracts

### 5.1 Envelope (agent to gateway)

```json
{
  "event_id": "sha256 hex",
  "source_type": "linux.auth",
  "source_id": "/var/log/auth.log",
  "host_name": "web01",
  "timezone": "Asia/Dubai",
  "collected_at": "2026-12-28T16:41:08.120Z",
  "truncated": false,
  "raw": "Dec 28 20:41:07 web01 sshd[811]: Failed password for root from 203.0.113.9 port 52144 ssh2"
}
```

The gateway adds `agent_id` and `received_at`. If the body contains either one, ignore it.

**Event ID for files:** `sha256(agent_id | source_id | generation_id | byte_offset | raw)`, with each part length-prefixed so that fields can't run together.

`generation_id` is a random UUID assigned when the agent first sees a file. Persist it **before** reading any line, so a crash can't produce a different ID for the same data.

### 5.2 Ingest API

`POST /v1/batches` over mTLS. The body is zstd-compressed NDJSON.

| Limit | Value |
|---|---|
| Compressed body | 2 MB |
| Decompressed body | 16 MB, enforced while streaming |
| Events per batch | 1,000 |
| Single raw event | 256 KB (the agent truncates and flags) |

| Response | Meaning | Agent action |
|---|---|---|
| 200 | All events durable | Delete batch from buffer |
| 400, 413 | Malformed or too large | Split and retry. Quarantine a single bad event and count it |
| 401, 403 | Bad or revoked identity | Stop sending, keep buffering, log clearly |
| 429, 503 | Overloaded | Retry with backoff and jitter |

### 5.3 JetStream

- Stream `EVENTS`, subject `events.raw.<source_type>`: file storage, **WorkQueue** retention, **DiscardNew**, and a byte limit. DiscardNew makes a full queue return an error. The DiscardOld policy would silently delete unprocessed logs.
- Set no maximum age on `EVENTS`, because expiry would also lose unprocessed logs.
- Sanitise `source_type` to `[a-z0-9_.]` before using it in a subject.
- Set `Nats-Msg-Id` to `event_id` to remove quick duplicates. This window is short, so it doesn't replace storage-level deduplication.
- Stream `EVENTS_DLQ`: size and age limits, for messages that can't be decoded or that crash the processor. JetStream won't move messages here itself: publish to the DLQ, wait for its acknowledgement, then terminate the original.
- **An infrastructure failure must never send a message to the DLQ.** If ClickHouse is down, NAK with a delay and retry indefinitely.

### 5.4 Normalised event (ClickHouse)

Names follow the Elastic Common Schema, with dots replaced by underscores in columns. The API and rules use the dotted names. `internal/schema` holds the only mapping between the two.

```sql
CREATE TABLE events
(
    event_id             String,
    timestamp            DateTime64(3, 'UTC'),
    collected_at         DateTime64(3, 'UTC'),
    received_at          DateTime64(3, 'UTC'),
    ingested_at          DateTime64(3, 'UTC'),
    timestamp_suspect    Bool DEFAULT false,

    agent_id             LowCardinality(String),
    host_name            LowCardinality(String),
    source_type          LowCardinality(String),
    parse_status         LowCardinality(String),

    event_category       LowCardinality(String),
    event_action         LowCardinality(String),
    event_outcome        LowCardinality(String),
    event_count          UInt32 DEFAULT 1,

    user_name            String,
    source_ip            Nullable(IPv6),
    source_port          Nullable(UInt16),
    destination_ip       Nullable(IPv6),
    destination_port     Nullable(UInt16),

    process_name         String,
    process_pid          Nullable(UInt32),
    process_executable   String,
    process_command_line String,
    process_parent_name  String,

    source_geo_country   LowCardinality(String),
    source_asn           Nullable(UInt32),
    asset_criticality    LowCardinality(String),
    threat_match         Bool DEFAULT false,

    attributes           Map(String, String),
    truncated            Bool DEFAULT false,
    raw                  String CODEC(ZSTD(3)),

    INDEX idx_ingested ingested_at TYPE minmax GRANULARITY 1,
    INDEX idx_source_ip source_ip TYPE bloom_filter GRANULARITY 4,
    INDEX idx_user user_name TYPE bloom_filter GRANULARITY 4,
    INDEX idx_raw raw TYPE tokenbf_v1(32768, 3, 0) GRANULARITY 4
)
ENGINE = ReplacingMergeTree(ingested_at)
PARTITION BY toDate(timestamp)
ORDER BY (source_type, host_name, timestamp, event_id)
TTL toDateTime(timestamp) + INTERVAL 30 DAY DELETE;
```

**Things to get right**
- `ReplacingMergeTree` removes duplicates only during background merges. Detection and counts must deduplicate by `event_id` at query time.
- Timestamps in logs are attacker-controlled. If one is more than 7 days before or 1 hour after `received_at`, use `collected_at` and set `timestamp_suspect`. Otherwise forged dates create endless partitions or are deleted at once by the TTL. Provide an explicit backfill mode that relaxes this.
- Store IPv4 as IPv4-mapped IPv6 and convert it back for display.

### 5.5 PostgreSQL tables

`agents`, `enrolment_tokens` (hashed), `rules`, `rule_state`, `alerts`, `alert_evidence`, `alert_notes`, `suppressions`, `assets`, `threat_indicators`, `users`, `sessions` (hashed), `audit_log`, `notification_outbox`.

## 6. Build phases

### Phase 0: Scaffold

**Build:** the repository layout, both binaries with `version` and config loading, Compose for NATS, ClickHouse and PostgreSQL, migrations, structured logging, a Makefile and CI.

- `make dev-secrets` generates local credentials into a git-ignored file. Commit no default passwords.
- Make targets: `up`, `down`, `migrate`, `build`, `test`, `test-integration`, `lint`, `e2e`, `chaos`.
- CI runs lint, `go test -race`, `govulncheck` and builds for Linux and Windows.

**Accept when**
- [ ] From a clean clone, the documented commands start all services and apply migrations.
- [ ] Running the migrations twice makes no change the second time.
- [ ] Both binaries build with `CGO_ENABLED=0` for Linux and Windows.

### Phase 1: One log, end to end

**Build:** the thinnest full path: agent tails one file → mTLS gateway → JetStream → processor → ClickHouse.

- Create development certificates with a script. Enrolment comes in Phase 3.
- Agent: poll the file, read only complete lines, batch at 1 MB, 500 events or 2 seconds.
- Processor: insert batches of up to 5,000 events or 1 second, then acknowledge.
- Parser: `linux.auth` for sshd failed password, failed password for an invalid user, accepted password and accepted publickey.
- `siem admin search --last 15m --field source.ip=203.0.113.9`

**Accept when**
- [ ] `make e2e` writes sample lines and finds them, correctly parsed, in ClickHouse.
- [ ] A client without a valid certificate is refused.
- [ ] A forged `agent_id` in the body has no effect.
- [ ] An unparseable line is stored with `parse_status=failed` and its raw text.

### Phase 2: Never lose a log

**Build**
- **Disk buffer:** write the batch and advance the file bookmark in the **same bbolt transaction**. Delete the batch only after a 200. Default cap is 500 MB of tracked payload. When it is full, stop reading files.
- **File identity:** track device and inode, generation ID, offset, and a hash of the first N bytes with N stored (N = up to 256). This detects inode reuse.
- **Rotation:** finish the old file before starting the new one. After a restart, find rotated siblings by inode and finish them.
- **Truncation:** if size is below the offset, start a new generation at 0.
- **Retries:** exponential backoff with full jitter, 1 second up to 60 seconds.
- **Heartbeat:** every 30 seconds with version, buffer usage and last event time.

**Known limits to document:** `copytruncate` can lose lines written between its copy and truncate steps. A rotated file that is compressed or deleted before the agent reads it is also lost. Emit a gap metric where this is detectable.

**Accept when**
- [ ] `make chaos` writes 100,000 numbered lines while randomly doing `kill -9` on the agent, stopping the gateway, restarting NATS, stopping ClickHouse and rotating the file by rename.
- [ ] Afterwards, the count of distinct sequence numbers is exactly 100,000 and the count of distinct event IDs is exactly 100,000.
- [ ] It passes 5 consecutive runs, with the random seed printed for each.
- [ ] With the buffer cap reached, the agent stops reading, and then recovers with no loss.

### Phase 3: Agent identity

**Build**
- `siem admin token create --ttl 15m` prints a single-use token and the CA fingerprint.
- The agent verifies the server against that fingerprint, generates its own key, and sends a CSR with the token to a separate enrolment listener. **The private key never leaves the host.**
- The server chooses `agent_id` and ignores names requested in the CSR.
- Certificates last 90 days and renew over mTLS after 60.
- `siem admin agent revoke <id>` takes effect within 30 seconds, including on open connections.
- Run the agent under systemd as a dedicated user in the `adm` group, with a hardened unit file. State files are mode `0600`.

**Accept when**
- [ ] A token works once. Reuse, expiry and two simultaneous uses are all rejected correctly.
- [ ] A wrong CA fingerprint stops enrolment before the token is sent.
- [ ] A revoked agent is blocked within 30 seconds.
- [ ] The agent reads `auth.log` without running as root.

### Phase 4: Parsing and enrichment

**Build**
- A parser registry keyed by `source_type`. Each parser is a pure function: envelope in, normalised event or error out.
- Parsers: full sshd, sudo, su, nginx access and generic JSON.
- **RFC 3164 timestamps** have no year or timezone. Use the envelope timezone and pick the year that puts the timestamp closest to `collected_at`.
- **Repeated messages:** rsyslog may write `message repeated 5 times: [ ... ]`. Parse the inner message and set `event_count = 5`.
- Enrichers: GeoIP and ASN from local MaxMind files supplied by the operator, asset criticality, and threat indicators from CSV. Missing data must not block an event.
- Recover from a panic for each event, and send that event to the DLQ.
- Use only Go's standard `regexp`. It runs in linear time, which avoids ReDoS.

**Accept when**
- [ ] Every parser has golden-file tests built from realistic samples.
- [ ] Every parser has a fuzz test that runs for 60 seconds with no crash.
- [ ] Tests cover 31 December to 1 January, a DST change, IPv6, invalid UTF-8 and embedded newlines.
- [ ] Killing one enricher doesn't stop ingestion.

### Phase 5: Detection engine

**Build two rule formats**

1. **Sigma** for single-event rules. Support a documented subset: field equality, lists, `contains`, `startswith`, `endswith`, `cidr`, `and/or/not`, `1 of`, `all of`. **Reject unsupported features with a clear error.** Never ignore them, because that would change what the rule means.
2. **Native YAML** for threshold and sequence rules:

```yaml
id: 6f1c7f0e-6a55-4d0c-9d0f-0a8f5c1b7e21
title: SSH brute force followed by successful login
level: high
type: sequence
group_by: [source.ip, host.name]
window: 5m
steps:
  - name: failures
    where: { event.category: authentication, event.outcome: failure }
    min_count: 20
  - name: success
    where: { event.category: authentication, event.outcome: success }
    min_count: 1
tags: [attack.credential_access, attack.t1110]
```

**Sequence meaning:** for the same group, the final step occurs, and the earlier step reached its minimum count at or before that moment and within the window. Use event time, not arrival time.

**Scheduler**
- Run every enabled rule once a minute, with limited concurrency and a timeout.
- Use `ingested_at` to find what is new since the last checkpoint, then use `timestamp` to evaluate the window around it. This catches logs that arrive late.
- Overlap runs by 2 minutes. Advance the checkpoint only after the alerts are committed.
- Count with `event_count`, after deduplicating by `event_id`. For example:

```sql
SELECT source_ip, host_name, sum(n) AS failures
FROM
(
    SELECT event_id, source_ip, host_name, any(event_count) AS n
    FROM events
    WHERE event_category = 'authentication'
      AND event_outcome = 'failure'
      AND timestamp BETWEEN {from:DateTime64(3)} AND {to:DateTime64(3)}
    GROUP BY event_id, source_ip, host_name
)
GROUP BY source_ip, host_name
HAVING failures >= {min_count:UInt32};
```

- `siem admin rule test <file> --events <ndjson>` runs a rule against sample data.
- Ship 10 starter rules, each with at least one matching and one non-matching sample.

**Accept when**
- [ ] The reference scenario produces exactly one alert.
- [ ] 19 failures then a success produces none. Success before the failures produces none. Failures from different IPs produce none.
- [ ] Duplicate deliveries don't inflate counts.
- [ ] Events that arrive 10 minutes late still raise the alert.
- [ ] Restarting the detector mid-run creates no duplicate and misses nothing.
- [ ] A rule value containing SQL is treated as plain text.

### Phase 6: Alerts and notifications

**Build**
- **Deduplication:** if an alert for the same rule and group is open and was last seen within 1 hour, add the new evidence to it. Otherwise create a new one.
- **Rescans:** if none of the evidence is new for that rule, do nothing, even if the alert has since been closed.
- **Lifecycle:** `new → investigating → closed`, with a required reason: true positive, false positive or benign.
- **Suppressions** need a rule, a condition, an owner, a reason and an expiry. Record what was suppressed.
- **Risk score:** a simple documented formula from rule level, asset criticality and threat match.
- **Notifications:** Slack and generic webhook, sent from an outbox table with retries. Sign webhooks with HMAC.
- Escape log-derived text in Slack messages. Block webhook targets on private, loopback and link-local addresses, checked after DNS resolution and on redirects, unless allowlisted.
- **Health alerts:** missed heartbeat, silent source, parse failure rate over 5%, growing queue lag.

**Accept when**
- [ ] 500 repeats of one attack within an hour produce one alert and one notification.
- [ ] A Slack outage delays notifications without losing any.
- [ ] Stopping an agent raises a health alert within 2 minutes.
- [ ] A log containing `<!channel>` doesn't ping the Slack channel.

### Phase 7: API and UI

**Build**
- **Auth:** Argon2id passwords, server-side sessions, `HttpOnly`, `Secure` and `SameSite` cookies, CSRF protection, login rate limiting, and TOTP for admins. Create the first admin through the CLI.
- **Roles:** viewer reads, analyst handles alerts, admin manages rules, agents and users. Enforce them on the server for every route.
- **Audit log:** logins, searches, and changes to alerts, rules, users and agents.
- **Search:** structured filters with a time range, not raw SQL. Use cursor pagination.
- Give the API a read-only ClickHouse user with limits on time, memory and rows.
- **Pages:** alert queue, alert detail with evidence timeline, event search, rules, agents, system health.
- Use a strict Content Security Policy and never render log content as HTML. Escape spreadsheet formulas in CSV exports and strip control characters from CLI output.

**Accept when**
- [ ] An analyst can go from an alert to its evidence, and then to all activity from that IP, in 3 clicks or fewer.
- [ ] An automated test checks every route against every role.
- [ ] A log containing `<img src=x onerror=alert(1)>` displays as plain text on every page.
- [ ] A 30-day search returns within limits or fails with a clear message.

### Phase 8: More sources

**Build, in this order, with an approval stop after each**
1. **Syslog:** UDP and TCP on configurable ports, TLS on 6514. Support RFC 3164 and 5424, with both newline and octet-counted framing. Record the real sender IP, and allow only configured source ranges. Map each source to a type and timezone. Count UDP drops where the OS exposes them.
2. **journald:** read `journalctl -o json --after-cursor`, which avoids CGO. Save the cursor in the same transaction as the batch.
3. **Windows:** use the Windows Event Log API with bookmarks for Security, System, PowerShell and Sysmon. Run as a Windows service. Parse logon, process creation, service install and log cleared events.

For journald and Windows, build the event ID from the cursor, or from the channel and record ID, plus a persisted generation ID.

**Accept when**
- [ ] The Phase 2 chaos test passes for journald and Windows, using their own bookmarks.
- [ ] Windows is tested on a real Windows VM. If none is available, report it as untested.
- [ ] Clearing the Windows Security log raises an alert.

### Phase 9: Hardening and release

**Build**
- `docs/THREAT_MODEL.md`: a STRIDE review of each trust boundary, with a test or an accepted risk for each threat.
- `docs/OPERATIONS.md`: install, upgrade, backup, restore, certificate rotation and troubleshooting.
- Load test with `test/loggen`, reporting throughput, end-to-end delay (p50 and p99), memory and disk use per million events.
- Retention: a daily export to Parquet in S3-compatible storage before the TTL deletes data, with verified row counts.
- Detection test: run a documented set of Atomic Red Team tests **only in an isolated VM that the operator owns**. Report caught, missed and why.

**Accept when**
- [ ] A backup restores into a clean environment and passes the end-to-end test.
- [ ] The load test runs for 10 minutes with no loss, and the actual results are recorded.
- [ ] `govulncheck` and the npm audit have no unexplained high-severity findings.
- [ ] A new user can install the SIEM and trigger the reference alert using only the docs.

## 7. Testing standard

| Level | Covers | Command |
|---|---|---|
| Unit | Parsers, rule compiler, event IDs, buffer | `make test` |
| Integration | Real NATS, ClickHouse and PostgreSQL containers | `make test-integration` |
| End to end | Log file to alert | `make e2e` |
| Chaos | Crashes, outages, rotation | `make chaos` |

- Don't mock the databases or queue in integration tests.
- Wait on conditions with a deadline, never on fixed sleeps.
- Every bug fix starts with a failing test.

## 8. Minimum metrics

`agent_buffer_bytes`, `agent_file_gaps_total`, `gateway_events_total`, `gateway_rejected_total{reason}`, `queue_pending`, `processor_events_total{source_type,status}`, `dlq_messages_total`, `ingest_delay_seconds`, `rule_run_seconds`, `rule_failures_total`, `alerts_total{level}`, `notifications_total{status}`

Never use IPs, usernames or other log values as metric labels. Don't write raw log content to the SIEM's own logs, because it may contain secrets and can create a feedback loop if the SIEM collects its own output.

## 9. Definition of done for each phase

1. Every acceptance box is ticked, with command output shown.
2. Lint, unit and integration tests pass with the race detector on.
3. Docs match the behaviour.
4. The work is committed in small, clear commits.
5. The summary lists what was built, what wasn't tested, and known risks.

Then stop and wait for approval.
