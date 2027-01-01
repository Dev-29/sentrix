# Sentrix SIEM

Self-hosted SIEM. [docs/SPEC.md](docs/SPEC.md) is the specification: read the current phase
there before starting work. Decisions are in `docs/DECISIONS.md`, ideas in `docs/BACKLOG.md`.

## Working rules

1. **One phase at a time.** Run the acceptance tests, show real output, commit, then stop and wait for approval.
2. **Plan before coding.** Files, interfaces, tests, open questions.
3. **Never fake a result.** No stubbed success, skipped tests or invented numbers. Say what failed or wasn't tested.
4. **Stay in scope.** Nothing from "Out of scope" or a later phase. Put ideas in `docs/BACKLOG.md`.
5. **Record decisions.** Deviating from the spec needs a reason, approval, then an entry in `docs/DECISIONS.md`.
6. **Check library APIs.** Latest stable version, current docs, pinned.
7. **Prefer simple code.** Standard library first. An interface needs two implementations or a test that uses it.
8. **Treat all log content as hostile** in the parser, database, API, UI, notifications and terminal.

## Invariants (each needs an automated test)

1. **Acknowledge only after durable storage.** Gateway: after JetStream acks every event. Processor: after ClickHouse accepts the insert.
2. **Delivery is at least once.** Every consumer is idempotent.
3. **Event IDs are repeatable.** Same bytes from the same file give the same ID.
4. **Identity comes from the certificate.** Never take `agent_id` from the request body.
5. **Raw is never altered.** Keep it even when parsing fails. Truncation of oversized events is flagged.
6. **Nothing is lost silently.** Drops, truncations, parse failures and gaps increment a metric.
7. **Backpressure reaches the source.** ClickHouse down → queue fills → 503 → agent buffers → agent stops reading.
8. **No SQL built from user or rule values.** Bind values. Field names come from the allowlist in `internal/schema`.

## Commands

```sh
make dev-secrets       # write local credentials to deploy/.env (git-ignored), or add missing ones
make dev-certs         # local CA (once) and a new certificate for localhost in deploy/certs (git-ignored)
make up                # start NATS, ClickHouse and PostgreSQL, wait until healthy
make migrate           # apply migrations
make serve             # run the server in the foreground
make down              # stop services, keep data
make build             # web interface, then static binaries in bin/, also the agent for Windows
make build-all         # Linux and Windows builds in dist/
make test              # unit tests with the race detector
make test-integration  # tests against the running services (needs make up)
make fuzz              # fuzz every parser for 60 seconds, all at once (FUZZ_TIME=10s for less)
make lint              # golangci-lint, TypeScript and oxlint
make vuln              # govulncheck and npm audit
make e2e               # real binaries on their own throwaway stack, and the interface in Chromium
make load              # 50 agents, 5,000 lines per second, 10 minutes (LOAD_DURATION=30s for a try), about 13 minutes
make release           # programs, scripts, rules and docs in dist/sentrix-VERSION.tar.gz
make test-install      # install the server and agents on fresh machines under KVM, as docs/OPERATIONS.md says and with difficulties, about 26 minutes (needs pwsh)
make test-atomic       # attacks from Atomic Red Team in an isolated virtual machine, about 4 minutes
make chaos             # 5 runs with random faults for each of files, journald and auditd, 3 at once, about 6 minutes (CHAOS_RUNS=1 for one)
```

## Conventions

- Integration tests use the `integration` build tag and `internal/testenv`, which gives each test its
  own databases and streams. End-to-end tests use the `e2e` tag, chaos tests `chaos`, the load test `load`, all with `test/stack`.
- `make test-install` runs every `sh` block of the chapters it tests in `docs/OPERATIONS.md` and of "Read the log of auditd" and "Watch a web server" in `README.md`, exactly as written. Each threat in
  `docs/THREAT_MODEL.md` needs a test that exists or an accepted risk; `make test` checks that.
- Parser samples and golden files are in `test/testdata/parsers`. After a wanted change, run
  `go test ./internal/processor/parsers -run TestGolden -update` and read the whole diff.
- Every rule in `rules/` has two samples in `test/testdata/rules`: `<rule>.match.ndjson` is all evidence of
  one alert, `<rule>.other.ndjson` causes none. The rule format is in `docs/RULES.md`.
- API routes, their roles and audit names are only in `internal/api/routes.go`. Repeat a new one in `TestEveryRouteWithEveryRole`.
- In `web/`, show log content with the `Text` component, never as HTML. Browser tests are in `web/test`; `SHOTS=<dir>` keeps pictures.
- Wait on conditions with a deadline, never on fixed sleeps. Every bug fix starts with a failing test.
- Never use log values as metric labels, and never write raw log content to the SIEM's own logs.
