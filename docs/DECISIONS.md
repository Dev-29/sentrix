# Decisions

Deviations from [SPEC.md](SPEC.md) need approval first and are marked **Deviation**. The rest are
choices the spec leaves open.

## Phase 0 (2026-12-28)

- **goose runs the migrations.** It supports PostgreSQL and ClickHouse with embedded SQL files.
  Only its library is used. `siem migrate` adds a PostgreSQL advisory lock around the whole run,
  because ClickHouse has no lock of its own.
- **No down migrations.** Undoing the first one would delete every event. Restore from a backup instead.
- **JetStream flushes before it acknowledges** (`sync_interval: always`). By default it acknowledges
  up to 2 minutes before flushing, so a power cut could lose acknowledged events and break
  invariant 1. This lowers throughput. Measure it in Phase 1.
- **Configuration is JSON plus environment variables.** The standard library covers both.
- **PostgreSQL tables arrive with the phase that uses them.** Phase 0 creates only `agents`.
- **Host ports are 14222, 19000 and 15432,** so the stack doesn't clash with a local PostgreSQL or NATS.

## Phase 1

- **Deviation, approved 2026-12-28: ClickHouse stays on the long-term support line (26.8 LTS)**
  instead of the latest stable release. Regular releases lose security fixes within months, and
  this SIEM stores data long term. Upgrade from one LTS line to the next. Downgrading isn't supported.
