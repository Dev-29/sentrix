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
  invariant 1. This lowers throughput; see the measurements under Phase 1.
- **Configuration is JSON plus environment variables.** The standard library covers both.
- **PostgreSQL tables arrive with the phase that uses them.** Phase 0 creates only `agents`.
- **Host ports are 14222, 19000 and 15432,** so the stack doesn't clash with a local PostgreSQL or NATS.

## Phase 1

- **Deviation, approved 2026-12-28: ClickHouse stays on the long-term support line (26.8 LTS)**
  instead of the latest stable release. Regular releases lose security fixes within months, and
  this SIEM stores data long term. Upgrade from one LTS line to the next. Downgrading isn't supported.
- **The gateway publishes each agent batch as one JetStream atomic batch.** JetStream then flushes
  once per batch instead of once per event, still before it acknowledges. This needs NATS's own
  `jetstreamext` module, because the main client doesn't offer it. If a batch contains an event the
  queue already has, JetStream refuses all of it, and the gateway sends the events one by one.
- **ClickHouse flushes an insert to disk before it reports success** (migration 00002). The queue
  deletes events after the insert, so without this a power cut could lose them from both places.
- **A line that isn't valid UTF-8 travels in `raw_base64` instead of `raw`.** JSON can't carry such
  bytes, and raw text must never be altered. An event must have exactly one of the two fields.
- **Implausible event times are replaced and flagged.** The time in the log line is used if it is at
  most 7 days old (29 with `--backfill`) and at most 1 hour ahead of the gateway's clock. Otherwise
  the event gets the agent's collection time, or the gateway's receive time if that is implausible too.
- **The agent's state file holds only bookmarks and quarantined events.** The disk buffer is Phase 2.

### Throughput measured in Phase 1

One agent, one file, everything on one laptop: Intel i7-1255U, 15 GiB RAM, Intel SSDPEKNU010TZ NVMe
SSD. These are short single runs, not the 10-minute load test, which is still to come.

| What | Events per second |
|---|---|
| Queue, one publish per event | 975 to 1,529 |
| Queue, atomic batches of 500 (in use) | 20,823 to 26,813 |
| **End to end, as built** (60,000 events) | **2,126** |
| End to end, proposal below (300,000 events) | 12,711 |

**The build doesn't reach the goal of 5,000 events per second yet.** In a WorkQueue stream, every
acknowledgement deletes one message and flushes that deletion to disk on its own. Acknowledging
5,000 events takes 3.3 to 6 seconds; fetching, parsing and inserting them takes about 0.1 seconds.

**Proposed deviation, not approved:** use Limits retention for `EVENTS`, and after each batch delete
everything up to the point where all events are acknowledged. DiscardNew and the byte limit stay, so
backpressure works as before. Events are still deleted only after ClickHouse has them.
