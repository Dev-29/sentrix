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

- **Deviation, approved 2026-12-29: `EVENTS` uses Limits retention instead of WorkQueue.** The processor
  deletes finished events itself, in one step up to the first event that isn't finished. In a WorkQueue
  stream every acknowledgement deletes one message and flushes that deletion to disk on its own, which
  limited the whole system to about 2,100 events per second. What the spec wants from WorkQueue still
  holds: events are deleted only after ClickHouse has them, and with DiscardNew and the byte limit a full
  queue still refuses new events. The processor also deletes when no events arrive. Otherwise a crash
  just before a deletion could leave the queue full for good.
- **An existing WorkQueue stream isn't converted,** because NATS refuses to change that setting. The server
  then stops with an error. No release used the old setting.

### Throughput

One agent, one file, everything on one laptop: Intel i7-1255U, 15 GiB RAM, Intel SSDPEKNU010TZ NVMe
SSD. These are short single runs. The [10-minute load test](#load-test) with 50 agents is in Phase 9.

| What | Events per second |
|---|---|
| Queue, one publish per event | 975 to 1,529 |
| Queue, atomic batches of 500 (in use) | 20,823 to 26,813 |
| End to end with WorkQueue (60,000 events) | 2,126 in Phase 1, 2,148 in Phase 2 |
| **End to end with Limits, as built** (300,000 events) | **22,495 and 23,864** |

## Phase 2

- **The fingerprint covers the first 256 bytes and the 256 bytes before the bookmark.** The spec asks for
  the first bytes only. Logs that start with a fixed header would then look the same after they were
  truncated and filled again, and lines would be skipped.
- **The agent looks for rotated files in the whole directory every 10 seconds**, not only after a restart.
  This finds files that were created and rotated between two looks, and lines written to an old file
  after the new one had appeared. A new file counts as rotated only if its name is the log's plus a
  number or date. Compressed files are never read.
- **A rotated file is finished once it is quiet for 2 seconds.** The writer keeps using it until it opens
  the new one. A file that is never quiet holds up the new one for at most 10 seconds.
- **After `copytruncate` the agent goes on in the copy** if it recognises it by its content. Otherwise the
  copy would be read as a new file, which would store every line twice. The price: a rotated file the agent
  never saw is skipped if it starts like another one, compared up to 64 KB or the end of the shorter file.
- **Links in the log directory are ignored**, except the configured path itself. Whoever can write to the
  directory could otherwise make the agent send any file it can read.
- **The bookmark of a missing file is kept for 24 hours.** A disk that isn't mounted yet looks like an
  empty directory, and everything would be read again after it appears.
- **An error while reading or saving doesn't stop the agent.** It logs the error and tries again after
  10 seconds, because a full disk or a wrong permission can be fixed while it runs.
- **Quarantined events count towards the buffer limit,** so they can't fill the disk.
- **Heartbeats go to `POST /v1/heartbeat` and into the `agents` table.** The spec doesn't name a place. An
  event batch never waits for PostgreSQL.
- **State files from Phase 1 aren't converted.** An agent with one reads its logs from the beginning
  again, once. No release used that format.

## Phase 3

- **The gateway holds the CA key** and signs agent certificates itself, because it has to renew them. It
  takes only the public key from a request, and only ECDSA P-256. Whoever controls the gateway can create
  agent identities. The threat model in Phase 9 will cover this.
- **The agent's key, certificate and CA certificate are one file, `identity.pem`, in the state directory.** It
  is replaced in one step, so a crash during a renewal can't leave a key without its certificate. The
  settings `ca_file`, `cert_file` and `key_file` are gone. No release had them.
- **The token is read from standard input.** Other users of a host can see the arguments of a process.
- **Tokens last at most 24 hours** and are stored as SHA-256. They have 130 random bits, so a slow hash adds
  nothing. A client isn't told why its token was refused; the server's log says it.
- **A certificate request that can't be signed doesn't use up the token.** If the server's answer is lost,
  the token is used up and an agent without a certificate stays in the table. Create a new token then.
- **Revocation is a list that the gateway reloads from PostgreSQL every 10 seconds** and checks for every
  request, and again after a batch has been read. While PostgreSQL is down the last list stays in use, so
  events keep flowing, but the gateway doesn't start without a list. A revoked agent gets the answer 403
  and its connection is closed.
- **A certificate that the CA has signed is accepted even if the agent isn't in the table,** for example after
  PostgreSQL was restored from an older backup. The alternative would lock out working agents.
- **Expired certificates are also refused on open connections.** TLS checks them only at the start.
- **Agents renew after two thirds of the certificate's lifetime,** which is 60 of 90 days. No certificate
  outlives the CA, so towards the end of the CA's life they get shorter.
- **The systemd unit is tested in a container that runs systemd and rsyslog,** by running the commands from
  the README. The container needs `SYS_ADMIN` for systemd's mounts, but isn't privileged.

## Phase 4

- **One line per login attempt counts.** sshd, PAM and su write several lines about one attempt. Only the one
  with the result gets the outcome `success` or `failure`, the others get `unknown`. The spec's example rule
  counts every authentication failure, and would otherwise count each attempt several times.
- **There is a third `parse_status`, `partial`,** next to the spec's `ok` and `failed`. `auth.log` has many lines from
  other programs. Their time and program are worth keeping, but calling them `ok` would hide that the message
  wasn't understood.
- **A field that the sender could have forged is left out.** For example, a certificate's name can contain a second
  address, and a directory name a second `USER=` for sudo. Where the line doesn't show which one is real, the
  event is `partial`.
- **When the clocks go back, the reading closest to `collected_at` is used.** An agent that catches up after hours
  offline can put a line from the repeated hour one hour off. The line itself doesn't say which one is meant.
- **A repeat count is taken as it is,** up to 4,294,967,295. Whoever can forge it can also write the lines themselves.
- **JSON lines that name a field twice are refused,** also in two spellings such as `user.name` and
  `{"user": {"name"}}`. Programs disagree on which one counts, which attackers use.
- **Assets and threat indicators are imported from CSV into PostgreSQL,** with a command. The spec names both the
  CSV files and the tables. The processor therefore needs PostgreSQL's address, but not a running PostgreSQL.
- **Enrichers work only on data in memory** and load it in the background, so none of them can hold up events.
  GeoIP files are read as a whole and not mapped: if a mapped file is cut short, the process ends.
- **Networks larger than /8 (IPv4) or /16 (IPv6) are refused as indicators.** One `0.0.0.0/0` in a feed would mark
  every event.
- **Sample lines come from real programs** in containers: Debian 13, Ubuntu 18.04 and nginx 1.30, with changed
  addresses, host names and key fingerprints. Only the JSON lines were written by hand.
- **New libraries:** `maxminddb-golang` reads the GeoIP files. `mmdbwriter` and `netipx` create them for tests and
  aren't part of the binaries.

End to end with all of this on, two runs of 300,000 events reached 24,258 and 23,547 events per second on the laptop
described above, the same as before.

## Phase 5

- **SQL finds the events, Go decides.** ClickHouse returns the events around the new ones, without duplicates, and one
  function in Go finds the matches of every kind of rule. It is tested with 20,000 random cases against a plain
  implementation of the definition.
- **Matches of one rule and one group whose times overlap are one alert.** This also makes repeated runs harmless. The
  spec's rule about one hour belongs to the alert lifecycle in Phase 6.
- **A sequence has exactly two steps, and the last one needs one event.** Events with the same time count as before it,
  because `auth.log` often has only seconds. More steps would need another algorithm, and no rule in the spec has them.
- **Native rules skip events that lack a `group_by` field.** Otherwise all events without an address would be one group.
  Sigma rules don't choose their group, so there an empty value is allowed.
- **Sigma matches are grouped by host and source address, at most 5 minutes apart.** Sigma doesn't say what one alert is.
- **Text is compared without case in both formats,** as Sigma requires. The queries use byte functions instead of `LIKE`:
  its `%` doesn't match invalid UTF-8, so one bad byte would hide an attack.
- **Rules use the SIEM's field names, and Sigma's `null` and empty values are refused.** Unknown fields, log sources,
  keys and modifiers are errors.
- **Rules are imported into PostgreSQL by a command,** all or none. The server doesn't read the `rules` folder, so there is one place
  that says which rules run. A new rule starts with events that arrive from then on.
- **A rule that is turned on again skips the time it was off.** Whoever turned it off didn't want those alerts.
- **`siem admin rule test` needs a running ClickHouse.** It sends the sample along with the detector's own queries and stores nothing.
  A second implementation of the conditions in Go could differ from the real one.
- **Limits:** 1,000 events per step in an alert, which then says that there were more, and 1,000 alerts per search of a rule,
  with a metric for the rest. After an outage a rule catches up in steps of 10 minutes and saves each one.
- **The starter rule for plain brute force needs 50 failures,** so that the reference attack with 20 gives exactly one alert with all
  ten rules turned on.
- **New library:** `go.yaml.in/yaml/v4` reads the rules. It is the maintained successor of `gopkg.in/yaml.v3`.

Measured on the laptop described above, with 36 million events, which is 2 hours at 5,000 per second. The number of
CPU cores wasn't limited:

| What | Time |
|---|---|
| One round of all ten starter rules, two runs | 2.1 s and 1.3 s |
| The slowest rule in a round, SSH brute force | 1.9 s and 1.1 s |
| Catching up on all 2 hours after an outage | 59 s |

## Phase 6

- **The hour for joining an alert is measured in the time of the events,** not of the clock on the wall. Late events then join the alert they belong
  to, also when the detector catches up after an outage. If two open alerts are near enough, the nearest one gets them.
- **The lifecycle has no way back.** An alert goes from new to investigating to closed, and can't be reopened or skip a step. New events after
  the closing make a new alert, which nobody can overlook. Each step is a row in `alert_notes`.
- **Names come from `--by`, or from the user who runs the command,** until Phase 7 brings user accounts. They prove nothing.
- **What a suppression holds back is stored as an alert with the status `suppressed`.** That is the record the spec asks for, with all events.
  A suppression counts only if every event of the match fits: otherwise an attacker could hide behind one harmless event.
- **Limits for suppressions:** 365 days, 50 active ones per rule and 50 comparisons each, because they make the rule's query longer. One that can't
  be read any more is ignored and logged, which gives too many alerts instead of too few.
- **The risk score is a sum:** 10, 25, 45, 65 or 80 for the level, up to 20 for the most critical host and 15 for a threat match, at most 100. An alert keeps
  the level it was created with, and its score can only rise.
- **Notifications are repeated until they are accepted,** without a limit, because giving up would lose them. They are sent at least once: after a crash between
  sending and recording, the message comes again with the same `webhook-id`. An answer that refuses only this message (400, 413, 422) lets the others pass; any
  other failure pauses the channel.
- **Redirects aren't followed at all.** The spec asks for a check on redirects. A receiver that moves has to be configured anew, and a signed body never
  goes to a place that nobody configured.
- **Only HTTPS, and no proxy.** An alert says a lot about a network. A proxy would resolve the name itself, so the address couldn't be checked.
- **Webhooks are signed as Standard Webhooks describes** (HMAC-SHA256 over ID, time and body), so receivers can use an existing library.
- **Slack messages are one escaped text block,** marked `verbatim` so that Slack doesn't look for names and links itself. Invisible characters are replaced, and
  each value is cut to 300 characters.
- **Health checks are built-in rules.** Their alerts have the same lifecycle and notifications as others, and each check can be turned off. They can't be
  suppressed, because they look at no events that a condition could describe.
- **An agent counts as stopped after 75 seconds,** two missed heartbeats and some time to spare. Trouble that goes on stays one alert, even if that is closed.
- **A materialized view counts the events of each source** in steps of five minutes, in `source_activity`. The checks would otherwise search all events every 15
  seconds. The parse failure alert also needs at least 10 failed lines, so that one bad line in a small log isn't an alert.
- **There is one Slack channel and one webhook,** set in the configuration and not in the database, because their URLs are secrets.
- **The detector now needs NATS too,** to see how many events wait in the queue.

The view makes storing a batch of 5,000 events 5 to 8 ms slower, which is about 8% (medians of 400 pairs, measured twice). End to end that isn't
visible: four runs of 300,000 events reached 10,700 to 11,100 per second, and four runs of the version before Phase 6 reached 9,700 to 11,500. Another
program used most of the CPU at that time, so these figures can only be compared with each other and not with those of the earlier phases.

## Phase 7

- **The API is part of `siem serve`,** as the role `api`, so `serve` now needs a certificate for it and the ClickHouse user for searches. It only speaks HTTPS and
  listens on `127.0.0.1:8445` by default. There is no HSTS header, because on `localhost` it would also apply to other programs.
- **The web interface is embedded in the binary.** Building it needs Node.js, running it doesn't. Without a build of the interface the Go code still compiles, and the
  server says how to build it.
- **One table lists every route with its lowest role and its name in the audit log** (`internal/api/routes.go`). The multiplexer, the role check, the audit log and the
  test all use it. The test repeats the expected roles, so that a wrong entry in the table fails.
- **CSRF protection is `http.CrossOriginProtection`** from the standard library, together with `SameSite=Strict`. It compares the `Sec-Fetch-Site` and `Origin` headers, so no
  token is needed.
- **The audit entry is written before the action,** and the result afterwards, even if the browser has left. If the entry can't be written, the action is refused. Searches and
  exports are recorded, other reads aren't. A trigger refuses to change or delete entries.
- **The name typed at a failed login isn't stored if there is no such user,** because it could be a mistyped password.
- **Limits for failed logins,** counted in the audit log over 15 minutes: 20 per address (/64 for IPv6), 100 per user, 10 wrong codes per user. The limit per user is high,
  because a low one would let anyone lock out an analyst.
- **Passwords need 15 characters and nothing else,** as NIST SP 800-63B-4 recommends for passwords that can be the only factor. Argon2id runs with 64 MiB, 3 passes and 4 lanes (RFC 9106).
- **Others never choose a user's password.** A new or reset user gets a random one, shown once, that must be changed. Admins can do nothing else before they have set up codes.
- **An admin can't change their own user,** so that the last admin can't lock themselves out by mistake. The command line can.
- **Users can't be deleted, only disabled,** because alerts and the audit log mention them.
- **TOTP secrets are readable in PostgreSQL.** The server needs them to check codes, and a key next to the database would protect little. The threat model in Phase 9 will cover this.
- **Sessions last 12 hours, or 1 hour without use.** The role is read with every request. Only a visible page refreshes itself, so a forgotten tab in the background logs out.
- **Analysts may add and end suppressions.** The spec gives rules to admins and alerts to analysts, and doesn't mention suppressions. They are a part of handling alerts, each needs a reason
  and an end, and the audit log has them.
- **A search runs in steps from the newest events backwards:** one hour, then four times as much each time. It ends when a page is full or after 20 seconds, and then
  returns what it has with the place to continue. If even the first step is too much, it fails with a message that says how to narrow it. The database has its own limits of 25 seconds, 2 GB and
  a billion rows, which the API's user can't change.
- **The server opens at most 20 connections to PostgreSQL,** which accepts 100. Without a limit, 150 logins at the same time took them all, also from the gateway
  and the detector. Now requests wait for their turn.
- **`is` is case-sensitive, the other text comparisons aren't.** Only an exact comparison can use the indexes.
- **Relative time ranges end one day in the future,** so that events of hosts whose clocks are ahead don't disappear.
- **CSV exports stop at 10,000 events or 50 MB** and say so. Cells that a spreadsheet could take for a formula start with a tab, as OWASP recommends.
- **The address in the audit log is the one that connected.** `X-Forwarded-For` is ignored, because anyone can send it. Behind a proxy all users therefore look the same.
- **The interface has no state library and no router library.** React's text nodes are the only way in which log content reaches the page, a linter forbids the other one, and the Content Security Policy
  (`default-src 'none'`, with Trusted Types) would stop it too. Invisible and direction-changing characters are shown as codes.

Searches of 30 days through the API, with 50 million events (4.5 GB on disk) on the development laptop, where other programs were using 2 to 4 of 12 cores:

| Search | Time |
|---|---|
| no filter | 0.15 to 0.2 s |
| one user of 5,000 | 0.3 to 0.5 s |
| an address with 20 events | 1.3 s, then 0.33 s |
| an address that never came | 0.09 s |
| an attribute that no event has | 1.1 s |
| a network that no event is from | 1.3 s |
| a text that no event has, which reads everything | 2.7 s |
| export of 10,000 events | 1.8 s |

## Phase 8: syslog

- **Syslog is a role of its own,** `syslog`, and one of the default roles. Without `syslog.sources` it does nothing and says so. If it is the only role, that is an error.
- **Events from syslog have the agent ID `syslog`.** They have no agent, and real ones have a UUID that the server chooses. The checks for silent sources and for lines that can't be
  parsed work for them without a change.
- **`host.name` is the configured name or the sender's address,** never the name in the message, because anyone who may send could then pose as another host. The claimed name is kept
  in `log.syslog.hostname`. Behind a relay, all hosts therefore have the relay's name for now.
- **The sender's address travels next to the envelope, not in it,** and becomes `log.source.address`. A message or an agent can't set that attribute.
- **The event ID is random.** The spec asks for IDs that are the same for the same bytes in the same file, but a network message has no place that would tell a repetition from a second
  message with the same text. The ID is made once at reception, so repeated attempts to queue it are still recognised.
- **Memory holds what isn't in NATS yet,** at most 32 MB for each transport, so that none can block another. TCP and TLS senders wait when theirs is full, UDP drops and counts. Writing to disk first
  would survive a crash, but neither UDP nor TCP senders would know what had arrived, so messages would be lost anyway.
- **Plain UDP and TCP are off by default,** because anyone on the way can read and change them. TLS needs version 1.2, not 1.3 as for agents, because many devices don't have it yet.
- **TLS senders need no certificate of their own.** The spec asks only for allowed networks, and TCP makes sure that the address is real.
- **The first message decides how a connection separates its messages,** by length or by newline. Deciding again for every message would let a line that starts with a number swallow the ones after
  it. A NUL also ends a message, because Python's logging module sends one instead of a newline.
- **Limits:** 256 KB per message as for agents, the rest is cut and flagged. 1,000 connections, 100 per sender, 10 seconds for a TLS handshake.
  In the worst case, all connections hold an unfinished message, which takes about 270 MB.
- **The parser for a source gets the message without the syslog header.** If it doesn't understand the message, the event is stored as `partial` with what the header says, not as `failed`.
- **Warnings about senders are logged once a minute for each reason,** because the sender decides how often they happen. The metrics count all of them, without addresses.
- **rsyslog over TLS loses a message at each restart of the server.** Tested with rsyslog 8.2504 and 8 restarts each: with its OpenSSL and its GnuTLS driver, the first message after
  the server closed the connection was lost and the next one sent twice. The drivers don't notice the end of the connection, even if the server announces it as TLS wants. Over plain TCP
  nothing was lost. The README still recommends TLS, because reading and changing logs on the way is worse, and the agent before both.

Measured on the development laptop, from the network into the queue, with messages of 100 bytes: 44,000 per second over one TCP connection. Over UDP, 5 seconds each at 5,000 to 40,000 per
second arrived completely. At 80,000 per second a third was dropped, all of it counted. Behind the queue, the processor is the limit, as before.

## Phase 8: journald

- **`--cursor` instead of `--after-cursor`.** The spec names the second. With the first, journalctl prints the last collected entry again. If another one comes first, that entry was deleted,
  and maybe others that the agent never read. After `--after-cursor` the output looks the same in both cases, so the loss would be silent.
- **`--merge` and a filter for this machine.** `--follow` alone reads only the current boot, and `--boot=all` doesn't change that (tested with journalctl 257). Entries from just before a reboot
  would be lost. It also wants the boot ID, which the sandbox of the unit hides. `--merge` avoids both, but would add the journals of other machines that are stored on the host.
- **Gaps are found by journald's own numbers,** which are part of the cursor. That also shows entries that were deleted while the agent waited for room in its buffer.
  In 53,000 entries on a desktop computer and in all chaos runs there was no false one.
- **The event ID comes from the agent, the source, the generation and the cursor.** The raw text isn't part of it, unlike for files. The generation is made at the first start and saved
  with the cursor. If the state directory is lost, the last 24 hours come again with new IDs.
- **The agent sorts the fields of an entry,** the shortest first. journalctl prints them in another order each time, so the same entry would have a different raw text after a restart. The
  values stay as they were printed. If an entry is too long, the sorting makes sure that only its longest fields are cut. Any user can write an entry of 32 MB, so the agent
  reads them in pieces and needs little memory.
- **The first start goes back 24 hours.** A journal can hold months, and rules over old entries would raise old alerts. That time is saved before the first entry is read.
- **Only entries from the right program count as logins.** With `_TRANSPORT`, `_UID` and `_EXE`, which journald writes itself, the parser checks that an entry is from root, or from sshd, sudo, su or
  polkit in a system directory. If journald doesn't know the program because the process had already ended, the entry doesn't count. That was the case for both forgeries that were
  tried with `logger`, but for none of 297 entries of real `sudo` and `su` processes under heavy load.
- **One input reads everything.** There is no filter for units yet, and the agent's own messages are collected too. It never logs text from entries and logs little, so this can't grow into a loop.

Measured on the development laptop, in a container with systemd 257: 200,000 entries from journalctl into the disk buffer at 18,000 per second. An entry of 20 MB from an ordinary user was cut to 256 KB with its
message intact, and the agent needed less than 30 MB of memory.

## Phase 8: Windows

- **Not tested on a real Windows in this phase.** [After 1.0.0](#after-100) has the first test on one. There was none, so acceptance points 1 and 2 are open for Windows. What was done instead:
  - The logic around the bookmarks (gaps, a cleared or replaced channel, the first start) has unit tests with a stand-in for the event log, which run everywhere.
  - The Windows program ran under Wine 10 in a container: enrolment, following and rotating a log file, starting and stopping as a service, and the exit code that makes Windows restart it.
    One line had to be changed for that, because Wine runs services in another session than Windows does.
  - Wine has no event log. The calls to it were tested with an imitation of `wevtapi.dll`, written after Microsoft's documentation. With it, the chaos test passed 6 out of 6 times: 100,000 events each, 67 kills of the agent in total,
    and the oldest events dropped from the channel 45 times. Each event was stored once, under one ID, and no gap was reported.
  - The install script ran in PowerShell 7 on Linux with stand-ins for the Windows commands, so only its order and its quoting are tested.

  All this can't show whether Windows behaves as its documentation says, nor whether the rights of the account are enough.
- **Position in a channel:** the bookmark of Windows, and with it the number (`EventRecordID`) and the time of the last event. The bookmark alone isn't enough: if the channel's file was deleted, the new
  file can have another event with the same number. So the agent looks up the last event at each start and compares the time.
- **The event ID comes from the agent, the channel, the generation and the number.** A new generation starts when the numbers do. Clearing a channel doesn't restart them, as Microsoft's
  example of event 1102 shows with the number 1087729.
- **Gaps are found by the numbers.** An event that Windows can't render is left out and counts as one, because trying again would stop the channel forever.
- **The bookmark is strict.** If its event disappears between the check and the subscription, Windows reports an error and the agent checks again, instead of starting somewhere near.
- **journald and the event log share the code** for batches, bookmarks and the full buffer. An error that stays the same is now logged once an hour for both, not every 10 seconds, because a channel such as Sysmon's
  can be missing forever.
- **One input for each channel,** without a filter. ForwardedEvents is refused.
- **Raw is the XML that Windows renders,** in UTF-8. The text of the Event Viewer isn't collected: it depends on the language of the host and can be made from the values.
- **The parser replaces characters that XML forbids.** Other collectors had to do the same, because Windows leaves them in. A failed login with such a character in the user name would otherwise be unreadable. `raw` keeps them.
- **Provider, channel and ID decide what an event is.** Any program can write to Application with the name of another provider.
- **`log_cleared` has the category `configuration`,** as have installed services. The rule "Windows event log cleared" needs one event and covers all channels, not only Security, because clearing
  one of the others hides as much.
- **"SSH brute force followed by successful login" is now "Brute force followed by successful login".** The rule never looked at the program, so it also finds this on Windows. Its ID stays.
- **The service has an account of its own,** `NT SERVICE\siem-agent`, in the group Event Log Readers, instead of LocalSystem. The install script refuses a state directory that exists already,
  because any user can create one in `C:\ProgramData`, and allows only the one that it protects.
- **`golang.org/x/sys` is now a direct dependency.** It was there already for other libraries. It has the functions for services, but none to read the event log, so the agent calls `wevtapi.dll` itself.

Measured on the development laptop: the parser takes 59 µs for a login with 27 values, which is 17,000 events per second on one core.

## Phase 9

- **The stored event ID also depends on the agent and the line.** It is the hash of the agent's ID, the ID that the agent sent, and the raw line. ClickHouse keeps only the newest
  of the events with the same ID, and an agent chooses its IDs. So an intruder with an agent's key could have replaced stored events, such as the login that let them in. Now a changed line is stored next to the original. The ID that the agent makes is still
  the one from the spec, and the same bytes still get the same ID. If an event is sent once before and once after the upgrade, because the answer got lost, it is stored twice.
- **An agent can have 4 batches in progress, of 32 for all.** Otherwise one agent that sends slowly could have kept all others out.
- **A batch waits up to 5 seconds for a free place,** in the order of arrival. Before, the gateway refused it at once, and the agent came back after up to a minute, when others with a backlog had taken every free place again.
  In the load test, a slow minute of the disk grew into 2 minutes of delay for some agents that way.
- **The server is a systemd service, its databases stay in containers.** The spec asks for one binary, and the databases' own images are the simplest way to pin their versions. `install-server.sh` also upgrades.
- **A backup is one directory with everything,** also the keys and passwords, because without them it is worth nothing. It isn't encrypted, because the key would have to be on the same host. OPERATIONS.md shows how to encrypt it before it leaves the server.
  Events are copied in ClickHouse's own format, not by its `BACKUP` command, which needs a directory that the server can write to and can't be read without a server.
- **The archive runs in the role `detector`,** which exists once and already does the work that isn't about single events. ClickHouse writes the files itself, so the events don't pass through the server.
- **A day is archived two hours after its end, and again if more events of it arrive.** Two days before the end of the 30 days there would be little time to repair a storage that fails. A copy is replaced only by one with at least as many events.
- **`archive.url` may start with `http://`,** with a warning, for storage on the same host or in a protected network.
- **The Parquet files have groups of 100,000 events,** not of a million. ClickHouse keeps a whole group in memory: 1.8 GB became 0.6 GB for a day of 10 million events, and the files got 3% larger.
- **There are two new health alerts,** for days that can't be archived and for certificates that end within 30 days. Without the second one, all agents would stop a year after the installation.
- **ClickHouse's logs about itself are limited** to one week of queries and parts. By default they took about 1 GB a day without a single event.
- **The tests use the Versity S3 gateway as storage.** MinIO's repository was archived in April 2026.
- **The installation, the backup, the certificates and the restore are tested on whole virtual machines** with the commands from OPERATIONS.md, so that the text and the scripts can't drift apart. This needs KVM.
- **Sigma rules for Linux also find events from the journal.** They had only looked at `linux.auth`, so the rules about `sudo` never raised an alert on a host whose agent reads the journal. The tests with Atomic Red Team showed it.
  The type `syslog` stays out, because it stands for devices of any kind. Linux hosts that send syslog get the type `linux.auth` in the settings.
- **The results of Atomic Red Team are written down as they are.** The rules weren't changed to catch more of these tests, so that the figure says something about attacks that nobody prepared for. What was missed is in RULES.md, and ideas are in BACKLOG.md.
- **The threat model names a test or an accepted risk for each threat,** and a test checks that these tests exist. It can't check that they prove enough.

### Load test

`make load` on one laptop, with the 50 agents: Intel i7-1255U (10 cores), 15 GiB RAM, Intel SSDPEKNU010TZ NVMe SSD (QLC, 77% full) with ext4, Kali Linux with kernel 7.3. Each run had 50 agents and 5,000 lines per second for 10 minutes.

| Run | Lost, twice | Attacks, alerts | Written until stored: p50, p99, longest | All stored after the end | |
|---|---|---|---|---|---|
| 1 | 0, 0 | 10, 10 | 1.96 s, 4.4 s, 23 s | 3.5 s | before the changes to the event ID and the places; other programs were running |
| 2 | 0, 0 | 13, 13 | 2.14 s, 71 s, 127 s | 3.3 s | 739 batches were refused as busy |
| 3 | 0, 0 | 13, 13 | 2.01 s, 39 s, 43 s | 18.4 s | batches wait for a place. **The test failed,** because the server was more than 10 s behind |
| 4 | 0, 0 | 13, 13 | 2.17 s, 39 s, 43 s | 3.3 s | the same code, passed. Without minutes 6 and 7, p99 was 3.1 to 4.5 s |

In run 4 the disk was watched. For about a minute its writes took 2 to 20 ms instead of 0.3 ms, while the amount written halved, and no other program was busy. So this is the SSD itself, probably when its fast cache is full.
A large merge in ClickHouse was the first suspicion, but one of 350 MB delayed flushes by 60 ms at most. At 20,000 lines per second for 40 seconds, the server stored 9,863 (before) and 9,278 (after the change) events per second and lost none.
With 5,000 lines per second, 37 MB/s went to the disk, and 16 MB/s with 500. The programs account for less than half of that. The rest is probably the journal of ext4, which every flush writes to.

## After 1.0.0

- **Two rules for what Atomic Red Team had shown to be missing:** wrong passwords of `sudo`, and reading `/etc/shadow`. RULES.md keeps the result from before next to the new one, because rules that were written for a test say little about other attacks.
- **Three refused commands in 10 minutes are enough for the first rule.** One line in the log stands for up to three wrong passwords, so this is similar to the five failures of `su`. It doesn't wait for a success, because whoever guesses may give up.
- **`ls` and `stat` don't count as reading `/etc/shadow`,** but only from `/bin` and `/usr/bin`, so that a program can't hide behind the name.
- **The licences of the libraries are collected for each release** by `scripts/notices.sh`, from the directories that the build reads. So they always fit the versions, and a library without a licence stops the release. Only Go's own licence is a copy in the repository, because Debian's Go comes without it.
- **First test on a real Windows,** on 30 December 2026: version 1.1.1 on a laptop with Windows 11 (build 26300) and Windows PowerShell 5.1, over Wi-Fi.
  - The install script stopped at once, because Windows PowerShell 5.1 leaves `$PSScriptRoot` empty in the defaults of parameters if a script is started with `-File`. PowerShell 7, which
    was used for the tests before, doesn't. With the two paths given as parameters it worked. The script now sets them later; that version hasn't run on a real Windows yet.
  - The rights of the service's account are enough for the channels Security, System, Windows PowerShell and PowerShell/Operational.
  - 6,256 events arrived in the first minutes, each once and without a gap in the numbers of any channel, also across a restart of Windows. The service started again by itself.
  - Before the restart, 95% of the events were stored within 2.8 seconds after the agent had read them.
  - Clearing a channel made for the test raised the alert "Windows event log cleared" after 40 seconds.
  - Six events of an audio driver are `partial`, because they have several values with the same name. `raw` has all of them.
  - Still open: the chaos test, clearing the Security channel itself, a brute force, Sysmon, following log files, Windows 10 and Windows Server.
- **If a part of the server fails during the start, its error is the one shown.** Before, a port in use could appear as "context canceled", from another part that was still starting.
- **`install.sh` asks three questions and does the rest,** so that a server needs one command. It looks for everything that could be missing before it changes anything. `install-server.sh` stays for the restore and for scripts.
- **The installation asks whether other computers may open the web interface,** and suggests no answer. Before, it was always closed and needed a tunnel. Open, everyone in the network reaches its login page, and browsers warn
  about the certificate. So the installation prints its fingerprint.
- **Docker is installed only on Debian 13,** because nothing else was tested. On other systems the installation goes on if Docker is there already, with a note.
- **The programs for agents are kept on the server** in `/usr/local/lib/siem/agents`, for the packages that the web interface offers. The scripts in a package are built into the server, so they always fit its version.
- **The page "Agents" leads through adding a computer,** from a package for Linux or Windows to the agent's first report. Before, each host needed twelve commands, one of them with the settings to adapt.
- **The token isn't in the package.** One package is then enough for all computers, a copy of it is worth nothing to anyone, and every new agent still needs a decision by an admin. The price is that someone has to type or paste it.
- **The address in a package comes from the server's certificate,** and the ports from the gateway's settings, so there is no new setting. If the gateway listens only on the server itself, the package is for this computer, and the page says so.
- **`siem-agent enroll` asks again if the server refuses the token,** also when it is started by hand. Other errors still end it, because another token wouldn't help.
- **Running a package again updates the agent.** It keeps the settings and the identity. It changes the server's address only while the agent has no identity, which means that an earlier try failed. An agent that works isn't moved to another server by accident.
- **`siem-admin` reads `siem.json` too,** which it names in `SIEM_CONFIG`. Before, it saw only the credentials in `siem.env`, and would have made packages for a gateway that listens only on the server itself.
- **Installing an agent no longer raises an alert by itself.** The steps by hand ran `sudo useradd`, which the rule "Account or access changed with sudo" reports. The package creates the user inside its script, and `sudo` logs only the script.
- **The package for Windows was tested on the same laptop** with Windows 11, also on 30 December 2026.
  - Windows warned before it started `Install.cmd`, and "Run anyway" went on.
  - Over the agent 1.1.1 that was installed by hand, it said "Updated" and asked for no token. That agent couldn't connect afterwards, because the server had got another address and an update keeps the settings. So nothing shows yet that an updated agent goes on sending on Windows.
  - After the agent was removed, the package installed it again. The first token was wrong, the same window asked again, and the page said that the laptop has joined.
  - 8,613 events arrived at first, without a gap in the numbers of the four channels. Six were `partial`, as in the first test.
  - The Wi-Fi was bad: at times, two thirds of the data to the laptop had to be sent again. A download took too long, but the agent enrolled and delivered.
  - What was open after the first test still is, and so is a computer where a group policy forbids scripts.
- **Packages aren't signed.** That needs a certificate that is paid for, and Windows would still warn at first. The checksum is in the audit log.
- **The web interface has a new design,** which the owner of the project made and gave as an HTML file with pictures. Its colours, fonts, icons, sizes and sentences are taken over. The pages show what the server knows, so these things differ from the pictures:
  - An alert can only be closed after someone has started to investigate it, as before. A new alert therefore has only "Start investigating".
  - "Close as" starts empty. In the design it starts with "Benign", and one click too many would then have closed a real attack.
  - The coverage by attack stage comes from the tags in the rules. A rule about two stages counts for both, so the numbers are higher than in the pictures.
  - The raw line is shown exactly as it arrived, not with line breaks added.
  - The first step under "Watch another host" is the package and not the token, because the installation asks for the token.
  - Audit entries of something that failed say "tried to".
- **Dark is the default for everyone,** also if the system is set to light, because the design is made for it. The light colours are a choice on the page "Account". The browser keeps it, not the server.
- **Four routes were added, all for reading and for every role:** `/api/status`, `/api/overview`, `/api/activity` and `/api/account/activity`. The last one has only what the user did, because the audit log is for admins. The alerts and
  the numbers of events are separate, so that the alerts are still there if ClickHouse isn't.
- **The counts of each source are kept for 31 days** instead of 8, in `source_activity`, for the chart of 30 days. After an upgrade, that chart is complete only after a month.
- **A search also counts:** how many events there are, when they happened, and the most frequent values of nine fields. It has 3 seconds and the same limits as the search itself. If that isn't enough, the events are shown without a chart, and the page says why.
  The most frequent values are estimated by ClickHouse, which keeps 1,000 candidates for each field.
- **The fonts Instrument Sans and Commit Mono and the icons of Lucide are new packages** and a part of the binary. The browser still loads nothing from elsewhere: the Content Security Policy got `font-src 'self'`, and nothing else was relaxed.
- **An agent finds its server again after the server's address has changed.** Until now it knew one address, so a change of the Wi-Fi cut it off until someone edited its settings. The owner of the project wanted that an agent, once installed, never needs that.
  - Only when it can't reach the server, it sends a broadcast over UDP to the port that it tried over TCP. The server answers, and the agent connects to where the answer came from.
  - The answer isn't trusted. The certificate must still come from the agent's CA, for the name or address in `server_url`. So nothing about the server's identity was relaxed, and existing certificates and settings work as they are.
  - There is no setting for it. The server answers if the gateway listens on all addresses, which is what `install.sh` sets up. It now also has the ports 8443 and 8444 open over UDP.
  - The agent keeps the new address in memory only. After a restart it tries the old one first and then searches again, which takes some seconds.
  - mDNS would have been the standard for this, but it needs a library or a service on both sides, and it announces the server to everyone.
  - It doesn't work between different networks, and not over IPv6. A name in the DNS is the answer there.
  - Tested on 31 December 2026 with a server and two agents in virtual machines, Debian 13 and Ubuntu 26.04, which moved to another network while they were connected: both agents sent again after 30 seconds.
  - Also on 31 December 2026, the laptop with Windows 11 was updated with the package, more than twelve hours after its last event had arrived. Its settings still had the server's old address, and it found the new one by itself. It kept its identity,
    and 2,857 events arrived without a gap in the numbers of the four channels. Then both changed
    the Wi-Fi while everything was running: the laptop's events arrived again 99 seconds after the server had joined the new network, also without a gap. When the laptop itself had joined it isn't known.
- **A new certificate for the server keeps the names of the old one,** because agents check for the one they were installed with. Before, `certs.sh` dropped every name that wasn't given again, and would have locked these agents out.
- **An agent gives up a silent connection after 30 seconds.** When a computer changes its network, nobody closes the old connection, and the agent could wait for it for many minutes.
- **The agent's service on Linux may also use `AF_NETLINK`,** to learn in which networks it can search. It is a way to ask the kernel, and without privileges it can't change anything.
- **A rule for linPEAS looks for one of its habits,** because the owner of the project ran it and got no alert: it lists the cron jobs of the user twice within half a second. In the events of that computer, more than 54,000, nothing else did that.
  - The first version of the rule looked for a list of the cron jobs and then a refused `sudo -l`. It missed the second run, most likely because `sudo` still remembered the password. `sudo` 1.9.16 logs `sudo -l` only if it refuses.
  - More would need the log of auditd.
- **The agent also reads the log of auditd,** because linPEAS mostly reads files, and nothing else logs that. It reads `/var/log/audit/audit.log` and not the journal: journald can collect these events too, but that is turned off on Debian,
  can't be turned on while journald runs, and would fill the journal with them.
  - **The agent joins the lines of one event.** The kernel writes several about one action. On a busy virtual machine, 1,628 of 35,232 lines came after a line of another event, up to 90 lines later, so joining only neighbours would tear events apart, and the server can't join them,
    because it handles each event by itself. The agent holds lines back until no event lacks its last line, for 2 seconds or 400 lines at most, and never saves a bookmark in between. If an event is torn apart nevertheless, no line is lost, and both parts have the same `audit.id`.
  - **The rules for the kernel record little.** A first version recorded every refused file and every program: 168,263 lines within minutes, and the older log was overwritten. Now a minute without work leaves none, and one run of linPEAS 91 refused tries, and 429 runs of `systemctl`.
    Commands that run as root aren't recorded either, by decision of the owner of the project: installing one package already led to more than 1,000 lines.
  - **`systemctl` is the exception.** `systemctl stop auditd` looks exactly like a shutdown in the log. Only the start of `systemctl` itself shows the difference, so that a normal shutdown causes no alert.
  - **Logins in this log don't count for the rules,** because `auth.log` or the journal has them too. For SSH with a key, `USER_LOGIN` even says that it failed, although it worked.
  - **The package manager is left out by its programs:** `dpkg`, `rpm`, `snapd`, and the two that `dpkg` uses for services. Someone who is root can pretend to be one of them.
  - **The rules cost little.** On a virtual machine with Debian 13, a system call took 0.16 instead of 0.10 µs, and opening and closing a file 1.3 instead of 1.0 µs. For starting a program, no difference could be measured.
  - The rules are made for 64 bits and for 32 bits, because every program can use both kinds of system calls on x86-64.
  - `audit-rules.sh` prints the rules instead of being a fixed file: auditd refuses a rule for a folder that doesn't exist and then loads none of the following ones, and there is no pattern for the folders of all users.
  - On 31 December 2026, the owner of the project ran linPEAS once more, on the Kali Linux where it had stayed unseen: 88 refused tries in 6 minutes, and the alert came 23 seconds after the 20th. "Search for ways to become root" came too.
    All 10,324 lines of auditd from that time were stored exactly once. linPEAS started `systemctl` 1,184 times within a minute there, much more often than in the virtual machine.
- **The package for Linux sets up auditd with the option `--audit`,** and only with it, by decision of the owner of the project, because it installs a package and records what people do on the computer. The page "Agents" has a choice that adds the option to the command.
  There is still one package for all computers.
  - **Nothing that belongs to auditd already is changed:** no other file with rules, not its settings, and not the rules that were loaded by hand. So the script adds its own rules with `auditctl -R`. `augenrules --load`, which the README told people to run before, drops those that were loaded by hand.
    So does `systemctl start auditd` while auditd is already running, which a test noticed.
  - **The agent comes first.** If auditd can't be set up, the agent runs without it, the script says why, and ends with an error. The next try goes on there.
  - **It ends with a test of the whole way:** it starts `systemctl`, and looks as the user of the agent whether that is in the log. Only then is the log added to the agent's settings.
  - **The first installation raises no alert.** systemd loads the rules, as it does when the computer starts, and the rule "auditd stopped or its rules changed" leaves that out. Every later change raises one, also by the same script. Someone who is root can load rules in this way too, without an alert.
    To turn off the recording like this does raise one.
  - **An update no longer writes the file of the agent's service again if it is the same.** With auditd, every update would have raised the alert "Cron jobs, services, accounts or SSH access changed".
  - **What was running before auditd isn't recorded,** only the programs that it starts from then on. This was tried out on Debian 13. The installation says so and advises a restart, but doesn't do one.
  - **Rules of others come first.** The kernel gives an event only the key of the first rule that fits, which was tried out: with a rule for every start of a program before ours, the keys of Sentrix were missing. To load ours first would take the events away from the others. So the script says that there are other rules, and the README what that means.
  - **It doesn't work in a container,** because auditd belongs to the kernel of the host. The script refuses the option there before it changes anything.
  - **Tested** on 31 December 2026 on three fresh machines, two with Debian 13 and one with Ubuntu 26.04: at once, at the second try after the network had failed, and next to rules that were there before. The installation, updates, installing and removing nginx, and a restart raised no alert.
    Four attacks raised the four alerts on each machine. The same command then repaired what the attacks had broken. All lines of auditd were stored exactly once. It wasn't tried on a system without `apt-get`.
- **Eight rules for Windows, and the log of Microsoft Defender.** The owner of the project ran winPEAS on a laptop with Windows 11, and Sentrix raised no alert. They approved a plan with three parts; this is the first, which changes no setting of Windows. The other two are better logging as an option of the package, and Sysmon.
  - **Rules can count different values** with `distinct`. winPEAS asks for the members of 18 local groups. The number of events alone doesn't show that, because other programs ask for the same one or two groups again and again.
  - **The rules were run on all 25,521 events that the laptop had sent** from 28 to 31 December 2026. Two of them raise one alert each, both for the two runs of winPEAS. The other six raise none.
  - **The rules about Defender were tried with six real events** from the [Sigma project](https://github.com/SigmaHQ/sigma), which aren't in this repository. That showed that a first version missed the setting "block at first sight" being turned off.
  - **Groups are recognised by their number (SID),** because their names depend on the language of Windows. Of the groups that aren't administrators, none is reported: Windows adds an account to "Event Log Readers" when the agent itself is installed.
  - **An event counts only from the right log and the right source,** as for logins, because any program can write to the log Application.
  - **An update adds the log of Defender to the agent's settings,** which it otherwise never changes. All packages up to 1.4 had the same list, so without this no agent would ever get it. It happens only when a version before 1.5.0 is replaced, so that someone who removes the line keeps their decision.
    The new settings are checked by the agent first. If they aren't right, the old ones stay, and the script says what to add.
  - **Tried on the laptop** on 31 December 2026, after its other virus protection was removed: the update added the log of Defender, and the agent's account may read it. Defender blocked winPEAS, the owner allowed it, and it ran.
    On these 3,925 events, `siem admin rule test` finds one alert each for "Defender found malware", "Defender turned off or weakened", "PowerShell script with attack tools" and "Search for ways to become administrator", and none for the other four rules.
    With the rules in the running server, the next runs raised the alerts about the script, the search and the malware within a minute of the events.
    They also showed that the rule about a weakened Defender missed when malware that Defender had found is allowed. That was added.
  - **Not tested yet:** other attacks on a real Windows, and more than this one laptop.
- **The package for Windows can turn on more logging,** the second part of the plan. As with `--audit` on Linux, it is a choice, because it records what people do on the computer, with any passwords in their commands.
  - **It is a second file to start,** `Install with more logging.cmd`, because a double click can't add an option. Both files are made from one template and start the same script. There is still one package for all computers.
  - **The agent comes first.** If Windows doesn't record more afterwards, for example because of a group policy, the agent runs nevertheless, and the script ends with an error that says so. It finds out by running a small script and looking for it in both logs.
  - **Both logs get at least 128 MB,** because Windows overwrites the oldest events when a log is full, and the usual 20 and 15 MB fill much faster now.
  - **It isn't undone when the agent is removed.** Someone else may rely on it by then. The README has the commands.
- **Sigma rules for Windows work with their usual field names.** Of the 1,193 public rules about program starts, 1,090 can be read. The plan had estimated 1,035 with the modifier `all`. That alone gave only 1,011, so `windash` was added as well, which 81 rules use.
  - **Names that only Sysmon records are accepted,** although Windows alone never fills them, because most rules offer them as one of two ways. The documentation says which these are.
  - **`windash` allows 3 options in a value.** Each has five ways to write its dash, so a short rule could otherwise grow without limit.
- **25 rules of the Sigma project come with Sentrix, unchanged.** Their license asks to name the authors in the rules and in every message about a match. So alerts now say who wrote the rule, on the page, in `siem admin alert show`, and in messages to Slack and webhooks.
  The line `author: Sentrix` was removed from the project's own rules, so that their alerts don't say it each time.
  - 13 of the 25 were tried with events that the Sigma project recorded during real attacks. Each raised its alert.
  - Newer rules name the stages of an attack as ATT&CK does since 2026, with "Stealth" and "Defense Impairment" instead of "Defense Evasion". The interface counts both under the old name, so that it doesn't mix two versions.
- **The page "Rules" shows 25 rules at a time and has a search,** because the list had become too long for a phone. A test for the length of pages noticed it.
- **52 rules take about 1 second a round.** In a load test of 2 minutes with 5,000 lines per second, on the laptop described above, each took 0.021 s on average. None of those lines came from Windows, so the 35 rules for Windows had nothing to look through.
- **Tried on the laptop with Windows 11** on 31 December 2026: `Install with more logging.cmd` found its test script in both logs. Then harmless commands that look like attacks were run, and nine rules raised the alert they should, within a minute: five from the Sigma project, "Password database of Windows copied",
  "Windows account created", "Account became administrator" and "Service with a suspicious command installed". No other alert came in that half hour.
- **A restart of that laptop** brought about 2,200 events in three minutes, 660 of them started programs, and no alert. The agent sent what happened while the network wasn't there yet. Without the development tool running, the laptop then sent 30 events in one minute and 6 in the next.
- **Not tested yet:** more logging on other computers, while programs are installed, and with a group policy. How often the new rules are wrong over a longer time isn't known.
- **Sentrix understands Sysmon,** the third part of the plan for Windows. The owner of the project approved it in two halves: first the events, the rules and the settings for Sysmon, and then an option in the package for Windows.
  - **Connections and DNS queries of all programs are recorded,** by decision of the owner. The plan had recommended only risky programs, because this also shows which websites people visit. The README says so. Left out are connections inside the computer, and those of the agent, which would cause new ones by reporting itself.
  - **Program starts are recorded twice,** by Windows and by Sysmon, also by decision of the owner. Someone who stops Sysmon doesn't stop the other one. Sysmon leaves out the `conhost.exe` that Windows starts next to each program in a console, which were a third of all starts on the test laptop.
  - **Loaded libraries are left out for now,** because there are very many. That gives up 92 public rules that could be read.
  - **The settings are our own and small.** Public ones exist, but record much that no rule looks at. A test reads the settings as Sysmon does, and checks that each event in the samples of the rules would be recorded. The first version missed one of two cases of a rule. Only the recorded attacks of the Sigma project showed that, because the sample had left out the same case.
    With them, some more settings of the registry were added that attackers often change and other programs seldom. 42 of the 49 recorded attacks on the registry would now be recorded, instead of 3.
  - **The rule about changed settings knows the hash of ours,** so that installing them raises no alert. A test compares the two.
  - **Of 393 public rules for which the Sigma project has an event and which Sentrix can read, 391 found theirs.** The two others showed a mistake with the names in Defender's log, which was corrected.
  - **75 rules take about 1.6 seconds a round.** In a load test of 1 minute with 5,000 lines per second on the laptop described above, each took 0.021 s, as with 52 rules, and nothing was lost. A first run failed: the server stored only 3,038 events per second, because all unit tests ran on the same computer at the same time.
  - **Tried on a real laptop with Windows 11.** The five alerts that were expected came, the agent's account may read the log, and neither the restart nor loading our settings raised an alert. The log could only be opened after a restart, although Microsoft says that none is necessary. The size of the log is set with PowerShell, because `wevtutil` raised an alert of its own.
  - **The search for devices in the network is left out.** The limit agreed with the owner was twice as many events. In 25 minutes, Sysmon added 1,744 events to 1,122, and 715 of them were packets to all devices of the local network, or what Windows and installed programs asked a device there on the ports 53, 1900 and 5353. Without them it is 1,029, so just below the limit. That was calculated from the recorded events. Measured on the laptop with the new settings, it was 630 to 675 in 14 minutes, also just below. None of the events that should be left out came, and loading the settings raised no alert.
    Only the port would have been simpler, but would have given every program a place to hide. A test checks that other programs, other addresses and other ports are still recorded. What remains unseen is code inside an installed program that asks a device in the local network on one of the three ports.
  - **Sysmon lost about 66,000 events while Windows started,** because its queue was full. It says so in an event, which is stored but shown nowhere, so that is in the backlog. 150 of them were started programs, which Windows records itself: one more reason to record them twice.
  - **Not tested yet:** a long time of normal use, and a normal shutdown more than once.
- **`Install with Sysmon.cmd` turns Sysmon on,** the second half. It also does what `Install with more logging.cmd` does, because Windows records program starts even if someone stops Sysmon.
  - **It never takes over a Sysmon that someone else set up.** Microsoft says that the separate one and the one of Windows can't run together. For the one of Windows, `sysmon -c` prints the hash of the settings in use. Only if that is the hash of the package's file, or of the copy that an earlier installation left next to the agent, an update replaces them. Microsoft doesn't document this output, so the script looks for the hash only. If it isn't there, nothing is changed.
  - **A Windows without Sysmon isn't an error.** The script says so, and the agent runs. Nothing is downloaded, because the license of the separate Sysmon doesn't allow others to hand it out.
  - **It looks for a new event in the log** before it says that Sysmon works, and otherwise asks for a restart, because the log on the test laptop opened only after one.
  - **Tried on the laptop with Windows 11,** once with Sysmon running and twice after it was removed. It recognised our settings in the output of `sysmon -c`, set Sysmon up again, noticed that the log didn't open, and worked after the restart.
  - **The test found a way around the alerts.** Turning off only the part of Windows, and a restart, removed Sysmon without one. Sysmon itself records that its services are deleted, whatever command or window was used, so the rule "Sysmon stopped or its settings changed" now looks for that. Among the recorded events of the laptop, it finds both removals and nothing else. An update of Windows that replaces these services could raise it too. That hasn't been seen yet.
  - **A service of Sysmon that is turned off doesn't count as set up.** Windows noted that `sysmon -i` changed the service from "disabled", which looked as if the part of Windows brought one that the script would take for someone else's. After `sysmon -u` there was no service at all, so this may never happen. The check stays, because it is right in both cases. If the part was turned off without a restart, the script now turns it on again.
  - **`sysmon -u` raises two alerts on the laptop,** "Uninstall Sysinternals Sysmon" and "Sysmon stopped or its settings changed". The installer then set Sysmon up again, also from a folder with a space in its name.
  - **In 75 minutes without a restart,** Sysmon added 904 events to 1,620 on the laptop, which is 1.6 times as many as without it.
  - **Not tested yet:** other versions of Windows, and a Sysmon that someone else set up.
- **Sentrix watches web servers,** in two parts that the owner of the project approved on 1 January 2027: first their access logs, then what the web server's user does on the host. The specification had only nginx.
  Tests on a free server on the internet were put off. Attacks are tested in machines that only this computer can reach.
  - **Apache and Caddy have parsers of their own,** because each escapes quotes in its own way. The samples are from Apache 2.4.72, Caddy 2.11.9 and nginx 1.30, which got the same odd requests. Caddy doesn't log a request that isn't valid HTTP at all.
  - **Each address is stored twice,** as it was sent and decoded (`url.decoded`). Before that, the rule for SQL injection found the plain attack and none of five disguises. The copy is never longer than the original, so it needs no limit of its own.
    The plan had one. Comments in SQL move to its end instead of vanishing, because an attack could hide in one otherwise. Fuzzing found a mistake there at once.
  - **Web servers in containers are read from the journal,** without a setting in Sentrix. The plan had a setting that names the containers. But the form of a whole line says enough, and root's fields in the journal say that Docker wrote it. Another user can't forge that.
  - **The log source `webserver` now means every web request,** not only those of nginx, and knows the names of IIS. `cs-uri-query` stands for three fields, because public rules write an address as it was sent or decoded.
  - **Texts without a field are supported for web servers only.** They were refused until now. But SQL injection, scripts and templates in the public collection all need them. Elsewhere, such a search would have to read `raw`, and what it means would be unclear. 78 of 87 public rules can be read now.
  - **15 public rules were chosen and two left out on purpose,** which report the links of advertisements and every `git clone`. Our own rules find those attacks with narrower patterns.
  - **"Web scan" counts different pages** instead of errors: 20 within 5 minutes instead of 100 errors. One missing picture on a busy page no longer counts.
  - **Measured on a laptop on battery,** one minute with 5,000 lines per second: the decoded address takes 12% more disk (162 instead of 144 MB per million events), 94 rules take 4.2 s a round instead of 2.6 s for 75, and nothing was lost.
  - **`--web` is a choice,** because addresses can contain private data. It adds the logs that it finds and the agent may read, and names the others.
  - **Tested on two fresh machines with Debian 13,** with nginx, Apache, Caddy and nginx in a container. Attacks on each of the four raised the alerts they should. 126 ordinary requests to each raised none. Every request in the logs was stored exactly once, also after the logs were rotated.
    `make test-install` repeats it.
  - **Not tested yet:** real visitors, other distributions, Caddy's log in a file on a real host, and sites behind a proxy. How often the rules are wrong on a real website isn't known.
- **What a web server does on its host is recorded with auditd,** the second part of the plan. It needs both options of the package, `--audit --web`. Whoever has set up auditd already gets it with `--web`, and keeps it when the package runs again without the option.
  - **Only programs without a login count.** The user of a web server can also be a person, for example on a developer's computer, and then every program of theirs would be recorded. So what administrators do as `www-data` and what cron starts is left out as well.
  - **The two critical rules look for two kinds of events within a time, in either order,** and not for a sequence. nginx and Caddy log a request when it has ended, which can be after the program that it started. The plan had a sequence. A threshold that counts different categories does this without a change of the engine.
  - **Both public rules about web servers on Linux weren't used.** One reports every program of user 33 as critical, and PHP's `mail()` alone starts two. The other needs the name of the parent program, which auditd doesn't give.
  - **The vulnerable page is our own,** has five lines, and isn't in the release. The test starts it only in a machine that can reach nothing but the two ports for agents.
  - **Tested with WordPress 7.2 on a fresh machine with Debian 13.** Installing it, a login, a picture, a new plugin and a mail added 42 events of about 1.3 KB. They raised only "Web server wrote a program file", because of the plugin,
    which is medium. Then the page was broken into with a command in an address, one in a form, a web shell and a shell that connects back. All five rules raised their alert, and the evidence has each of the commands.
    Programs in a container were found too. `make test-install` repeats it.
  - **Not tested yet:** other websites and distributions, PHP-FPM with a user of its own, and the number of events on a busy website. How often the rules are wrong on a real one isn't known.
