# Sentrix SIEM

A self-hosted SIEM for a single node and up to 50 agents. It was built in the phases that [docs/SPEC.md](docs/SPEC.md) describes.
**Status: all phases are built. The agent for Windows has run on only one real Windows so far.** An agent
enrols with a single-use token, follows log files through rotation, the journal of systemd and the Windows Event Log, buffers them on disk and sends them
over mTLS to the server, which parses and enriches the lines, stores everything searchably, raises
alerts with detection rules and sends them to Slack or a webhook. Other devices can send syslog. You search and handle alerts in the browser or on the command line.

| Read | for |
|---|---|
| **[docs/GUIDE.md](docs/GUIDE.md)** | **setting everything up step by step, and using it. Start here** |
| [docs/OPERATIONS.md](docs/OPERATIONS.md) | installing the server on a host, backups, upgrades, certificates, the archive and troubleshooting |
| [docs/RULES.md](docs/RULES.md) | writing detection rules, and what the starter rules find |
| [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) | how the SIEM protects itself, and which risks remain |

The quick start below runs everything from the source code on one computer, to try it or to work on it.

## Quick start

You need Go 1.27 or later, Node.js 24 with npm, Docker with Compose, GNU Make, OpenSSL and, for `make test`, a C compiler.
Node.js only builds the web interface, which then is a part of the `siem` binary. `make e2e` also needs Chromium: an installed one, or one from
`npx playwright install chromium` in the directory `web`.

```sh
make dev-secrets   # writes random local credentials to deploy/.env
make up            # starts NATS, ClickHouse and PostgreSQL, waits until healthy
make migrate       # creates the tables; safe to run again
make dev-certs     # creates a local CA and gateway certificate in deploy/certs
make serve         # runs the server in the foreground
```

In a second terminal, create the first user. The command prints a password that works until the first login:

```sh
set -a; source deploy/.env; set +a
bin/siem admin user create alice --role admin
```

Open <https://127.0.0.1:8445>. The browser warns you, because it doesn't know the local CA that `make dev-certs` made. Log in,
choose your own password and scan the QR code with an authenticator app, which admins must use.

Then create a token for the agent, on the page "Agents" or with:

```sh
bin/siem admin token create --ttl 15m
```

Enrol the agent with it. Use the fingerprint that was printed, and paste the token when you are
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

Then search for it on the page "Search", or from a third terminal. An event takes about 3 seconds to arrive.

```sh
set -a; source deploy/.env; set +a
bin/siem admin search --last 15m --field source.ip=203.0.113.9
```

### See an alert

Import the starter rules. The server uses them within a minute, for events that arrive from then on:

```sh
bin/siem admin rule import rules
```

Then write an attack to the log: 20 failed logins and a successful one.

```sh
for i in $(seq 20); do
  echo "$(date -u '+%b %e %T') web01 sshd[811]: Failed password for root from 203.0.113.9 port 52144 ssh2"
done >> /tmp/test-auth.log
echo "$(date -u '+%b %e %T') web01 sshd[811]: Accepted password for root from 203.0.113.9 port 52144 ssh2" >> /tmp/test-auth.log
```

The alert appears within about a minute, on the page "Alerts" and here. Use its number to see the events behind it:

```sh
bin/siem admin alert list
bin/siem admin alert show 1
```

[Alerts](#alerts) explains how to work on it, and [Notifications](#notifications) how to have it sent to Slack.

### Start it again

You do the steps above only once. After that, one command starts the databases, the server and the agent, and Ctrl+C stops them all:

```sh
scripts/start.sh ~/sentrix-settings
```

The folder can have two files. Without them, only the databases and the server start, with the default settings:

- **`agent.json`** for the agent of this computer. Keep the file and its `state_dir` in a place that stays, not in `/tmp` as above, or the agent has to enrol again after a restart.
- **`siem.json`** with [settings for the server](#configuration).

What the programs print is in `logs` in that folder. The script also builds the programs and updates the databases, so it is all you need after a `git pull`.
To start the server with the computer instead, install it as [docs/OPERATIONS.md](docs/OPERATIONS.md) describes.

If you started the parts yourself, `make down` stops the services and keeps their data. Run `make help` for the other targets.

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

`siem` reads an optional JSON file given with `--config` or `SIEM_CONFIG`, then `SIEM_*` environment variables, which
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
| `clickhouse.api_user` | `SIEM_CLICKHOUSE_API_USER` | |
| `clickhouse.api_password` | `SIEM_CLICKHOUSE_API_PASSWORD` | |
| `nats.url` | `SIEM_NATS_URL` | |
| `nats.user` | `SIEM_NATS_USER` | |
| `nats.password` | `SIEM_NATS_PASSWORD` | |
| `gateway.addr` | `SIEM_GATEWAY_ADDR` | `127.0.0.1:8443` |
| `gateway.enrolment_addr` | `SIEM_GATEWAY_ENROLMENT_ADDR` | `127.0.0.1:8444` |
| `gateway.cert_file` | `SIEM_GATEWAY_CERT_FILE` | |
| `gateway.key_file` | `SIEM_GATEWAY_KEY_FILE` | |
| `gateway.client_ca_file` | `SIEM_GATEWAY_CLIENT_CA_FILE` | |
| `gateway.client_ca_key_file` | `SIEM_GATEWAY_CLIENT_CA_KEY_FILE` | |
| `syslog.udp_addr` | `SIEM_SYSLOG_UDP_ADDR` | none |
| `syslog.tcp_addr` | `SIEM_SYSLOG_TCP_ADDR` | none |
| `syslog.tls_addr` | `SIEM_SYSLOG_TLS_ADDR` | `127.0.0.1:6514` |
| `syslog.cert_file` | `SIEM_SYSLOG_CERT_FILE` | |
| `syslog.key_file` | `SIEM_SYSLOG_KEY_FILE` | |
| `syslog.sources` | only in the file, see [Receive syslog](#receive-syslog) | none |
| `api.addr` | `SIEM_API_ADDR` | `127.0.0.1:8445` |
| `api.cert_file` | `SIEM_API_CERT_FILE` | |
| `api.key_file` | `SIEM_API_KEY_FILE` | |
| `enrichment.geoip_country_file` | `SIEM_ENRICHMENT_GEOIP_COUNTRY_FILE` | none |
| `enrichment.geoip_asn_file` | `SIEM_ENRICHMENT_GEOIP_ASN_FILE` | none |
| `notify.slack_url` | `SIEM_NOTIFY_SLACK_URL` | none |
| `notify.webhook_url` | `SIEM_NOTIFY_WEBHOOK_URL` | none |
| `notify.webhook_secret` | `SIEM_NOTIFY_WEBHOOK_SECRET` | |
| `notify.allowed_networks` | `SIEM_NOTIFY_ALLOWED_NETWORKS` | none |
| `archive.url` | `SIEM_ARCHIVE_URL` | none, see [the archive](docs/OPERATIONS.md#keep-events-for-longer-than-30-days) |
| `archive.access_key` | `SIEM_ARCHIVE_ACCESS_KEY` | |
| `archive.secret_key` | `SIEM_ARCHIVE_SECRET_KEY` | |

Each command asks only for the settings it needs. `siem serve` runs the gateway, the syslog receiver, the processor, the detector and the API, or those
that you name with `--roles`. The gateway uses PostgreSQL for agents, the processor
for enrichment lists, the detector for rules and alerts and the API for users. All of them need NATS. Events keep flowing while PostgreSQL is down, and the
detector catches up afterwards. The metrics listeners have no authentication, so
keep them on a private address. The agent's is `127.0.0.1:9465` unless its file sets `metrics_addr`.

Check an agent file with `siem-agent check-config --config agent.json`.

## Web interface

`api.addr` serves the web interface and its API, always over HTTPS. The certificate is `api.cert_file`. Locally that is the gateway's.
To reach the interface from other computers, set `api.addr` to an address in your own network and use a certificate that their browsers trust.

| Page | Shows |
|---|---|
| Overview | how many events arrived when, the alerts to look at first, the hosts and users at risk, and which stages of an attack have a rule |
| Alerts | the queue, sorted by risk score or time, with the selected alert next to it |
| Alert | what happened in one sentence and step by step, the evidence, the history, and buttons to investigate and close it |
| Search | events by time range and up to 20 filters, when they happened, their most frequent values, and an export as CSV |
| Rules | the state and text of each rule, its alerts in the last 7 days, its last run and errors, and the suppressions |
| Agents | state, events in the last hour, last report, buffer and version of each agent; admins add and revoke agents |
| Health | agents that stopped, waiting events and notifications, failing rules, and how much each log source sends |
| Users, Audit log | for admins |
| Account | your password, one-time codes, latest activity, and dark or light colours |

The field at the top of every page searches the last 24 hours. It guesses if you typed an address, a host, a user or a part of a line, and offers the other meanings too. `/` jumps to it.

Every value in the details of an event is a link to all events with it in the last 30 days, and so are the address, user and host of an alert. All times are in UTC. The charts can't show more than what is stored: events for 30 days, and the counts of each source for 31. Text from logs is
shown as it is, never as HTML. Characters that you couldn't see or that change the direction of the text are shown as codes, such as `\u{202e}`.

### Users and roles

| | viewer | analyst | admin |
|---|---|---|---|
| Read alerts, rules, agents and health, search and export | ✓ | ✓ | ✓ |
| Investigate, close and comment alerts, add and end suppressions | | ✓ | ✓ |
| Change rules, agents and users, read the audit log | | | ✓ |

- **A new user** gets a random password, shown once, and has to choose one with at least 15 characters at the first login. Admins must also set up
  codes from an authenticator app before they can do anything else. For others that is optional, on the page "Account".
- **Lost password or phone.** An admin resets the user, which removes both and ends all sessions. You can't change yourself, so ask another
  admin or use `bin/siem admin user reset alice`.
- **People who leave.** Disable them. Users are never deleted, because alerts and the audit log mention them.
- **Sessions** end after 12 hours, or after an hour without use. A new role or a disabled user counts from the next request.
- **Failed logins.** After 100 failures for one user, 10 wrong codes or 20 failures from one address within 15 minutes, further attempts are refused until the
  15 minutes have passed.

`siem admin user` has the commands `create`, `list`, `role`, `reset`, `disable` and `enable`.

### Search limits

A search goes back in time, newest events first, and stops after 20 seconds. That is enough for all 30 days that events are kept, unless there are very many. You then see
what it has found and how far it came, and can go on from there. If even the first step reads too much, a message says how to narrow the search.

The API reads events as a ClickHouse user of its own, which `siem migrate` creates from `clickhouse.api_user` and `clickhouse.api_password`. It can only
read, and a query is limited to 25 seconds, 2 GB of memory and a billion rows. `clickhouse.user` needs the right to create users for that.

"must be" compares exactly and is the fastest. "contain", "start with" and "end with" ignore case. An export has at most 10,000 events or 50 MB. In
the file, text that a spreadsheet could take for a formula starts with a tab.

### Audit log

It records logins, searches, exports and every change to alerts, rules, suppressions, users and agents: who, when, from which address and with what result. The
entry is written before the action, and if that fails the action is refused. Changes on the command line are recorded as `cli:` and the name of the
operating system's user. `siem` has no way to change or delete an entry, and the database refuses it too.

`siem admin search` isn't recorded, because whoever can run it can also read the databases. Protect `deploy/.env` accordingly.

## Agent identity

- **Enrolment.** `siem admin token create` prints a token that enrols one agent, within 15 minutes unless
  you set `--ttl` (at most 24 hours). It also prints the fingerprint of the CA. `siem-agent enroll` connects
  to `gateway.enrolment_addr` and compares the fingerprint before it sends the token. If the server refuses
  the token, it asks for another one. The server chooses
  the agent's ID.
- **State.** The agent keeps its key, its certificate and the CA certificate in `identity.pem` in the
  `state_dir`. The key is created there and never leaves the host. Files in that directory are readable
  only by the agent's user.
- **Renewal.** Certificates last 90 days. The agent replaces its own after 60, without a restart. If it was
  off for so long that the certificate has expired, enrol the host again: delete `identity.pem` and
  run the package with a new token. Buffered events are kept.
- **Revocation.** `siem admin agent revoke <id>` blocks an agent for good, within 30 seconds and also on open
  connections. Its logs stay in its buffer. To find the ID, run
  `siem admin search --field host.name=web01` and look for `agent.id`. While PostgreSQL is down, the gateway
  uses the last list of revoked agents, and it doesn't start without one.

The server needs the CA key to sign certificates. Whoever gets that key can pose as any agent, so protect
the file and keep a copy offline.

## Log formats

The `source_type` of an agent's input chooses the parser:

| `source_type` | Reads |
|---|---|
| `linux.auth` | `auth.log` or `secure` with classic or ISO dates: sshd, sudo, su, and PAM lines of any program |
| `nginx.access` | nginx's `combined` format, the common format, and `combined` followed by `"$http_x_forwarded_for"` |
| `apache.access` | the same formats of Apache, and Debian's `vhost_combined`, which starts with the name of the site |
| `caddy.access` | the access log of Caddy in JSON, which is its default |
| `json` | one JSON object per line |
| `syslog` | the header of any syslog message, from the network or from a file such as `/var/log/syslog`: time, program, process ID, facility, severity and the structured data of RFC 5424 |
| `journald` | entries of systemd's journal, see [Read the journal of systemd](#read-the-journal-of-systemd): time, program, process, unit, user ID, facility and severity, and the messages that `linux.auth` knows. Also [requests to web servers in containers](#watch-a-web-server) |
| `linux.audit` | the log of auditd, see [Read the log of auditd](#read-the-log-of-auditd): files, started programs, changes to auditd itself, accounts, services and logins |
| `windows.eventlog` | events of the Windows Event Log as XML, see [Install the agent on a Windows host](#install-the-agent-on-a-windows-host): logins, started processes, installed services and cleared logs. The values of all other events become attributes |

Each event has a `parse_status`. The metric `processor_events_total` counts them:

- **`ok`**: the line was understood.
- **`partial`**: only part of it was. For `linux.auth` the time, program and process ID are kept. This is also
  the status of a line in which the sender may have forged a field: that field is left empty.
- **`failed`**: nothing was understood. Only the original text and the time of collection are stored.

Good to know when you search or write rules:

- **One failed login is one event** with `event.category=authentication` and `event.outcome=failure`. sshd and PAM
  write more lines about the same attempt. Those have the outcome `unknown`.
- **Repeated messages.** When rsyslog writes `message repeated 5 times`, the event has `event.count=5`.
- **sudo and su.** `user.name` is the user who ran the command. The account they wanted is in the attribute
  `user.target.name`.
- **auditd.** Its events have a user twice: `user.name` is whose rights the program had, and `user.audit.name` who had logged in, also after `sudo` or `su`. It is `unset` for services.
  Logins have the outcome `unknown`, because `auth.log` or the journal has them too. The result is in `audit.result`. For SSH keys it can be `failure`, although the login worked.
- **Windows.** The SIEM knows these events. All others have the status `ok`, but no category:

  | Channel and event ID | `event.action` | Good to know |
  |---|---|---|
  | Security 4624, 4625 | `windows_logon` | `winlog.logon.type` says how, such as `RemoteInteractive` for Remote Desktop, and `event.reason` why it failed. Windows also writes them for its own services, and sometimes two for one login |
  | Security 4688, Sysmon 1 | `process_start` | if both are on, each process has two events. `process.parent.executable` is the program that started it |
  | Sysmon 3, 22 | `network_connection`, `dns_query` | `network.direction` is `outbound` or `inbound`, and `dns.question.name` the name. For outbound connections, `source.ip` is the host itself. `destination.ip` is compared with the threat lists |
  | Sysmon 11, 2, 15, 23 and 26 | `file_create`, `file_time_change`, `file_stream_create`, `file_delete` | `file.path` |
  | Sysmon 12, 13, 14 | `registry_create`, `registry_delete`, `registry_set`, `registry_rename` | `registry.path`, and `registry.data` for the new value |
  | Sysmon 10, 8, 25 | `process_access`, `remote_thread`, `process_tampering` | `process.executable` did it to `process.target.executable`. For 25, it is the program that was changed |
  | Sysmon 17, 18 | `pipe_create`, `pipe_connect` | `winlog.event_data.PipeName` |
  | Sysmon 19, 20, 21 | `wmi_subscription_change` | commands that WMI runs by itself. `winlog.event_data.Destination` is the command |
  | Sysmon 6 | `driver_load` | `file.path` |
  | Sysmon 4, 16, 255 | `sysmon_state_change`, `sysmon_config_change`, `sysmon_error` | about Sysmon itself |
  | Security 4697, System 7045 | `service_installed` | `service.name`, `service.command_line`, `service.account` |
  | Security 4720 | `account_created` | `user.name` is who did it, `user.target.name` the new account |
  | Security 4728, 4732, 4756 | `group_member_added` | `user.target.group.name` is the group. For a local account, `user.target.name` is only its number (SID) |
  | Security 4799 | `group_members_listed` | a program asked who is in a local group. `process.executable` is the program |
  | Security 4719 | `audit_policy_changed` | what Windows records was changed. `winlog.event_data.AuditPolicyChanges` has `%%8448` or `%%8450` if it is less |
  | Security 1102, System 104 | `log_cleared` | `user.name` is who did it, `winlog.cleared_channel` which log |
  | PowerShell/Operational 4104 | `powershell_script` | the code is in `winlog.event_data.ScriptBlockText`. Unless a policy says otherwise, Windows records only parts that look suspicious to it |
  | Defender 1006, 1015, 1116 | `malware_found` | `malware.name`, `file.path` |
  | Defender 1007, 1008, 1117, 1118, 1119 | `malware_handled` | the outcome says whether Defender could remove or block it |
  | Defender 5001, 5010, 5012 | `antivirus_disabled` | |
  | Defender 5007, 5013 | `antivirus_setting_changed` | the outcome is `failure` if Defender refused the change (5013) |

  The other values are in attributes such as `winlog.event_id` and `winlog.event_data.TargetUserSid`. The text that the Event Viewer shows isn't in the event.
- **Web requests.** Each request is there as the web server wrote it, in `url.path` and `url.query`, and once more in `url.decoded` for rules and searches: there, `%27` is `'` even if it was
  encoded twice, a `+` in the query is a blank, and comments in SQL are at the end, so that `UNION/*x*/SELECT` reads `UNION SELECT`. `raw` always has the original.
- **A web server behind a proxy.** `source.ip` is the address that connected, so it is the proxy's unless the web server knows better: with `real_ip` in nginx, `mod_remoteip` in Apache
  or `trusted_proxies` in Caddy. The `X-Forwarded-For` header is only an attribute, because anyone can send it.
- **JSON.** Names of the SIEM's own schema, such as `user.name` or `{"source": {"ip": ...}}`, fill those fields.
  The time comes from `@timestamp`, `timestamp`, `time` or `ts`. Everything else becomes an attribute, up to
  200 per event. A line can't set what the SIEM decides, such as `agent.id` or `threat.match`.

## Receive syslog

Firewalls, switches and other devices that can't run the agent can send syslog. Say in a configuration file who may send what:

```json
{
  "syslog": {
    "udp_addr": "192.0.2.10:514",
    "tls_addr": "192.0.2.10:6514",
    "sources": [
      {"network": "10.1.2.1", "source_type": "syslog", "timezone": "Asia/Dubai", "host_name": "fw01"},
      {"network": "10.1.3.0/24", "source_type": "linux.auth", "timezone": "UTC"}
    ]
  }
}
```

Start the server with `siem serve --config siem.json`, or locally with `make serve CONFIG=siem.json`.

- **`network`** is an address or a network. Anything from elsewhere is dropped, and if networks overlap, the smallest one counts. The address is the
  one that really sent the packet, so behind a relay or NAT that is the relay's.
- **`source_type`** is one of the [log formats](#log-formats). The parser gets the message without the syslog header, so `json` or `nginx.access` works
  too. `syslog` reads only the header.
- **`timezone`** is used for times without a zone, which most devices send.
- **`host_name`** becomes `host.name` and is only for a single address. Without it, that is the sender's address. The name that the message
  claims is in the attribute `log.syslog.hostname`, and the address in `log.source.address`.

UDP and plain TCP are off until you set `udp_addr` or `tcp_addr`. TLS is on once there is a certificate in `cert_file`. RFC 3164 and RFC 5424 are
both understood, and over TCP both ways to separate messages: a length before each one, or a newline after it.

Prefer TLS, then TCP. A Linux host should run the agent if it can. If not, this sends its logins with rsyslog. It needs the package
`rsyslog-openssl`, and the CA's certificate as `/etc/ssl/siem-ca.pem`:

```
# /etc/rsyslog.d/90-siem.conf
auth,authpriv.* action(type="omfwd" protocol="tcp" target="siem.example" port="6514"
  TCP_Framing="octet-counted" template="RSYSLOG_SyslogProtocol23Format"
  StreamDriver="ossl" StreamDriverMode="1" StreamDriver.CAFile="/etc/ssl/siem-ca.pem"
  StreamDriverAuthMode="x509/name" StreamDriverPermittedPeers="siem.example"
  queue.type="LinkedList" queue.filename="siem" queue.saveOnShutdown="on" action.resumeRetryCount="-1")
```

### What syslog can't promise

- **There are no acknowledgements.** The server keeps messages in memory until the queue has them, usually for a fraction of a second. If it is killed, or if
  the queue is down when it stops, they are lost. An agent loses nothing in these cases.
- **UDP drops.** If the queue is down or too slow, 32 MB are kept in memory and the rest is dropped. TCP and TLS senders have to wait instead.
  The kernel drops too if a burst is larger than its buffer. The server asks for 8 MB, but gets no more than `net.core.rmem_max`, so set
  `sysctl net.core.rmem_max=8388608`. `syslog_dropped_total` counts both on Linux.
- **UDP senders can be forged.** Anyone in your network can send a packet with the address of the firewall. Over TCP and TLS that isn't possible, but TLS
  senders don't need a certificate either.
- **A restart of the server can lose or repeat messages.** When the connection ends, a sender can't know what has arrived. rsyslog 8.2504 lost one message
  at each restart over TLS and sent another one twice, but lost nothing over plain TCP. A repeated message is stored as a new event.

A port below 1024 needs root or the capability `CAP_NET_BIND_SERVICE`. If the devices let you choose, use a higher one.

Watch `syslog_events_total`, `syslog_dropped_total`, `syslog_truncated_total`, `syslog_connections_refused_total` and `syslog_buffer_bytes`.

## Enrichment

The server adds this to events, if it has the data:

| Field | From |
|---|---|
| `source.geo.country` | a MaxMind DB file with countries, such as GeoLite2 Country or City |
| `source.asn` | a MaxMind DB file with AS numbers, such as GeoLite2 ASN |
| `asset.criticality` | your list of hosts |
| `threat.match` | your threat feeds, compared with the source and the destination address |

You download the MaxMind files yourself, because they need a licence, and set their paths in the configuration.
The other two are CSV files that you import:

```sh
cat > /tmp/assets.csv <<'CSV'
host_name,criticality,description
web01,high,public web server
CSV
cat > /tmp/threats.csv <<'CSV'
indicator,description
203.0.113.0/28,example scanner
CSV
bin/siem admin assets import /tmp/assets.csv
bin/siem admin threats import --feed example /tmp/threats.csv
```

Criticality is `low`, `medium`, `high` or `critical`. An indicator is an IP address or a network. An import
replaces the whole list, or everything from the same feed. A file with any mistake is refused as a whole.

The server uses a new import or a changed file within a minute, for events that arrive from then on. If a file is
damaged or PostgreSQL is down, it keeps the data it has. If it has none, events are stored without it.
`enrichment_failures_total` counts both the failed loads and those events.

## Detection

The detector is a part of the server, next to the gateway and the processor. `siem serve --roles detector` runs it alone.
Once a minute it runs every enabled rule on the events that have arrived, late ones included, and stores alerts in PostgreSQL.

| Starter rule | Level |
|---|---|
| Successful login from an address on a threat list | critical |
| Brute force followed by successful login | high |
| Repeated failed su followed by success | high |
| Logging stopped or logs deleted with sudo | high |
| Password hashes read with sudo | high |
| Windows event log cleared | high |
| auditd stopped or its rules changed | high |
| Web server delivered a sensitive file | high |
| PowerShell script with attack tools | high |
| Defender found malware | high |
| Defender turned off or weakened | high |
| Account became administrator (Windows) | high |
| Service with a suspicious command installed (Windows) | high |
| Windows records less than before | high |
| Password database of Windows copied | high |
| SSH brute force | medium |
| Refused sudo command | medium |
| Repeated wrong sudo passwords | medium |
| Search for ways to become root | medium |
| Many refused tries to open secret files | medium |
| Cron jobs, services, accounts or SSH access changed | medium |
| Program started from a temporary folder | medium |
| Account or access changed with sudo | medium |
| SQL injection attempt | medium |
| Search for ways to become administrator (Windows) | medium |
| Windows account created | medium |
| Web scan | low |

25 more rules come from the public [Sigma](https://github.com/SigmaHQ/sigma) collection, for example "Shadow Copies Deletion Using Operating Systems Utilities" and "Suspicious Microsoft Office Child Process".
They are about programs and scripts on Windows, and find nothing until Windows [records those](#record-programs-and-scripts-on-windows). [docs/RULES.md](docs/RULES.md#rules-from-the-sigma-project) lists them.

```sh
bin/siem admin rule list            # IDs, state, last run and errors
bin/siem admin rule disable <id>    # and enable
bin/siem admin rule test rules/native/ssh_brute_force.yml --events test/testdata/rules/ssh_brute_force.match.ndjson
```

[docs/RULES.md](docs/RULES.md) explains how to write your own rules and which part of Sigma is supported.

Watch these metrics: `rule_failures_total`, `rule_run_seconds`, `rule_matches_dropped_total` and `alerts_total`. A rule that
fails misses nothing: it is tried again a minute later from the same place.

## Alerts

An alert is `new` until someone starts to investigate it, and ends as `closed` with one of the reasons `true_positive`,
`false_positive` and `benign`:

```sh
bin/siem admin alert list --status open
bin/siem admin alert investigate 1
bin/siem admin alert note 1 --text "the login came from the backup server"
bin/siem admin alert close 1 --reason benign --note "expected every night"
```

In the web interface, the same steps are buttons on the page of the alert. Each step is recorded with the time and your user name. On the command line
that is the name of the operating system's user, or the one you give with `--by`. `alert show` prints this history. A closed
alert can't be opened again, and a new one has to be investigated before you can close it.

**One alert per attack.** If the same rule finds more events of the same group, such as the same address and host, and they are at most
an hour away from an open alert, they are added to it without another notification. If the alert is closed, new events make
a new one. Events that the rule has already seen never do.

**Risk score.** It says which alert to look at first, from 0 to 100:

| Points for | |
|---|---|
| the level of the rule | informational 10, low 25, medium 45, high 65, critical 80 |
| the most critical host | medium 5, high 10, critical 20 |
| an address on a threat list | 15 |

### Suppressions

A suppression holds back the alerts of one rule about events that you expect:

```sh
bin/siem admin suppression add --rule 6f1c7f0e-6a55-4d0c-9d0f-0a8f5c1b7e21 --condition 'source.ip: 10.0.0.5' \
  --owner alice --reason "monthly password audit" --days 30
bin/siem admin suppression list
bin/siem admin suppression end 1
```

- The condition has the form of `where` in [docs/RULES.md](docs/RULES.md#conditions-in-where). It must fit **every** event of an alert. If an
  attack mixes other events in, you get the alert.
- What was held back is recorded as an alert with the status `suppressed`, which `siem admin alert list --status suppressed` shows.
  It isn't sent anywhere. `alerts_suppressed_total` counts them.
- It ends after `--days`, at most 365. Then someone has to decide again.

### Health alerts

The SIEM also watches itself, with six built-in rules that check every 15 seconds:

| Rule | Level | Raised when |
|---|---|---|
| Agent stopped reporting | high | an agent that isn't revoked has sent no heartbeat for 75 seconds |
| Log source went silent | medium | a source has sent nothing for over an hour and for over twice its longest pause in the last 7 days |
| Many lines of a source cannot be parsed | medium | over 5% of a source's events in the last hour failed to parse, and at least 10 |
| Events are not stored as fast as they arrive | high | at least 10,000 events have been waiting for 5 minutes and they aren't getting fewer |
| Events cannot be archived | high | a day couldn't be copied to the archive for 24 hours |
| Certificate of the server expires soon | high | the certificate of the CA, the gateway, the web interface or syslog ends within 30 days |

- Trouble that goes on stays one alert, even after you close it. `alert list` shows when it was last seen.
- A source is judged once it has sent logs for a day. If its agent has stopped, only that is reported.
- After a start, the first two checks wait 75 seconds, so that the agents can report first.
- You can turn them off with `siem admin rule disable <id>`, but not suppress or replace them.

If the whole server is down, nobody raises an alert. Watch `metrics_addr` from outside for that.

## Notifications

Each new alert is sent once to every channel you configure. For the local setup, add the settings to `deploy/.env` and restart
`make serve`:

```sh
SIEM_NOTIFY_SLACK_URL=https://hooks.slack.com/services/...
SIEM_NOTIFY_WEBHOOK_URL=https://alerts.example/siem
SIEM_NOTIFY_WEBHOOK_SECRET=...   # openssl rand -base64 32
```

- **Slack** needs an [incoming webhook](https://docs.slack.dev/messaging/sending-messages-using-incoming-webhooks). Anyone who knows
  its URL can post to the channel, so keep it secret. The SIEM never logs it. Text from logs is escaped, so it can't mention anyone or fake a link.
- **The webhook** gets a JSON body with the alert, signed as described by [Standard Webhooks](https://www.standardwebhooks.com), which has
  libraries for many languages. The headers are `webhook-id`, `webhook-timestamp` and `webhook-signature`. Check the signature and
  refuse old timestamps.
- **Nothing is lost.** Notifications wait in PostgreSQL. A failed one is tried again after 5 seconds, then after twice as long each time, up to
  5 minutes, until it is accepted. `siem admin alert show` shows failed attempts and the last error.
- **A message can arrive twice** if the server stops just after sending it. The `webhook-id` is then the same.
- **Targets must use HTTPS and a public address.** This is checked for every connection, after the name has been resolved. For a receiver
  in your own network, list the network, such as `SIEM_NOTIFY_ALLOWED_NETWORKS=10.1.2.0/24`. If its certificate comes from your own CA, set
  `SSL_CERT_FILE` to a file with that CA. Redirects aren't followed, and a proxy isn't used.

`notifications_total` counts sent and failed attempts. Alert on `failed` outside of the SIEM.

## Install the agent on a Linux host

On the page "Agents", "Add an agent" makes a package and leads through its installation, as [the guide](docs/GUIDE.md#5-add-the-computers-to-watch) shows.
`siem admin agent package linux` makes the same file. It holds the program, its settings, the server's address and the fingerprint of the CA, but no token
and no key. On the host, it needs only this:

```sh
sudo sh sentrix-agent-linux.sh
```

The agent runs under systemd as the user `siem-agent`, not as root. That user is in the group `adm`, which may read the journal and `/var/log/auth.log`. The unit
gives the agent no privileges and lets it write only to its state directory, `/var/lib/siem-agent`. It can't read home directories. `journalctl -u siem-agent` shows its messages.

- **Settings** are in `/etc/siem-agent/agent.json`. The package lets the agent read the journal. After a change, check the file with `siem-agent check-config --config /etc/siem-agent/agent.json`
  and run `sudo systemctl restart siem-agent`.
- **Run it again** to update the agent, or if the installation stopped half-way. It keeps the settings, the identity and the events that wait.
- **Tested** on Debian 13 and Ubuntu 26.04, on x86-64. Other systems with systemd should work, and the script says that they weren't tested.
- **The address** in the package is the first name in the server's certificate that other computers can use. If there are several, you can choose one.

On a server that was installed as [docs/OPERATIONS.md](docs/OPERATIONS.md) describes, agents on other hosts can connect. For the quick start, run
`deploy/certs.sh deploy/certs` with the names and addresses of your computer, and set `gateway.addr` and `gateway.enrolment_addr` to an
address that the hosts can reach.

### Read the journal of systemd

Some distributions have no `auth.log` any more, and services often log only to the journal. This input reads all of it:

```json
"inputs": [{"type": "journald"}]
```

It takes no other setting, and it works with the installation above.

- **Don't collect the same messages twice.** On Debian and Ubuntu with rsyslog, `/var/log/auth.log` has a copy of what is in the journal.
  With both inputs, each failed login counts double for the rules.
- **Faked logins.** journald notes which program and user wrote an entry. The SIEM takes an entry as a login, `sudo` or `su` only if that fits.
  Otherwise the event has the status `partial`, with the user's ID in `journald.uid` and the program in `process.executable`. In
  `auth.log`, any local user can write such lines with `logger`. A skilled local user may still find a way to deceive journald.
- **First start.** The agent reads the last 24 hours, so the first alerts can be about something that happened before the installation.
- **Order of the fields.** `raw` is the entry as `journalctl -o json --all` prints it, but with the shortest fields first. journalctl changes
  their order from run to run. If an entry is over 256 KB, its longest fields are cut, and the event is flagged.
- **Other distributions.** If the agent logs that it lacks a permission, add its user to the group `systemd-journal`.

### Read the log of auditd

The journal says who logged in and what ran with `sudo`. It doesn't say which files someone tried to read, or changed. The kernel can record that, and auditd
writes it to a file. The package from the page "Agents" sets it up with one option, on a new host or on one that already has the agent:

```sh
sudo sh sentrix-agent-linux.sh --audit
```

It installs auditd with `apt-get` if it is missing, writes the rules for the kernel to `/etc/audit/rules.d/sentrix.rules`, and adds the file `/var/log/audit/audit.log` to `inputs` in the agent's settings.
At the end it checks that an event gets from the kernel to the agent. If something fails, for example because the host can't reach the internet, the agent runs without auditd, and the script says what is wrong. Run it again then.
Without the option, nothing about auditd is changed.

- **What is recorded** is little: refused tries to open secret files such as `/etc/shadow`, changes to cron jobs, services, accounts, `sudo`, PAM and `authorized_keys`,
  programs that start from `/tmp`, `/var/tmp` or `/dev/shm`, changes to the settings of auditd, and runs of `systemctl`. auditd itself adds logins and services. [audit-rules.sh](deploy/audit-rules.sh) explains each rule.
- **Restart the host** after the first installation, when it suits you. The kernel doesn't record what a program does that was already running before auditd, such as a web server. It does record the programs that this one starts from then on.
- **Run it again** after adding a user, so that their `authorized_keys` is watched too, and after an update of the server, which may have new rules. The SIEM then reports "auditd stopped or its rules changed", because the rules did change.
- **Rules that you already have** stay as they are, while auditd runs also those that were only loaded by hand, and their events arrive as well, with their key in `audit.key`. But the kernel gives an event only the key of the first rule that fits.
  If one of yours records the same action, such as every start of a program, the event has your key, and the rules of the SIEM don't find it. The installation says so if there are other rules.
- **Locked rules.** If auditd is set to lock its rules (`-e 2`), the new ones count from the next start of the host on.
- **Speed.** With the rules, each system call took about 0.06 µs longer, and opening and closing a file 0.3 µs longer (1.3 instead of 1.0), measured in a virtual machine with Debian 13. Starting a program took as long as before.
- **One event for each action.** auditd writes several lines about one action, and mixes those of different actions if the computer is busy. The agent puts them together, so `raw` has several lines.
  If auditd starts a new file in the middle, the action becomes two events with the same `audit.id`.
- **Other distributions.** Without `apt-get`, install auditd yourself first. On Debian, Ubuntu and Kali Linux, the group `adm` may read the file. Elsewhere, set `log_group = adm` in `/etc/audit/auditd.conf`.
- **To undo it,** delete `/etc/audit/rules.d/sentrix.rules`, remove the entry from `inputs`, and start the host again.
- **What it can't do.** Whoever is root can turn it off. The SIEM reports that, but then the host is blind. `kill -9` leaves no trace at all. The kernel doesn't tell containers
  from the host. And io_uring, another way to open files, isn't covered by these rules.

### Watch a web server

The rules for web servers look for attacks in the addresses that visitors ask for. The package from the page "Agents" finds the logs with one option, on a new host or on one that already has the agent:

```sh
sudo sh sentrix-agent-linux.sh --web
```

It adds every access log of nginx, Apache and Caddy in `/var/log/nginx`, `/var/log/apache2`, `/var/log/httpd` and `/var/log/caddy` to `inputs` in the agent's settings, and says which. It changes nothing
about the web server. Run it again after adding a site with a log of its own.

An address shows that someone tried something, but seldom whether it worked. That is what the log of auditd adds. With both options, the kernel also records which programs the web server starts, and which files it
changes in `/var/www`, `/srv/www`, `/srv/http` and `/usr/share/nginx/html`:

```
sudo sh sentrix-agent-linux.sh --audit --web
```

- **Who counts as the web server:** the users `www-data`, `nginx`, `apache`, `http`, `caddy` and `tomcat`, and whoever runs nginx, Apache, Caddy, lighttpd or PHP at that moment. Run it again after adding a site with a user of its own.
  What these users do in a login of their own, through `sudo` or in a cron job isn't recorded. That is also true for a web server that somebody starts by hand instead of through systemd or Docker.
- **Restart the web server** after the first installation of auditd, or the whole host. Otherwise the kernel doesn't record which files it changes.

- **Containers.** Web servers in containers usually have no log file, and Docker keeps what they print where only root can read it. With the setting `"log-driver": "journald"` in `/etc/docker/daemon.json`, or with
  `logging: {driver: journald}` for a service in `compose.yaml`, it goes to the journal, which the agent reads anyway. Docker uses the setting only for containers that are created after it, and `docker logs` still works.
  A line counts as a request if all of it has the form of an access log of nginx, Apache or Caddy. The name of the container is in `container.name`.
- **Caddy as a service** writes to the journal if its settings say `log` without a file. That needs no option at all. In a file, Caddy's log belongs to Caddy only, so give it a `mode` and a group that the agent can read.
- **First start.** The agent reads the current file from its beginning, so the first alerts can be about requests before the installation.
- **Private data.** Addresses can contain search words, e-mail addresses or tokens, and the SIEM stores them for 30 days. It is best if the application never puts such things in an address. In Caddy, a `filter` can remove parts of it.
- **What it can't see.** What a form or an upload sends isn't in an access log, and neither are cookies. Many attacks are in there. auditd doesn't see harmful PHP that starts no program and writes no file, such as one that only reads the database.
- **Other formats.** A line in another format is stored with the status `failed`, and the page "Health" counts it. If the format is JSON, `"source_type": "json"` reads it, but the rules for web servers then need the fields that [RULES.md](docs/RULES.md#fields) lists.

## Install the agent on a Windows host

**So far this has run on one real Windows,** a laptop with Windows 11, also the package. [docs/DECISIONS.md](docs/DECISIONS.md#after-100) says what was tested there and what wasn't. Try it on a host that you can do without first.

Download the package for Windows on the page "Agents", or make it with `siem admin agent package windows`. Unpack the whole ZIP file on the host, and start `Install.cmd`. It asks for the rights of an administrator and then for the token.
Windows warns first, because the package isn't signed: choose "More info", then "Run anyway".

The agent runs as the service `siem-agent` with an account of its own, `NT SERVICE\siem-agent`. That account is in the group Event Log Readers
and may write only to its state directory. These are the settings in `C:\Program Files\siem-agent\agent.json`. Restart the service after a change:

```json
{
  "server_url": "https://siem.example:8443",
  "state_dir": "C:\\ProgramData\\siem-agent",
  "inputs": [
    {"type": "eventlog", "channel": "Security"},
    {"type": "eventlog", "channel": "System"},
    {"type": "eventlog", "channel": "Windows PowerShell"},
    {"type": "eventlog", "channel": "Microsoft-Windows-PowerShell/Operational"},
    {"type": "eventlog", "channel": "Microsoft-Windows-Windows Defender/Operational"},
    {"type": "eventlog", "channel": "Microsoft-Windows-Sysmon/Operational"}
  ]
}
```

- **Messages.** The agent writes them to the channel Application, with the source `siem-agent`.
- **Run it again** to update the agent, or if the installation stopped half-way. It keeps the settings, the identity and the events that wait.
- **Microsoft Defender.** Up to version 1.4, the settings had no line for its log. An update adds it once and says so. If another virus protection is installed, Windows usually turns Defender off, and the log has nothing new.
- **If scripts are forbidden** by a group policy, `Install.cmd` can't help. Then run `install-agent.ps1` in the way that your policy allows, with the values from `Install.cmd`.
- **Remove it** in PowerShell as administrator:

  ```powershell
  Stop-Service siem-agent
  Remove-LocalGroupMember -SID S-1-5-32-573 -Member "NT SERVICE\siem-agent"   # Event Log Readers
  sc.exe delete siem-agent
  Remove-Item -Recurse "$env:ProgramFiles\siem-agent", "$env:ProgramData\siem-agent"
  ```

- **Windows doesn't record everything by itself.** `auditpol /get /category:*` shows what it does. Failed logins need "Logon", and 4697 needs "Security System Extension". For programs and scripts, see [below](#record-programs-and-scripts-on-windows).
- **Sysmon** is part of Windows 11, but turned off. See [below](#record-more-with-sysmon). As long as its log is missing, the agent says so in its own log and keeps looking for it.
- **First start.** The agent reads the last 24 hours, also of a log that is added later.
- **Log files** work as on Linux, with an input that has a `path`.
- **Forwarded events.** The channel ForwardedEvents is refused, because its events have the numbers of other computers. Install the agent there.
- **Faked events.** Any program can write to the channel Application, also in the name of another one. The SIEM therefore takes an event as a login or a cleared log only if it is in the
  right channel. Only Windows and programs with a special privilege can write to Security.

### Record programs and scripts on Windows

By itself, Windows doesn't record which programs start, and of PowerShell scripts only parts that look suspicious to it. Most rules for Windows need more. The package has a second file to start for that, on a new host or on one that already has the agent:
**`Install with more logging.cmd`**. It does the same as `Install.cmd`, and then changes four settings of Windows:

| Setting | Effect |
|---|---|
| The audit policy "Process Creation" | Each start of a program is recorded in the log Security, as the event 4688 |
| "Include command line in process creation events" | with its whole command line |
| "Turn on PowerShell Script Block Logging" | Each PowerShell script is recorded, as the event 4104 |
| The size of these two logs | at least 128 MB, so that they last longer while the agent is stopped |

At the end it starts a small script and looks for it in both logs. If it isn't there, the agent runs nevertheless, and the script says what is wrong.

- **Passwords are recorded too,** if someone writes them in a command or a script. Everyone who may search in the SIEM can read them. Tell the people who use the host, and check whether the law or a contract asks for more.
- **There are many more events.** How many depends on what runs on the host. The page "Agents" shows it.
- **A group policy** of your organisation can overrule these settings. Then change them there.
- **PowerShell 7** has a setting and a log of its own, which this doesn't change.
- **Nothing undoes it by itself,** not even removing the agent. In PowerShell as administrator:

  ```powershell
  auditpol /set /subcategory:"{0CCE922B-69AE-11D9-BED3-505054503030}" /success:disable
  Remove-ItemProperty HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit ProcessCreationIncludeCmdLine_Enabled
  Remove-ItemProperty HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging EnableScriptBlockLogging
  ```

  The SIEM then reports "Windows records less than before", as it should.

### Record more with Sysmon

Sysmon is a monitoring program from Microsoft. It has been [a part of Windows 11](https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/overview) since 2026 that is turned off by default. It records what the logs above don't have: the connections and DNS queries of each program, changes in the registry, new files, access to the memory of other programs, and the hash and the original name of each program, so that a renamed one is still recognised.
[deploy/sysmon.xml](deploy/sysmon.xml) says what it records for Sentrix. It only writes to its log, and blocks nothing.

The package for Windows has a third file to start for that, on a new host or on one that already has the agent: **`Install with Sysmon.cmd`**. It does the same as [`Install with more logging.cmd`](#record-programs-and-scripts-on-windows), turns on Sysmon with these settings, and lets its log grow to at least 128 MB. At the end it starts a small script and looks for it in the log.

- **It can ask for a restart.** Then restart Windows and start the same file again: it goes on where it stopped. The laptop of the test needed that before the log opened, although Microsoft says that no restart is necessary.
- **If this Windows has no Sysmon,** it says so, and the agent works without it. Windows 11 and Windows Server 2025 have it with the latest updates. For others, Sysmon is a separate [download from Microsoft](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon), whose license doesn't allow Sentrix to include it. The two can't run on the same host.
- **A Sysmon that is there already** keeps its settings, unless they came from Sentrix. The SIEM reads its log, and its rules find what those settings record.
- **It also records which websites people visit,** because it sees the DNS queries and connections of all programs, also of browsers. Everyone who may search in the SIEM can see that. Tell the people who use the host, and check whether the law or a contract asks for more.
- **Expect up to twice as many events.** In 75 minutes of normal use, a laptop sent 1,620 events without those of Sysmon, and Sysmon added 904. In 14 busier minutes, it added 630 to 675. Right after a start of Windows there are many more. Each started program is recorded twice if [the recording of programs](#record-programs-and-scripts-on-windows) is on too. Leave that on: it goes on if someone stops Sysmon.
- **The search for devices in the network is left out,** because it was most of the connections: packets to all devices at once, and what Windows and installed programs ask a device of the local network on the ports 53, 1900 and 5353. Other programs are recorded there too.
- **While Windows starts, Sysmon can lose events,** because more happen than it can take. It then writes an event `sysmon_error` with the numbers. No rule reports that. On the laptop it lost about 66,000 in 10 seconds: almost all were changes in the registry, before the settings chose the few to keep, but 150 were started programs.
- **To change the settings,** edit a copy of `sysmon.xml` and load it with `sysmon -c <file>`. The SIEM reports that, as it should. A later update leaves such settings alone, but replaces those that came from Sentrix.
- **To remove it,** run `sysmon -u` and then `Disable-WindowsOptionalFeature -Online -FeatureName Sysmon -NoRestart` in PowerShell as administrator, and restart. Don't use the one with "(x86)" in its name, which doesn't find `sysmon`. The SIEM reports that Sysmon is gone, also if only the second command was used.
- **By hand,** without the file from the package, run this in PowerShell as administrator, in a folder with `deploy/sysmon.xml`:

  ```powershell
  Enable-WindowsOptionalFeature -Online -FeatureName Sysmon -NoRestart
  sysmon -i sysmon.xml
  $log = Get-WinEvent -ListLog Microsoft-Windows-Sysmon/Operational
  $log.MaximumSizeInBytes = 128MB
  $log.SaveChanges()
  ```

  Restart Windows if the first command asks for it, or if the log doesn't open at the end. The agent finds the new log by itself within a minute.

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
- **The journal.** The position is journald's name for the last entry, its cursor. journald numbers its entries, so the agent notices if some
  were deleted before it could read them.
- **The Windows Event Log.** The position is a bookmark of Windows, with the number and the time of the last event. The numbers of a channel go on after it was
  cleared, so the agent also notices if events were cleared or overwritten before it could read them. If the numbers start again, because someone deleted the
  channel's file, the agent reads the new one from its beginning.
- **A new address.** If the server isn't where it was, for example after a change of the Wi-Fi, the agent asks for it in its local networks,
  over UDP on the same port. It connects to the computers that answer, and accepts only the one that has this server's certificate.
  [docs/OPERATIONS.md](docs/OPERATIONS.md#if-the-servers-address-changes) says when that can't work.
- **Heartbeat.** Every 30 seconds each agent reports its version, buffer usage and last event time to
  the `agents` table in PostgreSQL.

`make chaos` tests this: it writes 100,000 numbered lines while it kills the agent, stops the gateway
and ClickHouse, restarts NATS and rotates the log, and checks that each line is stored under exactly
one event ID. It does the same with the log of auditd, and with a real journald, whose files it rotates and which it restarts. Each happens 5 times, 3 at once, which
takes about 6 minutes together. At the same time it kills NATS and ClickHouse while a device sends
syslog over TCP, and stops ClickHouse or PostgreSQL under the detector and checks that the attack from that time still becomes one alert. Another test kills an agent
while Slack is down, and checks that the health alert comes within 2 minutes and is sent later. `CHAOS_RUNS`, `CHAOS_PARALLEL`,
`CHAOS_SEED` and `CHAOS_LINES` change that.

Watch these agent metrics: `agent_buffer_bytes`, `agent_file_gaps_total` (a log file disappeared or was
truncated before the agent is known to have read all of it), `agent_journal_gaps_total` (entries of the journal were deleted
before the agent had read them, or couldn't be read), `agent_eventlog_gaps_total` (the same for Windows), `agent_events_truncated_total` and
`agent_events_quarantined_total`.

## Known limits

- With logrotate's `copytruncate`, lines written between its copy and truncate steps are lost. Prefer
  the default, which renames the file.
- A rotated file that is compressed, deleted or moved to another directory before the agent has read it
  is lost. The agent counts a gap if it knew the file. It can't know about one that was created and
  removed while it was stopped.
- journald has limits of its own. If a service writes very much, by default from 10,000 entries in 30 seconds on, it drops the rest and says so in
  the journal (`RateLimitBurst=`). Units with `LogNamespace=` have a journal of their own, which the agent doesn't read.
- In a container without the capability `CAP_SYS_PTRACE`, journald can't see which program wrote an entry. Then `sudo` and `su`
  stay `partial`, and rules about them find nothing.
- Reading the journal was tested with systemd 257 on Debian 13 only.
- The log of auditd was tested with auditd 4.0 on Debian 13, 4.1 on Ubuntu 26.04 and 4.2 on Kali Linux. The option `--audit` of the package was tested on Debian and Ubuntu.
- The agent for Windows has been tested on one laptop with Windows 11 only. Windows Server, Windows 10 and a full or cleared Security channel haven't been
  tested on a real Windows.
- Sysmon and `Install with Sysmon.cmd` were tried on that laptop only, with a few hours of use. A Windows without Sysmon, and one where someone else had set it up, were tested with stand-ins only. Of the rules, six found what they should. The others were tried with invented events or some that others recorded.
- The log of Microsoft Defender was read on that laptop only, for less than an hour so far.
- `Install with more logging.cmd` was tried on that laptop only. In the first 21 minutes it sent 1,886 events, and 1,293 of them were started programs. Most of those came from a development tool that starts another program every 2 seconds, so other hosts can differ a lot.
- If a log is truncated and then filled again with the same first and last 256 bytes before the agent
  looks, the agent can't tell. Lines with timestamps make this practically impossible.
- Events the server refuses for good are kept in `agent.db` and count towards the buffer limit. There
  is no command to inspect or remove them yet.
- The load was measured on one laptop, which also ran all agents. The figures are in [docs/OPERATIONS.md](docs/OPERATIONS.md#plan-the-size).
- The installation was tested on Debian 13 only, and the archive only with the Versity S3 gateway, not with Amazon S3.
- Replacing the CA means that every agent has to enrol again. There is no command that changes the databases' passwords.
- Messages of programs other than sshd, sudo and su in `auth.log`, such as `useradd`, are stored as `partial`.
- Syslog has been tested with rsyslog, `logger` and Python, not with real firewalls or switches. Many of them send variants of their own, which are stored as `partial`
  with the time of arrival.
- Notifications have been tested with a stand-in for Slack, not with Slack itself.
- Every new alert is one message. There is no summary yet if a hundred come at once, and no message when a health problem is over.
- While PostgreSQL is down, no alerts can be stored, so none are sent either. The detector catches up afterwards.
- Names given with `--by` on the command line prove nothing. The audit log also has the name of the operating system's user.
- Behind a reverse proxy, all users seem to come from the proxy's address: in the audit log and for the limit of failed logins.
- The secrets for the codes of authenticator apps are readable in PostgreSQL, so protect its backups like passwords.
- The audit log is kept forever. The databases' superuser can still change it.
- The interface is tested with Chromium only.
- Events are deleted after 30 days, those behind an alert too. The alert stays and says how many are missing.
- Rules can be turned off but not deleted.
- Most rules from the public Sigma collection need changes first: see [docs/RULES.md](docs/RULES.md).
- Threat indicators can only be IP addresses and networks. Events that were stored before an import aren't
  checked again.

## License

Sentrix is under the [MIT License](LICENSE). The attacks in `test/atomic` come from Atomic Red Team and have
[a license of their own](test/atomic/LICENSE), also MIT. The rules in `rules/sigmahq` come from the Sigma project, under the
[Detection Rule License](rules/sigmahq/LICENSE.md). The programs contain libraries under other permissive licenses. A release has their texts
in `THIRD_PARTY_LICENSES.txt`, which `make release` collects.
