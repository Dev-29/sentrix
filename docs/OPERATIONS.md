# Operations

How to install, back up, restore, upgrade and repair the server. The [README](../README.md) explains how to use it, and how to install agents.

## Install the server

You need a Linux host with systemd on x86-64, and Docker with Compose. It was tested on Debian 13. [Plan the size](#plan-the-size) says how large the host should be.
The server is one program that runs as the user `siem`. NATS, ClickHouse and PostgreSQL run in containers that only the host itself can reach.

**1. Build a release** on any computer with the tools that the README names under "Quick start", and copy `dist/sentrix-*.tar.gz` to the server:

```
make release
```

**2. Install it on the server:**

```sh
tar -xzf sentrix-*.tar.gz
cd sentrix-*/
sudo ./install.sh
```

It looks at the host first, and changes nothing if something is missing. Then it asks three questions:

| Question | Your answer |
|---|---|
| Name or address of this server | the one by which agents and browsers reach this host, such as `siem.example`. It goes into the server's certificate |
| Name of the first admin | any name, such as `alice` |
| May other computers open the web interface? | `y`: everyone in your network reaches its login page. `n`: only this host does, and others need an SSH tunnel |

It installs Docker, if that is missing, the databases, the server and the starter rules, and ends with the address of the web interface and a password that works until the first login. If it stops half-way, it says why.
Run it again then: it goes on where it stopped. All messages are in `/var/log/sentrix-install.log`.

**3. Open the web interface** at the address that it printed. The browser warns you, because it doesn't know the SIEM's CA. Before you go on, compare the fingerprint of the certificate with the one that the installation printed.
[Open the web interface to your network](#open-the-web-interface-to-your-network) says how to get rid of the warning. If you answered `n`, `ssh -L 8445:127.0.0.1:8445 siem.example` brings it to
<https://127.0.0.1:8445> on your own computer.

To install without questions, give the answers as options. `--address` can be there several times:

```
sudo ./install.sh --address siem.example --address 192.0.2.10 --admin alice --web local
```

### Check that it works

This attack should raise one alert. Create a token on the server. The command also prints the fingerprint of the CA:

```sh
sudo siem-admin token create
```

Enrol an agent for the test with that fingerprint, and paste the token when you are asked for it:

```sh
cat > /tmp/test-agent.json <<'JSON'
{
  "server_url": "https://127.0.0.1:8443",
  "state_dir": "/tmp/test-agent",
  "host_name": "test",
  "inputs": [{"path": "/tmp/test-auth.log", "source_type": "linux.auth", "timezone": "UTC"}]
}
JSON
bin/siem-agent enroll --config /tmp/test-agent.json --server https://127.0.0.1:8444 --ca-fingerprint sha256:...
```

Start it, and write 20 failed logins and a successful one to its log:

```sh
bin/siem-agent run --config /tmp/test-agent.json 2>/tmp/test-agent.log &
for i in $(seq 20); do
  echo "$(date -u '+%b %e %T') test sshd[811]: Failed password for root from 203.0.113.9 port 52144 ssh2"
done > /tmp/test-auth.log
echo "$(date -u '+%b %e %T') test sshd[811]: Accepted password for root from 203.0.113.9 port 52144 ssh2" >> /tmp/test-auth.log
```

After about a minute there is a new alert, "Brute force followed by successful login", with 21 events:

```sh
sudo siem-admin alert list
```

Stop the agent with `kill %1`. Then block it with `sudo siem-admin agent revoke` and the ID that `enroll` printed, or you get an alert that it has stopped. [The guide](GUIDE.md#5-add-the-computers-to-watch) says how to
add real hosts.

### What is where

| Path | Holds |
|---|---|
| `/etc/siem/siem.json` | the settings that the [README](../README.md#configuration) lists. Restart the server after a change: `sudo systemctl restart siem` |
| `/etc/siem/siem.env` | the credentials of the databases. They win over `siem.json` |
| `/etc/siem/certs` | the CA with its key, and the server's certificate |
| `/usr/local/bin/siem` | the program. `siem-admin` runs `siem admin` with the installed settings and needs root |
| `/usr/local/lib/siem` | the scripts for backups and certificates, the Compose file of the databases, and the agent's programs for the packages |
| `siem_clickhouse-data`, `siem_postgres-data`, `siem_nats-data` | Docker volumes with all data |

`sudo journalctl -u siem` shows the server's messages. `sudo docker compose --env-file /etc/siem/siem.env -f /usr/local/lib/siem/compose.yaml ps` shows the databases.

The server listens on these ports. Open only those that you need in your firewall:

| Port | For | Listens on |
|---|---|---|
| 8443 | agents | all addresses |
| 8444 | enrolling new agents | all addresses |
| 8443 and 8444 over UDP | agents that search for the server in their own network, because its address has changed | all addresses |
| 8445 | browsers | `127.0.0.1`, or all addresses if you allowed that during the installation |
| 6514 | syslog over TLS | `127.0.0.1`, once `syslog.sources` is set. See [the README](../README.md#receive-syslog) |
| 9464 | metrics, without authentication | `127.0.0.1` |

## Plan the size

This was measured with `make load`: 50 agents followed the logs of web servers, 80% of them requests to nginx and 20% `auth.log`, and all rules were on. Everything ran on one laptop with an Intel i7-1255U (10 cores), 15 GiB of memory
and an Intel SSDPEKNU010TZ NVMe SSD, also the 50 agents, which would normally have disks of their own.

| | |
|---|---|
| Rate | 5,000 events per second for 10 minutes, 3 million in total, four times |
| Lost, stored twice | none, none |
| From writing a line until it is stored | 2 s in the middle (p50). 3 to 5 s at most for 99% (p99), but 40 s while the SSD was slow, see below |
| From the last line of an attack until its alert | up to a minute, because the rules run once a minute, and 92 s while the SSD was slow |
| Memory at most | server 190 MB, ClickHouse 1.5 GB, NATS 860 MB, PostgreSQL 50 MB, each agent 40 MB |
| Processor on average | 1 core for all parts of the server together, less than 0.01 for each agent |
| Disk | 144 MB for a million events, whose lines were 201 MB in the logs |
| Most that it could do | 9,300 to 9,900 events per second for 40 seconds. More than that waits in the agents' buffers |

**This SSD, which is made for laptops, became about ten times slower for half a minute to a minute, in at least two of the four runs.** The agents then keep their events, and catch up afterwards. Once that happened just before the end, and the server was 18 seconds behind. An SSD for servers should not do that.

So the disk decides. Events are kept for 30 days:

| Events per second, on average over the day | Events a day | Disk for 30 days |
|---|---|---|
| 50 | 4 million | 19 GB |
| 500 | 43 million | 190 GB |
| 5,000 | 432 million | 1.9 TB |

- **Your own logs** can take more or less than these. After a day, look at the size of ClickHouse with `sudo docker system df -v`, and multiply it by 30.
- **Add room** for merging in ClickHouse, for the queue, which can take up to 10 GB, and for backups if you keep them on the same disk. Twice the size in the table is safe.
- **Use an SSD that is made for servers.** Every batch of events is flushed to disk before the agent may delete it. In the test, 37 MB were written per second at 5,000 events, and still 16 MB at 500, together with what the 50 agents wrote.
  That is 1 to 3 TB a day, which wears out an SSD for laptops within months or a few years. Compare it with the TBW that the manufacturer promises.
- **Memory:** 4 GB are enough for a small installation, and 8 GB for the rate above. A search over many events takes up to 2 GB more.

## Open the web interface to your network

Browsers don't know the SIEM's own CA. Get a certificate from a CA that they trust, for the name by which people reach the server. Don't add the SIEM's CA to the browsers instead: whoever got its key could then pose as
any website.

1. Copy the certificate and its key to `/etc/siem/certs/web.pem` and `/etc/siem/certs/web.key`, and let the server read them: `sudo chown root:siem /etc/siem/certs/web.*` and `sudo chmod 640 /etc/siem/certs/web.*`.
2. In `/etc/siem/siem.env`, change `SIEM_API_CERT_FILE` and `SIEM_API_KEY_FILE` to these files.
3. If you didn't allow it during the installation: in `/etc/siem/siem.json`, change `api.addr` to `":8445"`, or to the address of one network card. For port 443, write `":443"`.
4. Run `sudo systemctl restart siem`, and open the port in your firewall only for the network that needs it.

A new certificate from the same CA only needs a restart. The alert "Certificate of the server expires soon" also watches this one.

## Watch the SIEM

The SIEM raises [health alerts](../README.md#health-alerts) about itself. The page "Health" shows more. If the whole server is down, it can't raise an alert, so watch it from another system too:

- **Is it there?** `https://siem.example:8445/` answers with status 200 as long as the server runs.
- **Is there room?** ClickHouse, PostgreSQL and NATS keep their data below `/var/lib/docker/volumes`. If the disk is full, nothing is lost as long as the agents have room in their buffers, but nothing is stored either.
  An alert at 80% leaves time to react.
- **Metrics** for Prometheus are at `http://127.0.0.1:9464/metrics`. These matter most:

| Metric | Watch for |
|---|---|
| `queue_pending` | a number that stays high or grows: events arrive faster than they are stored |
| `processor_insert_failures_total` | any rise: ClickHouse refuses events, and they wait in the queue |
| `dlq_messages_total` | any rise: an event could not be processed and was put aside |
| `gateway_rejected_total` | `queue` means that the queue is full, `revoked` that a blocked agent still tries |
| `syslog_dropped_total` | any rise: these messages are lost |
| `notifications_total{result="failed"}` | a rise: nobody hears about alerts |
| `archive_days_total{status="failed"}` | a rise: the archive isn't reachable |

## Back up

```sh
sudo /usr/local/lib/siem/backup.sh /var/backups/siem
```

This makes a new directory whose name is the time, while the server keeps running. It holds all events, alerts, users and rules, the settings, the certificates with the CA's key, and all passwords. The script reads everything again, and only
then removes the ending `.partial` from the name. So a directory with that ending is a backup that failed.

- **Every night.** Put this line into `/etc/cron.d/siem-backup`, and delete old backups yourself:

  ```
  15 2 * * * root /usr/local/lib/siem/backup.sh /var/backups/siem
  ```

- **Keep it somewhere else,** or you lose it along with the server. Whoever can read it controls the SIEM, so encrypt it first, for example for the owner of a PGP key:

  ```
  sudo tar -c -C /var/backups/siem siem-20261230T021500Z | gpg --encrypt --recipient you@example.org > siem-20261230T021500Z.tar.gpg
  ```

- **What it doesn't have:** events that arrive after it started. Agents delete events once the server has stored them, so after a restore those between the backup and the failure are missing. Only the [archive](#keep-events-for-longer-than-30-days)
  can have them.

## Restore

You need a host without a SIEM, and a release of the same version or a newer one. Agents and browsers find the new host by itself if it takes over the name of the old one. Don't let them reach it yet.

**1. Restore the backup and start the server.** Unpack the release, and copy the backup next to it:

```sh
sudo apt-get update
sudo apt-get install -y docker.io docker-compose openssl
cd sentrix-*/
sudo deploy/restore.sh ../siem-20261230T021500Z
sudo deploy/install-server.sh
```

`restore.sh` checks the backup first, and refuses to overwrite an existing SIEM. At the end it compares the number of events.

**2. Block again what was blocked since the backup.** The backup doesn't know about it, so an agent that was revoked later is trusted again, and a user who was disabled later can log in:

```sh
sudo siem-admin user list
```

Use `sudo siem-admin user disable` and `sudo siem-admin agent revoke`. The page "Agents" lists the agents.

**3. Let the agents reach the new host.** They connect by themselves and send what they have kept, [also at a new address](#if-the-servers-address-changes) in their own network.

### Move to another host

Nothing is lost if you do it in this order:

1. Block the ports 8443, 8444 and those for syslog in the firewall of the old host. The agents now keep their events. Senders of syslog can't, so point them to the new host soon.
2. Wait until the page "Health" shows that no events are waiting. Then stop the server with `sudo systemctl stop siem`.
3. Make a backup, and restore it on the new host as above.

## Upgrade

Make a backup first. Then unpack the new release on the server and run its installation. It asks nothing this time. Write its version instead of `NEW`:

```
sudo /usr/local/lib/siem/backup.sh /var/backups/siem
tar -xzf sentrix-NEW.tar.gz
cd sentrix-NEW/
sudo ./install.sh
```

It keeps the settings, certificates and data, updates the tables, and starts the new version. The server is away for less than a minute, and the agents keep their events meanwhile. Rules that a release brings are only imported if you run
`sudo siem-admin rule import rules`. That replaces the starter rules, also those that you have changed, and leaves your own rules alone.

There is no way back to an older version, because it doesn't know the new tables. To go back, remove the SIEM and restore the backup with the old release.

Upgrade the agents afterwards: download the package on the page "Agents" again, and run it on each host. It keeps the settings and asks for no token. An older agent works with a newer server.

## Certificates

| Certificate | Valid for | Renewed |
|---|---|---|
| of an agent | 90 days | by the agent itself, after 60 days |
| of the server | 1 year | by you, see below. An alert reminds you 30 days before the end |
| of the CA | 10 years | by you, see below. An alert reminds you here, too |

`sudo openssl x509 -enddate -noout -in /etc/siem/certs/gateway.pem` shows the end of one.

### Renew the server's certificate

Name the host as you did during the installation:

```sh
sudo /usr/local/lib/siem/certs.sh /etc/siem/certs siem.example 192.0.2.10
sudo systemctl restart siem
```

Agents don't notice, because the CA is the same. The new certificate also has the names and addresses of the old one, because agents know the server by them.

### If the server's address changes

**In the same network, there is nothing to do.** This is so after a change of the Wi-Fi, for example. An agent that can't reach the server where it was asks the computers in its network, and accepts only the one with this server's certificate. In the tests that took
less than a minute. Until then it keeps its events. Packages from before the change also still work. Agents before version 1.3.0 can't do this: install the new package once, over the old agent.

This can't work in these cases:

- **The server and the agent are in different networks,** such as two Wi-Fis, or a network for guests that keeps its computers apart. The best answer is a name in the DNS, because only its address changes then. Otherwise
  [make a new certificate](#renew-the-servers-certificate) with the new address, change `server_url` in the agent's settings, and restart the service `siem-agent`. The settings are in `/etc/siem-agent/agent.json` or `C:\Program Files\siem-agent\agent.json`.
- **A firewall is in the way.** The server needs the ports 8443 and 8444 over UDP too. On a Linux host with `ufw`, the server's answer has to get in: `sudo ufw allow proto udp from any port 8443,8444`. Windows lets it in by default.
- **The network has only IPv6,** or `gateway.addr` names a single address.

### Replace the CA

Do this if someone may have got hold of `ca.key`, or before the CA ends. Every agent has to enrol again. The old certificates are worthless from the restart on:

```sh
sudo mv /etc/siem/certs /etc/siem/certs.old
sudo install -d -m 0750 -g siem /etc/siem/certs
sudo /usr/local/lib/siem/certs.sh /etc/siem/certs siem.example 192.0.2.10
sudo systemctl restart siem
```

Then download the package on the page "Agents" again, because it holds the CA's fingerprint. On each host, delete `identity.pem` in the agent's `state_dir` and nothing else, and run the package. It asks for a new token. The agent keeps its settings, its buffer and its
place in the logs, so nothing is lost or sent twice. It has a new ID now, so revoke the old one, or an alert says that it has stopped. If you use your own certificate for the web interface, copy it from `certs.old`. Delete `certs.old` at the end.

## Keep events for longer than 30 days

Events are deleted after 30 days. If you name a storage that is compatible with Amazon S3, the server first copies each day there. Add this to `/etc/siem/siem.env`, and restart the server:

```
SIEM_ARCHIVE_URL=https://s3.example/logs/siem
SIEM_ARCHIVE_ACCESS_KEY=...
SIEM_ARCHIVE_SECRET_KEY=...
```

- **Rights.** The key needs to write and read objects below that address, and nothing else. Use a bucket of its own, encrypted, and with object lock if nobody should be able to delete the copies.
- **When.** A day is copied two hours after it has ended, in UTC. If more events of that day arrive later, for example from an agent that was offline, it is copied again a day later.
- **Checked.** The server reads each file again and compares the number of events. A copy with fewer events than the one before isn't made. If a day can't be copied for 24 hours, there is an alert.
- **See the state** with `sudo siem-admin archive list`. `sudo siem-admin archive run` copies now what is due.

A million events took 67 MB in the archive, 2 seconds to copy, and up to 0.6 GB of ClickHouse's memory, measured with 10 million of them in one day.

Each day is one Parquet file such as `events-2026-12-30.parquet`, which many programs can read. The [names of the columns](../README.md#log-formats) are those of the database, such as `source_ip`. For example with ClickHouse:

```
sudo docker compose --env-file /etc/siem/siem.env -f /usr/local/lib/siem/compose.yaml exec clickhouse clickhouse local --query "
  SELECT timestamp, host_name, raw FROM s3('https://s3.example/logs/siem/events-2026-12-*.parquet', 'KEY', 'SECRET')
  WHERE source_ip = '203.0.113.9' ORDER BY timestamp"
```

A line with bytes that aren't valid UTF-8 has an empty `raw`, and the original in `raw_base64`.

## Troubleshooting

| What you see | What to do |
|---|---|
| `the server didn't start` | `sudo journalctl -u siem` says why. A message that names a setting means a mistake in `siem.json` or `siem.env` |
| `the databases aren't empty` when you restore | there are volumes of an earlier installation. If you don't need them, [remove them](#remove-the-server) |
| The agent logs `the server wasn't found in the local network either` | is the server running, and in the same network? [If the server's address changes](#if-the-servers-address-changes) says when an agent can find it |
| The agent logs `certificate is valid for …, not …` | the server's certificate doesn't have the name in `server_url`. [Make a new one](#renew-the-servers-certificate) with that name |
| The agent logs `certificate signed by unknown authority` | the CA was replaced since the agent enrolled, or it reaches another server. Enrol it again |
| The server doesn't accept a token (`status 403`) | it was used already, has expired or isn't complete. Create a new one |
| There is no package for the agent | the message says why. The address in it comes from the server's certificate, and the programs are in `/usr/local/lib/siem/agents`, where `install.sh` of a release puts them |
| `enroll` says that the CA doesn't have the expected fingerprint | compare it with the one that `sudo siem-admin token create` prints. If it is right, something between the agent and the server answers in its place |
| The agent logs that the gateway refuses its identity | it was revoked, or its certificate has ended while it was off. Delete `identity.pem` in its `state_dir`, and run the package with a new token |
| An agent runs, but there are no events | look at the agent's log for the file it can't read. On Linux its user must be in the group `adm`. Then see on the page "Health" whether its events are only unparsed |
| Events have the wrong time | the log has no time zone, and `timezone` of the input is wrong |
| Alert "Events are not stored as fast as they arrive" | is the disk full? Is ClickHouse running? `docker compose ps` as [above](#what-is-where) shows it. If only the amount is too large, find the busiest source on the page "Health" |
| The disk is full | make room, for example by deleting the oldest day as shown below |
| One-time codes are refused | the clocks of the server and the phone must agree within 30 seconds |
| No admin can log in | `sudo siem-admin user reset alice` prints a new password and removes the codes |
| Slack stays silent | `sudo siem-admin alert show 1` shows the error of the last attempt |

To delete all events of a day at once, if the disk is full. This can't be undone:

```
sudo docker compose --env-file /etc/siem/siem.env -f /usr/local/lib/siem/compose.yaml exec clickhouse sh -c \
  'clickhouse client --user "$CLICKHOUSE_USER" --password "$CLICKHOUSE_PASSWORD" --database "$CLICKHOUSE_DB" --query "ALTER TABLE events DROP PARTITION '"'2026-12-01'"'"'
```

## Remove the server

This deletes all events, alerts, users and keys, but not your backups:

```
sudo systemctl disable --now siem
sudo docker compose --env-file /etc/siem/siem.env -f /usr/local/lib/siem/compose.yaml down --volumes
sudo rm -r /etc/siem /usr/local/lib/siem /etc/systemd/system/siem.service /usr/local/bin/siem /usr/local/bin/siem-admin /var/log/sentrix-install.log
sudo userdel siem
```
