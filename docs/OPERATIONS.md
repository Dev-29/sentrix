# Operations

How to install, back up, restore, upgrade and repair the server. The [README](../README.md) explains how to use it, and how to install agents.

## Install the server

You need a Linux host with systemd on x86-64, and Docker with Compose. It was tested on Debian 13. [Plan the size](#plan-the-size) says how large the host should be.
The server is one program that runs as the user `siem`. NATS, ClickHouse and PostgreSQL run in containers that only the host itself can reach.

**1. Build a release** on any computer with the tools that the README names under "Quick start", and copy `dist/sentrix-*.tar.gz` to the server:

```
make release
```

**2. Install it on the server.** Replace the name and the address at the end with those by which agents and browsers reach this host. They go into its certificate:

```sh
sudo apt-get update
sudo apt-get install -y docker.io docker-compose openssl
tar -xzf sentrix-*.tar.gz
cd sentrix-*/
sudo deploy/install-server.sh siem.example 192.0.2.10
```

**3. Import the starter rules and create the first user.** The second command prints a password that works until the first login:

```sh
sudo siem-admin rule import rules
sudo siem-admin user create alice --role admin
```

**4. Open the web interface.** It listens on `127.0.0.1:8445` only. From your own computer, `ssh -L 8445:127.0.0.1:8445 siem.example` brings it to <https://127.0.0.1:8445>. The browser warns you, because it
doesn't know the SIEM's CA. [Open the web interface to your network](#open-the-web-interface-to-your-network) says how to use it without the tunnel and the warning.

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

Stop the agent with `kill %1`. Then block it with `sudo siem-admin agent revoke` and the ID that `enroll` printed, or you get an alert that it has stopped. [The README](../README.md#install-the-agent-on-a-linux-host) says how to
install agents on real hosts.

### What is where

| Path | Holds |
|---|---|
| `/etc/siem/siem.json` | the settings that the [README](../README.md#configuration) lists. Restart the server after a change: `sudo systemctl restart siem` |
| `/etc/siem/siem.env` | the credentials of the databases. They win over `siem.json` |
| `/etc/siem/certs` | the CA with its key, and the server's certificate |
| `/usr/local/bin/siem` | the program. `siem-admin` runs `siem admin` with the installed settings and needs root |
| `/usr/local/lib/siem` | the scripts for backups and certificates, and the Compose file of the databases |
| `siem_clickhouse-data`, `siem_postgres-data`, `siem_nats-data` | Docker volumes with all data |

`sudo journalctl -u siem` shows the server's messages. `sudo docker compose --env-file /etc/siem/siem.env -f /usr/local/lib/siem/compose.yaml ps` shows the databases.

The server listens on these ports. Open only those that you need in your firewall:

| Port | For | Listens on |
|---|---|---|
| 8443 | agents | all addresses |
| 8444 | enrolling new agents | all addresses |
| 8445 | browsers | `127.0.0.1`, until you change `api.addr` |
| 6514 | syslog over TLS | `127.0.0.1`, once `syslog.sources` is set. See [the README](../README.md#receive-syslog) |
| 9464 | metrics, without authentication | `127.0.0.1` |
