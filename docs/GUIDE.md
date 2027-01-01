# Sentrix, step by step

This guide takes you from an empty server to your first real alert, and then through daily use. Do the steps in order. Each one ends with
a check, so you notice at once if something is wrong.

1. [What you need](#1-what-you-need)
2. [Build the release](#2-build-the-release)
3. [Install the server](#3-install-the-server)
4. [Log in](#4-log-in)
5. [Add the computers to watch](#5-add-the-computers-to-watch)
6. [Raise your first alert](#6-raise-your-first-alert)
7. [Daily use](#7-daily-use)
8. [Collect more](#8-collect-more)
9. [Get alerts in Slack](#9-get-alerts-in-slack)
10. [Back up and upgrade](#10-back-up-and-upgrade)
11. [Remove it](#11-remove-it)
12. [If something doesn't work](#12-if-something-doesnt-work)

**How it works:** an *agent* on each host reads its logs and sends them, encrypted, to the *server*. The server stores them, compares them with
*rules*, and raises an *alert* if one fits. You work with it in the browser.

If you only want to try it on one computer or change the code, use the [quick start](../README.md#quick-start) instead.

## 1. What you need

| | |
|---|---|
| A server | Debian 13 on x86-64, with 4 GB of memory or more, and root rights with `sudo`. Other Linux systems with systemd and Docker should work, but weren't tested |
| Disk | 20 GB is enough to start. [Plan the size](OPERATIONS.md#plan-the-size) shows how much your logs need. Use an SSD |
| Hosts to watch | Linux with systemd, on x86-64. The agent for Windows [has run on only one real Windows so far](../README.md#install-the-agent-on-a-windows-host) |
| Your phone | an authenticator app, such as Google Authenticator or Aegis. Admins have to use one |

The commands use these two values. **Replace them with your own everywhere:**

| In this guide | Your value |
|---|---|
| `siem.example` | the name by which the other hosts reach the server |
| `192.0.2.10` | its IP address |

If your server has no name in the DNS, add this line to `/etc/hosts` on each host: `192.0.2.10 siem.example`

## 2. Build the release

You can do this on the server or on any other Debian computer. First install the tools. Debian's own Go and Node.js are too old:

```sh
sudo apt-get update
sudo apt-get install -y git make curl ca-certificates xz-utils
cd /tmp
curl -fsSLO https://go.dev/dl/go1.27.5.linux-amd64.tar.gz
curl -fsSLO https://nodejs.org/dist/v24.24.0/node-v24.24.0-linux-x64.tar.xz
sha256sum --check <<'SUMS'
174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91  go1.27.5.linux-amd64.tar.gz
e18f625c59096773a08eabc889e41a9b44a265478ca3ad36441b66f8216dde17  node-v24.24.0-linux-x64.tar.xz
SUMS
sudo tar -C /usr/local -xzf go1.27.5.linux-amd64.tar.gz
sudo tar -C /usr/local --strip-components=1 -xJf node-v24.24.0-linux-x64.tar.xz
export PATH="$PATH:/usr/local/go/bin"
```

**Check:** `sha256sum` prints `OK` twice. If it doesn't, stop: the download is damaged or was changed.

Then get the code and build it:

```sh
cd ~
git clone https://github.com/Dev-29/sentrix.git
cd sentrix
make release
ls dist/sentrix-*.tar.gz
```

**Check:** the last command shows one file, such as `dist/sentrix-v1.7.0.tar.gz`. It has everything that the server and the agents need. If you built
it on another computer, copy it to your home directory on the server:

```
scp dist/sentrix-*.tar.gz you@siem.example:
```

If you built it on the server itself, use this instead:

```sh
cp ~/sentrix/dist/sentrix-*.tar.gz ~
```

## 3. Install the server

On the server:

```sh
cd ~
tar -xzf sentrix-*.tar.gz
cd sentrix-*/
sudo ./install.sh
```

It asks three questions:

1. **Name or address of this server:** your value for `siem.example`, or your value for `192.0.2.10` if the server has no name.
2. **Name of the first admin:** your own name. This guide uses `alice`.
3. **May other computers open the web interface?** Answer `y` if you trust your network, for example at home. With `n`, you need a tunnel in step 4.

Then it installs Docker, the databases, the server and the detection rules, which takes some minutes.

**Check:** it ends with `Web interface`, `User` and `First password`. Copy the password now, because it isn't shown again.

If it stops with `PROBLEM`, it hasn't changed anything yet. If it stops later, run `sudo ./install.sh` again when the cause is gone.

If the server has a firewall, open the ports 8443 and 8444 for the hosts that you want to watch, and 8445 for your own computer if you answered `y`. For example with `ufw`:

```
sudo ufw allow from 192.0.2.0/24 to any port 8443,8444 proto tcp
sudo ufw allow from 192.0.2.0/24 to any port 8443,8444 proto udp
```

## 4. Log in

If you answered `n` to the third question, open a tunnel **from your own computer** first, and leave it open:

```
ssh -L 8445:127.0.0.1:8445 you@siem.example
```

1. Open the address after `Web interface` in your browser. It warns you, because it doesn't know the certificate that the server made for itself. Look at the certificate: if its SHA-256 fingerprint is the one that the installation printed, you can accept it.
2. Log in as `alice` with the password from step 3.
3. Choose your own password, with at least 15 characters. A few random words are easy to remember.
4. Scan the QR code with your authenticator app, and type the code that it shows.

**Check:** you see the page "Overview". It says that no agent is enrolled yet.

To use it without the warning, see [Open the web interface to your network](OPERATIONS.md#open-the-web-interface-to-your-network).

## 5. Add the computers to watch

In the web interface, open the page "Agents" and choose "Add an agent". It leads you through these steps and says when the computer has joined:

1. **Download the package** for Linux or Windows. You need it only once, because it fits all computers with that system. It has no secret in it.
2. **Copy it to the computer** and start it there. On Linux, in the folder with the file:

   ```sh
   sudo sh sentrix-agent-linux.sh
   ```

   On Windows, right-click the ZIP file, choose "Extract All", and start `Install.cmd` in the new folder. Windows warns first, because the package isn't signed: choose "More info", then "Run anyway".
3. **Create a token** on the page, and paste it on the computer when it asks. A token works once and for 15 minutes, so each computer needs its own. If you mistype it, you are asked again.

**Check:** the page says that the computer has joined, within half a minute.

If the installation stops half-way, start it again: it goes on where it stopped. If the page keeps waiting, the computer can't reach port 8443 of the server.

**If the server gets another address,** for example in another Wi-Fi, the agents in the same network find it again by themselves, usually within a minute. They need no new package. [More about this](OPERATIONS.md#if-the-servers-address-changes).

The agent runs without root or administrator rights. On Linux it reads the journal of systemd, which has the logins, `sudo` and the messages of all services. On Windows it reads the most important logs: logins, services, PowerShell and Microsoft Defender.

**Without the web interface,** these commands on the server make the package and the token:

```sh
sudo siem-admin agent package linux
sudo siem-admin token create
```

To be sure that nobody changed the package on its way, compare its checksum on the computer, with `sha256sum sentrix-agent-linux.sh`, with the one that the first command printed. The page "Audit log" has it too.

## 6. Raise your first alert

Do something on that host that an attacker would do: read the file with the password hashes. The output is thrown away, so nothing is shown or changed:

```sh
sudo cat /etc/shadow > /dev/null
```

**Check:** after a minute or two, the page "Alerts" has "Password hashes read with sudo". You see it on the server too:

```sh
sudo siem-admin alert list
```

**You are done with the setup.** Repeat step 5 for each host.

## 7. Daily use

### Work on an alert

1. The page "Overview" has the alerts to look at first. "Alerts" has all of them. Sort by "Highest risk first" if there are many.
2. Click on an alert to see what happened next to the list. "Open full page" shows each event behind it.
3. Under "Look wider", click on an address, a user or a host to see everything else it did in the last 30 days.
4. Click on "Start investigating", so that others know someone is on it. Write down what you find with "Add note".
5. Choose a reason next to "Close as", and click on "Close alert":
   - **Real incident:** it was an attack.
   - **False positive:** the rule was wrong.
   - **Benign:** it happened, but it was harmless.

An attack that goes on is added to its open alert. You don't get a new one for each event.

### Search

For a quick search, type an address, a host, a user or a part of a line into the field at the top of any page.

On the page "Search", you can combine filters. Type the name of a field, such as `source.ip`, and choose what its value must be. Or click on one of the most frequent values under "Narrow down". All times are in UTC. Some useful filters:

| To find | Filter |
|---|---|
| failed logins | `event.category` must be `authentication`, and `event.outcome` must be `failure` |
| everything from one address | `source.ip` must be the address |
| commands run with `sudo` | `event.action` must be `sudo_command` |
| everything from one host | `host.name` must be its name |

"Export as CSV" saves the result. On the server, the same works without a browser:

```sh
sudo siem-admin search --last 24h --field event.action=sudo_command
```

### Stop alerts that you expect

If a rule is right, but one case is normal for you, such as a backup that reads `/etc/shadow` each night, don't turn the rule off. Open it on the page "Rules" and
use "Add a suppression" to describe only that case. A suppression ends by itself, so that somebody checks it again.

### Let others in

On the page "Users", "Add user" creates one and shows the first password:

| Role | May |
|---|---|
| viewer | read and search |
| analyst | also work on alerts and add suppressions |
| admin | also change rules, agents and users |

### Look after the SIEM itself

The page "Health" shows agents that stopped, logs that went quiet, and anything that waits. The most important of these raise alerts by themselves.
If the whole server is down it can't tell you, so [watch it from another system](OPERATIONS.md#watch-the-siem) too.

### Write your own rules

[RULES.md](RULES.md) explains the format, how to test a rule before you use it, and what the included rules don't find.

## 8. Collect more

**Web servers.** With the log of nginx, Apache or Caddy, the SIEM sees who looks for weaknesses in your website: SQL injection, attack tools, guessed passwords and files that nobody should get. Tick "Also its web server"
under "Add an agent", or simply add `--web` to the command. This also works on a computer that has the agent already, and then it needs no token:

```sh
sudo sh sentrix-agent-linux.sh --web
```

With `--audit --web`, the SIEM also reports when an attack seems to have worked: if the web server starts programs that attackers use, or writes a new PHP file. Restart the web server once after that.

If the script doesn't know `--web`, it is from before version 1.7.0: download the package again on the page "Agents".

For web servers in containers, Docker has to write to the journal. Put this into `/etc/docker/daemon.json`, restart Docker, and create the containers again, for example with `docker compose up -d --force-recreate`:

```json
{"log-driver": "journald"}
```

[Watch a web server](../README.md#watch-a-web-server) says more about it, also what this can't see.

**Other log files.** Add them to `inputs` in `/etc/siem-agent/agent.json` on the host, for example for an application:

```json
"inputs": [
  {"type": "journald"},
  {"path": "/var/log/shop/events.log", "source_type": "json", "timezone": "UTC"}
]
```

`timezone` is the zone in which the log writes its times, such as `Europe/Berlin`. Then restart the agent:

```sh
sudo systemctl restart siem-agent
```

[Log formats](../README.md#log-formats) lists all that it understands. Don't read `/var/log/auth.log` next to the journal: it has the same logins again, and they would count twice.

**Files and programs on Linux.** With auditd, the SIEM also sees who searches a computer for secrets, changes cron jobs or `authorized_keys`, or starts programs from `/tmp`. Choose "Also files and programs"
under "Add an agent", or simply add `--audit` to the command. This also works on a computer that has the agent already, and then it needs no token:

```sh
sudo sh sentrix-agent-linux.sh --audit
```

It installs auditd if it is missing, so the computer must reach the sources of its packages. Rules that auditd already has stay as they are.

**Check:** at the end it says "auditd records files and programs, and the agent sends that too". If it says nothing about auditd, the package is from before version 1.4.0: download it again. [Read the log of auditd](../README.md#read-the-log-of-auditd) says what is recorded and what isn't.

**Programs and scripts on Windows.** By itself, Windows doesn't record which programs start. Most rules for Windows need that. Choose "Also programs and scripts" under "Add an agent", or simply start `Install with more logging.cmd` instead of `Install.cmd`.
This also works on a computer that has the agent already, and then it needs no token. Passwords in commands and scripts are recorded too, so tell the people who use the computer.

**Check:** at the end it says "Windows now records each start of a program with its command line, and each PowerShell script". If the file isn't in the package, that is from before version 1.5.0: download it again.
[Record programs and scripts on Windows](../README.md#record-programs-and-scripts-on-windows) says what is changed and how to undo it.

**Connections, DNS and the registry on Windows.** Sysmon, a part of Windows 11 and Windows Server 2025 that is turned off by default, records these. Choose "Also connections, DNS and the registry" under "Add an agent", or simply start `Install with Sysmon.cmd` instead.
It also does all that `Install with more logging.cmd` does, and works on a computer that has the agent already. It records which websites people visit, so tell those who use the computer. Expect about twice as many events.

**Check:** at the end it says "Sysmon now records connections, DNS queries, changes in the registry and more". If it asks for a restart, restart the computer and start the same file again. If it says that this Windows doesn't have Sysmon, everything else works without it.
If the file isn't in the package, that is from before version 1.6.0: download it again. [Record more with Sysmon](../README.md#record-more-with-sysmon) says more.

**Firewalls, switches and other devices** can send [syslog](../README.md#receive-syslog).

## 9. Get alerts in Slack

1. In Slack, create an [incoming webhook](https://docs.slack.dev/messaging/sending-messages-using-incoming-webhooks) for a channel.
2. On the server, open the settings with `sudo nano /etc/siem/siem.env`, and add its address as a new line:

   ```
   SIEM_NOTIFY_SLACK_URL=https://hooks.slack.com/services/...
   ```

3. Restart the server with `sudo systemctl restart siem`.

Each new alert is now sent once. Keep the address secret: whoever has it can write to your channel. Other programs can get a [webhook](../README.md#notifications).

## 10. Back up and upgrade

**Back up** while the server runs:

```sh
sudo /usr/local/lib/siem/backup.sh /var/backups/siem
```

The backup holds everything, also all keys and passwords, and it isn't encrypted. [OPERATIONS.md](OPERATIONS.md#back-up) shows how to do it every night, how to encrypt it, and how to restore it.

**Upgrade** in this order:

1. Make a backup.
2. Get the new code with `git pull` in the directory `sentrix`, build it again as in step 2, and copy the new file to the server.
3. Unpack it there, and run `sudo ./install.sh` in the new directory. It asks nothing this time, and your data and settings stay.
4. Run `sudo siem-admin rule import rules` there to get new rules. This replaces the included rules that you have edited, but not your own.
5. Download the package again, and run it on each host. It replaces the agent, asks for no token and keeps the settings. There is no hurry, because older agents work with a newer server.

## 11. Remove it

**An agent:** revoke it on the page "Agents" first, or you get an alert that it stopped. Then on the host:

```sh
sudo systemctl disable --now siem-agent
sudo rm -r /etc/siem-agent /var/lib/siem-agent /usr/local/bin/siem-agent /etc/systemd/system/siem-agent.service
sudo systemctl daemon-reload
sudo userdel siem-agent
```

**The server,** with all its events, alerts and keys: see [Remove the server](OPERATIONS.md#remove-the-server). This can't be undone.

## 12. If something doesn't work

| What you see | What to do |
|---|---|
| `install.sh` stops | the last lines say why. `/var/log/sentrix-install.log` and `sudo journalctl -u siem` show more |
| The installation of the agent can't connect | does the name lead to the server? Try `getent hosts siem.example`. Is port 8444 open in the firewall? |
| The server doesn't accept the token | it was used already, is older than 15 minutes, or isn't complete. Create a new one |
| "The server's certificate has no name or address that other computers can use" | [make a new certificate](OPERATIONS.md#renew-the-servers-certificate) with the name of the server |
| A host has stopped reporting since the server or the host changed its network | both must be in the same network, and the agent must be version 1.3.0 or newer. [When an agent can find the server](OPERATIONS.md#if-the-servers-address-changes) |
| The agent runs, but its host isn't on the page "Agents" | `sudo journalctl -u siem-agent` on the host says why. Often port 8443 is closed |
| `certificate is valid for ..., not ...` | the agent uses a name or address that you didn't give during the installation. [Make a new certificate](OPERATIONS.md#renew-the-servers-certificate) with it |
| No alert in step 6 | wait two minutes. Does `sudo siem-admin rule list` show 14 rules and more? Does the search find `event.action` = `sudo_command`? |
| The code from the app is refused | the clocks of the phone and the server must agree within 30 seconds |
| You lost your password or phone | `sudo siem-admin user reset alice` prints a new password |

More is in [Troubleshooting](OPERATIONS.md#troubleshooting).
