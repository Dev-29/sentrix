# Writing detection rules

A rule is a YAML file in one of two formats:

- **Native rules** count events (`threshold`) or look for events that follow others (`sequence`).
- **Sigma rules** describe single events. The SIEM supports the part of [Sigma](https://sigmahq.io) listed below.

A file with anything that the SIEM doesn't support is refused, and the error says why. Nothing is ignored, because
that would change what the rule means. The 99 rules in [rules/](../rules) are good starting points.

## From file to alert

```sh
bin/siem admin rule test my_rule.yml --events sample.ndjson   # try it
bin/siem admin rule import my_rule.yml                        # store it, or a whole folder
bin/siem admin rule list                                      # IDs, state, last run and errors
```

- An import adds new rules and updates those with the same `id`. If one file has a mistake, nothing is imported.
- A new rule looks at events that arrive from then on. An updated rule goes on where it was.
- `siem admin rule disable <id>` turns a rule off. Once it is on again, it doesn't look at events from the time it was off.

The detector runs each rule once a minute on the events that have arrived since the last run, so an alert usually comes within
a minute after its last event has arrived. It compares the times in the logs, not the times of arrival. Events that arrive late,
for example because an agent was offline, are therefore matched with the earlier ones around them.

**One alert per attack.** Matches of the same rule and the same group are one alert if they are at most an hour apart and the alert is
still open. An alert keeps up to 1,000 events per step and says if there were more.

If a rule is right but some of its alerts aren't needed, for example those about your own scanner, don't change the rule: add a
[suppression](../README.md#suppressions).

## Native rules

```yaml
id: 6f1c7f0e-6a55-4d0c-9d0f-0a8f5c1b7e21
title: Brute force followed by successful login
description: Many failures from one address, then a login.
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
tags: [attack.t1110]
```

| Key | Meaning |
|---|---|
| `id` | a UUID that stays the same when you change the rule; `uuidgen` makes one |
| `title` | one line, up to 256 bytes |
| `level` | `informational`, `low`, `medium`, `high` or `critical` |
| `description`, `tags` | optional |
| `type` | `threshold` or `sequence` |
| `group_by` | 1 to 5 fields. Events are counted separately for each combination of values. An event without one of them is skipped. |
| `window` | from `1s` to `24h`; all events of a match lie within it |
| `where`, `min_count` | for a threshold: which events count, and how many it takes |
| `distinct` | optional, for a threshold: a field. Then `min_count` is how many different values of it there must be, not how many events. Events without a value don't count. |
| `steps` | for a sequence: two steps, each with `name`, `where` and `min_count` |

In a sequence, the first step's events must come before the event of the last step or have the same time, because many logs
record only seconds. The last step's `min_count` must be 1.

An event that stands for several, such as `message repeated 5 times`, counts as that many.

With `distinct`, a rule finds what tries many different things, such as one address that tries many users. This one reports 10 different users, but not one user who fails 100 times:

```yaml
type: threshold
group_by: [source.ip]
window: 10m
where: { event.category: authentication, event.outcome: failure }
distinct: user.name
min_count: 10
```

### Conditions in `where`

The condition of a suppression has the same form, with up to 50 comparisons.

```yaml
where:
  event.category: web                            # all lines must fit
  source.ip|cidr: [10.0.0.0/8, 192.168.0.0/16]   # one value of a list must fit
  attributes.url.path|startswith: /admin
```

A list of such blocks means that one of them must fit. These modifiers work in both formats:

| Modifier | Fits if the field |
|---|---|
| none | equals the value |
| `contains`, `startswith`, `endswith` | has the text anywhere, at the start or at the end |
| `cidr` | is an address in the network (`source.ip` and `destination.ip`) |

- Text is compared without regard to upper and lower case.
- A `*` at the start or end of a value means the same as `endswith` or `startswith`, and at both ends `contains`. Elsewhere
  `*` and `?` are refused. Write `\*`, `\?` or `\\` for the character itself.
- Numbers and `true` or `false` can only be compared for equality.
- `null` and empty values are refused, because the SIEM doesn't tell a missing value from an empty one.

## Fields

| Fields | |
|---|---|
| Event | `event.category`, `event.action`, `event.outcome`, `event.count`, `event.id`, `raw`, `truncated`, `timestamp_suspect` |
| Origin | `host.name`, `agent.id`, `source_type`, `parse_status`, `asset.criticality` |
| Who and where | `user.name`, `source.ip`, `source.port`, `source.geo.country`, `source.asn`, `destination.ip`, `destination.port`, `threat.match` |
| Process | `process.name`, `process.pid`, `process.executable`, `process.command_line`, `process.parent.name` |

Everything else that a parser finds is an attribute. Write `attributes.` before its name, such as `attributes.url.path`:

| From | Attributes |
|---|---|
| `linux.auth` | `user.target.name`, `user.target.group.name`, `event.reason`, `process.tty`, `process.working_directory`, `ssh.auth_method`, `ssh.invalid_user`, `source.address` |
| `nginx.access`, `apache.access`, `caddy.access`, and web servers in `journald` | `url.decoded`, `url.path`, `url.query`, `url.domain` (not from nginx), `http.request.method`, `http.response.status_code`, `http.response.body.bytes`, `http.version`, `http.request.referrer`, `http.request.forwarded_for`, `user_agent.original`, `source.address` |
| `linux.audit` | `audit.key`, `audit.type`, `audit.id`, `audit.syscall`, `audit.exit`, `audit.op`, `audit.result`, `file.path`, `file.previous_path`, `user.audit.name`, `user.effective.name`, `user.target.name`, `process.parent.pid`, `process.tty`, `process.working_directory`, `service.name` |
| `windows.eventlog` | `winlog.event_id`, `winlog.channel`, `winlog.provider_name`, `winlog.event_data.<name>`, `winlog.user_data.<name>`, `winlog.logon.type`, `winlog.cleared_channel`, `event.reason`, `user.domain`, `user.target.name`, `user.target.group.name`, `process.parent.executable`, `process.integrity_level`, `file.path`, `malware.name`, `service.name`, `service.command_line`, `service.account`, `source.address`, `log.level` |
| containers in `journald` | `container.name`, `container.image.name` |
| `json` | every name in the line that isn't a field above |
| Threat feeds | `threat.feed`, `threat.indicator`, `threat.field`, `threat.description` |

`siem admin search` shows the values that your own events have. A misspelt field is an error, but a misspelt attribute isn't,
because any name is possible: test the rule.

## Sigma rules

A rule needs `id`, `title`, `level`, `logsource` and `detection`. `level` and `id` are optional in Sigma, but not here.

**Rules from the public Sigma collection:** those for Windows mostly work as they are, because the SIEM knows their names for fields. On 31 December 2026 it could read 1,090 of the 1,193 about program starts, 152 of the 165 about PowerShell scripts, 132 of the 146
about the log Security, and 535 of the 583 about what only Sysmon records, without those about loaded libraries (`image_load`). Of those about web servers, it could read 78 of 87 on 1 January 2027. The others need changes before they work. The SIEM refuses the names it doesn't know. Try each rule with your own events before you rely on it.

| `logsource` | Events |
|---|---|
| `product: linux`, `service: auth` | all of `linux.auth`, and those of `journald` with the facility `auth` or `authpriv` |
| `product: linux`, `service: sshd` or `sudo` | those of that program |
| `product: linux`, `service: auditd` | all of `linux.audit` |
| `category: webserver` | requests to web servers, from every log that has them (`event.category` is `web`) |
| `category: webserver`, `product: nginx` | `nginx.access` only |
| `product: windows`, `category: process_creation` | started programs, from the event 4688 or from Sysmon |
| `product: windows`, `category: ps_script` | PowerShell scripts, the event 4104 |
| `product: windows`, `service: security`, `system`, `powershell`, `windefend` or `sysmon` | all of that log |
| `product: windows`, `category: network_connection` or `dns_query` | connections and DNS queries. **Only Sysmon records these and all that follow** |
| the same with `file_event`, `file_delete`, `file_change` or `create_stream_hash` | files that were created or deleted, whose time was changed, or that got a named stream, such as the mark of a download |
| the same with `registry_event`, `registry_set`, `registry_add` or `registry_delete` | all changes of the registry, or only values, new keys or deleted ones |
| the same with `process_access`, `create_remote_thread` or `process_tampering` | what a program does to another one |
| the same with `pipe_created`, `wmi_event` or `driver_load` | named pipes, commands that WMI runs by itself, and drivers |
| the same with `sysmon_status` or `sysmon_error` | Sysmon itself |

| Part | Supported | Refused |
|---|---|---|
| Selections | fields with a value or a list, lists of such blocks | `null` and empty values. Texts without a field work only for `category: webserver` |
| Modifiers | `contains`, `startswith`, `endswith`, `cidr`, one per field. After one of them, `all` means that every value of the list must fit. `contains\|windash` also finds `/x` and longer dashes for `-x` | `re`, `cased`, `gt`, `lt`, `exists`, `base64` and all others |
| `condition` | `and`, `or`, `not`, brackets, `1 of name_*`, `all of name_*`, `1 of them`, `all of them` | `2 of`, `\| count()` and other aggregations, a list of conditions |
| Other | the usual descriptive keys | `timeframe`, correlation rules, filters, `taxonomy` |

With `product: windows`, the usual names work next to the SIEM's own:

| Name | Field |
|---|---|
| `Image`, `CommandLine`, `ProcessId` | `process.executable`, `process.command_line`, `process.pid` |
| `ParentImage`, `IntegrityLevel` | `attributes.process.parent.executable`, `attributes.process.integrity_level` |
| `OriginalFileName`, `Description`, `Product`, `Company`, `FileVersion`, `Hashes`, `CurrentDirectory`, `User`, `LogonId`, `ParentCommandLine`, `ParentProcessId`, `ParentUser` | `attributes.winlog.event_data.<name>`. **Only Sysmon records these.** Without it, a comparison with them never fits, so a rule that needs one finds nothing, and an exception with one doesn't work |
| `SourceImage`, `TargetImage` | `process.executable`, `attributes.process.target.executable` |
| `TargetFilename`, `ImageLoaded` | `attributes.file.path` |
| `TargetObject`, `Details` | `attributes.registry.path`, `attributes.registry.data` |
| `QueryName` | `attributes.dns.question.name` |
| `SourcePort`, `DestinationPort`, and with `cidr` also `SourceIp` and `DestinationIp` | `source.port`, `destination.port`, `source.ip`, `destination.ip` |
| `EventID`, `Channel`, `Provider_Name` | `attributes.winlog.event_id`, `attributes.winlog.channel`, `attributes.winlog.provider_name` |
| any other name, except in `process_creation` | `attributes.winlog.event_data.<name>`, so a misspelt one isn't an error. That is also true for the kinds of events that only Sysmon records. With `service: windefend`, `NewValue` stands for `New Value`, and so on |

With `category: webserver`, the names from the logs of IIS work, as public rules use them:

| Name | Field |
|---|---|
| `cs-uri-query`, `cs-uri` | the address, in any of three forms: `attributes.url.decoded`, `attributes.url.path` or `attributes.url.query`. In public rules, this name stands for the whole address, and some of them write it decoded and others as it was sent |
| `cs-uri-stem` | `attributes.url.path`, as it was sent |
| `cs-method`, `sc-status`, `cs-host` | `attributes.http.request.method`, `attributes.http.response.status_code`, `attributes.url.domain` |
| `cs-user-agent`, `cs-referer`, `cs-username`, `c-ip` | `attributes.user_agent.original`, `attributes.http.request.referrer`, `user.name`, `source.ip` |
| a text without a name, in a list | the address in the three forms, the user agent or the referrer contains it |

In your own rules, compare `attributes.url.decoded`, where an attack has only one form: lower or upper case doesn't matter, `%27` is `'`, a `+` in the query is a blank, and several blanks are one.
A comment in SQL is a blank too, and its text stands at the end. Put a blank where a word must end: `union select ` doesn't fit "credit union selection".

A selection that the condition doesn't use is refused too, unless its name starts with `_`.

Matching events with the same `host.name` and `source.ip` are one match if they are at most 5 minutes apart.

If a rule has an `author`, its alerts name them, also in messages to Slack and other programs. The license of the public rules asks for that.

## Testing a rule

`siem admin rule test` runs a rule on sample events with the same queries as the detector. It needs a running ClickHouse and
stores nothing. The sample has one event per line, either as an original log line with its `source_type`:

```json
{"source_type": "linux.auth", "host.name": "web01", "collected_at": "2026-12-29T10:00:05Z", "raw": "Dec 29 10:00:00 web01 sshd[811]: Failed password for root from 203.0.113.9 port 52144 ssh2"}
```

or with the fields themselves:

```json
{"@timestamp": "2026-12-29T10:00:00Z", "host.name": "web01", "source.ip": "203.0.113.9", "event.category": "authentication", "event.outcome": "failure"}
```

Both can be combined, for example to set `threat.match`. `collected_at` supplies the year of classic `auth.log` dates, and
`timezone` their zone, which is UTC if it is missing. The output has one line per alert:

```
match high "Brute force followed by successful login" source.ip=203.0.113.9 host.name=web01 first=... last=... events=21
21 events, 1 alerts
```

Rules in this repository have two samples in `test/testdata/rules`: `<rule>.match.ndjson`, whose lines are all part of exactly one
alert, and `<rule>.other.ndjson`, with similar events that must not cause one. `make test-integration` checks both.

## What the starter rules find

`make test-atomic` runs 20 tests in a virtual machine that can reach nothing but the server. Its agent reads the journal and, since 31 December 2026, the log of auditd. The tests are 18
attacks from [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team), and two of them again with `sudo` in front of each command.
Each is a file in [test/atomic/tests](../test/atomic/tests) that you can read.

| The rules caught | of 20 |
|---|---|
| at first, with the journal only | 8 |
| after two rules were added for attacks that had been missed | 10 |
| with auditd as well | 15 |

The first figure says more about attacks that nobody prepared for. The rules for auditd were written with the missed attacks in mind.

| Caught | Alert |
|---|---|
| Create an account, or reactivate a locked one, with `sudo` (T1136.001, T1078.003) | Account or access changed with sudo |
| View the `sudo` rules, or weaken them in two ways (T1087.001, T1548.003) | Account or access changed with sudo |
| Stop journald, delete the journal, delete another log (T1685) | Logging stopped or logs deleted with sudo |
| Read `/etc/shadow` with `sudo` (T1003.008) | Password hashes read with sudo |
| Guess the password of `sudo` (T1110.001) | Repeated wrong sudo passwords |
| Create an account, or reactivate a locked one, as root without `sudo` (T1136.001, T1078.003). **Only with auditd** | Cron jobs, services, accounts or SSH access changed |
| Write a file into `/etc/cron.d`, change `authorized_keys`, install a service (T1053.003, T1098.004, T1543.002). **Only with auditd** | Cron jobs, services, accounts or SSH access changed |

| Missed | Why |
|---|---|
| Change `journald.conf` with `sudo` (T1685) | the rules know commands that stop logging, not changes to its settings |
| Stop the service cron with `sudo` (T1489) | no rule, because administrators do that every day |
| Guess passwords over SSH (T1110.004) | **OpenSSH ended it after 6 to 8 failures.** Since version 9.8 it drops the connections of such an address for a while, so the 50 failures of "SSH brute force" are only reached on hosts with an older version or without `PerSourcePenalties` |
| Delete the shell's history, delete logs as root without `sudo` (T1070.003, T1685) | nothing records it. The rules for auditd don't watch these files |

Limits of the rules that were added:

- **Wrong passwords.** The rule counts commands that `sudo` refused, and needs 3 in 10 minutes. The guessing above made just that many. If one of the three tries for a command is right, `sudo` doesn't log the wrong ones before it as a refusal, so they don't count.
- **`/etc/shadow`.** The rule sees the command, not the file. `sudo sh` and then `cat /etc/shadow` leaves only `sh` in the log, and a script that reads the file only its own name.

**linPEAS,** a script that searches a host for ways to become root, was not one of these tests. On a Kali Linux with an agent it ran twice, for minutes each time. The only trace that both runs left, and nothing else on that computer did, is that it lists the cron jobs of the user twice within half a second.
"Search for ways to become root" was added for that. All four versions of linPEAS that were at hand, from 2024 to 2026, do it. The rule has these limits:

- **It knows a habit of linPEAS,** not the search itself. A changed version or another script gets past it.
- **Tools that manage hosts,** such as Ansible, may also list cron jobs several times in a row. Add a [suppression](../README.md#suppressions) for them, for example for `attributes.message` = `(root) LIST (root)`.
- **The agent has to read the journal.** `auth.log` doesn't have the cron jobs.

linPEAS also runs `sudo -l`. `sudo` logs that only if it refuses. If the user has no rights with `sudo` at all, "Refused sudo command" reports it. Otherwise that isn't reliable: it logs nothing if the user needs no password, or typed it a short time ago.
What linPEAS mostly does is reading files, and only auditd shows that.

**The four rules for auditd** need the setup from [Read the log of auditd](../README.md#read-the-log-of-auditd). Without it they find nothing. Their limits:

- **"Many refused tries to open secret files"** needs 20 tries of one user within 5 minutes. One run of linPEAS makes about 90. The first 20 came within 17 seconds in a virtual machine, but only after 4 minutes on a Kali Linux in daily use; `find /` alone makes 4 or 5. So someone who only tries `/etc/shadow`, or takes their time, stays below it.
  Search for `attributes.audit.key` = `sentrix_refused` to see such tries too. Whoever is root already is never refused anything.
- **"Cron jobs, services, accounts or SSH access changed"** also reports administrators and users who change their password. The package manager is left out, but not a package that creates an account. Add a [suppression](../README.md#suppressions)
  for a tool that manages your hosts, for example for its `process.executable`.
- **"Program started from a temporary folder"** sees `/tmp/tool` but not `bash /tmp/tool`, because then the program is `/usr/bin/bash`. Compilers cause false alarms: `go run` and `go test` start their programs from `/tmp`.
- **"auditd stopped or its rules changed"** is the last alert you get about what auditd would have seen. It doesn't notice `kill -9`, after which systemd starts auditd again,
  and not rules that systemd loads, because that happens at every start of the host.

**winPEAS** does the same on Windows. It ran twice on a laptop with Windows 11, and at first Sentrix had no rule for it. Two rules were added that find both runs, and nothing else in the 25,521 events that the laptop had sent in three days:

- **"Search for ways to become administrator"** reports a program that asks for the members of 10 different local groups. winPEAS asked for 18, and no other program on that laptop for more than two within 5 minutes. Windows 11 recorded this without a change of its settings.
  Programs that make an inventory of hosts may do the same. Add a [suppression](../README.md#suppressions) for them, for example for their `process.executable`.
- **"PowerShell script with attack tools"** looks for names and commands that are typical for attacks. Whoever changes these names gets past it. Windows records only the parts of a script that look suspicious to it, unless a policy turns on the logging of all scripts.
- Only `winPEAS.ps1` was tried, not `winPEAS.exe` or `winPEAS.bat`.

**The other six rules for Windows:** the two about Defender find what it recorded when it blocked winPEAS on that laptop, and when the owner then allowed it. The other four have never seen an attack on a real host, only invented events. None of the six raised a false alert there. Their limits:

- **"Defender found malware" and "Defender turned off or weakened"** need the log of Defender, which agents send if they were installed or updated with version 1.5.0 or later. If another virus protection is installed, Defender usually has nothing to report.
- **"Windows account created", "Account became administrator" and "Windows records less than before"** need what Windows records by default. If someone turns that off with `auditpol`, the last of them is the only one that reports it.
- **"Account became administrator"** knows the group Administrators and the three groups of administrators in a domain. It doesn't report someone who gets the same rights in another way, for example with the group Backup Operators.
- **"Service with a suspicious command installed"** looks at the command only. A service that starts a harmful program from `C:\Windows` looks like any other.

**The rules for web servers** need [the log of one](../README.md#watch-a-web-server). Seven are the project's own, and 15 are from the Sigma project, listed below. They were tried with 39 invented requests, in the formats of nginx, Apache and Caddy:

| | Found |
|---|---|
| 21 attacks, among them SQL injection in several disguises, scripts, paths to other folders, Log4Shell and commands | 21 |
| 5 attacks that are known to be missed | 0 |
| 13 harmless requests that look similar | 0 |

The rules were written with these attacks in mind, so real ones will be found less often. Their limits:

- **They see addresses, not what a form sends.** The attack wp2shell on WordPress, for example, does its decisive steps in forms. The rules know only the address it uses, the name of the tool and the web shell it leaves.
- **Most of them report that someone tried,** not that it worked. On a website that anyone can reach, expect such alerts every day. "Web server delivered a sensitive file", "Web shell of wp2shell opened in WordPress" and the rule for Grafana also look at the answer.
- **"SQL injection attempt" and "Command or code in a web request"** also report searches about programming. They miss attacks without typical words, such as `?cmd=ls`, `(SELECT password FROM users)` and commands in Base64.
- **"Web scan"** counts 20 different pages with an error within 5 minutes. Someone who takes more time, or uses many addresses, stays below it. A search engine that looks for pages you have deleted may reach it.
- **"Web password guessing"** needs an answer with 401 or 403. Many applications answer 200 to a wrong password. For WordPress there is a rule of its own.
- **Behind a proxy** all visitors have one address, and the rules that count become useless or wrong, unless [the web server takes the address from the proxy](../README.md#log-formats).

**The five rules about what a web server does** need [auditd and the log of the web server](../README.md#watch-a-web-server), set up with `--audit --web`:

| Rule | Level |
|---|---|
| Web attack and a program started by the web server: both within a minute | critical |
| New program file on a website and a program that attackers use: both within an hour | critical |
| Web server started a typical attack program, such as `whoami`, `curl` or a shell that waits for commands | high |
| Program file in an upload folder of a website, such as `uploads/picture.php` | high |
| Web server wrote a program file, such as `.php`, anywhere else | medium |

Their limits:

- **Installing or updating a plugin in the browser** raises the last one, because the web server then writes programs itself. If you do that often, add a [suppression](../README.md#suppressions) for a limited time.
- **Websites that start programs on purpose,** for example to ping a host or to run a script in Python, raise "Web server started a typical attack program". PHP's `mail()`, ImageMagick, git and PHP itself aren't in its list.
- **Names count.** Whoever copies `whoami` to another name gets past the list, unless the copy is in `/tmp` or has the name of a program file.
- **Folders for caches are left out,** because frameworks write PHP there all the time, and so are files named `index.php` in upload folders, except for the last rule. Someone who knows this can hide a file there, but not the programs it starts.
- **The critical ones don't prove that one caused the other.** They report that both happened on the same host within that time, in either order, because many web servers log a request only when it has ended.
- **Containers:** the kernel sees programs in containers as well, if their user has the number of one of the users above. The event has the name that the host gives this number, which can be
  a different one: nginx in its official container appeared as `uuidd` on a test machine with Debian. Files inside a container aren't watched.

### Rules from the Sigma project

The 62 rules in [rules/sigmahq](../rules/sigmahq) are from the public collection, unchanged and under [a license of their own](../rules/sigmahq/LICENSE.md). 47 of them are for Windows and 15 for web servers.

25 need the [recording of programs and scripts](../README.md#record-programs-and-scripts-on-windows), which `Install with more logging.cmd` turns on. These were chosen because they work without Sysmon, cover what attackers do on almost every host, and expect few false alerts.

| Rule | Level |
|---|---|
| HackTool - Rubeus Execution | critical |
| Sticky Key Like Backdoor Execution | critical |
| Audit Policy Tampering Via Auditpol | high |
| Boot Configuration Tampering Via Bcdedit.EXE | high |
| Bypass UAC via Fodhelper.exe | high |
| HackTool - Bloodhound/Sharphound Execution | high |
| HackTool - Mimikatz Execution | high |
| HackTool - Potential Impacket Lateral Movement Activity | high |
| HackTool - winPEAS Execution | high |
| LSASS Dump Keyword In CommandLine | high |
| PowerShell Download and Execution Cradles | high |
| PowerView PowerShell Cmdlets - ScriptBlock | high |
| Process Memory Dump Via Comsvcs.DLL | high |
| Remotely Hosted HTA File Executed Via Mshta.EXE | high |
| Security Privileges Enumeration Via Whoami.EXE | high |
| Shadow Copies Deletion Using Operating Systems Utilities | high |
| Suspicious Command Patterns In Scheduled Task Creation | high |
| Suspicious Double Extension File Execution | high |
| Suspicious Eventlog Clearing or Configuration Change Activity | high |
| Suspicious Microsoft Office Child Process | high |
| Suspicious PowerShell Encoded Command Patterns | high |
| Suspicious Process By Web Server Process | high |
| Suspicious Process Created Via Wmic.EXE | high |
| Firewall Disabled via Netsh.EXE | medium |
| Suspicious Download Via Certutil.EXE | medium |

For 13 of them, the Sigma project has an event recorded during such an attack, and each finds its own. All 25 were also tried with invented events, and five of them with harmless commands on a real Windows 11. How often they are wrong on ordinary computers isn't known yet: on that laptop there was no false alert, but that was only within half an hour. Known limits:

- **They look at names and command lines.** Whoever renames a tool or writes an option in another way gets past many of them.
- **"HackTool - winPEAS Execution"** knows the file names and options of `winPEAS.exe`. The script `winPEAS.ps1` raises the two alerts described above.
- **"Password database of Windows copied"** isn't from the collection. The public rule for it needs regular expressions, which the SIEM doesn't support.

The other 22 need [Sysmon](../README.md#record-more-with-sysmon). Only "Uninstall Sysinternals Sysmon" also works without it, unless the program has another name:

| Rule | Level |
|---|---|
| CobaltStrike Named Pipe | critical |
| Hacktool Execution - Imphash | critical |
| Sticky Key Like Backdoor Usage - Registry | critical |
| DNS Query Tor .Onion Address - Sysmon | high |
| Disable Windows Defender Functionalities Via Registry Keys | high |
| HackTool - Potential CobaltStrike Process Injection | high |
| LSASS Process Memory Dump Files | high |
| Network Connection Initiated From Process Located In Potentially Suspicious Or Uncommon Location | high |
| New RUN Key Pointing to Suspicious Folder | high |
| Outbound Network Connection Initiated By Script Interpreter | high |
| Potential ClickFix Execution Pattern - Registry | high |
| Potential Defense Evasion Via Rename Of Highly Relevant Binaries | high |
| PowerShell Logging Disabled Via Registry Key Tampering | high |
| Service Binary in Suspicious Folder | high |
| Suspicious Binaries and Scripts in Public Folder | high |
| Suspicious Process Access of MsMpEng by WerFaultSecure - EDR-Freeze | high |
| Suspicious Process Access to LSASS with Dbgcore/Dbghelp DLLs | high |
| Suspicious Scripting in a WMI Consumer | high |
| Suspicious Startup Folder Persistence | high |
| Uncommon Network Connection Initiated By Certutil.EXE | high |
| Uninstall Sysinternals Sysmon | high |
| Wdigest Enable UseLogonCredential | high |

"Sysmon stopped or its settings changed" isn't from the collection. For 9 of the 22, the Sigma project has a recorded event, and each finds its own. All were tried with invented events. On a real laptop, five of the 22 and "Sysmon stopped or its settings changed" found harmless tests, and none raised a false alert in a few hours of use. Known limits:

- **They see what [deploy/sysmon.xml](../deploy/sysmon.xml) records,** and nothing else. It would record 42 of the 49 attacks on the registry that the Sigma project has recorded, but only 10 of the 28 with new files: most of those write to places where ordinary programs write all the time. Of the connections, it leaves out the [search for devices](../README.md#record-more-with-sysmon) in the local network.
- **Names of computers in connections stay empty** (`DestinationHostname`), because Sysmon would have to ask for each one. Rules that need them find nothing. The names are in the DNS queries.
- **"New RUN Key Pointing to Suspicious Folder"** also reports ordinary programs that start themselves from `AppData\Roaming`. Add a [suppression](../README.md#suppressions) for them.
- **"HackTool - Potential CobaltStrike Process Injection"** looks at the end of an address. By chance, about one in 20,000 is the same.

The 15 for web servers were chosen because their patterns are specific, or because the weakness is in software that people often run themselves:

| Rule | Level |
|---|---|
| Grafana Path Traversal Exploitation CVE-2021-43798 | critical |
| CVE-2021-41773 Exploitation Attempt | high |
| Cross Site Scripting Strings | high |
| Java Payload Strings | high |
| JNDIExploit Pattern | high |
| Log4j RCE CVE-2021-44228 in Fields | high |
| Potential CVE-2022-46169 Exploitation Attempt | high |
| Potential CVE-2023-23752 Exploitation Attempt | high |
| Potential CVE-2023-25157 Exploitation Attempt | high |
| WordPress Wp2shell Exploitation Tool User-Agent | high |
| CVE-2023-22518 Exploitation Attempt - Vulnerable Endpoint Connection (Webserver) | medium |
| Path Traversal Exploitation Attempts | medium |
| RedTail Cryptominer User-Agent | medium |
| Suspicious User-Agents Related To Recon Tools | medium |
| WordPress Wp2shell REST Batch Endpoint Exploitation | medium |

Two public rules were left out on purpose, because they report ordinary requests: "Server Side Template Injection Strings" finds the `{{campaign.name}}` of many advertisements, and "Source Code Enumeration Detection by Keyword" each `git clone` from a server of your own.

So without auditd the rules see mostly what goes through `sudo`, SSH, `su` and the web server, and miss what an intruder does in a root shell. With it, they also see the usual ways to stay on a host. Only a small part of Atomic Red Team was tried,
and nothing of it on Windows.

## Limits

A rule file can have 64 KB and 500 comparisons. One query may take 30 seconds. One search of a rule leads to at most 1,000 alerts;
`rule_matches_dropped_total` counts the rest. A rule that fails is tried again a minute later without missing events, and
`siem admin rule list` shows the error.
