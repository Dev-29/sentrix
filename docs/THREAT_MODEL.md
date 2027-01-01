# Threat model

This is a review of Sentrix with STRIDE: for each place where data or commands cross from something less trusted into
something more trusted, it lists what an attacker could do there. The six kinds of threat are **S**poofing (posing as someone
else), **T**ampering, **R**epudiation (denying an action), **I**nformation disclosure, **D**enial of service and **E**levation
of privilege.

Each threat has an answer, and next to it either the names of the tests that show it, or the number of a [risk that is
accepted](#accepted-risks). `make test` fails if a test named here doesn't exist, or if a threat has neither. `make test-install`
installs the server on a fresh machine and checks it there.

## What is protected, and from whom

| Worth protecting | Why |
|---|---|
| The stored events | they are the evidence, and an intruder wants to change or hide them |
| Detection and alerts | an intruder wants them to stay quiet, or to drown a real alert in false ones |
| The contents of the logs | they name people, addresses and habits, and sometimes hold a password that someone typed in the wrong field |
| Keys and passwords | the CA key, the databases' credentials, the users' passwords and codes, the notification URLs |
| The monitored hosts | an agent runs on each of them |

| Attacker | Can already |
|---|---|
| Outsider | reach the ports for agents, syslog or browsers, and write lines into logs by failing to log in or by requesting web pages |
| Intruder | control a monitored host, with its agent and the agent's key |
| Insider | log in to the web interface with a role that is lower than the one they need |
| Local user | run programs on the server without being root |

Whoever is root on the server, or controls the databases, controls the SIEM (R1).

```text
 monitored hosts                       the server                                 outside
┌────────────────┐  1 mTLS      ┌──────────────────────────────────┐
│ logs ─► agent ─┼─────────────►│ gateway ─► queue ─► processor    │  7 HTTPS   ┌──────────────────┐
│                │  2 token     │   ▲                    │ 4       ├───────────►│ Slack, webhook,  │
└────────────────┘─────────────►│   │         detector ◄─┤         │            │ archive storage  │
┌────────────────┐  3 syslog    │   │            │       ▼ 6       │            └──────────────────┘
│ other devices  ├─────────────►│ syslog         └─► databases     │  5 HTTPS   ┌──────────────────┐
└────────────────┘              │                        │   API ◄─┼────────────┤ browsers         │
                                └──────────8───────────────────────┘            └──────────────────┘
                                 command line, files, backups          9 where the software comes from
```

## 1. Agents to the gateway

| | Threat | Answer | Shown by |
|---|---|---|---|
| S | Someone without an agent's key sends events | The gateway completes the TLS 1.3 handshake only with a client certificate from its own CA | `TestRefusesClientsWithoutAValidCertificate` |
| S | An agent sends events in the name of another agent | The agent's ID comes from its certificate. One in the request is ignored | `TestForgedAgentIDHasNoEffect`, `TestForgedIdentityIsIgnored`, `TestAgentIdentity` |
| S | An agent gives its events the name of another host | The host name is what the agent says it is. The agent's ID is next to it | R2 |
| S | A false gateway collects logs | An agent sends logs only to a server with a certificate from the CA it enrolled with | `TestLogsAreSentOnlyToTheRightServer` |
| S | Someone in the network answers when an agent searches for its server, whose address has changed | An answer only says where to try. The agent shows its certificate and sends logs only to a server that has a certificate from its CA, for the name or address that it knows | `TestFalseServersAreRefused`, `TestLogsAreSentOnlyToTheRightServer` |
| T | An intruder with the agent's key replaces events that are already stored | The stored ID depends on the agent and the content, so a changed event is stored next to the original | `TestStoredEventsCannotBeReplaced` |
| T | An intruder changes a log before the agent reads it, or stops the agent | What was sent before stays. An agent or a log that goes quiet raises an alert | `TestStoppedAgents`, `TestSilentSources`, `TestStoppedAgentDuringSlackOutage`, R3 |
| R | It is unclear which agent sent an event | Each event is stored with the ID from the certificate and the time it was received | `TestAcceptsAndTakesIdentityFromCertificate` |
| I | Someone on the network reads or changes logs on their way | TLS 1.3 only, in both directions | `TestRefusesClientsWithoutAValidCertificate`, `TestLogsAreSentOnlyToTheRightServer` |
| I | An agent's search tells everyone in the network who it is, or which server it wants | Its message holds random bytes and a code that only those can check who know the CA. That it comes from an agent can still be guessed | `TestAnswersOnlyItsOwnAgents`, R18 |
| D | False answers keep an agent from its server | It tries up to 32 addresses at once, and a silent one doesn't hold up the others | `TestFalseServersAreRefused`, `TestAnswersAreLimited`, R18 |
| D | Someone makes the server flood another computer with answers | An answer is shorter than its question, and every other message gets none | `TestAnswersOnlyItsOwnAgents` |
| D | A small request grows into a huge one in memory | The compressed and the unpacked size are limited while reading, and so are the events in a batch and the batches at a time | `TestRejects`, `TestDecodeBatchRejects`, `TestRefusesWhenBusy` |
| D | One agent keeps all places for batches busy | Each agent can use 4 of the 32 places | `TestOneAgentCannotBlockTheOthers` |
| D | An agent fills the queue or the disk with junk | A full queue refuses new events, and the other agents keep theirs until there is room | `TestFullQueueRefusesNewEvents`, `TestStreamNeverDropsUnprocessedEvents`, `TestQueueLag`, R4 |
| D | An event that can't be processed holds up the ones behind it | The agent sets it aside, or the processor moves it to a stream of its own | `TestSplitsAwayTheBadEvent`, `TestRefusedEventsAreQuarantined`, `TestStoresParsedFailedAndDeadLetters` |
| E | An agent goes on after it was revoked or its certificate has ended | Both are checked for every request, also on open connections | `TestRevokedAgentIsBlockedOnAnOpenConnection`, `TestRevokedWhileSending`, `TestRevocationsAreReloadedInTime`, `TestExpiredCertificateOnAnOpenConnection` |
| E | The server, or whoever controls it, runs something on the hosts | There is no such function. A person starts the package that installs an agent. The agent only reads the status of an answer and, when it renews its certificate, the certificate, which must be for its own key and ID | `TestRenew`, `TestDeliver` |

## 2. Enrolment

| | Threat | Answer | Shown by |
|---|---|---|---|
| S | Someone enrols an agent of their own | It takes a random token that works once and for 15 minutes, or up to 24 hours if an admin wants that | `TestTokenWorksOnce`, `TestSimultaneousUsesOfATokenEnrolOneAgent`, `TestEnrol` |
| S | A false server collects tokens | The agent compares the fingerprint of the CA before it sends the token | `TestTokenIsSentOnlyToTheRightServer` |
| T | A certificate request asks for another name or more rights | The server takes only the public key from it, and only of one kind | `TestIssueTakesOnlyTheKeyFromTheRequest`, `TestIssueRefuses` |
| R | It is unclear who created a token, or which agent used it | Both are recorded | `TestCommandsAreAudited`, `TestEveryRouteWithEveryRole`, `TestTokenWorksOnce` |
| I | Someone reads tokens in the database, or in the list of processes | The database has only hashes, and the token is typed or piped in, never an argument | `TestTokenWorksOnce`, `TestAgentIdentity` |
| I | The answer tells whether a token exists or has expired | It is the same for every reason. Only the server's log has the reason | `TestEnrolmentTellsStrangersNothing` |
| D | Strangers keep enrolment busy | Eight at a time, for at most 10 seconds each. Agents that are enrolled use another port and don't notice | `TestEnrolmentTellsStrangersNothing`, R5 |
| E | An agent's certificate is used as that of a server or a CA | It is valid only for clients | `TestIssueTakesOnlyTheKeyFromTheRequest`, `TestRefusesWrongFiles` |
| T, E | Someone changes the package with the agent on its way to a host, where it runs as root | It comes over HTTPS, but isn't signed. The same package always has the same checksum. The audit log and `siem-admin agent package` show it, so that you can compare it on the host | `TestSamePackageEveryTime`, `TestChanges`, `TestAgentPackage`, R10, R17 |
| E | A name in the server's certificate becomes a command in the package's scripts | Only names and addresses are accepted, and the package can only be for one of them | `TestPackagesRefuseManipulatedNames` |
| I | Someone downloads a package without permission, or finds one | Only admins get one from the server. It has no token and no key in it | `TestEveryRouteWithEveryRole`, `TestPackagesHoldNoSecret` |
| T, I | A user of a Windows host creates the agent's directory first, to own what the agent keeps in it | The installation goes on only in a directory that an administrator created | `make test-install` |

## 3. Syslog

| | Threat | Answer | Shown by |
|---|---|---|---|
| S | Someone sends messages in the name of a device | Only configured addresses are accepted, but over UDP an address can be forged | `TestRefusesUnknownSenders`, R6 |
| S | A message claims another sender | The address of the connection is stored in an attribute that a message can't set | `TestSyslogCannotForgeTheSender` |
| T, I | Someone on the network changes or reads messages | Devices that can should use TLS | `TestReceivesOverEachTransport`, R6 |
| R | Messages get lost and nobody notices | Every drop is counted, also those in the kernel | `TestCountsEveryDatagram`, `TestMissed` |
| D | A sender announces a huge message, or opens many connections | Memory grows only with what has arrived. Connections are limited, in total and for each sender | `TestFramesTakesNoMemoryForWhatDoesNotCome`, `TestLimitsConnections`, `FuzzFrames` |
| D | A sender is faster than the queue | Over TCP and TLS it has to wait. Over UDP, messages are dropped and counted | `TestSlowQueueStopsTheSender`, `TestSyslogDuringOutages` |
| D | A flood of refused messages fills the server's own log | Each reason is logged once a minute | `TestLogsEachReasonOnceAMinute` |

## 4. The contents of logs

Outsiders write into logs whatever they like: the name in a failed login is theirs, and so is the path of a request.

| | Threat | Answer | Shown by |
|---|---|---|---|
| S | A line looks like one from another program, or a name in it looks like the rest of a message | The parsers read each format from the side that the program controls. What stays unclear is marked `partial` | `TestLinuxAuthResistsForgery`, `TestAuditNamesStayNames`, `TestWindowsLogCleared`, `TestParseSyslogKeepsTheHeader`, `TestApacheAccess`, `TestWebServersInTheJournal` |
| S | A line sets fields that the SIEM decides, such as the agent's ID | The parsers can't set them | `TestJSON`, `TestLookupAttributes` |
| T | An attack is written in another way, so that no rule finds it | Rules for web servers compare an address after it was decoded, which can't be longer than the original. Other ways remain, and [RULES.md](RULES.md#what-the-starter-rules-find) lists those that are known | `TestDecodedAddress`, `TestWebRequests` |
| T | A value becomes a part of an SQL statement | Values are bound as parameters. Names of fields come from a fixed list | `TestHostileFilterValuesAreData`, `TestRuleValuesAreData`, `TestValuesStayOutOfTheSQL`, `TestLookupRejectsColumnNamesAndSQL` |
| T | A value runs as a script in the browser | Text is only ever text, and the page's policy forbids foreign scripts | `TestInterface` |
| T | A value controls the terminal, or adds lines to the output | Control characters are replaced | `TestPrintableIsSafeForATerminal`, `TestHostileValueStaysOnOneLine` |
| T | A value runs as a formula in a spreadsheet, or as a link or mention in Slack | Both are escaped | `TestSpreadsheetsSeeNoFormula`, `TestSlackMessagesHaveNoCommands` |
| T | A line claims a time that hides it, or has it deleted soon | A time that can't be true is replaced and flagged | `TestEventTime` |
| R | A line is changed or lost because no parser understands it | It is stored as it came, and marked | `TestNormaliseKeepsWhatDidNotParse`, `TestBatchKeepsRawBytes`, `TestStoresParsedFailedAndDeadLetters` |
| I | A log holds a password, and everyone who can log in can find it | Nothing hides such text | R7 |
| D | A line stops a parser, or takes it very long | Every parser is fuzzed, and attributes are limited | `FuzzSSHD`, `FuzzSudo`, `FuzzSu`, `FuzzJSON`, `FuzzNginx`, `FuzzSyslog`, `FuzzJournald`, `FuzzAudit`, `FuzzWindows`, `FuzzApache`, `FuzzCaddy`, `FuzzDecodedAddress`, `TestSyslogLimitsAttributes`, `TestWindowsLimits` |
| D | Many values, or strange ones, stop a rule or cause a flood of alerts | A rule stops only itself. An attack that goes on stays one alert, and the matches of a run are limited | `TestHostileGroupValuesDontStopARule`, `TestBrokenRuleDoesntStopOthers`, `TestLongAttackIsOneAlert`, `TestLimits`, R8 |

## 5. Browsers to the API

| | Threat | Answer | Shown by |
|---|---|---|---|
| S | Someone guesses a password | At least 15 characters, and limits for each address and each user | `TestNewPasswords`, `TestTooManyFailedLogins`, `TestFailedLoginsAtTheSameTime` |
| S | A password was stolen | Admins need a one-time code. For others it is their choice | `TestFirstLogin`, `TestCodes`, R9 |
| S | Another website sends requests with the user's session | The cookie stays with its own site, and requests from other sites are refused | `TestEveryRouteWithEveryRole`, `TestLogin` |
| T | Someone on the network changes the page or takes the session | HTTPS only. The cookie isn't sent without it, and scripts can't read it | `TestLogin`, R10 |
| R | A user denies having changed something | The audit log gets its entry first. Without it, the action doesn't happen | `TestNoChangeWithoutAuditLog`, `TestResultAfterTheBrowserLeft`, `TestAuditLog` |
| I | An answer tells whether a user exists | It is the same, and takes as long | `TestLogin`, `TestUnknownUserTakesAsLong`, `TestDecoyIsNobodysPassword` |
| I | An error shows details of the server | The user gets a general text, and the server's log the details | `TestErrorsHideDetails` |
| D | Many logins at a time take all the memory | Four passwords are checked at a time | `TestFailedLoginsAtTheSameTime` |
| D | A search takes the whole server | Time, memory and rows are limited, and so is an export | `TestSearchLimits`, `TestExportStopsAtItsLimit`, `TestReaderCanOnlyRead` |
| D | Failed logins lock a user out | After 100 failures from anywhere the user has to wait for up to 15 minutes. The command line still works | R11 |
| E | A user does more than their role allows | Every route has its role in one list, and a test tries each route with each role | `TestEveryRouteWithEveryRole` |
| E | A session outlives a new role, a reset or a disabled user | All three count from the next request | `TestUsersAndSessions` |

## 6. The server to its queue and databases

| | Threat | Answer | Shown by |
|---|---|---|---|
| S, E | A local user, or someone on the network, opens the databases or the queue | They listen only on the server itself, and each needs a long random password | `TestServicesListenOnlyLocally`, `TestOpenDBErrorHidesPassword` |
| T | A mistake in the API changes events | The API reads events as a user that can't do anything else | `TestReaderCanOnlyRead` |
| T, R | Someone deletes or changes the audit log | The database refuses that to the server. Its superuser can still do it | `TestAuditLog`, R1 |
| I | Someone reads passwords, sessions or tokens in the database | It has only hashes of them. The secrets for one-time codes are readable | `TestPasswords`, `TestUsersAndSessions`, `TestTokenWorksOnce`, R12 |
| I | Secrets appear in errors and logs | Errors leave them out | `TestOpenDBErrorHidesPassword`, `TestErrorsDontShowTheHash`, `TestArchive` |
| D | A database or the queue stops | Nothing is lost, and everything goes on by itself afterwards | `TestNothingIsLost`, `TestClickHouseOutageLosesNothing`, `TestDetectorAfterOutage` |
| E | The server's own accounts can do more than it needs | It uses the administrators of all three | R1 |

## 7. The server to Slack, webhooks and the archive

| | Threat | Answer | Shown by |
|---|---|---|---|
| S | Someone sends false alerts to the webhook's receiver | Each message is signed, with its time | `TestSignature` |
| T, E | A target, or its DNS name, points into the internal network | The address is checked for each connection. Private ones must be allowed, and redirects aren't followed | `TestCheckTarget`, `TestTargetsInside`, `TestAnswers` |
| I | An alert tells the receiver too much | It has the names and addresses of the alert, but no log lines | `TestSlackMessagesHaveNoCommands`, R13 |
| I | Someone listens on the way to the archive | HTTPS, unless the operator chooses HTTP. The server then warns | `TestLoadArchive`, R14 |
| T | An archive is damaged, or a later copy with fewer events replaces it | Each file is read back and counted, and one with fewer events is refused | `TestArchive`, R14 |
| D | Slack is down | Messages wait, and are tried again | `TestOutage`, `TestOutbox`, `TestStoppedAgentDuringSlackOutage` |

## 8. The command line, files and backups

| | Threat | Answer | Shown by |
|---|---|---|---|
| S | Someone on the server uses the commands | They need the databases' passwords, which only root can read | `make test-install`, R1 |
| T | Someone changes a rule or a setting | Only root can write them. A changed rule is recorded | `TestCommandsAreAudited`, `make test-install` |
| T | A log's directory has a link or a pipe that leads the agent elsewhere | The agent opens only ordinary files, and follows only the link that is configured | `TestOpenRefusesSpecialFiles`, `TestListFollowsTheConfiguredLink`, `TestListIgnoresLinkedSiblings` |
| R | It is unclear who ran a command | The audit log has the name of the user, also behind `sudo` | `TestNameBehindSudo`, `TestCommandsAreAudited` |
| I | Someone reads the agent's key or buffer | Only the agent's own user can | `TestStateFileIsPrivate`, `TestEnrollSaveAndLoad`, `TestAgentUnderSystemd` |
| I | Someone gets a backup | Only its owner can read it, but it holds every secret and isn't encrypted | `TestBackupAndRestore`, R15 |
| D | A backup turns out to be damaged | Its checksums and the number of events are checked | `TestBackupAndRestore` |
| E | An old backup brings back an agent or a user that was blocked since | Nothing prevents it. [OPERATIONS.md](OPERATIONS.md#restore) says what to check | R16 |
| E | A flaw in the agent or the server gives an attacker the host | Both run as users without rights, and systemd takes away the rest | `TestAgentUnderSystemd`, `make test-install` |

## 9. Where the software comes from

| | Threat | Answer | Shown by |
|---|---|---|---|
| S, T | A dependency or an image is replaced by a bad one | Go and npm check the hash of every package, and images are named by their hash | `TestImagesArePinned`, R17 |
| T | A release is changed on its way to you | It comes with a checksum, but without a signature | R17 |
| E | A dependency has a known vulnerability | `make vuln` checks Go and npm packages. It doesn't check the images | R17 |

## Accepted risks

| | Risk | Why it is accepted, and what you can do |
|---|---|---|
| R1 | Root on the server controls the SIEM and what is in new packages for agents, and so does whoever gets into the server's process. It uses the databases' administrators, and the gateway has the CA key | On a single node there is no better place for these secrets. Run nothing else on that host, let few people in, and send its own logs to a second system. The archive, in storage that nobody can delete from, keeps a copy of the events |
| R2 | An intruder can send false events with the names of other hosts, and so cause false alerts | Agents can't prove their host's name, and some collect the logs of others. If an event looks wrong, compare `agent.id`. Revoke the agent |
| R3 | An intruder with root on a host decides what its agent sends from then on | No agent can prevent that. The events from the attack itself have usually been sent within seconds |
| R4 | An intruder can fill the queue with junk, or the disk of the databases. Other agents then have to wait, and they keep their events for as long as their buffers have room | The alert "Events are not stored as fast as they arrive" says so. Revoke the agent that the page "Health" shows as the busiest |
| R5 | Someone who can reach the port for enrolment can keep new agents from enrolling | It is needed only while you add hosts. Let only their network reach it |
| R6 | Syslog isn't authenticated. Without TLS it isn't encrypted, and over UDP the sender can be forged | Many devices can't do better. Use TLS where possible, and a network that only the devices can reach |
| R7 | Logs can hold secrets, for example a password that was typed as the user name, or in a command or script if Windows records those. With Sysmon, they also say which websites people visit, and with the log of a web server, what visitors searched for and which tokens were in an address | Raw lines are evidence and never changed. Give accounts only to people who may see that, and change such a password |
| R8 | An outsider can cause many alerts, for example by attacking from many addresses | Each address is an alert of its own. Suppressions and the risk score help to find the important ones |
| R9 | Viewers and analysts can do without one-time codes | It is set up for one person at a time, and the spec asks for it only for admins. The page "Users" shows who has them |
| R10 | The server's certificate comes from its own CA, which browsers don't know. People who are used to clicking the warning away won't notice an attacker | The installation prints the certificate's fingerprint, so that you can compare it. For more users, give `api.cert_file` a certificate that your browsers trust already. Don't add the SIEM's CA to browsers: whoever gets its key could then pose as any website |
| R11 | Someone who can reach the web interface can keep a user from logging in | A lower limit for each address makes this slow. Let only your own network reach the interface. `siem admin` still works |
| R12 | The secrets for one-time codes are readable in PostgreSQL | The server needs them, and a key next to the database would protect little |
| R13 | Alerts leave the server: Slack sees host names, addresses and user names | That is their purpose. Without a channel, nothing is sent |
| R14 | Whoever controls the archive storage can read, change or delete the copies. The files aren't encrypted or signed | Use a bucket of your own, with encryption, and with object lock against deletion. Give the SIEM a key for this bucket only |
| R15 | A backup holds the CA key, all passwords and all events | A restore needs them. Encrypt it before it leaves the server, as [OPERATIONS.md](OPERATIONS.md#back-up) shows |
| R16 | After a restore, agents that were revoked since the backup are trusted again, and users disabled since can log in | The backup can't know. Check both before you let the agents and browsers reach the server |
| R17 | The software you install could have been changed: releases and the packages for agents aren't signed, and the images' own packages aren't checked | You can build everything yourself from the source, with pinned versions. Compare the checksum of a release over another way |
| R18 | Whoever is in the same network can guess that a computer runs an agent, when it searches for its server, and can keep it from finding the server | They could disturb its connections in other ways too. The agent keeps its events and goes on trying, and the alert about a stopped agent says that it is missing. It searches only while it can't reach the server |
