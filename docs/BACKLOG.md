# Backlog

Ideas that are out of the current phase's scope. Nothing here is approved.

- Give the server its own PostgreSQL role. The local stack uses the image's superuser.
- Limit how long ClickHouse keeps its own `system.*_log` tables, which grow without limit.
- Support TLS from the server to ClickHouse and NATS, for installs where they run on another host.
- Add a `siem-agent` command to list, resend and delete quarantined events.
- Give each log its own share of the agent's disk buffer, so that one noisy log can't stop the others.
- Add `siem admin agent list` with host name, version, last heartbeat and certificate end.
- Add a command that creates the CA and a gateway certificate for real host names, and one to replace the CA.
- Warn an operator when a used or expired token is tried, and when an agent's certificate is about to expire.
- Parse other programs in `auth.log` (`useradd`, `passwd`, `systemd-logind`) and Apache's access log.
- Support domains and file hashes as threat indicators, and let indicators expire.
- Check stored events against newly imported indicators.
- Add commands that list the imported assets and feeds.
- Support `contains|all`, `*` inside values and Sigma's standard field names, so that more public Sigma rules work unchanged.
- Count distinct values in a rule, such as the user names one address tries (password spraying).
- Add a command that deletes a rule, and one that prints a stored rule.
- Keep a copy of an alert's events, so that they outlive the 30 days in ClickHouse.
- Warn when a rule names an attribute that no stored event has.
- Choose the lowest level that a channel gets, and send to several webhooks.
- Send one summary instead of many messages when a lot of alerts come at once, for example if the network fails and all agents go quiet.
- Send a message when a health problem is over.
- Add `siem admin notify test`, which sends a test message to each channel.
- Send notifications by e-mail.
- Close or investigate several alerts with one command.
- Reopen a closed alert.
- Link to the alert in Slack messages. That needs a setting with the public address of the web interface.
- Refuse passwords from a list of leaked ones.
- Trust `X-Forwarded-For` from configured proxies, so that the audit log and the login limits see the real address.
- Limit how long the audit log is kept, and send a copy to another system.
- Encrypt the TOTP secrets with a key outside the database, or support passkeys instead.
- Save searches, and add charts to the search page.
- Test the web interface with Firefox and WebKit.
- Trust the host names in messages from configured syslog relays.
- Ask syslog senders for a client certificate, as RFC 5425 describes.
- Give each syslog sender its own share of the memory, so that a noisy one can't cause drops for others.
- Raise a health alert when syslog messages are dropped.
- Parse the messages of common firewalls and switches, such as Cisco ASA and IOS with their own time formats.
