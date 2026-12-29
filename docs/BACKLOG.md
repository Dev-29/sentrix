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
