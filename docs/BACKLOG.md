# Backlog

Ideas that are out of the current phase's scope. Nothing here is approved.

- Give the server its own PostgreSQL role. The local stack uses the image's superuser.
- Limit how long ClickHouse keeps its own `system.*_log` tables, which grow without limit.
- Support TLS from the server to ClickHouse and NATS, for installs where they run on another host.
- Add a `siem-agent` command to list, resend and delete quarantined events.
- Give each log its own share of the agent's disk buffer, so that one noisy log can't stop the others.
