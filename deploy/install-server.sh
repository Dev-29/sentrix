#!/usr/bin/env bash
# Installs the server on this host, or upgrades it. docs/OPERATIONS.md explains it.
# Usage: sudo deploy/install-server.sh <name or address>...
# The names are those by which agents and browsers reach this host. They go into
# the certificate and are only needed the first time.
# Safe to run again: it keeps credentials, certificates, settings and data.
set -euo pipefail

fail() { echo "install-server.sh: $*" >&2; exit 1; }
deploy="$(cd "$(dirname "$0")" && pwd)"
siem="$deploy/../bin/siem"
config=/etc/siem
lib=/usr/local/lib/siem

[[ $EUID == 0 ]] || fail "run it as root"
[[ -x "$siem" ]] || fail "$siem is missing: use a release, or run make build"
command -v openssl >/dev/null || fail "openssl is missing"
docker compose version >/dev/null 2>&1 || fail "Docker with Compose is missing"
[[ -e $config/certs/gateway.pem ]] || (($# > 0)) || fail "name this host: install-server.sh siem.example 192.0.2.10"

id siem >/dev/null 2>&1 || useradd --system --user-group --no-create-home --shell /usr/sbin/nologin siem
install -d -m 0750 -g siem $config $config/certs
CERT_DIR=$config/certs RESTART_POLICY=unless-stopped "$deploy/secrets.sh" $config/siem.env
[[ -e $config/certs/gateway.pem ]] || "$deploy/certs.sh" $config/certs "$@"
if [[ ! -e $config/siem.json ]]; then
  # Agents on other hosts have to reach the gateway. The web interface stays local,
  # unless WEB_ADDR says otherwise.
  echo '{
  "gateway": {"addr": ":8443", "enrolment_addr": ":8444"},
  "api": {"addr": "'"${WEB_ADDR:-127.0.0.1:8445}"'"}
}' >$config/siem.json
fi
# siem.env stays with root: systemd reads it and hands the values to the server.
chown -R root:siem $config
find $config -type f -exec chmod 0640 {} +
chmod 0600 $config/siem.env

# From here on until the end the server is stopped. Agents keep their events.
if systemctl is-active --quiet siem; then systemctl stop siem; fi
install -D -m 0755 -t $lib "$deploy"/{certs,secrets,backup,restore}.sh
install -m 0644 -t $lib "$deploy"/{compose.yaml,nats.conf,clickhouse.xml}
install -m 0755 "$siem" /usr/local/bin/siem
# The programs for the hosts to watch. A build from the source has only some of them.
for agent in "$deploy"/../bin/siem-agent{,.exe}; do
  if [[ -e "$agent" ]]; then install -D -m 0755 -t $lib/agents "$agent"; fi
done
install -m 0755 "$deploy/siem-admin" /usr/local/bin/siem-admin
install -m 0644 "$deploy/siem.service" /etc/systemd/system/siem.service
docker compose --env-file $config/siem.env -f $lib/compose.yaml up --detach --wait --wait-timeout 300
(set -a; source $config/siem.env; set +a; /usr/local/bin/siem migrate --config $config/siem.json)
systemctl daemon-reload
systemctl enable --quiet siem
since="$(date '+%F %T')"
systemctl start siem
for _ in {1..60}; do
  if journalctl --quiet --unit siem --since "$since" --output cat | grep -q 'server started'; then
    echo "$(/usr/local/bin/siem version) is running"
    exit 0
  fi
  sleep 1
done
fail "the server didn't start: journalctl -u siem says why"
