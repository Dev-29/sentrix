#!/bin/sh
# Installs the agent on this host, or updates it. The package from the page "Agents"
# holds this script and starts it. docs/GUIDE.md explains it.
# Usage: sudo sh install-agent.sh <https://server:8444> <fingerprint of the CA>
# siem-agent, siem-agent.service and agent.json must be in the same folder. The script
# asks for the enrolment token. Safe to run again: it keeps the settings, the identity
# and the events that wait, and goes on where it stopped.
set -eu

fail() { echo "install-agent.sh: $*" >&2; exit 1; }
[ $# = 2 ] || { sed -n 's/^# \(Usage:\)/\1/p' "$0" >&2; exit 2; }
server=$1 fingerprint=$2
program=/usr/local/bin/siem-agent config=/etc/siem-agent/agent.json state=/var/lib/siem-agent
cd "$(dirname "$0")"

# Look at everything first, so that nothing is changed if something is missing.
[ "$(id -u)" = 0 ] || fail "it needs root rights: use sudo"
[ "$(uname -m)" = x86_64 ] || fail "the agent needs an x86-64 processor, and this is $(uname -m)"
[ -d /run/systemd/system ] || fail "the agent needs systemd, and this system doesn't run it"
for file in siem-agent siem-agent.service agent.json; do
  [ -f $file ] || fail "$file is missing in the folder of this script"
done
os="$(. /etc/os-release && echo "${ID:-unknown} ${VERSION_ID:-}")" || os=unknown
case "$os" in
  "debian 13" | "ubuntu 26.04") ;;
  *) echo "NOTE: the agent was tested on Debian 13 and Ubuntu 26.04 only, and this is $os." ;;
esac
enrolled=""
[ ! -e $state/identity.pem ] || enrolled=yes

# Its own user, whose group adm may read the journal and /var/log/auth.log.
id siem-agent >/dev/null 2>&1 ||
  useradd --system --user-group --no-create-home --shell /usr/sbin/nologin --groups adm siem-agent
install -d -m 0700 -o siem-agent -g siem-agent $state
install -m 0755 siem-agent $program
install -m 0644 siem-agent.service /etc/systemd/system/siem-agent.service

url() { sed -n 's/.*"server_url": *"\([^"]*\)".*/\1/p' "$1"; }
if [ ! -e $config ]; then
  install -D -m 0644 agent.json $config
elif [ "$(url $config)" != "$(url agent.json)" ]; then
  if [ "$enrolled" ]; then
    echo "NOTE: the agent goes on sending to $(url $config), as $config says. This package is for $(url agent.json)."
  else
    # An earlier try had another address. Everything else in the settings stays.
    sed -i "s|\(\"server_url\": *\)\"[^\"]*\"|\1\"$(url agent.json)\"|" $config
  fi
fi
$program check-config --config $config >/dev/null || fail "correct $config first"

systemctl daemon-reload
if [ ! "$enrolled" ]; then
  systemctl stop siem-agent
  # Not as root, so that the files belong to the agent.
  runuser -u siem-agent -- $program enroll --config $config --server "$server" --ca-fingerprint "$fingerprint" ||
    fail "the agent is installed, but has no identity yet. When the cause is gone, run this again: it goes on here"
fi
systemctl enable --quiet siem-agent
systemctl restart siem-agent
sleep 3 # a mistake that stops it does so at once
systemctl is-active --quiet siem-agent || fail "the agent doesn't stay up: journalctl -u siem-agent says why"
if [ "$enrolled" ]; then
  echo "Updated: $($program version) is running. Settings and identity were kept."
else
  echo "Done: $($program version) is running. Look at the page \"Agents\": this computer reports there within seconds."
fi
