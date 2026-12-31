#!/usr/bin/env bash
# Starts everything that the quick start in the README has set up: the databases, the
# server and, if there is one, the agent of this computer. Ctrl+C stops it all again
# and keeps the data.
# Usage: scripts/start.sh <folder>
# The folder can have siem.json with settings for the server, and agent.json. What the
# programs print goes to logs/ in it.
set -euo pipefail

if [[ $# -ne 1 || ! -d "$1" ]]; then
  echo "usage: scripts/start.sh <folder with siem.json and agent.json>" >&2
  exit 2
fi
settings="$(cd "$1" && pwd)"
cd "$(dirname "$0")/.."
if [[ ! -f deploy/.env || ! -f deploy/certs/ca.pem ]]; then
  echo "Sentrix isn't set up yet. Follow the quick start in README.md first." >&2
  exit 1
fi

web="https://$(source deploy/.env; echo "${SIEM_API_ADDR:-127.0.0.1:8445}")"
answers() { curl --silent --output /dev/null --max-time 5 --cacert deploy/certs/ca.pem "$web"; }
if answers || pgrep -f "bin/siem-agent run --config $settings/agent.json" >/dev/null; then
  echo "Sentrix is running already. Stop it first with Ctrl+C in its terminal." >&2
  exit 1
fi

server="" agent=""
stop() {
  trap '' INT TERM HUP # a second Ctrl+C must not interrupt this
  trap - EXIT
  echo; echo "Stopping. This takes a few seconds."
  for pid in $agent $server; do
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  done
  make --silent down || true
  echo "Stopped. All data is kept."
}
trap stop EXIT
trap 'exit 0' INT TERM HUP
failed() { # what, its log
  echo "$1. The end of $2:" >&2
  tail -n 8 "$2" >&2
  exit 1
}

logs="$settings/logs"
mkdir -p "$logs"
for log in "$logs"/{update,server,agent}.log; do
  if [[ -f "$log" ]]; then mv -f "$log" "$log.old"; fi
done

export COMPOSE_PROGRESS=quiet # only errors
echo "Starting the databases."
make --silent up
make --silent migrate >"$logs/update.log" 2>&1 || failed "The programs or the databases can't be updated" "$logs/update.log"

echo "Starting the server."
config=()
if [[ -f "$settings/siem.json" ]]; then config=(--config "$settings/siem.json"); fi
(set -a; source deploy/.env; set +a; exec bin/siem serve "${config[@]}") >"$logs/server.log" 2>&1 &
server=$!
deadline=$((SECONDS + 60))
until answers; do
  kill -0 "$server" 2>/dev/null || failed "The server didn't start" "$logs/server.log"
  ((SECONDS < deadline)) || failed "The server doesn't answer" "$logs/server.log"
  sleep 0.5
done

if [[ -f "$settings/agent.json" ]]; then
  echo "Starting the agent."
  bin/siem-agent run --config "$settings/agent.json" >"$logs/agent.log" 2>&1 &
  agent=$!
fi

# Agents find the server at a new address, but only within its network.
if ss -Hltnp | grep "pid=$server," | grep -qvF '127.0.0.1:'; then
  address="$(ip -4 route get 192.0.2.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p')"
  if [[ -z "$address" ]]; then
    echo "NOTE: this computer has no network, so agents on others can't connect."
  elif ! openssl x509 -in deploy/certs/gateway.pem -noout -checkip "$address" | grep -q 'does match'; then
    echo "NOTE: this computer's address is $address now, which the server's certificate doesn't have."
    echo "      Agents in the same network find it by themselves. Only for agents elsewhere, stop"
    echo "      with Ctrl+C, run deploy/certs.sh deploy/certs $address, and change their server_url."
  fi
fi

echo
echo "Sentrix is running: $web"
echo "Leave this terminal open. Ctrl+C stops everything."

ended=""
# shellcheck disable=SC2086 # there may be no agent
wait -n -p ended $server $agent || true
if [[ "$ended" == "$server" ]]; then
  server=""
  failed "The server has stopped" "$logs/server.log"
fi
agent=""
failed "The agent has stopped" "$logs/agent.log"
