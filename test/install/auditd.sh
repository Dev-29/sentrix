#!/usr/bin/env bash
# Follows "Read the log of auditd" in README.md on a fresh Debian and a fresh Ubuntu machine,
# with the commands exactly as they are written there. Ordinary work must cause no alert then,
# and four attacks have to, one of them a search like the one of linPEAS. At the end, each line
# of auditd must be stored exactly once.
# Usage: test/install/auditd.sh   (after make release)
set -euo pipefail

cd "$(dirname "$0")/../.."
source test/vm/vm.sh
trap vm_stop_all EXIT
trap "exit 1" INT TERM
release="$(ls -t dist/sentrix-*.tar.gz | head -1)"
echo "testing $release"

fail() { echo "FAILED: $*"; exit 1; }
step() { echo; echo "=== $* (after $SECONDS s)"; }
computers=(debian ubuntu)
each() { # command that gets the name of a computer; all at the same time
  local name pids=() pid
  for name in "${computers[@]}"; do "$@" "$name" & pids+=($!); done
  for pid in "${pids[@]}"; do wait "$pid" || return 1; done
}

step "install the server on the first computer, and the agent on both"
vm_image debian ubuntu
address=192.168.77.10
VM_MEMORY=3840 VM_LAN="$address/24" vm_start debian internet
vm_copy debian "$release" .
vm debian 'tar -xzf sentrix-*.tar.gz && cd sentrix-*/ && sudo ./install.sh --address '"$address"' --admin maya --web local </dev/null' >"$VM_DIR/server.out" 2>&1 &
installing=$!
VM_MEMORY=1536 VM_SYSTEM=ubuntu VM_LAN=192.168.77.32/24 vm_start ubuntu internet
vm_copy ubuntu "$release" .
vm ubuntu 'tar -xzf sentrix-*.tar.gz'
wait "$installing" || { tail -20 "$VM_DIR/server.out"; fail "the server isn't installed"; }
vm debian "sudo siem-admin agent package linux --address $address" >/dev/null
vm debian 'cat sentrix-agent-linux.sh' >"$VM_DIR/sentrix-agent-linux.sh"
install_agent() {
  local token
  token="$(vm debian 'sudo siem-admin token create 2>/dev/null' | sed -n 's/^Token: *//p')"
  vm_copy "$1" "$VM_DIR/sentrix-agent-linux.sh" /tmp
  vm "$1" "echo '$token' | script -qec 'sudo sh /tmp/sentrix-agent-linux.sh' /dev/null" >"$VM_DIR/$1.out" 2>&1 || { cat "$VM_DIR/$1.out"; fail "no agent on $1"; }
}
each install_agent
# Both read the query from standard input, so that its quotes need no care.
psql() { vm debian "sudo docker exec -i siem-postgres-1 psql -U siem -AtX -F ' | '" <<<"$1"; }
events() { vm debian "sudo docker exec -i siem-clickhouse-1 sh -c 'export CLICKHOUSE_PASSWORD; clickhouse client --user \"\$CLICKHOUSE_USER\" --database \"\$CLICKHOUSE_DB\"'" <<<"$1"; }

step "follow the README"
block() { # language; prints the blocks of the chapter in it
  awk -v start="\`\`\`$1" '/^##+ / { on = $0 == "### Read the log of auditd" } /^```/ { code = 0 } on && code; on && $0 == start { code = 1 }' README.md
}
{
  echo 'set -euo pipefail; cd sentrix-*/'
  block sh
  input="$(block json)"
  cat <<DO
sudo python3 - <<'PY'
import json
path = "/etc/siem-agent/agent.json"
settings = json.load(open(path))
settings["inputs"].append(json.loads('''$input'''))
open(path, "w").write(json.dumps(settings))
PY
sudo siem-agent check-config --config /etc/siem-agent/agent.json
sudo systemctl restart siem-agent
echo "rules: \$(sudo auditctl -l | grep -c sentrix_) of \$(sudo grep -c '^-a' /etc/audit/rules.d/sentrix.rules)"
DO
} >"$VM_DIR/commands"
grep -q 'augenrules --load' "$VM_DIR/commands" && grep -q 'linux.audit' "$VM_DIR/commands" || fail "the README has no such commands"
follow() {
  vm "$1" 'bash -s' <"$VM_DIR/commands" >"$VM_DIR/$1.out" 2>&1 || { cat "$VM_DIR/$1.out"; fail "the commands fail on $1"; }
  grep '^rules: ' "$VM_DIR/$1.out" | sed "s/^/$1: /"
  grep -qE '^rules: ([0-9]+) of \1$' "$VM_DIR/$1.out" || fail "not all rules are loaded on $1"
}
each follow

# Waits until all that a computer has logged so far is stored and was searched by the rules.
settle() {
  local mark="mark-$1-$RANDOM" stored
  vm "$1" "systemctl show $mark >/dev/null" # auditd records this
  for _ in {1..90}; do [[ "$(events "SELECT count() FROM events WHERE process_command_line LIKE '%$mark%'")" == 0 ]] || break; sleep 1; done
  stored="$(psql 'SELECT now()')"
  for _ in {1..150}; do
    [[ "$(psql "SELECT min(checkpoint) > '$stored' FROM rule_state JOIN rules USING (rule_id) WHERE enabled AND format <> 'health'")" != t ]] || return 0
    sleep 1
  done
  fail "the rules didn't search the events of $1 within 150 s"
}
# The alerts with events of a computer since a time, one per line.
alerts() { # since, computer
  psql "SELECT title, count(*) FROM alerts JOIN alert_evidence USING (alert_id) WHERE group_fields::text LIKE '%$2%' AND event_time >= to_timestamp($1) GROUP BY 1 ORDER BY 1"
}

step "ordinary work: install and remove a service, and start a computer again"
begin="$(date +%s.%N)"
work() {
  vm "$1" 'sudo DEBIAN_FRONTEND=noninteractive apt-get install -y nginx && sudo systemctl restart nginx && sudo DEBIAN_FRONTEND=noninteractive apt-get purge -y nginx nginx-common && find / -name "*.conf" 2>/dev/null | wc -l && sudo -l' >"$VM_DIR/$1.out" 2>&1 ||
    { tail "$VM_DIR/$1.out"; fail "no ordinary work on $1"; }
}
each work
before="$(vm ubuntu 'cat /proc/sys/kernel/random/boot_id')"
vm ubuntu 'sudo systemd-run --quiet --on-active=1 systemctl reboot'
for _ in {1..90}; do [[ "$(vm ubuntu 'cat /proc/sys/kernel/random/boot_id' 2>/dev/null || echo "$before")" == "$before" ]] || break; sleep 1; done
each settle
for name in "${computers[@]}"; do
  echo "$name: $(alerts "$begin" "$name" | paste -sd';')"
  [[ -z "$(alerts "$begin" "$name")" ]] || fail "ordinary work on $name caused an alert"
done

step "four attacks"
begin="$(date +%s.%N)"
cat >"$VM_DIR/attack.sh" <<'DO'
set -uo pipefail
# What linPEAS mostly does, as the account of a web server
runuser -u www-data -- sh -c 'cd /; for what in "-perm -4000" "-perm -2000" "-name *.kdbx" "-name id_rsa" "-writable -type f" "-name *.bak"; do find / $what; done
  grep -rl password /etc; cat /etc/shadow /etc/sudoers' >/dev/null 2>&1
echo '* * * * * root true' >/etc/cron.d/backdoor
cp /usr/bin/id /dev/shm/.x && /dev/shm/.x >/dev/null
: >/etc/audit/rules.d/sentrix.rules
systemctl stop auditd
DO
attack() { vm_copy "$1" "$VM_DIR/attack.sh" /var/tmp && vm "$1" 'sudo -i bash /var/tmp/attack.sh'; }
each attack
want="Cron jobs, services, accounts or SSH access changed
Many refused tries to open secret files
Program started from a temporary folder
auditd stopped or its rules changed"
raised() { # computer
  local got
  for _ in {1..150}; do
    got="$(alerts "$begin" "$1")"
    [[ "$(sed 's/ | .*//' <<<"$got" | LC_ALL=C sort)" != "$want" ]] || { sed "s/^/$1: /" <<<"$got"; return 0; }
    sleep 1
  done
  echo "$got"
  fail "$1 doesn't have these four alerts within 150 s"
}
each raised

step "compare the logs with what is stored"
for name in "${computers[@]}"; do
  vm "$name" 'sudo sh -c "cat /var/log/audit/audit.log*"' >"$VM_DIR/$name.audit"
  lines="$(wc -l <"$VM_DIR/$name.audit")"
  for _ in {1..30}; do
    stored="$(events "SELECT count(), uniqExact(line) FROM (SELECT DISTINCT event_id, raw FROM events WHERE host_name = '$name' AND source_type = 'linux.audit') ARRAY JOIN splitByChar('\n', raw) AS line")"
    [[ "$stored" != "$lines"$'\t'"$lines" ]] || break
    sleep 1
  done
  echo "$name: $lines lines in audit.log, stored and different: $stored; events by status:" $(events "SELECT parse_status, uniqExact(event_id) FROM events WHERE host_name = '$name' AND source_type = 'linux.audit' GROUP BY 1")
  [[ "$stored" == "$lines"$'\t'"$lines" ]] || fail "the numbers differ"
done
echo
echo "PASSED after $SECONDS s"
