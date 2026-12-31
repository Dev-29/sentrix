#!/usr/bin/env bash
# Follows "Read the log of auditd" in README.md on three fresh machines, with the command
# exactly as it is written there:
#   debian  can't reach the sources of its packages at first, and tries again later
#   ubuntu  does everything at once, and its rules get locked later
#   office  has auditd with rules of its own, and settings from an earlier try. It runs Debian.
# Ordinary work must cause no alert then, and four attacks have to, one of them a search like
# the one of linPEAS. The same command repairs what the attacks broke. At the end, each line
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
computers=(debian ubuntu office)
each() { # command that gets the name of a computer; all at the same time
  local name pids=() pid
  for name in "${computers[@]}"; do "$@" "$name" & pids+=($!); done
  for pid in "${pids[@]}"; do wait "$pid" || return 1; done
}

step "install the server on the first computer"
vm_image debian ubuntu
address=192.168.77.10
VM_MEMORY=3840 VM_LAN="$address/24" vm_start debian internet
vm_copy debian "$release" .
vm debian 'tar -xzf sentrix-*.tar.gz && cd sentrix-*/ && sudo ./install.sh --address '"$address"' --admin maya --web local </dev/null' >"$VM_DIR/server.out" 2>&1 &
installing=$!
VM_MEMORY=1536 VM_SYSTEM=ubuntu VM_LAN=192.168.77.32/24 vm_start ubuntu internet
VM_MEMORY=768 VM_LAN=192.168.77.33/24 vm_start office internet
vm office 'sudo bash -euo pipefail' >"$VM_DIR/office.out" 2>&1 <<'DO' || { tail "$VM_DIR/office.out"; fail "no auditd on office"; }
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq </dev/null
apt-get install -y -qq auditd </dev/null
echo '-w /etc/hosts -p wa -k mine' >/etc/audit/rules.d/mine.rules
sed -i 's/^num_logs = .*/num_logs = 9/' /etc/audit/auditd.conf
systemctl restart audit-rules
# Not in a file. By systemd, so that this isn't an alert about the past later.
systemd-run --quiet --wait --pipe auditctl -w /etc/hostname -p wa -k byhand
mkdir /etc/siem-agent
printf '%s\n' '{' '  "host_name": "office",' '  "server_url": "https://old.example:8443",' '  "state_dir": "/var/lib/siem-agent",' '  "inputs": [' '    {"type": "journald"}' '  ]' '}' >/etc/siem-agent/agent.json
DO
wait "$installing" || { tail -20 "$VM_DIR/server.out"; fail "the server isn't installed"; }
# Both read the query from standard input, so that its quotes need no care.
psql() { vm debian "sudo docker exec -i siem-postgres-1 psql -U siem -AtX -F ' | '" <<<"$1"; }
events() { vm debian "sudo docker exec -i siem-clickhouse-1 sh -c 'export CLICKHOUSE_PASSWORD; clickhouse client --user \"\$CLICKHOUSE_USER\" --database \"\$CLICKHOUSE_DB\"'" <<<"$1"; }

step "follow the README"
begin="$(date +%s.%N)"
command="$(awk '/^##+ / { on = $0 == "### Read the log of auditd" } /^```/ { code = 0 } on && code; on && $0 == "```sh" { code = 1 }' README.md)"
[[ "$command" == "sudo sh sentrix-agent-linux.sh --audit" ]] || fail "the README has another command: $command"
vm debian "sudo siem-admin agent package linux --address $address" >/dev/null
vm debian 'cat sentrix-agent-linux.sh' >"$VM_DIR/sentrix-agent-linux.sh"
run() { # computer, command, and what it must print. "fails" as the first of these: it must end with an error.
  local name="$1" command="$2" token="" text want=0 got=0
  shift 2
  [[ "$1" != fails ]] || { want=1; shift; }
  [[ "$1" != Done:* ]] || token="$(vm debian 'sudo siem-admin token create 2>/dev/null' | sed -n 's/^Token: *//p')"
  vm "$name" "echo '$token' | script -qec '$command' /dev/null" >"$VM_DIR/$name.out" 2>&1 || got=1
  sed "s/^/$name: /" "$VM_DIR/$name.out"
  [[ $got == "$want" ]] || fail "$name: exit code $got"
  for text in "$@"; do grep -qF -- "$text" "$VM_DIR/$name.out" || fail "$name doesn't say: $text"; done
}
all_rules() { # computer; whether the kernel has all rules that the script makes for it
  local got
  got="$(vm "$1" 'echo "$(sudo auditctl -l | grep -c sentrix_) of $(sudo grep -c "^-a" /etc/audit/rules.d/sentrix.rules)"')"
  echo "$1: $got rules"
  [[ "$got" =~ ^([0-9]+)\ of\ ([0-9]+)$ && ${BASH_REMATCH[1]} == "${BASH_REMATCH[2]}" && ${BASH_REMATCH[1]} -gt 50 ]] || fail "not all rules are loaded on $1"
}
sums() { vm "$1" "sudo sh -c 'sha256sum /etc/siem-agent/agent.json /etc/audit/auditd.conf /etc/audit/rules.d/*; auditctl -l | grep -v sentrix_; ls -A /etc/siem-agent /tmp | grep -v systemd-private'"; }
works="auditd records files and programs"
first_debian() {
  vm debian 'echo "Acquire::http::Proxy \"http://127.0.0.1:9\"; Acquire::https::Proxy \"http://127.0.0.1:9\";" | sudo tee /etc/apt/apt.conf.d/99broken >/dev/null'
  run debian "$command" fails "Done: siem-agent " "auditd can't be installed" "run this again with --audit"
  vm debian 'sudo rm /etc/apt/apt.conf.d/99broken; systemctl is-active --quiet siem-agent && ! grep -q audit /etc/siem-agent/agent.json && [ ! -e /etc/audit ]' || fail "more has changed on debian, or the agent doesn't run"
  run debian "$command" "Updated: siem-agent " "$works" "So restart this computer"
}
first_ubuntu() { run ubuntu "$command" "Done: siem-agent " "$works" "So restart this computer"; }
first_office() {
  local before after
  before="$(sums office)"
  run office "$command" "Done: siem-agent " "$works" "NOTE: auditd has other rules too"
  after="$(sums office)"
  # Only our own file is new, and the settings are others.
  diff <(grep -v -e agent.json <<<"$before") <(grep -v -e agent.json -e sentrix.rules <<<"$after") || fail "something else has changed on office"
  grep -q byhand <<<"$after" || fail "the rule that was loaded by hand is gone"
  vm office 'cat /etc/siem-agent/agent.json' | tee "$VM_DIR/office.json"
  python3 -I - "$VM_DIR/office.json" "$address" <<'PY' || fail "other settings on office"
import json, sys
want = {"host_name": "office", "server_url": f"https://{sys.argv[2]}:8443", "state_dir": "/var/lib/siem-agent",
        "inputs": [{"path": "/var/log/audit/audit.log", "source_type": "linux.audit", "timezone": "UTC"}, {"type": "journald"}]}
sys.exit(json.load(open(sys.argv[1])) != want)
PY
}
first() {
  [[ $1 == debian ]] || vm_copy "$1" "$VM_DIR/sentrix-agent-linux.sh" . # there it is where siem-admin made it
  "first_$1"
  all_rules "$1"
}
each first
for name in debian ubuntu; do ! grep NOTE "$VM_DIR/$name.out" || fail "$name has nothing to note"; done

step "run it again, also without the option: nothing changes"
again() {
  local before
  before="$(sums "$1")"
  run "$1" "$command" "Updated: siem-agent " "$works"
  run "$1" "${command% --audit}" "Updated: siem-agent "
  ! grep auditd "$VM_DIR/$1.out" || fail "without the option, it says something about auditd on $1"
  diff <(echo "$before") <(sums "$1") || fail "something has changed on $1"
}
each again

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
  psql "SELECT title, count(*) FROM alerts JOIN alert_evidence USING (alert_id) WHERE group_fields->>'host.name' = '$2' AND event_time >= to_timestamp($1) GROUP BY 1 ORDER BY 1"
}

step "ordinary work: install and remove a service, and start a computer again"
work() {
  vm "$1" 'sudo DEBIAN_FRONTEND=noninteractive apt-get install -y nginx && sudo systemctl restart nginx && sudo DEBIAN_FRONTEND=noninteractive apt-get purge -y nginx nginx-common && find / -name "*.conf" 2>/dev/null | wc -l && sudo -l' >"$VM_DIR/$1.out" 2>&1 ||
    { tail "$VM_DIR/$1.out"; fail "no ordinary work on $1"; }
}
each work
reboot() {
  local before
  before="$(vm "$1" 'cat /proc/sys/kernel/random/boot_id')"
  vm "$1" 'sudo systemd-run --quiet --on-active=1 systemctl reboot'
  for _ in {1..90}; do [[ "$(vm "$1" 'cat /proc/sys/kernel/random/boot_id' 2>/dev/null || echo "$before")" == "$before" ]] || return 0; sleep 1; done
  fail "$1 doesn't start again"
}
reboot ubuntu
each settle
for name in "${computers[@]}"; do
  echo "$name: $(alerts "$begin" "$name" | paste -sd';')"
  [[ -z "$(alerts "$begin" "$name")" ]] || {
    psql "SELECT DISTINCT event_id FROM alerts JOIN alert_evidence USING (alert_id) WHERE group_fields->>'host.name' = '$name' LIMIT 5" >"$VM_DIR/evidence"
    events "SELECT DISTINCT raw FROM events WHERE toString(event_id) IN ('$(paste -sd' ' "$VM_DIR/evidence" | sed "s/ /','/g")')" | cut -c1-700
    fail "the installation or ordinary work on $name caused an alert"
  }
done
each all_rules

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

step "the same command repairs it, and adds the rules for a new user"
repair() {
  local note="$works"
  vm "$1" 'sudo useradd --create-home newbie'
  if [[ $1 == ubuntu ]]; then
    vm ubuntu 'echo "-e 2" | sudo tee /etc/audit/rules.d/99-lock.rules >/dev/null; sudo auditctl -e 2 >/dev/null'
    note="From the next start of this computer on, auditd records files and programs"
  fi
  run "$1" "$command" "Updated: siem-agent " "$works" "$note"
  if [[ $1 == ubuntu ]]; then reboot ubuntu; fi
  all_rules "$1"
  [[ "$(vm "$1" 'sudo auditctl -l | grep -c -e /home/newbie/')" == 2 ]] || fail "the new user isn't watched on $1"
}
each repair

step "compare the logs with what is stored"
for name in "${computers[@]}"; do
  vm "$name" 'sudo systemctl stop auditd' # so that no new lines come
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
