#!/usr/bin/env bash
# Runs some tests of Atomic Red Team against the SIEM and shows which of them raise an
# alert. Nothing of this runs on your computer: the server is installed from a release
# in one new virtual machine, and the attacks run in another one, which can reach
# nothing but the server's two ports for agents. Both are gone at the end.
#
# The tests are in tests/, one file each, so that you can read them first. They come
# from https://github.com/redcanaryco/atomic-red-team at commit
# a0e3f9bc69fed2fd711bd1f1aa87a40c33482fe6, whose licence is in LICENSE. Each file says
# who runs it (root in a shell of its own, or a user who may use sudo without a
# password), what was changed, and which alert is expected.
# Usage: test/atomic/run.sh   (after make release)
set -euo pipefail

cd "$(dirname "$0")/../.."
source test/vm/vm.sh
trap vm_stop_all EXIT
trap "exit 1" INT TERM
release="$(ls -t dist/sentrix-*.tar.gz | head -1)"
fail() { echo "FAILED: $*"; exit 1; }
step() { echo; echo "=== $* (after $SECONDS s)"; }

step "start a server from $release"
vm_image
ingest="$(vm_free_port)" enrolment="$(vm_free_port)"
VM_MEMORY=4096 VM_PUBLISH="$ingest:8443 $enrolment:8444" vm_start server internet
vm_copy server "$release" /home/debian
vm server 'bash -s' >"$VM_DIR/install" 2>&1 <<'DO' || { tail "$VM_DIR/install"; fail "the server isn't installed"; }
set -euo pipefail
sudo apt-get update
sudo apt-get install -y docker.io docker-compose openssl
apt-get download sshpass auditd libauparse0t64
tar -xzf sentrix-*.tar.gz
cd sentrix-*/
sudo deploy/install-server.sh 10.0.2.100
sudo siem-admin rule import rules
DO
# Both read the query from standard input, so that its quotes need no care.
psql() { vm server "sudo docker exec -i siem-postgres-1 psql -U siem -AtX -F ' | '" <<<"$1"; }
events() { vm server "sudo docker exec -i siem-clickhouse-1 sh -c 'export CLICKHOUSE_PASSWORD; clickhouse client --user \"\$CLICKHOUSE_USER\" --database \"\$CLICKHOUSE_DB\"'" <<<"$1"; }

step "start the victim, which is cut off from everything else"
VM_MEMORY=1536 VM_FORWARD="8443:$ingest 8444:$enrolment" vm_start victim isolated
mkdir "$VM_DIR/files"
for package in sshpass auditd libauparse0t64; do vm server "cat ${package}_*.deb" >"$VM_DIR/files/$package.deb"; done
tar -xzf "$release" -C "$VM_DIR/files" --strip-components=1 --wildcards '*/bin/siem-agent' '*/deploy/siem-agent.service' '*/deploy/audit-rules.sh'
vm_copy victim "$VM_DIR"/files/* test/atomic/tests test/atomic/files/* /tmp
token="$(vm server 'sudo siem-admin token create')"
vm victim 'bash -s' "$(sed -n 's/^CA fingerprint: //p' <<<"$token")" "$(sed -n 's/^Token: //p' <<<"$token")" <<'DO' || fail "the victim isn't ready"
set -euo pipefail
for address in https://1.1.1.1 https://9.9.9.9 http://10.0.2.2:22 http://10.0.2.2:631; do
  if curl -s -m 2 -o /dev/null "$address"; then echo "it can reach $address"; exit 1; fi
done
! getent hosts debian.org >/dev/null || { echo "it can resolve names"; exit 1; }
echo '{"server_url": "https://10.0.2.100:8443", "state_dir": "/var/lib/siem-agent", "inputs": [{"type": "journald"},
  {"path": "/var/log/audit/audit.log", "source_type": "linux.audit", "timezone": "UTC"}]}' >/tmp/agent.json
sudo dpkg -i /tmp/libauparse0t64.deb /tmp/auditd.deb >/dev/null
sudo useradd --system --user-group --no-create-home --shell /usr/sbin/nologin --groups adm siem-agent
sudo install -d -m 0700 -o siem-agent -g siem-agent /var/lib/siem-agent
sudo install -D -m 0755 /tmp/bin/siem-agent /usr/local/bin/siem-agent
sudo install -D -m 0644 /tmp/agent.json /etc/siem-agent/agent.json
sudo install -D -m 0644 /tmp/deploy/siem-agent.service /etc/systemd/system/siem-agent.service
sudo -u siem-agent siem-agent enroll --config /etc/siem-agent/agent.json --server https://10.0.2.100:8444 --ca-fingerprint "$1" <<<"$2"
sudo systemctl daemon-reload
sudo systemctl enable --now siem-agent
# What the tests expect to find.
sudo dpkg -i /tmp/sshpass.deb >/dev/null
echo 'PasswordAuthentication yes' | sudo tee /etc/ssh/sshd_config.d/00-passwords.conf >/dev/null
sudo systemctl reload ssh
touch ~/.bash_history
sudo sh /tmp/deploy/audit-rules.sh | sudo tee /etc/audit/rules.d/sentrix.rules >/dev/null
sudo augenrules --load >/dev/null
DO
wait_for() { # what, command that prints yes in the end
  for _ in {1..180}; do [[ "$("${@:2}")" != yes ]] || return 0; sleep 1; done
  fail "not within 3 minutes: $1"
}
arrived() { events "SELECT if(count() > 0, 'yes', 'no') FROM events WHERE raw LIKE '%$1%'"; }
vm victim 'logger -t atomic the tests begin'
wait_for "the victim's events arrive" arrived 'the tests begin'

step "run the tests"
# The ones that disturb the journal come last.
order="$(cd test/atomic/tests && ls | sed 's/\.sh$//' | grep -vxE 'T1685-2|T1685.006-18') T1685-2 T1685.006-18"
vm victim 'sudo -i bash -s' "${order//$'\n'/ }" <<'DO' | tee "$VM_DIR/times"
mkdir /tmp/out
for name in "$@"; do
  start="$(date +%s.%N)"
  if grep -q '^# As: user' "/tmp/tests/$name.sh"; then
    runuser -u debian -- env HOME=/home/debian bash "/tmp/tests/$name.sh" >"/tmp/out/$name" 2>&1
  else
    bash "/tmp/tests/$name.sh" >"/tmp/out/$name" 2>&1
  fi </dev/null
  sleep 1 # so that no event belongs to two tests
  echo "$name $start $(date +%s.%N)"
  sleep 1
done
logger -t atomic the tests end
DO
vm victim 'tar -c -C /tmp out' | tar -x -C "$VM_DIR"
wait_for "the last event arrives" arrived 'the tests end'
stored="$(psql 'SELECT now()')"
searched() { [[ "$(psql "SELECT min(checkpoint) > '$stored' FROM rule_state JOIN rules USING (rule_id) WHERE enabled AND format <> 'health'")" == t ]] && echo yes || echo no; }
wait_for "the rules have searched all events" searched

step "results"
psql "SELECT title, extract(epoch FROM event_time) FROM alerts JOIN alert_evidence USING (alert_id) ORDER BY 2" >"$VM_DIR/evidence"
psql "SELECT alert_id, title, level, risk_score, (SELECT count(*) FROM alert_evidence e WHERE e.alert_id = a.alert_id) FROM alerts a ORDER BY 1" | sed 's/^/alert /'
echo
different=0
while read -r name start end; do
  file="test/atomic/tests/$name.sh"
  events "SELECT raw FROM events WHERE host_name = 'victim' AND timestamp >= fromUnixTimestamp64Micro(toInt64($start * 1e6)) AND timestamp < fromUnixTimestamp64Micro(toInt64($end * 1e6)) ORDER BY timestamp" >"$VM_DIR/$name.events"
  got="$(awk -F ' [|] ' -v from="$start" -v to="$end" '$2 >= from && $2 < to { print $1 }' "$VM_DIR/evidence" | sort -u | paste -sd,)"
  want="$(sed -n 's/^# Expect: //p' "$file")"
  mark=" "
  [[ "${got:-nothing}" == "$want" ]] || { mark="!"; different=$((different + 1)); }
  printf '%s %-18s %4d events  %-45s %s\n' "$mark" "$name" "$(wc -l <"$VM_DIR/$name.events")" "${got:-nothing}" "$(sed -n '1s/^# //; 1s/ ([0-9a-f-]*)$//; 1p' "$file")"
done <"$VM_DIR/times"
echo
echo "the events and the output of each test are in $VM_DIR"
[[ $different == 0 ]] || fail "$different tests had another result than expected"
echo "PASSED after $SECONDS s: every result is as expected"
