#!/usr/bin/env bash
# Follows docs/OPERATIONS.md on fresh Debian machines, as a new user would. It runs
# the commands of these chapters exactly as they are written there: install the
# server, back up, renew the certificate, replace the CA, and restore on a second
# machine. Only what the text tells the reader to fill in is filled in. It also
# checks on the installed server what docs/THREAT_MODEL.md says about it.
# Usage: test/install/docs.sh   (after make release)
set -euo pipefail

cd "$(dirname "$0")/../.."
export VM_MEMORY="${VM_MEMORY:-4096}"
source test/vm/vm.sh
trap vm_stop_all EXIT
trap "exit 1" INT TERM
release="$(ls -t dist/sentrix-*.tar.gz | head -1)"
echo "testing $release"

fail() { echo "FAILED: $*"; exit 1; }
step() { echo; echo "=== $* (after $SECONDS s)"; }

# Prints the shell commands of a chapter: those from one heading to another.
blocks() { # first heading, heading after the last one
  awk -v from="$1" -v to="$2" '
    $0 == from { on = 1 } $0 == to { on = 0 }
    on && /^```sh$/ { code = 1; next }
    /^```$/ { code = 0 }
    code' docs/OPERATIONS.md
}
# Runs commands from standard input on a machine, in one shell.
run() { # machine
  { echo 'set -euo pipefail'; cat; echo; echo 'echo that was all'; } >"$VM_DIR/commands"
  [[ $(wc -l <"$VM_DIR/commands") -gt 3 ]] || fail "the documentation has no such commands"
  vm "$1" 'bash -s' <"$VM_DIR/commands" 2>&1 | tee "$VM_DIR/output"
  grep -qx 'that was all' "$VM_DIR/output" || fail "not all commands ran"
}
# Answers the questions of the installation on a terminal. Three answers are wrong at first.
answers='s/^sudo \.\/install\.sh$/printf "%s\\n" https:\/\/siem.example siem.example "Al ice" alice maybe n | script -qec "sudo .\/install.sh" \/dev\/null/'
# Fills in the token and the fingerprint that were printed before.
fill='s/^sudo siem-admin token create$/& | tee \/tmp\/token/
s/^\(bin\/siem-agent enroll .*\)sha256:\.\.\.$/sed -n "s,^Token: ,,p" \/tmp\/token | \1"$(sed -n "s,^CA fingerprint: ,,p" \/tmp\/token)" | tee \/tmp\/enrolled/'
wait_for() { # machine, command that succeeds in the end
  vm "$1" "for _ in \$(seq 90); do $2 && exit 0; sleep 1; done; exit 1" || fail "not within 90 s: $2"
}

vm_image
vm_start server internet
vm_copy server "$release" /home/debian

step "install the server"
{
  # At the end, it stops the agent as the text says. ssh would wait for it otherwise.
  blocks '## Install the server' '### What is where'; echo 'kill %1; sed -n "s/.*enrolled as //p" /tmp/enrolled >/tmp/first-agent'
} | sed -e "$fill" -e "$answers" \
  -e 's/^sudo siem-admin alert list$/for _ in $(seq 45); do sudo siem-admin alert list | tee \/tmp\/alerts; grep -q "#" \/tmp\/alerts \&\& break; sleep 2; done/' | run server
grep -q '#1 new risk=65 high "Brute force followed by successful login".* events=21 ' "$VM_DIR/output" || fail "no alert"
for text in '"https://siem.example" is neither' '"Al ice" can.t be' 'Answer y or n' 'ssh -L 8445:127.0.0.1:8445 debian@siem.example' 'User:  *alice'; do
  grep -q "$text" "$VM_DIR/output" || fail "the installation didn't say: $text"
done

step "check the installed server"
run server <<'CHECK'
bad=0
expect() { [[ "$2" == "$3" ]] || { echo "BAD: $1 is $2, want $3"; bad=1; }; }
for f in siem.env siem.json certs/ca.key certs/gateway.key; do
  ! cat /etc/siem/$f >/dev/null 2>&1 || { echo "BAD: anyone can read $f"; bad=1; }
done
expect "siem.env" "$(sudo stat -c '%U %a' /etc/siem/siem.env)" "root 600"
expect "ca.key" "$(sudo stat -c '%U:%G %a' /etc/siem/certs/ca.key)" "root:siem 640"
expect "what others can write" "$(sudo find /etc/siem /usr/local/lib/siem /usr/local/bin/siem* /etc/systemd/system/siem.service ! -type l \( -perm /022 -o ! -user root \))" ""
pid="$(systemctl show -P MainPID siem)"
status="$(sudo cat /proc/$pid/status)"
get() { sed -n "s/^$1:[[:space:]]*//p" <<<"$status"; }
expect "the server's user" "$(get Uid | cut -f1)" "$(id -u siem)"
expect "its capabilities" "$(get CapBnd)" "0000000000000400" # only ports below 1024
expect "NoNewPrivs" "$(get NoNewPrivs)" 1
expect "Seccomp" "$(get Seccomp)" 2
ports="$(sudo ss -Hltn | awk '{print $4}' | grep -v '^127\.' | grep -v '^\[::1\]' | sed 's/.*://' | sort -nu | tr '\n' ' ')"
echo "ports that other computers can reach: $ports"
expect "the open ports" "$(tr ' ' '\n' <<<"$ports" | grep -vE '^(22|5355)?$' | tr '\n' ' ')" "8443 8444 " # besides ssh and LLMNR of Debian
ports="$(sudo ss -Huln | awk '{print $4}' | grep -v '^127\.' | grep -v '^\[::1\]' | sed 's/.*://' | sort -nu | tr '\n' ' ')"
echo "UDP ports that other computers can reach: $ports"
expect "the open UDP ports" "$(tr ' ' '\n' <<<"$ports" | grep -vE '^(68|5355)?$' | tr '\n' ' ')" "8443 8444 " # besides DHCP and LLMNR of Debian
[[ $bad == 0 ]]
CHECK

step "back up"
blocks '## Back up' '## Restore' | run server
backup="$(grep -oE 'siem-[0-9TZ]+' "$VM_DIR/output" | head -1)"
[[ "$backup" && "$(<"$VM_DIR/output")" == *" events, "* ]] || fail "no backup"
vm server "! ls /var/backups/siem/$backup" 2>/dev/null || fail "anyone can read the backup"
vm server "sudo tar -c -C /var/backups/siem $backup" >"$VM_DIR/backup.tar"

step "renew the server's certificate"
before="$(vm server 'sudo cat /etc/siem/certs/gateway.pem | sha256sum')"
blocks "### Renew the server's certificate" '### Replace the CA' | run server
[[ "$(vm server 'sudo cat /etc/siem/certs/gateway.pem | sha256sum')" != "$before" ]] || fail "the certificate is the same"
line='$(date -u "+%b %e %T") test sshd[811]: Failed password for root from 203.0.113.9 port 52144 ssh2'
agent='cd sentrix-*/; nohup bin/siem-agent run --config /tmp/test-agent.json >/tmp/test-agent.log 2>&1 </dev/null & sleep 1'
arrives() { wait_for "$1" "test \$(sudo siem-admin search --last 1h --field source.ip=203.0.113.9 | grep -c 203.0.113.9) -ge $2"; }
vm server "$agent"
vm server "echo \"$line\" >>/tmp/test-auth.log"
arrives server 22

step "replace the CA"
blocks '### Replace the CA' '## Keep events for longer than 30 days' | run server
vm server "echo \"$line\" >>/tmp/test-auth.log"
wait_for server 'grep -qE "unknown authority|refuses this agent|bad certificate" /tmp/test-agent.log'
{
  echo 'pkill -x siem-agent; rm /tmp/test-agent/identity.pem; cd sentrix-*/'
  blocks '### Check that it works' '### What is where' | grep -E '^sudo siem-admin token create$|^bin/siem-agent enroll'
} | sed "$fill" | run server
vm server "$agent"
arrives server 23
sleep 5
vm server 'sudo siem-admin search --last 1h --field source.ip=203.0.113.9 | grep -c 203.0.113.9' | tee "$VM_DIR/output"
[[ "$(<"$VM_DIR/output")" == 23 ]] || fail "events were lost or stored twice"
vm_stop_all
VM_PID=() VM_PORT=()

step "restore on a second machine"
vm_start second internet
vm_copy second "$release" "$VM_DIR/backup.tar" /home/debian
vm second "sudo tar -x -f backup.tar && tar -xzf sentrix-*.tar.gz && rm sentrix-*.tar.gz"
blocks '## Restore' '### Move to another host' | sed "s/siem-[0-9]*T[0-9]*Z/$backup/" | run second
grep -q '^alice role=admin' "$VM_DIR/output" || fail "the user is missing"
vm second 'sudo siem-admin alert list; sudo siem-admin search --last 24h --field source.ip=203.0.113.9 | grep -c 203.0.113.9' | tee "$VM_DIR/output"
grep -q '#1 new risk=65' "$VM_DIR/output" && grep -qx 21 "$VM_DIR/output" || fail "the alert or its events are missing"
echo
echo "PASSED after $SECONDS s"
