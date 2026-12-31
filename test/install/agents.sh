#!/usr/bin/env bash
# Installs the agent from its package on a fresh Debian and a fresh Ubuntu machine. Both
# can reach the server, but not the internet. The first token is wrong. At the end all three
# get other addresses, as in another Wi-Fi, and the agents have to find the server again.
# Usage: test/install/agents.sh   (after make release)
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

step "install the server and start two computers"
vm_image debian ubuntu
address=192.168.77.10
VM_MEMORY=3840 VM_LAN="$address/24" vm_start server internet
vm_copy server "$release" /home/debian
vm server 'tar -xzf sentrix-*.tar.gz && cd sentrix-*/ && sudo ./install.sh --address siem.example --address '"$address"' --admin maya --web local </dev/null' >"$VM_DIR/server.out" 2>&1 &
installing=$!
declare -A number=([debian]=31 [ubuntu]=32)
for name in "${computers[@]}"; do
  # Ubuntu doesn't start with less.
  if [[ $name == ubuntu ]]; then memory=1536; else memory=768; fi
  VM_MEMORY=$memory VM_SYSTEM="$name" VM_LAN="192.168.77.${number[$name]}/24" vm_start "$name" isolated
done
wait "$installing" || { tail -20 "$VM_DIR/server.out"; fail "the server isn't installed"; }

step "make the packages"
vm server "sudo siem-admin agent package linux --address $address; sudo siem-admin agent package windows" 2>&1 | tee "$VM_DIR/packages"
for file in sentrix-agent-linux.sh sentrix-agent-windows.zip; do
  vm server "cat $file" >"$VM_DIR/$file"
  grep -q "^SHA-256: $(sha256sum <"$VM_DIR/$file" | cut -d' ' -f1)$" "$VM_DIR/packages" || fail "the checksum of $file is wrong"
done
unzip -p "$VM_DIR/sentrix-agent-windows.zip" siem-agent.exe | cmp - <(tar -xzOf "$release" --wildcards '*/bin/siem-agent.exe') || fail "the program for Windows is another one"
unzip -p "$VM_DIR/sentrix-agent-windows.zip" Install.cmd agent.json | grep -o 'https://[^" ]*' | tee "$VM_DIR/addresses"
[[ "$(<"$VM_DIR/addresses")" == $'https://siem.example:8444\nhttps://siem.example:8443' ]] || fail "the package for Windows has other addresses"

step "install the agents, with a wrong token first"
install_agent() {
  local token
  token="$(vm server 'sudo siem-admin token create 2>/dev/null' | sed -n 's/^Token: *//p')"
  vm_copy "$1" "$VM_DIR/sentrix-agent-linux.sh" .
  vm "$1" "printf '%s\n' WRONGTOKEN '$token' | script -qec 'sudo sh sentrix-agent-linux.sh' /dev/null" >"$VM_DIR/$1.out" 2>&1
}
code=0
each install_agent || code=1
for name in "${computers[@]}"; do
  echo "--- $name"; cat "$VM_DIR/$name.out"
  for text in "doesn't accept this token" 'enrolled as ' 'Done: siem-agent '; do
    grep -q "$text" "$VM_DIR/$name.out" || fail "$name doesn't say: $text"
  done
  ! grep -q NOTE "$VM_DIR/$name.out" || fail "$name is one of the systems that are tested"
done
[[ $code == 0 ]] || fail "an installation ended with an error"

step "their messages arrive"
arrives() { # user, computer
  vm "$2" "logger -p authpriv.info -t 'sshd[811]' 'Failed password for $1 from 203.0.113.9 port 52144 ssh2'"
  vm server "for _ in \$(seq 90); do sudo siem-admin search --last 1h --field host.name=$2 2>/dev/null | grep -q 'Failed password for $1' && exit 0; sleep 1; done; exit 1" ||
    { vm "$2" 'sudo journalctl -u siem-agent -n 5'; fail "nothing about $1 from $2"; }
}
each arrives alice
rights() {
  local got
  got="$(vm "$1" 'sudo grep -E "^(Uid|CapEff|CapBnd|Seccomp):" /proc/$(systemctl show -P MainPID siem-agent)/status | tr -s "\t" " "; id -u siem-agent')"
  [[ "$got" == *"CapEff: 0000000000000000"*"CapBnd: 0000000000000000"*"Seccomp: 2"* && "$got" == "Uid: ${got##*$'\n'} "* && "$got" != "Uid: 0 "* ]] || fail "rights of the agent on $1: $got"
}
each rights

step "update both, and start the computers again"
update() {
  vm "$1" 'sudo sh sentrix-agent-linux.sh </dev/null' >"$VM_DIR/$1.out" 2>&1 || { cat "$VM_DIR/$1.out"; fail "$1 can't be updated"; }
  grep -q 'Updated: siem-agent .*were kept' "$VM_DIR/$1.out" || { cat "$VM_DIR/$1.out"; fail "$1 wasn't updated"; }
  local before
  before="$(vm "$1" 'cat /proc/sys/kernel/random/boot_id')"
  # A moment later, so that this connection has ended by then.
  vm "$1" 'sudo systemd-run --quiet --on-active=1 systemctl reboot'
  for _ in {1..90}; do
    [[ "$(vm "$1" 'cat /proc/sys/kernel/random/boot_id' 2>/dev/null || echo "$before")" == "$before" ]] || return 0
    sleep 1
  done
  fail "$1 doesn't start again"
}
each update
each arrives bob

step "everyone moves to another network, while the agents are connected"
vm_move server 10.77.0.20/24
move() { vm_move "$1" "10.77.0.${number[$1]}/24"; }
each move
! vm debian "ping -c 1 -W 2 $address" >/dev/null || fail "the server still has its old address, so this proves nothing"
moved=$SECONDS
each arrives carol
echo "both send again after $((SECONDS - moved)) s"
for name in "${computers[@]}"; do
  vm "$name" 'sudo journalctl -u siem-agent -o cat | grep "found the server at another address"' | tail -1 | tee "$VM_DIR/found"
  grep -q '"address":"10.77.0.20:8443","before":"'"$address"':8443"' "$VM_DIR/found" || fail "$name found the server elsewhere"
done

step "a computer joins with the package from before the move"
vm ubuntu 'sudo systemctl stop siem-agent && sudo rm /var/lib/siem-agent/identity.pem'
install_agent ubuntu || { cat "$VM_DIR/ubuntu.out"; fail "it can't be installed"; }
grep 'enrolled as ' "$VM_DIR/ubuntu.out" || fail "it isn't enrolled"
arrives dave ubuntu
echo
echo "PASSED after $SECONDS s"
