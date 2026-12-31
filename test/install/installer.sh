#!/usr/bin/env bash
# Tests install.sh on a fresh Debian machine beyond what docs.sh does, which answers
# its questions: something is missing, an installation fails half-way, all answers are
# given as options, and it runs again on a finished server.
# Usage: test/install/installer.sh   (after make release)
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
# Runs the installer without a terminal and checks its exit code.
install() { # expected exit code, options
  local want="$1" code=0
  shift
  vm server "cd sentrix-*/ && sudo ./install.sh $* </dev/null" >"$VM_DIR/output" 2>&1 || code=$?
  sed 's/^First password: .*/First password: (hidden)/' "$VM_DIR/output"
  [[ $code == "$want" ]] || fail "exit code $code, want $want"
}
says() { grep -qF -- "$1" "$VM_DIR/output" || fail "it doesn't say: $1"; }
is() { # what, command on the server, expected output
  local got
  got="$(vm server "$2" 2>&1)" || true
  [[ "$got" == "$3" ]] || fail "$1 is \"$got\", want \"$3\""
}

vm_image
web="$(vm_free_port)"
VM_PUBLISH="$web:8445" vm_start server internet
vm_copy server "$release" /home/debian
vm server 'tar -xzf sentrix-*.tar.gz'

step "something is missing"
vm server 'nohup python3 -m http.server 8443 >/dev/null 2>&1 </dev/null & sleep 1'
install 1 --address siem.example --admin maya --web open
says "Port 8443 is in use by python3"
says "nothing was changed"
vm server 'sudo pkill -f http.server'
install 2 --admin maya --web open
says "--address"
is "what was changed" 'ls -d /etc/siem /var/log/sentrix-install.log /usr/local/lib/siem 2>/dev/null; command -v docker; id -u siem 2>/dev/null' ""

step "the download of the databases fails"
vm server 'echo "127.0.0.1 registry-1.docker.io" | sudo tee -a /etc/hosts >/dev/null'
install 1 --address siem.example --address 192.0.2.10 --admin maya --web open
says "it goes on where it stopped"
vm server 'sudo sed -i /registry-1.docker.io/d /etc/hosts
  for _ in $(seq 60); do
    sudo resolvectl flush-caches 2>/dev/null
    getent ahostsv4 registry-1.docker.io | grep -qv "^127" && exit 0
    sleep 1
  done; exit 1' || fail "the name of the registry can't be resolved again"

step "it goes on, and still knows the address"
install 0 --admin maya
says "https://siem.example:8445"
password="$(sed -n 's/^First password: *\([^ ]*\).*/\1/p' "$VM_DIR/output")"
[[ ${#password} -gt 20 ]] || fail "it shows no password"
is "the number of rules" 'sudo siem-admin rule list 2>/dev/null | grep -c " on .* title="' \
  $(($(tar -tzf "$release" | grep -c '/rules/.*\.yml$') + 6)) # and 6 about the SIEM itself
is "the users" 'sudo siem-admin user list 2>/dev/null | cut -d" " -f1,2' "maya role=admin"
is "the programs for agents" 'ls /usr/local/lib/siem/agents | tr "\n" " "' "siem-agent siem-agent.exe "
is "the log's rights" 'sudo stat -c "%U %a" /var/log/sentrix-install.log' "root 600"
is "the password in the log" "sudo grep -c $password /var/log/sentrix-install.log" 0

step "another computer opens the web interface"
login() { curl -sk -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' -d "{\"name\": \"maya\", \"password\": \"$1\"}" "https://127.0.0.1:$web/api/login"; }
[[ "$(login wrong)" == 401 ]] || fail "a wrong password isn't refused"
[[ "$(login "$password")" == 200 ]] || fail "the password doesn't work"
fingerprint="$(openssl s_client -connect "127.0.0.1:$web" </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256 | sed 's/.*=//')"
says "$fingerprint"

step "run it again"
rule="$(vm server 'sudo siem-admin rule list 2>/dev/null' | sed -n 's/ .*title="\?Web scan.*//p')"
vm server "sudo siem-admin rule disable $rule"
vm server "sudo sed -i 's/:8445/:8446/' /etc/siem/siem.json"
# In a shell of root, because the ordinary user cannot list the certificates.
sums='sudo sh -c "sha256sum /etc/siem/siem.env /etc/siem/siem.json /etc/siem/certs/*"'
before="$(vm server "$sums")"
install 0 --address other.example --admin eve --web local
says "All settings and data were kept"
says "the certificate keeps its names"
is "what is in /etc/siem" "$sums" "$before"
is "the users" 'sudo siem-admin user list 2>/dev/null | cut -d" " -f1,2' "maya role=admin"
is "the rule that was turned off" "sudo siem-admin rule list 2>/dev/null | grep -c '^$rule off'" 1
is "the web interface" 'curl -sk -o /dev/null -w "%{http_code}" https://127.0.0.1:8446/' 200
echo
echo "PASSED after $SECONDS s"
