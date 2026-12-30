#!/usr/bin/env bash
# Follows docs/OPERATIONS.md on a fresh Debian machine, as a new user would: it runs
# the commands of the chapter "Install the server" exactly as they are written there,
# and expects the alert at the end. Only what the text tells the reader to fill in is
# filled in: the fingerprint and the token.
# Usage: test/install/docs.sh   (after make release)
set -euo pipefail

cd "$(dirname "$0")/../.."
export VM_MEMORY="${VM_MEMORY:-4096}"
source test/vm/vm.sh
trap vm_stop_all EXIT
trap "exit 1" INT TERM
release="$(ls -t dist/sentrix-*.tar.gz | head -1)"
echo "testing $release"

# Prints the shell commands between two headings, one block after the other.
blocks() { # file, first heading, heading after the last one
  awk -v from="$2" -v to="$3" '
    $0 == from { on = 1 } $0 == to { on = 0 }
    on && /^```sh$/ { code = 1; print "echo; echo \"### block " ++n "\""; next }
    /^```$/ { code = 0 }
    code' "$1"
}

started=$SECONDS
vm_image
vm_start server internet
echo "a fresh Debian after $((SECONDS - started)) s"
vm_copy server "$release" /home/debian
{
  echo 'set -euo pipefail;'
  # At the end, it stops the agent as the text says. ssh would wait for it otherwise.
  { blocks docs/OPERATIONS.md '## Install the server' '### What is where'; echo 'kill %1'; } |
    sed -e 's/^sudo siem-admin token create$/& | tee \/tmp\/token/' \
      -e 's/^\(bin\/siem-agent enroll .*\)sha256:\.\.\.$/sed -n "s,^Token: ,,p" \/tmp\/token | \1"$(sed -n "s,^CA fingerprint: ,,p" \/tmp\/token)"/' \
      -e 's/^sudo siem-admin alert list$/for _ in $(seq 45); do sudo siem-admin alert list | tee \/tmp\/alerts; grep -q "#" \/tmp\/alerts \&\& break; sleep 2; done/'
} >"$VM_DIR/commands"
vm server 'bash -s' <"$VM_DIR/commands" 2>&1 | tee "$VM_DIR/output"
echo "finished after $((SECONDS - started)) s"
grep -q '#1 new risk=65 high "Brute force followed by successful login".* events=21 ' "$VM_DIR/output" || { echo "FAILED: no alert"; exit 1; }
echo "PASSED: the alert is there"
[[ -z "${VM_SHELL:-}" ]] || { echo "ssh $(vm_options) -p ${VM_PORT[server]} debian@127.0.0.1"; read -r -p "Enter stops the machine"; }
