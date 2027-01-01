#!/usr/bin/env bash
# Runs WordPress on a new virtual machine that can reach nothing but the server's two ports
# for agents, uses it as its owner would, and then breaks in through a page that was made
# for that. Nothing of this runs on your computer, and everything is gone at the end.
#   - Ordinary use, such as a login, a picture, a new plugin and a mail, must cause no alert
#     that is high or critical.
#   - Each way to break in has to cause one. The commands are harmless: whoami, id, and a
#     shell that connects to the machine itself.
# It also prints how many events auditd adds.
# Usage: test/install/website.sh   (after make release)
set -euo pipefail

cd "$(dirname "$0")/../.."
source test/vm/vm.sh
trap vm_stop_all EXIT
trap "exit 1" INT TERM
release="$(ls -t dist/sentrix-*.tar.gz | head -1)"
echo "testing $release"

fail() { echo "FAILED: $*"; exit 1; }
step() { echo; echo "=== $* (after $SECONDS s)"; }

step "start the SIEM, and get the packages for the other machine"
vm_image
fetch() { # address, checksum
  local file="$VM_CACHE/${1##*/}"
  [[ -e "$file" ]] || curl -fsSL --proto-redir '=https' -o "$file" "$1"
  shasum --check --quiet --algorithm 256 <<<"$2  $file"
}
fetch https://wordpress.org/wordpress-7.2.tar.gz acacf7a3a824549863e0815ad0f6b2733af8e57483957d44144bf1ba0fa8fc40
fetch https://downloads.wordpress.org/plugin/classic-editor.1.7.0.zip 7cc7799b0b7d820fbb7528dbff8027c736e52513992416cb37279f44d3d9dd77
ingest="$(vm_free_port)" enrolment="$(vm_free_port)"
VM_MEMORY=3840 VM_PUBLISH="$ingest:8443 $enrolment:8444" vm_start server internet
vm_copy server "$release" .
vm server 'bash -euo pipefail' >"$VM_DIR/server.out" 2>&1 <<'DO' || { tail -20 "$VM_DIR/server.out"; fail "the server isn't ready"; }
sudo apt-get update -qq
# While this machine is as new as the other one, so that no package is missing there
sudo apt-get install -y -qq --no-install-recommends --download-only apache2 libapache2-mod-php php-mysql php-xml php-mbstring mariadb-server exim4-daemon-light auditd netcat-openbsd
mkdir debs && cp /var/cache/apt/archives/*.deb debs
tar -xzf sentrix-*.tar.gz
cd sentrix-*/
sudo ./install.sh --address 10.0.2.100 --admin maya --web local </dev/null
sudo siem-admin agent package linux --address 10.0.2.100
DO
# Both read the query from standard input, so that its quotes need no care.
psql() { vm server "sudo docker exec -i siem-postgres-1 psql -U siem -AtX -F ' | '" <<<"$1"; }
events() { vm server "sudo docker exec -i siem-clickhouse-1 sh -c 'export CLICKHOUSE_PASSWORD; clickhouse client --user \"\$CLICKHOUSE_USER\" --database \"\$CLICKHOUSE_DB\"'" <<<"$1"; }
token() { vm server 'sudo siem-admin token create 2>/dev/null' | sed -n 's/^Token: *//p'; }

step "start WordPress on a machine that is cut off from everything else"
VM_MEMORY=1536 VM_FORWARD="8443:$ingest 8444:$enrolment" vm_start shop isolated
mkdir "$VM_DIR/files"
vm server 'tar -c debs sentrix-*/sentrix-agent-linux.sh' | tar -x -C "$VM_DIR/files" --transform 's,.*/\(sentrix-agent-linux.sh\),\1,'
vm_copy shop "$VM_DIR"/files/* "$VM_CACHE/wordpress-7.2.tar.gz" "$VM_CACHE/classic-editor.1.7.0.zip" test/install/website .
vm shop 'bash -euo pipefail' >"$VM_DIR/shop.out" 2>&1 <<'DO' || { tail -20 "$VM_DIR/shop.out"; fail "WordPress isn't ready"; }
for address in https://1.1.1.1 https://9.9.9.9 http://10.0.2.2:22 http://10.0.2.2:631; do
  if curl -s -m 2 -o /dev/null "$address"; then echo "it can reach $address"; exit 1; fi
done
echo '127.0.0.1 shop.example' | sudo tee -a /etc/hosts >/dev/null
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends ./debs/*.deb
password="$(openssl rand -hex 16)"
sudo mariadb -e "CREATE DATABASE shop; CREATE USER shop@localhost IDENTIFIED BY '$password'; GRANT ALL ON shop.* TO shop@localhost"
sudo rm /var/www/html/index.html
sudo tar -xzf wordpress-*.tar.gz -C /var/www/html --strip-components=1
sudo sed -e 's/database_name_here/shop/; s/username_here/shop/' -e "s/password_here/$password/" -e "/stop editing/i define('WP_HTTP_BLOCK_EXTERNAL', true);" \
  /var/www/html/wp-config-sample.php | sudo tee /var/www/html/wp-config.php >/dev/null
sudo chown -R www-data: /var/www/html
DO
vm shop "echo '$(token)' | script -qec 'sudo sh sentrix-agent-linux.sh --audit --web' /dev/null" >"$VM_DIR/agent.out" 2>&1 || { cat "$VM_DIR/agent.out"; fail "no agent"; }
cat "$VM_DIR/agent.out"
# The kernel doesn't record what programs do that ran before auditd.
vm shop 'sudo systemctl restart apache2 && sudo auditctl -l | grep -e sentrix_web'

# Events have the time of the machine that they come from, whose clock can be a bit off, and
# those of a web server have whole seconds only.
clock() { vm "$1" 'date +%s'; }

# Waits until all that the machine has logged so far is stored and was searched by the rules.
settle() {
  local mark="mark-$RANDOM" stored
  vm "${1:-shop}" "systemctl show $mark >/dev/null" # auditd records this
  for _ in {1..90}; do [[ "$(events "SELECT count() FROM events WHERE process_command_line LIKE '%$mark%'")" == 0 ]] || break; sleep 1; done
  stored="$(psql 'SELECT now()')"
  for _ in {1..150}; do
    [[ "$(psql "SELECT min(checkpoint) > '$stored' FROM rule_state JOIN rules USING (rule_id) WHERE enabled AND format <> 'health'")" != t ]] || return 0
    sleep 1
  done
  fail "the rules didn't search the events within 150 s"
}
alerts() { # since, computer
  psql "SELECT level, title, count(*) FROM alerts JOIN alert_evidence USING (alert_id) WHERE group_fields->>'host.name' = '$2' AND event_time >= to_timestamp($1) GROUP BY 1, 2 ORDER BY 1, 2"
}
recorded() { # since
  events "SELECT attributes['audit.key'] AS key, event_action, uniqExact(event_id), round(avg(length(raw))) FROM events WHERE host_name = 'shop' AND source_type = 'linux.audit' AND key LIKE 'sentrix_web%' AND timestamp >= toDateTime64($1, 3) GROUP BY 1, 2 ORDER BY 1, 2"
}

step "use it as its owner would"
begin="$(clock shop)"
vm shop 'bash website/use.sh' || fail "WordPress can't be used"
settle
recorded "$begin"
events "SELECT DISTINCT process_name, process_command_line FROM events WHERE host_name = 'shop' AND attributes['audit.key'] = 'sentrix_web' ORDER BY ALL"
alerts "$begin" shop | tee "$VM_DIR/alerts"
! grep -e '^high' -e '^critical' "$VM_DIR/alerts" || fail "ordinary use caused an alert"

step "break in"
begin="$(clock shop)"
vm shop 'bash website/attack.sh' || fail "the page can't be broken into"
settle
recorded "$begin"
events "SELECT event_action, event_outcome, attributes['file.path'] FROM events WHERE host_name = 'shop' AND attributes['audit.key'] = 'sentrix_webfiles' AND timestamp >= toDateTime64($begin, 3) ORDER BY timestamp"
alerts "$begin" shop | tee "$VM_DIR/alerts"
for title in "critical | New program file on a website and a program that attackers use" "critical | Web attack and a program started by the web server" \
  "high | Program file in an upload folder of a website" "high | Web server started a typical attack program" "medium | Command or code in a web request"; do
  grep -qF "$title | " "$VM_DIR/alerts" || fail "no alert: $title"
done
psql "SELECT DISTINCT event_id FROM alerts JOIN alert_evidence USING (alert_id) WHERE title = 'Web server started a typical attack program'" >"$VM_DIR/evidence"
events "SELECT process_command_line FROM events WHERE toString(event_id) IN ('$(paste -sd' ' "$VM_DIR/evidence" | sed "s/ /','/g")') GROUP BY 1 ORDER BY 1" | tee "$VM_DIR/commands"
for command in '^whoami$' '^id$' '^sh -c .*ping .*id$' '^bash -i$'; do grep -q -- "$command" "$VM_DIR/commands" || fail "the alert doesn't have the command $command"; done

step "programs in a container"
vm server 'sudo docker run --quiet --detach --name frontend nginx:1.30-alpine >/dev/null'
begin="$(clock server)"
vm server "echo '$(token)' | script -qec 'cd sentrix-*/ && sudo sh sentrix-agent-linux.sh --audit --web' /dev/null" >"$VM_DIR/agent.out" 2>&1 || { cat "$VM_DIR/agent.out"; fail "no agent on the server"; }
settle server
echo "alerts about the installation: $(alerts "$begin" server | paste -sd';')"
vm server 'sudo docker exec --user nginx frontend id; sudo docker exec --user 33 frontend whoami; sudo docker exec --user 1000 frontend uname' || true
settle server
events "SELECT user_name, process_name FROM events WHERE host_name = 'server' AND attributes['audit.key'] = 'sentrix_web' ORDER BY ALL"
alerts "$begin" server | tee "$VM_DIR/alerts"
grep -qF "high | Web server started a typical attack program | " "$VM_DIR/alerts" || fail "no alert about the container"
echo
echo "PASSED after $SECONDS s"
