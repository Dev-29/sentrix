#!/bin/sh
# Installs the agent on this host, or updates it. The package from the page "Agents"
# holds this script and starts it. docs/GUIDE.md explains it.
# Usage: sudo sh install-agent.sh <https://server:8444> <fingerprint of the CA> [--audit] [--web]
# siem-agent, siem-agent.service, agent.json and audit-rules.sh must be in the same folder.
# The script asks for the enrolment token. Safe to run again: it keeps the settings, the
# identity and the events that wait, and goes on where it stopped.
#
# With --audit, it also sets up auditd: the kernel then records who tries to open secret
# files, changes cron jobs or services, or starts programs from /tmp, and the agent sends
# that too. It installs auditd with apt-get if it is missing.
#
# With --web, the agent also reads the access logs of nginx, Apache and Caddy that it finds
# in their usual places. Together with --audit, now or earlier, the kernel also records which
# programs the web server starts, and which files it changes in the folders of websites.
set -eu

fail() { echo "install-agent.sh: $*" >&2; exit 1; }
usage() { sed -n 's/^# \(Usage:\)/\1/p' "$0" >&2; exit 2; }
[ $# -ge 2 ] || usage
server=$1 fingerprint=$2 audit="" web="" audit_rules=/etc/audit/rules.d/sentrix.rules
shift 2
for option in "$@"; do
  case "$option$audit$web" in
    --audit | --audit--web) audit=--audit ;;
    --web | --web--audit) web=--web ;;
    *) usage ;;
  esac
done
program=/usr/local/bin/siem-agent config=/etc/siem-agent/agent.json state=/var/lib/siem-agent
unit=/etc/systemd/system/siem-agent.service
[ ! "$web" ] || [ ! -e $audit_rules ] || audit=--audit
cd "$(dirname "$0")"

# Look at everything first, so that nothing is changed if something is missing.
[ "$(id -u)" = 0 ] || fail "it needs root rights: use sudo"
[ "$(uname -m)" = x86_64 ] || fail "the agent needs an x86-64 processor, and this is $(uname -m)"
[ -d /run/systemd/system ] || fail "the agent needs systemd, and this system doesn't run it"
for file in siem-agent siem-agent.service agent.json; do
  [ -f $file ] || fail "$file is missing in the folder of this script"
done
if [ "$audit" ]; then
  [ -f audit-rules.sh ] || fail "audit-rules.sh is missing in the folder of this script"
  ! systemd-detect-virt --quiet --container ||
    fail "this is a container, where auditd can't work. Leave out --audit here, and use it on the host of the container"
  command -v augenrules >/dev/null || command -v apt-get >/dev/null ||
    fail "auditd is missing, and only apt-get could install it. Install it yourself, then run this again"
fi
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
# Only if it is new: with auditd, the SIEM reports every change to a service.
cmp -s siem-agent.service $unit || install -m 0644 siem-agent.service $unit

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

# Sets up auditd, without changing anything of it that is already there. It returns an
# error instead of ending the script, because the agent is useful without auditd too.
audit_log=/var/log/audit/audit.log
audit_input='{"path": "'$audit_log'", "source_type": "linux.audit", "timezone": "UTC"}'
record_files() {
  if ! command -v augenrules >/dev/null; then
    echo "Installing auditd. This can take some minutes."
    # Without NEEDRESTART_SUSPEND, Ubuntu could restart other services now.
    export DEBIAN_FRONTEND=noninteractive NEEDRESTART_SUSPEND=1
    # Old lists name files that are gone. If one source fails, the others may be enough.
    apt-get update -qq </dev/null || true
    apt-get install -y -qq -o DPkg::Lock::Timeout=300 auditd </dev/null >/dev/null ||
      { echo "auditd can't be installed. Does this computer reach the sources of its packages?" >&2; return 1; }
    echo "auditd is installed. It doesn't see what programs do that are running already, only what they start. So restart this computer when it suits you."
  fi
  systemctl enable --quiet auditd || return 1
  # Another start would load all files again, as augenrules does, even while auditd runs.
  systemctl is-active --quiet auditd || systemctl start auditd || return 1

  # Whoever has the rules for web servers keeps them without saying so again.
  web_rules=$web
  ! grep -qs sentrix_web $audit_rules || web_rules=--web
  new="$(sh audit-rules.sh $web_rules)" || return 1
  changed=""
  if [ "$new" != "$(cat $audit_rules 2>/dev/null)" ]; then
    (umask 027 && printf '%s\n' "$new" >$audit_rules) || return 1
    changed=yes
  fi
  if [ "$changed" ] || ! recorded; then
    if auditctl -s | grep -q '^enabled 2'; then
      echo "NOTE: the rules of auditd are locked until this computer starts again."
      records="From the next start of this computer on, auditd records"
    else
      load_rules || return 1
    fi
  fi

  # The kernel gives an event the key of the first rule that fits, and no other.
  ! auditctl -l | grep -qv -e sentrix_ -e '^No rules' ||
    echo "NOTE: auditd has other rules too, and they stay. What they record already comes with their key, and the SIEM's rules for auditd don't look at it."

  grep -q '"linux.audit"' $config || add_input "$audit_input" ||
    { echo "Add this to \"inputs\" in $config, and restart the service siem-agent: $audit_input" >&2; return 1; }
}

# augenrules would drop rules that were only loaded by hand.
load_rules() {
  for key in $(auditctl -l | sed -n 's/.*[ =]\(sentrix_[a-z]*\)$/\1/p' | sort -u); do auditctl -D -k "$key" >/dev/null || return 1; done
  # systemd starts it, as it does when the computer starts. Otherwise the SIEM would raise
  # an alert about this installation, because someone who is logged in loads rules.
  systemd-run --quiet --wait --pipe --collect auditctl -R $audit_rules >/dev/null || return 1
  recorded || { echo "auditd runs, but the agent doesn't see in $audit_log what it records. The group adm must be able to read this file: log_group in /etc/audit/auditd.conf" >&2; return 1; }
}

# Whether an event gets all the way from the kernel to a file that the agent may read.
recorded() {
  checks=$((${checks:-0} + 1))
  systemctl show "sentrix-check-$$-$checks" >/dev/null
  for _ in 1 2 3 4 5; do
    ! runuser -u siem-agent -- grep -q "a0=\"systemctl\" a1=\"show\" a2=\"sentrix-check-$$-$checks\"" $audit_log 2>/dev/null || return 0
    sleep 1
  done
  return 1
}

add_input() {
  cp -p $config $config.new &&
    sed -i -e 's|"inputs" *: *\[ *$|&\n    '"$1"',|; t' -e 's|"inputs" *: *\[|&'"$1"', |' $config.new &&
    grep -qF "$1" $config.new && $program check-config --config $config.new >/dev/null && mv $config.new $config && return
  rm -f $config.new
  return 1
}

# Adds the logs of web servers. The names are those of Debian, Ubuntu, Fedora and of Caddy's
# documentation.
read_web_logs() {
  web_logs=""
  for log in /var/log/nginx/*access*.log /var/log/apache2/*access*.log /var/log/httpd/*access_log /var/log/caddy/*.log; do
    [ -f "$log" ] || continue
    case "$log" in
      *[!A-Za-z0-9/._-]*) echo "NOTE: not read, because of the characters in its name: $log"; continue ;;
      /var/log/nginx/*) type=nginx.access ;;
      /var/log/caddy/*) type=caddy.access ;;
      *) type=apache.access ;;
    esac
    runuser -u siem-agent -- head -c 1 "$log" >/dev/null 2>&1 ||
      { echo "NOTE: not read, because the agent's group adm may not open it: $log"; continue; }
    grep -qF "\"$log\"" $config || add_input '{"path": "'"$log"'", "source_type": "'$type'", "timezone": "UTC"}' ||
      { echo "NOTE: not read, because it can't be added to $config: $log"; continue; }
    web_logs="$web_logs $log"
  done
  if command -v docker >/dev/null && driver="$(docker info --format '{{.LoggingDriver}}' 2>/dev/null)" && [ "$driver" != journald ]; then
    echo "NOTE: Docker writes the logs of containers where the agent can't read them (${driver:-unknown}). docs/GUIDE.md says how they get to the journal."
  fi
}

audit_failed="" records="auditd records"
[ ! "$audit" ] || record_files || audit_failed=yes
[ ! "$web" ] || read_web_logs

systemctl enable --quiet siem-agent
systemctl restart siem-agent
sleep 3 # a mistake that stops it does so at once
systemctl is-active --quiet siem-agent || fail "the agent doesn't stay up: journalctl -u siem-agent says why"
if [ "$enrolled" ]; then
  echo "Updated: $($program version) is running. Settings and identity were kept."
else
  echo "Done: $($program version) is running. Look at the page \"Agents\": this computer reports there within seconds."
fi
if [ "$web" ] && [ "$web_logs" ]; then
  echo "The agent reads the requests to the web server from:$web_logs"
elif [ "$web" ]; then
  echo "NOTE: there is no access log of nginx, Apache or Caddy in the usual places. docs/GUIDE.md says how to add another one. Caddy and containers that write to the journal need nothing else."
fi
if [ "$audit_failed" ]; then
  fail "the agent runs, but without the log of auditd. When the cause is gone, run this again with --audit"
elif [ "$audit" ]; then
  echo "$records files and programs, and the agent sends that too."
fi
