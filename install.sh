#!/usr/bin/env bash
# Installs the server on this computer, or upgrades it. docs/OPERATIONS.md explains it.
# Usage: sudo ./install.sh [--address <name or address>]... [--admin <name>] [--web open|local]
# It asks for what it needs. Each option answers one question in advance:
#   --address  how other computers reach this one, such as siem.example or 192.0.2.10
#   --admin    the name of the first user
#   --web      open: other computers may open the web interface; local: only this one
# Safe to run again: it keeps credentials, certificates, settings and data, and goes on
# where it stopped.
set -euo pipefail

cd "$(dirname "$0")"
etc=/etc/siem
log=/var/log/sentrix-install.log
admin_command=/usr/local/bin/siem-admin
fail() { echo "install.sh: $*" >&2; exit 1; }
wrong() { echo "install.sh: $*" >&2; exit 2; }

# These say what is wrong with an answer, or nothing.
address_problem() {
  local number='(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])' label='[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?'
  local ipv4="^$number(\.$number){3}$" name="^$label(\.$label)*$"
  if [[ "$1" =~ ^(localhost|127\..*|0\.0\.0\.0|::1?)$ ]]; then
    echo "$1 is this computer itself. Give the name or address that other computers use"
  elif [[ "$1" =~ ^[0-9A-Fa-f:]*:[0-9A-Fa-f:]*:[0-9A-Fa-f:]*$ || "$1" =~ $ipv4 ]]; then
    return
  elif [[ "$1" =~ ^[0-9.]+$ || ! "$1" =~ $name || ${#1} -gt 253 ]]; then
    echo "\"$1\" is neither a name nor an address. Write it without https:// or a port, such as siem.example or 192.0.2.10"
  fi
}
admin_problem() {
  [[ "${1,,}" =~ ^[a-z0-9][a-z0-9._-]{0,63}$ ]] || echo "\"$1\" can't be a user name. Use up to 64 letters without accents, digits, dots, hyphens and underscores"
}

addresses=() admin="" web=""
while (($# > 0)); do
  case "$1" in
    -h | --help) sed -n '2,/^set /{s/^# \{0,1\}//p}' "${0##*/}"; exit 0 ;;
    --address | --admin | --web) (($# > 1)) || wrong "$1 needs an answer" ;;
    *) wrong "unknown option $1. --help shows the options" ;;
  esac
  problem=""
  case "$1" in
    --address) problem="$(address_problem "$2")"; addresses+=("$2") ;;
    --admin) admin="${2,,}"; problem="$(admin_problem "$2")" ;;
    --web) web="$2"; [[ "$2" == open || "$2" == local ]] || problem="--web is open or local, not \"$2\"" ;;
  esac
  [[ -z "$problem" ]] || wrong "$problem"
  shift 2
done

[[ $EUID == 0 ]] || fail "it needs root rights: sudo ./install.sh"
[[ -x bin/siem ]] || fail "bin/siem is missing. Use a release, not the source code"
[[ -e "$etc/certs/gateway.pem" ]] && has_address=yes || has_address=""
[[ -e "$etc/siem.json" ]] && has_settings=yes || has_settings=""

# Look at everything first, so that nothing is changed if something is missing.
problems=() notes=()
os="$(. /etc/os-release && echo "${ID:-unknown} ${VERSION_ID:-}")" || os=unknown
[[ "$(uname -m)" == x86_64 ]] || problems+=("The processor must be x86-64, not $(uname -m).")
[[ -d /run/systemd/system ]] || problems+=("This system doesn't run systemd.")
[[ "$os" == "debian 13" ]] || notes+=("Sentrix was tested on Debian 13 only, and this is $os.")
needs_packages=""
if ! docker compose version >/dev/null 2>&1 || ! command -v openssl >/dev/null; then
  needs_packages=yes
  [[ "$os" == "debian 13" ]] || problems+=("Docker with Compose or openssl is missing. Install them first.")
fi
memory=$(($(sed -n 's/^MemTotal: *\([0-9]*\) kB/\1/p' /proc/meminfo) / 1000))
((memory >= 3500)) || notes+=("This computer has $memory MB of memory. 4 GB or more are recommended.")
space=$(($(df --output=avail -k /var/lib | tail -1) / 1000000))
((space >= 15)) || notes+=("Only $space GB are free in /var/lib. 20 GB are enough to start.")
if [[ ! -e "$etc/siem.env" ]]; then
  for port in 8443 8444 8445 9464 14222 15432 19000; do
    user="$(ss -Hltnp "sport = :$port" | sed -n 's/.*users:(("\([^"]*\)".*/\1/p' | sort -u | tr '\n' ' ')"
    [[ -z "$(ss -Hltn "sport = :$port")" ]] || problems+=("Port $port is in use${user:+ by ${user% }}.")
  done
  if [[ "$(docker volume ls --quiet 2>/dev/null)" =~ (^|$'\n')siem_ ]]; then
    problems+=("Docker has data of an earlier Sentrix, but its passwords in $etc are gone. Restore a backup, or remove the data: docs/OPERATIONS.md says how.")
  fi
fi
for text in "${notes[@]}"; do echo "NOTE: $text"; done
if ((${#problems[@]} > 0)); then
  for text in "${problems[@]}"; do echo "PROBLEM: $text" >&2; done
  fail "nothing was changed"
fi

ask() { # question; sets $answer
  [[ -t 0 ]] || wrong "there is no terminal to ask on. Give --address, --admin and --web"
  read -r -p "$1 " answer || { echo; fail "stopped without an answer"; }
}
ask_admin() {
  while [[ -z "$admin" ]]; do
    ask "Name of the first admin:"
    problem="$(admin_problem "$answer")"
    if [[ -z "$problem" ]]; then admin="${answer,,}"; else echo "  $problem."; fi
  done
}

if [[ "$has_address" ]]; then
  ((${#addresses[@]} == 0)) || echo "NOTE: the certificate keeps its names. To change them, renew it as docs/OPERATIONS.md says."
else
  own="$(ip -4 route get 192.0.2.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p')" || own="" # without a network
  while ((${#addresses[@]} == 0)); do
    ask "Name or address of this server for the other computers${own:+ [$own]}:"
    problem="$(address_problem "${answer:=$own}")"
    if [[ -z "$problem" ]]; then addresses=("$answer"); else echo "  $problem."; fi
  done
  ask_admin
fi
if [[ "$has_settings" ]]; then
  [[ -z "$web" ]] || echo "NOTE: --web is only for the first installation. Change api.addr in $etc/siem.json instead."
else
  while [[ -z "$web" ]]; do
    echo "May other computers open the web interface? With y, everyone in your network reaches its login page,"
    echo "and browsers warn until you have a certificate of your own. With n, it needs an SSH tunnel."
    ask "(y/n):"
    case "$answer" in [yY]*) web=open ;; [nN]*) web=local ;; *) echo "  Answer y or n." ;; esac
  done
fi

run() { # what it does, command...
  local what="$1"
  shift
  echo -n "$what ... "
  # Without input, so that nothing waits for an answer that nobody sees.
  if ! "$@" >>"$log" 2>&1 </dev/null; then
    echo "failed"
    tail -n 15 "$log" | sed 's/^/  /' >&2
    fail "$log has all messages. When the cause is gone, run this again: it goes on where it stopped"
  fi
  echo "done"
}
packages() {
  local apt=(apt-get -o DPkg::Lock::Timeout=300)
  "${apt[@]}" update && DEBIAN_FRONTEND=noninteractive "${apt[@]}" install -y docker.io docker-compose openssl
}

[[ -e "$log" ]] || install -m 0600 /dev/null "$log"
echo "== $(date '+%F %T') $(bin/siem version)" >>"$log"
[[ -z "$needs_packages" ]] || run "Installing Docker" packages
listen=127.0.0.1:8445
[[ "$web" != open ]] || listen=:8445
run "Installing the databases and the server, which can take some minutes" env WEB_ADDR="$listen" deploy/install-server.sh "${addresses[@]}"

# Without a user, this is the first time or the last one didn't get this far.
users="$($admin_command user list 2>>"$log")" || fail "can't read the users: $log says why"
if [[ -n "$users" ]]; then
  echo
  echo "$(bin/siem version) is running. All settings and data were kept."
  echo "New rules are only imported if you want them: docs/OPERATIONS.md, \"Upgrade\"."
  exit 0
fi
run "Importing the detection rules" $admin_command rule import rules
ask_admin
password="$($admin_command user create "$admin" --role admin 2>>"$log" | sed -n 's/^Password: //p')"
[[ "$password" ]] || fail "can't create the user: $log says why"

address="$(openssl x509 -in $etc/certs/gateway.pem -noout -ext subjectAltName | tr ',' '\n' | sed -n 's/^ *\(DNS\|IP Address\)://p' | awk '$0 != "localhost" && $0 != "127.0.0.1" && !n++')"
api="$(sed -n 's/.*"api": *{ *"addr": *"\([^"]*\)".*/\1/p' $etc/siem.json)"
host="$address"
[[ "$host" != *:* ]] || host="[$host]"
echo
if [[ "$api" == 127.0.0.1:* ]]; then
  echo "On your own computer, open a tunnel and leave it open:"
  echo "  ssh -L 8445:$api ${SUDO_USER:-root}@$address"
  host=127.0.0.1 api=:8445
fi
echo "Web interface:   https://$host:${api##*:}"
echo "User:            $admin"
echo "First password:  $password   (not shown again)"
echo
echo "The browser warns you, because the server made its certificate itself. It is the right one with this"
echo "SHA-256 fingerprint: $(openssl x509 -in $etc/certs/gateway.pem -noout -fingerprint -sha256 | sed 's/.*=//')"
echo
echo "Next: log in, open the page \"Agents\" and choose \"Add a computer\"."
if ufw status 2>/dev/null | grep -q '^Status: active'; then
  echo
  echo "The firewall ufw is on. Open the ports 8443 and 8444 for the computers that you want to watch$([[ "$web" != open ]] || echo ", and 8445 for browsers")."
fi
