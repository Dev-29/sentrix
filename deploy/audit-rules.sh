#!/bin/sh
# Prints rules for auditd, with which the kernel records what the other logs of this host
# don't say. It changes nothing by itself:
#
#   sudo sh audit-rules.sh | sudo tee /etc/audit/rules.d/sentrix.rules
#   sudo augenrules --load
#
# Run it again after adding users. The rules record only
#   sentrix_refused      tries to open secret files that were refused
#   sentrix_persistence  changes to cron jobs, services, accounts and who may log in by SSH
#   sentrix_temporary    programs started from a folder that everybody may write to
#   sentrix_audit        changes to the settings of auditd, which count from the next start on
#   sentrix_systemctl    runs of systemctl, because a stop of auditd looks like a shutdown otherwise
# These names are in every event, and the rules of the SIEM look for them.
set -eu

[ "$(id -u)" = 0 ] || { echo "run this as root: it has to see which folders exist" >&2; exit 1; }

# A program for 64 bits can use the system calls for 32 bits too, and would go unseen.
case "$(uname -m)" in
  x86_64) arches="b64 b32" ;;
  *) arches="b64" ;;
esac

rule() { for arch in $arches; do echo "-a always,exit -F arch=$arch $*"; done; }

# A folder with all it holds, or a file. auditd refuses a rule for a folder that doesn't
# exist, and then loads none of those behind it. The rule for a path that doesn't exist
# yet records that somebody creates it.
target() {
  case "$1" in *[!A-Za-z0-9/._-]*)
    echo "not watched, because of the characters in its name: $1" >&2
    return 1 ;;
  esac
  if [ -d "$1" ] && [ ! -L "$1" ]; then echo "-F dir=$1"
  elif [ -d "${1%/*}" ]; then echo "-F path=$1"
  else return 1; fi
}

echo "# Written by audit-rules.sh of Sentrix. Changes are lost when it runs again."
for path in /etc/shadow /etc/gshadow /etc/sudoers /etc/sudoers.d /etc/ssl/private /root /var/log/audit; do
  where="$(target "$path")" || continue
  rule "-S open,openat,openat2 -F exit=-EACCES $where -k sentrix_refused"
done
for path in /etc/crontab /etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly /var/spool/cron \
  /etc/systemd/system /usr/lib/systemd/system /etc/passwd /etc/shadow /etc/group /etc/gshadow /etc/sudoers /etc/sudoers.d /etc/pam.d /etc/ssh; do
  where="$(target "$path")" || continue
  rule "$where -F perm=wa -k sentrix_persistence"
done
# Not the whole folder .ssh, because ssh itself writes the hosts it knows there.
getent passwd | cut -d: -f6 | sort -u | while read -r home; do
  case "$home" in /root | /home/?*) ;; *) continue ;; esac
  for path in "$home/.ssh/authorized_keys" "$home/.ssh/authorized_keys2" "$home/.ssh"; do
    [ "$path" != "$home/.ssh" ] || [ ! -d "$path" ] || continue
    where="$(target "$path")" || continue
    rule "$where -F perm=wa -k sentrix_persistence"
  done
done
for path in /tmp /var/tmp /dev/shm; do
  where="$(target "$path")" || continue
  rule "-S execve,execveat $where -k sentrix_temporary"
done
rule "-F dir=/etc/audit -F perm=wa -k sentrix_audit"
rule "-S execve,execveat -F path=/usr/bin/systemctl -k sentrix_systemctl"
