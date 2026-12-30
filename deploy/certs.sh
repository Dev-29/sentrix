#!/usr/bin/env bash
# Creates a certificate for the server, signed by the SIEM's own CA. Agents trust
# only this CA. They get their own certificates from the server by enrolment.
# Usage: certs.sh <directory> [name or address]...
# Creates the CA first, unless the directory has one. The server's certificate is
# replaced. It is valid for localhost and for the names and addresses given here.
set -euo pipefail

(($# > 0)) || { sed -n 's/^# \(Usage:\)/\1/p' "$0" >&2; exit 2; }
dir="$1"
shift

umask 077
mkdir -p "$dir"
work="$(mktemp -d "$dir/new.XXXXXX")"
trap 'rm -rf "$work"' EXIT
# A minimal config, so that the system-wide one can't add extensions.
printf '[req]\ndistinguished_name = dn\n[dn]\n' >"$work/openssl.cnf"

new_cert() { # name, subject, days, further openssl arguments
  local name="$1" subject="$2" days="$3"
  shift 3
  openssl req -x509 -config "$work/openssl.cnf" -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc \
    -subj "$subject" -days "$days" -keyout "$work/$name.key" -out "$work/$name.pem" "$@" 2>"$work/log" ||
    { cat "$work/log" >&2; exit 1; }
  # Whoever may enter the directory may read them: on an installed server, the user siem.
  chmod 0640 "$work/$name.key" "$work/$name.pem"
  chown --reference="$dir" "$work/$name.key" "$work/$name.pem"
  mv "$work/$name.key" "$work/$name.pem" "$dir/"
}

if [[ ! -e "$dir/ca.pem" ]]; then
  new_cert ca "/CN=Sentrix CA" 3650 \
    -addext "basicConstraints=critical,CA:TRUE,pathlen:0" -addext "keyUsage=critical,keyCertSign,cRLSign"
  echo "created a CA in $dir"
fi

names="DNS:localhost,IP:127.0.0.1"
for name in "$@"; do
  if [[ "$name" =~ ^[0-9.]+$ || "$name" == *:* ]]; then
    names+=",IP:$name"
  elif [[ "$name" =~ ^[A-Za-z0-9.-]+$ ]]; then
    names+=",DNS:$name"
  else
    echo "certs.sh: $name is neither a host name nor an address" >&2
    exit 1
  fi
done
new_cert gateway "/CN=gateway" 365 -CA "$dir/ca.pem" -CAkey "$dir/ca.key" \
  -addext "basicConstraints=critical,CA:FALSE" -addext "keyUsage=critical,digitalSignature" \
  -addext "extendedKeyUsage=serverAuth" -addext "subjectAltName=$names"
echo "created a certificate for $names in $dir"
