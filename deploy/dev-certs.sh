#!/usr/bin/env bash
# Creates a CA, a gateway certificate and an agent certificate for local use.
# Usage: dev-certs.sh [directory]   (default: deploy/certs)
# Never overwrites them. Phase 3 replaces this with enrolment.
set -euo pipefail

dir="${1:-$(cd "$(dirname "$0")" && pwd)/certs}"
agent_id="${AGENT_ID:-dev-agent}"
if [[ -e "$dir/ca.pem" ]]; then
  echo "$dir already holds certificates, leaving them unchanged"
  exit 0
fi

umask 077
mkdir -p "$dir"
# A minimal config, so that the system-wide one can't add extensions.
printf '[req]\ndistinguished_name = dn\n[dn]\n' >"$dir/openssl.cnf"

new_cert() { # name, subject, days, further openssl arguments
  local name="$1" subject="$2" days="$3"
  shift 3
  openssl req -x509 -config "$dir/openssl.cnf" -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc \
    -subj "$subject" -days "$days" -keyout "$dir/$name.key" -out "$dir/$name.pem" "$@" 2>/dev/null
}

new_cert ca "/CN=Sentrix development CA" 365 \
  -addext "basicConstraints=critical,CA:TRUE,pathlen:0" -addext "keyUsage=critical,keyCertSign,cRLSign"
new_cert gateway "/CN=gateway" 90 -CA "$dir/ca.pem" -CAkey "$dir/ca.key" \
  -addext "basicConstraints=critical,CA:FALSE" -addext "keyUsage=critical,digitalSignature" \
  -addext "extendedKeyUsage=serverAuth" -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"
new_cert agent "/CN=$agent_id" 90 -CA "$dir/ca.pem" -CAkey "$dir/ca.key" \
  -addext "basicConstraints=critical,CA:FALSE" -addext "keyUsage=critical,digitalSignature" \
  -addext "extendedKeyUsage=clientAuth"
echo "wrote certificates to $dir (agent ID: $agent_id)"
