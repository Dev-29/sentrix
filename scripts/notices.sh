#!/usr/bin/env bash
# Prints the licences and notices of all foreign software in the released programs: Go
# itself, the Go modules, and the packages in the web interface. It reads them from
# where the build takes the code, so they belong to exactly these versions, and fails
# if something has none.
# Usage: scripts/notices.sh >file   (after make web)
set -euo pipefail
shopt -s nullglob nocaseglob inherit_errexit
export LC_ALL=C
cd "$(dirname "$0")/.."

# One line for each piece of code: name and version, its directory, and the top one.
code() {
  local os dir package
  # Debian's Go comes without its licence, so there is a copy here.
  printf 'Go %s\t%s\t%s\n' "$(go env GOVERSION)" "$PWD/scripts/go" "$PWD/scripts/go"
  for os in linux windows; do
    GOOS=$os CGO_ENABLED=0 go list -deps \
      -f '{{with .Module}}{{if .Version}}{{.Path}} {{.Version}}{{"\t"}}{{$.Dir}}{{"\t"}}{{.Dir}}{{end}}{{end}}' ./cmd/siem ./cmd/siem-agent
  done
  (cd web && npm ls --omit=dev --all --parseable --long) | tail -n +2 | while IFS=: read -r dir package _; do
    printf '%s (web interface)\t%s\t%s\n' "$package" "$dir" "$dir"
  done
}

# A module can hold code of others with a licence next to it, so look in each directory
# from the package up to the top.
found="$(code)"
declare -A files
while IFS=$'\t' read -r name dir top; do
  files[$name]+=""
  while true; do
    for file in "$dir"/licen[cs]e* "$dir"/copying* "$dir"/notice* "$dir"/patents*; do
      [[ ! -f "$file" || "$file" == *.go || $'\n'"${files[$name]}" == *$'\n'"$top"$'\t'"$file"$'\n'* ]] || files[$name]+="$top"$'\t'"$file"$'\n'
    done
    [[ "$dir" != "$top" ]] || break
    dir="${dir%/*}"
  done
done <<<"$found"

echo "Sentrix is under the MIT License, see LICENSE. The programs also contain the"
echo "following software, each under its own terms."
printf '%s\n' "${!files[@]}" | sort | while read -r name; do
  [[ -n "${files[$name]}" ]] || { echo "notices.sh: $name has no licence" >&2; exit 1; }
  while IFS=$'\t' read -r top file; do
    printf '\n%s\n%s: %s\n%s\n\n' "$(printf '=%.0s' {1..80})" "$name" "${file#"$top"/}" "$(printf '=%.0s' {1..80})"
    cat "$file"
  done < <(printf '%s' "${files[$name]}" | sort -u)
done
