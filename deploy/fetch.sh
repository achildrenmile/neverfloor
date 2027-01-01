#!/bin/bash
# Copies log and incidents of a server to this machine and checks the seals:
#   deploy/fetch.sh ubuntu@203.0.113.7 [folder]
# The copy only grows: what a server loses or changes later does not touch it. Days older than 95 are deleted here too, the server
# keeps them for 90.
set -euo pipefail
target=${1:?user@server missing}; server=${target#*@}; to=${2:-$HOME/.local/share/neverfloor/$server}
umask 077; mkdir -p "$to/log"
rsync -rt --append --rsync-path="sudo rsync" --exclude seal "$target:/var/lib/neverfloor/log/" "$to/log/"
ssh "$target" curl -sf http://127.0.0.1:9180/incidents.json >"$to/incidents.new" && mv "$to/incidents.new" "$to/incidents.json"
find "$to/log" -name '????-??-??.jsonl' -mtime +95 -delete
key="$HOME/.config/neverfloor/$server.key"
if [[ -r $key ]]; then
  cd "$(dirname "$0")/.."
  go run ./cmd/neverfloor verify -data "$to" <"$key"
else echo "no first key in $key, seals not checked" >&2; fi
if ssh "$target" systemctl is-failed -q neverfloor-cert; then echo "the server cannot renew its certificate: journalctl -u neverfloor-cert" >&2; exit 1; fi
