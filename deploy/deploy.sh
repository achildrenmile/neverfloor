#!/bin/bash
# Builds Neverfloor and installs or updates it on a server:
#   deploy/deploy.sh ubuntu@203.0.113.7 my-world.json [public name]
# An update keeps the name from before.
# The first key of the log goes to ~/.config/neverfloor/<host>.key on this machine and nowhere else.
set -euo pipefail
target=${1:?user@server missing}; world=${2:?world file missing}; server=${target#*@}; host=${3:-}
cd "$(dirname "$0")/.."
[[ -r $world ]] || { echo "cannot read $world" >&2; exit 2; }
case $(ssh "$target" uname -m) in x86_64) arch=amd64;; aarch64) arch=arm64;; *) echo "unknown processor" >&2; exit 1;; esac
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -trimpath -buildvcs=false -ldflags "-s -w" -o "$tmp/neverfloor" ./cmd/neverfloor
cp deploy/{install.sh,cert.sh,neverfloor.service,neverfloor-cert.service,neverfloor-cert.timer,outgoing.nft} "$tmp/"; cp "$world" "$tmp/world.json"
far=$(ssh "$target" mktemp -d)
rsync -a "$tmp/" "$target:$far/"
keys="$HOME/.config/neverfloor"; install -d -m 0700 "$keys"
ssh "$target" "sudo bash $far/install.sh '$server' '$host'; r=\$?; rm -rf $far; exit \$r" | while IFS= read -r line; do
  if [[ $line == "FIRST-KEY "* ]]; then
    (umask 077; set -C; echo "${line#FIRST-KEY }" >"$keys/$server.key") && echo "First key kept in $keys/$server.key"
  else echo "$line"; fi
done
