#!/bin/bash
# Installs Neverfloor on a fresh Ubuntu or Debian server. deploy.sh copies this folder there and runs it as root:
#   install.sh <address of the server> [public address or name]
# Running it again updates the program and keeps secret, log, the switch for hints and, unless another is given, the public name.
# A changed world file is taken over; the old one stays as world.json.old.
set -euo pipefail
host=${2:-}
if [[ -z $host && -r /etc/neverfloor/env ]]; then host=$(sed -n 's/^PUBLIC_HOST=//p' /etc/neverfloor/env); fi
host=${host:-${1:?address of the server missing}}
[[ $host =~ ^[A-Za-z0-9.-]+$ ]] || { echo "not an address or name: $host" >&2; exit 2; }
hints=
if [[ -r /etc/neverfloor/env ]]; then hints=$(sed -n 's/^HINTS=//p' /etc/neverfloor/env | tail -n 1); fi
hints=${hints:-false}
[[ $hints == true || $hints == false ]] || { echo "HINTS in /etc/neverfloor/env must be true or false, not: $hints" >&2; exit 2; }
[[ $EUID -eq 0 ]] || { echo "run as root" >&2; exit 2; }
cd "$(dirname "$0")"

export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq nftables curl rsync unattended-upgrades >/dev/null
cat >/etc/apt/apt.conf.d/52neverfloor <<'X'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
Unattended-Upgrade::Automatic-Reboot "true";
Unattended-Upgrade::Automatic-Reboot-Time "04:00";
X

id neverfloor >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin neverfloor
install -d -m 0750 -g neverfloor /etc/neverfloor
install -d -m 0700 -o neverfloor -g neverfloor /var/lib/neverfloor
install -m 0755 neverfloor /usr/local/bin/neverfloor.new
mv /usr/local/bin/neverfloor.new /usr/local/bin/neverfloor
if ! cmp -s world.json /etc/neverfloor/world.json; then
  try=$(mktemp -d); /usr/local/bin/neverfloor init -data "$try" -world world.json >/dev/null; rm -rf "$try"  # stops here if it is wrong
  if [[ -e /etc/neverfloor/world.json ]]; then cp -p /etc/neverfloor/world.json /etc/neverfloor/world.json.old; echo "The world has changed."; fi
  install -m 0640 -g neverfloor world.json /etc/neverfloor/world.json
fi
install -m 0644 outgoing.nft /etc/neverfloor/outgoing.nft
printf 'PUBLIC_HOST=%s\nHINTS=%s\n' "$host" "$hints" >/etc/neverfloor/env
install -m 0644 neverfloor.service neverfloor-cert.service neverfloor-cert.timer /etc/systemd/system/
install -m 0755 cert.sh /usr/local/sbin/neverfloor-cert

# The images of some providers, Oracle among them, refuse everything but SSH with iptables. Only open our ports there.
if command -v iptables >/dev/null && iptables -S INPUT | grep -qE -- '-j (REJECT|DROP)|-P INPUT DROP'; then
  for p in 443 6443 4000; do
    iptables -C INPUT -p tcp --dport $p -j ACCEPT 2>/dev/null || iptables -I INPUT 1 -p tcp --dport $p -j ACCEPT
  done
  if command -v netfilter-persistent >/dev/null; then netfilter-persistent save >/dev/null 2>&1
  else echo "WARNING: iptables rules are not kept over a restart (netfilter-persistent is missing)" >&2; fi
fi

if [[ ! -e /var/lib/neverfloor/log/seal ]]; then
  key=$(runuser -u neverfloor -- /usr/local/bin/neverfloor init -data /var/lib/neverfloor -world /etc/neverfloor/world.json)
  echo "FIRST-KEY $key"
fi
systemctl daemon-reload
systemctl enable -q neverfloor
systemctl restart neverfloor
for _ in $(seq 20); do
  if curl -sf -o /dev/null http://127.0.0.1:9180/metrics; then ok=1; break; fi
  sleep .5
done
[[ ${ok:-} ]] || { journalctl -u neverfloor -n 20 --no-pager >&2; exit 1; }

# Prove that the decoys' user gets nothing out, not even to the metadata service of the provider.
for target in http://169.254.169.254/ https://1.1.1.1/; do
  if runuser -u neverfloor -- curl -sk -m 3 -o /dev/null "$target"; then echo "PROBLEM: outgoing connection to $target works" >&2; systemctl stop neverfloor; exit 1; fi
done
# A name gets a real certificate, and the server renews it by itself. Without one the decoys go on with their own.
if [[ $host =~ [a-z]$ ]]; then
  apt-get install -y -qq lego >/dev/null
  systemctl enable -q --now neverfloor-cert.timer
  systemctl start neverfloor-cert || { echo "WARNING: no certificate for $host yet, the timer tries again every day:" >&2; journalctl -u neverfloor-cert -n 8 --no-pager -o cat >&2; }
fi
echo "Neverfloor runs on $host: 443, 6443, 4000. The decoys get nothing out."
