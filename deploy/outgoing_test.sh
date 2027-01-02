#!/bin/bash
# Shows that the firewall rule lets the decoys answer and nothing else:
#   deploy/outgoing_test.sh
# It needs bash, go, curl, python3, ip, nft, util-linux, newuidmap with a range for you in /etc/subuid, and a kernel
# that lets ordinary users make namespaces. Without one of them it says so and ends with 77, which means skipped.
# No root and no change to this computer: everything happens in network namespaces of its own that end with the script.
# One plays the server, the other the outside, with addresses that are reserved for documentation.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
skip() { echo "SKIPPED: $*" >&2; exit 77; }
fail() { echo "PROBLEM: $*" >&2; exit 1; }

if [[ ${1:-} != inside ]]; then
  # The service user has to be able to run these, so none from somebody's home. Only go may come from there.
  path=$PATH; PATH=/usr/sbin:/usr/bin:/sbin:/bin
  PATH=$path command -v go >/dev/null || skip "go is missing"
  for p in curl python3 ip nft unshare nsenter setpriv newuidmap; do command -v $p >/dev/null || skip "$p is missing"; done
  new=(unshare --map-root-user --map-auto --net --mount --pid --fork --kill-child --mount-proc)
  "${new[@]}" true 2>/dev/null || skip "no namespaces with several users here (see /etc/subuid, newuidmap, kernel settings)"
  # Only what the rule builds on, so that a mistake in the rule itself does not look like a missing kernel part.
  "${new[@]}" nft 'table inet t { chain o { type filter hook output priority 0; meta skuid 1 ct state new counter drop; }; }' 2>/dev/null ||
    skip "nft cannot load rules in a namespace here"
  tmp=$(mktemp -d /tmp/neverfloor.XXXXXX); trap 'rm -rf "$tmp"' EXIT
  (cd "$here/.." && PATH=$path CGO_ENABLED=0 go build -o "$tmp/neverfloor" ./cmd/neverfloor)
  mkdir "$tmp/work"; chmod 0755 "$tmp" "$tmp/work"
  "${new[@]}" bash "$here/outgoing_test.sh" inside "$tmp" "$(readlink /proc/self/ns/net)"
  exit
fi

# From here on rules are loaded, so never in the network namespace of the computer.
[[ $(readlink /proc/self/ns/net) != "$3" ]] || fail "still in the network of this computer"
bin=$2/neverfloor tmp=$2/work
mount -t tmpfs -o mode=0755 none "$tmp" # so that no files of other users stay behind

# The same file that install.sh puts on a server and the service loads before each start, for the same user.
rule=$here/outgoing.nft
grep -qx 'install -m 0644 outgoing.nft /etc/neverfloor/outgoing.nft' "$here/install.sh" || fail "install.sh no longer installs outgoing.nft"
grep -qx 'ExecStartPre=+/usr/sbin/nft -f /etc/neverfloor/outgoing.nft' "$here/neverfloor.service" || fail "the service no longer loads the rule"
user=$(sed -n 's/^User=//p' "$here/neverfloor.service")
[[ $user == neverfloor ]] || fail "the service runs as $user"
printf 'root:x:0:0::/:/bin/sh\n%s:x:990:990::/:/bin/false\n' "$user" >"$tmp/passwd"
mount --bind "$tmp/passwd" /etc/passwd # the rule names the user; seen only in here

ip link set lo up
unshare --net sleep infinity & outside=$!
until [[ $(readlink /proc/$outside/ns/net) != "$(readlink /proc/self/ns/net)" ]]; do sleep .05; done
there() { nsenter --net=/proc/$outside/ns/net "$@"; }
ip link add wire type veth peer name wire netns $outside
ip addr add 192.0.2.1/24 dev wire; ip addr add 2001:db8::1/64 dev wire nodad; ip link set wire up
there ip addr add 192.0.2.2/24 dev wire; there ip addr add 2001:db8::2/64 dev wire nodad
there ip link set wire up; there ip link set lo up

# The outside answers on TCP 443 and UDP 53 and writes down whoever gets through.
cat >"$tmp/outside.py" <<'P'
import selectors, socket, sys
s = selectors.DefaultSelector()
for kind, port in (socket.SOCK_STREAM, 443), (socket.SOCK_DGRAM, 53):
    x = socket.socket(socket.AF_INET6, kind)
    x.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
    x.bind(("::", port))
    if kind == socket.SOCK_STREAM: x.listen()
    s.register(x, selectors.EVENT_READ)
print("ready", flush=True)
while True:
    for k, _ in s.select():
        if k.fileobj.type == socket.SOCK_STREAM:
            c, a = k.fileobj.accept(); c.sendall(b"hello"); c.close()
        else:
            _, a = k.fileobj.recvfrom(512); k.fileobj.sendto(b"hello", a)
        print("came through", a[0], flush=True)
P
cat >"$tmp/try.py" <<'P'
import socket, sys
kind, host, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
s = socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET, socket.SOCK_STREAM if kind == "tcp" else socket.SOCK_DGRAM)
s.settimeout(1.5)
try:
    s.connect((host, port))
    if kind == "udp": s.send(b"who is there")
    sys.exit(0 if s.recv(9) == b"hello" else 1)
except OSError:
    sys.exit(1)
P
chmod 0644 "$tmp"/*.py
there python3 -I "$tmp/outside.py" >"$tmp/outside.log" &
for _ in $(seq 100); do grep -q ready "$tmp/outside.log" && break; sleep .05; done
grep -q ready "$tmp/outside.log" || fail "the outside did not start"

as_user() { setpriv --reuid 990 --regid 990 --clear-groups --no-new-privs "$@"; }
ways=("tcp 192.0.2.2 443" "udp 192.0.2.2 53" "tcp 2001:db8::2 443" "udp 2001:db8::2 53")
out() { # <works|blocked> <when> [command in front]
  local want=$1 when=$2 way got; shift 2
  for way in "${ways[@]}"; do
    # shellcheck disable=SC2086 # three words
    if "$@" python3 -I "$tmp/try.py" $way; then got=works; else got=blocked; fi
    [[ $got == "$want" ]] || fail "$when: $way $got, should be: $want"
    echo "ok  $when: $way $got"
  done
}
came() { grep -c "came through" "$tmp/outside.log" || true; }

out works "service user without the rule" as_user

# As the service does it: first the rule, then the program, here with hints on.
nft -f "$rule"
nft -f "$rule" # and again at a restart
install -d -m 0700 -o 990 -g 990 "$tmp/data"
as_user "$bin" init -data "$tmp/data" >/dev/null
setpriv --reuid 990 --regid 990 --clear-groups --no-new-privs "$bin" run -hints -data "$tmp/data" -host 192.0.2.1 -argocd '[::]:8443' -kubernetes '[::]:6443' -ai-gateway '[::]:4000' >"$tmp/run.log" 2>&1 &
program=$!
for _ in $(seq 100); do grep -q ^Incidents: "$tmp/run.log" && break; sleep .1; done
grep -q ^Incidents: "$tmp/run.log" || { cat "$tmp/run.log" >&2; fail "the program did not start"; }
[[ $(awk '/^Uid:/ {print $2}' /proc/$program/status) == 990 ]] || fail "the program does not run as the service user"

answers() {
  local host port
  for host in 192.0.2.1 '[2001:db8::1]'; do
    for port in 8443/applications 6443/version 4000/; do
      there curl -gsk -m 5 -o "$tmp/answer" "https://$host:$port" || fail "$1: no answer from $host:$port"
      [[ -s $tmp/answer ]] || fail "$1: empty answer from $host:$port"
      echo "ok  $1: $host:$port answers the outside"
    done
  done
  grep -q '"notice"' "$tmp/answer" || fail "the AI gateway shows no hint, so hints are off" # the last answer
}
answers "with the rule and hints"
before=$(came)
out blocked "service user with the rule and hints" as_user
[[ $(came) == "$before" ]] || fail "something reached the outside: $(tail -n 1 "$tmp/outside.log")"
dropped=$(nft list table inet neverfloor | sed -n 's/.*counter packets \([0-9]*\).*drop.*/\1/p')
[[ $dropped -ge ${#ways[@]} ]] || fail "the rule counted only ${dropped:-no} packets"
echo "ok  nothing reached the outside, the rule dropped $dropped packets"
out works "another user with the rule" env

# Without the rule the same connections work again, so it was the rule that stopped them.
nft delete table inet neverfloor
out works "service user after the rule is gone" as_user
echo "The decoys answer and get nothing out."
