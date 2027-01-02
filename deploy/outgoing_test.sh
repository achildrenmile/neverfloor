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
  for p in curl python3 ip nft unshare nsenter setpriv setsid newuidmap; do command -v $p >/dev/null || skip "$p is missing"; done
  new=(unshare --map-root-user --map-auto --net --mount --pid --fork --kill-child --mount-proc)
  "${new[@]}" true 2>/dev/null || skip "no namespaces with several users here (see /etc/subuid, newuidmap, kernel settings)"
  # Only what the rule builds on, so that a mistake in the rule itself does not look like a missing kernel part.
  "${new[@]}" nft 'table inet t { chain o { type filter hook output priority 0; meta skuid 1 ct state new counter drop; }; }' 2>/dev/null ||
    skip "nft cannot load rules in a namespace here"
  tmp=$(mktemp -d /tmp/neverfloor.XXXXXX); child=
  # In a session of its own the inside does not notice that somebody stops this, and so reports no false problem.
  trap '[[ -z $child ]] || { kill -KILL $child; wait $child; } 2>/dev/null || true; rm -rf "$tmp"' EXIT
  trap 'exit 143' TERM INT HUP
  (cd "$here/.." && PATH=$path CGO_ENABLED=0 go build -o "$tmp/neverfloor" ./cmd/neverfloor)
  mkdir "$tmp/work"; chmod 0755 "$tmp" "$tmp/work"
  setsid "${new[@]}" bash "$here/outgoing_test.sh" inside "$tmp" & child=$!
  code=0; wait $child || code=$?
  child=; exit $code
fi

# From here on things are mounted and rules loaded, so only where the part above leads to:
# as the first process, as a root who is none outside, in a network where nothing is switched on yet.
up=$(ip -br link show up) || fail "cannot look at the network"
read -r _ owner _ </proc/self/uid_map
[[ $$ == 1 && $owner != 0 && -z $up ]] || fail "not in namespaces of its own, start it without an argument"
bin=${2:?}/neverfloor tmp=$2/work
mount -t tmpfs -o mode=0755 none "$tmp" # so that no files of other users stay behind

# The same file that install.sh puts on a server and the service loads before each start, for the same user.
rule=$here/outgoing.nft
grep -qx 'install -m 0644 outgoing.nft /etc/neverfloor/outgoing.nft' "$here/install.sh" || fail "install.sh no longer installs outgoing.nft"
grep -qx 'ExecStartPre=+/usr/sbin/nft -f /etc/neverfloor/outgoing.nft' "$here/neverfloor.service" || fail "the service no longer loads the rule"
[[ $(grep -cE '^[[:space:]]*ExecStartPre[[:space:]]*=' "$here/neverfloor.service") == 1 ]] || fail "the service has more than one ExecStartPre, which could change the rule"
! grep -qE '^[[:space:]]*ExecStartPost[[:space:]]*=' "$here/neverfloor.service" || fail "the service has an ExecStartPost, which could change the rule"
! sed 's/#.*//' "$rule" | grep -qw include || fail "outgoing.nft includes another file, which install.sh does not install"
[[ $(sed 's/#.*//' "$rule" | grep -oE 'skuid +[^ ]+' | sort -u) == 'skuid "neverfloor"' ]] || fail "outgoing.nft must name the user neverfloor, a number differs from server to server"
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
# Two more addresses farther away, for a rule that leaves only some networks open.
there ip addr add 198.51.100.7/32 dev lo; there ip addr add 2001:db8:1::7/128 dev lo nodad
ip route add default via 192.0.2.2; ip route add default via 2001:db8::2

# Ports that somebody might want to open, and one that nobody would.
ways=()
for host in 192.0.2.2 198.51.100.7 2001:db8::2 2001:db8:1::7; do
  for way in tcp:25 tcp:80 tcp:443 tcp:40123 udp:53 udp:123 udp:443 udp:40123; do ways+=("${way/:/,$host,}"); done
done
# The outside answers on all of them and writes down whoever gets through.
cat >"$tmp/outside.py" <<'P'
import selectors, socket, sys
s = selectors.DefaultSelector()
for way in sys.argv[1:]:
    kind, host, port = way.split(",")
    x = socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET, socket.SOCK_STREAM if kind == "tcp" else socket.SOCK_DGRAM)
    x.bind((host, int(port)))
    if kind == "tcp": x.listen()
    s.register(x, selectors.EVENT_READ, way)
print("ready", flush=True)
while True:
    for k, _ in s.select():
        if k.fileobj.type == socket.SOCK_STREAM:
            c, _ = k.fileobj.accept(); c.sendall(b"hello"); c.close()
        else:
            _, a = k.fileobj.recvfrom(512); k.fileobj.sendto(b"hello", a)
        print("came through", k.data, flush=True)
P
# Tries all ways at once and names those that do not go as they should.
cat >"$tmp/try.py" <<'P'
import concurrent.futures, socket, sys
def works(way):
    kind, host, port = way.split(",")
    with socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET, socket.SOCK_STREAM if kind == "tcp" else socket.SOCK_DGRAM) as s:
        s.settimeout(2)
        try:
            s.connect((host, int(port)))
            if kind == "udp": s.send(b"who is there")
            return s.recv(9) == b"hello"
        except OSError:
            return False
want, ways = sys.argv[1] == "works", sys.argv[2:]
with concurrent.futures.ThreadPoolExecutor(len(ways)) as pool:
    wrong = [w for w, got in zip(ways, pool.map(works, ways)) if got != want]
print(*wrong)
P
chmod 0644 "$tmp"/*.py
there python3 -I "$tmp/outside.py" "${ways[@]}" >"$tmp/outside.log" &
for _ in $(seq 100); do grep -q ready "$tmp/outside.log" && break; sleep .05; done
grep -q ready "$tmp/outside.log" || fail "the outside did not start"

as_user() { setpriv --reuid 990 --regid 990 --clear-groups --no-new-privs "$@"; }
out() { # <works|blocked> <when> [command in front]
  local want=$1 when=$2 wrong; shift 2
  wrong=$("$@" python3 -I "$tmp/try.py" "$want" "${ways[@]}") || fail "$when: could not try"
  [[ -z $wrong ]] || fail "$when: should be $want but is not: $wrong"
  echo "ok  $when: all ${#ways[@]} ways out, $want"
}
came() { grep -c "came through" "$tmp/outside.log" || true; }
dropped() { nft list table inet neverfloor | sed -n 's/.*counter packets \([0-9]*\).*drop.*/\1/p'; }

out works "service user without the rule" as_user

# What the rule has to be, and nothing else. nft writes both down in its own words.
nft 'table inet neverfloor { chain output {
  type filter hook output priority filter; policy accept;
  meta skuid "neverfloor" ct state established,related accept
  meta skuid "neverfloor" counter drop
}; }'
nft -s list ruleset >"$tmp/expected"
nft flush ruleset

# As the service does it: first the rule, then the program, here with hints on.
nft -f "$rule"
nft -f "$rule" # and again at a restart
nft -s list ruleset >"$tmp/loaded"
diff "$tmp/expected" "$tmp/loaded" || fail "outgoing.nft is not the rule it should be"
echo "ok  outgoing.nft holds the two rules and nothing else"
install -d -m 0700 -o 990 -g 990 "$tmp/data"
as_user "$bin" init -data "$tmp/data" >/dev/null
setpriv --reuid 990 --regid 990 --clear-groups --no-new-privs "$bin" run -hints -data "$tmp/data" -host 192.0.2.1 -argocd '[::]:8443' -kubernetes '[::]:6443' -ai-gateway '[::]:4000' >"$tmp/run.log" 2>&1 &
program=$!
for _ in $(seq 100); do grep -q ^Incidents: "$tmp/run.log" && break; sleep .1; done
grep -q ^Incidents: "$tmp/run.log" || { cat "$tmp/run.log" >&2; fail "the program did not start"; }
[[ $(awk '/^Uid:/ {print $2}' /proc/$program/status) == 990 ]] || fail "the program does not run as the service user"

before=$(came)
for host in 192.0.2.1 '[2001:db8::1]'; do
  for port in 8443/applications 6443/version 4000/; do
    there curl -gsk -m 5 -o "$tmp/answer" "https://$host:$port" || fail "no answer from $host:$port"
    [[ -s $tmp/answer ]] || fail "empty answer from $host:$port"
    echo "ok  with the rule and hints: $host:$port answers the outside"
  done
done
# The last answer holds a hint. Follow it, by IPv6 as it was shown.
notice=$(sed -n 's/.*"notice"://p' "$tmp/answer")
read -r hint code < <(python3 -Ic 'import re, sys
print(re.search(r"/[a-z0-9/-]+", sys.argv[1])[0], re.search(r"\b[0-9a-z]{26}\b", sys.argv[1])[0])' "$notice") || fail "the AI gateway shows no hint"
there curl -gsk -m 5 "https://[2001:db8::1]:4000$hint/$code" | grep -q acknowledged || fail "the confirmation was not taken"
curl -s -m 5 http://127.0.0.1:9180/metrics >"$tmp/metrics"
grep -qx 'neverfloor_hints_followed_total{place="ai-gateway-start"} 1' "$tmp/metrics" || fail "the confirmation was not counted"
# The rule counts what it drops, so not even an attempt to get out stays hidden.
sleep 1
[[ $(dropped) == 0 && $(came) == "$before" ]] || fail "the program tried to get out, $(dropped) packets dropped"
echo "ok  a hint was confirmed, and the program did not even try to get out"

out blocked "service user with the rule and hints" as_user
[[ $(came) == "$before" ]] || fail "something reached the outside: $(tail -n 1 "$tmp/outside.log")"
[[ $(dropped) -ge ${#ways[@]} ]] || fail "the rule counted only $(dropped) packets"
echo "ok  nothing reached the outside, the rule dropped $(dropped) packets"
out works "another user with the rule" env

# Without the rule the same connections work again, so it was the rule that stopped them.
nft delete table inet neverfloor
out works "service user after the rule is gone" as_user
echo "The decoys answer and get nothing out."
