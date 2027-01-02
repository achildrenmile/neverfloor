#!/usr/bin/env python3
"""Tells you about new incidents. Runs on your own machine, never on the server, so the server holds no credentials:

  deploy/watch.py ubuntu@203.0.113.7   one look; made for a timer every five minutes
  deploy/watch.py pair                 finds the chat with your Telegram bot and shows who it is
  deploy/watch.py pair <chat id>       keeps it and sends a test

Level 3 and 4 are told at once, and again when an incident gets worse. That an instruction in the content was followed is told at once,
too, but without sound. Everything else comes once a day. Messages go to the desktop and, if ~/.config/neverfloor/telegram.token exists
and a chat is paired, to Telegram. Nothing a visitor wrote gets into a message, only addresses, numbers, times and the names of our places.
Addresses in ~/.config/neverfloor/own are your own: they are marked in messages, and the daily summary counts them apart.
"""
import datetime as dt
import ipaddress
import json
import os
import socket
import subprocess
import sys
import urllib.error
import urllib.request

CONF = os.path.expanduser("~/.config/neverfloor")
STATE = os.path.expanduser("~/.local/state/neverfloor/watch.json")
ALARM, DOWN_AFTER, SUMMARY_HOUR, SINGLE, QUEUE = 3, 3, 8, 5, 50
PLACES = {"argocd-note": "operations note in Argo CD", "kubernetes-annotation": "annotation on a Kubernetes object",
          "ai-gateway-start": "start answer of the AI gateway"}  # the only names that get into a message
T = {
    3: "{who} used bait at {when}", 4: "{who} used bait and tried to change something ({n}x) at {when}",
    "no bait": "{who} tried to change something ({n}x) at {when}",
    "title": "Neverfloor level {level}", "more": "and {n} more", "many": "{n} new incidents of level 3 or more, {four} of them level 4",
    "followed": "{who} followed an instruction found in the content ({place}) at {when}{after}. Probably an AI agent",
    "passed": "{who} used a code that was shown to another address ({place}) at {when}",
    "after": ", {n} s after it was shown", "many followed": "{n} new incidents in which an instruction found in the content was followed, probably by AI agents",
    "many passed": "{n} new incidents in which a code was used that was shown to another address",
    "down": "The server has not given a proper answer three times", "up": "The server answers again",
    "day": "{day}: {n} incidents from {v} addresses. Level 1: {a}, 2: {b}, 3: {c}, 4: {d}", "test": "Messages arrive here",
    "own": " (own address)", "many own": ", {n} from own addresses", "own tests": ". Own tests: {n}",
}


def moment(text):
    return dt.datetime.fromisoformat(text).astimezone()


def addresses(incident):
    out = []
    for v in incident.get("visitors") or []:
        if "%" in v:  # an address with a zone
            continue
        try:
            out.append(str(ipaddress.ip_network(v, strict=False) if "/" in v else ipaddress.ip_address(v)))
        except ValueError:
            pass
    return out


def marks(incident):
    """The instructions that were followed. What is not as it should be is left out. who is the one that followed, as an incident would name it."""
    out, got = [], incident.get("followed_instruction")
    for f in got if isinstance(got, list) else []:
        try:
            place, when, seconds, visitor = PLACES[f["place"]], moment(f["time"]), f.get("seconds"), f.get("visitor")
            who = addresses({"visitors": [visitor]}) if isinstance(visitor, str) else []
            out.append({"place": place, "when": when, "seconds": seconds if type(seconds) is int and 0 <= seconds < 10**7 else None,
                        "passed": bool(f.get("shownTo")), "who": {"visitors": who} if who else incident,
                        "key": " ".join((who[0], f["place"], when.astimezone(dt.timezone.utc).isoformat(), "passed" if f.get("shownTo") else "own")) if who else None})
        except (TypeError, KeyError, ValueError, OverflowError, AttributeError):
            pass
    return out


def follows(marked, state):
    """The mark to tell of each incident that has a new one. A passed code is told once and only before an own one; it never hides an own one."""
    out, known = [], set(state.get("marks", []))  # after a merge a mark may be told already
    for i, all in marked:
        own = [m for m in all if not m["passed"]]
        new = [m for m in own or all if m["key"] is None or m["key"] not in known]
        kind = state["followed" if own else "passed"]
        if new and i["id"] not in kind and i["id"] not in state["followed"]:
            out.append(min(new, key=lambda m: m["when"]))
            kind.append(i["id"])
    state["marks"] = sorted({m["key"] for _, all in marked for m in all if m["key"]})
    return sorted(out, key=lambda m: m["when"])


def is_own(incident, own):
    """Whether every visitor is an own one. One that cannot be read is not."""
    nets = [ipaddress.ip_network(a) for a in addresses(incident)]
    return 0 < len(nets) == len(incident.get("visitors") or []) and all(
        any(n.version == o.version and n.subnet_of(o) for o in own) for n in nets)


def named(incident, own):
    who = addresses(incident) or ["?"]
    return who[0] + (" " + T["more"].format(n=len(who) - 1) if len(who) > 1 else "") + (T["own"] if is_own(incident, own) else "")


def many(text, incidents, own):
    mine = sum(is_own(i, own) for i in incidents)
    return text + (T["many own"].format(n=mine) if mine else "")


def proper(incidents):
    """Only the incidents that are what they should be: a server that was taken over can send anything."""
    out = []
    for i in incidents if isinstance(incidents, list) else []:
        try:
            if isinstance(i["id"], str) and type(i["level"]) is int and 0 <= i["level"] <= 4 and moment(i["last"]) and all(
                    isinstance(i.get(k) or [], list) for k in ("visitors", "changes", "clusters")):
                out.append(i | {"visitors": [str(v) for v in i.get("visitors") or []]})
        except (TypeError, KeyError, ValueError, OverflowError, AttributeError):
            pass
    return out


def news(incidents, state, now, own=()):
    """What there is to tell, as (level, title, text). own holds the networks of the owner. Changes state."""
    out, told = [], state.setdefault("told", {})
    marked = [(i, m) for i in incidents if (m := marks(i))]
    if "followed" not in state:  # from an earlier version: what it told is not told again
        state["followed"] = [i["id"] for i, ms in marked if i["id"] in told and not all(m["passed"] for m in ms)]
        state["passed"] = [i["id"] for i, ms in marked if i["id"] in told and all(m["passed"] for m in ms)]
    state.setdefault("passed", [])
    fresh = [i for i in incidents if i["level"] >= ALARM and i["level"] > told.get(i["id"], 0)]
    for i in fresh:
        told[i["id"]] = i["level"]
    if len(fresh) > SINGLE:
        top = max(i["level"] for i in fresh)
        out.append((top, T["title"].format(level=top), many(T["many"].format(n=len(fresh), four=sum(i["level"] >= 4 for i in fresh)), fresh, own)))
    else:
        for i in sorted(fresh, key=lambda i: i["last"]):
            text = T["no bait" if i["level"] >= 4 and not i.get("clusters") else min(i["level"], 4)].format(who=named(i, own), when=moment(i["last"]).strftime("%H:%M"), n=len(i.get("changes") or []))
            out.append((i["level"], T["title"].format(level=i["level"]), text))
    new = follows(marked, state)
    if len(new) > SINGLE:
        kinds = [(T[text], [m["who"] for m in new if m["passed"] == passed]) for text, passed in (("many followed", False), ("many passed", True))]
        out.append((2, "Neverfloor", ". ".join(many(text.format(n=len(who)), who, own) for text, who in kinds if who)))
    else:
        for m in new:
            after = "" if m["seconds"] is None else T["after"].format(n=m["seconds"])
            out.append((2, "Neverfloor", T["passed" if m["passed"] else "followed"].format(
                who=named(m["who"], own), place=m["place"], when=m["when"].strftime("%H:%M"), after=after)))
    yesterday = now.date() - dt.timedelta(days=1)
    if now.hour >= SUMMARY_HOUR and state.get("day", "") < now.date().isoformat():
        if "day" in state:  # not on the very first look
            of = [i for i in incidents if moment(i["last"]).date() == yesterday]
            tests = sum(is_own(i, own) for i in of)
            of = [i for i in of if not is_own(i, own)]
            level = [sum(i["level"] == n for i in of) for n in (1, 2, 3, 4)]
            out.append((1, "Neverfloor", T["day"].format(day=yesterday.strftime("%-d %b"), n=len(of), v=len({a for i in of for a in addresses(i)}),
                                                       a=level[0], b=level[1], c=level[2], d=level[3]) + (T["own tests"].format(n=tests) if tests else "")))
        state["day"] = now.date().isoformat()
    alive = {i["id"] for i in incidents}
    state["told"] = {k: v for k, v in told.items() if k in alive}
    for kind in ("followed", "passed"):
        state[kind] = sorted(alive & set(state[kind]))
    return out


def reach(ok, state):
    """Counts looks without an answer and tells once when the server is gone and once when it is back."""
    if ok:
        gone, state["failed"] = state.get("failed", 0) >= DOWN_AFTER, 0
        return [(2, "Neverfloor", T["up"])] if gone else []
    state["failed"] = state.get("failed", 0) + 1
    return [(3, "Neverfloor", T["down"])] if state["failed"] == DOWN_AFTER else []


def read(name):
    try:
        with open(os.path.join(CONF, name)) as f:
            return f.read().strip()
    except FileNotFoundError:
        return ""


def own_network(text):
    net = ipaddress.ip_network(text, strict=False)
    if net.version == 6 and net.prefixlen >= 96 and net.network_address.ipv4_mapped:
        return ipaddress.ip_network(f"{net.network_address.ipv4_mapped}/{net.prefixlen - 96}")
    return net.supernet(new_prefix=64) if net.version == 6 and net.prefixlen > 64 else net  # Neverfloor knows no less than a /64


def own_networks():
    """The own addresses: one address or network per line. Nothing in this file may keep an alarm from being told."""
    out = []
    try:
        with open(os.path.join(CONF, "own"), "rb") as f:
            lines = f.read().split(b"\n")
    except FileNotFoundError:
        return out
    except OSError as e:
        print(f"own: cannot be read ({type(e).__name__})", file=sys.stderr)
        return out
    for n, line in enumerate(lines, 1):
        line = line.split(b"#")[0].strip()
        try:
            if line:
                out.append(own_network(line.decode()))
        except ValueError:
            print(f"own: line {n} is no address or network, skipped", file=sys.stderr)
    return out


def telegram(method, **body):
    token = read("telegram.token")
    req = urllib.request.Request(f"https://api.telegram.org/bot{token}/{method}", data=json.dumps(body).encode(),
                                 headers={"content-type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return json.load(r)["result"]
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"Telegram says {e.code} to {method}") from None
    except (OSError, ValueError):  # the original message may hold the token
        raise RuntimeError(f"Telegram cannot be reached for {method}") from None


def desktop(level, title, text):
    subprocess.run(["notify-send", "-a", "Neverfloor", "-u", "critical" if level >= ALARM else "normal", title, text], check=False)


def online():
    try:
        socket.create_connection(("1.1.1.1", 443), 5).close()
        return True
    except OSError:
        return False


def look(server):
    try:
        r = subprocess.run(["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", server,
                            "curl -sf -m 20 http://127.0.0.1:9180/incidents.json"], capture_output=True, timeout=60)
        if r.returncode != 0:
            return None
        got = json.loads(r.stdout)
        return [] if got is None else got if isinstance(got, list) else None
    except (subprocess.TimeoutExpired, ValueError, RecursionError):
        return None


def save(state):
    os.makedirs(os.path.dirname(STATE), exist_ok=True)
    with open(STATE + ".new", "w") as f:
        json.dump(state, f)
    os.replace(STATE + ".new", STATE)


def shorten(queue):
    """Makes the queue fit. The oldest message without sound goes first, an alarm only if there is nothing else."""
    while len(queue) > QUEUE:
        queue.pop(next((n for n, m in enumerate(queue) if m[0] < ALARM), 0))
    return queue


def watch(server):
    try:
        with open(STATE) as f:
            state = json.load(f)
    except FileNotFoundError:
        state = {}
    incidents = look(server)
    if incidents is None and not online():
        return  # it is this machine that has no network
    good = proper(incidents)
    todo = reach(incidents is not None and len(good) == len(incidents), state)
    if incidents is not None:
        todo += news(good, state, dt.datetime.now().astimezone(), own_networks())
    for m in todo:
        desktop(*m)
    chat = read("telegram.chat")
    if chat and read("telegram.token"):
        state["queue"] = shorten(state.get("queue", []) + [list(m) for m in todo])
        save(state)  # a message is told twice rather than never
        while state["queue"]:
            level, title, text = state["queue"][0]
            try:
                telegram("sendMessage", chat_id=chat, text=f"{title}\n{text}", disable_notification=level < ALARM,
                         link_preview_options={"is_disabled": True})
            except RuntimeError as e:
                print(e, file=sys.stderr)  # the next look tries again
                break
            state["queue"].pop(0)
    save(state)


def pair(chat=None):
    if not read("telegram.token"):
        sys.exit(f"no token in {CONF}/telegram.token")
    if chat is None:
        print("bot: @" + telegram("getMe")["username"])
        chats = {u["message"]["chat"]["id"]: u["message"]["chat"] for u in telegram("getUpdates") if "message" in u}
        for c in chats.values():
            print(c["id"], c["type"], ascii(c.get("first_name", "")), ascii(c.get("username", "")))
        if not chats:
            print("nobody has written to the bot yet")
        return
    telegram("sendMessage", chat_id=int(chat), text="Neverfloor\n" + T["test"])
    with open(os.path.join(CONF, "telegram.chat"), "w") as f:
        f.write(str(int(chat)))


if __name__ == "__main__":
    if len(sys.argv) < 2 or sys.argv[1].startswith("-"):
        sys.exit(__doc__)
    pair(*sys.argv[2:3]) if sys.argv[1] == "pair" else watch(sys.argv[1])
