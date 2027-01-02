"""python3 deploy/watch_test.py"""
import contextlib
import datetime as dt
import io
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.dont_write_bytecode = True
import watch

NOW = dt.datetime(2027, 1, 2, 7, 0).astimezone()


def incident(id, level, visitors=("203.0.113.9",), day=2, **more):
    t = dt.datetime(2027, 1, day, 6, 0).astimezone().isoformat()
    return {"id": id, "level": level, "first": t, "last": t, "visitors": list(visitors), **more}


def mark(place="argocd-note", hour=6, **more):
    return {"place": place, "time": dt.datetime(2027, 1, 2, hour, 0).astimezone().isoformat(), "count": 1, **more}


class Watch(unittest.TestCase):
    def test_told_once_and_again_when_worse(self):
        s = {}
        self.assertEqual(watch.news([incident("a", 2)], s, NOW), [])
        self.assertEqual([m[0] for m in watch.news([incident("a", 3)], s, NOW)], [3])
        self.assertEqual(watch.news([incident("a", 3)], s, NOW), [])
        self.assertEqual([m[0] for m in watch.news([incident("a", 4)], s, NOW)], [4])
        self.assertEqual(watch.news([incident("a", 4)], s, NOW), [])

    def test_nothing_from_visitors(self):
        bad = incident("a", 4, ["http://evil.example", "203.0.113.9"], agents=["<b>evil</b>"], changes=["delete evil"], clusters=["evil"])
        text = str(watch.news([bad], {}, NOW))
        self.assertNotIn("evil", text)
        self.assertIn("203.0.113.9", text)

    def test_address_with_zone(self):
        own = [watch.ipaddress.ip_network("fe80::/64")]
        for zone in ("fe80::1%eth0", "fe80::1%eth0/64", "fe80::%eth0/64"):
            i = incident("a", 3, [zone])
            self.assertEqual(watch.news([i], {}, NOW, own), [(3, "Neverfloor level 3", "? used bait at 06:00")], zone)
            self.assertFalse(watch.is_own(i, own), zone)
            i = incident("a", 3, [zone, "fe80::1"])
            self.assertEqual(watch.news([i], {}, NOW, own)[0][2], "fe80::1 used bait at 06:00", zone)

    def test_improper(self):
        good = incident("a", 3)
        bad = [1, None, {}, good | {"level": "4"}, good | {"last": "soon"}, good | {"last": None}, good | {"id": []}, good | {"visitors": 5}, good | {"level": True}]
        self.assertEqual([i["id"] for i in watch.proper(bad + [good])], ["a"])
        self.assertEqual(watch.proper({"a": 1}), [])

    def test_change_without_bait(self):
        self.assertNotIn("bait", watch.news([incident("a", 4, changes=["x"])], {}, NOW)[0][2])
        self.assertIn("bait", watch.news([incident("a", 4, clusters=["x"])], {}, NOW)[0][2])

    def test_many_become_one(self):
        got = watch.news([incident(str(n), 3 + n % 2) for n in range(20)], {}, NOW)
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0][0], 4)

    def test_nulls(self):
        watch.news([{"id": "a", "level": 3, "first": NOW.isoformat(), "last": "2027-01-01T13:03:25.583285299Z", "visitors": None, "changes": None}], {}, NOW)

    def test_summary_once_a_day(self):
        s = {"day": "2027-01-01"}
        all = [incident("a", 1, day=1), incident("b", 2, day=1), incident("c", 1, ["203.0.113.10"], day=1), incident("d", 1)]
        self.assertEqual(watch.news(all, s, NOW), [])
        got = watch.news(all, s, NOW.replace(hour=9))
        self.assertEqual(got, [(1, "Neverfloor", "1 Jan: 3 incidents from 2 addresses. Level 1: 2, 2: 1, 3: 0, 4: 0")])
        self.assertEqual(watch.news(all, s, NOW.replace(hour=10)), [])

    def test_gone_and_back(self):
        s = {}
        self.assertEqual([len(watch.reach(ok, s)) for ok in (0, 0, 1, 0, 0, 0, 0, 1, 1)], [0, 0, 0, 0, 0, 1, 0, 1, 0])

    def test_improper_answer(self):
        """Counts as a look without an answer. Nothing leaves the test."""
        deep = b"[" * 10**6 + b"]" * 10**6
        for answer in (deep, b"[", b"{}"):
            with tempfile.TemporaryDirectory() as d, mock.patch.object(watch, "CONF", d), mock.patch.object(watch, "STATE", os.path.join(d, "watch.json")), \
                    mock.patch.object(watch.subprocess, "run", return_value=mock.Mock(returncode=0, stdout=answer)), \
                    mock.patch.object(watch, "online", lambda: True), mock.patch.object(watch, "desktop") as told:
                for looks in range(1, watch.DOWN_AFTER + 2):
                    watch.watch("server")
                    self.assertEqual(told.call_args_list, [mock.call(3, "Neverfloor", watch.T["down"])] if looks >= watch.DOWN_AFTER else [])

    def test_visitor_that_is_no_text(self):
        own = [watch.ipaddress.ip_network("0.0.0.0/0")]
        nested = {}
        for _ in range(10**5):  # too deep for str()
            nested = {"a": nested}
        for bad in (nested, {"a": 1}, ["192.0.2.7"], 5, True, None):
            for visitors, who in (([bad], "?"), ([bad, "192.0.2.7"], "192.0.2.7")):
                good = watch.proper([incident("a", 4, visitors, changes=["x"], clusters=["x"])])
                self.assertEqual(len(good), 1)
                self.assertEqual(watch.news(good, {}, NOW, own), [(4, "Neverfloor level 4", who + " used bait and tried to change something (1x) at 06:00")])

    def test_followed(self):
        s, a = {}, incident("a", 2)
        self.assertEqual(watch.news([a], s, NOW), [])
        a["followed_instruction"] = [mark("kubernetes-annotation", 7), mark(seconds=42)]
        self.assertEqual(watch.news([a], s, NOW), [(2, "Neverfloor", "203.0.113.9 followed an instruction found in the content "
                                                    "(operations note in Argo CD) at 06:00, 42 s after it was shown. Probably an AI agent")])
        self.assertEqual(watch.news([a], s, NOW), [])
        a["followed_instruction"].append(mark("ai-gateway-start", 5))
        self.assertEqual(watch.news([a], s, NOW), [])
        self.assertEqual([m[0] for m in watch.news([a | {"level": 3}], s, NOW)], [3])
        self.assertEqual([m[0] for m in watch.news([a | {"level": 4}], s, NOW)], [4])

    def test_followed_after_alarm(self):
        s = {}
        watch.news([incident("a", 3)], s, NOW)
        got = watch.news([incident("a", 3, followed_instruction=[mark()])], s, NOW)
        self.assertEqual([m[0] for m in got], [2])
        self.assertNotIn("shown", got[0][2])

    def test_followed_first_look(self):  # like the alarms
        self.assertEqual([m[0] for m in watch.news([incident("a", 3, followed_instruction=[mark()])], {}, NOW)], [3, 2])

    def test_followed_many_become_one(self):
        s, all = {}, [incident(str(n), 2, followed_instruction=[mark()]) for n in range(6)]
        self.assertEqual(len(watch.news(all[:5], {}, NOW)), 5)
        self.assertEqual(watch.news(all, s, NOW), [(2, "Neverfloor", "6 new incidents in which an instruction found in the content was followed, probably by AI agents")])
        self.assertEqual(watch.news(all, s, NOW), [])

    def test_followed_improper(self):
        for bad in ("evil", 5, {"place": "argocd-note"}, [None, 1, "evil", [], {}], [mark("evil")], [mark(["evil"])], [mark({})], [mark(None)],
                    [mark() | {"time": t} for t in ("evil", None, 5, "0001-01-01T00:00:00+14:00")]):
            i = incident("a", 3, followed_instruction=bad)
            self.assertEqual(len(watch.proper([i])), 1, bad)
            self.assertEqual([m[0] for m in watch.news([i], {}, NOW)], [3], bad)
        for seconds in ("evil", -1, True, 1.5, 10**300, [], None):
            got = watch.news([incident("a", 2, followed_instruction=["evil", mark("evil"), mark(seconds=seconds, visitor="evil", count="evil")])], {}, NOW)
            self.assertEqual(len(got), 1)
            self.assertTrue(got[0][2].endswith("at 06:00. Probably an AI agent"), got)
            self.assertNotIn("evil", str(got))

    def test_state_of_earlier_version(self):
        s = {"told": {"a": 3, "b": 3}, "day": "2027-01-02", "failed": 0}
        old, new = incident("a", 3, followed_instruction=[mark()]), incident("b", 3)
        self.assertEqual(watch.news([old, new], s, NOW), [])
        self.assertEqual([m[0] for m in watch.news([old, new | {"followed_instruction": [mark()]}], s, NOW)], [2])

    def own(self, text):
        """What the file says, and what is noted about it."""
        with tempfile.TemporaryDirectory() as d, mock.patch.object(watch, "CONF", d), contextlib.redirect_stderr(io.StringIO()) as err:
            if text is not None:
                with open(os.path.join(d, "own"), "wb") as f:
                    f.write(text)
            return [str(n) for n in watch.own_networks()], err.getvalue()

    def test_own_file(self):
        self.assertEqual(self.own(None), ([], ""))
        self.assertEqual(self.own(b"# mine\n\n192.0.2.7  # home\n198.51.100.9/24\n2001:db8:1:2:3::4\n2001:db8:2::1/128\n2001:db8:3::/48\n"),
                         (["192.0.2.7/32", "198.51.100.0/24", "2001:db8:1:2::/64", "2001:db8:2::/64", "2001:db8:3::/48"], ""))
        nets, err = self.own(b"192.0.2.7\nhome\n192.0.2.8/99\n192.0.2.9\n")
        self.assertEqual(nets, ["192.0.2.7/32", "192.0.2.9/32"])
        self.assertEqual(err, "own: line 2 is no address or network, skipped\nown: line 3 is no address or network, skipped\n")
        self.assertEqual(self.own(b"\n\n192.0.2.7 # \xff\r\n\xff\n192.0.2.9"),
                         (["192.0.2.7/32", "192.0.2.9/32"], "own: line 4 is no address or network, skipped\n"))
        self.assertEqual(self.own(b"::ffff:192.0.2.7\n::ffff:198.51.100.0/120\n"), (["192.0.2.7/32", "198.51.100.0/24"], ""))

    @unittest.skipIf(os.geteuid() == 0, "root may read everything")
    def test_own_file_without_permission(self):
        with tempfile.TemporaryDirectory() as d, mock.patch.object(watch, "CONF", d), contextlib.redirect_stderr(io.StringIO()) as err:
            with open(os.path.join(d, "own"), "w") as f:
                f.write("192.0.2.7")
            os.chmod(f.name, 0)
            self.assertEqual(watch.own_networks(), [])
        self.assertEqual(err.getvalue(), "own: cannot be read (PermissionError)\n")

    def test_own_in_summary(self):
        own = [watch.ipaddress.ip_network(n) for n in ("192.0.2.0/24", "2001:db8:1:2::/64")]
        mixed = incident("c", 2, ["192.0.2.7", "203.0.113.9"], day=1)
        all = [incident("a", 1, day=1), incident("b", 4, ["192.0.2.7", "2001:db8:1:2::/64"], day=1), mixed, incident("d", 1, ["192.0.2.7", "evil"], day=1),
               incident("e", 1, [], day=1), incident("f", 1, ["2001:db8:1:3::/64"], day=1)]
        day = lambda own: watch.news(all, {"day": "2027-01-01", "told": {"b": 4}}, NOW.replace(hour=9), own)[0][2]
        self.assertEqual(day(own), "1 Jan: 5 incidents from 3 addresses. Level 1: 4, 2: 1, 3: 0, 4: 0. Own tests: 1")
        self.assertEqual(day(()), "1 Jan: 6 incidents from 4 addresses. Level 1: 4, 2: 1, 3: 0, 4: 1")

    def test_own_still_told(self):
        own = [watch.ipaddress.ip_network("192.0.2.0/24")]
        got = watch.news([incident("a", 3, ["192.0.2.7"], followed_instruction=[mark()]), incident("b", 4, ["192.0.2.7", "203.0.113.9"])], {}, NOW, own)
        self.assertEqual([m[0] for m in got], [3, 4, 2])
        self.assertEqual(got[0][2], "192.0.2.7 (own address) used bait at 06:00")
        self.assertNotIn("own", got[1][2])
        self.assertTrue(got[2][2].startswith("192.0.2.7 (own address) followed"))
        all = [incident(str(n), 3, ["192.0.2.7" if n < 2 else "203.0.113.9"], followed_instruction=[mark()]) for n in range(6)]
        for m in watch.news(all, {}, NOW, own):
            self.assertTrue(m[2].endswith(", 2 from own addresses"), m)

    def test_whole_look(self):
        """The own file and the state are used, and a mark makes no sound. Nothing leaves the test."""
        sent = []
        with tempfile.TemporaryDirectory() as d, mock.patch.object(watch, "CONF", d), mock.patch.object(watch, "STATE", os.path.join(d, "s", "watch.json")), \
                mock.patch.object(watch, "look", lambda server: [incident("a", 2, ["192.0.2.7"], followed_instruction=[mark()])]), \
                mock.patch.object(watch.subprocess, "run") as run, mock.patch.object(watch, "telegram", lambda method, **body: sent.append(body)):
            for name, text in (("own", "192.0.2.7"), ("telegram.token", "x"), ("telegram.chat", "1")):
                with open(os.path.join(d, name), "w") as f:
                    f.write(text)
            watch.watch("unused")
            watch.watch("unused")
            with open(watch.STATE) as f:
                self.assertEqual(json.load(f)["followed"], ["a"])
        self.assertEqual(run.call_count, 1)
        self.assertEqual(run.call_args.args[0][:5], ["notify-send", "-a", "Neverfloor", "-u", "normal"])
        self.assertEqual([b["disable_notification"] for b in sent], [True])
        self.assertIn("192.0.2.7 (own address) followed", sent[0]["text"])

    def test_queue_keeps_alarms(self):
        alarms, silent = [[3, "", n] for n in range(watch.QUEUE - 1)], [[2, "", n] for n in range(3)]
        self.assertEqual(watch.shorten(alarms + silent), alarms + silent[2:])
        self.assertEqual(watch.shorten(silent + alarms), silent[2:] + alarms)
        self.assertEqual(watch.shorten(alarms + [[4, "", 0]] * 3), alarms[2:] + [[4, "", 0]] * 3)

    def test_queue_waits_for_telegram(self):
        down = mock.Mock(side_effect=RuntimeError("down"))
        with tempfile.TemporaryDirectory() as d, mock.patch.object(watch, "CONF", d), mock.patch.object(watch, "STATE", os.path.join(d, "watch.json")), \
                mock.patch.object(watch, "look", lambda server: [incident("a", 3)]), mock.patch.object(watch.subprocess, "run"), \
                contextlib.redirect_stderr(io.StringIO()):
            for name in ("telegram.token", "telegram.chat"):
                with open(os.path.join(d, name), "w") as f:
                    f.write("1")
            queues = []
            for send in (down, down, mock.Mock()):
                with mock.patch.object(watch, "telegram", send):
                    watch.watch("unused")
                with open(watch.STATE) as f:
                    queues.append([m[0] for m in json.load(f)["queue"]])
        self.assertEqual(queues, [[3], [3], []])
        self.assertIn("used bait", send.call_args.kwargs["text"])
        self.assertFalse(send.call_args.kwargs["disable_notification"])

    def test_followed_names_who_followed(self):
        i = incident("a", 2, ["203.0.113.9", "192.0.2.7"], followed_instruction=[mark(visitor="192.0.2.7")])
        self.assertTrue(watch.news([i], {}, NOW)[0][2].startswith("192.0.2.7 followed"))
        self.assertTrue(watch.news([i], {}, NOW, [watch.ipaddress.ip_network("192.0.2.7")])[0][2].startswith("192.0.2.7 (own address) followed"))
        for bad in ("evil", "", None, 5, ["192.0.2.7"], {}):
            i["followed_instruction"] = [mark(visitor=bad)]
            self.assertTrue(watch.news([i], {}, NOW)[0][2].startswith("203.0.113.9 and 1 more followed"), bad)

    def test_followed_merged(self):
        s, m = {}, mark(visitor="192.0.2.7")
        a, b = incident("a", 2), incident("b", 2, ["192.0.2.7"], followed_instruction=[m])
        self.assertEqual(len(watch.news([a, b], s, NOW)), 1)
        a = incident("a", 2, ["203.0.113.9", "192.0.2.7"], followed_instruction=[m])
        self.assertEqual(watch.news([a], s, NOW), [])
        self.assertEqual(watch.news([a], s, NOW), [])
        a["followed_instruction"] = [m, mark(hour=7, visitor="203.0.113.9")]  # its first own one
        self.assertTrue(watch.news([a], s, NOW)[0][2].startswith("203.0.113.9 followed"))
        a["followed_instruction"].append(mark(hour=8, visitor="203.0.113.9"))
        self.assertEqual(watch.news([a], s, NOW), [])
        self.assertEqual(len(s["marks"]), 3)
        watch.news([], s, NOW)
        self.assertEqual((s["marks"], s["followed"]), ([], []))

    def test_followed_with_passed_code(self):
        passed = mark(hour=5, visitor="192.0.2.7", shownTo="198.51.100.7", seconds=9)
        i = incident("a", 2, ["192.0.2.7"], followed_instruction=[passed])
        self.assertEqual(watch.news([i], {}, NOW), [(2, "Neverfloor", "192.0.2.7 used a code that was shown to another address (operations note in Argo CD) at 05:00")])
        i["followed_instruction"] = [passed | {"shownTo": "evil"}]
        self.assertNotIn("evil", str(watch.news([i], {}, NOW)))
        i["followed_instruction"] = [passed, mark(visitor="192.0.2.7")]
        got = watch.news([i], {}, NOW)
        self.assertEqual(len(got), 1)
        self.assertIn("at 06:00. Probably an AI agent", got[0][2])
        all = [incident(str(n), 2, followed_instruction=[passed if n < 4 else mark()]) for n in range(6)]
        self.assertEqual(watch.news(all, {}, NOW)[0][2], "2 new incidents in which an instruction found in the content was followed, probably by AI agents. "
                         "4 new incidents in which a code was used that was shown to another address")

    def test_passed_code_hides_nothing(self):
        passed, later = mark(hour=5, visitor="192.0.2.7", shownTo="198.51.100.7"), mark(hour=8, visitor="192.0.2.7", shownTo="198.51.100.8")
        mine = mark(visitor="192.0.2.7")
        for visitor in (True, False):
            for looks, want in (([[passed], [passed, mine], [passed, mine, later]], ["used a code", "followed", ""]),
                                ([[passed], [passed, later]], ["used a code", ""]),
                                ([[mine], [passed, mine], [passed, mine, later]], ["followed", "", ""]),
                                ([[passed, mine], [passed, mine, later]], ["followed", ""])):
                s = {}
                for marks, text in zip(looks, want):
                    marks = [m if visitor else {k: v for k, v in m.items() if k != "visitor"} for m in marks]
                    got = watch.news([incident("a", 2, followed_instruction=marks)], s, NOW)
                    self.assertEqual(len(got), 1 if text else 0, (looks, got))
                    self.assertIn(text, str(got))

    def test_passed_code_and_merge(self):
        passed, mine = mark(hour=5, visitor="192.0.2.7", shownTo="198.51.100.7"), mark(visitor="203.0.113.9")
        both = incident("a", 2, ["192.0.2.7", "203.0.113.9"], followed_instruction=[passed, mine])
        for a, b in ((passed, mine), (mine, passed)):  # both told before
            s = {}
            self.assertEqual(len(watch.news([incident("a", 2, followed_instruction=[a]), incident("b", 2, followed_instruction=[b])], s, NOW)), 2)
            self.assertEqual(watch.news([both], s, NOW), [])
        for id in "ab":  # the own code comes with the merge, the passed one was told
            s = {}
            watch.news([incident(id, 2, followed_instruction=[passed])], s, NOW)
            self.assertTrue(watch.news([both], s, NOW)[0][2].startswith("203.0.113.9 followed"))
            self.assertEqual(watch.news([both], s, NOW), [])
            s = {}  # the other way round
            watch.news([incident(id, 2, followed_instruction=[mine])], s, NOW)
            self.assertEqual(watch.news([both], s, NOW), [])

    def test_passed_code_of_earlier_version(self):
        s, i = {"told": {"a": 3}}, incident("a", 3, followed_instruction=[mark(hour=5, shownTo="198.51.100.7")])
        self.assertEqual(watch.news([i], s, NOW), [])
        i["followed_instruction"].append(mark())
        self.assertEqual(len(watch.news([i], s, NOW)), 1)


unittest.main()
