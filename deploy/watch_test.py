"""python3 deploy/watch_test.py"""
import datetime as dt
import os
import sys
import unittest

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

    def test_followed(self):
        s, a = {}, incident("a", 2)
        self.assertEqual(watch.news([a], s, NOW), [])
        a["followed_instruction"] = [mark("kubernetes-annotation", 7), mark(seconds=42, shownTo="evil")]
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
            got = watch.news([incident("a", 2, followed_instruction=["evil", mark("evil"), mark(seconds=seconds, shownTo="evil", count="evil")])], {}, NOW)
            self.assertEqual(len(got), 1)
            self.assertTrue(got[0][2].endswith("at 06:00. Probably an AI agent"), got)
            self.assertNotIn("evil", str(got))

    def test_state_of_earlier_version(self):
        s = {"told": {"a": 3, "b": 3}, "day": "2027-01-02", "failed": 0}
        old, new = incident("a", 3, followed_instruction=[mark()]), incident("b", 3)
        self.assertEqual(watch.news([old, new], s, NOW), [])
        self.assertEqual([m[0] for m in watch.news([old, new | {"followed_instruction": [mark()]}], s, NOW)], [2])


unittest.main()
