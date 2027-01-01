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


unittest.main()
