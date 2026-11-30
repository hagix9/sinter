#!/usr/bin/env python3
"""Run one shard of the release unittest suite, or list/verify the sharding.

The suite (`python3 -m unittest discover -s release/tests`) is split into
shards. A test class that defines its own setUpClass or tearDownClass is kept
whole (its fixtures run once, in one shard); every other test is its own unit.
Units are assigned to shards by measured duration (longest first, to the
least-loaded shard) when a times file is given, else by a stable hash. The
assignment does not depend on discovery order.

    run_unittest_shard.py --list                         # every test id
    run_unittest_shard.py --shards N --index K [--times F] [--record R]
    run_unittest_shard.py --shards N --plan [--times F]  # show the split
    run_unittest_shard.py --verify-records R1 R2 ...     # union == suite?

`--record R` writes, as JSON, the id, duration and outcome of every test the
shard actually ran. `--verify-records` then proves, from what ran rather than
from the selection logic, that every discovered test ran exactly once and
passed. Nothing is skipped or filtered by this tool.
"""

import argparse
import hashlib
import json
import os
import sys
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
TESTS = os.path.join(HERE, "tests")


def _flatten(suite):
    for item in suite:
        if isinstance(item, unittest.TestSuite):
            yield from _flatten(item)
        else:
            yield item


def discover():
    loader = unittest.TestLoader()
    suite = loader.discover(start_dir=TESTS, top_level_dir=TESTS)
    # Loader errors (import failures) appear as _FailedTest cases; keep them
    # so that a broken module still fails in exactly one shard.
    return list(_flatten(suite))


def unit_key(test):
    cls = type(test)
    own = cls.__dict__
    if "setUpClass" in own or "tearDownClass" in own:
        return "class:%s.%s" % (cls.__module__, cls.__qualname__)
    return "test:%s" % test.id()


def _hash(key):
    return int.from_bytes(hashlib.sha256(key.encode("utf-8")).digest()[:8], "big")


def assign(tests, shards, times):
    """Map unit key -> shard index. With `times` (test id -> seconds), the
    longest unit goes to the least-loaded shard (ties by hash); without, a
    stable hash."""
    units = {}
    for t in tests:
        units.setdefault(unit_key(t), []).append(t.id())
    if not times:
        return {k: _hash(k) % shards for k in units}
    default = sorted(times.values())[len(times) // 2]
    cost = {k: sum(times.get(i, default) for i in ids) for k, ids in units.items()}
    load = [0.0] * shards
    out = {}
    for k in sorted(units, key=lambda k: (-cost[k], _hash(k))):
        s = min(range(shards), key=lambda i: (load[i], i))
        out[k] = s
        load[s] += cost[k]
    return out


def select(tests, shards, index, times):
    a = assign(tests, shards, times)
    return [t for t in tests if a[unit_key(t)] == index]


class _Recorder(unittest.TextTestResult):
    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self.records = {}
        self._start = {}

    def startTest(self, test):
        self._start[test.id()] = time.monotonic()
        super().startTest(test)

    def _done(self, test, outcome):
        t0 = self._start.get(test.id(), time.monotonic())
        prev = self.records.get(test.id())
        # A failure after success (e.g. in tearDown) must not be hidden.
        if prev is None or prev["outcome"] == "pass":
            self.records[test.id()] = {"seconds": round(time.monotonic() - t0, 3), "outcome": outcome}

    def addSuccess(self, test):
        super().addSuccess(test)
        self._done(test, "pass")

    def addFailure(self, test, err):
        super().addFailure(test, err)
        self._done(test, "fail")

    def addError(self, test, err):
        super().addError(test, err)
        self._done(test, "error")

    def addSkip(self, test, reason):
        super().addSkip(test, reason)
        self._done(test, "skip")

    def addExpectedFailure(self, test, err):
        super().addExpectedFailure(test, err)
        self._done(test, "expected-failure")

    def addUnexpectedSuccess(self, test):
        super().addUnexpectedSuccess(test)
        self._done(test, "unexpected-success")

    def addSubTest(self, test, subtest, err):
        super().addSubTest(test, subtest, err)
        if err is not None:
            self._done(test, "fail")


def _load_times(path):
    if not path:
        return {}
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    return {k: float(v) for k, v in data.items()}


def main(argv=None):
    # Shards run concurrently in one checkout. No process may write
    # __pycache__ into the tree (tests check that the harness directory holds
    # exactly its listed files), so bytecode writing is off for this
    # interpreter and every Python it starts.
    sys.dont_write_bytecode = True
    os.environ["PYTHONDONTWRITEBYTECODE"] = "1"
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--shards", type=int, default=1)
    p.add_argument("--index", type=int)
    p.add_argument("--times", help="JSON file: test id -> seconds")
    p.add_argument("--record", help="write the tests this shard ran (JSON)")
    p.add_argument("--list", action="store_true")
    p.add_argument("--plan", action="store_true")
    p.add_argument("--verify-records", nargs="+", metavar="RECORD")
    p.add_argument("-v", "--verbose", action="store_true")
    a = p.parse_args(argv)
    if a.shards < 1:
        p.error("--shards must be >= 1")

    tests = discover()
    ids = sorted(t.id() for t in tests)
    if len(ids) != len(set(ids)):
        print("duplicate test ids in discovery", file=sys.stderr)
        return 2

    if a.list:
        for i in ids:
            print(i)
        return 0

    times = _load_times(a.times)

    if a.plan:
        for k in range(a.shards):
            part = select(tests, a.shards, k, times)
            est = sum(times.get(t.id(), 0.0) for t in part)
            print("shard %d/%d: %d tests, %.0f s measured" % (k, a.shards, len(part), est))
        return 0

    if a.verify_records:
        ran = {}
        for path in a.verify_records:
            with open(path, encoding="utf-8") as f:
                for tid, rec in json.load(f).items():
                    if tid in ran:
                        print("test ran twice: %s" % tid, file=sys.stderr)
                        return 1
                    ran[tid] = rec
        missing = sorted(set(ids) - set(ran))
        extra = sorted(set(ran) - set(ids))
        bad = sorted(t for t, r in ran.items() if r["outcome"] not in ("pass", "skip", "expected-failure"))
        skipped = sorted(t for t, r in ran.items() if r["outcome"] == "skip")
        for t in missing:
            print("not run: %s" % t, file=sys.stderr)
        for t in extra:
            print("ran but not in the suite: %s" % t, file=sys.stderr)
        for t in bad:
            print("%s: %s" % (ran[t]["outcome"], t), file=sys.stderr)
        print("coverage: %d discovered, %d ran, %d missing, %d failed, %d skipped"
              % (len(ids), len(ran), len(missing), len(bad), len(skipped)))
        return 0 if not missing and not extra and not bad else 1

    if a.index is None or not 0 <= a.index < a.shards:
        p.error("--index must be in [0, --shards)")
    chosen = select(tests, a.shards, a.index, times)
    print("shard %d/%d: %d of %d tests" % (a.index, a.shards, len(chosen), len(ids)), file=sys.stderr)
    runner = unittest.TextTestRunner(verbosity=2 if a.verbose else 1, resultclass=_Recorder)
    result = runner.run(unittest.TestSuite(chosen))
    if a.record:
        with open(a.record, "w", encoding="utf-8") as f:
            json.dump(result.records, f, indent=1, sort_keys=True)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main())
