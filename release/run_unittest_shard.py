#!/usr/bin/env python3
"""Run one shard of the release unittest suite, or list/verify the sharding.

The suite (`python3 -m unittest discover -s release/tests`) is split into
shards by a stable hash: a test class that defines its own setUpClass or
tearDownClass is kept whole (its fixtures run once, in one shard); every other
test is assigned on its own id. Module-level fixtures (setUpModule) run in
each shard process that contains a test of that module, as unittest does for
any subset. The assignment does not depend on discovery order.

    run_unittest_shard.py --list                 # every test id, sorted
    run_unittest_shard.py --shards N --index K   # run shard K of N (0-based)
    run_unittest_shard.py --shards N --check     # prove the shards cover the
                                                 # full suite exactly once

Nothing is skipped or filtered: the union of all shards is the whole
discovered suite, and `--check` fails if it is not.
"""

import argparse
import hashlib
import os
import sys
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
    tests = list(_flatten(suite))
    # Loader errors (import failures) appear as _FailedTest cases; keep them so
    # that a broken module still fails in exactly one shard.
    return tests


def class_key(test):
    cls = type(test)
    own = cls.__dict__
    if "setUpClass" in own or "tearDownClass" in own:
        return "class:%s.%s" % (cls.__module__, cls.__qualname__)
    return "test:%s" % test.id()


def shard_of(key, shards):
    digest = hashlib.sha256(key.encode("utf-8")).digest()
    return int.from_bytes(digest[:8], "big") % shards


def select(tests, shards, index):
    return [t for t in tests if shard_of(class_key(t), shards) == index]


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
    p.add_argument("--list", action="store_true")
    p.add_argument("--check", action="store_true")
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

    if a.check:
        seen = []
        for k in range(a.shards):
            part = sorted(t.id() for t in select(tests, a.shards, k))
            print("shard %d/%d: %d tests" % (k, a.shards, len(part)))
            seen.extend(part)
        if sorted(seen) != ids:
            print("shards do not cover the suite exactly once", file=sys.stderr)
            return 1
        print("coverage ok: %d tests in %d shards" % (len(ids), a.shards))
        return 0

    if a.index is None or not 0 <= a.index < a.shards:
        p.error("--index must be in [0, --shards)")
    chosen = select(tests, a.shards, a.index)
    print("shard %d/%d: %d of %d tests" % (a.index, a.shards, len(chosen), len(ids)),
          file=sys.stderr)
    suite = unittest.TestSuite(chosen)
    result = unittest.TextTestRunner(verbosity=2 if a.verbose else 1).run(suite)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main())
