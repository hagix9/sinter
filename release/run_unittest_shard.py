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
    run_unittest_shard.py --shards N --plan [--times F]  # show the split (proves nothing)
    run_unittest_shard.py --verify-records R1 R2 ... [--expect-shards N]
        [--expect-commit SHA] [--expected-skips FILE]    # union == suite?

`--record R` writes, as JSON (schema sinter-unittest-shard-record/2), the
commit, the shard count and index, the number of discovered tests and the id,
duration and outcome of every test the shard actually ran.
`--verify-records` then proves, from what ran rather than from the selection
logic, that the records are one complete set (same commit and shard count,
indices exactly 0..N-1, the commit of this checkout and of --expect-commit)
and that every discovered test ran exactly once: it reports and fails on
tests not run, tests run twice, tests not in the suite, failures, and skips
that the expected-skips file does not list (an id with a reason; a listed
test may also pass, since skips depend on the host). A missing record file
fails. Nothing is skipped or filtered by this tool.
Exit codes: 0 ok; 1 a test failed or the records do not prove coverage;
2 usage error or unreadable input.
"""

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
TESTS = os.path.join(HERE, "tests")
DEFAULT_EXPECTED_SKIPS = os.path.join(HERE, "expected-skips.txt")
RECORD_SCHEMA = "sinter-unittest-shard-record/2"
SUCCESS = ("pass", "skip", "expected-failure")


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

    def _show(self, test, err):
        # unittest prints the reasons only at the end of the run; a run that is
        # stopped before would lose them.
        self.stream.write("\nNOT PASSED %s\n%s\n" % (test.id(), self._exc_info_to_string(err, test)))
        self.stream.flush()

    def addSuccess(self, test):
        super().addSuccess(test)
        self._done(test, "pass")

    def addFailure(self, test, err):
        super().addFailure(test, err)
        self._show(test, err)
        self._done(test, "fail")

    def addError(self, test, err):
        super().addError(test, err)
        self._show(test, err)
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
            self._show(subtest, err)
            self._done(test, "fail")


def _load_times(path):
    if not path:
        return {}
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    return {k: float(v) for k, v in data.items()}


def head_commit():
    """The commit of this checkout, or None when git cannot tell."""
    try:
        p = subprocess.run(["git", "-C", HERE, "rev-parse", "HEAD"], capture_output=True, text=True)
    except OSError:
        return None
    out = p.stdout.strip()
    return out if p.returncode == 0 and re.fullmatch(r"[0-9a-f]{40,64}", out) else None


def load_expected_skips(path):
    """{test id: reason}. One line per test: `<id> <reason>`; # starts a comment.
    An entry without a reason is an error."""
    out = {}
    with open(path, encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split(None, 1)
            if len(parts) != 2 or not parts[1].strip():
                raise ValueError("%s:%d: an expected skip needs a test id and a reason" % (path, n))
            if parts[0] in out:
                raise ValueError("%s:%d: %s listed twice" % (path, n, parts[0]))
            out[parts[0]] = parts[1].strip()
    return out


def read_record(path):
    """(metadata or None for the old id -> outcome format, {test id: record})."""
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    if not isinstance(data, dict):
        raise ValueError("%s: not a JSON object" % path)
    if data.get("schema") == RECORD_SCHEMA:
        meta = {k: data.get(k) for k in ("commit", "shards", "index", "discovered")}
        tests = data.get("tests")
        if not isinstance(tests, dict):
            raise ValueError("%s: no tests object" % path)
    elif "schema" in data:
        raise ValueError("%s: unknown record schema %r" % (path, data.get("schema")))
    else:
        meta, tests = None, data
    for tid, rec in tests.items():
        if not isinstance(rec, dict) or not isinstance(rec.get("outcome"), str):
            raise ValueError("%s: bad record for %s" % (path, tid))
    return meta, tests


def verify_records(ids, paths, expect_shards=None, expect_commit=None, skips_path=None, here_commit=None):
    """(exit code, report lines). Report lines starting with "FAIL" are failures."""
    lines, fail = [], False

    def bad(msg):
        nonlocal fail
        fail = True
        lines.append("FAIL " + msg)

    metas, ran, dup = [], {}, []
    for path in paths:
        if not os.path.isfile(path):
            bad("record missing: %s" % path)
            continue
        meta, tests = read_record(path)
        metas.append((path, meta))
        for tid, rec in tests.items():
            if tid in ran:
                dup.append(tid)
            ran[tid] = rec
    old = [p for p, m in metas if m is None]
    for p in old:
        lines.append("WARN %s: old record format (no commit, shard count or index); accepted for one release" % p)
    new = []
    for p, m in metas:
        if m is None:
            continue
        # metadata types first, so a malformed record is a named FAIL, never a traceback
        def is_int(v):
            return isinstance(v, int) and not isinstance(v, bool)
        problems = []
        if not isinstance(m["commit"], str) or not m["commit"]:
            problems.append("commit %r is not a non-empty string" % (m["commit"],))
        if not is_int(m["shards"]) or m["shards"] < 1:
            problems.append("shards %r is not a positive integer" % (m["shards"],))
        if not is_int(m["index"]) or m["index"] < 0:
            problems.append("index %r is not a non-negative integer" % (m["index"],))
        if not is_int(m["discovered"]) or m["discovered"] < 0:
            problems.append("discovered %r is not a non-negative integer" % (m["discovered"],))
        if problems:
            bad("%s: malformed record metadata: %s" % (p, "; ".join(problems)))
        else:
            new.append((p, m))
    if old and (expect_commit or expect_shards is not None):
        bad("old-format record(s) cannot prove the commit or the shard set: %s" % ", ".join(old))
    commits = sorted({m["commit"] for _, m in new})
    shard_counts = sorted({m["shards"] for _, m in new})
    if len(commits) > 1:
        bad("records name different commits: %s" % ", ".join(map(str, commits)))
    if len(shard_counts) > 1:
        bad("records name different shard counts: %s" % ", ".join(map(str, shard_counts)))
    if new and len(shard_counts) == 1:
        n = shard_counts[0]
        if expect_shards is not None and n != expect_shards:
            bad("records are for %s shards, expected %d" % (n, expect_shards))
        idx = sorted(m["index"] for _, m in new)
        if idx != list(range(n)) or len(new) != n:
            bad("shard indices %s are not exactly 0..%d" % (idx, n - 1))
        for p, m in new:
            if m["discovered"] != len(ids):
                bad("%s: the shard discovered %s tests, this checkout %d" % (p, m["discovered"], len(ids)))
    if expect_shards is not None and len(paths) != expect_shards:
        bad("%d record file(s) given, expected %d" % (len(paths), expect_shards))
    if len(commits) == 1:
        c = commits[0]
        if expect_commit and c != expect_commit:
            bad("records are for commit %s, expected %s" % (c, expect_commit))
        if here_commit and c != here_commit:
            bad("records are for commit %s but this checkout is %s (the suite is re-discovered here)" % (c, here_commit))
    expected = {}
    if skips_path:
        expected = load_expected_skips(skips_path)
        for tid in sorted(set(expected) - set(ids)):
            bad("expected skip not in the suite (stale entry): %s" % tid)
    missing = sorted(set(ids) - set(ran))
    extra = sorted(set(ran) - set(ids))
    failed = sorted(t for t, r in ran.items() if r["outcome"] not in SUCCESS)
    skipped = sorted(t for t, r in ran.items() if r["outcome"] == "skip")
    unexpected_skips = [t for t in skipped if t not in expected]
    for t in sorted(set(dup)):
        bad("ran twice: %s" % t)
    for t in missing:
        bad("not run: %s" % t)
    for t in extra:
        bad("ran but not in the suite: %s" % t)
    for t in failed:
        bad("%s: %s" % (ran[t]["outcome"], t))
    for t in skipped:
        if t in expected:
            lines.append("skip (expected: %s): %s" % (expected[t], t))
        else:
            bad("unexpected skip: %s" % t)
    lines.append("coverage: %d discovered, %d ran, %d missing, %d duplicate, %d extra, %d failed, "
                 "%d skipped (%d expected, %d unexpected)"
                 % (len(ids), len(ran), len(missing), len(set(dup)), len(extra), len(failed), len(skipped),
                    len(skipped) - len(unexpected_skips), len(unexpected_skips)))
    return (1 if fail else 0), lines


def build_parser():
    p = argparse.ArgumentParser(prog="run_unittest_shard.py", description=__doc__.splitlines()[0])
    p.add_argument("--shards", type=int, default=1)
    p.add_argument("--index", type=int)
    p.add_argument("--times", help="JSON file: test id -> seconds")
    p.add_argument("--record", help="write the tests this shard ran, with commit, shards and index (JSON)")
    p.add_argument("--list", action="store_true")
    p.add_argument("--plan", action="store_true")
    p.add_argument("--verify-records", nargs="+", metavar="RECORD")
    p.add_argument("--expect-shards", type=int, help="--verify-records: the shard count the records must form")
    p.add_argument("--expect-commit", help="--verify-records: the commit every record must name")
    p.add_argument("--expected-skips", default=None,
                   help="--verify-records: skips allowed, one `<id> <reason>` per line "
                        "(default: release/expected-skips.txt)")
    p.add_argument("-v", "--verbose", action="store_true")
    return p


def main(argv=None):
    # Shards run concurrently in one checkout. No process may write
    # __pycache__ into the tree (tests check that the harness directory holds
    # exactly its listed files), so bytecode writing is off for this
    # interpreter and every Python it starts.
    sys.dont_write_bytecode = True
    os.environ["PYTHONDONTWRITEBYTECODE"] = "1"
    p = build_parser()
    a = p.parse_args(argv)
    if a.shards < 1:
        p.error("--shards must be >= 1")
    if a.expect_shards is not None and a.expect_shards < 1:
        p.error("--expect-shards must be >= 1")
    if (a.expect_shards is not None or a.expect_commit or a.expected_skips) and not a.verify_records:
        p.error("--expect-shards, --expect-commit and --expected-skips go with --verify-records")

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
        skips = a.expected_skips
        if skips is None and os.path.isfile(DEFAULT_EXPECTED_SKIPS):
            skips = DEFAULT_EXPECTED_SKIPS
        try:
            rc, lines = verify_records(ids, a.verify_records, a.expect_shards, a.expect_commit, skips,
                                       here_commit=head_commit())
        except (OSError, ValueError) as e:
            print("cannot verify the records: %s" % e, file=sys.stderr)
            return 2
        for line in lines:
            print(line, file=sys.stderr if line.startswith("FAIL") else sys.stdout)
        return rc

    if a.index is None or not 0 <= a.index < a.shards:
        p.error("--index must be in [0, --shards)")
    chosen = select(tests, a.shards, a.index, times)
    print("shard %d/%d: %d of %d tests" % (a.index, a.shards, len(chosen), len(ids)), file=sys.stderr)
    runner = unittest.TextTestRunner(verbosity=2 if a.verbose else 1, resultclass=_Recorder)
    result = runner.run(unittest.TestSuite(chosen))
    if a.record:
        record = {"schema": RECORD_SCHEMA, "commit": head_commit(), "shards": a.shards, "index": a.index,
                  "discovered": len(ids), "tests": result.records}
        with open(a.record, "w", encoding="utf-8") as f:
            json.dump(record, f, indent=1, sort_keys=True)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main())
