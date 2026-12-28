"""release/run_unittest_shard.py --record / --verify-records (v1.18.0,
docs/design/v1.18.0/release-hardening.md §4, V117-L28): coverage is proved
from execution records of one commit and one complete shard set; tests not
run, run twice or failed, and skips outside release/expected-skips.txt fail.

Run: python3 -m unittest discover -s release/tests
"""
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

HERE = os.path.dirname(os.path.abspath(__file__))
REL = os.path.dirname(HERE)
sys.path.insert(0, REL)
import run_unittest_shard as rus  # noqa: E402

C1, C2 = "a" * 40, "b" * 40
IDS = ["m.A.test_1", "m.A.test_2", "m.B.test_3", "m.B.test_4"]


class Records(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="rus-")
        self.addCleanup(shutil.rmtree, self.d, True)

    def rec(self, index, tests, shards=2, commit=C1, discovered=len(IDS), name=None):
        path = os.path.join(self.d, name or "shard%d.json" % index)
        with open(path, "w", encoding="utf-8") as f:
            json.dump({"schema": rus.RECORD_SCHEMA, "commit": commit, "shards": shards, "index": index,
                       "discovered": discovered,
                       "tests": {t: {"outcome": o, "seconds": 0.1} for t, o in tests.items()}}, f)
        return path

    def skips(self, text):
        path = os.path.join(self.d, "skips.txt")
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
        return path

    def verify(self, paths, **kw):
        kw.setdefault("expect_shards", 2)
        kw.setdefault("expect_commit", C1)
        return rus.verify_records(IDS, paths, **kw)

    def good(self):
        return [self.rec(0, {"m.A.test_1": "pass", "m.A.test_2": "pass"}),
                self.rec(1, {"m.B.test_3": "pass", "m.B.test_4": "pass"})]

    def fails(self, rc_lines, needle):
        rc, lines = rc_lines
        self.assertEqual(rc, 1, lines)
        self.assertTrue(any(needle in l for l in lines if l.startswith("FAIL")), (needle, lines))

    def test_complete_set_passes(self):
        rc, lines = self.verify(self.good(), here_commit=C1)
        self.assertEqual(rc, 0, lines)
        self.assertIn("coverage: 4 discovered, 4 ran, 0 missing, 0 duplicate, 0 extra, 0 failed, "
                      "0 skipped (0 expected, 0 unexpected)", lines[-1])

    def test_not_run(self):
        p = [self.rec(0, {"m.A.test_1": "pass"}), self.rec(1, {"m.B.test_3": "pass", "m.B.test_4": "pass"})]
        self.fails(self.verify(p), "not run: m.A.test_2")

    def test_ran_twice(self):
        p = [self.rec(0, {"m.A.test_1": "pass", "m.A.test_2": "pass", "m.B.test_3": "pass"}),
             self.rec(1, {"m.B.test_3": "pass", "m.B.test_4": "pass"})]
        self.fails(self.verify(p), "ran twice: m.B.test_3")

    def test_failure_and_error(self):
        p = [self.rec(0, {"m.A.test_1": "fail", "m.A.test_2": "error"}),
             self.rec(1, {"m.B.test_3": "unexpected-success", "m.B.test_4": "pass"})]
        rc, lines = self.verify(p)
        self.assertEqual(rc, 1)
        for n in ("fail: m.A.test_1", "error: m.A.test_2", "unexpected-success: m.B.test_3"):
            self.assertTrue(any(n in l for l in lines), (n, lines))

    def test_extra_test(self):
        p = self.good() + []
        p[1] = self.rec(1, {"m.B.test_3": "pass", "m.B.test_4": "pass", "m.C.test_9": "pass"})
        self.fails(self.verify(p), "ran but not in the suite: m.C.test_9")

    def test_unexpected_and_expected_skip(self):
        p = [self.rec(0, {"m.A.test_1": "skip", "m.A.test_2": "pass"}),
             self.rec(1, {"m.B.test_3": "skip", "m.B.test_4": "pass"})]
        self.fails(self.verify(p), "unexpected skip: m.A.test_1")
        sk = self.skips("# comment\nm.A.test_1 needs a real binary\nm.B.test_3 needs a real binary\n")
        rc, lines = self.verify(p, skips_path=sk)
        self.assertEqual(rc, 0, lines)
        self.assertIn("skip (expected: needs a real binary): m.A.test_1", lines)
        # a listed test may pass on another host
        rc, lines = self.verify(self.good(), skips_path=sk)
        self.assertEqual(rc, 0, lines)

    def test_stale_or_bad_skip_list(self):
        sk = self.skips("m.Z.test_gone removed long ago\n")
        self.fails(self.verify(self.good(), skips_path=sk), "stale entry")
        with self.assertRaises(ValueError):
            self.verify(self.good(), skips_path=self.skips("m.A.test_1\n"))
        with self.assertRaises(ValueError):
            self.verify(self.good(), skips_path=self.skips("m.A.test_1 r\nm.A.test_1 r\n"))

    def test_missing_record_file(self):
        p = self.good()
        os.remove(p[1])
        self.fails(self.verify(p), "record missing")

    def test_wrong_commit_or_mixed_commits(self):
        self.fails(self.verify(self.good(), expect_commit=C2), "expected %s" % C2)
        p = [self.rec(0, {"m.A.test_1": "pass", "m.A.test_2": "pass"}),
             self.rec(1, {"m.B.test_3": "pass", "m.B.test_4": "pass"}, commit=C2)]
        self.fails(self.verify(p, expect_commit=None), "different commits")
        self.fails(self.verify(self.good(), here_commit=C2), "this checkout is %s" % C2)

    def test_shard_set_must_be_exactly_0_to_n_minus_1(self):
        p = [self.rec(0, {"m.A.test_1": "pass", "m.A.test_2": "pass"}),
             self.rec(0, {"m.B.test_3": "pass", "m.B.test_4": "pass"}, name="again.json")]
        self.fails(self.verify(p), "not exactly 0..1")
        p = [self.rec(0, {t: "pass" for t in IDS}, shards=3)]
        self.fails(self.verify(p), "expected 2")
        p = [self.rec(0, {"m.A.test_1": "pass", "m.A.test_2": "pass"}),
             self.rec(1, {"m.B.test_3": "pass", "m.B.test_4": "pass"}, shards=3)]
        self.fails(self.verify(p), "different shard counts")

    def test_twelve_shards_sort_numerically(self):
        # audit L-1: indices 10 and 11 sort after 9, not after 1
        ids = ["m.T.test_%02d" % i for i in range(12)]
        p = [self.rec(i, {ids[i]: "pass"}, shards=12, discovered=12) for i in range(12)]
        rc, lines = rus.verify_records(ids, p, expect_shards=12, expect_commit=C1)
        self.assertEqual(rc, 0, lines)

    def test_malformed_metadata_is_a_named_failure(self):
        # audit L-1: a None commit next to a string one must not raise TypeError
        p = [self.rec(0, {"m.A.test_1": "pass", "m.A.test_2": "pass"}),
             self.rec(1, {"m.B.test_3": "pass", "m.B.test_4": "pass"}, commit=None)]
        self.fails(self.verify(p, expect_commit=None), "malformed record metadata: commit None")
        self.fails(self.verify(p), "malformed record metadata")
        for kw, needle in (({"commit": ""}, "commit ''"), ({"shards": "2"}, "shards '2'"),
                           ({"shards": True}, "shards True"), ({"shards": 0}, "shards 0"),
                           ({"discovered": None}, "discovered None")):
            p = [self.rec(0, {"m.A.test_1": "pass", "m.A.test_2": "pass"}),
                 self.rec(1, {"m.B.test_3": "pass", "m.B.test_4": "pass"}, **kw)]
            self.fails(self.verify(p), needle)
        p = [self.rec(0, {"m.A.test_1": "pass", "m.A.test_2": "pass"}),
             self.rec("1", {"m.B.test_3": "pass", "m.B.test_4": "pass"}, name="s1.json")]
        self.fails(self.verify(p), "index '1'")

    def test_discovery_size_mismatch(self):
        p = [self.rec(0, {"m.A.test_1": "pass", "m.A.test_2": "pass"}, discovered=5),
             self.rec(1, {"m.B.test_3": "pass", "m.B.test_4": "pass"})]
        self.fails(self.verify(p), "discovered 5 tests")

    def test_old_format(self):
        old = os.path.join(self.d, "old.json")
        with open(old, "w", encoding="utf-8") as f:
            json.dump({t: {"outcome": "pass", "seconds": 0.0} for t in IDS}, f)
        rc, lines = rus.verify_records(IDS, [old])
        self.assertEqual(rc, 0, lines)
        self.assertTrue(any(l.startswith("WARN") for l in lines))
        self.fails(rus.verify_records(IDS, [old], expect_commit=C1), "old-format")

    def test_unknown_schema_and_bad_record(self):
        bad = os.path.join(self.d, "bad.json")
        with open(bad, "w", encoding="utf-8") as f:
            json.dump({"schema": "x/9", "tests": {}}, f)
        with self.assertRaises(ValueError):
            rus.verify_records(IDS, [bad])
        with open(bad, "w", encoding="utf-8") as f:
            json.dump({"m.A.test_1": "pass"}, f)
        with self.assertRaises(ValueError):
            rus.verify_records(IDS, [bad])

    def test_command_line_usage(self):
        p = rus.build_parser()
        a = p.parse_args(["--verify-records", "a", "b", "--expect-shards", "2", "--expect-commit", C1,
                          "--expected-skips", "s"])
        self.assertEqual(a.expect_shards, 2)
        err = io.StringIO()
        with redirect_stderr(err), redirect_stdout(io.StringIO()):
            with self.assertRaises(SystemExit) as cm:
                rus.main(["--shards", "4", "--index", "0", "--expect-commit", C1])
        self.assertEqual(cm.exception.code, 2)
        with redirect_stderr(err), redirect_stdout(io.StringIO()):
            with self.assertRaises(SystemExit):
                rus.main(["--shards", "4", "--check"])  # the option removed in 5b5b5f7 (V117-L25)

    def test_the_committed_skip_list_names_real_tests(self):
        expected = rus.load_expected_skips(rus.DEFAULT_EXPECTED_SKIPS)
        ids = {t.id() for t in rus.discover()}
        self.assertTrue(expected)
        self.assertEqual(sorted(set(expected) - ids), [])


class ReasonsAtOnce(unittest.TestCase):
    def test_the_reason_is_written_before_the_next_test_runs(self):
        out, seen = io.StringIO(), []

        class T(unittest.TestCase):
            def test_1_fails(self):
                self.fail("reason-one")

            def test_2_raises(self):
                seen.append(out.getvalue())
                raise OSError("reason-two")

            def test_3_subtest(self):
                seen.append(out.getvalue())
                with self.subTest(n=7):
                    self.fail("reason-three")

            def test_4_passes(self):
                seen.append(out.getvalue())

        suite = unittest.TestSuite(T(n) for n in ("test_1_fails", "test_2_raises", "test_3_subtest", "test_4_passes"))
        res = unittest.TextTestRunner(stream=out, resultclass=rus._Recorder).run(suite)
        for text, reason in zip(seen, ("reason-one", "reason-two", "reason-three")):
            self.assertIn(reason, text)
        self.assertEqual((len(res.failures), len(res.errors)), (2, 1))
        self.assertEqual([r["outcome"] for r in res.records.values()], ["fail", "error", "fail", "pass"])


if __name__ == "__main__":
    unittest.main()
