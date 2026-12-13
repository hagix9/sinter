"""Tests of acceptance_seal.py (P6A-M01): a run is adopted only through a seal that verifies."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
TOOL = os.path.join(HERE, "acceptance_seal.py")
RUN = "20261213T000000Z-123"


def tool(*a):
    p = subprocess.run([sys.executable, "-I", TOOL] + list(a), capture_output=True, text=True)
    return p.returncode, p.stdout


class Seal(unittest.TestCase):
    def setUp(self):
        self.base = tempfile.mkdtemp(prefix="seal-")
        self.addCleanup(shutil.rmtree, self.base, True)
        self.d = os.path.join(self.base, "runs", RUN)
        os.makedirs(self.d)

    def put(self, n, body):
        with open(os.path.join(self.d, n), "w", encoding="utf-8") as h:
            h.write(body)

    def records(self, verdict="ALL-PASS", code=0, orig=0, json_body=None):
        self.put("accept-summary.tsv", "rocky9\tfull\tt\t1\t0\tPASS-NATIVE\tok\n")
        self.put("not-started.tsv", "")
        self.put("summary.out", "TARGET rocky9 PASS x\nACCEPTANCE-SUMMARY %s pass=6/6 json=saved\n" % verdict)
        self.put("acceptance-summary.json", json_body if json_body is not None else
                 json.dumps({"verdict": verdict, "exit": code, "orchestrator_rc": orig}))
        self.put("orchestrator-exit.txt", "run=%s original_rc=%d\nrun=%s final_rc=%d\n" % (RUN, orig, RUN, code))
        self.put("orchestrator.log", "2026-12-13T00:00:00Z start\nACCEPTANCE-SUMMARY %s pass=6/6 json=saved\n"
                 "2026-12-13T00:00:01Z ORCHESTRATOR-EXIT original_rc=%d exit=%d run=%s\n" % (verdict, orig, code, RUN))
        self.put("rocky9-20261213T000000Z-1.sums-check", "./driver.log: OK\n")

    def write(self, code=0, orig=0):
        return tool("write", "--run-dir", self.d, "--run", RUN, "--exit", str(code), "--original-rc", str(orig))

    def verify(self, *extra):
        return tool("verify", "--run-dir", self.d, "--run", RUN, *extra)

    def test_consistent_run_is_sealed_and_verifies(self):
        for verdict, code in (("ALL-PASS", 0), ("FAIL", 1), ("PARTIAL-PASS", 2), ("INDETERMINATE", 3), ("NOT-RUN", 4)):
            with self.subTest(verdict):
                self.setUp(); self.records(verdict, code)
                rc, out = self.write(code)
                self.assertEqual(rc, 0, out); self.assertIn("SEALED", out)
                rc, out = self.verify()
                self.assertEqual(rc, 0, out); self.assertIn("verdict=%s exit=%d" % (verdict, code), out)
                rc, out = self.verify("--require-verdict", "ALL-PASS")
                self.assertEqual(rc, 0 if code == 0 else 3, out)

    def test_no_seal_is_never_adopted(self):
        self.records()                                      # an ALL-PASS JSON alone
        rc, out = self.verify("--require-verdict", "ALL-PASS")
        self.assertEqual(rc, 3, out); self.assertIn("no seal", out)

    def test_write_refuses_records_that_disagree(self):
        cases = {
            "JSON verdict": dict(json_body=json.dumps({"verdict": "PARTIAL-PASS", "exit": 0, "orchestrator_rc": 0})),
            "JSON exit": dict(json_body=json.dumps({"verdict": "ALL-PASS", "exit": 3, "orchestrator_rc": 0})),
            "JSON exit as bool": dict(json_body=json.dumps({"verdict": "ALL-PASS", "exit": False, "orchestrator_rc": 0})),
            "JSON broken": dict(json_body='{"verdict": "ALL-PASS"'),
            "JSON not object": dict(json_body="[]"),
        }
        for name, kw in cases.items():
            with self.subTest(name):
                self.setUp(); self.records(**kw)
                rc, out = self.write(0)
                self.assertEqual(rc, 3, out)
                self.assertFalse(os.path.exists(os.path.join(self.d, "RESULT-SEAL.json")))
        for name, (f, body) in {
            "exit record says another code": ("orchestrator-exit.txt", "run=%s original_rc=0\nrun=%s final_rc=3\n" % (RUN, RUN)),
            "exit record has no final line": ("orchestrator-exit.txt", "run=%s original_rc=0\n" % RUN),
            "exit record of another run": ("orchestrator-exit.txt", "run=x original_rc=0\nrun=x final_rc=0\n"),
            "log has no exit line": ("orchestrator.log", "2026-12-13T00:00:00Z start\n"),
            "log exit line not last": ("orchestrator.log", "t ORCHESTRATOR-EXIT original_rc=0 exit=0 run=%s\nmore\n" % RUN),
            "log exit line says 3": ("orchestrator.log", "t ORCHESTRATOR-EXIT original_rc=0 exit=3 run=%s\n" % RUN),
            "two summary lines": ("summary.out", "ACCEPTANCE-SUMMARY ALL-PASS json=saved\nACCEPTANCE-SUMMARY ALL-PASS json=saved\n"),
            "summary not saved": ("summary.out", "ACCEPTANCE-SUMMARY ALL-PASS pass=6/6 json=failed\n"),
        }.items():
            with self.subTest(name):
                self.setUp(); self.records(); self.put(f, body)
                rc, out = self.write(0)
                self.assertEqual(rc, 3, name + ": " + out)
        with self.subTest("stdout says 0, the records say 3"):
            self.setUp(); self.records("INDETERMINATE", 3)
            self.assertEqual(self.write(0)[0], 3)

    def test_write_refuses_missing_extra_and_odd_files(self):
        for name, act in {
            "missing log": lambda: os.unlink(os.path.join(self.d, "orchestrator.log")),
            "extra file": lambda: self.put("notes.txt", "x"),
            "leftover temporary": lambda: self.put(".acceptance-summary.json.tmp-1", "x"),
            "symlink": lambda: os.symlink("/etc/hosts", os.path.join(self.d, "x.sums-check")),
            "subdirectory": lambda: os.mkdir(os.path.join(self.d, "sub")),
        }.items():
            with self.subTest(name):
                self.setUp(); self.records(); act()
                self.assertEqual(self.write(0)[0], 3, name)

    def test_seal_is_never_overwritten(self):
        self.records(); self.assertEqual(self.write(0)[0], 0)
        before = open(os.path.join(self.d, "RESULT-SEAL.json")).read()
        rc, out = self.write(0)
        self.assertEqual(rc, 3, out); self.assertIn("already exists", out)
        self.assertEqual(open(os.path.join(self.d, "RESULT-SEAL.json")).read(), before)

    def test_change_after_the_seal_is_refused(self):
        for name, act in {
            "JSON edited": lambda: self.put("acceptance-summary.json", json.dumps({"verdict": "ALL-PASS", "exit": 0, "orchestrator_rc": 0}) + " "),
            "row appended": lambda: open(os.path.join(self.d, "accept-summary.tsv"), "a").write("x\n"),
            "exit record edited": lambda: self.put("orchestrator-exit.txt", "run=%s original_rc=0\nrun=%s final_rc=0\n\n" % (RUN, RUN)),
            "file added": lambda: self.put("alma9-x.sums-check", "x"),
            "file removed": lambda: os.unlink(os.path.join(self.d, "rocky9-20261213T000000Z-1.sums-check")),
            "seal verdict edited": lambda: self._edit_seal(verdict="PARTIAL-PASS", exit=2),
            "seal digest edited": lambda: self._edit_seal(files=dict(self._seal()["files"], **{"summary.out": "0" * 64})),
            "seal field added": lambda: self._edit_seal(extra=1),
            "seal schema": lambda: self._edit_seal(schema="acceptance-seal/0"),
            "seal broken": lambda: self.put("RESULT-SEAL.json", "{"),
        }.items():
            with self.subTest(name):
                self.setUp(); self.records(); self.assertEqual(self.write(0)[0], 0)
                act()
                rc, out = self.verify()
                self.assertEqual(rc, 3, name + ": " + out)

    def test_seal_of_another_run_is_refused(self):
        self.records(); self.assertEqual(self.write(0)[0], 0)
        other = os.path.join(self.base, "runs", "later-run")
        shutil.copytree(self.d, other)                      # an earlier ALL-PASS copied into a later run
        p = subprocess.run([sys.executable, "-I", TOOL, "verify", "--run-dir", other, "--run", "later-run"],
                           capture_output=True, text=True)
        self.assertEqual(p.returncode, 3, p.stdout)
        p = subprocess.run([sys.executable, "-I", TOOL, "verify", "--run-dir", other, "--run", RUN],
                           capture_output=True, text=True)
        self.assertEqual(p.returncode, 3, p.stdout)          # the directory is not runs/<RUN>

    def test_usage(self):
        self.assertEqual(tool()[0], 64)
        self.assertEqual(tool("verify", "--run-dir", self.d)[0], 64)
        self.records()
        self.assertEqual(tool("write", "--run-dir", self.d, "--run", RUN, "--exit", "x", "--original-rc", "0")[0], 3)
        self.assertEqual(tool("write", "--run-dir", self.d, "--run", RUN, "--exit", "7", "--original-rc", "0")[0], 3)
        self.assertEqual(tool("verify", "--run-dir", self.d, "--run", "../x")[0], 3)

    def _seal(self):
        return json.load(open(os.path.join(self.d, "RESULT-SEAL.json")))

    def _edit_seal(self, **kw):
        s = self._seal(); s.update(kw)
        self.put("RESULT-SEAL.json", json.dumps(s))


if __name__ == "__main__":
    unittest.main(verbosity=2)
