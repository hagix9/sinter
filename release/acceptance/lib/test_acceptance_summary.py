"""acceptance_summary.py (v1.18.1 L-89-1): the overall verdict comes from the
per-target rows; a partial run is never ALL-PASS, and failed, not-run, N/A,
interrupted or inconsistent targets keep their own status and exit code.

Run: python3 -m unittest discover -s release/acceptance/lib
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
TOOL = os.path.join(HERE, "acceptance_summary.py")
SIX = "rocky9,rocky10,alma9,alma10,ubuntu2604,ubuntu2404"


def row(lb, rc="0", final="PASS-NATIVE", sums="ok", extra=None):
    cols = [lb, "full", "2026-12-13T00:00:00Z", "600", rc, final, sums]
    return "\t".join(cols[:extra] if extra else cols) + "\n"


class Summary(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="accsum-")
        self.addCleanup(shutil.rmtree, self.d)
        self.res = os.path.join(self.d, "accept-summary.tsv")
        self.ns = os.path.join(self.d, "not-started.tsv")
        self.marker = os.path.join(self.d, "ORCH_RECOVERY_NEEDED")

    def run_tool(self, results, not_started="", expected=SIX, na=(), marker=False):
        with open(self.res, "w") as h:
            h.write("".join(results))
        with open(self.ns, "w") as h:
            h.write(not_started)
        if marker:
            open(self.marker, "w").close()
        self.n = getattr(self, "n", 0) + 1
        js = os.path.join(self.d, "summary-%d.json" % self.n)
        cmd = [sys.executable, "-I", TOOL, "--expected", expected, "--results", self.res, "--not-started", self.ns,
               "--recovery-marker", self.marker, "--json", js] + [x for n in na for x in ("--na", n)]
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        data = json.load(open(js)) if os.path.exists(js) else None
        return p.returncode, p.stdout, data

    def test_all_six_pass(self):
        rc, out, js = self.run_tool([row(lb) for lb in SIX.split(",")])
        self.assertEqual(rc, 0, out)
        self.assertIn("ACCEPTANCE-SUMMARY ALL-PASS pass=6/6", out)
        self.assertEqual(js["verdict"], "ALL-PASS")
        self.assertEqual(js["exit"], 0)

    def test_partial_run_is_not_all_pass(self):
        rc, out, js = self.run_tool([row("rocky9")])
        self.assertEqual(rc, 2, out)
        self.assertIn("ACCEPTANCE-SUMMARY PARTIAL-PASS pass=1/6", out)
        self.assertNotIn("ALL-PASS", out)
        self.assertEqual(js["counts"]["NOT-RUN"], 5)
        self.assertEqual(js["targets"]["rocky10"]["status"], "NOT-RUN")

    def test_failure(self):
        for res in ([row("rocky9"), row("rocky10", rc="1", final="FAIL")],
                    [row("rocky9"), row("rocky10", sums="FAILED")]):
            with self.subTest(res=res):
                rc, out, js = self.run_tool(res)
                self.assertEqual(rc, 1, out)
                self.assertIn("ACCEPTANCE-SUMMARY FAIL", out)
                self.assertEqual(js["targets"]["rocky10"]["status"], "FAIL")

    def test_not_run_and_host_busy(self):
        rc, out, js = self.run_tool([], "rocky9\tHOST_BUSY\n")
        self.assertEqual(rc, 4, out)
        self.assertIn("ACCEPTANCE-SUMMARY NOT-RUN pass=0/6", out)
        self.assertEqual(js["targets"]["rocky9"]["detail"], "HOST_BUSY")
        rc, out, _ = self.run_tool([row("rocky9")], "rocky10\tHOST_BUSY_AFTER_LOCK\n")
        self.assertEqual(rc, 2, out)

    def test_not_applicable_targets(self):
        exp = SIX + ",rhel9,rhel10"
        na = ["rhel9=no subscription path (Owner exception)", "rhel10=no subscription path (Owner exception)"]
        rc, out, js = self.run_tool([row(lb) for lb in SIX.split(",")], expected=exp, na=na)
        self.assertEqual(rc, 0, out)
        self.assertIn("pass=6/6", out)
        self.assertEqual(js["counts"]["N/A"], 2)
        # N/A never counts as PASS, and without a reason it is indeterminate
        rc, out, _ = self.run_tool([row("rocky9")], expected="rocky9,rhel9", na=["rhel9="])
        self.assertEqual(rc, 3, out)
        # a target declared N/A that also ran is inconsistent
        rc, out, _ = self.run_tool([row("rocky9"), row("rhel9")], expected="rocky9,rhel9", na=["rhel9=x"])
        self.assertEqual(rc, 3, out)

    def test_interrupted_or_inconsistent_is_indeterminate(self):
        cases = [
            ("recovery marker", [row(lb) for lb in SIX.split(",")], "", True),
            ("driver ended without a final", [row("rocky9", rc="3", final="none")], "", False),
            ("rc 0 without PASS-NATIVE", [row("rocky9", final="PASS-EMULATED")], "", False),
            ("PASS-NATIVE with a nonzero rc", [row("rocky9", rc="1")], "", False),
            ("old six-column row (no sums)", [row("rocky9", extra=6)], "", False),
            ("sums unknown", [row("rocky9", sums="")], "", False),
            ("two rows for one target", [row("rocky9"), row("rocky9")], "", False),
            ("row and not-started", [row("rocky9")], "rocky9\tHOST_BUSY\n", False),
            ("unexpected label", [row(lb) for lb in SIX.split(",")] + [row("debian13")], "", False),
        ]
        for label, res, ns, marker in cases:
            with self.subTest(label):
                if os.path.exists(self.marker):
                    os.unlink(self.marker)
                rc, out, js = self.run_tool(res, ns, marker=marker)
                self.assertEqual(rc, 3, out)
                self.assertIn("ACCEPTANCE-SUMMARY INDETERMINATE", out)
                self.assertNotIn("ALL-PASS", out)

    def test_failure_outranks_indeterminate(self):
        rc, out, _ = self.run_tool([row("rocky9", final="FAIL"), row("rocky10", extra=6)])
        self.assertEqual(rc, 1, out)

    def test_usage(self):
        p = subprocess.run([sys.executable, "-I", TOOL, "--expected", "a,a", "--results", self.res],
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        self.assertEqual(p.returncode, 64)
        p = subprocess.run([sys.executable, "-I", TOOL], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        self.assertEqual(p.returncode, 64)

    def test_existing_json_is_not_overwritten(self):
        js = os.path.join(self.d, "keep.json")
        with open(js, "w") as h:
            h.write("earlier\n")
        with open(self.res, "w") as h:
            h.write(row("rocky9"))
        p = subprocess.run([sys.executable, "-I", TOOL, "--expected", "rocky9", "--results", self.res, "--json", js],
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        self.assertEqual(p.returncode, 3, p.stdout)
        self.assertEqual(open(js).read(), "earlier\n")

    def test_missing_results_file_is_not_run(self):
        p = subprocess.run([sys.executable, "-I", TOOL, "--expected", "rocky9", "--results",
                            os.path.join(self.d, "absent.tsv")], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        self.assertEqual(p.returncode, 4, p.stdout)


if __name__ == "__main__":
    unittest.main()
