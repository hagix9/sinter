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

    def run_tool(self, results, not_started="", expected=SIX, na=(), marker=False, orch_rc=None):
        with open(self.res, "w") as h:
            h.write("".join(results))
        with open(self.ns, "w") as h:
            h.write(not_started)
        if marker:
            open(self.marker, "w").close()
        self.n = getattr(self, "n", 0) + 1
        js = os.path.join(self.d, "summary-%d.json" % self.n)
        cmd = [sys.executable, "-I", TOOL, "--expected", expected, "--results", self.res, "--not-started", self.ns,
               "--recovery-marker", self.marker, "--json", js] + [x for n in na for x in ("--na", n)] + (
               ["--orchestrator-rc", str(orch_rc)] if orch_rc is not None else [])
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

    # v1.18.1 P2-L01: a damaged not-started file is not a normal "not run" state
    def test_not_started_file_is_checked(self):
        cases = [
            ("duplicate label", "rocky10\tHOST_BUSY\nrocky10\tHOST_BUSY_AFTER_LOCK\n"),
            ("missing reason", "rocky10\t\n"),
            ("no reason column", "rocky10\n"),
            ("extra column", "rocky10\tHOST_BUSY\tx\n"),
            ("no label", "\tHOST_BUSY\n"),
            ("unexpected label", "debian13\tHOST_BUSY\n"),
        ]
        for label, ns in cases:
            with self.subTest(label):
                rc, out, js = self.run_tool([row("rocky9")], ns)
                self.assertEqual(rc, 3, out)
                self.assertIn("ACCEPTANCE-SUMMARY INDETERMINATE", out)
                self.assertNotIn("PARTIAL-PASS", out)
        rc, out, js = self.run_tool([row("rocky9")], "rocky10\tHOST_BUSY\n")
        self.assertEqual(rc, 2, out)
        self.assertEqual(js["input_problems"], [])
        self.assertEqual(js["targets"]["rocky10"], {"status": "NOT-RUN", "detail": "HOST_BUSY"})

    # v1.18.1 P2-M01: the orchestrator's own exit status is recorded and reconciled with the rows
    def test_orchestrator_exit_status_is_reconciled(self):
        six = [row(lb) for lb in SIX.split(",")]
        cases = [  # rows, not-started, orchestrator rc, expected exit, verdict
            (six, "", 0, 0, "ALL-PASS"),
            ([row("rocky9")], "", 0, 2, "PARTIAL-PASS"),
            ([], "", 0, 4, "NOT-RUN"),
            ([row("rocky9"), row("rocky10", rc="1", final="FAIL")], "", 1, 1, "FAIL"),
            ([row("rocky9")], "rocky10\tHOST_BUSY\n", 4, 2, "PARTIAL-PASS"),
            ([], "rocky9\tHOST_BUSY\n", 4, 4, "NOT-RUN"),
            # abnormal ends: rows that passed are not enough
            (six, "", 130, 3, "INDETERMINATE"),
            (six, "", 143, 3, "INDETERMINATE"),
            ([row("rocky9")], "", 127, 3, "INDETERMINATE"),
            (six, "", 3, 3, "INDETERMINATE"),
            (six, "", 1, 3, "INDETERMINATE"),
            (six, "", 4, 3, "INDETERMINATE"),
            ([row("rocky9")], "", 1, 3, "INDETERMINATE"),
            ([row("rocky9")], "", 2, 3, "INDETERMINATE"),
            # a FAIL stays a FAIL whatever the status
            ([row("rocky9", final="FAIL")], "", 0, 1, "FAIL"),
            ([row("rocky9", final="FAIL")], "", 143, 1, "FAIL"),
        ]
        for res, ns, orc, want_rc, verdict in cases:
            with self.subTest(orc=orc, verdict=verdict, n=len(res)):
                rc, out, js = self.run_tool(res, ns, orch_rc=orc)
                self.assertEqual(rc, want_rc, out)
                self.assertIn("ACCEPTANCE-SUMMARY %s " % verdict, out)
                self.assertIn("orchestrator_rc=%d json=saved" % orc, out)
                self.assertEqual((js["verdict"], js["exit"], js["orchestrator_rc"]), (verdict, want_rc, orc))
                if verdict == "INDETERMINATE":
                    self.assertTrue(js["reconcile"])
                    self.assertIn("RECONCILE", out)
        for bad in ("-1", "x", "256", ""):
            with self.subTest(bad=bad):
                p = subprocess.run([sys.executable, "-I", TOOL, "--expected", "rocky9", "--results", self.res,
                                    "--orchestrator-rc", bad], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
                self.assertEqual(p.returncode, 64, p.stdout)

    # v1.18.1 P2-L02: the summary line comes only after the JSON is saved
    def test_json_failure_is_indeterminate_and_leaves_no_partial_file(self):
        with open(self.res, "w") as h:
            h.write("".join(row(lb) for lb in SIX.split(",")))
        cases = [("no such directory", os.path.join(self.d, "absent", "s.json")),
                 ("existing file", os.path.join(self.d, "keep.json"))]
        open(cases[1][1], "w").write("earlier\n")
        for label, js in cases:
            with self.subTest(label):
                p = subprocess.run([sys.executable, "-I", TOOL, "--expected", SIX, "--results", self.res, "--json", js],
                                   stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
                self.assertEqual(p.returncode, 3, p.stdout)
                lines = [l for l in p.stdout.splitlines() if l.startswith("ACCEPTANCE-SUMMARY")]
                self.assertEqual(len(lines), 1, p.stdout)
                self.assertIn("ACCEPTANCE-SUMMARY INDETERMINATE ", lines[0])
                self.assertTrue(lines[0].endswith("json=failed"), lines[0])
                self.assertNotIn("ALL-PASS", p.stdout)
                self.assertIn("JSON-ERROR", p.stdout)
        self.assertEqual(open(cases[1][1]).read(), "earlier\n")
        self.assertEqual([f for f in os.listdir(self.d) if ".tmp-" in f], [])
        # read-only directory: the temporary file cannot be created
        ro = os.path.join(self.d, "ro"); os.mkdir(ro); os.chmod(ro, 0o555)
        self.addCleanup(os.chmod, ro, 0o755)
        if os.access(ro, os.W_OK):
            self.skipTest("running with privileges that ignore directory modes")
        p = subprocess.run([sys.executable, "-I", TOOL, "--expected", SIX, "--results", self.res, "--json",
                            os.path.join(ro, "s.json")], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        self.assertEqual(p.returncode, 3, p.stdout)
        self.assertEqual(os.listdir(ro), [])

    def test_saved_json_matches_the_summary_line(self):
        rc, out, js = self.run_tool([row("rocky9")])
        self.assertEqual(rc, 2)
        self.assertTrue(out.splitlines()[-1].endswith("json=saved"), out)
        self.assertEqual(js["verdict"], "PARTIAL-PASS")


if __name__ == "__main__":
    unittest.main()
