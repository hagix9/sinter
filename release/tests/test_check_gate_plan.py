"""release/check_gate_plan.py (v1.19.0 V19-REL-13): every planned gate has a
row in the release gate ledger, rows due at the stage are closed, the
measured-environment gate is bound to the feature report of the tree, and the
runbook still names the gates it must.

Run: python3 -m unittest discover -s release/tests
"""
import hashlib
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
REPO = os.path.dirname(REL)
sys.path.insert(0, REL)
import check_gate_plan as cgp  # noqa: E402
import feature_platform_report as fpr  # noqa: E402

PLAN = {"schema": "sinter-planned-gates/1", "release": "0.0.0", "about": "synthetic",
        "gates": [
            {"id": "PG-0000-01", "title": "measured environments", "before": "rc", "kind": "feature-report",
             "runbook": "release/feature_platform_report.py", "sources": ["SYNTH-1"]},
            {"id": "PG-0000-02", "title": "something before the RC", "before": "rc", "kind": "record",
             "sources": ["SYNTH-2"]},
            {"id": "PG-0000-03", "title": "something before publication", "before": "publication", "kind": "record",
             "sources": ["SYNTH-3"]}]}

HEADER = "| ID | Gate | Source | 状態 | Order |\n|---|---|---|---|---|\n"


def digest(repo=REPO):
    r = fpr.build(repo, "linux-x86_64")
    return hashlib.sha256((json.dumps(r, indent=2, sort_keys=True) + "\n").encode()).hexdigest(), r["flags"]


class GatePlan(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="gate-plan-test-")
        self.plan = os.path.join(self.tmp, "plan.json")
        self.write_plan(PLAN)
        self.digest, self.flags = digest()

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def write_plan(self, plan):
        with open(self.plan, "w", encoding="utf-8") as f:
            json.dump(plan, f)

    def run_check(self, ledger_text, stage, repo=REPO):
        p = os.path.join(self.tmp, "gates-%d.md" % len(os.listdir(self.tmp)))
        with open(p, "w", encoding="utf-8") as f:
            f.write(ledger_text)
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = cgp.main(["--repo", repo, "--plan", self.plan, "--ledger", p, "--stage", stage])
        return rc, out.getvalue() + err.getvalue()

    def row(self, gid, status, extra=""):
        return "| %s | gate | %s | %s | - |\n" % (gid, extra or "plan", status)

    def fr_status(self):
        # the closing status the tree's report allows
        return "OWNER_ACCEPTED" if self.flags else "PASS"

    def test_the_repository_plan_is_valid_and_its_runbook_texts_exist(self):
        plan = cgp.load_plan(os.path.join(REL, "planned-gates.json"))
        with open(os.path.join(REPO, "RELEASE.md"), encoding="utf-8") as f:
            text = f.read()
        for g in plan["gates"]:
            if g.get("runbook"):
                self.assertIn(g["runbook"], text, g["id"])
        self.assertIn("feature-report", [g["kind"] for g in plan["gates"]])

    def test_a_missing_gate_fails_at_every_stage(self):
        # the v1.18.0 failure: a planned gate never reached the ledger
        ledger = HEADER + self.row("PG-0000-01", self.fr_status(), "feature-report-sha256:" + self.digest) \
            + self.row("PG-0000-03", "未実施")
        for stage in ("rc", "publication"):
            rc, out = self.run_check(ledger, stage)
            self.assertEqual(rc, 1, out)
            self.assertIn("MISSING PG-0000-02", out)

    def test_stages(self):
        ledger = HEADER + self.row("PG-0000-01", self.fr_status(), "feature-report-sha256:" + self.digest) \
            + self.row("PG-0000-02", "PASS (log abc)") + self.row("PG-0000-03", "未実施")
        rc, out = self.run_check(ledger, "rc")
        self.assertEqual(rc, 0, out)
        self.assertIn("PRESENT PG-0000-03", out)
        rc, out = self.run_check(ledger, "publication")
        self.assertEqual(rc, 1, out)
        self.assertIn("OPEN PG-0000-03", out)
        rc, out = self.run_check(ledger.replace("| 未実施 |", "| NOT_APPLICABLE (Owner decision X) |"), "publication")
        self.assertEqual(rc, 0, out)

    def test_a_gate_due_before_the_rc_must_be_closed_at_the_rc(self):
        ledger = HEADER + self.row("PG-0000-01", self.fr_status(), "feature-report-sha256:" + self.digest) \
            + self.row("PG-0000-02", "pending PASS later") + self.row("PG-0000-03", "open")
        rc, out = self.run_check(ledger, "rc")
        self.assertEqual(rc, 1, out)
        self.assertIn("OPEN PG-0000-02", out)

    def test_an_existing_row_may_cover_a_gate_by_citing_it_but_only_once(self):
        base = self.row("PG-0000-01", self.fr_status(), "feature-report-sha256:" + self.digest) \
            + self.row("PG-0000-03", "PASS")
        rc, out = self.run_check(HEADER + base + self.row("RG-07", "PASS", "RELEASE.md 3-4, covers PG-0000-02"), "publication")
        self.assertEqual(rc, 0, out)
        self.assertIn("OK PG-0000-02 (row RG-07)", out)
        # a longer id that only starts with the gate id does not cover it
        rc, out = self.run_check(HEADER + base + self.row("RG-07", "PASS", "see PG-0000-021"), "publication")
        self.assertIn("MISSING PG-0000-02", out)
        rc, out = self.run_check(HEADER + base + self.row("RG-07", "PASS", "PG-0000-02")
                                 + self.row("RG-08", "PASS", "PG-0000-02"), "publication")
        self.assertEqual(rc, 1, out)
        self.assertIn("AMBIGUOUS PG-0000-02", out)

    def test_the_feature_report_gate_is_bound_to_the_report_of_the_tree(self):
        rest = self.row("PG-0000-02", "PASS") + self.row("PG-0000-03", "PASS")
        # no digest, a wrong digest, two digests
        for extra in ("reviewed", "feature-report-sha256:" + "0" * 64,
                      "feature-report-sha256:%s feature-report-sha256:%s" % (self.digest, "1" * 64)):
            rc, out = self.run_check(HEADER + self.row("PG-0000-01", "OWNER_ACCEPTED", extra) + rest, "rc")
            self.assertEqual(rc, 1, out)
            self.assertIn("STALE PG-0000-01", out)
            self.assertIn(self.digest, out)
        rc, out = self.run_check(HEADER + self.row("PG-0000-01", "OWNER_ACCEPTED", "feature-report-sha256:" + self.digest)
                                 + rest, "rc")
        self.assertEqual(rc, 0, out)

    def make_tree(self, flagged, runbook=True, widen=False):
        """A minimal tree with the feature report inputs; flagged: no x86_64 entry in COLLECT_MEASURED;
        widen: one more COLLECT_MEASURED entry (another allow-list, so another report)."""
        repo = os.path.join(self.tmp, "repo-%d" % len(os.listdir(self.tmp)))
        for rel in ("README.md", "src/collect.rs", "src/accounts.rs", "src/discover.rs", "RELEASE.md"):
            os.makedirs(os.path.dirname(os.path.join(repo, rel)), exist_ok=True)
            shutil.copy(os.path.join(REPO, rel), os.path.join(repo, rel))
        shutil.copytree(os.path.join(REPO, "plugins/first-party/profiles"), os.path.join(repo, "plugins/first-party/profiles"))
        if flagged:
            p = os.path.join(repo, "src/collect.rs")
            with open(p, encoding="utf-8") as f:
                text = f.read()
            with open(p, "w", encoding="utf-8") as f:
                f.write(text.replace('"x86_64"', '"aarch64"'))
        if widen:
            p = os.path.join(repo, "src/collect.rs")
            with open(p, encoding="utf-8") as f:
                text = f.read()
            anchor = "COLLECT_MEASURED: &[(&str, &str, &str)] = &["
            self.assertEqual(text.count(anchor), 1)
            with open(p, "w", encoding="utf-8") as f:
                f.write(text.replace(anchor, anchor + '("ubuntu", "24", "aarch64"), '))
        if not runbook:
            with open(os.path.join(repo, "RELEASE.md"), "w", encoding="utf-8") as f:
                f.write("# runbook without the report step\n")
        return repo

    def test_flags_need_an_owner_acceptance(self):
        repo = self.make_tree(flagged=True)
        d, flags = digest(repo)
        self.assertTrue(flags)
        rest = self.row("PG-0000-02", "PASS") + self.row("PG-0000-03", "PASS")
        rc, out = self.run_check(HEADER + self.row("PG-0000-01", "PASS", "feature-report-sha256:" + d) + rest, "rc", repo)
        self.assertEqual(rc, 1, out)
        self.assertIn("FLAGGED PG-0000-01", out)
        rc, out = self.run_check(HEADER + self.row("PG-0000-01", "OWNER_ACCEPTED", "feature-report-sha256:" + d) + rest,
                                 "rc", repo)
        self.assertEqual(rc, 0, out)
        # the digest follows the allow-lists: a review of another list does not close this one
        other = self.make_tree(flagged=True, widen=True)
        d2 = digest(other)[0]
        self.assertNotEqual(d, d2)
        rc, out = self.run_check(HEADER + self.row("PG-0000-01", "OWNER_ACCEPTED", "feature-report-sha256:" + d) + rest,
                                 "rc", other)
        self.assertEqual(rc, 1, out)
        self.assertIn("STALE PG-0000-01", out)

    def test_the_runbook_must_keep_the_step(self):
        repo = self.make_tree(flagged=False, runbook=False)
        d, flags = digest(repo)
        ledger = HEADER + self.row("PG-0000-01", "OWNER_ACCEPTED" if flags else "PASS", "feature-report-sha256:" + d) \
            + self.row("PG-0000-02", "PASS") + self.row("PG-0000-03", "PASS")
        rc, out = self.run_check(ledger, "publication", repo)
        self.assertEqual(rc, 1, out)
        self.assertIn("RUNBOOK PG-0000-01", out)

    def test_unreadable_inputs_stop(self):
        ok = HEADER + self.row("PG-0000-01", "PASS") + self.row("PG-0000-02", "PASS") + self.row("PG-0000-03", "PASS")
        rc, out = self.run_check("# no table here\n", "rc")
        self.assertEqual(rc, 2, out)
        rc, out = self.run_check("| ID | Gate |\n|---|---|\n| PG-0000-01 | x |\n", "rc")  # no status column
        self.assertEqual(rc, 2, out)
        rc, out = self.run_check(HEADER + "| PG-0000-01 | short row |\n", "rc")
        self.assertEqual(rc, 2, out)
        for bad in (dict(PLAN, schema="other"), dict(PLAN, gates=[]),
                    dict(PLAN, gates=PLAN["gates"] + [PLAN["gates"][0]]),
                    dict(PLAN, gates=[dict(PLAN["gates"][1], before="later")]),
                    dict(PLAN, gates=[dict(PLAN["gates"][1], id="X-1")]),
                    dict(PLAN, gates=[dict(PLAN["gates"][1], sources=[])])):
            self.write_plan(bad)
            rc, out = self.run_check(ok, "rc")
            self.assertEqual(rc, 2, out)
        self.write_plan(PLAN)
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            self.assertEqual(cgp.main(["--plan", self.plan, "--ledger", os.path.join(self.tmp, "absent.md"), "--stage", "rc"]), 2)
            self.assertEqual(cgp.main(["--plan", self.plan, "--ledger", os.path.join(self.tmp, "absent.md")]), 2)

    def test_print_plan_names_the_digest(self):
        out = io.StringIO()
        with redirect_stdout(out):
            rc = cgp.main(["--repo", REPO, "--print-plan"])
        self.assertEqual(rc, 0)
        self.assertIn("feature-report-sha256:" + self.digest, out.getvalue())
        for g in cgp.load_plan(os.path.join(REL, "planned-gates.json"))["gates"]:  # every gate of this release's plan
            self.assertRegex(out.getvalue(), r"(?m)^%s  before %s " % (g["id"], g["before"]))


if __name__ == "__main__":
    unittest.main()
