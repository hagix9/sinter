"""PRECONDITION_MISSING is a formal reason for a run that did not happen; it is never a PASS
(docs/design/v1.22.0/v1-acceptance-plan.md §2). Every place that turns a run into a result is
covered: the raw log verifier, the per-check classes, the collector, the published manifest,
the applicability table and the release gate ledger.

Run: python3 -m unittest discover -s release/tests
"""
import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import test_check_acceptance_manifest as tcam  # noqa: E402  (fixtures; its tests are not collected here)
import test_check_gate_plan as tcgp  # noqa: E402

HARNESS = os.path.join(os.path.dirname(HERE), "acceptance-harness")
IDS_PATH = os.path.join(HARNESS, "expected-check-ids.txt")
MISSING = "== acceptance precondition MISSING attr:/usr/bin/getfattr\n"
WORD = "PRECONDITION_MISSING"
setUpModule, tearDownModule = tcam.setUpModule, tcam.tearDownModule   # its fixture repository


def ids():
    with open(IDS_PATH, encoding="utf-8") as f:
        return f.read().split()


def full_log(extra=""):
    """Every check ok, and the stop line as well: the most favourable contradiction there is."""
    return "== acceptance start 2026-12-23T00:00:00Z label=rocky9\n" + extra + "".join("== check %s ok\n" % c for c in ids())


def tool(name, *args, **env):
    return subprocess.run([sys.executable, "-I", os.path.join(HARNESS, name)] + list(args), capture_output=True, text=True, timeout=60,
                          env=dict(os.environ, **env))


class Runs(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory(prefix="precondition-"); self.addCleanup(t.cleanup); self.d = t.name

    def put(self, name, text):
        p = os.path.join(self.d, name)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", encoding="utf-8") as f:
            f.write(text)
        return p

    def test_the_verifier_never_passes_such_a_log(self):
        table, prof = os.path.join(HARNESS, "applicability.json"), os.path.join(HARNESS, "compat-profiles.json")
        for log, rc in ((full_log(MISSING), "0"), (full_log(MISSING), "94"), (full_log(), "94")):
            raw = self.put("raw.log", log)
            for more in ([], [table, "rocky9"], [table, "alma9", prof, "compat-alma"]):
                p = tool("raw-verdict.py", raw, IDS_PATH, "2026-12-22T00:00:00Z", rc, *more)
                self.assertEqual((p.returncode, p.stdout.strip()), (1, WORD), (rc, more))

    def test_no_check_is_classed_as_passed_or_not_applicable(self):
        raw = self.put("raw.log", full_log(MISSING)); out = os.path.join(self.d, "r.json")
        for ex in ("native", "emulated"):
            p = tool("classify-results.py", raw, IDS_PATH, WORD, self.put("e.txt", "execution=%s\neligible=yes\n" % ex), out)
            self.assertEqual(p.returncode, 0, p.stderr)
            with open(out) as f:
                r = json.load(f)
            self.assertEqual((r["run_class"], r["counts"]), ("INFRA_FAILURE", {"INFRA_FAILURE": len(ids())}))

    def test_the_collector_accepts_no_such_run(self):
        self.put("runs/r1/run.json", json.dumps({"run_id": "r1", "label": "rocky9", "verdict": WORD}))
        self.put("runs/r1/raw.log", full_log(MISSING))
        p = tool("collect-evidence.py", self.d, SINTER_RC_COMMIT="a" * 40, SINTER_EXP_ART="b" * 64,)
        text = p.stdout + p.stderr
        self.assertIn("rocky9: run r1 verdict=%s" % WORD, text)
        self.assertIn("rocky9: no accepted PASS evidence", text)
        self.assertIn("overall verdict: NO-GO", text)

    def test_it_is_no_applicability_reason(self):
        doc = {"schema": "sinter-acceptance-applicability/1", "entries": [
            {"check": "v122-target-dep-notice", "reason": WORD, "targets": ["rocky9"], "proof": MISSING.strip()}]}
        log = full_log().replace("== check v122-target-dep-notice ok", "== check v122-target-dep-notice NOT_APPLICABLE " + WORD)
        p = tool("raw-verdict.py", self.put("raw.log", log), IDS_PATH, "2026-12-22T00:00:00Z", "0", self.put("t.json", json.dumps(doc)), "rocky9")
        self.assertEqual(p.returncode, 1); self.assertNotIn("PASS", p.stdout)


class Manifest(tcam.Base):
    def test_the_published_manifest_cannot_carry_it(self):
        def target(d):
            d["targets"][0]["verdict"] = WORD
        self.assertReject(self.check(target), "verdict: must be PASS")

        def whole(d):
            d["verdict"] = WORD
        self.assertReject(self.check(whole), "$.verdict: must be GO")

        def both(d):
            target(d); d["verdict"] = "NO-GO"
        self.assertReject(self.check(both))


class Ledger(tcgp.GatePlan):
    """The release gate ledger: its row stays open and says that the gate was not run."""

    def ledger(self, status):
        return tcgp.HEADER + self.row("PG-0000-01", self.fr_status(), "feature-report-sha256:" + self.digest) + self.row("PG-0000-02", status) \
            + self.row("PG-0000-03", "PASS")

    def test_a_row_that_names_it_is_open_whatever_else_it_says(self):
        for status in (WORD, "PASS (%s on one target)" % WORD, "NOT_APPLICABLE (%s)" % WORD, "NOT-RUN " + WORD, "PASS " + WORD):
            for stage in ("rc", "publication"):
                rc, out = self.run_check(self.ledger(status), stage)
                self.assertEqual(rc, 1, out)
                self.assertRegex(out, r"NOT-RUN PG-0000-02 .*%s, the gate was not run; this never counts as PASS or NOT_APPLICABLE" % WORD)
        self.assertEqual(self.run_check(self.ledger("PASS"), "publication")[0], 0)

    def test_only_the_owner_closes_it_and_it_is_still_shown_as_not_run(self):
        rc, out = self.run_check(self.ledger("OWNER_ACCEPTED (%s)" % WORD), "publication")
        self.assertEqual(rc, 0, out)
        self.assertIn("OK PG-0000-02 (row PG-0000-02): OWNER_ACCEPTED (not run: %s)" % WORD, out)

    def test_not_due_yet(self):
        text = self.ledger("PASS").replace(self.row("PG-0000-03", "PASS"), self.row("PG-0000-03", WORD))
        self.assertEqual(self.run_check(text, "rc")[0], 0)
        self.assertEqual(self.run_check(text, "publication")[0], 1)


# only the fixtures of the parent classes, not their tests a second time
for _c, _p in ((Ledger, tcgp.GatePlan), (Manifest, tcam.Base)):
    for _n in dir(_p):
        if _n.startswith("test"):
            setattr(_c, _n, None)
del _c, _p


if __name__ == "__main__":
    unittest.main()
