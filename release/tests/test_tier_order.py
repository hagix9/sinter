"""release/tier_order.py: the tier decision comes before the build (RELEASE.md step 2; V117-L21, repeated in
v1.21.0 where the build and the acceptance ran before the Owner had approved the tier).

* pre-build writes BUILD-START.json only when the step-2 tier record (with recorded_at) exists and the
  Owner's approval names it, its tier, scope and targets; anything missing, malformed or out of order is
  refused (exit 1) and nothing is written;
* verify reads the order back: record <= approval <= builder start, the build start names the record, the
  approval and the RC commit, and the accepted scope is never lower than the approved tier;
* an Owner exception covers the order only, never a build start of another record or commit, and the
  verdict says that it was an exception.

Synthetic records only. Run: python3 -m unittest discover -s release/tests
"""
import datetime
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
TOOL = os.path.join(os.path.dirname(HERE), "tier_order.py")
RC = "a" * 40
TARGETS = ["ubuntu2404", "ubuntu2604", "rocky9", "rocky10", "rhel9", "rhel10", "alma9", "alma10"]


def H(b):
    return hashlib.sha256(b).hexdigest()


def ago(minutes):
    t = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=minutes)
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


class Case(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="tier-order-")

    def tearDown(self):
        shutil.rmtree(self.d)

    def put(self, name, doc):
        p = os.path.join(self.d, name)
        data = doc if isinstance(doc, bytes) else (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode()
        with open(p, "wb") as f:
            f.write(data)
        return p, H(data)

    def record(self, tier="R", scope="representative", recorded_at=None, **kw):
        doc = {"schema": "sinter-tier-assessment/1", "tier": tier, "acceptance_scope": scope,
               "required_targets": TARGETS, "recorded_at": recorded_at or ago(120)}
        doc.update(kw)
        if recorded_at is KeyError:
            del doc["recorded_at"]
        for k in [k for k, v in kw.items() if v is KeyError]:
            del doc[k]
        return self.put("TIER_ASSESSMENT.json", doc)

    def approval(self, rec_sha, tier="R", scope="representative", approved_at=None, **kw):
        doc = {"schema": "sinter-tier-approval/1", "tier_record_sha256": rec_sha, "tier": tier,
               "acceptance_scope": scope, "required_targets": TARGETS, "approved_at": approved_at or ago(60),
               "approved_by": "Owner", "owner_statement_ref": "SYNTHETIC-OWNER-STATEMENT-1"}
        doc.update(kw)
        for k in [k for k, v in kw.items() if v is KeyError]:
            del doc[k]
        return self.put("TIER-APPROVAL.json", doc)

    def run_tool(self, *argv):
        p = subprocess.run([sys.executable, "-I", TOOL, *argv], capture_output=True, text=True)
        return p.returncode, p.stdout + p.stderr

    def pre_build(self, rec, appr, out=None, rc=RC):
        out = out or os.path.join(self.d, "BUILD-START.json")
        return self.run_tool("pre-build", "--tier-record", rec, "--tier-approval", appr, "--rc-commit", rc, "--out", out)

    def verify(self, rec, start, appr=None, *extra):
        argv = ["verify", "--tier-record", rec, "--build-start", start, "--rc-commit", RC]
        if appr:
            argv += ["--tier-approval", appr]
        return self.run_tool(*argv, *extra)


class PreBuild(Case):
    def test_the_builder_may_start_after_the_approved_record(self):
        rec, rs = self.record()
        appr, aps = self.approval(rs)
        rc, out = self.pre_build(rec, appr)
        self.assertEqual(rc, 0, out)
        self.assertIn("verdict PRE_BUILD_OK", out)
        self.assertIn(f"TIER_RECORD_SHA256={rs}", out)
        with open(os.path.join(self.d, "BUILD-START.json"), "rb") as f:
            start = json.loads(f.read())
        self.assertEqual((start["schema"], start["rc_commit"], start["tier_record_sha256"], start["tier_approval_sha256"],
                          start["tier"], start["acceptance_scope"]),
                         ("sinter-build-start/1", RC, rs, aps, "R", "representative"))
        with open(appr) as f:
            self.assertGreaterEqual(start["started_at"], json.loads(f.read())["approved_at"])
        # and verify accepts what pre-build wrote
        rc, out = self.verify(rec, os.path.join(self.d, "BUILD-START.json"), appr)
        self.assertEqual(rc, 0, out)
        self.assertIn("verdict ORDER_OK", out)

    def test_refusals_write_nothing(self):
        rec, rs = self.record()
        cases = {
            "no approval file": lambda: (rec, os.path.join(self.d, "missing.json")),
            "approval of another record": lambda: (rec, self.approval("0" * 64)[0]),
            "approval of another tier": lambda: (rec, self.approval(rs, tier="F", scope="full")[0]),
            "approval with other targets": lambda: (rec, self.approval(rs, required_targets=TARGETS[:4])[0]),
            "approval not by the Owner": lambda: (rec, self.approval(rs, approved_by="agent")[0]),
            "approval without the Owner's statement": lambda: (rec, self.approval(rs, owner_statement_ref=" ")[0]),
            "approval older than the record": lambda: (rec, self.approval(rs, approved_at=ago(180))[0]),
            "approval in the future": lambda: (rec, self.approval(rs, approved_at=ago(-30))[0]),
            "approval time not UTC": lambda: (rec, self.approval(rs, approved_at="2026-12-21T10:00:00+09:00")[0]),
            "approval of another schema": lambda: (rec, self.approval(rs, schema="sinter-tier-approval/0")[0]),
            "record without recorded_at (before v1.22.0)": lambda: self._rec_and_appr(recorded_at=KeyError),
            "record of another schema": lambda: self._rec_and_appr(schema="sinter-tier-assessment/0"),
            "record whose tier and scope disagree": lambda: self._rec_and_appr(tier="P"),
            "record without targets": lambda: self._rec_and_appr(required_targets=[]),
            "record in the future": lambda: self._rec_and_appr(recorded_at=ago(-30)),
            "record with a duplicated key": lambda: self._dup(),
            "record that is not JSON": lambda: (self.put("TIER_ASSESSMENT.json", b"tier F\n")[0], self.approval(rs)[0]),
        }
        for name, make in cases.items():
            with self.subTest(name):
                r, a = make()
                out_path = os.path.join(self.d, "BUILD-START.json")
                rc, out = self.pre_build(r, a, out_path)
                self.assertEqual(rc, 1, out)
                self.assertIn("verdict TIER_ORDER_REFUSED", out)
                self.assertFalse(os.path.exists(out_path), name)

    def _rec_and_appr(self, **kw):
        tier = kw.get("tier", "R")
        rec, rs = self.record(**kw)
        recorded = kw.get("recorded_at")
        appr_at = ago(-31) if isinstance(recorded, str) and recorded > ago(0) else None
        return rec, self.approval(rs, tier=tier, approved_at=appr_at)[0]

    def _dup(self):
        raw = (b'{"schema": "sinter-tier-assessment/1", "tier": "F", "tier": "R", "acceptance_scope": "representative", '
               b'"required_targets": ["rocky9"], "recorded_at": "' + ago(120).encode() + b'"}\n')
        rec, rs = self.put("TIER_ASSESSMENT.json", raw)
        return rec, self.approval(rs)[0]

    def test_a_build_start_is_never_overwritten_and_the_commit_is_full(self):
        rec, rs = self.record()
        appr, _ = self.approval(rs)
        out_path = os.path.join(self.d, "BUILD-START.json")
        with open(out_path, "w") as f:
            f.write("earlier\n")
        self.assertEqual(self.pre_build(rec, appr, out_path)[0], 1)
        with open(out_path) as f:
            self.assertEqual(f.read(), "earlier\n")
        self.assertEqual(self.pre_build(rec, appr, os.path.join(self.d, "x.json"), rc="abc123")[0], 1)
        self.assertEqual(self.run_tool("pre-build", "--tier-record", rec)[0], 64)
        self.assertEqual(self.run_tool()[0], 64)


class Verify(Case):
    """The order read back at step 13 (fixed synthetic times)."""

    def setUp(self):
        super().setUp()
        self.rec, self.rs = self.record(recorded_at="2026-01-01T10:00:00Z")
        self.appr, self.aps = self.approval(self.rs, approved_at="2026-01-01T11:00:00Z")

    def start(self, **kw):
        doc = {"schema": "sinter-build-start/1", "rc_commit": RC, "started_at": "2026-01-01T12:00:00Z",
               "tier_record_sha256": self.rs, "tier_approval_sha256": self.aps, "tier": "R",
               "acceptance_scope": "representative"}
        doc.update(kw)
        return self.put("BUILD-START.json", doc)[0]

    def exception(self, **kw):
        doc = {"schema": "sinter-tier-order-exception/1", "tier_record_sha256": self.rs,
               "build_started_at": "2026-01-01T12:00:00Z", "reason": "SYNTHETIC: approved after the build",
               "owner_statement_ref": "SYNTHETIC-OWNER-STATEMENT-2", "decided_at": "2026-01-02T09:00:00Z"}
        doc.update(kw)
        return self.put("EXCEPTION.json", doc)[0]

    def test_the_kept_order_passes(self):
        rc, out = self.verify(self.rec, self.start(), self.appr)
        self.assertEqual(rc, 0, out)
        self.assertIn("verdict ORDER_OK", out)
        for scope in ("full", "representative"):
            self.assertEqual(self.verify(self.rec, self.start(), self.appr, "--manifest-scope", scope)[0], 0)

    def test_the_v1210_order_is_refused(self):
        # v1.21.0: tier record 14:37, build 14:37, no Owner approval before the build
        cases = {
            "no approval at all": (self.start(), None),
            "approval after the build start": (self.start(tier_approval_sha256=None),
                                               self.approval(self.rs, approved_at="2026-01-01T13:00:00Z")[0]),
            "record after the build start": (self.start(started_at="2026-01-01T09:00:00Z"), self.appr),
            "build start names no approval": (self.start(tier_approval_sha256=None), self.appr),
        }
        for name, (start, appr) in cases.items():
            with self.subTest(name):
                rc, out = self.verify(self.rec, start, appr)
                self.assertEqual(rc, 1, out)
                self.assertIn("verdict TIER_ORDER_REFUSED", out)
                self.assertNotIn("ORDER_OK", out)

    def test_integrity_and_scope_are_refused(self):
        cases = {
            "another tier record": self.start(tier_record_sha256="1" * 64),
            "another commit": self.start(rc_commit="b" * 40),
            "another tier": self.start(tier="F", acceptance_scope="full"),
            "another schema": self.start(schema="sinter-build-start/0"),
            "no start time": self.start(started_at=None),
        }
        for name, start in cases.items():
            with self.subTest(name):
                self.assertEqual(self.verify(self.rec, start, self.appr)[0], 1)
        rc, out = self.verify(self.rec, self.start(), self.appr, "--manifest-scope", "patch")
        self.assertEqual(rc, 1, out)
        self.assertIn("never lowered", out)
        # v1.23.0: an approved target may not be missing from the manifest; an added one is fine
        every = ",".join(TARGETS)
        self.assertEqual(self.verify(self.rec, self.start(), self.appr, "--manifest-targets", every)[0], 0)
        rc, out = self.verify(self.rec, self.start(), self.appr, "--manifest-targets", ",".join(TARGETS[:-1]))
        self.assertEqual(rc, 1, out)
        self.assertIn(TARGETS[-1], out)

    def test_an_owner_exception_covers_the_order_only(self):
        start = self.start()
        late, _ = self.approval(self.rs, approved_at="2026-01-01T13:00:00Z")
        self.assertEqual(self.verify(self.rec, start, late)[0], 1)
        rc, out = self.verify(self.rec, start, late, "--owner-exception", self.exception())
        self.assertEqual(rc, 0, out)
        self.assertIn("verdict ORDER_EXCEPTION_OWNER", out)
        self.assertNotIn("ORDER_OK", out)
        # the exception must name this record and this build start, and say why and by whose statement
        for kw in ({"tier_record_sha256": "2" * 64}, {"build_started_at": "2026-01-01T12:00:01Z"}, {"reason": ""},
                   {"owner_statement_ref": None}, {"decided_at": "yesterday"}, {"schema": "x"}):
            with self.subTest(kw=kw):
                self.assertEqual(self.verify(self.rec, start, late, "--owner-exception", self.exception(**kw))[0], 1)
        # never a build start of another record or commit, never a lower scope
        for bad in (self.start(rc_commit="b" * 40), self.start(tier_record_sha256="1" * 64)):
            self.assertEqual(self.verify(self.rec, bad, late, "--owner-exception", self.exception())[0], 1)
        self.assertEqual(self.verify(self.rec, start, late, "--owner-exception", self.exception(),
                                     "--manifest-scope", "patch")[0], 1)


if __name__ == "__main__":
    unittest.main()
