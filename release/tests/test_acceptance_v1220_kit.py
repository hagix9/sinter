"""Stand-in tests for the v1.22.0 Phase 2-D kit changes taken over from V0
(docs/design/v1.22.0/v1-acceptance-plan.md §3.1):

- K1: the `pkg-prep` block of target-prep.sh refreshes the APT package lists
  once before anything is installed (Sinter never runs apt-get update) and
  installs `attr` when it is missing; a failed refresh or a still missing
  getfattr stops the preparation (exit 8 / exit 3), an environment failure.
- K2: the `acc-precondition` block of acceptance-target.sh stops the run
  before any check when /usr/bin/getfattr is missing (exit 94, one line naming
  it); raw-verdict.py reports PRECONDITION_MISSING, which classify-results.py
  counts as an infrastructure failure, never as a product FAIL.

The blocks are extracted between their BEGIN/END markers exactly as written
and run against fake tools in a temporary directory; only their root line is
replaced. All data is synthetic; nothing touches the host.

Run: python3 -m unittest discover -s release/tests
"""
import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
RELEASE = os.path.dirname(HERE)
HARNESS = os.path.join(RELEASE, "acceptance-harness")
PREP = os.path.join(HARNESS, "target-prep.sh")
TARGET = os.path.join(HARNESS, "acceptance-target.sh")
RAW_VERDICT = os.path.join(HARNESS, "raw-verdict.py")
CLASSIFY = os.path.join(HARNESS, "classify-results.py")
IDS_PATH = os.path.join(HARNESS, "expected-check-ids.txt")


def block(path, name):
    text = open(path, encoding="utf-8").read()
    m = re.search(r"^# BEGIN %s\n(.*?)^# END %s\n" % (re.escape(name), re.escape(name)), text, re.S | re.M)
    assert m, name
    return m.group(1)


FAKE_PKG = r'''#!/usr/bin/env python3
"""apt-get / dnf stand-in: logs its argv; FAKE_UPDATE_RC is the exit of
`apt-get update`; an install of attr creates <FAKE_ROOT>/usr/bin/getfattr
unless FAKE_ATTR_BROKEN is set."""
import os, sys
me = os.path.basename(sys.argv[0]); a = sys.argv[1:]
with open(os.environ["FAKE_LOG"], "a") as f:
    f.write("%s %s\n" % (me, " ".join(a)))
q = [x for x in a if not x.startswith("-")]
if me == "apt-get" and q[:1] == ["update"]:
    sys.exit(int(os.environ.get("FAKE_UPDATE_RC", "0")))
if q[:1] == ["install"]:
    if "attr" in q[1:] and not os.environ.get("FAKE_ATTR_BROKEN"):
        p = os.environ["FAKE_ROOT"] + "/usr/bin/getfattr"
        os.makedirs(os.path.dirname(p), exist_ok=True)
        open(p, "w").write("#!/bin/sh\n"); os.chmod(p, 0o755)
    sys.exit(0)
sys.exit(99)
'''

FAKE_TIMEOUT = r'''#!/usr/bin/env python3
"""timeout stand-in: records its bounds, runs the command."""
import os, sys
a = sys.argv[1:]; b = []
while a and a[0].startswith("-"):
    b.append(a.pop(0));
    if b[-1] == "-k":
        b.append(a.pop(0))
b.append(a.pop(0))
with open(os.environ["FAKE_LOG"], "a") as f:
    f.write("timeout %s\n" % " ".join(b))
os.execvp(a[0], a)
'''


class PackagePrep(unittest.TestCase):
    """K1: target-prep.sh pkg-prep (V0 H-8, H-9)."""

    def run_prep(self, family, getfattr=False, update_rc=0, attr_broken=False):
        body = block(PREP, "pkg-prep")
        self.assertEqual(body.count('PREP_ROOT=""   # the stand-in tests replace this line only'), 1)
        with tempfile.TemporaryDirectory() as d:
            root = os.path.join(d, "root"); b = os.path.join(d, "bin"); os.makedirs(root); os.mkdir(b)
            for n, s in (("apt-get", FAKE_PKG), ("dnf", FAKE_PKG), ("timeout", FAKE_TIMEOUT)):
                with open(os.path.join(b, n), "w") as f:
                    f.write(s)
                os.chmod(os.path.join(b, n), 0o755)
            if getfattr:
                os.makedirs(root + "/usr/bin"); open(root + "/usr/bin/getfattr", "w").write("")
                os.chmod(root + "/usr/bin/getfattr", 0o755)
            log = os.path.join(d, "calls.log"); open(log, "w").close()
            body = body.replace('PREP_ROOT=""   # the stand-in tests replace this line only', "PREP_ROOT=%s" % shlex.quote(root))
            ident = 'ID_LIKE=debian; NAME="Ubuntu"\n' if family == "debian" else 'ID_LIKE="rhel centos fedora"; NAME="Rocky Linux"\n'
            env = dict(os.environ, FAKE_LOG=log, FAKE_ROOT=root, FAKE_UPDATE_RC=str(update_rc),
                       PATH=b + os.pathsep + os.environ["PATH"])
            if attr_broken:
                env["FAKE_ATTR_BROKEN"] = "1"
            p = subprocess.run(["bash", "-c", "set -u\n" + ident + body + "\necho PREP_PKG_OK\n"],
                               capture_output=True, text=True, env=env, timeout=60)
            return p.returncode, p.stdout + p.stderr, open(log).read().splitlines()

    def test_ubuntu_refreshes_the_lists_once_before_installing_attr(self):
        rc, out, calls = self.run_prep("debian")
        self.assertEqual(rc, 0, out); self.assertIn("PREP_PKG_OK", out)
        apt = [c for c in calls if c.startswith("apt-get")]
        self.assertEqual(apt[0], "apt-get update -qq", calls)
        self.assertEqual([c for c in apt if " update" in c], ["apt-get update -qq"], calls)
        self.assertIn("apt-get install -y -qq attr", apt, calls)
        self.assertLess(apt.index("apt-get update -qq"), apt.index("apt-get install -y -qq attr"))
        self.assertIn("package lists refreshed", out); self.assertIn("getfattr OK", out)
        # every package-manager call is bounded
        self.assertEqual(len([c for c in calls if c.startswith("timeout -k 10 900")]), len(apt), calls)

    def test_ubuntu_refreshes_even_when_attr_is_present(self):
        rc, out, calls = self.run_prep("debian", getfattr=True)
        self.assertEqual(rc, 0, out)
        self.assertEqual([c for c in calls if c.startswith("apt-get")], ["apt-get update -qq"], calls)

    def test_a_failed_refresh_stops_the_preparation_before_any_install(self):
        rc, out, calls = self.run_prep("debian", update_rc=100)
        self.assertEqual(rc, 8, out); self.assertNotIn("PREP_PKG_OK", out)
        self.assertIn("STOP apt-get update failed", out)
        self.assertFalse([c for c in calls if " install" in c], calls)

    def test_rhel_family_does_not_run_apt_and_installs_attr_with_dnf(self):
        rc, out, calls = self.run_prep("redhat")
        self.assertEqual(rc, 0, out)
        self.assertFalse([c for c in calls if c.startswith("apt-get")], calls)
        self.assertIn("dnf install -y -q attr", calls)
        rc, out, calls = self.run_prep("redhat", getfattr=True)
        self.assertEqual(rc, 0, out)
        self.assertFalse([c for c in calls if c.startswith(("apt-get", "dnf"))], calls)

    def test_getfattr_still_missing_stops_with_exit_3(self):
        for fam in ("debian", "redhat"):
            with self.subTest(fam=fam):
                rc, out, _ = self.run_prep(fam, attr_broken=True)
                self.assertEqual(rc, 3, out); self.assertIn("STOP getfattr missing", out)
                self.assertNotIn("PREP_PKG_OK", out)

    def test_the_later_installs_no_longer_refresh_on_their_own(self):
        text = open(PREP, encoding="utf-8").read()
        rest = text.split("# END pkg-prep\n", 1)[1].split("# BEGIN fw-prep\n", 1)[0]
        self.assertNotIn("apt-get update", rest)
        # the preparation still starts with the package-manager quiet wait, before pkg-prep
        self.assertLess(text.index("package managers quiet"), text.index("# BEGIN pkg-prep"))


class PreconditionStop(unittest.TestCase):
    """K2: acceptance-target.sh acc-precondition and raw-verdict.py (V0 H-8)."""

    def run_block(self, getfattr):
        body = block(TARGET, "acc-precondition")
        self.assertEqual(body.count('ACC_ROOT=""   # the stand-in tests replace this line only'), 1)
        with tempfile.TemporaryDirectory() as d:
            root = os.path.join(d, "root"); os.makedirs(root + "/usr/bin")
            if getfattr:
                open(root + "/usr/bin/getfattr", "w").write(""); os.chmod(root + "/usr/bin/getfattr", 0o755)
            rcf = os.path.join(d, "acceptance.rc")
            body = body.replace('ACC_ROOT=""   # the stand-in tests replace this line only', "ACC_ROOT=%s" % shlex.quote(root))
            p = subprocess.run(["bash", "-c", 'set -u\nRCFILE=%s\n%s\necho AFTER_PRECONDITION\n' % (shlex.quote(rcf), body)],
                               capture_output=True, text=True, timeout=30)
            return p.returncode, p.stdout + p.stderr, (open(rcf).read().strip() if os.path.exists(rcf) else None)

    def test_present_continues(self):
        rc, out, rcfile = self.run_block(True)
        self.assertEqual(rc, 0, out); self.assertIn("AFTER_PRECONDITION", out)
        self.assertIn("== acceptance precondition ok attr:/usr/bin/getfattr", out); self.assertIsNone(rcfile)

    def test_missing_stops_before_any_check(self):
        rc, out, rcfile = self.run_block(False)
        self.assertEqual(rc, 94, out); self.assertEqual(rcfile, "94")
        self.assertNotIn("AFTER_PRECONDITION", out)
        self.assertIn("== acceptance precondition MISSING attr:/usr/bin/getfattr", out)
        self.assertNotIn("== check", out)

    def test_the_block_runs_before_the_first_check(self):
        text = open(TARGET, encoding="utf-8").read()
        first_check = re.search(r"^.*\bcheck [a-z0-9-]+ (ok|FAIL)", text, re.M).start()
        self.assertLess(text.index("# END acc-precondition"), first_check)
        self.assertLess(text.index('exec > "$WORK/raw.log" 2>&1'), text.index("# BEGIN acc-precondition"))

    def verdict(self, log, acc_rc):
        with tempfile.TemporaryDirectory() as d:
            raw = os.path.join(d, "raw.log"); open(raw, "w").write(log)
            p = subprocess.run([sys.executable, "-I", RAW_VERDICT, raw, IDS_PATH, "2026-01-01T00:00:00Z", acc_rc],
                               capture_output=True, text=True, timeout=30)
            return p.returncode, p.stdout.strip()

    def test_raw_verdict_reports_the_precondition(self):
        log = ("== acceptance start 2026-12-22T00:00:00Z label=ubuntu2404\n== observe platform arch=x86_64 virt=kvm cpu_tcg=no\n"
               "== acceptance precondition MISSING attr:/usr/bin/getfattr\n")
        self.assertEqual(self.verdict(log, "94"), (1, "PRECONDITION_MISSING"))
        # the line alone (another exit code) and the exit code alone are both the same non-pass verdict
        self.assertEqual(self.verdict(log, "1"), (1, "PRECONDITION_MISSING"))
        self.assertEqual(self.verdict(log.replace("MISSING attr:/usr/bin/getfattr", "ok attr:/usr/bin/getfattr"), "94"),
                         (1, "PRECONDITION_MISSING"))
        # a timeout stays a timeout
        self.assertEqual(self.verdict(log, "timeout"), (1, "TIMEOUT"))

    def test_classified_as_an_infrastructure_failure_not_a_product_fail(self):
        with tempfile.TemporaryDirectory() as d:
            raw = os.path.join(d, "raw.log")
            open(raw, "w").write("== acceptance start 2026-12-22T00:00:00Z label=rocky9\n"
                                 "== acceptance precondition MISSING attr:/usr/bin/getfattr\n")
            el = os.path.join(d, "elig.txt"); open(el, "w").write("execution=native\neligible=yes\n")
            out = os.path.join(d, "r.json")
            p = subprocess.run([sys.executable, "-I", CLASSIFY, raw, IDS_PATH, "PRECONDITION_MISSING", el, out],
                               capture_output=True, text=True, timeout=30)
            self.assertEqual(p.returncode in (0, 1), True, p.stderr)
            r = json.load(open(out))
            self.assertEqual(r["run_class"], "INFRA_FAILURE")
            self.assertEqual(set(r["checks"].values()), {"INFRA_FAILURE"})
            self.assertIn("PRECONDITION_MISSING", r.get("reason", ""))


if __name__ == "__main__":
    unittest.main()
