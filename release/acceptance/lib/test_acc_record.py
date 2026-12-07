"""Unit tests for acc_record.py (no network, temp dirs only)."""
import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
TOOL = os.path.join(HERE, "acc_record.py")
COMMIT = "93dfe2c76959127056550ffab75f9963ca3005c9"


def run(*args):
    p = subprocess.run([sys.executable, TOOL, *args], capture_output=True, text=True)
    return p.returncode, p.stdout + p.stderr


class T(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.TemporaryDirectory()
        d = self.t.name
        self.art = os.path.join(d, "sinter")
        open(self.art, "wb").write(b"binary")
        self.scripts = os.path.join(d, "scripts")
        os.mkdir(self.scripts)
        open(os.path.join(self.scripts, "a.sh"), "w").write("echo a\n")
        self.env = os.path.join(d, "env.txt")
        open(self.env, "w").write("os.id=rocky\nos.version_id=9.6\nos.arch=x86_64\n")
        self.ev = os.path.join(d, "ev")
        self.mart = os.path.join(d, "sinter-MEASURE-ONLY-rocky9-x86_64")
        open(self.mart, "wb").write(b"measure")

    def tearDown(self):
        self.t.cleanup()

    def start(self, kind="pre-rc", ev=None, art=None):
        if art is None:
            art = self.mart if kind == "measure-only" else self.art
        return run("start", ev or self.ev, "--kind", kind, "--suite", "mig", "--source-commit", COMMIT,
                   "--artifact", art, "--scripts", self.scripts, "--env", self.env, "--virt", "hyperv")

    def rec(self):
        return json.load(open(os.path.join(self.ev, "record.json")))

    def test_pass_flow(self):
        self.assertEqual(self.start()[0], 0)
        self.assertEqual(run("step", self.ev, "--id", "A0", "--expected", "refused", "--actual", "refused",
                             "--verdict", "PASS", "--safety")[0], 0)
        rc, out = run("finish", self.ev, "--secret-residue", "clean", "--cleanup", "ok")
        self.assertEqual((rc, out.strip()), (0, "PASS"))
        r = self.rec()
        self.assertEqual(r["artifact"]["sha256"], __import__("hashlib").sha256(b"binary").hexdigest())
        self.assertIn("a.sh", r["scripts"])
        self.assertEqual(run("check", self.ev)[0], 0)

    def test_formal_check_refuses_other_kinds(self):
        self.start(kind="measure-only")
        run("step", self.ev, "--id", "x", "--expected", "e", "--actual", "e", "--verdict", "PASS")
        run("finish", self.ev, "--secret-residue", "clean", "--cleanup", "ok")
        rc, out = run("check", self.ev, "--formal")
        self.assertEqual(rc, 1)
        self.assertIn("not formal", out)
        self.assertIn("not release evidence", self.rec()["note"])

    def test_safety_fail_is_fail_fast(self):
        self.start()
        rc, _ = run("step", self.ev, "--id", "s", "--expected", "refused", "--actual", "applied",
                    "--verdict", "FAIL", "--safety")
        self.assertEqual(rc, 3)
        rc, out = run("step", self.ev, "--id", "t", "--expected", "e", "--actual", "e", "--verdict", "PASS")
        self.assertNotEqual(rc, 0)
        self.assertIn("fail-fast", out)
        rc, out = run("finish", self.ev, "--secret-residue", "clean", "--cleanup", "ok")
        self.assertEqual(out.strip(), "FAIL")

    def test_residue_and_cleanup_downgrade(self):
        self.start()
        run("step", self.ev, "--id", "x", "--expected", "e", "--actual", "e", "--verdict", "PASS")
        rc, out = run("finish", self.ev, "--secret-residue", "found", "--cleanup", "ok")
        self.assertEqual((rc, out.strip()), (1, "FAIL"))
        ev2 = os.path.join(self.t.name, "ev2")
        self.start(ev=ev2)
        run("step", ev2, "--id", "x", "--expected", "e", "--actual", "e", "--verdict", "PASS")
        rc, out = run("finish", ev2, "--secret-residue", "not-checked", "--cleanup", "ok")
        self.assertEqual(out.strip(), "NOT VERIFIED")

    def test_no_steps_is_not_verified_and_na_only(self):
        self.start()
        self.assertEqual(run("finish", self.ev, "--secret-residue", "clean", "--cleanup", "ok")[1].strip(),
                         "NOT VERIFIED")

    def test_refuses_overwrite_secret_text_and_bad_commit(self):
        self.start()
        self.assertNotEqual(self.start()[0], 0)
        rc, out = run("step", self.ev, "--id", "x", "--expected", "e",
                      "--actual", "-----BEGIN " + "OPENSSH PRIVATE KEY-----", "--verdict", "PASS")
        self.assertNotEqual(rc, 0)
        self.assertIn("secret", out)
        rc, _ = run("start", os.path.join(self.t.name, "ev3"), "--kind", "formal", "--suite", "m",
                    "--source-commit", "abc", "--artifact", self.art, "--scripts", self.scripts,
                    "--env", self.env, "--virt", "x")
        self.assertNotEqual(rc, 0)

    def test_changed_log_is_detected(self):
        self.start()
        log = os.path.join(self.ev, "s.log")
        open(log, "w").write("ok\n")
        run("step", self.ev, "--id", "x", "--expected", "e", "--actual", "e", "--verdict", "PASS", "--log", log)
        run("finish", self.ev, "--secret-residue", "clean", "--cleanup", "ok")
        open(log, "w").write("tampered\n")
        rc, out = run("check", self.ev)
        self.assertEqual(rc, 1)
        self.assertIn("log missing or changed", out)

    def test_artifact_name_must_match_kind(self):
        rc, out = self.start(kind="formal", art=self.mart)
        self.assertNotEqual(rc, 0)
        self.assertIn("measure-only build", out)
        rc, out = self.start(kind="measure-only", art=self.art, ev=os.path.join(self.t.name, "ev4"))
        self.assertNotEqual(rc, 0)
        self.assertIn("MEASURE-ONLY", out)

    def finished_pass(self, kind="formal"):
        self.start(kind=kind)
        run("step", self.ev, "--id", "x", "--expected", "e", "--actual", "e", "--verdict", "PASS")
        run("finish", self.ev, "--secret-residue", "clean", "--cleanup", "ok")

    def edit(self, **kv):
        r = self.rec()
        r.update(kv)
        json.dump(r, open(os.path.join(self.ev, "record.json"), "w"), indent=2, sort_keys=True)

    def test_check_detects_relabelled_kind_and_edited_record(self):
        self.finished_pass(kind="measure-only")
        self.edit(kind="formal")
        rc, out = run("check", self.ev, "--formal")
        self.assertEqual(rc, 1)
        self.assertIn("measure-only build", out)
        self.assertIn("record.sha256", out)

    def test_check_recomputes_verdict_without_sidecar(self):
        self.start()
        run("step", self.ev, "--id", "x", "--expected", "e", "--actual", "bad", "--verdict", "FAIL")
        run("finish", self.ev, "--secret-residue", "clean", "--cleanup", "ok")
        os.remove(os.path.join(self.ev, "record.sha256"))
        self.edit(verdict="PASS")
        rc, out = run("check", self.ev)
        self.assertEqual(rc, 1)
        self.assertIn("recomputed FAIL", out)
        rc, out = run("check", self.ev, "--formal")
        self.assertIn("record.sha256 missing", out)

    def test_formal_pass_check_ok(self):
        self.finished_pass()
        sha = __import__("hashlib").sha256(b"binary").hexdigest()
        rc, out = run("check", self.ev, "--formal", "--rc-sha256", sha)
        self.assertEqual(rc, 0, out)
        rc, out = run("check", self.ev, "--formal")
        self.assertIn("needs --rc-sha256", out)
        rc, out = run("check", self.ev, "--formal", "--rc-sha256", "0" * 64)
        self.assertIn("not the RC artifact", out)

    def test_lowercase_measure_only_name_is_caught(self):
        low = os.path.join(self.t.name, "sinter-measure_only-x")
        open(low, "wb").write(b"m")
        rc, out = self.start(kind="formal", art=low)
        self.assertNotEqual(rc, 0)

    def test_na_only_needs_clean_residue_and_cleanup(self):
        self.start()
        run("step", self.ev, "--id", "x", "--expected", "e", "--actual", "n/a", "--verdict", "N/A")
        rc, out = run("finish", self.ev, "--secret-residue", "not-checked", "--cleanup", "failed")
        self.assertEqual((rc, out.strip()), (1, "NOT VERIFIED"))


if __name__ == "__main__":
    unittest.main()
