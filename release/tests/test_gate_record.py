"""release/local-gate/gate-record.py (v1.18.1 M-90-5): local_timing.execution is
what the gate log's '== platform' section observed, never a fixed text. A log
without the section (every log before v1.18.1) or with an unrecognised or
contradictory answer records "unknown".

Run: python3 -m unittest discover -s release/tests
"""
import importlib.util
import os
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SPEC = importlib.util.spec_from_file_location(
    "gate_record", os.path.join(os.path.dirname(HERE), "local-gate", "gate-record.py"))
gr = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(gr)


def log(*platform):
    head = ["== gate start 2026-12-13T00:00:00Z", "== host", 'NAME="Rocky Linux"', "x86_64",
            "== python environment (names only)", "PYTHONDONTWRITEBYTECODE=<set>"]
    tail = ["== umask (the gate user's session, then the pinned commands)", "session 0022"]
    return head + (["== platform"] + list(platform) if platform else []) + tail


class Platform(unittest.TestCase):
    def cls(self, *platform):
        return gr.platform(log(*platform))

    def test_classifications(self):
        cases = [
            (("machine x86_64", "vm none", "container none"), "native"),
            (("machine x86_64", "vm microsoft", "container none"), "virtualized"),
            (("machine x86_64", "vm kvm", "container none"), "virtualized"),
            (("machine x86_64", "vm qemu", "container none"), "emulated"),
            (("machine x86_64", "vm none", "container docker"), "container"),
            (("machine x86_64", "vm kvm", "container podman"), "container"),
            (("machine x86_64", "vm unknown", "container none"), "unknown"),
            (("machine x86_64", "vm somethingnew", "container none"), "unknown"),
            (("machine x86_64", "vm none"), "unknown"),            # container not observed
            (("machine x86_64", "container none"), "unknown"),     # vm not observed
            (("machine x86_64", "vm ", "container none"), "unknown"),  # empty answer
        ]
        for platform, want in cases:
            with self.subTest(platform):
                r = self.cls(*platform)
                self.assertEqual(r["classification"], want)
                self.assertIn("observed", r)

    def test_observed_values_are_recorded_as_seen(self):
        r = self.cls("machine x86_64", "vm microsoft", "container none")
        self.assertEqual(r["observed"], {"machine": "x86_64", "vm": "microsoft", "container": "none"})
        self.assertIn("systemd-detect-virt", r["source"])

    def test_log_without_platform_section_is_unknown(self):
        r = gr.platform(log())
        self.assertEqual(r["classification"], "unknown")
        self.assertIsNone(r["observed"])
        self.assertIn("no '== platform' section", r["source"])

    def test_the_section_ends_at_the_next_header(self):
        lines = log("machine x86_64", "vm none", "container none")
        lines += ["== platform-like", "vm qemu"]
        r = gr.platform(lines)
        self.assertEqual(r["classification"], "native")
        self.assertEqual(r["problems"], [])

    # v1.18.1 P2-L03: repeated, missing, malformed or contradictory observations are unknown
    def test_strict_section(self):
        ok = ("machine x86_64", "vm none", "container none")
        cases = [
            ("key repeated", ("machine x86_64", "vm none", "vm qemu", "container none"), "vm reported twice"),
            ("machine repeated", ("machine x86_64", "machine x86_64", "vm none", "container none"), "machine reported twice"),
            ("machine missing", ("vm none", "container none"), "machine not reported"),
            ("machine empty", ("machine ", "vm none", "container none"), "machine answer is empty"),
            ("extra line", ok + ("cpu fast",), "unexpected line"),
            ("bare word", ok + ("garbage",), "unexpected line"),
            ("malformed answer", ("machine x86_64", "vm none extra", "container none"), "vm answer is empty or malformed"),
            ("machine contradicts host", ("machine aarch64", "vm none", "container none"), "contradicts the host section"),
        ]
        for name, platform, problem in cases:
            with self.subTest(name):
                r = self.cls(*platform)
                self.assertEqual(r["classification"], "unknown")
                self.assertTrue(any(problem in x for x in r["problems"]), r["problems"])
        lines = log(*ok) + ["== platform"] + list(ok)
        r = gr.platform(lines)
        self.assertEqual(r["classification"], "unknown")
        self.assertIn("2 '== platform' sections", r["problems"])

    def test_cpu_execution_is_not_asserted(self):
        for platform in (("machine x86_64", "vm qemu", "container none"), ("machine x86_64", "vm kvm", "container none")):
            r = self.cls(*platform)
            self.assertIn("not determined", r["cpu_execution"])
        self.assertEqual(self.cls("machine x86_64", "vm none", "container none")["problems"], [])

    def test_no_fixed_environment_text(self):
        with open(os.path.join(os.path.dirname(HERE), "local-gate", "gate-record.py")) as h:
            src = h.read()
        self.assertNotIn("QEMU TCG) unless stated otherwise", src)



class SelectedSteps(unittest.TestCase):
    """v1.18.1 Phase 3: a selected-steps gate run (PASS-SELECTED) is recorded with only the steps it
    ran, self-checked with the commit's checker and step_inputs.py (read with git)."""

    @classmethod
    def setUpClass(cls):
        import shutil
        import subprocess
        import sys
        import tempfile
        sys.path.insert(0, HERE)
        import gatelog_fixture as gf
        cls.gf, cls.sp, cls.sys = gf, subprocess, sys
        cls.td = tempfile.mkdtemp(prefix="gr-sel-")
        cls.addClassCleanup(shutil.rmtree, cls.td)
        cls.repo = os.path.join(cls.td, "repo")
        rel = os.path.dirname(HERE)
        files = {
            "Cargo.toml": b'[package]\nname = "fixture"\nversion = "0.1.0"\nedition = "2021"\n',
            "Cargo.lock": b"# lock\nversion = 4\n",  # P6A-M02: the build-area record binds the commit's Cargo.lock
            "src/lib.rs": b"pub fn f() {}\n",
            "tests/audit.rs": b'#![cfg(target_os = "linux")]\n#[test]\nfn t() {}\n',
        }
        with open(os.path.join(rel, "check_acceptance_manifest.py"), "rb") as h:
            files["release/check_acceptance_manifest.py"] = h.read()
        files.update(gf.tool_files())
        os.makedirs(cls.repo)
        for p, b in files.items():
            full = os.path.join(cls.repo, *p.split("/"))
            os.makedirs(os.path.dirname(full), exist_ok=True)
            with open(full, "wb") as h:
                h.write(b)
        cls.git("init", "-q")
        cls.git("add", "-A")
        cls.git("commit", "-q", "-m", "fixture")
        cls.commit = cls.git("rev-parse", "HEAD")

    @classmethod
    def git(cls, *a):
        return cls.sp.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c",
                           "commit.gpgsign=false", "-C", cls.repo] + list(a), check=True,
                          stdout=cls.sp.PIPE, stderr=cls.sp.PIPE).stdout.decode().strip()

    def record(self, raw, name):
        log = os.path.join(self.td, name + ".log")
        out = os.path.join(self.td, name + ".json")
        with open(log, "wb") as h:
            h.write(raw)
        p = self.sp.run([self.sys.executable, "-I", os.path.join(os.path.dirname(HERE), "local-gate", "gate-record.py"),
                         log, self.repo, self.commit, out], stdout=self.sp.PIPE, stderr=self.sp.STDOUT)
        rec = None
        if os.path.exists(out):
            with open(out) as h:
                import json
                rec = json.load(h)
        return p.returncode, p.stdout.decode(), rec

    BODIES = {"checker-test": ["Ran 5 tests in 0.1s", "", "OK"]}

    def test_selected_run_is_recorded_with_its_observation(self):
        raw = self.gf.gate_log(self.repo, self.commit, executed=["root-fmt", "checker-test"], bodies=self.BODIES)
        rc, out, rec = self.record(raw, "sel")
        self.assertEqual(rc, 0, out)
        lv = rec["linux_validation"]
        self.assertEqual([s["name"] for s in lv["steps"]], ["root-fmt", "checker-test"])
        self.assertEqual(lv["verdict"], "PASS-SELECTED")
        self.assertEqual(rec["self_check"]["mode"], "selected-steps")
        obs = rec["reuse_observation"]
        self.assertEqual(obs["selection"], ["root-fmt", "checker-test"])
        self.assertEqual(sorted(obs["not_selected"]), sorted(set(gr.STEPS) - {"root-fmt", "checker-test"}))
        self.assertEqual(obs["step_inputs"]["commit"], self.commit)
        self.assertIn("NOT-SELECTED", out)

    def test_selected_run_with_an_inconsistent_log(self):
        """P3-B01/M03: the run rules, not only the step lines (checkout after the steps, source, gate end)."""
        sel = dict(executed=["root-fmt", "checker-test"], bodies=self.BODIES)
        for name, kw, needle in (
                ("after", dict(source_after=[self.commit, "1"], verdict="PASS-SELECTED"), "unchanged commit"),
                ("hostin", dict(omit=("host-inputs",)), "no '== host-inputs' section"),
                ("dupstart", dict(extra=["== gate start 2026-09-01T00:29:00Z"]), "gate start line appears 2")):
            rc, out, rec = self.record(self.gf.gate_log(self.repo, self.commit, **sel, **kw), "inc-" + name)
            self.assertEqual(rc, 1, out)
            self.assertIn(needle, out)

    def test_selection_must_match_the_steps_run(self):
        raw = self.gf.gate_log(self.repo, self.commit, executed=["root-fmt", "checker-test"], bodies=self.BODIES,
                               selection="root-fmt")
        rc, out, _ = self.record(raw, "mismatch")
        self.assertEqual(rc, 1, out)

    def test_selected_run_without_step_inputs(self):
        raw = self.gf.gate_log(self.repo, self.commit, executed=["root-fmt", "checker-test"], bodies=self.BODIES,
                               omit=("step-inputs",))
        rc, out, _ = self.record(raw, "nosi")
        self.assertEqual(rc, 1, out)

    def test_selected_run_with_forged_step_inputs(self):
        import json
        fp, _ = self.gf.si.fingerprints(self.repo, self.commit, self.gf.SPEC_RAW)
        fp["steps"]["root-fmt"]["fingerprint"] = "0" * 64
        raw = self.gf.gate_log(self.repo, self.commit, executed=["root-fmt", "checker-test"], bodies=self.BODIES,
                               step_inputs=json.dumps(fp))
        rc, out, _ = self.record(raw, "forged")
        self.assertEqual(rc, 1, out)
        self.assertIn("differ from a recomputation", out)

    def test_failed_selected_run(self):
        raw = self.gf.gate_log(self.repo, self.commit, executed=["root-fmt", "checker-test"], bodies=self.BODIES,
                               fail="checker-test")
        rc, out, rec = self.record(raw, "fail")
        self.assertEqual(rc, 1, out)
        self.assertNotEqual(rec["linux_validation"]["verdict"] if rec else "FAIL", "PASS-SELECTED")

if __name__ == "__main__":
    unittest.main()
