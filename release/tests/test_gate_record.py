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


if __name__ == "__main__":
    unittest.main()
