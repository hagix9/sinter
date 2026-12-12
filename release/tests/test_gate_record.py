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

    def test_first_answer_wins_and_the_section_ends_at_the_next_header(self):
        lines = log("machine x86_64", "vm none", "container none")
        lines += ["== platform-like", "vm qemu"]
        self.assertEqual(gr.platform(lines)["classification"], "native")
        r = self.cls("machine x86_64", "vm none", "vm qemu", "container none")
        self.assertEqual(r["observed"]["vm"], "none")

    def test_no_fixed_environment_text(self):
        with open(os.path.join(os.path.dirname(HERE), "local-gate", "gate-record.py")) as h:
            src = h.read()
        self.assertNotIn("QEMU TCG) unless stated otherwise", src)


if __name__ == "__main__":
    unittest.main()
