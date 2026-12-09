"""sudo-rs SR-01 observation (Owner #65 LOW-01).

sr01_class of vm/vm-sudors.sh is run on recorded outputs: ADMITTED only with
sinter's own end line SINTER_EXIT=0, wrapper rc 0 and the preview listing the
included path; REFUSED only with exit 4 and the measured-environment gate's own
text; every other case is UNKNOWN (NOT VERIFIED). Run from release/acceptance:
python3 -m unittest mig.test_sudors_sr01
"""
import os
import shutil
import subprocess
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
PATH_IN = "/srv/snmigesr/app.conf"
GATE = ("Error: discover --secrets: preflight refused, nothing was read or written: collection is refused "
        "(preview and encrypted alike): ubuntu 26 on x86_64 has not been measured for this feature; nothing was read")
UNDET = ("Error: discover --secrets: preflight refused, nothing was read or written: collection is refused "
         "(preview and encrypted alike): the operating system, its version or the architecture could not be determined")
PREVIEW = "preview: 1 file\r\n  f %s 41 secret collect\r\n" % PATH_IN


class SR01(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="sr01-", dir=os.environ.get("TMPDIR"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        t = open(os.path.join(HERE, "vm", "vm-sudors.sh")).read()
        self.fn = t[t.index("sr01_class() {"):t.index('echo "== SR-01 applicability')]

    def cls(self, out, trc):
        o = os.path.join(self.tmp, "out.txt")
        with open(o, "w") as f:
            f.write(out)
        p = subprocess.run(["bash", "-c", self.fn + '\nsr01_class "$1" "$2" "$3"', "x", o, str(trc), PATH_IN],
                           capture_output=True, text=True, timeout=30)
        self.assertEqual(p.returncode, 0, p.stderr)
        return p.stdout.strip()

    def test_admitted_needs_exit_0_wrapper_0_and_the_path(self):
        self.assertTrue(self.cls(PREVIEW + "SINTER_EXIT=0\r\n", 0).startswith("ADMITTED"))

    def test_gate_refusal(self):
        self.assertTrue(self.cls(GATE + "\r\nSINTER_EXIT=4\r\n", 0).startswith("REFUSED"))
        self.assertTrue(self.cls(UNDET + "\r\nSINTER_EXIT=4\r\n", 0).startswith("REFUSED"))

    def test_other_error_is_unknown_not_admitted(self):
        r = self.cls("Error: discover --secrets: --secret-purpose is required\r\nSINTER_EXIT=2\r\n", 0)
        self.assertEqual(r, "UNKNOWN exit 2 (wrapper rc 0)")

    def test_exit_4_without_the_gate_text_is_unknown(self):
        self.assertTrue(self.cls("Error: something else refused\r\nSINTER_EXIT=4\r\n", 0).startswith("UNKNOWN"))

    def test_timeout_is_unknown(self):
        self.assertTrue(self.cls(PREVIEW, 124).startswith("UNKNOWN timeout"))
        self.assertTrue(self.cls(PREVIEW + "SINTER_EXIT=0\r\n", 137).startswith("UNKNOWN timeout"))

    def test_missing_end_line_is_unknown(self):
        self.assertTrue(self.cls(PREVIEW, 0).startswith("UNKNOWN no SINTER_EXIT"))
        self.assertTrue(self.cls("", "").startswith("UNKNOWN no SINTER_EXIT"))

    def test_exit_0_without_the_preview_path_is_unknown(self):
        self.assertTrue(self.cls("SINTER_EXIT=0\r\n", 0).startswith("UNKNOWN exit 0"))

    def test_exit_0_with_a_failed_wrapper_is_unknown(self):
        self.assertTrue(self.cls(PREVIEW + "SINTER_EXIT=0\r\n", 1).startswith("UNKNOWN exit 0"))

    def test_script_uses_the_classifier_and_keeps_the_wrapper_rc(self):
        t = open(os.path.join(HERE, "vm", "vm-sudors.sh")).read()
        self.assertIn("echo $trc > $W/out-$name.trc", t)
        self.assertIn("SR01=$(sr01_class $W/out-sr-01-preview.txt", t)
        self.assertNotIn("GATE=admitted", t)


if __name__ == "__main__":
    unittest.main()
