"""release/gate_not_run_items.py (v1.22.0): the seven tests the gate reports as not run.

Mock tests: a fake `cargo` on PATH prints what the test harness would print, a
fake binary stands in for sinter. No real build, no sshd. What must hold: a
PASS needs proof that exactly the named test ran and passed; a filter that
matches nothing, a skipped Python test, an item that cannot be prepared or an
error of the runner is never a PASS, and the exit status is 0 only when every
selected item passed.
"""
import contextlib
import importlib.util
import io
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

REL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO = os.path.dirname(REL)
RUNNER = os.path.join(REL, "gate_not_run_items.py")


def load():
    spec = importlib.util.spec_from_file_location("gate_not_run_items", RUNNER)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


FAKE_CARGO = r'''#!/bin/sh
# fake cargo: FAKE_CARGO_MODE pass | none | fail | other ; records its environment names of interest
echo "args: $*" >> "$FAKE_CARGO_LOG"
for v in SINTER_TEST_KEY_CORPUS SINTER_PLUGIN_DEMO_ROOT SINTER_PLUGIN_DEMO_RECIPE SINTER_PLUGIN_DEMO_CATALOG_SHA256; do
  eval "x=\${$v:-}"; [ -n "$x" ] && echo "$v=$x" >> "$FAKE_CARGO_LOG"
done
[ -n "${SINTER_TEST_KEY_CORPUS:-}" ] && wc -l < "$SINTER_TEST_KEY_CORPUS" | tr -d ' ' > "$FAKE_CARGO_LOG.corpus"
[ -n "${SINTER_PLUGIN_DEMO_ROOT:-}" ] && (cd "$SINTER_PLUGIN_DEMO_ROOT" && find . -type f | sort && cat trust.toml) > "$FAKE_CARGO_LOG.root"
last=; prev=; for a; do [ "$prev" = --exact ] && last=$a; prev=$a; done
case "$FAKE_CARGO_MODE" in
  pass) echo "running 1 test"; echo "test $FAKE_PREFIX$last ... ok"; echo "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 900 filtered out; finished in 0.1s";;
  none) echo "running 0 tests"; echo "test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 901 filtered out; finished in 0.0s";;
  other) echo "running 1 test"; echo "test some::other ... ok"; echo "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 900 filtered out";;
  fail) echo "test $last ... FAILED"; echo "test result: FAILED. 0 passed; 1 failed; 0 ignored"; exit 101;;
esac
exit 0
'''


class Runner(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.TemporaryDirectory()
        self.d = self.t.name
        self.bin = os.path.join(self.d, "bin")
        os.mkdir(self.bin)
        p = os.path.join(self.bin, "cargo")
        with open(p, "w") as f:
            f.write(FAKE_CARGO)
        os.chmod(p, 0o755)
        self.exe = os.path.join(self.d, "sinter")
        with open(self.exe, "w") as f:
            f.write("#!/bin/sh\nexit 0\n")
        os.chmod(self.exe, 0o755)
        self.log = os.path.join(self.d, "cargo.log")

    def tearDown(self):
        self.t.cleanup()

    def go(self, only, mode="pass", prefix="", bin_=None):
        out = os.path.join(self.d, "out-%s-%s" % (mode, only.replace(":", "_").replace(",", "+")))
        env = dict(os.environ, PATH=self.bin + os.pathsep + os.environ["PATH"], FAKE_CARGO_MODE=mode,
                   FAKE_CARGO_LOG=self.log, FAKE_PREFIX=prefix, TMPDIR=self.d)
        p = subprocess.run([sys.executable, "-I", RUNNER, "--repo", REPO, "--bin", bin_ or self.exe, "--out", out,
                            "--only", only], capture_output=True, text=True, env=env, timeout=600)
        rows = []
        if os.path.exists(os.path.join(out, "results.tsv")):
            with open(os.path.join(out, "results.tsv")) as f:
                rows = [l.rstrip("\n").split("\t") for l in f][1:]
        return p.returncode, rows, p.stdout + p.stderr

    def test_a_rust_item_passes_only_when_that_one_test_ran_and_passed(self):
        rc, rows, log = self.go("rust:demo_external_plugin_from_environment", "pass",
                                prefix="plugin::run_tests::")
        self.assertEqual((rc, rows[0][1]), (0, "PASS"), log)
        for mode, want in (("none", "FAIL"), ("other", "FAIL"), ("fail", "FAIL")):
            with self.subTest(mode):
                rc, rows, log = self.go("rust:demo_external_plugin_from_environment", mode)
                self.assertEqual((rc, rows[0][1]), (1, want), log)

    def test_the_demo_root_is_the_first_party_catalog_with_its_digest(self):
        self.go("rust:demo_external_plugin_from_environment", "pass")
        with open(self.log + ".root") as f:
            root = f.read()
        self.assertIn("./catalogs/firewalld-0.1.0.catalog.toml", root)
        self.assertIn("./plugins/firewalld-0.1.0.plugin.toml", root)
        import hashlib
        with open(os.path.join(REPO, "plugins/first-party/catalogs/firewalld-0.1.0.catalog.toml"), "rb") as f:
            sha = hashlib.sha256(f.read()).hexdigest()
        self.assertIn('sha256 = "%s"' % sha, root)
        with open(self.log) as f:
            self.assertIn("SINTER_PLUGIN_DEMO_CATALOG_SHA256=" + sha, f.read())
        # the private work directory is removed afterwards
        self.assertEqual([n for n in os.listdir(self.d) if n.startswith("sinter-notrun-")], [])

    def test_the_corpus_is_program_and_data_directories_only(self):
        m = load()
        for d in m.CORPUS_DIRS:
            self.assertTrue(d.startswith(("/usr/", "/bin", "/sbin")), d)
            for bad in ("/etc", "/home", "/root", "/var", "/Users", "ssh", "key", "secret", "cert", "ssl"):
                self.assertNotIn(bad, d)
        rc, rows, log = self.go("rust:mig_r1_negative_corpus", "pass", prefix="collect_class::tests::")
        self.assertEqual((rc, rows[0][1]), (0, "PASS"), log)
        with open(self.log + ".corpus") as f:
            self.assertGreater(int(f.read()), 0)

    def test_a_python_item_needs_the_binary_and_one_unskipped_test(self):
        m = load()
        ok = "test_x ... ok\n\n----\nRan 1 test in 0.1s\n\nOK\n"
        self.assertTrue(m.one_py_test_passed(ok))
        self.assertFalse(m.one_py_test_passed("Ran 1 test in 0.1s\n\nOK (skipped=1)\n"))
        self.assertFalse(m.one_py_test_passed("Ran 0 tests in 0.0s\n\nOK\n"))
        self.assertFalse(m.one_py_test_passed("Ran 1 test in 0.1s\n\nFAILED (failures=1)\n"))
        rc, rows, log = self.go("py:" + m.PY_ITEMS[2], bin_=os.path.join(self.d, "missing"))
        self.assertEqual((rc, rows[0][1]), (2, "NOT-RUN"), log)
        self.assertIn("--bin is not an executable file", rows[0][3])

    def test_rust_output_parser(self):
        m = load()
        n = "plugin::run_tests::demo_external_plugin_from_environment"
        good = "test %s ... ok\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 5 filtered out\n" % n
        self.assertTrue(m.one_rust_test_passed(good, n))
        self.assertFalse(m.one_rust_test_passed("test result: ok. 0 passed; 0 failed; 0 ignored;\n", n))
        self.assertFalse(m.one_rust_test_passed(good.replace(" ok\n", " ignored\n", 1), n))
        self.assertFalse(m.one_rust_test_passed(good + "test b ... ok\n", n))
        self.assertFalse(m.one_rust_test_passed(good.replace("demo_external", "other"), n))

    def test_ssh_conformance_needs_a_linux_loopback_target(self):
        # The platform name is replaced, so the refusal is checked on every host, Linux included.
        m = load()
        out = os.path.join(self.d, "out-ssh")
        with mock.patch.object(m.platform, "system", return_value="Darwin"), \
                mock.patch.object(m, "cargo", side_effect=AssertionError("cargo must not run")) as cargo, \
                contextlib.redirect_stdout(io.StringIO()):
            rc = m.main(["--repo", REPO, "--bin", sys.executable, "--out", out, "--only", "rust:ssh_conformance"])
        with open(os.path.join(out, "results.tsv"), encoding="utf-8") as f:
            row = [l.rstrip("\n").split("\t") for l in f if l.startswith("rust:ssh_conformance")]
        self.assertEqual((rc, len(row), row[0][1]), (2, 1, "NOT-RUN"), row)
        self.assertIn("would be Darwin; sinter targets Linux", row[0][3])
        cargo.assert_not_called()

    def test_usage_and_exit_codes(self):
        rc, rows, log = self.go("rust:nonexistent")
        self.assertEqual((rc, rows), (64, []), log)
        m = load()
        self.assertEqual(len(m.ITEMS), 7)
        # an unsafe directory is detected (group-writable, not sticky); a sticky one is accepted
        u = os.path.join(self.d, "u")
        os.mkdir(u)
        os.chmod(u, 0o775)
        self.assertEqual(m.safe_ancestors(u) is not None, True)
        os.chmod(u, 0o1777)
        os.chmod(self.d, 0o700)
        bad = m.safe_ancestors(u)
        self.assertTrue(bad is None or not bad.startswith(self.d), bad)


if __name__ == "__main__":
    unittest.main()
