"""Unit tests for check-measure-patch.py: the bypasses found by the #10
independent audit (B1..B5) and the git mode. Temp dirs only, no network."""
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
TOOL = os.path.join(HERE, "check-measure-patch.py")
COL = 'x\npub(crate) const COLLECT_MEASURED: &[(&str, &str, &str)] = &[("rocky", "10", "aarch64")];\ny\n'
ACC = 'a\npub(crate) const FENCE_MEASURED_OS: &[(&str, &str, &str)] = &[("rocky", "10", "aarch64")];\nb\n'
NEW = '("rocky", "10", "aarch64"), ("rocky", "9", "x86_64")'


def run(*a):
    p = subprocess.run([sys.executable, TOOL, *a], capture_output=True, text=True)
    return p.returncode, p.stdout + p.stderr


class Trees(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.mkdtemp()
        self.o = os.path.join(self.t, "orig")
        os.makedirs(os.path.join(self.o, "src"))
        self.w(self.o, "src/collect.rs", COL)
        self.w(self.o, "src/accounts.rs", ACC)
        self.w(self.o, "src/main.rs", "fn main() {}\n")
        self.n = os.path.join(self.t, "new")
        shutil.copytree(self.o, self.n)

    def tearDown(self):
        shutil.rmtree(self.t)

    def w(self, root, rel, text):
        with open(os.path.join(root, rel), "w") as f:
            f.write(text)

    def good(self):
        self.w(self.n, "src/collect.rs", COL.replace('("rocky", "10", "aarch64")', NEW))
        self.w(self.n, "src/accounts.rs", ACC.replace('("rocky", "10", "aarch64")', NEW))

    def check(self):
        return run("trees", self.o, self.n, "rocky", "9", "x86_64")

    def test_minimal_passes(self):
        self.good()
        self.assertEqual(self.check()[0], 0)

    def test_b1_extra_tuple_hidden_in_rewrite(self):
        self.good()
        self.w(self.n, "src/collect.rs", COL.replace('("rocky", "10", "aarch64")', NEW + ', ("ubuntu", "24", "x86_64")'))
        self.assertEqual(self.check()[0], 1)

    def test_b5_tuple_in_wrong_list_or_position(self):
        self.w(self.n, "src/collect.rs", COL.replace('("rocky", "10", "aarch64")', '("rocky", "9", "x86_64"), ("rocky", "10", "aarch64")'))
        self.w(self.n, "src/accounts.rs", ACC.replace('("rocky", "10", "aarch64")', NEW))
        self.assertEqual(self.check()[0], 1)
        self.w(self.n, "src/collect.rs", COL)
        self.assertEqual(self.check()[0], 1)

    def test_b2_new_or_binary_file(self):
        self.good()
        with open(os.path.join(self.n, "src", "blob.bin"), "wb") as f:
            f.write(b"\x00\x01")
        rc, out = self.check()
        self.assertEqual(rc, 1)
        self.assertIn("blob.bin", out)

    def test_b3_same_name_elsewhere(self):
        self.good()
        os.makedirs(os.path.join(self.n, "other", "src"))
        self.w(self.n, "other/src/collect.rs", "evil\n")
        self.assertEqual(self.check()[0], 1)

    def test_b4_removed_line_starting_with_dashes(self):
        self.w(self.o, "src/main.rs", "fn main() {}\n-- x\n")
        shutil.copy(os.path.join(self.o, "src/main.rs"), os.path.join(self.n, "src/main.rs"))
        self.good()
        self.w(self.n, "src/main.rs", "fn main() {}\n")
        self.assertEqual(self.check()[0], 1)

    def test_text_outside_list_and_removed_tuple(self):
        self.good()
        self.w(self.n, "src/accounts.rs", ACC.replace('("rocky", "10", "aarch64")', NEW).replace("b\n", "c\n"))
        self.assertEqual(self.check()[0], 1)
        self.w(self.n, "src/accounts.rs", ACC.replace('("rocky", "10", "aarch64")', '("rocky", "9", "x86_64")'))
        self.assertEqual(self.check()[0], 1)

    def test_already_measured(self):
        rc, out = run("trees", self.o, self.n, "rocky", "10", "aarch64")
        self.assertEqual(rc, 1)
        self.assertIn("already measured", out)

    def test_comment_lines_inside_the_list(self):
        # v1.21.1 R1: the lists carry `//` lines that date each entry (v1.20.0).
        cmt = '&[\n    ("rocky", "10", "aarch64"),\n    // v1.20.0 NR-12, Rocky Linux 9.9\n    ("rocky", "9", "x86_64"),\n]'
        for root in (self.o, self.n):
            self.w(root, "src/collect.rs", COL.replace('&[("rocky", "10", "aarch64")]', cmt))
            self.w(root, "src/accounts.rs", ACC.replace('&[("rocky", "10", "aarch64")]', cmt))
        add = cmt.replace("\n]", '\n    ("rocky", "8", "x86_64"),\n]')
        self.w(self.n, "src/collect.rs", COL.replace('&[("rocky", "10", "aarch64")]', add))
        self.w(self.n, "src/accounts.rs", ACC.replace('&[("rocky", "10", "aarch64")]', add))
        self.assertEqual(run("trees", self.o, self.n, "rocky", "8", "x86_64")[0], 0)
        # A changed comment, or a tuple hidden after `//` on a code line, is refused.
        self.w(self.n, "src/collect.rs", COL.replace('&[("rocky", "10", "aarch64")]', add.replace("9.9", "9.8")))
        rc, out = run("trees", self.o, self.n, "rocky", "8", "x86_64")
        self.assertEqual(rc, 1)
        self.assertIn("comment", out)
        self.w(self.n, "src/collect.rs", COL.replace('&[("rocky", "10", "aarch64")]', add.replace('("rocky", "8", "x86_64"),', '("rocky", "8", "x86_64"), ("ubuntu", "22.04", "x86_64"), // x')))
        self.assertEqual(run("trees", self.o, self.n, "rocky", "8", "x86_64")[0], 1)


class Git(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.mkdtemp()
        g = lambda *a: subprocess.run(["git", "-C", self.t, *a], check=True, capture_output=True)
        self.g = g
        g("init", "-q")
        g("config", "user.email", "test@example.invalid")
        g("config", "user.name", "test")
        os.makedirs(os.path.join(self.t, "src"))
        for rel, text in (("src/collect.rs", COL), ("src/accounts.rs", ACC), ("src/main.rs", "m\n")):
            open(os.path.join(self.t, rel), "w").write(text)
        g("add", "-A")
        g("commit", "-q", "-m", "base")

    def tearDown(self):
        shutil.rmtree(self.t)

    def commit(self, files):
        for rel, text in files.items():
            os.makedirs(os.path.dirname(os.path.join(self.t, rel)), exist_ok=True)
            open(os.path.join(self.t, rel), "w").write(text)
        self.g("add", "-A")
        self.g("commit", "-q", "-m", "c")

    def test_gate_commit_with_tests_passes_and_product_change_fails(self):
        self.commit({"src/collect.rs": COL.replace('("rocky", "10", "aarch64")', NEW),
                     "src/accounts.rs": ACC.replace('("rocky", "10", "aarch64")', NEW),
                     "src/collect_tests.rs": "t\n", "docs/x.md": "d\n"})
        rc, out = run("git", self.t, "HEAD~1", "HEAD", "rocky", "9", "x86_64")
        self.assertEqual(rc, 0, out)
        self.commit({"src/main.rs": "changed\n"})
        rc, out = run("git", self.t, "HEAD~2", "HEAD", "rocky", "9", "x86_64")
        self.assertEqual(rc, 1)
        self.assertIn("src/main.rs", out)

    def test_deny_by_default_paths(self):
        for rel in ("plugins/first-party/x.toml", "contrib/systemd/a.service", ".cargo/config.toml",
                    "rust-toolchain.toml", "src/latest.rs", "docs-site/src/data/resources.json",
                    "examples/a.yaml", "build.rs"):
            with self.subTest(rel=rel):
                self.commit({rel: "changed " + rel + "\n"})
                rc, out = run("git", self.t, "HEAD~1", "HEAD", "rocky", "9", "x86_64")
                self.assertEqual(rc, 1)
                self.assertIn(rel + ": may be built", out)
                self.g("reset", "-q", "--hard", "HEAD~1")

    def test_r2_1_release_paths_outside_acceptance_are_refused(self):
        # RC build, local gate, manifests, approval set, publication evidence,
        # version checks, CI and release workflows, distributed packages.
        for rel in ("release/local-gate/vm/build-remote.sh", "release/verify-local.sh",
                    "release/make_approval_set.py", "release/verify_approval_set.py",
                    "release/check_versions.py", "release/version-points.toml",
                    "release/acceptance-manifest.v2.template.json",
                    "release/acceptance-harness/acceptance-target.sh",
                    "release/acceptance_impact.py", "release/evidence/v1.18.0/x.json",
                    "release/tunnel-smoke/run.sh", "release/x.sh",
                    ".github/workflows/release.yml", "submission/openai/plugin.json"):
            with self.subTest(rel=rel):
                self.commit({"src/collect.rs": COL.replace('("rocky", "10", "aarch64")', NEW),
                             "src/accounts.rs": ACC.replace('("rocky", "10", "aarch64")', NEW),
                             rel: "changed " + rel + "\n"})
                rc, out = run("git", self.t, "HEAD~1", "HEAD", "rocky", "9", "x86_64")
                self.assertEqual(rc, 1, out)
                self.assertIn(rel + ": may be built into the binary or take part in a release", out)
                self.g("reset", "-q", "--hard", "HEAD~1")

    def test_r2_1_acceptance_paths_are_notes(self):
        self.commit({"src/collect.rs": COL.replace('("rocky", "10", "aarch64")', NEW),
                     "src/accounts.rs": ACC.replace('("rocky", "10", "aarch64")', NEW),
                     "release/acceptance/mig/records/rocky9-x86_64/record.json": "{}\n",
                     "release/acceptance/mig/vm/vm-a0-refusal.sh": "s\n"})
        rc, out = run("git", self.t, "HEAD~1", "HEAD", "rocky", "9", "x86_64")
        self.assertEqual(rc, 0, out)
        self.assertEqual(out.count("note:"), 2)

    def test_non_product_paths_are_notes(self):
        self.commit({"src/collect.rs": COL.replace('("rocky", "10", "aarch64")', NEW),
                     "src/accounts.rs": ACC.replace('("rocky", "10", "aarch64")', NEW),
                     "src/operate/tests.rs": "t\n", "tests/a.rs": "t\n", "CHANGELOG.md": "c\n",
                     "docs-site/src/content/a.md": "d\n", "release/acceptance/x.sh": "r\n"})
        rc, out = run("git", self.t, "HEAD~1", "HEAD", "rocky", "9", "x86_64")
        self.assertEqual(rc, 0, out)
        self.assertEqual(out.count("note:"), 5)


if __name__ == "__main__":
    unittest.main()
