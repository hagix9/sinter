"""release/check_workflow_contract.py (v1.18.0,
docs/design/v1.18.0/release-hardening.md §3.2, V117-L25/L27): every
repository script a workflow, release/verify-local.sh or a script header
calls exists and accepts the arguments; the CI jobs cover every verify-local
step except the listed exclusions.

Run: python3 -m unittest discover -s release/tests
"""
import io
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout

HERE = os.path.dirname(os.path.abspath(__file__))
REL = os.path.dirname(HERE)
REPO = os.path.dirname(REL)
sys.path.insert(0, REL)
import check_workflow_contract as cwc  # noqa: E402


def run(argv):
    buf = io.StringIO()
    with redirect_stdout(buf):
        rc = cwc.main(argv)
    return rc, buf.getvalue()


class RealTree(unittest.TestCase):
    def test_the_contract_holds(self):
        rc, out = run(["--repo", REPO])
        self.assertEqual(rc, 0, out)

    def test_ci_runs_its_checks_through_verify_local(self):
        cmds = []
        for _, text in cwc.run_blocks(os.path.join(REPO, ".github/workflows/ci.yml")):
            cmds += cwc.simple_commands(cwc.substitute(text))
        called = [rel for argv in cmds for rel, _ in cwc.invocations(argv)]
        self.assertEqual(set(called), {"release/verify-local.sh"})
        # no step of ci.yml calls cargo, python or node directly any more
        direct = [argv for argv in cmds if argv and argv[0] in ("cargo", "python3", "node")]
        self.assertEqual(direct, [])
        with open(os.path.join(REPO, ".github/workflows/ci.yml"), encoding="utf-8") as f:
            text = f.read()
        self.assertNotIn("--plan", text)
        self.assertNotIn("union is checked to be the whole suite", text)
        self.assertNotIn("Proves that the four shards together", text)

    def test_ci_records_and_verifies_the_shards(self):
        with open(os.path.join(REPO, ".github/workflows/ci.yml"), encoding="utf-8") as f:
            text = f.read()
        self.assertIn("release-tests-coverage:", text)
        self.assertIn("needs: release-tests", text)
        self.assertIn("--only release-coverage", text)
        self.assertIn("--expect-commit", text)
        for action in ("actions/upload-artifact@", "actions/download-artifact@"):
            line = [l for l in text.split("\n") if action in l][0]
            self.assertRegex(line, action + r"[0-9a-f]{40} # v\d")

    def test_the_verify_local_header_names_no_removed_option(self):
        rel = "release/verify-local.sh"
        with open(os.path.join(REPO, rel), encoding="utf-8") as f:
            head = f.read().split("set -euo pipefail")[0]
        self.assertNotIn("--check", head)


class Fixture(unittest.TestCase):
    """A copy of the scripts and workflows, changed to contain one defect."""

    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="cwc-")
        self.addCleanup(shutil.rmtree, self.d, True)
        for sub in ("release", ".github"):
            shutil.copytree(os.path.join(REPO, sub), os.path.join(self.d, sub),
                            ignore=shutil.ignore_patterns("tests", "evidence", "__pycache__", "local-gate",
                                                          "acceptance-harness"))
        os.makedirs(os.path.join(self.d, "docs-site"))
        shutil.copy(os.path.join(REPO, "docs-site/package.json"), os.path.join(self.d, "docs-site/package.json"))
        subprocess.run(["git", "init", "-q", self.d], check=True, capture_output=True)

    def edit(self, rel, old, new):
        p = os.path.join(self.d, rel)
        with open(p, encoding="utf-8") as f:
            text = f.read()
        self.assertIn(old, text)
        with open(p, "w", encoding="utf-8") as f:
            f.write(text.replace(old, new, 1))

    def broken(self, needle):
        rc, out = run(["--repo", self.d])
        self.assertEqual(rc, 1, out)
        self.assertIn(needle, out)

    def test_copy_is_clean(self):
        rc, out = run(["--repo", self.d])
        self.assertEqual(rc, 0, out)

    def test_the_v117_l25_defect_is_caught(self):
        # ci.yml called run_unittest_shard.py --check after the option was removed
        self.edit(".github/workflows/ci.yml",
                  "      - uses: actions/checkout@fbc6f3992d24b796d5a048ff273f7fcc4a7b6c09 # v5.1.0\n"
                  "      # Runs one shard",
                  "      - uses: actions/checkout@fbc6f3992d24b796d5a048ff273f7fcc4a7b6c09 # v5.1.0\n"
                  "      - run: python3 release/run_unittest_shard.py --shards 4 --check\n"
                  "      # Runs one shard")
        self.broken("release/run_unittest_shard.py refuses ['--shards', '4', '--check']")

    def test_an_unknown_step_name_is_caught(self):
        self.edit(".github/workflows/ci.yml", "--only env,fmt,", "--only env,fmtt,")
        self.broken("unknown step 'fmtt'")

    def test_a_dropped_step_is_caught(self):
        self.edit(".github/workflows/ci.yml", ",openstack-secrets,", ",")
        self.broken("verify-local step openstack-secrets is run by no ci.yml job")

    def test_an_unknown_verify_local_option_is_caught(self):
        self.edit(".github/workflows/ci.yml", "--only release-coverage --jobs 4",
                  "--only release-coverage --jobz 4")
        self.broken("release/verify-local.sh refuses")

    def test_a_missing_script_is_caught(self):
        self.edit(".github/workflows/ci.yml", "release/verify-local.sh --tee --only build,gateway-tests",
                  "release/verify-locale.sh --only build,gateway-tests")
        self.broken("release/verify-locale.sh does not exist")

    def test_a_stale_header_option_is_caught(self):
        # the leftover of audit L-15: a script header naming a removed option fails
        self.edit("release/verify-local.sh", "# What the release unittest steps prove:",
                  "# (the shards cover the suite, which run_unittest_shard.py --check proves)\n"
                  "# What the release unittest steps prove:")
        self.broken("comment names run_unittest_shard.py --check")

    def test_a_wrong_option_inside_verify_local_is_caught(self):
        self.edit("release/verify-local.sh", '--expect-shards "$jobs"', '--expected-shards "$jobs"')
        self.broken("release/run_unittest_shard.py has no option --expected-shards")

    def test_an_unknown_npm_script_is_caught(self):
        self.edit(".github/workflows/docs.yml", "npm run webmcp:check", "npm run webmcp:verify")
        self.broken("npm run webmcp:verify: no such script")


class Reader(unittest.TestCase):
    def test_run_blocks_and_commands(self):
        d = tempfile.mkdtemp(prefix="cwr-")
        self.addCleanup(shutil.rmtree, d, True)
        p = os.path.join(d, "w.yml")
        with open(p, "w", encoding="utf-8") as f:
            f.write("jobs:\n  a:\n    steps:\n      - run: echo one\n      - name: x\n        run: |\n"
                    "          A=1 python3 release/x.py --a ${{ matrix.shard }} \\\n            --b 2 && bash release/y.sh -q\n"
                    "          # python3 release/z.py --never\n      - run: true\n")
        blocks = cwc.run_blocks(p)
        self.assertEqual([b[1].split("\n")[0] for b in blocks], ["echo one", "A=1 python3 release/x.py --a ${{ matrix.shard }} \\", "true"])
        cmds = cwc.simple_commands(cwc.substitute(blocks[1][1]))
        inv = [i for c in cmds for i in cwc.invocations(c)]
        self.assertEqual(inv, [("release/x.py", ["--a", "0", "--b", "2"]), ("release/y.sh", ["-q"])])


if __name__ == "__main__":
    unittest.main()
