"""release/osv-scan.sh (V19-SEC-03): the advisory scan covers the Cargo
lockfiles and the documentation site's npm lockfile, the workflow and
release/verify-local.sh both run it, and only the scanner's exit status
decides (a missing lockfile, a wrong scanner version or a scanner error is
never a pass).

Run: python3 -m unittest discover -s release/tests
"""
import os
import re
import shutil
import stat
import subprocess
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
REL = os.path.dirname(HERE)
REPO = os.path.dirname(REL)
SCRIPT = os.path.join(REL, "osv-scan.sh")
EXPECTED = ["Cargo.lock", "gateway/Cargo.lock", "docs-site/package-lock.json"]

# A stand-in scanner: prints a version, records its arguments, exits with $FAKE_RC.
FAKE = """#!/bin/sh
if [ "$1" = "--version" ]; then
  echo "osv-scanner version: ${FAKE_VERSION:-2.6.0}"
  echo "osv-scalibr version: 0.0.0"
  exit 0
fi
printf '%s\\n' "$@" > "$FAKE_ARGS"
echo "No issues found"
exit "${FAKE_RC:-0}"
"""


def read(rel):
    with open(os.path.join(REPO, rel), encoding="utf-8") as f:
        return f.read()


class ScriptAgainstFakeScanner(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="osv-scan-test-")
        self.repo = os.path.join(self.tmp, "repo")
        os.makedirs(os.path.join(self.repo, "release"))
        shutil.copy(SCRIPT, os.path.join(self.repo, "release", "osv-scan.sh"))
        for rel in EXPECTED:
            p = os.path.join(self.repo, rel)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "w", encoding="utf-8") as f:
                f.write("# synthetic lockfile\n")
        subprocess.run(["git", "init", "-q", self.repo], check=True)
        self.fake = os.path.join(self.tmp, "osv-scanner")
        with open(self.fake, "w", encoding="utf-8") as f:
            f.write(FAKE)
        os.chmod(self.fake, stat.S_IRWXU)
        self.args = os.path.join(self.tmp, "args.txt")

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def scan(self, rc=0, version="2.6.0", binary=None):
        env = dict(os.environ, FAKE_RC=str(rc), FAKE_VERSION=version, FAKE_ARGS=self.args)
        return subprocess.run(["bash", "release/osv-scan.sh", binary or self.fake], cwd=self.repo, env=env,
                              capture_output=True, text=True)

    def test_every_lockfile_is_scanned(self):
        r = self.scan()
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(self.args, encoding="utf-8") as f:
            argv = f.read().split("\n")[:-1]
        self.assertEqual(argv[:2], ["scan", "source"])
        self.assertEqual(argv[2:], [x for rel in EXPECTED for x in ("--lockfile", rel)])

    def test_an_advisory_fails(self):
        r = self.scan(rc=1)
        self.assertEqual(r.returncode, 1)
        self.assertIn("status 1", r.stderr)

    def test_a_scanner_error_fails(self):
        r = self.scan(rc=127)
        self.assertEqual(r.returncode, 1)
        self.assertIn("status 127", r.stderr)

    def test_another_scanner_version_is_refused_before_scanning(self):
        r = self.scan(version="2.5.9")
        self.assertEqual(r.returncode, 2)
        self.assertFalse(os.path.exists(self.args))

    def test_a_missing_lockfile_is_refused_before_scanning(self):
        os.unlink(os.path.join(self.repo, "docs-site", "package-lock.json"))
        r = self.scan()
        self.assertEqual(r.returncode, 2)
        self.assertIn("docs-site/package-lock.json", r.stderr)
        self.assertFalse(os.path.exists(self.args))

    def test_a_missing_scanner_is_refused(self):
        r = self.scan(binary=os.path.join(self.tmp, "absent"))
        self.assertEqual(r.returncode, 2)

    def test_list_and_usage(self):
        r = subprocess.run(["bash", SCRIPT, "--list"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(r.stdout.split(), EXPECTED)
        for argv in ([], ["a", "b"], ["--other"]):
            self.assertEqual(subprocess.run(["bash", SCRIPT, *argv], capture_output=True).returncode, 2)


class Wiring(unittest.TestCase):
    def test_the_workflow_runs_the_shared_script(self):
        text = read(".github/workflows/advisories.yml")
        self.assertIn('release/osv-scan.sh "$bin"', text)
        # the lockfile list lives in the script only
        self.assertNotIn("--lockfile", text)
        self.assertNotRegex(text, r"continue-on-error:\s*true")
        # triggers stay manual plus the weekly schedule (no push, no pull_request)
        on = text[text.index("\non:"):text.index("\npermissions:")]
        self.assertIn("workflow_dispatch:", on)
        self.assertNotRegex(on, r"\n\s+(push|pull_request\w*):")

    def test_verify_local_runs_the_shared_script(self):
        text = read("release/verify-local.sh")
        body = text[text.index("advisories() {"):]
        body = body[:body.index("\n}\n")]
        self.assertIn('release/osv-scan.sh "$bin"', body)
        self.assertNotIn("--lockfile", body)

    def test_each_lockfile_has_its_own_config_and_no_open_ended_exception(self):
        for rel in EXPECTED:
            cfg = os.path.join(os.path.dirname(rel), "osv-scanner.toml")
            text = read(cfg)
            for block in re.split(r"(?m)^\[\[IgnoredVulns\]\]", text)[1:]:
                self.assertRegex(block, r"(?m)^ignoreUntil\s*=\s*\d{4}-\d{2}-\d{2}", cfg)


if __name__ == "__main__":
    unittest.main()
