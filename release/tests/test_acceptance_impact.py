"""release/acceptance_impact.py and release/acceptance-impact.toml (v1.17.0,
docs/design/v1.17.0/acceptance-model.md §6): diff -> impact areas -> selected
checks per target label; unknown paths and inconsistencies fail closed.

Run: python3 -m unittest discover -s release/tests
"""
import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
REL = os.path.dirname(HERE)
sys.path.insert(0, REL)
import acceptance_impact as ai  # noqa: E402

TOOL = os.path.join(REL, "acceptance_impact.py")
CONFIG = os.path.join(REL, "acceptance-impact.toml")
IDS_PATH = os.path.join(REL, "acceptance-harness", "expected-check-ids.txt")
IDS = [l.strip() for l in open(IDS_PATH) if l.strip()]
LABELS = ["ubuntu2404", "ubuntu2604", "rocky9", "rocky10", "alma9", "alma10", "rhel9", "rhel10"]


class Table(unittest.TestCase):
    def setUp(self):
        self.t = ai.load(CONFIG, IDS_PATH)

    def sel(self, paths, lock=None):
        return ai.select(self.t, paths, lock)

    def test_table_is_consistent_and_covers_every_check(self):
        self.assertEqual(self.t["labels"], LABELS)
        covered = {c for cs in self.t["groups"].values() for c in cs}
        self.assertEqual(covered, set(IDS))

    def test_docs_only_selects_no_vm_check(self):
        r = self.sel(["docs/design/v1.17.0/acceptance-model.md", "README.md", "docs-site/src/x.ts"])
        self.assertFalse(r["full_scope"]); self.assertEqual(r["areas"], ["docs"])
        self.assertTrue(all(v["selected"] == 0 and v["not_run"] == len(IDS) for v in r["targets"].values()))

    def test_unknown_path_selects_full_scope(self):
        r = self.sel(["src/brand_new_module.rs"])
        self.assertTrue(r["full_scope"]); self.assertIn("unknown", r["areas"])
        self.assertTrue(all(v["selected"] == len(IDS) and v["not_run"] == 0 for v in r["targets"].values()))

    def test_full_scope_paths(self):
        for p in ("release/acceptance-impact.toml", "release/acceptance-harness/acceptance-target.sh",
                  "release/acceptance-harness/compat-profiles.json", "Cargo.toml"):
            with self.subTest(p):
                self.assertTrue(self.sel([p])["full_scope"])

    def test_shared_resource_code_and_cores_select_full_scope(self):
        # audit M-2: files that implement or dispatch many resource types never map to one narrow area
        for p in ("src/resources.rs", "src/model.rs", "src/accounts.rs", "src/engine.rs", "src/audit.rs", "src/obsbatch.rs",
                  "src/executor.rs", "src/platform.rs", "src/manager.rs", "src/package_removal/mod.rs", "src/targetfs.rs",
                  "src/model/file_merge.rs", "src/main.rs"):
            with self.subTest(p):
                r = self.sel([p])
                self.assertTrue(r["full_scope"], r["areas"])
                self.assertTrue(all(v["selected"] == len(IDS) for v in r["targets"].values()))

    def test_progress_selects_the_package_checks_on_every_os(self):
        r = self.sel(["src/progress.rs"])
        self.assertFalse(r["full_scope"])
        for l in LABELS:
            self.assertIn("package-progress-plain", r["targets"][l]["checks"], l)

    def test_every_source_file_is_mapped_or_full(self):
        # no file under src/ falls through to the unknown area silently (unknown would still be full scope)
        import glob
        repo = os.path.dirname(REL)
        for f in sorted(glob.glob(os.path.join(repo, "src", "**", "*"), recursive=True)):
            if os.path.isfile(f):
                rel = os.path.relpath(f, repo)
                r = self.sel([rel])
                with self.subTest(rel):
                    self.assertNotIn("unknown", r["areas"])

    def test_mcp_selects_the_stdio_smoke_on_one_rocky_and_one_ubuntu(self):
        r = self.sel(["src/mcp.rs", "src/skills/registry.rs"])
        self.assertFalse(r["full_scope"]); self.assertEqual(r["areas"], ["mcp"])
        with_checks = {l: v["checks"] for l, v in r["targets"].items() if v["selected"]}
        self.assertEqual(sorted(with_checks), ["rocky9", "ubuntu2404"])
        for checks in with_checks.values():
            self.assertIn("v117-mcp-skills-builtin", checks); self.assertNotIn("package-install-apply", checks)

    def test_observation_batching_change_selects_the_batch_checks_everywhere(self):
        r = self.sel(["src/obsbatch.rs"])
        self.assertTrue(all("v117-obsbatch-plan" in v["checks"] for v in r["targets"].values()))

    def test_dnf_change_selects_el_targets_only(self):
        r = self.sel(["src/dnfmod_engine.rs"])
        self.assertFalse(r["full_scope"])
        for l in LABELS:
            checks = r["targets"][l]["checks"]
            if l.startswith("ubuntu"):
                self.assertEqual(checks, [])
            else:
                self.assertIn("v116-dnf-module", checks); self.assertIn("artifact-sha256", checks)
                self.assertIn("no-residue", checks)

    def test_tunnel_selects_one_rocky_and_one_ubuntu(self):
        r = self.sel(["src/operate/runner.rs"])
        with_checks = sorted(l for l, v in r["targets"].items() if v["selected"])
        self.assertEqual(with_checks, ["rocky9", "ubuntu2404"])

    def test_lockfile_rules(self):
        r = self.sel(["Cargo.lock"], ["serde_json"])
        self.assertFalse(r["full_scope"])
        self.assertTrue(all(v["selected"] == 10 for v in r["targets"].values()))
        self.assertTrue(self.sel(["Cargo.lock"], ["ssh2"])["full_scope"])
        self.assertTrue(self.sel(["Cargo.lock"], None)["full_scope"])

    def test_test_only_change_selects_nothing_but_is_not_unknown(self):
        r = self.sel(["tests/cli.rs", "release/tests/test_acceptance_local.py", "src/nm_tests.rs"])
        self.assertFalse(r["full_scope"]); self.assertEqual(r["areas"], ["local"])
        # every matching rule adds its areas: a test file inside a resource directory also selects that resource
        self.assertEqual(self.sel(["src/plugin/run_tests.rs"])["areas"], ["local", "plugin"])


class Inconsistent(unittest.TestCase):
    def run_tool(self, text, *args):
        with tempfile.TemporaryDirectory() as d:
            c = os.path.join(d, "t.toml"); open(c, "w").write(text)
            p = os.path.join(d, "paths.txt"); open(p, "w").write("docs/x.md\n")
            return subprocess.run([sys.executable, TOOL, "--config", c, "--paths", p] + list(args), capture_output=True, text=True)

    def base(self):
        return open(CONFIG).read()

    def test_unknown_check_in_a_group(self):
        r = self.run_tool(self.base().replace('residue = ["no-residue", "v116-no-residue"]', 'residue = ["no-residue", "v116-no-residue", "no-such-check"]'))
        self.assertEqual(r.returncode, 2); self.assertIn("unknown checks", r.stderr)

    def test_check_without_a_group(self):
        r = self.run_tool(self.base().replace('residue = ["no-residue", "v116-no-residue"]', 'residue = ["no-residue"]'))
        self.assertEqual(r.returncode, 2); self.assertIn("without an impact group", r.stderr)

    def test_unknown_area_and_non_string_values(self):
        r = self.run_tool(self.base().replace('areas = ["discover"]', 'areas = ["nonexistent"]'))
        self.assertEqual(r.returncode, 2)
        r = self.run_tool(self.base().replace('version = "1"', 'version = 1'))
        self.assertEqual(r.returncode, 2)

    def test_bad_range_is_a_clear_error(self):
        # audit L-7: never a traceback
        for rng in ("main;reboot", "a..b..c", "a...b", "..b", "a..", "a..b..", "-p..HEAD", "HEAD..-p"):
            with self.subTest(rng=rng):
                r = subprocess.run([sys.executable, TOOL, rng], capture_output=True, text=True)
                self.assertEqual(r.returncode, 2, r.stderr); self.assertIn("INVALID RANGE", r.stderr)
                self.assertNotIn("Traceback", r.stderr)
        r = subprocess.run([sys.executable, TOOL], capture_output=True, text=True)
        self.assertEqual(r.returncode, 64)


class GitRange(unittest.TestCase):
    def test_range_on_a_scratch_repository(self):
        with tempfile.TemporaryDirectory() as d:
            g = ["git", "-C", d, "-c", "user.name=fixture", "-c", "user.email=fixture@example.invalid"]
            subprocess.run(["git", "init", "-q", d], check=True)
            os.makedirs(os.path.join(d, "src"))
            open(os.path.join(d, "Cargo.lock"), "w").write('[[package]]\nname = "ssh2"\nversion = "0.9.4"\n\n[[package]]\nname = "serde"\nversion = "1.0.1"\n')
            open(os.path.join(d, "src", "dnfmod.rs"), "w").write("a\n")
            subprocess.run(g + ["add", "-A"], check=True); subprocess.run(g + ["commit", "-qm", "a"], check=True)
            open(os.path.join(d, "Cargo.lock"), "w").write('[[package]]\nname = "ssh2"\nversion = "0.9.4"\n\n[[package]]\nname = "serde"\nversion = "1.0.2"\n')
            open(os.path.join(d, "src", "dnfmod.rs"), "w").write("b\n")
            subprocess.run(g + ["commit", "-qam", "b"], check=True)
            r = subprocess.run([sys.executable, TOOL, "HEAD~1..HEAD", "--repo", d, "--json"], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            doc = json.loads(r.stdout)
            self.assertEqual(doc["lock_crates_changed"], ["serde"])
            self.assertFalse(doc["full_scope"])
            self.assertEqual(doc["areas"], ["deps", "pkg-dnf"])
            self.assertEqual(doc["targets"]["ubuntu2404"]["selected"], 10)
            r = subprocess.run([sys.executable, TOOL, "HEAD~5..HEAD", "--repo", d], capture_output=True, text=True)
            self.assertEqual(r.returncode, 3)


if __name__ == "__main__":
    unittest.main()
