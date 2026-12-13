"""release/local-gate/step_inputs.py (v1.18.1 Phase 3, M-90-1): per-step input fingerprints and the
gate evidence reuse decision. Positive cases (the same inputs in another commit, a change that does
not touch a step, mixing executed and reused steps) and the fail-closed cases (changed inputs,
commands or environment, forged or replaced evidence, failed / incomplete / not-run origins, unknown
schemas, circular or missing origins, old logs, a non-reusable step).

Run: python3 -m unittest discover -s release/tests
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import gatelog_fixture as gf  # noqa: E402

si = gf.si
REPO = os.path.dirname(os.path.dirname(HERE))
TOOL = gf.SI_FILE

BASE_FILES = {
    "Cargo.toml": b'[package]\nname = "fixture"\nversion = "0.1.0"\nedition = "2021"\n',
    "Cargo.lock": b"# lock\nversion = 4\n",
    "build.rs": b"fn main() {}\n",
    "src/lib.rs": b"pub fn f() {}\n",
    "tests/audit.rs": b"#[test]\nfn t() {}\n",
    "tests/fixtures/data.txt": b"fixture\n",
    "tests/common/exec_stub.rs": b"pub fn stub() {}\n",
    "tests/installer/test_install.py": b"print('installer')\n",
    "install.sh": b"#!/bin/sh\necho install\n",
    "docs-site/public/install.sh": b"#!/bin/sh\necho install\n",
    "gateway/Cargo.toml": b'[package]\nname = "gw"\nversion = "0.1.0"\n',
    "gateway/Cargo.lock": b"# gw lock\n",
    "gateway/src/lib.rs": b"pub fn g() {}\n",
    "skills/builtin/a/SKILL.md": b"# a\n",
    "release/tests/test_x.py": b"print('x')\n",
    "README.md": b"# readme\n",
}
BASE_FILES.update(gf.tool_files())

REUSABLE_ON_README = {"root-fmt", "installer-test", "gateway-fmt", "gateway-clippy"}


class Fixture(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="si-")
        self.addCleanup(shutil.rmtree, self.tmp)
        self.repo = os.path.join(self.tmp, "repo")
        os.makedirs(self.repo)
        self.git("init", "-q")
        self.c0 = self.commit(BASE_FILES)

    def git(self, *a, data=None):
        return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid",
                               "-c", "commit.gpgsign=false", "-C", self.repo] + list(a), input=data,
                              check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout.decode().strip()

    def commit(self, write=None, remove=(), empty=False, chmod=None, symlink=None, rename=None):
        for p, b in (write or {}).items():
            full = os.path.join(self.repo, *p.split("/"))
            os.makedirs(os.path.dirname(full), exist_ok=True)
            with open(full, "wb") as h:
                h.write(b)
        for p in remove:
            os.remove(os.path.join(self.repo, *p.split("/")))
        if rename:
            self.git("mv", rename[0], rename[1])
        if chmod:
            os.chmod(os.path.join(self.repo, *chmod.split("/")), 0o755)
        if symlink:
            os.symlink(symlink[1], os.path.join(self.repo, *symlink[0].split("/")))
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "c", *(["--allow-empty"] if empty else []))
        return self.git("rev-parse", "HEAD")

    def fps(self, c):
        return si.fingerprints(self.repo, c, gf.SPEC_RAW)[0]["steps"]

    def changed(self, a, b):
        fa, fb = self.fps(a), self.fps(b)
        return {n for n in si.STEPS if fa[n]["fingerprint"] != fb[n]["fingerprint"]}

    def evaluate(self, cand_commit, cand_log, origins):
        return si.evaluate(self.repo, cand_commit, cand_log, origins, gf.TOOL_RAW, gf.SPEC_RAW)

    def origin(self, commit=None, **kw):
        raw = gf.gate_log(self.repo, commit or self.c0, **kw)
        return ("o1", raw, gf.sha(raw))

    def statuses(self, rec):
        return {e["name"]: e["status"] for e in rec["steps"]}


class Consistency(unittest.TestCase):
    def test_the_spec_names_the_pinned_gate(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("chk", os.path.join(gf.REL, "check_acceptance_manifest.py"))
        chk = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(chk)
        self.assertEqual(list(chk.LINUX_GATE_STEPS), si.STEPS)
        for n in si.STEPS:
            self.assertEqual(gf.COMMANDS[n], chk.LINUX_GATE_STEPS[n][0], n)
        spec2 = importlib.util.spec_from_file_location("gr", os.path.join(gf.REL, "local-gate", "gate-record.py"))
        gr = importlib.util.module_from_spec(spec2)
        spec2.loader.exec_module(gr)
        self.assertEqual(gr.STEPS, si.STEPS)
        with open(os.path.join(gf.REL, "local-gate", "vm", "linux-gate.sh")) as h:
            sh = h.read()
        self.assertIn('ALL_STEPS="%s"' % " ".join(si.STEPS), sh)
        for n in si.STEPS:
            self.assertIn("run %s %s" % (n, gf.COMMANDS[n]), sh, n)
        si.load_spec(gf.SPEC_RAW)

    def test_gateway_sources_reach_only_covered_paths(self):
        """Every path a gateway source names outside gateway/ (#[path], include_str!/include_bytes!,
        ../ from CARGO_MANIFEST_DIR) is an input of the gateway steps or the root binary of the same run."""
        files = subprocess.run(["git", "-C", REPO, "ls-files", "gateway"], stdout=subprocess.PIPE,
                               check=True).stdout.decode().split()
        spec = gf.SPEC
        found = 0
        for f in files:
            if not f.endswith(".rs"):
                continue
            with open(os.path.join(REPO, f), encoding="utf-8") as h:
                text = h.read()
            d = os.path.dirname(f)
            for kind, rx in (("path", r'#\[path\s*=\s*"([^"]+)"\]'), ("include", r'include_(?:str|bytes)!\(\s*"([^"]+)"'),
                             ("runtime", r'CARGO_MANIFEST_DIR"\)\s*,\s*"(/\.\./[^"]+)"'),
                             ("runtime", r'CARGO_MANIFEST_DIR"\)\)\.join\("(\.\./[^"]+)"\)')):
                for m in re.finditer(rx, text):
                    rel = m.group(1).lstrip("/")
                    base = "gateway" if kind == "runtime" else d
                    p = os.path.normpath(os.path.join(base, rel)).replace(os.sep, "/")
                    if p.startswith("gateway/"):
                        continue
                    found += 1
                    if kind == "runtime":
                        self.assertTrue(p.startswith("target/"), (f, p))
                        self.assertEqual(spec["steps"]["gateway-test"]["same_run"], ["root-test"])
                        continue
                    for step in ("gateway-clippy",) + (("gateway-fmt",) if kind == "path" else ()):
                        self.assertTrue(si.selects(spec["steps"][step], spec["always"], p), (step, f, p))
        self.assertGreater(found, 0, "the scan found nothing: the patterns no longer match the sources")


class Fingerprint(Fixture):
    def test_deterministic(self):
        a = si.fingerprints(self.repo, self.c0, gf.SPEC_RAW)[0]
        b = si.fingerprints(self.repo, self.c0, gf.SPEC_RAW)[0]
        self.assertEqual(a, b)
        self.assertEqual(a["schema"], "sinter-step-inputs/1")
        for n in si.STEPS:
            self.assertRegex(a["steps"][n]["fingerprint"], r"^[0-9a-f]{64}$")
        env = dict(os.environ, LC_ALL="C", TZ="UTC")
        out = subprocess.run([sys.executable, "-I", os.path.join(self.repo, "release/local-gate/step_inputs.py"),
                              "fingerprint", "--repo", self.repo, "--commit", self.c0, "--json-line"],
                             stdout=subprocess.PIPE, check=True, env=env, cwd=self.tmp).stdout
        self.assertEqual(json.loads(out), a)

    def test_same_tree_other_commit(self):
        c1 = self.commit(empty=True)
        self.assertNotEqual(c1, self.c0)
        self.assertEqual(self.changed(self.c0, c1), set())

    def test_unrelated_document_change(self):
        c1 = self.commit({"README.md": b"# changed\n"})
        self.assertEqual(self.changed(self.c0, c1), set(si.STEPS) - REUSABLE_ON_README)

    def test_changes_outside_a_step(self):
        c1 = self.commit({"gateway/src/lib.rs": b"pub fn g2() {}\n"})
        ch = self.changed(self.c0, c1)
        self.assertNotIn("installer-test", ch)
        self.assertNotIn("root-fmt", ch)
        self.assertIn("gateway-fmt", ch)
        c2 = self.commit({"install.sh": b"#!/bin/sh\necho v2\n"})
        ch = self.changed(c1, c2)
        self.assertEqual(ch & {"root-fmt", "gateway-fmt", "gateway-clippy"}, set())
        self.assertIn("installer-test", ch)

    def test_product_source_change(self):
        c1 = self.commit({"src/lib.rs": b"pub fn f2() {}\n"})
        ch = self.changed(self.c0, c1)
        self.assertTrue({"root-fmt", "root-clippy", "root-test", "gateway-test"} <= ch)
        self.assertNotIn("installer-test", ch)

    def test_test_code_and_fixture_change(self):
        c1 = self.commit({"tests/fixtures/data.txt": b"changed\n"})
        ch = self.changed(self.c0, c1)
        self.assertIn("root-test", ch)
        self.assertNotIn("root-fmt", ch)
        c2 = self.commit({"tests/audit.rs": b"#[test]\nfn t2() {}\n"})
        self.assertIn("root-fmt", self.changed(c1, c2))
        c3 = self.commit({"tests/common/exec_stub.rs": b"pub fn stub2() {}\n"})
        self.assertTrue({"gateway-fmt", "gateway-clippy"} <= self.changed(c2, c3))

    def test_lockfile_build_script_and_generation_input(self):
        c1 = self.commit({"Cargo.lock": b"# lock\nversion = 4\n# changed\n"})
        self.assertTrue({"root-fmt", "root-clippy", "root-test"} <= self.changed(self.c0, c1))
        c2 = self.commit({"build.rs": b"fn main() { println!(); }\n"})
        self.assertTrue({"root-fmt", "root-clippy"} <= self.changed(c1, c2))
        c3 = self.commit({"skills/builtin/a/SKILL.md": b"# a2\n"})
        ch = self.changed(c2, c3)
        self.assertIn("root-clippy", ch)
        self.assertNotIn("root-fmt", ch)
        c4 = self.commit({"gateway/Cargo.lock": b"# gw lock 2\n"})
        self.assertTrue({"gateway-fmt", "gateway-clippy", "gateway-test"} <= self.changed(c3, c4))

    def test_added_removed_renamed_mode_and_symlink(self):
        c1 = self.commit({"tests/installer/extra.txt": b"x\n"})
        self.assertIn("installer-test", self.changed(self.c0, c1))
        c2 = self.commit(remove=["tests/installer/extra.txt"])
        self.assertEqual(self.changed(self.c0, c2), set())
        c3 = self.commit(rename=("tests/audit.rs", "tests/audit2.rs"))
        self.assertIn("root-fmt", self.changed(c2, c3))
        c4 = self.commit(chmod="install.sh")
        self.assertIn("installer-test", self.changed(c3, c4))
        c5 = self.commit(symlink=("tests/installer/link", "../../install.sh"))
        self.assertIn("installer-test", self.changed(c4, c5))

    def test_submodule_and_content_changing_attributes_refuse(self):
        self.git("update-index", "--add", "--cacheinfo", "160000,%s,vendor/sub" % self.c0)
        self.git("commit", "-q", "-m", "gitlink")
        c1 = self.git("rev-parse", "HEAD")
        fp = self.fps(c1)
        self.assertIsNone(fp["root-test"]["fingerprint"])
        self.assertIn("submodule", fp["root-test"]["reason"])
        self.assertIsNotNone(fp["root-fmt"]["fingerprint"])  # not selected there
        c2 = self.commit({".gitattributes": b"*.bin filter=lfs diff=lfs\n"})
        with self.assertRaises(si.Refused):
            self.fps(c2)

    def test_worktree_must_equal_the_commit(self):
        fp = si.fingerprints(self.repo, self.c0, gf.SPEC_RAW, worktree=self.repo)[0]["steps"]
        self.assertTrue(all(fp[n]["fingerprint"] for n in si.STEPS))
        with open(os.path.join(self.repo, "install.sh"), "ab") as h:
            h.write(b"# local edit\n")
        fp = si.fingerprints(self.repo, self.c0, gf.SPEC_RAW, worktree=self.repo)[0]["steps"]
        self.assertIsNone(fp["installer-test"]["fingerprint"])
        self.assertIn("working tree differs", fp["installer-test"]["reason"])
        self.assertIsNotNone(fp["root-fmt"]["fingerprint"])

    def test_spec_is_validated(self):
        bad = json.loads(gf.SPEC_RAW)
        bad["schema"] = "sinter-step-inputs/9"
        with self.assertRaises(si.Refused):
            si.load_spec(json.dumps(bad).encode())
        bad = json.loads(gf.SPEC_RAW)
        bad["steps"]["root-fmt"]["environment"].remove("os")
        with self.assertRaises(si.Refused):
            si.load_spec(json.dumps(bad).encode())
        bad = json.loads(gf.SPEC_RAW)
        del bad["steps"]["gateway-test"]
        with self.assertRaises(si.Refused):
            si.load_spec(json.dumps(bad).encode())
        bad = json.loads(gf.SPEC_RAW)
        bad["steps"]["root-fmt"]["include"].append({"all": True, "path": "x"})
        with self.assertRaises(si.Refused):
            si.load_spec(json.dumps(bad).encode())


class Decision(Fixture):
    def test_mixed_executed_and_reused(self):
        c1 = self.commit({"README.md": b"# changed\n"})
        run = sorted(set(si.STEPS) - REUSABLE_ON_README, key=si.STEPS.index)
        cand = gf.gate_log(self.repo, c1, executed=run)
        rec = self.evaluate(c1, cand, [self.origin()])
        st = self.statuses(rec)
        self.assertEqual(rec["verdict"], "PASS", json.dumps(rec, indent=1))
        for n in REUSABLE_ON_README:
            self.assertEqual(st[n], "REUSED", n)
        for n in run:
            self.assertEqual(st[n], "EXECUTED", n)
        e = next(x for x in rec["steps"] if x["name"] == "root-fmt")
        self.assertEqual((e["origin"], e["origin_commit"]), ("o1", self.c0))
        self.assertEqual(e["origin_fingerprint"], e["candidate_fingerprint"])
        self.assertEqual(rec["counts"]["REUSED"], 4)
        self.assertEqual(rec, self.evaluate(c1, cand, [self.origin()]))  # deterministic

    def test_same_inputs_other_commit_reuses_all_but_the_commit_bound_step(self):
        c1 = self.commit(empty=True)
        cand = gf.gate_log(self.repo, c1, executed=["checker-test"])
        rec = self.evaluate(c1, cand, [self.origin()])
        self.assertEqual(rec["verdict"], "PASS")
        st = self.statuses(rec)
        self.assertEqual(st["checker-test"], "EXECUTED")
        self.assertEqual({n for n, s in st.items() if s == "REUSED"}, set(si.STEPS) - {"checker-test"})
        self.assertEqual(next(x for x in rec["steps"] if x["name"] == "root-test")["inventory"], "root")

    def test_commit_bound_step_is_never_reused(self):
        c1 = self.commit(empty=True)
        cand = gf.gate_log(self.repo, c1, executed=["root-fmt"])  # a run selects at least one step
        rec = self.evaluate(c1, cand, [self.origin()])
        self.assertEqual(self.statuses(rec)["checker-test"], "RERUN-REQUIRED")
        self.assertEqual(rec["verdict"], "RERUN-REQUIRED")
        self.assertIn("commit-bound", next(x for x in rec["steps"] if x["name"] == "checker-test")["reason"])

    def refused(self, cand_commit, cand, origin, step, needle):
        rec = self.evaluate(cand_commit, cand, [origin])
        e = next(x for x in rec["steps"] if x["name"] == step)
        self.assertEqual(e["status"], "RERUN-REQUIRED", json.dumps(e))
        self.assertIn(needle, e["reason"])
        self.assertNotEqual(rec["verdict"], "PASS")
        return rec

    def test_changed_inputs_are_rerun(self):
        for write in ({"src/lib.rs": b"pub fn f3() {}\n"}, {"tests/audit.rs": b"#[test]\nfn t9() {}\n"},
                      {"Cargo.lock": b"# other\n"}, {"build.rs": b"fn main() { }\n"}):
            c = self.commit(write)
            cand = gf.gate_log(self.repo, c, executed=["checker-test"])
            self.refused(c, cand, self.origin(), "root-fmt", "inputs differ")

    def test_inventory_change_is_rerun(self):
        c = self.commit({"tests/new_suite.rs": b"#[test]\nfn n() {}\n"})
        cand = gf.gate_log(self.repo, c, executed=["checker-test"])
        self.refused(c, cand, self.origin(), "root-test", "inputs differ")

    def test_environment_differences_are_rerun(self):
        c1 = self.commit(empty=True)
        f0 = gf.default_facts()
        cases = [
            ("packages", {"environment": [x if not x.startswith("packages") else "packages dpkg " + "d" * 64 + " 813"
                                          for x in f0["environment"]]}, "root-test"),
            ("os", {"host": [x.replace("24.04", "26.04") for x in f0["host"]]}, "root-fmt"),
            ("toolchain", {"host": [x.replace("1.98.1", "1.99.0") for x in f0["host"]]}, "root-fmt"),
            ("env_names", {"cargo": ["CARGO_INCREMENTAL=<set>"]}, "root-fmt"),
            ("harness", {"harness": ["e" * 64 + "  linux-gate.sh", "c" * 64 + "  relv-host-lib.sh"]}, "gateway-fmt"),
            ("kernel", {"environment": [x if not x.startswith("kernel") else "kernel 6.9.0" for x in f0["environment"]]},
             "installer-test"),
        ]
        for fact, facts, step in cases:
            cand = gf.gate_log(self.repo, c1, executed=["checker-test"], facts=facts)
            self.refused(c1, cand, self.origin(), step, "environment fact %s differs" % fact)
        cand = gf.gate_log(self.repo, c1, executed=["checker-test"],
                           facts={"platform": ["machine x86_64", "vm unknown", "container none"]})
        self.refused(c1, cand, self.origin(), "root-fmt", "environment fact execution was not observed")

    def test_other_command_is_rerun(self):
        c1 = self.commit(empty=True)
        cand = gf.gate_log(self.repo, c1, executed=["checker-test"])
        org = self.origin(commands={"root-fmt": "cargo fmt"})
        self.refused(c1, cand, org, "root-fmt", "another command")
        cand2 = gf.gate_log(self.repo, c1, executed=["root-fmt", "checker-test"], commands={"root-fmt": "cargo fmt"})
        rec = self.evaluate(c1, cand2, [self.origin()])
        self.assertEqual(self.statuses(rec)["root-fmt"], "INDETERMINATE")

    def test_forged_fingerprint_makes_the_origin_unusable(self):
        c1 = self.commit({"src/lib.rs": b"pub fn forged() {}\n"})
        cand = gf.gate_log(self.repo, c1, executed=["checker-test"])
        real = si.fingerprints(self.repo, self.c0, gf.SPEC_RAW)[0]
        real["steps"]["root-fmt"]["fingerprint"] = self.fps(c1)["root-fmt"]["fingerprint"]
        org = self.origin(step_inputs=json.dumps(real, sort_keys=True, separators=(",", ":")))
        rec = self.refused(c1, cand, org, "root-fmt", "forged or altered")
        self.assertFalse(rec["origins"][0]["usable"])

    def test_replaced_or_unapproved_origin_log(self):
        c1 = self.commit(empty=True)
        cand = gf.gate_log(self.repo, c1, executed=["checker-test"])
        oid, raw, _ = self.origin()
        self.refused(c1, cand, (oid, raw, "0" * 64), "root-fmt", "approved SHA-256")
        self.refused(c1, cand, (oid, raw + b"\n", gf.sha(raw)), "root-fmt", "approved SHA-256")

    def test_failed_incomplete_and_not_run_origins(self):
        c1 = self.commit(empty=True)
        cand = gf.gate_log(self.repo, c1, executed=["checker-test"])
        self.refused(c1, cand, self.origin(fail="gateway-test"), "root-fmt", "did not pass")
        self.refused(c1, cand, self.origin(end=False), "root-fmt", "did not pass")
        self.refused(c1, cand, self.origin(executed=["root-clippy", "checker-test"]), "root-fmt",
                     "did not execute this step itself")
        # gateway-test reused only if root-test ran in the same origin run
        org = self.origin(executed=[n for n in si.STEPS if n != "root-test"])
        self.refused(c1, cand, org, "gateway-test", "prerequisite root-test")

    def test_unknown_schema_and_old_logs(self):
        c1 = self.commit(empty=True)
        cand = gf.gate_log(self.repo, c1, executed=["checker-test"])
        fp = si.fingerprints(self.repo, self.c0, gf.SPEC_RAW)[0]
        fp["schema"] = "sinter-step-inputs/2"
        self.refused(c1, cand, self.origin(step_inputs=json.dumps(fp)), "root-fmt", "unknown step-inputs schema")
        old = self.origin(omit=("environment", "harness", "step-inputs", "selection"), not_selected=())
        self.refused(c1, cand, old, "root-fmt", "dry run only")

    def test_circular_and_missing_origins(self):
        c1 = self.commit(empty=True)
        cand = gf.gate_log(self.repo, c1, executed=["checker-test"])
        self.refused(c1, cand, ("self", cand, gf.sha(cand)), "root-fmt", "circular reference")
        rec = self.evaluate(c1, cand, [])
        self.assertEqual(self.statuses(rec)["root-fmt"], "RERUN-REQUIRED")
        self.assertIn("no origin", next(x for x in rec["steps"] if x["name"] == "root-fmt")["reason"])
        a = self.origin()
        rec = self.evaluate(c1, cand, [a, a])
        self.assertFalse(rec["origins"][1]["usable"])
        self.assertIn("unique", rec["origins"][1]["reason"])

    def test_candidate_log_problems(self):
        c1 = self.commit(empty=True)
        org = self.origin()
        fp = si.fingerprints(self.repo, self.c0, gf.SPEC_RAW)[0]  # the origin's, not the candidate's
        fp["commit"] = c1
        bad = gf.gate_log(self.repo, c1, executed=["checker-test"], step_inputs=json.dumps(fp))
        c2 = self.commit({"README.md": b"# other\n"})
        bad2 = gf.gate_log(self.repo, c2, executed=["checker-test"],
                           step_inputs=json.dumps(dict(si.fingerprints(self.repo, c1, gf.SPEC_RAW)[0], commit=c2)))
        rec = self.evaluate(c2, bad2, [org])
        self.assertEqual(rec["verdict"], "INDETERMINATE")
        self.assertIn("recomputation", " ".join(rec["candidate"]["problems"]))
        rec = self.evaluate(c1, gf.gate_log(self.repo, self.c0, executed=["checker-test"]), [org])
        self.assertEqual(rec["verdict"], "INDETERMINATE")  # the log is of another commit
        cand = gf.gate_log(self.repo, c1, executed=["root-fmt", "gateway-test", "checker-test"])
        rec = self.evaluate(c1, cand, [org])
        self.assertEqual(self.statuses(rec)["gateway-test"], "INDETERMINATE")  # root-test not in the same run
        cand = gf.gate_log(self.repo, c1, executed=["root-fmt", "root-clippy"], fail="root-clippy")
        rec = self.evaluate(c1, cand, [org])
        self.assertEqual(rec["verdict"], "FAIL")
        self.assertEqual(self.statuses(rec)["root-test"], "NOT-RUN")
        self.assertIsNotNone(bad)

    def test_a_step_that_cannot_be_reused_is_never_pass(self):
        c1 = self.commit({"src/lib.rs": b"pub fn h() {}\n"})
        cand = gf.gate_log(self.repo, c1, executed=["checker-test"])
        rec = self.evaluate(c1, cand, [self.origin()])
        self.assertEqual(rec["verdict"], "RERUN-REQUIRED")
        self.assertNotIn("REUSED", {self.statuses(rec)[n] for n in ("root-fmt", "root-clippy", "root-test")})


class Cli(Fixture):
    def run_tool(self, *a, tool=None):
        p = subprocess.run([sys.executable, "-I", tool or os.path.join(self.repo, "release/local-gate/step_inputs.py")]
                           + list(a), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, cwd=self.tmp)
        return p.returncode, p.stdout.decode()

    def write(self, name, data):
        p = os.path.join(self.tmp, name)
        with open(p, "wb") as h:
            h.write(data)
        return p

    def test_decide_writes_once_and_maps_the_verdict(self):
        c1 = self.commit({"README.md": b"# changed\n"})
        run = [n for n in si.STEPS if n not in REUSABLE_ON_README]
        cand = self.write("cand.log", gf.gate_log(self.repo, c1, executed=run))
        oraw = gf.gate_log(self.repo, self.c0)
        org = self.write("o1.log", oraw)
        out = os.path.join(self.tmp, "decision.json")
        args = ["decide", "--repo", self.repo, "--candidate-commit", c1, "--candidate-log", cand,
                "--origin", "o1", org, gf.sha(oraw), "--out", out]
        rc, text = self.run_tool(*args)
        self.assertEqual(rc, 0, text)
        self.assertIn("GATE-REUSE PASS executed=4 reused=4", text)
        with open(out, "rb") as h:
            rec = json.loads(h.read())
        with open(cand, "rb") as h:
            craw = h.read()
        self.assertEqual(rec, si.evaluate(self.repo, c1, craw, [("o1", oraw, gf.sha(oraw))], gf.TOOL_RAW, gf.SPEC_RAW))
        rc, text = self.run_tool(*args)
        self.assertEqual(rc, 4, text)
        self.assertNotIn("GATE-REUSE PASS", text)
        cand2 = self.write("cand2.log", gf.gate_log(self.repo, c1, executed=["checker-test"]))
        rc, text = self.run_tool("decide", "--repo", self.repo, "--candidate-commit", c1, "--candidate-log", cand2,
                                 "--origin", "o1", org, gf.sha(oraw), "--out", out + "2")
        self.assertEqual(rc, 2, text)

    def test_replaced_tool_is_refused(self):
        c1 = self.commit(empty=True)
        cand = self.write("cand.log", gf.gate_log(self.repo, c1, executed=["checker-test"]))
        fake = self.write("step_inputs.py", gf.TOOL_RAW + b"\n# replaced\n")
        rc, text = self.run_tool("decide", "--repo", self.repo, "--candidate-commit", c1, "--candidate-log", cand,
                                 "--out", os.path.join(self.tmp, "d.json"), tool=fake)
        self.assertEqual(rc, 3, text)
        self.assertIn("replaced tool", text)
        rc, text = self.run_tool("fingerprint", "--repo", self.repo, "--commit", c1, tool=fake)
        self.assertEqual(rc, 3, text)

    def test_dry_run_is_never_a_decision(self):
        c1 = self.commit({"README.md": b"# changed\n"})
        old = self.write("old.log", gf.gate_log(self.repo, self.c0, omit=("environment", "harness", "step-inputs",
                                                                           "selection"), not_selected=()))
        out = os.path.join(self.tmp, "dry.json")
        rc, text = self.run_tool("dry-run", "--repo", self.repo, "--tools-commit", c1, "--origin-commit", self.c0,
                                 "--candidate-commit", c1, "--origin-log", old, "--out", out)
        self.assertEqual(rc, 0, text)
        self.assertIn("not a reuse decision", text)
        with open(out) as h:
            rec = json.load(h)
        self.assertEqual((rec["verdict"], rec["formal_reuse"], rec["mode"]), ("DRY-RUN", False, "dry-run"))
        st = {e["name"]: e for e in rec["steps"]}
        self.assertEqual(st["root-fmt"]["inputs"], "SAME")
        self.assertEqual(st["root-test"]["inputs"], "DIFFERENT")
        self.assertEqual(st["root-test"]["changed_paths"], ["README.md"])
        self.assertIn("harness", st["root-fmt"]["environment_not_recorded"])
        self.assertEqual(sorted(rec["origin_log"]["missing_sections"]), ["environment", "harness", "selection", "step-inputs"])
        self.assertFalse(rec["origin_log"]["step_inputs_recorded"])


if __name__ == "__main__":
    unittest.main()
