"""release/local-gate/step_inputs.py (v1.18.1 Phase 3, M-90-1): per-step input fingerprints and the
gate evidence reuse decision. Positive cases (the same inputs in another commit, a change that does
not touch a step, mixing executed and reused steps) and the fail-closed cases (changed inputs,
commands or environment, forged or replaced evidence, failed / incomplete / not-run origins, unknown
schemas, circular or missing origins, old logs, a non-reusable step).

Run: python3 -m unittest discover -s release/tests
"""
import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import gatelog_fixture as gf  # noqa: E402

HEX = re.compile(r"^[0-9a-f]{64}$")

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
        self.assertEqual(a["schema"], "sinter-step-inputs/3")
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
        self.refused(c1, cand, self.origin(), "root-fmt", "environment fact virtualization was not observed")

    def test_other_command_is_rerun(self):
        c1 = self.commit(empty=True)
        cand = gf.gate_log(self.repo, c1, executed=["checker-test"])
        org = self.origin(commands={"root-fmt": "cargo fmt"})
        self.refused(c1, cand, org, "root-fmt", "not the pinned command")
        cand2 = gf.gate_log(self.repo, c1, executed=["root-fmt", "checker-test"], commands={"root-fmt": "cargo fmt"})
        rec = self.evaluate(c1, cand2, [self.origin()])
        self.assertEqual(self.statuses(rec)["root-fmt"], "INDETERMINATE")

    def test_forged_fingerprint_makes_the_origin_unusable(self):
        c1 = self.commit({"src/lib.rs": b"pub fn forged() {}\n"})
        cand = gf.gate_log(self.repo, c1, executed=["checker-test"])
        real = si.fingerprints(self.repo, self.c0, gf.SPEC_RAW)[0]
        real["steps"]["root-fmt"]["fingerprint"] = self.fps(c1)["root-fmt"]["fingerprint"]
        org = self.origin(step_inputs=json.dumps(real, sort_keys=True, separators=(",", ":")))
        rec = self.refused(c1, cand, org, "root-fmt", "forged, altered")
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
        self.refused(c1, cand, self.origin(end=False), "root-fmt", "did not end")
        self.refused(c1, cand, self.origin(executed=["root-clippy", "checker-test"]), "root-fmt",
                     "did not execute this step itself")
        # gateway-test reused only if root-test ran in the same origin run (the gate refuses that selection;
        # a log that claims it is not a consistent run)
        org = self.origin(executed=[n for n in si.STEPS if n != "root-test"])
        self.refused(c1, cand, org, "gateway-test", "gateway-test without root-test")

    def test_unknown_schema_and_old_logs(self):
        c1 = self.commit(empty=True)
        cand = gf.gate_log(self.repo, c1, executed=["checker-test"])
        fp = si.fingerprints(self.repo, self.c0, gf.SPEC_RAW)[0]
        fp["schema"] = "sinter-step-inputs/2"  # the Phase 3-R1 schema is refused as well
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


class CandidateRun(Fixture):
    """P3-B01: the candidate's gate log is checked as a whole before any step counts. Every case below
    has all eight step lines rc=0 (a run that looks fully executed) unless it says otherwise."""

    def decide(self, raw, commit=None, origins=()):
        c = commit or self.c0
        rec = self.evaluate(c, raw, list(origins))
        self.assertNotEqual(rec["verdict"], "PASS", json.dumps(rec["candidate"], indent=1))
        self.assertEqual(rec["counts"]["EXECUTED"] + rec["counts"]["REUSED"], 0,
                         "no step counts as executed or reused when the run is unusable")
        self.assertEqual(rec["exit"], si.EXIT[rec["verdict"]])
        return rec

    def problem(self, raw, needle, commit=None):
        rec = self.decide(raw, commit)
        self.assertEqual(rec["verdict"], "INDETERMINATE")
        self.assertIn(needle, " ".join(rec["candidate"]["problems"]))
        return rec

    def test_a_consistent_full_run_is_pass(self):
        rec = self.evaluate(self.c0, gf.gate_log(self.repo, self.c0), [])
        self.assertEqual((rec["verdict"], rec["counts"]["EXECUTED"], rec["exit"]), ("PASS", 8, 0))
        self.assertEqual(rec["candidate"]["problems"], [])

    def test_01_source_commit_differs(self):
        c1 = self.commit({"README.md": b"# c1\n"})
        raw = gf.gate_log(self.repo, c1).replace(c1.encode(), self.c0.encode(), 1)
        self.problem(raw, "not a gate run of", commit=c1)
        self.problem(gf.gate_log(self.repo, self.c0), "not a gate run of", commit=c1)

    def test_02_fingerprints_differ(self):
        fp = si.fingerprints(self.repo, self.c0, gf.SPEC_RAW)[0]
        fp["steps"]["root-test"]["fingerprint"] = "f" * 64
        self.problem(gf.gate_log(self.repo, self.c0, step_inputs=json.dumps(fp)), "differ from a recomputation")

    def test_03_gate_end_missing(self):
        self.problem(gf.gate_log(self.repo, self.c0, end=False), "did not end")

    def test_04_gate_verdict_fail(self):
        rec = self.decide(gf.gate_log(self.repo, self.c0, verdict="FAIL"))
        self.assertEqual((rec["verdict"], rec["exit"]), ("FAIL", 1))
        self.assertIn("FAIL without a recorded failure", " ".join(rec["candidate"]["problems"]))
        self.assertEqual(rec["counts"]["INDETERMINATE"], 8)

    def test_05_duplicated_section(self):
        raw = gf.gate_log(self.repo, self.c0).replace(b"== harness\n", b"== platform\nmachine x86_64\n== harness\n", 1)
        self.problem(raw, "appears more than once")

    def test_06_duplicated_gate_start_and_end(self):
        raw = gf.gate_log(self.repo, self.c0)
        self.problem(raw.replace(b"== host\n", b"== gate start 2026-09-01T00:00:01Z\n== host\n", 1), "gate start line appears 2")
        self.problem(raw + b"== gate end 2026-09-01T00:31:00Z verdict PASS\n", "more than once")

    def test_07_bad_selection(self):
        for sel in ("root-fmt,root-fmt", "nope", "root-fmt;root-clippy", ""):
            self.problem(gf.gate_log(self.repo, self.c0, selection=sel), "selection")
        self.problem(gf.gate_log(self.repo, self.c0, selection="root-fmt"), "is not selected but recorded")

    def test_08_unknown_step(self):
        raw = gf.gate_log(self.repo, self.c0).replace(b"== disk after\n", b"== step extra-test start 2026-09-01T00:03:00Z\n== disk after\n", 1)
        self.problem(raw, "unrecognised step line")

    def test_09_start_and_end_do_not_pair(self):
        raw = gf.gate_log(self.repo, self.c0)
        swapped = raw.replace(b"== step root-clippy start", b"== step root-fmt start", 1)
        self.problem(swapped, "")
        no_start = re.sub(rb"(?m)^== step installer-test start \S+\n", b"", raw)
        self.problem(no_start, "ends without its start")
        nested = raw.replace(b"== step root-fmt rc=0 end 2026-09-01T00:02:00Z\n", b"", 1)
        self.problem(nested, "starts before step root-fmt ended")
        order = raw.replace(b"== step root-fmt ", b"== step tmp-x ", ).replace(b"== step root-clippy ", b"== step root-fmt ") \
            .replace(b"== step tmp-x ", b"== step root-clippy ")
        self.problem(order, "pinned order")

    def test_10_fingerprint_record_missing_or_malformed(self):
        for bad in ("not json", "[]", '{"schema":"sinter-step-inputs/3"}', "STEP-INPUTS-REFUSED x"):
            self.problem(gf.gate_log(self.repo, self.c0, step_inputs=bad), "step-inputs")
        self.problem(gf.gate_log(self.repo, self.c0, omit=("step-inputs",)), "no step-inputs section")

    def test_11_final_checkout_check_failed(self):
        rec = self.decide(gf.gate_log(self.repo, self.c0, source_after=[self.c0, "1"]))
        self.assertEqual(rec["verdict"], "FAIL")
        forged = gf.gate_log(self.repo, self.c0, source_after=[self.c0, "1"], verdict="PASS")
        self.problem(forged, "not recorded as the unchanged commit")
        no_after = re.sub(rb"(?ms)^== disk after\n.*?(?=^== gate end)", b"", gf.gate_log(self.repo, self.c0))
        self.problem(no_after, "not recorded as the unchanged commit")

    def test_13_bad_types_json_and_unparseable_logs(self):
        self.problem(b"\xff\xfe garbage\x00", "not UTF-8")
        self.problem(b"", "gate start line appears 0")
        self.problem(gf.gate_log(self.repo, self.c0).replace(b"verdict PASS", b"verdict MAYBE"), "malformed")
        self.problem(gf.gate_log(self.repo, self.c0, step_inputs="[1, 2]"), "unknown step-inputs schema")
        self.problem(gf.gate_log(self.repo, self.c0) + b"trailing\n", "lines follow the gate end line")

    def test_14_looks_complete_without_execution_evidence(self):
        self.problem(gf.gate_log(self.repo, self.c0, bodies={"root-test": ["no results"]}), "without complete")
        self.problem(gf.gate_log(self.repo, self.c0, commands={"checker-test": "true"}), "not the pinned command")
        body = gf.SIMPLE_RESULTS + ["test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out"]
        self.problem(gf.gate_log(self.repo, self.c0, bodies={"gateway-test": body}), "records a failure")
        self.problem(gf.gate_log(self.repo, self.c0, omit=("host-inputs",)), "no '== host-inputs' section")
        raw = gf.gate_log(self.repo, self.c0).replace(b"== linux-only suites\ntests/audit.rs\n", b"", 1)
        self.problem(raw, "no '== linux-only suites' section")

    def test_gateway_test_pass_needs_the_root_binary_record(self):  # P4-N04, P6A-M02 (schema root-binary/2)
        repo, c0 = self.repo, self.c0
        h, g, run = "b" * 64, "c" * 64, "f" * 32
        ok = gf.root_binary_record(c0, run, h)
        bad = {"missing": None,
               "the P4-N04 record (no schema)": ["path target/debug/sinter", "after-root-test " + h,
                                                 "before-gateway-test " + h, "cargo-fresh yes",
                                                 "after-gateway-test " + h, "verdict ok"],
               "unknown schema": ["schema root-binary/1"] + ok[1:],
               "changed before": ok[:5] + ["before-gateway-test " + g] + ok[6:],
               "changed after": ok[:7] + ["after-gateway-test " + g] + ok[8:],
               "not fresh": ok[:6] + ["cargo-fresh unknown"] + ok[7:],
               "unknown digest": [x.replace(h, "unknown") for x in ok],
               "verdict": ok[:8] + ["verdict mismatch"],
               "extra line": ok + ["x"],
               "line twice": ok[:2] + ok[1:],
               "binary not in the build area": ok[:3] + ["binary target/debug/sinter no"] + ok[4:],
               "binary at another path": ok[:3] + ["binary target/release/sinter ok"] + ok[4:],
               "another run's build area": gf.root_binary_record(c0, "a" * 32, h),             # 14: contradictory
               "recorded commit is not the run's": gf.root_binary_record("0" * 40, run, h),    # 13
               "malformed run id": gf.root_binary_record(c0, "F" * 32, h)}
        for k, rb in bad.items():
            with self.subTest(k):
                rec = self.evaluate(c0, gf.gate_log(repo, c0, root_binary=rb), [])
                self.assertEqual(rec["verdict"], "INDETERMINATE")
                self.assertIn("root-binary record", " ".join(rec["candidate"]["problems"]))
        with self.subTest("root-binary record twice"):
            raw = gf.gate_log(repo, c0).replace(b"== disk after", ("== root-binary\n" + "\n".join(ok) +
                                                                   "\n== disk after").encode(), 1)
            rec = self.evaluate(c0, raw, [])
            self.assertEqual(rec["verdict"], "INDETERMINATE")
            self.assertIn("appears more than once", " ".join(rec["candidate"]["problems"]))
        self.assertEqual(self.evaluate(c0, gf.gate_log(repo, c0, root_binary=ok), [])["verdict"], "PASS")

    def test_build_area_record_is_required_and_bound(self):  # P6A-M02 (12, 13)
        repo, c0 = self.repo, self.c0
        lock = si.sha(si.show(repo, c0, "Cargo.lock"))
        ok = ["run " + "f" * 32, "commit " + c0, "cargo-lock " + lock, "toolchain " + "e" * 64,
              "target-dir target", "state created", "verdict ok"]
        bad = {"missing": (None, "no '== build-area' section"),
               "refused": (ok[:6] + ["verdict refused"], "build-area record is malformed"),
               "target existed": (ok[:5] + ["state existing"] + ok[6:], "build-area record is malformed"),
               "another target dir": (ok[:4] + ["target-dir /elsewhere"] + ok[5:], "build-area record is malformed"),
               "another commit": (["run " + "f" * 32, "commit " + "0" * 40] + ok[2:], "build-area record is for commit"),
               "another Cargo.lock": (ok[:2] + ["cargo-lock " + "1" * 64] + ok[3:], "Cargo.lock digest"),
               "extra line": (ok + ["x"], "build-area record is malformed")}
        for k, (ba, why) in bad.items():
            with self.subTest(k):
                rec = self.evaluate(c0, gf.gate_log(repo, c0, build_area=ba), [])
                self.assertEqual(rec["verdict"], "INDETERMINATE")
                self.assertIn(why, " ".join(rec["candidate"]["problems"]))
        with self.subTest("a run without gateway-test still needs it"):
            rec = self.evaluate(c0, gf.gate_log(repo, c0, executed=["root-fmt"], build_area=None), [])
            self.assertIn("no '== build-area' section", " ".join(rec["candidate"]["problems"]))
        self.assertEqual(self.evaluate(c0, gf.gate_log(repo, c0, build_area=ok), [])["verdict"], "PASS")

    def test_failed_step_stays_fail_and_later_steps_not_run(self):
        rec = self.evaluate(self.c0, gf.gate_log(self.repo, self.c0, fail="root-test"), [])
        st = self.statuses(rec)
        self.assertEqual((rec["verdict"], st["root-test"], st["gateway-test"]), ("FAIL", "FAIL", "NOT-RUN"))
        self.assertEqual(st["root-fmt"], "INDETERMINATE")  # ran, but the run is FAIL: never EXECUTED-as-pass

    def test_partial_run_and_reuse_still_pass(self):
        c1 = self.commit({"README.md": b"# c1\n"})
        run = [n for n in si.STEPS if n not in REUSABLE_ON_README]
        rec = self.evaluate(c1, gf.gate_log(self.repo, c1, executed=run), [self.origin()])
        self.assertEqual(rec["verdict"], "PASS", json.dumps(rec, indent=1)[:3000])


class OriginRun(Fixture):
    """P3-M03: the origin's log meets the same run rules as the candidate's."""

    def ref(self, origin_kw, needle, step="root-fmt"):
        c1 = self.commit(empty=True)
        cand = gf.gate_log(self.repo, c1, executed=["checker-test"])
        rec = self.evaluate(c1, cand, [self.origin(**origin_kw)])
        e = next(x for x in rec["steps"] if x["name"] == step)
        self.assertEqual(e["status"], "RERUN-REQUIRED", json.dumps(e))
        self.assertIn(needle, e["reason"])
        self.assertNotEqual(rec["verdict"], "PASS")

    def test_origin_rules(self):
        self.ref({"verdict": "FAIL"}, "FAIL without a recorded failure")
        self.ref({"source_after": [self.c0, "2"], "verdict": "PASS"}, "unchanged commit")
        self.ref({"selection": "root-fmt"}, "not selected but recorded")
        self.ref({"bodies": {"root-test": ["nothing"]}}, "without complete", step="root-test")
        self.ref({"omit": ("platform",)}, "no '== platform' section")
        self.ref({"facts": {"harness": ["b" * 64 + "  linux-gate.sh", "b" * 64 + "  linux-gate.sh"]}}, "harness section")
        self.ref({"facts": {"environment": ["kernel 6.8.0", "kernel 6.8.1"]}}, "appears more than once")
        self.ref({"facts": {"platform": ["machine x86_64", "vm kvm", "vm none", "container none"]}}, "appears more than once")

    def test_a_decision_record_is_never_an_origin(self):
        c1 = self.commit(empty=True)
        cand = gf.gate_log(self.repo, c1, executed=["checker-test"])
        dec = json.dumps(self.evaluate(c1, cand, [self.origin()])).encode()
        rec = self.evaluate(c1, cand, [("d1", dec, gf.sha(dec))])
        self.assertFalse(rec["origins"][0]["usable"])
        self.assertIn("names no commit", rec["origins"][0]["reason"])

    def test_two_equal_unknown_platform_strings_are_no_identity(self):
        c1 = self.commit(empty=True)
        odd = {"platform": ["machine x86_64", "vm hypervisor-x", "container none"]}
        cand = gf.gate_log(self.repo, c1, executed=["checker-test"], facts=odd)
        rec = self.evaluate(c1, cand, [self.origin(facts=odd)])
        e = next(x for x in rec["steps"] if x["name"] == "root-fmt")
        self.assertEqual(e["status"], "RERUN-REQUIRED")
        self.assertIn("virtualization", e["reason"])
        self.assertIn("does not document", e["reason"])


class HostInputs(Fixture):
    """P3-M01 / P3-M02: environment values, configuration outside the checkout, extra files in the checkout
    and tool binaries (the == host-inputs section)."""

    def refused_by(self, cand_hi, needle, origin_hi=None, step="root-fmt"):
        c1 = self.commit(empty=True)
        cand = gf.gate_log(self.repo, c1, executed=["checker-test"], facts={"host-inputs": gf.host_inputs(**cand_hi)})
        okw = {"facts": {"host-inputs": gf.host_inputs(**origin_hi)}} if origin_hi is not None else {}
        rec = self.evaluate(c1, cand, [self.origin(**okw)])
        e = next(x for x in rec["steps"] if x["name"] == step)
        self.assertEqual(e["status"], "RERUN-REQUIRED", json.dumps(e))
        self.assertIn(needle, e["reason"])
        self.assertNotEqual(rec["verdict"], "PASS")
        return rec

    def test_clean_and_equal_reuses(self):
        c1 = self.commit(empty=True)
        cand = gf.gate_log(self.repo, c1, executed=["checker-test"])
        self.assertEqual(self.evaluate(c1, cand, [self.origin()])["verdict"], "PASS")

    def test_variable_values_and_unknown_settings(self):
        # same names, other values: the gate compares the allow-listed values itself and reports the name
        self.refused_by({"env": "refused SINTER_TEST_SSH_PORT"}, "allow-list")
        self.refused_by({"env": "refused RUSTFLAGS,RUSTC_WRAPPER"}, "RUSTC_WRAPPER")
        self.refused_by({"env": "refused CARGO_BUILD_TARGET,CC,CFLAGS"}, "CARGO_BUILD_TARGET")
        self.refused_by({"locale": "LANG=<other> LC_ALL=- LC_CTYPE=- LC_COLLATE=- LC_MESSAGES=- LC_NUMERIC=- LC_TIME=- TZ=-"},
                        "plain value")
        self.refused_by({"locale": "LANG=C LC_ALL=- LC_CTYPE=- LC_COLLATE=- LC_MESSAGES=- LC_NUMERIC=- LC_TIME=- TZ=-"},
                        "host_inputs differs")
        # the same unclean state in both runs is still no identity
        self.refused_by({"env": "refused RUSTFLAGS"}, "allow-list", origin_hi={"env": "refused RUSTFLAGS"})

    def test_wrapper_compiler_and_path_selection(self):
        self.refused_by({"tool rust/rustc": "a" * 64}, "host_inputs differs")
        self.refused_by({"tool cc": "b" * 64}, "host_inputs differs")
        self.refused_by({"rustc-vv": "c" * 64}, "host_inputs differs")
        self.refused_by({"tool ld": "unknown"}, "not read")
        # P3R2-N03: a non-Rust wrapper script refuses, even when both runs have the same one
        self.refused_by({"tool cc": "script"}, "wrapper scripts", origin_hi={"tool cc": "script"})
        self.refused_by({"tool pkg-config": "script"}, "wrapper scripts", origin_hi={"tool pkg-config": "script"})
        self.refused_by({"python-site-dirs": "9" * 64}, "host_inputs differs", step="installer-test")

    def test_configuration_outside_and_extra_files_in_the_checkout(self):
        self.refused_by({"cargo-config-outside": "present"}, "cargo-config-outside present")
        self.refused_by({"rustfmt-config-outside": "present"}, "rustfmt-config-outside", step="gateway-fmt")
        self.refused_by({"clippy-config-outside": "present"}, "clippy-config-outside", step="gateway-clippy")
        self.refused_by({"toolchain-file-outside": "present"}, "toolchain-file-outside")
        self.refused_by({"checkout-extra": "present 3"}, "checkout-extra present 3")
        self.refused_by({"python-user-site": "present"}, "python-user-site", step="installer-test")
        self.refused_by({"checkout-extra": "unknown"}, "checkout-extra unknown")

    def test_rust_tools_selected_by_path(self):
        """P3R1-M01: with the same sysroot binaries, the proxy, wrapper or link PATH selects still decides."""
        self.refused_by({"tool path/cargo": "a" * 64}, "host_inputs differs")                     # 1
        self.refused_by({"tool path/rustc": "a" * 64}, "host_inputs differs")                     # 2
        self.refused_by({"tool path/cargo": "script"}, "wrapper scripts",                         # 3
                        origin_hi={"tool path/cargo": "script"})
        self.refused_by({"tool path/cargo-clippy": "b" * 64}, "host_inputs differs",             # 4 link target
                        step="root-clippy")
        proxy = {"tool path/" + t: "c" * 64 for t in ("cargo", "rustc", "rustfmt", "cargo-clippy", "rustup")}
        self.refused_by(proxy, "host_inputs differs")                                             # 5 rustup proxy
        self.refused_by({"tool path/rustfmt": "absent"}, "required tools absent",                 # 6
                        origin_hi={"tool path/rustfmt": "absent"})
        self.refused_by({"tool rust/rustdoc": "absent"}, "required tools absent",
                        origin_hi={"tool rust/rustdoc": "absent"})
        self.refused_by({"tool path/cargo": "unknown"}, "not read")                               # 7
        self.refused_by({"tool rust/rustc": "unknown"}, "not read",                               # 8
                        origin_hi={"tool rust/rustc": "unknown"})

    def test_optional_proxies_absent_in_both_runs(self):
        c1 = self.commit(empty=True)
        hi = gf.host_inputs(**{"tool path/rustup": "absent", "tool path/rustdoc": "absent",
                               "tool path/clippy-driver": "absent"})
        cand = gf.gate_log(self.repo, c1, executed=["checker-test"], facts={"host-inputs": hi})
        o = self.origin(facts={"host-inputs": hi})
        self.assertEqual(self.evaluate(c1, cand, [o])["verdict"], "PASS")

    def test_phase3_r1_host_inputs_are_insufficient(self):
        """9: a Phase 3-R1 log has no path/ lines: as a candidate it is inconsistent, as an origin refused."""
        old = [x for x in gf.host_inputs() if not x.startswith("tool path/")]
        c1 = self.commit(empty=True)
        rec = self.evaluate(c1, gf.gate_log(self.repo, c1, executed=["checker-test"], facts={"host-inputs": old}), [])
        self.assertEqual(rec["verdict"], "INDETERMINATE")
        self.assertIn("does not record: tool path/cargo", " ".join(rec["candidate"]["problems"]))
        cand = gf.gate_log(self.repo, c1, executed=["checker-test"])
        rec = self.evaluate(c1, cand, [self.origin(facts={"host-inputs": old})])
        self.assertNotEqual(rec["verdict"], "PASS")
        self.assertTrue(all(e["status"] != "REUSED" for e in rec["steps"]), json.dumps(rec["steps"]))

    def test_package_set_unknown(self):
        """P3R1-M02: an unknown package set never equals anything, also when both runs lack it."""
        def env(v):
            return {"environment": [x if not x.startswith("packages") else "packages " + v
                                    for x in gf.default_facts()["environment"]]}
        c1 = self.commit(empty=True)
        for cv, ov in (("unknown", "unknown"), ("unknown", "dpkg " + "a" * 64 + " 812")):
            cand = gf.gate_log(self.repo, c1, executed=["checker-test"], facts=env(cv))
            rec = self.evaluate(c1, cand, [self.origin(facts=env(ov))])
            e = next(x for x in rec["steps"] if x["name"] == "root-clippy")
            self.assertEqual(e["status"], "RERUN-REQUIRED", json.dumps(e))
            self.assertIn("packages", e["reason"])
            self.assertNotEqual(rec["verdict"], "PASS")
        rec = self.evaluate(c1, gf.gate_log(self.repo, c1, executed=["checker-test"], facts=env("rpm xyz 3")), [])
        self.assertEqual(rec["verdict"], "INDETERMINATE")

    def test_malformed_host_inputs_are_log_problems(self):
        c1 = self.commit(empty=True)
        for hi in (gf.host_inputs(env=None), gf.host_inputs() + ["tool cc " + "1" * 64],
                   gf.host_inputs(**{"tool cc": "xyz"}), gf.host_inputs() + ["secret value"]):
            rec = self.evaluate(c1, gf.gate_log(self.repo, c1, executed=["checker-test"], facts={"host-inputs": hi}), [])
            self.assertEqual(rec["verdict"], "INDETERMINATE")
            self.assertIn("host-inputs", " ".join(rec["candidate"]["problems"]))


class GateFactBlocks(unittest.TestCase):
    """The gate's own package-set and tool-identity code (linux-gate.sh, extracted verbatim between its
    >>> / <<< gate-fact markers) run with mock commands on PATH (P3R1-M01 / M02)."""

    UTILS = ("sort", "sha256sum", "cut", "wc", "tr", "grep", "head", "readlink")

    @classmethod
    def setUpClass(cls):
        with open(os.path.join(gf.REL, "local-gate", "vm", "linux-gate.sh")) as h:
            sh = h.read()
        cls.blocks = {}
        for name in ("packages", "tools", "suites", "root-binary"):
            m = re.search(r"(?ms)^# >>> gate-fact %s .*?\n(.*?)^# <<< gate-fact %s$" % (name, name), sh)
            assert m, name
            cls.blocks[name] = m.group(1)
        cls.bash = shutil.which("bash")

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="gatefact-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.utils = os.path.join(self.tmp, "utils")
        os.mkdir(self.utils)
        for u in self.UTILS:
            os.symlink(shutil.which(u), os.path.join(self.utils, u))

    def tool(self, d, name, body, mode=0o755):
        os.makedirs(d, exist_ok=True)
        p = os.path.join(d, name)
        with open(p, "wb") as h:
            h.write(body)
        os.chmod(p, mode)
        return p

    def run_block(self, name, mock):
        r = subprocess.run([self.bash, "-c", "set -uo pipefail\n" + self.blocks[name]],
                           env={"PATH": mock + ":" + self.utils, "HOME": self.tmp}, stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, cwd=self.tmp)
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout.decode().splitlines()

    # --- packages (P3R1-M02)
    LIST = "zlib 1:1.3-1 amd64\nbash 5.2.21-2 amd64\ncoreutils 9.4-3 amd64\n"

    def packages(self, cmds):
        mock = os.path.join(self.tmp, "mock-%d" % len(os.listdir(self.tmp)))
        os.mkdir(mock)
        for n, body in cmds.items():
            self.tool(mock, n, ("#!/bin/sh\n" + body + "\n").encode())
        out = self.run_block("packages", mock)
        self.assertEqual(len(out), 1, out)
        return out[0]

    def test_package_sets_of_complete_queries(self):
        want = hashlib.sha256(("\n".join(sorted(self.LIST.strip().split("\n"))) + "\n").encode()).hexdigest()
        q = "printf '%s' '" + self.LIST + "'"
        self.assertEqual(self.packages({"dpkg-query": q}), "packages dpkg %s 3" % want)
        self.assertEqual(self.packages({"rpm": q}), "packages rpm %s 3" % want)

    def test_failed_or_partial_package_queries_are_unknown(self):
        part = "printf 'bash 5.2.21-2 amd64\\n'; exit 1"
        q = "printf '%s' '" + self.LIST + "'"
        cases = {
            "rpm partial output, non-zero exit": {"rpm": part},
            "dpkg-query partial output, non-zero exit": {"dpkg-query": part},
            "sort fails": {"dpkg-query": q, "sort": "cat > /dev/null; exit 2"},
            "sha256sum fails": {"rpm": q, "sha256sum": "cat > /dev/null; exit 1"},
            "empty output": {"dpkg-query": "exit 0"},
            "malformed output": {"rpm": "printf ' broken\\nbash\\n'"},
            "no query command": {},
        }
        for k, c in cases.items():
            with self.subTest(k):
                self.assertEqual(self.packages(c), "packages unknown")

    def test_grep_error_is_not_a_well_formed_package_list(self):  # P3R2-N01
        q = "printf '%s' '" + self.LIST + "'"
        for rc in (2, 3, 127):
            with self.subTest(rc):
                # grep itself fails (after a partial run or at once): never "no malformed line"
                c = {"dpkg-query": q, "grep": "cat > /dev/null; exit %d" % rc}
                self.assertEqual(self.packages(c), "packages unknown")
        # grep that finds a malformed line (exit 0) is unknown too; a clean list still gives the digest
        self.assertEqual(self.packages({"rpm": q, "grep": "cat > /dev/null; exit 0"}), "packages unknown")
        self.assertTrue(self.packages({"rpm": q}).startswith("packages rpm "))

    def test_host_tools_wrapper_scripts_are_script(self):  # P3R2-N03
        mock = os.path.join(self.tmp, "mock-w")
        real = self.tool(os.path.join(self.tmp, "real"), "gcc-real", b"\x7fELF gcc 13")
        self.tool(mock, "cc", b"#!/bin/sh\nexec ccache gcc \"$@\"\n")      # a wrapper script
        os.symlink(real, os.path.join(mock, "c++"))                            # a link to a binary
        self.tool(mock, "ld", b"\x7fELF ld 2.41")
        out = {}
        for ln in self.run_block("tools", mock):
            f = ln.split(" ")
            if len(f) == 3 and f[0] == "tool" and "/" not in f[1]:
                out[f[1]] = f[2]
        self.assertEqual(out["cc"], "script")
        self.assertEqual(out["c++"], hashlib.sha256(b"\x7fELF gcc 13").hexdigest())
        self.assertEqual(out["ld"], hashlib.sha256(b"\x7fELF ld 2.41").hexdigest())

    # --- Linux-only suites (P3R2-N01)
    def suites(self, grep_body, files=("a.rs", "b.rs")):
        mock = os.path.join(self.tmp, "mock-s%d" % len(os.listdir(self.tmp)))
        os.mkdir(mock)
        if grep_body is not None:
            self.tool(mock, "grep", ("#!/bin/sh\n" + grep_body + "\n").encode())
        t = os.path.join(self.tmp, "tests")
        os.makedirs(t, exist_ok=True)
        for f in files:
            with open(os.path.join(t, f), "w") as h:
                h.write('#![cfg(target_os = "linux")]\n' if f == "a.rs" else "// any\n")
        return self.run_block("suites", mock)

    def test_linux_only_suites_list_or_unknown(self):
        self.assertEqual(self.suites(None), ["tests/a.rs"])                       # the real grep
        self.assertEqual(self.suites("exit 1"), [])                              # no file: no line
        self.assertEqual(self.suites("echo tests/a.rs; exit 2"), ["unknown grep-exit-2"])  # partial list dropped
        self.assertEqual(self.suites("exit 127"), ["unknown grep-exit-127"])

    # --- the root binary gateway-test runs (P4-N04)
    def fresh(self, cargo_body, bin_at=None):
        mock = os.path.join(self.tmp, "mock-f%d" % len(os.listdir(self.tmp)))
        os.mkdir(mock)
        os.symlink(shutil.which("python3"), os.path.join(mock, "python3"))
        self.tool(mock, "cargo", ("#!/bin/sh\n" + cargo_body + "\n").encode())
        b = bin_at or os.path.join(self.tmp, "repo", "target", "debug", "sinter")
        self.tool(os.path.dirname(b), "sinter", b"\x7fELF sinter")
        r = subprocess.run([self.bash, "-c", "set -uo pipefail\n" + self.blocks["root-binary"] +
                            'gb_bin=%s\ngb_fresh_check\ngb_sum\n' % shlex.quote(b)],
                           env={"PATH": mock + ":" + self.utils, "HOME": self.tmp}, stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, cwd=self.tmp)
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout.decode().splitlines()

    def art(self, name="sinter", kind=("bin",), fresh=True, exe=None):
        b = exe or os.path.join(self.tmp, "repo", "target", "debug", "sinter")
        return json.dumps({"reason": "compiler-artifact", "target": {"name": name, "kind": list(kind)},
                           "fresh": fresh, "executable": b})

    def test_root_binary_fresh_check(self):
        def echo(*lines):
            return "printf '%s\\n' " + " ".join(shlex.quote(x) for x in lines)
        lib = self.art(name="sinter", kind=("lib",), exe=None)
        h = hashlib.sha256(b"\x7fELF sinter").hexdigest()
        self.assertEqual(self.fresh(echo(lib, self.art())), ["yes", h])                 # fresh, right path
        cases = {
            "rebuilt (not fresh)": echo(self.art(fresh=False)),
            "another target dir": echo(self.art(exe=os.path.join(self.tmp, "other", "sinter"))),
            "two sinter bins": echo(self.art(), self.art()),
            "no sinter bin": echo(lib),
            "fresh as a string": echo(self.art().replace("true", '"true"')),
        }
        for k, body in cases.items():
            with self.subTest(k):
                self.assertEqual(self.fresh(body)[0], "no")
        for k, body in {"cargo fails": echo(self.art()) + "; exit 101", "not JSON": "echo garbage",
                        "cargo absent": "exit 127"}.items():
            with self.subTest(k):
                self.assertEqual(self.fresh(body)[0], "unknown")

    # --- Rust tools (P3R1-M01)
    def rust(self, mock):
        out = {}
        for ln in self.run_block("tools", mock):
            f = ln.split(" ")
            if len(f) == 3 and f[0] == "tool" and f[1].startswith(("path/", "rust/")):
                out[f[1]] = f[2]
        self.assertEqual(sorted(out), sorted(t for t in si.HOST_TOOLS if "/" in t))
        return out

    def toolchain(self, root, cargo=b"\x7fELF cargo 1", sysroot_ok=True):
        """A mock PATH: rustup-style proxies (symbolic links to rustup) and a rustc that reports a sysroot."""
        sysroot = os.path.join(root, "sysroot")
        for t in ("rustc", "cargo", "rustfmt", "cargo-clippy", "clippy-driver", "rustdoc"):
            self.tool(os.path.join(sysroot, "bin"), t, b"\x7fELF sysroot " + t.encode())
        bin_ = os.path.join(root, "bin")
        self.tool(bin_, "rustup", b"\x7fELF rustup 1")
        for t in ("cargo-clippy", "rustfmt", "rustdoc", "clippy-driver"):
            os.symlink("rustup", os.path.join(bin_, t))
        self.tool(bin_, "cargo", cargo)
        rep = sysroot if sysroot_ok else os.path.join(root, "missing")
        # rustc: the one script on this PATH, so that it can report the sysroot (it is then "script")
        self.tool(bin_, "rustc", ("#!/bin/sh\n[ \"$1 $2\" = '--print sysroot' ] && echo '%s'\n" % rep).encode())
        return bin_

    def test_path_selection_is_identified_beyond_the_sysroot(self):
        a = self.rust(self.toolchain(os.path.join(self.tmp, "a")))
        self.assertTrue(all(HEX.match(a["rust/" + t]) for t in ("rustc", "cargo", "rustdoc")), a)
        self.assertEqual(a["path/rustc"], "script")
        self.assertEqual(a["path/rustfmt"], a["path/rustup"])          # a proxy is identified by what it runs
        b = self.rust(self.toolchain(os.path.join(self.tmp, "b"), cargo=b"\x7fELF cargo 2"))
        same = [k for k in a if k.startswith("rust/")]
        self.assertEqual([a[k] for k in same], [b[k] for k in same])  # the same sysroot binaries
        self.assertNotEqual(a["path/cargo"], b["path/cargo"])          # 1: another cargo on PATH

    def test_link_target_proxy_and_wrapper_changes(self):
        bin_ = self.toolchain(os.path.join(self.tmp, "a"))
        a = self.rust(bin_)
        self.tool(os.path.join(self.tmp, "other"), "rustup2", b"\x7fELF rustup 2")
        os.unlink(os.path.join(bin_, "rustfmt"))
        os.symlink(os.path.join(self.tmp, "other", "rustup2"), os.path.join(bin_, "rustfmt"))
        b = self.rust(bin_)
        self.assertNotEqual(a["path/rustfmt"], b["path/rustfmt"])      # 4: the link target changed
        self.tool(bin_, "rustup", b"\x7fELF rustup 3")
        c = self.rust(bin_)
        self.assertNotEqual(b["path/cargo-clippy"], c["path/cargo-clippy"])  # 5: the proxy itself changed
        self.tool(bin_, "cargo", b"#!/bin/sh\nexec /opt/elsewhere/cargo \"$@\"\n")
        self.assertEqual(self.rust(bin_)["path/cargo"], "script")      # 3: a wrapper script
        os.unlink(os.path.join(bin_, "cargo"))
        self.assertEqual(self.rust(bin_)["path/cargo"], "absent")      # 6: missing
        self.tool(bin_, "cargo", b"\x7fELF cargo", mode=0o311)
        if os.geteuid() != 0:
            self.assertEqual(self.rust(bin_)["path/cargo"], "unknown")  # 7: unreadable

    def test_unreadable_sysroot_is_unknown(self):
        r = self.rust(self.toolchain(os.path.join(self.tmp, "a"), sysroot_ok=False))
        self.assertEqual({r["rust/" + t] for t in ("rustc", "cargo", "rustfmt", "cargo-clippy", "clippy-driver",
                                                   "rustdoc")}, {"unknown"})
        hi = gf.host_inputs(**{"tool " + k: v for k, v in r.items()})
        notes, probs = {}, []
        self.assertIsNone(si._host_inputs(hi, probs, notes))
        self.assertEqual(probs, [])
        self.assertIn("not read", notes["host_inputs"])


class GateBuildArea(unittest.TestCase):
    """P6A-M02 and R1 section 5: the gate's build-area, root-binary and git-state code (linux-gate.sh,
    extracted verbatim between its gate-fact markers) run with mock cargo / rustc / git on PATH. Nothing
    is built; the binary is a stand-in file."""

    UTILS = ("sha256sum", "cut", "wc", "tr", "grep", "od", "mkdir", "cat", "python3", "rm", "ln", "cp", "mv")

    @classmethod
    def setUpClass(cls):
        with open(os.path.join(gf.REL, "local-gate", "vm", "linux-gate.sh")) as h:
            cls.sh = h.read()
        cls.blocks = {}
        for name in ("build-area", "root-binary", "git-state"):
            m = re.search(r"(?ms)^# >>> gate-fact %s .*?\n(.*?)^# <<< gate-fact %s$" % (name, name), cls.sh)
            assert m, name
            cls.blocks[name] = m.group(1)
        cls.bash = shutil.which("bash")

    def setUp(self):
        self.tmp = os.path.realpath(tempfile.mkdtemp(prefix="buildarea-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.utils = os.path.join(self.tmp, "utils")
        os.mkdir(self.utils)
        for u in self.UTILS:
            os.symlink(shutil.which(u), os.path.join(self.utils, u))
        self.repo = os.path.join(self.tmp, "repo")
        os.makedirs(self.repo)
        with open(os.path.join(self.repo, "Cargo.lock"), "wb") as h:
            h.write(b"# lock\n")
        self.mock = os.path.join(self.tmp, "mock")
        os.mkdir(self.mock)
        self.cargo(os.path.join(self.repo, "target"))
        self.script("rustc", "[ \"$1\" = -vV ] && printf 'rustc 1.98.1\\nhost: x86_64-unknown-linux-gnu\\n'")

    def script(self, name, body):
        p = os.path.join(self.mock, name)
        with open(p, "w") as h:
            h.write("#!/bin/sh\n" + body + "\n")
        os.chmod(p, 0o755)

    def cargo(self, target_dir, metadata_rc=0, fresh=True):
        art = json.dumps({"reason": "compiler-artifact", "target": {"name": "sinter", "kind": ["bin"]},
                          "fresh": fresh, "executable": os.path.join(self.repo, "target", "debug", "sinter")})
        self.script("cargo", 'case "$1" in\n metadata) printf \'%%s\\n\' %s; exit %d ;;\n'
                    ' build) printf \'%%s\\n\' %s ;;\nesac' % (shlex.quote(json.dumps({"target_directory": target_dir})),
                                                          metadata_rc, shlex.quote(art)))

    def bash_run(self, body, env=None):
        e = {"PATH": self.mock + ":" + self.utils, "HOME": self.tmp}
        e.update(env or {})
        prog = "set -uo pipefail\nREPO=%s RC=%s\ngb_bin=\"$REPO/target/debug/sinter\"\n" % (
            shlex.quote(self.repo), "a" * 40)
        prog += self.blocks["build-area"] + self.blocks["root-binary"] + body
        r = subprocess.run([self.bash, "-c", prog], env=e, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           cwd=self.tmp)
        return r.returncode, r.stdout.decode().splitlines(), r.stderr.decode()

    def build(self, content=b"\x7fELF sinter built here"):
        d = os.path.join(self.repo, "target", "debug")
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, "sinter"), "wb") as h:
            h.write(content)

    # ba_create, then a stand-in "root-test" build, then a step (a shell snippet) before the checks
    FLOW = ('ba_create "$REPO" "$RC" > ba.out || { cat ba.out; echo CREATE-REFUSED; exit 0; }\n'
            'cat ba.out\n'
            'printf "\\177ELF sinter built here" > "$BA_DIR/../target/debug/sinter" 2> /dev/null || '
            '{ mkdir -p "$BA_DIR/debug"; printf "\\177ELF sinter built here" > "$BA_DIR/debug/sinter"; }\n'
            '%s\n'
            'gb_root=$(gb_sum); gb_root_at=$(gb_where)\n'
            '%s\n'
            'if gb_before_check; then echo BEFORE-OK; else echo BEFORE-REFUSED; fi\n'
            '%s\n'
            'if gb_after_check; then echo AFTER-OK; else echo AFTER-REFUSED; fi\n'
            'gb_print "$gb_after"\n')

    def reset(self):  # the test's own cleanup between two gate runs on the same fixture checkout
        t = os.path.join(self.repo, "target")
        if os.path.islink(t):
            os.unlink(t)
        elif os.path.isdir(t):
            shutil.rmtree(t)

    def flow(self, at_root="", before="", during="", env=None):
        rc, out, err = self.bash_run(self.FLOW % (at_root, before, during), env)
        self.assertEqual(rc, 0, err)
        return out

    def test_15_normal_same_run(self):
        out = self.flow()
        self.assertIn("verdict ok", out)
        self.assertIn("state created", out)
        self.assertIn("cargo-lock " + hashlib.sha256(b"# lock\n").hexdigest(), out)
        run = [x for x in out if x.startswith("run ")][0][4:]
        self.assertRegex(run, r"^[0-9a-f]{32}$")
        self.assertEqual(out[-10:-8], ["BEFORE-OK", "AFTER-OK"])
        self.assertEqual(out[-8:-4], ["schema root-binary/2", "run " + run, "commit " + "a" * 40,
                                       "binary target/debug/sinter ok"])
        self.assertTrue(os.path.isfile(os.path.join(self.repo, "target", ".sinter-gate-build-area")))
        # the record the gate writes is the one the checker accepts
        rec = "\n".join(out[-8:] + ["verdict ok"])
        self.assertTrue(si.ROOT_BINARY.fullmatch(rec), rec)

    def refused(self, out, why=""):
        self.assertIn("CREATE-REFUSED", out)
        self.assertIn("verdict refused", out)
        self.assertTrue(any(x.startswith("GATE FAIL: build area: " + why) for x in out), out)

    def test_existing_target_is_refused_not_deleted(self):  # 1: an old binary of another commit
        self.build(b"\x7fELF sinter of another commit")
        out = self.flow()
        self.refused(out, "target exists before the gate")
        with open(os.path.join(self.repo, "target", "debug", "sinter"), "rb") as h:
            self.assertEqual(h.read(), b"\x7fELF sinter of another commit")   # left as it was

    def test_target_link_is_refused(self):  # 5
        ext = os.path.join(self.tmp, "external-target")
        os.makedirs(os.path.join(ext, "debug"))
        os.symlink(ext, os.path.join(self.repo, "target"))
        self.refused(self.flow(), "target exists before the gate")
        self.assertTrue(os.path.islink(os.path.join(self.repo, "target")))
        os.unlink(os.path.join(self.repo, "target"))
        os.symlink(os.path.join(self.tmp, "missing"), os.path.join(self.repo, "target"))   # a dangling link
        self.refused(self.flow(), "target exists before the gate")

    def test_target_dir_variables_are_refused(self):  # 7
        for v in ("CARGO_TARGET_DIR", "CARGO_BUILD_TARGET_DIR"):
            with self.subTest(v):
                self.refused(self.flow(env={v: os.path.join(self.tmp, "elsewhere")}), "CARGO_TARGET_DIR")
                self.refused(self.flow(env={v: ""}), "CARGO_TARGET_DIR")       # set, even empty
                self.assertFalse(os.path.exists(os.path.join(self.repo, "target")))

    def test_cargo_configured_elsewhere_is_refused(self):  # 7: target-dir in a cargo configuration
        self.cargo(os.path.join(self.tmp, "shared-cache"))
        self.refused(self.flow(), "cargo would not build")
        self.cargo(os.path.join(self.repo, "target"), metadata_rc=101)
        self.refused(self.flow(), "cargo would not build")
        self.assertFalse(os.path.exists(os.path.join(self.repo, "target")))

    def test_missing_inputs_are_refused(self):
        os.unlink(os.path.join(self.repo, "Cargo.lock"))
        self.refused(self.flow(), "Cargo.lock")
        shutil.rmtree(os.path.join(self.repo, "target"))
        with open(os.path.join(self.repo, "Cargo.lock"), "wb") as h:
            h.write(b"# lock\n")
        self.script("rustc", "exit 1")
        self.refused(self.flow(), "rustc -vV")

    def check_refused(self, out, stage="BEFORE"):
        self.assertIn(stage + "-REFUSED", out)
        self.assertNotIn("verdict ok", out[-9:])

    def test_binary_replaced_after_root_test(self):  # 3, 10: same version string, another build
        self.check_refused(self.flow(before='printf "\\177ELF sinter 1.18.1 rebuilt" > "$gb_bin"'))

    def test_no_root_test_artifact(self):  # 9
        out = self.flow(at_root='rm -f "$gb_bin"')
        self.check_refused(out)
        self.assertIn("after-root-test unknown", out)

    def test_binary_link_to_external(self):  # 6
        ext = os.path.join(self.tmp, "external-sinter")
        with open(ext, "wb") as h:
            h.write(b"\x7fELF sinter built here")                       # the same bytes
        out = self.flow(at_root='rm -f "$gb_bin"; ln -s %s "$gb_bin"' % shlex.quote(ext))
        self.check_refused(out)
        self.assertIn("binary target/debug/sinter no", out)
        self.reset()
        out = self.flow(at_root='rm -rf "$BA_DIR/debug"; mkdir %s; cp %s %s/sinter; ln -s %s "$BA_DIR/debug"' % (
            (shlex.quote(ext + "-d"),) + (shlex.quote(ext), shlex.quote(ext + "-d"), shlex.quote(ext + "-d"))))
        self.check_refused(out)

    def test_cargo_fresh_but_origin_not_this_area(self):  # 4: the area itself replaced (fresh says yes)
        out = self.flow(before='mv "$BA_DIR" "$BA_DIR.moved"; mkdir "$BA_DIR"; cp -R "$BA_DIR.moved/." "$BA_DIR"')
        self.check_refused(out)
        self.assertIn("binary target/debug/sinter no", out)
        self.reset()
        out = self.flow(before='printf "run x\\n" > "$BA_DIR/.sinter-gate-build-area"')     # the marker rewritten
        self.check_refused(out)

    def test_not_fresh_is_refused(self):  # cargo-fresh stays a required (supplementary) check
        self.cargo(os.path.join(self.repo, "target"), fresh=False)
        out = self.flow()
        self.check_refused(out)
        self.assertIn("cargo-fresh no", out)

    def test_changed_while_gateway_test_ran(self):  # 11
        out = self.flow(during='printf "\\177ELF other" > "$gb_bin"')
        self.assertIn("BEFORE-OK", out)
        self.check_refused(out, "AFTER")
        self.reset()
        out = self.flow(during='mv "$BA_DIR" "$BA_DIR.x"; cp -R "$BA_DIR.x" "$BA_DIR"')
        self.check_refused(out, "AFTER")

    def test_root_binary_record_cannot_be_rebound(self):  # 2, 13: the record says what this run built
        out = self.flow()
        rec = out[-8:] + ["verdict ok"]
        self.assertTrue(si.ROOT_BINARY.fullmatch("\n".join(rec)))
        other = [x.replace("commit " + "a" * 40, "commit " + "b" * 40) for x in rec]
        self.assertTrue(si.ROOT_BINARY.fullmatch("\n".join(other)))     # well formed, but run_problems binds it
        self.assertNotEqual(rec, other)

    # --- git state (R1 section 5): a failing git is never clean, never a HEAD
    def git_state(self, git_body):
        self.script("git", git_body)
        prog = "set -uo pipefail\n" + self.blocks["git-state"] + "gs_head\ngs_count\n"
        r = subprocess.run([self.bash, "-c", prog], env={"PATH": self.mock + ":" + self.utils}, stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, cwd=self.tmp)
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout.decode().splitlines()

    def test_git_state_fails_closed(self):
        c = "c" * 40
        self.assertEqual(self.git_state('[ "$1" = rev-parse ] && echo %s; exit 0' % c), [c, "0"])
        self.assertEqual(self.git_state('[ "$1" = rev-parse ] && echo %s; [ "$1" = status ] && '
                                        'printf " M a\\n?? b\\n"; exit 0' % c), [c, "2"])
        self.assertEqual(self.git_state("exit 128"), ["unknown", "unknown"])          # git fails: not 0
        self.assertEqual(self.git_state('[ "$1" = rev-parse ] && echo %s; [ "$1" = status ] && exit 128; exit 0' % c),
                         [c, "unknown"])
        self.assertEqual(self.git_state('[ "$1" = rev-parse ] && echo %s; exit 0' % c[:39]), ["unknown", "0"])
        self.assertEqual(self.git_state('[ "$1" = status ] && { printf " M a\\n"; exit 1; }; exit 0'),
                         ["unknown", "unknown"])                                       # partial output, then failure

    def test_gate_uses_the_checks(self):
        sh = self.sh
        self.assertIn('gs_n=$(gs_count)\n[ "$gs_n" = 0 ] ||', sh)
        self.assertIn('[ "$gs_h" = "$RC" ] && [ "$n" = 0 ] ||', sh)
        self.assertNotIn('[ -z "$(git status --short)" ]', sh)
        self.assertNotIn("n=$(git status --short | wc -l", sh)
        i = sh.index('ba_create "$REPO" "$RC" ||')
        self.assertLess(sh.index('echo "== host-inputs"'), i)       # after the checkout-extra observation
        self.assertLess(i, sh.index("run root-fmt cargo fmt --check"))
        self.assertIn('if selected gateway-test && ! gb_before_check; then', sh)

    def test_sinter_bin_and_target_dir_refused_by_the_gate(self):  # 8, 7: before anything runs
        gate = os.path.join(gf.REL, "local-gate", "vm", "linux-gate.sh")
        for env, why in (({"SINTER_BIN": "/opt/old/sinter"}, "SINTER_BIN must not be set"),):
            e = dict(os.environ, **env)
            r = subprocess.run([self.bash, gate, "/work/sinter", "a" * 40, "/work/gate.log"], env=e,
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT, cwd=self.tmp)
            self.assertEqual(r.returncode, 64, r.stdout)
            self.assertIn(why, r.stdout.decode())


class TreeInputs(Fixture):
    """P3-M02: files of the checkout that configure the tools, and symbolic links."""

    def test_tool_configuration_in_the_checkout_reaches_every_step(self):
        for p in (".cargo/config.toml", "rust-toolchain.toml", "clippy.toml"):
            a = self.git("rev-parse", "HEAD")
            b = self.commit({p: b"# x\n"})
            ch = self.changed(a, b)
            self.assertEqual(ch, set(si.STEPS), p)
        a = self.git("rev-parse", "HEAD")
        b = self.commit({"Cargo.toml": BASE_FILES["Cargo.toml"] + b"[workspace]\nmembers = [\"gateway\"]\n"})
        self.assertTrue({"gateway-fmt", "gateway-clippy", "gateway-test"} <= self.changed(a, b))

    def test_symbolic_link_target_content_is_bound(self):
        c1 = self.commit({"tests/fixtures/target.txt": b"v1\n"}, symlink=("tests/installer/link", "../fixtures/target.txt"))
        c2 = self.commit({"tests/fixtures/target.txt": b"v2\n"})  # only the target changes
        self.assertIn("installer-test", self.changed(c1, c2))
        self.assertIsNotNone(self.fps(c2)["installer-test"]["fingerprint"])

    def test_symbolic_links_out_of_the_tree_refuse(self):
        for name, target in (("abs", "/etc/hostname"), ("up", "../../../outside"), ("dir", "../fixtures"),
                             ("none", "missing.txt")):
            c = self.commit(symlink=("tests/installer/" + name, target))
            fp = self.fps(c)["installer-test"]
            self.assertIsNone(fp["fingerprint"], name)
            self.assertIn("symbolic link", fp["reason"])
            self.git("rm", "-q", "tests/installer/" + name)
            self.git("commit", "-q", "-m", "rm")

    def test_worktree_link_target_must_equal_the_blob(self):
        self.commit({"tests/fixtures/target.txt": b"v1\n"}, symlink=("tests/installer/link", "../fixtures/target.txt"))
        c = self.git("rev-parse", "HEAD")
        with open(os.path.join(self.repo, "tests", "fixtures", "target.txt"), "ab") as h:
            h.write(b"local\n")
        fp = si.fingerprints(self.repo, c, gf.SPEC_RAW, worktree=self.repo)[0]["steps"]["installer-test"]
        self.assertIsNone(fp["fingerprint"])
        self.assertIn("working tree differs", fp["reason"])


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

    def test_verdict_record_and_exit_agree(self):
        """JSON verdict and exit, the printed verdict line and the process exit are one value (P3-B01)."""
        c1 = self.commit({"README.md": b"# changed\n"})
        oraw = gf.gate_log(self.repo, self.c0)
        org = self.write("o1.log", oraw)
        cases = [(gf.gate_log(self.repo, c1, executed=[n for n in si.STEPS if n not in REUSABLE_ON_README]), "PASS"),
                 (gf.gate_log(self.repo, c1, executed=["checker-test"]), "RERUN-REQUIRED"),
                 (gf.gate_log(self.repo, c1, verdict="FAIL"), "FAIL"),
                 (gf.gate_log(self.repo, c1, end=False), "INDETERMINATE")]
        for i, (raw, want) in enumerate(cases):
            cand = self.write("c%d.log" % i, raw)
            out = os.path.join(self.tmp, "d%d.json" % i)
            rc, text = self.run_tool("decide", "--repo", self.repo, "--candidate-commit", c1, "--candidate-log", cand,
                                     "--origin", "o1", org, gf.sha(oraw), "--out", out)
            with open(out) as h:
                rec = json.load(h)
            self.assertEqual((rec["verdict"], rec["exit"], rc), (want, si.EXIT[want], si.EXIT[want]), text)
            self.assertTrue(text.startswith("GATE-REUSE %s " % want), text)

    def test_record_write_failure_prints_no_verdict(self):
        c1 = self.commit(empty=True)
        cand = self.write("cand.log", gf.gate_log(self.repo, c1))
        out = os.path.join(self.tmp, "no-such-dir", "d.json")
        rc, text = self.run_tool("decide", "--repo", self.repo, "--candidate-commit", c1, "--candidate-log", cand,
                                 "--out", out)
        self.assertEqual(rc, 4, text)
        self.assertNotIn("GATE-REUSE PASS", text)
        self.assertNotIn("STEP ", text)
        self.assertFalse(os.path.exists(out))
        # a record that does not read back complete and equal is removed, and no verdict is given
        real = si._write_new

        def truncated(path, rec):
            err = real(path, rec)
            with open(path, "r+b") as h:
                h.truncate(10)
            return err
        si._write_new = truncated
        try:
            p = os.path.join(self.tmp, "t.json")
            err = si.write_new(p, {"verdict": "PASS"})
        finally:
            si._write_new = real
        self.assertIn("read back", err)
        self.assertFalse(os.path.exists(p))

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
