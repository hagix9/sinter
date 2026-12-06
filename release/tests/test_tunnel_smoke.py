"""release/tunnel-smoke (LOW-TEST-1): the host-free logic of the Tunnel Apply
refusal smoke. The smoke itself runs the frozen binary on a disposable Linux
test VM (README there); these tests check, without a VM, the case table, the
canonical JSON and the two forgeries the smoke builds for the approver and
the runner, the verdict of each stage and the fail-closed preconditions."""

import hashlib
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SMOKE_DIR = os.path.join(os.path.dirname(HERE), "tunnel-smoke")
SMOKE = os.path.join(SMOKE_DIR, "tunnel_smoke.py")
CASES = os.path.join(SMOKE_DIR, "cases.json")


def load():
    spec = importlib.util.spec_from_file_location("tunnel_smoke_under_test", SMOKE)
    mod = importlib.util.module_from_spec(spec)
    old = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        spec.loader.exec_module(mod)
    finally:
        sys.dont_write_bytecode = old
    return mod


ts = load()


def rd(p):
    with open(p) as f:
        return f.read()


def H(b):
    return hashlib.sha256(b if isinstance(b, bytes) else b.encode()).hexdigest()


def plain_snapshot():
    """A snapshot of the shape src/operate/approve.rs snapshot_bytes writes
    (synthetic values)."""
    recipe = "version: 1\nresources:\n  - id: a\n    type: file\n    with: { path: /etc/sinter-smoke/target/a, content: \"\\u00e9\\n\" }\n"
    req = {"schema": "sinter-operate-request/3", "request_id": "a" * 32, "created_at": 1, "sinter_version": "9.9.9",
           "operation": "apply", "recipe": {"name": "plain.yaml", "text": recipe, "sha256": H(recipe)},
           "environment": None, "environment_files": [], "vars": None, "targets": ["lo"],
           "hosts": [{"host": "lo", "model_digest": "b" * 64, "resolved_vars_digest": "c" * 64,
                      "resources": [{"id": "a", "type": "file", "class": "low", "desired": {}, "observed": {},
                                     "steps": [], "change_digest": "d" * 64}], "handlers_pending": []}],
           "policy_digest": "e" * 64}
    body = {"schema": "sinter-approval/4", "request_id": "a" * 32, "nonce": "f" * 32, "sinter_version": "9.9.9",
            "operation": "apply", "recipe_set": [{"name": "plain.yaml", "normalized_sha256": H(recipe)}],
            "environment": None, "vars_digest": "1" * 64, "model_digest": "2" * 64,
            "targets": [{"name": "lo", "host_key_sha256": "3" * 64, "ssh_user": "w", "sudo": True}],
            "executor": {"account": "sinter-runner", "write_identity_fingerprint": "4" * 64, "runner_id": "5" * 32},
            "plan": [], "policy_digest": "e" * 64, "high_risk": False, "created_at": 1, "expires_at": 2}
    return req, body, ts.canonical({"schema": "sinter-approval-snapshot/1", "approval": body, "request": req}).encode()


class CaseTable(unittest.TestCase):
    def test_the_shipped_table_loads(self):
        cases = ts.load_cases(CASES)
        ids = [c["id"] for c in cases]
        self.assertEqual(len(ids), len(set(ids)))
        # the cases LOW-TEST-1 requires: a plain recipe, the F3 probe refusal, a {{ }} (template and
        # interpolation), a plugin and a command refusal
        for need in ("plain", "probe-f3", "command", "plugin", "template-syntax2", "interpolated-mode"):
            self.assertIn(need, ids)

    def test_every_refusal_case_is_refused_on_every_tunnel_stage(self):
        for c in ts.load_cases(CASES):
            tunnel = [c["stages"][s]["expect"] for s in ("request", "approver", "runner")]
            if c["id"] == "plain":
                self.assertEqual(tunnel, ["accepted", "accepted", "succeeded"])
                self.assertEqual(c["stages"]["local_request"]["expect"], "accepted")
            else:
                self.assertEqual(tunnel, ["refused"] * 3, c["id"])
        st = {c["id"]: c["stages"] for c in ts.load_cases(CASES)}
        f3 = "refused_until_approved_plan_binding: probes"
        for s in ("request", "approver", "runner", "local_request"):   # F3 option B: all four approval paths
            self.assertEqual(st["probe-f3"][s], {"expect": "refused", "reason_any": [f3]})
        self.assertEqual(st["command"]["local_request"]["expect"], "refused")   # L13: four paths
        # AUDIT-SMALL-P8 L-1: the reason code, not only its class
        self.assertEqual(st["command"]["local_request"]["reason_any"], ["approval_unusable: cmd: unknown_at_approval"])

    def test_w1_and_r1_are_refused_on_every_approval_path(self):
        # v1.18.0 W1 (resources.<id>.* in when and with, allow_skipped) and R1 (registers.*): the
        # product's own refusal text on all four paths, and a target file that a wrong run would write
        st = {c["id"]: c for c in ts.load_cases(CASES)}
        want = {
            "w1-resource-when": "refused_until_approved_plan_binding: app-conf: it reads resources.{base}.*",
            "w1-resource-with": "refused_until_approved_plan_binding: app-conf: it reads resources.{base}.*",
            "w1-allow-skipped": "refused_until_approved_plan_binding: app-conf: depends_on lists base with allow_skipped",
            "r1-register-when": "refused_until_approved_plan_binding: app-conf: it reads registers.{rb}.*",
            "r1-register-with": "refused_until_approved_plan_binding: app-conf: it reads registers.{rb}.*",
        }
        for cid, w in want.items():
            c = st[cid]
            for s in ("request", "approver", "runner", "local_request"):
                self.assertEqual(c["stages"][s], {"expect": "refused", "reason_any": [w]}, (cid, s))
            self.assertTrue(c["target_file"].startswith(ts.TARGET_ROOT), cid)
            self.assertIn("path: " + c["target_file"], c["recipe"], cid)
        self.assertIn("when: resources.base.changed", st["w1-resource-when"]["recipe"])
        self.assertIn("{{ resources.base.status }}", st["w1-resource-with"]["recipe"])
        self.assertIn("allow_skipped: true", st["w1-allow-skipped"]["recipe"])
        self.assertIn("when: registers.rb.", st["r1-register-when"]["recipe"])
        self.assertIn("{{ registers.rb.status }}", st["r1-register-with"]["recipe"])

    def test_recipes_write_only_under_the_smoke_target_root(self):
        for c in ts.load_cases(CASES):
            for line in c["recipe"].splitlines():
                if line.strip().startswith("path: /etc/") or "args:" in line:
                    self.assertIn(ts.TARGET_ROOT, line, c["id"])

    def mutate(self, f):
        doc = json.loads(rd(CASES))
        f(doc)
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as t:
            json.dump(doc, t)
        self.addCleanup(os.unlink, t.name)
        return t.name

    def test_defective_tables_stop(self):
        bad = {
            "duplicate id": lambda d: d["cases"].append(dict(d["cases"][1])),
            "missing stage": lambda d: d["cases"][1]["stages"].pop("runner"),
            "refusal without a reason": lambda d: d["cases"][1]["stages"]["runner"].pop("reason_any"),
            "skip without why": lambda d: d["cases"][3]["stages"]["local_request"].pop("why"),
            "accepted on one tunnel stage only": lambda d: d["cases"][1]["stages"]["request"].update(expect="accepted"),
            "two plain cases": lambda d: d["cases"].append(dict(d["cases"][0], id="plain2")),
            "no plain case": lambda d: d["cases"].pop(0),
            "target outside the root": lambda d: d["cases"][1].update(target_file="/etc/passwd"),
            "unknown expect": lambda d: d["cases"][1]["stages"]["runner"].update(expect="accepted"),
            "wrong schema": lambda d: d.update(schema="x"),
        }
        for name, f in bad.items():
            with self.subTest(name):
                with self.assertRaises(ts.Stop):
                    ts.load_cases(self.mutate(f))

    def test_a_new_case_is_one_entry(self):
        """W1/R1 refusals are added as entries: the loader takes any number
        of refusal cases of the same shape."""
        def add(d):
            d["cases"].append({"id": "w1-example", "title": "x", "design": "x",
                               "recipe": "version: 1\nresources: []\n", "target_file": None,
                               "stages": {"request": {"expect": "refused", "reason_any": ["x"]},
                                          "approver": {"expect": "refused", "reason_any": ["x"]},
                                          "runner": {"expect": "refused", "reason_any": ["x"]},
                                          "local_request": {"expect": "refused", "reason_any": ["x"]}}})
        self.assertIn("w1-example", [c["id"] for c in ts.load_cases(self.mutate(add))])


class Canonical(unittest.TestCase):
    def test_matches_sinter_canonical_json(self):
        # src/risk/approval.rs canonical: sorted keys, no spaces, serde_json string escapes
        self.assertEqual(ts.canonical({"b": 1, "a": [True, None, "x"]}), '{"a":[true,null,"x"],"b":1}')
        self.assertEqual(ts.canonical({"s": "éあ"}), '{"s":"éあ"}')
        self.assertEqual(ts.canonical({"s": "a\nb\t\"\\\x1f/"}), '{"s":"a\\nb\\t\\"\\\\\\u001f/"}')
        self.assertEqual(ts.canonical({"é": 1, "z": 2, "Z": 3}), '{"Z":3,"z":2,"é":1}')


class Forgeries(unittest.TestCase):
    def test_runner_snapshot_is_consistent_and_resigned_over_the_body(self):
        req, body, snap = plain_snapshot()
        text = "version: 1\nprobes: {}\n"
        digest, out, msg = ts.forge_snapshot(snap, "probe.yaml", text, "9" * 32, "8" * 32)
        v = json.loads(out)
        self.assertEqual(ts.canonical(v).encode(), out)
        self.assertEqual(msg, ts.canonical(v["approval"]).encode())
        self.assertEqual(digest, H(msg))
        self.assertEqual(v["request"]["recipe"], {"name": "probe.yaml", "text": text, "sha256": H(text)})
        self.assertEqual(v["approval"]["recipe_set"], [{"name": "probe.yaml", "normalized_sha256": H(text)}])
        self.assertEqual(v["request"]["request_id"], "9" * 32)
        self.assertEqual(v["approval"]["request_id"], "9" * 32)
        self.assertEqual(v["approval"]["nonce"], "8" * 32)
        # everything else is the plain approval's
        for k in body:
            if k not in ("request_id", "nonce", "recipe_set"):
                self.assertEqual(v["approval"][k], body[k], k)
        for k in req:
            if k not in ("request_id", "recipe"):
                self.assertEqual(v["request"][k], req[k], k)
        self.assertNotEqual(digest, H(ts.canonical(body)))

    def test_request_keeps_everything_but_the_recipe_and_id(self):
        req, _, _ = plain_snapshot()
        plain = ts.canonical(req).encode()
        out = json.loads(ts.forge_request(plain, "cmd.yaml", "version: 1\n", "7" * 32))
        self.assertEqual(out["recipe"], {"name": "cmd.yaml", "text": "version: 1\n", "sha256": H("version: 1\n")})
        self.assertEqual(out["request_id"], "7" * 32)
        self.assertEqual({k: v for k, v in out.items() if k not in ("recipe", "request_id")},
                         {k: v for k, v in req.items() if k not in ("recipe", "request_id")})

    def test_a_non_canonical_input_stops(self):
        req, body, snap = plain_snapshot()
        spaced = json.dumps(json.loads(snap), indent=1).encode()
        with self.assertRaises(ts.Stop):
            ts.forge_snapshot(spaced, "x.yaml", "version: 1\n", "9" * 32, "8" * 32)
        with self.assertRaises(ts.Stop):
            ts.forge_request(json.dumps(req).encode(), "x.yaml", "version: 1\n", "7" * 32)


class Verdicts(unittest.TestCase):
    R = {"expect": "refused", "reason_any": ["refused_until_approved_plan_binding: probes"]}

    def test_refusal_stage(self):
        ok = {"outcome": "refused", "reason": "operate: request refused by the policy: Refused_until_approved_plan_binding: probes: ..."}
        self.assertEqual(ts.evaluate(self.R, ok)[0], "PASS")
        self.assertEqual(ts.evaluate(self.R, {"outcome": "refused", "reason": "ssh: connection refused"})[0], "FAIL")
        self.assertEqual(ts.evaluate(self.R, {"outcome": "accepted"})[0], "FAIL")
        self.assertEqual(ts.evaluate(self.R, {"outcome": "succeeded"})[0], "FAIL")
        self.assertEqual(ts.evaluate(self.R, {"outcome": "error", "reason": "refused_until_approved_plan_binding: probes"})[0], "FAIL")
        self.assertEqual(ts.evaluate(self.R, dict(ok, side_effects=["a request was stored"]))[0], "FAIL")

    def test_acceptance_and_skip(self):
        self.assertEqual(ts.evaluate({"expect": "accepted"}, {"outcome": "accepted"})[0], "PASS")
        self.assertEqual(ts.evaluate({"expect": "accepted"}, {"outcome": "refused", "reason": "x"})[0], "FAIL")
        self.assertEqual(ts.evaluate({"expect": "succeeded"}, {"outcome": "mismatch"})[0], "FAIL")
        self.assertEqual(ts.evaluate({"expect": "succeeded"}, {"outcome": "succeeded", "side_effects": ["the target file has other content"]})[0], "FAIL")
        self.assertEqual(ts.evaluate({"expect": "skip", "why": "w"}, {})[0], "SKIP")

    def test_overall(self):
        P, F, S = ({"verdict": v} for v in ("PASS", "FAIL", "SKIP"))
        self.assertEqual(ts.overall([P, S]), "PASS")
        self.assertEqual(ts.overall([P, F]), "FAIL")
        self.assertEqual(ts.overall([S]), "FAIL")   # nothing judged is never a PASS
        self.assertEqual(ts.overall([]), "FAIL")

    def test_a_tool_error_is_matched_on_its_message(self):
        # the request tool returns its refusal as a JSON body: the reason is the product's words, unescaped
        body = json.dumps({"error": {"category": "refused", "kind": None,
                                     "message": 'operate: MCP manifests may not use "plugins:" \u2014 x'}})
        got = ts.tool_error_text(body)
        self.assertEqual(got, 'refused: operate: MCP manifests may not use "plugins:" \u2014 x')
        exp = {"expect": "refused", "reason_any": ['may not use "plugins:"']}
        self.assertEqual(ts.evaluate(exp, {"outcome": "refused", "reason": got})[0], "PASS")
        self.assertEqual(ts.evaluate(exp, {"outcome": "refused", "reason": body})[0], "FAIL")
        for other in ("plain text", "[1]", '{"error": "x"}', '{"error": {"message": 3}}'):
            self.assertEqual(ts.tool_error_text(other), other)


class Preconditions(unittest.TestCase):
    """Fail closed before touching anything: exit 3 and a STOP summary."""

    def run_smoke(self, *args, env=None):
        with tempfile.TemporaryDirectory(prefix="lt1-") as d:
            exe = os.path.join(d, "sinter")
            with open(exe, "wb") as f:
                f.write(b"not a binary")
            out = os.path.join(d, "out")
            e = {"PATH": os.environ.get("PATH", "/usr/bin:/bin")}
            e.update(env or {})
            argv = [sys.executable, "-I", SMOKE, "run", "--sinter", exe, "--out", out] + list(args)
            p = subprocess.run([a.replace("@SHA@", H(b"not a binary")) for a in argv], capture_output=True, text=True,
                               timeout=60, env=e)
            summary = rd(os.path.join(out, "summary.txt"))
            sums = rd(os.path.join(out, "SHA256SUMS"))
            return p.returncode, p.stderr, summary, sums

    def test_wrong_sha_stops(self):
        rc, err, summary, sums = self.run_smoke("--sha256", "0" * 64)
        self.assertEqual(rc, 3, err)
        self.assertIn("differs from --sha256", err)
        self.assertIn("== tunnel-smoke overall STOP", summary)
        self.assertIn("summary.txt", sums)

    def test_malformed_sha_stops(self):
        self.assertEqual(self.run_smoke("--sha256", "XYZ")[0], 3)

    def test_without_root_or_the_disposable_flag_it_stops(self):
        rc, err, summary, _ = self.run_smoke("--sha256", "@SHA@")
        self.assertEqual(rc, 3, err)
        if sys.platform != "linux" or os.geteuid() != 0:
            self.assertIn("run as root on a Linux test VM", err)
        else:
            self.assertIn("SINTER_TUNNEL_SMOKE_DISPOSABLE=yes", err)
        self.assertNotIn("== tunnel-smoke plain", summary)

    def test_check_cases_command(self):
        p = subprocess.run([sys.executable, "-I", SMOKE, "check-cases"], capture_output=True, text=True, timeout=60)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("plain", p.stdout)


if __name__ == "__main__":
    unittest.main()
