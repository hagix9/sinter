"""The v1.17.0 check section (acceptance-target.sh, BEGIN/END v117-checks) against
a fake `sinter` and a fake `rpm`, one defect at a time: MCP over stdio in both
protocol eras and the built-in Skills, package timeout_seconds at load, the
multi-version kernel-core plan with its NOT_APPLICABLE cases, and SSH
observation batching against SINTER_OBSERVATION_BATCH=0. With
SINTER_ACCEPTANCE_REAL_BIN set, the MCP and timeout checks also run against a
built binary. No network, no SSH; every identifier is synthetic.

Run: python3 -m unittest discover -s release/tests
"""
import json
import os
import re
import subprocess
import sys
import tempfile
import textwrap
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import test_acceptance_v1160 as t116  # noqa: E402

HARNESS = os.path.join(os.path.dirname(HERE), "acceptance-harness")
TARGET = os.path.join(HARNESS, "acceptance-target.sh")
TABLE = os.path.join(HARNESS, "applicability.json")
V117 = ["v117-mcp-legacy", "v117-mcp-modern", "v117-mcp-skills-builtin", "v117-package-timeout",
        "v117-kernel-core-multiversion", "v117-obsbatch-plan", "v117-obsbatch-audit"]

FAKE_SINTER = textwrap.dedent(r'''
    #!/usr/bin/env python3
    import json, os, re, sys
    D = os.environ.get("FAKE_DEFECT", "")
    a = sys.argv[1:]
    TOOLS = ["sinter_get_version", "sinter_classify_platform", "sinter_validate_manifest", "sinter_inspect_manifest",
             "sinter_plan", "sinter_list_targets", "sinter_plan_host", "sinter_audit_host"]
    if D == "mcp-apply-tool": TOOLS = TOOLS + ["sinter_apply"]
    def tools():
        return [{"name": n, "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False}} for n in TOOLS]
    if a[0] == "mcp":
        skills = "--skills" in a
        out = []
        for line in sys.stdin:
            if not line.strip(): continue
            m = json.loads(line); meth = m.get("method"); i = m.get("id")
            if i is None: continue
            modern = "_meta" in (m.get("params") or {})
            caps = {"tools": {"listChanged": False}}
            if skills and modern: caps["extensions"] = {"io.modelcontextprotocol/skills": {"directoryRead": True}}
            if meth == "initialize":
                r = {"protocolVersion": "2026-07-28" if D == "mcp-legacy-version" else "2025-03-26", "capabilities": caps}
            elif meth == "server/discover":
                r = {"supportedVersions": ["2026-07-28"], "capabilities": caps, "resultType": "complete"}
            elif meth == "tools/list":
                r = {"tools": tools()}
                if modern: r["resultType"] = "complete"
            elif meth == "skills/list" and skills:
                ns = "other" if D == "skills-foreign" else "sinter"
                names = [] if D == "skills-missing" else ["sinter-overview", "sinter-safe-apply", "sinter-plan", "sinter-audit", "sinter-recipe"]
                r = {"skills": [{"uri": "skill://%s/%s/SKILL.md" % (ns, n), "frontmatter": {"name": n},
                                 "_meta": {"sinter.dev/origin": "sinter built-in 9.9.9"}} for n in names],
                     "cacheScope": "public", "resultType": "complete"}
            else:
                out.append({"jsonrpc": "2.0", "id": i, "error": {"code": -32601}}); continue
            out.append({"jsonrpc": "2.0", "id": i, "result": r})
        for o in out: print(json.dumps(o))
        sys.exit(0)
    if a[0] == "validate":
        v = int(re.search(r"timeout_seconds: (\d+)", open(a[1]).read()).group(1))
        if v == 0 and D != "timeout-zero-accepted":
            sys.stderr.write("sinter: resources[0] (acc_pkg_tmo): timeout_seconds must be an integer in 1..3600 (seconds)\n"); sys.exit(2)
        if v == 900 and D == "timeout-900-refused": sys.exit(2)
        sys.exit(0)
    if a[0] in ("plan", "audit"):
        y = open(a[1]).read()
        if "acc_kcore" in y:
            print(json.dumps({"resources": [{"id": "acc_kcore", "change": "changed" if D == "kcore-changed" else "none"}]})); sys.exit(0)
        off = os.environ.get("SINTER_OBSERVATION_BATCH") == "0"
        res = [("acc_ob_dir", "none", "compliant"), ("acc_ob_file_absent", "none", "compliant"),
               ("acc_ob_file_present", "changed", "drift"), ("acc_ob_pkg_absent", "none", "compliant"),
               ("acc_ob_pkg_present", "none", "compliant"), ("acc_ob_svc", "none", "compliant")]
        if off and D == "batch-differs-" + a[0]:
            res[4] = ("acc_ob_pkg_present", "changed", "drift")
        if a[0] == "plan":
            print(json.dumps({"resources": [{"id": i, "change": c} for i, c, _ in res]})); sys.exit(0)
        print(json.dumps({"resources": [{"id": i, "status": s} for i, _, s in res]})); sys.exit(7)
    sys.exit(99)
''').lstrip()

FAKE_RPM = '#!/bin/sh\nn=${FAKE_KCN:-1}; i=0; while [ "$i" -lt "$n" ]; do echo "6.12.$i-1.el9.aarch64"; i=$((i+1)); done; [ "$n" -gt 0 ]\n'


def section():
    m = re.search(r"^# BEGIN v117-checks\n(.*?)^# END v117-checks\n", open(TARGET, encoding="utf-8").read(), re.S | re.M)
    assert m
    return m.group(1)


def run(label, defect="", kcn=1, exe=None, extra_env=None, skip=()):
    with tempfile.TemporaryDirectory(prefix="v117-") as d:
        b = os.path.join(d, "bin"); os.mkdir(b)
        for n, body in (("sinter", FAKE_SINTER), ("rpm", FAKE_RPM)):
            with open(os.path.join(b, n), "w") as f:
                f.write(body)
            os.chmod(os.path.join(b, n), 0o755)
        osr = os.path.join(d, "os-release")
        with open(osr, "w") as f:
            f.write(t116.OS_RELEASE[label])
        s = os.path.join(d, "x"); os.mkdir(s)
        prelude = textwrap.dedent(f"""\
            set -u
            PASS=0; FAIL=0; NA=0
            check() {{ if [ "$2" = ok ]; then PASS=$((PASS+1)); echo "== check $1 ok"; echo "   $3";
              else FAIL=$((FAIL+1)); echo "== check $1 FAIL"; echo "   $3"; fi; }}
            not_applicable() {{ NA=$((NA+1)); echo "== check $1 NOT_APPLICABLE $2"; echo "   $3"; }}
            timeout() {{ shift 3; "$@"; }}
            EXE="{exe or os.path.join(b, 'sinter')}"; S="{s}"; LABEL={label}; PKG=tree
            SSHOPT="--host 127.0.0.1 --port 22"
            acc_run() {{ case " {' '.join(skip)} " in *" $1 "*) return 1 ;; esac; return 0; }}
            """) + t116.na_allowed_source(TABLE)
        body = section()
        assert body.count("V7OSR=/etc/os-release   #") == 1
        body = body.replace("V7OSR=/etc/os-release   #", "V7OSR='%s'   #" % osr)
        env = dict(os.environ, FAKE_DEFECT=defect, FAKE_KCN=str(kcn), PATH=b + os.pathsep + os.environ["PATH"])
        env.update(extra_env or {})
        p = subprocess.run(["bash", "-c", prelude + body], capture_output=True, text=True, env=env, timeout=300, cwd=d)
        assert p.returncode == 0, p.stdout + p.stderr
        ok = re.findall(r"^== check (\S+) ok$", p.stdout, re.M)
        bad = re.findall(r"^== check (\S+) FAIL$", p.stdout, re.M)
        na = re.findall(r"^== check (\S+) NOT_APPLICABLE (\S+)$", p.stdout, re.M)
        return ok, bad, na, p.stdout + p.stderr


class V117Checks(unittest.TestCase):
    def test_el_with_two_kernels_passes_every_check(self):
        ok, bad, na, log = run("rocky9", kcn=2)
        self.assertEqual(bad, [], log); self.assertEqual(na, [], log)
        self.assertEqual(sorted(ok), sorted(V117), log)
        self.assertIn("== observe v117-kernel-core family=redhat versions=2", log)

    def test_single_kernel_is_not_applicable_with_its_proof(self):
        ok, bad, na, log = run("alma10", kcn=1)
        self.assertEqual(bad, [], log)
        self.assertEqual(na, [("v117-kernel-core-multiversion", "KERNEL_SINGLE_VERSION")])
        self.assertIn("== observe v117-kernel-core family=redhat versions=1", log)

    def test_debian_is_not_applicable_and_never_runs_rpm_plans(self):
        ok, bad, na, log = run("ubuntu2404", kcn=3)
        self.assertEqual(bad, [], log)
        self.assertEqual(na, [("v117-kernel-core-multiversion", "NOT_DNF_HOST")])
        self.assertIn("== observe v117-kernel-core family=debian versions=0", log)

    def test_each_defect_fails_its_check(self):
        cases = {"mcp-apply-tool": ["v117-mcp-legacy", "v117-mcp-modern"], "mcp-legacy-version": ["v117-mcp-legacy"],
                 "skills-missing": ["v117-mcp-skills-builtin"], "skills-foreign": ["v117-mcp-skills-builtin"],
                 "timeout-zero-accepted": ["v117-package-timeout"], "timeout-900-refused": ["v117-package-timeout"],
                 "kcore-changed": ["v117-kernel-core-multiversion"], "batch-differs-plan": ["v117-obsbatch-plan"],
                 "batch-differs-audit": ["v117-obsbatch-audit"]}
        for defect, want in cases.items():
            with self.subTest(defect=defect):
                ok, bad, na, log = run("rocky9", defect=defect, kcn=2)
                self.assertEqual(sorted(bad), sorted(want), log)
                self.assertEqual(sorted(ok), sorted(set(V117) - set(want)), log)

    def test_not_applicable_needs_the_table_entry(self):
        doc = json.loads(open(TABLE).read())
        doc["entries"] = [e for e in doc["entries"] if e["check"] != "v117-kernel-core-multiversion"]
        with tempfile.TemporaryDirectory() as t:
            tp = os.path.join(t, "table.json")
            with open(tp, "w") as f:
                json.dump(doc, f)
            orig = TABLE
            try:
                globals()["TABLE"] = tp
                ok, bad, na, log = run("rocky9", kcn=1)
            finally:
                globals()["TABLE"] = orig
        self.assertEqual(na, []); self.assertEqual(bad, ["v117-kernel-core-multiversion"], log)

    def test_static_rules(self):
        text = section()
        # the harness never installs or removes a package or a kernel in this section
        self.assertNotRegex(text, r"\b(dnf|yum|apt-get|rpm -e|rpm -i|dpkg -i)\b")
        self.assertNotIn(" apply ", text)
        self.assertIn('SINTER_OBSERVATION_BATCH=0', text)
        # NOT_APPLICABLE only after its observation line and through na_allowed
        obs = text.index('echo "== observe v117-kernel-core family=$V7FAM versions=$KCN"')
        for reason in ("NOT_DNF_HOST", "KERNEL_SINGLE_VERSION"):
            self.assertLess(obs, text.index("not_applicable v117-kernel-core-multiversion %s" % reason))
            self.assertIn("na_allowed v117-kernel-core-multiversion %s" % reason, text)
        for c in V117:
            self.assertRegex(text, r"check %s (ok|FAIL)" % re.escape(c))

    @unittest.skipUnless(os.environ.get("SINTER_ACCEPTANCE_REAL_BIN"), "SINTER_ACCEPTANCE_REAL_BIN not set")
    def test_real_binary_mcp_and_timeout(self):
        ok, bad, na, log = run("rocky9", kcn=1, exe=os.environ["SINTER_ACCEPTANCE_REAL_BIN"], skip=("v117-obsbatch",))
        for c in ("v117-mcp-legacy", "v117-mcp-modern", "v117-mcp-skills-builtin", "v117-package-timeout"):
            self.assertIn(c, ok, log)


if __name__ == "__main__":
    unittest.main()
