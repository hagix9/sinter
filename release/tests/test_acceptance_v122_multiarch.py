"""The v1.22.0 DNF arch-qualified name section (acceptance-target.sh, BEGIN/END
v122-multiarch-checks) against a stand-in host: a fake `sinter` that models the
v1.22.0 package resource for `NAME.ARCH`, a fake `rpm` and `dnf` over one
installed-package state file, and a pass-through `sudo`. One defect at a time
proves that each check fails when the product misbehaves (the pre-v1.22.0
regression included), and the NOT_APPLICABLE cases need their observation line
and their table entry. The restore removes exactly what the install added.
No network, no SSH, no real package manager; every identifier is synthetic.

Run: python3 -m unittest discover -s release/tests
"""
import importlib.util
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

RELEASE = os.path.dirname(HERE)
HARNESS = os.path.join(RELEASE, "acceptance-harness")
TARGET = os.path.join(HARNESS, "acceptance-target.sh")
TABLE = os.path.join(HARNESS, "applicability.json")
IDS = os.path.join(HARNESS, "expected-check-ids.txt")
PROFILES = os.path.join(HARNESS, "compat-profiles.json")
IMPACT = os.path.join(RELEASE, "acceptance-impact.toml")
CHECKS = ["v122-dnf-arch-qualified", "v122-dnf-arch-qualified-remove", "v122-dnf-arch-qualified-unavailable"]
PROBE_CHECKS = CHECKS[:2]
EL = ["rocky9", "rocky10", "rhel9", "rhel10", "alma9", "alma10"]
UBUNTU = ["ubuntu2404", "ubuntu2604"]

# installed NEVRAs as [name, version-release, arch]
HOST_EL = [["glibc", "2.34-100.el9", "x86_64"], ["zlib", "1.2.11-40.el9", "x86_64"],
           ["bash", "5.1.8-9.el9", "x86_64"], ["tzdata", "2025a-1.el9", "noarch"]]

ARCHES = ("noarch", "i686", "x86_64", "aarch64", "s390x", "ppc64le")

FAKE_LIB = r'''
import json, os, sys
ST = os.environ["FAKE_STATE"]; D = os.environ.get("FAKE_DEFECT", "")
ARCHES = %r
def load(): return json.load(open(ST))
def save(s): json.dump(s, open(ST, "w"))
def nevra(p): return "%%s-%%s.%%s" %% (p[0], p[1], p[2])
def split(n):
    if "." in n and n.rsplit(".", 1)[1] in ARCHES and n.rsplit(".", 1)[0]: return n.rsplit(".", 1)
    return n, None
def match(s, n):
    b, a = split(n)
    return [p for p in s if p[0] == b and (a is None or p[2] == a)]
def log(*a):
    with open(os.environ["FAKE_CALLS"], "a") as f: f.write(" ".join(a) + "\n")
''' % (ARCHES,)

FAKE_RPM = "#!/usr/bin/env python3\n" + FAKE_LIB + r'''
a = sys.argv[1:]; s = load(); log("rpm", *a)
if a[0] == "-qa":
    for p in s: print(nevra(p))
    sys.exit(0)
if a[0] == "-q":
    m = match(s, a[-1])
    if not m: print("package %s is not installed" % a[-1]); sys.exit(1)
    for p in m: print(nevra(p))
    sys.exit(0)
if a[0] == "-e":
    ops = [x for x in a[1:] if x != "--"]
    if any(x.startswith("-") for x in ops): sys.exit(9)
    keep = [p for p in s if nevra(p) not in ops]
    if len(keep) != len(s) - len(ops): sys.stderr.write("error: package not installed\n"); sys.exit(1)
    save(keep); sys.exit(0)
sys.exit(99)
'''

FAKE_DNF = "#!/usr/bin/env python3\n" + FAKE_LIB + r'''
a = sys.argv[1:]; log("dnf", *a); mode = os.environ.get("FAKE_DNF", "additions")
if "--assumeno" not in a or "install" not in a: sys.exit(98)   # the harness only ever dry-runs
if mode == "cache-miss":
    if "-C" in a: print("Error: Cache-only enabled but no cache for 'baseos'"); sys.exit(1)
    mode = "additions"
if mode == "none":
    print("Last metadata expiration check: 0:10:00 ago.\nNo match for argument: zlib.i686\nError: Unable to find a match: zlib.i686"); sys.exit(1)
if mode == "error":
    print("Error: something this harness does not model"); sys.exit(1)
rows = " zlib                 i686        1.2.11-40.el9         baseos       100 k\n"
if mode == "other":
    print("Dependencies resolved.\nInstalling:\n" + rows + "Upgrading:\n zlib                 x86_64      1.2.11-41.el9         baseos       100 k\n\nTransaction Summary\nOperation aborted."); sys.exit(1)
print("Dependencies resolved.\n=====\n Package   Architecture   Version   Repository   Size\n=====\nInstalling:\n" + rows
      + "Installing dependencies:\n glibc                i686        2.34-100.el9          baseos       2 M\n\nTransaction Summary\n=====\nInstall  2 Packages\n\nOperation aborted.")
sys.exit(1)
'''

FAKE_SINTER = "#!/usr/bin/env python3\n" + FAKE_LIB + r'''
import re
a = sys.argv[1:]; cmd = a[0]; log("sinter", *a)
y = open(a[1]).read()
res = re.findall(r"- id: (\S+)\n    type: package\n    with:\n      name: (\S+)\n      state: (\S+)\n", y)
s = load(); out = []; rc = 0
for rid, name, state in res:
    b, arch = split(name)
    # v0.4.0..v1.21.x: an installed NAME.ARCH was an observation error ("named a different package"), and
    # an install the dry run resolved was refused as a provides match; dnf's own no match was the same as now
    if D == "old-regression" and arch and match(s, name):
        out.append({"id": rid, "status": "error", "change": "none", "reason": "named a different package"})
        rc = 6 if cmd == "audit" else (5 if cmd == "apply" else 4); continue
    if D == "old-regression" and arch and cmd == "apply" and state == "present" and arch not in ("s390x", "ppc64le"):
        out.append({"id": rid, "status": "failed", "change": "none", "reason": "the dnf transaction does not install a package of that name (a provides match)"})
        rc = 5; continue
    m = match(s, name); have = bool(m)
    if D == "bare-two-instances-drift" and arch is None and len(m) > 1: have = False
    want = state == "present"
    if cmd == "audit":
        st = "compliant" if have == want else "drift"
        if st == "drift" and rc == 0: rc = 7
        out.append({"id": rid, "status": st}); continue
    if have == want:
        ch = "changed" if (cmd == "apply" and D == "reapply-changes") else "none"
        out.append({"id": rid, "change": ch, "status": "ok"}); continue
    if cmd == "plan":
        out.append({"id": rid, "change": "changed"}); continue
    if want:
        if arch in ("s390x", "ppc64le") and D != "unavailable-installs":
            out.append({"id": rid, "change": "none", "status": "failed",
                        "reason": "dnf found no package named %s in the enabled repositories; nothing was changed" % name}); rc = 5; continue
        nat = [p for p in s if p[0] == b and p[2] == "x86_64"]
        vr = nat[0][1] if nat else "1-1"
        if D == "upgrade-native" and nat:
            s = [p for p in s if p is not nat[0]] + [[b, "1.2.11-41.el9", "x86_64"]]; vr = "1.2.11-41.el9"
        s.append([b, vr, arch or "x86_64"])
        if arch == "i686" and not match(s, "glibc.i686"): s.append(["glibc", "2.34-100.el9", "i686"])
        out.append({"id": rid, "change": "changed", "status": "ok"})
    else:
        gone = m if D == "remove-both" else m[:1]
        if D == "remove-both": gone = match(s, b)
        s = [p for p in s if p not in gone]
        out.append({"id": rid, "change": "changed", "status": "ok"})
save(s); print(json.dumps({"resources": out})); sys.exit(rc)
'''


def section():
    m = re.search(r"^# BEGIN v122-multiarch-checks\n(.*?)^# END v122-multiarch-checks\n",
                  open(TARGET, encoding="utf-8").read(), re.S | re.M)
    assert m
    return m.group(1)


class Run:
    def __init__(self, ok, bad, na, out, calls, before, after):
        self.ok, self.bad, self.na, self.out, self.calls, self.before, self.after = ok, bad, na, out, calls, before, after


def run(label, defect="", dnf="additions", host=None, table=TABLE, skip=()):
    host = [list(p) for p in (HOST_EL if host is None else host)]
    with tempfile.TemporaryDirectory(prefix="v122ma-") as d:
        b = os.path.join(d, "bin"); os.mkdir(b)
        for n, body in (("sinter", FAKE_SINTER), ("rpm", FAKE_RPM), ("dnf", FAKE_DNF),
                        ("sudo", '#!/bin/sh\nexec "$@"\n'), ("uname", "#!/bin/sh\necho x86_64\n")):
            with open(os.path.join(b, n), "w") as f:
                f.write(body)
            os.chmod(os.path.join(b, n), 0o755)
        osr = os.path.join(d, "os-release")
        with open(osr, "w") as f:
            f.write(t116.OS_RELEASE[label])
        state = os.path.join(d, "state.json"); calls = os.path.join(d, "calls.log")
        with open(state, "w") as f:
            json.dump(host, f)
        open(calls, "w").close()
        s = os.path.join(d, "x"); os.mkdir(s)
        prelude = textwrap.dedent(f"""\
            set -u
            PASS=0; FAIL=0; NA=0
            check() {{ if [ "$2" = ok ]; then PASS=$((PASS+1)); echo "== check $1 ok"; echo "   $3";
              else FAIL=$((FAIL+1)); echo "== check $1 FAIL"; echo "   $3"; fi; }}
            not_applicable() {{ NA=$((NA+1)); echo "== check $1 NOT_APPLICABLE $2"; echo "   $3"; }}
            timeout() {{ shift 3; "$@"; }}
            EXE="{os.path.join(b, 'sinter')}"; S="{s}"; LABEL={label}
            acc_run() {{ case " {' '.join(skip)} " in *" $1 "*) return 1 ;; esac; return 0; }}
            """) + t116.na_allowed_source(table)
        body = section()
        assert body.count("VMOSR=/etc/os-release   #") == 1
        body = body.replace("VMOSR=/etc/os-release   #", "VMOSR='%s'   #" % osr)
        env = dict(os.environ, FAKE_DEFECT=defect, FAKE_DNF=dnf, FAKE_STATE=state, FAKE_CALLS=calls,
                   PATH=b + os.pathsep + os.environ["PATH"])
        p = subprocess.run(["bash", "-c", prelude + body], capture_output=True, text=True, env=env, timeout=300, cwd=d)
        assert p.returncode == 0, p.stdout + p.stderr
        ok = re.findall(r"^== check (\S+) ok$", p.stdout, re.M)
        bad = re.findall(r"^== check (\S+) FAIL$", p.stdout, re.M)
        na = re.findall(r"^== check (\S+) NOT_APPLICABLE (\S+)$", p.stdout, re.M)
        after = json.load(open(state))
        return Run(ok, bad, na, p.stdout + p.stderr, open(calls).read().splitlines(), host, after)


def load_module(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


class MultiarchChecks(unittest.TestCase):
    def test_el_with_an_i686_build_passes_and_restores_the_host(self):
        r = run("rocky9")
        self.assertEqual(r.bad, [], r.out); self.assertEqual(r.na, [], r.out)
        self.assertEqual(sorted(r.ok), sorted(CHECKS), r.out)
        self.assertIn("== observe v122-dnf-multiarch family=redhat probe=zlib.i686 installed=no transaction=additions source=cache", r.out)
        self.assertIn("V122_MA_INSTALL native=present before=7:drift/compliant/compliant plan=0:changed apply=0:changed arch=1 "
                      "nat=same kept=yes reapply=0:none after=0:compliant/compliant/compliant", r.out)
        self.assertIn("V122_MA_REMOVE remove=0:changed arch=0 nat=same audit=0:compliant removed=only-arch restored=yes", r.out)
        # the host is exactly as before; the restore removed only the dependency the install added
        self.assertEqual(sorted(map(tuple, r.after)), sorted(map(tuple, r.before)))
        erase = [c for c in r.calls if c.startswith("rpm -e")]
        self.assertEqual(erase, ["rpm -e -- glibc-2.34-100.el9.i686"])
        # the product, not the harness, installs and removes the probe; dnf is only dry-run
        self.assertTrue(all("--assumeno" in c for c in r.calls if c.startswith("dnf ")))
        applies = [c for c in r.calls if c.startswith("sinter apply")]
        self.assertEqual(len(applies), 4, r.calls)   # unavailable, install, re-apply, absent

    def test_a_missing_cache_is_refreshed_once(self):
        r = run("alma10", dnf="cache-miss")
        self.assertEqual(sorted(r.ok), sorted(CHECKS), r.out)
        self.assertIn("transaction=additions source=refresh", r.out)
        self.assertEqual([c for c in r.calls if c.startswith("dnf ")],
                         ["dnf -C install --assumeno zlib.i686", "dnf install --assumeno zlib.i686"])

    def test_no_i686_build_is_not_applicable_with_its_proof_and_nothing_is_installed(self):
        for mode in ("none", "other"):
            with self.subTest(mode=mode):
                r = run("rocky10", dnf=mode)
                self.assertEqual(r.bad, [], r.out)
                self.assertEqual(r.ok, ["v122-dnf-arch-qualified-unavailable"], r.out)
                self.assertEqual(r.na, [(c, "MULTILIB_NOT_INSTALLABLE") for c in PROBE_CHECKS])
                line = "== observe v122-dnf-multiarch family=redhat probe=zlib.i686 installed=no transaction=%s source=cache" % mode
                self.assertIn(line, r.out)
                self.assertFalse(any("zlib.i686" in c for c in r.calls if c.startswith("sinter")), r.calls)
                self.assertFalse(any(c.startswith("rpm -e") for c in r.calls))
                self.assertEqual(r.after, r.before)
                # the observation line proves the reason for the raw verdict and the manifest checker
                rv = load_module(os.path.join(HARNESS, "raw-verdict.py"), "rv_v122ma")
                cam = load_module(os.path.join(RELEASE, "check_acceptance_manifest.py"), "cam_v122ma")
                self.assertTrue(rv.proven(r.out, "MULTILIB_NOT_INSTALLABLE"))
                self.assertTrue(cam.na_proven(r.out, "MULTILIB_NOT_INSTALLABLE"))

    def test_an_unrecognised_dry_run_or_a_probe_already_installed_fails_never_passes(self):
        r = run("rocky9", dnf="error")
        self.assertEqual(sorted(r.bad), sorted(PROBE_CHECKS), r.out); self.assertEqual(r.na, [])
        self.assertIn("transaction=error", r.out)
        host = HOST_EL + [["zlib", "1.2.11-40.el9", "i686"]]
        r = run("rocky9", host=host)
        self.assertEqual(sorted(r.bad), sorted(PROBE_CHECKS), r.out); self.assertEqual(r.na, [])
        self.assertIn("installed=yes transaction=not-run source=none", r.out)
        self.assertEqual(r.after, r.before)   # nothing removed, not even the probe that was there before
        self.assertFalse(any(c.startswith("rpm -e") for c in r.calls))

    def test_debian_is_not_applicable_and_never_runs_rpm_dnf_or_a_package_apply(self):
        for label in UBUNTU:
            with self.subTest(label=label):
                r = run(label)
                self.assertEqual(r.bad, [], r.out); self.assertEqual(r.ok, [], r.out)
                self.assertEqual(sorted(r.na), sorted((c, "NOT_DNF_HOST") for c in CHECKS))
                self.assertIn("== observe v122-dnf-multiarch family=debian probe=zlib.i686 installed=no transaction=not-run source=none", r.out)
                self.assertEqual(r.calls, [])

    def test_each_defect_fails_its_check(self):
        cases = {
            # the v0.4.0..v1.21.x regression: NAME.ARCH an observation error
            "old-regression": PROBE_CHECKS,
            "reapply-changes": ["v122-dnf-arch-qualified"],
            "bare-two-instances-drift": ["v122-dnf-arch-qualified"],
            "remove-both": ["v122-dnf-arch-qualified-remove"],
            "unavailable-installs": ["v122-dnf-arch-qualified-unavailable"],
            "upgrade-native": PROBE_CHECKS,
        }
        for defect, want in cases.items():
            with self.subTest(defect=defect):
                r = run("rocky9", defect=defect)
                self.assertEqual(sorted(r.bad), sorted(want), r.out)
                self.assertEqual(sorted(r.ok), sorted(set(CHECKS) - set(want)), r.out)

    def test_the_restore_never_removes_a_package_of_the_snapshot(self):
        # the install replaced the host's zlib (an upgrade): the restore removes nothing and says so
        r = run("rocky9", defect="upgrade-native")
        self.assertIn("V122_MA_RESTORE skipped=snapshot-unknown-or-changed", r.out)
        self.assertIn("restored=no", r.out)
        self.assertFalse(any(c.startswith("rpm -e") for c in r.calls), r.calls)
        # the product removed both architectures: the host's zlib is gone; the restore does not hide it
        r = run("rocky9", defect="remove-both")
        self.assertIn("nat=CHANGED", r.out)
        self.assertFalse(any(c.startswith("rpm -e") for c in r.calls), r.calls)

    def test_not_applicable_needs_the_table_entry(self):
        doc = json.loads(open(TABLE).read())
        doc["entries"] = [e for e in doc["entries"] if not e["check"].startswith("v122-dnf-arch-qualified")]
        with tempfile.TemporaryDirectory() as t:
            tp = os.path.join(t, "table.json")
            with open(tp, "w") as f:
                json.dump(doc, f)
            r = run("rocky10", dnf="none", table=tp)
            self.assertEqual(r.na, []); self.assertEqual(sorted(r.bad), sorted(PROBE_CHECKS), r.out)
            r = run("ubuntu2404", table=tp)
            self.assertEqual(r.na, []); self.assertEqual(sorted(r.bad), sorted(CHECKS), r.out)

    def test_a_skipped_block_runs_nothing(self):
        r = run("rocky9", skip=("v122-dnf-multiarch",))
        self.assertEqual((r.ok, r.bad, r.na), ([], [], []), r.out)
        self.assertEqual(r.calls, [])


class MultiarchStatic(unittest.TestCase):
    def test_section_rules(self):
        text = section()
        code = "\n".join(l for l in text.splitlines() if not l.lstrip().startswith("#"))
        self.assertIn("command -v acc_run > /dev/null 2>&1 || acc_run() { return 0; }", text)
        self.assertEqual(re.findall(r"(?m)^if acc_run (\S+); then", text), ["v122-dnf-multiarch"])
        self.assertIn("fi # acc_run v122-dnf-multiarch", text)
        # the harness never installs, upgrades or adds a repository: dnf only as a dry run, rpm -e only in the restore
        for m in re.finditer(r"\bdnf\b[^\n]*", code):
            if re.search(r"\bdnf (-C )?install\b", m.group(0)):
                self.assertIn("--assumeno", m.group(0))
        self.assertNotRegex(code, r"--nodeps|--enablerepo|config-manager|\bdnf[^\n]* -y\b|\bdnf (upgrade|update|remove|erase)\b|\byum\b|\bapt-get\b")
        self.assertEqual(code.count("rpm -e"), 1)
        restore = re.search(r"^vm_restore\(\) \{.*?^  vmset \| cmp -s - \"\$VM/vm.set0\"; \}\n", text, re.S | re.M).group(0)
        self.assertIn("rpm -e --", restore)
        self.assertIn('comm -23 "$VM/vm.set0" -', restore)   # every snapshot package still installed
        # the restore is armed before the first install and the traps are reset afterwards
        self.assertLess(text.index("trap 'vm_restore' EXIT"), text.index("vmx a1 apply arch"))
        self.assertLess(text.index("vmx r1 apply gone"), text.index("trap - EXIT TERM HUP INT"))
        # NOT_APPLICABLE only after the observation line and through na_allowed
        obs = code.index('echo "== observe v122-dnf-multiarch family=$VMFAM probe=$VMPA installed=$VMI transaction=$VMT source=$VMSRC"')
        for c, reason in (("v122-dnf-arch-qualified-unavailable", "NOT_DNF_HOST"), ("v122-dnf-arch-qualified", "NOT_DNF_HOST"),
                          ("v122-dnf-arch-qualified-remove", "NOT_DNF_HOST"), ("v122-dnf-arch-qualified", "MULTILIB_NOT_INSTALLABLE"),
                          ("v122-dnf-arch-qualified-remove", "MULTILIB_NOT_INSTALLABLE")):
            self.assertIn("na_allowed %s %s" % (c, reason), text)
        for m in re.finditer(r"not_applicable ", code):
            self.assertLess(obs, m.start())
        for c in CHECKS:
            self.assertRegex(text, r"check %s (ok|FAIL)" % re.escape(c))
        # after the v1.17.0 section, before the residue cleanup
        full = open(TARGET, encoding="utf-8").read()
        self.assertLess(full.index("# END v117-checks"), full.index("# BEGIN v122-multiarch-checks"))
        self.assertLess(full.index("# END v122-multiarch-checks"), full.index("# ------------------------------------------------------- residue cleanup"))

    def test_kit_files_list_the_new_checks(self):
        ids = [l.strip() for l in open(IDS) if l.strip()]
        for c in CHECKS:
            self.assertEqual(ids.count(c), 1, c)
        doc = json.loads(open(TABLE).read())
        got = sorted((e["check"], e["reason"], tuple(e["targets"]), e["proof"]) for e in doc["entries"]
                     if e["check"].startswith("v122-dnf-arch-qualified"))
        os_proof = "== observe v116-os family=debian major=<n> dnf=absent"
        ml_proof = ("== observe v122-dnf-multiarch family=redhat probe=zlib.i686 installed=no "
                    "transaction=<none|other> source=<cache|refresh>")
        want = sorted([(c, "NOT_DNF_HOST", tuple(UBUNTU), os_proof) for c in CHECKS]
                      + [(c, "MULTILIB_NOT_INSTALLABLE", tuple(EL), ml_proof) for c in PROBE_CHECKS])
        self.assertEqual(got, want)
        prof = json.loads(open(PROFILES).read())
        self.assertEqual(prof["version"], "5")
        self.assertIn("Version 4 (v1.22.0 DNF arch-qualified names", prof["note"])
        # in the order of their check lines in the harness (test_acceptance_local keeps blocks == gates)
        self.assertEqual(prof["blocks"]["v122-dnf-multiarch"], [CHECKS[2], CHECKS[0], CHECKS[1]])
        for name, p in prof["profiles"].items():
            self.assertNotIn("v122-dnf-multiarch", p["not_run_blocks"], name)
            for c in CHECKS:
                self.assertIn(c, p["run_checks"], name)
        impact = open(IMPACT).read()
        pkg = re.search(r"(?ms)^package = \[(.*?)\]", impact).group(1)
        for c in CHECKS:
            self.assertIn('"%s"' % c, pkg)

    def test_the_proof_accepts_only_its_own_form(self):
        rv = load_module(os.path.join(HARNESS, "raw-verdict.py"), "rv_v122ma2")
        cam = load_module(os.path.join(RELEASE, "check_acceptance_manifest.py"), "cam_v122ma2")
        base = "== observe v122-dnf-multiarch family=redhat probe=zlib.i686 installed=no transaction=%s source=cache\n"
        for line, want in ((base % "none", True), (base % "other", True), (base % "additions", False), (base % "error", False),
                           (base % "not-run", False), ((base % "none").replace("installed=no", "installed=yes"), False),
                           ((base % "none").replace("family=redhat", "family=debian"), False),
                           ((base % "none").replace("zlib.i686", "glibc.i686"), False),
                           ((base % "none") * 2, False), ((base % "none").replace("source=cache", "source=cache extra"), False)):
            with self.subTest(line=line):
                self.assertEqual(rv.proven(line, "MULTILIB_NOT_INSTALLABLE"), want)
                self.assertEqual(cam.na_proven(line, "MULTILIB_NOT_INSTALLABLE"), want)


if __name__ == "__main__":
    unittest.main()
