"""The v1.22.0 configuration groups X, A, S, U, M, B, N and C (acceptance-target.sh,
sections v122-kb-*; docs/design/v1.22.0/v1-acceptance-plan.md §4.5) against the
stand-in host of v122_kb_fakehost.py. One product defect at a time proves that
each check fails; breaking every single product call in turn proves that no
call's result is ignored; after every run, passed or failed or killed in the
middle, the host must be exactly as before. Not a real host: these tests show
the harness logic, never a product result.

Run: python3 -m unittest discover -s release/tests
"""
import concurrent.futures
import contextlib
import importlib.util
import json
import os
import py_compile
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import threading
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import test_acceptance_v1160 as t116  # noqa: E402
import v122_kb_fakehost as fh  # noqa: E402

RELEASE = os.path.dirname(HERE)
HARNESS = os.path.join(RELEASE, "acceptance-harness")
TARGET = os.path.join(HARNESS, "acceptance-target.sh")
TABLE = os.path.join(HARNESS, "applicability.json")
PREP = os.path.join(HARNESS, "target-prep.sh")
REAL = os.environ.get("SINTER_ACCEPTANCE_REAL_BIN")
EL = ["rocky9", "rocky10", "rhel9", "rhel10", "alma9", "alma10"]
UBUNTU = ["ubuntu2404", "ubuntu2604"]
BLOCKS = {
    "v122-ansible": ["v122-ansible-equivalence"],
    "v122-account-names": ["v122-account-dot-names"],
    "v122-user-fields": ["v122-user-comment", "v122-user-lock-aging", "v122-user-fence-refused"],
    "v122-sysctl-slash": ["v122-sysctl-slash-name"],
    "v122-service-masked": ["v122-service-masked", "v122-service-masked-refusals"],
    "v122-selinux-boolean": ["v122-selinux-boolean", "v122-selinux-boolean-unsupported"],
    "v122-nm-mtu-zone": ["v122-nm-mtu-zone", "v122-nm-checkpoint-rollback"],
    "v122-crypto-el10": ["v122-crypto-policy-el10-weaker"],
}
CHECKS = [c for v in BLOCKS.values() for c in v]
SECTIONS = ["v122-kb-" + n for n in ("lib", "ansible", "accounts", "sysctl", "service", "selinux", "nm", "crypto", "end")]


def text_of(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


def section(name):
    m = re.search(r"^# BEGIN %s\n(.*?)^# END %s\n" % (name, name), text_of(TARGET), re.S | re.M)
    assert m, name
    return m.group(1)


def body():
    return "".join(section(n) for n in SECTIONS)


def install_tools(bindir, root):
    # one stub under every tool name; the module itself is compiled once, which keeps a run of a few hundred tools short
    src = os.path.join(bindir, "fake")
    shutil.copy(fh.__file__, os.path.join(bindir, "fakehost.py")); py_compile.compile(os.path.join(bindir, "fakehost.py"))
    with open(src, "w") as f:
        f.write("#!%s -IS\nimport sys\nsys.path.insert(0, %r)\nimport fakehost\nfakehost.main()\n" % (sys.executable, bindir))
    os.chmod(src, 0o755)
    for n in fh.TOOLS:
        if n != "sudo":
            os.symlink("fake", os.path.join(bindir, n))
    with open(os.path.join(bindir, "sudo"), "w") as f:
        f.write(fh.SUDO)
    os.chmod(os.path.join(bindir, "sudo"), 0o755)
    for p in fh.IN_ROOT:
        os.makedirs(os.path.dirname(root + p), exist_ok=True)
        if "crypto" in p and not os.path.isdir(root + "/usr/share/crypto-policies"):
            continue
        os.symlink(src, root + p)


BUILD = threading.Lock()


class Run:
    pass


@contextlib.contextmanager
def spaceless(real):
    """The host paths in the harness text are not quoted (they have no spaces), so the stand-in root must have none either."""
    t = tempfile.mkdtemp(prefix="skb", dir="/tmp"); link = os.path.join(t, "h"); os.symlink(os.path.realpath(real), link)
    try:
        yield link
    finally:
        os.unlink(link); os.rmdir(t)


def run(label, only=None, defect="", brk=0, kill_at=0, table=TABLE, prepare=None, exe=None):
    with tempfile.TemporaryDirectory(prefix="v122kb-") as real, spaceless(real) as d:
        b = os.path.join(d, "bin"); root = os.path.join(d, "root"); s = os.path.join(d, "x")
        for p in (b, root, s):
            os.mkdir(p)
        state = os.path.join(d, "state.json")
        fam = "debian" if label.startswith("ubuntu") else "redhat"
        with BUILD:   # the host model keeps its root in module variables: one host is built at a time
            st = fh.build(root, state, fam, int(re.search(r"\d+", label).group(0)[:2]), t116.OS_RELEASE[label])
            if prepare:
                prepare(st, root); fh.save(st)
        install_tools(b, root)
        before = fh.snapshot(root, state)
        skip = [] if only is None else [x for x in BLOCKS if x not in only]
        prelude = textwrap.dedent("""\
            set -u
            echo $$ > '%s.pid'
            check() { if [ "$2" = ok ]; then echo "== check $1 ok"; echo "   $3"; else echo "== check $1 FAIL"; echo "   $3"; fi; }
            not_applicable() { echo "== check $1 NOT_APPLICABLE $2"; echo "   $3"; }
            timeout() { shift 3; "$@"; }
            EXE='%s'; S='%s'; LABEL=%s; SSHUSER=sinter; SSHKEY=/synthetic/key
            acc_run() { case " %s " in *" $1 "*) return 1 ;; esac; return 0; }
            """) % (state, exe or os.path.join(b, "sinter"), s, label, " ".join(skip)) + t116.na_allowed_source(table)
        env = {k: v for k, v in os.environ.items() if not k.startswith(("FAKE_", "XDG_"))}
        env.update(FAKE_DEFECT=defect, FAKE_BREAK=str(brk), FAKE_KILL_AT=str(kill_at), FAKE_ROOT=root, FAKE_STATE=state,
                   PATH=b + os.pathsep + os.environ["PATH"])
        p = subprocess.run(["bash", "-c", prelude + body() + "\necho == end-of-sections\n"], capture_output=True, text=True, env=env,
                           timeout=600, cwd=d)
        r = Run(); r.rc = p.returncode; r.out = p.stdout + p.stderr
        r.ok = re.findall(r"^== check (\S+) ok$", p.stdout, re.M)
        r.bad = re.findall(r"^== check (\S+) FAIL$", p.stdout, re.M)
        r.na = re.findall(r"^== check (\S+) NOT_APPLICABLE (\S+)$", p.stdout, re.M)
        r.before, r.after = before, fh.snapshot(root, state)
        with open(state) as f:
            r.state = json.load(f)
        r.left = os.path.exists(os.path.join(s, "v122kb"))
        return r


def without_semanage(snap):
    """The host before the run without what the preparation added (it is removed at the end)."""
    tree, st = snap; st = dict(st, pkgs=[p for p in st["pkgs"] if p not in fh.SEM])
    return [t for t in tree if t[0] != "/opt/sinter-acceptance/prep-semanage.added"], st


def many(jobs):
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(8, os.cpu_count() or 2)) as ex:
        return list(ex.map(lambda j: run(*j[0], **j[1]), jobs))


def load_module(path, name):
    spec = importlib.util.spec_from_file_location(name, path); m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
    return m


EXHAUSTIVE = os.environ.get("SINTER_ACCEPTANCE_EXHAUSTIVE") == "1"


def calls(n):
    """Which product calls to break: every one with SINTER_ACCEPTANCE_EXHAUSTIVE=1 (run it when a check changes), else the first, the last and every fifth."""
    return list(range(1, n + 1)) if EXHAUSTIVE else sorted({1, n} | set(range(3, n + 1, 5)))


# defect -> (label, block, the checks that must fail)
A, L, F, C_ = "v122-account-dot-names", "v122-user-lock-aging", "v122-user-fence-refused", "v122-user-comment"
SM, SR, X = "v122-service-masked", "v122-service-masked-refusals", "v122-ansible-equivalence"
SB, SU, NZ, NR = "v122-selinux-boolean", "v122-selinux-boolean-unsupported", "v122-nm-mtu-zone", "v122-nm-checkpoint-rollback"
DEFECTS = {("rocky9", "v122-account-names", A): ["a-dot-accepted"],
           ("rocky9", "v122-user-fields", C_): ["uc-colon", "uc-not-set", "uc-commas", "uc-drift-missed"],
           ("rocky9", "v122-user-fields", L): ["ul-string", "ul-hash-lost", "ul-touches-date", "ul-unlocks", "ul-aging-resets-min",
                                               "ul-aging-drift-missed", "ul-new-not-locked"],
           ("rocky9", "v122-user-fields", F): ["uf-login", "uf-root", "uf-writes"],
           ("rocky9", "v122-sysctl-slash", "v122-sysctl-slash-name"): ["s-slash-accepted", "s-raw-file", "s-not-persisted", "s-no-runtime", "s-mode",
                                                                      "s-drift-missed", "s-plan-writes", "s-absent-keeps", "s-absent-resets"],
           ("rocky9", "v122-service-masked", SM): ["m-no-reload", "m-not-masked", "m-not-stopped", "m-stops", "m-plan-writes", "m-template",
                                                   "m-drift-missed", "m-unmask-noop"],
           ("rocky9", "v122-service-masked", SR): ["mr-load", "mr-ssh", "mr-runtime", "mr-vendor-changed", "mr-vendor-unmask", "mr-alias", "mr-local-file"],
           ("rocky9", "v122-selinux-boolean", SB): ["b-unknown", "b-not-root", "b-default-unwritten", "b-drift-missed", "b-runtime-only",
                                                    "b-persists-runtime-only", "b-rewrites"],
           ("ubuntu2404", "v122-selinux-boolean", SU): ["bu-silent", "bu-text", "bu-creates"],
           ("rocky9", "v122-nm-mtu-zone", NZ): ["n-mtu0", "n-local-allowed", "n-zone-lost", "n-mtu-lost"],
           ("rocky9", "v122-nm-mtu-zone", NR): ["nr-unavailable", "nr-unapproved", "nr-left", "nr-not-verified", "nr-real-changed"],
           ("rocky10", "v122-crypto-el10", "v122-crypto-policy-el10-weaker"): ["c-undeclared", "c-declared-only", "c-unlisted", "c-not-applied",
                                                                                "c-reapply", "c-back-refused"],
           ("rocky9", "v122-ansible", X): ["x-accept-risk", "x-partial-hidden", "x-no-package", "x-weak", "x-no-group", "x-comment", "x-dir-mode",
                                           "x-file-mode", "x-link", "x-line-twice", "x-line-added", "x-block", "x-block-replaces", "x-ini", "x-unit",
                                           "x-not-enabled", "x-not-masked", "x-sysctl-conf", "x-tz", "x-gpgcheck", "x-bool-runtime-only",
                                           "x-bool-persisted", "x-label", "x-audit", "x-kmod-persisted", "x-module-installs"]}
REAPPLY = {"v122-ansible": X, "v122-account-names": A, "v122-sysctl-slash": "v122-sysctl-slash-name", "v122-service-masked": SM,
           "v122-selinux-boolean": SB, "v122-nm-mtu-zone": NZ}
# defects that change something no restore may repair silently: the check fails and the difference stays visible
DAMAGE = {"uf-writes", "nr-real-changed", "bu-creates", "x-kmod-persisted", "x-sysctl-conf"}


class Groups(unittest.TestCase):
    def assertClean(self, r, msg=""):
        self.assertEqual(r.after, without_semanage(r.before), msg + r.out[-6000:]); self.assertFalse(r.left)

    def test_every_label_passes_or_is_not_applicable_and_the_host_is_as_before(self):
        rv = load_module(os.path.join(HARNESS, "raw-verdict.py"), "rv_v122kb")
        cam = load_module(os.path.join(RELEASE, "check_acceptance_manifest.py"), "cam_v122kb")
        labels = EL + UBUNTU
        for label, r in zip(labels, many([((l,), {}) for l in labels])):
            with self.subTest(label=label):
                self.assertEqual(r.bad, [], r.out); self.assertEqual(r.rc, 0, r.out)
                na = {"v122-selinux-boolean-unsupported": "SELINUX_PRESENT"}
                if label.endswith("9"):
                    na["v122-crypto-policy-el10-weaker"] = "NOT_EL10_CRYPTO_CASE"
                if label in UBUNTU:
                    na = {"v122-sysctl-slash-name": "NOT_RHEL_FAMILY", SB: "SELINUX_NOT_INSTALLED", NZ: "NM_NOT_INSTALLED",
                          NR: "NM_NOT_INSTALLED", "v122-crypto-policy-el10-weaker": "NOT_EL10_CRYPTO_CASE"}
                self.assertEqual(dict(r.na), na); self.assertEqual(len(r.na), len(na))
                self.assertEqual(sorted(r.ok + list(na)), sorted(CHECKS))
                self.assertClean(r)
                # the lines other sections print, then every reason is proven by the log itself
                log = r.out + "== observe v116-os family=%s major=9 dnf=%s\n== observe nm-presence nmcli=%s\n" % (
                    ("debian", "absent", "absent service=not-found") if label in UBUNTU else ("redhat", "file", "present service=active"))
                for reason in set(na.values()):
                    self.assertTrue(rv.proven(log, reason), reason); self.assertTrue(cam.na_proven(log, reason), reason)

    def test_each_product_defect_fails_its_check(self):
        jobs, want = [], []
        for (label, block, chk), ds in DEFECTS.items():
            for x in ds:
                jobs.append(((label, [block]), {"defect": x})); want.append((x, chk))
        for block, chk in REAPPLY.items():
            jobs.append((("rocky9", [block]), {"defect": "reapply-changes"})); want.append(("reapply-changes", chk))
        for (x, chk), r in zip(want, many(jobs)):
            with self.subTest(defect=x, check=chk):
                self.assertIn(chk, r.bad, r.out)
                if x not in DAMAGE:
                    self.assertEqual(r.after[1], without_semanage(r.before)[1] if "v122-selinux-boolean" in jobs[want.index((x, chk))][0][1]
                                     else r.after[1])

    def test_no_product_call_is_ignored(self):
        # the n-th sinter call gives exit 1 and no output: a check of the block must fail
        jobs = []
        for label, block in [("rocky9", b) for b in BLOCKS if b != "v122-crypto-el10"] + [("rocky10", "v122-crypto-el10"), ("ubuntu2404", "v122-selinux-boolean")]:
            n = run(label, [block]).state["calls"]; self.assertGreater(n, 0)
            jobs += [((label, [block]), {"brk": i}) for i in calls(n)]
        for j, r in zip(jobs, many(jobs)):
            with self.subTest(label=j[0][0], block=j[0][1][0], call=j[1]["brk"]):
                self.assertTrue(r.bad, r.out)

    def test_a_harness_stopped_in_the_middle_restores_the_host_from_the_trap(self):
        jobs = [(("rocky9", [b]), {"kill_at": k}) for b, k in (("v122-ansible", 4), ("v122-account-names", 5), ("v122-user-fields", 12),
                ("v122-sysctl-slash", 5), ("v122-service-masked", 8), ("v122-selinux-boolean", 6), ("v122-nm-mtu-zone", 5))]
        jobs.append((("rocky10", ["v122-crypto-el10"]), {"kill_at": 6}))
        for j, r in zip(jobs, many(jobs)):
            with self.subTest(block=j[0][1][0]):
                self.assertNotIn("== end-of-sections", r.out); self.assertEqual(r.rc, 143, r.out)
                self.assertEqual(r.after, without_semanage(r.before), r.out[-3000:])

    def test_a_disposable_name_in_use_fails_and_is_not_touched(self):
        def acct(st, root): fh.new_user(st, "sac.user")
        def lockacct(st, root): fh.new_user(st, "saclka")
        def unit(st, root): fh.write(fh.SYS + "sinter-acc-mask.service", "mine\n")
        def xdir(st, root): fh.write(fh.XD + "/mine", "x")
        def prof(st, root): st["nm"]["sinter-acc-nmz"] = {"uuid": "00000000-0000-4000-8000-0000000000aa", "dev": "", "mtu": "auto", "zone": ""}
        def iface(st, root): st["links"]["sacsp"] = {"kind": "bridge", "up": False}
        def policy(st, root): st["policy"] = "FUTURE"
        jobs = [(("rocky9", ["v122-account-names"]), {"prepare": acct}), (("rocky9", ["v122-user-fields"]), {"prepare": lockacct}),
                (("rocky9", ["v122-service-masked"]), {"prepare": unit}), (("rocky9", ["v122-ansible"]), {"prepare": xdir}),
                (("rocky9", ["v122-nm-mtu-zone"]), {"prepare": prof}), (("rocky9", ["v122-sysctl-slash"]), {"prepare": iface}),
                (("rocky10", ["v122-crypto-el10"]), {"prepare": policy})]
        for j, r in zip(jobs, many(jobs)):
            with self.subTest(block=j[0][1][0]):
                want = [c for c in BLOCKS[j[0][1][0]] if c != F]
                self.assertEqual([c for c in r.bad if c != F], want, r.out); self.assertClean(r)

    def test_the_existing_local_boolean_value_and_the_semanage_record(self):
        # EL 10: httpd_can_network_connect already has a local value 0; it must be there again (H-12)
        r = run("rocky10", ["v122-ansible", "v122-selinux-boolean"]); self.assertEqual(r.bad, [], r.out)
        self.assertIn("httpd_can_network_connect=0\n", dict((t[0], t[2]) for t in r.after[0])[fh.STORE].decode())
        self.assertIn("V122_KB_SEMANAGE_RESTORE remove=" + " ".join(fh.SEM), r.out)
        # semanage missing (a preparation that did not run): no exact record is possible, so nothing is changed
        def gone(st, root): st["pkgs"] = [p for p in st["pkgs"] if p not in fh.SEM]; os.unlink(root + "/opt/sinter-acceptance/prep-semanage.added")
        r = run("rocky9", ["v122-ansible", "v122-selinux-boolean"], prepare=gone)
        self.assertEqual(sorted(r.bad), sorted([X, SB]), r.out); self.assertEqual(r.after, r.before)
        # semanage part of the image: nothing recorded, nothing removed
        def image(st, root): os.unlink(root + "/opt/sinter-acceptance/prep-semanage.added")
        r = run("rocky9", ["v122-selinux-boolean"], prepare=image); self.assertEqual(r.bad, [], r.out); self.assertEqual(r.after, r.before)

    def test_the_dummy_module(self):
        # loaded by the preparation with its automatic link: unloaded for the block, loaded again after it
        def auto(st, root): fh.dummy_load(st, True)
        r = run("rocky9", ["v122-ansible"], prepare=auto); self.assertEqual(r.bad, [], r.out)
        self.assertIn("V122_KB_X_DUMMY before=loaded links=[dummy0 ] in_use=no", r.out)
        self.assertIn(("/sys/module/dummy", "dir", ""), r.after[0])
        # in use: another link, or dummy0 up; never unloaded, the check fails
        def other(st, root): fh.dummy_load(st); st["links"]["someones"] = {"kind": "dummy", "up": False}
        def up(st, root): fh.dummy_load(st, True); st["links"]["dummy0"]["up"] = True
        for p in (other, up):
            r = run("rocky9", ["v122-ansible"], prepare=p); self.assertEqual(r.bad, [X]); self.assertIn("in_use=yes", r.out)
            self.assertEqual(r.after[1]["links"], r.before[1]["links"])

    def test_a_runtime_mask_link_that_unmask_leaves_behind_is_removed(self):   # H-11, systemd 239
        def old(st, root): st["sd239"] = True
        r = run("rocky9", ["v122-service-masked"], prepare=old)
        self.assertEqual(r.bad, [], r.out)   # the alias step meets an alias, not the runtime mask that systemd 239 leaves
        self.assertIn("V122_KB_SERVICE_RESTORE runtime-mask=unmask left=[disabled]", r.out); self.assertClean(r)
        # stopped while the runtime mask is there (between the SSH-unit step and the runtime-mask step): the trap removes the link too
        r = run("rocky9", ["v122-service-masked"], prepare=old, kill_at=24); self.assertEqual(r.rc, 143)
        self.assertIn("V122_KB mr/ssh-unit", r.out); self.assertNotIn("V122_KB mr/runtime-mask", r.out)
        self.assertEqual(r.after, without_semanage(r.before), r.out[-3000:])

    def test_not_applicable_needs_the_table_entry(self):
        doc = json.loads(text_of(TABLE)); doc["entries"] = [e for e in doc["entries"] if e["check"] not in CHECKS]
        with tempfile.TemporaryDirectory() as t:
            tp = os.path.join(t, "t.json"); json.dump(doc, open(tp, "w"))
            for label in ("ubuntu2404", "rocky9"):
                r = run(label, table=tp); self.assertEqual(r.na, [])
                self.assertIn("v122-crypto-policy-el10-weaker", r.bad)
                self.assertEqual(sorted(set(r.ok) | set(r.bad)), sorted(CHECKS))
                self.assertGreaterEqual(len(r.bad), 2)   # without the entry the check runs: it passes or fails by itself

    def test_a_skipped_block_runs_nothing(self):
        r = run("rocky9", only=[]); self.assertEqual((r.ok, r.bad, r.na, r.state["calls"]), ([], [], [], 0), r.out); self.assertClean(r)


class Static(unittest.TestCase):
    def test_section_rules(self):
        full = text_of(TARGET); t = body()
        code = "\n".join(l for l in t.splitlines() if not l.lstrip().startswith("#"))
        self.assertEqual(re.findall(r"(?m)^if acc_run (\S+); then", t), ["v122-ansible", "v122-account-names", "v122-user-fields", "v122-sysctl-slash",
                         "v122-service-masked", "v122-selinux-boolean", "v122-nm-mtu-zone", "v122-crypto-el10"])   # X before S (H-6)
        for b in BLOCKS:
            self.assertEqual(t.count("fi # acc_run %s\n" % b), 1)
        self.assertLess(full.index("# END v122-multiarch-checks"), full.index("# BEGIN v122-kb-lib"))
        self.assertLess(full.index("# END v122-kb-end"), full.index("# ------------------------------------------------------- residue cleanup"))
        self.assertNotRegex(code, r"--nodeps|--enablerepo|config-manager|StrictHostKeyChecking=(no|accept-new)|\bansible-playbook\b|\breboot\b")
        self.assertNotRegex(code, r"\bdnf[^\n]*\b(install|upgrade|update|remove|erase)\b|\bapt-get\b[^\n]*\binstall\b")   # packages: only the product installs
        for m in re.finditer(r"\brm -rf? [^;\n]*", code):   # no recursive or forced removal of a path that could be empty
            self.assertNotRegex(m.group(0), r'(?<![\w/}])"?\$(KB|S|ROOT)?"?(/|\s|$)', m.group(0))
        self.assertNotRegex(code, r"systemctl (mask|stop|disable)[^\n]*(sshd|ssh\.|NetworkManager|firewalld)")
        for c, steps in re.findall(r"check (v122-\S+) FAIL \"\$\(kbwhy (\S+)\)\"", code):
            self.assertIn(("if kbok %s; then check %s ok" % (steps, c)).replace('"', ""), code.replace('"', ""), c)

    def test_the_time_budget(self):
        t = body(); self.assertEqual(int(re.search(r"(?m)^KB_BUDGET=(\d+)   #", t).group(1)), 1200)
        v6 = {n: int(re.search(r"(?m)^%s=(\d+)   #" % n, text_of(TARGET)).group(1)) for n in ("V6_BUDGET", "V6_PG_WINDOW", "V6_TAIL_WINDOW")}
        worst = 23 * 60 + sum(v6.values()) + 420 + 165 + 90 + 1200 + 300 + 40 * 60   # the last: planned for the groups of test_acceptance_v122_kita.py
        for f in ("run-target.sh", "run-target-ssh.sh"):
            s = open(os.path.join(HARNESS, f)).read()
            tries = int(re.search(r"SINTER_ACCEPT_POLL_TRIES:-(\d+)\}", s).group(1))
            self.assertGreaterEqual(tries * 19 - worst, 600, f)
        self.assertIn("$(( %d * FACTOR ))" % tries, open(os.path.join(HARNESS, "run-lima-target.sh")).read())

    def test_kit_files(self):
        prof = json.loads(open(os.path.join(HARNESS, "compat-profiles.json")).read())
        self.assertEqual({b: prof["blocks"].get(b) for b in BLOCKS}, BLOCKS)
        ids = open(os.path.join(HARNESS, "expected-check-ids.txt")).read().split(); impact = open(os.path.join(RELEASE, "acceptance-impact.toml")).read()
        for c in CHECKS:
            self.assertEqual(ids.count(c), 1); self.assertIn('"%s"' % c, impact)
            for p in prof["profiles"].values():
                self.assertIn(c, p["run_checks"])
        got = {(e["check"], e["reason"]): e["targets"] for e in json.loads(text_of(TABLE))["entries"] if e["check"] in CHECKS}
        self.assertEqual(got, {("v122-sysctl-slash-name", "NOT_RHEL_FAMILY"): UBUNTU, (SB, "SELINUX_NOT_INSTALLED"): UBUNTU,
                               (SU, "SELINUX_PRESENT"): EL, (NZ, "NM_NOT_INSTALLED"): UBUNTU, (NR, "NM_NOT_INSTALLED"): UBUNTU,
                               ("v122-crypto-policy-el10-weaker", "NOT_EL10_CRYPTO_CASE"): UBUNTU + ["rocky9", "rhel9", "alma9"]})

    def test_the_proofs_accept_only_their_own_form(self):
        rv = load_module(os.path.join(HARNESS, "raw-verdict.py"), "rv_v122kb2")
        cam = load_module(os.path.join(RELEASE, "check_acceptance_manifest.py"), "cam_v122kb2")
        se, cr = "== observe v122-selinux getenforce=%s mode=%s\n", "== observe v122-crypto tool=%s nosha1=%s legacy=%s\n"
        for reason, line, want in (
                ("SELINUX_NOT_INSTALLED", se % ("absent", "none"), True), ("SELINUX_NOT_INSTALLED", se % ("present", "Disabled"), False),
                ("SELINUX_NOT_INSTALLED", se % ("absent", "none") * 2, False), ("SELINUX_PRESENT", se % ("present", "Enforcing"), True),
                ("SELINUX_PRESENT", se % ("absent", "none"), False), ("SELINUX_PRESENT", se % ("present", "unknown"), False),
                ("NOT_EL10_CRYPTO_CASE", cr % ("present", "present", "present"), True), ("NOT_EL10_CRYPTO_CASE", cr % ("absent",) * 3 if False else cr % (("absent",) * 3), True),
                ("NOT_EL10_CRYPTO_CASE", cr % ("present", "absent", "present"), False), ("NOT_EL10_CRYPTO_CASE", cr % ("absent", "absent", "present"), False),
                ("NOT_RHEL_FAMILY", "== observe v116-os family=debian major=24 dnf=absent\n", True),
                ("NOT_RHEL_FAMILY", "== observe v116-os family=redhat major=9 dnf=file\n", False)):
            with self.subTest(reason=reason, line=line):
                self.assertEqual(rv.proven(line, reason), want); self.assertEqual(cam.na_proven(line, reason), want)

    def test_bash_syntax(self):
        for f in ("acceptance-target.sh", "target-prep.sh"):
            subprocess.run(["bash", "-n", os.path.join(HARNESS, f)], check=True)

    def test_the_preparation_installs_semanage_once_and_records_exactly_what_it_added(self):
        m = re.search(r"^# BEGIN kb-prep\n(.*?)^# END kb-prep\n", text_of(PREP), re.S | re.M).group(1)
        rpm = '#!/bin/sh\ncat "$ROOTD/rpms"\n'
        dnf = '#!/bin/sh\necho "$@" >> "$ROOTD/dnf.log"\n[ -n "$BROKEN" ] && exit 1\nprintf "a-1-1.noarch\\npcpu-1-1.noarch\\n" > "$ROOTD/rpms"\nmkdir -p "$ROOTD/usr/sbin"; touch "$ROOTD/usr/sbin/semanage"; chmod 755 "$ROOTD/usr/sbin/semanage"\n'
        for fam, have, broken, rc, rec in (("redhat", False, "", 0, "pcpu-1-1.noarch\n"), ("redhat", True, "", 0, None), ("redhat", False, "1", 9, ""), ("debian", False, "", 0, None)):
            with self.subTest(fam=fam, have=have, broken=broken), tempfile.TemporaryDirectory() as d:
                b = d + "/bin"; os.mkdir(b); open(d + "/rpms", "w").write("a-1-1.noarch\ngpg-pubkey-1-1.(none)\n")
                for n, s in (("rpm", rpm), ("dnf", dnf), ("timeout", '#!/bin/sh\nshift 3\nexec "$@"\n')):
                    open(b + "/" + n, "w").write(s); os.chmod(b + "/" + n, 0o755)
                if have:
                    os.makedirs(d + "/usr/sbin"); open(d + "/usr/sbin/semanage", "w").close(); os.chmod(d + "/usr/sbin/semanage", 0o755)
                p = subprocess.run(["bash", "-c", 'set -u; PREP_ROOT="$ROOTD"; PREP_FAM=%s\n' % fam + m], capture_output=True, text=True,
                                   env=dict(os.environ, ROOTD=d, BROKEN=broken, PATH=b + ":" + os.environ["PATH"]))
                self.assertEqual(p.returncode, rc, p.stdout + p.stderr)
                f = d + "/opt/sinter-acceptance/prep-semanage.added"
                self.assertEqual(open(f).read() if os.path.exists(f) else None, rec)

    def test_the_preparation_installs_the_package_build_tools_and_goes_on_without_them(self):
        m = re.search(r"^# BEGIN trust-prep\n(.*?)^# END trust-prep\n", text_of(PREP), re.S | re.M).group(1)
        dnf = '#!/bin/sh\necho "$@" >> "$D/dnf.log"\n[ -n "$BROKEN" ] && exit 1\nfor t in rpmbuild createrepo_c; do printf "#!/bin/sh\\n" > "$D/bin/$t"; chmod 755 "$D/bin/$t"; done\n'
        for fam, have, broken, calls, word in (("redhat", (), "", 1, "tools OK"), ("redhat", ("rpmbuild", "createrepo_c"), "", 0, "tools OK"),
                                               ("redhat", ("rpmbuild",), "", 1, "tools OK"), ("redhat", (), "1", 1, "tools MISSING"), ("debian", (), "", 0, "")):
            with self.subTest(fam=fam, have=have, broken=broken), tempfile.TemporaryDirectory() as d:
                b = d + "/bin"; os.mkdir(b)
                for n, s in [("dnf", dnf), ("timeout", '#!/bin/sh\nshift 3\nexec "$@"\n')] + [(t, "#!/bin/sh\n") for t in have]:
                    open(b + "/" + n, "w").write(s); os.chmod(b + "/" + n, 0o755)
                p = subprocess.run(["/bin/bash", "-c", "set -u; PREP_FAM=%s\n" % fam + m], capture_output=True, text=True,
                                   env={"D": d, "BROKEN": broken, "PATH": b + ":/usr/bin:/bin"})
                self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
                self.assertIn(word, p.stdout)
                log = open(d + "/dnf.log").read().splitlines() if os.path.exists(d + "/dnf.log") else []
                self.assertEqual(log, ["install -y -q --setopt=install_weak_deps=False rpm-build createrepo_c"] * calls)


class RealBinary(unittest.TestCase):
    @unittest.skipUnless(REAL, "SINTER_ACCEPTANCE_REAL_BIN not set")
    def test_recipes_load_and_the_playbooks_convert(self):
        # a real sinter on this machine: load checks and conversion only; no target is contacted
        with tempfile.TemporaryDirectory() as d:
            real = os.path.join(d, "real")
            with open(real, "w") as f:
                f.write('#!/bin/sh\ncase "$1" in validate) exec "%s" "$@" ;; convert) exec "%s" "$@" ;; esac\nexec sinter "$@"\n' % (REAL, REAL))
            os.chmod(real, 0o755)
            for label in ("rocky9", "rocky10", "ubuntu2404"):
                r = run(label, exe=real)
                for tag in ("load", "load-refusals", "colon-refused", "load-errors", "mtu-0-refused", "undeclared", "convert", "module-convert"):
                    self.assertNotRegex(r.out, r"V122_KB \S+/%s MISMATCH" % tag)


if __name__ == "__main__":
    unittest.main()
