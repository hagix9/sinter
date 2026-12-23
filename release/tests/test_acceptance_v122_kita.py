"""Stand-in tests of the v1.22.0 kit groups W, T, L, package side effects (§4.1) and target
dependency guidance (§4.2) of docs/design/v1.22.0/v1-acceptance-plan.md, on the host of
v122_standin.py. Every check passes on a product that follows the contracts, fails for at
least one defective product output (negative controls), and leaves the host as it was, also
when the harness is terminated in the middle. No real host is touched: a pass here says
that the harness judges correctly, not that the product works on a distribution.

Run: python3 -m unittest discover -s release/tests
"""
import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import v122_standin as host  # noqa: E402

SECTIONS = {   # section -> (block, its checks in the order of the harness)
    "v122-weak-deps-checks": ("v122-weak-deps", ["v122-weak-deps-cli-refused", "v122-weak-deps-approval-bound", "v122-weak-deps-dnf", "v122-recommends-apt"]),
    "v122-package-trust-checks": ("v122-package-trust", ["v122-package-trust-ordinary", "v122-package-trust-refused", "v122-package-trust-allowed",
                                                        "v122-package-trust-rpm-macro", "v122-package-trust-unsigned-install", "v122-package-trust-apt"]),
    "v122-pkg-lock-checks": ("v122-pkg-lock", ["v122-pkg-lock-wait"]),
    "v122-side-effect-checks": ("v122-pkg-side-effects", ["v122-pkg-side-effect-apt-plan", "v122-pkg-side-effect-apt-apply", "v122-pkg-side-effect-mismatch",
                                                         "v122-pkg-side-effect-dnf-apply"]),
    "v122-target-dep-checks": ("v122-target-dep", ["v122-target-dep-affected-refused", "v122-target-dep-unaffected-run", "v122-target-dep-notice",
                                                   "v122-target-dep-local-ssh", "v122-target-dep-audit-notice", "v122-target-dep-bootstrap",
                                                   "v122-target-dep-require-flag"]),
}
DNF_ONLY = {"v122-weak-deps-dnf", "v122-weak-deps-approval-bound", "v122-package-trust-ordinary", "v122-package-trust-refused", "v122-package-trust-allowed",
            "v122-package-trust-rpm-macro", "v122-package-trust-unsigned-install", "v122-pkg-side-effect-dnf-apply"}
APT_ONLY = {"v122-recommends-apt", "v122-package-trust-apt", "v122-pkg-side-effect-apt-plan", "v122-pkg-side-effect-apt-apply", "v122-pkg-side-effect-mismatch"}
CHECKS = [c for _, cs in SECTIONS.values() for c in cs]
IDS = os.path.join(host.HARNESS, "expected-check-ids.txt")
WEAK, TRUST, LOCK, EFFECTS, TARGETDEP = SECTIONS
E, U = "rocky9", "ubuntu2404"


def load_module(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


class Base(unittest.TestCase):
    maxDiff = None

    def runs(self, jobs):
        """[(key, args, kwargs)] -> [(key, Run)]; the runs are independent (own directory each)."""
        with ThreadPoolExecutor(min(6, os.cpu_count() or 2)) as ex:
            return list(zip([j[0] for j in jobs], ex.map(lambda j: host.run(*j[1], **j[2]), jobs)))

    def passes(self, section, labels):
        for label, r in self.runs([(l, (section, l), {}) for l in labels]):
            with self.subTest(label=label):
                other, reason = (DNF_ONLY, "NOT_DNF_HOST") if label in host.UBUNTU else (APT_ONLY, "NOT_APT_HOST")
                cs = SECTIONS[section][1]
                self.assertEqual(sorted(r.ok), sorted(c for c in cs if c not in other), r.out)
                self.assertEqual(r.na, sorted((c, reason) for c in cs if c in other), r.out)
                self.assertEqual((r.bad, r.skip), ([], []), r.out)
                self.assertEqual(len(r.lines), len(cs), r.lines)
                self.assertTrue(host.world_equal(r), "not restored: %s" % r.files_changed)

    def defects(self, section, table):
        """table: [(defect, label, checks that must fail, variant)]"""
        for (d, label, want), r in self.runs([((d, l, w), (section, l, d, *v), {}) for d, l, w, *v in table]):
            with self.subTest(defect=d, label=label):
                self.assertEqual(set(want.split()) - {c[len("v122-"):] for c in r.bad}, set(), r.out)
                self.assertTrue(host.world_equal(r), "not restored: %s" % r.files_changed)
        hit = {"v122-" + c for _, _, w, *_ in table for c in w.split()}
        self.assertEqual(hit, set(SECTIONS[section][1]), "every check of the group needs a negative control")


class WeakDependencies(Base):
    def test_pass(self):
        self.passes(WEAK, [E, "alma10", U])

    def test_defects(self):
        self.defects(WEAK, [
            ("cli-ignored", E, "weak-deps-cli-refused"), ("cli-ignored", U, "weak-deps-cli-refused"),
            ("approval-unbound", E, "weak-deps-approval-bound"), ("approval-not-compared", E, "weak-deps-approval-bound"),
            ("weak-ignored", E, "weak-deps-dnf"), ("cli-not-applied", E, "weak-deps-dnf"), ("override-removes", E, "weak-deps-dnf"),
            ("weak-ignored", U, "recommends-apt"), ("iwd-accepted-on-apt", U, "recommends-apt")])


class PackageTrust(Base):
    def test_pass(self):
        self.passes(TRUST, [E, "rhel10", U])

    def test_defects(self):
        self.defects(TRUST, [
            ("trust-off", E, "package-trust-refused package-trust-rpm-macro package-trust-unsigned-install"),
            ("one-half", E, "package-trust-refused"), ("refused-but-writes", E, "package-trust-refused package-trust-rpm-macro"),
            ("no-rule-name", E, "package-trust-refused"), ("allowance-unlisted", E, "package-trust-allowed package-trust-unsigned-install"),
            ("not-written", E, "package-trust-ordinary package-trust-allowed"), ("plan-writes", E, "package-trust-ordinary"),
            ("label-lost", E, "package-trust-ordinary"), ("file-reapply", E, "package-trust-ordinary"),
            ("allowance-always", E, "package-trust-ordinary"),
            ("trust-off", U, "package-trust-apt"), ("refused-but-writes", U, "package-trust-apt"), ("no-rule-name", U, "package-trust-apt"),
            ("allowance-unlisted", U, "package-trust-apt")])

    def test_build_tools_that_would_change_the_host_are_a_skip_never_a_pass(self):
        r = host.run(TRUST, E, variant="tools-upgrade")
        self.assertIn("v122-package-trust-unsigned-install", r.skip, r.out)
        self.assertNotIn("v122-package-trust-unsigned-install", r.ok)
        self.assertTrue(host.world_equal(r))


class LockWait(Base):
    def test_pass(self):
        self.passes(LOCK, [E, U])

    def test_defects(self):
        self.defects(LOCK, [("no-wait", E, "pkg-lock-wait"), ("timeout-success", E, "pkg-lock-wait"), ("claims-install", E, "pkg-lock-wait"),
                            ("lock-success", U, "pkg-lock-wait"), ("lock-no-reason", U, "pkg-lock-wait"), ("claims-install", U, "pkg-lock-wait")])


class SideEffects(Base):
    def test_pass(self):
        self.passes(EFFECTS, [U, "ubuntu2604", "rocky10"])

    def test_the_removal_architecture_may_be_known(self):
        r = host.run(EFFECTS, U, variant="arch-from-inventory")
        self.assertEqual(r.bad, [], r.out)
        self.assertNotIn("V122_SE_PARTIAL", r.out)

    def test_a_justified_partial_is_recorded_with_its_reason(self):
        r = host.run(EFFECTS, U)
        self.assertRegex(r.out, r"(?m)^V122_SE_PARTIAL kind=remove name=chrony field=arch why=\S+$")
        self.assertIn("V122_SE_PLAN_VERSUS_RESULT only-plan=install:libblas3 only-actual=-", r.out)

    def test_defects_apt(self):
        a, p, m = "pkg-side-effect-apt-apply", "pkg-side-effect-apt-plan", "pkg-side-effect-mismatch"
        self.group([("hide-removal", U, a + " " + p), ("wrong-version", U, " ".join((a, p, m))), ("wrong-removal-arch", U, a + " " + p),
                    ("field-dropped", U, a + " " + p), ("requested-missing", U, a + " " + p), ("requested-unnamed", U, a + " " + p),
                    ("requested-wrong-version", U, a + " " + p), ("overclaim-match", U, a), ("partial-unlisted", U, a), ("partial-always", U, a),
                    ("partial-wrong-arch", U, a), ("actual-wrong-arch", U, a), ("actual-hides-removal", U, a), ("extra-install", U, a),
                    ("plan-installs", U, p), ("plan-has-actual", U, p + " " + m), ("stage-plan", U, a + " " + m), ("moment-plan", U, a + " " + m),
                    ("reapply-section", U, a), ("quiet-as-none", U, m), ("quiet-match", U, m), ("text-says-plan", U, a),
                    ("text-match-the-plan", U, a), ("plan-unlabelled", U, p),
                    # the product defect of Phase 2-D-R1: apt 3's second bracket on a Remv record was not parsed
                    ("trailing-bracket", "ubuntu2604", a + " " + p)])

    def test_defects_dnf(self):
        d = "pkg-side-effect-dnf-apply"
        self.group([(x, E, d) for x in ("wrong-version", "field-dropped", "requested-missing", "requested-wrong-version", "partial-always", "actual-wrong-arch", "dnf-source",
                                        "dnf-plan-empty", "plan-installs", "plan-has-actual", "stage-plan", "moment-plan", "reapply-section")])

    def group(self, table):
        for (d, label, want), r in self.runs([((d, l, w), (EFFECTS, l, d), {}) for d, l, w in table]):
            with self.subTest(defect=d, label=label):
                self.assertEqual(set(want.split()) - {c[len("v122-"):] for c in r.bad}, set(), r.out)
                self.assertTrue(host.world_equal(r), "not restored: %s" % r.files_changed)

    def test_the_direction_follows_the_state_found(self):
        r = host.run(EFFECTS, "ubuntu2604")
        self.assertIn("conflict=systemd-timesyncd removes=chrony state=found", r.out)
        w = host.ub_world("ubuntu2404")   # an image that still has timesyncd and no chrony
        c = w["catalog"]
        w["pkgs"] = [p for p in w["pkgs"] if p[0] != "chrony"] + [["systemd-timesyncd", "amd64", c["systemd-timesyncd"]["ver"]]]
        w["rc"] = []; w["units"] = {"systemd-timesyncd": ["enabled", "active"]}
        r = host.run(EFFECTS, U, world=w)
        self.assertIn("conflict=chrony removes=systemd-timesyncd state=found", r.out)
        self.assertEqual((r.bad, r.skip), ([], []), r.out)
        self.assertTrue(host.world_equal(r), r.files_changed)

    def test_the_fallback_pair_and_no_scenario(self):
        w = host.ub_world("ubuntu2604")   # chrony's installed version is no longer in the archive: it could not be restored exactly
        w["pkgs"] = [["chrony", "amd64", "4.4-0old"] if p[0] == "chrony" else p for p in w["pkgs"]]
        r = host.run(EFFECTS, "ubuntu2604", world=w)
        self.assertIn("removes=libcurl4-openssl-dev state=prepared", r.out)
        self.assertEqual((r.bad, r.skip), ([], []), r.out)
        self.assertTrue(host.world_equal(r), r.files_changed)
        for n in ("libcurl4-gnutls-dev", "libcurl4-openssl-dev"):
            w["catalog"].pop(n)
        r = host.run(EFFECTS, "ubuntu2604", world=w)
        self.assertEqual(r.skip, sorted(c for c in SECTIONS[EFFECTS][1] if c in APT_ONLY), r.out)
        self.assertEqual([c for c in r.calls if c.startswith("sinter ")], [])

    def test_terminated_in_the_middle_of_apply_restores_the_host(self):
        for label, r in self.runs([(l, (EFFECTS, l, "kill"), {"rc": 143}) for l in (U, E)]):
            with self.subTest(label=label):
                self.assertTrue(host.world_equal(r), r.out)
                self.assertNotIn("v122-pkg-side-effect-apt-apply", r.ok)
                self.assertNotIn("v122-pkg-side-effect-dnf-apply", r.ok)


class Judge(unittest.TestCase):
    """se.py alone, on the documented JSON shapes (package-side-effects.md)."""

    def judge(self, source, preview, actual, comparison, facts="", before="b x86_64 1\n", after="b x86_64 2\nreq x86_64 1\n"):
        src = re.search(r"(?ms)^cat > \"\$K2/se\.py\" <<'PY'\n(.*?)^PY$", host.part(EFFECTS)).group(1)

        def side(s, x):
            j = {"status": "determined", "source": s, "requested_installed": True, "requested_package": {"name": "req", "arch": "x86_64", "to": "1"}, "counts": {}}
            for f in ("installs", "removals", "version_changes"):
                j[f] = x.get(f, []); j["counts"][f] = len(j[f])
            return j
        with tempfile.TemporaryDirectory() as d:
            def p(name, text):
                with open(os.path.join(d, name), "w") as f:
                    f.write(text)
                return f.name
            doc = {"resources": [{"id": "p", "package_side_effects": {
                "requested": "req", "stage": "apply", "preview": dict(side(source, preview), moment="before_change"),
                "actual": dict(side("package_inventory", actual), moment="after_change"), "comparison": comparison}}]}
            return subprocess.run([sys.executable, "-I", p("se.py", src), "report", p("j", json.dumps(doc)), "p", p("b", before), p("a", after), p("f", facts)],
                                  capture_output=True, text=True, timeout=30).stdout.strip()

    def test_a_version_change_on_dnf_is_partial_from_only(self):
        facts = "install req x86_64 - 1\nchange b x86_64 1 2\n"
        pv, ac = {"version_changes": [{"name": "b", "arch": "x86_64", "to": "2"}]}, {"version_changes": [{"name": "b", "arch": "x86_64", "from": "1", "to": "2"}]}
        nc = lambda *f: {"result": "partial", "not_compared": [{"kind": "change", "name": "b", "arch": "x86_64", "fields": list(f)}]}
        self.assertIn("preview=dnf_resolution:exact actual=package_inventory:exact comparison=partial-justified", self.judge("dnf_resolution", pv, ac, nc("from"), facts))
        for bad in (nc("from", "to"), nc("arch"), {"result": "partial", "not_compared": []}, {"result": "partial"}):
            self.assertIn("UNJUSTIFIED", self.judge("dnf_resolution", pv, ac, bad, facts), bad)
        self.assertIn("OVERCLAIMED", self.judge("dnf_resolution", pv, ac, {"result": "match"}, facts))
        # the actual side is always checked in full
        self.assertIn("FIELD-MISSING", self.judge("dnf_resolution", pv, pv, nc("from"), facts))
        self.assertIn("actual=package_inventory:WRONG-FIELD", self.judge("dnf_resolution", pv, {"version_changes": [{"name": "b", "arch": "x86_64", "from": "0", "to": "2"}]}, nc("from"), facts))

    def test_an_apt_removal_is_partial_arch_only(self):
        kw = dict(facts="install req x86_64 - 1\nremove b - 1 -\n", before="b x86_64 1\n", after="req x86_64 1\n")
        pv, ac = {"removals": [{"name": "b", "from": "1"}]}, {"removals": [{"name": "b", "arch": "x86_64", "from": "1"}]}
        nc = lambda *f: {"result": "partial", "not_compared": [{"kind": "remove", "name": "b", "arch": "x86_64", "fields": list(f)}]}
        self.assertIn("comparison=partial-justified", self.judge("apt_simulation", pv, ac, nc("arch"), **kw))
        self.assertIn("UNJUSTIFIED", self.judge("apt_simulation", {"removals": [{"name": "b"}]}, ac, nc("arch", "from"), **kw))
        self.assertIn("UNJUSTIFIED", self.judge("dnf_resolution", pv, ac, nc("arch"), **kw))
        self.assertTrue(self.judge("apt_simulation", ac, ac, {"result": "match"}, **kw).endswith("comparison=match"))


class TargetDependencies(Base):
    def test_pass(self):
        self.passes(TARGETDEP, [E, U])

    def test_defects(self):
        self.defects(TARGETDEP, [(d, (E, U)[i % 2], w) for i, (d, w) in enumerate((
            ("no-notice", "target-dep-notice target-dep-local-ssh target-dep-audit-notice"), ("audit-no-notice", "target-dep-audit-notice"),
            ("notice-per-resource", "target-dep-notice"), ("notice-first-only", "target-dep-notice"), ("always-notice", "target-dep-unaffected-run"),
            ("ssh-no-host", "target-dep-local-ssh"), ("unsafe-path-words", "target-dep-affected-refused"),
            ("writes-anyway", "target-dep-affected-refused target-dep-local-ssh target-dep-bootstrap"), ("group-blocked", "target-dep-unaffected-run"),
            ("audit-compliant", "target-dep-audit-notice"), ("no-flag", "target-dep-require-flag"), ("flag-late", "target-dep-require-flag"), ("flag-exit-5", "target-dep-require-flag"), ("flag-on-plan", "target-dep-require-flag"),
            ("flag-ignores-bootstrap", "target-dep-require-flag"), ("bootstrap-refused", "target-dep-bootstrap"),
            ("bootstrap-unnamed", "target-dep-bootstrap"), ("bootstrap-not-redetected", "target-dep-bootstrap")))])

    def test_only_attr_is_removed(self):
        for label, r in self.runs([(l, (TARGETDEP, l), {}) for l in (E, U)]):
            for c in r.calls:
                m = re.match(r"(?:rpm -e|dpkg --(?:remove|purge|force-depends)) ?(.*)", c)
                if m:
                    names = [x for x in m.group(1).split() if not x.startswith("-")]
                    self.assertTrue(all(re.match(r"attr\b", n) for n in names), (label, c))


class Kit(Base):
    def test_a_skipped_block_runs_nothing(self):
        for (s, b), r in self.runs([((s, b), (s, E), {"skip": (b,)}) for s, (b, _) in SECTIONS.items()]):
            self.assertEqual((r.lines, [c for c in r.calls if c.startswith("sinter ")]), ([], []), b)

    def test_no_table_entry_means_fail_not_not_applicable(self):
        with tempfile.TemporaryDirectory() as d:
            t = os.path.join(d, "t.json")
            with open(t, "w") as f:
                json.dump({"schema": "sinter-acceptance-applicability/1", "entries": []}, f)
            for (s, l), r in self.runs([((s, l), (s, l), {"table": t}) for s, l in ((WEAK, U), (TRUST, U), (EFFECTS, E))]):
                other = DNF_ONLY if l == U else APT_ONLY
                self.assertEqual(r.bad, sorted(c for c in SECTIONS[s][1] if c in other), r.out)
                self.assertEqual(r.na, [])

    def test_section_order_and_rules(self):
        full = open(host.TARGET, encoding="utf-8").read()
        marks = [full.index("# END v122-multiarch-checks"), full.index("# BEGIN v122-kita-common")] + [full.index("# BEGIN %s\n" % s) for s in SECTIONS] \
            + [full.index("# ------------------------------------------------------- residue cleanup")]
        self.assertEqual(marks, sorted(marks))
        for s, (b, cs) in SECTIONS.items():
            text = host.part(s)
            self.assertEqual((text.count("if acc_run %s; then" % b), text.count("fi # acc_run %s" % b)), (1, 1))
            for c in cs:
                self.assertRegex(text, r"check %s ok" % c); self.assertRegex(text, r"check %s FAIL" % c)
        text = host.part("v122-kita-common") + "".join(host.part(s) for s in SECTIONS)
        code = "\n".join(l for l in text.split("\n") if not l.lstrip().startswith("#"))
        # no unofficial repository, no signature check switched off by the harness on its own installs, nothing upgraded
        self.assertNotRegex(code, r"add-apt-repository|epel|copr|--nogpgcheck|--allow-unauthenticated|autoremove|dist-upgrade|dnf -y upgrade")
        self.assertNotRegex(code, r"https?://(?!127\.0\.0\.1|[a-z0-9.-]*(?:example|invalid)\b)")
        self.assertEqual([x for x in ("K2OSR=/etc/os-release", 'K2R=""', "K2HOLDS=") if text.count("\n" + x) != 1], [])
        for sh in ("bash", "/bin/bash"):
            self.assertEqual(subprocess.run([sh, "-n"], input=text, capture_output=True, text=True).stderr, "")

    def test_kit_files_list_the_checks(self):
        ids = open(IDS).read().split()
        self.assertEqual([c for c in CHECKS if ids.count(c) != 1], [])
        got = sorted((e["check"], e["reason"], tuple(e["targets"]), e["proof"]) for e in json.load(open(host.TABLE))["entries"] if e["check"] in CHECKS)
        ub, el = "== observe v116-os family=debian major=<n> dnf=absent", "== observe v116-os family=redhat major=<n> dnf=<file|link:path>"
        self.assertEqual(got, sorted([(c, "NOT_DNF_HOST", tuple(host.UBUNTU), ub) for c in DNF_ONLY] + [(c, "NOT_APT_HOST", tuple(host.EL), el) for c in APT_ONLY]))
        prof = json.load(open(os.path.join(host.HARNESS, "compat-profiles.json")))
        self.assertIn("Version 5 (v1.22.0 Phase 2-D-R1", prof["note"])
        for b, cs in SECTIONS.values():
            self.assertEqual(prof["blocks"][b], cs)
            for name, p in prof["profiles"].items():
                self.assertNotIn(b, p["not_run_blocks"], name)
                self.assertEqual(set(cs) - set(p["run_checks"]), set(), name)
        impact = open(os.path.join(host.RELEASE, "acceptance-impact.toml")).read()
        pkg = re.search(r"(?ms)^package = \[(.*?)\]", impact).group(1)
        self.assertEqual([c for c in CHECKS if '"%s"' % c not in pkg], [])

    def test_the_apt_proof_accepts_only_its_own_form(self):
        rv = load_module(os.path.join(host.HARNESS, "raw-verdict.py"), "rv_kita")
        cam = load_module(os.path.join(host.RELEASE, "check_acceptance_manifest.py"), "cam_kita")
        el = "== observe v116-os family=redhat major=9 dnf=%s\n"
        for line, want in ((el % "file", True), (el % "link:dnf-3", True), (el % "absent", False), ((el % "file") * 2, False), ("", False),
                           ("== observe v116-os family=debian major=24 dnf=absent\n", False), ("== observe v116-os family=unknown major=9 dnf=file\n", False),
                           ("== observe v116-os family=redhat major=9 dnf=file extra\n", False)):
            with self.subTest(line=line):
                self.assertEqual((rv.proven(line, "NOT_APT_HOST"), cam.na_proven(line, "NOT_APT_HOST")), (want, want))


if __name__ == "__main__":
    unittest.main()
