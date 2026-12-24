"""Tier R (acceptance_scope "representative", v1.17.0; RELEASE.md §Acceptance
tier): the manifest checker, the evidence collector, approve.py and
tier_assess.py.

Tier R requires all eight targets: Rocky Linux 9/10 and Ubuntu 24.04/26.04
with every check (PASS), AlmaLinux 9/10 and RHEL 9/10 with the pinned
compatibility profile (PASS_PROFILE). The execution environment (native or
emulated) is recorded and must agree with the guest's own platform
observation. A required target that did not run is never a pass; it is
accepted only under an Owner decision that names it, with the distinct verdict
GO_WITH_OWNER_EXCEPTIONS (checker exit 3), never GO.
"""
import datetime
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
RELEASE = os.path.dirname(HERE)
HARNESS = os.path.join(RELEASE, "acceptance-harness")
CHECKER = os.path.join(RELEASE, "check_acceptance_manifest.py")
COLLECT = os.path.join(HARNESS, "collect-evidence.py")
APPROVE = os.path.join(HARNESS, "approve.py")
TIER = os.path.join(RELEASE, "tier_assess.py")
REAL_PROFILES = os.path.join(HARNESS, "compat-profiles.json")
sys.path.insert(0, HERE)
import test_check_acceptance_manifest as tcam  # noqa: E402  (fixtures, not tests)
import test_acceptance_v1150 as v115  # noqa: E402  (fixtures, not tests)
import test_acceptance_local as tloc  # noqa: E402  (fixtures, not tests)

LABELS = v115.LABELS
H = v115.H
wr = v115.wr
rd = v115.rd
LEVELS = {"ubuntu2404": "full", "ubuntu2604": "full", "rocky9": "full", "rocky10": "full",
          "alma9": "compat", "alma10": "compat", "rhel9": "compat", "rhel10": "compat"}
PROFILE_OF = {"alma9": "compat-alma", "alma10": "compat-alma", "rhel9": "compat-rhel", "rhel10": "compat-rhel"}
EMULATED = "== observe platform arch=x86_64 virt=qemu cpu_tcg=yes"
NATIVE = "== observe platform arch=x86_64 virt=kvm cpu_tcg=no"
STATEMENT = ("The listed required targets were not run for this candidate. They are recorded NOT-RUN, never PASS, "
             "and I accept the publication of this candidate without them.")

# A synthetic profile file over the fixture checks (the checker reads any
# consistent sinter-acceptance-profiles/1 file; the real one is tested below).
CORE = [c for c in v115.CHECK_IDS if c != "nm-profile-crud"][:30]
EXTRA = [c for c in v115.CHECK_IDS if c != "nm-profile-crud"][30:]
PROFILES = {
    "schema": "sinter-acceptance-profiles/1", "version": "2", "note": "synthetic",
    "blocks": {"core": CORE, "extra": EXTRA, "nm": ["nm-profile-crud"]},
    "profiles": {
        "compat-alma": {"labels": ["alma9", "alma10"], "not_run_blocks": ["extra"], "run_checks": CORE + ["nm-profile-crud"]},
        "compat-rhel": {"labels": ["rhel9", "rhel10"], "not_run_blocks": ["extra"], "run_checks": CORE + ["nm-profile-crud"]},
    },
}
PROFILE_BYTES = (json.dumps(PROFILES, indent=2) + "\n").encode()
PSHA = H(PROFILE_BYTES)
_saved = {}
_repo_tmp = None


def setUpModule():
    """A fixture crate whose commit carries the applicability table and the profiles."""
    global _repo_tmp
    _saved.update(REPO=tcam.REPO, COMMIT=tcam.COMMIT)
    _repo_tmp = tempfile.TemporaryDirectory(prefix="sinter-tierr-repo-")
    tcam.REPO = _repo_tmp.name
    tcam._git("init", "-q")
    files = dict(tcam.FIXTURE_CRATE)
    files["release/acceptance-harness/applicability.json"] = v115.TABLE_BYTES.decode()
    files["release/acceptance-harness/compat-profiles.json"] = PROFILE_BYTES.decode()
    tcam.COMMIT = tcam._commit(None, files, message="fixture crate with table and profiles")


def tearDownModule():
    tcam.REPO, tcam.COMMIT = _saved["REPO"], _saved["COMMIT"]
    _repo_tmp.cleanup()


class RepEvidence(v115.V2Evidence):
    """A valid Tier R evidence set: ubuntu targets prove NOT APPLICABLE for
    nm-profile-crud, AlmaLinux/RHEL run the synthetic profile, everything under
    TCG emulation (driver lima-qemu)."""

    def __init__(self, tmp, levels=None, platform=None, os_line=None, start=None, driver="lima-qemu",
                 execution="emulated", not_run=()):
        self.levels = dict(LEVELS, **(levels or {}))
        self.platform = platform or {}
        self.os_line = os_line or {}
        self.start = start or {}
        self.driver, self.execution = driver, execution
        self.not_run = list(not_run)
        super().__init__(tmp, targets=[l for l in LABELS if l not in not_run], na=("ubuntu2404", "ubuntu2604"))
        self.files["harness/compat-profiles.json"] = PROFILE_BYTES

    def log(self, label):
        compat = self.levels[label] == "compat"
        na = label in self.na
        name, ver = tcam.TARGETS[label]
        lines = [f"== acceptance start 2026-09-01T01:00:30Z label={self.start.get(label, label)}",
                 self.platform.get(label, EMULATED), f"sinter {tcam.VERSION}",
                 self.os_line.get(label, f"OS_NAME={name} OS_VERSION={ver} ARCH=x86_64")]
        if compat:
            lines.append(f"== acceptance profile {PROFILE_OF[label]} version=2 sha256={PSHA} not_run_blocks=extra")
        lines.append("== observe nm-presence " + ("nmcli=absent service=not-found" if na else "nmcli=present service=active"))
        passed = nr = 0
        for c in v115.CHECK_IDS:
            if compat and c in EXTRA:
                lines.append(f"== check {c} NOT_RUN {PROFILE_OF[label]}")
                nr += 1
            elif na and c == "nm-profile-crud":
                lines.append("== check nm-profile-crud NOT_APPLICABLE NM_NOT_INSTALLED")
            else:
                lines.append(f"== check {c} ok")
                passed += 1
        end = f"== acceptance end 2026-09-01T01:30:00Z passed={passed} failed=0 skipped=0 not_applicable={int(na)}"
        lines.append(end + (f" not_run={nr}" if compat else ""))
        return "\n".join(lines) + "\n"

    def manifest(self):
        doc = super().manifest()
        doc["acceptance_scope"] = "representative"
        doc["required_targets"] = list(LABELS)
        doc["target_levels"] = dict(LEVELS)
        doc["compat_profile"] = {"version": "2", "sha256": PSHA}
        doc["harness"]["files"].append({"path": "harness/compat-profiles.json", "sha256": PSHA})
        tot = {"targets": 0, "total": 0, "passed": 0, "failed": 0, "skipped": 0, "not_applicable": 0, "not_run": 0}
        for t in doc["targets"]:
            lb = t["label"]
            compat = self.levels[lb] == "compat"
            na = int(lb in self.na)
            nr = len(EXTRA) if compat else 0
            t["level"] = self.levels[lb]
            if compat:
                t["profile"] = {"name": PROFILE_OF[lb], "version": "2", "sha256": PSHA}
            t["environment"] = {"execution": self.execution, "driver": self.driver}
            t["checks"] = {"total": len(v115.CHECK_IDS), "passed": len(v115.CHECK_IDS) - na - nr, "failed": 0,
                           "skipped": 0, "not_applicable": na, "not_run": nr}
            t["verdict"] = "PASS_PROFILE" if compat else "PASS"
            tot["targets"] += 1
            for k in t["checks"]:
                tot[k] += t["checks"][k]
        doc["totals"] = tot
        if self.not_run:
            dec = self.files.get("owner/owner-exceptions.json") or self.decision()
            doc["not_run_targets"] = [{"label": l, "reason": "no approved RHEL subscription path"} for l in self.not_run]
            doc["owner_exceptions"] = {"path": "owner/owner-exceptions.json", "sha256": H(dec)}
            doc["verdict"] = "GO_WITH_OWNER_EXCEPTIONS"
        return doc

    def decision(self, **over):
        d = {"schema": "sinter-acceptance-owner-exceptions/1",
             "candidate": {"version": tcam.VERSION, "source_commit": tcam.COMMIT,
                           "artifact_sha256": H(self.artifact_bytes())},
             "acceptance_scope": "representative",
             "not_run_targets": [{"label": l, "reason": "no approved RHEL subscription path"} for l in self.not_run],
             "decided_by": "Owner", "decided_at": "2026-09-01T03:00:00Z", "statement": STATEMENT}
        d.update(over)
        raw = (json.dumps(d, indent=2) + "\n").encode()
        self.files["owner/owner-exceptions.json"] = raw
        return raw


class RepBase(tcam.Base):
    def setUp(self):
        super().setUp()
        self.ev = RepEvidence(self.tmp)

    def run_rep(self, mutate_doc=None, mutate_files=None, ack=None):
        m, a, _ = self.ev.write(mutate_doc, mutate_files)
        b = self.ev.archive()
        args = [m, "--bundle-archive", b, "--artifact", a, "--sums", self.write_sums(m, b)]
        if ack:
            args += ["--owner-exceptions-sha256", ack]
        return tcam.run_checker(*args)

    def assertGo(self, result):
        rc, out, err = result
        self.assertEqual(rc, 0, err)
        self.assertIn("(verdict GO)", out)


def target(doc, label):
    return [t for t in doc["targets"] if t["label"] == label][0]


class TierRManifest(RepBase):
    def test_all_eight_at_their_levels_under_emulation_is_go(self):
        self.assertGo(self.run_rep())

    def test_native_gce_and_ssh_drivers(self):
        self.ev = RepEvidence(self.tmp, platform={l: NATIVE for l in LABELS}, driver="gce", execution="native")
        self.assertGo(self.run_rep())
        self.ev = RepEvidence(self.tmp, platform={l: NATIVE for l in LABELS}, driver="ssh", execution="native")
        self.assertGo(self.run_rep())

    def test_a_compat_label_may_carry_a_full_run(self):
        self.ev = RepEvidence(self.tmp, levels={"alma9": "full"})
        self.assertGo(self.run_rep())

    def test_missing_target_fails(self):
        def drop(d):
            d["targets"] = [t for t in d["targets"] if t["label"] != "alma10"]
            d["totals"]["targets"] -= 1
        self.assertReject(self.run_rep(drop), "required target alma10 is missing")

    def test_target_levels_are_the_fixed_matrix(self):
        self.assertReject(self.run_rep(lambda d: d["target_levels"].update(rocky9="compat")),
                          "must be the Tier R matrix")
        self.assertReject(self.run_rep(lambda d: d.update(required_targets=LABELS[:7])),
                          "representative scope requires exactly the eight supported targets")

    def test_a_representative_target_never_runs_a_profile(self):
        PROFILE_OF["rocky9"] = "compat-alma"
        try:
            self.ev = RepEvidence(self.tmp, levels={"rocky9": "compat"})
            self.assertReject(self.run_rep(), "rocky9 is a representative target and needs a full run")
        finally:
            del PROFILE_OF["rocky9"]

    def test_not_run_checks_are_never_counted_as_passed(self):
        # a compat log offered as a full PASS with its NOT_RUN checks counted as passed
        def as_full(d):
            t = target(d, "alma9")
            t.update(level="full", verdict="PASS")
            del t["profile"]
            t["checks"].update(passed=t["checks"]["passed"] + t["checks"]["not_run"], not_run=0)
            d["totals"]["passed"] += len(EXTRA)
            d["totals"]["not_run"] -= len(EXTRA)
        self.assertReject(self.run_rep(as_full), "end line counts differ", "a full run has no profile line")
        # not_run hidden in a compat entry
        def hide(d):
            t = target(d, "rhel9")
            t["checks"].update(passed=t["checks"]["passed"] + len(EXTRA), not_run=0)
        self.assertReject(self.run_rep(hide), "checks.not_run: must be 0 for a full run")
        # PASS instead of PASS_PROFILE
        self.assertReject(self.run_rep(lambda d: target(d, "rhel10").update(verdict="PASS")),
                          "targets[5].verdict: must be PASS_PROFILE")

    def test_a_profile_log_is_refused_outside_tier_r(self):
        def full_scope(d):
            d["acceptance_scope"] = "full"
            for k in ("target_levels", "compat_profile"):
                del d[k]
            for t in d["targets"]:
                t.pop("level"); t.pop("profile", None)
                t["checks"].pop("not_run")
                if t["verdict"] == "PASS_PROFILE":
                    t["verdict"] = "PASS"
            d["totals"].pop("not_run")
        self.assertReject(self.run_rep(full_scope), "a profile run (NOT_RUN checks) is accepted only under Tier R")

    def test_emulated_evidence_is_never_native(self):
        self.ev = RepEvidence(self.tmp, driver="ssh", execution="native")
        self.assertReject(self.run_rep(), "environment.execution: native, but the log shows emulated execution")
        self.ev = RepEvidence(self.tmp, driver="lima-qemu", execution="native")
        self.assertReject(self.run_rep(), "driver lima-qemu is always emulated, not native")
        self.ev = RepEvidence(self.tmp, platform={"rocky9": "== observe platform arch=x86_64 virt=kvm cpu_tcg=yes"},
                              driver="ssh", execution="native")
        self.assertReject(self.run_rep(), "log shows emulated execution (virt=kvm cpu_tcg=yes)")

    def test_environment_and_platform_observation_are_required(self):
        self.assertReject(self.run_rep(lambda d: target(d, "ubuntu2604").pop("environment")),
                          "targets[1].environment: missing")
        self.ev = RepEvidence(self.tmp, platform={"rocky10": "== observe nothing"})
        self.assertReject(self.run_rep(), "logs/rocky10.log: no platform observation")
        self.ev = RepEvidence(self.tmp, platform={"rocky10": "== observe platform arch=x86_64 virt=unknown cpu_tcg=no"})
        self.assertReject(self.run_rep(), "virtualization not established")
        self.ev = RepEvidence(self.tmp, platform={"rocky10": "== observe platform arch=aarch64 virt=qemu cpu_tcg=yes"})
        self.assertReject(self.run_rep(), "platform arch aarch64")

    def test_profile_digest_mismatch(self):
        self.assertReject(self.run_rep(lambda d: d["compat_profile"].update(sha256="0" * 64)),
                          "harness/compat-profiles.json: differs from compat_profile")
        other = PROFILE_BYTES.replace(b'"synthetic"', b'"changed"')

        def swap_files(f):
            f["harness/compat-profiles.json"] = other

        def swap_doc(d):
            d["compat_profile"]["sha256"] = H(other)
            for f in d["harness"]["files"]:
                if f["path"] == "harness/compat-profiles.json":
                    f["sha256"] = H(other)
            for t in d["targets"]:
                if "profile" in t:
                    t["profile"]["sha256"] = H(other)
        self.ev.files["harness/compat-profiles.json"] = other
        self.assertReject(self.run_rep(swap_doc, swap_files),
                          "differs from the profiles at candidate.source_commit",
                          "the profile line does not name the pinned compat-alma")

    def test_profile_is_the_labels(self):
        self.assertReject(self.run_rep(lambda d: target(d, "rhel9")["profile"].update(name="compat-alma")),
                          "rhel9 runs compat-rhel, not compat-alma")

    def test_rocky_evidence_never_counts_for_an_alma_label(self):
        self.ev = RepEvidence(self.tmp, os_line={"alma9": "OS_NAME=Rocky Linux OS_VERSION=9.8 ARCH=x86_64"})
        self.assertReject(self.run_rep(), "logs/alma9.log: the log's OS (Rocky Linux 9.8) is not target alma9")
        self.ev = RepEvidence(self.tmp, start={"alma9": "rocky9"})
        self.assertReject(self.run_rep(), "logs/alma9.log: the start line does not name alma9 exactly once")
        self.ev = RepEvidence(self.tmp)
        self.assertReject(self.run_rep(lambda d: target(d, "alma10").update(os_name="Rocky Linux")),
                          "os_name/os_version do not match target alma10")


class OwnerExceptions(RepBase):
    def setUp(self):
        super().setUp()
        self.ev = RepEvidence(self.tmp, not_run=("rhel9", "rhel10"))

    def ack(self):
        return H(self.ev.decision())

    def test_named_not_run_targets_give_the_distinct_verdict_exit_3(self):
        rc, out, err = self.run_rep(ack=self.ack())
        self.assertEqual(rc, 3, err)
        self.assertIn("(verdict GO_WITH_OWNER_EXCEPTIONS; NOT-RUN under the Owner decision: rhel10, rhel9)", out)
        self.assertNotIn("(verdict GO)", out)

    def test_not_acknowledged_or_wrong_acknowledgement_fails(self):
        self.assertReject(self.run_rep(), "acknowledge exactly that decision with --owner-exceptions-sha256")
        self.assertReject(self.run_rep(ack="1" * 64), "acknowledge exactly that decision")

    def test_verdict_go_with_not_run_targets_fails(self):
        self.assertReject(self.run_rep(lambda d: d.update(verdict="GO"), ack=self.ack()),
                          "$.verdict: must be GO_WITH_OWNER_EXCEPTIONS")

    def test_decision_missing_from_the_bundle(self):
        def drop(f):
            del f["owner/owner-exceptions.json"]
        self.assertReject(self.run_rep(mutate_files=drop, ack=self.ack()),
                          "owner/owner-exceptions.json missing from bundle")

    def test_not_run_targets_without_a_decision(self):
        self.assertReject(self.run_rep(lambda d: d.pop("owner_exceptions"), ack=self.ack()),
                          "$.owner_exceptions: missing")

    def test_decision_mismatches(self):
        cases = {
            "other commit": dict(candidate={"version": tcam.VERSION, "source_commit": "1" * 40,
                                            "artifact_sha256": H(self.ev.artifact_bytes())}),
            "other targets": dict(not_run_targets=[{"label": "rhel9", "reason": "no approved RHEL subscription path"}]),
            "other statement": dict(statement=STATEMENT.replace("never PASS", "PASS")),
            "a name, not the role": dict(decided_by="someone"),
            "other scope": dict(acceptance_scope="full"),
        }
        for name, over in cases.items():
            with self.subTest(name):
                raw = self.ev.decision(**over)

                def fix(d, raw=raw):
                    d["owner_exceptions"]["sha256"] = H(raw)
                self.assertReject(self.run_rep(fix, ack=H(raw)), "owner/owner-exceptions.json:")

    def test_an_exception_target_with_a_run_and_a_flag_without_exceptions(self):
        self.ev = RepEvidence(self.tmp)

        def both(d):
            d["not_run_targets"] = [{"label": "rhel9", "reason": "x"}]
            d["owner_exceptions"] = {"path": "owner/owner-exceptions.json", "sha256": "2" * 64}
        self.assertReject(self.run_rep(both, ack="2" * 64), "rhel9 has a run in targets")
        self.assertReject(self.run_rep(ack="3" * 64), "--owner-exceptions-sha256: the manifest records no Owner exceptions")

    def test_patch_scope_takes_no_exceptions(self):
        def patch(d):
            d["acceptance_scope"] = "patch"
        self.assertReject(self.run_rep(patch, ack=self.ack()), "only a full or representative /2 manifest lists NOT-RUN targets")


class RealProfiles(unittest.TestCase):
    def test_the_shipped_profiles_fit_the_tier_r_matrix(self):
        spec = importlib.util.spec_from_file_location("checker_tierr", CHECKER)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        raw = rd(REAL_PROFILES)
        doc = json.loads(raw)
        errors = []
        profs, full = mod.load_profiles({mod.PROFILES_PATH: raw},
                                        {"compat_profile": {"version": doc["version"], "sha256": H(raw)}}, errors)
        self.assertEqual(errors, [])
        ids = {l.strip() for l in open(v115.IDS_PATH) if l.strip()}
        self.assertEqual(full, ids)
        # profile version 3 (v1.22.0 OD-P2B-2 kit revision): 49 -> 52 and 52 -> 55
        # profile version 4 (v1.22.0 DNF NAME.ARCH, block v122-dnf-multiarch): 52 -> 55 and 55 -> 58
        # profile version 5 (v1.22.0, the 13 checks of the v122-kb-* sections and the 22 of five Phase 2-D-R1 blocks): 55 -> 90 and 58 -> 93; version 6 (v1.23.0, 4 checks): 94 and 97
        self.assertEqual(len(profs["compat-alma"][4]), 94)
        self.assertEqual(len(profs["compat-rhel"][4]), 97)
        self.assertEqual(mod.REPRESENTATIVE_LEVELS, LEVELS)

    def test_the_harness_prints_one_platform_observation(self):
        text = rd(tloc.TARGET, "r")
        self.assertEqual(text.count('echo "== observe platform arch='), 1)
        self.assertLess(text.index("== observe platform"), text.index("compatibility profile (v1.17.0)"))


# ---------------------------------------------------------------------------
# collector and approve.py
# ---------------------------------------------------------------------------
RC = "a" * 40
ART = "b" * 64


def ts(delta=0):
    return (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=delta)).strftime("%Y-%m-%dT%H:%M:%SZ")


class Collector(unittest.TestCase):
    def setUp(self):
        self._t = tempfile.TemporaryDirectory(prefix="sinter-tierr-collect-")
        self.out = self._t.name

    def tearDown(self):
        self._t.cleanup()

    def env(self, **over):
        e = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "SINTER_RC_COMMIT": RC, "SINTER_EXP_ART": ART,
             "SINTER_ACCEPTANCE_SCOPE": "representative", "SINTER_EXP_VER": "sinter 9.9.9"}
        for k, v in over.items():
            if v is None:
                e.pop(k, None)
            else:
                e[k] = v
        return e

    def run_dir(self, label, profile=None, platform=EMULATED, execution=None, profiles_bytes=None, log=None):
        rid = f"fixture-{label}"
        d = os.path.join(self.out, "runs", rid)
        pbytes = profiles_bytes or rd(REAL_PROFILES)
        ppath = os.path.join(self.out, "p-" + rid + ".json")
        wr(ppath, pbytes)
        text = log or tloc.make_log(label, profile, profile_path=ppath)
        lines = text.splitlines(True)
        if platform:
            lines.insert(1, platform + "\n")
        raw = "".join(lines).encode()
        wr(os.path.join(d, "raw.log"), raw)
        sd = os.path.join(d, "scripts")
        os.makedirs(sd, exist_ok=True)
        for n in ("acceptance-target.sh", "applicability.json"):
            shutil.copy(os.path.join(HARNESS, n), os.path.join(sd, n))
        wr(os.path.join(sd, "compat-profiles.json"), pbytes)
        names = sorted(os.listdir(sd))
        wr(os.path.join(sd, "SHA256SUMS"), "".join(f"{H(rd(os.path.join(sd, n)))}  {n}\n" for n in names))
        end = [l for l in raw.decode().splitlines() if l.startswith("== acceptance end")][0]
        meta = {"run_id": rid, "label": label, "driver": "ssh", "verdict": "PASS_PROFILE" if profile else "PASS",
                "acceptance_rc": "0", "started_at": ts(-120), "finished_at": ts(60), "raw_log_sha256": H(raw),
                "remote_raw_sha256": H(raw), "remote_raw_path": f"/var/tmp/sinter-acceptance-{rid}/raw.log",
                "acceptance_end": end, "rc_commit": RC, "artifact": "sinter-v9.9.9-linux-x86_64.tar.gz",
                "artifact_sha256": ART, "cleanup_ok": True, "profile": profile or "",
                "profile_sha256": H(pbytes) if profile else "",
                "source_image": f"{label}-GenericCloud.x86_64.qcow2", "source_image_sha256": "c" * 64}
        if execution:
            meta["execution"] = execution
        wr(os.path.join(d, "run.json"), json.dumps(meta, indent=2))
        return d

    def matrix(self, skip=(), **kw):
        for lb in LABELS:
            if lb not in skip:
                self.run_dir(lb, PROFILE_OF.get(lb), **kw)

    def collect(self, *extra, **over):
        p = subprocess.run([sys.executable, COLLECT, self.out, *extra], env=self.env(**over),
                           capture_output=True, text=True, timeout=120)
        self.assertEqual(p.returncode, 0, p.stderr)
        return p.stdout

    def verdict(self, text):
        return [l for l in text.splitlines() if l.startswith("overall verdict:")][0].split(": ", 1)[1]

    def approve(self, *extra, **over):
        key = os.path.join(self.out, "approval.key")
        wr(key, "fixture-approval-key\n")
        appr = os.path.join(self.out, "approval.txt")
        p = subprocess.run([sys.executable, APPROVE, self.out, "--key", key, "--owner", "fixture-owner",
                            "--out", appr, *extra], env=self.env(**over), capture_output=True, text=True, timeout=60)
        self.assertEqual(p.returncode, 0, p.stderr)
        return key, appr

    def decision(self, labels=("rhel9", "rhel10"), **over):
        d = {"schema": "sinter-acceptance-owner-exceptions/1",
             "candidate": {"version": "9.9.9", "source_commit": RC, "artifact_sha256": ART},
             "acceptance_scope": "representative",
             "not_run_targets": [{"label": l, "reason": "no approved RHEL subscription path"} for l in labels],
             "decided_by": "Owner", "decided_at": ts(), "statement": STATEMENT}
        d.update(over)
        p = os.path.join(self.out, "owner-exceptions.json")
        wr(p, json.dumps(d))
        return p

    def test_scope_labels(self):
        c = v115.load_collector()
        self.assertEqual(c.scope_labels("representative", ""), LABELS)
        with self.assertRaises(SystemExit):
            with open(os.devnull, "w") as dn:
                old, sys.stderr = sys.stderr, dn
                try:
                    c.scope_labels("representative", "rocky9,ubuntu2404")
                finally:
                    sys.stderr = old

    def test_tier_r_matrix_pending_then_go_with_a_signed_approval(self):
        self.matrix()
        text = self.collect()
        self.assertEqual(self.verdict(text), "PENDING_OWNER_APPROVAL", text)
        self.assertIn("environment: alma10=emulated", text)
        self.assertIn("scope: representative", text)
        key, appr = self.approve(SINTER_ACCEPTANCE_SCOPE="representative")
        self.assertEqual(self.verdict(self.collect("--approval-key", key, "--owner-approval", appr)), "GO")

    def test_profile_runs_are_refused_outside_tier_r(self):
        self.matrix()
        text = self.collect(SINTER_ACCEPTANCE_SCOPE="full")
        self.assertEqual(self.verdict(text), "NO-GO")
        self.assertIn("alma9: compatibility profile run fixture-alma9 (compat-alma): not accepted under full scope", text)
        self.assertIn("alma9: no accepted PASS evidence", text)

    def test_wrong_profile_or_representative_profile_run(self):
        self.matrix(skip=("alma9", "rocky9"))
        self.run_dir("alma9", "compat-rhel")
        self.run_dir("rocky9", "compat-alma")
        text = self.collect()
        self.assertEqual(self.verdict(text), "NO-GO")
        self.assertIn("alma9: profile compat-rhel is not the label's compat-alma", text)
        self.assertIn("rocky9: a representative target needs a full PASS", text)

    def test_profile_copy_must_be_the_pinned_one(self):
        doc = json.loads(rd(REAL_PROFILES))
        doc["note"] = "changed"
        other = (json.dumps(doc, indent=2) + "\n").encode()
        self.matrix(skip=("rhel10",))
        self.run_dir("rhel10", "compat-rhel", profiles_bytes=other)
        text = self.collect()
        self.assertEqual(self.verdict(text), "NO-GO")
        self.assertIn("rhel10: profile copy is not this collector's pinned compat-profiles.json", text)

    def test_platform_observation_is_required_and_must_agree(self):
        self.matrix(skip=("rocky10", "ubuntu2404"))
        self.run_dir("rocky10", platform=None)
        self.run_dir("ubuntu2404", execution="native")
        text = self.collect()
        self.assertEqual(self.verdict(text), "NO-GO")
        self.assertIn("rocky10: no decidable platform observation", text)
        self.assertIn("ubuntu2404: run.json execution native differs from the log's platform observation (emulated)", text)

    def test_missing_target_without_exceptions_is_no_go(self):
        self.matrix(skip=("rhel9",))
        text = self.collect()
        self.assertEqual(self.verdict(text), "NO-GO")
        self.assertIn("rhel9: no accepted PASS evidence", text)

    def test_owner_exceptions_give_distinct_verdicts(self):
        self.matrix(skip=("rhel9", "rhel10"))
        dec = self.decision()
        text = self.collect("--owner-exceptions", dec)
        self.assertEqual(self.verdict(text), "PENDING_OWNER_APPROVAL_WITH_EXCEPTIONS", text)
        self.assertIn("owner exceptions: rhel10, rhel9", text)
        key, appr = self.approve("--owner-exceptions", dec)
        self.assertEqual(self.verdict(self.collect("--owner-exceptions", dec, "--approval-key", key,
                                                   "--owner-approval", appr)), "GO_WITH_OWNER_EXCEPTIONS")
        # an approval made without the decision does not cover it
        key2, appr2 = self.approve()
        self.assertEqual(self.verdict(self.collect("--owner-exceptions", dec, "--approval-key", key2,
                                                   "--owner-approval", appr2)), "PENDING_OWNER_APPROVAL_WITH_EXCEPTIONS")

    def test_invalid_or_contradicting_exceptions(self):
        self.matrix(skip=("rhel9", "rhel10"))
        for name, kw in {"other RC": dict(candidate={"version": "9.9.9", "source_commit": "d" * 40,
                                                     "artifact_sha256": ART}),
                         "statement": dict(statement="ok"),
                         "only one label": dict(labels=("rhel9",)),
                         "unknown label": dict(labels=("rhel9", "rhel10", "debian12"))}.items():
            with self.subTest(name):
                labels = kw.pop("labels", ("rhel9", "rhel10"))
                self.assertEqual(self.verdict(self.collect("--owner-exceptions", self.decision(labels, **kw))), "NO-GO")
        self.run_dir("rhel9", "compat-rhel")
        text = self.collect("--owner-exceptions", self.decision())
        self.assertEqual(self.verdict(text), "NO-GO")
        self.assertIn("rhel9: has a run but is listed in the Owner exceptions", text)

    # LOW-TOOL-1: the collector refuses a reason the manifest checker would
    # refuse (at most 300 characters = Python len(), Unicode code points).
    REASONS = {
        "ascii 300": ("r" * 300, True),
        "ascii 301": ("r" * 301, False),
        "multi-byte 300": ("\u7406" * 300, True),      # 900 UTF-8 bytes, 300 characters
        "multi-byte 301": ("\u7406" * 301, False),
        "astral 300": ("\U0001F512" * 300, True),      # 1200 UTF-8 bytes, 600 UTF-16 units
        "astral 301": ("\U0001F512" * 301, False),
        "padded 300": (" " + "r" * 298 + " ", True),    # the length counts the whole string, as the checker does
        "padded 301": (" " + "r" * 299 + " ", False),
        "empty": ("", False),
        "blank": ("   ", False),
    }

    def reasons_decision(self, reason, other="no approved RHEL subscription path"):
        p = self.decision()
        d = json.loads(rd(p))
        d["not_run_targets"] = [{"label": "rhel9", "reason": reason}, {"label": "rhel10", "reason": other}]
        wr(p, json.dumps(d))
        return p

    def test_reason_length_boundaries_end_to_end(self):
        self.matrix(skip=("rhel9", "rhel10"))
        for name, (reason, ok) in self.REASONS.items():
            with self.subTest(name):
                text = self.collect("--owner-exceptions", self.reasons_decision(reason))
                if ok:
                    self.assertEqual(self.verdict(text), "PENDING_OWNER_APPROVAL_WITH_EXCEPTIONS", text)
                else:
                    self.assertEqual(self.verdict(text), "NO-GO", text)
                    self.assertNotIn("owner exceptions: rhel10, rhel9", text)
        text = self.collect("--owner-exceptions", self.reasons_decision("r" * 301))
        self.assertIn("owner exceptions: the reason for rhel9 is 301 characters; at most 300 are allowed", text)
        text = self.collect("--owner-exceptions", self.reasons_decision("\u7406" * 301))
        self.assertIn("owner exceptions: the reason for rhel9 is 301 characters; at most 300 are allowed", text)

    def test_reason_that_is_not_a_string(self):
        self.matrix(skip=("rhel9", "rhel10"))
        for name, reason in {"number": 300, "null": None, "list": ["r"], "object": {"r": 1}, "bool": True}.items():
            with self.subTest(name):
                text = self.collect("--owner-exceptions", self.reasons_decision(reason))
                self.assertEqual(self.verdict(text), "NO-GO", text)
                self.assertIn("owner exceptions: each entry names a distinct required label with a reason", text)

    def test_reason_limit_matches_the_manifest_checker(self):
        """The collector and check_acceptance_manifest.py give the same answer
        for every reason above (both are run in-process on the same value)."""
        col = v115.load_collector()
        spec = importlib.util.spec_from_file_location("checker_tierr_reason", CHECKER)
        chk = importlib.util.module_from_spec(spec)
        old = sys.dont_write_bytecode
        sys.dont_write_bytecode = True
        try:
            spec.loader.exec_module(chk)
        finally:
            sys.dont_write_bytecode = old
        self.assertEqual(col.OWNER_EXCEPTION_REASON_MAX, 300)
        for name, (reason, ok) in self.REASONS.items():
            with self.subTest(name):
                sha, got = col.load_owner_exceptions(self.reasons_decision(reason), RC, ART, "representative", LABELS)
                errors = []
                doc = {"not_run_targets": [{"label": "rhel9", "reason": reason},
                                           {"label": "rhel10", "reason": "no approved RHEL subscription path"}],
                       "owner_exceptions": {"path": chk.OWNER_EXCEPTIONS_PATH, "sha256": "a" * 64}}
                facts = {"scope": "representative"}
                nr = chk.check_not_run_targets(doc, True, set(LABELS), set(LABELS) - {"rhel9", "rhel10"}, False,
                                               errors, {}, facts)
                self.assertEqual(sha is not None, ok, got)
                self.assertEqual(errors == [] and nr == {"rhel9", "rhel10"}, ok, errors)


# ---------------------------------------------------------------------------
# tier_assess.py
# ---------------------------------------------------------------------------
class TierAssessR(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._t = tempfile.TemporaryDirectory(prefix="tierr-")
        t = cls.t = cls._t.name
        cls.repo = os.path.join(t, "repo")
        os.makedirs(cls.repo)
        v115.git(cls.repo, "init", "-q")
        prev = None
        for v in ("1.4.0", "1.5.0", "1.6.0"):
            files = {"Cargo.toml": f'[package]\nname = "sinter"\nversion = "{v}"\n',
                     "Cargo.lock": v115.LOCK.format(v=v, serde="1.0.0", ossl="0.9.100"), "src/engine.rs": f"// {v}\n"}
            prev = v115.commit_on(cls.repo, [prev] if prev else [], files, "v" + v)
            v115.git(cls.repo, "tag", "v" + v, prev)
        cls.last = prev
        cls.cand = v115.commit_on(cls.repo, [prev], {
            "Cargo.toml": '[package]\nname = "sinter"\nversion = "1.7.0"\n',
            "Cargo.lock": v115.LOCK.format(v="1.7.0", serde="1.0.0", ossl="0.9.100"),
            "src/mcp.rs": "// changed\n"}, "1.7.0")
        cls.paths = v115.git(cls.repo, "diff", "--name-only", prev, cls.cand).splitlines()
        cls.exe = os.path.join(t, "sinter")
        wr(cls.exe, v115.elf(["libc.so.6", "libm.so.6", "libgcc_s.so.1"], {"libc.so.6": ["GLIBC_2.34"]}))

    @classmethod
    def tearDownClass(cls):
        cls._t.cleanup()

    def answers(self, **kw):
        no = lambda e: {"answer": "no", "evidence": e}
        a = {"schema": "sinter-tier-answers/1",
             "triggers": {"os_or_image_change": no("same images")},
             "full8_triggers": {"major_shared_core_change": no("MCP only"), "representative_compat_difference": no("none"),
                                "arch_specific_defect": no("none"), "audit_requests_full": no("none")},
             "static_dependencies": {}, "first_available_newer": "ubuntu2604", "t3_targets": []}
        a.update(kw)
        return a

    def impact(self, areas=("mcp",), paths=None, full_scope=False):
        p = tempfile.mktemp(prefix="impact-", suffix=".json", dir=self.t)
        wr(p, json.dumps({"schema": "sinter-acceptance-impact-selection/1", "full_scope": full_scope,
                          "reasons": ["shared engine"] if full_scope else [], "areas": list(areas),
                          "changed_paths": sorted(paths if paths is not None else self.paths), "targets": {}}))
        return p

    def manifest(self, version="1.5.0", scope="full", verdict="GO", tag="same", source_commit="tag", **extra):
        p = tempfile.mktemp(prefix="m-", suffix=".json", dir=self.t)
        if source_commit == "tag":
            try:
                source_commit = v115.git(self.repo, "rev-parse", f"v{version}^{{commit}}").strip()
            except Exception:
                source_commit = "0" * 40
        cand = {"version": version, "tag": "v" + version if tag == "same" else tag, "source_commit": source_commit}
        wr(p, json.dumps({"schema": "sinter-acceptance-manifest/2", "acceptance_scope": scope, "verdict": verdict,
                          "candidate": cand, "run": {"finished_at": "2026-11-01T02:00:00Z"},
                          "abi": {"dt_needed": ["libc.so.6", "libgcc_s.so.1", "libm.so.6"],
                                  "max_glibc": "GLIBC_2.34", "max_openssl": "none"}, **extra}))
        return p

    def assess(self, request="R", answers=None, impact="default", full8="default", reference=None):
        out = tempfile.mkdtemp(prefix="out-", dir=self.t)
        ans = tempfile.mktemp(prefix="ans-", suffix=".json", dir=self.t)
        wr(ans, json.dumps(answers if answers is not None else self.answers()))
        args = [sys.executable, TIER, "--repo", self.repo, "--last-tag", "v1.6.0", "--source-candidate", self.cand,
                "--executable", self.exe, "--answers", ans, "--run-date", "2026-11-20", "--request", request,
                "--out", out]
        imp = self.impact() if impact == "default" else impact
        f8 = self.manifest() if full8 == "default" else full8
        if imp:
            args += ["--impact", imp]
        if f8:
            args += ["--full8-manifest", f8]
        if reference:
            args += ["--reference-manifest", reference]
        p = subprocess.run(args, capture_output=True, text=True)
        res = json.loads(rd(os.path.join(out, "TIER_ASSESSMENT.json"), "r")) if p.returncode == 0 else None
        return p, res

    def test_minor_release_with_answers_is_tier_r_with_levels(self):
        p, res = self.assess()
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual((res["tier"], res["acceptance_scope"]), ("R", "representative"))
        self.assertEqual(res["required_targets"], LABELS)
        self.assertEqual(res["target_levels"]["rocky9"], "full")
        self.assertEqual(res["target_levels"]["alma10"], "compat-alma")
        self.assertEqual(res["target_levels"]["rhel9"], "compat-rhel")
        self.assertEqual(res["full8_reasons"], [])
        self.assertEqual(res["facts"]["full8"]["minors_since"], ["1.6.0", "1.7.0"])
        # P requested on a minor release: P is not possible, R is (never F by default, never P)
        p, res = self.assess(request="P", reference=self.manifest(version="1.6.0", scope="representative"))
        self.assertEqual(res["tier"], "R", res)

    def test_full8_triggers_make_tier_f(self):
        cases = {
            "F requested": dict(request="F"),
            "no impact": dict(impact=None),
            "unknown area": dict(impact="unknown"),
            "trigger unanswered": dict(answers=self.answers(full8_triggers={})),
            "trigger yes": dict(answers=self.answers(full8_triggers=dict(self.answers()["full8_triggers"],
                                arch_specific_defect={"answer": "yes", "evidence": "x"}))),
            "image change": dict(answers=self.answers(triggers={})),
            "no full 8-OS reference": dict(full8=None),
            "third minor since the last full 8-OS": dict(full8="1.4.0"),
        }
        for name, kw in cases.items():
            with self.subTest(name):
                if kw.get("impact") == "unknown":
                    kw["impact"] = self.impact(areas=("mcp", "unknown"))
                if kw.get("full8") == "1.4.0":
                    kw["full8"] = self.manifest(version="1.4.0")
                p, res = self.assess(**kw)
                self.assertEqual(p.returncode, 0, p.stderr)
                self.assertEqual((res["tier"], res["acceptance_scope"]), ("F", "full"), name)
                self.assertEqual(set(res["target_levels"].values()), {"full"})
                if name != "F requested":
                    self.assertTrue(res["full8_reasons"], name)

    def test_every_minor_number_counts_without_relying_on_tags(self):
        # Base 1.4.0: 1.5.0 and 1.6.0 count by number, not only through local tags.
        p, res = self.assess(full8=self.manifest(version="1.4.0"))
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(res["facts"]["full8"]["minors_since"], ["1.5.0", "1.6.0", "1.7.0"])
        self.assertEqual(res["tier"], "F")

    def test_inputs_fail_closed(self):
        bad = {
            "impact for another diff": dict(impact=self.impact(paths=["src/other.rs"])),
            "full8 is not a full GO": dict(full8=self.manifest(scope="representative")),
            "full8 ran four targets only": dict(full8=self.manifest(required_targets=LABELS[:4])),
            "full8 NO-GO": dict(full8=self.manifest(verdict="NO-GO")),
            "reference with exceptions": dict(reference=self.manifest(verdict="GO_WITH_OWNER_EXCEPTIONS")),
            # re-audit M-A: the full 8-OS manifest must be a real earlier release
            "full8 for the candidate's own version": dict(full8=self.manifest(version="1.7.0")),
            "full8 for a future version": dict(full8=self.manifest(version="9.9.9")),
            "full8 for a version without a tag": dict(full8=self.manifest(version="1.6.5")),
            "full8 with another tag": dict(full8=self.manifest(tag="v1.6.0")),
            "full8 without a source commit": dict(full8=self.manifest(source_commit=None)),
            "full8 source commit outside the tag": dict(full8=self.manifest(source_commit=self.cand)),
        }
        for name, kw in bad.items():
            with self.subTest(name):
                p, _ = self.assess(**kw)
                self.assertEqual(p.returncode, 2, name)


if __name__ == "__main__":
    unittest.main()
