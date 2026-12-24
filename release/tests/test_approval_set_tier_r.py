"""Approval set /4 (v1.17.0; RELEASE.md step 13): Tier R and Owner exceptions.

A Tier R acceptance (acceptance_scope representative: Rocky Linux and Ubuntu
full, AlmaLinux and RHEL at the pinned compatibility profile) and a Tier F or
Tier R acceptance with NOT-RUN targets under an Owner exceptions decision are
approved through a sinter-approval-set/4: the /3 layout (docs commit D) plus
META "acceptance" (scope, verdict, levels, profile, per-target environment,
NOT-RUN targets) and the decision itself as a member. A set with exceptions is
never presented or verified as plain GO, and an approval covers it only when
it names the decision's SHA-256.

Every fixture is synthetic: a throwaway git repository plays the release
candidate, the repository's own collector tallies the runs and its sanitizer
writes the bundle logs. No network, no VM, no cloud.
"""
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import test_verify_approval_set as tvas  # noqa: E402  (fixtures, not tests)
import test_acceptance_v1150 as v115  # noqa: E402  (fixtures, not tests)

H, read, write, run, clean_env = tvas.H, tvas.read, tvas.write, tvas.run, tvas.clean_env
VERSION, LABELS, OS, EXE = tvas.VERSION, tvas.LABELS, tvas.OS, tvas.EXE
MAKE, VERIFY = tvas.MAKE, tvas.VERIFY
CHECKER = os.path.join(tvas.RELEASE, "check_acceptance_manifest.py")
LEVELS = {"ubuntu2404": "full", "ubuntu2604": "full", "rocky9": "full", "rocky10": "full",
          "alma9": "compat", "alma10": "compat", "rhel9": "compat", "rhel10": "compat"}
PROFILE_OF = {"alma9": "compat-alma", "alma10": "compat-alma", "rhel9": "compat-rhel", "rhel10": "compat-rhel"}
RECORD = tvas.RECORD + ["compat-profiles.json", "applicability.json"]
EMULATED = "== observe platform arch=x86_64 virt=qemu cpu_tcg=yes"
NATIVE = "== observe platform arch=x86_64 virt=kvm cpu_tcg=no"
STATEMENT = ("The listed required targets were not run for this candidate. They are recorded NOT-RUN, never PASS, "
             "and I accept the publication of this candidate without them.")
REASON = "no approved RHEL subscription path"
NOT_REQUIRED = "NOT-RUN: supported, not a standard acceptance target of this release (Owner ruling 2026-12-25)"
FOUR = ["ubuntu2404", "ubuntu2604", "rocky9", "rocky10"]


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class RFixture(tvas.Fixture):
    """A complete /4 approval set: Tier R (or Tier F) with optional NOT-RUN
    targets, every target emulated under lima-qemu (or native under ssh)."""

    def __init__(self, root, scope="representative", not_run=(), native=False, required=None):
        self.required = list(required or LABELS)  # v1.23.0: Tier F may leave supported targets out
        self.na = 0
        self.marker = "tier-r"
        self.scope, self.not_run, self.native = scope, list(not_run), native
        self.root = root
        self.repo = os.path.join(root, "repo")
        self.evidence = os.path.join(root, "out")
        self.acceptance = os.path.join(root, "acceptance")
        self.set = os.path.join(root, "approval-set")
        self.artifact = os.path.join(root, f"sinter-v{VERSION}-linux-x86_64.tar.gz")
        write(self.artifact, b"synthetic release tarball\n")
        self.art_sha = H(read(self.artifact, "rb"))
        self._repo()
        hdir = os.path.join(self.repo, "release/acceptance-harness")
        self.profiles_raw = read(os.path.join(hdir, "compat-profiles.json"), "rb")
        self.profiles = json.loads(self.profiles_raw)
        self.decision_path = os.path.join(root, "owner-exceptions.json")
        if self.not_run:
            self.decision = (json.dumps({
                "schema": "sinter-acceptance-owner-exceptions/1",
                "candidate": {"version": VERSION, "source_commit": self.rc, "artifact_sha256": self.art_sha},
                "acceptance_scope": scope,
                "not_run_targets": [{"label": lb, "reason": REASON} for lb in self.not_run],
                "decided_by": "Owner", "decided_at": "2026-01-01T09:00:00Z", "statement": STATEMENT,
            }, indent=2) + "\n").encode()
            write(self.decision_path, self.decision)
        self._evidence()
        self.collector_runs = [self._collect("01", write_verdict=True)]
        self._assets()
        mpath = f"release/evidence/v{VERSION}/acceptance-manifest.json"
        self.D = v115.commit_on(self.repo, [self.rc], {mpath: self.manifest_bytes, "README.md": "Sinter 9.9.9\n"},
                                "docs: v9.9.9")
        self._tier_order()
        p = self.make(self.set)
        assert p.returncode == 0, p.stderr
        self.digest = p.stdout.strip()

    def make(self, out, acceptance=None, docs=True):
        return run([sys.executable, MAKE, out, "--acceptance", acceptance or self.acceptance,
                    "--evidence", self.evidence, "--collector", os.path.join(self.repo, "release/acceptance-harness/collect-evidence.py"),
                    *sum((["--collector-run", d] for d in self.collector_runs), []), "--rc-tree", self.tree]
                   + (["--docs-commit", self.D, "--rc-repo", self.repo] if docs else [])
                   + ["--tier-record", self.tier_record, "--tier-approval", self.tier_approval,
                      "--build-start", self.build_start])

    def _tier_order(self):
        """v1.22.0: the step-2 tier record, the Owner's approval of it and the build start, in this order
        (release/tier_order.py; synthetic, fixed times before the fixture runs)."""
        tier = {"full": "F", "representative": "R", "patch": "P"}[self.scope]
        rec = (json.dumps({"schema": "sinter-tier-assessment/1", "tier": tier, "acceptance_scope": self.scope,
                           "required_targets": list(self.required), "recorded_at": "2025-12-31T20:00:00Z"},
                          indent=2, sort_keys=True) + "\n").encode()
        self.tier_record = os.path.join(self.root, "tier", "TIER_ASSESSMENT.json")
        write(self.tier_record, rec)
        appr = (json.dumps({"schema": "sinter-tier-approval/1", "tier_record_sha256": H(rec), "tier": tier,
                            "acceptance_scope": self.scope, "required_targets": list(self.required),
                            "approved_at": "2025-12-31T21:00:00Z", "approved_by": "Owner",
                            "owner_statement_ref": "SYNTHETIC-TIER-APPROVAL"}, indent=2, sort_keys=True) + "\n").encode()
        self.tier_approval = os.path.join(self.root, "tier", "TIER-APPROVAL.json")
        write(self.tier_approval, appr)
        self.build_start = os.path.join(self.root, "tier", "BUILD-START.json")
        write(self.build_start, (json.dumps({"schema": "sinter-build-start/1", "rc_commit": self.rc,
                                             "started_at": "2025-12-31T22:00:00Z", "tier_record_sha256": H(rec),
                                             "tier_approval_sha256": H(appr), "tier": tier,
                                             "acceptance_scope": self.scope}, indent=2, sort_keys=True) + "\n").encode())

    def level(self, lb):
        return LEVELS[lb] if self.scope == "representative" else "full"

    def ran(self):
        return [lb for lb in self.required if lb not in self.not_run]

    def _evidence(self):
        hdir = os.path.join(self.repo, "release/acceptance-harness")
        ids = [x.strip() for x in read(os.path.join(hdir, "expected-check-ids.txt")).splitlines() if x.strip()]
        sums = "".join(f"{H(read(os.path.join(hdir, n), 'rb'))}  ./{n}\n" for n in sorted(RECORD))
        self.runtime_record = sums.encode()
        for i, lb in enumerate(LABELS):
            if lb not in self.ran():
                continue
            rid = f"fixture-run-{lb}"
            d = os.path.join(self.evidence, "runs", rid)
            compat = self.level(lb) == "compat"
            raw = [f"== acceptance start 2026-01-01T0{i}:00:30Z label={lb}", NATIVE if self.native else EMULATED]
            nr_ids = set()
            if compat:
                prof = self.profiles["profiles"][PROFILE_OF[lb]]
                nr_ids = {c for b in prof["not_run_blocks"] for c in self.profiles["blocks"][b]}
                raw.append(f"== acceptance profile {PROFILE_OF[lb]} version={self.profiles['version']} "
                           f"sha256={H(self.profiles_raw)} not_run_blocks={','.join(prof['not_run_blocks'])}")
            raw += [f"OBSERVED_ARTIFACT_SHA={self.art_sha}", f"OBSERVED_EXECUTABLE_SHA={EXE}",
                    f"OBSERVED_VERSION=sinter {VERSION}", f"OS_NAME={OS[lb][0]} OS_VERSION={OS[lb][1]} ARCH=x86_64",
                    f"connected to fixture-vm-{i} in fixture-project"]
            raw += [f"== check {c} NOT_RUN {PROFILE_OF[lb]}" if c in nr_ids else f"== check {c} ok" for c in ids]
            raw.append(f"== acceptance end 2026-01-01T0{i}:05:00Z passed={len(ids) - len(nr_ids)} failed=0 skipped=0 "
                       f"not_applicable=0" + (f" not_run={len(nr_ids)}" if compat else ""))
            raw_b = ("\n".join(raw) + "\n").encode()
            write(os.path.join(d, "raw.log"), raw_b)
            os.makedirs(os.path.join(d, "scripts"))
            for n in RECORD:
                shutil.copyfile(os.path.join(hdir, n), os.path.join(d, "scripts", n))
            write(os.path.join(d, "scripts", "SHA256SUMS"), sums)
            verdict = "PASS_PROFILE" if compat else "PASS"
            rj = {"run_id": rid, "label": lb, "vm": f"fixture-vm-{i}", "verdict": verdict, "acceptance_rc": "0",
                  "started_at": f"2026-01-01T0{i}:00:00Z", "finished_at": f"2026-01-01T0{i}:06:00Z",
                  "raw_log_sha256": H(raw_b), "remote_raw_sha256": H(raw_b), "remote_raw_stat": "1 2 3",
                  "acceptance_end": raw[-1], "rc_commit": self.rc, "artifact_sha256": self.art_sha,
                  "remote_raw_path": f"/var/tmp/sinter-acceptance-{rid}/raw.log", "cleanup_ok": True,
                  "source_image": f"fixture-{lb}-image-v1", "source_image_sha256": "c" * 64,
                  "profile": PROFILE_OF[lb] if compat else "",
                  "profile_sha256": H(self.profiles_raw) if compat else "",
                  "execution": "native" if self.native else "emulated"}
            write(os.path.join(d, "run.json"), json.dumps(rj, indent=2) + "\n")
            with open(os.path.join(self.evidence, "INDEX.tsv"), "a") as f:
                f.write(f"2026-01-01T0{i}:06:00Z\t{rid}\t{lb}\t{verdict}\t0\t{H(raw_b)}\n")

    def _collect(self, rid, write_verdict=False):
        env = clean_env(SINTER_RC_COMMIT=self.rc, SINTER_EXP_ART=self.art_sha, SINTER_EXP_VER=f"sinter {VERSION}",
                        SINTER_ACCEPTANCE_SCOPE=self.scope)
        if self.required != LABELS:
            env["SINTER_P5_TARGETS"] = ",".join(self.required)
        p = run([sys.executable, "-I", os.path.join(self.repo, "release/acceptance-harness/collect-evidence.py"),
                 self.evidence] + (["--owner-exceptions", self.decision_path] if self.not_run else [])
                + (["--write-verdict"] if write_verdict else []), env=env)
        assert p.returncode == 0, p.stderr
        d = os.path.join(self.root, "collector-runs", rid)
        write(os.path.join(d, "collect.txt"), p.stdout)
        shutil.copyfile(os.path.join(self.evidence, "summary.txt"), os.path.join(d, "summary.txt"))
        if write_verdict:
            shutil.copyfile(os.path.join(self.evidence, "VERDICT.txt"), os.path.join(d, "VERDICT.txt"))
        return d

    def _assets(self):
        stem = f"sinter-v{VERSION}-acceptance-evidence"
        hdir = os.path.join(self.repo, "release/acceptance-harness")
        files, prov_files = {}, []
        for n in sorted(RECORD):
            b = read(os.path.join(hdir, n), "rb")
            e = {"name": n, "runtime_sha256": H(b), "source_path": f"release/acceptance-harness/{n}"}
            if n in tvas.NOT_RUN:
                e.update(bundle_form="not-included", bundle_path=None)
            else:
                e.update(bundle_form="verbatim", bundle_path=f"harness/{n}")
                files[f"harness/{n}"] = b
            prov_files.append(e)
        p = run([sys.executable, MAKE, "--collector-fragment", "--evidence", self.evidence,
                 "--collector", os.path.join(hdir, "collect-evidence.py"),
                 *sum((["--collector-run", d] for d in self.collector_runs), [])])
        assert p.returncode == 0, p.stderr
        prov = {"schema": "sinter-harness-provenance/1", "source_commit": self.rc,
                "runtime_record": {"sha256": H(self.runtime_record)}, "files": prov_files,
                "post_acceptance_collector": json.loads(p.stdout)}
        files["harness/PROVENANCE.json"] = (json.dumps(prov, indent=2) + "\n").encode()
        if self.not_run:
            files["owner/owner-exceptions.json"] = self.decision
        rep = self.scope == "representative"
        psha = H(self.profiles_raw)
        targets = []
        env = clean_env(**tvas.SANITIZE_ENV)
        for lb in self.ran():
            rdir = os.path.join(self.evidence, "runs", f"fixture-run-{lb}")
            out = os.path.join(self.root, "logs", f"{lb}.log")
            os.makedirs(os.path.dirname(out), exist_ok=True)
            p = run([sys.executable, "-I", os.path.join(hdir, "sanitize.py"), lb, os.path.join(rdir, "raw.log"), out],
                    env=env)
            assert p.returncode == 0, p.stderr
            files[f"logs/{lb}.log"] = read(out, "rb")
            rj = json.loads(read(os.path.join(rdir, "run.json")))
            lines = read(os.path.join(rdir, "raw.log")).splitlines()
            nr = len([x for x in lines if x.startswith("== check ") and " NOT_RUN " in x])
            n = len([x for x in lines if x.startswith("== check ")])
            compat = self.level(lb) == "compat"
            t = {"label": lb, "os_name": OS[lb][0], "os_version": OS[lb][1], "arch": "x86_64",
                 "image": rj["source_image"], "started_at": rj["started_at"], "finished_at": rj["finished_at"],
                 "artifact_sha256": self.art_sha, "executable_sha256": EXE, "version_output": f"sinter {VERSION}",
                 "checks": {"total": n, "passed": n - nr, "failed": 0, "skipped": 0, "not_applicable": 0},
                 "verdict": "PASS_PROFILE" if compat else "PASS",
                 "environment": {"execution": "native", "driver": "ssh"} if self.native
                 else {"execution": "emulated", "driver": "lima-qemu"},
                 "log": {"path": f"logs/{lb}.log", "sha256": H(files[f"logs/{lb}.log"])}}
            if rep:
                t["checks"]["not_run"] = nr
                t["level"] = self.level(lb)
                if compat:
                    t["profile"] = {"name": PROFILE_OF[lb], "version": self.profiles["version"], "sha256": psha}
            targets.append(t)
        files["validation/linux-gate.log"] = b"== step root-test start\n== step root-test rc=0 end\n"
        man = {"schema": "sinter-acceptance-manifest/2", "acceptance_scope": self.scope,
               "required_targets": list(self.required),
               "candidate": {"version": VERSION, "tag": f"v{VERSION}", "source_commit": self.rc,
                             "artifact": {"filename": os.path.basename(self.artifact), "sha256": self.art_sha,
                                          "size_bytes": os.path.getsize(self.artifact)},
                             "executable_sha256": EXE},
               "harness": {"name": "fixture", "version": self.rc,
                           "files": [{"path": p, "sha256": H(b)} for p, b in sorted(files.items())
                                     if p.startswith("harness/")]},
               "run": {"started_at": "2026-01-01T00:00:00Z", "finished_at": "2026-01-01T08:00:00Z"},
               "targets": targets, "verdict": "GO", "evidence_bundle": f"{stem}.tar.gz"}
        if self.required != LABELS:
            man["not_required_targets"] = [{"label": lb, "reason": NOT_REQUIRED} for lb in LABELS if lb not in self.required]
        if rep:
            man["target_levels"] = dict(LEVELS)
            man["compat_profile"] = {"version": self.profiles["version"], "sha256": psha}
        if self.not_run:
            man["not_run_targets"] = [{"label": lb, "reason": REASON} for lb in self.not_run]
            man["owner_exceptions"] = {"path": "owner/owner-exceptions.json", "sha256": H(self.decision)}
            man["verdict"] = "GO_WITH_OWNER_EXCEPTIONS"
        man_b = (json.dumps(man, indent=2) + "\n").encode()
        self.manifest, self.manifest_bytes = man, man_b
        files["acceptance-manifest.json"] = man_b
        os.makedirs(self.acceptance)
        write(os.path.join(self.acceptance, f"sinter-v{VERSION}-acceptance-manifest.json"), man_b)
        bun = self.tar(stem, files)
        write(os.path.join(self.acceptance, f"{stem}.tar.gz"), bun)
        write(os.path.join(self.acceptance, f"sinter-v{VERSION}-acceptance-SHA256SUMS"),
              f"{H(man_b)}  sinter-v{VERSION}-acceptance-manifest.json\n{H(bun)}  {stem}.tar.gz\n")
        self.bundle_files = files


class Base(unittest.TestCase):
    KW = {}

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory(prefix="approval-set-v4-")
        cls.pristine = RFixture(os.path.join(cls.tmp.name, "pristine"), **cls.KW)
        cls.pristine_set = cls.pristine.set

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def setUp(self):
        self.f = self.pristine
        self.work = tempfile.mkdtemp(prefix="set-", dir=self.tmp.name)
        self.set = os.path.join(self.work, "approval-set")
        shutil.copytree(self.pristine_set, self.set)
        self.f.set = self.set

    def tearDown(self):
        self.f.set = self.pristine_set

    def verify(self, *extra, evidence=False):
        args = [self.set, "--rc-repo", self.f.repo]
        if evidence:
            args += ["--evidence", self.f.evidence, "--artifact", self.f.artifact, "--expect-rc", self.f.rc]
        return run([sys.executable, VERIFY, *args, *extra], env=clean_env(**tvas.SANITIZE_ENV))

    def assertInvalid(self, p, *needles):
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        for n in needles:
            self.assertIn(n, p.stdout + p.stderr)

    def meta(self):
        return self.f.meta()

    def edit_meta(self, change):
        m = self.meta()
        change(m)
        self.f.set_meta(m)
        self.f.relist()

    def edit_manifest(self, change, meta_too=True):
        """Change the manifest (bundle copy, assets) as a forger would; with
        meta_too also keep META acceptance consistent with it."""
        def mutate(files):
            man = json.loads(files["acceptance-manifest.json"])
            change(man)
            files["acceptance-manifest.json"] = (json.dumps(man, indent=2) + "\n").encode()
        self.f.rebuild_bundle(mutate)
        if meta_too:
            vas = load(VERIFY, "vas_fixture")
            man = json.loads(read(os.path.join(self.set, "acceptance", f"sinter-v{VERSION}-acceptance-manifest.json")))
            m = self.meta()
            m["acceptance"] = vas.expected_acceptance(man, vas.manifest_not_run(man, man["required_targets"])
                                                      if man.get("not_run_targets") else {})
            self.f.set_meta(m)
        self.f.relist()

    def edit_last_run(self, old, new):
        r = os.path.join(self.set, "collector-record/runs/01")
        for n in ("collect.txt", "summary.txt"):
            write(os.path.join(r, n), read(os.path.join(r, n)).replace(old, new))
        self.f.rewrite_record()
        self.f.relist()


class TierRGo(Base):
    def test_make_refuses_a_set_without_the_tier_decision_before_the_build(self):
        """v1.22.0 (V117-L21, repeated in v1.21.0): no approval set unless the tier record and the Owner's
        approval of it came before the builder start (release/tier_order.py verify)."""
        f = self.f
        keep = (f.tier_record, f.tier_approval, f.build_start)
        appr = json.loads(read(f.tier_approval))
        start = json.loads(read(f.build_start))

        def alt(name, doc):
            path = os.path.join(self.work, name)
            write(path, json.dumps(doc, indent=2, sort_keys=True) + "\n")
            return path

        late_appr = alt("late-approval.json", dict(appr, approved_at="2025-12-31T23:00:00Z"))
        late_start = dict(start, tier_approval_sha256=H(read(late_appr, "rb")))
        cases = {
            "no tier record": (os.path.join(self.work, "none.json"), f.tier_approval, f.build_start),
            "no Owner approval": (f.tier_record, os.path.join(self.work, "none.json"), f.build_start),
            "approved after the build start": (f.tier_record, late_appr, alt("start-late-appr.json", late_start)),
            "recorded after the build start": (f.tier_record, f.tier_approval,
                                               alt("start-early.json", dict(start, started_at="2025-12-31T19:00:00Z"))),
            "build start of another commit": (f.tier_record, f.tier_approval,
                                              alt("start-other.json", dict(start, rc_commit="1" * 40))),
            "lower tier approved than accepted": None,
        }
        try:
            for name, files in cases.items():
                with self.subTest(name):
                    if files is None:   # the approved tier is F, the acceptance only R: a tier is never lowered
                        rec = json.loads(read(keep[0]))
                        rec.update(tier="F", acceptance_scope="full")
                        r = alt("tier-f.json", rec)
                        a = alt("appr-f.json", dict(appr, tier="F", acceptance_scope="full", tier_record_sha256=H(read(r, "rb"))))
                        files = (r, a, alt("start-f.json", dict(start, tier="F", acceptance_scope="full",
                                                                tier_record_sha256=H(read(r, "rb")),
                                                                tier_approval_sha256=H(read(a, "rb")))))
                    f.tier_record, f.tier_approval, f.build_start = files
                    out = os.path.join(self.work, "refused-" + name.replace(" ", "-"))
                    p = f.make(out)
                    self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
                    self.assertIn("tier decision order refused", p.stderr)
                    self.assertFalse(os.path.exists(out))
        finally:
            f.tier_record, f.tier_approval, f.build_start = keep
        # the same files in the right order: the set is made, with the digest of the fixture's own set
        out = os.path.join(self.work, "again")
        p = f.make(out)
        self.assertEqual((p.returncode, p.stdout.strip()), (0, f.digest), p.stderr)

    def test_tier_r_set_is_v4_pending_and_shows_levels_and_environment(self):
        p = self.verify(evidence=True)
        self.assertEqual(p.returncode, 3, p.stdout + p.stderr)
        self.assertNotIn("FAIL", p.stderr)
        self.assertIn("RESULT: PENDING_OWNER_APPROVAL (set valid", p.stdout)
        self.assertNotIn("WITH_EXCEPTIONS", p.stdout)
        for line in (# the shipped profile: version 6 (v1.23.0; version 5 was v1.22.0 Phase 2-D-R1; version 4 was DNF NAME.ARCH, version 3 was the OD-P2B-2 kit revision)
                     f"ACCEPTANCE scope=representative verdict=GO compat_profile=6 {H(self.f.profiles_raw)}",
                     "TARGET alma9 level=compat profile=compat-alma verdict=PASS_PROFILE execution=emulated driver=lima-qemu",
                     "TARGET rocky9 level=full profile=- verdict=PASS execution=emulated driver=lima-qemu",
                     "G run 01 (last): one row per label that ran, PASS or (compat level) PASS_PROFILE",
                     "X META acceptance == the manifest's", "X the bundled harness/compat-profiles.json ==",
                     "M rhel10: recorded run and manifest PASS_PROFILE with the pinned profile",
                     "M ubuntu2604: environment.execution == the raw log's platform observation",
                     "I collector reproduces the last run's output"):
            self.assertIn(line, p.stdout)
        m = self.meta()
        self.assertEqual(m["schema"], "sinter-approval-set/4")
        self.assertEqual(m["acceptance"]["scope"], "representative")
        self.assertEqual(m["acceptance"]["target_levels"], LEVELS)
        self.assertIsNone(m["acceptance"]["owner_exceptions"])
        self.assertFalse(os.path.exists(os.path.join(self.set, "owner-exceptions")))

    def test_only_the_approved_digest_is_go_and_no_exceptions_ack_is_accepted(self):
        p = self.verify("--approved-digest", self.f.digest)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("MATCHES THE OWNER-APPROVED DIGEST (release GO", p.stdout)
        self.assertInvalid(self.verify("--approved-digest", self.f.digest, "--approved-owner-exceptions-sha256", "1" * 64),
                           "the set records no Owner exceptions decision")

    def test_scope_mismatch_between_manifest_and_set(self):
        self.edit_meta(lambda m: m["acceptance"].update(scope="full"))
        self.assertInvalid(self.verify(), "FAIL X META acceptance == the manifest's")
        self.setUp()
        # a manifest relabelled full scope, META consistent: the collector ran Tier R
        def to_full(man):
            man["acceptance_scope"] = "full"
        self.edit_manifest(to_full)
        p = self.verify()
        self.assertInvalid(p, "FAIL X run 01 (last): collector scope == manifest acceptance_scope")

    def test_profile_digest_mismatch(self):
        self.edit_meta(lambda m: m["acceptance"]["compat_profile"].update(sha256="0" * 64))
        self.assertInvalid(self.verify(), "FAIL X META acceptance == the manifest's")
        self.setUp()
        self.edit_manifest(lambda man: man["compat_profile"].update(sha256="0" * 64))
        self.assertInvalid(self.verify(), "FAIL X compat_profile (version, SHA-256) == the bundled")
        self.setUp()
        self.edit_manifest(lambda man: man["target_levels"].update(rocky9="compat"))
        self.assertInvalid(self.verify(), "FAIL X target_levels are the Tier R matrix")

    def test_profile_at_rc_must_be_the_bundled_one(self):
        repo = os.path.join(self.work, "repo")
        shutil.copytree(self.f.repo, repo)
        g = ["git", "-C", repo, "-c", "user.name=fixture", "-c", "user.email=fixture@example.invalid"]
        write(os.path.join(repo, "release/acceptance-harness/compat-profiles.json"),
              read(os.path.join(repo, "release/acceptance-harness/compat-profiles.json")) + " ")
        run(g + ["commit", "-qam", "other profiles"])
        other = run(["git", "-C", repo, "rev-parse", "HEAD"]).stdout.strip()
        # the RC itself is unchanged; a repository whose rc_commit file differs is simulated by
        # pointing the set at the changed commit
        self.edit_meta(lambda m: m.update(rc_commit=other))
        p = run([sys.executable, VERIFY, self.set, "--rc-repo", repo], env=clean_env())
        self.assertInvalid(p, "FAIL X the bundled harness/compat-profiles.json == release/acceptance-harness/compat-profiles.json at rc_commit")

    def test_emulated_evidence_presented_as_native(self):
        def native(man):
            for t in man["targets"]:
                t["environment"] = {"execution": "native", "driver": "ssh"}
        self.edit_manifest(native)
        p = self.verify(evidence=True)
        self.assertInvalid(p, "FAIL X run 01 (last): collector environment (native/emulated per label) == manifest environment",
                           "FAIL M rocky9: environment.execution == the raw log's platform observation")

    def test_a_v3_set_never_carries_tier_r(self):
        self.edit_meta(lambda m: (m.update(schema="sinter-approval-set/3"), m.pop("acceptance")))
        self.assertInvalid(self.verify(), "FAIL X a Tier R or Owner exceptions acceptance needs a sinter-approval-set/4")
        self.setUp()
        self.edit_meta(lambda m: m.pop("acceptance"))
        self.assertInvalid(self.verify(), "META acceptance missing")

    def test_make_needs_the_docs_commit_and_a_profile_row_is_not_a_pass(self):
        out = os.path.join(self.work, "nodocs")
        p = self.f.make(out, docs=False)
        self.assertNotEqual(p.returncode, 0)
        self.assertIn("needs the docs commit D", p.stderr)
        # a PASS_PROFILE row for a full-level label is not counted
        self.edit_last_run("rocky9\tfixture-run-rocky9\tPASS\tPASS", "rocky9\tfixture-run-rocky9\tPASS_PROFILE\tPASS_PROFILE")
        self.assertInvalid(self.verify(), "FAIL G run 01 (last): one row per label that ran")

    def test_checker_must_say_go(self):
        stub = os.path.join(self.work, "checker.py")
        args = ("--checker", stub, "--artifact", self.f.artifact)
        write(stub, "import sys\nprint('OK m (verdict GO_WITH_OWNER_EXCEPTIONS; NOT-RUN under the Owner decision: x)')\n"
                    "sys.exit(3)\n")
        self.assertInvalid(self.verify(*args), "FAIL J official checker full mode")
        write(stub, "print('OK m (verdict GO)')\n")
        self.assertEqual(self.verify(*args).returncode, 3)

    def test_tables_agree_with_the_checker(self):
        vas, mas, chk = load(VERIFY, "vas_t"), load(MAKE, "mas_t"), load(CHECKER, "chk_t")
        self.assertEqual(vas.REPRESENTATIVE_LEVELS, chk.REPRESENTATIVE_LEVELS)
        self.assertEqual(vas.COMPAT_PROFILE_OF, chk.COMPAT_PROFILE_OF)
        self.assertEqual(vas.OWNER_EXCEPTIONS_STATEMENT, chk.OWNER_EXCEPTIONS_STATEMENT)
        self.assertEqual(vas.OWNER_EXCEPTIONS_PATH, chk.OWNER_EXCEPTIONS_PATH)
        self.assertEqual(vas.VERDICT_EXCEPTIONS, chk.VERDICT_EXCEPTIONS)
        self.assertEqual(mas.OWNER_EXCEPTIONS_MEMBER, vas.OWNER_EXCEPTIONS_MEMBER)
        man = self.f.manifest
        self.assertEqual(mas.acceptance_record(man, {}), vas.expected_acceptance(man, {}))


class TierRWithExceptions(Base):
    KW = {"not_run": ("rhel9", "rhel10")}

    def ack(self):
        return H(self.f.decision)

    def test_pending_with_exceptions_never_plain_pending_or_go(self):
        p = self.verify(evidence=True)
        self.assertEqual(p.returncode, 3, p.stdout + p.stderr)
        self.assertNotIn("FAIL", p.stderr)
        self.assertIn(f"RESULT: PENDING_OWNER_APPROVAL_WITH_EXCEPTIONS (set valid; NOT-RUN under the Owner decision "
                      f"{self.ack()}: rhel10, rhel9;", p.stdout)
        for line in ("ACCEPTANCE scope=representative verdict=GO_WITH_OWNER_EXCEPTIONS",
                     f"NOT-RUN rhel9 (never PASS) reason: {REASON}", f"OWNER_EXCEPTIONS_SHA256 {self.ack()}",
                     "X owner-exceptions/owner-exceptions.json == the bundled owner/owner-exceptions.json",
                     "X Owner exceptions decision names exactly the manifest's NOT-RUN targets and reasons",
                     "X run 01 (last): the collector was given exactly this Owner exceptions decision",
                     "G run 01 (last): PENDING_OWNER_APPROVAL_WITH_EXCEPTIONS in collect.txt",
                     "C manifest targets are exactly the required labels that ran",
                     "I collector reproduces the last run's output"):
            self.assertIn(line, p.stdout)
        self.assertNotIn("TARGET rhel9", p.stdout)
        m = self.meta()
        self.assertEqual(m["schema"], "sinter-approval-set/4")
        self.assertEqual(m["acceptance"]["owner_exceptions"],
                         {"member": "owner-exceptions/owner-exceptions.json", "sha256": self.ack()})
        self.assertEqual(read(os.path.join(self.set, "owner-exceptions/owner-exceptions.json"), "rb"), self.f.decision)

    def test_approval_must_name_the_decision(self):
        p = self.verify("--approved-digest", self.f.digest)
        self.assertInvalid(p, "an approval covers it only when it names the decision")
        self.assertInvalid(self.verify("--approved-digest", self.f.digest, "--approved-owner-exceptions-sha256", "1" * 64),
                           "approved Owner exceptions decision")
        p = self.verify("--approved-digest", self.f.digest, "--approved-owner-exceptions-sha256", self.ack())
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("MATCHES THE OWNER-APPROVED DIGEST AND OWNER EXCEPTIONS DECISION (GO_WITH_OWNER_EXCEPTIONS, "
                      "never GO; NOT-RUN: rhel10, rhel9", p.stdout)
        self.assertNotIn("(release GO", p.stdout)

    def test_decision_changed_after_approval(self):
        path = os.path.join(self.set, "owner-exceptions/owner-exceptions.json")
        changed = self.f.decision.replace(REASON.encode(), b"not needed")
        write(path, changed)
        self.f.relist()
        p = self.verify("--approved-digest", self.f.digest, "--approved-owner-exceptions-sha256", self.ack())
        self.assertInvalid(p, "FAIL X owner-exceptions/owner-exceptions.json == the bundled owner/owner-exceptions.json",
                           "FAIL X Owner exceptions decision SHA-256 == manifest owner_exceptions")
        # the approval named the old decision: a consistent new one is still not covered
        p = self.verify("--approved-digest", self.f.digest, "--approved-owner-exceptions-sha256", H(changed))
        self.assertEqual(p.returncode, 1)

    def test_decision_missing_from_the_set(self):
        shutil.rmtree(os.path.join(self.set, "owner-exceptions"))
        self.f.relist()
        self.assertInvalid(self.verify(), "missing=['owner-exceptions/owner-exceptions.json']")
        self.setUp()
        # and META that hides the decision (the member then is extra)
        self.edit_meta(lambda m: m["acceptance"].update(owner_exceptions=None))
        self.assertInvalid(self.verify(), "extra=['owner-exceptions/owner-exceptions.json']")

    def test_verdict_mislabelled_go(self):
        self.edit_meta(lambda m: m["acceptance"].update(verdict="GO"))
        self.assertInvalid(self.verify(), "FAIL X META acceptance == the manifest's")
        self.setUp()
        self.edit_manifest(lambda man: man.update(verdict="GO"))
        self.assertInvalid(self.verify(), "FAIL C manifest verdict is GO_WITH_OWNER_EXCEPTIONS")
        self.setUp()
        self.edit_last_run("overall verdict: PENDING_OWNER_APPROVAL_WITH_EXCEPTIONS", "overall verdict: PENDING_OWNER_APPROVAL")
        write(os.path.join(self.set, "collector-record/runs/01/VERDICT.txt"), "PENDING_OWNER_APPROVAL\n")
        m = self.meta()
        m["collector"]["runs"][0]["verdict"] = "PENDING_OWNER_APPROVAL"
        self.f.set_meta(m)
        self.f.edit_provenance(lambda prov: prov["post_acceptance_collector"]["results"][0].update(
            result="PENDING_OWNER_APPROVAL"))
        self.f.rewrite_record()
        self.f.relist()
        self.assertInvalid(self.verify(), "FAIL G run 01 (last): PENDING_OWNER_APPROVAL_WITH_EXCEPTIONS")

    def test_not_run_target_dropped_from_the_manifest(self):
        # hiding the exceptions (manifest without them, META consistent) is a set for another acceptance
        def hide(man):
            man.pop("not_run_targets")
            man.pop("owner_exceptions")
            man["verdict"] = "GO"
        self.edit_manifest(hide)
        self.assertInvalid(self.verify(), "extra=['owner-exceptions/owner-exceptions.json']")
        # with the member removed as well, the collector record still names the decision
        shutil.rmtree(os.path.join(self.set, "owner-exceptions"))
        self.f.relist()
        self.assertInvalid(self.verify(), "FAIL X run 01 (last): no Owner exceptions decision was given to the collector",
                           "FAIL C manifest has exactly the eight target labels")

    def test_checker_must_exit_3_with_the_distinct_verdict(self):
        stub = os.path.join(self.work, "checker.py")
        args = ("--checker", stub, "--artifact", self.f.artifact)
        write(stub, "print('OK m (verdict GO)')\n")
        self.assertInvalid(self.verify(*args), "FAIL J official checker full mode (exit 3, verdict GO_WITH_OWNER_EXCEPTIONS)")
        write(stub, "import sys\nif sys.argv[sys.argv.index('--owner-exceptions-sha256') + 1] != %r: sys.exit(1)\n"
                    "print('OK m (verdict GO_WITH_OWNER_EXCEPTIONS; NOT-RUN under the Owner decision: rhel10, rhel9)')\n"
                    "sys.exit(3)\n" % self.ack())
        self.assertEqual(self.verify(*args).returncode, 3)

    def test_make_refuses_a_decision_the_collector_was_not_given(self):
        runs = self.f.collector_runs
        alt = os.path.join(self.work, "run-without")
        shutil.copytree(runs[-1], alt)
        write(os.path.join(alt, "collect.txt"), "\n".join(
            ln for ln in read(os.path.join(alt, "collect.txt")).splitlines() if not ln.startswith("owner exceptions: ")) + "\n")
        self.f.collector_runs = [alt]
        try:
            p = self.f.make(os.path.join(self.work, "refused"))
        finally:
            self.f.collector_runs = runs
        self.assertNotEqual(p.returncode, 0)
        self.assertIn("was not given this Owner exceptions decision", p.stderr)
        self.assertFalse(os.path.exists(os.path.join(self.work, "refused")))


class TierFWithExceptions(Base):
    KW = {"scope": "full", "not_run": ("rhel10",), "native": True}

    def test_tier_f_with_exceptions_is_v4_and_never_plain(self):
        p = self.verify(evidence=True)
        self.assertEqual(p.returncode, 3, p.stdout + p.stderr)
        self.assertNotIn("FAIL", p.stderr)
        self.assertIn("RESULT: PENDING_OWNER_APPROVAL_WITH_EXCEPTIONS", p.stdout)
        self.assertIn("TARGET rhel9 level=full profile=- verdict=PASS execution=native driver=ssh", p.stdout)
        m = self.meta()
        self.assertEqual((m["schema"], m["acceptance"]["scope"], m["acceptance"]["target_levels"]),
                         ("sinter-approval-set/4", "full", None))
        p = self.verify("--approved-digest", self.f.digest, "--approved-owner-exceptions-sha256", H(self.f.decision))
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)


class TierFFourTargets(Base):
    """v1.23.0 (Owner ruling 2026-12-25): the standard Tier F targets."""
    KW = {"scope": "full", "native": True, "required": FOUR}

    def test_four_targets_are_a_plain_go_set_that_names_the_not_run_targets(self):
        p = self.verify(evidence=True)
        self.assertEqual(p.returncode, 3, p.stdout + p.stderr)
        self.assertNotIn("FAIL", p.stderr)
        self.assertEqual(self.meta()["schema"], "sinter-approval-set/3")
        self.assertIn("not required (NOT-RUN, never PASS): rhel9, rhel10, alma9, alma10",
                      read(os.path.join(self.set, "collector-record/runs/01/collect.txt")))
        p = self.verify("--approved-digest", self.f.digest)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)

    def test_a_dropped_standard_target_or_a_hidden_not_run_target_is_refused(self):
        self.edit_manifest(lambda m: m.update(required_targets=FOUR[:3]), meta_too=False)
        self.assertInvalid(self.verify(), "must require at least ubuntu2404, ubuntu2604, rocky9, rocky10")
        self.setUp()
        self.edit_manifest(lambda m: m.pop("not_required_targets"), meta_too=False)
        self.assertInvalid(self.verify(), "not_required_targets must name exactly")

    def test_make_refuses_a_manifest_without_an_approved_added_target(self):
        f, keep = self.f, (self.f.tier_record, self.f.tier_approval, self.f.build_start)
        f.root, root, f.required = self.work, f.root, FOUR + ["rhel9"]  # the Owner approved one more target
        try:
            f._tier_order()
            p = f.make(os.path.join(self.work, "refused"))
        finally:
            f.root, f.required = root, list(FOUR)
            f.tier_record, f.tier_approval, f.build_start = keep
        self.assertNotEqual(p.returncode, 0)
        self.assertIn("does not require these approved targets: rhel9", p.stderr)


class OldSetsUnchanged(unittest.TestCase):
    def test_v2_tier_f_set_still_verifies_and_refuses_v4_options(self):
        with tempfile.TemporaryDirectory(prefix="approval-set-v2-") as t:
            f = tvas.Fixture(t)
            p = tvas.verify(f.set, "--rc-repo", f.repo, "--evidence", f.evidence, "--artifact", f.artifact,
                            env=clean_env(**tvas.SANITIZE_ENV))
            self.assertEqual(p.returncode, 3, p.stdout + p.stderr)
            self.assertNotIn("ACCEPTANCE ", p.stdout)
            self.assertEqual(tvas.verify(f.set, "--approved-digest", f.digest).returncode, 0)
            self.assertEqual(json.loads(read(os.path.join(f.set, "APPROVAL-SET-META.json")))["schema"],
                             "sinter-approval-set/2")
            p = tvas.verify(f.set, "--approved-digest", f.digest, "--approved-owner-exceptions-sha256", "1" * 64)
            self.assertEqual(p.returncode, 1)
            # a /4 schema on a /1 manifest is refused
            m = json.loads(read(os.path.join(f.set, "APPROVAL-SET-META.json")))
            m.update(schema="sinter-approval-set/4", docs_commit="1" * 40, docs_tree="2" * 40,
                     acceptance={"owner_exceptions": None})
            f.set_meta(m)
            write(os.path.join(f.set, "docs-commit/D.patch"), "x\n")
            f.relist()
            p = tvas.verify(f.set, "--rc-repo", f.repo)
            self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
            self.assertIn("X a sinter-approval-set/4 needs a sinter-acceptance-manifest/2", p.stderr)


if __name__ == "__main__":
    unittest.main()
