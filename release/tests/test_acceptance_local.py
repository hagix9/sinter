"""v1.17.0 local acceptance path: compatibility profiles, the strict verifier's
profile mode, per-check result classes, host-key pinning, the generic SSH driver
and the Lima driver — all against stand-ins (fake ssh, limactl, diskutil,
ssh-keyscan). No VM, no network; every identifier is synthetic.

Run: python3 -m unittest discover -s release/tests
"""
import datetime
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import textwrap
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
REL = os.path.dirname(HERE)
HARNESS = os.path.join(REL, "acceptance-harness")
TARGET = os.path.join(HARNESS, "acceptance-target.sh")
IDS_PATH = os.path.join(HARNESS, "expected-check-ids.txt")
PROFILES = os.path.join(HARNESS, "compat-profiles.json")
VERDICT = os.path.join(HARNESS, "raw-verdict.py")
CLASSIFY = os.path.join(HARNESS, "classify-results.py")
PIN = os.path.join(HARNESS, "hostkey-pin.py")
SSH_DRIVER = os.path.join(HARNESS, "run-target-ssh.sh")
LIMA_DRIVER = os.path.join(HARNESS, "run-lima-target.sh")
TABLE = os.path.join(HARNESS, "applicability.json")
IDS = [l.strip() for l in open(IDS_PATH) if l.strip()]
RC = "0" * 39 + "2"
EXE = "e" * 64


def rd(p, mode="r"):
    with open(p, mode) as f:
        return f.read()


def wr(p, data, mode=None):
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "wb" if isinstance(data, bytes) else "w") as f:
        f.write(data)
    if mode:
        os.chmod(p, mode)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def now():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def profile_doc():
    return json.loads(rd(PROFILES))


def make_log(label, profile=None, profile_path=PROFILES, drop=(), fail=(), extra_nr=(), na=None, nr_count=None,
             profile_line=None, nr_name=None):
    """A synthetic raw log for <label>; with <profile> the NOT_RUN lines of that profile."""
    doc = json.loads(rd(profile_path))
    nr = []
    if profile:
        for b in doc["profiles"][profile]["not_run_blocks"]:
            nr += doc["blocks"][b]
    body = ["== acceptance start %s label=%s" % (now(), label)]
    if profile:
        p = doc["profiles"][profile]
        body.append(profile_line or "== acceptance profile %s version=%s sha256=%s not_run_blocks=%s"
                    % (profile, doc["version"], sha(rd(profile_path, "rb")), ",".join(p["not_run_blocks"])))
    passed = failed = 0
    for i in IDS:
        if i in drop:
            continue
        if i in nr:
            body.append("== check %s NOT_RUN %s" % (i, nr_name or profile))
        elif i in fail:
            body.append("== check %s FAIL" % i); failed += 1
        else:
            body.append("== check %s ok" % i); passed += 1
    for i in extra_nr:
        body.append("== check %s NOT_RUN %s" % (i, profile))
    end = "== acceptance end %s passed=%d failed=%d skipped=0 not_applicable=0" % (now(), passed, failed)
    if profile:
        end += " not_run=%d" % (len(nr) + len(extra_nr) if nr_count is None else nr_count)
    body.append(end)
    return "\n".join(body) + "\n"


def verdict(log_text, *extra, acc_rc="0"):
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "raw.log"); wr(p, log_text)
        r = subprocess.run([sys.executable, VERDICT, p, IDS_PATH, "", acc_rc] + list(extra),
                           capture_output=True, text=True)
        return r.stdout.strip(), r.returncode


# ============================================================================ profiles
class CompatibilityProfiles(unittest.TestCase):
    def gates(self):
        t = rd(TARGET)
        out = {}
        for m in re.finditer(r"^if acc_run (\S+); then\n(.*?)^fi # acc_run \1\n", t, re.S | re.M):
            found = []
            for c in re.findall(r"check ([A-Za-z0-9_-]+) (?:ok|FAIL)", m.group(2)):
                if c not in found:
                    found.append(c)
            out[m.group(1)] = found
        return out, t

    def test_profile_blocks_are_exactly_the_gated_blocks_of_the_harness(self):
        gates, t = self.gates()
        self.assertEqual(len(re.findall(r"^if acc_run ", t, re.M)), len(gates))
        self.assertEqual(len(re.findall(r"^fi # acc_run ", t, re.M)), len(gates))
        self.assertEqual(profile_doc()["blocks"], gates)

    def test_counts_45_and_48_of_the_design_plus_the_v117_package_and_batch_checks(self):
        doc = profile_doc()
        self.assertEqual(doc["schema"], "sinter-acceptance-profiles/1")
        # profile version 4 (v1.22.0 DNF NAME.ARCH): the block v122-dnf-multiarch runs there, 52 -> 55 and 55 -> 58;
        # version 5 (Phase 2-D-R1): + the 13 checks of the v122-kb-* sections and the 22 of five more blocks, 55 -> 90 and 58 -> 93;
        # version 6 (v1.23.0): + the 4 v123-* checks, 90 -> 94 and 93 -> 97
        for name, n, labels in (("compat-alma", 94, ["alma9", "alma10"]), ("compat-rhel", 97, ["rhel9", "rhel10"])):
            p = doc["profiles"][name]
            nr = [c for b in p["not_run_blocks"] for c in doc["blocks"][b]]
            self.assertEqual(p["labels"], labels)
            self.assertEqual(len(p["run_checks"]), n)
            self.assertEqual(sorted(p["run_checks"]), sorted(set(IDS) - set(nr)))
            self.assertEqual(len(nr) + n, 158)   # v1.22.0 OD-P2B-2: 112 - 3 + 7; DNF NAME.ARCH: + 3; v122-kb-*: + 13; W, T, L, side effects, target dependency: + 22; v1.23.0: + 4

    def test_rhel_keeps_tuned_alma_does_not(self):
        doc = profile_doc()
        self.assertIn("v116-tuned", doc["profiles"]["compat-alma"]["not_run_blocks"])
        self.assertNotIn("v116-tuned", doc["profiles"]["compat-rhel"]["not_run_blocks"])
        for p in doc["profiles"].values():
            # groups A-I of the design stay: integrity, package path, DNF, PGDG, firewalld, residue
            for c in ("artifact-arch", "platform-detect", "package-install-apply", "package-progress-plain", "v116-dnf-module",
                      "v116-pg-apply", "fw03-reload", "risk-approved-apply", "no-residue", "v116-no-residue", "discover-roundtrip"):
                self.assertIn(c, p["run_checks"])

    def test_every_section_with_a_gate_has_its_stand_in_fallback(self):
        t = rd(TARGET)
        for sec in ("progress-checks", "plugin-checks", "v1150-checks", "v1160-checks"):
            body = re.search(r"^# BEGIN %s\n(.*?)^# END %s\n" % (sec, sec), t, re.S | re.M).group(1)
            self.assertIn("command -v acc_run > /dev/null 2>&1 || acc_run() { return 0; }", body, sec)

    def test_without_a_profile_every_block_runs(self):
        t = rd(TARGET)
        fn = re.search(r"^acc_run\(\) \{.*?^\}\n", t, re.S | re.M).group(0)
        for skip, block, want in (("", "plugin", "RUN"), ("plugin core-common", "plugin", "SKIPPED"), ("plugin", "v116-tuned", "RUN")):
            with tempfile.TemporaryDirectory() as d:
                wr(os.path.join(d, "profile-blocks.txt"), "plugin plugin-install\nplugin plugin-remove\n")
                s = 'NR=0; ACC_SKIP="%s"; ACC_PROFILE=compat-x; WORK="%s"\n%s\nif acc_run %s; then echo RUN; else echo SKIPPED; fi; echo NR=$NR\n' % (skip, d, fn, block)
                out = subprocess.run(["bash", "-c", s], capture_output=True, text=True).stdout
                self.assertIn(want, out)
                if want == "SKIPPED":
                    self.assertIn("== check plugin-install NOT_RUN compat-x\n== check plugin-remove NOT_RUN compat-x", out)
                    self.assertIn("NR=2", out)
                else:
                    self.assertIn("NR=0", out)

    def test_expected_architecture_follows_the_artifact_name(self):
        t = rd(TARGET)
        case = re.search(r'^case "\$\(basename "\$TARBALL"\)" in\n.*?^esac\n', t, re.S | re.M).group(0)
        art = re.search(r'^if \[ -n "\$EXP_FILE" \].*?\n.*?fi\n', t, re.M).group(0)
        for name, file_out, want in (
                ("sinter-v1.2.3-linux-x86_64.tar.gz", "ELF 64-bit LSB pie executable, x86-64, version 1", "ok"),
                ("sinter-v1.2.3-linux-x86_64.tar.gz", "ELF 64-bit LSB pie executable, ARM aarch64, version 1", "FAIL"),
                ("sinter-v1.2.3-linux-aarch64.tar.gz", "ELF 64-bit LSB pie executable, ARM aarch64, version 1", "ok"),
                ("sinter-v1.2.3-linux-aarch64.tar.gz", "ELF 64-bit LSB pie executable, x86-64, version 1", "FAIL"),
                ("sinter-v1.2.3-linux-riscv64.tar.gz", "ELF 64-bit LSB pie executable, x86-64, version 1", "FAIL")):
            s = ('check() { echo "== check $1 $2"; }\nTARBALL=/tmp/%s; FILE_OBS="%s"\n%s%s' % (name, file_out, case, art))
            out = subprocess.run(["bash", "-c", s], capture_output=True, text=True).stdout
            self.assertIn("== check artifact-arch %s" % want, out, (name, file_out))
        self.assertIn('if [ "$ARCH" = "$EXP_ARCH" ]; then check os-arch ok', t)

    def test_the_check_ids_are_derived_from_the_harness(self):
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "ids.txt")
            subprocess.run(["bash", os.path.join(HARNESS, "derive-expected-checks.sh"), TARGET, out], capture_output=True, check=True)
            self.assertEqual(rd(out), rd(IDS_PATH))
        self.assertEqual(len(IDS), 158)   # v1.22.0 OD-P2B-2 kit revision: 112 - 3 + 7; DNF NAME.ARCH: + 3; v122-kb-*: + 13; W, T, L, side effects, target dependency: + 22; v1.23.0: + 4


class ProfileBlocksKeepTheirPrerequisites(unittest.TestCase):
    """The v1.16.0 section with the compatibility blocks skipped, against the v1.16.0 stand-in host: every check
    that still runs passes, nothing is left behind, no unset variable stops the section."""

    def test_v116_section_under_each_profile(self):
        sys.path.insert(0, HERE)
        import test_acceptance_v1160 as t116
        doc = profile_doc()
        orig = t116.section
        for name, label in (("compat-alma", "alma9"), ("compat-rhel", "rhel9"), ("compat-alma", "alma10")):
            skip = doc["profiles"][name]["not_run_blocks"]
            gate = 'acc_run() { case " %s " in *" $1 "*) echo "== skipped-block $1"; return 1 ;; esac; return 0; }\n' % " ".join(skip)
            t116.section = lambda n="v1160-checks", g=gate: g + orig(n)
            try:
                r = t116.run_section(label)
            finally:
                t116.section = orig
            with self.subTest(profile=name, label=label):
                nr = {c for b in skip for c in doc["blocks"][b]}
                # the v1160-checks section: v116-* and the v122-* ids of the v1.22.0 kit revision (OD-P2B-2)
                # (not the v122-dnf-arch-qualified* checks of the v122-multiarch-checks section, nor those of the v122-kb-* sections or of the groups of test_acceptance_v122_kita.py)
                v116 = [c for c in IDS if c.startswith(("v116-", "v122-")) and c not in t116.MULTIARCH + t116.V122KB and not c.startswith(t116.KITA)]
                na = {c for c, _ in r.na}
                self.assertEqual(r.bad, [], r.out)
                self.assertEqual(sorted(r.ok), sorted(set(v116) - nr - na), r.out)
                self.assertEqual(r.root_left, [], r.out)
                self.assertIn("v116-no-residue", r.ok)


# ============================================================================ raw verdict
class ProfileVerdict(unittest.TestCase):
    def test_full_log_is_still_pass(self):
        self.assertEqual(verdict(make_log("rocky9"), TABLE, "rocky9"), ("PASS", 0))

    def test_profile_log_is_pass_profile_never_pass(self):
        for name, label in (("compat-alma", "alma9"), ("compat-alma", "alma10"), ("compat-rhel", "rhel9")):
            with self.subTest(label=label):
                v, rc = verdict(make_log(label, name), TABLE, label, PROFILES, name)
                self.assertEqual((v, rc), ("PASS_PROFILE", 0))

    def test_profile_log_without_profile_arguments_is_not_pass(self):
        v, rc = verdict(make_log("alma9", "compat-alma"), TABLE, "alma9")
        self.assertNotIn(v, ("PASS", "PASS_PROFILE")); self.assertEqual(rc, 1)

    def test_profile_line_in_a_full_run_is_refused(self):
        log = make_log("rocky9").replace("label=rocky9\n", "label=rocky9\n== acceptance profile compat-alma version=1 sha256=%s not_run_blocks=x\n" % ("0" * 64))
        self.assertEqual(verdict(log, TABLE, "rocky9")[0], "PROFILE_UNEXPECTED")

    def test_negatives(self):
        doc = profile_doc()
        first_nr = doc["blocks"]["plugin"][0]
        cases = {
            "missing NOT_RUN line": (make_log("alma9", "compat-alma", drop=(first_nr,)), "NOT_RUN_SET_MISMATCH"),
            "extra NOT_RUN line": (make_log("alma9", "compat-alma", drop=("fw03-zone",), extra_nr=("fw03-zone",)), "NOT_RUN_SET_MISMATCH"),
            "NOT_RUN and ok for one check": (make_log("alma9", "compat-alma", extra_nr=("artifact-arch",)), "CHECK_DUPLICATE"),
            "count mismatch": (make_log("alma9", "compat-alma", nr_count=3), "NOT_RUN_COUNT_MISMATCH"),
            "wrong profile digest": (make_log("alma9", "compat-alma", profile_line="== acceptance profile compat-alma version=1 sha256=%s not_run_blocks=x" % ("1" * 64)), "PROFILE_LINE_MISMATCH"),
            "NOT_RUN under another name": (make_log("alma9", "compat-alma", nr_name="compat-rhel"), "NOT_RUN_WRONG_PROFILE"),
            "a FAIL among the run checks": (make_log("alma9", "compat-alma", fail=("fw03-reload",)), "FAIL"),
        }
        for what, (log, want) in cases.items():
            with self.subTest(what):
                v, rc = verdict(log, TABLE, "alma9", PROFILES, "compat-alma")
                self.assertTrue(v.startswith(want), v)
                self.assertEqual(rc, 1)

    def test_label_outside_the_profile_and_unknown_profile(self):
        self.assertEqual(verdict(make_log("rocky9", "compat-alma"), TABLE, "rocky9", PROFILES, "compat-alma")[0], "PROFILE_INVALID")
        self.assertEqual(verdict(make_log("alma9", "compat-alma"), TABLE, "alma9", PROFILES, "compat-nope")[0], "PROFILE_INVALID")

    def test_inconsistent_profile_file_is_refused(self):
        with tempfile.TemporaryDirectory() as d:
            doc = profile_doc()
            doc["profiles"]["compat-alma"]["run_checks"].append("plugin-install")   # a NOT_RUN check claimed as run
            p = os.path.join(d, "compat-profiles.json"); wr(p, json.dumps(doc))
            log = make_log("alma9", "compat-alma", profile_path=p)
            self.assertEqual(verdict(log, TABLE, "alma9", p, "compat-alma")[0], "PROFILE_INVALID")


# ============================================================================ result classes
class ResultClasses(unittest.TestCase):
    def classify(self, log, token, elig):
        with tempfile.TemporaryDirectory() as d:
            lp = os.path.join(d, "raw.log"); wr(lp, log)
            ep = os.path.join(d, "elig.txt"); wr(ep, elig)
            op = os.path.join(d, "results.json")
            subprocess.run([sys.executable, CLASSIFY, lp, IDS_PATH, token, ep, op], check=True, capture_output=True)
            return json.loads(rd(op))

    def test_native_profile_run(self):
        r = self.classify(make_log("alma9", "compat-alma"), "PASS_PROFILE", "execution=native\neligible=yes\n")
        self.assertEqual(r["run_class"], "PASS-NATIVE")
        self.assertEqual(r["counts"], {"NOT-RUN": 64, "PASS-NATIVE": 94})
        for c in profile_doc()["blocks"]["plugin"]:
            self.assertEqual(r["checks"][c], "NOT-RUN")

    def test_emulated_full_run(self):
        r = self.classify(make_log("rocky9"), "PASS", "execution=emulated\neligible=yes\n")
        self.assertEqual(r["counts"], {"PASS-EMULATED": 158})

    def test_not_run_is_never_a_pass_even_if_the_token_claims_pass(self):
        r = self.classify(make_log("alma9", "compat-alma"), "PASS", "execution=native\neligible=yes\n")
        self.assertEqual(r["counts"].get("NOT-RUN"), 64)
        self.assertEqual(r["counts"].get("PASS-NATIVE"), 94)

    def test_ineligible_environment_or_hold_passes_nothing(self):
        for elig in ("execution=native\neligible=no\nhold=host share mounted in the guest\n",
                     "execution=native\neligible=yes\nhold=host key mismatch\n", "eligible=yes\n"):
            with self.subTest(elig=elig):
                r = self.classify(make_log("rocky9"), "PASS", elig)
                self.assertEqual(r["run_class"], "HOLD")
                self.assertEqual(r["counts"], {"HOLD": 158})

    def test_infra_failure_and_raw_hash_mismatch(self):
        r = self.classify(make_log("rocky9"), "TIMEOUT", "execution=native\neligible=yes\n")
        self.assertEqual(r["counts"], {"INFRA_FAILURE": 158})
        r = self.classify(make_log("rocky9"), "RAW_SHA_MISMATCH", "execution=native\neligible=yes\n")
        self.assertEqual(r["counts"], {"HOLD": 158})

    def test_failed_run_counts_no_pass(self):
        # audit M-1: an ok line of a run the strict verifier did not accept is never a pass
        r = self.classify(make_log("rocky9", fail=("v116-sysctl",), drop=("no-residue",)), "FAIL", "execution=native\neligible=yes\n")
        self.assertEqual(r["run_class"], "PRODUCT_FAILURE")
        self.assertEqual(r["checks"]["v116-sysctl"], "PRODUCT_FAILURE")
        self.assertEqual(r["counts"], {"NOT-RUN": len(IDS) - 1, "PRODUCT_FAILURE": 1})

    def test_every_unaccepted_verdict_with_a_fail_line_passes_nothing(self):
        log = make_log("rocky9", fail=("v116-sysctl",))
        for token in ("TIMEOUT", "INCOMPLETE", "ERROR", "NO_RAW_LOG", "MARKER_MISSING", "MARKER_DUPLICATE", "MARKER_MALFORMED",
                      "CHECK_LINE_MALFORMED", "CHECK_SET_MISMATCH missing=[] extra=[]", "CLEANUP_FAILED", "VERIFIER_ERROR",
                      "COUNTS_NONZERO", "PROFILE_LINE_MISMATCH", "PRECONDITION_MISSING"):
            with self.subTest(token=token):
                r = self.classify(log, token, "execution=native\neligible=yes\n")
                self.assertEqual(r["run_class"], "INFRA_FAILURE")
                self.assertEqual(r["counts"], {"INFRA_FAILURE": len(IDS) - 1, "PRODUCT_FAILURE": 1})
                self.assertFalse(any(c.startswith("PASS") or c == "N/A" for c in r["checks"].values()))
        r = self.classify(log, "STALE_RAW_LOG", "execution=native\neligible=yes\n")
        self.assertEqual(r["counts"], {"INFRA_FAILURE": len(IDS)})

    def test_not_applicable_only_in_an_accepted_run(self):
        log = make_log("ubuntu2404").replace("== check nm-profile-crud ok", "== check nm-profile-crud NOT_APPLICABLE NM_NOT_INSTALLED")
        log = log.replace("== check v116-sysctl ok", "== check v116-sysctl FAIL")
        r = self.classify(log, "FAIL", "execution=native\neligible=yes\n")
        self.assertEqual(r["checks"]["nm-profile-crud"], "NOT-RUN")


# ============================================================================ host keys
def keypair(d, name):
    p = os.path.join(d, name)
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "fixture", "-f", p], check=True)
    t, b = rd(p + ".pub").split()[:2]
    return t, b


NONCE = "0123456789abcdef0123456789abcdef"


class HostKeyPin(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.d = self.tmp.name
        self.k1 = keypair(self.d, "k1"); self.k2 = keypair(self.d, "k2")

    def tearDown(self):
        self.tmp.cleanup()

    def pin(self, serial, scan, nonce=NONCE, out="known_hosts"):
        sp = os.path.join(self.d, "serial.log"); wr(sp, serial)
        kp = os.path.join(self.d, "scan.txt"); wr(kp, scan)
        op = os.path.join(self.d, out)
        r = subprocess.run([sys.executable, PIN, sp, kp, nonce, op, "[127.0.0.1]:60022"], capture_output=True, text=True)
        return r.returncode, r.stdout.strip(), op

    def own(self, *keys, nonce=NONCE):
        return "noise\r\nSINTER-HOSTKEYS-BEGIN %s\r\n%s\r\nSINTER-HOSTKEYS-END %s\r\nlogin: " % (
            nonce, "\r\n".join("%s %s" % k for k in keys), nonce)

    def scan(self, *keys):
        return "".join("[127.0.0.1]:60022 %s %s\n" % k for k in keys)

    def test_console_block_matching_keyscan_pins(self):
        rc, out, op = self.pin(self.own(self.k1), self.scan(self.k1))
        self.assertEqual(rc, 0, out)
        self.assertEqual(rd(op), "[127.0.0.1]:60022 %s %s\n" % self.k1)
        self.assertIn("sources=sinter-console", out)

    def test_marker_after_a_getty_prompt_on_the_same_line_pins(self):
        # measured on AlmaLinux 10 / Rocky 10 under Lima vz: the getty prompt is written just before the block
        serial = self.own(self.k1).replace("noise\r\nSINTER-HOSTKEYS-BEGIN", "lima-x login: SINTER-HOSTKEYS-BEGIN")
        rc, out, _ = self.pin(serial, self.scan(self.k1))
        self.assertEqual(rc, 0, out)
        rc, out, _ = self.pin(serial.replace(NONCE, "e" * 32, 1), self.scan(self.k1))   # a foreign nonce after the prompt
        self.assertEqual(rc, 2)

    def test_cloud_init_block_with_syslog_prefix_pins(self):
        serial = ("<14>Dec  1 00:00:00 ec2: -----BEGIN SSH HOST KEY FINGERPRINTS-----\n"
                  "<14>Dec  1 00:00:00 ec2: 256 %s root@fixture (ED25519)\n"
                  "<14>Dec  1 00:00:00 ec2: -----END SSH HOST KEY FINGERPRINTS-----\n"
                  "<14>Dec  1 00:00:00 ec2: -----BEGIN SSH HOST KEY KEYS-----\n"
                  "<14>Dec  1 00:00:00 ec2: %s %s root@fixture\n"
                  "<14>Dec  1 00:00:00 ec2: -----END SSH HOST KEY KEYS-----\n") % (
            subprocess.run(["ssh-keygen", "-lf", os.path.join(self.d, "k1.pub")], capture_output=True, text=True).stdout.split()[1],
            self.k1[0], self.k1[1])
        rc, out, _ = self.pin(serial, self.scan(self.k1))
        self.assertEqual(rc, 0, out); self.assertIn("cloud-init", out)

    def test_host_key_mismatch_is_hold(self):
        rc, out, op = self.pin(self.own(self.k1), self.scan(self.k2))
        self.assertEqual(rc, 2); self.assertTrue(out.startswith("HOLD=scanned key not in the serial log"), out)
        self.assertFalse(os.path.exists(op))

    def test_missing_fingerprint_is_hold(self):
        for serial in ("boot messages only\nlogin: ", self.own(self.k1, nonce="f" * 32)):
            with self.subTest(serial=serial[:20]):
                rc, out, op = self.pin(serial, self.scan(self.k1))
                self.assertEqual(rc, 2); self.assertIn("no host key or fingerprint", out)
                self.assertFalse(os.path.exists(op))

    def test_second_block_with_the_same_nonce_is_hold_never_merged(self):
        # audit L-1: a second block of the same kind in one serial log is HOLD, identical or not
        for second in (self.k2, self.k1):
            with self.subTest(identical=second == self.k1):
                serial = self.own(self.k1) + "\r\n" + self.own(second)
                rc, out, op = self.pin(serial, self.scan(self.k1))
                self.assertEqual(rc, 2); self.assertIn("more than one", out)
                self.assertFalse(os.path.exists(op))
                os.path.exists(op) and os.remove(op)

    def test_blocks_in_two_serial_logs_must_name_the_same_keys(self):
        two = "=== SINTER-SERIAL-LOG serial.log ===\n%s\n=== SINTER-SERIAL-LOG serialv.log ===\n%s\n"
        rc, out, op = self.pin(two % (self.own(self.k1), self.own(self.k1)), self.scan(self.k1))
        self.assertEqual(rc, 0, out)
        os.remove(op)
        rc, out, op = self.pin(two % (self.own(self.k1), self.own(self.k2)), self.scan(self.k1))
        self.assertEqual(rc, 2); self.assertIn("differ", out)

    def test_empty_keyscan_and_conflicting_sources_are_hold(self):
        rc, out, _ = self.pin(self.own(self.k1), "")
        self.assertEqual(rc, 2); self.assertIn("no key", out)
        serial = self.own(self.k1) + "\n-----BEGIN SSH HOST KEY KEYS-----\n%s %s\n-----END SSH HOST KEY KEYS-----\n" % self.k2
        rc, out, _ = self.pin(serial, self.scan(self.k1))
        self.assertEqual(rc, 2); self.assertIn("differ", out)

    def test_existing_known_hosts_is_never_overwritten(self):
        wr(os.path.join(self.d, "known_hosts"), "pre-existing\n")
        rc, out, op = self.pin(self.own(self.k1), self.scan(self.k1))
        self.assertEqual(rc, 2); self.assertEqual(rd(op), "pre-existing\n")


# ============================================================================ fake transport
# One fake `ssh` serves both the VM host (commands run locally in a sandbox with
# fake limactl/diskutil/ssh-keyscan on PATH) and the guest (a scripted target that
# answers the driver's commands and writes a raw log; profile-aware).
FAKE_SSH = textwrap.dedent(r'''
    #!/usr/bin/env python3
    import datetime, hashlib, json, os, re, shlex, subprocess, sys
    d = os.environ["FAKE_DIR"]
    args = sys.argv[1:]
    with open(os.path.join(d, "ssh-calls.log"), "a") as f:
        f.write(json.dumps(args) + "\n")
    i, dest = 0, None
    while i < len(args):
        a = args[i]
        if a in ("-o", "-p", "-i", "-F", "-J", "-W", "-l"):
            i += 2; continue
        if a.startswith("-"):
            i += 1; continue
        dest = a; i += 1; break
    cmd = " ".join(args[i:])
    if dest == os.environ.get("FAKE_HOST_DEST"):
        sys.exit(subprocess.run(["bash", "-c", cmd]).returncode)
    # ---- guest
    if os.environ.get("FAKE_HOSTKEY_FAIL"):
        sys.stderr.write("Host key verification failed.\n"); sys.exit(255)
    st = os.path.join(d, "guest"); os.makedirs(st, exist_ok=True)
    raw = os.path.join(st, "raw.log")
    def has(s): return s in cmd
    m = re.fullmatch(r"cat > '(/tmp/[^']+)'", cmd)
    if m:
        data = sys.stdin.buffer.read()
        open(os.path.join(st, os.path.basename(m.group(1))), "wb").write(data); sys.exit(0)
    m = re.fullmatch(r"sha256sum (/tmp/\S+) \| cut -d' ' -f1", cmd)
    if m:
        p = os.path.join(st, os.path.basename(m.group(1)))
        if os.path.exists(p):
            print(hashlib.sha256(open(p, "rb").read()).hexdigest() if not os.environ.get("FAKE_UPLOAD_CORRUPT") else "0" * 64)
        sys.exit(0)
    if cmd in ("echo SSH_READY", "echo GUEST_READY"): print(cmd.split()[1]); sys.exit(0)
    if cmd.startswith("bash -s"):
        sys.stdin.read()
        print("phase=%s\narch=%s" % (cmd.split()[-1], os.environ.get("FAKE_GUEST_ARCH", "aarch64")))
        print("mount=/ /dev/vda1 xfs\nmount=/proc proc proc")
        if os.environ.get("FAKE_SHARE"): print("mount=/home/fixture/share mount0 virtiofs")
        print("env_record=done"); sys.exit(0)
    if has("target-prep.sh"): print(os.environ.get("FAKE_PREP", "0"))
    elif has("unshare -m"): print("UNSHARE_OK")
    elif has("-L /var/tmp/sinter-acceptance"): print("DIR")
    elif has("sudo mkdir -m 700"): print("MKDIR_OK")
    elif has("pgrep"): print("CLEAR")
    elif has("test -f /tmp/acceptance.rc && echo"): print("CLEAR")
    elif has("setsid"):
        w = shlex.split(cmd)
        label = w[5]; prof = w[11] if len(w) > 11 and w[10].endswith("compat-profiles.json") else None
        now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        ids = [l.strip() for l in open(os.environ["FAKE_IDS"]) if l.strip()]
        body = ["== acceptance start %s label=%s" % (now, label)]
        nr = []
        if prof:
            pf = os.path.join(st, "compat-profiles.json"); doc = json.load(open(pf))
            p = doc["profiles"][prof]
            body.append("== acceptance profile %s version=%s sha256=%s not_run_blocks=%s" % (
                prof, doc["version"], hashlib.sha256(open(pf, "rb").read()).hexdigest(), ",".join(p["not_run_blocks"])))
            nr = [c for b in p["not_run_blocks"] for c in doc["blocks"][b]]
        fail = os.environ.get("FAKE_FAIL_CHECK", "")
        body += ["== check %s %s" % (c, "NOT_RUN %s" % prof if c in nr else ("FAIL" if c == fail else "ok")) for c in ids]
        npass = len([c for c in ids if c not in nr and c != fail])
        end = "== acceptance end %s passed=%d failed=%d skipped=0 not_applicable=0" % (now, npass, 1 if fail else 0)
        if prof: end += " not_run=%d" % len(nr)
        body.append(end)
        open(raw, "w").write("\n".join(body) + "\n")
        open(os.path.join(st, "acceptance.rc"), "w").write("1" if fail else "0")
        print("launched")
    elif cmd == "test -f /tmp/acceptance.rc": sys.exit(0 if os.path.exists(os.path.join(st, "acceptance.rc")) else 1)
    elif has("cat /tmp/acceptance.rc"): print(open(os.path.join(st, "acceptance.rc")).read())
    elif has("sha256sum") and has("raw.log"):
        want = os.environ.get("FAKE_REMOTE_SHA", "actual")
        print(hashlib.sha256(open(raw, "rb").read()).hexdigest() if want == "actual" else want)
    elif has("stat -c"): print("100 1700000000 42")
    elif has("sudo cat") and has("raw.log"): sys.stdout.write(open(raw).read())
    elif has("remote-cleanup.sh"): print("STATE=OKDIR\nTMP_RC=0\nDIR_RC=0\nEXISTS=no")
    sys.exit(0)
''').lstrip()


class FakeTransport(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.d = self.tmp.name
        self.fake = os.path.join(self.d, "fake"); os.mkdir(self.fake)
        self.ssh = os.path.join(self.d, "bin", "ssh"); wr(self.ssh, FAKE_SSH, 0o755)
        self.art = os.path.join(self.d, "sinter-v9.9.9-linux-aarch64.tar.gz"); wr(self.art, b"synthetic aarch64 tarball\n")
        self.kh = os.path.join(self.d, "known_hosts"); wr(self.kh, "[127.0.0.1]:60022 ssh-ed25519 AAAAfixture\n")
        self.idf = os.path.join(self.d, "id"); wr(self.idf, "fixture identity\n", 0o600)
        self.out = os.path.join(self.d, "out")

    def tearDown(self):
        self.tmp.cleanup()

    def env(self, **over):
        e = {k: v for k, v in os.environ.items() if not k.startswith("SINTER_")}
        e.update({"SINTER_SSH_BIN": self.ssh, "FAKE_DIR": self.fake, "FAKE_IDS": IDS_PATH, "TMPDIR": self.d,
                  "SINTER_SSH_HOST": "127.0.0.1", "SINTER_SSH_PORT": "60022", "SINTER_SSH_USER": "accdrv",
                  "SINTER_SSH_IDENTITY": self.idf, "SINTER_SSH_KNOWN_HOSTS": self.kh,
                  "SINTER_ARTIFACT": self.art, "SINTER_RC_COMMIT": RC, "SINTER_EXP_ART": sha(rd(self.art, "rb")),
                  "SINTER_EXP_EXE": EXE, "SINTER_EXP_VER": "sinter 9.9.9", "SINTER_SSH_WAIT_TRIES": "1",
                  "SINTER_UPLOAD_TRIES": "1", "SINTER_ACCEPT_POLL_TRIES": "2", "SINTER_ACCEPT_POLL_INTERVAL": "0"})
        for k, v in over.items():
            if v is None: e.pop(k, None)
            else: e[k] = v
        return e

    def calls(self):
        p = os.path.join(self.fake, "ssh-calls.log")
        return [json.loads(l) for l in open(p)] if os.path.exists(p) else []


class SshDriver(FakeTransport):
    def run_driver(self, label="rocky9", run_id="fixture-ssh-1", **over):
        p = subprocess.run(["bash", SSH_DRIVER, label, self.out, "no", run_id], env=self.env(**over),
                           capture_output=True, text=True, timeout=120)
        self.run_dir = os.path.join(self.out, "runs", run_id)
        return p

    def result(self):
        return rd(os.path.join(self.run_dir, "result")).strip()

    def test_full_run_passes_with_strict_host_key_options_only(self):
        p = self.run_driver()
        self.assertEqual(p.returncode, 0, rd(os.path.join(self.run_dir, "driver.log")))
        self.assertEqual(self.result(), "PASS")
        meta = json.loads(rd(os.path.join(self.run_dir, "run.json")))
        self.assertEqual((meta["verdict"], meta["driver"], meta["profile"]), ("PASS", "ssh", ""))
        for c in self.calls():
            j = " ".join(c)
            self.assertIn("StrictHostKeyChecking=yes", j)
            self.assertIn("-F /dev/null", j)
            self.assertIn('UserKnownHostsFile="%s"' % self.kh, j)
            self.assertNotIn("StrictHostKeyChecking=no", j)
            self.assertNotIn("limactl", j)
            self.assertNotIn("UserKnownHostsFile=/dev/null", j)
        # the runtime record names the collector and its helpers (approval set /4)
        sums = rd(os.path.join(self.run_dir, "scripts", "SHA256SUMS"))
        for name in ("collect-evidence.py", "finalize-verdict.sh", "derive-expected-checks.sh"):
            want = sha(rd(os.path.join(HARNESS, name), "rb"))
            self.assertIn("%s  ./%s" % (want, name), sums)

    def test_profile_run_is_pass_profile(self):
        p = self.run_driver(label="alma10", run_id="fixture-ssh-alma", SINTER_PROFILE="compat-alma")
        self.assertEqual(p.returncode, 0, rd(os.path.join(self.run_dir, "driver.log")))
        self.assertEqual(self.result(), "PASS_PROFILE")
        meta = json.loads(rd(os.path.join(self.run_dir, "run.json")))
        self.assertEqual(meta["profile_sha256"], sha(rd(PROFILES, "rb")))
        self.assertTrue(any("compat-profiles.json" in " ".join(c) and "setsid" in " ".join(c) for c in self.calls()))

    def test_profile_not_listing_the_label_stops_before_any_connection(self):
        p = self.run_driver(label="rocky9", SINTER_PROFILE="compat-alma")
        self.assertEqual(p.returncode, 64); self.assertEqual(self.calls(), [])

    def test_host_key_mismatch_never_runs_anything(self):
        p = self.run_driver(FAKE_HOSTKEY_FAIL="1")
        self.assertEqual(p.returncode, 3)
        self.assertEqual(self.result(), "ERROR")
        self.assertFalse(any("setsid" in " ".join(c) or "cat >" in " ".join(c) for c in self.calls()))

    def test_local_artifact_hash_mismatch_stops_before_any_connection(self):
        p = self.run_driver(SINTER_EXP_ART="a" * 64)
        self.assertEqual(p.returncode, 64); self.assertIn("MISMATCH", p.stderr); self.assertEqual(self.calls(), [])

    def test_remote_hash_mismatch_of_the_upload_stops(self):
        p = self.run_driver(FAKE_UPLOAD_CORRUPT="1")
        self.assertEqual(p.returncode, 6); self.assertEqual(self.result(), "ERROR")

    def test_raw_log_hash_mismatch_stops(self):
        p = self.run_driver(FAKE_REMOTE_SHA="b" * 64)
        self.assertEqual(p.returncode, 1); self.assertEqual(self.result(), "RAW_SHA_MISMATCH")

    def test_failed_check_is_fail(self):
        p = self.run_driver(FAKE_FAIL_CHECK="v116-sysctl")
        self.assertEqual(p.returncode, 1); self.assertEqual(self.result(), "FAIL")

    def test_missing_known_hosts_or_bad_config_stops(self):
        os.remove(self.kh)
        self.assertEqual(self.run_driver().returncode, 64)
        wr(self.kh, "x\n")
        for k, v in (("SINTER_SSH_PORT", "0"), ("SINTER_SSH_USER", "root;x"), ("SINTER_SSH_JUMP", "a b"),
                     ("SINTER_ARTIFACT", os.path.join(self.d, "other.tar.gz"))):
            with self.subTest(k=k):
                self.assertEqual(self.run_driver(**{k: v}).returncode, 64)
        self.assertEqual(self.calls(), [])

    def test_a_run_id_is_never_reused(self):
        self.assertEqual(self.run_driver().returncode, 0)
        p = self.run_driver()
        self.assertEqual(p.returncode, 65); self.assertIn("REFUSING", p.stderr)


# ---- Lima driver ----------------------------------------------------------------
FAKE_LIMACTL = textwrap.dedent(r'''
    #!/usr/bin/env python3
    import os, re, shutil, sys
    home = os.environ["LIMA_HOME"]; d = os.environ["FAKE_DIR"]
    a = sys.argv[1:]
    open(os.path.join(d, "limactl.log"), "a").write(" ".join(a) + "\n")
    if a[0] == "--version": print("limactl version 9.9.9"); sys.exit(0)
    if a[0] == "create":
        n = a[a.index("--name") + 1]; os.makedirs(os.path.join(home, n))
        shutil.copy(a[-1], os.path.join(home, n, "lima.yaml")); sys.exit(0)
    if a[0] == "start":
        n = a[-1]; y = open(os.path.join(home, n, "lima.yaml")).read()
        nonce = re.search(r"SINTER-HOSTKEYS-BEGIN ([0-9a-f]+)", y).group(1)
        key = open(os.path.join(d, "hostkey.pub")).read().split()[:2]
        block = "" if os.environ.get("FAKE_NO_SERIAL_KEYS") else "SINTER-HOSTKEYS-BEGIN %s\r\n%s %s\r\nSINTER-HOSTKEYS-END %s\r\n" % (nonce, key[0], key[1], nonce)
        open(os.path.join(home, n, "serialv.log"), "w").write("boot\r\n" + block + "login: ")
        open(os.path.join(home, n, "running"), "w").write("1"); sys.exit(0)
    if a[0] == "list":
        fmt = a[a.index("--format") + 1]
        names = [a[-1]] if not a[-1].startswith("{{") and a[-1] != fmt else sorted(os.listdir(home))
        for n in names:
            if n.startswith("_") or not os.path.isdir(os.path.join(home, n)): continue
            run = os.path.exists(os.path.join(home, n, "running"))
            v = {"Name": n, "Status": "Running" if run else "Stopped", "Arch": os.environ.get("FAKE_ARCH", "aarch64"), "SSHLocalPort": "60022",
                 "VMType": os.environ.get("FAKE_VMTYPE", "vz"), "CPUs": "2", "Memory": "3221225472", "Disk": "21474836480"}
            print(re.sub(r"\{\{\.(\w+)\}\}", lambda m: v[m.group(1)], fmt))
        sys.exit(0)
    if a[0] == "stop": p = os.path.join(home, a[-1], "running"); os.path.exists(p) and os.remove(p); sys.exit(0)
    if a[0] == "delete": shutil.rmtree(os.path.join(home, a[-1]), ignore_errors=True); sys.exit(0)
    sys.exit(1)
''').lstrip()


class LimaDriver(FakeTransport):
    def setUp(self):
        super().setUp()
        self.vol = os.path.join(self.d, "vol"); self.ws = os.path.join(self.vol, "acceptance", "proj")
        self.lima = os.path.join(self.ws, "lima"); self.base = os.path.join(self.ws, "base")
        for p in (self.lima, self.base, os.path.join(self.ws, "logs"), os.path.join(self.ws, "locks")):
            os.makedirs(p)
        self.img = "fixture-cloud-aarch64.qcow2"; wr(os.path.join(self.base, self.img), b"fixture image\n")
        self.bin = os.path.join(self.d, "hostbin")
        wr(os.path.join(self.bin, "limactl"), FAKE_LIMACTL, 0o755)
        uuid = "01234567-89AB-CDEF-0123-456789ABCDEF"
        wr(os.path.join(self.bin, "diskutil"), "#!/bin/sh\necho \"   Volume UUID:               ${FAKE_UUID:-%s}\"\necho \"   Mount Point:               %s\"\n" % (uuid, self.vol), 0o755)
        wr(os.path.join(self.bin, "vm_stat"), "#!/bin/sh\necho 'Pages free:    1000000.'\n", 0o755)
        # lima-host.sh reads hw.pagesize/hw.memsize (macOS sysctl names); a fake
        # keeps the precheck host-independent (Linux gate: procps sysctl fails).
        wr(os.path.join(self.bin, "sysctl"), "#!/bin/sh\ncase \"$2\" in hw.pagesize) echo 16384 ;; hw.memsize) echo 17179869184 ;; *) exit 1 ;; esac\n", 0o755)
        # run-lima-target.sh clones the base image with `cp -c` (APFS clonefile);
        # GNU cp has no -c, so the fake drops it and copies (Linux gate).
        wr(os.path.join(self.bin, "cp"), "#!/bin/sh\nfor a do shift; [ \"$a\" = -c ] || set -- \"$@\" \"$a\"; done\nexec /bin/cp \"$@\"\n", 0o755)
        wr(os.path.join(self.bin, "df"), "#!/bin/sh\necho head\necho \"x 1 1 ${FAKE_FREE:-500} x\"\n", 0o755)
        hk = keypair(self.d, "hostkey"); wr(os.path.join(self.fake, "hostkey.pub"), "%s %s\n" % hk)
        other = keypair(self.d, "otherkey")
        wr(os.path.join(self.bin, "ssh-keyscan"), "#!/bin/sh\nif [ -n \"$FAKE_SCAN_OTHER\" ]; then echo '[127.0.0.1]:60022 %s %s'; else echo '[127.0.0.1]:60022 %s %s'; fi\n" % (other + hk), 0o755)
        self.uuid = uuid

    def lenv(self, **over):
        e = self.env(**over)
        e.update({"SINTER_LIMA_SSH": "fixture-host", "FAKE_HOST_DEST": "fixture-host", "SINTER_LIMA_HOME": self.lima,
                  "SINTER_LIMA_WS": self.ws, "SINTER_LIMA_VOLUME": self.vol, "SINTER_LIMA_VOLUME_UUID": self.uuid,
                  "SINTER_LIMA_LIMACTL": os.path.join(self.bin, "limactl"), "SINTER_LIMA_BASE_DIR": self.base})
        for k in ("SINTER_SSH_HOST", "SINTER_SSH_PORT", "SINTER_SSH_USER", "SINTER_SSH_IDENTITY", "SINTER_SSH_KNOWN_HOSTS"):
            e.pop(k, None)
        e["PATH"] = self.bin + os.pathsep + e.get("PATH", "")
        for k, v in over.items():
            if v is None: e.pop(k, None)
            else: e[k] = v
        return e

    def run_lima(self, label="rocky9", **over):
        p = subprocess.run(["bash", LIMA_DRIVER, "run", self.out, label, self.img, sha(b"fixture image\n")],
                           env=self.lenv(**over), capture_output=True, text=True, timeout=180)
        runs = os.path.join(self.out, "lima-runs")
        self.run_dir = os.path.join(runs, sorted(os.listdir(runs))[-1]) if os.path.isdir(runs) else None
        return p

    def final(self):
        return rd(os.path.join(self.run_dir, "lima-result")).strip()

    def assert_torn_down(self):
        self.assertEqual([n for n in os.listdir(self.lima) if n.startswith("sacc-")], [])
        self.assertEqual(os.listdir(os.path.join(self.ws, "locks")), [])
        self.assertEqual(os.listdir(os.path.join(self.ws, "logs", "acc-runs")), [])
        self.assertFalse(os.path.exists(os.path.join(self.run_dir, "key")))

    def test_native_run_passes_and_cleans_up(self):
        p = self.run_lima()
        log = rd(os.path.join(self.run_dir, "driver.log"))
        self.assertEqual(p.returncode, 0, log)
        self.assertEqual(self.final(), "PASS-NATIVE")
        r = json.loads(rd(os.path.join(self.run_dir, "results.json")))
        self.assertEqual(r["counts"], {"PASS-NATIVE": 158})
        self.assertIn("mounts: []", rd(os.path.join(self.run_dir, "instance.yaml")))
        self.assertIn("eligible=yes", rd(os.path.join(self.run_dir, "eligibility.txt")))
        self.assert_torn_down()
        self.assertFalse(any("limactl shell" in " ".join(c) or "ssh.config" in " ".join(c) for c in self.calls()))

    def test_x86_64_under_tcg_is_emulated_with_a_recorded_timeout_factor(self):
        p = self.run_lima(SINTER_LIMA_ARCH="x86_64", FAKE_ARCH="x86_64", FAKE_VMTYPE="qemu", FAKE_GUEST_ARCH="x86_64")
        log = rd(os.path.join(self.run_dir, "driver.log"))
        self.assertEqual(p.returncode, 0, log)
        self.assertEqual(self.final(), "PASS-EMULATED")
        y = rd(os.path.join(self.run_dir, "instance.yaml"))
        for s in ("vmType: qemu", "arch: x86_64", "      x86_64: max", "cpus: 4", "memory: 4GiB", "mounts: []"):
            self.assertIn(s, y)
        e = rd(os.path.join(self.run_dir, "eligibility.txt"))
        self.assertIn("execution=emulated", e); self.assertIn("timeout_factor=4", e)
        r = json.loads(rd(os.path.join(self.run_dir, "results.json")))
        self.assertEqual(r["counts"], {"PASS-EMULATED": len(IDS)})
        self.assert_torn_down()

    def test_x86_64_waits_for_the_shared_x86_lock_and_never_removes_it(self):
        os.makedirs(os.path.join(self.ws, "locks", "x86.lock"))
        p = self.run_lima(SINTER_LIMA_ARCH="x86_64", FAKE_ARCH="x86_64", FAKE_VMTYPE="qemu", FAKE_GUEST_ARCH="x86_64")
        self.assertNotEqual(p.returncode, 0); self.assertEqual(self.final(), "INFRA_FAILURE")
        self.assertIn("x86_64 lock held", rd(os.path.join(self.run_dir, "driver.log")))
        self.assertEqual(os.listdir(os.path.join(self.ws, "locks")), ["x86.lock"])
        self.assertEqual([n for n in os.listdir(self.lima) if n.startswith("sacc-")], [])

    def test_x86_64_guest_reporting_another_architecture_is_ineligible(self):
        p = self.run_lima(SINTER_LIMA_ARCH="x86_64", FAKE_ARCH="x86_64", FAKE_VMTYPE="qemu", FAKE_GUEST_ARCH="aarch64")
        self.assertNotEqual(p.returncode, 0); self.assertEqual(self.final(), "HOLD")
        self.assert_torn_down()

    def test_profile_run_counts_not_run(self):
        p = self.run_lima(label="alma9", SINTER_PROFILE="compat-alma")
        self.assertEqual(p.returncode, 0, rd(os.path.join(self.run_dir, "driver.log")))
        r = json.loads(rd(os.path.join(self.run_dir, "results.json")))
        self.assertEqual(r["counts"], {"NOT-RUN": 64, "PASS-NATIVE": 94})

    def test_host_key_mismatch_is_hold_and_nothing_runs(self):
        p = self.run_lima(FAKE_SCAN_OTHER="1")
        self.assertNotEqual(p.returncode, 0)
        self.assertEqual(self.final(), "HOLD")
        self.assertIn("scanned key not in the serial log", rd(os.path.join(self.run_dir, "HOLD")))
        self.assertFalse(os.path.exists(os.path.join(self.run_dir, "harness")))
        self.assert_torn_down()

    def test_missing_fingerprint_is_hold(self):
        p = self.run_lima(FAKE_NO_SERIAL_KEYS="1")
        self.assertNotEqual(p.returncode, 0); self.assertEqual(self.final(), "HOLD")
        self.assert_torn_down()

    def test_host_share_mount_is_ineligible(self):
        p = self.run_lima(FAKE_SHARE="1")
        self.assertNotEqual(p.returncode, 0); self.assertEqual(self.final(), "HOLD")
        self.assertIn("eligible=no", rd(os.path.join(self.run_dir, "eligibility.txt")))
        self.assertFalse(os.path.exists(os.path.join(self.run_dir, "harness")))
        self.assert_torn_down()

    def test_volume_identity_free_space_and_vm_limit_refuse_before_any_instance(self):
        for over in ({"FAKE_UUID": "FFFFFFFF-89AB-CDEF-0123-456789ABCDEF"}, {"FAKE_FREE": "5"}, {"SINTER_LIMA_MAX_VMS": "0"}):
            with self.subTest(over=over):
                p = self.run_lima(**over)
                self.assertNotEqual(p.returncode, 0); self.assertEqual(self.final(), "INFRA_FAILURE")
                self.assertFalse(os.path.exists(os.path.join(self.fake, "limactl.log")) and
                                 "create" in rd(os.path.join(self.fake, "limactl.log")))
                self.assert_torn_down()

    def test_failing_product_check_is_product_failure(self):
        p = self.run_lima(FAKE_FAIL_CHECK="v116-locale")
        self.assertNotEqual(p.returncode, 0); self.assertEqual(self.final(), "PRODUCT_FAILURE")
        self.assert_torn_down()

    def test_host_script_refuses_foreign_instance_names(self):
        env = self.lenv()
        env.update({"LIMA_HOME": self.lima, "SINTER_LIMA_VOLUME": self.vol, "SINTER_LIMA_VOLUME_UUID": self.uuid,
                    "SINTER_LIMA_WS": self.ws, "LIMACTL": os.path.join(self.bin, "limactl"),
                    "PATH": self.bin + ":/usr/bin:/bin:/usr/sbin:/sbin"})
        for action in ("delete", "create", "lock"):
            for name in ("sr10a", "other-vm", "sacc-x;rm"):
                p = subprocess.run(["bash", os.path.join(HARNESS, "lima-host.sh"), action, name, "x"], env=env,
                                   capture_output=True, text=True)
                self.assertEqual(p.returncode, 64, (action, name, p.stdout))


if __name__ == "__main__":
    unittest.main()
