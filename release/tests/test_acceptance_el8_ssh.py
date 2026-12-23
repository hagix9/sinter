"""The EL8 SSH-target group (el8-ssh-group.sh, el8-ssh-verdict.py) against the
stand-in host of v122_kb_fakehost.py, and its isolation from the 8-target
matrix in both directions. Not a real host: these tests show the harness
logic, never a product result.

Run: python3 -m unittest discover -s release/tests
"""
import base64
import hashlib
import json
import os
import re
import shutil
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import test_acceptance_v122_groups as g  # noqa: E402
import v122_kb_fakehost as fh  # noqa: E402

ENTRY = os.path.join(g.HARNESS, "el8-ssh-group.sh")
VERDICT = os.path.join(g.HARNESS, "el8-ssh-verdict.py")
IDS = os.path.join(g.HARNESS, "el8-ssh-expected-ids.txt")
MATRIX_IDS = os.path.join(g.HARNESS, "expected-check-ids.txt")
EXPECTED = g.text_of(IDS).split()
MULTI = ["el8ssh-multiarch", "el8ssh-multiarch-mixed", "el8ssh-multiarch-remove"]
OSREL = {"rocky8": 'ID="rocky"\nID_LIKE="rhel centos fedora"\nVERSION_ID="8.10"\n', "alma8": 'ID="almalinux"\nID_LIKE="rhel centos fedora"\nVERSION_ID="8.10"\n',
         "rhel8": 'ID="rhel"\nID_LIKE="fedora"\nVERSION_ID="8.10"\n'}
HOST = "192.0.2.8"
SHARED = {"v122-kb-accounts": ["el8ssh-user-comment", "el8ssh-user-fence-refused", "el8ssh-user-lock-aging"],
          "v122-kb-service": ["el8ssh-service-masked", "el8ssh-service-masked-refusals"]}
CONTROLLER = ". /etc/os-release; echo \"$ID ${VERSION_ID%%.*} $(uname -m)\""


def hostkey():   # a synthetic public key: its bytes are zeros and belong to nobody
    f = lambda b: struct.pack(">I", len(b)) + b
    return base64.b64encode(f(b"ssh-ed25519") + f(b"\0" * 32)).decode()


def run(label="rocky8", defect="", brk=0, kill_at=0, prepare=None, target=None, args=None, env=None, controller="rocky 9 x86_64", attr=True, quick=False):
    """quick: the user and service sections, which test_acceptance_v122_groups.py proves call by call, are replaced by their ids."""
    with tempfile.TemporaryDirectory(prefix="el8ssh-") as real, g.spaceless(real) as d:
        b, root, kit = d + "/bin", d + "/root", d + "/kit"
        os.mkdir(b); os.mkdir(root); os.mkdir(kit)
        state = d + "/state.json"
        with g.BUILD:
            st = fh.build(root, state, "redhat", 9, OSREL[target or label]); fh.build_el8(st, attr)
            if prepare:
                prepare(st, root)
            fh.save(st)
        g.install_tools(b, root)
        for f in ("acceptance-target.sh", "el8-ssh-verdict.py", "el8-ssh-expected-ids.txt"):
            shutil.copy(os.path.join(g.HARNESS, f), kit)
        t = g.text_of(ENTRY); assert t.count(CONTROLLER) == 1   # this machine is not an EL 9 controller
        if quick:
            for part, ids in SHARED.items():
                t = t.replace('\n. "$S/%s.sh"\n' % part, "\nfor i in %s; do check $i ok stand-in; done\n" % " ".join(ids))
            assert t.count("ok stand-in") == 2
        with open(kit + "/el8-ssh-group.sh", "w") as f:
            f.write(t.replace(CONTROLLER, "echo '%s'" % controller))
        with open(b + "/timeout", "w") as f:
            f.write('#!/bin/bash\nshift 3\nexec "$@"\n')
        os.chmod(b + "/timeout", 0o755)
        exe = d + "/sinter"
        with open(exe, "w") as f:
            f.write('#!/bin/bash\n[ "$1" != --version ] || { echo "sinter 0.0.0-synthetic"; exit 0; }\nexec "%s/sinter" "$@"\n' % b)
        os.chmod(exe, 0o755)
        with tarfile.open(d + "/a.tar.gz", "w:gz") as tf:
            tf.add(exe, "sinter-x/sinter")
        for n, s in (("id", "synthetic, not a key\n"), ("kh", "%s ssh-ed25519 %s\n" % (HOST, hostkey()))):
            with open(d + "/" + n, "w") as f:
                f.write(s)
        sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
        before = fh.snapshot(root, state)
        e = {k: v for k, v in os.environ.items() if not k.startswith(("FAKE_", "XDG_", "SINTER_"))}
        e.update(FAKE_DEFECT=defect, FAKE_BREAK=str(brk), FAKE_KILL_AT=str(kill_at), FAKE_ROOT=root, FAKE_STATE=state, PATH=b + os.pathsep + os.environ["PATH"],
                 SINTER_EL8_HOST=HOST, SINTER_EL8_PORT="22", SINTER_EL8_USER="acclogin", SINTER_EL8_IDENTITY=d + "/id", SINTER_EL8_KNOWN_HOSTS=d + "/kh",
                 SINTER_EL8_IMAGE_KIND="kvm-cloud-qcow2", SINTER_EL8_OUT=d + "/out")
        for k, v in (env or {}).items():
            e[k] = v.replace("@D@", d)
        a = [label, d + "/a.tar.gz", sha(d + "/a.tar.gz"), sha(exe), "sinter 0.0.0-synthetic"]
        for i, v in (args or {}).items():
            a[i] = v
        # $$ of the harness, for the kill test
        p = subprocess.run(["bash", "-c", 'echo $$ > "$0.pid"; exec bash "$@"', state, kit + "/el8-ssh-group.sh"] + a, stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, universal_newlines=True, env=e, timeout=900, cwd=d)
        r = g.Run(); r.rc, r.usage = p.returncode, p.stdout
        out = d + "/out"
        r.log = g.text_of(out + "/raw.log") if os.path.exists(out + "/raw.log") else ""
        r.result = json.loads(g.text_of(out + "/el8-result.json")) if os.path.exists(out + "/el8-result.json") else None
        r.files = sorted(os.listdir(out)) if os.path.isdir(out) else []
        r.res = dict(re.findall(r"^== el8-ssh check (\S+) (\S+)$", r.log, re.M))
        r.bad = sorted(k for k, v in r.res.items() if v == "FAIL")
        r.before, r.after = before, fh.snapshot(root, state)
        with open(state) as f:
            r.state = json.load(f)
        return r


def many(jobs):
    with g.concurrent.futures.ThreadPoolExecutor(max_workers=min(8, os.cpu_count() or 2)) as ex:
        return list(ex.map(lambda k: run(**k), jobs))


def aligned(r, names=tuple(fh.EL8_NEW)):
    """The host before the run, with the packages the preparation aligned (that stays)."""
    tree, st = r.before
    pk = sorted("%s-%s.x86_64" % (fh.pname(p), fh.EL8_NEW[fh.pname(p)]) if fh.pname(p) in names else p for p in st["pkgs"])
    return tree, dict(st, pkgs=pk)


DEFECTS = {
    "el8ssh-target-dep-notice": ["td-silent", "td-text", "td-writes", "td-no-notice", "td-flag-ignored"],
    "el8ssh-target-dep-bootstrap": ["tb-refused", "tb-not-installed", "tb-not-made"],
    "el8ssh-weak-deps": ["we-cli-ignored", "we-false-ignored", "we-true-ignored", "we-removes", "we-plan-installs"],
    "el8ssh-weak-deps-approval": ["wa-not-bound"],
    "el8ssh-side-effect-report": ["se-plan-claims", "se-incomplete", "se-differs", "se-version"],
    "el8ssh-package-trust-refused": ["tr-writes", "tr-declared-only", "tr-flag-only", "tr-main", "tr-repo"],
    "el8ssh-package-trust-allowed": ["ta-audit", "ta-unlisted", "ta-plan-writes", "ta-not-written"],
    "el8ssh-multiarch": ["ma-compliant", "ma-any-arch", "ma-replaces", "ma-not-idempotent"],
    "el8ssh-multiarch-remove": ["mr-both"],
    "el8ssh-multiarch-mixed": ["mm-second-missing"],
    "el8ssh-user-comment": ["uc-commas"], "el8ssh-user-lock-aging": ["ul-unlocks"], "el8ssh-user-fence-refused": ["uf-login"],
    "el8ssh-service-masked": ["m-not-masked"], "el8ssh-service-masked-refusals": ["mr-runtime"]}


class Group(unittest.TestCase):
    def test_each_distribution_passes_and_the_target_is_as_before(self):
        jobs = [{"label": x} for x in OSREL] + [{"attr": False}, {"env": {"SINTER_EL8_IMAGE_KIND": "hyperv-converted-vhdx"}}]
        for j, r in zip(jobs, many(jobs)):
            with self.subTest(**{k: str(v) for k, v in j.items()}):
                self.assertEqual(r.bad, [], r.log); self.assertEqual(r.rc, 0, r.log + r.usage)
                self.assertEqual(sorted(r.res), sorted(EXPECTED)); self.assertEqual(set(r.res.values()), {"ok"})
                self.assertEqual(r.after, aligned(r), r.log[-3000:])
                self.assertEqual((r.result["verdict"], r.result["counts_in_matrix"], r.result["label"]), ("PASS_EL8_SSH_GROUP", False, j.get("label", "rocky8")))
                self.assertEqual(r.result["image_kind"], j.get("env", {}).get("SINTER_EL8_IMAGE_KIND", "kvm-cloud-qcow2"))
                self.assertEqual(r.files, ["el8-result.json", "raw.log", "verdict.txt", "work"])
                self.assertIn("V122_KB_SERVICE_RESTORE runtime-mask=unmask", r.log)   # H-11 on systemd 239: the link was removed right after its step
                self.assertIn("== el8-ssh prep libattr rc=0", r.log)
                self.assertIn("== el8-ssh prep multiarch-align rc=0", r.log); self.assertIn("   ALIGN ", r.log)

    def test_each_product_defect_fails_its_check(self):
        want = [(c, x) for c, xs in DEFECTS.items() for x in xs]
        self.assertEqual(sorted(set(EXPECTED) - set(DEFECTS)), ["el8ssh-restored"])   # el8ssh-restored has its own test
        for (c, x), r in zip(want, many([{"defect": x, "quick": c not in sum(SHARED.values(), [])} for c, x in want])):
            with self.subTest(defect=x, check=c):
                self.assertIn(c, r.bad, r.log); self.assertEqual(r.rc, 1); self.assertEqual(r.result["verdict"], "FAIL")

    def test_no_product_call_is_ignored(self):
        n = run(quick=True).state["calls"]; self.assertGreater(n, 35)
        for i, r in zip(g.calls(n), many([{"brk": i, "quick": True} for i in g.calls(n)])):
            with self.subTest(call=i):
                self.assertTrue(r.bad, r.log); self.assertEqual(r.rc, 1)

    def test_alignment_not_proven_is_precondition_missing_neither_pass_nor_na(self):
        def no(st, root): st["no_align"] = True
        def foreign(st, root): fh.write("/etc/yum.repos.d/adhoc.repo", "[adhoc]\n")
        for p in (no, foreign):
            with self.subTest(p=p.__name__):
                r = run(prepare=p, quick=True); self.assertEqual(r.bad, [], r.log); self.assertEqual(r.rc, 1)
                self.assertEqual(sorted(k for k, v in r.res.items() if v == "PRECONDITION_MISSING"), MULTI)
                self.assertEqual(r.result["verdict"], "PRECONDITION_MISSING"); self.assertNotIn("NOT_APPLICABLE", r.log)
                self.assertEqual(r.after, aligned(r, ["libattr"]))   # only the first preparation; with a repository of no package nothing is aligned at all

    def test_attr_that_cannot_be_taken_away_is_precondition_missing(self):
        def needed(st, root): st["attr_needed"] = True
        r = run(prepare=needed, quick=True); self.assertEqual(r.result["verdict"], "PRECONDITION_MISSING"); self.assertEqual(r.bad, [])
        self.assertEqual(r.result["reasons"], ["el8ssh-target-dep-bootstrap", "el8ssh-target-dep-notice"])

    def test_wrong_target_controller_artifact_or_name_in_use_stops_before_any_product_call(self):
        def used(st, root): st["groups"]["sacg8a"] = 4242
        jobs = [({"target": "alma8"}, "target-identity-or-connection"), ({"controller": "rocky 10 x86_64"}, "controller-not-el9"), ({"args": {2: "0" * 64}}, "tarball-digest"),
                ({"args": {3: "0" * 64}}, "executable-digest"), ({"args": {4: "sinter 9.9.9"}}, "executable-version"), ({"prepare": used}, "a disposable name exists on the target")]
        for (j, why), r in zip(jobs, many([j for j, _ in jobs])):
            with self.subTest(why=why):
                self.assertEqual((r.rc, r.result["verdict"], r.result["reasons"]), (1, "PRECONDITION_MISSING", [why]), r.log)
                self.assertEqual(r.state["calls"], 0); self.assertEqual(r.after, r.before)   # attr and the timers too
                self.assertEqual(r.result["raw_log_sha256"], hashlib.sha256(r.log.encode()).hexdigest())

    def test_no_connection_without_a_pinned_host_key_and_no_matrix_label(self):
        jobs = [{"env": {"SINTER_EL8_HOST": "192.0.2.9"}}, {"env": {"SINTER_EL8_PORT": "2222"}}, {"env": {"SINTER_EL8_KNOWN_HOSTS": "@D@/none"}}, {"env": {"SINTER_EL8_USER": "root"}},
                {"env": {"SINTER_EL8_IMAGE_KIND": "template"}}, {"env": {"SINTER_EL8_OUT": "@D@/kit"}}, {"args": {0: "rocky9"}}, {"args": {0: "rocky10"}}]
        for j, r in zip(jobs, many(jobs)):
            with self.subTest(**{k: str(v) for k, v in j.items()}):
                self.assertEqual(r.rc, 2, r.usage); self.assertIsNone(r.result); self.assertEqual(r.state["log"], [])

    def test_a_group_stopped_in_the_middle_restores_the_target_from_the_trap(self):
        n = run(quick=True).state["calls"]; at = (2, 6, 14, n // 2, n - 14, n - 1)
        for k, r in zip(at, many([{"kill_at": k, "quick": True} for k in at])):
            with self.subTest(call=k):
                self.assertNotIn("== el8-ssh end", r.log); self.assertEqual(r.rc, 143, r.log[-1500:])
                self.assertIn(r.after, (r.before, aligned(r, ["libattr"]), aligned(r)), r.log[-3000:])

    def test_a_target_that_cannot_be_put_back_fails_el8ssh_restored(self):
        r = run(defect="rs-dnf-conf", quick=True); self.assertIn("el8ssh-restored", r.bad, r.log)


class Isolation(unittest.TestCase):
    """Nothing of this group can count in, or satisfy, the 8-target matrix, and the other way round."""

    def log(self, res="ok", ids=EXPECTED, label="rocky8", tail=""):
        n = len(ids)
        return "== el8-ssh start 2026-01-01T00:00:01Z label=%s image=other\n" % label + "".join("== el8-ssh check %s %s\n" % (i, res) for i in ids) + tail + \
            "== el8-ssh end 2026-01-01T00:00:02Z passed=%d failed=0 precondition_missing=0\n" % n

    def verdict(self, text, ids=IDS):
        with tempfile.TemporaryDirectory() as d:
            with open(d + "/l", "w") as f:
                f.write(text)
            p = subprocess.run([sys.executable, "-I", VERDICT, d + "/l", ids, d + "/r"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True)
            return p.returncode, p.stdout.strip()

    def test_the_id_lists_labels_and_kit_lists_are_disjoint(self):
        self.assertEqual(EXPECTED, sorted(set(EXPECTED))); self.assertTrue(all(i.startswith("el8ssh-") for i in EXPECTED))
        self.assertFalse(set(EXPECTED) & set(g.text_of(MATRIX_IDS).split())); self.assertNotIn("el8ssh-", g.text_of(MATRIX_IDS))
        for f in ("raw-verdict.py", "applicability.json", "compat-profiles.json", "acceptance-target.sh", "run-target.sh", "run-target-ssh.sh", "run-lima-target.sh"):
            t = g.text_of(os.path.join(g.HARNESS, f))
            self.assertNotRegex(t, r"el8ssh-|\b(rocky8|alma8|rhel8)\b", f)

    def test_a_perfect_group_log_is_no_pass_for_the_matrix(self):
        rv = os.path.join(g.HARNESS, "raw-verdict.py")
        # even with the matrix ids inside: the markers are not the matrix's
        for ids in (EXPECTED, g.text_of(MATRIX_IDS).split()):
            with tempfile.TemporaryDirectory() as d:
                with open(d + "/raw.log", "w") as f:
                    f.write(self.log(ids=ids))
                for label in ("rocky9", "rocky8"):
                    p = subprocess.run([sys.executable, "-I", rv] + RV_ARGS(d, label), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True)
                    self.assertNotEqual(p.returncode, 0, p.stdout); self.assertNotRegex(p.stdout, r"(?m)^PASS")

    def test_a_matrix_log_is_no_pass_for_the_group(self):
        m = "== acceptance start 2026-01-01T00:00:01Z\n" + "".join("== check %s ok\n" % i for i in EXPECTED) + "== acceptance end 2026-01-01T00:00:02Z\n"
        self.assertEqual(self.verdict(m), (1, "NOT_AN_EL8_GROUP_LOG")); self.assertEqual(self.verdict(m + self.log()), (1, "NOT_AN_EL8_GROUP_LOG"))
        self.assertEqual(self.verdict(self.log(label="rocky9")), (1, "NOT_AN_EL8_GROUP_LOG"))
        self.assertEqual(self.verdict(self.log(), MATRIX_IDS)[0], 2)

    def test_the_verdict_needs_every_id_once_and_ok(self):
        self.assertEqual(self.verdict(self.log()), (0, "PASS_EL8_SSH_GROUP"))
        self.assertEqual(self.verdict(self.log(ids=EXPECTED[1:])), (1, "INCOMPLETE"))
        self.assertEqual(self.verdict(self.log(ids=EXPECTED + EXPECTED[:1])), (1, "INVALID_LOG"))
        self.assertEqual(self.verdict(self.log(ids=EXPECTED + ["el8ssh-other"])), (1, "INVALID_LOG"))
        self.assertEqual(self.verdict(self.log("SKIP")), (1, "INVALID_LOG")); self.assertEqual(self.verdict(self.log("NOT_APPLICABLE")), (1, "INVALID_LOG"))
        self.assertEqual(self.verdict(self.log(tail="== el8-ssh precondition MISSING x\n")), (1, "PRECONDITION_MISSING"))
        self.assertEqual(self.verdict(self.log().rsplit("== el8-ssh end", 1)[0]), (1, "INCOMPLETE"))
        self.assertEqual(self.verdict(self.log() + "more\n"), (1, "INCOMPLETE")); self.assertEqual(self.verdict(self.log().replace("passed=%d" % len(EXPECTED), "passed=1")), (1, "INCOMPLETE"))
        self.assertEqual(self.verdict(self.log("FAIL")), (1, "FAIL")); self.assertEqual(self.verdict(""), (1, "NOT_AN_EL8_GROUP_LOG"))


class Static(unittest.TestCase):
    def test_the_files_pass_the_release_checkers_sensitive_content_scan(self):
        cam = g.load_module(os.path.join(g.RELEASE, "check_acceptance_manifest.py"), "cam_el8")
        for f in (ENTRY, VERDICT, IDS):
            errors = []; cam.scan(g.text_of(f), "harness/" + os.path.basename(f), set(), set(), errors); self.assertEqual(errors, [])

    def test_script_rules(self):
        t = g.text_of(ENTRY); code = "\n".join(x for x in t.splitlines() if not x.lstrip().startswith("#"))
        subprocess.run(["bash", "-n", ENTRY], check=True); self.assertTrue(os.stat(ENTRY).st_mode & stat.S_IXUSR)
        self.assertNotRegex(code, r"StrictHostKeyChecking=(no|accept-new|ask)|ssh-keyscan|--nodeps|--enablerepo|config-manager|--nogpgcheck|\breboot\b|--repofrompath|downgrade")
        for c in EXPECTED:
            if c.startswith(("el8ssh-user", "el8ssh-service")):
                self.assertIn("check v122-%s ok" % c[7:], g.body())   # the text of acceptance-target.sh
            else:
                self.assertRegex(code, r"check %s ok" % c); self.assertRegex(code, r"check %s FAIL" % c)
        for c, n in re.findall(r"check (el8ssh-\S+) FAIL \"\$\(kbwhy (\d+)\)\"", code):
            self.assertRegex(code, r"if kbok %s; then check %s ok" % (n, c))
        # packages: the harness itself installs only attr and upgrades only libattr and the packages of the alignment
        self.assertEqual(sorted(set(re.findall(r"dnf -y -q (.+?)\"", code))), ["install attr", r"upgrade -- \$(rpm -qa --qf '%{NAME}\n' 'glibc*' libgcc libstdc++ zlib | sort -u)", "upgrade libattr"])


def RV_ARGS(d, label):
    return [d + "/raw.log", MATRIX_IDS, "2026-01-01T00:00:00Z", "0", g.TABLE, label]


if __name__ == "__main__":
    unittest.main()
