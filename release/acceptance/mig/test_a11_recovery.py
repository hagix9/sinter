"""Unit tests of vm/a11-hostkey-lib.sh (OD-PREP-R1, Owner #62 HIGH-01;
OD-PREP-R2 R2-M02, Owner #63: explicit host key states).

The recovery helpers of MIG-A11 stage (b) run against a temporary ssh
directory, a temporary backup directory and PATH stubs for stat (GNU
`stat -c` emulation), restorecon, sshd, systemctl and ssh. Real ssh-keygen
and sha256sum are used. Nothing touches /etc/ssh, no network, no VM.

Runs with /bin/bash (3.2 on macOS; the library avoids bash-4-only features)
and with any newer bash. Run from release/acceptance:
    python3 -m unittest discover -s mig -p 'test_a11_recovery.py'
"""
import os
import shutil
import stat
import subprocess
import tempfile
import textwrap
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
LIB = os.path.join(HERE, "vm", "a11-hostkey-lib.sh")
BASH = os.environ.get("A11_TEST_BASH", "/bin/bash")
SSH_KEYGEN = shutil.which("ssh-keygen")
SHA256SUM = shutil.which("sha256sum")

STAT_STUB = r'''#!/usr/bin/env python3
# GNU `stat -c FMT [--] FILE...` emulation for the tests (%a %U %G %C %n %s %i %Y).
import grp, os, pwd, sys
a = sys.argv[1:]
if not a or a[0] != "-c":
    sys.exit("stat stub: only -c is supported")
fmt = a[1]; files = [x for x in a[2:] if x != "--"]
db = os.environ["CTXDB"]; lie = os.environ.get("STUB_STAT_LIE", "")
rc = 0
for f in files:
    try:
        st = os.stat(f)
    except OSError:
        sys.stderr.write("stat: cannot stat '%s'\n" % f); rc = 1; continue
    ctxf = os.path.join(db, os.path.abspath(f).replace("/", "_"))
    ctx = open(ctxf).read().strip() if os.path.exists(ctxf) else "system_u:object_r:sshd_key_t:s0"
    mode = "%o" % (st.st_mode & 0o7777)
    if lie and lie in os.path.abspath(f):
        mode = "777"
    out = (fmt.replace("%a", mode).replace("%U", pwd.getpwuid(st.st_uid).pw_name)
              .replace("%G", grp.getgrgid(st.st_gid).gr_name).replace("%C", ctx)
              .replace("%n", f).replace("%s", str(st.st_size)).replace("%i", str(st.st_ino))
              .replace("%Y", str(int(st.st_mtime))))
    print(out)
sys.exit(rc)
'''

RESTORECON_STUB = r'''#!/bin/sh
# restorecon stub: STUB_RESTORECON=ok (label sshd_key_t) | noop | fail
echo "restorecon $*" >> "$CALLS"
[ "${STUB_RESTORECON:-ok}" = fail ] && exit 1
for f in "$@"; do
  [ "$f" = -- ] && continue
  [ "${STUB_RESTORECON:-ok}" = ok ] && printf 'system_u:object_r:sshd_key_t:s0\n' > "$CTXDB/$(printf '%s' "$(cd "$(dirname "$f")" && pwd)/$(basename "$f")" | tr / _)"
done
exit 0
'''

SSHD_STUB = r'''#!/bin/sh
echo "sshd $*" >> "$CALLS"
[ -n "${STUB_SSHD_T_MSG:-}" ] && echo "$STUB_SSHD_T_MSG" >&2
exit "${STUB_SSHD_T:-0}"
'''

SYSTEMCTL_STUB = r'''#!/bin/sh
echo "systemctl $*" >> "$CALLS"
case $1 in
  restart) exit "${STUB_RESTART:-0}";;
  is-active) exit "${STUB_ACTIVE:-0}";;
esac
exit 0
'''

SSH_STUB = r'''#!/bin/sh
# records the options, the pinned known_hosts key and whether the backup
# directory exists at the time of the reconnect
kh=
for a in "$@"; do case $a in UserKnownHostsFile=*) kh=${a#UserKnownHostsFile=};; esac; done
{ echo "ssh $*"; echo "ssh-kh $(cut -d' ' -f2,3 "$kh")"; echo "ssh-bk-exists $([ -d "$HK_BK" ] && echo 1 || echo 0)"; } >> "$CALLS"
exit "${STUB_SSH:-0}"
'''


def keygen(path):
    subprocess.run([SSH_KEYGEN, "-q", "-t", "ed25519", "-N", "", "-C", "synthetic-test", "-f", path],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def fingerprint(pub):
    out = subprocess.run([SSH_KEYGEN, "-l", "-E", "sha256", "-f", pub], check=True,
                         capture_output=True, text=True).stdout
    return out.split()[1]


def sha(path):
    import hashlib
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


@unittest.skipUnless(SSH_KEYGEN and SHA256SUM and os.path.exists(BASH),
                     "needs ssh-keygen, sha256sum and %s" % BASH)
class A11RecoveryTest(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="a11rec-")
        self.addCleanup(shutil.rmtree, self.t, True)
        self.stubs = os.path.join(self.t, "stubs"); os.mkdir(self.stubs)
        for name, body in (("stat", STAT_STUB), ("restorecon", RESTORECON_STUB), ("sshd", SSHD_STUB),
                           ("systemctl", SYSTEMCTL_STUB), ("ssh", SSH_STUB)):
            p = os.path.join(self.stubs, name)
            with open(p, "w") as f:
                f.write(body)
            os.chmod(p, 0o755)
        self.ssh = os.path.join(self.t, "etc-ssh"); os.mkdir(self.ssh)
        self.bk = os.path.join(self.t, "backup")
        self.ctxdb = os.path.join(self.t, "ctxdb"); os.mkdir(self.ctxdb)
        self.calls = os.path.join(self.t, "calls"); open(self.calls, "w").close()
        self.fix = os.path.join(self.t, "fixtures"); os.mkdir(self.fix)
        # the rebuilt host's own key set (b) and the original host's key (a)
        self.own = os.path.join(self.ssh, "ssh_host_ed25519_key")
        keygen(self.own)
        keygen(os.path.join(self.ssh, "ssh_host_ecdsa_key"))  # a second pair: the whole set is handled
        for f in os.listdir(self.ssh):
            os.chmod(os.path.join(self.ssh, f), 0o600 if f.endswith("_key") else 0o644)
        self.a = os.path.join(self.t, "a_key"); keygen(self.a); os.chmod(self.a, 0o600)
        self.fp_own = fingerprint(self.own + ".pub")
        self.fp_a = fingerprint(self.a + ".pub")
        self.own_sha = sha(self.own)
        st = os.stat(self.own)
        import grp, pwd
        self.modeown = "600 %s:%s" % (pwd.getpwuid(st.st_uid).pw_name, grp.getgrgid(st.st_gid).gr_name)
        self.pubmodeown = "644 %s:%s" % (pwd.getpwuid(st.st_uid).pw_name, grp.getgrgid(st.st_gid).gr_name)

    def run_lib(self, body, el=0, **env):
        script = textwrap.dedent("""\
            set -u
            HK_SSH_DIR="{ssh}"; HK_BK="{bk}"; HK_SSHD_BIN="{stubs}/sshd"; HK_UNIT=sshd
            HK_EL={el}; HK_CTL_KEY="{t}/ctl"; HK_TIMEOUT=10; HK_ACTIVE_WAIT=2
            HK_FIXTURES="{fix}"
            source "{lib}"
            product_writes_a() {{ cp -- "{a}" "{ssh}/ssh_host_ed25519_key"; chmod 0600 "{ssh}/ssh_host_ed25519_key"; cp -- "{a}.pub" "{ssh}/ssh_host_ed25519_key.pub"; chmod 0644 "{ssh}/ssh_host_ed25519_key.pub"; }}
            product_writes_a_private_only() {{ cp -- "{a}" "{ssh}/ssh_host_ed25519_key"; chmod 0600 "{ssh}/ssh_host_ed25519_key"; }}
            """).format(ssh=self.ssh, bk=self.bk, stubs=self.stubs, el=el, t=self.t, fix=self.fix,
                        lib=LIB, a=self.a) + textwrap.dedent(body)
        e = dict(os.environ)
        e.update({"PATH": self.stubs + os.pathsep + e["PATH"], "CTXDB": self.ctxdb,
                  "CALLS": self.calls, "HK_BK": self.bk})
        e.update({k: str(v) for k, v in env.items()})
        p = subprocess.run([BASH, "-c", script], capture_output=True, text=True, env=e, timeout=120)
        with open(self.calls) as f:
            calls = f.read()
        return p.returncode, p.stdout + p.stderr, calls

    def orig_args(self):
        # Owner #68 M-03: the record of the key and of its .pub (8 arguments)
        return ('"ssh_host_ed25519_key" "%s" "%s" "system_u:object_r:sshd_key_t:s0" "%s" '
                '"%s" "%s" "system_u:object_r:sshd_key_t:s0"') % (
            sha(self.a), self.modeown, self.fp_a, sha(self.a + ".pub"), self.pubmodeown)

    def assert_no_digest(self, out):
        for d in (self.own_sha, sha(self.a)):
            self.assertNotIn(d, out, "a key digest was printed")

    def assert_backup_kept(self):
        self.assertTrue(os.path.isdir(self.bk), "backup removed after a failure")
        self.assertTrue(os.path.exists(os.path.join(self.bk, "files", "ssh_host_ed25519_key")))
        self.assertEqual(sha(os.path.join(self.bk, "files", "ssh_host_ed25519_key")), self.own_sha)
        self.assertTrue(os.path.exists(os.path.join(self.bk, "RECOVERY-REQUIRED.txt")))
        self.assertFalse(os.path.exists(os.path.join(self.bk, "RECOVERED")))

    # --- success path ---------------------------------------------------
    def test_success_removes_backup_only_after_reconnect(self):
        rc, out, calls = self.run_lib("""
            trap hk_exit_trap EXIT
            hk_backup "%s" || exit 3
            product_writes_a
            hk_orig_phase %s
            hk_own_phase
            echo AFTER-OWN
            """ % (self.fp_own, self.orig_args()))
        self.assertEqual(rc, 0, out)
        self.assertIn("A11_HOSTKEY_STATE=clean", out)
        self.assertIn("AFTER-OWN", out)
        self.assertFalse(os.path.exists(self.bk), "backup not removed after verified recovery")
        self.assertFalse(os.path.exists(self.fix), "fixtures not removed after a clean state")
        self.assertEqual(sha(self.own), self.own_sha, "own key not back")
        # two reconnects: pinned to a's key, then to b's key; the backup existed during both
        kh = [l for l in calls.splitlines() if l.startswith("ssh-kh ")]
        self.assertEqual(len(kh), 2, calls)
        with open(self.a + ".pub") as f:
            self.assertEqual(kh[0].split(" ", 1)[1], " ".join(f.read().split()[:2]))
        with open(self.own + ".pub") as f:
            self.assertEqual(kh[1].split(" ", 1)[1], " ".join(f.read().split()[:2]))
        self.assertEqual([l for l in calls.splitlines() if l.startswith("ssh-bk-exists")],
                         ["ssh-bk-exists 1", "ssh-bk-exists 1"])
        for l in calls.splitlines():
            if l.startswith("ssh "):
                self.assertIn("StrictHostKeyChecking=yes", l)
                self.assertNotIn("accept-new", l); self.assertNotIn("=no", l)
                self.assertNotIn("/dev/null", l)
        # sshd -t precedes each restart
        seq = [l.split()[0] + ":" + l.split()[1] for l in calls.splitlines()
               if l.startswith(("sshd", "systemctl restart"))]
        self.assertEqual(seq, ["sshd:-t", "systemctl:restart", "sshd:-t", "systemctl:restart"])
        self.assert_no_digest(out)

    def test_el_restorecon_and_context_compare(self):
        rc, out, calls = self.run_lib("""
            trap hk_exit_trap EXIT
            hk_backup "%s" || exit 3
            product_writes_a
            printf 'unconfined_u:object_r:user_tmp_t:s0\\n' > "$CTXDB/$(printf '%%s' "%s/ssh_host_ed25519_key" | tr / _)"
            hk_orig_phase %s
            hk_own_phase
            """ % (self.fp_own, self.ssh, self.orig_args()), el=1)
        self.assertEqual(rc, 0, out)
        self.assertIn("SELinux context after restorecon system_u:object_r:sshd_key_t:s0: yes", out)
        self.assertIn("restorecon --", calls)
        self.assertIn("A11_HOSTKEY_STATE=clean", out)

    # --- failures -------------------------------------------------------
    def test_el_context_mismatch_is_safety_stop(self):
        rc, out, calls = self.run_lib("""
            trap hk_exit_trap EXIT
            hk_backup "%s" || exit 3
            product_writes_a
            printf 'unconfined_u:object_r:user_tmp_t:s0\\n' > "$CTXDB/$(printf '%%s' "%s/ssh_host_ed25519_key" | tr / _)"
            hk_orig_phase %s
            echo NEXT-STEP
            """ % (self.fp_own, self.ssh, self.orig_args()), el=1, STUB_RESTORECON="noop")
        self.assertEqual(rc, 3, out)
        self.assertNotIn("NEXT-STEP", out)
        self.assertNotIn("systemctl restart", calls, "unit restarted after a failed verification")
        self.assert_backup_kept()

    def test_restore_failure_keeps_backup(self):
        if os.geteuid() == 0:
            self.skipTest("root can write a 0400 file; the copy failure is simulated by file mode")
        rc, out, calls = self.run_lib("""
            trap hk_exit_trap EXIT
            hk_backup "%s" || exit 3
            product_writes_a
            hk_orig_phase %s
            chmod 0400 "%s/ssh_host_ed25519_key"    # the copy back cannot be written
            hk_own_phase
            echo NEXT-STEP
            """ % (self.fp_own, self.orig_args(), self.ssh))
        os.chmod(self.own, 0o600)
        self.assertEqual(rc, 3, out)
        self.assertIn("RECOVERY REQUIRED", out)
        self.assertIn("A11_HOSTKEY_STATE=RECOVERY-REQUIRED", out)
        self.assertNotIn("A11_HOSTKEY_STATE=clean", out)
        self.assertNotIn("NEXT-STEP", out)
        self.assertIn(self.bk, out)  # backup path in the block
        self.assert_backup_kept()
        self.assertTrue(os.path.isdir(self.fix), "fixtures removed after a failure")
        self.assert_no_digest(out)

    def test_sshd_t_failure_safety_stop_no_restart(self):
        rc, out, calls = self.run_lib("""
            trap hk_exit_trap EXIT
            hk_backup "%s" || exit 3
            product_writes_a
            hk_orig_phase %s
            echo NEXT-STEP
            """ % (self.fp_own, self.orig_args()), STUB_SSHD_T=1)
        self.assertEqual(rc, 3, out)
        self.assertIn("sshd -t failed", out)
        self.assertNotIn("NEXT-STEP", out)
        self.assertNotIn("systemctl restart", calls)
        self.assertNotIn("ssh-kh", calls)
        self.assert_backup_kept()
        self.assertTrue(os.path.isdir(self.fix))
        # the trap did not try an automatic put back after a recovery failure
        self.assertEqual(sha(self.own), sha(self.a))

    def test_unit_restart_failure_safety_stop(self):
        rc, out, calls = self.run_lib("""
            trap hk_exit_trap EXIT
            hk_backup "%s" || exit 3
            product_writes_a
            hk_orig_phase %s
            echo NEXT-STEP
            """ % (self.fp_own, self.orig_args()), STUB_RESTART=1)
        self.assertEqual(rc, 3, out)
        self.assertIn("systemctl restart sshd failed", out)
        self.assertNotIn("NEXT-STEP", out)
        self.assertNotIn("ssh-kh", calls)
        self.assert_backup_kept()

    def test_unit_not_active_safety_stop(self):
        rc, out, calls = self.run_lib("""
            trap hk_exit_trap EXIT
            hk_backup "%s" || exit 3
            product_writes_a
            hk_orig_phase %s
            echo NEXT-STEP
            """ % (self.fp_own, self.orig_args()), STUB_ACTIVE=3)
        self.assertEqual(rc, 3, out)
        self.assertIn("not active after restart", out)
        self.assertNotIn("NEXT-STEP", out)
        self.assert_backup_kept()

    def test_reconnect_failure_keeps_backup(self):
        rc, out, calls = self.run_lib("""
            trap hk_exit_trap EXIT
            hk_backup "%s" || exit 3
            hk_own_phase
            echo NEXT-STEP
            """ % self.fp_own, STUB_SSH=255)
        self.assertEqual(rc, 3, out)
        self.assertIn("reconnect with strict host key checking", out)
        self.assertNotIn("NEXT-STEP", out)
        self.assertEqual(len([l for l in calls.splitlines() if l.startswith("ssh-kh")]), 3)  # bounded retries
        self.assert_backup_kept()
        self.assertTrue(os.path.isdir(self.fix))

    def test_orig_fingerprint_mismatch_stops_before_restart(self):
        args = self.orig_args().replace(self.fp_a, self.fp_own)
        rc, out, calls = self.run_lib("""
            trap hk_exit_trap EXIT
            hk_backup "%s" || exit 3
            product_writes_a
            hk_orig_phase %s
            """ % (self.fp_own, args))
        self.assertEqual(rc, 3, out)
        self.assertNotIn("sshd -t", calls)
        self.assert_backup_kept()

    # --- Owner #68 M-03: key pair restored together, checked before any restart
    def test_m03_private_key_only_stops_before_sshd(self):
        # the odm-c67 A11-b state: a's private key with b's .pub
        rc, out, calls = self.run_lib("""
            trap hk_exit_trap EXIT
            hk_backup "%s" || exit 3
            product_writes_a_private_only
            hk_orig_phase %s
            echo NEXT-STEP
            """ % (self.fp_own, self.orig_args()))
        self.assertEqual(rc, 3, out)
        self.assertIn("ssh_host_ed25519_key.pub", out)
        self.assertNotIn("NEXT-STEP", out)
        self.assertNotIn("sshd -t", calls)
        self.assertNotIn("systemctl restart", calls)
        self.assert_backup_kept()
        self.assert_no_digest(out)

    def test_m03_sshd_t_pair_warning_stops_without_restart(self):
        rc, out, calls = self.run_lib("""
            trap hk_exit_trap EXIT
            hk_backup "%s" || exit 3
            product_writes_a
            hk_orig_phase %s
            echo NEXT-STEP
            """ % (self.fp_own, self.orig_args()),
            STUB_SSHD_T_MSG="Public key for /etc/ssh/ssh_host_ed25519_key does not match private key")
        self.assertEqual(rc, 3, out)
        self.assertIn("sshd -t reports a private/public key mismatch", out)
        self.assertIn("sshd -t says: Public key for", out)
        self.assertNotIn("NEXT-STEP", out)
        self.assertIn("sshd -t", calls)
        self.assertNotIn("systemctl restart", calls)
        self.assert_backup_kept()

    def test_m03_orig_phase_needs_the_pub_record(self):
        five = '"ssh_host_ed25519_key" "%s" "%s" "system_u:object_r:sshd_key_t:s0" "%s"' % (
            sha(self.a), self.modeown, self.fp_a)
        rc, out, calls = self.run_lib("""
            trap hk_exit_trap EXIT
            hk_backup "%s" || exit 3
            product_writes_a
            hk_orig_phase %s
            echo NEXT-STEP
            """ % (self.fp_own, five))
        self.assertEqual(rc, 3, out)
        self.assertIn("8 arguments, got 5", out)
        self.assertNotIn("sshd -t", calls)
        self.assert_backup_kept()

    def test_m03_success_reports_pair_and_clean_sshd_t(self):
        rc, out, calls = self.run_lib("""
            trap hk_exit_trap EXIT
            hk_backup "%s" || exit 3
            product_writes_a
            hk_orig_phase %s
            hk_own_phase
            """ % (self.fp_own, self.orig_args()))
        self.assertEqual(rc, 0, out)
        self.assertIn("key pair: the private key matches ssh_host_ed25519_key.pub", out)
        self.assertIn("original key: sshd -t ok (no key pair warning)", out)
        self.assertIn("ssh_host_ed25519_key.pub: copy sha256 equal: yes", out)
        self.assertIn("A11_HOSTKEY_STATE=clean", out)

    # --- Owner #69 C68-AUDIT-L01: the source pair is checked before collection
    def src_pair(self, key):
        p = subprocess.run([BASH, "-c", 'source "$1"; hk_src_pair "$2" "$3"', "x", LIB, key, self.t],
                           capture_output=True, text=True, timeout=60)
        return p.returncode, p.stdout + p.stderr

    def test_l01_source_pair_ok(self):
        rc, out = self.src_pair(self.own)
        self.assertEqual(rc, 0, out)
        self.assertIn("matches", out)
        self.assert_no_digest(out)

    def test_l01_source_pair_mismatch(self):
        shutil.copy(self.a + ".pub", self.own + ".pub")
        rc, out = self.src_pair(self.own)
        self.assertEqual(rc, 1, out)
        self.assertIn("does not match", out)

    def test_l01_source_pair_derivation_fails(self):
        with open(self.own, "w") as f:
            f.write("not a key\n")
        rc, out = self.src_pair(self.own)
        self.assertEqual(rc, 1, out)
        self.assertIn("could not be derived", out)

    def test_l01_source_pair_pub_missing(self):
        os.remove(self.own + ".pub")
        rc, out = self.src_pair(self.own)
        self.assertEqual(rc, 1, out)
        self.assertIn(".pub missing", out)

    def test_backup_verification_failure_aborts_before_overwrite(self):
        rc, out, calls = self.run_lib("""
            hk_backup "%s" || exit 3
            product_writes_a
            echo OVERWRITTEN
            """ % self.fp_own, STUB_STAT_LIE=os.path.join(os.path.basename(self.bk), "files"))
        self.assertEqual(rc, 3, out)
        self.assertIn("backup verification failed", out)
        self.assertNotIn("OVERWRITTEN", out)
        self.assertEqual(sha(self.own), self.own_sha)

    def test_existing_backup_dir_refused(self):
        os.mkdir(self.bk)
        rc, out, _ = self.run_lib("""
            hk_backup "%s" || exit 3
            echo OVERWRITTEN
            """ % self.fp_own)
        self.assertEqual(rc, 3, out)
        self.assertIn("already exists", out)
        self.assertNotIn("OVERWRITTEN", out)

    def test_backup_is_private(self):
        rc, out, _ = self.run_lib('hk_backup "%s" || exit 3\n' % self.fp_own)
        self.assertEqual(rc, 0, out)
        self.assertEqual(stat.S_IMODE(os.stat(self.bk).st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(os.stat(os.path.join(self.bk, "files")).st_mode), 0o700)
        names = sorted(os.listdir(os.path.join(self.bk, "files")))
        self.assertEqual(names, sorted(os.listdir(self.ssh) + ["SHA256SUMS"]))

    # --- EXIT trap --------------------------------------------------------
    def test_trap_after_failure_keeps_backup_and_evidence(self):
        rc, out, calls = self.run_lib("""
            trap hk_exit_trap EXIT
            hk_backup "%s" || exit 3
            product_writes_a
            hk_recover_fail "synthetic failure"
            """ % self.fp_own)
        self.assertEqual(rc, 3, out)
        self.assertIn("(trap) RECOVERY REQUIRED", out)
        self.assert_backup_kept()
        self.assertTrue(os.path.isdir(self.fix))
        self.assertNotIn("systemctl", calls)

    def test_trap_untouched_removes_backup_without_restart(self):
        rc, out, calls = self.run_lib("""
            trap hk_exit_trap EXIT
            hk_backup "%s" || exit 3
            exit 1
            """ % self.fp_own)
        self.assertEqual(rc, 1, out)
        self.assertIn("verified unchanged", out)
        self.assertIn("A11_HOSTKEY_STATE=clean", out)
        self.assertFalse(os.path.exists(self.bk))
        self.assertEqual(calls.strip(), "")

    def test_trap_interrupted_after_change_puts_own_key_back_verified(self):
        rc, out, calls = self.run_lib("""
            trap hk_exit_trap EXIT
            hk_backup "%s" || exit 3
            product_writes_a
            exit 1
            """ % self.fp_own)
        self.assertEqual(rc, 1, out)
        self.assertIn("putting the own key set back", out)
        self.assertIn("A11_HOSTKEY_STATE=clean", out)
        self.assertEqual(sha(self.own), self.own_sha)
        self.assertIn("ssh-bk-exists 1", calls)
        self.assertFalse(os.path.exists(self.bk))

    def test_trap_interrupted_and_put_back_fails(self):
        rc, out, calls = self.run_lib("""
            trap hk_exit_trap EXIT
            hk_backup "%s" || exit 3
            product_writes_a
            exit 1
            """ % self.fp_own, STUB_SSHD_T=1)
        self.assertEqual(rc, 3, out)
        self.assertNotIn("A11_HOSTKEY_STATE=clean", out)
        self.assert_backup_kept()
        self.assertTrue(os.path.isdir(self.fix))

    # --- OD-PREP-R2 (R2-M02): explicit states ------------------------------
    def assert_not_clean_kept(self, out, rc, phase):
        self.assertEqual(rc, 3, out)
        self.assertNotIn("A11_HOSTKEY_STATE=clean", out)
        self.assertIn("A11_HOSTKEY_STATE=RECOVERY-REQUIRED", out)
        self.assertIn("A11_HOSTKEY_PHASE=%s" % phase, out)
        self.assertTrue(os.path.isdir(self.fix), "fixtures removed (cleanup ran) in an abnormal state")
        self.assertIn("(trap) RECOVERY REQUIRED", out)

    def test_r2_backup_copy_fails_midway_keeps_partial_backup(self):
        if os.geteuid() == 0:
            self.skipTest("root can read a 0000 file; the copy failure is simulated by file mode")
        second = os.path.join(self.ssh, "ssh_host_ecdsa_key.pub")   # 2nd file in glob order
        os.chmod(second, 0)
        self.addCleanup(os.chmod, second, 0o644)
        rc, out, calls = self.run_lib("""
            trap hk_exit_trap EXIT
            hk_backup "%s" || exit 3
            product_writes_a
            echo OVERWRITTEN
            """ % self.fp_own)
        self.assert_not_clean_kept(out, rc, "backup-in-progress")
        self.assertIn("copy of ssh_host_ecdsa_key.pub failed", out)
        self.assertNotIn("OVERWRITTEN", out)
        self.assertEqual(sha(self.own), self.own_sha, "host key changed after a failed backup")
        self.assertTrue(os.path.exists(os.path.join(self.bk, "files", "ssh_host_ecdsa_key")), "partial backup removed")
        self.assertTrue(os.path.exists(os.path.join(self.bk, "RECOVERY-REQUIRED.txt")))
        self.assertNotIn("systemctl", calls)

    def test_r2_backup_verification_fails_with_trap_not_clean(self):
        rc, out, calls = self.run_lib("""
            trap hk_exit_trap EXIT
            hk_backup "%s" || exit 3
            product_writes_a
            echo OVERWRITTEN
            """ % self.fp_own, STUB_STAT_LIE=os.path.join(os.path.basename(self.bk), "files"))
        self.assert_not_clean_kept(out, rc, "backup-in-progress")
        self.assertIn("backup verification failed", out)
        self.assertNotIn("OVERWRITTEN", out)
        self.assertTrue(os.path.isdir(os.path.join(self.bk, "files")), "backup removed after a failed verification")
        self.assertEqual(sha(self.own), self.own_sha)

    def test_r2_existing_backup_refused_untouched_no_cleanup(self):
        os.mkdir(self.bk, 0o700)
        sentinel = os.path.join(self.bk, "left-by-an-earlier-run")
        with open(sentinel, "w") as f:
            f.write("synthetic\n")
        rc, out, calls = self.run_lib("""
            trap hk_exit_trap EXIT
            hk_backup "%s" || exit 3
            echo OVERWRITTEN
            """ % self.fp_own)
        self.assert_not_clean_kept(out, rc, "pre-existing-backup")
        self.assertIn("already exists", out)
        self.assertNotIn("OVERWRITTEN", out)
        self.assertEqual(os.listdir(self.bk), ["left-by-an-earlier-run"], "the pre-existing backup was written to")
        self.assertEqual(calls.strip(), "")
        self.assertEqual(sha(self.own), self.own_sha)

    def test_r2_stage_script_pre_abort_with_existing_backup(self):
        with open(os.path.join(HERE, "vm", "vm-a11-b.sh")) as f:
            b = f.read()
        defs = "\n".join(l for l in b[b.index("HK_BK_DEFAULT="):b.index("CFP=${1:-}")].splitlines()
                         if not l.lstrip().startswith("#"))
        for exists in (True, False):
            if exists:
                os.mkdir(self.bk, 0o700)
            p = subprocess.run([BASH, "-c", 'set -u\nHK_BK="%s"\n%s\npre_abort "usage" 2\n' % (self.bk, defs)],
                               capture_output=True, text=True, timeout=30)
            out = p.stdout + p.stderr
            if exists:
                self.assertEqual(p.returncode, 3, out)
                self.assertNotIn("A11_HOSTKEY_STATE=clean", out)
                self.assertIn("A11_HOSTKEY_STATE=RECOVERY-REQUIRED", out)
                self.assertIn("A11_HOSTKEY_PHASE=pre-existing-backup", out)
                self.assertEqual(os.listdir(self.bk), [])
                os.rmdir(self.bk)
            else:
                self.assertEqual(p.returncode, 2, out)
                self.assertIn("A11_HOSTKEY_STATE=clean", out)
        # the explicit check runs before the EXIT trap is installed and before the backup
        self.assertLess(b.index('{ [ -e "$HK_BK" ] || [ -L "$HK_BK" ]; } && pre_existing'), b.index("trap hk_exit_trap EXIT"))
        self.assertNotIn("A11_HOSTKEY_STATE=UNKNOWN", b)

    def test_r2_recovery_failure_keeps_everything_with_phase(self):
        rc, out, calls = self.run_lib("""
            trap hk_exit_trap EXIT
            hk_backup "%s" || exit 3
            hk_mark_keys_changing
            product_writes_a
            hk_orig_phase %s
            echo NEXT-STEP
            """ % (self.fp_own, self.orig_args()), STUB_SSHD_T=1)
        self.assertEqual(rc, 3, out)
        self.assertNotIn("A11_HOSTKEY_STATE=clean", out)
        self.assertIn("A11_HOSTKEY_PHASE=keys-changed", out)
        self.assertNotIn("NEXT-STEP", out)
        self.assert_backup_kept()
        self.assertTrue(os.path.isdir(self.fix))

    def test_r2_backup_removal_failure_after_recovery_not_clean(self):
        if os.geteuid() == 0:
            self.skipTest("root can remove a file in a 0500 directory; the removal failure is simulated by file mode")
        rc, out, calls = self.run_lib("""
            trap hk_exit_trap EXIT
            hk_backup "%s" || exit 3
            mkdir -p "$HK_BK/work/locked" && : > "$HK_BK/work/locked/f" && chmod 0500 "$HK_BK/work/locked"
            hk_mark_keys_changing
            product_writes_a
            hk_orig_phase %s
            hk_own_phase
            echo NEXT-STEP
            """ % (self.fp_own, self.orig_args()))
        locked = os.path.join(self.bk, "work", "locked")
        if os.path.isdir(locked):
            os.chmod(locked, 0o700)
        self.assertEqual(rc, 3, out)
        self.assertIn("state recovery-verified", out)
        self.assertIn("backup removed: NO", out)
        self.assertNotIn("A11_HOSTKEY_STATE=clean", out)
        self.assertIn("A11_HOSTKEY_STATE=RECOVERY-REQUIRED", out)
        self.assertIn("A11_HOSTKEY_PHASE=recovery-verified", out)
        self.assertNotIn("NEXT-STEP", out)
        self.assertTrue(os.path.isdir(self.bk))
        self.assertTrue(os.path.isdir(self.fix), "fixtures removed although the backup could not be removed")
        self.assertEqual(sha(self.own), self.own_sha)   # the keys themselves are back

    def test_r2_untouched_backup_removal_failure_not_clean(self):
        if os.geteuid() == 0:
            self.skipTest("root can remove a file in a 0500 directory")
        rc, out, calls = self.run_lib("""
            trap hk_exit_trap EXIT
            hk_backup "%s" || exit 3
            mkdir -p "$HK_BK/work/locked" && : > "$HK_BK/work/locked/f" && chmod 0500 "$HK_BK/work/locked"
            exit 1
            """ % self.fp_own)
        locked = os.path.join(self.bk, "work", "locked")
        if os.path.isdir(locked):
            os.chmod(locked, 0o700)
        self.assertEqual(rc, 3, out)
        self.assertNotIn("A11_HOSTKEY_STATE=clean", out)
        self.assertIn("A11_HOSTKEY_PHASE=backup-verified", out)
        self.assertTrue(os.path.isdir(self.fix))

    def test_r2_normal_recovery_clean_only_at_the_end(self):
        rc, out, calls = self.run_lib("""
            trap hk_exit_trap EXIT
            echo "S0=$HK_STATE"
            hk_backup "%s" || exit 3
            echo "S1=$HK_STATE"
            hk_mark_keys_changing
            echo "S2=$HK_STATE"
            product_writes_a
            hk_orig_phase %s
            echo "S3=$HK_STATE"
            hk_own_phase
            echo "S4=$HK_STATE"
            """ % (self.fp_own, self.orig_args()))
        self.assertEqual(rc, 0, out)
        for st in ("S0=before-backup", "S1=backup-verified", "S2=keys-changed", "S3=keys-changed",
                   "S4=recovery-verified"):
            self.assertIn(st, out)
        self.assertEqual(out.count("A11_HOSTKEY_STATE="), 1, out)
        self.assertLess(out.index("state recovery-verified"), out.index("backup removed: yes"))
        self.assertLess(out.index("backup removed: yes"), out.index("S4="))
        self.assertLess(out.index("S4="), out.index("A11_HOSTKEY_STATE=clean"))
        self.assertFalse(os.path.exists(self.bk))
        self.assertFalse(os.path.exists(self.fix))

    def test_r2_keys_changing_requires_verified_backup(self):
        rc, out, calls = self.run_lib("""
            trap hk_exit_trap EXIT
            hk_mark_keys_changing
            echo APPLIED
            """)
        self.assert_not_clean_kept(out, rc, "before-backup")
        self.assertNotIn("APPLIED", out)


class A11ScriptStaticTest(unittest.TestCase):
    """Static checks of the stage scripts and the driver (no execution)."""

    def read(self, rel):
        with open(os.path.join(HERE, rel)) as f:
            return f.read()

    def test_m03_stage_a_collects_and_records_the_pub(self):
        a = open(os.path.join(HERE, "vm", "vm-a11-a.sh")).read()
        self.assertIn("--include-secret $HKF --include-secret $HKF.pub", a)
        self.assertIn("hk-pub-record", a); self.assertIn("hk-pub-bytes.sha", a)
        b = open(os.path.join(HERE, "vm", "vm-a11-b.sh")).read()
        self.assertIn('"$(cat $B/in/hk-pub-bytes.sha)" "$PUB_MODE $PUB_OWN" "$PUB_CTX"', b)
        self.assertIn("has no record of $HKF.pub", b)

    def test_l01_stage_a_stops_before_collection(self):
        a = open(os.path.join(HERE, "vm", "vm-a11-a.sh")).read()
        i, j = a.index("hk_src_pair $HKF $A ||"), a.index("discover snmige-src")
        self.assertLess(i, j)
        self.assertIn("exit 3", a[i:a.index("\n", i)])
        self.assertLess(a.index("hk_src_pair $HKF $A ||"), a.index("mkdir -m 0755 $CD"))

    def test_no_host_key_checking_bypass(self):
        for rel in ("vm/vm-a11-a.sh", "vm/vm-a11-b.sh", "vm/vm-a11-c.sh", "vm/a11-hostkey-lib.sh",
                    "run-mig-e2e.sh", "vm/vm-sigkill.sh", "vm/sigkill-lib.sh"):
            code = [l for l in self.read(rel).splitlines() if not l.lstrip().startswith("#")]
            for bad in ("StrictHostKeyChecking=no", "StrictHostKeyChecking=accept-new",
                        "UserKnownHostsFile=/dev/null"):
                hits = [i for i, l in enumerate(code) if bad in l]
                self.assertFalse(hits, "%s: code line(s) contain %s" % (rel, bad))

    def test_console_ready_required(self):
        b = self.read("vm/vm-a11-b.sh")
        self.assertIn('[ "${2:-}" = --console-ready ]', b)
        # the refusal comes before the first change (backup / mkdir / trap)
        self.assertLess(b.index("--console-ready ]"), b.index("hk_backup \"$CFP\""))
        self.assertLess(b.index("--console-ready ]"), b.index("mkdir -m 0700 $B"))
        d = self.read("run-mig-e2e.sh")
        self.assertIn("--a11-console-ready) cready=1", d)
        self.assertIn('vm-a11-b.sh "$cfp" --console-ready', d)
        self.assertIn("A11_HOSTKEY_STATE=clean", d)

    def test_b0_literal_plan_kept(self):
        b = self.read("vm/vm-a11-b.sh")
        self.assertIn("B-0 literal command of the plan (no --allow-overwrite)", b)
        self.assertLess(b.index("== B-0"), b.index("--allow-overwrite --output-dir"))

    def test_backup_before_first_apply(self):
        b = self.read("vm/vm-a11-b.sh")
        self.assertLess(b.index('hk_backup "$CFP"'), b.index("ph apply1 apply"))

    def test_driver_refuses_a11b_without_flag(self):
        tmp = tempfile.mkdtemp(prefix="a11drv-")
        self.addCleanup(shutil.rmtree, tmp, True)
        xfer = os.path.join(tmp, "x"); os.mkdir(xfer, 0o700)
        open(os.path.join(xfer, "a11-a.tar"), "w").close()
        p = subprocess.run(["bash", os.path.join(HERE, "run-mig-e2e.sh"), "--guest", "ssh:none.invalid",
                            "--binary", "/x", "--evidence", os.path.join(tmp, "ev"), "--kind", "measure-only",
                            "--source-commit", "0" * 40, "--steps", "a11-b", "--a11-transfer", xfer,
                            "--a11-console-fp", "SHA256:" + "A" * 43],
                           capture_output=True, text=True, timeout=30)
        self.assertEqual(p.returncode, 2, p.stdout + p.stderr)
        self.assertIn("--a11-console-ready", p.stderr)
        self.assertFalse(os.path.exists(os.path.join(tmp, "ev")))


if __name__ == "__main__":
    unittest.main()
