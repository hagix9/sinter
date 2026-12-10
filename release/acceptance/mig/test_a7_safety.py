"""MIG-A7 cleanup / safety stop (OD-MEASURE M-01, Owner #64; MEDIUM-01/02, Owner #65).

The trap of vm/vm-a7-diskfull.sh is run with PATH stubs for mountpoint, umount
and findmnt and a fake /proc (PROC / OWNER_UID set by the test), so it runs on macOS (bash 3.2) without
mounting anything. A verified cleanup prints A7_CLEANUP_STATE=clean; anything
left or not checkable prints A7_CLEANUP_STATE=SAFETY-STOP and exits 3 with the
work directory and the mounts kept; a lazy umount is never used. The driver
cleans up only after a clean record. Run from release/acceptance:
python3 -m unittest mig.test_a7_safety
"""
import os
import shutil
import stat
import subprocess
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))


def read(rel):
    with open(os.path.join(HERE, rel)) as f:
        return f.read()


def code_lines(text):
    return [l for l in text.splitlines() if not l.lstrip().startswith("#")]


# state: $A7S/<basename of mount> exists = mounted
STUBS = {
    "mountpoint": '#!/bin/sh\n[ "$1" = -q ] && shift\n[ -e "$A7S/$(basename "$1")" ]\n',
    "umount": '#!/bin/sh\necho "umount $*" >> "$A7S/umount.log"\n'
              'case "$1" in -l|--lazy|-*l*) exit 0;; esac\n'   # a lazy umount "succeeds" (asserted never used)
              '[ -n "$UMOUNT_FAIL" ] && exit 32\n'
              '[ -n "$UMOUNT_NOOP" ] && exit 0\n'
              'rm -rf "$1"/out "$1"/.snmige-a7-owner; rm -f "$A7S/$(basename "$1")"\n',
    "findmnt": '#!/bin/sh\n'
               'case "$*" in\n'
               '  *" -T "*) for a; do m=$a; done; t=${m%/out};\n'
               '    case "$FMODE" in\n'
               '      tfailgood) printf "%s\\n" "$t"; exit 1;;\n'
               '      tfailafterdd) if [ -s "$A7S/dd.log" ]; then printf "%s\\n" "$t"; exit 1; fi; printf "%s\\n" "$t";;\n'
               '      twrong) printf "%s\\n" "/somewhere/else";;\n'
               '      *) printf "%s\\n" "$t";;\n'
               '    esac;;\n'
               '  *" -M "*) for a; do m=$a; done; [ -e "$A7S/$(basename "$m")" ] || exit 0;\n'
               '    case "$FMODE" in\n'
               '      pad) printf "%s  tmpfs\\t%s \\n" "${FM_SRC:-snmige-a7}" "$m";;\n'
               '      failgood) printf "%s tmpfs %s\\n" "${FM_SRC:-snmige-a7}" "$m"; exit 1;;\n'
               '      empty) ;;\n'
               '      multi) printf "%s tmpfs %s\\n%s tmpfs %s\\n" "${FM_SRC:-snmige-a7}" "$m" "${FM_SRC:-snmige-a7}" "$m";;\n'
               '      wrongtype) printf "%s ext4 %s\\n" "${FM_SRC:-snmige-a7}" "$m";;\n'
               '      wrongtarget) printf "%s tmpfs %s\\n" "${FM_SRC:-snmige-a7}" "/elsewhere";;\n'
               '      *) printf "%s tmpfs %s\\n" "${FM_SRC:-snmige-a7}" "$m";;\n'
               '    esac;;\n'
               '  *" -S "*) [ "$FMODE" = listfail ] && exit 2; [ "$FMODE" = listzero ] && exit 0;'
               '    [ "$FMODE" = listnone1 ] && [ -z "$(ls "$A7S"/snmige-a7-* 2>/dev/null)" ] && exit 1; found=;'
               '    for f in "$A7S"/snmige-a7-*; do [ -e "$f" ] && { echo "x"; found=1; }; done; [ -n "$found" ] || exit 1;;\n'
               'esac\nexit 0\n',
    "df": '#!/bin/sh\nfor a; do last=$a; done\n'
          'case "$DF_MODE" in\n'
          '  fail) exit 1;;\n'
          '  failgood) printf "Filesystem 1K-blocks Used Available Use%% Mounted on\\ntmpfs %s 4 %s 1%% %s\\n" "${DF_SIZE:-8192}" "${DF_AVAIL:-8188}" "${DF_MOUNT:-$last}"; exit 1;;\n'
          '  garbage) printf "Filesystem 1K-blocks Used Available Use%% Mounted on\\ntmpfs abc def ghi 1%% %s\\n" "${DF_MOUNT:-$last}";;\n'
          '  *) printf "Filesystem 1K-blocks Used Available Use%% Mounted on\\ntmpfs %s 4 %s 1%% %s\\n" "${DF_SIZE:-8192}" "${DF_AVAIL:-8188}" "${DF_MOUNT:-$last}";;\n'
          'esac\n',
    "dd": '#!/bin/sh\necho "dd $*" >> "$A7S/dd.log"\nexit 0\n',
    # rm: only the work-directory removal is steered (RM_MODE), everything else is the real rm
    "rm": '#!/bin/sh\nfor a; do last=$a; done\n'
          'if [ -n "$RM_MODE" ] && [ "$last" = "$A7_WORK" ]; then\n'
          '  echo "rm $*" >> "$A7S/rm.log"\n'
          '  case $RM_MODE in fail) exit 1;; noop) exit 0;;\n'
          '    hideparent) /bin/rm -rf "$last"; chmod 000 "$(dirname "$last")"; exit 0;; esac\n'
          'fi\nexec /bin/rm "$@"\n',
    # readlink: RACE_DIR = a process that exits while it is being read (its /proc entry vanishes)
    "readlink": '#!/bin/sh\n'
                'if [ -n "$RACE_DIR" ]; then case "$1" in "$RACE_DIR"/*) /bin/rm -rf "$RACE_DIR"; exit 1;; esac; fi\n'
                'exec /usr/bin/readlink "$@"\n',
}
LIVE_STAT = "%d (proc) S 1 %d %d 0 -1 4194560 0 0 0 0 1 1 0 0 20 0 1 0 100 0 0\n"
KTHREAD_STAT = "%d (kworker/0:1) I 2 0 0 0 -1 69238880 0 0 0 0 0 1 0 0 20 0 1 0 5 0 0\n"
ZOMBIE_STAT = "%d (defunct) Z 1 %d %d 0 -1 4194572 0 0 0 0 0 0 0 0 20 0 1 0 100 0 0\n"


class A7Cleanup(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="a7safe-", dir=os.environ.get("TMPDIR"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.bin = os.path.join(self.tmp, "bin"); os.mkdir(self.bin)
        for n, body in STUBS.items():
            p = os.path.join(self.bin, n)
            with open(p, "w") as f:
                f.write(body)
            os.chmod(p, stat.S_IRWXU)
        self.state = os.path.join(self.tmp, "state"); os.mkdir(self.state)
        self.m1 = os.path.join(self.tmp, "snmige-a7-small")
        self.m2 = os.path.join(self.tmp, "snmige-a7-big")
        self.wp = os.path.join(self.tmp, "wp"); os.mkdir(self.wp)
        self.addCleanup(os.chmod, self.wp, 0o700)
        self.a7 = os.path.join(self.wp, "work-a7"); os.mkdir(self.a7)
        with open(os.path.join(self.a7, ".snmige-a7-owner"), "w") as f:
            f.write("tok123\n")
        self.proc = os.path.join(self.tmp, "proc"); os.makedirs(os.path.join(self.proc, "self"))
        self.prod = os.path.join(self.tmp, "sinter"); open(self.prod, "w").close()
        for m in (self.m1, self.m2):
            os.mkdir(m); os.mkdir(os.path.join(m, "out"))
            with open(os.path.join(m, ".snmige-a7-owner"), "w") as f:
                f.write("tok123\n")
            open(os.path.join(self.state, os.path.basename(m)), "w").close()
        self.proc_pid(1, cwd="/", exe="/usr/lib/systemd/systemd", fds={"0": "/dev/null"})   # an ordinary process
        t = read("vm/vm-a7-diskfull.sh")
        funcs = (t[t.index("cleanup() {"):t.index("A7TOK=$(od ")]   # the functions only (the token is the test's)
                 + t[t.index("dfk() {"):t.index("CAN=$(cat")])
        self.lib = os.path.join(self.tmp, "funcs.sh")
        with open(self.lib, "w") as f:
            f.write(funcs)

    def proc_pid(self, pid, cwd="/", exe="/usr/bin/bash", fds=None, stat_line=LIVE_STAT, root="/"):
        """A fake /proc/PID with stat, cwd, root, exe and fd links (None = link absent)."""
        d = os.path.join(self.proc, str(pid)); os.makedirs(os.path.join(d, "fd"))
        with open(os.path.join(d, "stat"), "w") as f:
            f.write(stat_line.replace("%d", str(pid)))
        for name, target in (("cwd", cwd), ("root", root), ("exe", exe)):
            if target is not None:
                os.symlink(target, os.path.join(d, name))
        for n, target in (fds or {}).items():
            os.symlink(target, os.path.join(d, "fd", n))
        return d

    def mounted(self, m):
        return os.path.exists(os.path.join(self.state, os.path.basename(m)))

    def assert_nothing_touched(self):
        self.assertEqual(self.umounts(), "", "no umount may run")
        for m in (self.m1, self.m2):
            self.assertTrue(os.path.isdir(m) and self.mounted(m), "%s must stay mounted and present" % m)
        self.assertTrue(os.path.isfile(os.path.join(self.a7, ".snmige-a7-owner")), "work directory kept")

    def run_cleanup(self, rc=0, proc=None, **env_over):
        env = dict(os.environ, PATH=self.bin + ":/usr/bin:/bin", A7S=self.state, A7_WORK=self.a7)
        env.update(env_over)
        script = ('set -u; M1="%s"; M2="%s"; SRC=snmige-a7; A7="%s"; S="%s"; PROC="%s"; A7TOK=tok123; OWNER_UID=%d; '
                  '. "%s"; cleanup %d' % (self.m1, self.m2, self.a7, self.prod, proc or self.proc, os.getuid(), self.lib, rc))
        return subprocess.run(["bash", "-c", script], capture_output=True, text=True, env=env, timeout=60)

    def umounts(self):
        p = os.path.join(self.state, "umount.log")
        return open(p).read() if os.path.exists(p) else ""

    def assert_stop(self, p):
        self.assertEqual(p.returncode, 3, p.stdout + p.stderr)
        self.assertIn("A7_CLEANUP_STATE=SAFETY-STOP", p.stdout)
        self.assertNotIn("A7_CLEANUP_STATE=clean", p.stdout)
        self.assertTrue(os.path.isdir(self.a7), "work directory (evidence) must be kept")
        for call in self.umounts().splitlines():
            self.assertFalse(call.split()[1].startswith("-"), call)   # never an option such as -l / --lazy

    # ---- Owner #74 LOW-01: findmnt output shape and exit-code handling ----
    def test_findmnt_padded_output_is_owned(self):
        # multiple spaces, a tab and a trailing space still identify the
        # mount (the #74 guest observation); cleanup proceeds and is clean
        p = self.run_cleanup(0, FMODE="pad")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("A7_CLEANUP_STATE=clean", p.stdout)

    def test_findmnt_failure_with_good_output_is_not_owned(self):
        # a findmnt failure must not be masked by the normalization pipe:
        # output that looks right but comes with rc=1 is not ownership
        p = self.run_cleanup(0, FMODE="failgood")
        self.assert_stop(p)
        self.assert_nothing_touched()

    def test_findmnt_empty_output_is_not_owned(self):
        p = self.run_cleanup(0, FMODE="empty")
        self.assert_stop(p)
        self.assert_nothing_touched()

    def test_findmnt_multiline_output_is_not_owned(self):
        p = self.run_cleanup(0, FMODE="multi")
        self.assert_stop(p)
        self.assert_nothing_touched()

    def test_findmnt_wrong_fstype_is_not_owned(self):
        p = self.run_cleanup(0, FMODE="wrongtype")
        self.assert_stop(p)
        self.assert_nothing_touched()

    def test_findmnt_no_match_rc1_empty_is_zero_mounts(self):
        # real findmnt exits 1 with empty output when nothing matches:
        # that is a successful empty list, so cleanup can finish clean
        p = self.run_cleanup(0, FMODE="listnone1")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("A7_CLEANUP_STATE=clean", p.stdout)

    def test_findmnt_mount_list_failure_is_not_zero_mounts(self):
        # findmnt -S failing must not be misread as "no mounts left": the
        # cleanup stops and the work directory is kept
        p = self.run_cleanup(0, FMODE="listfail")
        self.assert_stop(p)
        self.assertTrue(os.path.isdir(self.a7))

    # ---- Owner #75 LOW-01: verify_iso/dfk exit-code and shape handling ----
    def run_verify(self, **env_over):
        env = dict(os.environ, PATH=self.bin + ":/usr/bin:/bin", A7S=self.state, A7_WORK=self.a7)
        env.update(env_over)
        script = ('set -u; SRC=snmige-a7; A7TOK=tok123; OWNER_UID=%d; . "%s"; '
                  'verify_iso "%s" 8192' % (os.getuid(), self.lib, self.m1))
        return subprocess.run(["bash", "-c", script], capture_output=True, text=True, env=env, timeout=60)

    def run_dfk(self, col, **env_over):
        env = dict(os.environ, PATH=self.bin + ":/usr/bin:/bin", A7S=self.state, A7_WORK=self.a7)
        env.update(env_over)
        script = ('set -u; SRC=snmige-a7; A7TOK=tok123; OWNER_UID=%d; . "%s"; '
                  'dfk "%s" %d' % (os.getuid(), self.lib, self.m1, col))
        return subprocess.run(["bash", "-c", script], capture_output=True, text=True, env=env, timeout=60)

    def run_fill(self, uid=None, **env_over):
        env = dict(os.environ, PATH=self.bin + ":/usr/bin:/bin", A7S=self.state, A7_WORK=self.a7)
        env.update(env_over)
        script = ('set -u; SRC=snmige-a7; A7TOK=tok123; OWNER_UID=%d; PROC="%s"; '
                  '. "%s"; fill "%s" 0 8192' % (os.getuid() if uid is None else uid, self.proc, self.lib, self.m1))
        return subprocess.run(["bash", "-c", script], capture_output=True, text=True, env=env, timeout=60)

    def dd_calls(self):
        p = os.path.join(self.state, "dd.log")
        return open(p).read() if os.path.exists(p) else ""

    def test_verify_iso_accepts_good_findmnt_and_df(self):
        p = self.run_verify()
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("isolated:", p.stdout)

    def test_verify_iso_rejects_findmnt_T_failure_with_good_output(self):
        p = self.run_verify(FMODE="tfailgood")
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        self.assertIn("findmnt -T failed", p.stdout)

    def test_verify_iso_rejects_wrong_target_from_findmnt_T(self):
        p = self.run_verify(FMODE="twrong")
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)

    def test_verify_iso_rejects_df_failure(self):
        p = self.run_verify(DF_MODE="fail")
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)

    def test_verify_iso_rejects_df_failure_with_good_output(self):
        p = self.run_verify(DF_MODE="failgood")
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)

    def test_verify_iso_rejects_df_garbage_values(self):
        p = self.run_verify(DF_MODE="garbage")
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)

    def test_verify_iso_rejects_wrong_capacity(self):
        # avail stays within the (wrong) size so dfk's own range check passes
        # and the failure is the expected-size comparison itself
        p = self.run_verify(DF_SIZE="4096", DF_AVAIL="4092")
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        self.assertIn("expected 8192", p.stdout)

    def test_verify_iso_rejects_wrong_fstype_and_target(self):
        for mode in ("wrongtype", "wrongtarget"):
            p = self.run_verify(FMODE=mode)
            self.assertEqual(p.returncode, 1, (mode, p.stdout + p.stderr))

    def test_dfk_values_and_failures(self):
        p = self.run_dfk(2)
        self.assertEqual((p.returncode, p.stdout.strip()), (0, "8192"), p.stdout + p.stderr)
        p = self.run_dfk(4)
        self.assertEqual((p.returncode, p.stdout.strip()), (0, "8188"), p.stdout + p.stderr)
        for env in ({"DF_MODE": "fail"}, {"DF_MODE": "failgood"}, {"DF_MODE": "garbage"}):
            p = self.run_dfk(2, **env)
            self.assertEqual(p.returncode, 1, (env, p.stdout + p.stderr))
            self.assertEqual(p.stdout.strip(), "", (env, p.stdout))

    def test_fill_writes_nothing_when_isolation_fails(self):
        # findmnt -T failure: verify_iso fails inside fill, so dd never runs
        p = self.run_fill(FMODE="tfailgood")
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        self.assertEqual(self.dd_calls(), "")

    def test_fill_writes_nothing_when_df_fails(self):
        p = self.run_fill(DF_MODE="fail")
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        self.assertEqual(self.dd_calls(), "")

    # ---- Owner #76: pre-write ownership proof and stricter dfk ----
    def test_fill_writes_nothing_when_owner_token_missing(self):
        os.remove(os.path.join(self.m1, ".snmige-a7-owner"))
        p = self.run_fill()
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        self.assertIn("ownership", p.stdout)
        self.assertEqual(self.dd_calls(), "")

    def test_fill_writes_nothing_when_owner_token_mismatches(self):
        with open(os.path.join(self.m1, ".snmige-a7-owner"), "w") as f:
            f.write("wrong-token\n")
        p = self.run_fill()
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        self.assertEqual(self.dd_calls(), "")

    def test_fill_writes_nothing_when_owner_uid_mismatches(self):
        p = self.run_fill(uid=os.getuid() + 100000)
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        self.assertEqual(self.dd_calls(), "")

    def test_verify_iso_rejects_df_for_another_filesystem(self):
        p = self.run_verify(DF_MOUNT="/somewhere/else")
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)

    def test_verify_iso_rejects_avail_over_size(self):
        p = self.run_verify(DF_AVAIL="99999")
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        self.assertEqual(self.dd_calls(), "")

    def test_dfk_rejects_huge_values(self):
        p = self.run_dfk(2, DF_SIZE="99999999999999999999", DF_AVAIL="1")
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        self.assertEqual(p.stdout.strip(), "")

    # ---- Owner #77 LOW-01: avail=0 is valid; re-verify before the 2nd dd ----
    def test_dfk_accepts_zero_avail(self):
        p = self.run_dfk(4, DF_AVAIL="0")
        self.assertEqual((p.returncode, p.stdout.strip()), (0, "0"), p.stdout + p.stderr)
        p = self.run_verify(DF_AVAIL="0")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)

    def test_fill_runs_second_dd_only_after_reverify(self):
        # the df stub keeps reporting avail=8188, so after both writes the
        # fill is NOT-REACHED (rc 2); the point here is that the second dd
        # ran because the immediate re-verification succeeded
        p = self.run_fill()
        self.assertEqual(p.returncode, 2, p.stdout + p.stderr)
        self.assertIn("snmige-a7-fill2", self.dd_calls())

    def test_fill_skips_second_dd_when_reverify_fails(self):
        # findmnt -T starts failing after the first dd: the re-verification
        # must stop the second write (rc 1, safety stop, not an ENOSPC case)
        p = self.run_fill(FMODE="tfailafterdd")
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        self.assertIn("snmige-a7-fill ", self.dd_calls())
        self.assertNotIn("snmige-a7-fill2", self.dd_calls())

    def test_cleanup_rc0_empty_mount_list_is_unobtainable(self):
        # Owner #76 §3.3: only rc=1 with empty output is the normal
        # no-match; rc=0 with empty output must not read as zero mounts.
        p = self.run_cleanup(0, FMODE="listzero")
        self.assert_stop(p)
        self.assertIn("mount list could not be obtained", p.stdout)

    def test_owner_token_mismatch_is_not_owned(self):
        # The corrupted-token mount is left untouched and the work dir is
        # kept; the correctly owned mount may still be unmounted (the
        # per-mount independence the cleanup is built around).
        with open(os.path.join(self.m1, ".snmige-a7-owner"), "w") as f:
            f.write("wrong-token\n")
        p = self.run_cleanup(0)
        self.assert_stop(p)
        self.assertTrue(self.mounted(self.m1), "token-mismatched mount must stay mounted")
        self.assertTrue(os.path.isfile(os.path.join(self.m1, ".snmige-a7-owner")))
        self.assertTrue(os.path.isdir(self.a7), "work directory (evidence) must be kept")

    def test_verified_cleanup_is_clean(self):
        p = self.run_cleanup(0)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("A7_CLEANUP_STATE=clean", p.stdout)
        self.assertFalse(os.path.exists(self.m1) or os.path.exists(self.m2) or os.path.exists(self.a7))
        self.assertIn("mounts left: 0", p.stdout.replace("  ", " "))

    def test_clean_keeps_the_scripts_own_failure_code(self):
        self.assertEqual(self.run_cleanup(5).returncode, 5)

    def test_umount_failure_is_a_safety_stop_without_lazy_umount(self):
        p = self.run_cleanup(0, UMOUNT_FAIL="1")
        self.assert_stop(p)
        self.assertIn("no lazy umount", p.stdout)
        self.assertTrue(os.path.isdir(self.m1) and os.path.isdir(self.m2))

    def test_still_mounted_after_umount_is_a_safety_stop(self):
        self.assert_stop(self.run_cleanup(0, UMOUNT_NOOP="1"))

    def test_process_using_a_mount_stops_before_any_umount(self):
        self.proc_pid(4242, cwd=os.path.join(self.m2, "out"))
        p = self.run_cleanup(0)
        self.assert_stop(p)
        self.assertIn("4242", p.stdout)
        self.assert_nothing_touched()

    def test_open_file_under_a_mount_stops_before_any_umount(self):
        self.proc_pid(4244, fds={"0": "/dev/null", "7": os.path.join(self.m1, "out", "x.age")})
        p = self.run_cleanup(0)
        self.assert_stop(p)
        self.assertIn("4244", p.stdout)
        self.assert_nothing_touched()

    def test_running_product_process_stops(self):
        self.proc_pid(4343, cwd="/", exe=self.prod)
        p = self.run_cleanup(0)
        self.assert_stop(p)
        self.assertIn("4343(product)", p.stdout)
        self.assert_nothing_touched()

    def test_unreadable_proc_is_not_checkable_and_never_unmounts(self):
        p = self.run_cleanup(0, proc=os.path.join(self.tmp, "noproc"))
        self.assert_stop(p)
        self.assertIn("cannot be checked (scan unreadable", p.stdout)
        self.assert_nothing_touched()

    def test_proc_without_any_process_entry_is_unreadable(self):
        shutil.rmtree(os.path.join(self.proc, "1"))
        p = self.run_cleanup(0)
        self.assert_stop(p)
        self.assertIn("scan unreadable", p.stdout)
        self.assert_nothing_touched()

    def test_live_process_whose_link_cannot_be_read_stops(self):
        d = self.proc_pid(777, cwd=None)
        open(os.path.join(d, "cwd"), "w").close()     # exists but is not a readable link
        p = self.run_cleanup(0)
        self.assert_stop(p)
        self.assertIn("scan incomplete: 777(cwd)", p.stdout)
        self.assert_nothing_touched()

    def test_live_process_whose_stat_cannot_be_read_stops(self):
        d = self.proc_pid(778, exe=None)               # exe unreadable ...
        os.remove(os.path.join(d, "stat"))             # ... and the kind cannot be told: not "no user"
        p = self.run_cleanup(0)
        self.assert_stop(p)
        self.assertIn("778(exe)", p.stdout)
        self.assert_nothing_touched()

    @unittest.skipIf(os.geteuid() == 0, "root reads a mode-000 directory")
    def test_live_process_whose_fd_list_cannot_be_read_stops(self):
        d = self.proc_pid(779)
        os.chmod(os.path.join(d, "fd"), 0)
        self.addCleanup(os.chmod, os.path.join(d, "fd"), 0o700)
        p = self.run_cleanup(0)
        self.assert_stop(p)
        self.assertIn("779(fd)", p.stdout)
        self.assert_nothing_touched()

    def test_process_exiting_during_the_scan_is_not_unchecked(self):
        d = self.proc_pid(780, cwd=os.path.join(self.m2, "out"))   # would be a user, but it exits while read
        p = self.run_cleanup(0, RACE_DIR=d)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("A7_CLEANUP_STATE=clean", p.stdout)
        self.assertFalse(os.path.exists(d), "the race stub removed the entry (the process exited)")

    def test_fd_closed_during_the_scan_is_not_unchecked(self):
        d = self.proc_pid(781, fds={"0": "/dev/null"})
        p = self.run_cleanup(0, RACE_DIR=os.path.join(d, "fd"))     # the fd entry vanishes while read
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("A7_CLEANUP_STATE=clean", p.stdout)

    def test_kernel_thread_without_exe_is_not_unchecked(self):
        self.proc_pid(2, exe=None, stat_line=KTHREAD_STAT)
        p = self.run_cleanup(0)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("A7_CLEANUP_STATE=clean", p.stdout)

    def test_zombie_without_links_is_not_unchecked(self):
        d = self.proc_pid(782, cwd=None, root=None, exe=None, stat_line=ZOMBIE_STAT)
        shutil.rmtree(os.path.join(d, "fd"))
        p = self.run_cleanup(0)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("A7_CLEANUP_STATE=clean", p.stdout)

    def test_work_dir_removal_failure_is_a_safety_stop(self):
        p = self.run_cleanup(0, RM_MODE="fail")
        self.assert_stop(p)
        self.assertIn("removal of %s returned 1" % self.a7, p.stdout)

    def test_work_dir_left_after_removal_is_a_safety_stop(self):
        p = self.run_cleanup(0, RM_MODE="noop")
        self.assert_stop(p)
        self.assertIn("still present after removal", p.stdout)

    @unittest.skipIf(os.geteuid() == 0, "root reads a mode-000 directory")
    def test_unverifiable_removal_is_a_safety_stop(self):
        p = self.run_cleanup(0, RM_MODE="hideparent")
        self.assertEqual(p.returncode, 3, p.stdout + p.stderr)
        self.assertIn("A7_CLEANUP_STATE=SAFETY-STOP", p.stdout)
        self.assertNotIn("A7_CLEANUP_STATE=clean", p.stdout)
        self.assertIn("cannot be verified", p.stdout)

    def test_foreign_work_dir_is_left_untouched(self):
        os.chmod(os.path.join(self.a7, ".snmige-a7-owner"), 0o600)
        with open(os.path.join(self.a7, ".snmige-a7-owner"), "w") as f:
            f.write("othertoken\n")
        p = self.run_cleanup(0, RM_MODE="noop")
        self.assert_stop(p)
        self.assertIn("is not the work directory this run created", p.stdout)
        self.assertFalse(os.path.exists(os.path.join(self.state, "rm.log")), "rm must not run")

    def test_work_dir_symlink_is_left_untouched(self):
        real = os.path.join(self.wp, "real"); os.rename(self.a7, real); os.symlink(real, self.a7)
        p = self.run_cleanup(0, RM_MODE="noop")
        self.assertEqual(p.returncode, 3, p.stdout + p.stderr)
        self.assertIn("is not the work directory this run created", p.stdout)
        self.assertTrue(os.path.isdir(real))

    def test_foreign_or_unidentified_mount_is_left_untouched(self):
        with open(os.path.join(self.m2, ".snmige-a7-owner"), "w") as f:
            f.write("othertoken\n")
        p = self.run_cleanup(0)
        self.assert_stop(p)
        self.assertNotIn(self.m2, self.umounts())

    def test_foreign_source_is_left_untouched(self):
        p = self.run_cleanup(0, FM_SRC="other")
        self.assert_stop(p)
        self.assertEqual(self.umounts(), "")

    def test_leftover_unmounted_directory_that_cannot_be_removed_stops(self):
        os.remove(os.path.join(self.state, os.path.basename(self.m1)))  # not mounted, but not empty
        p = self.run_cleanup(0)
        self.assert_stop(p)
        self.assertIn("could not be removed", p.stdout)


@unittest.skipUnless(os.path.isdir("/proc/self/fd") and os.geteuid() == 0,
                     "needs a real Linux /proc read as root (run on the measurement guest)")
class A7RealProc(unittest.TestCase):
    """a7_scan on the real /proc (Owner #65 §7.1): no stub; kernel threads and
    processes exiting during the scan must not make a normal system 'incomplete'."""
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="a7real-", dir=os.environ.get("TMPDIR"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.m1 = os.path.join(self.tmp, "snmige-a7-small"); os.mkdir(self.m1)
        self.m2 = os.path.join(self.tmp, "snmige-a7-big"); os.mkdir(self.m2)
        self.prod = os.path.join(self.tmp, "sinter"); shutil.copy2(shutil.which("sleep"), self.prod)
        t = read("vm/vm-a7-diskfull.sh")
        self.lib = os.path.join(self.tmp, "funcs.sh")
        with open(self.lib, "w") as f:
            f.write(t[t.index("a7_pidkind() {"):t.index("verify_iso() {")])
        self.children = []

    def child(self, argv, cwd):
        p = subprocess.Popen(argv, cwd=cwd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
        self.children.append(p)
        self.addCleanup(self.reap, p)     # only this test's own child, by its Popen handle
        return p

    @staticmethod
    def reap(p):
        if p.poll() is None:
            p.kill()
        p.wait(timeout=10)

    def scan(self):
        script = ('M1="%s"; M2="%s"; S="%s"; PROC=/proc; . "%s"; a7_scan; '
                  'echo "rc=$? scan=$A7_SCAN users=[$A7_USERS] unchecked=[$A7_UNCHECKED]"'
                  % (self.m1, self.m2, self.prod, self.lib))
        return subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=120).stdout

    def test_idle_system_scans_ok_repeatedly(self):
        for _ in range(5):                        # kernel threads, exiting processes (races)
            out = self.scan()
            self.assertIn("rc=0 scan=ok users=[] unchecked=[]", out, out)

    def test_cwd_under_a_mount_and_the_product_are_found(self):
        a = self.child(["sleep", "60"], cwd=self.m2)
        b = self.child([self.prod, "60"], cwd="/")
        time.sleep(0.5)
        out = self.scan()
        self.assertIn("scan=ok", out, out)
        self.assertIn(" %d" % a.pid, out)
        self.assertIn("%d(product)" % b.pid, out)

    def test_open_file_under_a_mount_is_found(self):
        f = os.path.join(self.m1, "held")
        a = self.child(["bash", "-c", 'exec 7>"$0"; exec sleep 60', f], cwd="/")
        time.sleep(0.5)
        out = self.scan()
        self.assertIn("scan=ok", out, out)
        self.assertIn(" %d" % a.pid, out)


class A7Static(unittest.TestCase):
    def test_no_lazy_umount_and_markers(self):
        code = "\n".join(code_lines(read("vm/vm-a7-diskfull.sh")))
        self.assertNotIn("umount -l", code)
        self.assertNotIn("--lazy", code)
        self.assertIn("A7_CLEANUP_STATE=SAFETY-STOP", code)
        self.assertIn("trap 'cleanup $?' EXIT", code)
        self.assertNotRegex(code, r"\b(pkill|pgrep|killall)\b")
        self.assertNotRegex(code, r"\bkill\b")          # the trap never signals anything
        self.assertNotIn("a7_users", code)               # replaced by a7_scan with an explicit state
        self.assertNotRegex(code, r"chmod [0-7]+ \"?\$A7\"?(\s|$)")  # no permission change to force a removal

    def test_fill_failure_is_not_an_enospc_case(self):
        code = read("vm/vm-a7-diskfull.sh")
        self.assertIn("NOT-RUN A7-DF2", code)
        self.assertIn("grep -q 'FILL-OK' $A7/feed.txt", code)
        self.assertIn('[ "${frc:-2}" = 0 ]', code)

    def test_driver_cleans_up_only_after_a_clean_record(self):
        d = read("run-mig-e2e.sh")
        i = d.index("a7) step a7-diskfull 3600 vm-a7-diskfull.sh")
        block = d[i:d.index(";;", i)]
        self.assertIn("grep -q '^A7_CLEANUP_STATE=clean$'", block)
        self.assertIn("hk_stop=1", block)
        self.assertIn('if [ $hk_stop = 1 ]; then', d)


if __name__ == "__main__":
    unittest.main()
