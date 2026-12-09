"""MIG-A7 cleanup / safety stop (OD-MEASURE M-01, Owner #64).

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
               '  *" -M "*) for a; do m=$a; done; [ -e "$A7S/$(basename "$m")" ] && printf "%s tmpfs %s\\n" "${FM_SRC:-snmige-a7}" "$m";;\n'
               '  *" -S "*) for f in "$A7S"/snmige-a7-*; do [ -e "$f" ] && echo "x"; done;;\n'
               'esac\nexit 0\n',
}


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
        self.a7 = os.path.join(self.tmp, "work-a7"); os.mkdir(self.a7)
        self.proc = os.path.join(self.tmp, "proc"); os.makedirs(os.path.join(self.proc, "self"))
        self.prod = os.path.join(self.tmp, "sinter"); open(self.prod, "w").close()
        for m in (self.m1, self.m2):
            os.mkdir(m); os.mkdir(os.path.join(m, "out"))
            with open(os.path.join(m, ".snmige-a7-owner"), "w") as f:
                f.write("tok123\n")
            open(os.path.join(self.state, os.path.basename(m)), "w").close()
        t = read("vm/vm-a7-diskfull.sh")
        funcs = (t[t.index("cleanup() {"):t.index("trap 'cleanup $?' EXIT")]
                 + t[t.index("a7_owned() {"):t.index("verify_iso() {")])
        self.lib = os.path.join(self.tmp, "funcs.sh")
        with open(self.lib, "w") as f:
            f.write(funcs)

    def proc_pid(self, pid, cwd=None, exe=None):
        d = os.path.join(self.proc, str(pid)); os.makedirs(os.path.join(d, "fd"))
        if cwd:
            os.symlink(cwd, os.path.join(d, "cwd"))
        if exe:
            os.symlink(exe, os.path.join(d, "exe"))

    def run_cleanup(self, rc=0, proc=None, **env_over):
        env = dict(os.environ, PATH=self.bin + ":/usr/bin:/bin", A7S=self.state)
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
        self.assertEqual(self.umounts(), "")

    def test_running_product_process_stops(self):
        self.proc_pid(4343, cwd="/", exe=self.prod)
        p = self.run_cleanup(0)
        self.assert_stop(p)
        self.assertIn("4343(product)", p.stdout)

    def test_unreadable_proc_is_not_checkable_and_stops(self):
        p = self.run_cleanup(0, proc=os.path.join(self.tmp, "noproc"))
        self.assert_stop(p)
        self.assertIn("cannot be checked", p.stdout)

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


class A7Static(unittest.TestCase):
    def test_no_lazy_umount_and_markers(self):
        code = "\n".join(code_lines(read("vm/vm-a7-diskfull.sh")))
        self.assertNotIn("umount -l", code)
        self.assertNotIn("--lazy", code)
        self.assertIn("A7_CLEANUP_STATE=SAFETY-STOP", code)
        self.assertIn("trap 'cleanup $?' EXIT", code)
        self.assertNotRegex(code, r"\b(pkill|pgrep|killall)\b")
        self.assertNotRegex(code, r"\bkill\b")          # the trap never signals anything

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
