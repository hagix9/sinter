"""Unit tests of vm/sigkill-lib.sh (OD-PREP-R1, Owner #62 MEDIUM-01).

The PID/identity logic of vm-sigkill.sh runs against sleep processes started
by the test, with a decoy process of the same executable that is not a
descendant of the test-owned PID and must never be signalled.

Process readers: on Linux the library's own /proc readers are used. On hosts
without /proc (macOS) the six reader functions (sk_pids, sk_state, sk_ppid,
sk_start, sk_exe, sk_ppid_table) are replaced by `ps`-based equivalents
defined in this test, so the identity, descent, kill-point and timeout logic
is exercised but the /proc readers themselves are NOT (the LinuxProcReaders
class is skipped there with that reason). sk_bytes is replaced by `wc -c` there
(GNU du/stat are not on macOS). bash 3.2 compatible. Run from
release/acceptance:
    python3 -m unittest discover -s mig -p 'test_sigkill_lib.py'
"""
import os
import platform
import shutil
import signal
import subprocess
import tempfile
import textwrap
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
LIB = os.path.join(HERE, "vm", "sigkill-lib.sh")
BASH = os.environ.get("SIGKILL_TEST_BASH", "/bin/bash")
SLEEP = os.path.realpath(shutil.which("sleep") or "/bin/sleep")
HAS_PROC = os.path.isdir("/proc/self") and platform.system() == "Linux"

PS_READERS = r'''
sk_pids()  { ps -A -o pid= | tr -d ' '; }
sk_state() { ps -o state= -p "$1" 2>/dev/null | cut -c1; }
sk_ppid()  { ps -o ppid= -p "$1" 2>/dev/null | tr -d ' '; }
sk_start() { ps -o lstart= -p "$1" 2>/dev/null | tr -s ' ' '_'; }
sk_exe()   { ps -o comm= -p "$1" 2>/dev/null; }
sk_ppid_table() { ps -A -o pid=,ppid= | awk '{print $1, $2}'; }
'''
WC_BYTES = 'sk_bytes() { wc -c < "$1" | tr -d " "; }\n'


class Base(unittest.TestCase):
    use_proc = HAS_PROC

    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="sklib-")
        self.addCleanup(shutil.rmtree, self.t, True)
        self.res = os.path.join(self.t, "res"); os.mkdir(self.res)
        # decoy: same executable, NOT a descendant of the test-owned PID
        self.decoy = subprocess.Popen([SLEEP, "120"])
        self.addCleanup(self._kill_decoy)

    def _kill_decoy(self):
        if self.decoy.poll() is None:
            self.decoy.kill()
        self.decoy.wait()

    def run_lib(self, body, timeout=90):
        readers = "" if self.use_proc else PS_READERS + WC_BYTES
        script = 'set -u\nsource "%s"\n%sSK_DIR="%s"\nEXE="%s"\n' % (LIB, readers, self.res, SLEEP)
        script += textwrap.dedent(body)
        p = subprocess.run([BASH, "-c", script], capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout + p.stderr

    def assert_decoy_alive(self):
        self.assertIsNone(self.decoy.poll(), "the decoy process was signalled")

    def common_asserts(self, out):
        self.assertNotIn("PASS", out)
        self.assert_decoy_alive()


class IdentityLogic(Base):
    def test_kill_point_reached_kills_only_the_owned_target(self):
        with open(os.path.join(self.res, ".sinter-tmp-1"), "wb") as f:
            f.write(b"\0" * 2048)
        rc, out = self.run_lib("""
            ( "$EXE" 120; echo after ) & ROOT=$!; RID=$(sk_root_id $ROOT)
            sleep 0.3
            sk_killrun K-T $ROOT "$RID" "$EXE" '.sinter-tmp-*' 1024 20; echo "RESULT=$SK_RESULT TARGET=$SK_TARGET"
            sk_wait_root K-T $ROOT "$RID" 10; echo "WAIT=$SK_WAIT_STATUS RESULT2=$SK_RESULT"
            echo "TARGET-ALIVE=$(kill -0 $SK_TARGET 2>/dev/null && echo yes || echo no)"
            """)
        self.assertIn("kill point reached: 2048 bytes in .sinter-tmp-1", out)
        self.assertIn("SIGKILL sent to pid", out)
        self.assertIn("target gone after SIGKILL", out)
        self.assertIn("RESULT=KILLED", out)
        self.assertIn("TARGET-ALIVE=no", out)
        self.assertNotIn("TARGET=%d" % self.decoy.pid, out)
        self.common_asserts(out)

    def test_root_itself_as_target_wait_status_137(self):
        with open(os.path.join(self.res, ".sinter-restore-staging-1"), "wb") as f:
            f.write(b"\0" * 4096)
        rc, out = self.run_lib("""
            "$EXE" 120 & ROOT=$!; RID=$(sk_root_id $ROOT)
            sleep 0.3
            sk_killrun K-R $ROOT "$RID" "$EXE" '.sinter-restore-staging-*' 1024 20; echo "RESULT=$SK_RESULT"
            sk_wait_root K-R $ROOT "$RID" 10; echo "WAIT=$SK_WAIT_STATUS"
            """)
        self.assertIn("RESULT=KILLED", out)
        self.assertIn("WAIT=137", out)
        self.common_asserts(out)

    def test_not_reached_is_reported_and_tree_stopped(self):
        with open(os.path.join(self.res, ".sinter-tmp-1"), "wb") as f:
            f.write(b"\0" * 10)
        start = time.time()
        rc, out = self.run_lib("""
            ( "$EXE" 120; echo after ) & ROOT=$!; RID=$(sk_root_id $ROOT)
            sk_killrun K-N $ROOT "$RID" "$EXE" '.sinter-tmp-*' 1024 2; echo "RESULT=$SK_RESULT"
            sk_stop_tree $ROOT "$RID"
            sk_wait_root K-N $ROOT "$RID" 10; echo "ROOT-ALIVE=$(kill -0 $ROOT 2>/dev/null && echo yes || echo no)"
            """)
        self.assertLess(time.time() - start, 30)
        self.assertIn("NOT REACHED: kill point (>= 1024 bytes) not reached within 2 s", out)
        self.assertIn("RESULT=NOT-REACHED", out)
        self.assertNotIn("SIGKILL sent", out)
        self.assertNotIn("KILLED", out)
        self.assertIn("ROOT-ALIVE=no", out)
        self.common_asserts(out)

    def test_target_exits_before_kill(self):
        rc, out = self.run_lib("""
            ( "$EXE" 1; sleep 0.5 ) & ROOT=$!; RID=$(sk_root_id $ROOT)
            sk_killrun K-E $ROOT "$RID" "$EXE" '.sinter-tmp-*' 1024 20; echo "RESULT=$SK_RESULT"
            sk_wait_root K-E $ROOT "$RID" 10
            """)
        self.assertIn("RESULT=EXITED-BEFORE-KILL", out)
        self.assertNotIn("SIGKILL sent", out)
        self.common_asserts(out)

    def test_signal_refused_on_identity_mismatch(self):
        rc, out = self.run_lib("""
            "$EXE" 120 & P=$!
            sk_signal $P "0|/not/the/recorded/exe" KILL; echo "RC=$?"
            echo "ALIVE=$(kill -0 $P 2>/dev/null && echo yes || echo no)"
            sk_signal $P "$(sk_ident $P)" KILL %d; echo "RC-NOT-DESC=$?"
            echo "ALIVE2=$(kill -0 $P 2>/dev/null && echo yes || echo no)"
            sk_signal %d "$(sk_ident %d)" KILL $$; echo "RC-DECOY=$?"
            kill $P; wait $P 2>/dev/null
            """ % (self.decoy.pid, self.decoy.pid, self.decoy.pid))
        self.assertIn("RC=2", out)
        self.assertIn("ALIVE=yes", out)
        self.assertIn("RC-NOT-DESC=2", out)   # not a descendant of the given root
        self.assertIn("ALIVE2=yes", out)
        self.assertIn("RC-DECOY=2", out)      # the decoy is not a descendant of this shell
        self.assert_decoy_alive()

    def test_wait_bound_timeout(self):
        start = time.time()
        rc, out = self.run_lib("""
            ( "$EXE" 120; echo after ) & ROOT=$!; RID=$(sk_root_id $ROOT)
            sk_wait_root K-W $ROOT "$RID" 1; echo "RESULT=$SK_RESULT"
            echo "ROOT-ALIVE=$(kill -0 $ROOT 2>/dev/null && echo yes || echo no)"
            """)
        self.assertLess(time.time() - start, 30)
        self.assertIn("TIMEOUT: the launched job did not end within 1 s", out)
        self.assertIn("RESULT=TIMEOUT", out)
        self.assertIn("ROOT-ALIVE=no", out)
        self.common_asserts(out)

    def test_cleanup_owned_never_touches_decoy(self):
        rc, out = self.run_lib("""
            "$EXE" 120 & P=$!
            sk_register $P "$(sk_ident $P)" "x target"
            sk_register %d "0|/other" "y target"
            sk_cleanup_owned
            wait $P 2>/dev/null; echo "WAIT=$?"
            """ % self.decoy.pid)
        self.assertIn("test-owned processes still running and signalled: 1", out)
        self.assertIn("WAIT=143", out)
        self.assert_decoy_alive()


@unittest.skipUnless(HAS_PROC, "Linux /proc not available on this host (%s): the library's own /proc "
                               "readers are not exercised here; IdentityLogic ran with ps-based readers"
                     % platform.system())
class LinuxProcReaders(IdentityLogic):
    use_proc = True


class SigkillScriptStatic(unittest.TestCase):
    def read(self, rel):
        with open(os.path.join(HERE, rel)) as f:
            return f.read()

    def test_no_broad_process_matching(self):
        for rel in ("vm/vm-sigkill.sh", "vm/sigkill-lib.sh"):
            code = [l for l in self.read(rel).splitlines() if not l.lstrip().startswith("#")]
            for bad in ("pgrep", "pkill", "killall"):
                self.assertFalse([l for l in code if bad in l], "%s uses %s" % (rel, bad))

    def test_results_never_pass(self):
        s = self.read("vm/vm-sigkill.sh")
        self.assertIn("K-1 RESULT: $R1", s)
        self.assertIn("K-2 RESULT: $R2", s)
        code = [l for l in s.splitlines() if not l.lstrip().startswith("#")]
        self.assertFalse([l for l in code if "PASS" in l])

    def test_residue_listed_before_removal(self):
        s = self.read("vm/vm-sigkill.sh")
        self.assertLess(s.index("for r in $(find $K -maxdepth 1 -name '.sinter-tmp-*'); do describe"),
                        s.rindex("cleanup; trap - EXIT"))
        self.assertIn("residue not listed yet, listed before removal", s)


if __name__ == "__main__":
    unittest.main()
