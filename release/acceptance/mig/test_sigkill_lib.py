"""Unit tests of vm/sigkill-lib.sh (OD-PREP-R1, Owner #62 MEDIUM-01;
OD-PREP-R2 R2-M01, Owner #63).

The PID/identity logic of vm-sigkill.sh runs against sleep processes started
by the test, with a decoy process of the same executable that is not a
descendant of the test-owned PID and must never be signalled.

Process readers: on Linux the library's own /proc readers are used. On hosts
without /proc (macOS) the six reader functions (sk_pids, sk_state, sk_ppid,
sk_start, sk_exe, sk_ppid_table) are replaced by `ps`-based equivalents
defined in this test, so the identity, descent, kill-point and timeout logic
is exercised but the /proc readers themselves are NOT (the LinuxProcReaders
class is skipped there with that reason). sk_bytes is replaced by `wc -c` there
(GNU du/stat are not on macOS). bash 3.2 compatible.

OD-PREP-R2 stubs: a process that survives SIGTERM and SIGKILL cannot exist
for a normal user, so "stop impossible" is simulated by replacing the
library's signal primitive sk_kill with a stub that logs the call and sends
nothing (the process really stays present); a PID reuse between the identity
check and kill(2) is simulated by a stub identity reader (sk_start) that
reports a different start time from the moment the kill point is reached.
Every such test has a hard subprocess deadline and an elapsed-time bound, so
an unbounded `wait` fails the test instead of hanging. Run from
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

    def run_lib(self, body, timeout=90, pre=""):
        readers = "" if self.use_proc else PS_READERS + WC_BYTES
        script = 'set -u\n%ssource "%s"\n%sSK_DIR="%s"\nEXE="%s"\nSLEEP="%s"\nKLOG="%s"\n' % (
            pre, LIB, readers, self.res, SLEEP, SLEEP, os.path.join(self.t, "kill.log"))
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


    # --- OD-PREP-R2 (R2-M01) ------------------------------------------------
    FAST = "SK_TERM_GRACE=1 SK_KILL_CONFIRM=1\n"
    # signal primitive that logs and sends nothing: the process stays present
    NOKILL = 'sk_kill() { echo "$1 $2" >> "$KLOG"; return 0; }\n'

    def klog(self):
        p = os.path.join(self.t, "kill.log")
        if not os.path.exists(p):
            return ""
        with open(p) as f:
            return f.read()

    def test_r2_normal_termination_sent_and_terminated_are_separate(self):
        # target = the launched bash, with a sleep child; both really end
        with open(os.path.join(self.res, ".sinter-tmp-1"), "wb") as f:
            f.write(b"\0" * 2048)
        start = time.time()
        rc, out = self.run_lib(self.FAST + """
            "$BASH" -c "\\"$SLEEP\\" 120 & wait" & ROOT=$!; RID=$(sk_root_id $ROOT)
            sleep 0.5; EXE=$(sk_exe $ROOT)
            sk_killrun K-C $ROOT "$RID" "$EXE" '.sinter-tmp-*' 1024 20; echo "RESULT=$SK_RESULT"
            sk_wait_root K-C $ROOT "$RID" 5; echo "WAIT=$SK_WAIT_STATUS RC=$?"
            sk_cleanup_owned K-C; echo "CLEAN-RC=$? STOPFAILED=$SK_STOP_FAILED LEFT=[$SK_LEFTOVERS]"
            sk_remove_if_clear "$SK_DIR"; echo "RES-EXISTS=$([ -e "$SK_DIR" ] && echo yes || echo no)"
            """, timeout=30)
        self.assertLess(time.time() - start, 20)
        self.assertIn("SIGKILL sent to pid", out)
        self.assertIn("(kill rc 0;", out)
        self.assertIn("target gone after SIGKILL", out)
        self.assertIn("RESULT=KILLED", out)
        self.assertRegex(out, r"K-C-child pid \d+: SIGTERM sent \(kill rc 0; termination not yet observed\)")
        self.assertRegex(out, r"K-C-child pid \d+: terminated \(recorded identity no longer present\)")
        self.assertIn("WAIT=137 RC=0", out)
        self.assertIn("CLEAN-RC=0 STOPFAILED=0 LEFT=[]", out)
        self.assertIn("RES-EXISTS=no", out)
        self.assertIn("cannot be closed from a shell (no pidfd)", out)
        self.assertIn("does NOT guarantee", out)
        self.assertNotIn("STILL PRESENT", out)
        self.common_asserts(out)

    def test_r2_stop_impossible_is_timeout_bounded_and_never_waited(self):
        start = time.time()
        rc, out = self.run_lib(self.FAST + self.NOKILL + """
            "$EXE" 120 & ROOT=$!; RID=$(sk_root_id $ROOT)
            sk_wait_root K-S $ROOT "$RID" 1; echo "WRC=$? RESULT=$SK_RESULT WAIT=$SK_WAIT_STATUS"
            echo "STOPFAILED=$SK_STOP_FAILED LEFT=[$SK_LEFTOVERS]"
            echo "STILL-ALIVE=$(kill -0 $ROOT 2>/dev/null && echo yes || echo no)"
            sk_remove_if_clear "$SK_DIR"; echo "RM-RC=$? RES-EXISTS=$([ -e "$SK_DIR" ] && echo yes || echo no)"
            kill -9 $ROOT; wait $ROOT 2>/dev/null   # the test's own real cleanup
            """, timeout=20)
        elapsed = time.time() - start
        self.assertLess(elapsed, 10, "stop-impossible path is not bounded")
        self.assertIn("TIMEOUT: the launched job did not end within 1 s", out)
        self.assertIn("SIGTERM sent (kill rc 0; termination not yet observed)", out)
        self.assertIn("SIGKILL sent (kill rc 0; termination not yet observed)", out)
        self.assertIn("STILL PRESENT after SIGTERM and SIGKILL", out)
        self.assertIn("TIMEOUT: STOP-IMPOSSIBLE", out)
        self.assertIn("not waited for (no unbounded wait)", out)
        self.assertIn("WRC=1 RESULT=TIMEOUT WAIT=none", out)
        self.assertRegex(out, r"STOPFAILED=1 LEFT=\[ \d+\(K-S-launch\)\]")
        self.assertIn("STILL-ALIVE=yes", out)
        self.assertIn("RM-RC=1 RES-EXISTS=yes", out)
        self.assertIn("kept (a test-owned process is still present and may use it:", out)
        self.assertNotIn("terminated (recorded identity", out)
        log = self.klog()
        self.assertIn("TERM ", log); self.assertIn("KILL ", log)
        self.assertNotIn(str(self.decoy.pid), log)
        self.common_asserts(out)

    def test_r2_target_survives_sigkill_is_timeout(self):
        with open(os.path.join(self.res, ".sinter-restore-staging-1"), "wb") as f:
            f.write(b"\0" * 4096)
        start = time.time()
        rc, out = self.run_lib(self.FAST + self.NOKILL + """
            "$EXE" 120 & ROOT=$!; RID=$(sk_root_id $ROOT)
            sleep 0.3
            sk_killrun K-T $ROOT "$RID" "$EXE" '.sinter-restore-staging-*' 1024 10; echo "RESULT=$SK_RESULT"
            sk_wait_root K-T $ROOT "$RID" 1; echo "WRC=$? WAIT=$SK_WAIT_STATUS STOPFAILED=$SK_STOP_FAILED"
            kill -9 $ROOT; wait $ROOT 2>/dev/null
            """, timeout=25)
        self.assertLess(time.time() - start, 12)
        self.assertIn("SIGKILL sent to pid", out)
        self.assertIn("TIMEOUT: pid", out)
        self.assertIn("still present 1 s after SIGKILL (signal sent, termination not observed)", out)
        self.assertIn("RESULT=TIMEOUT", out)
        self.assertIn("WRC=1 WAIT=none STOPFAILED=1", out)
        self.assertNotIn("target gone after SIGKILL", out)
        self.assertNotIn("RESULT=KILLED", out)
        self.common_asserts(out)

    def test_r2_identity_change_before_kill_sends_nothing(self):
        with open(os.path.join(self.res, ".sinter-tmp-1"), "wb") as f:
            f.write(b"\0" * 2048)
        flag = os.path.join(self.t, "changed")
        rc, out = self.run_lib("""
            sk_kill() { echo "$1 $2" >> "$KLOG"; kill -"$1" "$2" 2>/dev/null; }
            eval "orig_sk_start() $(declare -f sk_start | tail -n +2)"
            eval "orig_sk_bytes() $(declare -f sk_bytes | tail -n +2)"
            "$EXE" 120 & ROOT=$!; RID=$(sk_root_id $ROOT)
            # from the kill point on, the target's start time reads differently (a reused PID)
            sk_start() { if [ -e "%s" ] && [ "$1" = "$ROOT" ]; then echo CHANGED; else orig_sk_start "$1"; fi; }
            sk_bytes() { : > "%s"; orig_sk_bytes "$1"; }
            sleep 0.3
            sk_killrun K-M $ROOT "$RID" "$EXE" '.sinter-tmp-*' 1024 10; echo "RESULT=$SK_RESULT"
            echo "ALIVE=$(kill -0 $ROOT 2>/dev/null && echo yes || echo no)"
            rm -f "%s"; kill -9 $ROOT; wait $ROOT 2>/dev/null
            """ % (flag, flag, flag), timeout=30)
        self.assertIn("kill point reached", out)
        self.assertIn("IDENTITY-MISMATCH: pid", out)
        self.assertIn("no signal sent", out)
        self.assertIn("RESULT=IDENTITY-MISMATCH", out)
        self.assertIn("ALIVE=yes", out)
        self.assertNotIn("SIGKILL sent", out)
        self.assertEqual(self.klog(), "", "a signal was sent after the identity changed")
        self.common_asserts(out)

    def test_r2_child_remaining_is_reported_and_files_kept(self):
        with open(os.path.join(self.res, ".sinter-tmp-1"), "wb") as f:
            f.write(b"\0" * 2048)
        start = time.time()
        rc, out = self.run_lib(self.FAST + """
            # signals to sleep processes are logged and dropped: the child stays present
            sk_kill() { echo "$1 $2" >> "$KLOG"; [ "$(sk_exe "$2")" = "$(sk_exe $DECOY)" ] && return 0; kill -"$1" "$2" 2>/dev/null; }
            DECOY=%d
            "$BASH" -c "\\"$SLEEP\\" 120 & wait" & ROOT=$!; RID=$(sk_root_id $ROOT)
            sleep 0.5; EXE=$(sk_exe $ROOT)
            sk_killrun K-L $ROOT "$RID" "$EXE" '.sinter-tmp-*' 1024 20; echo "RESULT=$SK_RESULT"
            sk_wait_root K-L $ROOT "$RID" 5; echo "WRC=$? WAIT=$SK_WAIT_STATUS"
            sk_cleanup_owned K-L; echo "CLEAN-RC=$? STOPFAILED=$SK_STOP_FAILED LEFT=[$SK_LEFTOVERS]"
            sk_remove_if_clear "$SK_DIR"; echo "RM-RC=$? RES-EXISTS=$([ -e "$SK_DIR/.sinter-tmp-1" ] && echo yes || echo no)"
            for e in $SK_LEFTOVERS; do kill -9 "${e%%%%(*}" 2>/dev/null; done   # the test's own real cleanup
            """ % self.decoy.pid, timeout=40)
        self.assertLess(time.time() - start, 25)
        self.assertIn("RESULT=KILLED", out)          # the target itself ended
        self.assertIn("WAIT=137", out)
        self.assertRegex(out, r"K-L-child pid \d+: STILL PRESENT after SIGTERM and SIGKILL")
        self.assertIn("recorded child process(es) still present:", out)
        self.assertRegex(out, r"CLEAN-RC=1 STOPFAILED=1 LEFT=\[ \d+\(K-L-child\)\]")
        self.assertIn("RM-RC=1 RES-EXISTS=yes", out)
        self.assertIn("kept (a test-owned process is still present and may use it:", out)
        self.assertNotIn(" %d " % self.decoy.pid, " " + self.klog().replace("\n", " ") + " ")
        self.common_asserts(out)

    def test_r2_not_reached_is_bounded(self):
        start = time.time()
        rc, out = self.run_lib(self.FAST + """
            ( "$EXE" 120; echo after ) & ROOT=$!; RID=$(sk_root_id $ROOT)
            sk_killrun K-N $ROOT "$RID" "$EXE" '.sinter-tmp-*' 1024 1; echo "RESULT=$SK_RESULT"
            sk_stop_tree K-N $ROOT "$RID"; echo "STOP-RC=$?"
            sk_wait_root K-N $ROOT "$RID" 2; echo "WRC=$? WAIT=$SK_WAIT_STATUS"
            """, timeout=20)
        self.assertLess(time.time() - start, 10)
        self.assertIn("RESULT=NOT-REACHED", out)
        self.assertIn("K-N-launch pid", out)
        self.assertIn("STOP-RC=0", out)
        self.assertIn("WRC=0", out)
        self.assertNotIn("SIGKILL sent to pid", out)
        self.common_asserts(out)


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

    def test_r2_no_unbounded_wait_and_no_guarantee_claim(self):
        lib = self.read("vm/sigkill-lib.sh"); scr = self.read("vm/vm-sigkill.sh")
        import re
        # the step script itself never calls `wait`; the library calls it once,
        # after the job was observed gone
        code = [l for l in scr.splitlines() if not l.lstrip().startswith("#")]
        self.assertFalse([l for l in code if re.search(r"(^|[;&|(]\s*)wait\b", l.strip())])
        calls = [l for l in lib.splitlines() if re.match(r"\s*wait\b", l)]
        self.assertEqual(len(calls), 1, calls)
        body = lib[lib.index("sk_wait_root() {"):]
        body = body[:body.index("\n}\n")]
        self.assertLess(body.index("STOP-IMPOSSIBLE: the test-owned pid"), body.index('wait "$root"'))
        # the residual race is stated and never claimed closed
        for rel, s in (("vm/sigkill-lib.sh", lib), ("vm/vm-sigkill.sh", scr)):
            for m in re.finditer(r"guarantee", s, re.I):
                ctx = s[max(0, m.start() - 40):m.start()]
                self.assertRegex(ctx, r"(not|NOT) $",
                                 "%s: 'guarantee' without a negation: ...%s" % (rel, s[m.start()-40:m.end()]))
        self.assertIn("cannot be closed from a shell (no pidfd)", lib)

    def test_r2_safety_stop_marker_and_files_kept(self):
        s = self.read("vm/vm-sigkill.sh")
        self.assertIn("SIGKILL_PROC_STATE=PROCESSES-REMAIN", s)
        self.assertIn("SIGKILL_PROC_STATE=clean", s)
        self.assertIn('sk_remove_if_clear "$K"', s)
        self.assertNotIn('rm -rf -- "$K"', s)
        self.assertIn('[ "$SK_STOP_FAILED" = 1 ] && safety_stop K-1', s)
        self.assertIn('[ "$SK_STOP_FAILED" = 1 ] && safety_stop K-2', s)
        # the safety stop comes after the case's residue listing
        self.assertLess(s.index("for r in $(find $K -maxdepth 1 -name '.sinter-tmp-*'); do describe"),
                        s.index("safety_stop K-1"))

    def test_residue_listed_before_removal(self):
        s = self.read("vm/vm-sigkill.sh")
        self.assertLess(s.index("for r in $(find $K -maxdepth 1 -name '.sinter-tmp-*'); do describe"),
                        s.rindex("cleanup || {"))
        self.assertIn("residue not listed yet, listed before removal", s)


if __name__ == "__main__":
    unittest.main()
