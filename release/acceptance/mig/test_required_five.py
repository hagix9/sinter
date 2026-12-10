"""Host-independent tests of the OD-R2-1 additions (Owner #63, 2026-12-09):
run-mig-e2e.sh modes a1 / a4 / a7 / sudors / a01 and the step scripts
vm/vm-a1-depth.sh, vm/vm-a4-accounts.sh, vm/vm-a7-diskfull.sh,
vm/vm-sudors.sh, vm/vm-a01-register.sh (procedure: REQUIRED-FIVE.md).

Nothing connects, mounts or runs sinter: the driver is stopped by its own
argument checks before the transport, and the A7 isolation check runs with
PATH stubs for findmnt, df and dd. Run from release/acceptance:
    python3 -m unittest discover -s mig -p 'test_required_five.py'
"""
import os
import re
import shutil
import stat
import subprocess
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
DRIVER = os.path.join(HERE, "run-mig-e2e.sh")
NEW = ["vm/vm-a1-depth.sh", "vm/vm-a4-accounts.sh", "vm/vm-a7-diskfull.sh",
       "vm/vm-sudors.sh", "vm/vm-a01-register.sh",
       # Owner #70 §9 H: the A4 hash and expiry cases (apply on synthetic accounts only)
       "vm/vm-a4h-hashes.sh"]
MODES = ["a1", "a4", "a7", "sudors", "a01"]


def read(rel):
    with open(os.path.join(HERE, rel), encoding="utf-8") as f:
        return f.read()


def code_lines(text):
    return [l for l in text.splitlines() if not l.lstrip().startswith("#")]


class Driver(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="r5drv-")
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def run_driver(self, *extra, commit="x"):
        ev = os.path.join(self.tmp, "ev")
        args = ["bash", DRIVER, "--guest", "ssh:none.invalid", "--binary", "/x",
                "--evidence", ev, "--kind", "measure-only", "--source-commit", commit] + list(extra)
        p = subprocess.run(args, capture_output=True, text=True, timeout=30)
        return p, ev

    def test_new_modes_pass_the_steps_check(self):
        # A bad commit stops the run after the --steps check and before the
        # transport: the mode itself must not be the refusal.
        for m in MODES:
            p, ev = self.run_driver("--steps", m)
            self.assertEqual(p.returncode, 2, m + p.stderr)
            self.assertNotIn("unknown --steps", p.stderr, m)
            self.assertIn("--source-commit must be a full 40-hex commit", p.stderr, m)
            self.assertFalse(os.path.exists(ev), m)

    def test_unknown_mode_refused(self):
        for m in ("a2", "A1", "a1,a4", "sudo-rs", ""):
            p, ev = self.run_driver("--steps", m)
            self.assertEqual(p.returncode, 2, m)
            self.assertIn("unknown --steps", p.stderr, m)
            self.assertFalse(os.path.exists(ev))

    def test_new_modes_refuse_a11_options(self):
        x = os.path.join(self.tmp, "x"); os.mkdir(x, 0o700)
        for m in MODES:
            for extra in (["--a11-transfer", x], ["--a11-console-fp", "SHA256:" + "A" * 43],
                          ["--a11-console-ready"]):
                p, ev = self.run_driver("--steps", m, *extra, commit="0" * 40)
                self.assertEqual(p.returncode, 2, (m, extra, p.stderr))
                self.assertIn("are for --steps a11-a|a11-b|a11-c only", p.stderr)
                self.assertFalse(os.path.exists(ev))

    def test_existing_lines_kept(self):
        d = read("run-mig-e2e.sh")
        self.assertEqual(d.count('gt_setup "$guest" "${gkh:-}" 120 || exit 2'), 1)
        self.assertIn("step bs-e2e 1800 vm-bs-e2e.sh /var/tmp/snmige2e-build/target/debug/sinter", d)
        self.assertIn('vm-a11-b.sh "$cfp" --console-ready', d)
        # usage block (sed -n 2,11p) still names every mode
        usage = "\n".join(d.splitlines()[1:11])
        for m in MODES + ["default", "bs", "a0", "relabel", "sigkill", "a11-a", "a11-b", "a11-c"]:
            self.assertIn(m, usage)

    def test_missing_end_marker_is_a_safety_stop(self):
        # #64 §8: a timeout / lost session / abort (no end marker) stops the run and skips cleanup
        d = read("run-mig-e2e.sh")
        for mode, marker, name in (("a1)", "A1_DONE", "a1-depth"), ("a4)", "A4_DONE", "a4-accounts"),
                                   ("sudors)", "SUDORS_DONE", "sudors"), ("a7)", "A7_DONE", "a7-diskfull")):
            i = d.index("        %s step " % mode)
            self.assertIn("need_done %s %s" % (marker, name), d[i:d.index(";;", i)], mode)
        nd = d[d.index("need_done() {"):]
        nd = nd[:nd.index("hk_stop=1; }") + 12]
        self.assertIn("rc_all=3", nd)
        i = d.index("step a01-register")
        self.assertIn("rc_all=3", d[i:d.index(";;", i)])
        self.assertIn("SAFETY: a01-register did not finish", d)

    def test_modes_dispatch_to_the_scripts(self):
        d = read("run-mig-e2e.sh")
        for step, script in (("a1-depth", "vm-a1-depth.sh"), ("a4-accounts", "vm-a4-accounts.sh"),
                             ("a7-diskfull", "vm-a7-diskfull.sh"), ("sudors", "vm-sudors.sh"),
                             ("a01-register", "vm-a01-register.sh")):
            self.assertRegex(d, r"step %s \d+ %s" % (re.escape(step), re.escape(script)))
        # a1/a4/a7/sudors share the setup -> step -> cleanup branch
        self.assertIn("  a0|relabel|sigkill|a11-*|a1|a4|a7|sudors)", d)


class Scripts(unittest.TestCase):
    def test_syntax(self):
        for rel in NEW + ["run-mig-e2e.sh"]:
            p = subprocess.run(["bash", "-n", os.path.join(HERE, rel)], capture_output=True, text=True)
            self.assertEqual(p.returncode, 0, rel + p.stderr)

    def test_no_verdict_printed(self):
        for rel in NEW:
            for l in code_lines(read(rel)):
                if "echo" in l or "printf" in l:
                    self.assertIsNone(re.search(r"\bPASS(ED)?\b", l), "%s: %s" % (rel, l))

    def test_trap_and_bounded_runs(self):
        for rel in NEW:
            t = read(rel)
            # a7 passes the exit status to its trap (M-01 safety stop); the others use the plain form
            self.assertTrue("trap cleanup EXIT" in t or "trap 'cleanup $?' EXIT" in t, rel)
            self.assertIn("timeout -k", t, rel)
            # every sinter invocation of the step is wrapped by timeout or by
            # the bounded helpers (tcol / pl / run / script under timeout)
            for l in code_lines(t):
                if re.search(r"(^|[ (])\$S (discover|plan|apply|secrets inspect|secrets restore-recipe)\b", l):
                    bounded = ("timeout" in l or "cmd=" in l
                               or re.match(r"\s*(run|pl|tcol) \S+ ", l) is not None)
                    self.assertTrue(bounded, "%s: %s" % (rel, l))
            # the helpers themselves are bounded
            for helper in ("run() {", "pl() {", "tcol() {"):
                if helper in t:
                    body = t[t.index(helper):t.index(helper) + 400]
                    self.assertIn("timeout -k", body, (rel, helper))

    def test_fixtures_checked_absent_before_use(self):
        for rel in NEW:
            t = read(rel)
            self.assertLess(t.index("exists before") if "exists before" in t else t.index("exists\""),
                            t.index("trap cleanup EXIT") if "trap cleanup EXIT" in t else t.index("trap 'cleanup $?' EXIT"), rel)

    def test_synthetic_prefix_and_no_hostkey_bypass(self):
        for rel in NEW:
            t = read(rel)
            self.assertRegex(t, r"snmige|\$\{P\}|\$P", rel)
            for bad in ("StrictHostKeyChecking=no", "StrictHostKeyChecking=accept-new",
                        "UserKnownHostsFile=/dev/null"):
                self.assertNotIn(bad, "\n".join(code_lines(t)), rel)

    def test_a4_runs_plan_only(self):
        t = "\n".join(code_lines(read("vm/vm-a4-accounts.sh")))
        self.assertNotRegex(t, r"\$S apply\b")
        self.assertIn("$S plan", t)

    def test_sudors_fails_closed_off_ubuntu(self):
        t = read("vm/vm-sudors.sh")
        i = t.index("[ $IS_UBUNTU = 1 ] || {")
        self.assertLess(i, t.index("trap cleanup EXIT"))
        self.assertLess(i, t.index("mkdir -m 0700 $SR"))

    def test_a7_fills_only_after_the_isolation_check(self):
        t = read("vm/vm-a7-diskfull.sh")
        f = t[t.index("fill() {"):t.index("CAN=$(cat $W/canary.txt)")]
        self.assertLess(f.index('verify_iso "$m" "$3" || return 1'), f.index("dd if=/dev/zero"))
        self.assertIn("mount -t tmpfs -o size=$2", t)
        self.assertNotIn("losetup", t)
        # every dd writes below a verified mount only
        for l in code_lines(t):
            if "dd if=/dev/zero" in l:
                self.assertIn("of=$m/", l)


STUB_FINDMNT = r'''#!/bin/sh
# findmnt stub: -M MOUNT -> "$FM_LINE"; -T PATH -> "$FM_TARGET"
case "$*" in *" -M "*) printf '%s\n' "$FM_LINE";; *" -T "*) printf '%s\n' "$FM_TARGET";; *) printf 'stubroot\n';; esac
'''
STUB_DF = r'''#!/bin/sh
printf 'Filesystem 1024-blocks Used Available Capacity Mounted\n'
if [ -s "$DD_LOG" ]; then a=${DF_AVAIL_AFTER:-$DF_AVAIL}; else a=$DF_AVAIL; fi
printf 'snmige-a7 %s 0 %s 0%% %s\n' "$DF_SIZE" "$a" "${DF_MOUNT:-$2}"
'''
STUB_DD = r'''#!/bin/sh
echo "dd $*" >> "$DD_LOG"
exit ${DD_RC:-0}
'''


class A7Isolation(unittest.TestCase):
    """verify_iso / fill of vm-a7-diskfull.sh with PATH stubs (bash 3.2 ok)."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="r5a7-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        b = os.path.join(self.tmp, "bin"); os.mkdir(b)
        for n, body in (("findmnt", STUB_FINDMNT), ("df", STUB_DF), ("dd", STUB_DD)):
            p = os.path.join(b, n)
            with open(p, "w") as f:
                f.write(body)
            os.chmod(p, stat.S_IRWXU)
        t = read("vm/vm-a7-diskfull.sh")
        funcs = t[t.index("dfk() {"):t.index("mnt() {")] + t[t.index("fill() {"):t.index("CAN=$(cat $W/canary.txt)")]
        self.lib = os.path.join(self.tmp, "funcs.sh")
        with open(self.lib, "w") as f:
            f.write("SRC=snmige-a7\nA7TOK=tok76\nOWNER_UID=%d\n" % os.getuid() + funcs)
        self.bin = b
        self.log = os.path.join(self.tmp, "dd.log")
        # Owner #76 §3.1: verify_iso now requires the a7_owned proof, so the
        # mount under test is a real directory owned by this user carrying
        # this run's owner token (the stubbed findmnt reports it mounted).
        self.m = os.path.join(self.tmp, "snmige-a7-big")
        os.makedirs(os.path.join(self.m, "out"))
        with open(os.path.join(self.m, ".snmige-a7-owner"), "w") as f:
            f.write("tok76\n")
        self.ms = os.path.join(self.tmp, "snmige-a7-small")
        os.makedirs(os.path.join(self.ms, "out"))
        with open(os.path.join(self.ms, ".snmige-a7-owner"), "w") as f:
            f.write("tok76\n")

    def call(self, line, target, size, avail, mount=None, want=98304, leave=4096,
             after=None, dd_rc=0, df_mount=None):
        mount = self.m if mount is None else mount
        env = dict(os.environ, PATH=self.bin + ":/usr/bin:/bin", FM_LINE=line, FM_TARGET=target,
                   DF_SIZE=str(size), DF_AVAIL=str(avail), DD_LOG=self.log, DD_RC=str(dd_rc),
                   DF_MOUNT=df_mount or mount,
                   DF_AVAIL_AFTER=str(leave if after is None else after))
        script = '. "%s"; fill "%s" %d %d; echo "rc=$?"' % (self.lib, mount, leave, want)
        return subprocess.run(["bash", "-c", script], capture_output=True, text=True, env=env, timeout=30)

    def dd_calls(self):
        if not os.path.exists(self.log):
            return ""
        with open(self.log) as f:
            return f.read()

    def test_isolated_mount_is_filled(self):
        m = self.m
        p = self.call("snmige-a7 tmpfs " + m, m, 98304, 98304)
        self.assertIn("rc=0", p.stdout, p.stdout + p.stderr)
        self.assertIn("of=%s/snmige-a7-fill" % m, self.dd_calls())
        self.assertIn("count=92", self.dd_calls())  # (98304 - 4096) / 1024
        self.assertIn("FILL-OK", p.stdout)

    # M-01 (Owner #64): a failed fill or a missed target is rc 2 (case NOT-RUN), never an ENOSPC case
    def test_failed_dd_is_not_a_fill(self):
        m = self.m
        p = self.call("snmige-a7 tmpfs " + m, m, 98304, 98304, dd_rc=1)
        self.assertIn("rc=2", p.stdout, p.stdout + p.stderr)
        self.assertIn("FILL-FAILED", p.stdout)
        self.assertNotIn("FILL-OK", p.stdout)

    def test_target_not_reached_is_not_a_fill(self):
        m = self.m
        p = self.call("snmige-a7 tmpfs " + m, m, 98304, 98304, after=50000)
        self.assertIn("rc=2", p.stdout); self.assertIn("FILL-NOT-REACHED", p.stdout)
        m = self.ms
        p = self.call("snmige-a7 tmpfs " + m, m, 8192, 8000, mount=m, want=8192, leave=0, after=8)
        self.assertIn("rc=2", p.stdout); self.assertIn("wanted 0", p.stdout)
        p = self.call("snmige-a7 tmpfs " + m, m, 8192, 8000, mount=m, want=8192, leave=0, after=0)
        self.assertIn("rc=0", p.stdout, p.stdout)

    def test_refused_when_not_the_isolated_mount(self):
        m = self.m
        for line, target, size in (("/dev/sda1 ext4 /", m, 98304),           # root fs
                                   ("snmige-a7 ext4 " + m, m, 98304),          # not tmpfs
                                   ("other tmpfs " + m, m, 98304),             # foreign source
                                   ("snmige-a7 tmpfs " + m, "/var/tmp", 98304),  # out/ elsewhere
                                   ("snmige-a7 tmpfs " + m, m, 10485760),      # wrong size
                                   ("", m, 98304)):                            # not mounted
            if os.path.exists(self.log):
                os.unlink(self.log)
            p = self.call(line, target, size, size)
            self.assertIn("rc=1", p.stdout, (line, target, size, p.stdout))
            self.assertIn("ISOLATION CHECK FAILED", p.stdout)
            self.assertEqual(self.dd_calls(), "", (line, target, size))

    # Owner #76 §3.1/§3.2: the pre-write ownership proof and df correspondence
    def test_refused_without_owner_token(self):
        m = self.m
        os.remove(os.path.join(m, ".snmige-a7-owner"))
        p = self.call("snmige-a7 tmpfs " + m, m, 98304, 98304)
        self.assertIn("rc=1", p.stdout, p.stdout + p.stderr)
        self.assertIn("ownership", p.stdout)
        self.assertEqual(self.dd_calls(), "")

    def test_refused_when_df_reports_another_filesystem(self):
        m = self.m
        p = self.call("snmige-a7 tmpfs " + m, m, 98304, 98304, df_mount="/elsewhere")
        self.assertIn("rc=1", p.stdout, p.stdout + p.stderr)
        self.assertEqual(self.dd_calls(), "")


if __name__ == "__main__":
    unittest.main()
