"""Owner #66 regression tests: preparation failures, step end states, binary
preservation and fixture checks of the real-host drivers.

The REAL run-mig-e2e.sh, run-low3.sh and lib/e2e-common.sh are copied
unchanged into a temporary tree. Only their surroundings are fake:
lib/guest-transport.sh runs the guest commands locally with every guest path
remapped under a temporary "guest root", and the step scripts are stubs whose
behaviour each test chooses. So every branch below runs through the drivers'
own functions (prep, step, ec_step, need_done, may_cleanup, ec_finish).
Nothing touches the real /tmp, /var/tmp, /root or /opt.
"""
import hashlib
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ACC = os.path.dirname(HERE)
REAL_VM = sorted(f for f in os.listdir(os.path.join(HERE, "vm")) if f.endswith(".sh"))
VERSION = "sinter 0.0.0-synthetic"
MASTER = "/opt/snmige-bin/sinter"
COPY = "/var/tmp/snmige2e-build/target/debug/sinter"
DEFAULT_STEPS = ["vm-r3-01-recording.sh", "vm-r3-02-collect.sh", "vm-06-inspect.sh", "vm-07-rr.sh",
                 "vm-08-apply.sh", "vm-09-apply.sh", "vm-10-conflict.sh", "vm-r3-03b-hostkey-unmapped.sh",
                 "vm-hk-before.sh", "vm-hk-run.sh", "vm-r1-cases.sh", "vm-r3-11-residue.sh", "vm-sudoio-scan.sh"]

FAKE_TRANSPORT = r'''# fake lib/guest-transport.sh for test_driver_failures.py: the "guest" is
# this machine, every guest path is remapped under $GROOT
gt_setup() { return 0; }
remap() { local x=$1 p
  for p in /tmp/snmige-a11-xfer /tmp/snmige-a11-in.tar /tmp/snmige-e2e-scripts /var/tmp/snmige2e-build /opt/snmige-bin /root/snmige /root/snlow3-scripts /tmp/snlow3 /var/lib/snlow3; do
    x=${x//$p/$GROOT$p}; done
  printf '%s' "$x"; }
g() { local t=$1 a=() x all; shift
  for x in "$@"; do a+=("$(remap "$x")"); done
  all=" ${a[*]} "
  if [ -n "${FAKE_TIMEOUT_ON:-}" ] && [[ $all == *"$FAKE_TIMEOUT_ON"* ]]; then echo "partial output"; return 124; fi
  if [ -n "${FAKE_DROP_ON:-}" ] && [[ $all == *"$FAKE_DROP_ON"* ]]; then echo "partial output"; return 255; fi
  if [ -n "${FAKE_UNPACK_FAIL:-}" ] && [[ $all == *snmige-unpack* ]]; then echo "tar: broken"; return 2; fi
  if [ -n "${FAKE_CONNECT_FAIL:-}" ] && [[ $all == *" -n true "* ]]; then return 255; fi
  if [ -n "${FAKE_NOMARK_ON:-}" ] && [[ $all == *"$FAKE_NOMARK_ON"* ]]; then
    PATH="$FAKEBIN:$PATH" "${a[@]}" 2>&1 | grep -v '^SNMIGE_STEP_END'; return 0; fi
  PATH="$FAKEBIN:$PATH" "${a[@]}"; }
gcopy() { local d; [ -n "${FAKE_COPY_FAIL:-}" ] && return 1
  d=$(remap "$2"); mkdir -p "$(dirname "$d")"
  if [ -n "${FAKE_COPY_CORRUPT:-}" ]; then { cat "$1"; echo corrupt; } > "$d"; else cat "$1" > "$d"; fi; }
gfetch() { cat -- "$(remap "$1")" > "$2"; }
'''

FAKE_SUDO = '#!/bin/bash\n[ "${1:-}" = -n ] && shift\nexec "$@"\n'
FAKE_INSTALL = r'''#!/bin/bash
a=()
mk=
while [ $# -gt 0 ]; do case $1 in -o|-g) shift 2;; -D) mk=1; shift;; *) a+=("$1"); shift;; esac; done
if [ -n "${FAKE_INSTALL_FAIL:-}" ] && [[ ${a[${#a[@]}-1]} == *target/debug/sinter ]]; then echo "install: failed"; exit 1; fi
[ -n "$mk" ] && mkdir -p "$(dirname "${a[${#a[@]}-1]}")"
exec /usr/bin/install "${a[@]}"
'''
FAKE_SHA = '#!/bin/bash\n[ "${1:-}" = -- ] && shift\nexec shasum -a 256 "$@"\n'

# generic step stub: log the call, run a per-test behaviour, print the markers
# the driver expects from the real script
STUB = r'''#!/bin/bash
n=$(basename "$0")
echo "$n $*" >> "$GROOT/calls.log"
[ -f "$GROOT/behav/$n" ] && . "$GROOT/behav/$n"
case $n in
  vm-setup.sh) mkdir -p "$GROOT/root/snmige"; echo SETUP_DONE;;
  vm-a1-depth.sh) echo A1_DONE;;
  vm-a4-accounts.sh) echo A4_DONE;;
  vm-a4h-hashes.sh) echo A4H_DONE;;
  vm-a7-diskfull.sh) echo A7_CLEANUP_STATE=clean; echo A7_DONE;;
  vm-sudors.sh) echo SUDORS_DONE;;
  vm-a01-register.sh) echo "A01_DONE now";;
  vm-bs-e2e.sh) echo "E2E_DONE now";;
  vm-bs-cleanup.sh) echo CLEANUP_DONE;;
  vm-a0-refusal.sh) echo A0_DONE;;
  vm-relabel.sh) echo RELABEL_DONE;;
  vm-sigkill.sh) echo SIGKILL_PROC_STATE=clean; echo SIGKILL_DONE;;
  vm-r3-13-cleanup.sh) echo "   prefix users: 0 groups: 0 shadow: 0 gshadow: 0 subuid: /etc/subuid:0 /etc/subgid:0 "; echo "   leftovers: 0";;
  g-setup.sh) echo SETUP_DONE;;
  g-cleanup.sh) echo CLEANUP_DONE;;
  g-*.sh) echo CASE_DONE;;
esac
exit 0
'''
ENV_STUB = r'''#!/bin/sh
[ "${FAKE_ENV:-}" = fail ] && exit 1
echo os.id=rocky
echo os.version_id=10.3
echo os.arch=x86_64
[ "${FAKE_ENV:-}" = nokeys ] || echo kernel=6.12.0
echo selinux=Enforcing
echo sudo.impl="sudo 1.9.17p2"
'''
MASTER_STUB = '#!/bin/bash\n[ "${1:-}" = --version ] && { echo "%s"; exit 0; }\n' \
              '[ "${1:-}" = refuse ] && { echo "refused: synthetic"; exit 4; }\necho ran; exit 0\n' % VERSION


def wx(path, text, mode=0o755):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)
    os.chmod(path, mode)


@unittest.skipUnless(shutil.which("shasum") and os.path.exists("/usr/bin/install"), "needs shasum and /usr/bin/install")
class DriverBase(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="drvt-")
        self.addCleanup(self._rm)
        self.groot = os.path.join(self.t, "groot")
        self.fakebin = os.path.join(self.t, "fakebin")
        os.makedirs(os.path.join(self.groot, "behav"))
        for name, text in (("sudo", FAKE_SUDO), ("install", FAKE_INSTALL), ("sha256sum", FAKE_SHA),
                           ("chown", "#!/bin/sh\nexit 0\n")):
            wx(os.path.join(self.fakebin, name), text)
        acc = os.path.join(self.t, "acc")
        os.makedirs(os.path.join(acc, "lib"), exist_ok=True)
        shutil.copy(os.path.join(ACC, "lib", "e2e-common.sh"), os.path.join(acc, "lib", "e2e-common.sh"))
        wx(os.path.join(acc, "lib", "guest-transport.sh"), FAKE_TRANSPORT, 0o644)
        # MIG layout
        wx(os.path.join(acc, "mig", "run-mig-e2e.sh"), open(os.path.join(HERE, "run-mig-e2e.sh")).read())
        for n in REAL_VM:
            wx(os.path.join(acc, "mig", "vm", n), STUB)
        wx(os.path.join(acc, "mig", "env-record-mig.sh"), ENV_STUB)
        # LOW-3 layout
        low = os.path.join(acc, "checks", "low3")
        wx(os.path.join(low, "run-low3.sh"), open(os.path.join(ACC, "checks", "low3", "run-low3.sh")).read())
        for n in sorted(os.listdir(os.path.join(ACC, "checks", "low3", "guest"))):
            if n.endswith(".sh"):
                wx(os.path.join(low, "guest", n), STUB)
        wx(os.path.join(low, "guest", "low3_tunnel.py"), "# stub\n", 0o644)
        wx(os.path.join(low, "fixtures", "f.yaml"), "x: 1\n", 0o644)
        wx(os.path.join(acc, "checks", "ct", "chrony-accept.yaml"), "x: 1\n", 0o644)
        wx(os.path.join(self.t, "tunnel-smoke", "tunnel_smoke.py"), "# stub\n", 0o644)
        self.acc = acc
        self.master_host = os.path.join(self.groot, MASTER.lstrip("/"))
        wx(self.master_host, MASTER_STUB)
        self.sha = hashlib.sha256(open(self.master_host, "rb").read()).hexdigest()
        self.ev = os.path.join(self.t, "ev")

    def _rm(self):
        for root, dirs, _ in os.walk(self.t):
            for d in dirs:
                try:
                    os.chmod(os.path.join(root, d), 0o755)
                except OSError:
                    pass
        shutil.rmtree(self.t, True)

    def behav(self, script, code):
        wx(os.path.join(self.groot, "behav", script), code, 0o644)

    def env(self, **extra):
        e = dict(os.environ, GROOT=self.groot, FAKEBIN=self.fakebin, FAKE_EV=self.ev)
        e.update(extra)
        return e

    def mig(self, steps="default", binary=MASTER, sha=None, ev=None, **extra):
        cmd = ["bash", os.path.join(self.acc, "mig", "run-mig-e2e.sh"), "--guest", "ssh:fake",
               "--guest-known-hosts", "/dev/null", "--binary", binary, "--binary-sha256", sha or self.sha,
               "--binary-version", VERSION, "--evidence", ev or self.ev, "--kind", "measure-only",
               "--source-commit", "a" * 40, "--steps", steps]
        return subprocess.run(cmd, capture_output=True, text=True, timeout=120, env=self.env(**extra))

    def low3(self, ev=None, **extra):
        cmd = ["bash", os.path.join(self.acc, "checks", "low3", "run-low3.sh"), "--guest", "ssh:fake",
               "--guest-known-hosts", "/dev/null", "--label", "rocky10", "--binary", MASTER,
               "--binary-sha256", self.sha, "--binary-version", VERSION, "--evidence", ev or self.ev,
               "--kind", "measure-only", "--source-commit", "a" * 40, "--cases", "L1,L3,L4"]
        return subprocess.run(cmd, capture_output=True, text=True, timeout=120, env=self.env(**extra))

    def calls(self):
        p = os.path.join(self.groot, "calls.log")
        return [l.split()[0] for l in open(p)] if os.path.exists(p) else []

    def result(self, p):
        m = re.search(r"^DRIVER_RESULT=(\S+) rc=(\d+)", p.stdout, re.M)
        self.assertIsNotNone(m, p.stdout + p.stderr)
        return m.group(1), int(m.group(2))

    def read(self, name):
        with open(os.path.join(self.ev, name)) as f:
            return f.read()


class Preparation(DriverBase):
    """§8.1: every preparation failure: no step starts, non-zero exit, a reason."""

    def assert_prep_failed(self, p, cls, text, code=1):
        self.assertEqual(p.returncode, code, p.stdout + p.stderr)
        self.assertEqual(self.result(p), (cls, code))
        self.assertIn(text, p.stdout)
        self.assertEqual(self.calls(), [], "a step ran after a failed preparation")
        self.assertIn("preparation failed: no step was started", self.read("timing.txt"))

    def test_normal_default_run(self):
        p = self.mig()
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual(self.result(p), ("OK", 0))
        self.assertEqual(self.calls(), ["vm-setup.sh"] + DEFAULT_STEPS + ["vm-r3-13-cleanup.sh"])
        self.assertIn("SNMIGE_STEP_END rc=0", self.read("09-apply.txt"))
        self.assertIn("installed from the master and verified", self.read("binary.txt"))

    def test_script_transfer_fails(self):
        self.assert_prep_failed(self.mig(FAKE_COPY_FAIL="1"), "HARNESS_FAILURE", "payload copy to the guest failed")

    def test_transfer_arrives_changed(self):
        self.assert_prep_failed(self.mig(FAKE_COPY_CORRUPT="1"), "HARNESS_FAILURE", "differs from the one sent")

    def test_unpack_fails(self):
        self.assert_prep_failed(self.mig(FAKE_UNPACK_FAIL="1"), "HARNESS_FAILURE", "unpacking the payload")

    def test_connection_fails(self):
        self.assert_prep_failed(self.mig(FAKE_CONNECT_FAIL="1"), "ENVIRONMENT_FAILURE", "connection or sudo -n failed", 4)

    def test_binary_install_fails(self):
        self.assert_prep_failed(self.mig(FAKE_INSTALL_FAIL="1"), "HARNESS_FAILURE", "could not be installed")

    def test_binary_missing(self):
        # #65 default attempt 2: the binary was gone; now no step starts
        os.remove(self.master_host)
        self.assert_prep_failed(self.mig(), "HARNESS_FAILURE", "missing or not executable")

    def test_binary_not_executable(self):
        os.chmod(self.master_host, 0o644)
        self.assert_prep_failed(self.mig(), "HARNESS_FAILURE", "missing or not executable")

    def test_sha256_mismatch(self):
        self.assert_prep_failed(self.mig(sha="0" * 64), "HARNESS_FAILURE", "expected " + "0" * 64)

    def test_version_unreadable(self):
        wx(self.master_host, "#!/bin/bash\nexit 1\n")
        self.sha = hashlib.sha256(open(self.master_host, "rb").read()).hexdigest()
        self.assert_prep_failed(self.mig(), "HARNESS_FAILURE", "could not be checked or run")

    def test_version_differs(self):
        wx(self.master_host, '#!/bin/bash\necho "sinter 9.9.9"\n')
        self.sha = hashlib.sha256(open(self.master_host, "rb").read()).hexdigest()
        self.assert_prep_failed(self.mig(), "HARNESS_FAILURE", "prints --version 'sinter 9.9.9'")

    def test_environment_record_fails(self):
        self.assert_prep_failed(self.mig(FAKE_ENV="fail"), "HARNESS_FAILURE", "environment record failed")

    def test_environment_record_incomplete(self):
        self.assert_prep_failed(self.mig(FAKE_ENV="nokeys"), "HARNESS_FAILURE", "lacks: kernel")

    def test_evidence_cannot_be_created(self):
        ro = os.path.join(self.t, "ro"); os.mkdir(ro, 0o555)
        p = self.mig(ev=os.path.join(ro, "ev"))
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        self.assertIn("cannot be created or written; nothing was run", p.stderr)
        self.assertEqual(self.calls(), [])

    def test_master_inside_a_cleanup_directory_is_refused(self):
        # #65 root cause: the master was under /var/tmp/snmige2e-build, which vm-r3-13-cleanup.sh removes
        for b in ("/var/tmp/snmige2e-build/sinter-MEASURE-ONLY-rocky10-x86_64", COPY, "/root/snmige/s", "/tmp/snmige-x/s",
                  "/var/lib/snlow3/bin/sinter", "relative/sinter", "/opt/../var/tmp/snmige2e-build/s"):
            with self.subTest(binary=b):
                p = self.mig(binary=b, ev=os.path.join(self.t, "ev-" + str(abs(hash(b)))))
                self.assertEqual(p.returncode, 2, p.stdout + p.stderr)
                self.assertEqual(self.calls(), [])

    def test_usage_needs_sha_and_version(self):
        cmd = ["bash", os.path.join(self.acc, "mig", "run-mig-e2e.sh"), "--guest", "ssh:fake", "--binary", MASTER,
               "--evidence", self.ev, "--kind", "measure-only", "--source-commit", "a" * 40]
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=30, env=self.env())
        self.assertEqual(p.returncode, 2)
        self.assertFalse(os.path.exists(self.ev))


class StepStates(DriverBase):
    """§8.2: the step end states and what may follow them."""

    def test_expected_product_refusal_inside_a_step_is_not_a_failure(self):
        self.behav("vm-08-apply.sh", '"%s" refuse > /dev/null; echo "OBS plan rc=$? (expected 4)"\n'
                   % os.path.join(self.groot, COPY.lstrip("/")))
        p = self.mig()
        self.assertEqual(self.result(p), ("OK", 0))
        self.assertIn("OBS plan rc=4 (expected 4)", self.read("08-plan.txt"))

    def test_step_exit_3_stops_and_skips_cleanup(self):
        # #65 01b-default: 05d-hostkey-same-host printed "ABORT: no artifact" with exit 3, the run went on and ended rc 0
        self.behav("vm-hk-run.sh", 'echo "SINTER_EXIT=4"; echo "ABORT: no artifact"; exit 3\n')
        p = self.mig()
        self.assertEqual(p.returncode, 3, p.stdout)
        self.assertEqual(self.result(p)[0], "SAFETY-STOP")
        c = self.calls()
        self.assertEqual(c[-1], "vm-hk-run.sh")
        self.assertNotIn("vm-r1-cases.sh", c)
        self.assertNotIn("vm-r3-13-cleanup.sh", c)
        self.assertIn("cleanup step NOT run", self.read("timing.txt"))

    def test_rc127_of_the_product_is_a_harness_failure(self):
        # #65 01b-default: every sinter call returned 127 and the steps still exited 0
        self.behav("vm-r1-cases.sh", '/var/tmp/no-such-dir/sinter discover 2>&1; echo "-- case r1-02a: rc=$?"\n')
        p = self.mig()
        self.assertEqual(p.returncode, 1, p.stdout)
        self.assertEqual(self.result(p)[0], "HARNESS_FAILURE")
        self.assertIn("rc 126/127", p.stdout)
        c = self.calls()
        self.assertNotIn("vm-r3-11-residue.sh", c)
        self.assertEqual(c[-1], "vm-r3-13-cleanup.sh")  # the scripts returned: cleanup may run, the failure stays

    def test_command_not_found_is_an_environment_failure(self):
        # #65 default attempt 1: setfacl rc=127 and still SETUP_DONE / STEP_RC=0
        self.behav("vm-setup.sh", 'nosuch-setfacl -m x 2>&1; echo "  setfacl rc=$?"\n')
        p = self.mig()
        self.assertEqual(p.returncode, 4, p.stdout)
        self.assertNotIn("vm-r3-01-recording.sh", self.calls())

    def test_timeout_is_a_safety_stop(self):
        p = self.mig(FAKE_TIMEOUT_ON="vm-r3-02-collect.sh")
        self.assertEqual(p.returncode, 3, p.stdout)
        self.assertIn("timeout after 2400s", p.stdout)
        self.assertNotIn("vm-r3-13-cleanup.sh", self.calls())

    def test_lost_session_is_a_safety_stop(self):
        p = self.mig(FAKE_DROP_ON="vm-07-rr.sh")
        self.assertEqual(p.returncode, 3, p.stdout)
        self.assertIn("ssh session was lost", p.stdout)
        self.assertNotIn("vm-08-apply.sh", self.calls())

    def test_missing_wrapper_end_marker_is_a_safety_stop(self):
        p = self.mig(FAKE_NOMARK_ON="vm-06-inspect.sh")
        self.assertEqual(p.returncode, 3, p.stdout)
        self.assertIn("no end marker (transport rc 0)", p.stdout)

    def test_missing_step_end_marker(self):
        self.behav("vm-a4-accounts.sh", "exit 0\n")
        p = self.mig(steps="a4")
        self.assertEqual(p.returncode, 3, p.stdout)
        self.assertNotIn("vm-r3-13-cleanup.sh", self.calls())
        # Owner #70: the hash and expiry step (apply) runs only after the plan-only step finished
        self.assertNotIn("vm-a4h-hashes.sh", self.calls())

    def test_a4h_runs_after_a4_accounts_and_its_missing_marker_stops(self):
        p = self.mig(steps="a4")
        self.assertEqual(p.returncode, 0, p.stdout)
        c = self.calls()
        self.assertLess(c.index("vm-a4-accounts.sh"), c.index("vm-a4h-hashes.sh"))
        self.assertLess(c.index("vm-a4h-hashes.sh"), c.index("vm-r3-13-cleanup.sh"))

    def test_a4h_without_its_end_marker_is_a_safety_stop(self):
        self.behav("vm-a4h-hashes.sh", "exit 0\n")
        p = self.mig(steps="a4", ev=os.path.join(self.t, "ev-a4h"))
        self.assertEqual(p.returncode, 3, p.stdout)
        self.assertNotIn("vm-r3-13-cleanup.sh", self.calls())

    def test_setup_without_setup_done_runs_nothing_else(self):
        self.behav("vm-setup.sh", 'echo "FIXTURE-FAILED: acl"; exit 0\n')
        p = self.mig()
        self.assertEqual(p.returncode, 1, p.stdout)
        self.assertEqual(self.calls(), ["vm-setup.sh", "vm-r3-13-cleanup.sh"])

    def test_missing_required_artifact_line(self):
        self.behav("vm-bs-e2e.sh", "exit 0\n")
        p = self.mig(steps="bs")
        self.assertEqual(p.returncode, 1, p.stdout)
        self.assertIn("without its end marker E2E_DONE", p.stdout)

    def test_failure_is_kept_after_a_successful_cleanup(self):
        self.behav("vm-09-apply.sh", "exit 1\n")
        p = self.mig()
        self.assertEqual(p.returncode, 1, p.stdout)
        self.assertEqual(self.calls()[-2:], ["vm-09-apply.sh", "vm-r3-13-cleanup.sh"])
        self.assertIn("SNMIGE_STEP_END rc=0", self.read("13-cleanup.txt"))
        self.assertIn("DRIVER_RESULT=HARNESS_FAILURE rc=1", self.read("driver-result.txt"))

    def test_cleanup_residue_is_a_failure(self):
        self.behav("vm-r3-13-cleanup.sh", 'echo "   leftovers: 2"; exit 0\n')
        p = self.mig()
        self.assertEqual(p.returncode, 1, p.stdout)
        self.assertIn("13-cleanup: test data left", p.stdout)

    def test_a7_without_clean_record_never_cleans_up(self):
        self.behav("vm-a7-diskfull.sh", 'echo "A7_CLEANUP_STATE=SAFETY-STOP"; echo A7_DONE; exit 0\n')
        p = self.mig(steps="a7")
        self.assertEqual(p.returncode, 3, p.stdout)
        self.assertNotIn("vm-r3-13-cleanup.sh", self.calls())

    def test_sigkill_without_clean_record_never_cleans_up(self):
        self.behav("vm-sigkill.sh", "echo SIGKILL_DONE; exit 0\n")
        p = self.mig(steps="sigkill")
        self.assertEqual(p.returncode, 3, p.stdout)
        self.assertNotIn("vm-r3-13-cleanup.sh", self.calls())

    def test_secret_like_text_stops(self):
        self.behav("vm-07-rr.sh", 'echo "AGE-SECRET-KEY-1SYNTHETIC"\n')
        p = self.mig()
        self.assertEqual(p.returncode, 3, p.stdout)
        self.assertNotIn("vm-08-apply.sh", self.calls())

    def test_evidence_write_failure_mid_run(self):
        self.behav("vm-07-rr.sh", 'chmod 0500 "$FAKE_EV"\n')
        p = self.mig()
        self.assertNotEqual(p.returncode, 0, p.stdout)
        self.assertNotIn("vm-08-apply.sh", self.calls())

    def test_every_single_step_mode_passes_when_normal(self):
        for m in ("a1", "a4", "a7", "a0", "relabel", "sigkill", "a01", "bs"):
            with self.subTest(mode=m):
                os.remove(os.path.join(self.groot, "calls.log")) if os.path.exists(os.path.join(self.groot, "calls.log")) else None
                p = self.mig(steps=m, ev=os.path.join(self.t, "ev-" + m))
                self.assertEqual(p.returncode, 0, m + p.stdout + p.stderr)

    def test_relabel_na_is_complete(self):
        self.behav("vm-relabel.sh", 'echo RELABEL_NA; exit 0\n')
        self.assertEqual(self.mig(steps="relabel").returncode, 0)


class A11Stages(DriverBase):
    """a11-a / a11-b through the changed driver paths (fetch, host-key state)."""
    A_STAGE = (r'mkdir -p "$GROOT/tmp/snmige-a11-xfer"; echo synthetic > "$GROOT/tmp/snmige-a11-xfer/a11-a.tar"; '
               r'echo "   export tar sha256: $(shasum -a 256 "$GROOT/tmp/snmige-a11-xfer/a11-a.tar" | cut -c1-64)"; echo A11_A_DONE; exit 0' "\n")

    def a11(self, stage, xfer, **extra):
        cmd = ["bash", os.path.join(self.acc, "mig", "run-mig-e2e.sh"), "--guest", "ssh:fake", "--guest-known-hosts", "/dev/null",
               "--binary", MASTER, "--binary-sha256", self.sha, "--binary-version", VERSION,
               "--evidence", os.path.join(self.t, "ev-" + stage), "--kind", "measure-only", "--source-commit", "a" * 40,
               "--steps", stage, "--a11-transfer", xfer]
        if stage != "a11-a":
            cmd += ["--a11-console-fp", "SHA256:" + "A" * 43]
        if stage == "a11-b":
            cmd += ["--a11-console-ready"]
        return subprocess.run(cmd, capture_output=True, text=True, timeout=120, env=self.env(**extra))

    def test_a11_a_then_b_without_clean_host_key_state(self):
        xfer = os.path.join(self.t, "xfer")
        self.behav("vm-a11-a.sh", self.A_STAGE)
        p = self.a11("a11-a", xfer)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertTrue(os.path.exists(os.path.join(xfer, "a11-a.tar")))
        self.behav("vm-a11-b.sh", 'echo "A11_HOSTKEY_STATE=RECOVERY-REQUIRED"; exit 3\n')
        p = self.a11("a11-b", xfer)
        self.assertEqual(p.returncode, 3, p.stdout)
        self.assertEqual(self.calls()[-1], "vm-a11-b.sh")   # no cleanup after the safety stop

    def test_a11_a_without_done_marker(self):
        self.behav("vm-a11-a.sh", "exit 0\n")
        p = self.a11("a11-a", os.path.join(self.t, "xfer2"))
        self.assertEqual(p.returncode, 1, p.stdout)
        self.assertIn("no A11_A_DONE", p.stdout)


class BinaryPreservation(DriverBase):
    """§8.3: the master survives the cleanup; the copy is re-placed and checked."""

    def copy_host(self):
        return os.path.join(self.groot, COPY.lstrip("/"))

    def test_cleanup_removes_the_copy_but_not_the_master(self):
        self.behav("vm-r3-13-cleanup.sh", 'rm -rf "$GROOT/var/tmp/snmige2e-build"\n')
        self.assertEqual(self.mig().returncode, 0)
        self.assertFalse(os.path.exists(self.copy_host()))
        self.assertTrue(os.path.exists(self.master_host))
        # the next mode (A4 after default) re-places the copy from the master and checks it
        os.remove(os.path.join(self.groot, "behav", "vm-r3-13-cleanup.sh"))
        p = self.mig(steps="a4", ev=os.path.join(self.t, "ev2"))
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual(hashlib.sha256(open(self.copy_host(), "rb").read()).hexdigest(), self.sha)
        with open(os.path.join(self.t, "ev2", "binary.txt")) as f:
            b = f.read()
        self.assertIn("installed from the master and verified", b)
        self.assertGreaterEqual(b.count("check %s: %s" % (COPY, self.sha)), 3)  # after install, before setup, before the step

    def test_copy_removed_during_the_run_stops_before_the_next_step(self):
        self.behav("vm-r3-02-collect.sh", 'rm -f "$GROOT%s"\n' % COPY)
        p = self.mig()
        self.assertEqual(p.returncode, 1, p.stdout)
        self.assertIn("NOT started: the test copy check failed", self.read("timing.txt"))
        c = self.calls()
        self.assertNotIn("vm-06-inspect.sh", c)
        self.assertEqual(c[-1], "vm-r3-13-cleanup.sh")

    def test_copy_changed_during_the_run_stops(self):
        self.behav("vm-r3-02-collect.sh", 'echo "# changed" >> "$GROOT%s"\n' % COPY)
        p = self.mig()
        self.assertEqual(p.returncode, 1, p.stdout)
        self.assertNotIn("vm-06-inspect.sh", self.calls())

    def test_re_placement_failure_starts_nothing(self):
        p = self.mig(steps="a4", FAKE_INSTALL_FAIL="1")
        self.assertEqual(p.returncode, 1)
        self.assertEqual(self.calls(), [])


class Low3Driver(DriverBase):
    """The same handling in run-low3.sh (same cause, Owner #66 §7)."""

    def test_normal(self):
        p = self.low3()
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual(self.calls(), ["g-setup.sh", "g-l1-l10.sh", "g-l3.sh", "g-l4.sh", "g-cleanup.sh"])

    def test_missing_binary_starts_nothing(self):
        os.remove(self.master_host)
        p = self.low3()
        self.assertEqual(p.returncode, 1)
        self.assertEqual(self.calls(), [])

    def test_case_without_case_done_stops_later_cases(self):
        self.behav("g-l3.sh", "exit 0\n")
        p = self.low3()
        self.assertEqual(p.returncode, 1, p.stdout)
        self.assertEqual(self.calls(), ["g-setup.sh", "g-l1-l10.sh", "g-l3.sh", "g-cleanup.sh"])

    def test_case_exit_3_skips_cleanup(self):
        self.behav("g-l1-l10.sh", "exit 3\n")
        p = self.low3()
        self.assertEqual(p.returncode, 3, p.stdout)
        self.assertEqual(self.calls(), ["g-setup.sh", "g-l1-l10.sh"])

    def test_setup_failure(self):
        self.behav("g-setup.sh", 'echo "SETUP-FAIL: missing prerequisites: getfattr"; exit 1\n')
        p = self.low3()
        self.assertEqual(p.returncode, 1)
        self.assertEqual(self.calls(), ["g-setup.sh", "g-cleanup.sh"])

    def test_master_under_the_low3_state_dir_is_refused(self):
        cmd = ["bash", os.path.join(self.acc, "checks", "low3", "run-low3.sh"), "--guest", "ssh:fake",
               "--label", "rocky10", "--binary", "/var/lib/snlow3/bin/sinter", "--binary-sha256", self.sha,
               "--binary-version", VERSION, "--evidence", self.ev, "--kind", "measure-only",
               "--source-commit", "a" * 40, "--cases", "L1"]
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=30, env=self.env())
        self.assertEqual(p.returncode, 2, p.stdout + p.stderr)


class DependencyCheck(unittest.TestCase):
    """§8.4 (portable part): missing_cmds of vm/lib.sh."""

    def test_missing_cmds(self):
        lib = os.path.join(HERE, "vm", "lib.sh")
        p = subprocess.run(["bash", "-c", 'SNMIGE_OS_ONLY=1 . "$1"; printf "[%s]" "$(missing_cmds "sh nosuch-cmd-x cat nosuch-y")"; '
                            'printf "[%s]" "$(missing_cmds "sh cat")"', "x", lib], capture_output=True, text=True)
        self.assertEqual(p.stdout, "[nosuch-cmd-x nosuch-y][]", p.stderr)

    def test_required_set(self):
        code = open(os.path.join(HERE, "vm", "lib.sh")).read()
        req = re.search(r'SNMIGE_REQ_CMDS="([^"]+)"', code).group(1).split()
        for c in ("setfacl", "getfacl", "setfattr", "getfattr", "script", "findmnt", "timeout", "visudo", "ssh-keygen"):
            self.assertIn(c, req)
        for c in ("tree", "expect"):
            self.assertNotIn(c, req)   # display-only / not a command (mig/DEPENDENCIES.md)
        s = open(os.path.join(HERE, "vm", "vm-setup.sh")).read()
        self.assertLess(s.index('MISS=$(missing_cmds "$SNMIGE_REQ_CMDS")'), s.index("mkdir -m 0700 $W"))
        self.assertLess(s.index('[ -z "$FXF" ] || {'), s.index('echo "SETUP_DONE"'))


def _fx_functions():
    s = open(os.path.join(HERE, "vm", "vm-setup.sh")).read()
    return s[s.index("FXF=\n"):s.index('fx accounts fx_users')]


@unittest.skipUnless(sys.platform.startswith("linux") and shutil.which("getfattr") and shutil.which("setfattr")
                     and os.geteuid() == 0, "needs Linux as root with GNU stat and attr (runs in the measurement guest)")
class FixtureChecks(unittest.TestCase):
    """§8.4: the real fx_* functions of vm-setup.sh against a built tree:
    a correct tree passes; a command that 'worked' without the state fails."""

    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="fxt-")
        self.addCleanup(shutil.rmtree, self.t, True)
        d = os.path.join(self.t, "D"); self.d = d
        os.makedirs(os.path.join(d, "日本語 ディレクトリ")); os.makedirs(os.path.join(d, "empty-dir")); os.makedirs(os.path.join(d, "sub", "deeper"))
        open(os.path.join(d, "日本語 ディレクトリ", "メモ 1.txt"), "w").write("x\n")
        for n, size in (("bin.dat", 4096), ("big-16MiB.bin", 16777216), ("big-16MiB-plus1.bin", 16777217)):
            with open(os.path.join(d, n), "wb") as f:
                f.truncate(size)
        open(os.path.join(d, "app.conf"), "w").write("token = CANARY-X\n"); os.chmod(os.path.join(d, "app.conf"), 0o640)
        open(os.path.join(d, "sub", "deeper", "n.txt"), "w").write("n\n")
        os.symlink("日本語 ディレクトリ/メモ 1.txt", os.path.join(d, "link-rel")); os.symlink("/etc/hostname", os.path.join(d, "link-abs"))
        os.symlink("nowhere", os.path.join(d, "link-dangling"))
        open(os.path.join(d, "hard-a"), "w").write("h\n"); os.link(os.path.join(d, "hard-a"), os.path.join(d, "hard-b"))
        open(os.path.join(d, "xattr.txt"), "w").write("x\n")
        subprocess.run(["setfattr", "-n", "user.snmige", "-v", "synthetic", os.path.join(d, "xattr.txt")], check=True)
        os.chmod(d, 0o755)

    def run_fx(self, fn, extra=""):
        me = subprocess.run(["id", "-un"], capture_output=True, text=True).stdout.strip()
        script = _fx_functions() + extra + '\nfx %s %s; echo "FXF=[$FXF]"\n' % (fn, fn)
        env = dict(os.environ, D=self.d, CAN="CANARY-X", P="snmige", ME=me)
        return subprocess.run(["bash", "-c", 'D=$D; CAN=$CAN; P=$P; ' + script], capture_output=True, text=True, env=env).stdout

    def test_links_hardlink_xattr_hold(self):
        for fn in ("fx_links", "fx_hard", "fx_xattr"):
            with self.subTest(fn=fn):
                self.assertIn("FXF=[]", self.run_fx(fn))

    def test_hardlink_that_is_a_copy_fails(self):
        os.remove(os.path.join(self.d, "hard-b")); shutil.copy(os.path.join(self.d, "hard-a"), os.path.join(self.d, "hard-b"))
        self.assertIn("FIXTURE-FAILED: fx_hard", self.run_fx("fx_hard"))

    def test_xattr_with_another_value_fails(self):
        subprocess.run(["setfattr", "-n", "user.snmige", "-v", "other", os.path.join(self.d, "xattr.txt")], check=True)
        self.assertIn("FIXTURE-FAILED: fx_xattr", self.run_fx("fx_xattr"))

    def test_symlink_with_another_target_fails(self):
        os.remove(os.path.join(self.d, "link-abs")); os.symlink("/etc/passwd", os.path.join(self.d, "link-abs"))
        self.assertIn("FIXTURE-FAILED: fx_links", self.run_fx("fx_links"))

    def test_acl_entry_required(self):
        # getfacl stands in for the named user (the synthetic account does not exist here); the function's own test runs
        ok = self.run_fx("fx_acl", '\ngetfacl() { printf "user::rw-\\nuser:snmigeu1:r--\\ngroup::r--\\n"; }\n')
        self.assertIn("FXF=[]", ok)
        bad = self.run_fx("fx_acl", '\ngetfacl() { printf "user::rw-\\ngroup::r--\\n"; }\n')
        self.assertIn("FIXTURE-FAILED: fx_acl", bad)

    def test_tree_sizes(self):
        self.assertIn("FXF=[]", self.run_fx("fx_tree"))
        with open(os.path.join(self.d, "big-16MiB-plus1.bin"), "r+b") as f:
            f.truncate(16777216)
        self.assertIn("FIXTURE-FAILED: fx_tree", self.run_fx("fx_tree"))


@unittest.skipUnless(sys.platform.startswith("linux") and os.path.exists("/etc/os-release"), "needs a Linux os-release")
@unittest.skipUnless(sys.platform.startswith("linux") and os.path.exists("/etc/os-release") and os.geteuid() == 0,
                     "needs a Linux guest as root (runs in the measurement guest)")
class SetupDependencyStop(unittest.TestCase):
    """§8.4: the real vm-setup.sh stops with exit 4 and creates nothing when a
    required command is missing. PATH is a farm of every system command except
    setfacl/getfacl (the #65 case) and, as a guard should the check ever be
    broken, useradd and mkdir (so nothing could be created)."""
    LEFT_OUT = ("setfacl", "getfacl", "useradd", "mkdir")

    def test_env_missing_exit_4_nothing_created(self):
        t = tempfile.mkdtemp(prefix="deps-"); self.addCleanup(shutil.rmtree, t, True)
        for d in ("/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"):
            if not os.path.isdir(d) or os.path.islink(d):
                continue
            for n in os.listdir(d):
                f = os.path.join(d, n)
                if n in self.LEFT_OUT or os.path.exists(os.path.join(t, n)) or not os.access(f, os.X_OK) or os.path.isdir(f):
                    continue
                os.symlink(f, os.path.join(t, n))
        existed = [os.path.exists(x) for x in ("/root/snmige", "/srv/snmige2e")]
        users = subprocess.run(["getent", "passwd", "snmigeu1"], capture_output=True).returncode
        p = subprocess.run(["/bin/bash", os.path.join(HERE, "vm", "vm-setup.sh")], capture_output=True, text=True,
                           env={"PATH": t}, timeout=60)
        self.assertNotIn("ABORT:", p.stdout, "guest not fresh for vm-setup.sh: this test must run before the measurement")
        self.assertEqual(p.returncode, 4, p.stdout + p.stderr)
        line = [l for l in p.stdout.splitlines() if l.startswith("ENV-MISSING required commands:")]
        self.assertEqual(len(line), 1, p.stdout)
        for c in ("setfacl", "getfacl", "useradd"):
            self.assertIn(" " + c, line[0])
        self.assertNotIn("SETUP_DONE", p.stdout)
        self.assertNotIn("== synthetic accounts", p.stdout)
        self.assertEqual([os.path.exists(x) for x in ("/root/snmige", "/srv/snmige2e")], existed)
        self.assertEqual(subprocess.run(["getent", "passwd", "snmigeu1"], capture_output=True).returncode, users)


class PtyTimeoutForm(unittest.TestCase):
    """odm-r10b K-2: a `timeout` INSIDE `script -qc` runs the command in a
    background process group of the pty; its prompt read stops it (SIGTTIN)
    and the step hangs until the driver's timeout. Every guest script must
    bound `script` from outside."""

    def test_no_timeout_inside_a_pty_command(self):
        bad = []
        for d in (os.path.join(HERE, "vm"), os.path.join(ACC, "checks", "low3", "guest")):
            for n in sorted(os.listdir(d)):
                if not n.endswith(".sh"):
                    continue
                for i, l in enumerate(open(os.path.join(d, n)), 1):
                    if re.search(r'cmd="(timeout|\$\(?timeout)|script -qc ["\']?timeout', l):
                        bad.append("%s:%d" % (n, i))
        self.assertEqual(bad, [])
        k = open(os.path.join(HERE, "vm", "vm-sigkill.sh")).read()
        self.assertIn('| timeout -k 10 600 script -qc "$cmd" /dev/null > $W/out-kill-src.txt', k)

    @unittest.skipUnless(sys.platform.startswith("linux") and shutil.which("script") and shutil.which("timeout"),
                         "needs util-linux script and coreutils timeout (runs in the measurement guest)")
    def test_inner_timeout_stops_on_the_prompt_outer_does_not(self):
        # A trailing command keeps the pty shell from exec'ing the first one, so
        # the inner `timeout` is a child in its own process group, as in the K-2
        # command (`timeout 600 sinter ...; echo SINTER_EXIT=$?`).
        def run(form):
            return subprocess.run(["bash", "-c", form], capture_output=True, text=True, timeout=60)
        inner = run("""printf 'yes\\n' | timeout -k 2 8 script -qc "timeout 30 bash -c 'read x; echo GOT=\\$x'; echo AFTER=\\$?" /dev/null; echo WRAP=$?""")
        outer = run("""printf 'yes\\n' | timeout -k 2 8 script -qc "bash -c 'read x; echo GOT=\\$x'; echo AFTER=\\$?" /dev/null; echo WRAP=$?""")
        self.assertNotIn("GOT=yes", inner.stdout)            # the #K-2 hang reproduced (stopped, ended by the outer bound)
        self.assertRegex(inner.stdout, r"WRAP=(124|137)")
        self.assertIn("GOT=yes", outer.stdout)                # the fixed form answers the prompt
        self.assertIn("WRAP=0", outer.stdout)


class A11WarnCount(unittest.TestCase):
    """odm-c67 A11-b: warn() of vm-a11-b.sh counted only a WARNING at the start
    of a line, but the text report prints typed warnings as
    "    note: WARNING: ..." (src/output.rs:230-231): 0 was shown while the
    WARNING was there. warn() is run here on the rendered form."""

    def run_warn(self, body):
        src = open(os.path.join(HERE, "vm", "vm-a11-b.sh")).read()
        m = re.search(r"^warn\(\) \{.*?^\}", src, re.S | re.M)
        self.assertIsNotNone(m)
        # warn() uses $W unquoted, as in the guest (/root/snmige): a directory
        # without spaces (TMPDIR of the Mac run has one), a few bytes only
        d = tempfile.mkdtemp(prefix="a11warn", dir="/tmp")
        try:
            open(os.path.join(d, "out-a11-b-p.txt"), "w").write(body)
            sh = "W=%s; FP_A=SHA256:aaaa; FP_B=SHA256:bbbb\n%s\nwarn p\n" % (d, m.group(0))
            return subprocess.run(["bash", "-c", sh], capture_output=True, text=True, timeout=30).stdout
        finally:
            shutil.rmtree(d)

    def test_note_prefixed_warning_is_counted_and_shown(self):
        out = self.run_warn("plan for snmige-src\n  file /etc/ssh/ssh_host_ed25519_key\n"
                            "    note: WARNING: rebuilt-host recovery: the current SSH host key SHA256:bbbb is the key pinned\n")
        self.assertIn("p: WARNING lines: 1 ;", out)
        self.assertIn("   |     note: WARNING: rebuilt-host recovery:", out)
        self.assertRegex(out, r"b's key named: +1x")  # wc -l pads on macOS

    def test_no_warning_counts_zero(self):
        out = self.run_warn("plan for snmige-src\n    note: something else SHA256:bbbb\n")
        self.assertIn("p: WARNING lines: 0 ;", out)
        self.assertRegex(out, r"b's key named: +0x")


class SigkillResidueCount(unittest.TestCase):
    """odm-r10b/r10c LOW-02: the residue line of vm-sigkill.sh printed "0" and
    then "n/a" for a zero count. sk_count keeps a count, "n/a (no value)" and
    "CHECK-FAILED rc=N" apart; a failed grep is never shown as 0."""

    def run_fn(self, call, files):
        src = open(os.path.join(HERE, "vm", "vm-sigkill.sh")).read()
        m = re.search(r"^sk_count\(\) \{.*?esac; \}$", src, re.S | re.M)
        self.assertIsNotNone(m)
        d = tempfile.mkdtemp(prefix="skcount", dir="/tmp")
        try:
            for n, body in files.items():
                open(os.path.join(d, n), "w").write(body)
            r = subprocess.run(["bash", "-c", "cd %s\n%s\n%s\n" % (d, m.group(0), call)],
                               capture_output=True, text=True, timeout=30)
            return r.stdout
        finally:
            shutil.rmtree(d)

    def test_zero_count_is_a_single_zero(self):
        self.assertEqual(self.run_fn("sk_count F canaryX f", {"f": "nothing\n"}), "0\n")

    def test_positive_count(self):
        self.assertEqual(self.run_fn("sk_count F canaryX f", {"f": "a canaryX\nb\ncanaryX\n"}), "2\n")

    def test_regex_mode(self):
        self.assertEqual(self.run_fn("sk_count '' '-----BEGIN [A-Z0-9 ]*PRIVATE KEY' f",
                                     {"f": "-----BEGIN " + "OPENSSH PRIV" + "ATE KEY-----\n"}), "1\n")  # header only, split: no detector hit

    def test_no_value_is_not_applicable(self):
        self.assertEqual(self.run_fn("sk_count F '' f", {"f": "x\n"}), "n/a (no value)\n")

    def test_failed_check_is_never_zero(self):
        self.assertEqual(self.run_fn("sk_count F canaryX missing-file", {}), "CHECK-FAILED rc=2\n")

    def test_old_form_printed_zero_and_na(self):
        # the defect reproduced with the former expression
        out = self.run_fn('CAN=canaryX; f=f; echo "c: $( [ -n "${CAN:-}" ] && grep -caF -- "$CAN" "$f" || echo n/a)"',
                          {"f": "nothing\n"})
        self.assertEqual(out, "c: 0\nn/a\n")

    def test_residue_line_uses_sk_count(self):
        src = open(os.path.join(HERE, "vm", "vm-sigkill.sh")).read()
        self.assertNotIn("|| echo n/a", src)
        self.assertEqual(src.count("$(sk_count "), 4)


class A7ShowErrorLines(unittest.TestCase):
    """odm-r10c A7-DF2: show() printed only the first lines of a case output,
    the product's error line (after the confirmation prompt) was cut, so
    rc 5 was the only sign of the ENOSPC path. show() now also prints the
    last error-like lines, marked "!"."""

    def run_show(self, body):
        src = open(os.path.join(HERE, "vm", "vm-a7-diskfull.sh")).read()
        m = re.search(r"^show\(\) \{.*?; \}$", src, re.S | re.M)
        self.assertIsNotNone(m)
        d = tempfile.mkdtemp(prefix="a7show", dir="/tmp")
        try:
            f = os.path.join(d, "out.txt")
            open(f, "w").write(body)
            return subprocess.run(["bash", "-c", "%s\nshow %s\n" % (m.group(0), f)],
                                  capture_output=True, text=True, timeout=30).stdout
        finally:
            shutil.rmtree(d)

    def test_error_line_after_a_long_prompt_is_shown(self):
        body = "sinter discover --secrets encrypt: confirm the collection\n" + "".join("  line %d\n" % i for i in range(30)) \
            + "sinter: write of /x/df2.age failed: No space left on device (os error 28)\nSINTER_EXIT=5\n"
        out = self.run_show(body)
        self.assertIn("   ! sinter: write of /x/df2.age failed: No space left on device (os error 28)", out)
        self.assertNotIn("   ! sinter discover --secrets encrypt: confirm the collection", out)
        self.assertEqual(len([l for l in out.splitlines() if l.startswith("   | ")]), 14)

    def test_no_error_line_prints_no_marker(self):
        out = self.run_show("all good\nSINTER_EXIT=0\n")
        self.assertNotIn("   ! ", out)


class Static(unittest.TestCase):
    def test_no_plain_set_e_and_no_swallowing_return(self):
        for rel in ("run-mig-e2e.sh", "../checks/low3/run-low3.sh", "../lib/e2e-common.sh"):
            code = [l for l in open(os.path.join(HERE, rel)).read().splitlines() if not l.lstrip().startswith("#")]
            self.assertFalse([l for l in code if re.match(r"\s*set -e\b", l)], rel)
            self.assertFalse([l for l in code if "|| rc_all=3" in l and "step " in l], rel)
        d = open(os.path.join(HERE, "run-mig-e2e.sh")).read()
        self.assertNotIn("  return 0; }\n# Generic leak scan", d)   # the old step() ended with an unconditional return 0


if __name__ == "__main__":
    unittest.main()
