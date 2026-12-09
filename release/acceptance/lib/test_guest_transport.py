"""lib/guest-transport.sh (OD-PREP-R1): host keys are always checked strictly.

The real `ssh -G` (no connection, it only resolves the options) is run on a
copy of Lima's generated configuration, which turns the check off; the
transport must override it on the command line and refuse whatever is not
strict. `limactl` is a stub that only prints the instance directory.
"""
import os
import shutil
import subprocess
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
LIB = os.path.join(HERE, "guest-transport.sh")

LIMA_CONFIG = """Host lima-snvm
  IdentityFile "{d}/id"
  StrictHostKeyChecking no
  UserKnownHostsFile /dev/null
  NoHostAuthenticationForLocalhost yes
  BatchMode yes
  User snuser
  Hostname 127.0.0.1
  Port 60022
"""


@unittest.skipUnless(shutil.which("ssh") and shutil.which("bash"), "ssh / bash not installed")
class GuestTransport(unittest.TestCase):
    def setUp(self):
        base = os.environ.get("TMPDIR") or None
        self.dir = tempfile.mkdtemp(prefix="gt test ", dir=base)   # a space in the path on purpose
        self.lima = os.path.join(self.dir, "lima dir")
        os.mkdir(self.lima)
        with open(os.path.join(self.lima, "ssh.config"), "w") as f:
            f.write(LIMA_CONFIG.format(d=self.lima))
        self.bin = os.path.join(self.dir, "bin")
        os.mkdir(self.bin)
        stub = os.path.join(self.bin, "limactl")
        with open(stub, "w") as f:
            f.write('#!/bin/sh\n[ "$1" = list ] && [ "$2" = snvm ] && printf "%%s\\n" "%s" && exit 0\nexit 1\n' % self.lima)
        os.chmod(stub, 0o755)
        self.kh = os.path.join(self.dir, "pinned known_hosts")
        with open(self.kh, "w") as f:
            f.write("lima-snvm ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleSyntheticKeyForTestsOnly000000000000\n")

    def tearDown(self):
        shutil.rmtree(self.dir)

    def run_bash(self, script):
        env = dict(os.environ, PATH=self.bin + os.pathsep + os.environ["PATH"])
        return subprocess.run(["bash", "-c", '. "$1"; ' + script, "x", LIB],
                              env=env, capture_output=True, text=True, timeout=60)

    def effective(self):
        return self.run_bash('gt_setup lima:snvm "%s" 120 || exit $?; ssh -G "${GT_SSH[@]}" "$GT_HOST"' % self.kh)

    def test_lima_overrides_the_generated_config_to_strict_and_pinned(self):
        p = self.effective()
        self.assertEqual(p.returncode, 0, p.stderr)
        opts = {}
        for line in p.stdout.splitlines():
            k, _, v = line.partition(" ")
            opts.setdefault(k, v)
        self.assertEqual(opts["stricthostkeychecking"], "true")
        self.assertEqual(opts["userknownhostsfile"], self.kh)          # one file, spaces kept
        self.assertEqual(opts["globalknownhostsfile"], "/dev/null")
        self.assertEqual(opts["hostkeyalias"], "lima-snvm")
        self.assertEqual(opts["updatehostkeys"], "false")
        self.assertEqual(opts["port"], "60022")                         # the rest of Lima's config is used

    def test_lima_without_a_pinned_file_is_refused(self):
        for kh in ("", os.path.join(self.dir, "missing"), "/dev/null"):
            with self.subTest(kh=kh):
                p = self.run_bash('gt_setup lima:snvm "%s" 120' % kh)
                self.assertEqual(p.returncode, 2, p.stderr)
                self.assertIn("transport refused", p.stderr)

    def test_lima_pinned_file_without_the_instance_line_is_refused(self):
        with open(self.kh, "w") as f:
            f.write("lima-other ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleSyntheticKeyForTestsOnly000000000000\n")
        p = self.run_bash('gt_setup lima:snvm "%s" 120' % self.kh)
        self.assertEqual(p.returncode, 2)
        self.assertIn("no line for lima-snvm", p.stderr)

    def test_unknown_lima_instance_and_bad_names_are_refused(self):
        for spec in ("lima:nosuch", "lima:-oProxyCommand=x", "lima:", "local:snvm", "snvm"):
            with self.subTest(spec=spec):
                p = self.run_bash('gt_setup "%s" "%s" 120' % (spec, self.kh))
                self.assertEqual(p.returncode, 2, p.stderr)

    def test_lima_known_hosts_is_refused_for_ssh_guests(self):
        p = self.run_bash('gt_setup ssh:somealias "%s" 120' % self.kh)
        self.assertEqual(p.returncode, 2)
        self.assertIn("for lima: guests only", p.stderr)

    def test_the_effective_check_refuses_a_non_strict_or_null_known_hosts_config(self):
        cfg = os.path.join(self.lima, "ssh.config")
        cases = {
            "no": ['-F', cfg, '-o', 'UserKnownHostsFile="%s"' % self.kh, 'lima-snvm'],                  # Lima's "no" kept
            "accept-new": ['-F', cfg, '-o', 'StrictHostKeyChecking=accept-new', '-o', 'UserKnownHostsFile="%s"' % self.kh, 'lima-snvm'],
            "null": ['-F', cfg, '-o', 'StrictHostKeyChecking=yes', 'lima-snvm'],                         # Lima's /dev/null kept
        }
        for name, args in cases.items():
            with self.subTest(name):
                p = self.run_bash('gt_check_effective ' + " ".join("'%s'" % a for a in args))
                self.assertEqual(p.returncode, 2, p.stderr)
        ok = ['-F', cfg, '-o', 'StrictHostKeyChecking=yes', '-o', 'UserKnownHostsFile="%s"' % self.kh, 'lima-snvm']
        p = self.run_bash('gt_check_effective ' + " ".join("'%s'" % a for a in ok))
        self.assertEqual(p.returncode, 0, p.stderr)

    def test_no_limactl_shell_or_copy_and_no_weakening_options(self):
        text = open(LIB).read()
        code = "\n".join(l for l in text.splitlines() if not l.lstrip().startswith("#"))
        self.assertNotIn("limactl shell", code)
        self.assertNotIn("limactl copy", code)
        for weak in ("StrictHostKeyChecking=no", "accept-new", "UserKnownHostsFile=/dev/null"):
            self.assertNotIn(weak, code)
        for driver in ("../mig/run-mig-e2e.sh", "../checks/low3/run-low3.sh"):
            d = open(os.path.join(HERE, driver)).read()
            dcode = "\n".join(l for l in d.splitlines() if not l.lstrip().startswith("#"))
            self.assertIn("guest-transport.sh", dcode)
            self.assertNotIn("limactl shell", dcode)
            self.assertNotIn("limactl copy", dcode)
            for weak in ("StrictHostKeyChecking=no", "accept-new"):
                self.assertNotIn(weak, dcode)


if __name__ == "__main__":
    unittest.main()
