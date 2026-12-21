"""lib/guest-transport.sh: one strict host-key contract for every connection,
copy and fetch (OD-PREP-R1; unified in OD-PREP-R2, Owner #63 R2-M03).

No connection is made here. The real `ssh -G` resolves the final options of
the exact command line the drivers use, on copies of hostile configurations
(Lima's generated one, a user alias with multiplexing, KnownHostsCommand,
ProxyCommand, ProxyJump: refused, M-02); `limactl` is a stub that only prints the
instance directory. A presented host key that differs from the pinned one is
rejected by ssh itself (StrictHostKeyChecking=yes with only the pinned file):
that needs a real server and is an OD-MEASURE check (see
release/acceptance/OD-MEASURE-HANDOFF.md, transport checks T-1..T-4).
"""
import os
import shutil
import subprocess
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
LIB = os.path.join(HERE, "guest-transport.sh")
KEY_A = "AAAAC3NzaC1lZDI1NTE5AAAAIExampleSyntheticKeyForTestsOnlyA0000000000000"
KEY_B = "AAAAC3NzaC1lZDI1NTE5AAAAIExampleSyntheticKeyForTestsOnlyB0000000000000"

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

# a user alias written as badly as possible: everything the contract forbids
HOSTILE_ALIAS = """Host snguest
  Hostname 192.0.2.10
  User snuser
  StrictHostKeyChecking accept-new
  UserKnownHostsFile "{d}/other_known_hosts"
  GlobalKnownHostsFile "{d}/global_known_hosts"
  KnownHostsCommand /bin/echo %H ssh-ed25519 {kb}
  UpdateHostKeys yes
  VerifyHostKeyDNS yes
  HostKeyAlias somethingelse
  ControlMaster auto
  ControlPath "{d}/cm-%C"
  ControlPersist yes
Host snproxied
  Hostname 192.0.2.11
  ProxyCommand /usr/bin/nc %h %p
Host snjumped
  Hostname 192.0.2.12
  ProxyJump sloppyhop
Host snjumpok
  Hostname 192.0.2.13
  ProxyJump stricthop
Host sloppyhop
  Hostname 192.0.2.20
  StrictHostKeyChecking no
  UserKnownHostsFile /dev/null
Host stricthop
  Hostname 192.0.2.21
  StrictHostKeyChecking yes
  UserKnownHostsFile "{d}/hop_known_hosts"
  ControlMaster no
"""


@unittest.skipUnless(shutil.which("ssh") and shutil.which("ssh-keygen") and shutil.which("bash"),
                     "ssh / ssh-keygen / bash not installed")
class GuestTransport(unittest.TestCase):
    def setUp(self):
        base = os.environ.get("TMPDIR") or None
        self.dir = tempfile.mkdtemp(prefix="gt test ", dir=base)   # a space in the path on purpose
        self.lima = os.path.join(self.dir, "lima dir")
        os.mkdir(self.lima)
        self.write(os.path.join(self.lima, "ssh.config"), LIMA_CONFIG.format(d=self.lima))
        self.alias_cfg = os.path.join(self.dir, "alias.config")
        self.write(self.alias_cfg, HOSTILE_ALIAS.format(d=self.dir, kb=KEY_B))
        self.bin = os.path.join(self.dir, "bin")
        os.mkdir(self.bin)
        stub = os.path.join(self.bin, "limactl")
        self.write(stub, '#!/bin/sh\n[ "$1" = list ] && [ "$2" = snvm ] && printf "%%s\\n" "%s" && exit 0\nexit 1\n' % self.lima)
        os.chmod(stub, 0o755)
        self.kh = os.path.join(self.dir, "pinned known_hosts")

    def tearDown(self):
        shutil.rmtree(self.dir)

    @staticmethod
    def write(path, text):
        with open(path, "w") as f:
            f.write(text)

    def pin(self, *lines):
        self.write(self.kh, "".join(l + "\n" for l in lines))

    def run_bash(self, script, **env_over):
        env = dict(os.environ, PATH=self.bin + os.pathsep + os.environ["PATH"])
        env.pop("GT_SSH_CONFIG", None)
        env.update(env_over)
        return subprocess.run(["bash", "-c", 'set -u; . "$1"; ' + script, "x", LIB],
                              env=env, capture_output=True, text=True, timeout=60)

    def resolved(self, spec, **env):
        p = self.run_bash('gt_setup "%s" "%s" 120 || exit $?; ssh -G "${GT_SSH[@]}" "$GT_HOST"' % (spec, self.kh), **env)
        opts = {}
        for line in p.stdout.splitlines():
            k, _, v = line.partition(" ")
            opts.setdefault(k, v)
        return p, opts

    def assert_contract(self, opts, alias):
        self.assertEqual(opts["stricthostkeychecking"], "true")
        self.assertEqual(opts["batchmode"], "yes")
        self.assertEqual(opts["userknownhostsfile"], self.kh)          # exactly one file, spaces kept
        self.assertEqual(opts["globalknownhostsfile"], "/dev/null")
        self.assertNotIn("knownhostscommand", opts)
        self.assertEqual(opts["hostkeyalias"], alias)
        self.assertEqual(opts["updatehostkeys"], "false")
        self.assertEqual(opts["verifyhostkeydns"], "false")
        self.assertEqual(opts["checkhostip"], "no")
        self.assertEqual(opts["controlmaster"], "false")
        self.assertNotIn("controlpath", opts)
        self.assertEqual(opts["controlpersist"], "no")

    # ---- normal cases -------------------------------------------------------
    def test_lima_overrides_the_generated_config(self):
        self.pin("lima-snvm ssh-ed25519 " + KEY_A)
        p, opts = self.resolved("lima:snvm")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assert_contract(opts, "lima-snvm")
        self.assertEqual(opts["port"], "60022")                         # the rest of Lima's config is used

    def test_ssh_alias_overrides_a_hostile_user_config(self):
        # multiplexing, KnownHostsCommand, other known_hosts, accept-new, UpdateHostKeys, DNS: all overridden
        self.pin("snguest ssh-ed25519 " + KEY_A)
        p, opts = self.resolved("ssh:snguest", GT_SSH_CONFIG=self.alias_cfg)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assert_contract(opts, "snguest")
        self.assertEqual(opts["hostname"], "192.0.2.10")

    def test_copy_and_fetch_use_the_same_options(self):
        self.pin("lima-snvm ssh-ed25519 " + KEY_A)
        # replace ssh by a recorder: every call of g / gcopy / gfetch must carry the same option set
        rec = os.path.join(self.dir, "calls")
        self.write(os.path.join(self.bin, "ssh"),
                   '#!/bin/sh\nif [ "$1" = -G ]; then shift; exec /usr/bin/ssh -G "$@"; fi\n'
                   'printf "%%s\\n" "$*" >> "%s"\ncat > /dev/null\n' % rec)
        os.chmod(os.path.join(self.bin, "ssh"), 0o755)
        src = os.path.join(self.dir, "payload")
        self.write(src, "x")
        p = self.run_bash('gt_setup lima:snvm "%s" 120 || exit $?; g 10 true; gcopy "%s" /tmp/p; gfetch /tmp/p "%s/out"'
                          % (self.kh, src, self.dir))
        self.assertEqual(p.returncode, 0, p.stderr)
        calls = open(rec).read().splitlines()
        self.assertEqual(len(calls), 3)
        opts = [c.split(" lima-snvm ")[0] for c in calls]
        self.assertEqual(len(set(opts)), 1, opts)
        for need in ("StrictHostKeyChecking=yes", "GlobalKnownHostsFile=/dev/null", "KnownHostsCommand=none",
                     "UpdateHostKeys=no", "ControlMaster=no", "ControlPath=none", "ControlPersist=no",
                     "HostKeyAlias=lima-snvm", "VerifyHostKeyDNS=no", "BatchMode=yes"):
            self.assertIn(need, opts[0])

    # ---- unknown key / wrong pinned file ------------------------------------
    def test_missing_or_empty_pinned_file_is_refused(self):
        for kh in ("", os.path.join(self.dir, "missing"), "/dev/null"):
            with self.subTest(kh=kh):
                p = self.run_bash('gt_setup lima:snvm "%s" 120' % kh)
                self.assertEqual(p.returncode, 2, p.stderr)
                self.assertIn("transport refused", p.stderr)
        self.pin()
        self.assertEqual(self.run_bash('gt_setup lima:snvm "%s" 120' % self.kh).returncode, 2)

    def test_unknown_key_no_line_for_this_guest_is_refused(self):
        self.pin("lima-other ssh-ed25519 " + KEY_A)
        p = self.run_bash('gt_setup lima:snvm "%s" 120' % self.kh)
        self.assertEqual(p.returncode, 2)
        self.assertIn("not 'lima-snvm <type> <key>'", p.stderr)

    def test_pinned_file_with_other_hosts_hashed_or_wildcard_entries_is_refused(self):
        for bad in ("*  ssh-ed25519 " + KEY_B, "|1|c2FsdA==|aGFzaA== ssh-ed25519 " + KEY_B,
                    "lima-snvm,other ssh-ed25519 " + KEY_B, "other ssh-ed25519 " + KEY_B,
                    "@cert-authority * ssh-ed25519 " + KEY_B, "@revoked lima-snvm ssh-ed25519 " + KEY_B,
                    "lima-snvm"):
            with self.subTest(bad=bad[:30]):
                self.pin("lima-snvm ssh-ed25519 " + KEY_A, bad)
                p = self.run_bash('gt_setup lima:snvm "%s" 120' % self.kh)
                self.assertEqual(p.returncode, 2, p.stderr)

    def test_symlinked_pinned_file_is_refused(self):
        self.pin("lima-snvm ssh-ed25519 " + KEY_A)
        link = os.path.join(self.dir, "link")
        os.symlink(self.kh, link)
        self.assertEqual(self.run_bash('gt_setup lima:snvm "%s" 120' % link).returncode, 2)

    def test_different_key_is_not_accepted_by_resolution(self):
        # the only key source ssh will consult is the pinned file: the hostile alias's
        # KnownHostsCommand (offering KEY_B) and its other files are disabled, so a guest
        # presenting KEY_B has no matching entry (ssh-keygen -F shows what ssh would find)
        self.pin("snguest ssh-ed25519 " + KEY_A)
        p, opts = self.resolved("ssh:snguest", GT_SSH_CONFIG=self.alias_cfg)
        self.assertEqual(p.returncode, 0, p.stderr)
        found = subprocess.run(["ssh-keygen", "-F", "snguest", "-f", self.kh], capture_output=True, text=True).stdout
        self.assertIn(KEY_A, found)
        self.assertNotIn(KEY_B, found)
        self.assertEqual(opts["userknownhostsfile"], self.kh)
        self.assertNotIn("knownhostscommand", opts)

    # ---- the effective check itself ----------------------------------------
    def check(self, args, alias="lima-snvm"):
        return self.run_bash('gt_check_effective "%s" "%s" %s' % (alias, self.kh, " ".join("'%s'" % a for a in args)))

    def full(self, cfg, host="lima-snvm", alias="lima-snvm", drop=()):
        opts = ["BatchMode=yes", "StrictHostKeyChecking=yes", 'UserKnownHostsFile="%s"' % self.kh,
                "GlobalKnownHostsFile=/dev/null", "KnownHostsCommand=none", "HostKeyAlias=" + alias,
                "UpdateHostKeys=no", "CheckHostIP=no", "VerifyHostKeyDNS=no", "ControlMaster=no",
                "ControlPath=none", "ControlPersist=no"]
        args = ["-F", cfg]
        for o in opts:
            if o.split("=")[0] not in drop:
                args += ["-o", o]
        return args + [host]

    def old_client(self):
        # an OpenSSH client without KnownHostsCommand (8.0 of EL 8): refuses the option name, as 8.0 does
        real = shutil.which("ssh")
        stub = os.path.join(self.bin, "ssh")
        self.write(stub, '#!/bin/sh\nfor a in "$@"; do case $a in KnownHostsCommand=*) '
                   'echo "command-line line 0: Bad configuration option: knownhostscommand" >&2; exit 255;; esac; done\n'
                   'exec "%s" "$@"\n' % real)
        os.chmod(stub, 0o755)

    def test_a_client_without_knownhostscommand_gets_the_rest_of_the_contract(self):
        # v1.21.1 R1: the run is not refused for an option the client does not have; the rest is forced
        self.old_client()
        self.pin("lima-snvm ssh-ed25519 " + KEY_A)
        p = self.run_bash('gt_setup "lima:snvm" "%s" 120 || exit $?; printf "%%s\\n" "${GT_SSH[@]}"' % self.kh)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertNotIn("KnownHostsCommand=none", p.stdout)
        for need in ("StrictHostKeyChecking=yes", "GlobalKnownHostsFile=/dev/null", "HostKeyAlias=lima-snvm",
                     "UpdateHostKeys=no", "ControlMaster=no"):
            self.assertIn(need, p.stdout)
        p, opts = self.resolved("lima:snvm")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assert_contract(opts, "lima-snvm")

    def test_a_client_without_knownhostscommand_still_refuses_one_set_in_a_config(self):
        # the effective check is unchanged: a KnownHostsCommand that shows through refuses the run
        self.old_client()
        self.pin("snguest ssh-ed25519 " + KEY_A)
        p, _ = self.resolved("ssh:snguest", GT_SSH_CONFIG=self.alias_cfg)
        self.assertEqual(p.returncode, 2)
        self.assertIn("KnownHostsCommand is set", p.stderr)

    def test_a_client_with_knownhostscommand_gets_the_override(self):
        self.pin("lima-snvm ssh-ed25519 " + KEY_A)
        p = self.run_bash('gt_setup "lima:snvm" "%s" 120 || exit $?; printf "%%s\\n" "${GT_SSH[@]}"' % self.kh)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("KnownHostsCommand=none", p.stdout.splitlines())

    def test_the_full_option_set_passes(self):
        self.assertEqual(self.check(self.full(os.path.join(self.lima, "ssh.config"))).returncode, 0)

    def test_each_missing_override_is_refused(self):
        lima = os.path.join(self.lima, "ssh.config")
        for opt in ("StrictHostKeyChecking", "UserKnownHostsFile"):
            with self.subTest(opt):          # Lima's "no" and /dev/null show through
                self.assertEqual(self.check(self.full(lima, drop=(opt,))).returncode, 2)
        for opt in ("StrictHostKeyChecking", "UserKnownHostsFile", "GlobalKnownHostsFile", "KnownHostsCommand",
                    "HostKeyAlias", "UpdateHostKeys", "VerifyHostKeyDNS", "ControlMaster", "ControlPath",
                    "ControlPersist"):
            with self.subTest("alias " + opt):   # the hostile alias's value shows through
                p = self.check(self.full(self.alias_cfg, host="snguest", alias="snguest", drop=(opt,)), alias="snguest")
                self.assertEqual(p.returncode, 2, (opt, p.stderr))

    def test_multiplexing_settings_are_refused(self):
        lima = os.path.join(self.lima, "ssh.config")
        for o in ("ControlMaster=auto", "ControlMaster=yes", "ControlPath=%s/cm-%%C" % self.dir, "ControlPersist=yes"):
            with self.subTest(o):
                args = ["-o", o] + self.full(lima)      # first value wins: the bad one
                self.assertEqual(self.check(args).returncode, 2)

    def test_relays_are_refused_direct_connection_only(self):
        # M-02 (Owner #64): no ProxyCommand and no ProxyJump at all, strict hop or not
        for alias, word in (("snproxied", "ProxyCommand"), ("snjumped", "ProxyJump"), ("snjumpok", "ProxyJump")):
            with self.subTest(alias=alias):
                self.pin(alias + " ssh-ed25519 " + KEY_A)
                p = self.run_bash('gt_setup ssh:%s "%s" 120' % (alias, self.kh), GT_SSH_CONFIG=self.alias_cfg)
                self.assertEqual(p.returncode, 2, p.stderr)
                self.assertIn(word + " is set: only a direct connection", p.stderr)
        lima = os.path.join(self.lima, "ssh.config")
        for o in ("ProxyJump=snhop", "ProxyCommand=/usr/bin/nc %h %p"):
            with self.subTest(o=o):
                self.assertEqual(self.check(["-o", o] + self.full(lima)).returncode, 2)

    def test_ssh_alias_needs_a_dedicated_config_file(self):
        self.pin("snguest ssh-ed25519 " + KEY_A)
        for cfg in (None, os.path.join(self.dir, "missing.config")):
            with self.subTest(cfg=cfg):
                env = {} if cfg is None else {"GT_SSH_CONFIG": cfg}
                p = self.run_bash('gt_setup ssh:snguest "%s" 120' % self.kh, **env)
                self.assertEqual(p.returncode, 2)
                self.assertIn("needs GT_SSH_CONFIG", p.stderr)
        link = os.path.join(self.dir, "cfglink"); os.symlink(self.alias_cfg, link)
        self.assertEqual(self.run_bash('gt_setup ssh:snguest "%s" 120' % self.kh, GT_SSH_CONFIG=link).returncode, 2)

    def test_bad_specs_and_unknown_lima_instance_are_refused(self):
        self.pin("lima-snvm ssh-ed25519 " + KEY_A)
        for spec in ("lima:nosuch", "lima:-oProxyCommand=x", "lima:", "ssh:-oProxyCommand=x", "ssh:", "local:snvm", "snvm"):
            with self.subTest(spec=spec):
                self.assertEqual(self.run_bash('gt_setup "%s" "%s" 120' % (spec, self.kh)).returncode, 2)

    # ---- the drivers ---------------------------------------------------------
    def test_drivers_use_only_this_transport(self):
        for path in (LIB, os.path.join(HERE, "../mig/run-mig-e2e.sh"), os.path.join(HERE, "../checks/low3/run-low3.sh")):
            with open(path) as f:
                code = "\n".join(l for l in f.read().splitlines() if not l.lstrip().startswith("#"))
            with self.subTest(path=os.path.basename(path)):
                for weak in ("limactl shell", "limactl copy", "StrictHostKeyChecking=no", "accept-new",
                             "UserKnownHostsFile=/dev/null", "scp ", "ControlMaster=auto"):
                    self.assertNotIn(weak, code)
                if path != LIB:
                    self.assertIn("guest-transport.sh", code)
                    self.assertIn("--guest-known-hosts", code)


if __name__ == "__main__":
    unittest.main()
