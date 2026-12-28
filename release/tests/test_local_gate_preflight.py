"""Launch checks and failure collection of release/local-gate (v1.20.0, NR-20 E1-E3).

No VM, network or real SSH: a fake `ssh` runs the host's commands in a local
shell and answers for the guest, a stub replaces the VM driver and the gate
record. These are mock results. Each condition that cost a v1.19.0 run is
reproduced and must be named by the check meant for it.
"""
import json
import os
import re
import shutil
import signal
import stat
import subprocess
import tempfile
import time
import unittest

REL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LG = os.path.join(REL, "local-gate")
PREFLIGHT = os.path.join(LG, "preflight.sh")

FAKE_SSH = r'''#!/usr/bin/env python3
import hashlib, json, os, re, subprocess, sys
args = sys.argv[1:]
cmd = args[-1]
sc = json.load(open(os.environ["FAKE_SCENARIO"]))
root = os.environ["FAKE_GUEST"]
with open(os.environ["FAKE_LOG"], "a") as f:
    f.write(args[-2] + "\t" + cmd.replace("\n", " ")[:300] + "\n")
def out(s, rc=0):
    sys.stdout.write(s); sys.stdout.flush(); os._exit(rc)
def local(c):
    r = subprocess.run(["/bin/sh", "-c", c], stdin=subprocess.DEVNULL)
    os._exit(r.returncode)
m = sc.get("ssh", "")
if m == "down": os._exit(255)
if m == "lose-status": subprocess.run(["/bin/sh", "-c", cmd]); os._exit(0)
if m == "unquote": cmd = cmd.replace("'", "")
if m == "wait-child" and "echo END" in cmd: cmd += "; wait"
if cmd == "date +%s" and "skew" in sc: local("echo $(( $(date +%s) + " + str(sc["skew"]) + " ))")
if "df -Pk" in cmd and "free_kb" in sc: out(str(sc["free_kb"]) + "\n")
if "getenforce" in cmd: out(sc.get("selinux", "Enforcing") + "\n")
if "systemd-run --quiet --wait" in cmd: local(cmd.replace("'/var/lib/", "'" + os.environ["FAKE_VARLIB"] + "/"))
if "@127.0.0.1" not in args[-2]: local(cmd)
# ---- the guest
if cmd == "hostname -s": out("lima-inst\n")
if cmd == "echo $HOME": out("/home/g\n")
if "MARK-OK" in cmd: out("MARK-OK\n")
if "SPACE-OK" in cmd:   # the controller's own comparison, on the sizes of the scenario (else of a real 80 GiB gate guest, or a 30 GiB builder)
    size = sc.get("root", "ext4 82086711296 80354709504" if "85899345920" in cmd else "xfs 32212254720 30000000000")
    cmd = cmd.replace("df -B1 --output=fstype,size,avail,target /", "printf 'h\\n%s %s %s /\\n' " + size)
    local(cmd.split("; for p in")[0] + "; echo SPACE-OK")
if "UNPACK-OK" in cmd: out("UNPACK-OK\n")
if cmd.startswith("umask 077; cat >"): sys.stdin.buffer.read(); out("")
if "boot_id" in cmd:
    n = os.path.join(root, "boots"); k = len(open(n).read()) if os.path.exists(n) else 0
    open(n, "a").write("x"); out("boot-%d\n" % min(k, 1))
if "REBOOT-SCHEDULED" in cmd: out("REBOOT-SCHEDULED\n")
if "lg-step.sh' start" in cmd: out("STEP-STARTED\n")
if "lg-step.sh' status" in cmd:
    s = re.search(r"status '([a-z-]+)'", cmd).group(1)
    out("RC=%d\nOUT_BYTES=1\n" % sc.get("rc", {}).get(s, 0))
if "remote-sha256-manifest" in cmd:
    if sc.get("collect") == "fail": os._exit(1)
    out("")
p = re.search(r"'(/[^']+)'", cmd)
f = root + p.group(1) if p else ""
if cmd.startswith("cat '"):
    if not os.path.exists(f): os._exit(1)
    sys.stdout.buffer.write(open(f, "rb").read()); sys.stdout.flush(); os._exit(0)
if cmd.startswith("test -f '"): os._exit(0 if os.path.exists(f) else 1)
if cmd.startswith("sha256sum '"): out(hashlib.sha256(open(f, "rb").read()).hexdigest() + "  x\n")
local(cmd)
'''
# what the --unit-output check runs as root on the guest; `stat` says who may change a directory
FAKE_ROOT = {
    "sudo": "#!/bin/sh\nshift\nexec \"$@\"\n",
    "stat": r"""#!/usr/bin/env python3
import json, os, sys
sc = json.load(open(os.environ["FAKE_SCENARIO"]))
print(sc.get("stat", {}).get(os.path.basename(sys.argv[-1]), "0 755"))
""",
    "timeout": r"""#!/usr/bin/env python3
import subprocess, sys
try: sys.exit(subprocess.run(sys.argv[4:], timeout=int(sys.argv[3])).returncode)
except subprocess.TimeoutExpired: sys.exit(124)
""",
    "systemctl": "#!/bin/sh\necho \"systemctl $*\" >> \"$FAKE_LOG\"\n",
    "systemd-run": r"""#!/usr/bin/env python3
import json, os, signal, stat, subprocess, sys, time
sc = json.load(open(os.environ["FAKE_SCENARIO"])).get("unit", "")
out = [a for a in sys.argv if a.startswith("StandardOutput=append:")][0].split(":", 1)[1]
d = os.path.dirname(out)
with open(os.environ["FAKE_LOG"], "a") as f:
    f.write("unit %s %o %s\n" % (d, stat.S_IMODE(os.lstat(d).st_mode), sorted(os.listdir(d))))
if sc == "denied": sys.exit(1)
if sc == "hang": time.sleep(60)
if sc == "lost": time.sleep(0.5)
if sc == "stopped": os.kill(int(open(os.environ["FAKE_LOG"] + ".shell").read()), signal.SIGTERM); time.sleep(0.2); sys.exit(1)
with open(out, "a") as f: f.write("other\n" if sc == "wrong" else "unit-ok\n")
if sc == "extra": open(os.path.join(d, "extra"), "w").close()
""",
}
STUB_DRIVER = r'''#!/bin/bash
set -u
if [ "$1" = up ]; then
  d="$2/lima-runs/r1"; mkdir -p "$d/key"; echo k > "$d/key/id"; echo h > "$d/known_hosts"
  printf 'PORT=60022\nGUSER=g\nINST=inst\nFINAL=UP\n' > "$d/state.env"; echo UP > "$d/lima-result"
  printf 'up\nup-disk %s %s\n' "$SINTER_LIMA_DISK_GIB" "$SINTER_LIMA_MIN_FREE_GIB" >> "$FAKE_LOG"
else echo DOWN > "$2/lima-result"; printf 'vm-deleted\n' >> "$FAKE_LOG"; fi
'''


def sh(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


class Base(unittest.TestCase):
    def setUp(self):
        self.t = os.path.realpath(tempfile.mkdtemp(prefix="sinter-preflight-"))
        self.addCleanup(shutil.rmtree, self.t, ignore_errors=True)
        self.bin = os.path.join(self.t, "bin")
        self.groot = os.path.join(self.t, "guest")
        self.tmp = os.path.join(self.t, "tmp")
        for d in (self.bin, self.groot, self.tmp):
            os.mkdir(d)
        self.log = os.path.join(self.t, "ssh.log")
        open(self.log, "w").close()
        self.put(os.path.join(self.bin, "ssh"), FAKE_SSH, 0o755)
        for name, text in FAKE_ROOT.items():
            self.put(os.path.join(self.bin, name), text, 0o755)
        self.relv = os.path.join(self.t, "relv")
        os.mkdir(self.relv)
        self.scen = os.path.join(self.t, "scenario.json")
        self.scenario()
        self.env = {"PATH": self.bin + ":" + os.environ["PATH"], "HOME": self.t, "TMPDIR": self.tmp,
                    "FAKE_SCENARIO": self.scen, "FAKE_GUEST": self.groot, "FAKE_LOG": self.log, "FAKE_VARLIB": self.t,
                    "GIT_CONFIG_NOSYSTEM": "1", "SINTER_LG_CAFFEINATED": "1"}

    def put(self, p, text, mode=0o644):
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as f:
            f.write(text)
        os.chmod(p, mode)

    def scenario(self, **s):
        with open(self.scen, "w") as f:
            json.dump(s, f)


class Preflight(Base):
    def run_(self, *args, umask=0o022, env=None, out=None, cwd=None):
        e = dict(self.env, **(env or {}))
        t0 = time.monotonic()
        r = sh(["/bin/bash", PREFLIGHT, "--out", out or os.path.join(self.t, "out dir"), "--min-free-gib", "0", *args],
               env=e, cwd=cwd or self.t, preexec_fn=lambda: os.umask(umask), timeout=120)
        self.assertLess(time.monotonic() - t0, 110)
        got = {}
        for line in r.stdout.splitlines():
            w = line.split(" ", 3)
            if w[0] == "PREFLIGHT":
                self.assertNotIn(w[1], got)
                got[w[1]] = w[2]
        self.assertEqual(r.returncode, 2 if "FAIL" in got.values() else 0, r.stdout + r.stderr)
        last = r.stdout.splitlines()[-1]
        self.assertTrue(last.startswith("PREFLIGHT-RESULT " + ("FAIL" if r.returncode else "PASS")), last)
        return got

    def failed(self, *a, **kw):
        return sorted(k for k, v in self.run_(*a, **kw).items() if v == "FAIL")

    SSH = ("--ssh", "vmhost", "--timeout", "3")

    def test_good_conditions_pass_and_what_was_not_asked_is_skip(self):
        got = self.run_()
        self.assertEqual({k for k, v in got.items() if v == "SKIP"},
                         {"commands", "node-dir", "refspec", "ssh-exit", "ssh-quoting", "ssh-end", "clock",
                          "remote-selinux", "remote-space", "unit-output"})
        node = os.path.join(self.t, "node", "bin", "node")
        self.put(node, "#!/bin/sh\necho v22.0.0\n", 0o755)
        got = self.run_(*self.SSH, "--remote-dir", "/", "--remote-free-gib", "0", "--unit-output", "/var/lib/relv",
                        "--need", "git", "--node-dir", os.path.join(self.t, "node"),
                        "--refspec", "a" * 40 + ":refs/heads/main", "--refspec", "b" * 40 + ":refs/tags/v1.20.0")
        self.assertEqual(set(got.values()), {"OK"}, got)
        self.assertEqual(len(got), 17)
        self.assertEqual(os.listdir(os.path.join(self.t, "out dir")), [])

    def test_the_local_conditions_that_cost_a_run(self):
        self.assertIn("out-absolute", self.failed(out="rel"))
        self.assertEqual(self.failed(umask=0o077), ["umask"])
        self.assertEqual(self.failed(umask=0o002), [])
        link = os.path.join(self.t, "link")
        os.symlink(self.tmp, link)
        self.assertEqual(self.failed(env={"TMPDIR": link}), ["tmpdir"])
        self.assertEqual(self.failed(env={"TMPDIR": os.path.join(self.t, "none")}), ["tmpdir"])
        self.assertEqual(self.failed("--need", "git", "--need", "no-such-command"), ["commands"])
        # Node.js unpacked one directory higher than the PATH says
        self.put(os.path.join(self.t, "node-v22", "bin", "node"), "#!/bin/sh\necho v22.0.0\n", 0o755)
        self.assertEqual(self.failed("--node-dir", os.path.join(self.t, "node", "node-v22")), ["node-dir"])
        for bad in ("efs/heads/main", "a" * 40 + ":main", "a" * 39 + ":refs/heads/main", "a" * 40 + ":refs/heads/x..y",
                    "a" * 40 + ":refs/heads/main extra", ""):
            self.assertEqual(self.failed("--refspec", "a" * 40 + ":refs/heads/ok", "--refspec", bad), ["refspec"], bad)
        self.assertEqual(self.failed("--min-free-gib", "999999"), ["out-space"])
        for good in ("a b", "it's", "(x)", "a;b&c", "é"):
            self.assertEqual(self.failed(out=os.path.join(self.t, good)), [], good)
        for bad in ('a"b', "a%h", "a\\b", "${HOME}", "a\nb"):
            self.assertEqual(self.failed(out=os.path.join(self.t, bad)), ["out-ssh-option"], bad)

    def test_the_connection_conditions_that_cost_a_run(self):
        for scen, want in (({"ssh": "lose-status"}, ["ssh-exit"]), ({"ssh": "down"}, ["ssh-exit"]),
                           ({"ssh": "unquote"}, ["ssh-quoting"]), ({"ssh": "wait-child"}, ["ssh-end"]),
                           ({"skew": 3600}, ["clock"]), ({"skew": -3600}, ["clock"]), ({"skew": 5}, [])):
            with self.subTest(scen=scen):
                self.scenario(**scen)
                self.assertEqual(self.failed(*self.SSH), want)
        self.scenario(free_kb=1024)
        self.assertEqual(self.failed(*self.SSH, "--remote-dir", "/data"), ["remote-space"])
        self.scenario(free_kb="")
        self.assertEqual(self.failed(*self.SSH, "--remote-dir", "/data", "--remote-free-gib", "0"), ["remote-space"])
        self.scenario(unit="denied")
        self.assertEqual(self.failed(*self.SSH, "--unit-output", "/var/lib/relv"), ["unit-output"])
        self.scenario(selinux="?")
        self.assertEqual(self.failed(*self.SSH), ["remote-selinux"])

    def test_no_unit_is_started_unless_asked(self):
        self.run_(*self.SSH, "--remote-dir", "/")
        with open(self.log) as f:
            self.assertNotRegex(f.read(), r"sudo|systemd-run|rm ")

    def unit(self, *args, **scen):
        """One --unit-output check: its result, its line and what the fakes logged."""
        self.scenario(**scen)
        open(self.log, "w").close()
        r = sh(["/bin/bash", PREFLIGHT, "--out", os.path.join(self.t, "o"), "--min-free-gib", "0", *self.SSH,
                "--unit-output", "/var/lib/relv", *args], env=self.env, cwd=self.t, timeout=60)
        line = [x for x in r.stdout.splitlines() if x.startswith("PREFLIGHT unit-output")][0]
        with open(self.log) as f:
            return line.split()[2], line, f.read()

    def test_unit_output_stays_in_a_private_directory_it_removes(self):
        # what another user may have put there under any name of the old form is neither read, changed nor removed
        victim = os.path.join(self.t, "victim")
        self.put(victim, "keep\n")
        for i in range(3):
            os.symlink(victim, os.path.join(self.relv, f"preflight-unit.{i}"))
        before = sorted(os.listdir(self.relv))
        names = set()
        for _ in range(2):
            got, line, log = self.unit()
            self.assertEqual(got, "OK", line)
            m = re.search(r"^unit (.+) 700 \[\]$", log, re.M)
            self.assertIsNotNone(m, log)
            self.assertRegex(m.group(1), "^" + re.escape(self.relv) + r"/preflight-unit\.[A-Za-z0-9]{10}$")
            names.add(m.group(1))
            self.assertEqual(sorted(os.listdir(self.relv)), before)
        self.assertEqual(len(names), 2)
        with open(victim) as f:
            self.assertEqual(f.read(), "keep\n")

    def test_unit_output_leaves_nothing_when_it_fails_hangs_or_is_stopped(self):
        for mode in ("denied", "wrong", "hang"):
            with self.subTest(mode=mode):
                got, line, log = self.unit(unit=mode)
                self.assertEqual(got, "FAIL", line)
                self.assertRegex(log, r"systemctl stop preflight-[A-Za-z0-9]{10}\.service")
                self.assertEqual(os.listdir(self.relv), [])
        # something it did not make is not removed, and that is said
        got, line, _ = self.unit(unit="extra")
        self.assertEqual(got, "FAIL")
        self.assertIn("could not be removed", line)
        left = os.listdir(self.relv)
        self.assertEqual([os.listdir(os.path.join(self.relv, x)) for x in left], [["extra"]])

    def probe(self):
        with open(PREFLIGHT) as f:
            return re.search(r"^UNIT_PROBE='([^']*)'$", f.read(), re.M | re.S).group(1)

    def test_unit_output_cleans_up_after_a_signal_and_a_lost_connection(self):
        for mode, sig in (("stopped", None), ("hang", signal.SIGTERM), ("hang", signal.SIGHUP), ("hang", signal.SIGINT)):
            with self.subTest(mode=mode, sig=sig):
                self.scenario(unit=mode)
                open(self.log, "w").close()
                p = subprocess.Popen(["/bin/sh", "-c", self.probe(), "sh", self.relv, "2"], env=self.env,
                                     preexec_fn=lambda: signal.signal(signal.SIGINT, signal.SIG_DFL),
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                self.put(self.log + ".shell", str(p.pid))
                if sig:
                    for _ in range(200):
                        if os.listdir(self.relv):
                            break
                        time.sleep(0.02)
                    p.send_signal(sig)
                self.assertEqual(p.wait(timeout=20), 1)
                self.assertEqual(os.listdir(self.relv), [])
        # the reader is gone (the SSH session was killed): the shell on the guest ends by itself
        self.scenario(unit="lost")
        p = subprocess.Popen(["/bin/sh", "-c", self.probe(), "sh", self.relv, "2"], env=self.env, stdin=subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
        p.stdout.close(), p.stderr.close()
        self.assertEqual(p.wait(timeout=20), 0)
        self.assertEqual(os.listdir(self.relv), [])

    def test_unit_output_refuses_a_directory_others_can_change(self):
        link = "/var/lib/ln"
        os.symlink(self.relv, os.path.join(self.t, "ln"))
        self.assertEqual(self.unit("--unit-output", link)[0], "OK")   # judged and used by its real path
        up = os.path.basename(self.t)
        for what in ({"relv": "1000 755"}, {"relv": "0 777"}, {"relv": "0 775"}, {"relv": "0 1777"}, {up: "1000 700"}, {up: "x"},
                     {"relv": ""}):
            with self.subTest(what=what):
                got, line, log = self.unit("--unit-output", link, stat=what)
                self.assertEqual(got, "FAIL")
                self.assertIn("nothing was written", line)
                self.assertNotRegex(log, r"(?m)^(unit|systemctl) ")
                self.assertEqual(os.listdir(self.relv), [])
        self.assertEqual(self.unit("--unit-output", "/var/lib/none")[0], "FAIL")

    def test_usage(self):
        for a in (["--out"], ["--nope", "x"], ["--unit-output", "/x"], ["--ssh", "h", "--remote-dir", "/a;b"],
                  ["--max-skew", "x"], ["--timeout", "0"]):
            r = sh(["/bin/bash", PREFLIGHT, "--out", self.t, *a], env=self.env)
            self.assertEqual(r.returncode, 64, a)
        self.assertEqual(sh(["/bin/bash", PREFLIGHT], env=self.env).returncode, 64)


class Controller(Base):
    """run-local-gate.sh from a small repository, with the same fakes."""

    def setUp(self):
        super().setUp()
        self.repo = os.path.join(self.t, "re po")
        shutil.copytree(LG, os.path.join(self.repo, "release", "local-gate"), ignore=shutil.ignore_patterns("__pycache__"))
        shutil.copyfile(os.path.join(REL, "tier_order.py"), os.path.join(self.repo, "release", "tier_order.py"))
        self.put(os.path.join(self.repo, "release", "acceptance-harness", "run-lima-target.sh"), STUB_DRIVER, 0o755)
        self.put(os.path.join(self.repo, "release", "local-gate", "gate-record.py"), "print('RECORD-STUB')\n")
        self.put(os.path.join(self.bin, "sleep"), "#!/bin/sh\nexit 0\n", 0o755)
        git = ["git", "-C", self.repo, "-c", "user.name=t", "-c", "user.email=t@example.invalid"]
        for a in (["init", "-q"], ["add", "-A"], ["commit", "-q", "-m", "x"]):
            subprocess.run(git + a, check=True, env=self.env)
        self.sha = sh(git + ["rev-parse", "HEAD"], env=self.env).stdout.strip()
        self.env.update({"SINTER_LIMA_" + k: "x" for k in ("SSH", "HOME", "WS", "VOLUME", "VOLUME_UUID", "LIMACTL", "BASE_DIR")})
        self.env.update({"SINTER_LIMA_SSH": "vmhost", "SINTER_LG_RUSTUP_INIT_SHA256": "c" * 64, "SINTER_LG_FACTOR": "1",
                         "SINTER_LG_MIN_FREE_GIB": "0"})
        for k in ("GATE", "BUILD"):
            self.env.update({f"SINTER_LG_{k}_IMAGE": "img", f"SINTER_LG_{k}_IMAGE_SHA256": "d" * 64})
        # v1.22.0: a build starts only after the Owner approved the step-2 tier record (release/tier_order.py)
        self.env.update(self.tier_files(self.sha))

    def tier_files(self, rc, approved_for=None):
        import datetime
        import hashlib
        t = datetime.datetime.now(datetime.timezone.utc)
        at = lambda m: (t - datetime.timedelta(minutes=m)).strftime("%Y-%m-%dT%H:%M:%SZ")  # noqa: E731
        d = tempfile.mkdtemp(prefix="tier-", dir=self.t)
        rec = (json.dumps({"schema": "sinter-tier-assessment/1", "tier": "F", "acceptance_scope": "full",
                           "required_targets": ["rocky9", "ubuntu2404"], "recorded_at": at(90)}) + "\n").encode()
        appr = json.dumps({"schema": "sinter-tier-approval/1",
                           "tier_record_sha256": approved_for or hashlib.sha256(rec).hexdigest(), "tier": "F",
                           "acceptance_scope": "full", "required_targets": ["rocky9", "ubuntu2404"],
                           "approved_at": at(30), "approved_by": "Owner", "owner_statement_ref": "SYNTHETIC"}) + "\n"
        self.put(os.path.join(d, "TIER_ASSESSMENT.json"), rec.decode())
        self.put(os.path.join(d, "TIER-APPROVAL.json"), appr)
        return {"SINTER_LG_TIER_RECORD": os.path.join(d, "TIER_ASSESSMENT.json"),
                "SINTER_LG_TIER_APPROVAL": os.path.join(d, "TIER-APPROVAL.json")}

    def go(self, *args, umask=0o022, out="o ut", env=None):
        mode = list(args)
        i = mode.index("gate") if "gate" in mode else mode.index("build")
        a = mode[:i + 1] + [out, self.sha] + mode[i + 1:]
        r = sh(["/bin/bash", os.path.join(self.repo, "release", "local-gate", "run-local-gate.sh"), *a],
               env=dict(self.env, **(env or {})), cwd=self.t, preexec_fn=lambda: os.umask(umask), timeout=120)
        d = os.path.join(self.t, out)
        runs = sorted(os.listdir(d)) if os.path.isdir(d) else []
        self.rundir = os.path.join(d, runs[-1]) if runs else ""
        return r.returncode

    def rd(self, *p):
        with open(os.path.join(self.rundir, *p)) as f:
            return f.read()

    def vm(self):
        with open(self.log) as f:
            lines = f.read().splitlines()
        return "up" in lines, "vm-deleted" in lines

    def guest(self, path, data):
        self.put(self.guest_path(path), data)

    def guest_path(self, path):
        return os.path.join(self.env["FAKE_GUEST"], path.lstrip("/"))

    def test_a_build_needs_the_approved_tier_record_first(self):
        # v1.22.0 (V117-L21, repeated in v1.21.0): without the Owner-approved step-2 record nothing of the build runs
        cases = {
            "no tier configuration": {"SINTER_LG_TIER_RECORD": "", "SINTER_LG_TIER_APPROVAL": ""},
            "approval of another record": self.tier_files(self.sha, approved_for="0" * 64),
            "missing record": dict(self.tier_files(self.sha), SINTER_LG_TIER_RECORD=os.path.join(self.t, "none.json")),
        }
        for name, env in cases.items():
            with self.subTest(name):
                out = "refused " + name.replace(" ", "-")
                for args in (("preflight", "build", "1.20.0"), ("build", "1.20.0")):
                    self.assertEqual(self.go(*args, out=out, env=env), 2)
                    self.assertEqual(self.vm(), (False, False))
                    self.assertFalse(os.path.exists(os.path.join(self.rundir, "BUILD-START.json")))
                    self.assertFalse(os.path.exists(os.path.join(self.rundir, "payload")))
        # with the approved record: the run records the build start, naming the record and the commit
        self.assertEqual(self.go("preflight", "build", "1.20.0"), 0, self.rd("controller.log")[-3000:])
        start = json.loads(self.rd("BUILD-START.json"))
        self.assertEqual((start["schema"], start["rc_commit"], start["tier"]), ("sinter-build-start/1", self.sha, "F"))
        self.assertIn("TIER_RECORD_SHA256=" + start["tier_record_sha256"], self.rd("state.env"))

    def test_preflight_mode_survives_the_two_v1190_launches_and_makes_no_vm(self):
        # the 1st gate of v1.19.0 was started with a relative output path, the 2nd under umask 077
        for args in (("preflight", "gate"), ("preflight", "build", "1.20.0")):
            rc = self.go(*args, umask=0o077)
            self.assertEqual((rc, self.rd("RESULT").strip()), (0, "PREFLIGHT-PASS"), self.rd("controller.log")[-3000:])
            self.assertEqual(self.vm(), (False, False))
            tv = sh(["tar", "tvf", os.path.join(self.rundir, "payload", "payload.tar")]).stdout.splitlines()
            self.assertGreater(len(tv), 8)
            for line in tv:
                self.assertRegex(line, r"^-rw.r..r..")
            # nothing was written into the repository, and the run directory stays private
            self.assertEqual(sh(["git", "-C", self.repo, "status", "--porcelain"], env=self.env).stdout, "")
            self.assertEqual(stat.S_IMODE(os.stat(self.rundir).st_mode), 0o700)

    def test_a_failed_preflight_stops_before_the_vm(self):
        self.scenario(skew=3600)
        self.assertEqual(self.go("gate"), 3)
        self.assertEqual(self.vm(), (False, False))
        self.assertIn("PREFLIGHT clock FAIL", self.rd("preflight.txt"))
        self.assertIn("REASON=preflight", self.rd("state.env"))
        self.assertEqual(self.go("gate", out="o2", env={"TMPDIR": os.path.join(self.t, "none")}), 2)

    def test_a_guest_that_refuses_unit_output_stops_before_the_first_step(self):
        self.scenario(unit="denied")
        self.assertEqual(self.go("gate"), 3)
        self.assertEqual(self.vm(), (True, True))
        self.assertIn("PREFLIGHT unit-output FAIL", self.rd("guest-preflight.txt"))
        with open(self.log) as f:
            self.assertNotIn("lg-step.sh' start", f.read())

    def test_a_gate_disk_outside_the_limits_is_refused_before_any_vm(self):
        for disk, swap in (("81", "0"), ("100", "0"), ("69", "0"), ("60", "0"), ("9", "0"), ("080", "0"), ("80G", "0"), ("-80", "0"),
                           ("80 0", "0"), ("80\n81", "0"), ("$(id)", "0"), ("80", "11"), ("71", "2"), ("80", "17"), ("80", "x")):
            for mode in (("gate",), ("preflight", "gate")):
                with self.subTest(disk=disk, swap=swap, mode=mode):
                    env = {"SINTER_LG_GATE_DISK_GIB": disk, "SINTER_LG_GATE_SWAP_GIB": swap}
                    self.assertEqual(self.go(*mode, env=env), 2)
                    self.assertEqual(self.rundir, "")   # no run directory, so no VM, no lock and nothing to clean up
        with open(self.log) as f:
            self.assertEqual(f.read(), "")
        # the build has its own sizes
        self.assertEqual(self.go("preflight", "build", "1.20.0", env={"SINTER_LG_GATE_DISK_GIB": "81"}), 0)

    def test_the_gate_disk_the_driver_is_asked_for(self):
        self.collected()
        for i, (disk, swap, want) in enumerate(((None, None, "80 100"), ("80", "10", "80 100"), ("70", "0", "70 90"))):
            env = {k: v for k, v in (("SINTER_LG_GATE_DISK_GIB", disk), ("SINTER_LG_GATE_SWAP_GIB", swap)) if v}
            if os.path.exists(os.path.join(self.groot, "boots")):
                os.unlink(os.path.join(self.groot, "boots"))
            self.go("gate", out=f"d{i}", env=env)
            with open(self.log) as f:
                self.assertEqual(re.findall(r"^up-disk (.*)$", f.read(), re.M)[-1], want)
            self.assertIn("SPACE-OK", self.rd("space.txt"))

    def test_the_free_space_wanted_here_is_the_same_in_both_preflights(self):
        # 3 GiB free on this machine; the guest has its own answer. The setting used to reach the first run only.
        real = shutil.which("df")
        self.put(os.path.join(self.bin, "df"), f"""#!/bin/sh
if [ "$1" = -Pk ]; then kb=3145728; [ "$2" != / ] || kb=104857600; printf 'h\\nd 1 1 %s 1%% /\\n' "$kb"; else exec {real} "$@"; fi
""", 0o755)
        self.collected()
        for free, want in (("3", "PREFLIGHT out-space OK 3 GiB free"), ("4", None)):
            with self.subTest(free=free):
                open(self.log, "w").close()
                self.scenario(unit="denied")   # ends the run after the guest preflight
                self.assertEqual(self.go("gate", out="f" + free, env={"SINTER_LG_MIN_FREE_GIB": free}), 3)
                self.assertEqual(self.vm(), (bool(want), bool(want)))
                if want:
                    self.assertIn(want, self.rd("preflight.txt"))
                    self.assertIn(want, self.rd("guest-preflight.txt"))
                else:
                    self.assertIn("PREFLIGHT out-space FAIL less than 4 GiB free", self.rd("preflight.txt"))

    def test_the_space_of_the_gate_guest_at_its_limits(self):
        g = 1024 ** 3
        low, size = "SPACE-LOW", "SPACE-CONFIG size"
        for i, (root, swap, want) in enumerate((
                (f"ext4 {80 * g} {64 * g}", "0", None), (f"xfs {66 * g} {64 * g}", "0", None),
                (f"ext4 {80 * g + 1} {66 * g}", "0", size), (f"ext4 {66 * g - 1} {65 * g}", "0", size),
                (f"ext4 {80 * g} {64 * g - 1}", "0", low), (f"ext4 {80 * g} {74 * g - 1}", "10", low),
                (f"ext4 {80 * g} {74 * g}", "10", None), (f"btrfs {80 * g} {66 * g}", "0", "SPACE-CONFIG"))):
            with self.subTest(root=root, swap=swap):
                open(self.log, "w").close()
                # a later step ends the run where the space check passed
                self.scenario(root=root, unit="denied")
                self.assertEqual(self.go("gate", out=f"s{i}", env={"SINTER_LG_GATE_SWAP_GIB": swap}), 3)
                self.assertIn("REASON=" + ("space check" if want else "guest preflight"), self.rd("state.env"))
                self.assertIn(want or "SPACE-OK", self.rd("space.txt").splitlines())
                self.assertEqual(self.vm(), (True, True))   # made, judged, and deleted again

    def collected(self, text="log\n"):
        import hashlib
        self.guest("/var/lib/relv/out/linux-gate.log", text)
        self.guest("/var/lib/relv/out/MANIFEST.sha256", hashlib.sha256(text.encode()).hexdigest() + "  linux-gate.log\n")

    def test_rehearsal_of_a_gate_passes_and_a_failed_gate_keeps_log_and_exit_code(self):
        self.collected()
        self.assertEqual(self.go("gate"), 0, self.rd("controller.log")[-3000:])
        self.assertEqual(self.rd("RESULT").strip(), "PASS-EMULATED")
        self.scenario(rc={"linux-gate": 101})
        os.unlink(os.path.join(self.guest_dir(), "boots"))
        self.assertEqual(self.go("gate", out="o2"), 1)
        self.assertEqual(self.rd("RESULT").strip(), "FAIL")
        self.assertIn("GATE_RC=101", self.rd("state.env"))
        self.assertEqual(self.rd("vm-out", "linux-gate.log"), "log\n")
        self.assertEqual(self.vm(), (True, True))

    def guest_dir(self):
        return self.env["FAKE_GUEST"]

    def test_a_step_failure_before_the_gate_keeps_the_step_output(self):
        self.collected("prepare output\n")
        self.scenario(rc={"prepare": 4})
        self.assertEqual(self.go("gate"), 3)
        self.assertIn("REASON=prepare rc=4", self.rd("state.env"))
        self.assertEqual(self.rd("vm-out", "linux-gate.log"), "prepare output\n")
        self.assertEqual(self.vm(), (True, True))

    def test_a_failed_inspection_keeps_the_binary_before_the_vm_is_deleted(self):
        self.collected()
        self.guest("/home/g/sinter-v1.20.0-build/src/target/release/sinter", "ELF")
        self.scenario(rc={"inspect": 4})
        self.assertEqual(self.go("build", "1.20.0"), 1, self.rd("controller.log")[-3000:])
        self.assertEqual(self.rd("RESULT").strip(), "FAIL")
        self.assertEqual(self.rd("quarantine", "sinter"), "ELF")
        self.assertIn("NOT a release artifact", self.rd("quarantine", "QUARANTINE.txt"))
        self.assertIn("REASON=inspect rc=4", self.rd("quarantine", "QUARANTINE.txt"))
        self.assertIn("quarantine/sinter", self.rd("SHA256SUMS"))
        self.assertEqual(self.vm(), (True, True))

    def test_a_binary_that_cannot_be_fetched_keeps_the_vm(self):
        self.collected()
        self.scenario(rc={"inspect": 4})
        self.assertEqual(self.go("build", "1.20.0"), 75)
        self.assertEqual(self.vm(), (True, False))
        self.assertFalse(os.path.exists(os.path.join(self.rundir, "RESULT")))
        self.assertIn("REASON=inspect rc=4", self.rd("state.env"))
        script = os.path.join(self.repo, "release", "local-gate", "run-local-gate.sh")
        # resume collects it once it can be read, and the failure stays a failure
        self.guest("/home/g/sinter-v1.20.0-build/src/target/release/sinter", "ELF")
        self.assertEqual(sh(["/bin/bash", script, "resume", self.rundir], env=self.env, cwd=self.t).returncode, 1)
        self.assertEqual(self.rd("RESULT").strip(), "FAIL")
        self.assertEqual(self.vm(), (True, True))


class HostPrepareApt(unittest.TestCase):
    """The package installation of vm/gate-host-prepare.sh, run with a fake apt-get."""

    def run_(self, fail, what="update"):
        with open(os.path.join(LG, "vm", "gate-host-prepare.sh"), encoding="utf-8") as f:
            text = f.read()
        part = text[text.index("relv_quiesce_packages\n") + len("relv_quiesce_packages\n"):text.index("\nid \"$GATE_USER\"")]
        with tempfile.TemporaryDirectory() as t:
            for n, body in (("sleep", 'echo "sleep $1" >> "$LOG"\n'),
                            ("apt-get", 'echo "apt-get $*" >> "$LOG"\ncase " $* " in *" $WHAT "*) ;; *) exit 0 ;; esac\n'
                                        '[ "$(grep -c "^apt-get.* $WHAT " "$LOG")" -gt "$FAIL" ] || exit 100\n')):
                with open(os.path.join(t, n), "w") as f:
                    f.write("#!/bin/sh\n" + body)
                os.chmod(os.path.join(t, n), 0o755)
            env = {"PATH": t + ":/usr/bin:/bin", "LOG": os.path.join(t, "log"), "FAIL": str(fail), "WHAT": what}
            r = sh(["/bin/bash", "-c", "set -euo pipefail\n. \"$1\"\n" + part + "\necho DONE", "x",
                    os.path.join(LG, "vm", "relv-host-lib.sh")], env=env)
            with open(env["LOG"]) as f:
                return r, f.read().splitlines()

    def test_a_busy_lock_is_waited_for_and_never_removed(self):
        r, log = self.run_(3)
        self.assertEqual((r.returncode, r.stdout.splitlines()[-1]), (0, "DONE"), r.stdout + r.stderr)
        self.assertEqual([x for x in log if x.startswith("sleep")], ["sleep 15"] * 3)
        apt = [x for x in log if x.startswith("apt-get")]
        self.assertEqual(len(apt), 5)
        for x in apt:
            self.assertTrue(x.startswith("apt-get -o DPkg::Lock::Timeout=300 "), x)

    def test_a_failure_that_stays_is_still_a_failure(self):
        r, log = self.run_(99)
        self.assertEqual(r.returncode, 5, r.stdout + r.stderr)
        self.assertIn("STOP apt-get update failed 10 times", r.stdout)
        self.assertEqual(len([x for x in log if " install " in x]), 0)
        # the installation itself is not repeated
        r, log = self.run_(1, "install")
        self.assertEqual(r.returncode, 100)
        self.assertEqual(len([x for x in log if " install " in x]), 1)
        self.assertNotIn("DONE", r.stdout)


class VerifyLocal(unittest.TestCase):
    def test_the_crates_are_fetched_before_the_offline_licence_check(self):
        # a machine without any crate: the offline check can only pass after the fetch
        repo = os.path.dirname(REL)
        for mode, want, steps in (("ok", 0, ["PASS fetch", "PASS third-party"]), ("no-network", 1, ["FAIL fetch"])):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as t:
                b = os.path.join(t, "bin")
                os.mkdir(b)
                for c, body in (("cargo", 'echo "$*" >> "$T/calls"\n[ "$MODE" = ok ] || exit 101\n: > "$T/fetched"\n'),
                                ("python3", '[ -e "$T/fetched" ]\n')):
                    with open(os.path.join(b, c), "w") as f:
                        f.write("#!/bin/sh\n" + body)
                    os.chmod(os.path.join(b, c), 0o755)
                env = {"PATH": b + ":" + os.environ["PATH"], "HOME": t, "T": t, "MODE": mode, "VERIFY_LOG_DIR": os.path.join(t, "log")}
                r = sh(["release/verify-local.sh", "--only", "third-party,fetch"], cwd=repo, env=env)
                self.assertEqual(r.returncode, want, r.stdout + r.stderr)
                d = os.path.join(t, "log", os.listdir(os.path.join(t, "log"))[0])
                with open(os.path.join(d, "SUMMARY.txt")) as f:
                    got = [x.rsplit(" ", 1)[0] for x in f.read().splitlines() if x.startswith(("PASS ", "FAIL "))]
                self.assertEqual(got, steps)
                with open(os.path.join(t, "calls")) as f:
                    calls = f.read().splitlines()
                self.assertEqual(calls, ["fetch --locked", "fetch --locked --manifest-path gateway/Cargo.toml"][:2 if mode == "ok" else 1])

    def test_a_missing_command_stops_before_the_first_step(self):
        repo = os.path.dirname(REL)
        with tempfile.TemporaryDirectory() as t:
            b = os.path.join(t, "bin")
            os.mkdir(b)
            for c in ("bash", "git", "date", "mkdir", "wc", "tr", "tee", "cat", "env", "dirname", "uname", "cut"):
                os.symlink(shutil.which(c), os.path.join(b, c))
            env = {"PATH": b, "HOME": t, "VERIFY_LOG_DIR": os.path.join(t, "log")}
            r = sh([shutil.which("bash"), "release/verify-local.sh", "--only", "env,tutorial-tests,advisories"], cwd=repo, env=env)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertIn("tutorial-tests:node", r.stderr)
            self.assertIn("advisories:osv-scanner", r.stderr)
            self.assertNotIn("==> env", r.stdout)

    def test_the_short_checks_come_first_and_the_list_is_what_runs(self):
        repo = os.path.dirname(REL)
        names = sh(["release/verify-local.sh", "--list"], cwd=repo).stdout.split()
        ran = [s["name"] for s in json.loads(sh(["release/verify-local.sh", "--print-steps-json"], cwd=repo).stdout)]
        self.assertEqual(names, ran)
        self.assertEqual(len(names), 22)
        self.assertEqual(names.index("third-party"), names.index("fetch") + 1)   # third-party reads the crates offline
        first = names.index("clippy")
        for n in ("fmt", "versions", "third-party", "public-tree"):
            self.assertLess(names.index(n), first)
        self.assertLess(names.index("build"), names.index("examples"))
        self.assertLess(names.index("build"), names.index("gateway-tests"))
        self.assertEqual(names.index("release-coverage"), names.index("release-tests") + 1)


if __name__ == "__main__":
    unittest.main()
