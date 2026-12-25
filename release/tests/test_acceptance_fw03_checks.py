"""Mock tests for the v1.15.0 firewalld 0.3.0 acceptance checks (the
fw03-checks section of acceptance-target.sh, P7-R1).

The section between its BEGIN/END markers is extracted from the harness
exactly as written and run against a fake `sinter` that follows the documented
contract (DESIGN §43.2, §43.4, §44.3, §44.4), a fake `firewall-cmd` with a
runtime and a permanent configuration, a fake `ip` and a fake `ssh`. Each
defect makes one fake break one rule, and the test asserts that the check
guarding that rule fails. `sudo` is a shell function; /etc/firewalld is
redirected to a temporary directory; nothing else in the section is changed.

The real behaviour (firewalld exit codes, the loopback management path, the
reload rule, NetworkManager, the dummy device) is measured on real hosts only
(docs/design/v1.15.0-release-and-acceptance.md §3.2); these tests show that
the harness does not report PASS when the product breaks a rule, and that it
never removes what it did not create.
"""
import json
import os
import re
import stat
import subprocess
import tempfile
import textwrap
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
HARNESS = os.path.join(os.path.dirname(HERE), "acceptance-harness")
TARGET = os.path.join(HARNESS, "acceptance-target.sh")
IDS = ["fw03-zone", "fw03-interface", "fw03-source", "fw03-reload", "risk-approved-apply", "fw03-no-residue"]

FIREWALL_CMD = r'''#!/usr/bin/env python3
"""A stand-in for firewall-cmd: runtime and permanent zones in a JSON file."""
import json, os, sys
st_path = os.environ["FAKE_FW"]; etc = os.environ["FAKE_ETC"]; defect = os.environ.get("FAKE_DEFECT", "")
st = json.load(open(st_path))
a = sys.argv[1:]
perm = "--permanent" in a
a = [x for x in a if x != "--permanent"]
def save():
    json.dump(st, open(st_path, "w"))
def zfile(z):
    d = os.path.join(etc, "zones"); os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, z + ".xml"), "w") as f:
        f.write(json.dumps(st["perm"][z], sort_keys=True))
def opt(name):
    for x in a:
        if x.startswith(name + "="):
            return x.split("=", 1)[1]
    return None
if not st["running"]:
    sys.exit(252)
view = st["perm"] if perm else st["rt"]
if a == ["--state"]:
    print("running"); sys.exit(0)
if a == ["--version"]:
    print("9.9.9"); sys.exit(0)
if a == ["--reload"]:
    st["rt"] = json.loads(json.dumps(st["perm"]))
    if defect == "reload-residue":
        open(os.path.join(etc, "direct.xml"), "w").write("x")
    save(); sys.exit(0)
if a == ["--get-zones"]:
    print(" ".join(sorted(view))); sys.exit(0)
if a == ["--list-all-zones"]:
    print("\n\n".join("%s\n  %s" % (name, json.dumps(view[name], sort_keys=True)) for name in sorted(view)))
    sys.exit(0)
if a == ["--get-ipsets"]:
    print(""); sys.exit(0)
if a in (["--get-active-policies"], ["--get-policies"]):
    print("allow-host-ipv6"); sys.exit(0)
if a == ["--direct", "--get-all-rules"]:
    print(""); sys.exit(0)
if a == ["--get-default-zone"]:
    print(st["default"]); sys.exit(0)
z = opt("--get-zone-of-interface")
if z is not None:
    for name, c in sorted(st["rt"].items()):
        if z in c["interface"]:
            print(name); sys.exit(0)
    print("no zone"); sys.exit(2)
nz = opt("--new-zone")
if nz is not None and perm:
    if nz in st["perm"]:
        sys.exit(26)
    st["perm"][nz] = {"interface": [], "source": [], "port": [], "service": []}; zfile(nz); save(); sys.exit(0)
dz = opt("--delete-zone")
if dz is not None and perm:
    if dz not in st["perm"]:
        sys.exit(112)
    del st["perm"][dz]
    f = os.path.join(etc, "zones", dz + ".xml")
    if os.path.exists(f):
        os.replace(f, f + ".old")
    save(); sys.exit(0)
iz = opt("--info-zone")
if iz is not None:
    if iz not in view:
        sys.exit(112)
    print(json.dumps(view[iz])); sys.exit(0)
zone = opt("--zone") or st["default"]
if zone not in view:
    sys.exit(112)
c = view[zone]
if "--list-all" in a:
    print(zone, json.dumps(c, sort_keys=True)); sys.exit(0)
for verb in ("query", "add", "remove", "change"):
    for kind in ("interface", "source", "port", "service"):
        v = opt("--%s-%s" % (verb, kind))
        if v is None:
            continue
        if verb == "query":
            sys.exit(0 if v in c[kind] else 1)
        if verb in ("add", "change"):
            if verb == "change":
                for other in view.values():
                    if v in other[kind]:
                        other[kind].remove(v)
            if v not in c[kind]:
                c[kind].append(v)
        elif v in c[kind]:
            c[kind].remove(v)
        if perm:
            zfile(zone)
        save(); sys.exit(0)
sys.stderr.write("fake firewall-cmd: unsupported %r\n" % (sys.argv[1:],)); sys.exit(99)
'''

IP = r'''#!/usr/bin/env python3
import json, os, sys
st_path = os.environ["FAKE_FW"]; st = json.load(open(st_path)); a = sys.argv[1:]
if a[:3] == ["-o", "addr", "show"]:
    print("2: ens4    inet %s brd 198.18.0.255 scope global ens4" % ("192.0.2.10/24" if os.environ.get("FAKE_DEFECT") == "addr-overlap" else "198.18.0.10/24"))
    sys.exit(0)
if a[:4] == ["-o", "route", "show", "default"]:
    print("default via 192.0.2.1 dev ens4 proto dhcp metric 100"); sys.exit(0)
if a[:2] == ["link", "add"]:
    if a[2] in st["links"] or os.environ.get("FAKE_DEFECT") == "no-dummy":
        sys.exit(2)
    st["links"].append(a[2]); json.dump(st, open(st_path, "w")); sys.exit(0)
if a[:2] == ["link", "del"]:
    if a[2] not in st["links"]:
        sys.exit(1)
    st["links"].remove(a[2]); json.dump(st, open(st_path, "w")); sys.exit(0)
if a[:3] == ["-o", "link", "show"]:
    if a[3] in st["links"]:
        print("9: %s: <BROADCAST,NOARP> mtu 1500" % a[3]); sys.exit(0)
    sys.stderr.write('Device "%s" does not exist.\n' % a[3]); sys.exit(1)
sys.exit(99)
'''

NMCLI = r'''#!/usr/bin/env python3
"""A stand-in for NetworkManager's nmcli: the two forms the section calls. FAKE_DEFECT=nm-refuses refuses
`device set`. Every call is logged in the fake state (nm_calls), so a test can see that this fake (and not a
host's real nmcli) was called."""
import json, os, sys
st_path = os.environ["FAKE_FW"]; st = json.load(open(st_path)); a = sys.argv[1:]
st.setdefault("nm_calls", []).append(" ".join(a)); json.dump(st, open(st_path, "w"))
if a == ["-t", "-f", "NAME,UUID,TYPE,DEVICE", "connection", "show"]:
    print("Wired connection 1:00000000-0000-4000-8000-000000000001:802-3-ethernet:ens4"); sys.exit(0)
if a[:2] == ["device", "set"] and len(a) == 5 and a[3] == "managed" and a[4] in ("no", "yes"):
    if os.environ.get("FAKE_DEFECT") == "nm-refuses":
        sys.stderr.write("Error: not authorized\n"); sys.exit(1)
    if a[2] not in st["links"]:
        sys.stderr.write("Error: Device '%s' not found.\n" % a[2]); sys.exit(10)
    sys.exit(0)
sys.stderr.write("fake nmcli: unsupported %r\n" % (a,)); sys.exit(99)
'''

SSH = r'''#!/usr/bin/env python3
import json, os, sys
st = json.load(open(os.environ["FAKE_FW"]))
sys.exit(0 if st["ssh_ok"] and "ssh" in st["rt"].get("public", {}).get("service", []) else 255)
'''

SINTER = r'''#!/usr/bin/env python3
"""A stand-in for sinter that follows the documented contract; FAKE_DEFECT breaks one rule."""
import hashlib, json, os, re, secrets, subprocess, sys
defect = os.environ.get("FAKE_DEFECT", "")
args = sys.argv[1:]
store = os.path.join(os.environ.get("XDG_STATE_HOME", "/nonexistent"), "sinter")
KEY = b"synthetic-fake-key"

def opt(name):
    return args[args.index(name) + 1] if name in args else None

def fw(*a):
    return subprocess.run(["firewall-cmd"] + list(a), capture_output=True).returncode

def fwst():
    return json.load(open(os.environ["FAKE_FW"]))

def canon(d):
    return json.dumps(d, sort_keys=True, separators=(",", ":"))

def recipe(path):
    t = open(path).read()
    ty = re.search(r"type: firewalld\.(\w+)", t).group(1)
    w = dict(kv.split(": ", 1) for kv in re.search(r"with: \{ (.*) \}", t).group(1).split(", "))
    return t, ty, w, "notify:" in t

def klass(ty, w):
    if ty in ("interface", "source") or (ty == "zone" and w["state"] == "absent"):
        return "R"
    return "N"

def observe(ty, w):
    z = w["zone"]
    if ty == "zone":
        return {"permanent": fw("--permanent", "--info-zone=" + z)}
    f = {"interface": "interface", "source": "source", "port": "port"}[ty]
    return {"runtime": fw("--zone=" + z, "--query-%s=%s" % (f, w[f])),
            "permanent": fw("--permanent", "--zone=" + z, "--query-%s=%s" % (f, w[f]))}

def content(path):
    t, ty, w, _ = recipe(path)
    return {"recipe": t, "observed": observe(ty, w), "host": "127.0.0.1"}

def mac(req):
    return hashlib.sha256(KEY + canon(req).encode()).hexdigest()

def ledger(ev):
    with open(os.path.join(store, "ledger.jsonl"), "a") as f:
        f.write(json.dumps(ev) + "\n")

def run(path, mode):
    t, ty, w, notify = recipe(path)
    z = w["zone"]; obs = observe(ty, w); want = 0 if w["state"] == "present" else 1
    changed = False
    if ty == "zone":
        if obs["permanent"] != want and defect != "zone-not-deleted":
            if mode == "apply":
                fw("--permanent", ("--new-zone=" if want == 0 else "--delete-zone=") + z)
            changed = True
        elif defect == "zone-not-deleted" and w["state"] == "absent":
            changed = True
    else:
        f = {"interface": "interface", "source": "source", "port": "port"}[ty]
        verb = ("change" if f == "interface" else "add") if want == 0 else "remove"
        for facet in ("runtime", "permanent"):
            if obs[facet] != want:
                changed = True
                if mode == "apply" and not (facet == "permanent" and defect == "runtime-only"):
                    fw(*((["--permanent"] if facet == "permanent" else []) + ["--zone=" + z, "--%s-%s=%s" % (verb, f, w[f])]))
        if defect == "not-idempotent":
            changed = True
        if mode == "apply" and defect == "touch-other-rt" and ty == "interface":
            fw("--zone=trusted", "--add-port=9999/tcp")
        if mode == "apply" and defect in ("touch-mgmt", "touch-mgmt-perm") and ty == "interface":
            fw("--zone=public", "--remove-service=ssh")
            if defect == "touch-mgmt-perm":
                fw("--permanent", "--zone=public", "--remove-service=ssh")
    handlers = []
    rc = 0
    if mode == "apply" and notify and changed and defect != "reload-not-run":
        if defect == "reload-refused":
            sys.stderr.write("handler acc_fw_reload: management path unknown: reload on a declared loopback path is not measured\n")
            handlers.append({"id": "acc_fw_reload", "state": "Failed", "provenance": None}); rc = 5
        else:
            fw("--reload")
            if defect == "ssh-cut":
                s = fwst(); s["ssh_ok"] = False; json.dump(s, open(os.environ["FAKE_FW"], "w"))
            handlers.append({"id": "acc_fw_reload", "state": "Succeeded",
                             "provenance": "plugin firewalld 0.3.0 catalog firewalld 0.3.0 sha256 " + "ab" * 32 + " op reload"})
    print(json.dumps({"resources": [{"id": "acc_fw", "change": "changed" if changed else "none"}], "handlers": handlers}))
    return rc

def approved_record(aid):
    p = os.path.join(store, "approvals", aid + ".json")
    return json.load(open(p)) if os.path.exists(p) else None

cmd = args[0]
if cmd == "plugin" and args[1] == "list":
    vs = ["0.1.0", "0.2.0"] + ([] if defect == "no-030" else ["0.3.0"])
    print(json.dumps({"plugins": [{"id": "firewalld", "version": v, "available": True} for v in vs]})); sys.exit(0)
if cmd == "plugin" and args[1] == "install":
    os.makedirs(opt("--plugin-root"), mode=0o700, exist_ok=True); print("{}"); sys.exit(0)
if cmd == "plan":
    path = args[1]
    os.makedirs(store, mode=0o700, exist_ok=True)
    rc = run(path, "plan")
    d = opt("--approval-request")
    if d:
        os.makedirs(d, mode=0o700, exist_ok=True)
        c = content(path)
        req = {"content": c, "content_digest": hashlib.sha256(canon(c).encode()).hexdigest(), "created_at": 1,
               "nonce": secrets.token_hex(16)}
        req["mac"] = mac(req)
        p = os.path.join(d, "127.0.0.1.request.json")
        with open(p, "x") as f:
            f.write(json.dumps(req))
        sys.stderr.write("approval request written: %s\n" % p)
    sys.exit(rc)
if cmd == "approve":
    if not (os.isatty(0) and os.isatty(1)) and defect != "approve-pipe-ok":
        sys.stderr.write("sinter approve needs a terminal on stdin and stdout\n"); sys.exit(2)
    if args[1:3] == ["--mode", "strict"]:
        del args[1:3]
    elif defect != "approve-pipe-ok":
        sys.stderr.write("the default mode asks no digits\n"); sys.exit(2)
    req = json.load(open(args[1]))
    m = req.pop("mac", "")
    if m != mac(req) and defect != "tamper-ok":
        if defect == "tamper-other-reason":
            print("sinter: the request names no valid host"); sys.exit(2)
        print("sinter: the request fails its integrity check (edited, or not written by this controller)"); sys.exit(2)
    rd = hashlib.sha256(canon(req).encode()).hexdigest()
    print("host: 127.0.0.1")
    print("content digest: " + req["content_digest"])
    sys.stdout.write("type the first 16 hex digits of the content digest to approve: "); sys.stdout.flush()
    line = sys.stdin.readline().strip()
    if line != req["content_digest"][:16] and defect != "approve-any-answer":
        print("not approved"); sys.exit(2)
    for sub in ("approvals", "approvals/by-request", "used"):
        os.makedirs(os.path.join(store, sub), mode=0o700, exist_ok=True)
    open(os.path.join(store, "approvals/by-request", rd), "x").close()
    aid = secrets.token_hex(16)
    json.dump({"approval_id": aid, "host": "127.0.0.1", "request_digest": rd, "content_digest": req["content_digest"]},
              open(os.path.join(store, "approvals", aid + ".json"), "w"))
    print("approved: " + aid); sys.exit(0)
if cmd == "approvals":
    applied = set()
    if os.path.exists(os.path.join(store, "ledger.jsonl")):
        applied = {json.loads(l)["approval_id"] for l in open(os.path.join(store, "ledger.jsonl")) if '"applied"' in l}
    for n in sorted(os.listdir(os.path.join(store, "approvals"))):
        if n.endswith(".json"):
            r = json.load(open(os.path.join(store, "approvals", n)))
            used = os.path.exists(os.path.join(store, "used", r["request_digest"]))
            state = ("used" if r["approval_id"] in applied else "used (interrupted: state unknown)") if used else "unused"
            print("%s host=127.0.0.1 %s" % (r["approval_id"], state))
    sys.exit(0)
if cmd == "apply":
    path = args[1]
    _, ty, w, _ = recipe(path)
    aid = opt("--approval")
    if klass(ty, w) == "R" and not aid and defect != "no-approval-needed":
        sys.stderr.write("connection-risk resources acc_fw need an approval; nothing was contacted\n"); sys.exit(2)
    if aid:
        rec = approved_record(aid)
        if rec is None:
            sys.stderr.write("approval %s does not exist\n" % aid); sys.exit(2)
        used = os.path.join(store, "used", rec["request_digest"])
        if os.path.exists(used) and defect != "reuse-ok":
            sys.stderr.write("approval %s has already been used\n" % aid); sys.exit(2)
        open(used, "a").close()
        ledger({"event": "used", "approval_id": aid})
        c = content(path)
        if hashlib.sha256(canon(c).encode()).hexdigest() != rec["content_digest"] and defect != "mismatch-ok":
            ledger({"event": "mismatch", "approval_id": aid})
            sys.stderr.write("host 127.0.0.1: the re-observed plan differs from the approved plan (approval %s); nothing was changed\n" % aid)
            sys.exit(5)
    rc = run(path, "apply")
    if aid:
        ledger({"event": "applied", "approval_id": aid})
    sys.exit(rc)
sys.stderr.write("fake sinter: unsupported %r\n" % (args,)); sys.exit(99)
'''


def section(name):
    text = open(TARGET, encoding="utf-8").read()
    m = re.search(r"^# BEGIN %s\n(.*?)^# END %s\n" % (name, name), text, re.S | re.M)
    assert m, name
    return m.group(1)


def results(stdout):
    return (re.findall(r"^== check (\S+) ok$", stdout, re.M), re.findall(r"^== check (\S+) FAIL$", stdout, re.M))


def initial_state(**over):
    pub = {"interface": ["ens4"], "source": [], "port": [], "service": ["ssh", "dhcpv6-client"]}
    st = {"running": True, "default": "public", "ssh_ok": True, "links": ["lo", "ens4"],
          "perm": {"public": dict(pub), "trusted": {"interface": [], "source": [], "port": [], "service": []}},
          "rt": {}}
    st["rt"] = json.loads(json.dumps(st["perm"]))
    st.update(over)
    return st


def hermetic(body, etc, nmcli):
    """The section with its two host paths replaced by test paths. Each assignment must be found exactly once,
    so the section never reaches the host's /etc/firewalld or the host's nmcli (a host with a running
    NetworkManager made the section call the real nmcli: FW03_PREP nm=FAIL)."""
    for old, new in (("\nFWETC=/etc/firewalld\n", "\nFWETC='%s'\n" % etc),
                     ("\nFWNMCLI=/usr/bin/nmcli   #", "\nFWNMCLI='%s'   #" % nmcli)):
        assert body.count(old) == 1, old
        body = body.replace(old, new)
    return body


class Fw03Checks(unittest.TestCase):
    def run_section(self, defect="", state=None, extra_files=(), nm=False):
        """nm: True puts a fake nmcli at the section's nmcli path (a host with NetworkManager), False a path
        that does not exist (a host without it). Either way the host's own nmcli is never reached."""
        with tempfile.TemporaryDirectory() as d:
            os.chmod(d, 0o700)
            s = os.path.join(d, "x"); os.mkdir(s)
            bin_ = os.path.join(d, "bin"); os.mkdir(bin_)
            etc = os.path.join(d, "etc-firewalld"); os.makedirs(os.path.join(etc, "zones"))
            open(os.path.join(etc, "firewalld.conf"), "w").write("DefaultZone=public\n")
            for rel, body in extra_files:
                open(os.path.join(etc, rel), "w").write(body)
            fakes = [("firewall-cmd", FIREWALL_CMD), ("ip", IP), ("ssh", SSH), ("sinter", SINTER)] + ([("nmcli", NMCLI)] if nm else [])
            for name, body in fakes:
                p = os.path.join(bin_, name)
                with open(p, "w") as f:
                    f.write(body)
                os.chmod(p, os.stat(p).st_mode | stat.S_IXUSR)
            fwst = os.path.join(d, "fw.json")
            json.dump(state or initial_state(), open(fwst, "w"))
            prelude = textwrap.dedent(f"""\
                set -u
                PASS=0; FAIL=0
                check() {{ if [ "$2" = ok ]; then PASS=$((PASS+1)); echo "== check $1 ok"; echo "   $3";
                  else FAIL=$((FAIL+1)); echo "== check $1 FAIL"; echo "   $3"; fi; }}
                sudo() {{ [ "$1" = -n ] && shift; "$@"; }}
                command -v sha256sum > /dev/null || sha256sum() {{ shasum -a 256 "$@"; }}
                EXE="{bin_}/sinter"; S="{s}"; WORK="{d}"; LABEL=rocky9
                SSHUSER=sinter; SSHKEY="{d}/id_ed25519"
                """)
            nmcli = os.path.join(bin_ if nm else os.path.join(d, "no-networkmanager"), "nmcli")
            body = hermetic(section("fw03-checks"), etc, nmcli)
            env = dict(os.environ, FAKE_DEFECT=defect, FAKE_FW=fwst, FAKE_ETC=etc,
                       PATH=bin_ + os.pathsep + os.environ["PATH"])
            env.pop("XDG_STATE_HOME", None)
            p = subprocess.run(["bash", "-c", prelude + body], capture_output=True, text=True, env=env,
                               timeout=600, cwd=d)
            self.assertEqual(p.returncode, 0, p.stderr)
            ok, bad = results(p.stdout)
            final = json.load(open(fwst))
            # the section's state lives in WORK (P7-R1 F-4) and its outputs in S: both are checked
            left = sorted(os.listdir(s)) + sorted(x for x in os.listdir(d) if x.startswith("fw03-"))
            return ok, bad, p.stdout + p.stderr, final, left

    def test_the_documented_behavior_passes_every_check(self):
        # with and without NetworkManager; the host's own nmcli (if any) is never reached
        for nm in (False, True):
            with self.subTest(networkmanager=nm):
                ok, bad, log, final, left = self.run_section(nm=nm)
                self.assertEqual(bad, [], log)
                self.assertEqual(sorted(ok), sorted(IDS), log)
                self.assertIn("FW03_PREP install=0 dummy=0 nm=%s\n" % ("unmanaged" if nm else "absent"), log)
                self.assertNotIn("sintacc", final["perm"]); self.assertNotIn("sintacc", final["rt"])
                self.assertEqual(final["links"], ["lo", "ens4"])
                self.assertEqual(final["perm"]["public"]["service"], ["ssh", "dhcpv6-client"])
                self.assertFalse([x for x in left if x.startswith(("fw03-state", "fw03-pr", "fw03-pb")) or x.endswith(".req")], left)
                if nm:
                    # the dummy device is set unmanaged before the checks, and managed again by the restore
                    self.assertIn("device set sintacc0 managed no", final["nm_calls"])
                    self.assertEqual([c for c in final["nm_calls"] if c.startswith("device set")][-1],
                                     "device set sintacc0 managed yes")
                else:
                    self.assertNotIn("nm_calls", final)

    def test_networkmanager_refusing_the_dummy_device_fails_the_interface_check(self):
        ok, bad, log, _, _ = self.run_section("nm-refuses", nm=True)
        self.assertIn("FW03_PREP install=0 dummy=0 nm=FAIL", log)
        self.assertIn("fw03-interface", bad, log)
        self.assertNotIn("fw03-interface", ok, log)

    def test_each_defect_fails_its_check(self):
        cases = {
            "no-approval-needed": ["risk-approved-apply"],
            "reuse-ok": ["risk-approved-apply"],
            "mismatch-ok": ["risk-approved-apply"],
            "tamper-ok": ["risk-approved-apply"],
            "tamper-other-reason": ["risk-approved-apply"],
            "approve-pipe-ok": ["risk-approved-apply"],
            "approve-any-answer": ["risk-approved-apply"],
            # a runtime-only change to another zone: a later reload would hide it, the step that made it fails
            "touch-other-rt": ["fw03-interface"],
            "runtime-only": ["fw03-interface", "fw03-source"],
            "not-idempotent": ["fw03-interface", "fw03-source"],
            "zone-not-deleted": ["fw03-zone"],
            "reload-refused": ["fw03-reload"],
            "reload-not-run": ["fw03-reload"],
            "ssh-cut": ["fw03-reload", "fw03-no-residue"],
            # runtime only: the harness's final reload heals it, the step that did it fails
            "touch-mgmt": ["fw03-interface"],
            "touch-mgmt-perm": ["fw03-interface", "fw03-no-residue"],
            "reload-residue": ["fw03-no-residue"],
            "no-dummy": ["fw03-interface"],
        }
        for defect, ids in cases.items():
            with self.subTest(defect=defect):
                ok, bad, log, _, _ = self.run_section(defect)
                for i in ids:
                    self.assertIn(i, bad, log)
                    self.assertNotIn(i, ok, log)

    def test_a_missing_prerequisite_fails_every_check_and_changes_nothing(self):
        for name, defect, state in (("no 0.3.0", "no-030", None),
                                    ("a documentation network holds a VM address", "addr-overlap", None),
                                    ("firewalld stopped", "", initial_state(running=False))):
            with self.subTest(case=name):
                before = json.loads(json.dumps(state or initial_state()))
                ok, bad, log, final, _ = self.run_section(defect, state)
                self.assertEqual(ok, [], log)
                self.assertEqual(sorted(bad), sorted(IDS), log)
                self.assertEqual(final, before)

    def test_existing_disposable_names_are_never_removed(self):
        st = initial_state()
        st["perm"]["sintacc"] = {"interface": [], "source": ["192.0.2.0/24"], "port": [], "service": []}
        st["rt"] = json.loads(json.dumps(st["perm"]))
        before = json.loads(json.dumps(st))
        ok, bad, log, final, _ = self.run_section("", st, extra_files=(("zones/sintacc.xml", "pre-existing"),))
        self.assertEqual(ok, [], log)
        self.assertEqual(sorted(bad), sorted(IDS), log)
        self.assertIn("disposable-names-in-use", log)
        self.assertEqual(final, before)
        # a leftover zone file that firewalld does not list is not removed either
        for leftover in ("zones/sintacc.xml.old", "zones/sintacc.xml"):
            with self.subTest(leftover=leftover):
                ok, bad, log, final, _ = self.run_section("", None, extra_files=((leftover, "left from an earlier run"),))
                self.assertEqual(ok, [], log)
                self.assertIn("disposable-names-in-use", log)
        st2 = initial_state(links=["lo", "ens4", "sintacc0"])
        ok, bad, log, final, _ = self.run_section("", st2)
        self.assertEqual(ok, [], log)
        self.assertEqual(final["links"], ["lo", "ens4", "sintacc0"])

    def test_the_section_never_skips_and_uses_only_disposable_names(self):
        text = section("fw03-checks")
        code = re.sub(r"^\s*#.*$", "", text, flags=re.M)
        self.assertNotRegex(code, r"\bskip \w|NOT_APPLICABLE|not_applicable ")
        # every sinter target command goes to 127.0.0.1 with the declared loopback path
        self.assertIn('FWSSH="--host 127.0.0.1 --port 22 ', text)
        self.assertIn("--management-path loopback", text)
        for line in code.splitlines():
            if re.search(r"\bfx (plan|apply)\b", line):
                self.assertIn("$FWSSH", line, line)
            self.assertNotRegex(line, r"--host (?!127\.0\.0\.1)")
        # recipes name only the disposable zone, the dummy interface and documentation networks
        for m in re.finditer(r'fw_recipe "[^"]+" (\w+) "([^"]+)"', code):
            self.assertIn("zone: $FWZ", m.group(2))
        self.assertIn("FWZ=sintacc; FWIF=sintacc0; FWSRC=198.51.100.0/24; FWRS=192.0.2.0/24; FWRS2=203.0.113.0/24", text)
        self.assertNotIn("--complete-reload", code)
        self.assertNotRegex(code, r"--zone=(public|\$z\b.*--(add|remove|change))")
        # restore only what the section created
        self.assertIn('if [ "$FWRAN" = yes ]; then', text)
        # NetworkManager's client only through the one path the tests replace (hermetic())
        self.assertEqual(code.count("/usr/bin/nmcli"), 1, "FWNMCLI=/usr/bin/nmcli only")
        self.assertNotRegex(code, r"(?<![\w/\"$])nmcli\b(?!=)", "nmcli called by name, not by $FWNMCLI")

    def test_the_new_ids_are_expected(self):
        ids = [l.strip() for l in open(os.path.join(HARNESS, "expected-check-ids.txt")) if l.strip()]
        for i in IDS:
            self.assertIn(i, ids)


PREP_FAKES = {
    "systemctl": r"""#!/usr/bin/env python3
import json, os, sys
p = os.environ["FAKE_SD"]; s = json.load(open(p)); a = sys.argv[1:]
if a[0] == "is-active":
    print("active" if s["active"] else "inactive"); sys.exit(0 if s["active"] else 3)
if a[0] == "is-enabled":
    print("enabled" if s["enabled"] else "disabled"); sys.exit(0 if s["enabled"] else 1)
if a[0] == "enable":
    s["enabled"] = True; s["active"] = s["active"] or "--now" in a
if a[0] == "disable":
    s["enabled"] = False
if a[0] == "stop":
    s["active"] = False
json.dump(s, open(p, "w")); sys.exit(0)
""",
    "firewall-cmd": r"""#!/usr/bin/env python3
import json, os, sys
s = json.load(open(os.environ["FAKE_SD"])); a = sys.argv[1:]
if not s["active"]:
    sys.exit(252)
zones = {"public": {"ssh"}, "internal": set(), "trusted": set()}
if a == ["--state"]:
    # FAKE_FW_LATE=n: the first n answers are those of a firewalld not on D-Bus yet (v1.15.0, AlmaLinux 10)
    cf = os.environ["FAKE_FW_COUNT"]; n = int(open(cf).read()) if os.path.exists(cf) else 0
    open(cf, "w").write(str(n + 1))
    if n < int(os.environ.get("FAKE_FW_LATE", "0")):
        print("Waiting on dbus connection..."); print("not running"); sys.exit(252)
    print(os.environ.get("FAKE_FW_ANSWER", "running"), end=os.environ.get("FAKE_FW_EOL", "\n")); sys.exit(0)
if a == ["--version"]: print("9.9.9"); sys.exit(0)
if a == ["--get-default-zone"]: print("public"); sys.exit(0)
if a[0].startswith("--get-zone-of-interface="):
    z = os.environ.get("FAKE_DEVZONE", "")
    if z: print(z); sys.exit(0)
    print("no zone"); sys.exit(2)
z = a[0].split("=", 1)[1]
if a[1] == "--list-all":
    print(z); print("  target: %s" % ("ACCEPT" if z == "trusted" else "default")); sys.exit(0)
if a[1] == "--query-service=ssh": print("yes" if "ssh" in zones[z] else "no"); sys.exit(0 if "ssh" in zones[z] else 1)
if a[1] == "--query-port=22/tcp": print("no"); sys.exit(1)
sys.exit(99)
""",
    "timeout": r"""#!/bin/sh
# records the bounds and runs the command (the real one would kill it after them)
k=-; if [ "$1" = -k ]; then k=$2; shift 2; fi
echo "k=$k,t=$1" >> "$FAKE_TMO_LOG"; shift; exec "$@"
""",
    "ip": r"""#!/usr/bin/env python3
import sys
if sys.argv[1:5] == ["-o", "route", "show", "default"]: print("default via 192.0.2.1 dev ens4"); sys.exit(0)
sys.exit(0)
""",
    "ssh": r"""#!/usr/bin/env python3
import os, sys
if os.environ.get("FAKE_SSH_FAIL"): sys.exit(255)
print("LOOPBACK_SSH_OK")
""",
}


class FirewalldPrep(unittest.TestCase):
    """The firewalld block of target-prep.sh (BEGIN/END fw-prep) against fakes."""

    def run_prep(self, before, devzone="", ssh_fail=False, late=0, wait=None, answer=None, eol=None, counts=None):
        text = open(os.path.join(HARNESS, "target-prep.sh"), encoding="utf-8").read()
        body = re.search(r"^# BEGIN fw-prep\n(.*?)^# END fw-prep\n", text, re.S | re.M).group(1)
        with tempfile.TemporaryDirectory() as d:
            b = os.path.join(d, "bin"); os.mkdir(b)
            for n, s in PREP_FAKES.items():
                with open(os.path.join(b, n), "w") as f:
                    f.write(s)
                os.chmod(os.path.join(b, n), 0o755)
            sd = os.path.join(d, "sd.json"); json.dump(before, open(sd, "w"))
            prelude = 'set -u\nID_LIKE=rhel; NAME=Rocky\nsudo() { [ "$1" = -u ] && shift 2; "$@"; }\n'
            cf = os.path.join(d, "fw-count"); tl = os.path.join(d, "tmo.log")
            env = dict(os.environ, FAKE_SD=sd, FAKE_DEVZONE=devzone, FAKE_FW_COUNT=cf, FAKE_FW_LATE=str(late),
                       FAKE_TMO_LOG=tl, PATH=b + os.pathsep + os.environ["PATH"])
            env.pop("SINTER_PREP_FW_WAIT", None)
            if wait is not None:
                env["SINTER_PREP_FW_WAIT"] = wait
            if answer is not None:
                env["FAKE_FW_ANSWER"] = answer
            if eol is not None:
                env["FAKE_FW_EOL"] = eol
            if ssh_fail:
                env["FAKE_SSH_FAIL"] = "1"
            p = subprocess.run(["bash", "-c", prelude + body + "\necho PREP_FW_OK\n"], capture_output=True, text=True, env=env, timeout=120)
            if counts is not None:
                counts["state"] = int(open(cf).read()) if os.path.exists(cf) else 0
                counts["bounds"] = open(tl).read().split() if os.path.exists(tl) else []
            return p.returncode, p.stdout + p.stderr, json.load(open(sd))

    def test_a_zone_that_allows_ssh_passes(self):
        rc, log, after = self.run_prep({"active": False, "enabled": False})
        self.assertEqual(rc, 0, log); self.assertIn("PREP_FW_OK", log)
        self.assertEqual(after, {"active": True, "enabled": True})

    def test_the_default_route_zone_decides_and_a_stop_restores_firewalld(self):
        # the default zone allows ssh, but the default-route interface is in a zone that does not
        rc, log, after = self.run_prep({"active": False, "enabled": False}, devzone="internal")
        self.assertEqual(rc, 7, log); self.assertNotIn("PREP_FW_OK", log)
        self.assertIn("allows neither the ssh service nor 22/tcp", log)
        self.assertEqual(after, {"active": False, "enabled": False})
        rc, log, after = self.run_prep({"active": False, "enabled": False}, ssh_fail=True)
        self.assertEqual(rc, 7, log)
        self.assertEqual(after, {"active": False, "enabled": False})

    def test_a_zone_with_target_accept_passes(self):
        # measured in P7-R1: the GCE Rocky Linux images put eth0 in trusted (target ACCEPT, no ssh service)
        rc, log, after = self.run_prep({"active": True, "enabled": True}, devzone="trusted")
        self.assertEqual(rc, 0, log); self.assertIn("target=ACCEPT", log)

    def test_a_firewalld_active_before_is_left_as_it_was(self):
        rc, log, after = self.run_prep({"active": True, "enabled": True}, devzone="internal")
        self.assertEqual(rc, 7, log)
        self.assertEqual(after, {"active": True, "enabled": True})

    # v1.16.0 RC 4: a firewalld that is not on D-Bus yet is asked again, bounded (alma10, RC 3 round 1)
    def test_a_late_firewalld_is_asked_again_and_passes(self):
        c = {}
        rc, log, after = self.run_prep({"active": False, "enabled": False}, late=2, wait="9", counts=c)
        self.assertEqual(rc, 0, log); self.assertIn("PREP_FW_OK", log)
        self.assertEqual(c["state"], 3, log)
        self.assertIn("tries=3", log); self.assertIn("first=[Waiting on dbus connection... not running] last=[running]", log)
        self.assertIn("state=running", log)
        self.assertEqual(after, {"active": True, "enabled": True})
        self.assertTrue(c["bounds"] and set(c["bounds"]) == {"k=5,t=10"}, c)  # every --state call is bounded and then killed

    def test_a_firewalld_that_never_answers_still_stops_and_restores(self):
        c = {}
        t0 = time.monotonic()
        rc, log, after = self.run_prep({"active": False, "enabled": False}, late=10**6, wait="4", counts=c)
        took = time.monotonic() - t0
        self.assertEqual(rc, 7, log); self.assertNotIn("PREP_FW_OK", log)
        self.assertIn("STOP firewalld is not running", log)
        self.assertIn("limit=4s", log); self.assertIn("last=[Waiting on dbus connection... not running]", log)
        self.assertGreaterEqual(c["state"], 2, log); self.assertLessEqual(c["state"], 4, log)
        self.assertLess(took, 30, log)
        self.assertEqual(after, {"active": False, "enabled": False})

    def test_only_the_exact_answer_running_passes(self):
        for answer in ("not running", "running?", "RUNNING", "running x", ""):
            with self.subTest(answer=answer):
                rc, log, after = self.run_prep({"active": False, "enabled": False}, wait="0", answer=answer)
                self.assertEqual(rc, 7, log); self.assertIn("STOP firewalld is not running", log)
                self.assertIn("tries=1 ", log)
                self.assertEqual(after, {"active": False, "enabled": False})
        for answer, eol in (("running", "\r\n"), ("running ", "\n"), ("run\rning", "\n"), ("running\nrunning", "\n")):
            with self.subTest(answer=answer, eol=eol):  # compared unchanged, as before RC 4 (audit NB-2)
                rc, log, _ = self.run_prep({"active": False, "enabled": False}, wait="0", answer=answer, eol=eol)
                self.assertEqual(rc, 7, log); self.assertIn("STOP firewalld is not running", log)
        rc, log, _ = self.run_prep({"active": False, "enabled": False}, wait="0", eol="")
        self.assertEqual(rc, 0, log)  # no line end at all: the command substitution sees exactly running

    def test_the_wait_limit_is_a_bounded_number(self):
        for wait, shown in (("abc", "60"), ("", "60"), ("-5", "60"), ("100000", "300"), ("0", "0"), ("7", "7")):
            with self.subTest(wait=wait):
                rc, log, _ = self.run_prep({"active": False, "enabled": False}, wait=wait)
                self.assertEqual(rc, 0, log); self.assertIn("limit=%ss" % shown, log)
        rc, log, _ = self.run_prep({"active": False, "enabled": False})
        self.assertIn("limit=60s", log)
        rc, log, _ = self.run_prep({"active": False, "enabled": False}, late=1, wait="0")
        self.assertEqual(rc, 7, log)  # no wait at all: the first answer decides, as before RC 4


if __name__ == "__main__":
    unittest.main()
