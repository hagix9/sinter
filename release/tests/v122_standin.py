"""Stand-in host for the v1.22.0 kit sections v122-weak-deps, v122-package-trust,
v122-pkg-lock, v122-side-effect and v122-target-dep (acceptance-target.sh).

One Python program is every command of the host (rpm, dnf, dpkg, apt-get, ...)
and the product itself, over one JSON state file and one directory tree. The
output shapes are those of the V0 / Phase 2-D runs; the product follows the
Phase 2-D-R1 contracts (comparison match/partial, bootstrap of attr). One
defect of the product at a time is chosen with `defect=`. No network, no SSH,
no real package manager; every identifier is synthetic. Not a test module.
"""
import json
import os
import re
import subprocess
import sys
import tempfile
import textwrap

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import test_acceptance_v1160 as t116  # noqa: E402

RELEASE = os.path.dirname(HERE)
HARNESS = os.path.join(RELEASE, "acceptance-harness")
TARGET = os.path.join(HARNESS, "acceptance-target.sh")
TABLE = os.path.join(HARNESS, "applicability.json")
EL = ["rocky9", "rocky10", "rhel9", "rhel10", "alma9", "alma10"]
UBUNTU = ["ubuntu2404", "ubuntu2604"]

WORLD = r'''#!/usr/bin/env python3
import fcntl, json, os, re, signal, sys, time
ME = os.path.basename(sys.argv[0]); A = sys.argv[1:]
R = os.environ["FAKE_ROOT"]; BIN = os.environ["FAKE_BIN"]; ST = os.environ["FAKE_STATE"]
D = os.environ.get("FAKE_DEFECT", ""); V = os.environ.get("FAKE_VARIANT", "")
W = json.load(open(ST)); EL = W["fam"] == "el"
def save(): json.dump(W, open(ST, "w"))
def log():
    with open(os.environ["FAKE_CALLS"], "a") as f: f.write(" ".join([ME] + A) + "\n")
log()
def die(rc, out="", err=""): sys.stdout.write(out); sys.stderr.write(err); sys.exit(rc)
def path(p): return R + p
def text(p):
    try: return open(p).read()
    except OSError: return ""
def put(p, s):
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w") as f: f.write(s)
def inst(n): return [p for p in W["pkgs"] if p[0] == n]
def noepoch(v): return re.sub(r"^\d+:", "", v)
def nevra(p): return "%s-%s.%s" % (p[0], noepoch(p[2]), p[1])
UNITS = {"chrony": "/etc/chrony/chrony.conf", "systemd-timesyncd": "/etc/systemd/timesyncd.conf"}
TOOLS = {"rpm-build": "rpmbuild", "createrepo_c": "createrepo_c"}
def hook_in(n):
    if n == "attr": put(path("/usr/bin/getfattr"), "x"); os.chmod(path("/usr/bin/getfattr"), 0o755)
    if n in UNITS:
        W["units"][n] = ["enabled", "active"]
        if not os.path.exists(path(UNITS[n])): put(path(UNITS[n]), "conf of %s\n" % n)
    if n in TOOLS: put(os.path.join(BIN, TOOLS[n]), text(sys.argv[0])); os.chmod(os.path.join(BIN, TOOLS[n]), 0o755)
def hook_out(n, purge):
    if n == "attr": os.remove(path("/usr/bin/getfattr"))
    if n in UNITS:
        W["units"].pop(n, None)
        if purge and os.path.exists(path(UNITS[n])): os.remove(path(UNITS[n]))
    if n in TOOLS: os.remove(os.path.join(BIN, TOOLS[n]))
def add(p, auto=False):
    W["pkgs"] = [q for q in W["pkgs"] if q[:2] != p[:2]] + [list(p)]
    W["rc"] = [q for q in W["rc"] if q != p[:2]]
    if auto and p[0] not in W["auto"]: W["auto"].append(p[0])
    if not auto and p[0] in W["auto"]: W["auto"].remove(p[0])
    hook_in(p[0])
def drop(p, purge=False):
    W["pkgs"].remove(p); hook_out(p[0], purge)
    if not EL and not purge: W["rc"].append(p[:2])
    if p[0] in W["auto"]: W["auto"].remove(p[0])
def resolve(n, weak=True):
    """-> installs (requested first), weak names, removals; None = no such package"""
    if n not in W["catalog"]: return None
    todo, new, weakn = [(n, False)], [], []
    while todo:
        x, w = todo.pop(0); c = W["catalog"][x]
        if inst(x) or any(q[0] == x for q in new): continue
        new.append([x, c["arch"], c["ver"]])
        if w: weakn.append(x)
        todo += [(d, w) for d in c.get("deps", [])]
        if weak: todo += [(d, True) for d in c.get("weak", [])]
    rem = [p for p in W["pkgs"] if any(p[0] in W["catalog"][q[0]].get("conf", []) or q[0] in W["catalog"].get(p[0], {}).get("conf", []) for q in new)]
    return new, weakn, rem
def do_install(n, weak=True):
    new, _, rem = resolve(n, weak)
    for p in rem: drop(p)
    for q in new: add(q, auto=q[0] != n)
def quiet(): return any('quiet "2"' in text(os.path.join(path("/etc/apt/apt.conf.d"), f)) for f in os.listdir(path("/etc/apt/apt.conf.d")))

# ------------------------------------------------------------------ system
if ME == "uname": die(0, "x86_64\n")
if ME == "pgrep": die(1)
if ME == "getent": die(0 if A[0] == "group" and A[1] in W["groups"] else 2)
if ME == "groupdel":
    if A[0] not in W["groups"]: die(6)
    W["groups"].remove(A[0]); save(); die(0)
if ME == "stat":
    p = A[-1]
    if not os.path.exists(p): die(1)
    die(0, "%o 0 0 %s\n" % (os.stat(p).st_mode & 0o7777, W["labels"].get(p, "system_u:object_r:etc_t:s0")))
if ME == "systemctl":
    u = A[1].replace(".service", ""); s = W["units"].get(u)
    if A[0] == "is-enabled": die(0 if s else 1, (s[0] if s else "not-found") + "\n")
    if A[0] == "is-active": die(0 if s and s[1] == "active" else 3, (s[1] if s else "inactive") + "\n")
    if not s: die(5)
    if A[0] in ("enable", "disable"): s[0] = A[0] + "d"
    if A[0] in ("start", "stop"): s[1] = "active" if A[0] == "start" else "inactive"
    save(); die(0)

# ------------------------------------------------------------------ EL tools
def ini(p):
    d, sec = {}, None
    for l in text(p).splitlines():
        l = l.strip()
        if l.startswith("["): sec = l[1:-1]; d.setdefault(sec, {})
        elif "=" in l and sec and not l.startswith("#"): k, v = l.split("=", 1); d[sec][k.strip().lower()] = v.strip()
    return d
def truth(v): return v.lower() in ("1", "yes", "true", "on")
def repo(rid):
    m = {"gpgcheck": "1", "sslverify": "1", "install_weak_deps": "1"}; m.update(ini(path("/etc/dnf/dnf.conf")).get("main", {}))
    if rid == "main": return m
    for f in sorted(os.listdir(path("/etc/yum.repos.d"))):
        d = ini(os.path.join(path("/etc/yum.repos.d"), f))
        if rid in d: m.update(d[rid]); return m
    return None
if ME == "dnfpy":
    m = repo(A[1]); die(0, ("no-repo" if m is None else str(truth(m[A[2]]))) + "\n")
if ME == "rpm":
    if A[0] == "--eval":
        m = re.search(r"^%_pkgverify_level (\S+)", text(path("/etc/rpm/macros.k2acc")), re.M); die(0, (m.group(1) if m else "digest") + "\n")
    if A[0] == "-qa":
        assert A[1:] == ["--qf", "%{NAME} %{ARCH} %{EPOCHNUM}:%{VERSION}-%{RELEASE}\\n"], A
        die(0, "".join("%s %s %s\n" % (p[0], p[1], p[2] if re.match(r"\d+:", p[2]) else "0:" + p[2]) for p in W["pkgs"]) + "gpg-pubkey (none) 0:1-1\n")
    if A[0] == "-e":
        ops = [a for a in A[1:] if not a.startswith("--")]
        hit = [p for p in W["pkgs"] if nevra(p) in ops or p[0] in ops]
        if len(hit) != len(ops): die(1, "", "error: package not installed\n")
        left = [p for p in W["pkgs"] if p not in hit]
        need = [p[0] for p in left if any(h[0] in W["catalog"].get(p[0], {}).get("deps", []) for h in hit)]
        if need and "--nodeps" not in A: die(1, "", "error: Failed dependencies: needed by %s\n" % need)
        if "--test" in A: die(0)
        for p in hit: drop(p, True)
        save(); die(0)
    die(99)
if ME == "dnf":
    if "repoquery" in A: die(0, "attr-%s.%s\n" % (noepoch(W["catalog"]["attr"]["ver"]), W["catalog"]["attr"]["arch"]))
    assert "install" in A, A
    names = [a for a in A[A.index("install") + 1:] if not a.startswith("-")]
    weak = "--setopt=install_weak_deps=False" not in A
    if "--enablerepo=k2acclab" in A:
        assert "--disablerepo=*" in A
        r = repo("k2acclab"); g = truth(r["gpgcheck"]) if r else True
        if "--setopt=k2acclab.gpgcheck=1" in A: g = True
        if r is None or not truth(r["enabled"]) or not os.path.exists(path("/var/tmp/k2acc/rpmrepo/repodata")): die(1, "", "Error: Unknown repo\n")
        if g: die(1, "", "Package k2acc-dummy-1-1.noarch.rpm is not signed\nError: GPG check FAILED\n")
        add(["k2acc-dummy", "noarch", "1-1"]); save(); die(0)
    if "--assumeno" in A:
        new, wk = [], []
        for n in names:
            r = resolve(n, weak)
            if r is None: die(1, "", "No match for argument: %s\nError: Unable to find a match: %s\n" % (n, n))
            new += [q for q in r[0] if q not in new]; wk += r[1]
        row = lambda q: " %-20s %-10s %-22s %-10s %s\n" % (q[0], q[1], q[2], "appstream", "10 k")
        o = "Dependencies resolved.\n=====\n Package   Architecture   Version   Repository   Size\n=====\nInstalling:\n" + "".join(row(q) for q in new if q[0] in names)
        dep = [q for q in new if q[0] not in names and q[0] not in wk]
        if dep: o += "Installing dependencies:\n" + "".join(map(row, dep))
        if wk: o += "Installing weak dependencies:\n" + "".join(row(q) for q in new if q[0] in wk)
        if V == "tools-upgrade" and "rpm-build" in names: o += "Upgrading:\n" + row(["rpm", "x86_64", "4.16.1.3-40.el9"])
        die(1, o + "\nTransaction Summary\n=====\nInstall  %d Packages\n\nOperation aborted.\n" % len(new))
    assert "-y" in A
    for n in names:
        k = [c for c in W["catalog"] if n == c or n == nevra([c, W["catalog"][c]["arch"], W["catalog"][c]["ver"]])]
        if not k: die(1, "", "Error: Unable to find a match\n")
        do_install(k[0], weak)
    save(); die(0)
if ME == "rpmbuild":
    top = [a for a in A if a.startswith("_topdir ")][0].split(" ", 1)[1]; put(top + "/RPMS/noarch/k2acc-dummy-1-1.noarch.rpm", "rpm"); die(0)
if ME == "createrepo_c": put(A[-1] + "/repodata/repomd.xml", "x"); die(0)

# ------------------------------------------------------------------ APT tools
def aptsim(names, rec=True):
    new, rem = [], []
    for n in names:
        r = resolve(n, rec)
        if r is None: return None
        new += [q for q in r[0] if q not in new]; rem += [p for p in r[2] if p not in rem]
    for q in new:
        if any(q[0] in W["catalog"][o[0]].get("conf", []) for o in new): return "conflict"
    return new, rem
def trailing(): return bool(inst("ubuntu-minimal"))   # apt 3 names the package a removal breaks for the moment
def aptconf():
    d = {}
    for f in sorted(os.listdir(path("/etc/apt/apt.conf.d"))):
        for k, v in re.findall(r'^(\S+) "([^"]*)";', text(os.path.join(path("/etc/apt/apt.conf.d"), f)), re.M): d[k.lower()] = v
    return d
def trusted(f):
    t = text(f)
    if not t: return None
    return bool(re.search(r"\[[^]]*trusted=yes", t) or re.search(r"^Trusted: yes", t, re.M))
if ME == "aptpy":
    v = set(str(trusted(path("/etc/apt/sources.list.d/" + f))) for f in ("k2acc.list", "k2acc.sources") if os.path.exists(path("/etc/apt/sources.list.d/" + f)))
    die(0, (",".join(sorted(v)) or "none") + "\n")
if ME == "apt-config":
    k = A[2].rsplit("/", 1)[0].lower(); v = aptconf().get(k, "false" if "insecure" in k else None)
    die(0, "" if v is None else "V='%s'\n" % v)
if ME == "apt-cache": die(0, " %s | %s | http://archive.example/ubuntu noble/main amd64 Packages\n" % (A[1], W["catalog"][A[1]]["ver"]) if A[1] in W["catalog"] else "")
if ME == "apt-mark":
    if A[0] == "showauto": die(0, "".join(a + "\n" for a in W["auto"]))
    if A[1] not in W["auto"]: W["auto"].append(A[1])
    save(); die(0)
if ME == "dpkg-query":
    f = [a for a in A if a.startswith("-f=")][0][3:].replace("\\n", "\n"); o = ""
    for st, ps in (("install ok installed", W["pkgs"]), ("deinstall ok config-files", [r + [""] for r in W["rc"]])):
        for p in ps: o += f.replace("${Status}", st).replace("${Package}", p[0]).replace("${Architecture}", p[1]).replace("${Version}", p[2])
    die(0, o)
if ME == "dpkg":
    if "--audit" in A: die(0, "")
    purge = "--purge" in A; ops = A[A.index("--") + 1:]
    hit = [p for p in W["pkgs"] if p[0] in ops]; left = [p for p in W["pkgs"] if p not in hit]
    need = [p[0] for p in left if any(h[0] in W["catalog"].get(p[0], {}).get("deps", []) for h in hit)]
    if need and "--force-depends" not in A: die(1, "", "dpkg: dependency problems prevent removal\n")
    for p in hit: drop(p, purge)
    if purge:
        for r in [r for r in W["rc"] if r[0] in ops]: W["rc"].remove(r); [os.remove(path(UNITS[r[0]])) for _ in [0] if r[0] in UNITS and os.path.exists(path(UNITS[r[0]]))]
    save(); die(0)
if ME == "apt-get":
    if "update" in A:
        src = [a for a in A if a.startswith("Dir::Etc::sourcelist=")][0].split("=", 1)[1]; assert "Dir::Etc::sourceparts=-" in A
        if trusted(src) or aptconf().get("acquire::allowinsecurerepositories", "").lower() == "true": put(path("/var/lib/apt/lists/_var_tmp_k2acc_aptrepo_Packages"), "x"); die(0)
        die(100, "", "E: The repository 'file:/k2acc/aptrepo ./ Release' does not have a Release file.\n")
    rec = "APT::Install-Recommends=false" not in A and "--no-install-recommends" not in A
    names = [a for a in A[A.index("install") + 1:] if not a.startswith("-")]
    if "-s" in A:
        r = aptsim(names, rec)
        if r is None or r == "conflict": die(100, "", "E: Unable to correct problems, you have held broken packages.\n")
        new, rem = r; o = "NOTE: This is only a simulation!\nReading package lists...\n"
        if not quiet(): o += "%s%d newly installed, %d to remove and 0 not upgraded.\n" % ("0 upgraded, ", len(new), len(rem))
        o += "".join("Remv %s [%s]%s\n" % (p[0], p[2], " [ubuntu-minimal:amd64 ]" if trailing() else "") for p in rem) + "".join("Inst %s (%s Ubuntu:24.04/noble [%s])\n" % (q[0], q[2], q[1]) for q in new)
        die(0, o + "".join("Conf %s (%s Ubuntu:24.04/noble [%s])\n" % (q[0], q[2], q[1]) for q in new))
    assert "-y" in A
    for n in names:
        b, _, v = n.partition("="); b = b.split(":")[0]
        if b not in W["catalog"] or v and v != W["catalog"][b]["ver"]: die(100, "", "E: Version '%s' for '%s' was not found\n" % (v, b))
        do_install(b, rec)
    save(); die(0)

# ------------------------------------------------------------------ the product
assert ME == "sinter", ME
CMD = A[0]
if CMD == "approve":
    if A[1:3] != ["--mode", "strict"]: die(2, "", "the default mode asks no digits\n")
    q = json.load(open(A[3])); dg = q["content_digest"]
    sys.stdout.write("content digest: %s\nType the first 16 hex digits of the content digest to approve: " % dg); sys.stdout.flush()
    if sys.stdin.readline().strip() != dg[:16]: die(1, "not approved\n")
    put(os.environ["XDG_STATE_HOME"] + "/" + "a" * 32, json.dumps(q)); die(0, "approved: %s\n" % ("a" * 32))
def opt(n):
    for i, a in enumerate(A):
        if a == n: return A[i + 1]
        if a.startswith(n + "="): return a.split("=", 1)[1]
JS = opt("--format") == "json"; RISK = opt("--accept-risk") == "package-trust"; SSH = opt("--host")
CLI = opt("--install-weak-deps"); CLI = None if CLI is None else CLI == "true"
if CMD in ("validate", "audit") and CLI is not None and D != "cli-ignored":
    die(2, "", "sinter: --install-weak-deps is for plan and apply; %s installs nothing, so it is refused rather than ignored\n" % CMD)
def unq(v):
    v = v.strip()
    return json.loads(v) if v.startswith('"') else True if v == "true" else False if v == "false" else v
RES = []
for b in re.split(r"(?m)^  - id: ", open(A[1]).read())[1:]:
    r = {"id": b.split("\n", 1)[0], "type": re.search(r"^    type: (\S+)", b, re.M).group(1), "risk": "accept_risk: [package-trust]" in b, "with": {}}
    for l in b.split("    with:\n", 1)[1].splitlines():
        m = re.match(r"^      (\w+): (.+)$", l)
        if m: r["with"][m.group(1)] = unq(m.group(2))
        m = re.match(r"^        - \{ section: (\S+), key: (\S+), (value|state): (.+) \}$", l)
        if m: r["with"]["setting"] = [m.group(1), m.group(2), None if m.group(3) == "state" else unq(m.group(4))]
    RES.append(r)
if CMD == "validate": die(0)
GF = path("/usr/bin/getfattr"); NEEDS = ("file", "file_merge", "ini_file", "dnf_repository")
notices, nerr, affected = [], "", [r["id"] for r in RES if r["type"] in NEEDS]
boot = [r["id"] for r in RES if r["type"] == "package" and r["with"]["name"] == "attr"]
if affected and not os.path.exists(GF):
    who = "SSH target %s (hostname vm)" % SSH if SSH else "the local target (hostname vm)"
    where = "on the managed host, not on the controller that runs sinter" if SSH and D != "ssh-no-host" else "on this host"
    if D == "notice-first-only": affected = affected[:1]
    first = boot[0] if boot and CMD != "audit" else None
    t = "%s has no /usr/bin/getfattr (package 'attr'): Sinter cannot inspect access metadata there, so it %s: %d resource(s): %s%s" % (
        who, "cannot check what needs it yet. Deferred to apply" if first else "refuses what needs it before that changes anything", len(affected), ", ".join(affected),
        ", because package resource %s is to install the 'attr' package earlier in this run." % first if first else ". Install the package %s: x install attr." % where)
    notices = [{"kind": "missing_tool", "tool": "/usr/bin/getfattr", "package": "attr", "install": "x install attr", "target": {"connection": "ssh" if SSH else "local", "hostname": "vm"}, "resources": affected, "features": [], "text": t,
        "installed_by": {"resource": first, "certain": True} if first else None, "deferred_resources": affected if first else [],
        "redetected": {"after": first, "found": D != "bootstrap-not-redetected"} if first and CMD == "apply" else None}]
    if D == "no-notice" or (D == "audit-no-notice" and CMD == "audit"): notices = []
    n = 0 if not notices else len(affected) if D == "notice-per-resource" else 1
    nerr = ("sinter: note: " + t + "\n") * n; sys.stderr.write(nerr)
if D == "always-notice" and not affected: sys.stderr.write("sinter: note: x has no /usr/bin/getfattr (package 'attr')\n")
if "--require-target-tools" in A:
    if D == "no-flag": die(2, "", "error: unexpected argument '--require-target-tools' found\n")
    if CMD != "apply" and D != "flag-on-plan": die(2, "", "error: --require-target-tools belongs to apply\n")
    if affected and not os.path.exists(GF) and (not boot or D == "flag-ignores-bootstrap") and D != "flag-late":
        die(5 if D == "flag-exit-5" else 3, "", "sinter: --require-target-tools: the local target (hostname vm) has no /usr/bin/getfattr (package 'attr'), which this run needs for %d resource(s): %s; nothing was changed\n" % (len(affected), ", ".join(affected)))
OUT = {"resources": [], "target_notices": notices, "allowances": []}; TXT = ["== Sinter %s ==" % CMD.upper()]; RC = 0
def rep(r, change, status="ok", **kw): OUT["resources"].append(dict({"id": r["id"], "change": change, "status": status}, **kw))
def finish(err=""):
    if OUT["resources"] and "ERR" not in OUT: sys.stdout.write(json.dumps(OUT) if JS else "\n".join(TXT) + "\n")
    die(RC, "", err)

# ---- package side effects (contract C1)
def E(k, n, a=None, f=None, t=None): return {"kind": k, "name": n, "arch": a, "from": f, "to": t}
def sidej(src, req, es):
    j = {"status": "determined", "source": src, "requested_installed": D != "requested-missing", "counts": {}}
    c = W["catalog"][req]
    if D != "requested-unnamed": j["requested_package"] = {"name": req, "arch": c["arch"], "to": "9.9-9" if D == "requested-wrong-version" else c["ver"]}
    for k, f in (("install", "installs"), ("remove", "removals"), ("change", "version_changes")):
        j[f] = [{x: e[x] for x in ("name", "arch", "from", "to") if e[x]} for e in es if e["kind"] == k]; j["counts"][f] = len(j[f])
    return j
def preview(n, stage, rec):
    if EL and stage == "plan":
        return sidej("dnf_resolution", n, []) if D == "dnf-plan-empty" else {"status": "not_determined", "reason": "dnf resolves the transaction only at apply"}
    if not EL and quiet(): return sidej("apt_simulation", n, []) if D == "quiet-as-none" else {"status": "not_determined", "reason": "the apt simulation output was not complete or not recognized"}
    new, _, rem = resolve(n, rec)
    es = [E("install", q[0], q[1], None, q[2]) for q in new if q[0] != n] + [E("remove", p[0], p[1] if EL or V == "arch-from-inventory" else None, p[2]) for p in rem]
    if D == "trailing-bracket" and rem and trailing(): return {"status": "not_determined", "reason": "the apt simulation output was not complete or not recognized"}
    if D == "hide-removal": es = [e for e in es if e["kind"] != "remove"]
    if D == "wrong-version": es = [dict(e, to="9.9-9") if e["to"] else dict(e, **{"from": "9.9-9"}) for e in es]
    if D == "wrong-removal-arch": es = [dict(e, arch="s390x") if e["kind"] == "remove" else e for e in es]
    if D == "field-dropped": es = [dict(e, to=None) for e in es]
    return sidej("dnf_table" if D == "dnf-source" and EL else "dnf_resolution" if EL else "apt_simulation", n, es)
def flat(s): return [E(k, x["name"], x.get("arch"), x.get("from"), x.get("to")) for k, f in (("install", "installs"), ("remove", "removals"), ("change", "version_changes")) for x in s[f]]
def compare(p, a):
    if p["status"] != "determined": return {"result": "match" if D == "quiet-match" else "unknown"}
    pf, af = flat(p), flat(a); key = lambda e: (e["kind"], e["name"])
    if sorted(map(key, pf)) != sorted(map(key, af)): return {"result": "differs", "only_in_preview": [], "only_in_actual": []}
    nc = []
    for e in pf:
        m = [x for x in ("arch",) + (("from",) if e["kind"] != "install" else ()) + (("to",) if e["kind"] != "remove" else ()) if not e[x]]
        if m: nc.append({"kind": e["kind"], "name": e["name"], "arch": "s390x" if D == "partial-wrong-arch" else [x["arch"] for x in af if key(x) == key(e)][0], "fields": m})
    if D == "partial-always": nc = nc or [{"kind": "install", "name": A[1] and p["installs"][0]["name"], "arch": "x86_64", "fields": ["to"]}] if p["installs"] else nc
    if not nc or D == "overclaim-match": return {"result": "match"}
    return {"result": "partial", "not_compared": [] if D == "partial-unlisted" else nc}

def package(r):
    global RC
    w = r["with"]; n = w["name"]; have = bool(inst(n)); x = {}
    iwd, irec = w.get("install_weak_deps"), w.get("install_recommends")
    eff = CLI if CLI is not None and D != "cli-not-applied" else iwd
    if not EL and iwd is not None and D != "iwd-accepted-on-apt":
        RC = 2; OUT["ERR"] = 1; finish("sinter: %s: install_weak_deps is a DNF option and this target uses APT, use install_recommends; nothing was changed\n" % r["id"])
    if eff is not None and EL:
        x["install_weak_deps"] = {"effective": eff, "source": "command_line" if CLI is not None else "recipe", "status": "nothing_to_install" if have else "applies"}
        if iwd is not None: x["install_weak_deps"]["recipe"] = iwd
        TXT.append("    install_weak_deps: %s (%s)" % (str(eff).lower(), "recipe" if CLI is None else "--install-weak-deps, overrides the recipe's %s" % str(iwd).lower()))
    if CLI is not None and not EL: x["install_weak_deps"] = {"effective": None, "source": "command_line", "status": "not_applied_apt_target"}
    if irec is not None: x["install_recommends"] = {"effective": irec, "recipe": irec, "source": "recipe", "status": "nothing_to_install" if have else "applies"}
    if CLI is not None: OUT["install_weak_deps"] = {"command_line": CLI, "applied_to": [r["id"]] if EL and not have else [], "nothing_to_install": [r["id"]] if EL and have else [], "not_applied": [] if EL else [{"id": r["id"], "reason": "apt_target"}]}
    if CMD == "audit": rep(r, "none", "compliant" if have else "drift"); RC = RC or (0 if have else 7); return True
    if have:
        if D == "override-removes" and EL and CLI is False:
            for p in [p for p in W["pkgs"] if p[0] in W["catalog"][n].get("weak", [])]: drop(p)
        if D == "reapply-section": x["package_side_effects"] = {"requested": n, "stage": "apply", "preview": sidej("apt_simulation", n, []), "actual": sidej("package_inventory", n, []), "comparison": {"result": "match"}}
        rep(r, "none", **x); return True
    rec = True if D == "weak-ignored" else (eff if EL else irec) in (None, True)
    pv = preview(n, "plan" if CMD == "plan" else "apply", rec); se = {"requested": n, "stage": CMD if D != "stage-plan" else "plan", "preview": dict(pv, moment="plan" if CMD == "plan" or D == "moment-plan" else "before_change")}
    if CMD == "plan":
        if D == "plan-installs": do_install(n, rec)
        TXT.append("package side effects (%s, apt-get -s simulation): x" % ("plan preview" if D != "plan-unlabelled" else "preview"))
        if pv["status"] == "determined": TXT.extend("  %s %s %s" % (e["kind"], e["name"], e["to"] or e["from"]) for e in flat(pv))
        if D == "plan-has-actual": se["actual"] = pv
        rep(r, "changed", package_side_effects=se, **x); return True
    # the package manager's lock
    to = float(w.get("timeout_seconds", 1800)) * float(os.environ["FAKE_TSCALE"])
    if EL:
        lk = path("/var/lib/dnf/rpmdb_lock.pid"); t0 = time.time()
        while os.path.exists(lk) and D != "no-wait":
            try: os.kill(int(text(lk) or 0), 0)
            except (OSError, ValueError): break
            if time.time() - t0 < 0.1: put(path("/var/log/dnf.log"), text(path("/var/log/dnf.log")) + "x\n" if V == "no-wait-line" else text(path("/var/log/dnf.log")) + "DDEBUG Waiting for process with pid %s to finish.\n" % text(lk))
            if time.time() - t0 > to:
                if D == "timeout-success": rep(r, "changed", verification="verified", **x); return True
                rep(r, "possible", "indeterminate", verification="unknown", **x); RC = 6; return False
            time.sleep(0.1)
    else:
        lk = path("/var/lib/dpkg/lock-frontend"); fd = os.open(lk, os.O_RDWR | os.O_CREAT, 0o640)
        try: fcntl.lockf(fd, fcntl.LOCK_EX | (0 if V == "apt-waits" else fcntl.LOCK_NB)); fcntl.lockf(fd, fcntl.LOCK_UN)
        except OSError:
            if D == "lock-success": rep(r, "changed", **x); return True
            rep(r, "possible", "failed", reason="apt-get failed" if D == "lock-no-reason" else "E: Could not get lock /var/lib/dpkg/lock-frontend. It is held by process 1", **x); RC = 5; return False
    b = [list(p) for p in W["pkgs"]]
    if D != "claims-install": do_install(n, rec)
    if D == "extra-install": add(["surprise", "amd64", "1"])
    key = {(p[0], p[1]): p[2] for p in b}; now = {(p[0], p[1]): p[2] for p in W["pkgs"]}
    es = [E("remove", k[0], k[1], v) for k, v in key.items() if k not in now] + [E("install", k[0], k[1], None, v) for k, v in now.items() if k not in key and k[0] != n and k[0] != "surprise"]
    if D == "actual-wrong-arch": es = [dict(e, arch="s390x") for e in es]
    if D == "actual-hides-removal": es = [e for e in es if e["kind"] != "remove"]
    ac = sidej("package_inventory", n, es); se["actual"] = dict(ac, moment="after_change"); se["comparison"] = compare(pv, ac)
    TXT.append("package side effects (%s, apt-get -s simulation): x" % ("plan preview" if D == "text-says-plan" else "predicted by apply right before the change"))
    TXT.append("package side effects (actual, installed-package list before and after): x"); TXT.extend("  %s %s %s" % (e["kind"], e["name"], e["to"] or e["from"]) for e in es)
    if D == "text-match-the-plan": TXT.append("package side effects: the actual changes match the plan")
    if D == "kill" : save(); os.kill(os.getppid(), signal.SIGTERM)
    rep(r, "changed", package_side_effects=se, **x); return True

# ---- files and the package-trust rule
OFF = re.compile(r"^\s*(gpgcheck|sslverify)\s*=\s*(0|no|false|off)\s*$", re.I | re.M)
def weakens(p, old, new):
    if p.endswith("dnf.conf") and ("[main]" in old and "[main]" not in new or re.search(r"^gpgcheck", old, re.M) and not re.search(r"^gpgcheck", new, re.M)): return True
    if p.endswith((".repo", "dnf.conf")): return bool(OFF.search(new)) and not OFF.search(old)
    if "/rpm/macros" in p:
        lv = {"none": 0, "digest": 1, "signature": 2}; g = lambda t: lv[(re.search(r"level (\S+)", t) or [0, "digest"])[1]]
        return g(new) < g(old)
    return bool(re.search(r"trusted=yes|^Trusted: yes|AllowInsecureRepositories \"true\"|AllowUnauthenticated \"true\"", new, re.M))
def desired(r):
    w = r["with"]
    if r["type"] == "dnf_repository": return w["file"], "[%s]\nname=x\nbaseurl=%s\nenabled=%d\ngpgcheck=%d\n" % (w["name"], w["baseurl"], w["enabled"], w["gpgcheck"])
    p = w["path"]; old = text(p)
    if r["type"] == "file": return p, None if w.get("state") == "absent" else w["content"]
    if r["type"] == "file_merge": return p, old if w["line"] in old.splitlines() else old + w["line"] + "\n"
    s, k, v = w["setting"]; ls = [l for l in old.splitlines() if not re.match(r"^%s\s*=" % k, l)] if v is None or not re.search(r"^%s=%s$" % (k, re.escape(v)), old, re.M) else old.splitlines()
    if v is not None and "%s=%s" % (k, v) not in ls: ls.append("%s=%s" % (k, v))
    return p, "\n".join(ls) + "\n"
def filelike(r, i):
    global RC
    if not os.path.exists(GF) and D != "writes-anyway":
        earlier = [x["id"] for x in RES[:i] if x["id"] in boot]
        why = "%s: this is a missing program on the target, not an unsafe path: the target has no /usr/bin/getfattr" % r["id"]
        if D == "unsafe-path-words": why = "%s: refusing unsafe path /" % r["id"]
        if CMD == "audit":
            st = "compliant" if D == "audit-compliant" else "error"; rep(r, "none", st, reason=why); RC = 6 if st == "error" else RC; return True
        if CMD == "plan" and earlier and D != "bootstrap-refused":
            rep(r, "none", unknown=True, execution="not_run", reason="parent path check deferred to apply" + ("" if D == "bootstrap-unnamed" else ": package resource %s is to install the 'attr' package" % earlier[0])); return True
        RC = 4 if CMD == "plan" else 5
        if CMD == "plan": OUT["ERR"] = 1; finish("sinter: %s (plan: would refuse this change at apply)\n" % why)
        rep(r, "none", "failed", reason=why); return False
    p, new = desired(r); old = text(p) if os.path.exists(p) else None
    if CMD == "audit": ok = old == new; rep(r, "none", "compliant" if ok else "drift"); RC = RC or (0 if ok else 7); return True
    if old == new: rep(r, "changed" if D == "file-reapply" else "none"); return True
    if new is not None and weakens(p, old or "", new) and D != "trust-off":
        half = None if D == "one-half" and (r["risk"] or RISK) else "this run does not enable it: run with --accept-risk package-trust" if r["risk"] and not RISK else "this resource does not declare it: declare accept_risk: [package-trust]" if RISK and not r["risk"] else "Declare both" if not RISK else None
        if half:
            if D == "refused-but-writes": put(p, new)
            RC = 4 if CMD == "plan" else 5; OUT["ERR"] = 1
            finish("sinter: %s: %s would switch checking off %s. %s%s\n" % (r["id"], p, "" if D == "no-rule-name" else "(rule package-trust)", half, " (plan: Sinter's package trust check would refuse this change at apply)" if CMD == "plan" else ""))
        if D != "allowance-unlisted": OUT["allowances"].append({"rule": "package-trust", "resource": r["id"], "reason": "x"})
    elif D == "allowance-always": OUT["allowances"].append({"rule": "package-trust", "resource": r["id"]})
    if CMD == "apply" or D == "plan-writes":
        if new is None: os.remove(p)
        elif D != "not-written": put(p, new)
        if D == "label-lost": W["labels"][p] = "unlabeled"
    rep(r, "changed"); return True

# ---- approvals
if opt("--approval-request"):
    c = {"install_weak_deps": {"command_line": CLI}} if D != "approval-unbound" else {}
    put(opt("--approval-request") + "/x.request.json", json.dumps({"content": c, "content_digest": "ab" * 32}))
if opt("--approval"):
    q = json.loads(text(os.environ["XDG_STATE_HOME"] + "/" + opt("--approval")))
    if D not in ("approval-unbound", "approval-not-compared") and q["content"]["install_weak_deps"]["command_line"] != CLI:
        die(5, "", "sinter: host localhost: the re-observed plan differs from the approved plan (approval x); nothing was changed\n")
go = True
for i, r in enumerate(RES):
    if not go: rep(r, "none", "not_run"); continue
    if r["type"] == "group":
        g = r["with"]["name"]; have = g in W["groups"]
        if D == "group-blocked" and not os.path.exists(GF): rep(r, "none", "failed"); RC = 5; go = False; continue
        if CMD == "apply" and not have: W["groups"].append(g)
        rep(r, "none" if have else "changed")
    elif r["type"] == "package": go = package(r)
    else: go = filelike(r, i)
    if D == "bootstrap-not-redetected" and r["id"] in boot and CMD == "apply" and OUT["resources"][-1]["change"] == "changed":
        rep(RES[i + 1], "none", "failed", reason="getfattr"); RC = 5; break
save(); finish()
'''

COMMANDS = ("sinter", "rpm", "dnf", "dnfpy", "aptpy", "apt-get", "apt-cache", "apt-config", "apt-mark", "dpkg", "dpkg-query",
            "systemctl", "getent", "groupdel", "pgrep", "stat", "uname")


def c(ver, arch="x86_64", **kw):
    return dict(kw, ver=ver, arch=arch)


def el_world():
    cat = {"attr": c("2.5.1-3.el9"), "bash": c("5.1.8-9.el9"), "glibc": c("2.34-100.el9"),
           "httpd": c("2.4.62-4.el9", deps=["httpd-tools", "mailcap"], weak=["mod_http2", "mod_lua"]),
           "httpd-tools": c("2.4.62-4.el9", deps=["apr", "apr-util"]), "apr": c("1.7.0-12.el9"),
           "apr-util": c("1.6.1-23.el9", weak=["apr-util-bdb"]), "apr-util-bdb": c("1.6.1-23.el9"),
           "mailcap": c("2.1.49-5.el9", "noarch"), "mod_http2": c("2.0.26-4.el9"), "mod_lua": c("2.4.62-4.el9"),
           "rpm-build": c("4.16.1.3-37.el9", deps=["patch"]), "patch": c("2.7.6-16.el9"), "createrepo_c": c("0.20.1-2.el9"),
           "nmap": c("3:7.92-3.el9", deps=["nmap-ncat", "libssh2"]), "nmap-ncat": c("3:7.92-3.el9", deps=["libpcap"]), "libpcap": c("14:1.10.0-4.el9"), "libssh2": c("1.11.0-1.el9"),
           "tree": c("1.8.0-10.el9"), "dbus": c("1:1.12.20-8.el9"), "needs-attr": c("1.0-1.el9", deps=["attr"])}
    inst = [[n, cat[n]["arch"], cat[n]["ver"]] for n in ("attr", "bash", "glibc", "dbus", "needs-attr")]   # as measured: rpm refuses to erase attr alone
    return {"fam": "el", "pkgs": inst, "rc": [], "auto": [], "units": {}, "groups": ["root"], "labels": {}, "catalog": cat}


def ub_world(label="ubuntu2404"):
    a = "amd64"
    cat = {"attr": c("1:2.5.2-1build1", a), "bash": c("5.2.21-2ubuntu4", a), "chrony": c("4.5-1ubuntu4.2", a, conf=["systemd-timesyncd"], deps=["tzdata-legacy"]),
           "systemd-timesyncd": c("255.4-1ubuntu8.19", a, conf=["chrony"]), "tzdata-legacy": c("2026f-0ubuntu0.24.04.1", "all"),
           "aspell": c("0.60.8.1-1build1", a, deps=["libaspell15"], weak=["aspell-en"]), "libaspell15": c("0.60.8.1-1build1", a), "aspell-en": c("2020.12.07-0-1", "all"),
           "apache2-utils": c("2.4.58-1ubuntu8.8", a, deps=["libapr1t64"]), "libapr1t64": c("1.7.2-3.1ubuntu0.1", a), "tree": c("2.1.1-2ubuntu3", a),
           "libcurl4-gnutls-dev": c("8.5.0-2ubuntu10.6", a, conf=["libcurl4-openssl-dev"]), "libcurl4-openssl-dev": c("8.5.0-2ubuntu10.6", a, conf=["libcurl4-gnutls-dev"])}
    cat.update({"nmap": c("7.94+git20230807.3008e1b2d+dfsg-3build2", a, deps=["liblinear4", "liblua5.4-0", "nmap-common"]), "liblinear4": c("2.3.0+dfsg-5build1", a, deps=["libblas3"]),
                "libblas3": c("3.12.0-3build1.1", a), "liblua5.4-0": c("5.4.6-3build2", a), "nmap-common": c("7.94+git20230807.3008e1b2d+dfsg-3build2", "all")})
    have = ("attr", "bash", "chrony", "tzdata-legacy")
    if label == "ubuntu2604":   # as measured: apt 3.2.2 prints `Remv chrony [4.8-2ubuntu1] [ubuntu-minimal:amd64 ]`
        cat["chrony"]["ver"] = "4.8-2ubuntu1"; cat["ubuntu-minimal"] = c("1.560", a); have += ("ubuntu-minimal",)
    return {"fam": "ub", "pkgs": [[n, cat[n]["arch"], cat[n]["ver"]] for n in have], "auto": ["tzdata-legacy"],
            # 24.04: target-prep.sh installed chrony, which left timesyncd's configuration behind; 26.04 ships chrony
            "rc": [["systemd-timesyncd", a]] if label == "ubuntu2404" else [], "units": {"chrony": ["enabled", "active"]},
            "groups": ["root"], "labels": {}, "catalog": cat}


def part(name):
    m = re.search(r"^# BEGIN %s\n(.*?)^# END %s\n" % (name, name), open(TARGET, encoding="utf-8").read(), re.S | re.M)
    assert m, name
    return m.group(1)


def snapshot(root):
    out = {}
    for d, _, fs in os.walk(root):
        for f in fs:
            p = os.path.join(d, f)
            out[os.path.relpath(p, root)] = (open(p, "rb").read(), os.stat(p).st_mode)
    return out


class Run:
    pass


def run(section, label, defect="", variant="", world=None, table=TABLE, skip=(), holds="4 60 1", rc=0):
    """One section on the stand-in host -> the check lines, the output, the calls and the state before and after."""
    w = json.loads(json.dumps(world or (ub_world(label) if label in UBUNTU else el_world())))
    with tempfile.TemporaryDirectory(prefix="k2-") as d:
        d = os.path.realpath(d); b, root, s = (os.path.join(d, x) for x in ("bin", "root", "x"))
        for x in (b, s):
            os.mkdir(x)
        for n in COMMANDS:
            with open(os.path.join(b, n), "w") as f:
                f.write(WORLD)
            os.chmod(os.path.join(b, n), 0o755)
        with open(os.path.join(b, "sudo"), "w") as f:
            f.write('#!/bin/sh\nexec "$@"\n')
        os.chmod(os.path.join(b, "sudo"), 0o755)
        files = {"/usr/bin/getfattr": "x", "/opt/sinter-acceptance/state/.keep": ""}
        if w["fam"] == "el":
            files.update({"/etc/dnf/dnf.conf": "[main]\ngpgcheck=1\ninstallonly_limit=3\n", "/etc/yum.repos.d/base.repo": "[baseos]\nname=b\ngpgcheck=1\n",
                          "/var/log/dnf.log": "old line\n", "/var/lib/dnf/.keep": "", "/etc/rpm/.keep": ""})
        else:
            files.update({"/etc/apt/apt.conf.d/01keep": 'Keep "x";\n', "/etc/apt/sources.list.d/.keep": "", "/var/lib/dpkg/lock-frontend": "",
                          "/var/lib/apt/lists/keep": "x", "/etc/systemd/timesyncd.conf": "conf of systemd-timesyncd\n"})
            if any(p[0] == "chrony" for p in w["pkgs"]):
                files["/etc/chrony/chrony.conf"] = "conf of chrony\n"
            if not any(r[0] == "systemd-timesyncd" for r in w["rc"] + w["pkgs"]):
                del files["/etc/systemd/timesyncd.conf"]
        for p, t in files.items():
            os.makedirs(os.path.dirname(root + p), exist_ok=True)
            with open(root + p, "w") as f:
                f.write(t)
        os.makedirs(root + "/var/tmp"); os.chmod(root + "/usr/bin/getfattr", 0o755)
        osr = os.path.join(d, "os-release"); state = os.path.join(d, "state.json"); calls = os.path.join(d, "calls.log")
        with open(osr, "w") as f:
            f.write(t116.OS_RELEASE[label])
        with open(state, "w") as f:
            json.dump(w, f)
        open(calls, "w").close()
        prelude = textwrap.dedent(f"""\
            set -u
            check() {{ echo "== check $1 $2"; echo "   $3"; }}
            skip() {{ echo "== check $1 SKIP"; echo "   $2"; }}
            not_applicable() {{ echo "== check $1 NOT_APPLICABLE $2"; echo "   $3"; }}
            timeout() {{ shift 3; "$@"; }}
            EXE="{b}/sinter"; S="{s}"; LABEL={label}
            acc_run() {{ case " {' '.join(skip)} " in *" $1 "*) return 1 ;; esac; return 0; }}
            """) + t116.na_allowed_source(table)
        body = part("v122-kita-common") + part(section)
        for name, value in (("K2OSR=/etc/os-release", "K2OSR='%s'" % osr), ('K2R=""', "K2R='%s'" % root), ('K2HOLDS="60 200 40"', "K2HOLDS='%s'" % holds),
                            ("K2DNFPY=/usr/libexec/platform-python", "K2DNFPY='%s/dnfpy'" % b), ("K2APTPY=python3", "K2APTPY='%s/aptpy'" % b)):
            line = name + "   # the stand-in tests replace this line only"
            if name.startswith(("K2DNFPY", "K2APTPY")) and section != "v122-package-trust-checks":
                continue
            assert body.count(line) == 1, name
            body = body.replace(line, value)
        env = dict(os.environ, FAKE_DEFECT=defect, FAKE_VARIANT=variant, FAKE_STATE=state, FAKE_CALLS=calls, FAKE_ROOT=root, FAKE_BIN=b,
                   FAKE_TSCALE="0.1", PATH=b + os.pathsep + os.environ["PATH"])
        before = snapshot(root)
        p = subprocess.run(["bash", "-c", prelude + body], capture_output=True, text=True, env=env, timeout=300, cwd=d, stdin=subprocess.DEVNULL)
        r = Run(); r.out = p.stdout + p.stderr; r.rc = p.returncode
        assert p.returncode == rc, r.out
        r.lines = re.findall(r"^== check (\S+) (ok|FAIL|SKIP|NOT_APPLICABLE.*)$", p.stdout, re.M)
        r.ok = sorted(i for i, v in r.lines if v == "ok"); r.bad = sorted(i for i, v in r.lines if v == "FAIL"); r.skip = sorted(i for i, v in r.lines if v == "SKIP")
        r.na = sorted((i, v.split(" ", 1)[1]) for i, v in r.lines if v.startswith("NOT_APPLICABLE"))
        r.calls = open(calls).read().splitlines(); r.before = w; r.after = json.load(open(state))
        drop = ("var/log/dnf.log",)
        after = snapshot(root); r.files_changed = sorted(k for k in set(before) | set(after) if before.get(k) != after.get(k) and k not in drop)
        r.left = os.path.exists(os.path.join(s, "v122ka"))
        return r


def world_equal(r):
    """The packages (with versions), removed-but-configured packages, auto marks, units and groups are as before."""
    k = lambda w: (sorted(map(tuple, w["pkgs"])), sorted(map(tuple, w["rc"])), sorted(w["auto"]), w["units"], sorted(w["groups"]))
    return k(r.before) == k(r.after) and not r.files_changed
