"""A stand-in host for the v122-kb-* sections of acceptance-target.sh and for
el8-ssh-group.sh (test_acceptance_v122_groups.py, test_acceptance_el8_ssh.py).

One file, installed under every tool name (argv[0] selects the tool); the state
is one JSON file plus a temporary root directory. `sudo -n bash -c TEXT` (and
`ssh ... "sudo -n bash -c TEXT"`) runs TEXT with the host's absolute paths moved
under that root and takes the root out of its output again, so the harness
text itself runs unchanged. `sinter` models the v1.22.0 results the V0 runs
measured on real hosts; FAKE_DEFECT names one product defect, FAKE_BREAK=<n>
breaks the n-th product call (wrong exit code, no output).
Nothing here contacts a host; every identifier is synthetic.
"""
import json
import os
import re
import sys

ROOT = os.environ.get("FAKE_ROOT", "")
ST = os.environ.get("FAKE_STATE", "")
D = os.environ.get("FAKE_DEFECT", "")
HASH = "$6$sinteracc$syntheticNOTAREALPASSWORDHASH0123456789abcdefghijklmnopqrstuvwxyz"
SYS = "/etc/systemd/system/"
VEN = "/usr/lib/systemd/system/"
STORE = "/var/lib/selinux/targeted/active/booleans.local"
XD = "/etc/sinter-acc-x"
TOOLS = ("sinter sudo ssh stat sha256sum chown restorecon matchpathcon systemctl getent useradd userdel usermod groupadd "
         "groupdel chage id ip sysctl udevadm systemd-analyze getsebool setsebool getenforce setenforce semanage nmcli rpm dnf "
         "dpkg-query apt-get apt-cache timedatectl modprobe rmmod systemd-detect-virt uname").split()
IN_ROOT = ("/usr/bin/update-crypto-policies", "/usr/lib/systemd/systemd-sysctl", "/usr/libexec/platform-python")
EXTRA = ("host", "sudo", "approval", "allow", "flags", "argv")   # of one sinter call: never part of the saved host
SEM = ["policycoreutils-python-utils-3.6-2.el9.noarch", "python3-policycoreutils-3.6-2.el9.noarch"]


def load():
    with open(ST) as f:
        return json.load(f)


def save(s):
    t = "%s.%d" % (ST, os.getpid())
    with open(t, "w") as f:
        json.dump({k: v for k, v in s.items() if k not in EXTRA}, f)
    os.replace(t, ST)


def rp(p):
    return ROOT + p


def text(p, default=None):
    try:
        with open(rp(p)) as f:
            return f.read()
    except OSError:
        return default


def write(p, s, mode=0o644):
    os.makedirs(os.path.dirname(rp(p)), exist_ok=True)
    with open(rp(p), "w") as f:
        f.write(s)
    os.chmod(rp(p), mode)


def link(p):
    return os.readlink(rp(p)) if os.path.islink(rp(p)) else None


def ln(target, p):
    os.makedirs(os.path.dirname(rp(p)), exist_ok=True)
    os.symlink(target, rp(p))


def rm(p):
    if os.path.lexists(rp(p)):
        os.unlink(rp(p))


# ---------------------------------------------------------------- host construction (called by the tests)
def build(root, state, family="redhat", major=9, os_release="", semanage_recorded=True):
    """A clean disposable target."""
    global ROOT, ST
    ROOT, ST = root, state
    el = family == "redhat"
    write("/etc/os-release", os_release or ('ID="rocky"\nID_LIKE="rhel centos fedora"\nVERSION_ID="%s.4"\n' % major if el
                                            else 'ID=ubuntu\nID_LIKE=debian\nVERSION_ID="24.04"\n'))
    unit = "[Unit]\nDescription=x\n[Service]\nExecStart=/bin/true\n[Install]\nWantedBy=multi-user.target\n"
    write(VEN + "debug-shell.service", unit)
    write(VEN + ("sshd.service" if el else "ssh.socket"), unit)
    ssh = "sshd.service" if el else "ssh.socket"
    os.makedirs(rp(SYS + "multi-user.target.wants"))
    ln(VEN + ssh, SYS + "multi-user.target.wants/" + ssh)
    write("/etc/sysctl.conf", "# defaults\n")
    write("/proc/sys/vm/swappiness", "60\n")
    ln("../usr/share/zoneinfo/Etc/UTC", "/etc/localtime")
    os.makedirs(rp("/etc/sysctl.d")); os.makedirs(rp("/etc/modules-load.d")); os.makedirs(rp("/home"))
    os.makedirs(rp("/opt/sinter-acceptance")); os.makedirs(rp("/run/systemd/system"))
    os.makedirs(rp("/sys/module")); os.makedirs(rp("/proc/sys/net/ipv4/conf"))
    pk = ["bash-5.1.8-9.el9.x86_64", "glibc-2.34-100.el9.x86_64"]
    s = {"fam": family, "maj": major, "calls": 0, "active": [ssh], "tz": "Etc/UTC", "links": {}, "nm": {}, "policy": "DEFAULT",
         "users": {}, "groups": {"root": 0, "acclogin": 1000}, "owner": {}, "log": [], "xapplied": [], "mode": "Enforcing"}
    for n, u in (("root", 0), ("acclogin", 1000)):
        s["users"][n] = {"uid": u, "gid": u, "gecos": "", "home": "/" + n, "shell": "/bin/bash",
                         "shadow": ["*", "20000", "0", "99999", "7", "", "", ""]}
    if el:
        for p in ("/usr/sbin/getenforce", "/usr/sbin/setsebool"):
            write(p, "", 0o755)
        write("/etc/selinux/config", "SELINUX=enforcing\nSELINUXTYPE=targeted\n")
        write(STORE, "# This file is auto-generated\nhttpd_can_network_connect=0\n" if major == 10 else "# This file is auto-generated\n")
        s["bools"] = {"httpd_can_network_connect": 0, "httpd_use_nfs": 0, "ftpd_full_access": 0, "ftpd_use_nfs": 0}
        s["booldef"] = dict(s["bools"])
        os.makedirs(rp("/etc/yum.repos.d")); os.makedirs(rp("/etc/dnf/modules.d"))
        for f in ["LEGACY.pol", "DEFAULT.pol"] + (["modules/NO-SHA1.pmod"] if major == 9 else []):
            write("/usr/share/crypto-policies/policies/" + f, "")
        s["nm"]["cloud-eth0"] = {"uuid": "00000000-0000-4000-8000-000000000001", "dev": "eth0", "mtu": "auto", "zone": ""}
        if semanage_recorded:
            pk += SEM
            write("/opt/sinter-acceptance/prep-semanage.added", "\n".join(SEM) + "\n")
    s["pkgs"] = sorted(pk if el else ["bash", "libc6"])
    save(s)
    return s


def snapshot(root, state):
    """Everything that must be equal before and after: the tree, and the state without the call records."""
    tree = []
    for base, dirs, files in os.walk(root):
        for n in sorted(dirs + files):
            p = os.path.join(base, n); r = p[len(root):]
            if os.path.islink(p):
                tree.append((r, "link", os.readlink(p)))
            elif os.path.isfile(p):
                with open(p, "rb") as f:
                    tree.append((r, oct(os.stat(p).st_mode & 0o777), f.read()))
            else:
                tree.append((r, "dir", ""))
    with open(state) as f:
        s = json.load(f)
    for k in ("calls", "log", "xapplied", "owner"):
        s.pop(k)
    return sorted(tree, key=lambda t: t[:2]), s


# ---------------------------------------------------------------- transport
# sudo in shell, because it runs for every command: absolute host paths of TEXT get the root (twice, because a
# match takes the separator after it), and the root is taken out of the output again.
SUDO = r"""#!/bin/bash
[ "$1 $2 $3" = "-n bash -c" ] || exit 97
R=$FAKE_ROOT; P='s#(^|[^A-Za-z0-9_/.$}~+-])/(etc|usr|run|sys|proc|var|home|opt)(/|[^A-Za-z0-9_]|$)#\1'"$R"'/\2\3#g'
T=$(printf '%s\n' "$4" | sed -E -e "$P" -e "$P")
export SUDO_USER=acclogin
bash -c "$T" < /dev/null | sed "s#$R##g"
exit "${PIPESTATUS[0]}"
"""


def t_ssh(a):
    import subprocess
    need = {"BatchMode=yes", "StrictHostKeyChecking=yes", "IdentitiesOnly=yes"}
    if not need <= set(a) or "-F" not in a:
        return 96
    s = load(); s["log"].append("ssh"); save(s)
    p = subprocess.run(["bash", "-c", a[-1]], stdin=subprocess.DEVNULL)
    return p.returncode


# ---------------------------------------------------------------- small tools
def t_stat(a):
    fmt, p = a[a.index("-c") + 1], a[-1]
    try:
        st = os.lstat(p)
    except OSError:
        return 1
    r = p[len(ROOT):] if p.startswith(ROOT) else p
    own = load()["owner"].get(r, ["root", "root"])
    kind = "symbolic link" if os.path.islink(p) else "directory" if os.path.isdir(p) else "regular file" if st.st_size else "regular empty file"
    ctx = "etc_wrong_t" if D == "x-label" and r.endswith("app.conf") else "etc_t"
    for k, v in (("%F", kind), ("%U", own[0]), ("%G", own[1]), ("%a", "%o" % (st.st_mode & 0o7777)), ("%C", "system_u:object_r:%s:s0" % ctx),
                 ("%Y", str(st.st_mtime_ns)), ("%s", str(st.st_size))):
        fmt = fmt.replace(k, v)
    print(fmt)


def t_sha256sum(a):
    import hashlib
    data = open(a[0], "rb").read() if a else sys.stdin.buffer.read()
    print("%s  %s" % (hashlib.sha256(data).hexdigest(), a[0] if a else "-"))


def t_chown(a): return 0
def t_restorecon(a): return 0
def t_udevadm(a): return 0
def t_matchpathcon(a): print("system_u:object_r:etc_t:s0")


def ustate(s, u):
    base = u
    if link(SYS + u) == "/dev/null" or link(VEN + u) == "/dev/null":
        return "masked"
    if link("/run/systemd/system/" + u) == "/dev/null":
        return "masked-runtime"
    if "@" in u and not os.path.lexists(rp(SYS + u)) and not os.path.lexists(rp(VEN + u)):
        base = u.split("@")[0] + "@." + u.rsplit(".", 1)[1]
    t = text(SYS + base) if link(SYS + base) is None else text(VEN + os.path.basename(link(SYS + base)))
    t = t if t is not None else text(VEN + base)
    if t is None:
        return ""
    if "[Install]" not in t:
        return "static"
    if os.path.lexists(rp(SYS + "multi-user.target.wants/" + u)):
        return "enabled"
    # another name in /etc links to the unit file: systemd 259 says `indirect` for the unit itself (measured, Ubuntu 26.04)
    alias = any(n != u and link(SYS + n) in (VEN + u, rp(VEN + u)) for n in os.listdir(rp(SYS)))
    return "indirect" if alias else "disabled"


def t_systemctl(a):
    s = load(); v = a[0]; rt = "--runtime" in a; u = a[-1]
    if v == "show":
        p = a[a.index("-p") + 1]; st = ustate(s, u)
        print({"UnitFileState": st, "LoadState": "masked" if st.startswith("masked") else "loaded" if st else "not-found",
               "NeedDaemonReload": "yes" if D == "m-no-reload" and st == "masked" else "no",
               "ActiveState": "active" if u in s["active"] else "inactive"}[p])
    elif v == "is-active":
        on = u in s["active"] or u == "NetworkManager.service"; print("active" if on else "inactive") if "--quiet" not in a else None; return 0 if on else 3
    elif v == "is-enabled":
        st = ustate(s, u); print(st); return 0 if st == "enabled" else 1
    elif v == "mask":
        ln("/dev/null", ("/run/systemd/system/" if rt else SYS) + u)
    elif v == "unmask":
        if rt and s.get("sd239"):
            return 0      # H-11: the runtime mask link stays
        p = ("/run/systemd/system/" if rt else SYS) + u
        if link(p) == "/dev/null":
            rm(p)
    elif v == "start":
        s["active"] = sorted(set(s["active"]) | {u}); save(s)
    elif v == "stop" or v == "disable":
        if u in s["active"]:
            s["active"].remove(u); save(s)
        if v == "disable":
            rm(SYS + "multi-user.target.wants/" + u)
    elif v not in ("daemon-reload", "reset-failed"):
        return 98


def t_getent(a):
    s = load(); db, n = a[0], a[1]
    if db == "group":
        if n not in s["groups"]:
            return 2
        print("%s:x:%d:" % (n, s["groups"][n])); return 0
    u = s["users"].get(n)
    if u is None:
        return 2
    if db == "passwd":
        print("%s:x:%d:%d:%s:%s:%s" % (n, u["uid"], u["gid"], u["gecos"], u["home"], u["shell"]))
    else:
        print(":".join([n] + u["shadow"]))


def new_user(s, n, group=None, gecos=""):
    i = max([u["uid"] for u in s["users"].values()] + list(s["groups"].values())) + 1
    if group is None:
        s["groups"][n] = i
    s["users"][n] = {"uid": i, "gid": i if group is None else s["groups"][group], "gecos": gecos, "home": "/home/" + n, "shell": "/bin/bash",
                     "shadow": ["!", "20000", "0", "99999", "7", "", "", ""]}


def t_useradd(a):
    s = load(); new_user(s, a[-1]); save(s)


def t_userdel(a):
    s = load(); u = s["users"].pop(a[-1], None)
    if u is None:
        return 6
    if s["groups"].get(a[-1]) == u["gid"]:
        s["groups"].pop(a[-1])
    save(s)


def t_groupadd(a): return 98


def t_groupdel(a):
    s = load()
    if s["groups"].pop(a[-1], None) is None:
        return 6
    save(s)


def t_usermod(a):
    s = load(); u = s["users"][a[-1]]
    if a[0] == "-c":
        u["gecos"] = a[1]
    else:
        u["shadow"][0] = a[1]
    save(s)


def t_chage(a):
    s = load(); f = s["users"][a[-1]]["shadow"]
    for o, v in zip(a[:-1:2], a[1:-1:2]):
        f[{"-m": 2, "-M": 3, "-W": 4, "-I": 5, "-E": 6}[o]] = "" if v == "-1" else v
    save(s)


def t_id(a):
    s = load(); g = s["users"][a[-1]]["gid"]; print([n for n, i in s["groups"].items() if i == g][0])


def dummy_load(s, default_link=False):
    os.makedirs(rp("/sys/module/dummy"), exist_ok=True)
    if default_link and "dummy0" not in s["links"]:
        s["links"]["dummy0"] = {"kind": "dummy", "up": False}


def t_ip(a):
    import shutil
    s = load(); L = s["links"]
    if "add" in a and "link" in a:
        if "vlan" in a:
            n = a[a.index("name") + 1]; L[n] = {"kind": "vlan", "up": False, "parent": a[a.index("link", a.index("add")) + 1]}
            d = "/proc/sys/net/ipv4/conf/" + n; write(d + "/arp_ignore", "0\n")
            f = text("/etc/sysctl.d/90-sinter-net.ipv4.conf.%s.arp_ignore.conf" % n.replace(".", "@"))
            if f and s.get("udev", True):
                write(d + "/arp_ignore", f.split("=")[-1].strip() + "\n")
        else:
            dummy_load(s); L[a[a.index("add") + 1]] = {"kind": "dummy", "up": False}
        save(s); return 0
    if "del" in a:
        n = a[-1]
        if n not in L:
            return 1
        for c in [c for c in L if c == n or L[c].get("parent") == n]:
            L.pop(c); shutil.rmtree(rp("/proc/sys/net/ipv4/conf/" + c), ignore_errors=True)
        save(s); return 0
    if "set" in a:
        L.get(a[a.index("set") + 1], {})["up"] = True; save(s); return 0
    if "addr" in a:
        if "lo" in a:
            print("1: lo    inet 127.0.0.1/8 scope host lo")
        elif "global" in a:
            print("2: eth0    inet 192.0.2.10/24 scope global eth0")
        return 0
    if "type" in a:
        for i, (n, l) in enumerate(sorted(L.items())):
            if l["kind"] == "dummy" and (a[-1] != "up" or l["up"]):
                print("%d: %s: <BROADCAST,NOARP> mtu 1500" % (i + 3, n))
        return 0
    n = a[-1]
    if n == "lo":
        print("1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536"); return 0
    if n not in L:
        return 1
    print("9: %s: <BROADCAST>" % n)


def procpath(key):
    return "/proc/sys/" + key.replace(".", "\0").replace("/", ".").replace("\0", "/")


def t_sysctl(a):
    if "-w" in a:
        k, v = a[-1].split("="); write(procpath(k), v + "\n"); return 0
    v = text(procpath(a[-1]))
    if v is None:
        return 1
    print(v.strip())


def t_systemd_sysctl(a):
    d = rp("/etc/sysctl.d")
    for f in ([a[0]] if a and not a[0].startswith("--") else [os.path.join(d, n) for n in sorted(os.listdir(d))]):
        for l in open(f):
            if "=" in l and not l.startswith("#"):
                k, v = [x.strip() for x in l.split("=")]
                if os.path.exists(rp(procpath(k))):
                    write(procpath(k), v + "\n")


def t_systemd_analyze(a):
    d = rp("/etc/sysctl.d")
    for n in sorted(os.listdir(d)):
        print("# %s/%s" % (d, n)); print(open(os.path.join(d, n)).read())


# ---------------------------------------------------------------- SELinux
def localvals():
    return dict(l.split("=") for l in (text(STORE) or "").splitlines() if "=" in l and not l.startswith("#"))


def setlocal(v):
    write(STORE, "# This file is auto-generated\n" + "".join("%s=%s\n" % i for i in sorted(v.items())))


def t_getenforce(a):
    if "bools" not in load():
        return 127
    print(load()["mode"])


def t_setenforce(a):
    s = load(); s["mode"] = "Enforcing" if a[0] in ("1", "Enforcing") else "Permissive"; save(s)


def t_getsebool(a):
    b = load().get("bools")
    if b is None:
        return 127
    if a[0] == "-a":
        for n in sorted(b):
            print("%s --> %s" % (n, "on" if b[n] else "off"))
    elif a[0] in b:
        print("%s --> %s" % (a[0], "on" if b[a[0]] else "off"))
    else:
        return 1


def t_setsebool(a):
    s = load(); s["bools"][a[-2]] = 1 if a[-1] in ("on", "1") else 0; save(s)


def t_semanage(a):
    s = load()
    if SEM[0] not in s["pkgs"]:
        return 127
    if a[0] == "import":
        v = localvals()
        for l in sys.stdin.read().splitlines():
            m = re.fullmatch(r"boolean -m -([01]) (\S+)", l)
            if m:
                v[m.group(2)] = m.group(1); s["bools"][m.group(2)] = int(m.group(1))
        setlocal(v); save(s); return 0
    v = localvals()
    if "-E" in a:
        for n in sorted(v):
            print("boolean -m -%s %s" % (v[n], n))
    elif "-D" in a:
        for n in v:
            s["bools"][n] = s["booldef"][n]
        setlocal({}); save(s)
    elif "-l" in a:
        w = lambda x: "on" if int(x) else "off"
        for n in sorted(s["bools"]):
            if "-C" not in a or n in v:
                print("%-30s (%-5s,%5s)  Allow something" % (n, w(s["bools"][n]), w(v.get(n, s["booldef"][n]))))


# ---------------------------------------------------------------- NetworkManager, packages, the rest
def t_nmcli(a):
    s = load(); nm = s["nm"]
    if a[:3] == ["connection", "delete", "uuid"]:
        for n in [n for n in nm if nm[n]["uuid"] == a[3]]:
            nm.pop(n)
        save(s); return 0
    f = a[a.index("-f") + 1]
    if "device" in a:
        print("eth0:ethernet\nlo:loopback"); return 0
    if "id" in a:
        c = nm.get(a[-1])
        if c is None:
            return 10
        print("802-3-ethernet.mtu:%s\nconnection.zone:%s" % (c["mtu"], c["zone"])); return 0
    for n in sorted(nm):
        if "--active" in a and nm[n]["dev"] != "eth0":
            continue
        print(":".join({"NAME": n, "UUID": nm[n]["uuid"], "DEVICE": nm[n]["dev"], "TYPE": "802-3-ethernet"}[k] for k in f.split(",")))


def pname(n):
    return re.sub(r"-[^-]+-[^-]+$", "", n)


def t_rpm(a):
    s = load()
    if a[:2] == ["-qa", "--qf"] and len(a) > 3:
        print("\n".join(sorted(set(pname(p) for p in s["pkgs"] if re.match("(glibc.*|libgcc|libstdc\\+\\+|zlib)$", pname(p)))))); return 0
    if a[:3] == ["-e", "--", "attr"] and s.get("attr_needed"):
        return 1
    if a[:3] == ["-e", "--", "attr"]:
        s["pkgs"] = [p for p in s["pkgs"] if pname(p) != "attr"]; rm("/usr/bin/getfattr"); save(s); return 0
    if a[0] == "-qa":
        print("\n".join(s["pkgs"] + ["gpg-pubkey-00000000-00000000.(none)"])); return 0
    if a[0] == "-qf":
        return 0 if text("/etc/yum.repos.d/" + os.path.basename(a[-1])) == "vendor\n" else 1
    if a[0] == "-q" and "--qf" in a:
        n, arch = a[-1].rsplit(".", 1); v = [p[len(n) + 1:-len(arch) - 1] for p in s["pkgs"] if pname(p) == n and p.endswith("." + arch)]
        print("\n".join(("0:" if "EPOCH" in a[2] else "") + x for x in v) if v else "package %s is not installed" % a[-1]); return 0 if v else 1
    if a[0] == "-q":
        n = a[-1]; return 0 if n in s["pkgs"] or n in [pname(p) for p in s["pkgs"]] else 1
    if a[:2] == ["-e", "--"]:
        if not set(a[2:]) <= set(s["pkgs"]):
            return 1
        s["pkgs"] = [p for p in s["pkgs"] if p not in a[2:]]; getfattr_as_installed(s); save(s); return 0
    return 98


# ---- EL 8 (el8-ssh-group.sh): DNF 4.7, an older image and its repositories
EL8_OLD = {"glibc": "2.28-251.el8_10.1", "libgcc": "8.5.0-22.el8_10", "libstdc++": "8.5.0-22.el8_10", "zlib": "1.2.11-25.el8", "libattr": "2.4.48-3.el8"}
EL8_NEW = {"glibc": "2.28-251.el8_10.2", "libgcc": "8.5.0-31.el8_10", "libstdc++": "8.5.0-31.el8_10", "zlib": "1.2.11-25.el8", "libattr": "2.6.0-1.el8_10"}
EL8_PK = {"attr": "2.4.48-3.el8", "httpd": "2.4.37-65.el8", "apr": "1.6.3-12.el8", "apr-util-openssl": "1.6.1-9.el8"}
EL8_REPO = "/etc/yum.repos.d/sinteraccel8.repo"


def el8_upgrade(s, names):
    s["pkgs"] = sorted("%s-%s.x86_64" % (pname(p), EL8_NEW[pname(p)]) if pname(p) in EL8_NEW and pname(p) in names else p for p in s["pkgs"])


def getfattr_as_installed(s):
    if s["maj"] == 8:
        rm("/usr/bin/getfattr")
        if "attr" in [pname(p) for p in s["pkgs"]]:
            write("/usr/bin/getfattr", "", 0o755)


def build_el8(s, attr=True):
    """Turn a clean EL host of build() into an EL 8 SSH target."""
    s.update(maj=8, sd239=True, active=sorted(s["active"] + ["dnf-makecache.timer"]))
    s["pkgs"] = sorted(["bash-4.4.20-5.el8.x86_64"] + ["%s-%s.x86_64" % i for i in EL8_OLD.items()] + (["attr-%s.x86_64" % EL8_PK["attr"]] if attr else []))
    rm("/opt/sinter-acceptance/prep-semanage.added"); getfattr_as_installed(s)
    write("/etc/dnf/dnf.conf", "[main]\ngpgcheck=1\n"); write("/etc/yum.repos.d/vendor.repo", "vendor\n")


def t_systemd_detect_virt(a): print("kvm")
def t_uname(a): print("x86_64")


def t_platform_python(a):
    on = lambda t: not re.search(r"(?m)^gpgcheck ?= ?(0|False)$", t)
    print(on(text(EL8_REPO)), on(text("/etc/dnf/dnf.conf")))


def t_dnf(a):
    s = load()
    if a == ["--version"]:
        print("4.7.0\n  Installed: dnf"); return 0
    if "--assumeno" in a:
        print("Installing:\n httpd x86_64 1 r 1 M\nInstalling dependencies:\n apr x86_64 1 r 1 k\nInstalling weak dependencies:\n apr-util-openssl x86_64 1 r 1 k\n\nTransaction Summary"); return 1
    if a[-2:] == ["install", "attr"]:
        el8_upgrade(s, ["libattr"])   # attr needs its own version of libattr (measured on Rocky 8.10)
        s["pkgs"] = sorted(s["pkgs"] + ["attr-%s.x86_64" % EL8_PK["attr"]]); getfattr_as_installed(s); save(s); return 0
    if "upgrade" in a:
        names = [x for x in a[a.index("upgrade") + 1:] if x != "--"]
        if s.get("no_align") and names != ["libattr"]:
            return 1
        el8_upgrade(s, names); save(s); return 0
    if "repoquery" in a:
        if "--recommends" in a:
            print("mod_http2\nmod_lua\n(some and rich)")
        elif "--available" in a:
            print("0:" + EL8_NEW[a[-1].split(".")[0]])
    elif "repolist" in a:
        if "--enabled" in a:
            print("repo id        repo name\nbaseos         vendor")
        elif os.path.exists(rp("/etc/yum.repos.d/sinteraccx.repo")):
            print("repo id        repo name\nsinteraccx     Sinter acceptance X local test repository")
    elif a[-3:] == ["module", "reset", "nodejs"]:
        rm("/etc/dnf/modules.d/nodejs.module")
    else:
        return 98


def t_dpkg_query(a):
    s = load()
    if a[-1] in s["pkgs"]:
        sys.stdout.write("ii "); return 0
    if len(a) == 2:
        for p in s["pkgs"]:
            print("ii  " + p)
        return 0
    return 1


def t_apt_get(a):
    s = load()
    if "purge" not in a:
        return 98
    gone = a[a.index("--") + 1:]; s["pkgs"] = [p for p in s["pkgs"] if p not in gone]; save(s)


def t_apt_cache(a): print("aspell\n  Depends: libc6\n  Recommends: aspell-en\n |Recommends: <aspell-dictionary>")


def t_timedatectl(a):
    s = load()
    if a[0] == "show":
        print(s["tz"])
    else:
        settz(s, a[1]); save(s)


def settz(s, z):
    s["tz"] = z; rm("/etc/localtime"); ln("../usr/share/zoneinfo/" + z, "/etc/localtime")


def t_modprobe(a):
    s = load(); dummy_load(s, "numdummies=0" not in a); save(s)


def t_rmmod(a):
    s = load(); s["links"] = {n: l for n, l in s["links"].items() if l["kind"] != "dummy"}
    os.rmdir(rp("/sys/module/dummy")); save(s)


def t_update_crypto_policies(a):
    s = load()
    if a[0] == "--show":
        print(s["policy"])
    else:
        s["policy"] = a[1]; save(s)


# ---------------------------------------------------------------- the product
class Refuse(Exception):
    def __init__(self, rc, msg):
        Exception.__init__(self, msg); self.rc = rc


def val(v):
    v = v.strip()
    if v[:1] == '"':
        return json.loads(v)
    if v[:1] == "{":
        return dict((k.strip(), val(x)) for k, x in (i.split(":", 1) for i in v.strip("{} ").split(",")))
    return {"true": True, "false": False}.get(v, int(v) if re.fullmatch(r"-?\d+", v) else v)


def recipe(path):
    out = []
    for l in open(path).read().splitlines():
        m = re.fullmatch(r"  - id: (\S+)", l)
        if m:
            out.append({"id": m.group(1), "with": {}, "risk": []}); continue
        m = re.fullmatch(r"    (type|accept_risk): (.*)", l)
        if m:
            out[-1]["type" if m.group(1) == "type" else "risk"] = m.group(2) if m.group(1) == "type" else re.findall(r"[\w-]+", m.group(2)); continue
        m = re.fullmatch(r"        - (\{.*\})", l)
        if m:
            out[-1]["with"]["settings"] = [val(m.group(1))]; continue
        m = re.fullmatch(r"      ([a-z0-9_]+): ?(.*)", l)
        if m and out:
            out[-1]["with"][m.group(1)] = val(m.group(2))
    return out


FENCE = "lock and aging cannot be changed for the account used to connect or for uid 0"
AGE = {"min_days": 2, "max_days": 3, "warn_days": 4, "inactive_days": 5, "expire_date": 6}


def static(rs):
    """The load checks (exit 2)."""
    for r in rs:
        w, t = r["with"], r["type"]
        n = str(w.get("name", ""))
        if t in ("user", "group") and n.startswith(".") and D != "a-dot-accepted":
            raise Refuse(2, "invalid name")
        if t == "user":
            if ":" in str(w.get("comment", "")) and D != "uc-colon":
                raise Refuse(2, "comment must not contain ':'")
            if "last_change" in (w.get("password_aging") or {}):
                raise Refuse(2, "last_change only with password_hash")
            if "password_locked" in w and not isinstance(w["password_locked"], bool) and D != "ul-string":
                raise Refuse(2, "password_locked must be the literal true or false")
        if t == "sysctl" and "/" in n and "." not in n.split("/")[0] and D != "s-slash-accepted":
            raise Refuse(2, "write the dotted name")
        if t == "service":
            for k, v in (("state", "running"), ("enabled", True)):
                if w.get("masked") is True and w.get(k) == v and D != "mr-load":
                    raise Refuse(2, "masked: true cannot be combined with %s: %s" % (k, str(v).lower()))
            if w.get("masked") is True and n == "sshd@.service":
                raise Refuse(2, "masking the SSH unit")
        if t == "nm_connection" and w.get("mtu") == 0 and D != "n-mtu0":
            raise Refuse(2, "mtu must be an integer from 68 to 65535")
        if t == "crypto_policy" and w.get("policy") == "LEGACY" and "crypto-policy-weaker" not in r["risk"] and D != "c-undeclared":
            raise Refuse(2, "the LEGACY policy weakens cryptography (rule crypto-policy-weaker): declare it")


def drift(*d): return [{"dimension": x, "observed": "", "desired": ""} for x in d]


def p_user(s, w, cmd, r):
    n = w["name"]; u = s["users"].get(n)
    if w.get("state") == "absent":
        if u is None:
            return [], None
        def gone():
            s["users"].pop(n)
            if D == "a-group-left":
                s["groups"]["sac.left"] = 77
        return drift("state"), gone
    lock, age = w.get("password_locked"), w.get("password_aging") or {}
    if (lock is not None or age) and n in ("root", "acclogin") and D != "uf-" + ("root" if n == "root" else "login"):
        if D == "uf-writes":
            u["shadow"][3] = "12345"; save(s)
        raise Refuse(4, FENCE)
    dims = []
    if u is None:
        dims.append("state")
    else:
        if "comment" in w and u["gecos"] != w["comment"]:
            dims.append("comment")
        if lock is True and not u["shadow"][0].startswith("!"):
            dims.append("password_locked")
        if lock is False:
            r["notes"].append("the password is locked; Sinter never unlocks")
            if cmd == "audit" or D == "ul-unlocks":
                dims.append("password_locked")
        for k, v in age.items():
            if u["shadow"][AGE[k]] != ("" if v == -1 else str(v)):
                dims.append("password_aging." + k)
    if D == "uc-drift-missed" and cmd == "audit":
        dims = [d for d in dims if d != "comment"]
    if D == "ul-aging-drift-missed" and cmd == "audit":
        dims = [d for d in dims if not d.startswith("password_aging")]

    def do():
        if u is None:
            new_user(s, n, w.get("group"), "" if D == "uc-not-set" else w.get("comment", ""))
        x = s["users"][n]; f = x["shadow"]
        if "comment" in w and u is not None:
            x["gecos"] = w["comment"].rstrip(",") if D == "uc-commas" else w["comment"]
        if lock is True and not f[0].startswith("!"):
            f[0] = "!" if D == "ul-hash-lost" else "!" + f[0]
            if D == "ul-touches-date":
                f[1] = "20555"
        if lock is False and D == "ul-unlocks":
            f[0] = f[0].lstrip("!")
        for k, v in age.items():
            f[AGE[k]] = "" if v == -1 else str(v)
        if age and D == "ul-aging-resets-min":
            f[2] = "0" if "min_days" not in age else f[2]
        if D == "ul-new-not-locked" and n == "sacnew":
            f[0] = "*"
    return drift(*dims), do if dims else None


def p_group(s, w, cmd, r):
    n = w["name"]; have = n in s["groups"]
    if w.get("state") == "absent":
        return (drift("state"), lambda: s["groups"].pop(n)) if have else ([], None)
    def add(): s["groups"][n] = 2000 + len(s["groups"])
    return ([], None) if have else (drift("state"), add)


def p_sysctl(s, w, cmd, r):
    k = w["name"]; f = "/etc/sysctl.d/90-sinter-%s.conf" % (k if D == "s-raw-file" else k.replace("/", "@")).replace("/", "_")
    body = "# Managed by Sinter (sysctl). Local changes are replaced.\n%s = %s\n" % (k, w.get("value"))
    if w.get("state") == "absent":
        def gone():
            if D != "s-absent-keeps":
                rm(f)
            if D == "s-absent-resets":
                write(procpath(k), "0\n")
        return (drift("persistent"), gone) if os.path.exists(rp(f)) else ([], None)
    dims = (["persistent"] if text(f) != body else []) + (["runtime"] if (text(procpath(k)) or "").strip() != str(w["value"]) else [])
    if D == "s-drift-missed":
        dims = [d for d in dims if d != "runtime"] if cmd == "audit" else dims

    def do():
        if D != "s-not-persisted":
            write(f, body, 0o600 if D == "s-mode" else 0o644)
        if D != "s-no-runtime":
            write(procpath(k), "%s\n" % w["value"])
    if D == "s-plan-writes" and cmd == "plan":
        do()
    return drift(*dims), do if dims else None


def p_service(s, w, cmd, r):
    n = w["name"]; e = SYS + n; m = w["masked"]; bad = 4 if cmd == "plan" else 5
    if n in ("sshd.service", "ssh.socket"):
        if m and D != "mr-ssh":
            raise Refuse(2, "masking the SSH unit would lock the administrator out")
        return [], None
    # systemd answers for an alias with the state of its unit (measured on systemd 239)
    if any(link("/run/systemd/system/" + x) == "/dev/null" for x in (n, os.path.basename(link(e) or n))) and D != "mr-runtime":
        if cmd == "audit":
            return drift("masked"), None
        raise Refuse(bad, "%s is masked at runtime only" % n)
    if m:
        if link(e) == "/dev/null" or link(VEN + n) == "/dev/null":
            return ([], None) if D != "mr-vendor-changed" or link(e) else (drift("masked"), lambda: ln("/dev/null", e))
        if link(e) is not None and D != "mr-alias":
            raise Refuse(bad, "%s is a symbolic link that is not the mask" % e)
        if link(e) is None and os.path.isfile(rp(e)) and D != "mr-local-file":
            raise Refuse(bad, "%s is a regular file (a local unit file)" % e)
        if n.endswith("@.service") and cmd == "apply" and D != "m-template":
            raise Refuse(5, "systemctl mask of a template did not verify; nothing was written")

        def do():
            rm(e)
            if D != "m-not-masked":
                ln("/dev/null", e)
            if (w.get("state") == "stopped" and D != "m-not-stopped" or D == "m-stops") and n in s["active"]:
                s["active"].remove(n)
        r["diff"] = {"current": "masked=false", "desired": "masked=true"}
        if D == "m-plan-writes" and cmd == "plan":
            do()
        return drift("masked"), do
    if link(VEN + n) == "/dev/null" and D != "mr-vendor-unmask":
        raise Refuse(bad, "%s is masked by the vendor and cannot be unmasked" % n)
    if D == "m-drift-missed" and cmd == "audit":
        return [], None
    return (drift("masked"), (lambda: None) if D == "m-unmask-noop" else lambda: rm(e)) if link(e) == "/dev/null" else ([], None)


def p_selinux_boolean(s, w, cmd, r):
    n, v, per = w["name"], int(w["value"]), w.get("persist", True)
    if "bools" not in s:
        if D == "bu-silent":
            return [], None
        if D == "bu-creates":
            write("/etc/selinux/config", "")
        raise Refuse({"plan": 4, "apply": 5, "audit": 6}[cmd], "%s: selinux_boolean is not supported on this host: SELinux is not installed "
                     "(/usr/sbin/getenforce was not found); hosts without SELinux (for example Ubuntu) cannot hold an SELinux boolean"
                     % (r["id"] if D != "bu-text" else "x"))
    if n not in s["bools"]:
        raise Refuse(4, "%s %s" % (n, "is not defined by the loaded policy" if D != "b-unknown" else "failed"))
    if not s["sudo"] and D != "b-not-root":
        raise Refuse(5, "selinux_boolean needs root: connect as root or use --sudo; nothing was changed")
    loc = localvals(); dims = []
    if s["bools"][n] != v:
        dims.append("runtime")
    if per and loc.get(n) != str(v):
        if n not in loc:
            r["notes"].append("no local setting: the value comes from the policy")
        if not (D == "b-default-unwritten" and n not in loc):
            dims.append("persistent")
    if D == "b-drift-missed" and cmd == "audit":
        dims = []

    def do():
        s["bools"][n] = v
        if per and D != "b-runtime-only" or D == "b-persists-runtime-only":
            loc[n] = str(v); setlocal(loc)
    if D == "b-rewrites" and cmd == "apply" and not dims and per:
        setlocal(loc)
    return drift(*dims), do if dims else None


def p_nm(s, w, cmd, r):
    n = w["name"]; c = s["nm"].get(n); lo = w.get("ifname") == "lo"
    if w.get("state") == "absent":
        return (drift("state"), lambda: s["nm"].pop(n)) if c else ([], None)
    cur = dict(c or {"mtu": "auto", "zone": ""}); want = {k: str(w[k]) for k in ("mtu", "zone") if k in w}
    ds = [{"dimension": k, "observed": cur[k], "desired": v} for k, v in want.items() if cur[k] != v]
    if c is None and not ds:
        ds = drift("state")
    if not ds:
        return [], None
    r["diff"] = {"current": " ".join("%s=%s" % (k, cur[k]) for k in want), "desired": " ".join("%s=%s" % i for i in want.items())}
    cls = "dynamic=affects approval=yes checkpoint=" + ("unavailable" if D == "nr-unavailable" else "available") if lo else "dynamic=clear approval=no"
    r["notes"].append("connection-risk class=C %s procedure=x" % cls)
    if cmd == "apply":
        if not s["host"] and D != "n-local-allowed":
            raise Refuse(5, "connection-risk control: the effect on the management path is unknown")
        if lo and not s["approval"] and D != "nr-unapproved":
            raise Refuse(5, "affects the management connection (concerns the management interface lo) and has no approval")

    def do():
        if lo:
            if D == "nr-left":
                s["nm"][n] = {"uuid": "00000000-0000-4000-8000-000000000009", "dev": "", "mtu": "1300", "zone": ""}
            if D == "nr-real-changed":
                s["nm"].pop("cloud-eth0")
            save(s)
            raise Refuse(5, "activation failed; " + ("the change was not kept" if D == "nr-not-verified" else
                         "the checkpoint was rolled back and the previous profile and active state were verified"))
        if c is None:
            s["nm"][n] = {"uuid": "00000000-0000-4000-8000-000000000008", "dev": "", "mtu": "auto", "zone": ""}
        s["nm"][n].update(want)
        if D == "n-zone-lost":
            s["nm"][n]["zone"] = ""
        if D == "n-mtu-lost" and "mtu" in want:
            s["nm"][n]["mtu"] = "auto"
    return ds, do


def p_crypto(s, w, cmd, r, risk):
    p = w["policy"]
    if p == s["policy"]:
        return ([], None) if D != "c-reapply" else (drift("policy"), lambda: None)
    if p == "LEGACY":
        if "crypto-policy-weaker" not in s["flags"] and D != "c-declared-only":
            raise Refuse(4 if cmd == "plan" else 5, "rule crypto-policy-weaker: this run does not enable it")
        if D != "c-unlisted":
            s["allow"].append({"rule": "crypto-policy-weaker", "resource": r["id"]})
    elif D == "c-back-refused":
        raise Refuse(4 if cmd == "plan" else 5, "refused")

    def do():
        s["policy"] = p if D != "c-not-applied" else s["policy"]
    return drift("policy"), do


GETFATTR = ("SSH target 192.0.2.8 has no /usr/bin/getfattr (package 'attr'): this is a missing program on the target, not an unsafe path; "
            "install it on the managed host, not on the controller")


def needs_getfattr(s, r, rs, cmd):
    """None, or the reason of a resource deferred at plan; refused otherwise."""
    if os.path.exists(rp("/usr/bin/getfattr")) or D == "td-silent":
        return None
    if cmd == "plan" and any(x["type"] == "package" and x["with"]["name"] == "attr" for x in rs[:rs.index(r)]) and D != "tb-refused":
        return "parent path check deferred to apply: package resource tools is to install the 'attr' package earlier in this run"
    if D == "td-writes" and cmd == "apply":
        write(r["with"]["path"], "x\n")
    raise Refuse({"plan": 4, "apply": 5, "audit": 6}[cmd], GETFATTR if D != "td-text" else "unsafe path")


def p_file(s, w, cmd, r):
    p = w["path"]; same = text(p) == w["content"]
    return ([], None) if same else (drift("content"), lambda: write(p, w["content"]))


def p_directory(s, w, cmd, r):
    p = w["path"]
    return ([], None) if os.path.isdir(rp(p)) or D == "tb-not-made" else (drift("state"), lambda: os.makedirs(rp(p)))


def p_ini(s, w, cmd, r, risk):
    p, k = w["path"], w["settings"][0]; line = "%s=%s" % (k["key"], k["value"]); t = text(p)
    bad = 4 if cmd == "plan" else 5; flag = "package-trust" in s["flags"]; R = "(rule package-trust) "
    if D == "rs-dnf-conf" and cmd == "audit":
        write("/etc/dnf/dnf.conf", text("/etc/dnf/dnf.conf") + "# left\n")
    if line in t.splitlines():
        return ([], None) if D != "ta-audit" or cmd != "audit" else (drift("value"), None)
    if D == "tr-writes":
        write(p, re.sub(r"(?m)^gpgcheck=.*$", line, t))
    if "package-trust" in risk and not flag and D != "tr-declared-only":
        raise Refuse(bad, R + "this run does not enable it: run with --accept-risk package-trust")
    if flag and "package-trust" not in risk and D != "tr-flag-only":
        raise Refuse(bad, R + "this resource does not declare it: declare accept_risk: [package-trust]")
    if not flag and "package-trust" not in risk and D != ("tr-main" if "dnf.conf" in p else "tr-repo"):
        raise Refuse(bad, R + ("would refuse this change at apply" if cmd == "plan" else "refused"))
    if D != "ta-unlisted":
        s["allow"].append({"rule": "package-trust", "resource": r["id"]})
    if D == "ta-plan-writes" and cmd == "plan":
        write(p, re.sub(r"(?m)^gpgcheck=.*$", line, t))
    return drift("value"), (lambda: write(p, re.sub(r"(?m)^gpgcheck=.*$", line, t))) if D != "ta-not-written" else (lambda: None)


def p_package(s, w, cmd, r):
    n, arch = (w["name"].rsplit(".", 1) if re.search(r"\.(i686|x86_64|s390x)$", w["name"]) else (w["name"], None))
    have = [p for p in s["pkgs"] if pname(p) == n and (arch is None or p.endswith("." + arch))]
    cli = next((a for a in s["argv"] if a.startswith("--install-weak-deps=")), None)
    weak = cli.endswith("true") if cli else w.get("install_weak_deps", True)
    if D == "we-cli-ignored" and cli:
        weak = w.get("install_weak_deps", True)
    if "install_weak_deps" in w or cli:
        r["install_weak_deps"] = {"effective": weak, "recipe": w.get("install_weak_deps"), "source": "command_line" if cli else "recipe",
                                  "status": "nothing_to_install" if have else "applies"}
    if D == "ma-compliant" and arch == "i686" and cmd == "audit":
        have = have or ["x"]
    if D == "ma-not-idempotent" and arch and cmd == "apply" and w["state"] == "present":
        have = []
    weakpk = "apr-util-openssl-%s.x86_64" % EL8_PK["apr-util-openssl"]

    def add(*p): s["pkgs"] = sorted(set(s["pkgs"]) | set(p))

    def do():
        if w["state"] == "absent":
            s["pkgs"] = [p for p in s["pkgs"] if p not in (have if D != "mr-both" else [q for q in s["pkgs"] if pname(q) == n])]; return
        if arch == "s390x" and D != "ma-any-arch":
            raise Refuse(5, "dnf found no package named %s" % w["name"])
        if arch:
            if any(pname(p) == n and p.endswith(".x86_64") and EL8_NEW[n] not in p for p in s["pkgs"]):
                raise Refuse(5, "file conflicts with an older x86_64 build")
            if D == "mm-second-missing" and n == "libstdc++":
                return
            add("%s-%s.%s" % (n, EL8_NEW[n], arch))
            if n == "libstdc++":
                add("libgcc-%s.i686" % EL8_NEW["libgcc"])
            if D == "ma-replaces":
                s["pkgs"] = [p for p in s["pkgs"] if not (pname(p) == n and p.endswith(".x86_64"))]
            return
        add("%s-%s.x86_64" % (n, EL8_PK[n]))
        if n == "attr":
            el8_upgrade(s, ["libattr"])
        if n == "attr" and D != "tb-not-installed":
            write("/usr/bin/getfattr", "", 0o755)
        if n == "httpd":
            dep = [("apr", EL8_PK["apr"])] + ([("apr-util-openssl", EL8_PK["apr-util-openssl"])] if weak and D != "we-true-ignored" or D == "we-false-ignored" else [])
            add(*["%s-%s.x86_64" % i for i in dep])
            li = [{"name": k, "to": v if D != "se-version" else "9-9", "arch": "x86_64"} for k, v in dep if D != "se-incomplete"]
            r["package_side_effects"] = {"stage": "apply", "preview": {"source": "dnf_resolution", "status": "determined"},
                                         "actual": {"installs": li, "removals": []}, "comparison": {"result": "differs" if D == "se-differs" else "match"}}
    if w["state"] == "absent":
        return (drift("state"), do) if have else ([], None)
    if have:
        if D == "we-removes" and cli and cmd == "apply":
            s["pkgs"] = [p for p in s["pkgs"] if p != weakpk]; save(s)
        return [], None
    if n == "httpd" and cmd == "plan":
        r["package_side_effects"] = {"stage": "plan", "preview": {"status": "not_determined" if D != "se-plan-claims" else "determined", "reason": "dnf"}}
        if D == "we-plan-installs":
            do(); save(s)
    return drift("state"), do


XPART = [("Block with the default Ansible marker", "block_marker_differs"), ("Swappiness", "sysctl_persistent_file_differs"),
         ("Local test repository", "repo_section_not_replaced")]


def convert(a):
    base = os.path.basename(a[2])[:-4]; s = load(); el = s["fam"] == "redhat"
    if base == "xmain":
        part = XPART if el else XPART[:2]; n = open(a[2]).read().count("    - name: ") - len(part)
        if D == "x-partial-hidden":
            part, n = part[:-1], n + 1
    elif base == "xkmod":
        part, n = [], 1
    else:
        part, n = [("Node.js stream", "module_profile_not_installed")], 0
    rep = {"summary": {"converted": n, "partial": len(part), "unconverted": 0},
           "items": [{"name": x, "status": "partial", "reasons": [{"code": c}]} for x, c in part] + [{"name": "k", "status": "converted"}] * n}
    json.dump(rep, open(a[a.index("--report") + 1], "w"))
    with open(a[a.index("--output") + 1], "w") as f:
        f.write("version: 1\n# no accept_risk is ever generated\nresources:\n  - id: r\n    type: canned\n    with:\n      name: %s\n" % base
                + ("    accept_risk: [package-trust]\n" if D == "x-accept-risk" else ""))
    return 4 if part else 0


def x_apply(s, base):
    el = s["fam"] == "redhat"
    if base == "xkmod":
        dummy_load(s, True)
        if D == "x-kmod-persisted":
            write("/etc/modules-load.d/sinter.conf", "dummy\n")
        return
    if base == "xmod":
        write("/etc/dnf/modules.d/nodejs.module", "[nodejs]\nname=nodejs\nstream=20\nprofiles=\nstate=enabled\n")
        if D == "x-module-installs":
            s["pkgs"].append("nodejs-20.1-1.el9.x86_64")
        return
    add = (["tree-1.8.0-10.el9.x86_64", "httpd-2.4.57-5.el9.x86_64", "apr-1.7.0-11.el9.x86_64"] if el else ["tree", "aspell", "libaspell15"])
    if D == "x-no-package":
        add = add[1:]
    if D == "x-weak":
        add.append("mod_lua-2.4.57-5.el9.x86_64" if el else "aspell-en")
    s["pkgs"] = sorted(s["pkgs"] + add)
    if D != "x-no-group":
        s["groups"]["sacxgrp"] = 1500
        new_user(s, "sacxuser", "sacxgrp", "Sinter X user,Room 1" + ("" if D == "x-comment" else ",,"))
    os.chmod(rp(XD), 0o700 if D == "x-dir-mode" else 0o755)
    write(XD + "/app.conf", "listen = 8080\n", 0o644 if D == "x-file-mode" else 0o640); s["owner"][XD + "/app.conf"] = ["root", "sacxgrp"]
    ln(XD + "/" + ("other" if D == "x-link" else "app.conf"), XD + "/current")
    write(XD + "/allow.list", "203.0.113.10\n" * (2 if D == "x-line-twice" else 1))
    write(XD + "/kv.conf", "# Sinter X test\nworkers=2\nother=keep\nworkers=4\n" if D == "x-line-added" else "# Sinter X test\nworkers=4\nother=keep\n")
    write(XD + "/blocks.conf", "# BEGIN SINTER MANAGED BLOCK sacx-tuning\nthreads = %d\n# END SINTER MANAGED BLOCK sacx-tuning\n" % (9 if D == "x-block" else 8))
    h = text(XD + "/hosts.conf")
    write(XD + "/hosts.conf", ("" if D == "x-block-replaces" else h) + "# BEGIN SINTER MANAGED BLOCK ANSIBLE-MANAGED-BLOCK\n192.0.2.10 app1.example.invalid\n"
          "# END SINTER MANAGED BLOCK ANSIBLE-MANAGED-BLOCK\n")
    write(XD + "/settings.ini", "[main]\nworkers = %s\n" % ("5" if D == "x-ini" else "4"), 0o640)
    u = "sinter-acc-x.service"
    write(SYS + u, "[Unit]\nDescription=Sinter acceptance X test service\n[Service]\nExecStart=/bin/sleep infinity\n[Install]\nWantedBy=multi-user.target\n"
          + ("#\n" if D == "x-unit" else ""))
    if D != "x-not-enabled":
        ln(SYS + u, SYS + "multi-user.target.wants/" + u)
    s["active"].append(u)
    if D != "x-not-masked":
        ln("/dev/null", SYS + "debug-shell.service")
    write("/proc/sys/vm/swappiness", "13\n")
    write("/etc/sysctl.d/90-sinter-vm.swappiness.conf", "vm.swappiness = 13\n")
    if D == "x-sysctl-conf":
        write("/etc/sysctl.conf", "# defaults\nvm.swappiness = 13\n")
    if D != "x-tz":
        settz(s, "Europe/Lisbon")
    if el:
        write("/etc/yum.repos.d/sinteraccx.repo", "[sinteraccx]\nname=Sinter acceptance X local test repository\nbaseurl=file:///var/lib/sinter-acc-x-repo\n"
              "enabled=0\ngpgcheck=%s\ncost=500\n" % ("0" if D == "x-gpgcheck" else "1"))
        v = localvals()
        if D != "x-bool-runtime-only":
            v["httpd_can_network_connect"] = "1"
        if D == "x-bool-persisted":
            v["httpd_use_nfs"] = "1"
        setlocal(v); s["bools"]["httpd_can_network_connect"] = s["bools"]["httpd_use_nfs"] = 1


def t_sinter(a):
    s = load(); s["calls"] += 1; n = s["calls"]; s["log"].append("sinter " + " ".join(os.path.basename(x) for x in a)); save(s)
    if os.environ.get("FAKE_BREAK") == str(n):
        return 1
    if os.environ.get("FAKE_KILL_AT") == str(n):
        os.kill(int(open(ST + ".pid").read()), 15)
    if a[0] == "convert":
        return convert(a)
    if a[0] == "approve":
        if a[1:3] != ["--mode", "strict"]:
            return 2
        sys.stdout.write("content digest: %s\nto approve: " % ("ab" * 32)); sys.stdout.flush()
        if sys.stdin.readline().strip() != "ab" * 8 or not os.environ.get("XDG_STATE_HOME"):
            return 5
        print("approved: " + "cd" * 16); return 0
    rs = recipe(a[1])
    try:
        static(rs)
    except Refuse as e:
        sys.stderr.write("error: %s\n" % e); return e.rc
    if a[0] == "validate":
        return 0
    cmd = a[0]
    if (("--host" in a and "--known-hosts" not in a)):
        return 95
    x = {"host": "--host" in a, "sudo": "--sudo" in a, "approval": "cd" * 16 in a, "allow": [],
         "flags": [a[i + 1] for i, v in enumerate(a) if v == "--accept-risk"]}
    x["argv"] = a
    s.update(x); out = []; rc = 0
    miss = [r["id"] for r in rs if r["type"] in ("file", "directory", "ini_file")] if s["maj"] == 8 and not os.path.exists(rp("/usr/bin/getfattr")) else []
    if miss and "--require-target-tools" in a and rs[0]["with"].get("name") != "attr" and D != "td-flag-ignored":
        sys.stderr.write("--require-target-tools: %s; nothing was changed\n" % GETFATTR); return 3
    if "--approval" in a and cmd == "apply" and "--install-weak-deps=true" in a and D != "wa-not-bound":
        sys.stderr.write("the re-observed plan differs from the approved plan; nothing was changed\n"); return 5
    for r in rs:
        o = {"id": r["id"], "change": "none", "status": "compliant" if cmd == "audit" else "ok", "reason": "", "details": [], "notes": []}
        out.append(o)
        try:
            if r["type"] == "canned":
                b = r["with"]["name"]; done = b in s["xapplied"]
                ds, do = ([], None) if done else (drift("state"), lambda: (x_apply(s, b), s["xapplied"].append(b)))
                if D == "x-audit" and cmd == "audit":
                    ds = drift("state")
            else:
                f = {"user": p_user, "group": p_group, "sysctl": p_sysctl, "service": p_service, "selinux_boolean": p_selinux_boolean,
                     "nm_connection": p_nm, "package": p_package, "file": p_file, "directory": p_directory}.get(r["type"])
                late = needs_getfattr(s, r, rs, cmd) if s["maj"] == 8 and r["type"] in ("file", "directory", "ini_file") else None
                if late:
                    o.update(change="none", reason=late); continue
                ds, do = f(s, r["with"], cmd, o) if f else (p_ini if r["type"] == "ini_file" else p_crypto)(s, r["with"], cmd, o, r["risk"])
            if cmd == "audit":
                o["details"] = ds
                if ds:
                    o["status"] = "drift"; rc = rc or 7
                continue
            if D == "reapply-changes" and cmd == "apply" and not ds:
                o["change"] = "changed"
            if do is not None:
                o["change"] = "changed"
                if cmd == "apply":
                    do(); save(s)
        except Refuse as e:
            o.update(status="error", change="none", reason=str(e)); sys.stderr.write("%s\n" % e); rc = e.rc
            if rc == 2:
                return 2
            if cmd != "audit":
                break      # the run stops at the first failure; later resources are not run
    if "--approval-request" in a:
        d = a[a.index("--approval-request") + 1]; os.makedirs(d); open(d + "/r1.request.json", "w").write("{}")
    print(json.dumps({"status": "drift" if rc == 7 else "no_drift" if rc == 0 else "error", "resources": out, "allowances": x["allow"],
                      "target_notices": [{"resources": miss}] if miss and D != "td-no-notice" else []}))
    return rc


def main():
    # no lock: the harness runs one command at a time, and save() replaces the state atomically
    sys.exit(globals()["t_" + os.path.basename(sys.argv[0]).replace("-", "_")](sys.argv[1:]) or 0)


if __name__ == "__main__":
    main()
