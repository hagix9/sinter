"""Stand-in tests for the v1.16.0 acceptance checks (the v1160-checks section
of acceptance-target.sh; docs/design/v1.16.0-release-and-acceptance.md §2-§4).

The section between its BEGIN/END markers is extracted from the harness
exactly as written and run against a fake `sinter` that follows the documented
contract of each type (DESIGN §19.3, §49-§57, §60-§63) and fake host tools
(sysctl, hostnamectl, timedatectl, update-crypto-policies, tuned-adm, modprobe,
dnf, rpm, apt-cache, systemctl, systemd-analyze, getent, stat, ...) that share
one synthetic host: a directory standing for `/` (the section's V6ROOT line is
the only line replaced) and a JSON state. `sudo` is a shell function and
`sleep` a no-op. Each defect makes one fake break one rule, and the test
asserts that the check guarding it fails; the NOT_APPLICABLE cases are run with
and without their table entry and their proving observation, and
raw-verdict.py judges the resulting logs.

The real behaviour (every command's output on the eight images, PGDG over the
network, TuneD, the kernel's dummy module) is measured on real hosts only; these
tests show that the harness does not report PASS when the product breaks a
rule, that it records and puts back what it changes, and that it never removes
what it did not create. All data is synthetic.

With SINTER_ACCEPTANCE_REAL_BIN=<a built sinter>, every recipe the section
writes is also loaded by that binary (`sinter validate`, no target needed).

Run: python3 -m unittest discover -s release/tests
"""
import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile
import textwrap
import unittest
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
RELEASE = os.path.dirname(HERE)
REPO = os.path.dirname(RELEASE)
HARNESS = os.path.join(RELEASE, "acceptance-harness")
TARGET = os.path.join(HARNESS, "acceptance-target.sh")
RAW_VERDICT = os.path.join(HARNESS, "raw-verdict.py")
TABLE_PATH = os.path.join(HARNESS, "applicability.json")
IDS_PATH = os.path.join(HARNESS, "expected-check-ids.txt")
IDS = [l.strip() for l in open(IDS_PATH) if l.strip()]
TOOL_NAMES = ["sysctl", "hostnamectl", "timedatectl", "update-crypto-policies", "tuned-adm", "modprobe", "rpm", "dpkg-query",
              "apt-cache", "apt-get", "dnf", "systemctl", "systemd-analyze", "getent", "userdel", "groupdel", "ip", "chown",
              "timeout", "ssh", "sha256sum", "stat", "sudo", "locale"]

FAKE_SINTER = r'''#!/usr/bin/env python3
"""A stand-in for sinter that follows the documented contract of the v1.16.0
types (DESIGN §19.3, §49-§57, §60-§63) and of the v1.22.0 allowances
(DESIGN §1.6: accept_risk on the resource and --accept-risk on the run, both
needed; the v1.21 allow_writable_parents and allow_weaker are load errors)
closely enough for the acceptance checks; FAKE_DEFECT breaks one rule. The host is a directory (FAKE_ROOT) plus
a JSON state (FAKE_STATE: kernel values, names, packages, accounts, services,
owners)."""
import json, os, re, shutil, sys

FR = os.environ["FAKE_ROOT"]; SP = os.environ["FAKE_STATE"]
DEFECT = os.environ.get("FAKE_DEFECT", "")
A = sys.argv[1:]
RULES = ("package-trust", "crypto-policy-weaker", "writable-parent")
FLAGS = [A[i + 1] for i, x in enumerate(A) if x == "--accept-risk"]
USED = []   # (rule, resource, reason) of the allowances the run used


def hp(p):
    return FR + p


def load_state():
    return json.load(open(SP))


def save_state(s):
    json.dump(s, open(SP, "w"), sort_keys=True)


# ---------------------------------------------------------------- YAML subset
def strip_comment(line):
    q = None
    for i, c in enumerate(line):
        if q:
            if c == "\\" and q == '"':
                continue
            if c == q:
                q = None
        elif c in "\"'":
            q = c
        elif c == "#" and (i == 0 or line[i - 1] in " \t"):
            return line[:i].rstrip()
    return line.rstrip()


def split_top(s):
    out, depth, q, cur = [], 0, None, ""
    for c in s:
        if q:
            cur += c
            if c == q:
                q = None
            continue
        if c in "\"'":
            q = c
        elif c in "[{":
            depth += 1
        elif c in "]}":
            depth -= 1
        elif c == "," and depth == 0:
            out.append(cur.strip()); cur = ""; continue
        cur += c
    if cur.strip():
        out.append(cur.strip())
    return out


def scalar(s):
    s = s.strip()
    if s.startswith("[") and s.endswith("]"):
        return [scalar(x) for x in split_top(s[1:-1])]
    if s.startswith("{") and s.endswith("}"):
        d = {}
        for kv in split_top(s[1:-1]):
            k, _, v = kv.partition(":")
            d[k.strip()] = scalar(v)
        return d
    if s.startswith('"') and s.endswith('"'):
        return s[1:-1].replace("\\n", "\n").replace('\\"', '"').replace("\\\\", "\\")
    if s.startswith("'") and s.endswith("'"):
        return s[1:-1]
    if s in ("true", "false"):
        return s == "true"
    if re.fullmatch(r"-?\d+", s):
        return int(s)
    return s


def yload(text):
    lines = []
    for raw in text.split("\n"):
        s = strip_comment(raw)
        if s.strip():
            lines.append([len(s) - len(s.lstrip(" ")), s.strip()])
    if not lines:
        return {}
    v, _ = block(lines, 0, lines[0][0])
    return v


def block(lines, i, ind):
    if lines[i][1].startswith("- ") or lines[i][1] == "-":
        out = []
        while i < len(lines) and lines[i][0] == ind and lines[i][1].startswith("-"):
            rest = lines[i][1][1:].strip()
            if re.match(r"^[A-Za-z_][\w.-]*:( |$)", rest):
                lines[i] = [ind + 2, rest]
                v, i = block(lines, i, ind + 2)
            else:
                v, i = scalar(rest), i + 1
            out.append(v)
        return out, i
    out = {}
    while i < len(lines) and lines[i][0] == ind and not lines[i][1].startswith("- "):
        k, _, rest = lines[i][1].partition(":")
        rest = rest.strip()
        if rest == "":
            if i + 1 < len(lines) and lines[i + 1][0] > ind:
                v, i = block(lines, i + 1, lines[i + 1][0])
            else:
                v, i = None, i + 1
        else:
            v, i = scalar(rest), i + 1
        out[k.strip()] = v
    return out, i


# ---------------------------------------------------------------- loading
class LoadError(Exception):
    pass


def allow_state(r, rule, doc=None):
    """enabled only with both halves; DEFECT allow-declared-only / allow-flag-only take one half for both."""
    d = rule in (r.get("accept_risk") or []); f = rule in FLAGS
    if DEFECT == "allow-declared-only":
        f = f or d
    if DEFECT == "allow-flag-only":
        d = d or f
    # the v1.21 forms read as an allowance (what a product that kept them would do)
    if doc is not None and rule == "writable-parent" and DEFECT == "writable-old-form-ok" and os.path.dirname((r.get("with") or {}).get("path", "")) in (doc.get("allow_writable_parents") or []):
        d = f = True
    if rule == "crypto-policy-weaker" and DEFECT == "allow-weaker-ok" and (r.get("with") or {}).get("allow_weaker"):
        d = f = True
    return "enabled" if d and f else "declared" if d else "flag" if f else "neither"


def hint(rule, state):
    if state == "declared":
        return "This resource declares accept_risk: [%s], but this run does not enable it: run with --accept-risk %s if you mean it." % (rule, rule)
    if state == "flag":
        return "This run enables --accept-risk %s, but this resource does not declare it: declare accept_risk: [%s] on this resource if you mean it." % (rule, rule)
    return "Declare accept_risk: [%s] on this resource and run with --accept-risk %s if you mean it." % (rule, rule)


def use(rule, r, reason):
    if DEFECT != "allowance-unrecorded" and (rule, r["id"], reason) not in USED:
        USED.append((rule, r["id"], reason))


def run_notes(doc):
    out, declared = [], {}
    for r in doc.get("resources") or []:
        for x in r.get("accept_risk") or []:
            declared.setdefault(x, []).append(r["id"])
    for x in sorted(declared):
        if x not in FLAGS:
            out.append("accept_risk %s is declared but not enabled for this run (resources: %s): the rule refuses as without an allowance; run with --accept-risk %s to enable it" % (x, ", ".join(declared[x]), x))
    for x in sorted(set(FLAGS)):
        if x not in declared:
            out.append("--accept-risk %s is enabled but no resource declares it: it has no effect in this run" % x)
    return out


def writable_refusal(p, wp, st):
    return ("parent path %s grants group or other write access; refusing unsafe path (drwxrwxrwx); it has no sticky bit, so another user could "
            "replace entries below it: remove that write access (for example mode 0755), set the sticky bit on a directory owned by root, or "
            "use another location. Publishing a whole file directly in such a directory is a rule (writable-parent) an administrator may accept: %s" % (wp, hint("writable-parent", st)))


def writable_operation(p, wp, op):
    return ("%s is in %s, a directory other accounts can write to (accept_risk writable-parent allows only publishing a whole file or removing one there): %s is not supported there" % (p, wp, op))


def facts():
    osr = {}
    for l in open(hp("/etc/os-release")):
        k, _, v = l.strip().partition("=")
        osr[k] = v.strip('"')
    fam = "redhat" if re.search(r"\b(rhel|fedora)\b", osr.get("ID", "") + " " + osr.get("ID_LIKE", "")) else "debian"
    return {"family": fam, "major": int(osr.get("VERSION_ID", "0").split(".")[0])}


def expand(path, label_prefix="", chain=()):
    """[(label, recipe path)], nested bundles count."""
    d = yload(open(path).read())
    if "recipes" not in d:
        return [(label_prefix + os.path.splitext(os.path.basename(path))[0], path)], 0
    out, nested = [], 0
    base = os.path.dirname(path)
    for e in d["recipes"]:
        p = os.path.join(base, e)
        if os.path.isdir(p):
            p = os.path.join(p, "bundle.yaml")
        sub = yload(open(p).read())
        if "recipes" in sub:
            name = sub.get("name") or os.path.basename(os.path.dirname(p))
            pref = "" if DEFECT == "nested-label" else label_prefix + name + "/"
            items, n = expand(p, pref)
            out += items; nested += 1 + n
        else:
            out.append((label_prefix + os.path.splitext(os.path.basename(p))[0], p))
    return out, nested


def check_recipe(path, doc):
    awp = doc.get("allow_writable_parents")
    if awp is not None and DEFECT != "writable-old-form-ok":
        raise LoadError("%s: allow_writable_parents was replaced in v1.22.0 (it lists %s): declare accept_risk: [writable-parent] on each "
                        "resource that publishes a whole file directly in such a directory and run with --accept-risk writable-parent" % (path, ", ".join(awp)))
    for r in doc.get("resources") or []:
        w = r.get("with") or {}
        for x in r.get("accept_risk") or []:
            if x not in RULES:
                raise LoadError("%s: accept_risk: unknown rule %s (valid: %s)" % (r["id"], x, ", ".join(RULES)))
        if r["type"] == "crypto_policy" and "allow_weaker" in w and DEFECT != "allow-weaker-ok":
            raise LoadError("%s: allow_weaker was replaced in v1.22.0: declare accept_risk: [crypto-policy-weaker] on this resource and run with --accept-risk crypto-policy-weaker" % r["id"])
        if r["type"] == "dnf_repository" and w.get("gpgcheck") is False and "package-trust" not in (r.get("accept_risk") or []) and DEFECT != "gpgcheck-false-ok" \
                and not (DEFECT == "allow-flag-only" and "package-trust" in FLAGS):
            raise LoadError("%s: dnf_repository: gpgcheck false would switch package signature checking off (rule package-trust). %s" % (r["id"], hint("package-trust", "neither")))
        if r["type"] == "template" and DEFECT != "template-late":
            src = os.path.join(os.path.dirname(path), w["source"])
            for name in re.findall(r"\{\{\s*vars\.(\w+)\s*\}\}", open(src).read()):
                if name not in (doc.get("vars") or {}):
                    raise LoadError("resource %s: template %s references the undefined variable vars.%s" % (r["id"], src, name))


# ---------------------------------------------------------------- host
def owner(p):
    return load_state()["owners"].get(p, "root:root")


def set_owner(p, o, g):
    s = load_state(); s["owners"][p] = "%s:%s" % (o or "root", g or "root"); save_state(s)


def exists(p):
    return os.path.lexists(hp(p))


def mode(p):
    return os.lstat(hp(p)).st_mode & 0o7777


def writable_parent(p):
    d = os.path.dirname(p)
    if not os.path.isdir(hp(d)):
        return None
    m = os.stat(hp(d)).st_mode
    return d if (m & 0o022) and not (m & 0o1000) else None


def read(p):
    return open(hp(p)).read() if os.path.isfile(hp(p)) else None


def publish(p, content, md, own=("root", "root")):
    d = os.path.dirname(hp(p))
    stage = os.path.join(d, ".sinter-stage.ab12cd34")
    os.mkdir(stage)
    t = os.path.join(stage, "f")
    open(t, "w").write(content)
    os.chmod(t, md)
    os.rename(t, hp(p))
    if DEFECT != "stage-left":
        os.rmdir(stage)
    set_owner(p, *own)


class Fail(Exception):
    pass


class Unknown(Exception):
    pass


def carry_covers(carry, p):
    return carry["opaque"] or any(p == q or p.startswith(q + "/") for q in carry["paths"])


NOTES = [[]]   # the notes of the resource being handled (set per resource)
CUR_DOC = [None]   # the recipe being run


def parent_ok(p, carry, mode_):
    # DESIGN §29 / §49.1: a parent an earlier planned change creates defers
    # only the parent path check; the change itself is decided (a note, not
    # unknown). DEFECT nested-unknown restores the RC 2 harness's wrong model.
    d = os.path.dirname(p)
    if os.path.isdir(hp(d)):
        return True
    if mode_ == "plan" and DEFECT != "no-carry" and carry_covers(carry, d):
        if DEFECT == "nested-unknown":
            raise Unknown("its parent is created by an earlier change: %s" % carry_name(carry, d))
        NOTES[0].append("parent path check deferred to apply: parent directory %s does not exist (%s)" % (d, carry_name(carry, d)))
        return True
    raise Fail("parent directory %s does not exist" % d)


def carry_name(carry, p):
    for q, who in carry["paths"].items():
        if p == q or p.startswith(q + "/"):
            return who
    return carry["opaque"] or "an earlier change"


def account_ok(name, kind, carry, mode_):
    if name is None or name == "root":
        return True
    s = load_state()
    if name in s["users" if kind == "user" else "groups"]:
        return True
    if mode_ == "plan" and DEFECT != "no-carry" and name in carry["accounts"]:
        raise Unknown("account %s is created first by %s" % (name, carry["accounts"][name]))
    raise Fail("%s %s does not exist; declare it with creates_accounts, or a user/group resource" % (kind, name))


def platform_dnf4(rid, t):
    p = hp("/usr/bin/dnf")
    if not os.path.islink(p) and DEFECT == "refusal-other-text":
        raise Fail("%s: %s is not supported on this host: /usr/bin/dnf is not a symbolic link to a DNF 4 program, so the DNF generation cannot be told (only DNF 4 is supported)" % (rid, t))
    if not os.path.islink(p):
        raise Fail("%s: %s is not supported on this host (its package manager is not DNF)" % (rid, t))
    if "dnf5" in os.readlink(p):
        raise Fail("%s: %s is not supported on this host: it uses DNF 5, which this type does not support in this release" % (rid, t))


# ---------------------------------------------------------------- types
# each returns (current_ok, details) for audit/plan, and apply() mutates
def t_directory(r, w, mode_, carry, run):
    p = w["path"]; md = int(str(w.get("mode", "0755")), 8)
    wp = writable_parent(p)
    if wp:
        st = allow_state(r, "writable-parent", CUR_DOC[0])
        raise Fail(writable_operation(p, wp, "a directory") if st == "enabled" else writable_refusal(p, wp, st))
    if exists(p):
        diffs = []
        if mode(p) != md:
            diffs.append(("mode", oct(mode(p)), oct(md)))
        want = "%s:%s" % (w.get("owner") or owner(p).split(":")[0], w.get("group") or owner(p).split(":")[1])
        if owner(p) != want and mode_ != "audit":
            account_ok(w.get("owner"), "user", carry, mode_); account_ok(w.get("group"), "group", carry, mode_)
        if owner(p) != want:
            diffs.append(("owner", owner(p), want))
        if not diffs:
            return []
        if run:
            os.chmod(hp(p), md); set_owner(p, w.get("owner"), w.get("group"))
        return diffs
    if mode_ == "audit":
        return [("state", "absent", "present")]
    missing = []
    d = os.path.dirname(p)
    while not os.path.isdir(hp(d)):
        missing.append(d); d = os.path.dirname(d)
    if missing and not w.get("parents"):
        parent_ok(p, carry, mode_)
    if missing and mode_ == "plan" and not w.get("parents") is True:
        pass
    account_ok(w.get("owner"), "user", carry, mode_); account_ok(w.get("group"), "group", carry, mode_)
    if run:
        for m in reversed(missing):
            os.mkdir(hp(m)); os.chmod(hp(m), 0o755); set_owner(m, "root", "root")
        if DEFECT == "parents-touch" and missing:
            os.chmod(hp(d), 0o755)
        os.mkdir(hp(p)); os.chmod(hp(p), md)
        o = "root" if DEFECT == "carry-owner" else w.get("owner")
        set_owner(p, o, w.get("group") if DEFECT != "carry-owner" else "root")
    for m in missing:
        carry["paths"][m] = carry["me"]
    return [("state", "absent", "present")]


def file_meta(p, w):
    d = []
    md = w.get("mode")
    if md is not None and mode(p) != int(str(md), 8):
        d.append(("mode", oct(mode(p)), str(md)))
    return d


def t_file(r, w, mode_, carry, run, content=None, ctx=None):
    p = w["path"]
    want = content if content is not None else w.get("content", "")
    st = w.get("state", "present")
    wp = writable_parent(p)
    notes = ctx["notes"]
    if wp and mode_ == "audit":
        # audit observes (read-only, no run flag); the note says whether the resource declares the allowance
        notes.append("parent %s is writable by other accounts: observed without following links; %s" % (
            wp, "the resource declares accept_risk writable-parent" if "writable-parent" in (r.get("accept_risk") or []) else "Sinter refuses to change this path"))
    elif wp:
        st = allow_state(r, "writable-parent", CUR_DOC[0])
        if st != "enabled" or DEFECT == "writable-refuse":
            raise Fail(writable_refusal(p, wp, st))
        notes.append("parent %s is writable by other accounts; allowed by accept_risk writable-parent" % wp)
        use("writable-parent", r, "parent %s is writable by other accounts" % wp)
    if st == "absent":
        if not exists(p):
            return []
        if run:
            os.remove(hp(p))
        return [("state", "present", "absent")]
    if mode_ != "audit":
        try:
            parent_ok(p, carry, mode_)
        except Unknown:
            carry["paths"][p] = carry["me"]
            raise
        account_ok(w.get("owner"), "user", carry, mode_)
    elif not os.path.isdir(hp(os.path.dirname(p))):
        return [("state", "absent", "present")]
    cur = read(p)
    if cur is None:
        if mode_ == "audit":
            return [("state", "absent", "present")]
        if run:
            publish(p, want, int(str(w.get("mode", "0644")), 8), (w.get("owner"), w.get("group")))
        carry["paths"][p] = carry["me"]
        return [("content", "", want)]
    diffs = []
    if cur != want:
        if wp and DEFECT != "planted-leak":
            ctx["diff"] = {"type": "summary", "current": "%d bytes, content differs (not shown)" % len(cur), "desired": "%d bytes" % len(want)}
        else:
            ctx["diff"] = {"type": "text", "removed": cur.splitlines(), "added": want.splitlines()}
        diffs.append(("content", "differs", "declared"))
    diffs += file_meta(p, w)
    if diffs and cur == want and wp and DEFECT != "writable-meta" and mode_ != "audit":
        raise Fail(writable_operation(p, wp, "a change of owner, group or mode alone"))
    if diffs and run:
        publish(p, want, int(str(w.get("mode") or "%o" % mode(p)), 8), (w.get("owner"), w.get("group")))
    if diffs:
        carry["paths"][p] = carry["me"]
    return diffs


def render(src, doc):
    v = {k: (x.get("value") if isinstance(x, dict) else x) for k, x in (doc.get("vars") or {}).items()}
    return re.sub(r"\{\{\s*vars\.(\w+)\s*\}\}", lambda m: str(v[m.group(1)]), open(src).read())


def merge_edit(text, w, ctx):
    st = w.get("state", "present"); m = w["merge"]
    lines = text.split("\n")[:-1] if text else []
    if m == "line":
        ln = w["line"]
        if st == "present":
            if ln not in lines or DEFECT == "merge-dup":
                lines.append(ln)
        else:
            lines = [l for l in lines if l != ln]
    elif m == "block":
        b = "# BEGIN SINTER MANAGED BLOCK %s" % w["marker"]; e = "# END SINTER MANAGED BLOCK %s" % w["marker"]
        if b in lines:
            i, j = lines.index(b), lines.index(e)
            del lines[i:j + 1]
            if st == "present":
                lines[i:i] = [b] + w["content"].split("\n")[:-1] + [e]
        elif st == "present":
            lines += [b] + w["content"].split("\n")[:-1] + [e]
    else:
        k = w["key"]; idx = [i for i, l in enumerate(lines) if l.split("=", 1)[0] == k]
        if st == "present":
            if idx:
                lines[idx[0]] = "%s=%s" % (k, w["value"])
            else:
                lines.append("%s=%s" % (k, w["value"]))
        elif idx:
            del lines[idx[0]]
    return "\n".join(lines) + ("\n" if lines else "")


def t_file_merge(r, w, mode_, carry, run, ctx):
    p = w["path"]
    wp = writable_parent(p)
    if wp:
        st = allow_state(r, "writable-parent", CUR_DOC[0])
        if st != "enabled":
            raise Fail(writable_refusal(p, wp, st))
        ctx["notes"].append("parent %s is writable by other accounts; allowed by accept_risk writable-parent" % wp)
        use("writable-parent", r, "parent %s is writable by other accounts" % wp)
    cur = read(p)
    if cur is None:
        return [] if w.get("state") == "absent" else [("state", "absent", "present")]
    if wp and w.get("mode") and (int(str(w["mode"]), 8) & 0o444 & ~mode(p)):
        raise Fail("%s: the file is in %s, a directory other accounts can write to, so the existing file may be one another account put there; file_merge keeps its content and does not make it readable by more accounts than the existing file: mode" % (r["id"], wp))
    new = merge_edit(cur, w, ctx)
    if new == cur:
        return []
    if run:
        publish(p, new, mode(p), tuple(owner(p).split(":")))
    return [(w["merge"], "differs", "declared")]


def read_ini_sections(p):
    secs, cur = {}, None
    for l in (read(p) or "").split("\n"):
        m = re.match(r"^\[(.+)\]$", l)
        if m:
            cur = m.group(1); secs[cur] = {}
        elif cur and "=" in l:
            k, _, v = l.partition("="); secs[cur][k.strip()] = v.strip()
    return secs


def t_dnf_repository(r, w, mode_, carry, run):
    platform_dnf4(r["id"], "dnf_repository")
    p = w.get("file") or "/etc/yum.repos.d/%s.repo" % w["name"]
    secs = read_ini_sections(p); n = w["name"]
    if w.get("state") == "absent":
        if n not in secs:
            return []
        if run:
            out, skip = [], False
            for l in read(p).split("\n"):
                if l == "[%s]" % n:
                    skip = True; continue
                if skip and l.startswith("["):
                    skip = False
                if not skip:
                    out.append(l)
            text = "\n".join(out).strip("\n")
            open(hp(p), "w").write(text + "\n" if text else "")
        return [("state", "present", "absent")]
    want = {}
    if "description" in w:
        want["name"] = w["description"]
    for k in ("baseurl", "mirrorlist", "metalink", "gpgkey"):
        if k in w:
            want[k] = w[k]
    want["enabled"] = "1" if w.get("enabled", True) and DEFECT != "repo-enabled" or DEFECT == "repo-enabled" else "0"
    want["gpgcheck"] = "1"
    if w.get("gpgcheck") is False:
        # v1.22.0 rule package-trust: declared (else a load error) and enabled by the run
        st = allow_state(r, "package-trust")
        why = "dnf_repository %s in %s: would change the package source of a repository whose section has no gpgcheck=1" % (n, p)
        if mode_ == "audit":
            want["gpgcheck"] = "0"   # audit compares the declared keys and changes nothing
        elif DEFECT == "gpgcheck-false-ok" or (st == "enabled" and DEFECT != "package-trust-ignored"):
            want["gpgcheck"] = "0"
            if st == "enabled":
                use("package-trust", r, why)
        else:
            raise Fail("%s: refusing to change the package source of the repository %s in %s: its section has no gpgcheck=1; declare gpgcheck: true; "
                       "Sinter does not enable a repository whose packages are not signature-checked (rule package-trust). %s" % (r["id"], n, p, hint("package-trust", st)))
    if w.get("repo_gpgcheck"):
        want["repo_gpgcheck"] = "1"
    have = secs.get(n)
    if have is not None and all(have.get(k) == v for k, v in want.items()):
        return []
    if mode_ == "audit":
        return [("state", "absent", "present")]
    if run:
        body = "[%s]\n" % n + "".join("%s=%s\n" % (k, want[k]) for k in ("name", "baseurl", "mirrorlist", "metalink", "enabled", "gpgcheck", "repo_gpgcheck", "gpgkey") if k in want)
        old = read(p) or ""
        if have is None:
            open(hp(p), "w").write(old + ("\n" if old and not old.endswith("\n\n") else "") + body)
        else:
            raise Fail("fake: editing an existing section is not modelled")
        os.chmod(hp(p), 0o644)
    carry["paths"][p] = carry["me"]
    return [("state", "absent", "present")]


def module_state(name):
    t = read("/etc/dnf/modules.d/%s.module" % name)
    if t is None:
        return "", ""
    st = re.search(r"^state=(.*)$", t, re.M); sm = re.search(r"^stream=(.*)$", t, re.M)
    return (st.group(1) if st else ""), (sm.group(1) if sm else "")


def t_dnf_module(r, w, mode_, carry, run):
    platform_dnf4(r["id"], "dnf_module")
    n = w["name"]; st, sm = module_state(n); want = w["state"]
    ok = (want == "enabled" and st == "enabled" and sm == str(w.get("stream"))) or (want == "disabled" and st == "disabled") or (want == "reset" and st == "")
    if ok:
        return []
    if mode_ == "plan":
        carry["opaque"] = carry["opaque"] or carry["me"]
        return [("state", st or "default", want)]
    if mode_ == "audit":
        return [("state", st or "default", want)]
    if load_state().get("no_module_streams") and want == "enabled":
        raise Fail("%s: dnf exited 1 (no such module); run dnf module list %s on the target" % (r["id"], n))
    if DEFECT == "module-noverify" and want == "disabled":
        return [("state", st, want)]
    os.makedirs(hp("/etc/dnf/modules.d"), exist_ok=True)
    open(hp("/etc/dnf/modules.d/%s.module" % n), "w").write("[%s]\nname=%s\nstream=%s\nprofiles=\nstate=%s\n" % (
        n, n, w.get("stream", sm) if want == "enabled" else sm, "" if want == "reset" else want))
    return [("state", st or "default", want)]


def t_crypto_policy(r, w, mode_, carry, run):
    tool = hp("/usr/bin/update-crypto-policies")
    if not os.path.exists(tool) and DEFECT == "refusal-other-text":
        raise Fail("%s: crypto_policy is not supported on this host (its configuration is not readable)" % r["id"])
    if not os.path.exists(tool):
        raise Fail("%s: crypto_policy is not supported on this host (update-crypto-policies was not found)" % r["id"])
    s = load_state(); cur = s["crypto"]; want = w["policy"]
    if cur == want:
        return []
    if mode_ == "audit":
        return [("policy", cur, want)]
    for sub in want.split(":")[1:]:
        if not os.path.exists(hp("/usr/share/crypto-policies/policies/modules/%s.pmod" % sub)):
            raise Fail("%s: the module %s is not defined on this host (looked for /usr/share/crypto-policies/policies/modules/%s.pmod)" % (r["id"], sub, sub))
    if "NO-SHA1" in cur.split(":") and "NO-SHA1" not in want.split(":") and DEFECT != "crypto-weaken":
        why = "the hardening subpolicy NO-SHA1 is applied on the host and missing from the declared policy; removing it weakens the policy (rule crypto-policy-weaker)"
        st = allow_state(r, "crypto-policy-weaker")
        if st != "enabled":
            raise Fail("%s: %s. %s" % (r["id"], why, hint("crypto-policy-weaker", st)))
        use("crypto-policy-weaker", r, "crypto_policy: " + why)
    if run:
        s["crypto"] = want; save_state(s)
    return [("policy", cur, want)]


def boot_order(name, own):
    """[(path, value)] of the settings of name in the boot order (file name order)."""
    files = []
    for d in ("/usr/lib/sysctl.d", "/run/sysctl.d", "/etc/sysctl.d"):
        if os.path.isdir(hp(d)):
            files += [(f, d + "/" + f) for f in os.listdir(hp(d)) if f.endswith(".conf")]
    out = []
    for _, p in sorted(files):
        for l in (read(p) or "").split("\n"):
            k, _, v = l.partition("=")
            if k.strip() == name:
                out.append((p, v.strip()))
    return out


def t_sysctl(r, w, mode_, carry, run, ctx):
    n = w["name"]; f = "/etc/sysctl.d/90-sinter-%s.conf" % n
    if w.get("state") == "absent":
        if not exists(f):
            return []
        if run:
            os.remove(hp(f))
        ctx["notes"].append("the running value is not reset")
        return [("persistent", "present", "absent")]
    v = str(w["value"]); body = "# Managed by Sinter (sysctl). Local changes are replaced.\n%s = %s\n" % (n, v)
    s = load_state(); diffs = []
    if s["sysctl"].get(n) != v:
        diffs.append(("runtime", s["sysctl"].get(n), v))
    if read(f) != body:
        diffs.append(("persistent", "differs", "declared"))
    if mode_ == "audit" and DEFECT != "sysctl-noboot":
        eff = boot_order(n, f)
        if eff and eff[-1][1] != v:
            diffs.append(("boot", "%s (from %s)" % (eff[-1][1], eff[-1][0]), v))
    if diffs and run:
        open(hp(f), "w").write(body); os.chmod(hp(f), 0o644)
        s = load_state(); s["sysctl"][n] = v; save_state(s)
    return diffs


def t_hostname(r, w, mode_, carry, run):
    s = load_state(); n = w["name"]
    if s["hostname"]["static"] == n:
        return []
    if run:
        if DEFECT == "hostname-transient":
            s["hostname"]["transient"] = n
        else:
            s["hostname"]["static"] = s["hostname"]["transient"] = n
            open(hp("/etc/hostname"), "w").write(n + "\n")
        save_state(s)
    return [("static", s["hostname"]["static"], n)]


def t_timezone(r, w, mode_, carry, run):
    cur = os.readlink(hp("/etc/localtime")) if os.path.islink(hp("/etc/localtime")) else None
    if cur is None:
        raise Fail("/etc/localtime is a regular file (a copied zone file)")
    if cur.split("zoneinfo/", 1)[1] == w["name"]:
        return []
    if run:
        os.remove(hp("/etc/localtime"))
        if DEFECT == "tz-copy":
            shutil.copy(hp("/usr/share/zoneinfo/" + w["name"]), hp("/etc/localtime"))
        else:
            os.symlink("../usr/share/zoneinfo/" + w["name"], hp("/etc/localtime"))
    return [("timezone", cur, w["name"])]


def t_locale(r, w, mode_, carry, run):
    f = "/etc/default/locale" if facts()["family"] == "debian" else "/etc/locale.conf"
    link = None
    if os.path.islink(hp(f)):
        # DESIGN §61 (RC 3): only the Debian family's link to /etc/locale.conf
        # is followed; DEFECT locale-symlink-refused is RC 2's behaviour
        link = os.readlink(hp(f))
        if f != "/etc/default/locale" or link not in ("../locale.conf", "/etc/locale.conf") or DEFECT == "locale-symlink-refused":
            raise Fail("%s: the default locale could not be observed: %s is a symlink to another target" % (r["id"], f))
        if DEFECT == "locale-replace-link" and run:
            os.remove(hp(f))
        else:
            f = "/etc/locale.conf"
    t = read(f) or ""
    m = re.search(r"^LANG=\"?([^\"\n]*)\"?$", t, re.M)
    if m and m.group(1) == w["lang"]:
        return []
    if run:
        v = "C.utf8" if DEFECT == "locale-spelling" else w["lang"]
        lines = [l for l in t.split("\n") if l and not l.startswith("LANG=")]
        open(hp(f), "w").write("LANG=%s\n" % v + "".join(l + "\n" for l in lines))
        s = load_state(); s.setdefault("manager_env", {})["LANG"] = v; save_state(s)   # as systemd-localed does
    return [("LANG", m.group(1) if m else "(not set)", w["lang"])]


def t_kernel_module(r, w, mode_, carry, run):
    n = w["name"].replace("-", "_"); f = "/etc/modules-load.d/sinter-%s.conf" % n
    body = "# Managed by Sinter (kernel_module). Local changes are replaced.\n%s\n" % n
    if w.get("state") == "absent":
        if not exists(f):
            return []
        if run:
            os.remove(hp(f))
        return [("persistent", "present", "absent")]
    diffs = []
    if not os.path.isdir(hp("/sys/module/" + n)):
        if mode_ != "audit" and load_state().get("no_dummy"):
            raise Fail("%s: module %s is not available for the running kernel; nothing was changed" % (r["id"], n))
        diffs.append(("loaded", "not loaded", "loaded"))
    if read(f) != body:
        diffs.append(("persistent", "differs", "declared"))
    if diffs and run:
        open(hp(f), "w").write(body)
        if DEFECT != "kmod-noload":
            os.makedirs(hp("/sys/module/" + n), exist_ok=True)
    return diffs


def t_package(r, w, mode_, carry, run):
    s = load_state(); n = w["name"]; inst = n in s["packages"]
    if (w.get("state", "present") == "present") == inst:
        return []
    if mode_ == "plan":
        carry["opaque"] = carry["opaque"] or carry["me"]
        for a in (w.get("creates_accounts") or {}).get("users", []) + (w.get("creates_accounts") or {}).get("groups", []):
            carry["accounts"][a] = carry["me"]
        carry["install"] = carry["install"] or carry["me"]
    if run:
        if w.get("state", "present") == "present":
            s["packages"].append(n)
            if n == "tuned":
                # a dependency the install adds (V0 H-1: the restore must remove it too); kept when it was there
                for dep in s.get("tuned_deps", ["tuned-fake-dep"]):
                    if dep not in s["packages"]:
                        s["packages"].append(dep)
                os.makedirs(hp("/usr/sbin"), exist_ok=True); open(hp("/usr/sbin/tuned-adm"), "w").write("")
                os.makedirs(hp("/etc/tuned"), exist_ok=True)
                s["units"].append("tuned")
            if n == "postgresql17-server":
                s["packages"] += ["postgresql17", "postgresql17-libs"]
                s.setdefault("keys", []).append("gpg-pubkey-08b40d20-416c3a2b")   # the PGDG key the install imports
                for pool in ("users", "groups"):
                    if "postgres" not in s[pool]:
                        s[pool].append("postgres")
                s["units"].append("postgresql-17")
        else:
            s["packages"].remove(n)
        save_state(s)
    return [("state", "absent" if not inst else "present", w.get("state", "present"))]


def t_service(r, w, mode_, carry, run):
    s = load_state(); n = w["name"]
    if n not in s["units"]:
        if mode_ == "plan" and carry["install"] and DEFECT != "no-carry":
            raise Unknown("unit %s not found; %s is planned to be installed first" % (n, carry["install"]))
        raise Fail("unit %s.service not found" % n)
    sv = s["services"].setdefault(n, {"active": False, "enabled": False})
    want_a = w.get("state", "running") == "running"; want_e = w.get("enabled")
    diffs = []
    if sv["active"] != want_a:
        diffs.append(("state", sv["active"], want_a))
    if want_e is not None and sv["enabled"] != want_e:
        diffs.append(("enabled", sv["enabled"], want_e))
    if diffs and run and not (DEFECT == "tuned-nostart" and n == "tuned"):
        sv["active"] = want_a
        if want_e is not None:
            sv["enabled"] = want_e
        save_state(s)
    return diffs


def t_tuned(r, w, mode_, carry, run, ctx):
    if not os.path.exists(hp("/usr/sbin/tuned-adm")):
        if mode_ == "plan" and carry["opaque"]:
            raise Unknown("tuned-adm may be provided by %s" % carry["opaque"])
        raise Fail("%s: tuned is not supported on this host (tuned-adm was not found); install it with a package resource" % r["id"])
    cur = (read("/etc/tuned/active_profile") or "").strip()
    want = "" if w.get("state") == "off" else w["profile"]
    s = load_state()
    # the host's answer of tuned-adm verify (FAKE_STATE tuned_verify, default applied); DESIGN §57.5 / §57.6
    applied = s.get("tuned_verify", "applied") == "applied" or DEFECT == "tuned-verify-claims-applied"
    if cur == want:
        if mode_ == "audit" and want and w.get("verify") and DEFECT != "tuned-noverify":
            if not applied:
                return [("applied", "tuned-adm verify reports that the system differs from the selected profile (exit 1)", "the selected profile is applied")]
            ctx["reason"] = "the selected profile matches, tuned.service is active and tuned-adm verify reports the profile as applied"
        return []
    if mode_ == "audit":
        return [("profile", cur, want)]
    if mode_ == "plan":
        return [("profile", cur, want)]
    if not s["services"].get("tuned", {}).get("active"):
        raise Fail("TuneD is installed but its service is not running (tuned.service is inactive); start it with a service resource (Sinter does not start it)")
    if not (DEFECT == "tuned-off-noop" and not want):
        open(hp("/etc/tuned/active_profile"), "w").write(want + "\n" if want else "")
    if want and w.get("verify") and DEFECT != "tuned-noverify":
        if applied:
            ctx["notes"].append("verify: tuned-adm verify reports the selected profile as applied")
        elif DEFECT != "tuned-verify-no-fail":
            ctx["verify_failed"] = "the profile was selected, but tuned-adm verify reports that the system differs from it (exit 1): the selection changed, the tuning did not verify"
    return [("profile", cur, want)]


def t_user(r, w, mode_, carry, run):
    s = load_state(); n = w["name"]
    if n in s["users"]:
        return []
    if mode_ == "plan":
        carry["accounts"][n] = carry["me"]
    if w.get("group"):
        account_ok(w["group"], "group", carry, mode_)
    if run:
        s["users"].append(n); save_state(s)
    return [("state", "absent", "present")]


def t_group(r, w, mode_, carry, run):
    s = load_state(); n = w["name"]
    if n in s["groups"]:
        return []
    if mode_ == "plan":
        carry["accounts"][n] = carry["me"]
    if run:
        s["groups"].append(n); save_state(s)
    return [("state", "absent", "present")]


def t_command(r, w, mode_, carry, run):
    if mode_ == "audit":
        return "na"
    if exists(w["creates"]):
        return "guard"
    if mode_ == "plan":
        carry["opaque"] = carry["opaque"] or carry["me"]
        if DEFECT == "plan-runs-initdb":
            make_cluster(w["creates"])
        raise Unknown("the command may run")
    if run:
        make_cluster(w["creates"])
    return [("ran", "", "")]


def make_cluster(creates):
    """What postgresql-17-setup initdb leaves: a 0700 cluster of postgres with
    PG_VERSION and global/pg_control."""
    dd = os.path.dirname(creates)
    os.makedirs(hp(dd + "/global"), exist_ok=True)
    open(hp(creates), "w").write("17\n")
    open(hp(dd + "/global/pg_control"), "w").write("control")
    os.chmod(hp(dd), 0o700)
    set_owner(dd, "postgres", "postgres")


# ---------------------------------------------------------------- probes (v1.18.0 F3 / PG1a)
def pg_data_dir_state(spec):
    """The postgresql_data_dir classification (DESIGN §11, design §15.3), in its
    order, over the fake host: nothing followed."""
    p = spec["path"]
    if DEFECT == "probe-says-initialized":
        return "initialized"
    if os.path.islink(hp(p)):
        return "symlink"
    if exists(p) and not os.path.isdir(hp(p)):
        return "not_empty_unrecognized"
    if not exists(p):
        return "absent"
    want = "%s:%s" % (spec.get("owner", "postgres"), spec.get("group", "postgres"))
    if owner(p) != want or mode(p) not in (0o700, 0o750):
        return "bad_ownership"
    if exists(p + "/postmaster.pid"):
        return "running"
    if not os.listdir(hp(p)):
        return "empty"
    pv = parse_pg_version(p + "/PG_VERSION")
    if pv is not None and pv != str(spec["major_version"]):
        return "version_mismatch"
    if pv is not None and os.path.isfile(hp(p + "/global/pg_control")):
        return "initialized"
    return "not_empty_unrecognized"


def parse_pg_version(p):
    """NB-2: the content of PG_VERSION as the probe reads it (src/probes.rs
    parse_pg_version, PG_VERSION_MAX_BYTES): a file of at most 16 bytes, UTF-8,
    one optional trailing newline, dot-separated non-empty runs of ASCII digits.
    Anything else (absent, longer, malformed) is no version: the directory is
    then not_empty_unrecognized, never version_mismatch. A link is never
    followed (the probe reads it without following)."""
    if os.path.islink(hp(p)) or not os.path.isfile(hp(p)):
        return None
    with open(hp(p), "rb") as f:
        b = f.read()
    if len(b) > 16:
        return None
    try:
        line = b.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if line.endswith("\n"):
        line = line[:-1]
    if not line or not all(part and all("0" <= c <= "9" for c in part) for part in line.split(".")):
        return None
    return line


def probe_value(doc, name, field):
    spec = (doc.get("probes") or {}).get(name)
    if spec is None or spec.get("type") != "postgresql_data_dir" or field != "state":
        raise LoadError("fake: probe %s.%s is not modelled" % (name, field))
    return pg_data_dir_state(spec)


# ---------------------------------------------------------------- one recipe
def when_ok(r, doc):
    c = r.get("when")
    if c is None:
        return True
    m = re.fullmatch(r"facts\.os\.version_major < (\d+)", c.strip())
    if m:
        return facts()["major"] < int(m.group(1))
    # v1.18.0 PG1a (04_initdb): probes.<n>.state == "<s>" joined by ||
    terms = [re.fullmatch(r'probes\.(\w+)\.(\w+) == "(\w+)"', t.strip()) for t in c.split("||")]
    if not all(terms):
        raise LoadError("fake: the condition %r is not modelled" % c)
    if DEFECT == "initdb-ignores-probe":
        return True
    return any(probe_value(doc, t.group(1), t.group(2)) == t.group(3) for t in terms)


def run_recipe(path, phase, label, carry, skip=()):
    doc = yload(open(path).read())
    check_recipe(path, doc)
    CUR_DOC[0] = doc
    resources, failed = [], False
    carry["me"] = None
    for r in doc.get("resources") or []:
        if r["id"] in skip:
            continue
        carry["me"] = "%s (recipe %s)" % (r["id"], label) if label else r["id"]
        w = r.get("with") or {}
        ctx = {"notes": [], "diff": None, "reason": None}
        NOTES[0] = ctx["notes"]
        out = {"id": r["id"], "type": r["type"], "change": "none", "unknown": False, "execution": "not_run",
               "verification": "not_performed", "disposition": "normal", "reason": None, "notes": ctx["notes"], "diff": None,
               "status": "compliant", "details": []}
        if not when_ok(r, doc):
            out["disposition"] = "skipped_by_condition"; out["status"] = "not_applicable"
            resources.append(out); continue
        if failed:
            out["disposition"] = "blocked_by_fail_fast"; resources.append(out); continue
        t = r["type"]; run = phase == "apply"
        try:
            if t in ("file", "template"):
                content = render(os.path.join(os.path.dirname(path), w["source"]), doc) if t == "template" else None
                diffs = t_file(r, w, phase, carry, run, content, ctx)
            elif t in ("file_merge", "sysctl", "tuned"):
                diffs = {"file_merge": t_file_merge, "sysctl": t_sysctl, "tuned": t_tuned}[t](r, w, phase, carry, run, ctx)
            else:
                diffs = globals()["t_" + t](r, w, phase, carry, run)
            if diffs == "guard":
                out["disposition"] = "guard_satisfied"; diffs = []
            elif diffs == "na":
                out["status"] = "not_auditable"; diffs = []
            if diffs:
                out["change"] = "changed"; out["status"] = "drift"
                out["details"] = [{"dimension": d[0], "observed": str(d[1]), "desired": str(d[2])} for d in diffs]
                if t in ("directory", "file", "template", "file_merge") and phase == "plan":
                    carry["paths"].setdefault(w.get("path", ""), carry["me"])
            if run:
                out["execution"] = "succeeded"; out["verification"] = "verified" if diffs else "not_performed"
            out["diff"] = ctx["diff"]
            if ctx["reason"]:
                out["reason"] = ctx["reason"]
            if t == "package" and diffs and DEFECT == "pg-noidem" and r["id"] == "pg_pkg" and phase == "apply":
                pass
            if ctx.get("verify_failed") and run:
                out["execution"] = "failed"; out["verification"] = "failed"; out["reason"] = ctx["verify_failed"]; failed = True
        except Unknown as e:
            out["unknown"] = True; out["change"] = "changed"; out["reason"] = "decided at apply: %s" % e
            carry["opaque"] = carry["opaque"] or (carry["me"] if t in ("command", "package") else carry["opaque"])
        except Fail as e:
            out["execution"] = "failed"; out["reason"] = str(e); out["status"] = "error"; failed = True
        if DEFECT == "pg-noidem" and phase == "apply" and r["id"] == "pg_hba" and out["change"] == "none":
            out["change"] = "changed"
        if DEFECT == "pg-audit-drift" and phase == "audit" and r["id"] == "pg_conf":
            out["status"] = "drift"
        if DEFECT == "fresh-audit-error" and phase == "audit" and out["status"] == "drift" and r["type"] == "file":
            out["status"] = "error"
        resources.append(out)
    if phase == "audit":
        sts = [x["status"] for x in resources]
        rc = 6 if "error" in sts else 7 if "drift" in sts else 0
        res = [{k: x[k] for k in ("id", "type", "status", "reason", "details")} for x in resources]
        return rc, {"mode": "audit", "status": "drift" if rc == 7 else "ok", "resources": res}
    rc = (4 if phase == "plan" else 5) if failed else 0
    res = [{k: x[k] for k in ("id", "type", "change", "unknown", "execution", "verification", "disposition", "reason", "notes", "diff")} for x in resources]
    d = {"mode": phase, "status": "success" if not failed else ("plan_error" if phase == "plan" else "apply_failed"), "resources": res}
    if USED:
        d["allowances"] = [{"rule": a, "resource": b, "host": "fixture-vm", "reason": c} for a, b, c in USED]
    # a refusal that ends a plan prints no run report, so no run notes (src/engine.rs: a resource error
    # in plan returns SinterError::plan; V0 finding H-3); apply reports the run, notes included
    notes = run_notes(doc) if not (phase == "plan" and failed) else []
    if DEFECT == "notes-missing-in-apply" and phase == "apply":
        notes = []
    if notes:
        d["allowance_notes"] = notes
    if doc.get("backup") and phase != "audit":
        d["backup"] = backup(doc, skip, phase)
    return rc, d


def backup(doc, skip, phase):
    b = doc["backup"]; ents = []
    for e in b["paths"]:
        p = e["path"] if isinstance(e, dict) else e
        need = [x for x in (e.get("resources") if isinstance(e, dict) else None) or [None] if x is None or x not in skip]
        if skip and not need and DEFECT != "backup-all":
            ents.append({"path": p, "status": "skipped", "reason": "SKIPPED_BY_USER"}); continue
        if phase == "apply" and exists(p):
            dst = hp(b["directory"] + "/run1" + p)
            os.makedirs(os.path.dirname(dst), exist_ok=True); shutil.copy(hp(p), dst)
            ents.append({"path": p, "status": "backed_up"})
        else:
            ents.append({"path": p, "status": "planned" if phase == "plan" else "absent"})
    return {"run_id": "run1", "entries": ents}


def new_carry():
    return {"paths": {}, "accounts": {}, "opaque": None, "install": None, "me": None}


def secrets_main():
    # DESIGN §65 stand-in: a synthetic "identity" (never a real age key) and a
    # reversible "encryption" good enough to prove the harness's checks.
    # Defects: keygen-mode (0644), keygen-leak (the key on stderr),
    # keygen-overwrite (an existing identity replaced), keygen-y-wrong.
    import base64, hashlib
    sub = A[1]; args = A[2:]
    def opt(f):
        return args[args.index(f) + 1] if f in args else None
    def pub_of(sec):
        return "age1" + hashlib.sha256(sec.encode()).hexdigest()[:40]
    if sub == "keygen" and "-y" not in args:
        out = opt("-o")
        if not out:
            sys.stderr.write("sinter: give the new identity file with -o\n"); return 2
        if os.path.lexists(out) and DEFECT != "keygen-overwrite":
            sys.stderr.write("sinter: %s already exists; an identity is never replaced\n" % out); return 2
        sec = "AGE-SECRET-KEY-1" + hashlib.sha256(os.urandom(16)).hexdigest().upper()
        fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644 if DEFECT == "keygen-mode" else 0o600)
        os.write(fd, ("# created: 2026-11-27T00:00:00Z\n# public key: %s\n%s\n" % (pub_of(sec), sec)).encode()); os.close(fd)
        if DEFECT == "keygen-mode":
            os.chmod(out, 0o644)
        sys.stderr.write("Public key: %s\n" % pub_of(sec))
        if DEFECT == "keygen-leak":
            sys.stderr.write("debug: %s\n" % sec)
        sys.stderr.write("sinter: created the private key %s (mode 600)\n" % out); return 0
    if sub == "keygen":
        secs = [l for l in open(opt("-y")).read().splitlines() if l.startswith("AGE-SECRET-KEY-1")]
        for x in secs:
            print(pub_of(x) + ("0" if DEFECT == "keygen-y-wrong" else ""))
        return 0 if secs else 1
    if sub == "encrypt":
        data = open(args[-1], "rb").read()
        open(opt("-o"), "w").write("age-encryption.org/v1\nTO %s\n%s\n" % (opt("-r"), base64.b64encode(data).decode())); return 0
    if sub == "decrypt":
        lines = open(args[-1]).read().splitlines()
        secs = [l for l in open(opt("-i")).read().splitlines() if l.startswith("AGE-SECRET-KEY-1")]
        if not any("TO " + pub_of(x) == lines[1] for x in secs):
            sys.stderr.write("sinter: no identity matches\n"); return 1
        sys.stdout.buffer.write(base64.b64decode(lines[2])); return 0
    return 99


def main():
    if A[0] == "secrets":
        return secrets_main()
    cmd, path = A[0], A[1]
    grab = os.environ.get("FAKE_GRAB")
    if grab:  # keep a copy of the recipe's directory for the real-binary test
        dst = os.path.join(grab, "r%03d" % len(os.listdir(grab)))
        shutil.copytree(os.path.dirname(os.path.abspath(path)), dst, ignore=shutil.ignore_patterns("*.json", "*.err", "*.out", "orig.*"))
        with open(os.path.join(grab, "list.txt"), "a") as f:
            f.write(os.path.join(dst, os.path.basename(path)) + "\n")
    skip = [A[i + 1] for i, x in enumerate(A) if x == "--skip-resource"]
    text = "--format" not in A
    try:
        items, nested = expand(path)
        if FLAGS and cmd not in ("plan", "apply"):
            sys.stderr.write("sinter: --accept-risk is for plan and apply\n"); return 2
        for x in FLAGS:
            if x not in RULES:
                sys.stderr.write("sinter: --accept-risk %s: unknown rule (valid: %s)\n" % (x, ", ".join(RULES))); return 2
        if cmd == "validate":
            for label, p in items:
                d = yload(open(p).read()); check_recipe(p, d)
                for r in d.get("resources") or []:
                    if "writable-parent" in (r.get("accept_risk") or []):
                        print("warning: %s declares accept_risk writable-parent: with --accept-risk writable-parent, Sinter publishes and removes whole "
                              "files directly in a directory other accounts can write to; those accounts can still replace or remove what Sinter wrote there" % r["id"])
            if len(items) > 1 or nested:
                print("ok: bundle %s: %d recipe(s) from %d nested bundle(s)" % (yload(open(path).read()).get("name"), len(items), nested))
            else:
                print("ok: recipe %s" % path)
            return 0
        if cmd not in ("plan", "apply", "audit"):
            return 99
        for label, p in items:
            check_recipe(p, yload(open(p).read()))
    except LoadError as e:
        sys.stderr.write("sinter: %s\n" % e); return 2
    bundle = yload(open(path).read()).get("recipes") is not None
    carry = new_carry(); execs = []; overall = 0
    for label, p in items:
        if cmd != "plan" or not bundle:
            carry = new_carry() if cmd != "plan" else carry
        rc, d = run_recipe(p, cmd, label if bundle else None, carry, skip)
        execs.append({"recipe": label, "exit_code": rc, "status": d["status"], "result": d})
        overall = max(overall, rc)
        if cmd == "apply" and rc:
            break
    if DEFECT == "pg-apply-fail" and cmd == "apply" and any(l.startswith("postgresql-pgdg17") or l.endswith("07_service") for l, _ in items):
        overall = 5; execs[-1]["exit_code"] = 5
    if bundle:
        doc = {"mode": cmd, "exit_code": overall, "bundle": {"name": yload(open(path).read()).get("name"), "recipes": [{"recipe": l} for l, _ in items]}, "executions": execs}
    else:
        doc = execs[0]["result"]
    if text:
        for r in (doc.get("resources") or [x for e in doc.get("executions", []) for x in e["result"]["resources"]]):
            print("%s %s %s" % (r["id"], r.get("change") or r.get("status"), r.get("reason") or ""))
            dd = r.get("diff")
            if dd and dd.get("type") == "text":
                print("\n".join(dd["removed"] + dd["added"]))
            elif dd:
                print("%s -> %s" % (dd["current"], dd["desired"]))
    else:
        print(json.dumps(doc, indent=2))
    return overall


if __name__ == "__main__":
    sys.exit(main())
'''

FAKE_TOOLS = r'''#!/usr/bin/env python3
"""Stand-ins for the host tools the v1160-checks section calls itself (one
script, dispatched on the name it is called by). They read and write the same
FAKE_ROOT and FAKE_STATE as the fake sinter. FAKE_DEFECT=sysctl-sticky makes
`sysctl -w` (the harness's own restore) leave the value as it is."""
import json, os, re, stat, sys, time

FR = os.environ["FAKE_ROOT"]; SP = os.environ["FAKE_STATE"]
DEFECT = os.environ.get("FAKE_DEFECT", "")
me = os.path.basename(sys.argv[0]); a = sys.argv[1:]


def S():
    return json.load(open(SP))


def W(s):
    json.dump(s, open(SP, "w"), sort_keys=True)


def hp(p):
    return FR + p


def rd(p):
    return open(hp(p)).read() if os.path.isfile(hp(p)) else None


if me == "sysctl":
    s = S()
    if a[0] == "-n":
        v = s["sysctl"].get(a[-1])
        if v is None:
            sys.exit(255)
        print(v); sys.exit(0)
    kv = [x for x in a if "=" in x][0]
    k, _, v = kv.partition("=")
    if DEFECT != "sysctl-sticky":
        s["sysctl"][k] = v; W(s)
    sys.exit(0)

if me == "hostnamectl":
    s = S(); h = s["hostname"]
    if a and a[0] in ("--static", "--transient", "--pretty") and len(a) == 1:
        print(h[a[0][2:]]); sys.exit(0)
    if "set-hostname" in a:
        name = a[a.index("set-hostname") + 1]
        sel = [x[2:] for x in a if x in ("--static", "--transient", "--pretty")] or ["static", "transient"]
        for k in sel:
            h[k] = name
        if "static" in sel:
            open(hp("/etc/hostname"), "w").write(name + "\n" if name else "")
        W(s); sys.exit(0)
    sys.exit(99)

if me == "timedatectl":
    z = a[a.index("set-timezone") + 1]
    os.remove(hp("/etc/localtime")); os.symlink("../usr/share/zoneinfo/" + z, hp("/etc/localtime"))
    sys.exit(0)

if me == "update-crypto-policies":
    s = S()
    if a == ["--show"]:
        print(s["crypto"]); sys.exit(0)
    if a[0] == "--set":
        s["crypto"] = a[1]; W(s); sys.exit(0)
    sys.exit(99)

if me == "tuned-adm":
    if a[0] == "recommend":
        print("virtual-guest"); sys.exit(0)
    if a[0] == "verify":
        v = S().get("tuned_verify", "applied")
        sys.exit({"applied": 0, "not_applied": 1}.get(v, 3))
    if a[0] == "profile":
        open(hp("/etc/tuned/active_profile"), "w").write(a[1] + "\n")
    elif a[0] == "off":
        open(hp("/etc/tuned/active_profile"), "w").write("")
    sys.exit(0)

def drop_package(s, n):
    if n in s["packages"]:
        s["packages"].remove(n)
    if n in s.get("keys", []):
        s["keys"].remove(n)
    if n == "tuned":
        for p in ("/usr/sbin/tuned-adm",):
            if os.path.exists(hp(p)):
                os.remove(hp(p))
        if "tuned" in s["units"]:
            s["units"].remove("tuned")


if me == "modprobe":
    if S().get("no_dummy"):
        sys.stderr.write("modprobe: FATAL: Module dummy not found in directory /lib/modules/6.0.0-fake\n"); sys.exit(1)
    if "-n" in a:
        print("insmod /lib/modules/6.0.0-fake/kernel/drivers/net/dummy.ko.xz numdummies=0"); sys.exit(0)
    os.makedirs(hp("/sys/module/dummy"), exist_ok=True); sys.exit(0)

if me == "rpm":
    s = S()
    if "-qa" in a:
        print("\n".join(sorted(s["packages"]))); sys.exit(0)
    if "-e" in a:   # v1.22.0 (V0 H-1/H-2): the harness removes exactly the names it lists
        if not s.get("remove_ignored"):
            for n in [x for x in a if not x.startswith("-")]:
                drop_package(s, n)
        W(s); sys.exit(0)
    if "gpg-pubkey" in a:
        if any("%{SUMMARY}" in x for x in a):
            print("PostgreSQL RPM Repository <synthetic@example.invalid> public key" if "postgresql17-server" in s["packages"] else "")
        else:   # name-version-release of every imported key
            print("\n".join(sorted(s.get("keys", []))))
        sys.exit(0)
    sys.exit(0 if a[-1] in s["packages"] else 1)

if me == "dpkg-query":
    if any("db:Status-Abbrev" in x for x in a):   # the installed set (v1.22.0 package snapshots)
        print("\n".join("ii  %s" % n for n in sorted(S()["packages"]))); sys.exit(0)
    print("install ok installed" if "tuned" in S()["packages"] else "unknown ok not-installed", end="")
    sys.exit(0)

if me == "apt-cache":
    c = S().get("tuned_candidate", "2.21.0-1")
    print("tuned:\n  Installed: (none)\n  Candidate: %s\n" % c); sys.exit(0)

if me in ("apt-get", "dnf"):
    s = S(); q = [x for x in a if not x.startswith("-")]
    if q[:2] == ["module", "list"]:
        if "-C" in a and s.get("module_list_no_cache"):   # the cache-only read fails; the harness refreshes once
            print("Error: Cache-only enabled but no cache for 'baseos'"); sys.exit(1)
        out = s.get("module_list")
        if out is None:
            sys.exit(0)
        sys.stdout.write(out); sys.exit(s.get("module_list_rc", 0))
    if q[:2] == ["module", "reset"]:
        f = hp("/etc/dnf/modules.d/%s.module" % q[2])
        if os.path.exists(f):
            t = re.sub(r"(?m)^state=.*$", "state=", open(f).read()); open(f, "w").write(t)
        sys.exit(0)
    if q[:1] == ["repolist"]:
        d = hp("/etc/yum.repos.d")
        for f in sorted(os.listdir(d)) if os.path.isdir(d) else []:
            cur, en = None, {}
            for l in open(os.path.join(d, f)).read().split("\n"):
                m = re.match(r"^\[(.+)\]$", l)
                if m:
                    cur = m.group(1); en[cur] = True
                elif cur and l.startswith("enabled="):
                    en[cur] = l.endswith("1")
            for k, v in en.items():
                if ("--disabled" in a and not v) or ("--enabled" in a and v):
                    print("%s  some repository" % k)
        sys.exit(0)
    if q[:1] == ["list"]:
        sys.exit(0 if s.get("tuned_candidate", "x") != "(none)" else 1)
    if q[:1] in (["remove"], ["purge"]):
        if not s.get("remove_ignored"):
            for n in q[1:]:
                drop_package(s, n)
        W(s); sys.exit(0)
    sys.exit(99)

if me == "systemctl":
    s = S(); verb = a[0]; unit = a[-1]
    env = s.setdefault("manager_env", {})
    if verb == "show-environment":
        print("PATH=/usr/bin"); [print("%s=%s" % kv) for kv in sorted(env.items())]; sys.exit(0)
    if verb == "set-environment":
        for kv in a[1:]:
            k, _, v = kv.partition("="); env[k] = v
        W(s); sys.exit(0)
    if verb == "unset-environment":
        for k in a[1:]:
            env.pop(k, None)
        W(s); sys.exit(0)
    sv = s["services"].setdefault(unit, {"active": False, "enabled": False})
    if verb == "is-active":
        print("active" if sv["active"] else ("inactive" if unit in s["units"] else "inactive")); sys.exit(0 if sv["active"] else 3)
    if verb == "is-enabled":
        if unit not in s["units"]:
            sys.exit(1)
        print("enabled" if sv["enabled"] else "disabled"); sys.exit(0 if sv["enabled"] else 1)
    if verb == "disable":
        sv["enabled"] = False
        if "--now" in a:
            sv["active"] = False
    elif verb == "enable":
        sv["enabled"] = True
    elif verb == "start":
        sv["active"] = True
    elif verb == "stop":
        sv["active"] = False
    W(s); sys.exit(0)

if me == "systemd-analyze":
    for d in ("/usr/lib/sysctl.d", "/etc/sysctl.d"):
        for f in sorted(os.listdir(hp(d))) if os.path.isdir(hp(d)) else []:
            print("\n# %s/%s" % (d, f)); print(open(hp(d + "/" + f)).read().rstrip("\n"))
    sys.exit(0)

if me == "getent":
    s = S(); kind, name = a
    if kind == "hosts":
        sys.exit(0 if name in s["hosts_resolvable"] or name in (rd("/etc/hosts") or "") else 2)
    pool = s["users"] if kind == "passwd" else s["groups"]
    if name in pool:
        print("%s:x:990:990::/:/usr/sbin/nologin" % name); sys.exit(0)
    sys.exit(2)

if me in ("userdel", "groupdel"):
    s = S(); pool = s["users" if me == "userdel" else "groups"]
    if a[-1] not in pool:
        sys.exit(6)
    pool.remove(a[-1]); W(s); sys.exit(0)

if me == "ip":
    sys.exit(0)

if me == "chown":
    s = S(); spec = a[0].split(":")
    names = {"0": "root"}
    for p in a[1:]:
        if p.startswith(FR):
            s["owners"][p[len(FR):]] = "%s:%s" % (names.get(spec[0], spec[0]), names.get(spec[1], spec[1]) if len(spec) > 1 else "root")
    W(s); sys.exit(0)

if me == "timeout":   # timeout [-k N] DURATION CMD...: the stand-ins never hang
    i = 0
    while a[i].startswith("-"):
        i += 2 if a[i] == "-k" else 1
    clk = os.environ.get("FAKE_CLOCK", "")
    if clk:   # the controllable clock (centiseconds): the command costs FAKE_COSTS[tool:verb] or [tool]; over its cap it times out
        cmd = a[i + 1:]; j = 0
        while j < len(cmd) - 1 and (cmd[j] in ("sudo", "-n", "env") or "=" in cmd[j]):
            j += 1
        tool = os.path.basename(cmd[j]); verb = next((x for x in cmd[j + 1:] if not x.startswith("-")), "")
        costs = json.loads(os.environ.get("FAKE_COSTS", "{}"))
        cost = costs.get(tool + ":" + verb, costs.get(tool, 0)); cap = int(float(a[i]) * 100)
        now = int(open(clk).read())
        with open(clk, "w") as f:
            f.write(str(now + min(cost, cap)))
        if cost > cap:
            sys.exit(124)
    os.execvp(a[i + 1], a[i + 1:])

if me == "sudo":   # reached through timeout (the shell function covers direct calls)
    if a and a[0] == "-n":
        a = a[1:]
    os.execvp(a[0], a)

if me == "locale":
    print("C\nC.utf8\nPOSIX\nen_US.utf8"); sys.exit(0)

if me == "ssh":
    sys.exit(0)

if me == "sha256sum":
    import hashlib
    if "-c" in a:  # sha256sum -c --quiet: the list on stdin, names relative to the current directory
        bad = 0
        for l in sys.stdin.read().splitlines():
            h, _, n = l.partition("  ")
            try:
                bad += hashlib.sha256(open(n, "rb").read()).hexdigest() != h
            except OSError:
                bad += 1
        sys.exit(1 if bad else 0)
    fs = a or ["-"]
    for f in fs:
        b = sys.stdin.buffer.read() if f == "-" else open(f, "rb").read()
        print("%s  %s" % (hashlib.sha256(b).hexdigest(), f))
    sys.exit(0)

if me == "stat":
    # GNU stat: -c FORMAT [-L] [-f] PATH...; owners come from FAKE_STATE (the files are the test user's)
    fs = "-f" in a; deref = "-L" in a
    fmt = a[a.index("-c") + 1]; paths = [x for x in a[a.index("-c") + 2:] if x not in ("-L", "-f")]
    owners = S()["owners"]; rc = 0
    for p in paths:
        if fs:
            print(fmt.replace("%T", "apfs")); continue
        try:
            st = os.stat(p) if deref else os.lstat(p)
        except OSError:
            sys.stderr.write("stat: cannot statx '%s': No such file or directory\n" % p); rc = 1; continue
        o = owners.get(p[len(FR):] if p.startswith(FR) else p, "root:root").split(":")
        kind = "directory" if stat.S_ISDIR(st.st_mode) else "symbolic link" if stat.S_ISLNK(st.st_mode) else \
            "fifo" if stat.S_ISFIFO(st.st_mode) else "regular file" if st.st_size else "regular empty file"
        if kind == "regular empty file" and "%F" in fmt:
            kind = "regular empty file"
        rep = {"%F": kind, "%a": "%o" % (st.st_mode & 0o7777), "%u": "0" if o[0] == "root" else "990", "%g": "0" if o[1] == "root" else "990",
               "%U": o[0], "%G": o[1], "%s": str(st.st_size), "%d": str(st.st_dev), "%i": str(st.st_ino),
               "%y": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(st.st_mtime)) + ".%09d +0000" % (st.st_mtime_ns % 10**9),
               "%z": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(st.st_ctime)) + ".%09d +0000" % (st.st_ctime_ns % 10**9),
               "%h": str(st.st_nlink)}
        print(re.sub(r"%[FaugUGsdiyzh]", lambda m: rep[m.group(0)], fmt))
    sys.exit(rc)

sys.stderr.write("fake tool %s: unsupported %r\n" % (me, a)); sys.exit(99)
'''


def section(name="v1160-checks"):
    text = open(TARGET, encoding="utf-8").read()
    m = re.search(r"^# BEGIN %s\n(.*?)^# END %s\n" % (name, name), text, re.S | re.M)
    assert m, name
    return m.group(1)


def na_allowed_source(table):
    """The harness's own na_allowed, reading the given table."""
    text = open(TARGET, encoding="utf-8").read()
    m = re.search(r"^na_allowed\(\) \{.*?^\}\n", text, re.S | re.M)
    assert m
    src = m.group(0)
    assert src.count('"$(dirname "$0")/applicability.json"') == 1
    return src.replace('"$(dirname "$0")/applicability.json"', "'%s'" % table)


OS_RELEASE = {
    "ubuntu2404": 'NAME="Ubuntu"\nID=ubuntu\nID_LIKE=debian\nVERSION_ID="24.04"\n',
    "ubuntu2604": 'NAME="Ubuntu"\nID=ubuntu\nID_LIKE=debian\nVERSION_ID="26.04"\n',
    "rocky9": 'NAME="Rocky Linux"\nID="rocky"\nID_LIKE="rhel centos fedora"\nVERSION_ID="9.6"\n',
    "rocky10": 'NAME="Rocky Linux"\nID="rocky"\nID_LIKE="rhel centos fedora"\nVERSION_ID="10.0"\n',
    "rhel9": 'NAME="Red Hat Enterprise Linux"\nID="rhel"\nID_LIKE="fedora"\nVERSION_ID="9.6"\n',
    "rhel10": 'NAME="Red Hat Enterprise Linux"\nID="rhel"\nID_LIKE="centos fedora"\nVERSION_ID="10.0"\n',
    "alma9": 'NAME="AlmaLinux"\nID="almalinux"\nID_LIKE="rhel centos fedora"\nVERSION_ID="9.6"\n',
    "alma10": 'NAME="AlmaLinux"\nID="almalinux"\nID_LIKE="rhel centos fedora"\nVERSION_ID="10.0"\n',
}
MODULE_LIST_EL9 = """Rocky Linux 9 - AppStream
Name       Stream    Profiles                                   Summary
maven      3.8       common [d]                                 Java project management and project comprehension tool
nodejs     18        common [d], development, minimal, s2i      Javascript runtime
nodejs     20        common [d], development, minimal, s2i      Javascript runtime
postgresql 15        client, server [d]                         PostgreSQL server and client module

Hint: [d]efault, [e]nabled, [x]disabled, [i]nstalled
"""


def world(label, root, **over):
    """A synthetic host of the label: files under root, and the state the fakes share."""
    rh = not label.startswith("ubuntu")
    major = int(re.search(r"(\d+)$", label).group(1)) if rh else 0
    dirs = ["/etc/sysctl.d", "/etc/modules-load.d", "/etc/pki/rpm-gpg", "/opt", "/var/lib", "/sys/module", "/usr/sbin",
            "/usr/bin", "/usr/lib/sysctl.d", "/usr/share/zoneinfo/Asia", "/usr/share/zoneinfo/Etc", "/etc/default"]
    if rh:
        dirs += ["/etc/yum.repos.d", "/etc/dnf/modules.d", "/usr/share/crypto-policies/policies/modules"]
    for d in dirs:
        os.makedirs(root + d, exist_ok=True)
    files = {"/etc/os-release": OS_RELEASE[label], "/etc/hostname": "fixture-vm\n", "/etc/hosts": "127.0.0.1 localhost\n",
             "/usr/share/zoneinfo/Asia/Tokyo": "TZif-fake-tokyo\n", "/usr/share/zoneinfo/Etc/UTC": "TZif-fake-utc\n",
             "/usr/lib/sysctl.d/50-default.conf": "kernel.sysrq = 16\n"}
    if rh:
        files["/etc/locale.conf"] = 'LANG="en_US.UTF-8"\n'
        if major == 9:
            files["/usr/share/crypto-policies/policies/modules/NO-SHA1.pmod"] = "# fake\n"
    else:
        files["/etc/default/locale"] = "LANG=C.UTF-8\n"
    tuned = over.pop("tuned_installed", rh)
    if tuned:
        files["/etc/tuned/active_profile"] = "virtual-guest\n"; files["/etc/tuned/profile_mode"] = "manual\n"
        files["/usr/sbin/tuned-adm"] = ""
    for p, b in files.items():
        os.makedirs(os.path.dirname(root + p), exist_ok=True)
        with open(root + p, "w") as f:
            f.write(b)
    if rh:
        os.symlink("dnf-3", root + "/usr/bin/dnf")
        tool = root + "/usr/bin/update-crypto-policies"
        os.symlink(os.path.join(over.pop("bin"), "update-crypto-policies"), tool)
    else:
        over.pop("bin")
    os.symlink("/usr/share/zoneinfo/Etc/UTC", root + "/etc/localtime")
    st = {"sysctl": {"vm.dirty_expire_centisecs": "3000"}, "hostname": {"static": "fixture-vm", "transient": "fixture-vm", "pretty": ""},
          "crypto": "DEFAULT", "packages": ["base-files", "coreutils"] + (["tuned"] if tuned else []), "units": ["tuned"] if tuned else [],
          "keys": ["gpg-pubkey-0badc0de-5e000000"] if rh else [],
          "services": {"tuned": {"active": True, "enabled": True}} if tuned else {}, "users": ["root"], "groups": ["root"],
          "owners": {}, "hosts_resolvable": [], "tuned_candidate": "2.21.0-1",
          "module_list": MODULE_LIST_EL9 if major == 9 else None,
          "manager_env": {"LANG": "en_US.UTF-8" if rh else "C.UTF-8"}}
    if over.pop("hosts_no_newline", False):
        with open(root + "/etc/hosts", "w") as f:
            f.write("127.0.0.1 localhost")
    if over.pop("locale_link", False):   # Ubuntu 24.04 and later: /etc/default/locale -> ../locale.conf
        os.remove(root + "/etc/default/locale")
        with open(root + "/etc/locale.conf", "w") as f:
            f.write("LANG=C.UTF-8\n")
        os.symlink("../locale.conf", root + "/etc/default/locale")
    if over.pop("machine_info", False):
        with open(root + "/etc/machine-info", "w") as f:
            f.write('PRETTY_HOSTNAME="Fixture VM"\n')
    st.update(over)
    return st


def results(out):
    return (re.findall(r"^== check (\S+) ok$", out, re.M), re.findall(r"^== check (\S+) FAIL$", out, re.M),
            re.findall(r"^== check (\S+) NOT_APPLICABLE (\S+)$", out, re.M))


LABELS = ["ubuntu2404", "ubuntu2604", "rocky9", "rocky10", "rhel9", "rhel10", "alma9", "alma10"]


class Run:
    def __init__(self, ok, bad, na, out, state, root_left, prefixes=None):
        self.ok, self.bad, self.na, self.out, self.state, self.root_left = ok, bad, na, out, state, root_left
        self.prefixes = prefixes or {}


PG_EXAMPLE = os.path.join(REPO, "examples", "bundles", "postgresql-pgdg17")


def run_section(label, defect="", table=TABLE_PATH, keep=None, grab="", budget=None, windows=None, costs=None, **over):
    with tempfile.TemporaryDirectory(prefix="v1160-") as d:
        os.chmod(d, 0o700)
        b = os.path.join(d, "bin"); os.mkdir(b)
        with open(os.path.join(b, "sinter"), "w") as f:
            f.write(FAKE_SINTER)
        with open(os.path.join(b, "fake-tools"), "w") as f:
            f.write(FAKE_TOOLS)
        for n in ("sinter", "fake-tools"):
            os.chmod(os.path.join(b, n), 0o755)
        for n in TOOL_NAMES:
            os.symlink("fake-tools", os.path.join(b, n))
        root = os.path.join(d, "root"); os.mkdir(root)
        sp = os.path.join(d, "state.json")
        st = world(label, root, bin=b, **over)
        if keep:
            keep(root, st)
        json.dump(st, open(sp, "w"))
        s = os.path.join(d, "x"); os.mkdir(s)
        prelude = textwrap.dedent(f"""\
            set -u
            PASS=0; FAIL=0; NA=0
            check() {{ if [ "$2" = ok ]; then PASS=$((PASS+1)); echo "== check $1 ok"; echo "   $3";
              else FAIL=$((FAIL+1)); echo "== check $1 FAIL"; echo "   $3"; fi; }}
            not_applicable() {{ NA=$((NA+1)); echo "== check $1 NOT_APPLICABLE $2"; echo "   $3"; }}
            sudo() {{ [ "$1" = -n ] && shift; "$@"; }}
            sleep() {{ :; }}
            EXE="{b}/sinter"; S="{s}"; WORK="{d}"; LABEL={label}
            SSHUSER=sinter; SSHKEY="{d}/id_ed25519"
            """) + na_allowed_source(table)
        body = section()
        assert body.count('V6ROOT=""   #') == 1
        body = body.replace('V6ROOT=""   #', "V6ROOT='%s'   #" % root)
        if budget is not None:
            body = body.replace("V6_BUDGET=1200   #", "V6_BUDGET=%d   #" % budget)
        for k, v in (windows or {}).items():   # V6_PG_WINDOW / V6_TAIL_WINDOW: the same one-line replacement as V6_BUDGET
            line = {"pg": "V6_PG_WINDOW=900   #", "tail": "V6_TAIL_WINDOW=240   #"}[k]
            assert body.count(line) == 1
            body = body.replace(line, line.replace(line.split("=")[1].split()[0], str(v)))
        clock = ""
        if costs is not None:   # a controllable clock: it moves only by what the commands cost (centiseconds)
            clock = os.path.join(d, "clock")
            with open(clock, "w") as f:
                f.write("100000")
            assert body.count('V6CLOCK=""   #') == 1
            body = body.replace('V6CLOCK=""   #', "V6CLOCK='%s'   #" % (clock + ".missing" if over.pop("clock_bad", False) else clock))
        env = dict(os.environ, FAKE_ROOT=root, FAKE_STATE=sp, FAKE_DEFECT=defect, FAKE_GRAB=grab, PATH=b + os.pathsep + os.environ["PATH"],
                   FAKE_CLOCK=clock, FAKE_COSTS=json.dumps(costs or {}))
        p = subprocess.run(["bash", "-c", prelude + body + '\necho "== section end passed=$PASS failed=$FAIL na=$NA"\n'],
                           capture_output=True, text=True, env=env, timeout=900, cwd=d)
        out = p.stdout + p.stderr
        assert p.returncode == 0, out
        ok, bad, na = results(p.stdout)
        left = sorted(x for x in os.listdir(root + "/opt")) + sorted(x for x in os.listdir(root + "/etc") if x.startswith("sinter-acc"))
        return Run(ok, bad, na, out, json.load(open(sp)), left, {root: "", d: "/var/tmp/sinter-acceptance"})


# the checks of the v1160-checks section: the v116-* ids and the v122-* ids of the
# v1.22.0 kit revision (OD-P2B-2), which replaced v116-writable-publish,
# v116-dnf-repository-gpgcheck-refused and v116-crypto-policy in that section
# The three v122-dnf-arch-qualified* checks (DNF NAME.ARCH) are in their own section,
# v122-multiarch-checks (test_acceptance_v122_multiarch.py), not in this one.
# Groups W, T, L, side effects and target dependency (Phase 2-D-R1) have their own sections too
# (test_acceptance_v122_kita.py).
KITA = ("v122-weak-deps-", "v122-recommends-", "v122-package-trust-", "v122-pkg-", "v122-target-dep-")
MULTIARCH = ("v122-dnf-arch-qualified", "v122-dnf-arch-qualified-remove", "v122-dnf-arch-qualified-unavailable")
# the checks of the v122-kb-* sections (test_acceptance_v122_groups.py)
V122KB = ("v122-ansible-equivalence", "v122-account-dot-names", "v122-user-comment", "v122-user-lock-aging", "v122-user-fence-refused", "v122-sysctl-slash-name",
          "v122-service-masked", "v122-service-masked-refusals", "v122-selinux-boolean", "v122-selinux-boolean-unsupported", "v122-nm-mtu-zone",
          "v122-nm-checkpoint-rollback", "v122-crypto-policy-el10-weaker")
V116 = [l.strip() for l in open(IDS_PATH) if l.strip().startswith(("v116-", "v122-")) and l.strip() not in MULTIARCH + V122KB and not l.strip().startswith(KITA)]
V122 = [c for c in V116 if c.startswith("v122-")]
PG = ["v116-pg-plan", "v116-pg-apply", "v116-pg-reapply", "v116-pg-audit"]
TUNED = ["v116-tuned-profile", "v116-tuned-verify", "v116-tuned-off"]


class PassAndNotApplicable(unittest.TestCase):
    """The documented behaviour passes every check; NOT_APPLICABLE only where the table and the observation agree."""

    def assertRun(self, r, na=()):
        self.assertEqual(r.bad, [], r.out)
        want_na = sorted(na)
        self.assertEqual(sorted(r.na), want_na, r.out)
        self.assertEqual(sorted(r.ok), sorted(set(V116) - {c for c, _ in na}), r.out)
        seen = r.ok + r.bad + [c for c, _ in r.na]
        for c in V116:
            self.assertEqual(seen.count(c), 1, c)
        self.assertEqual(r.root_left, [], r.out)

    def test_rocky9_runs_everything(self):
        r = run_section("rocky9")
        self.assertRun(r)
        # what the section changed is as it was
        self.assertEqual(r.state["sysctl"]["vm.dirty_expire_centisecs"], "3000")
        self.assertEqual(r.state["hostname"], {"static": "fixture-vm", "transient": "fixture-vm", "pretty": ""})
        self.assertEqual(r.state["crypto"], "DEFAULT")
        self.assertEqual(r.state["packages"], ["base-files", "coreutils", "tuned"])   # the base set of the world, as before
        self.assertNotIn("sinteracc", r.state["users"]); self.assertNotIn("postgres", r.state["users"])
        self.assertIn("== observe v116-crypto-ssh policy=DEFAULT:NO-SHA1 ", r.out)
        self.assertIn("V116_DNF_MODULE stream=18 state_before=default/absent", r.out)

    def test_ubuntu_refusals_and_pg_not_applicable(self):
        r = run_section("ubuntu2404", tuned_installed=False)
        self.assertRun(r, na=[(c, "NOT_DNF_HOST") for c in PG])
        self.assertIn("== observe v116-os family=debian major=24 dnf=absent", r.out)
        for tag in ("V116_DNF_REPO refusal plan=4:yes", "V116_DNF_MODULE refusal plan=4:yes", "V122_CRYPTO refusal plan=4:yes"):
            self.assertIn(tag, r.out)
        # tuned was installable: installed by the check, removed again
        self.assertEqual(r.state["packages"], ["base-files", "coreutils"])   # the base set of the world, as before
        self.assertIn("V116_LOCALE_BEFORE file=/etc/default/locale", r.out)

    def test_el10_module_streams_not_applicable(self):
        for label in ("rocky10", "rhel10", "alma10"):
            with self.subTest(label=label):
                r = run_section(label, no_module_streams=True)
                self.assertRun(r, na=[("v116-dnf-module", "NO_MODULE_STREAMS")])
                self.assertIn("== observe v116-dnf-modules modules_d=empty list=empty rows=0 source=cache", r.out)
                self.assertIn("V122_CRYPTO missing_module=4:yes:DEFAULT current=0:['none']:DEFAULT", r.out)
                self.assertRegex(r.out, r"V116_DNF_MODULE_EL10 plan=0 apply=5 ")

    def test_tuned_not_installable_on_ubuntu(self):
        r = run_section("ubuntu2604", tuned_installed=False, tuned_candidate="(none)")
        self.assertRun(r, na=[(c, "NOT_DNF_HOST") for c in PG] + [(c, "TUNED_NOT_AVAILABLE") for c in TUNED])

    def test_dummy_module_unavailable(self):
        r = run_section("alma9", no_dummy=True)
        self.assertRun(r, na=[("v116-kernel-module", "MODULE_UNAVAILABLE")])
        self.assertIn("== observe v116-kmod loaded=no modprobe_n_rc=1", r.out)

    def test_not_applicable_needs_the_table_entry(self):
        doc = json.loads(open(TABLE_PATH).read())
        for e in doc["entries"]:
            if e["reason"] in ("NO_MODULE_STREAMS", "NOT_DNF_HOST", "MODULE_UNAVAILABLE"):
                e["targets"] = [t for t in e["targets"] if t not in ("rocky10", "ubuntu2404")]
        with tempfile.TemporaryDirectory() as t:
            tp = os.path.join(t, "table.json"); json.dump(doc, open(tp, "w"))
            r = run_section("rocky10", table=tp, no_module_streams=True)
            self.assertEqual(r.na, [], r.out)
            self.assertEqual(r.bad, ["v116-dnf-module"], r.out)   # it runs: no nodejs stream to enable
            r = run_section("ubuntu2404", table=tp, tuned_installed=False, no_dummy=True)
            self.assertEqual(r.na, [], r.out)
            self.assertEqual(sorted(r.bad), sorted(PG + ["v116-kernel-module"]), r.out)

    def test_an_observation_that_does_not_prove_the_reason_runs_the_check(self):
        # a stream list on an EL 10 host: dnf_module runs (and passes with the fake)
        r = run_section("rocky10", module_list=MODULE_LIST_EL9)
        self.assertRun(r)
        # a non-empty modules.d with an empty list: not proven, the check runs and fails
        r = run_section("rocky10", no_module_streams=True,
                        keep=lambda root, st: open(root + "/etc/dnf/modules.d/other.module", "w").write("[other]\nstate=\n"))
        self.assertEqual(r.na, [], r.out); self.assertIn("v116-dnf-module", r.bad, r.out)
        # modprobe says the module exists although nothing is loaded: no NOT_APPLICABLE
        r = run_section("rocky9")
        self.assertIn("== observe v116-kmod loaded=no modprobe_n_rc=0", r.out)


class FakePgVersion(unittest.TestCase):
    """NB-2: the stand-in classifies PG_VERSION as the probe does
    (src/probes.rs parse_pg_version and its tests in src/probes/tests.rs):
    a malformed or oversized PG_VERSION is not_empty_unrecognized, never
    version_mismatch or initialized."""
    DD = "/var/lib/pgsql/17/data"
    SPEC = {"type": "postgresql_data_dir", "path": DD, "major_version": 17}

    def setUp(self):
        self._t = tempfile.TemporaryDirectory(prefix="v116-fakepg-")
        self.root = os.path.join(self._t.name, "root")
        self.state = os.path.join(self._t.name, "state.json")
        os.makedirs(self.root + self.DD + "/global")
        os.chmod(self.root + self.DD, 0o700)
        with open(self.root + self.DD + "/global/pg_control", "w") as f:
            f.write("control")
        with open(self.state, "w") as f:
            json.dump({"owners": {self.DD: "postgres:postgres"}}, f)
        old = {k: os.environ.get(k) for k in ("FAKE_ROOT", "FAKE_STATE", "FAKE_DEFECT")}
        os.environ.update(FAKE_ROOT=self.root, FAKE_STATE=self.state)
        os.environ.pop("FAKE_DEFECT", None)
        try:
            self.ns = {"__name__": "fake_sinter_pg"}
            exec(compile(FAKE_SINTER, "fake-sinter", "exec"), self.ns)
        finally:
            for k, v in old.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v

    def tearDown(self):
        self._t.cleanup()

    def state_of(self, content):
        with open(self.root + self.DD + "/PG_VERSION", "wb") as f:
            f.write(content)
        return self.ns["pg_data_dir_state"](self.SPEC)

    def test_well_formed_versions(self):
        self.assertEqual(self.state_of(b"17\n"), "initialized")
        self.assertEqual(self.state_of(b"17"), "initialized")
        self.assertEqual(self.state_of(b"16\n"), "version_mismatch")
        self.assertEqual(self.state_of(b"9.6\n"), "version_mismatch")
        self.assertEqual(self.state_of(b"1" * 15 + b"\n"), "version_mismatch")   # 16 bytes: read
        self.assertEqual(self.state_of(b"1" * 16), "version_mismatch")

    def test_malformed_versions_are_unrecognized(self):
        # the bad inputs of src/probes/tests.rs, and a file over 16 bytes
        for bad in (b"", b"\n", b"17\n\n", b" 17\n", b"17 \n", b"v17\n", b"1..7\n", b"17.\n", b"\xff\n",
                    b"1" * 16 + b"\n", b"\xd9\xa1\xd9\xa7\n"):
            with self.subTest(bad=bad):
                self.assertEqual(self.state_of(bad), "not_empty_unrecognized")

    def test_a_pg_version_that_is_not_a_file(self):
        os.makedirs(self.root + self.DD + "/PG_VERSION")
        self.assertEqual(self.ns["pg_data_dir_state"](self.SPEC), "not_empty_unrecognized")

    def test_a_pg_version_link_is_not_followed(self):
        with open(self.root + self.DD + "/real", "w") as f:
            f.write("17\n")
        os.symlink("real", self.root + self.DD + "/PG_VERSION")
        self.assertEqual(self.ns["pg_data_dir_state"](self.SPEC), "not_empty_unrecognized")


class EachDefectFailsItsCheck(unittest.TestCase):
    CASES = {
        # defect: (label, checks that must fail)
        "fresh-audit-error": ("rocky9", ["v116-audit-fresh-drift"]),
        "nested-label": ("ubuntu2404", ["v116-bundle-nested"]),
        "no-carry": ("rocky9", ["v116-bundle-nested", "v116-bundle-carry", "v116-pg-plan"]),
        "carry-owner": ("ubuntu2404", ["v116-bundle-carry"]),
        "parents-touch": ("rocky9", ["v116-directory-parents"]),
        "template-late": ("ubuntu2404", ["v116-template-undefined-var"]),
        "backup-all": ("rocky9", ["v116-skip-resource-backup"]),
        "writable-refuse": ("rocky9", ["v122-writable-publish", "v116-writable-staging-cleanup"]),
        "stage-left": ("ubuntu2404", ["v116-writable-staging-cleanup"]),
        "writable-meta": ("rocky9", ["v116-writable-refusals"]),
        "planted-leak": ("ubuntu2404", ["v116-writable-planted"]),
        "merge-dup": ("rocky9", ["v116-file-merge"]),
        # v1.22.0 kit revision (OD-P2B-2): gpgcheck=0 written without the allowance (no load error, no refusal)
        "gpgcheck-false-ok": ("rocky9", ["v122-dnf-repository-package-trust-refused"]),
        # the allowance applied with one half only (declaration without the flag, flag without the declaration)
        "allow-declared-only": ("rocky9", ["v122-writable-half-refused", "v122-crypto-policy", "v122-dnf-repository-package-trust-refused"]),
        "allow-flag-only": ("rocky9", ["v122-writable-half-refused", "v122-crypto-policy", "v122-dnf-repository-package-trust-refused"]),
        # the v1.21 forms silently accepted (read as the allowance) instead of the migration load error
        "writable-old-form-ok": ("rocky9", ["v122-writable-old-form-refused"]),
        "allow-weaker-ok": ("rocky9", ["v122-crypto-policy-old-form-refused"]),
        "allow-weaker-ok-ubuntu": ("ubuntu2404", ["v122-crypto-policy-old-form-refused"]),
        # both halves present but gpgcheck: false still refused (the v1.16-v1.21 behaviour)
        "package-trust-ignored": ("rocky9", ["v122-dnf-repository-package-trust-allowed"]),
        # an allowance used but not listed in the run report
        "allowance-unrecorded": ("rocky9", ["v122-writable-publish", "v122-crypto-policy", "v122-dnf-repository-package-trust-allowed"]),
        "repo-enabled": ("rocky9", ["v116-dnf-repository"]),
        "module-noverify": ("rocky9", ["v116-dnf-module"]),
        "crypto-weaken": ("rocky9", ["v122-crypto-policy"]),
        "sysctl-noboot": ("ubuntu2404", ["v116-sysctl"]),
        "hostname-transient": ("rocky9", ["v116-hostname"]),
        "tz-copy": ("ubuntu2404", ["v116-timezone"]),
        "locale-spelling": ("rocky9", ["v116-locale"]),
        "kmod-noload": ("rocky9", ["v116-kernel-module"]),
        "tuned-nostart": ("ubuntu2404", ["v116-tuned-profile"]),
        "tuned-noverify": ("rocky9", ["v116-tuned-verify"]),
        "nested-unknown": ("ubuntu2404", ["v116-bundle-nested"]),
        "keygen-mode": ("rocky9", ["v116-secrets-keygen"]),
        "keygen-leak": ("ubuntu2404", ["v116-secrets-keygen"]),
        "keygen-overwrite": ("rocky9", ["v116-secrets-keygen"]),
        "keygen-y-wrong": ("ubuntu2404", ["v116-secrets-keygen"]),
        "tuned-off-noop": ("rocky9", ["v116-tuned-off"]),
        "pg-apply-fail": ("rocky9", ["v116-pg-apply"]),
        "pg-noidem": ("rocky10", ["v116-pg-reapply"]),
        "pg-audit-drift": ("rocky9", ["v116-pg-audit"]),
        # v1.18.0 PG1a: initdb decided by its creates guard alone, not the data
        # directory probe (guard_satisfied on reapply, not_auditable in audit)
        "initdb-ignores-probe": ("rocky9", ["v116-pg-reapply", "v116-pg-audit"]),
        # NB-1 (audit ACCEPTANCE-FOLLOWUP M1): the probe misreads the absent data
        # directory as initialized, so initdb is never planned or run; and a
        # plan that writes the cluster although it reports it deferred
        "probe-says-initialized": ("rocky9", ["v116-pg-plan", "v116-pg-apply", "v116-pg-reapply", "v116-pg-audit"]),
        "plan-runs-initdb": ("rocky10", ["v116-pg-plan"]),
        "sysctl-sticky": ("rocky9", ["v116-no-residue"]),
        # M3 of audit G: another refusal sentence is not the documented refusal
        "refusal-other-text": ("ubuntu2404", ["v116-dnf-repository", "v116-dnf-module", "v122-crypto-policy", "v122-dnf-repository-package-trust-allowed"]),
        # v1.22.0 Phase 2-D (V0 H-3): the run notes are judged in the refused apply, which reports the run
        "notes-missing-in-apply": ("rocky9", ["v122-writable-half-refused", "v122-crypto-policy", "v122-dnf-repository-package-trust-refused"]),
    }

    def test_each_defect(self):
        covered = set()

        def one(item):
            defect, (label, ids) = item
            over = {"tuned_installed": False} if label == "ubuntu2404" else {}
            if label == "rocky10":
                over["no_module_streams"] = True
            return defect, ids, run_section(label, defect.replace("-ubuntu", ""), **over)
        # each run has its own temporary host, state and PATH: they do not share anything
        with ThreadPoolExecutor(max_workers=min(8, os.cpu_count() or 2)) as ex:
            runs = list(ex.map(one, self.CASES.items()))
        for defect, ids, r in runs:
            with self.subTest(defect=defect):
                for i in ids:
                    self.assertIn(i, r.bad, r.out)
                    self.assertNotIn(i, r.ok, r.out)
                covered.update(ids)
        # every new check has at least one defect that fails it
        self.assertEqual(sorted(set(V116) - covered), [])


class PackageRestore(unittest.TestCase):
    """v1.22.0 Phase 2-D (V0 H-1, H-2): a restore removes exactly the packages and rpm key imports its block
    added, dependencies included, never one that was there before; v116-no-residue compares both sets."""

    def test_tuned_and_its_dependency_are_removed_exactly(self):
        r = run_section("ubuntu2404", tuned_installed=False)
        self.assertIn("v116-no-residue", r.ok, r.out)
        self.assertEqual(sorted(r.state["packages"]), ["base-files", "coreutils"], r.out)
        self.assertIn("V116_PKG_RESTORE tuned added=2 keys=0 same=ok", r.out)
        self.assertRegex(r.out, r"V116_NO_RESIDUE .* pkgs=ok")

    def test_a_package_that_was_there_before_is_kept(self):
        r = run_section("ubuntu2404", tuned_installed=False, packages=["base-files", "coreutils", "tuned-fake-dep"])
        self.assertIn("v116-no-residue", r.ok, r.out)
        self.assertIn("tuned-fake-dep", r.state["packages"])
        self.assertIn("V116_PKG_RESTORE tuned added=1 keys=0 same=ok", r.out)

    def test_postgresql_packages_and_the_imported_key_are_removed_the_older_key_is_kept(self):
        r = run_section("rocky9")
        self.assertIn("v116-no-residue", r.ok, r.out)
        self.assertEqual(r.state["keys"], ["gpg-pubkey-0badc0de-5e000000"], r.out)
        self.assertFalse([p for p in r.state["packages"] if p.startswith("postgresql")], r.out)
        self.assertIn("V116_PKG_RESTORE pg added=3 keys=1 same=ok", r.out)

    def test_many_dependencies_and_upper_case_names_are_removed(self):
        # Rocky Linux 10: tuned brings 71 other packages, most of them perl modules such as perl-Carp
        deps = ["perl-Carp", "perl-Text-Tabs+Wrap", "perl-IO-Socket-SSL"] + ["perl-Dep%d" % i for i in range(68)]
        r = run_section("rocky9", tuned_installed=False, tuned_deps=deps)
        self.assertIn("v116-no-residue", r.ok, r.out)
        self.assertIn("V116_PKG_RESTORE tuned added=72 keys=0 same=ok", r.out)
        self.assertFalse(set(deps) & set(r.state["packages"]), r.out)

    def test_a_strange_name_or_too_many_additions_remove_nothing_and_fail(self):
        for deps in (["-e", "x"], ["a;b"], ["dep%d" % i for i in range(200)]):
            with self.subTest(deps=deps[:2]):
                r = run_section("rocky9", tuned_installed=False, tuned_deps=deps)
                self.assertIn("V116_PKG_RESTORE tuned skipped=unexpected-names", r.out)
                self.assertIn("v116-no-residue", r.bad, r.out)
                self.assertTrue(set(deps) <= set(r.state["packages"]), r.out)

    def test_a_removal_that_did_not_happen_fails_no_residue(self):
        for label, over in (("ubuntu2404", {"tuned_installed": False}), ("rocky9", {})):
            with self.subTest(label=label):
                r = run_section(label, remove_ignored=True, **over)
                self.assertIn("v116-no-residue", r.bad, r.out)
                self.assertRegex(r.out, r"V116_NO_RESIDUE .* pkgs=DIFF")

    def test_an_unreadable_snapshot_removes_nothing_and_fails(self):
        r = run_section("ubuntu2404", tuned_installed=False, packages=[])
        self.assertIn("V116_PKG_RESTORE tuned skipped=snapshot-unknown", r.out)
        self.assertIn("v116-no-residue", r.bad, r.out)
        self.assertIn("tuned", r.state["packages"])   # nothing was removed

    def test_the_refused_plan_notes_are_recorded_not_judged(self):
        r = run_section("rocky9")
        self.assertIn("v122-writable-half-refused", r.ok, r.out)
        self.assertIn("v122-crypto-policy", r.ok, r.out)
        self.assertIn("== observe v122-writable-half-plan-notes declared=no flag=no", r.out)
        self.assertIn("== observe v122-crypto-plan-notes flag=no declared=no", r.out)
        self.assertIn("== observe v122-dnf-repo-plan-notes declared=no", r.out)


class RC3Expectations(unittest.TestCase):
    """RC 3 (P-5 round 1 of RC 2 failed on ubuntu2404): the expectations that were wrong, both answers of tuned-adm verify."""

    def test_tuned_not_applied_is_accepted_only_with_the_failed_result_and_drift(self):
        r = run_section("rocky9", tuned_verify="not_applied")
        self.assertIn("v116-tuned-verify", r.ok, r.out)
        self.assertIn("after_apply=1 after_audit=1", r.out)
        self.assertEqual(r.bad, [], r.out)

    def test_tuned_not_applied_but_reported_applied_fails(self):
        r = run_section("rocky9", "tuned-verify-claims-applied", tuned_verify="not_applied")
        self.assertIn("v116-tuned-verify", r.bad, r.out)
        self.assertIn("DIAG tu5", r.out)

    def test_tuned_not_applied_but_apply_succeeds_fails(self):
        r = run_section("rocky9", "tuned-verify-no-fail", tuned_verify="not_applied")
        self.assertIn("v116-tuned-verify", r.bad, r.out)

    def test_tuned_verify_without_an_answer_fails(self):
        r = run_section("rocky9", tuned_verify="no_answer")
        self.assertIn("v116-tuned-verify", r.bad, r.out)

    def test_ubuntu_os_locale_link_is_followed_kept_and_restored(self):
        r = run_section("ubuntu2404", tuned_installed=False, locale_link=True)
        self.assertIn("v116-locale", r.ok, r.out)
        self.assertIn("v116-no-residue", r.ok, r.out)

    def test_ubuntu_locale_link_refused_or_replaced_fails(self):
        for defect in ("locale-symlink-refused", "locale-replace-link"):
            r = run_section("ubuntu2404", defect, tuned_installed=False, locale_link=True)
            self.assertIn("v116-locale", r.bad, defect + r.out)
            self.assertIn("DIAG lc", r.out, defect)

    def test_keygen_round_trip_and_its_defects(self):
        r = run_section("rocky9")
        self.assertIn("v116-secrets-keygen", r.ok, r.out)
        self.assertNotIn("AGE-SECRET-KEY-1", r.out)
        for defect in ("keygen-mode", "keygen-leak", "keygen-overwrite", "keygen-y-wrong"):
            r = run_section("rocky9", defect)
            self.assertIn("v116-secrets-keygen", r.bad, defect + r.out)
            self.assertNotIn("AGE-SECRET-KEY-1", r.out, defect)

    def test_nested_bundle_files_are_decided_changes_with_the_deferral_note(self):
        r = run_section("ubuntu2404", tuned_installed=False)
        self.assertIn("v116-bundle-nested", r.ok, r.out)
        self.assertIn("('nest_net', False), ('nest_top', False)", r.out)


class ExistingStateIsKept(unittest.TestCase):
    """Audit G mutants M1, M2 and the NON-BLOCKER restores: what existed before is as it was."""

    def test_an_existing_postgres_account_is_kept(self):
        r = run_section("rocky9", users=["root", "postgres"], groups=["root", "postgres"])
        self.assertEqual(r.bad, [], r.out)
        self.assertIn("postgres", r.state["users"]); self.assertIn("postgres", r.state["groups"])

    def test_a_postgres_group_alone_is_kept(self):
        r = run_section("rocky9", groups=["root", "postgres"])
        self.assertEqual(r.bad, [], r.out)
        self.assertNotIn("postgres", r.state["users"]); self.assertIn("postgres", r.state["groups"])

    def test_a_stopped_disabled_tuned_stays_stopped_and_disabled(self):
        def stop(root, st):
            st["services"]["tuned"] = {"active": False, "enabled": False}
        r = run_section("rocky9", keep=stop)
        self.assertEqual(r.bad, [], r.out)
        self.assertEqual(r.state["services"]["tuned"], {"active": False, "enabled": False})
        self.assertIn("V116_TUNED_RESTORE installed=yes service=inactive/disabled profile=virtual-guest", r.out)

    def test_manager_lang_machine_info_and_hosts_without_newline(self):
        r = run_section("rocky9", hosts_no_newline=True, machine_info=True)
        self.assertEqual(r.bad, [], r.out)
        self.assertEqual(r.state["manager_env"]["LANG"], "en_US.UTF-8")   # localectl had set C.UTF-8
        self.assertIn("== observe v116-locale-manager before=en_US.UTF-8 after_apply=C.UTF-8 readable=read", r.out)
        self.assertIn("manager_lang=same", r.out)

    def test_the_new_observations_are_logged(self):
        r = run_section("rocky9")
        for line in ("== observe v116-tuned-readonly recommend=virtual-guest recommend_rc=0 recommend_changed=no verify_audit_changed=no",
                     "== observe v116-locale-a rc=0 lines=4 c_utf8=listed",
                     "== observe v116-kmod-dry-run loaded_after=no modules_load_d=0",
                     "== observe v116-crypto-set policy=DEFAULT rc=0 lines=0 first= show_after=DEFAULT"):
            self.assertIn(line, r.out)
        self.assertRegex(r.out, r"== observe v116-sysctl-order rc=0 headers=\d+ sysctl_conf=not-listed masked=0 ")


class TimeBudget(unittest.TestCase):
    def run_budget(self, budget, **over):
        text = open(TARGET, encoding="utf-8").read()
        assert text.count("V6_BUDGET=1200   #") == 1
        return run_section("rocky9", budget=budget, **over)

    def test_a_spent_budget_fails_the_rest_and_still_restores(self):
        r = run_section("rocky9", budget=0, windows={"pg": 0, "tail": 0})   # every window spent
        self.assertEqual(r.ok, ["v116-no-residue"], r.out)   # nothing else runs once the budget is spent ...
        self.assertIn("v116-pg-plan", r.bad)
        self.assertIn("budget left", r.out)
        # ... and what the section touched is put back
        self.assertEqual(r.state["hostname"]["static"], "fixture-vm")
        self.assertEqual(r.state["sysctl"]["vm.dirty_expire_centisecs"], "3000")
        self.assertEqual(r.root_left, [], r.out)

    def test_the_postgresql_block_needs_its_share_of_the_budget(self):
        text = section()
        self.assertIn('[ "$PGLEFT" -ge "$V6_PG_NEED" ]', text)
        self.assertIn("V6_PG_NEED=540   #", text)
        self.assertIn("V6_BUDGET=1200   #", text)
        self.assertIn("V6_PG_WINDOW=900   #", text)
        self.assertIn("V6_TAIL_WINDOW=240   #", text)
        self.assertIn("V6_HARD=$(( V6_BUDGET + V6_PG_WINDOW + V6_TAIL_WINDOW ))", text)
        self.assertIn('v6_block pg pg "$V6_PG_WINDOW"', text)
        self.assertIn('v6_block secrets-keygen tail "$V6_TAIL_WINDOW"', text)

    def test_every_command_of_the_section_is_bounded(self):
        code = "\n".join(l for l in section().splitlines() if not l.lstrip().startswith("#"))
        tools = r"(?:dnf|apt-get|apt-cache|tuned-adm|systemctl|hostnamectl|timedatectl|userdel|groupdel|modprobe|ssh|update-crypto-policies|locale)"
        seen = 0
        for line in code.splitlines():
            # a tool in command position: at the start, after $( ; && || then else {, or after sudo / env
            for m in re.finditer(r"(?:^\s*|\$\(|;\s+|&&\s+|\|\|\s+|\bthen\s+|\belse\s+|\{\s+|v6[tr] \d+ )(?:sudo\s+)?(?:env \S+ )?(%s|\"\$EXE\"|\"\$CPT\")(?=\s)" % tools, line):
                seen += 1
                self.assertRegex(line[:m.start(1)], r"v6[tr] \d+ (?:sudo )?(?:env \S+ )?$", line)
        self.assertGreater(seen, 60)
        self.assertNotIn("V6TMO_PG", code)
        self.assertIn('v6t 300 "$EXE" "$c" "$f" --sudo --format json', code)


BLOCKS = ["setup", "bundle", "bundle-carry", "directory-parents", "template-undefined-var", "skip-resource-backup", "writable",
          "file-merge", "dnf-repository", "dnf-module", "crypto-policy", "sysctl", "hostname", "timezone", "locale",
          "kernel-module", "tuned", "pg", "secrets-keygen", "no-residue"]
BLOCKS = [("host-name" if b == "hostname" else b) for b in BLOCKS]


def timing(out):
    """block -> its fields, from the `== timing v116 block=` lines"""
    r = {}
    for l in re.findall(r"^== timing v116 block=.*$", out, re.M):
        f = dict(x.split("=", 1) for x in l.split()[3:])
        assert f["block"] not in r, l
        r[f["block"]] = f
    return r


class TimeWindows(unittest.TestCase):
    """The section's three windows (base, pg, tail) and the ceiling, on a controllable clock (revision after RC 3 p5 round 2)."""

    def pg_left(self, left, **kw):
        # every command costs nothing: the PostgreSQL block starts with exactly its window left
        return run_section("rhel9", windows={"pg": left}, costs={}, **kw)

    def test_539_seconds_left_do_not_start_the_bundle(self):
        r = self.pg_left(539)
        self.assertEqual(sorted(r.bad), sorted(PG), r.out)
        self.assertIn("not started: budget left 539s of the 540 s the bundle needs", r.out)
        t = timing(r.out)["pg"]
        self.assertEqual((t["ran"], t.get("why"), t["left_start"]), ("no", "budget", "539s"), r.out)
        self.assertNotIn("V116_PG_PLAN", r.out)   # the product was not run, so nothing of it was judged
        self.assertEqual(r.root_left, [], r.out)

    def test_540_and_541_seconds_left_start_it(self):
        for left in (540, 541):
            r = self.pg_left(left)
            self.assertEqual(r.bad, [], r.out)
            self.assertTrue(set(PG) <= set(r.ok), r.out)
            self.assertEqual((timing(r.out)["pg"]["ran"], timing(r.out)["pg"]["left_start"]), ("yes", "%ds" % left), r.out)

    def test_round_2_reproduced_536_seconds_left(self):
        r = self.pg_left(536)
        self.assertEqual(sorted(r.bad), sorted(PG), r.out)
        self.assertIn("budget left 536s of the 540 s", r.out)
        self.assertIn("v116-secrets-keygen", r.ok)   # the blocks after it still run in their own window
        self.assertIn("v116-no-residue", r.ok)

    def test_slow_blocks_before_postgresql_no_longer_take_its_time(self):
        # round 2 on rhel9: the blocks before PostgreSQL took about 664 s; here every dnf, rpm and sinter
        # command of them is slow enough that the base window ends far beyond the old 660 s share.
        # v1.22.0 OD-P2B-2: the revised writable, dnf_repository and crypto_policy blocks run about 30 more
        # sinter commands, so the per-command costs are 900/900/700 cs (was 1200/1200/900) to keep this
        # scenario where it was meant to be: beyond 660 s, inside the 1200 s base window (measured 964 s)
        r = run_section("rhel9", costs={"dnf": 1500, "sinter:validate": 300, "sinter:plan": 900, "sinter:apply": 900, "sinter:audit": 700})
        t = timing(r.out)
        base = sum(float(t[b]["elapsed"][:-1]) for b in BLOCKS[:BLOCKS.index("pg")])
        self.assertGreater(base, 660, r.out)
        self.assertLess(base, 1200, r.out)
        self.assertEqual(r.bad, [], r.out)
        self.assertEqual(t["pg"]["left_start"], "900s", r.out)

    def test_a_spent_base_window_fails_its_checks_only_and_restores(self):
        r = run_section("rocky9", budget=0, costs={})
        before = [c for c in V116 if c not in PG and c not in ("v116-secrets-keygen", "v116-no-residue")]
        self.assertTrue(set(before) <= set(r.bad), r.out)
        self.assertTrue(set(PG) | {"v116-secrets-keygen", "v116-no-residue"} <= set(r.ok), r.out)
        self.assertGreater(int(timing(r.out)["dnf-module"]["refused"]), 0, r.out)
        self.assertEqual(r.state["hostname"]["static"], "fixture-vm")
        self.assertEqual(r.root_left, [], r.out)

    def test_a_postgresql_apply_that_fails_is_a_product_failure_not_a_time_one(self):
        r = run_section("rocky9", defect="pg-apply-fail", costs={})
        self.assertIn("v116-pg-apply", r.bad)
        self.assertEqual(timing(r.out)["pg"]["ran"], "yes", r.out)
        self.assertNotIn("not started", r.out)
        self.assertEqual(r.root_left, [], r.out)

    def test_a_postgresql_apply_that_times_out_is_recorded_and_restored(self):
        r = run_section("rocky9", costs={"sinter:apply": 100000})   # every apply runs into its cap
        self.assertIn("v116-pg-apply", r.bad)
        self.assertRegex(r.out, r"(?m)^== timing v116-cmd block=pg tool=sinter:apply cap=900s granted=\d+s rc=124 elapsed=\S+ timeout=yes$")
        self.assertEqual(timing(r.out)["pg"]["ran"], "yes", r.out)
        self.assertGreater(int(timing(r.out)["pg"]["timeouts"]), 0, r.out)
        self.assertEqual(r.state["packages"], ["base-files", "coreutils", "tuned"], r.out)   # the restore ran
        self.assertEqual(r.root_left, [], r.out)

    def test_the_ceiling_bounds_every_window(self):
        # v6left alone: the window and the ceiling, whichever ends first
        src = section()
        fns = "\n".join(re.search(r"^%s\(\) \{.*?\}\n" % n, src, re.S | re.M).group(0) for n in ("v6now", "v6left"))
        with tempfile.TemporaryDirectory(prefix="v1160-") as d:
            clk = os.path.join(d, "c")
            def left(now, t0, gt0, gw, hard):
                open(clk, "w").write(str(now))
                sh = "V6CLOCK='%s'; V6_CLK=stand-in; V6='%s'; V6_BAD=99999999999\n%s\nV6_T0=%d; V6_GT0=%d; V6_GW=%d; V6_HARD=%d; v6left" % (clk, d, fns, t0, gt0, gw, hard)
                return int(subprocess.run(["bash", "-c", sh], capture_output=True, text=True, check=True).stdout)
            self.assertEqual(left(1000, 0, 0, 900, 2340), 890)          # the window first
            self.assertEqual(left(234000, 0, 200000, 900, 2340), 0)     # the ceiling reached inside a window: nothing more runs
            self.assertEqual(left(233950, 0, 200000, 900, 2340), 0)     # half a second: whole seconds only, spent
            self.assertEqual(left(130000, 0, 125000, 900, 2340), 850)

    def test_every_block_is_timed_once_and_the_lines_hold_no_value(self):
        r = run_section("rhel9", costs={"dnf": 150})
        t = timing(r.out)
        self.assertEqual(sorted(t), sorted(BLOCKS), r.out)
        for b, f in t.items():
            for k in ("window", "start", "end", "at", "elapsed", "left_start", "left_end", "cmds", "cmd_time", "timeouts", "refused", "nonzero", "slowest", "ran"):
                self.assertIn(k, f, (b, f))
        self.assertEqual(t["pg"]["window"], "pg"); self.assertEqual(t["secrets-keygen"]["window"], "tail"); self.assertEqual(t["tuned"]["window"], "base")
        for b, f in t.items():   # each block is timed in its own window: what is left only goes down inside it
            self.assertLessEqual(int(f["left_end"][:-1]), int(f["left_start"][:-1]), (b, f))
        cs = lambda v: round(float(v.strip("+s")) * 100)
        self.assertEqual(int(t["tuned"]["left_end"][:-1]), (120000 - cs(t["tuned"]["at"]) - cs(t["tuned"]["elapsed"])) // 100, t["tuned"])
        self.assertEqual(int(t["pg"]["left_end"][:-1]), (90000 - cs(t["pg"]["elapsed"])) // 100, t["pg"])
        self.assertRegex(r.out, r"(?m)^== timing v116 section elapsed=\S+ ceiling=2340s windows=base:1200s,pg:900s,tail:240s pg_need=540s blocks=20 commands=\d+ clock=stand-in clock_ok=yes$")
        lines = re.findall(r"^== timing .*$", r.out, re.M)
        self.assertGreater(len([l for l in lines if l.startswith("== timing v116-cmd")]), 10)
        for l in lines:
            self.assertNotIn("/", l.split(" tool=")[-1].split()[0] if " tool=" in l else "", l)
            # no key, no host name (the original one and the one the section sets), no path of the run
            self.assertNotRegex(l, r"AGE-SECRET|age1[0-9a-z]{10}|PRIVATE|BEGIN PGP|fixture-vm|sinter-acc-rhel9|%s" % re.escape(r.state["hostname"]["static"]))
            self.assertNotIn(tempfile.gettempdir(), l)
        self.assertEqual(t["host-name"]["checks"], "ok:1,fail:0,na:0", t["host-name"])
        self.assertEqual(t["pg"]["checks"], "ok:4,fail:0,na:0", t["pg"])

    def v6tool(self, *argv):
        src = section()
        fn = re.search(r"^v6tool\(\) \{.*?\}\n", src, re.S | re.M).group(0)
        sh = 'EXE=/opt/x/sinter\n%s\nv6tool "$@"' % fn
        return subprocess.run(["bash", "-c", sh, "v6tool"] + list(argv), capture_output=True, text=True, check=True).stdout

    def test_the_tool_record_never_holds_an_argument_value(self):
        self.assertEqual(self.v6tool("tool", "-p", "hunter-two"), "other")
        self.assertEqual(self.v6tool("sudo", "-u", "postgres", "psql", "-c", "x"), "other")
        self.assertEqual(self.v6tool("/usr/bin/age-keygen", "-o", "k"), "other")
        self.assertEqual(self.v6tool("dnf", "mysecretwordabcdefghijk"), "dnf")
        self.assertEqual(self.v6tool("ssh", "-i", "/k/id", "-o", "BatchMode=yes", "user@host", "true"), "ssh")
        self.assertEqual(self.v6tool("sudo", "dnf", "-q", "-C", "module", "list"), "dnf:module")
        self.assertEqual(self.v6tool("/opt/x/sinter", "apply", "/r/site.yaml", "--sudo"), "sinter:apply")
        self.assertEqual(self.v6tool("/opt/x/sinter", "secrets", "encrypt", "-r", "age1qqqq"), "sinter:secrets")
        self.assertEqual(self.v6tool("env", "LC_ALL=C", "update-crypto-policies", "--set", "DEFAULT:NO-SHA1"), "update-crypto-policies")

    def test_commands_run_inside_command_substitution_are_recorded(self):
        # hostnamectl runs through v6t only inside $( ) (and once as an if condition): its records survive the subshell
        r = run_section("rhel9", costs={"hostnamectl": 150})
        n = len(re.findall(r"(?m)^== timing v116-cmd block=host-name tool=hostnamectl ", r.out))
        self.assertGreaterEqual(n, 4, r.out)

    def test_a_bad_clock_spends_every_window(self):
        # a clock that cannot be read fails closed: nothing more starts, the checks fail, the restores still run
        r = run_section("rocky9", costs={}, clock_bad=True)
        self.assertTrue(set(r.ok) <= {"v116-no-residue"}, r.out)   # only the residue check, which reads without v6t, can pass
        self.assertIn("v116-pg-plan", r.bad)
        self.assertRegex(r.out, r"(?m)^== timing v116 section .* clock=stand-in clock_ok=no$")
        tb = timing(r.out)
        self.assertEqual((tb["setup"]["left_start"], tb["sysctl"]["ran"], tb["sysctl"].get("why")), ("0s", "no", "clock"), tb["sysctl"])
        self.assertEqual(r.state["hostname"]["static"], "fixture-vm")
        self.assertEqual(r.root_left, [], r.out)

    def test_restores_retries_and_not_applicable_blocks_are_recorded(self):
        r = run_section("rocky9", costs={"dnf": 200, "rpm": 200}, module_list_no_cache=True)
        t = timing(r.out)
        self.assertEqual(t["dnf-module"]["retries"], "1", t["dnf-module"])
        self.assertIn("v116-dnf-module", r.ok)
        self.assertGreater(int(t["pg"]["restores"]), 0, t["pg"])   # the bundle's restore (rpm -e of exactly the added set, module reset) is timed
        self.assertRegex(r.out, r"(?m)^== timing v116-cmd block=pg tool=restore:rpm ")   # v1.22.0 (V0 H-1): rpm -e, not dnf remove
        self.assertRegex(r.out, r"(?m)^== timing v116-cmd block=pg tool=restore:dnf:module ")
        u = timing(run_section("ubuntu2404", costs={}).out)
        self.assertEqual((u["pg"]["ran"], u["pg"].get("why"), u["pg"]["checks"]), ("no", "not-applicable", "ok:0,fail:0,na:4"), u["pg"])
        s = timing(run_section("rocky9", budget=0, costs={}).out)
        self.assertEqual((s["sysctl"]["ran"], s["sysctl"].get("why")), ("no", "budget"), s["sysctl"])

    def test_the_runner_waits_long_enough_for_the_worst_case(self):
        text = open(TARGET, encoding="utf-8").read()
        g = lambda n: int(re.search(r"^%s=(\d+)   #" % n, text, re.M).group(1))
        hard = g("V6_BUDGET") + g("V6_PG_WINDOW") + g("V6_TAIL_WINDOW")
        worst = 23 * 60 + hard + 420 + 165 + 90 + 1200 + 300 + 40 * 60      # the last three: KB_BUDGET of the v122-kb-* sections and their restores, the time planned for the groups of test_acceptance_v122_kita.py; README "Time budget": base checks + section + restores + reads after it
        run = open(os.path.join(HARNESS, "run-target.sh"), encoding="utf-8").read()
        tries = int(re.search(r"POLL_TRIES=\$\{SINTER_ACCEPT_POLL_TRIES:-(\d+)\}", run).group(1))
        intv = int(re.search(r"POLL_INT=\$\{SINTER_ACCEPT_POLL_INTERVAL:-(\d+)\}", run).group(1))
        self.assertGreaterEqual(tries * (intv + 4) - worst, 600, (tries, intv, worst))   # at least 10 min margin


class ShortCircuits(unittest.TestCase):
    def test_disposable_names_in_use_fail_and_are_kept(self):
        def plant(root, st):
            os.makedirs(root + "/opt/sinter-acc-v116"); open(root + "/opt/sinter-acc-v116/keep-me", "w").write("x")
            os.makedirs(root + "/etc/sinter-acc"); st["users"].append("sinteracc")
        with tempfile.TemporaryDirectory():
            r = run_section("rocky9", keep=plant)
        for c in ("v116-audit-fresh-drift", "v116-bundle-nested", "v116-bundle-carry", "v116-directory-parents",
                  "v116-skip-resource-backup", "v116-file-merge", "v116-no-residue"):
            self.assertIn(c, r.bad, r.out)
        self.assertIn("sinteracc", r.state["users"])
        self.assertIn("sinter-acc-v116", r.root_left)

    def test_restores_run_from_the_trap_when_the_harness_stops(self):
        """Killed in the middle (after the hostname change): the EXIT trap puts the name back."""
        text = section()
        cut = text.index('  v6x hn3 apply "$V6/hn1.yaml"')
        body = text[:cut] + "  exit 143\n" + text[cut:]   # stops right after the hostname change
        with tempfile.TemporaryDirectory(prefix="v1160-") as d:
            b = os.path.join(d, "bin"); os.mkdir(b)
            open(os.path.join(b, "sinter"), "w").write(FAKE_SINTER); open(os.path.join(b, "fake-tools"), "w").write(FAKE_TOOLS)
            for n in ("sinter", "fake-tools"):
                os.chmod(os.path.join(b, n), 0o755)
            for n in TOOL_NAMES:
                os.symlink("fake-tools", os.path.join(b, n))
            root = os.path.join(d, "root"); os.mkdir(root); sp = os.path.join(d, "state.json")
            json.dump(world("rocky9", root, bin=b), open(sp, "w"))
            s = os.path.join(d, "x"); os.mkdir(s)
            prelude = ('set -u\ncheck() { echo "== check $1 $2"; }\nnot_applicable() { :; }\nna_allowed() { return 1; }\n'
                       'sudo() { [ "$1" = -n ] && shift; "$@"; }\nsleep() { :; }\n'
                       'EXE="%s/sinter"; S="%s"; WORK="%s"; LABEL=rocky9; SSHUSER=sinter; SSHKEY=x\n' % (b, s, d))
            body = body.replace('V6ROOT=""   #', "V6ROOT='%s'   #" % root)
            env = dict(os.environ, FAKE_ROOT=root, FAKE_STATE=sp, FAKE_DEFECT="", PATH=b + os.pathsep + os.environ["PATH"])
            p = subprocess.run(["bash", "-c", prelude + body], capture_output=True, text=True, env=env, timeout=600, cwd=d)
            self.assertEqual(p.returncode, 143, p.stdout + p.stderr)
            st = json.load(open(sp))
            self.assertEqual(st["hostname"]["static"], "fixture-vm", p.stdout)
            self.assertEqual(open(root + "/etc/hostname").read(), "fixture-vm\n")
            self.assertEqual(open(root + "/etc/hosts").read(), "127.0.0.1 localhost\n")
            self.assertEqual(st["sysctl"]["vm.dirty_expire_centisecs"], "3000")
            self.assertEqual(os.listdir(root + "/opt"), [])   # the base directory too
            self.assertIn("V116_HOSTNAME_RESTORE static=fixture-vm", p.stdout)


class RawVerdictOnSectionLogs(unittest.TestCase):
    """raw-verdict.py on whole logs: the section's lines plus the other checks of the expected list."""

    def full_log(self, label, r, drop=None, extra=()):
        others = [c for c in IDS if c not in V116 and c != "nm-profile-crud"]
        lines = ["== acceptance start 2026-09-01T01:00:30Z label=%s" % label]
        if label.startswith("ubuntu"):
            lines += ["== observe nm-presence nmcli=absent service=not-found", "== check nm-profile-crud NOT_APPLICABLE NM_NOT_INSTALLED"]
        else:
            lines.append("== check nm-profile-crud ok")
        lines += ["== check %s ok" % c for c in others]
        sec = [l for l in r.out.splitlines() if l.startswith("== ") and not l.startswith("== section end") and l != drop]
        lines += sec + list(extra)
        ok = len([l for l in lines if re.match(r"^== check \S+ ok$", l)])
        na = len([l for l in lines if " NOT_APPLICABLE " in l])
        bad = len([l for l in lines if re.match(r"^== check \S+ FAIL$", l)])
        lines.append("== acceptance end 2026-09-01T01:30:00Z passed=%d failed=%d skipped=0 not_applicable=%d" % (ok, bad, na))
        return "\n".join(lines) + "\n"

    def verdict(self, text, label, rc="0"):
        with tempfile.TemporaryDirectory() as t:
            raw = os.path.join(t, "raw.log")
            open(raw, "w").write(text)
            p = subprocess.run([sys.executable, RAW_VERDICT, raw, IDS_PATH, "2026-09-01T01:00:00Z", rc, TABLE_PATH, label],
                               capture_output=True, text=True)
            return p.returncode, p.stdout.strip()

    def test_pass_logs_pass(self):
        for label, over, n in (("rocky9", {}, 0), ("ubuntu2404", {"tuned_installed": False}, 5),
                               ("rocky10", {"no_module_streams": True}, 1),
                               ("ubuntu2604", {"tuned_installed": False, "tuned_candidate": "(none)", "no_dummy": True}, 9)):
            with self.subTest(label=label):
                r = run_section(label, **over)
                text = self.full_log(label, r)
                self.assertEqual(self.verdict(text, label), (0, "PASS"), r.out)
                self.assertEqual(len(re.findall(r"(?m)^== check \S+ NOT_APPLICABLE ", text)), n)

    def test_not_applicable_without_its_proof_fails(self):
        cases = (("ubuntu2404", {"tuned_installed": False}, "v116-os", "NOT_DNF_HOST"),
                 ("rocky10", {"no_module_streams": True}, "v116-dnf-modules", "NO_MODULE_STREAMS"),
                 ("ubuntu2604", {"tuned_installed": False, "tuned_candidate": "(none)"}, "v116-tuned", "TUNED_NOT_AVAILABLE"),
                 ("rhel9", {"no_dummy": True}, "v116-kmod", "MODULE_UNAVAILABLE"))
        for label, over, key, reason in cases:
            with self.subTest(reason=reason):
                r = run_section(label, **over)
                obs = [l for l in r.out.splitlines() if l.startswith("== observe %s " % key)]
                self.assertEqual(len(obs), 1, r.out)
                rc, v = self.verdict(self.full_log(label, r, drop=obs[0]), label)
                self.assertEqual(rc, 1); self.assertTrue(v.startswith("NOT_APPLICABLE_NOT_PROVEN"), v)
                rc, v = self.verdict(self.full_log(label, r, extra=[obs[0]]), label)   # twice
                self.assertEqual(rc, 1); self.assertTrue(v.startswith("NOT_APPLICABLE_NOT_PROVEN"), v)
                forged = {"NOT_DNF_HOST": obs[0].replace("dnf=absent", "dnf=link:dnf-3"),
                          "NO_MODULE_STREAMS": obs[0].replace("rows=0", "rows=3"),
                          "TUNED_NOT_AVAILABLE": obs[0].replace("candidate=none", "candidate=present"),
                          "MODULE_UNAVAILABLE": obs[0].replace("modprobe_n_rc=1", "modprobe_n_rc=0")}[reason]
                text = self.full_log(label, r).replace(obs[0] + "\n", forged + "\n")
                rc, v = self.verdict(text, label)
                self.assertEqual(rc, 1); self.assertTrue(v.startswith("NOT_APPLICABLE_NOT_PROVEN"), v)
                # the table does not list another label
                other = "rocky9" if label.startswith("ubuntu") else "ubuntu2404"
                if reason != "MODULE_UNAVAILABLE":
                    rc, v = self.verdict(self.full_log(label, r), other)
                    self.assertEqual(rc, 1); self.assertTrue(v.startswith("NOT_APPLICABLE_NOT_ALLOWED"), v)

    def test_a_failed_section_check_is_not_pass(self):
        r = run_section("rocky9", "crypto-weaken")
        rc, v = self.verdict(self.full_log("rocky9", r), "rocky9", rc="1")
        self.assertEqual((rc, v), (1, "FAIL"))


CUT_TAIL_MIN = 8   # a cut test-environment path shorter than this is left as it is


def test_env_prefixes(r):
    """The paths that come from this test's own environment, each with the placeholder it stands for.

    On a target the section's paths are the host's own (V6ROOT is empty) and the work directory is
    /var/tmp/sinter-acceptance; the stand-in's temporary prefixes (r.prefixes) stand for those. The
    repository checkout and TMPDIR of the machine running this test are test-environment paths too.
    Only these exact strings (and the forms the section itself derives from them) are mapped."""
    base = dict(r.prefixes)
    base.setdefault(REPO, "<repo>")
    base.setdefault(tempfile.gettempdir(), "/tmp")
    return env_pairs(base)


def env_pairs(base):
    """{path: placeholder} -> [(form, placeholder)], longest first, with the forms the section derives."""
    pairs = {}
    for k, v in base.items():
        if not k:
            continue
        for form in (k, os.path.realpath(k)):
            pairs.setdefault(form, v)
            # the section writes some values through `tr -s ' ' _`
            pairs.setdefault(re.sub(" +", "_", form), v)
    return sorted(pairs.items(), key=lambda kv: (-len(kv[0]), kv[0]))


def map_test_env_paths(text, pairs):
    """Replace test-environment paths by their placeholders before the release scan.

    1. Every whole occurrence of a test-environment path (longest first).
    2. A test-environment path that the section cut at a fixed width (`cut -c1-80`, for example the
       v116-dd observation's symlink_err) ends its line with only the start of the path, so step 1
       cannot see it: such a line end is mapped when it is exactly a leading part (at least
       CUT_TAIL_MIN characters) of a test-environment path and starts at a path boundary. The
       shortest test-environment path that covers the cut part gives the placeholder.
    Nothing else is changed and no line is dropped: a value that is not a test-environment path
    (for example a real project in the product's output) still reaches the scan as it was."""
    for k, v in pairs:
        text = text.replace(k, v)
    lines = text.split("\n")
    for i, line in enumerate(lines):
        best = None
        for k, v in pairs:
            for n in range(min(len(k) - 1, len(line)), CUT_TAIL_MIN - 1, -1):
                if line.endswith(k[:n]) and (n == len(line) or not re.match(r"[\w./ -]", line[-n - 1])):
                    if best is None or n > best[0] or (n == best[0] and len(k) < best[1]):
                        best = (n, len(k), v)
                    break
        if best is not None:
            lines[i] = line[:-best[0]] + best[2]
    return "\n".join(lines)


def sanitized_scan(cam, label, out, pairs):
    """The published path of a label's log: test-environment mapping, sanitize.py, the release scan."""
    with tempfile.TemporaryDirectory() as t:
        raw, dst = os.path.join(t, "raw.log"), os.path.join(t, "out.log")
        with open(raw, "w") as f:
            f.write(map_test_env_paths(out, pairs))
        env = dict(os.environ, SINTER_PROJECT="synthetic-project-0001", SINTER_ZONE="synthetic-zone-1a",
                   SINTER_SPECS="fixture-vm:%s:no:no" % label)
        p = subprocess.run([sys.executable, os.path.join(HARNESS, "sanitize.py"), label, raw, dst],
                           capture_output=True, text=True, env=env)
        assert p.returncode == 0, p.stderr
        with open(dst) as f:
            clean = f.read()
    errors = []
    cam.scan(clean, "logs/%s.log" % label, set(), set(LABELS), errors)
    return clean, errors


class SanitizedLogsPassTheReleaseScan(unittest.TestCase):
    """Audit G B-1: every label's log, after sanitize.py, has no finding in the release checker's scan."""

    def test_every_label(self):
        cam = load_module(os.path.join(RELEASE, "check_acceptance_manifest.py"), "cam_v1160_scan")
        cases = [(l, {}) for l in ("rocky9", "rocky10", "rhel9", "rhel10", "alma9", "alma10")] + \
                [("ubuntu2404", {"tuned_installed": False}), ("ubuntu2604", {"tuned_installed": False, "tuned_candidate": "(none)", "no_dummy": True})]
        cases[1][1]["no_module_streams"] = True

        def one(case):
            label, over = case
            return label, run_section(label, **dict(over))
        with ThreadPoolExecutor(max_workers=min(8, os.cpu_count() or 2)) as ex:
            runs = list(ex.map(one, cases))
        for label, r in runs:
            with self.subTest(label=label):
                clean, errors = sanitized_scan(cam, label, r.out, test_env_prefixes(r))
                self.assertEqual(errors, [], "\n".join(clean.splitlines()[int(e.split(":")[1]) - 1] for e in errors[:5]))
                self.assertIn("V116_CARRY_RESTORE sinteracc_accounts=", clean)
                self.assertRegex(clean, r"V116_NO_RESIDUE .* names=ok .* accounts=ok ")


class TestEnvPathMappingKeepsRealFindings(unittest.TestCase):
    """B2-A-L01: the mapping covers only this test's own paths; a real value is still reported."""

    TMP = "/srv/example/projects/sinter/run-20261215-0001-synthetic-long-name/tmp"   # a synthetic shared work area
    WORK = TMP + "/v1160-abcdefgh"

    def pairs(self, tmp=TMP, work=WORK):
        m = {work + "/root": "", work: "/var/tmp/sinter-acceptance", "/opt/some dir/t/v1160-x": "/var/tmp/sinter-acceptance"}
        if tmp:
            m[tmp] = "/tmp"
        return env_pairs(m)

    def dd_line(self, path):
        # the section's own derivation: tr -s ' ' _ | cut -c1-80
        v = re.sub(" +", "_", "dd: failed to open '%s/var/tmp/v116w/.v116-link': Too many levels of symbolic links" % path)[:80]
        return "== observe v116-dd symlink_rc=1 fifo_rc=0 big_bytes=262144 symlink_err=" + v

    def test_cut_paths_of_the_test_environment_are_mapped(self):
        short_tmp = "/srv/example/projects/sinter/run-0001/tmp"
        short_work = short_tmp + "/v1160-abcdefghijklmnopqrstuvwxyz"
        for path, pairs, end in (
                (self.WORK + "/root", self.pairs(), "'/tmp"),                                   # cut inside TMPDIR
                (short_work + "/root", self.pairs(short_tmp, short_work), "'/tmp" + short_work[len(short_tmp):60]),  # cut inside the work dir name
                (short_work + "/root", self.pairs(None, short_work), "'/var/tmp/sinter-acceptance")):  # the same, the work dir alone
            with self.subTest(path=path, end=end):
                line = self.dd_line(path)
                self.assertIn("projects/sinter", line)
                self.assertNotIn(path, line)   # really cut
                got = map_test_env_paths(line + "\nnext\n", pairs)
                self.assertNotIn("projects/", got)
                first = got.split("\n")[0]
                self.assertTrue(first.startswith("== observe v116-dd symlink_rc=1 ") and first.endswith(end), got)
                self.assertEqual(got.split("\n")[1:], ["next", ""])   # no line dropped
        # the blank-to-underscore form of a test-environment path, whole
        got = map_test_env_paths("x=/opt/some_dir/t/v1160-x/a\n", self.pairs())
        self.assertEqual(got, "x=/var/tmp/sinter-acceptance/a\n")

    def test_other_values_stay(self):
        lines = ["image projects/real-gcp-proj/global/images/x",
                 "symlink_err=dd:_failed_to_open_'/srv/example/projects/real-gcp-proj/run",     # cut, but not a test path
                 "p=/srv/example/projects/sinter-other/run-20261215",                            # not a leading part
                 "p=x/srv/example/projects/sinter/run-20261215",                                 # not at a path boundary
                 "p=/da"]                                                                 # shorter than CUT_TAIL_MIN
        for line in lines:
            self.assertEqual(map_test_env_paths(line, self.pairs()), line)

    def test_injected_project_in_the_product_output_is_still_reported(self):
        cam = load_module(os.path.join(RELEASE, "check_acceptance_manifest.py"), "cam_v1160_neg")
        r = run_section("rocky9")
        pairs = test_env_prefixes(r)
        clean, errors = sanitized_scan(cam, "rocky9", r.out, pairs)
        self.assertEqual(errors, [])
        n = len(r.out.splitlines())
        for leak in ("   sinter: image projects/real-gcp-proj/global/images/base",
                     "   symlink_err=dd:_failed_to_open_'/srv/projects/real-gcp-proj/"):
            with self.subTest(leak=leak):
                clean, errors = sanitized_scan(cam, "rocky9", r.out.rstrip("\n") + "\n" + leak + "\n", pairs)
                self.assertEqual(errors, ["logs/rocky9.log:%d: sensitive content (cloud resource ID)" % (n + 1)])
                self.assertIn("projects/real-gcp-proj", clean.splitlines()[n])


class ManifestCheckerProofs(unittest.TestCase):
    """check_acceptance_manifest.py applies the same proofs as raw-verdict.py (NA_PROOFS == PROOFS)."""

    def test_same_rules_as_the_raw_verdict(self):
        cam = load_module(os.path.join(RELEASE, "check_acceptance_manifest.py"), "cam_v1160")
        rv = load_module(RAW_VERDICT, "rv_v1160")
        self.assertEqual(sorted(cam.NA_PROOFS), sorted(rv.PROOFS))
        for k in rv.PROOFS:
            self.assertEqual(cam.NA_PROOFS[k][:2], rv.PROOFS[k][:2], k)
        samples = ["== observe v116-os family=debian major=24 dnf=absent", "== observe v116-os family=redhat major=9 dnf=link:dnf-3",
                   "== observe v116-dnf-modules modules_d=empty list=empty rows=0 source=cache",
                   "== observe v116-dnf-modules modules_d=nonempty list=empty rows=0 source=cache",
                   "== observe v116-tuned installed=no candidate=none", "== observe v116-tuned installed=yes candidate=present",
                   "== observe v116-kmod loaded=no modprobe_n_rc=1", "== observe v116-kmod loaded=yes modprobe_n_rc=1",
                   "== observe nm-presence nmcli=absent service=not-found"]
        for reason in rv.PROOFS:
            for line in samples:
                self.assertEqual(cam.na_proven(line + "\n", reason), rv.proven(line + "\n", reason), (reason, line))

    def test_bundle_check_accepts_a_proven_v116_entry_and_refuses_the_rest(self):
        cam = load_module(os.path.join(RELEASE, "check_acceptance_manifest.py"), "cam_v1160b")
        table = open(TABLE_PATH, "rb").read()
        log = ("== acceptance start x\n== observe v116-kmod loaded=no modprobe_n_rc=1\n== check v116-kernel-module NOT_APPLICABLE MODULE_UNAVAILABLE\n"
               "== check a ok\n== acceptance end x passed=1 failed=0 skipped=0 not_applicable=1\n")
        facts = {"counts": {"rocky9": {"passed": 1, "failed": 0, "skipped": 0, "not_applicable": 1}},
                 "na": {"rocky9": [("v116-kernel-module", "MODULE_UNAVAILABLE")]}}
        errors = []
        cam.check_na_bundle({"harness/applicability.json": table, "logs/rocky9.log": log.encode()}, facts, errors)
        self.assertEqual(errors, [])
        for bad in (log.replace("modprobe_n_rc=1", "modprobe_n_rc=0"), log.replace("== observe v116-kmod loaded=no modprobe_n_rc=1\n", "")):
            errors = []
            cam.check_na_bundle({"harness/applicability.json": table, "logs/rocky9.log": bad.encode()}, facts, errors)
            self.assertEqual(errors, ["logs/rocky9.log: NOT_APPLICABLE v116-kernel-module MODULE_UNAVAILABLE is not proven by the observation line"])
        # PG on a RHEL label is not listed
        log2 = log.replace("v116-kernel-module NOT_APPLICABLE MODULE_UNAVAILABLE", "v116-pg-plan NOT_APPLICABLE NOT_DNF_HOST")
        facts["na"]["rocky9"] = [("v116-pg-plan", "NOT_DNF_HOST")]
        errors = []
        cam.check_na_bundle({"harness/applicability.json": table, "logs/rocky9.log": log2.encode()}, facts, errors)
        self.assertEqual(errors, ["logs/rocky9.log: NOT_APPLICABLE v116-pg-plan NOT_DNF_HOST is not allowed for rocky9"])


def text_all():
    return open(TARGET, encoding="utf-8").read()


def load_module(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


class Static(unittest.TestCase):
    def test_expected_ids_once_and_table_entries(self):
        ids = [l.strip() for l in open(IDS_PATH) if l.strip()]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertEqual(len(ids), 119 + 13 + 4 + len([i for i in ids if i.startswith(KITA)]))   # 4: v123-* of v1.23.0; 105 of v1.16.0, the 7 v117-* checks of v1.17.0, v1.22.0 OD-P2B-2 (-3 +7) and the 3 v122-dnf-arch-qualified* of the v122-multiarch-checks section; + the 13 of the v122-kb-* sections
        for c in MULTIARCH + V122KB:
            self.assertEqual(ids.count(c), 1, c)
            self.assertNotRegex(section(), r"check %s (ok|FAIL)" % re.escape(c))
        # 28 of RC 2 and v116-secrets-keygen (RC 3); v1.22.0 OD-P2B-2: v116-writable-publish,
        # v116-dnf-repository-gpgcheck-refused and v116-crypto-policy replaced by seven v122-* checks
        self.assertEqual(len(V116), 33)
        self.assertEqual(V122, ["v122-crypto-policy", "v122-crypto-policy-old-form-refused", "v122-dnf-repository-package-trust-allowed",
                                "v122-dnf-repository-package-trust-refused", "v122-writable-half-refused", "v122-writable-old-form-refused",
                                "v122-writable-publish"])
        for gone in ("v116-writable-publish", "v116-dnf-repository-gpgcheck-refused", "v116-crypto-policy"):
            self.assertNotIn(gone, ids)
            self.assertNotIn("check %s " % gone, text_all())
        text = section()
        for c in V116:
            self.assertEqual(ids.count(c), 1, c)
            self.assertRegex(text, r"check %s (ok|FAIL)" % re.escape(c))
        doc = json.loads(open(TABLE_PATH).read())
        got = sorted((e["check"], e["reason"], tuple(e["targets"])) for e in doc["entries"] if e["check"].startswith("v116-"))
        U = ("ubuntu2404", "ubuntu2604"); ALL = U + ("rocky9", "rocky10", "rhel9", "rhel10", "alma9", "alma10")
        want = sorted([(c, "NOT_DNF_HOST", U) for c in PG] + [("v116-dnf-module", "NO_MODULE_STREAMS", ("rocky10", "rhel10", "alma10"))]
                      + [(c, "TUNED_NOT_AVAILABLE", U) for c in TUNED] + [("v116-kernel-module", "MODULE_UNAVAILABLE", ALL)])
        self.assertEqual(got, want)

    def test_not_applicable_only_after_its_observation_and_through_na_allowed(self):
        text = section()
        calls = re.findall(r"(?m)^\s*(?:for id in \$\w+; do )?not_applicable (\S+) (\S+)", text)
        self.assertEqual(sorted(set(r for _, r in calls)), ["MODULE_UNAVAILABLE", "NOT_DNF_HOST", "NO_MODULE_STREAMS", "TUNED_NOT_AVAILABLE"])
        for reason, obs in (("NO_MODULE_STREAMS", 'echo "== observe v116-dnf-modules '), ("TUNED_NOT_AVAILABLE", 'echo "== observe v116-tuned installed='),
                            ("MODULE_UNAVAILABLE", 'echo "== observe v116-kmod '), ("NOT_DNF_HOST", 'echo "== observe v116-os ')):
            self.assertEqual(text.count(obs), 1, obs)
            ms = list(re.finditer(r"not_applicable \S+ %s" % reason, text))
            self.assertTrue(ms, reason)
            for m in ms:
                self.assertLess(text.index(obs), m.start(), reason)
                self.assertIn("na_allowed", text[max(0, m.start() - 700):m.start()], reason)
        code = re.sub(r"(?m)^\s*#.*$", "", text)
        self.assertNotRegex(code, r"\bskip \w")
        self.assertNotRegex(code, r"--host (?!127)")
        for bad in ("firewall-cmd", "systemctl restart sshd", "reboot", "nmcli", "kernel_args", "grub"):
            self.assertNotIn(bad, code)

    def test_every_change_is_armed_before_it_is_made(self):
        text = section()
        for fn in ("v6r_base", "v6r_carry", "v6r_writable", "v6r_etc", "v6r_repo", "v6r_dnfmod", "v6r_crypto", "v6r_sysctl",
                   "v6r_hostname", "v6r_tz", "v6r_locale", "v6r_kmod", "v6r_tuned", "v6r_pg"):
            self.assertIn("v6_arm %s" % fn, text, fn)
        self.assertIn("trap v6_restore_all EXIT", text)
        self.assertIn("trap - EXIT TERM HUP INT", text)

    def test_the_embedded_postgresql_bundle_is_the_example(self):
        """Byte for byte: every file of examples/bundles/postgresql-pgdg17, and nothing else."""
        text = section()
        emb = dict(re.findall(r"^v6_emb (\S+) <<'V116EOF'\n(.*?)^V116EOF$", text, re.S | re.M))
        files = {}
        for root, _, fs in os.walk(PG_EXAMPLE):
            for f in fs:
                path = os.path.join(root, f)
                with open(path, "rb") as fh:
                    files[os.path.relpath(path, PG_EXAMPLE)] = fh.read()
        self.assertEqual(sorted(emb), sorted(files))
        for k, b in files.items():
            self.assertEqual(emb[k].encode("ascii"), b, k)
        self.assertNotIn("V6PGSRC", text)

    def test_a_changed_embedded_bundle_is_detected(self):
        # the comparison above is not vacuous: one changed byte is a difference
        text = section().replace("name: postgresql17-server", "name: postgresql17-serveR", 1)
        emb = dict(re.findall(r"^v6_emb (\S+) <<'V116EOF'\n(.*?)^V116EOF$", text, re.S | re.M))
        with open(os.path.join(PG_EXAMPLE, "03_package.yaml")) as fh:
            self.assertNotEqual(emb["03_package.yaml"], fh.read())

    def test_shell_syntax(self):
        p = subprocess.run(["bash", "-n", TARGET], capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stderr)


@unittest.skipUnless(os.environ.get("SINTER_ACCEPTANCE_REAL_BIN"), "SINTER_ACCEPTANCE_REAL_BIN not set")
class RealBinaryLoadsEveryRecipe(unittest.TestCase):
    """Every recipe the section writes loads with a built sinter (validate needs no target)."""

    def test_validate(self):
        exe = os.environ["SINTER_ACCEPTANCE_REAL_BIN"]
        for label in ("rocky9", "ubuntu2404", "rocky10"):
            with tempfile.TemporaryDirectory(prefix="v1160-real-") as keep:
                r = run_section(label, grab=keep, **({"tuned_installed": False} if label.startswith("ubuntu") else {}))
                with open(os.path.join(keep, "list.txt")) as f:
                    recipes = sorted(set(f.read().splitlines()))
                self.assertGreater(len(recipes), 20, r.out)
                for f in recipes:
                    p = subprocess.run([exe, "validate", f], capture_output=True, text=True)
                    # load errors on purpose: the undeclared template variable, gpgcheck: false without
                    # the declaration, and the v1.21 forms allow_writable_parents and allow_weaker
                    want = 2 if os.path.basename(f) in ("t.yaml", "dr0.yaml", "wo.yaml", "cpo.yaml") else 0
                    self.assertEqual(p.returncode, want, f + "\n" + open(f).read() + p.stdout + p.stderr)


if __name__ == "__main__":
    unittest.main()
