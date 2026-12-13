#!/usr/bin/env python3
"""Strict Linux gate: per-step input fingerprints and the gate evidence reuse decision
(v1.18.1 Phase 3, M-90-1; release/local-gate/GATE-REUSE.md).

    step_inputs.py fingerprint --repo R --commit C [--worktree DIR] [--json-line]
    step_inputs.py decide --repo R --candidate-commit C --candidate-log FILE
                          --origin ID FILE SHA256 [--origin ...] --out FILE
    step_inputs.py dry-run --repo R --tools-commit T --origin-commit O --candidate-commit C
                          [--origin-log FILE] --out FILE

fingerprint (schema sinter-step-inputs/3): for every gate step of step-inputs.json, the SHA-256 of
the canonical list (path, git mode, SHA-256 of the content) of the files of commit C that the step's
rules select, together with the digest of the step's own rule entry. The tree comes from git (never
from a directory listing), so an added, removed or renamed file, a changed mode (executable bit,
symbolic link) or content changes the digest. With --worktree (the gate host) every selected file on
disk must equal its blob. Submodules (gitlinks) and .gitattributes that change checked-out content
(filter, ident, working-tree-encoding) refuse the digest: the blob would not be what the step read.
The spec and this tool are read from commit C, and the running tool must be that blob.

decide (schema sinter-gate-reuse/3): given the candidate's gate log (a gate run of commit C, which may
have run only some steps: linux-gate.sh's fourth argument) and origin gate logs, each with the SHA-256
the caller takes from independent, approved evidence, every step is EXECUTED (ran in the candidate's
run), REUSED (verified below), RERUN-REQUIRED, FAIL, NOT-RUN or INDETERMINATE. A step is REUSED from
an origin only when: the origin log matches its approved digest; the origin gate run ended PASS or
PASS-SELECTED; the origin run itself executed the step (rc 0) and its same-run prerequisites; the step
is reusable in the spec; the origin's and the candidate's recorded fingerprints are equal and both equal
a recomputation from git with the candidate's tool; the pinned command is equal; and every environment
fact the spec lists for the step was observed in both logs and is equal. Anything missing, unknown or
different refuses the reuse (the step must be re-run). An origin is always an execution log, never a
reuse record, so a reused result is traced to the run that produced it in one step; the candidate's own
log is not an origin. The record is deterministic: release/check_acceptance_manifest.py re-evaluates
it from the bundle and requires it to be identical.

dry-run: fingerprints computed now for two commits with the spec and tool of --tools-commit, and which
environment facts a past log recorded. It is never a reuse decision (verdict DRY-RUN, formal_reuse
false): a past log without fingerprints is never made reusable by a digest computed later.

Before any step counts, the candidate's log must be a consistent gate run (run_problems; Phase 3-R1,
P3-B01): its gate verdict FAIL makes the decision FAIL, any other problem INDETERMINATE.

Exit: fingerprint 0 / 3 refused; decide 0 PASS, 1 FAIL, 2 RERUN-REQUIRED, 3 INDETERMINATE (the record's
"exit"); dry-run 0; 64 usage; 4 the record cannot be written or read back (nothing is printed as a verdict).
"""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys

SCHEMA = "sinter-step-inputs/3"
DECISION_SCHEMA = "sinter-gate-reuse/3"
DRYRUN_SCHEMA = "sinter-gate-reuse-dry-run/1"
STEPS = ["root-fmt", "root-clippy", "root-test", "installer-test", "checker-test",
         "gateway-fmt", "gateway-clippy", "gateway-test"]
SPEC_PATH = "release/local-gate/step-inputs.json"
TOOL_PATH = "release/local-gate/step_inputs.py"
ENV_FIELDS = ("os", "arch", "toolchain", "rustfmt", "clippy", "kernel", "packages", "python",
              "harness", "env_names", "virtualization", "host_inputs")
REQUIRED_FACTS = ("os", "arch", "harness", "env_names", "virtualization", "host_inputs")
RULE_KEYS = {"all", "path", "prefix", "suffix", "name"}
STEP_KEYS = {"command", "reusable", "include", "exclude", "environment", "same_run", "inventory", "why"}
STATUSES = ("EXECUTED", "REUSED", "RERUN-REQUIRED", "FAIL", "NOT-RUN", "INDETERMINATE")
HEX40 = re.compile(r"^[0-9a-f]{40}$")
HEX64 = re.compile(r"^[0-9a-f]{64}$")
ORIGIN_ID = re.compile(r"^[a-z0-9][a-z0-9-]{0,31}$")
BAD_ATTR = re.compile(r"(?:^|\s)-?(filter|ident|working-tree-encoding)(?:[=\s]|$)")
ENV_KEYS = ("kernel", "packages", "python", "rustfmt", "clippy", "git", "nproc", "mem_kb")
NAMES_SECTIONS = ("strict test environment (names only)", "cargo environment (names only)",
                  "python environment (names only)")
PREAMBLE = ("host", "source", "platform", "environment", "harness", "host-inputs", "step-inputs",
            "selection", "build-area") + NAMES_SECTIONS
# sections of a v1.18.1 strict gate log that carry no reuse fact (linux-gate.sh)
OTHER_HEAD = ("umask (the gate user's session, then the pinned commands)", "disk", "linux-only suites")
POST = ("root-binary", "disk after", "source after")
# == build-area (linux-gate.sh, v1.18.1 Phase 6-A-R1, P6A-M02): the run created target/ itself (it did not
# exist, cargo builds into it, no CARGO_TARGET_DIR), with a random run id; Cargo.lock and rustc -vV digests.
BUILD_AREA = re.compile(r"run ([0-9a-f]{32})\ncommit ([0-9a-f]{40})\ncargo-lock ([0-9a-f]{64})\n"
                        r"toolchain ([0-9a-f]{64})\ntarget-dir target\nstate created\nverdict ok")
# == root-binary, schema root-binary/2 (P4-N04, P6A-M02): the root binary gateway-test ran is the one
# root-test built in the same run, in the build area of that run (same run id and commit), a regular file at
# target/debug/sinter, the same SHA-256 throughout; cargo reports it fresh (supplementary). The P4-N04 record
# without the schema line is not this guarantee and never binds a gateway-test PASS.
ROOT_BINARY = re.compile(r"schema root-binary/2\nrun ([0-9a-f]{32})\ncommit ([0-9a-f]{40})\n"
                         r"binary target/debug/sinter ok\nafter-root-test ([0-9a-f]{64})\nbefore-gateway-test \3\n"
                         r"cargo-fresh yes\nafter-gateway-test \3\nverdict ok")
REQUIRED_SECTIONS = PREAMBLE + ("linux-only suites",)
# systemd-detect-virt identifiers (systemd.io / man systemd-detect-virt). A value outside these, or
# "unknown", is not an observation, so it never proves two runs equal (two equal unknown strings are
# not an identity). This is the virtualization observation only: it does not say whether the CPU was
# emulated or native, and no performance property is derived from it.
VIRT_VM = frozenset("none kvm amazon qemu bochs xen uml vmware oracle microsoft zvm parallels bhyve qnx acrn "
                    "powervm apple sre google".split())
VIRT_CT = frozenset("none openvz lxc lxc-libvirt systemd-nspawn docker podman rkt wsl proot pouch".split())
TS = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
FORMAT = {  # observed environment values that are usable facts; anything else is a log problem
    "kernel": re.compile(r"^\d+\.\d+\S*$"),
    "packages": re.compile(r"^(dpkg|rpm) [0-9a-f]{64} [1-9]\d*$"),
    "python": re.compile(r"^Python \d+\.\d+\.\d+\S*$"),
    "rustfmt": re.compile(r"^rustfmt \d+\.\d+\.\d+\S*( \(.*\))?$"),
    "clippy": re.compile(r"^clippy \d+\.\d+\.\d+\S*( \(.*\))?$"),
    "git": re.compile(r"^git version \d+\.\d+\S*$"),
    "nproc": re.compile(r"^[1-9]\d*$"),
    "mem_kb": re.compile(r"^[1-9]\d*$"),
}
# == host-inputs (linux-gate.sh, P3-M01/M02): what else selects the tools, their configuration and the
# checkout contents. The gate writes names, fixed verdicts and SHA-256 of public binaries only, never the
# value of a variable. A step result is reused only when every verdict is clean in both runs and the
# digests are equal; "present", "refused" or "unknown" refuse the reuse (the normal run is not affected).
# Phase 3-R2 (P3R1-M01): path/<name> is the file PATH selects for a Rust tool name, after following every
# symbolic link (a rustup proxy resolves to rustup), rust/<name> the toolchain binary in rustc's sysroot.
HOST_TOOLS = ("cc", "c++", "ld", "ar", "pkg-config", "python3", "git", "sh", "bash", "tar", "ssh", "sshd",
              "path/cargo", "path/rustc", "path/rustfmt", "path/cargo-clippy", "path/clippy-driver",
              "path/rustdoc", "path/rustup",
              "rust/rustc", "rust/cargo", "rust/rustfmt", "rust/cargo-clippy", "rust/clippy-driver",
              "rust/rustdoc")
# The tools the steps start: absent in a run means the step result cannot be bound to a tool, even when the
# other run lacks it too. A "script" (a wrapper whose target cannot be identified) or "unknown" refuses as well.
REQUIRED_TOOLS = ("path/cargo", "path/rustc", "path/rustfmt", "path/cargo-clippy",
                  "rust/rustc", "rust/cargo", "rust/rustfmt", "rust/cargo-clippy", "rust/clippy-driver",
                  "rust/rustdoc")
HOST_FLAGS = {"cargo-config-outside": "none", "rustfmt-config-outside": "none",
              "clippy-config-outside": "none", "toolchain-file-outside": "none", "checkout-extra": "none",
              "python-user-site": "none"}
LOCALE_KEYS = ("LANG", "LC_ALL", "LC_CTYPE", "LC_COLLATE", "LC_MESSAGES", "LC_NUMERIC", "LC_TIME", "TZ")


class Refused(Exception):
    """An input cannot be established: fail closed."""


def canon(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def sha(b):
    return hashlib.sha256(b).hexdigest()


def git(repo, *args, data=None):
    try:
        p = subprocess.run(["git", "-C", repo] + list(args), input=data, stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE)
    except OSError as e:
        raise Refused("git cannot run (%s)" % type(e).__name__)
    if p.returncode != 0:
        raise Refused("git %s failed" % args[0])
    return p.stdout


def is_commit(repo, c):
    if not isinstance(c, str) or not HEX40.match(c):
        return False
    try:
        return git(repo, "cat-file", "-t", c).strip() == b"commit"
    except Refused:
        return False


def show(repo, commit, path):
    """The bytes of path at commit, or None when it does not exist there."""
    try:
        return git(repo, "show", "%s:%s" % (commit, path))
    except Refused:
        return None


# ---- the spec ----------------------------------------------------------------
def _rules(v, where):
    if not isinstance(v, list):
        raise Refused("%s: must be a list of rules" % where)
    for r in v:
        if not isinstance(r, dict) or not r or set(r) - RULE_KEYS:
            raise Refused("%s: a rule is an object with keys from %s" % (where, sorted(RULE_KEYS)))
        if "all" in r:
            if r != {"all": True}:
                raise Refused("%s: {\"all\": true} stands alone" % where)
            continue
        for k, x in r.items():
            if not isinstance(x, str) or not x:
                raise Refused("%s: rule value %s must be a non-empty string" % (where, k))
        if "prefix" in r and not r["prefix"].endswith("/"):
            raise Refused("%s: a prefix ends with /" % where)
    return v


def load_spec(raw):
    try:
        d = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, AttributeError):
        raise Refused("step-inputs spec: not valid JSON")
    if not isinstance(d, dict) or d.get("schema") != SCHEMA:
        raise Refused("step-inputs spec: unknown schema %r" % (d.get("schema") if isinstance(d, dict) else None))
    if set(d) - {"schema", "about", "always", "steps"}:
        raise Refused("step-inputs spec: unknown keys")
    _rules(d.get("always"), "always")
    steps = d.get("steps")
    if not isinstance(steps, dict) or set(steps) != set(STEPS):
        raise Refused("step-inputs spec: steps must be exactly %s" % ", ".join(STEPS))
    for i, n in enumerate(STEPS):
        s = steps[n]
        if not isinstance(s, dict) or set(s) - STEP_KEYS:
            raise Refused("step-inputs spec: %s has unknown keys" % n)
        if not isinstance(s.get("command"), str) or not isinstance(s.get("reusable"), bool):
            raise Refused("step-inputs spec: %s needs command and reusable" % n)
        _rules(s.get("include"), n + ".include")
        _rules(s.get("exclude"), n + ".exclude")
        env = s.get("environment")
        if not isinstance(env, list) or not env or set(env) - set(ENV_FIELDS) or len(set(env)) != len(env):
            raise Refused("step-inputs spec: %s.environment must name facts from %s" % (n, ", ".join(ENV_FIELDS)))
        for f in REQUIRED_FACTS:
            if f not in env:
                raise Refused("step-inputs spec: %s.environment must include %s" % (n, f))
        sr = s.get("same_run")
        if not isinstance(sr, list) or any(x not in STEPS[:i] for x in sr):
            raise Refused("step-inputs spec: %s.same_run must name earlier steps" % n)
        if s.get("inventory") not in (None, "root"):
            raise Refused("step-inputs spec: %s.inventory is unknown" % n)
    return d


def matches(rule, path):
    if rule.get("all") is True:
        return True
    if "path" in rule and path != rule["path"]:
        return False
    if "prefix" in rule and not path.startswith(rule["prefix"]):
        return False
    if "suffix" in rule and not path.endswith(rule["suffix"]):
        return False
    if "name" in rule and path.rsplit("/", 1)[-1] != rule["name"]:
        return False
    return True


def selects(step, always, path):
    if any(matches(r, path) for r in always):
        return True
    return any(matches(r, path) for r in step["include"]) and not any(matches(r, path) for r in step["exclude"])


# ---- the tree ----------------------------------------------------------------
def tree(repo, commit):
    if not is_commit(repo, commit):
        raise Refused("%s is not a full commit hash of a commit in the repository" % commit)
    out, entries = git(repo, "ls-tree", "-r", "-z", "--full-tree", commit), []
    for rec in out.split(b"\0"):
        if not rec:
            continue
        meta, _, raw_path = rec.partition(b"\t")
        mode, typ, oid = meta.decode("ascii").split(" ")
        try:
            path = raw_path.decode("utf-8")
        except UnicodeDecodeError:
            raise Refused("a path of %s is not UTF-8" % commit)
        entries.append((path, mode, typ, oid))
    entries.sort(key=lambda e: e[0].encode("utf-8"))
    return entries


def blobs(repo, oids):
    oids = sorted(set(oids))
    if not oids:
        return {}
    out = git(repo, "cat-file", "--batch", data=("\n".join(oids) + "\n").encode())
    res, pos = {}, 0
    for oid in oids:
        nl = out.index(b"\n", pos)
        head = out[pos:nl].decode("ascii").split(" ")
        if len(head) != 3 or head[0] != oid or head[1] != "blob":
            raise Refused("git cat-file returned an unexpected object for %s" % oid)
        size = int(head[2])
        res[oid] = out[nl + 1:nl + 1 + size]
        pos = nl + 1 + size + 1
    return res


def _link_target(by_path, content, path):
    """The tree entry a symbolic link of the tree resolves to, or (None, why) (P3-M02): a link to an
    absolute path, out of the tree, to a directory or to nothing reads content the tree does not hold."""
    seen = set()
    while True:
        e = by_path[path]
        try:
            link = content[e[3]].decode("utf-8")
        except UnicodeDecodeError:
            return None, "its target is not UTF-8"
        if link.startswith("/"):
            return None, "it points to an absolute path outside the tree"
        norm = []
        for x in path.split("/")[:-1] + link.split("/"):
            if x in ("", "."):
                continue
            if x == "..":
                if not norm:
                    return None, "it points outside the tree"
                norm.pop()
            else:
                norm.append(x)
        t = "/".join(norm)
        te = by_path.get(t)
        if te is None:
            if any(q.startswith(t + "/") for q in by_path):
                return None, "it points to a directory (its files are not bound to the link)"
            return None, "it points to nothing in the tree"
        if te[2] != "blob":
            return None, "it points to a %s" % te[2]
        if te[1] != "120000":
            return te, None
        if t in seen or len(seen) > 8:
            return None, "it is a loop of symbolic links"
        seen.add(t)
        path = t


def fingerprints(repo, commit, spec_raw, worktree=None):
    """{'steps': {name: {'fingerprint', 'files', 'reusable', 'reason'}}, ...} and the selected file lists."""
    spec = load_spec(spec_raw)
    entries = tree(repo, commit)
    content = blobs(repo, [e[3] for e in entries if e[2] == "blob"])
    for path, mode, typ, oid in entries:
        if path.rsplit("/", 1)[-1] == ".gitattributes" and typ == "blob":
            for line in content[oid].decode("utf-8", "replace").splitlines():
                if line.strip() and not line.lstrip().startswith("#") and BAD_ATTR.search(line):
                    raise Refused("%s sets a filter/ident/working-tree-encoding attribute: checked-out files "
                                  "would not be the blobs" % path)
    head_tree = git(repo, "rev-parse", commit + "^{tree}").decode().strip()
    out = {"schema": SCHEMA, "commit": commit, "tree": head_tree, "spec_sha256": sha(spec_raw), "steps": {}}
    lists = {}
    present = {e[0] for e in entries}
    by_path = {e[0]: e for e in entries}
    for name in STEPS:
        st = spec["steps"][name]
        files, reason = [], None
        for path, mode, typ, oid in entries:
            if not selects(st, spec["always"], path):
                continue
            if typ != "blob":
                reason = "%s is a %s (submodule): its content is not in the tree" % (path, typ)
                break
            data = content[oid]
            if worktree is not None:
                p = os.path.join(worktree, *path.split("/"))
                try:
                    if mode == "120000":
                        same = os.path.islink(p) and os.readlink(p).encode() == data
                    else:
                        with open(p, "rb") as f:
                            disk = f.read()
                        same = (not os.path.islink(p) and disk == data and
                                bool(os.stat(p).st_mode & 0o100) == (mode == "100755"))
                except OSError:
                    same = False
                if not same:
                    reason = "the working tree differs from the commit at %s" % path
                    break
            files.append([path, mode, sha(data)])
            if mode == "120000":
                te, why = _link_target(by_path, content, path)
                if te is None:
                    reason = "%s is a symbolic link and %s" % (path, why)
                    break
                tdata = content[te[3]]
                if worktree is not None:
                    tp = os.path.join(worktree, *te[0].split("/"))
                    try:
                        with open(tp, "rb") as f:
                            tsame = f.read() == tdata and os.path.realpath(tp).startswith(
                                os.path.realpath(worktree) + os.sep)
                    except OSError:
                        tsame = False
                    if not tsame:
                        reason = "the working tree differs from the commit at %s (link target)" % te[0]
                        break
                files.append([path + " -> " + te[0], te[1], sha(tdata)])
        for r in spec["always"]:
            if "path" in r and r["path"] not in present:
                files.append([r["path"], "absent", ""])
        files.sort(key=lambda f: f[0].encode("utf-8"))
        rule = sha(canon({"step": name, "entry": st, "always": spec["always"]}))
        fp = None if reason else sha(canon({"schema": SCHEMA, "step": name, "rule": rule, "files": files}))
        out["steps"][name] = {"fingerprint": fp, "files": len(files), "reusable": st["reusable"], "reason": reason}
        lists[name] = {f[0]: (f[1], f[2]) for f in files}
    return out, lists


# ---- gate logs -----------------------------------------------------------------
STEP_LINE = re.compile(r"^== step (\S+) (?:start (\S+)|rc=(\d+) end (\S+)|(not-selected))$")
START_LINE = re.compile(r"^== gate start (\S+)$")
END_LINE = re.compile(r"^== gate end (\S+) verdict (PASS|PASS-SELECTED|FAIL)$")


def _known(v):
    return None if v in (None, "", "unknown") or "unknown" in str(v).split() else v


def _host_inputs(body, problems, notes):
    """The == host-inputs fact (a canonical dict) when every verdict is clean, else None."""
    if body is None:
        return None
    seen, tools, flags = {}, {}, {}
    for ln in body:
        k, _, v = ln.partition(" ")
        if k == "tool":
            name, _, val = v.partition(" ")
            if name not in HOST_TOOLS or not (val in ("absent", "unknown", "script") or HEX64.match(val)):
                problems.append("host-inputs line %r is not recognised" % ln[:60])
                continue
            if name in tools:
                problems.append("host-inputs tool %s appears more than once" % name)
            tools[name] = val
            continue
        if k not in ("env", "locale", "rustc-vv", "python-site-dirs") + tuple(HOST_FLAGS) or not v:
            problems.append("host-inputs line %r is not recognised" % ln[:60])
            continue
        if k in seen:
            problems.append("host-inputs %s appears more than once" % k)
        seen[k] = v
    missing = [k for k in ("env", "locale", "rustc-vv", "python-site-dirs") + tuple(HOST_FLAGS) if k not in seen]
    missing += ["tool " + t for t in HOST_TOOLS if t not in tools]
    if missing:
        problems.append("host-inputs does not record: " + ", ".join(missing))
        return None
    bad = []
    env = seen["env"]
    if env != "ok":
        if not re.fullmatch(r"refused [A-Z_][A-Za-z0-9_]*(,[A-Z_][A-Za-z0-9_]*)*", env):
            problems.append("host-inputs env %r is not recognised" % env[:60])
        bad.append("environment variables outside the reuse allow-list or with other values (%s)" % env[:120])
    for k, want in HOST_FLAGS.items():
        v = seen[k]
        if v != want:
            if not re.fullmatch(r"(present|unknown|present \d+|refused)", v):
                problems.append("host-inputs %s %r is not recognised" % (k, v[:40]))
            bad.append("%s %s" % (k, v))
    loc = seen["locale"].split(" ")
    if any("=" not in x for x in loc) or [x.partition("=")[0] for x in loc] != list(LOCALE_KEYS):
        problems.append("host-inputs locale is not recognised")
        bad.append("locale not recorded")
    elif any(not re.fullmatch(r"[A-Za-z0-9_.@:/+-]+", x.partition("=")[2]) for x in loc):
        bad.append("a locale variable has a value that is not recorded as a plain value")
    unk = [t for t in HOST_TOOLS if tools[t] == "unknown"]
    if unk:
        bad.append("tool binaries not read: " + ", ".join(unk))
    scr = [t for t in HOST_TOOLS if tools[t] == "script"]
    if scr:
        bad.append("tools that are wrapper scripts (their target cannot be identified): " + ", ".join(scr))
    req = [t for t in REQUIRED_TOOLS if tools[t] == "absent"]
    if req:
        bad.append("required tools absent: " + ", ".join(req))
    for k in ("rustc-vv", "python-site-dirs"):
        if not HEX64.match(seen[k]):
            if seen[k] != "unknown":
                problems.append("host-inputs %s %r is not recognised" % (k, seen[k][:40]))
            bad.append("%s not observed" % k)
    if bad:
        notes["host_inputs"] = "; ".join(bad)
        return None
    return {"tools": [[t, tools[t]] for t in HOST_TOOLS], "locale": seen["locale"],
            "rustc_vv": seen["rustc-vv"], "python_site_dirs": seen["python-site-dirs"]}


def parse_log(raw):
    """What a strict gate log records: the sections before the first step line, the steps (pinned order,
    each start / end / not-selected line once), the sections after them and the gate start and end lines.
    Everything that does not have that form is listed in problems; check_run adds the run-level rules."""
    problems = []
    try:
        text = raw.decode("utf-8")
    except (UnicodeDecodeError, AttributeError):
        problems.append("the log is not UTF-8 text")
        text = raw.decode("utf-8", "replace") if isinstance(raw, bytes) else ""
    if "\0" in text:
        problems.append("the log contains NUL bytes")
    lines = text.split("\n")
    r = {"problems": problems}
    # gate start / end lines
    starts = [i for i, ln in enumerate(lines) if ln.startswith("== gate start")]
    ends = [i for i, ln in enumerate(lines) if ln.startswith("== gate end")]
    if len(starts) != 1:
        problems.append("the gate start line appears %d times" % len(starts))
    if len(ends) > 1:
        problems.append("the gate end line appears more than once")
    sm = START_LINE.match(lines[starts[0]]) if len(starts) == 1 else None
    if sm and not TS.match(sm.group(1)):
        sm = None
    if len(starts) == 1 and not sm:
        problems.append("the gate start line is malformed")
    if starts and next((i for i, ln in enumerate(lines) if ln.strip()), None) != starts[0]:
        problems.append("the log does not begin with the gate start line")
    r["start"] = sm.group(1) if sm else None
    em = END_LINE.match(lines[ends[0]]) if len(ends) == 1 else None
    if em and not TS.match(em.group(1)):
        em = None
    if len(ends) == 1 and not em:
        problems.append("the gate end line is malformed")
    r["end"] = [em.group(1), em.group(2)] if em else None
    if ends and any(ln.strip() for ln in lines[ends[-1] + 1:]):
        problems.append("lines follow the gate end line")
    # step lines
    events, open_step, step_idx = {n: [] for n in STEPS}, None, []
    for i, ln in enumerate(lines):
        if not ln.startswith("== step "):
            continue
        step_idx.append(i)
        m = STEP_LINE.match(ln)
        if not m or m.group(1) not in STEPS:
            problems.append("unrecognised step line %r" % ln[:60])
            continue
        name = m.group(1)
        if m.group(2) is not None:
            if not TS.match(m.group(2)):
                problems.append("step %s start line is malformed" % name)
            if open_step is not None:
                problems.append("step %s starts before step %s ended" % (name, open_step))
            events[name].append(("start", i))
            open_step = name
        elif m.group(3) is not None:
            if not TS.match(m.group(4)):
                problems.append("step %s end line is malformed" % name)
            if open_step != name:
                problems.append("step %s ends without its start" % name)
            events[name].append(("end", i, int(m.group(3))))
            open_step = None
        else:
            if open_step is not None:
                problems.append("step %s is not-selected inside step %s" % (name, open_step))
            events[name].append(("not", i))
    first = step_idx[0] if step_idx else (ends[0] if ends else len(lines))
    last = step_idx[-1] if step_idx else first
    # sections
    sec, post = {}, {}

    def sections(lo, hi, known, into, where):
        i = lo
        while i < hi:
            m = re.match(r"^== (.+)$", lines[i])
            if m and not lines[i].startswith(("== gate ", "== step ")):
                name, body, i = m.group(1), [], i + 1
                while i < hi and not lines[i].startswith("== "):
                    if lines[i].strip() and not lines[i].startswith("GATE FAIL"):
                        body.append(lines[i])
                    i += 1
                if name not in known:
                    problems.append("unknown section '== %s' %s" % (name[:40], where))
                elif name in into:
                    problems.append("section '== %s' appears more than once" % name)
                else:
                    into[name] = body
                continue
            i += 1
    sections(0, first, PREAMBLE + OTHER_HEAD, sec, "before the steps")
    sections(last + 1, ends[0] if ends else len(lines), POST, post, "after the steps")
    r["sections"] = sorted(sec)
    src = sec.get("source")
    r["source"] = src[0].strip() if src else None
    r["source_clean"] = src is not None and len(src) == 2 and src[1] == "clean checkout of RC_COMMIT"
    sa = post.get("source after")
    r["source_after"] = sa
    ba = sec.get("build-area")
    bm = BUILD_AREA.fullmatch("\n".join(ba)) if ba is not None else None
    r["build_area"] = {"run": bm.group(1), "commit": bm.group(2), "cargo_lock": bm.group(3),
                       "toolchain": bm.group(4)} if bm else None
    rb = post.get("root-binary")
    rm = ROOT_BINARY.fullmatch("\n".join(rb)) if rb is not None else None
    r["root_binary"] = {"run": rm.group(1), "commit": rm.group(2), "sha256": rm.group(3)} if rm else None
    r["gate_fail"] = [ln for ln in lines if ln.startswith("GATE FAIL")]
    host = sec.get("host") or []
    kv = {}
    for ln in host:
        mm = re.match(r'^(NAME|VERSION_ID|PRETTY_NAME)="?(.*?)"?$', ln)
        if mm:
            if mm.group(1) in kv:
                problems.append("host %s appears more than once" % mm.group(1))
            kv[mm.group(1)] = mm.group(2)
    words = [ln for ln in host if re.fullmatch(r"[a-z0-9_]+", ln)]
    rustc = [ln for ln in host if ln.startswith("rustc ")]
    cargo = [ln for ln in host if ln.startswith("cargo ")]
    if "host" in sec and (len(kv) != 3 or len(words) != 1 or len(rustc) != 1 or len(cargo) != 1 or
                          len(host) != 6):
        problems.append("the host section is not os-release NAME/VERSION_ID/PRETTY_NAME, the machine, rustc and cargo")
    tc_ok = (len(rustc) == 1 and len(cargo) == 1 and re.match(r"^rustc \d+\.\d+\.\d+\S* \(", rustc[0]) and
             re.match(r"^cargo \d+\.\d+\.\d+\S* \(", cargo[0]))
    env = {}
    for ln in sec.get("environment") or []:
        k, _, v = ln.partition(" ")
        if k not in ENV_KEYS or not v:
            problems.append("environment line %r is not recognised" % ln[:60])
            continue
        if k in env:
            problems.append("environment %s appears more than once" % k)
        if _known(v) and not FORMAT[k].match(v):
            problems.append("environment %s value is malformed" % k)
            v = "unknown"
        env[k] = v
    if "environment" in sec and set(env) != set(ENV_KEYS):
        problems.append("the environment section does not record %s" % ", ".join(k for k in ENV_KEYS if k not in env))
    plat = {}
    for ln in sec.get("platform") or []:
        k, _, v = ln.partition(" ")
        if k not in ("machine", "vm", "container") or not v:
            problems.append("platform line %r is not recognised" % ln[:60])
            continue
        if k in plat:
            problems.append("platform %s appears more than once" % k)
        plat[k] = v
    if "platform" in sec and set(plat) != {"machine", "vm", "container"}:
        problems.append("the platform section does not record machine, vm and container")
    if plat.get("machine") and words and plat.get("machine") != words[0]:
        problems.append("platform machine differs from the host architecture")
    notes = {}
    vm, ct = plat.get("vm"), plat.get("container")
    virt = None
    if _known(vm) and _known(ct):
        if vm in VIRT_VM and ct in VIRT_CT:
            virt = [vm, ct]
        else:
            notes["virtualization"] = "the platform section names an identifier systemd-detect-virt does not document"
    harness = sec.get("harness")
    if harness is not None and (not harness or any(not re.fullmatch(r"[0-9a-f]{64}  [A-Za-z0-9._-]+", h) for h in harness)
                                or len({h[66:] for h in harness}) != len(harness)
                                or "linux-gate.sh" not in {h[66:] for h in harness}):
        problems.append("the harness section is not a list of distinct '<sha256>  <file>' lines naming linux-gate.sh")
        harness = None
    names = [sec.get(n) for n in NAMES_SECTIONS]
    for n in NAMES_SECTIONS:
        if any(not re.fullmatch(r"[A-Z_][A-Z0-9_]*=<set>", x) for x in sec.get(n) or []):
            problems.append("section '== %s' is not a list of NAME=<set> lines" % n)
    r["facts"] = {
        "os": [kv["NAME"], kv["VERSION_ID"], kv["PRETTY_NAME"]] if len(kv) == 3 else None,
        "arch": words[0] if len(words) == 1 else None,
        "toolchain": [rustc[0], cargo[0]] if tc_ok else None,
        "rustfmt": _known(env.get("rustfmt")),
        "clippy": _known(env.get("clippy")),
        "kernel": _known(env.get("kernel")),
        "packages": _known(env.get("packages")),
        "python": _known(env.get("python")),
        "harness": harness,
        "env_names": [list(x) for x in names] if all(x is not None for x in names) else None,
        "virtualization": virt,
        "host_inputs": _host_inputs(sec.get("host-inputs"), problems, notes),
    }
    r["fact_notes"] = notes
    si = sec.get("step-inputs")
    r["step_inputs"] = None
    if si is not None:
        if len(si) != 1:
            problems.append("the step-inputs section must be one JSON line")
            r["step_inputs"] = {"unparsed": "%d lines" % len(si)}
        else:
            try:
                r["step_inputs"] = json.loads(si[0])
            except ValueError:
                r["step_inputs"] = {"unparsed": si[0][:80]}
    sel = sec.get("selection")
    r["selection"] = None
    if sel is not None:
        if len(sel) != 1 or not re.fullmatch(r"steps [a-z-]+(,[a-z-]+)*", sel[0]):
            problems.append("the selection section must be one 'steps <list>' line")
        else:
            lst = sel[0][len("steps "):].split(",")
            if len(set(lst)) != len(lst) or set(lst) - set(STEPS):
                problems.append("the selection lists unknown or repeated steps")
            elif "gateway-test" in lst and "root-test" not in lst:
                problems.append("the selection has gateway-test without root-test")
            else:
                r["selection"] = lst
    steps, order = {}, []
    for name in STEPS:
        ev = events[name]
        kinds = [e[0] for e in ev]
        if not ev:
            steps[name] = {"status": "ABSENT"}
            continue
        order.append((ev[0][1], name))
        if kinds == ["not"]:
            steps[name] = {"status": "NOT-SELECTED"}
            continue
        if kinds == ["start"]:
            steps[name] = {"status": "INCOMPLETE"}
            continue
        if kinds != ["start", "end"]:
            problems.append("step %s appears more than once or out of order" % name)
            steps[name] = {"status": "INVALID"}
            continue
        body = [x for x in lines[ev[0][1] + 1:ev[1][1]]]
        rc = ev[1][2]
        first_line = next((x for x in body if x.strip()), "")
        btxt = "\n".join(body)
        res = re.findall(r"(?m)^test result: (ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored;", btxt)
        steps[name] = {"status": "PASS" if rc == 0 else "FAIL", "rc": rc,
                       "command": first_line[2:] if first_line.startswith("$ ") else None,
                       "results": [[x[0], int(x[1]), int(x[2]), int(x[3])] for x in res],
                       "failed_marker": bool(re.search(r"(?m)^(test result: FAILED|FAILED \(|error: test failed)", btxt))}
    if [n for _, n in sorted(order)] != [n for n in STEPS if steps[n]["status"] != "ABSENT"]:
        problems.append("the steps are not in the pinned order")
    r["steps"] = steps
    return r


def run_problems(repo, p, commit, spec, spec_raw):
    """The run-level rules for a gate log of commit (candidate and origin alike, P3-M03), and the
    recorded fingerprints {step: digest} when they equal a recomputation from git (else None)."""
    pr = list(p["problems"])
    v = p["end"][1] if p["end"] else None
    if p["start"] is None:
        pr.append("no single, well-formed gate start line")
    if v is None:
        pr.append("the gate run did not end (no single, well-formed gate end line)")
    if p["source"] != commit:
        pr.append("the log is not a gate run of %s (source %r)" % (commit, p["source"]))
    elif not p["source_clean"]:
        pr.append("the source section does not record a clean checkout of the commit")
    for s in REQUIRED_SECTIONS:
        if s not in p["sections"]:
            pr.append("no '== %s' section" % s)
    sel = p["selection"]
    stopped = None
    if v == "FAIL" and all(p["steps"][n]["status"] == "ABSENT" for n in STEPS):
        stopped = "(before the steps)"
    for n in STEPS:
        st = p["steps"][n]["status"]
        if stopped is not None:
            if st != "ABSENT":
                pr.append("step %s is recorded after the run stopped at %s" % (n, stopped))
            continue
        if sel is None:
            continue
        if n in sel:
            if st == "FAIL":
                stopped = n
            elif st != "PASS":
                pr.append("selected step %s was not run to its end (%s)" % (n, st.lower()))
        elif st != "NOT-SELECTED":
            pr.append("step %s is not selected but recorded as %s" % (n, st.lower()))
    for n in STEPS:
        s = p["steps"][n]
        if s["status"] not in ("PASS", "FAIL"):
            continue
        if s["command"] != spec["steps"][n]["command"]:
            pr.append("step %s ran %r, not the pinned command" % (n, s["command"]))
        if s["status"] == "PASS" and s["failed_marker"]:
            pr.append("step %s ended rc=0 but its output records a failure" % n)
        if s["status"] == "PASS" and n in ("root-test", "gateway-test") and (
                not s["results"] or any(x[0] != "ok" or x[2] for x in s["results"])):
            pr.append("step %s ended rc=0 without complete 'test result: ok' lines" % n)
    ba = p["build_area"]
    if "build-area" in p["sections"]:
        if ba is None:
            pr.append("the build-area record is malformed or not ok")
        elif ba["commit"] != commit:
            pr.append("the build-area record is for commit %s, not %s" % (ba["commit"], commit))
        else:
            lock = show(repo, commit, "Cargo.lock")
            if lock is None or sha(lock) != ba["cargo_lock"]:
                pr.append("the build-area Cargo.lock digest is not the commit's Cargo.lock")
    if p["steps"]["gateway-test"]["status"] == "PASS":
        rb = p["root_binary"]
        if rb is None:
            pr.append("gateway-test passed without a root-binary record (schema root-binary/2) binding it to "
                      "the binary root-test built")
        elif ba is None or rb["run"] != ba["run"] or rb["commit"] != commit:
            pr.append("the root-binary record does not name this run's build area and commit")
    post_ok = p["source_after"] == [commit, "0"]
    fails = p["gate_fail"]
    if stopped is not None:
        if v != "FAIL":
            pr.append("the run stopped at %s but its verdict is %r" % (stopped, v))
        if stopped in STEPS and "GATE FAIL: " + stopped not in fails:
            pr.append("the run stopped at %s without its GATE FAIL line" % stopped)
    elif v == "FAIL":
        if post_ok and not fails:
            pr.append("the verdict is FAIL without a recorded failure")
    elif v in ("PASS", "PASS-SELECTED"):
        if not post_ok:
            pr.append("the checkout after the steps is not recorded as the unchanged commit")
        if fails:
            pr.append("the verdict is %s but the log records a GATE FAIL line" % v)
        if sel is not None and v != ("PASS" if len(sel) == len(STEPS) else "PASS-SELECTED"):
            pr.append("the verdict %s does not match the selection of %d steps" % (v, len(sel)))
    rec = None
    si = p["step_inputs"]
    if si is None:
        pr.append("no step-inputs section (a log from before v1.18.1, or not recorded): a digest computed now "
                  "is never a basis for reuse (dry run only)")
    elif not isinstance(si, dict) or si.get("schema") != SCHEMA:
        pr.append("unknown step-inputs schema %r" % (si.get("schema") if isinstance(si, dict) else type(si).__name__))
    elif si.get("commit") != commit:
        pr.append("the step-inputs section is for another commit")
    else:
        try:
            fresh, _ = fingerprints(repo, commit, spec_raw)
        except Refused as e:
            pr.append("the step inputs of %s cannot be computed (%s)" % (commit, e))
            fresh = None
        if fresh is not None and si != fresh:
            why = [("%s: %s" % (n, si["steps"][n]["reason"])) for n in STEPS
                   if isinstance(si.get("steps"), dict) and isinstance(si["steps"].get(n), dict)
                   and isinstance(si["steps"][n].get("reason"), str)]
            pr.append("the recorded step inputs differ from a recomputation at the commit (forged, altered or "
                      "not the checkout's blobs)" + (": " + "; ".join(why)[:300] if why else ""))
        elif fresh is not None:
            rec = {n: fresh["steps"][n]["fingerprint"] for n in STEPS}
    return pr, rec


# ---- the decision --------------------------------------------------------------
def evaluate(repo, candidate_commit, cand_raw, origins, tool_raw, spec_raw):
    """The decision record (module docstring). origins: list of (id, raw bytes, approved sha256).
    The candidate's log is checked as a whole first (P3-B01): a gate verdict FAIL makes the decision FAIL
    and any other problem of the run makes it INDETERMINATE, whatever its single steps recorded."""
    spec = load_spec(spec_raw)
    res = {"schema": DECISION_SCHEMA, "mode": "formal", "fingerprint_schema": SCHEMA,
           "tool": {"path": TOOL_PATH, "sha256": sha(tool_raw), "spec_path": SPEC_PATH,
                    "spec_sha256": sha(spec_raw), "read_from": "git:%s" % candidate_commit},
           "note": "fingerprints, commands and environment facts compared; REUSED results come from the origin's "
                   "own execution and were not run again for the candidate"}
    cand = parse_log(cand_raw)
    cprob, crec = run_problems(repo, cand, candidate_commit, spec, spec_raw)
    cend = cand["end"][1] if cand["end"] else None
    sel = cand["selection"]
    res["candidate"] = {"commit": candidate_commit, "log_sha256": sha(cand_raw), "log_verdict": cend,
                        "problems": cprob}
    seen, olist = set(), []
    for oid, raw, expected in origins:
        o = {"id": oid, "log_sha256": sha(raw), "expected_log_sha256": expected, "commit": None,
             "usable": False, "reason": None}
        olist.append((o, None, None))
        if not isinstance(oid, str) or not ORIGIN_ID.match(oid) or oid in seen:
            o["reason"] = "origin id must be unique and match %s" % ORIGIN_ID.pattern
        elif not isinstance(expected, str) or not HEX64.match(expected) or expected != o["log_sha256"]:
            o["reason"] = "the origin log does not match its approved SHA-256 (replaced or unapproved evidence)"
        elif raw == cand_raw:
            o["reason"] = "circular reference: the candidate gate run cannot be its own origin"
        else:
            p = parse_log(raw)
            o["commit"] = p["source"]
            oend = p["end"][1] if p["end"] else None
            if not is_commit(repo, p["source"]):
                o["reason"] = "the origin log names no commit of the repository (not a gate execution log)"
            elif show(repo, p["source"], TOOL_PATH) != tool_raw or show(repo, p["source"], SPEC_PATH) != spec_raw:
                o["reason"] = "the step-inputs tool or spec at the origin commit differs from the candidate's"
            else:
                oprob, orec = run_problems(repo, p, p["source"], spec, spec_raw)
                if oprob:
                    o["reason"] = "the origin log is not a consistent gate run: " + "; ".join(oprob)[:600]
                elif oend not in ("PASS", "PASS-SELECTED"):
                    o["reason"] = "the origin gate run did not pass (verdict %r)" % oend
                else:
                    o["usable"] = True
                    olist[-1] = (o, p, orec)
        seen.add(oid)
    res["origins"] = [o for o, _, _ in olist]
    steps = []
    for n in STEPS:
        st, cs = spec["steps"][n], cand["steps"][n]
        e = {"name": n, "status": None, "reusable": st["reusable"],
             "candidate_fingerprint": crec[n] if crec else None, "reason": None}
        if st.get("inventory"):
            e["inventory"] = st["inventory"]
        status = cs["status"]
        if cend == "FAIL":
            if status == "FAIL":
                e.update(status="FAIL", reason="failed in the candidate's gate run (rc=%s)" % cs.get("rc"))
            elif status == "PASS":
                e.update(status="INDETERMINATE", reason="ran, but the candidate's gate run ended FAIL")
            else:
                e.update(status="NOT-RUN", reason="the candidate's gate run ended FAIL")
        elif cprob:
            e.update(status="INDETERMINATE", reason="the candidate's gate log cannot be used: " + "; ".join(cprob)[:600])
        elif status == "PASS":
            e.update(status="EXECUTED", reason="ran in the candidate's gate run")
        elif not st["reusable"]:
            e.update(status="RERUN-REQUIRED", reason="not reusable (commit-bound): " + st["why"].split(":")[0])
        else:
            refusals = []
            for o, p, orec in olist:
                why = _reuse_refusal(n, st, o, p, orec, cand, crec)
                if why is None:
                    e.update(status="REUSED", origin=o["id"], origin_commit=o["commit"],
                             origin_fingerprint=orec[n], environment=list(st["environment"]),
                             reason="inputs, command and environment equal to the origin's own execution")
                    break
                refusals.append("%s: %s" % (o["id"], why))
            else:
                e.update(status="RERUN-REQUIRED",
                         reason="; ".join(refusals) if refusals else "no origin gate run was given")
        steps.append(e)
    res["steps"] = steps
    got = {e["status"] for e in steps}
    if cend == "FAIL" or "FAIL" in got or "NOT-RUN" in got:
        verdict = "FAIL"
    elif cprob or "INDETERMINATE" in got:
        verdict = "INDETERMINATE"
    elif "RERUN-REQUIRED" in got:
        verdict = "RERUN-REQUIRED"
    elif got <= {"EXECUTED", "REUSED"} and sel is not None and cend in ("PASS", "PASS-SELECTED"):
        verdict = "PASS"
    else:
        verdict = "INDETERMINATE"
    res["verdict"] = verdict
    res["exit"] = EXIT[verdict]
    res["counts"] = {s: sum(1 for e in steps if e["status"] == s) for s in STATUSES}
    return res


EXIT = {"PASS": 0, "FAIL": 1, "RERUN-REQUIRED": 2, "INDETERMINATE": 3}


def _reuse_refusal(n, st, o, p, orec, cand, crec):
    if not o["usable"]:
        return o["reason"]
    os_ = p["steps"][n]
    if os_["status"] != "PASS":
        return "the origin run did not execute this step itself (%s)" % os_["status"].lower()
    if os_.get("command") != st["command"]:
        return "the origin ran another command"
    for d in st["same_run"]:
        if p["steps"][d]["status"] != "PASS":
            return "its prerequisite %s did not pass in the origin's gate run" % d
    if orec is None or crec is None or orec[n] is None or crec[n] is None:
        return "a fingerprint could not be established"
    if orec[n] != crec[n]:
        return "the inputs differ (fingerprint)"
    for f in st["environment"]:
        a, b = p["facts"].get(f), cand["facts"].get(f)
        if a is None or b is None:
            note = (p["fact_notes"].get(f) if a is None else None) or (cand["fact_notes"].get(f) if b is None else None)
            return "environment fact %s was not observed in both gate runs%s" % (f, " (%s)" % note if note else "")
        if a != b:
            return "environment fact %s differs" % f
    return None


# ---- dry run -------------------------------------------------------------------
def dry_run(repo, tools_commit, origin, candidate, origin_log=None):
    spec_raw = show(repo, tools_commit, SPEC_PATH)
    if spec_raw is None:
        raise Refused("the spec cannot be read at the tools commit")
    a, la = fingerprints(repo, origin, spec_raw)
    b, lb = fingerprints(repo, candidate, spec_raw)
    out = {"schema": DRYRUN_SCHEMA, "mode": "dry-run", "verdict": "DRY-RUN", "formal_reuse": False,
           "statement": "fingerprints computed now from git for both commits; this is not a reuse decision and no "
                        "step is accepted on it (a past gate log without recorded fingerprints is never made reusable)",
           "tools_commit": tools_commit, "spec_sha256": sha(spec_raw), "origin_commit": origin,
           "candidate_commit": candidate, "steps": []}
    facts = None
    if origin_log is not None:
        p = parse_log(origin_log)
        facts = p["facts"]
        out["origin_log"] = {"sha256": sha(origin_log), "source": p["source"],
                             "step_inputs_recorded": p["step_inputs"] is not None,
                             "missing_sections": [s for s in ("environment", "harness", "host-inputs", "step-inputs", "selection")
                                                  if s not in p["sections"]]}
    spec = load_spec(spec_raw)
    for n in STEPS:
        fa, fb = a["steps"][n]["fingerprint"], b["steps"][n]["fingerprint"]
        changed = sorted(set(la[n]) ^ set(lb[n]) | {k for k in set(la[n]) & set(lb[n]) if la[n][k] != lb[n][k]})
        e = {"name": n, "reusable_in_spec": spec["steps"][n]["reusable"],
             "inputs": "SAME" if fa and fa == fb else "DIFFERENT" if fa and fb else "UNKNOWN",
             "origin_fingerprint_now": fa, "candidate_fingerprint_now": fb,
             "changed_paths": changed[:20], "changed_count": len(changed)}
        if facts is not None:
            e["environment_not_recorded"] = [f for f in spec["steps"][n]["environment"] if facts.get(f) is None]
        e["formal"] = "never (dry run)"
        out["steps"].append(e)
    return out


# ---- output --------------------------------------------------------------------
def write_new(path, rec):
    """Write rec as a new file (never over an existing one) and read it back: the verdict is printed only
    for a record that is on disk complete and equal to rec. On any failure nothing of ours is left."""
    err = _write_new(path, rec)
    if err:
        return err
    try:
        with open(path, "rb") as h:
            back = json.loads(h.read().decode("utf-8"))
        ok = back == json.loads(json.dumps(rec))
    except (OSError, ValueError) as e:
        ok, why = False, type(e).__name__
    else:
        why = "the record read back differs"
    if not ok:
        try:
            os.unlink(path)
        except OSError:
            pass
        return "read back: %s" % why
    return None


def _write_new(path, rec):
    d = os.path.dirname(os.path.abspath(path))
    tmp = os.path.join(d, ".%s.tmp-%d" % (os.path.basename(path), os.getpid()))
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    except OSError as e:
        return "temporary file: %s" % type(e).__name__
    try:
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as h:
                json.dump(rec, h, indent=1, sort_keys=True)
                h.write("\n")
                h.flush()
                os.fsync(h.fileno())
            os.link(tmp, path)
        except (OSError, ValueError, TypeError) as e:
            return "%s: %s" % ("exists" if isinstance(e, FileExistsError) else "write", type(e).__name__)
    finally:
        try:
            os.unlink(tmp)
        except OSError:
            pass
    return None


def own_tool_is(repo, commit):
    with open(os.path.abspath(__file__), "rb") as f:
        own = f.read()
    blob = show(repo, commit, TOOL_PATH)
    if blob is None or blob != own:
        raise Refused("the running step_inputs.py is not the one of %s (replaced tool)" % commit)
    return own


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    f = sub.add_parser("fingerprint")
    f.add_argument("--repo", required=True)
    f.add_argument("--commit", required=True)
    f.add_argument("--worktree")
    f.add_argument("--json-line", action="store_true")
    d = sub.add_parser("decide")
    d.add_argument("--repo", required=True)
    d.add_argument("--candidate-commit", required=True)
    d.add_argument("--candidate-log", required=True)
    d.add_argument("--origin", nargs=3, action="append", default=[], metavar=("ID", "LOG", "SHA256"))
    d.add_argument("--out", required=True)
    r = sub.add_parser("dry-run")
    r.add_argument("--repo", required=True)
    r.add_argument("--tools-commit", required=True)
    r.add_argument("--origin-commit", required=True)
    r.add_argument("--candidate-commit", required=True)
    r.add_argument("--origin-log")
    r.add_argument("--out", required=True)
    try:
        a = ap.parse_args(argv)
    except SystemExit as e:
        return 64 if e.code else 0
    repo = os.path.abspath(a.repo)
    if a.cmd == "fingerprint":
        try:
            own_tool_is(repo, a.commit)
            spec_raw = show(repo, a.commit, SPEC_PATH)
            if spec_raw is None:
                raise Refused("no %s at %s" % (SPEC_PATH, a.commit))
            out, _ = fingerprints(repo, a.commit, spec_raw, a.worktree)
        except (Refused, OSError, ValueError) as e:
            print("STEP-INPUTS-REFUSED %s" % e)
            return 3
        print(json.dumps(out, sort_keys=True, separators=(",", ":")) if a.json_line else json.dumps(out, indent=1, sort_keys=True))
        return 0
    if a.cmd == "decide":
        try:
            if not HEX40.match(a.candidate_commit):
                raise Refused("--candidate-commit must be a full 40-hex commit hash")
            tool_raw = own_tool_is(repo, a.candidate_commit)
            spec_raw = show(repo, a.candidate_commit, SPEC_PATH)
            if spec_raw is None:
                raise Refused("no %s at the candidate commit" % SPEC_PATH)
            with open(a.candidate_log, "rb") as h:
                cand = h.read()
            origins = []
            for oid, path, want in a.origin:
                with open(path, "rb") as h:
                    origins.append((oid, h.read(), want))
            rec = evaluate(repo, a.candidate_commit, cand, origins, tool_raw, spec_raw)
        except (Refused, OSError, ValueError) as e:
            print("GATE-REUSE INDETERMINATE: %s" % e)
            return 3
        err = write_new(a.out, rec)
        if err:
            print("GATE-REUSE RECORD-ERROR: %s" % err)
            return 4
        if rec["exit"] != EXIT[rec["verdict"]]:
            print("GATE-REUSE RECORD-ERROR: the record's exit does not match its verdict")
            return 4
        c = rec["counts"]
        print("GATE-REUSE %s executed=%d reused=%d rerun_required=%d fail=%d not_run=%d indeterminate=%d record=%s" % (
            rec["verdict"], c["EXECUTED"], c["REUSED"], c["RERUN-REQUIRED"], c["FAIL"], c["NOT-RUN"],
            c["INDETERMINATE"], a.out))
        for e in rec["steps"]:
            print("STEP %-15s %-15s %s" % (e["name"], e["status"], e["reason"]))
        return rec["exit"]
    try:
        for c in (a.tools_commit, a.origin_commit, a.candidate_commit):
            if not HEX40.match(c):
                raise Refused("commits must be full 40-hex hashes")
        own_tool_is(repo, a.tools_commit)
        log = None
        if a.origin_log:
            with open(a.origin_log, "rb") as h:
                log = h.read()
        rec = dry_run(repo, a.tools_commit, a.origin_commit, a.candidate_commit, log)
    except (Refused, OSError, ValueError) as e:
        print("GATE-REUSE-DRY-RUN REFUSED: %s" % e)
        return 3
    err = write_new(a.out, rec)
    if err:
        print("GATE-REUSE-DRY-RUN RECORD-ERROR: %s" % err)
        return 4
    for e in rec["steps"]:
        print("DRY-RUN %-15s inputs=%-9s reusable_in_spec=%s changed=%d" % (
            e["name"], e["inputs"], e["reusable_in_spec"], e["changed_count"]))
    print("GATE-REUSE-DRY-RUN DRY-RUN (not a reuse decision) record=%s" % a.out)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
