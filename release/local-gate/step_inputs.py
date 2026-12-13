#!/usr/bin/env python3
"""Strict Linux gate: per-step input fingerprints and the gate evidence reuse decision
(v1.18.1 Phase 3, M-90-1; release/local-gate/GATE-REUSE.md).

    step_inputs.py fingerprint --repo R --commit C [--worktree DIR] [--json-line]
    step_inputs.py decide --repo R --candidate-commit C --candidate-log FILE
                          --origin ID FILE SHA256 [--origin ...] --out FILE
    step_inputs.py dry-run --repo R --tools-commit T --origin-commit O --candidate-commit C
                          [--origin-log FILE] --out FILE

fingerprint (schema sinter-step-inputs/1): for every gate step of step-inputs.json, the SHA-256 of
the canonical list (path, git mode, SHA-256 of the content) of the files of commit C that the step's
rules select, together with the digest of the step's own rule entry. The tree comes from git (never
from a directory listing), so an added, removed or renamed file, a changed mode (executable bit,
symbolic link) or content changes the digest. With --worktree (the gate host) every selected file on
disk must equal its blob. Submodules (gitlinks) and .gitattributes that change checked-out content
(filter, ident, working-tree-encoding) refuse the digest: the blob would not be what the step read.
The spec and this tool are read from commit C, and the running tool must be that blob.

decide (schema sinter-gate-reuse/1): given the candidate's gate log (a gate run of commit C, which may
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

Exit: fingerprint 0 / 3 refused; decide 0 PASS, 1 FAIL, 2 RERUN-REQUIRED, 3 INDETERMINATE;
dry-run 0; 64 usage; 4 the record cannot be written (nothing is printed as a verdict).
"""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys

SCHEMA = "sinter-step-inputs/1"
DECISION_SCHEMA = "sinter-gate-reuse/1"
DRYRUN_SCHEMA = "sinter-gate-reuse-dry-run/1"
STEPS = ["root-fmt", "root-clippy", "root-test", "installer-test", "checker-test",
         "gateway-fmt", "gateway-clippy", "gateway-test"]
SPEC_PATH = "release/local-gate/step-inputs.json"
TOOL_PATH = "release/local-gate/step_inputs.py"
ENV_FIELDS = ("os", "arch", "toolchain", "rustfmt", "clippy", "kernel", "packages", "python",
              "harness", "env_names", "execution")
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
PREAMBLE = ("host", "source", "platform", "environment", "harness", "step-inputs", "selection") + NAMES_SECTIONS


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
        for f in ("os", "arch", "harness", "env_names", "execution"):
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
STEP_LINE = re.compile(r"^== step (\S+) (start \S+|rc=\d+ end \S+|not-selected)$")


def parse_log(raw):
    """What a strict gate log records (sections before the first step line, then the steps)."""
    text = raw.decode("utf-8", "replace")
    lines = text.split("\n")
    first = next((i for i, ln in enumerate(lines) if STEP_LINE.match(ln)), len(lines))
    pre, problems, sec = lines[:first], [], {}
    i = 0
    while i < len(pre):
        m = re.match(r"^== (.+)$", pre[i])
        if m and m.group(1) in PREAMBLE:
            name, body = m.group(1), []
            i += 1
            while i < len(pre) and not pre[i].startswith("== "):
                if pre[i].strip():
                    body.append(pre[i])
                i += 1
            if name in sec:
                problems.append("section '== %s' appears more than once" % name)
            sec[name] = body
            continue
        i += 1
    r = {"problems": problems, "sections": sorted(sec)}
    src = sec.get("source") or []
    r["source"] = src[0].strip() if src else None
    host = sec.get("host") or []
    kv = {}
    for ln in host:
        mm = re.match(r'^(NAME|VERSION_ID|PRETTY_NAME)="?(.*?)"?$', ln)
        if mm:
            kv[mm.group(1)] = mm.group(2)
    words = [ln for ln in host if re.fullmatch(r"[a-z0-9_]+", ln)]
    rustc = [ln for ln in host if ln.startswith("rustc ")]
    cargo = [ln for ln in host if ln.startswith("cargo ")]
    env = {}
    for ln in sec.get("environment") or []:
        k, _, v = ln.partition(" ")
        if k not in ENV_KEYS or not v:
            problems.append("environment line %r is not recognised" % ln[:60])
            continue
        if k in env:
            problems.append("environment %s appears more than once" % k)
        env[k] = v
    plat = {}
    for ln in sec.get("platform") or []:
        k, _, v = ln.partition(" ")
        if k in plat:
            problems.append("platform %s appears more than once" % k)
        plat[k] = v
    if plat.get("machine") and words and plat.get("machine") != words[0]:
        problems.append("platform machine differs from the host architecture")
    harness = sec.get("harness")
    if harness is not None and (not harness or any(not re.fullmatch(r"[0-9a-f]{64}  [A-Za-z0-9._-]+", h) for h in harness)):
        problems.append("the harness section is not a list of '<sha256>  <file>' lines")
        harness = None

    def known(v):
        return None if v in (None, "", "unknown") or "unknown" in str(v).split() else v
    names = [sec.get(n) for n in NAMES_SECTIONS]
    r["facts"] = {
        "os": [kv["NAME"], kv["VERSION_ID"], kv["PRETTY_NAME"]] if len(kv) == 3 else None,
        "arch": words[0] if len(words) == 1 else None,
        "toolchain": [rustc[0], cargo[0]] if len(rustc) == 1 and len(cargo) == 1 else None,
        "rustfmt": known(env.get("rustfmt")),
        "clippy": known(env.get("clippy")),
        "kernel": known(env.get("kernel")),
        "packages": known(env.get("packages")),
        "python": known(env.get("python")),
        "harness": harness,
        "env_names": [list(x) for x in names] if all(x is not None for x in names) else None,
        "execution": ([plat.get("vm"), plat.get("container")]
                      if known(plat.get("vm")) and known(plat.get("container")) else None),
    }
    si = sec.get("step-inputs")
    r["step_inputs"] = None
    if si is not None:
        if len(si) != 1:
            problems.append("the step-inputs section must be one JSON line")
        else:
            try:
                r["step_inputs"] = json.loads(si[0])
            except ValueError:
                r["step_inputs"] = {"unparsed": si[0][:80]}
    sel = sec.get("selection")
    r["selection"] = None
    if sel is not None:
        if len(sel) != 1 or not sel[0].startswith("steps "):
            problems.append("the selection section must be one 'steps <list>' line")
        else:
            r["selection"] = sel[0][len("steps "):].split(",")
    steps = {}
    for name in STEPS:
        q = re.escape(name)
        starts = re.findall(r"(?m)^== step %s start \S+$" % q, text)
        ends = re.findall(r"(?m)^== step %s rc=(\d+) end \S+$" % q, text)
        nots = re.findall(r"(?m)^== step %s not-selected$" % q, text)
        m = re.search(r"(?ms)^== step %s start \S+\n(.*?)^== step %s rc=(\d+) end \S+$" % (q, q), text)
        if len(starts) + len(nots) > 1 or len(ends) > len(starts):
            problems.append("step %s appears more than once" % name)
            steps[name] = {"status": "INVALID"}
            continue
        if nots:
            steps[name] = {"status": "NOT-SELECTED"}
            continue
        if not starts:
            steps[name] = {"status": "ABSENT"}
            continue
        if not m:
            steps[name] = {"status": "INCOMPLETE"}
            continue
        body, rc = m.group(1), int(m.group(2))
        first_line = next((x for x in body.split("\n") if x.strip()), "")
        res = re.findall(r"(?m)^test result: (ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored;", body)
        steps[name] = {"status": "PASS" if rc == 0 else "FAIL", "rc": rc,
                       "command": first_line[2:] if first_line.startswith("$ ") else None,
                       "results": [[x[0], int(x[1]), int(x[2]), int(x[3])] for x in res]}
    r["steps"] = steps
    ends = re.findall(r"(?m)^== gate end (\S+) verdict (\S+)$", text)
    if len(ends) > 1:
        problems.append("the gate end line appears more than once")
    r["end"] = list(ends[0]) if len(ends) == 1 else None
    st = re.findall(r"(?m)^== gate start (\S+)$", text)
    r["start"] = st[0] if len(st) == 1 else None
    return r


# ---- the decision --------------------------------------------------------------
def _recorded(parsed, commit, what):
    si = parsed.get("step_inputs")
    if si is None:
        return None, "%s: no step-inputs section (a log from before v1.18.1, or not recorded): a digest computed now is never a basis for reuse (dry run only)" % what
    if not isinstance(si, dict) or si.get("schema") != SCHEMA:
        return None, "%s: unknown step-inputs schema %r" % (what, si.get("schema") if isinstance(si, dict) else None)
    if si.get("commit") != commit:
        return None, "%s: the step-inputs section is for another commit" % what
    steps = si.get("steps")
    if not isinstance(steps, dict) or set(steps) != set(STEPS):
        return None, "%s: the step-inputs section does not list every step" % what
    return {n: (steps[n] or {}).get("fingerprint") for n in STEPS}, None


def _matches_recomputation(repo, commit, spec_raw, recorded):
    fresh, _ = fingerprints(repo, commit, spec_raw)
    return all(fresh["steps"][n]["fingerprint"] == recorded[n] for n in STEPS), fresh


def evaluate(repo, candidate_commit, cand_raw, origins, tool_raw, spec_raw):
    """The decision record (module docstring). origins: list of (id, raw bytes, approved sha256)."""
    spec = load_spec(spec_raw)
    res = {"schema": DECISION_SCHEMA, "mode": "formal", "fingerprint_schema": SCHEMA,
           "tool": {"path": TOOL_PATH, "sha256": sha(tool_raw), "spec_path": SPEC_PATH,
                    "spec_sha256": sha(spec_raw), "read_from": "git:%s" % candidate_commit},
           "note": "fingerprints, commands and environment facts compared; REUSED results come from the origin's "
                   "own execution and were not run again for the candidate"}
    cand = parse_log(cand_raw)
    cprob = list(cand["problems"])
    if cand["source"] != candidate_commit:
        cprob.append("the candidate log is not a gate run of %s" % candidate_commit)
    cend = cand["end"][1] if cand["end"] else None
    if cend not in ("PASS", "PASS-SELECTED", "FAIL"):
        cprob.append("the candidate gate run did not end (verdict %r)" % cend)
    crec, why = _recorded(cand, candidate_commit, "candidate")
    if why:
        cprob.append(why)
    elif not _matches_recomputation(repo, candidate_commit, spec_raw, crec)[0]:
        cprob.append("candidate: the recorded fingerprints differ from a recomputation at the candidate commit")
    sel = cand["selection"]
    if sel is not None and (len(set(sel)) != len(sel) or set(sel) - set(STEPS)):
        cprob.append("candidate: the selection lists unknown or repeated steps")
    for n in STEPS:
        s = cand["steps"][n]["status"]
        if sel is not None and s == "NOT-SELECTED" and n in sel:
            cprob.append("candidate: %s is selected but recorded as not-selected" % n)
        if sel is not None and s not in ("NOT-SELECTED", "ABSENT") and n not in sel:
            cprob.append("candidate: %s ran but is not in the selection" % n)
    res["candidate"] = {"commit": candidate_commit, "log_sha256": sha(cand_raw), "log_verdict": cend,
                        "problems": cprob}
    seen, olist = set(), []
    for oid, raw, expected in origins:
        o = {"id": oid, "log_sha256": sha(raw), "expected_log_sha256": expected, "commit": None,
             "usable": False, "reason": None}
        olist.append((o, None, None))
        p = None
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
            if p["problems"]:
                o["reason"] = "the origin log is not consistent: " + "; ".join(p["problems"])
            elif not is_commit(repo, p["source"]):
                o["reason"] = "the origin commit is not a commit in the repository"
            elif oend not in ("PASS", "PASS-SELECTED"):
                o["reason"] = "the origin gate run did not pass (verdict %r)" % oend
            else:
                orec, why = _recorded(p, p["source"], "origin")
                if why:
                    o["reason"] = why
                elif show(repo, p["source"], TOOL_PATH) != tool_raw or show(repo, p["source"], SPEC_PATH) != spec_raw:
                    o["reason"] = "the step-inputs tool or spec at the origin commit differs from the candidate's"
                elif not _matches_recomputation(repo, p["source"], spec_raw, orec)[0]:
                    o["reason"] = ("the recorded fingerprints differ from a recomputation at the origin commit "
                                   "(forged or altered record)")
                else:
                    o["usable"] = True
                    olist[-1] = (o, p, orec)
        seen.add(oid)
    res["origins"] = [o for o, _, _ in olist]
    steps = []
    for i, n in enumerate(STEPS):
        st, cs = spec["steps"][n], cand["steps"][n]
        e = {"name": n, "status": None, "reusable": st["reusable"],
             "candidate_fingerprint": crec[n] if crec else None, "reason": None}
        if st.get("inventory"):
            e["inventory"] = st["inventory"]
        status = cs["status"]
        if status == "PASS":
            if cs.get("command") != st["command"]:
                e.update(status="INDETERMINATE", reason="the command differs from the pinned one")
            elif any(cand["steps"][d]["status"] != "PASS" for d in st["same_run"]):
                e.update(status="INDETERMINATE", reason="its prerequisite %s did not pass in the same gate run" %
                         ", ".join(st["same_run"]))
            else:
                e.update(status="EXECUTED", reason="ran in the candidate's gate run")
        elif status == "FAIL":
            e.update(status="FAIL", reason="failed in the candidate's gate run (rc=%s)" % cs.get("rc"))
        elif status in ("INCOMPLETE", "INVALID"):
            e.update(status="INDETERMINATE", reason="the candidate's gate run did not complete this step")
        elif cend == "FAIL":
            e.update(status="NOT-RUN", reason="the candidate's gate run stopped at an earlier failure")
        elif cprob:
            e.update(status="INDETERMINATE", reason="the candidate's gate log cannot be used: " + "; ".join(cprob))
        elif status == "ABSENT" and sel is not None:
            e.update(status="INDETERMINATE", reason="the step is neither run nor recorded as not-selected")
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
    res["verdict"] = ("FAIL" if "FAIL" in got or "NOT-RUN" in got else "INDETERMINATE" if "INDETERMINATE" in got
                      else "RERUN-REQUIRED" if "RERUN-REQUIRED" in got else "PASS")
    res["counts"] = {s: sum(1 for e in steps if e["status"] == s) for s in STATUSES}
    return res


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
    if n in ("root-test", "gateway-test") and (not os_["results"] or any(x[0] != "ok" or x[2] for x in os_["results"])):
        return "the origin's test results are not all ok"
    if orec[n] is None or crec[n] is None:
        return "a fingerprint could not be established"
    if orec[n] != crec[n]:
        return "the inputs differ (fingerprint)"
    for f in st["environment"]:
        a, b = p["facts"].get(f), cand["facts"].get(f)
        if a is None or b is None:
            return "environment fact %s was not observed in both gate runs" % f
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
                             "missing_sections": [s for s in ("environment", "harness", "step-inputs", "selection")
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
        c = rec["counts"]
        print("GATE-REUSE %s executed=%d reused=%d rerun_required=%d fail=%d not_run=%d indeterminate=%d record=%s" % (
            rec["verdict"], c["EXECUTED"], c["REUSED"], c["RERUN-REQUIRED"], c["FAIL"], c["NOT-RUN"],
            c["INDETERMINATE"], a.out))
        for e in rec["steps"]:
            print("STEP %-15s %-15s %s" % (e["name"], e["status"], e["reason"]))
        return {"PASS": 0, "FAIL": 1, "RERUN-REQUIRED": 2}.get(rec["verdict"], 3)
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
