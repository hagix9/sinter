#!/usr/bin/env python3
"""Impact-based acceptance scope (v1.17.0, docs/design/v1.17.0/acceptance-model.md §6).

Maps the changed paths of a git range to the impact areas of
release/acceptance-impact.toml and from there to the kit-14 checks selected per
target label. Fail closed: an unmatched path (area "unknown"), a full_scope path,
a sensitive crate in a Cargo.lock change, an unreadable range or an inconsistent
table selects the full scope (every check on every label) or stops.

Usage:
  acceptance_impact.py <base>..<head> [--repo DIR] [--config FILE] [--ids FILE] [--json]
  acceptance_impact.py --paths FILE [--lock-crates a,b] [...]   (paths one per line; tests)
Exit: 0 selection printed; 2 the table is inconsistent or the range is not <base>..<head>;
3 git failed; 64 usage.
"""
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_CONFIG = os.path.join(HERE, "acceptance-impact.toml")
DEFAULT_IDS = os.path.join(HERE, "acceptance-harness", "expected-check-ids.txt")


class ConfigError(Exception):
    pass


# ---- the TOML subset of the table -------------------------------------------
def _strings(text, lineno):
    """Parse a TOML array of basic strings (may span lines already joined)."""
    inner = text.strip()
    if not (inner.startswith("[") and inner.endswith("]")):
        raise ConfigError("line %d: expected an array" % lineno)
    body = inner[1:-1]
    out, pos = [], 0
    for m in re.finditer(r'\s*"((?:[^"\\]|\\.)*)"\s*(,|$)', body):
        if m.start() != pos:
            raise ConfigError("line %d: unexpected text in array" % lineno)
        out.append(m.group(1).encode().decode("unicode_escape"))
        pos = m.end()
    if body[pos:].strip():
        raise ConfigError("line %d: unexpected text in array" % lineno)
    return out


def parse_toml(text):
    """Tables ([a] / [a.b]), arrays of tables ([[a]]), string and string-array values; nothing else."""
    root, cur = {}, None
    cur = root
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        raw = lines[i]; lineno = i + 1; i += 1
        line = raw.split("#", 1)[0].strip() if '"' not in raw else _strip_comment(raw).strip()
        if not line:
            continue
        m = re.fullmatch(r"\[\[([A-Za-z0-9_.-]+)\]\]", line)
        if m:
            lst = root.setdefault(m.group(1), [])
            if not isinstance(lst, list):
                raise ConfigError("line %d: %s is not an array of tables" % (lineno, m.group(1)))
            cur = {}; lst.append(cur); continue
        m = re.fullmatch(r"\[([A-Za-z0-9_.-]+)\]", line)
        if m:
            cur = root
            for part in m.group(1).split("."):
                cur = cur.setdefault(part, {})
                if not isinstance(cur, dict):
                    raise ConfigError("line %d: %s is not a table" % (lineno, m.group(1)))
            continue
        m = re.fullmatch(r"([A-Za-z0-9_-]+)\s*=\s*(.+)", line)
        if not m:
            raise ConfigError("line %d: not a key = value line" % lineno)
        key, val = m.group(1), m.group(2).strip()
        if key in cur:
            raise ConfigError("line %d: duplicate key %s" % (lineno, key))
        if val.startswith("["):
            while val.count("[") > val.count("]") and i < len(lines):
                val += " " + _strip_comment(lines[i]).strip(); i += 1
            cur[key] = _strings(val, lineno)
        elif re.fullmatch(r'"((?:[^"\\]|\\.)*)"', val):
            cur[key] = val[1:-1]
        else:
            raise ConfigError("line %d: only strings and string arrays are allowed" % lineno)
    return root


def _strip_comment(line):
    out, q = [], False
    for ch in line:
        if ch == '"':
            q = not q
        if ch == "#" and not q:
            break
        out.append(ch)
    return "".join(out)


# ---- globs --------------------------------------------------------------------
def glob_re(g):
    r, i = "", 0
    while i < len(g):
        c = g[i]
        if g.startswith("**/", i):
            r += "(?:.*/)?"; i += 3; continue
        if g.startswith("**", i):
            r += ".*"; i += 2; continue
        r += {"*": "[^/]*", "?": "[^/]"}.get(c, re.escape(c)); i += 1
    return re.compile(r + r"\Z")


# ---- the table ----------------------------------------------------------------
def load(config_path, ids_path):
    cfg = parse_toml(open(config_path, encoding="utf-8").read())
    ids = [l.strip() for l in open(ids_path, encoding="utf-8") if l.strip()]
    if cfg.get("schema") != "sinter-acceptance-impact/1":
        raise ConfigError("schema")
    labels = cfg.get("labels") or []
    groups = cfg.get("groups") or {}
    areas = cfg.get("areas") or {}
    for g, cs in groups.items():
        bad = [c for c in cs if c not in ids]
        if bad:
            raise ConfigError("group %s names unknown checks %s" % (g, bad))
    covered = {c for cs in groups.values() for c in cs}
    missing = [c for c in ids if c not in covered]
    if missing:
        raise ConfigError("checks without an impact group: %s" % missing)
    for a, spec in areas.items():
        for g in spec.get("groups", []):
            if g not in groups:
                raise ConfigError("area %s names unknown group %s" % (a, g))
        for t in spec.get("targets", []):
            if t not in labels:
                raise ConfigError("area %s names unknown target %s" % (a, t))
        if bool(spec.get("groups")) != bool(spec.get("targets")):
            raise ConfigError("area %s: groups and targets must both be set or both be empty" % a)
    rules = []
    for n, p in enumerate(cfg.get("path") or [], 1):
        if not p.get("globs") or not p.get("areas"):
            raise ConfigError("path rule %d needs globs and areas" % n)
        for a in p["areas"]:
            if a not in areas:
                raise ConfigError("path rule %d names unknown area %s" % (n, a))
        rules.append(([glob_re(g) for g in p["globs"]], p["areas"]))
    deps = cfg.get("deps") or {}
    for g in deps.get("groups", []):
        if g not in groups:
            raise ConfigError("deps names unknown group %s" % g)
    full = cfg.get("full_scope") or []
    return {"ids": ids, "labels": labels, "groups": groups, "areas": areas, "rules": rules,
            "full_scope": full, "full_scope_re": [glob_re(g) for g in full], "deps": deps}


def select(t, paths, lock_crates=None):
    """Selection for the changed paths; lock_crates = names of crates changed in the lockfile (None: unknown)."""
    reasons, areas, unknown = [], set(), []
    for p in paths:
        if any(r.match(p) for r in t["full_scope_re"]):
            reasons.append("full_scope path changed: %s" % p)
            continue
        hit = [a for rx, ars in t["rules"] for a in ars if any(r.match(p) for r in rx)]
        if not hit:
            unknown.append(p)
        areas.update(hit)
    if unknown:
        reasons.append("unmapped path(s) (area unknown): %s" % ", ".join(sorted(unknown)))
    if "deps" in areas:
        sens = set(t["deps"].get("sensitive_crates", []))
        if lock_crates is None:
            reasons.append("Cargo.lock changed and its crate diff is unknown")
        elif set(lock_crates) & sens:
            reasons.append("sensitive crate(s) changed: %s" % ", ".join(sorted(set(lock_crates) & sens)))
    full = bool(reasons)
    sel = {l: set() for l in t["labels"]}
    if full:
        for l in sel:
            sel[l] = set(t["ids"])
    else:
        for a in areas:
            spec = t["areas"][a]
            for l in spec.get("targets", []):
                for g in spec.get("groups", []):
                    sel[l].update(t["groups"][g])
    order = {c: i for i, c in enumerate(t["ids"])}
    targets = {l: {"selected": len(cs), "not_run": len(t["ids"]) - len(cs),
                   "checks": sorted(cs, key=order.get)} for l, cs in sel.items()}
    return {"schema": "sinter-acceptance-impact-selection/1", "full_scope": full, "reasons": reasons,
            "areas": sorted(areas | ({"unknown"} if unknown else set())), "changed_paths": sorted(paths),
            "targets": targets}


def lock_packages(text):
    pk = {}
    for block in text.split("[[package]]")[1:]:
        n = re.search(r'^name = "([^"]+)"', block, re.M)
        v = re.search(r'^version = "([^"]+)"', block, re.M)
        s = re.search(r'^(?:source|checksum) = "([^"]+)"', block, re.M)
        if n:
            pk.setdefault(n.group(1), set()).add((v.group(1) if v else "", s.group(1) if s else ""))
    return pk


def git(repo, *args):
    p = subprocess.run(["git", "-C", repo] + list(args), capture_output=True, text=True)
    if p.returncode != 0:
        raise RuntimeError(p.stderr.strip()[:300])
    return p.stdout


def main(argv):
    args = list(argv)
    opt = {"--repo": os.path.dirname(HERE), "--config": DEFAULT_CONFIG, "--ids": DEFAULT_IDS, "--paths": None, "--lock-crates": None}
    as_json, rng = False, None
    while args:
        a = args.pop(0)
        if a == "--json":
            as_json = True
        elif a in opt and args:
            opt[a] = args.pop(0)
        elif not a.startswith("--") and rng is None:
            rng = a
        else:
            print(__doc__, file=sys.stderr); return 64
    try:
        t = load(opt["--config"], opt["--ids"])
    except (OSError, ConfigError) as e:
        print("IMPACT TABLE INCONSISTENT: %s" % e, file=sys.stderr); return 2
    lock = None
    if opt["--paths"]:
        paths = [l.strip() for l in open(opt["--paths"], encoding="utf-8") if l.strip()]
        if opt["--lock-crates"] is not None:
            lock = [c for c in opt["--lock-crates"].split(",") if c]
    elif rng is not None:
        # exactly <base>..<head>; anything else (a..b..c, a...b, an empty side, a side starting with "-") is refused (exit 2)
        parts = rng.split("..")
        if len(parts) != 2 or not all(re.fullmatch(r"[A-Za-z0-9_/^~][A-Za-z0-9._/^~-]*", x) for x in parts) \
                or any(x.endswith(".") or x.startswith(".") for x in parts):
            print("INVALID RANGE: expected <base>..<head>", file=sys.stderr); return 2
        base, head = parts
        try:
            paths = [l for l in git(opt["--repo"], "diff", "--name-only", "--no-renames", base, head).splitlines() if l]
            if "Cargo.lock" in paths:
                old = lock_packages(git(opt["--repo"], "show", "%s:Cargo.lock" % base))
                new = lock_packages(git(opt["--repo"], "show", "%s:Cargo.lock" % head))
                lock = sorted(n for n in set(old) | set(new) if old.get(n) != new.get(n))
        except RuntimeError as e:
            print("GIT FAILED: %s" % e, file=sys.stderr); return 3
    else:
        print(__doc__, file=sys.stderr); return 64
    res = select(t, paths, lock)
    if lock is not None:
        res["lock_crates_changed"] = lock
    if as_json:
        print(json.dumps(res, indent=2))
    else:
        print("full_scope=%s areas=%s" % ("yes" if res["full_scope"] else "no", ",".join(res["areas"]) or "-"))
        for r in res["reasons"]:
            print("reason: %s" % r)
        for l, v in res["targets"].items():
            print("%s selected=%d not_run=%d" % (l, v["selected"], v["not_run"]))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
