#!/usr/bin/env python3
"""Release version consistency (v1.18.0, docs/design/v1.18.0/release-hardening.md §2).

Reads the declarative table release/version-points.toml (one entry per
version-bearing point: paths, extractor, the step that owns it) and checks
the relation the release procedure needs at one stage. It never edits files.

    check_versions.py --stage rc --version X.Y.Z [--prev X.Y.Z]
        RC_COMMIT (step 2/3): rc-owned points name X.Y.Z; embedded data carries
        no version; every docs-owned point still names the previous release
        and the files of those points name X.Y.Z only as a stable fact
        ("(vX+)", "since vX"): the site must not announce an unpublished
        version. Other mentions in the docs prose are printed as review notes.
    check_versions.py --stage docs --version X.Y.Z --rc <RC_COMMIT>
        the docs commit D / its candidate Dc (steps 2c and 12b): its only
        parent is the RC, docs-owned points name X.Y.Z, rc-owned points still
        do, only docs allow-list paths changed between RC and HEAD, and the
        embedded data is byte-identical between them.
        Both stages also run the --skills wording check of skills.fail_roots
        on the same tree (the commit given by --rev, else the working tree).
    check_versions.py --inventory [--version X.Y.Z] [--prev X.Y.Z]
        every tracked file that names the current or the previous version must
        be covered by the table (a point, a known group, or an ignored history
        path); every test source that reads a docs allow-list path must be in
        the D-impacted test list. Unknown files fail.
    check_versions.py --skills [ROOT ...] [--rev COMMIT]
        built-in skill version wording, of COMMIT when --rev is given (git
        ls-tree / git show), else of the files on disk: every Sinter version
        token must sit in an allowed form (allow-list, §2.2.1) and no
        "current release" wording may appear. Roots default to the table's skills.fail_roots (fail) and
        skills.report_roots (listed only).

Common options: --repo DIR (default: the repository of this file),
--points FILE (default: release/version-points.toml).
Exit codes: 0 consistent; 1 inconsistency found; 2 usage error, unreadable
input or an inconsistent table.
"""
import argparse
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from acceptance_impact import ConfigError, glob_re, parse_toml  # noqa: E402

DEFAULT_POINTS = os.path.join(HERE, "version-points.toml")
SEMVER = re.compile(r"\A\d+\.\d+\.\d+\Z")
OWNERS = ("rc", "docs", "embedded", "known")
EXTRACTS = ("regex", "json-key", "absent-json-key", "path-exists", "none")


class InputError(Exception):
    """Unreadable input or an inconsistent table (exit 2)."""


# ---- the table ----------------------------------------------------------------
def load_points(path):
    try:
        with open(path, encoding="utf-8") as f:
            cfg = parse_toml(f.read())
    except (OSError, UnicodeDecodeError, ConfigError) as e:
        raise InputError("version points table %s: %s" % (path, e))
    if cfg.get("schema") != "sinter-version-points/1":
        raise InputError("version points table: schema must be sinter-version-points/1")
    points, seen = [], set()
    for n, p in enumerate(cfg.get("point") or [], 1):
        pid = p.get("id")
        if not pid or pid in seen:
            raise InputError("point %d: missing or duplicate id" % n)
        seen.add(pid)
        if p.get("owner") not in OWNERS:
            raise InputError("point %s: owner must be one of %s" % (pid, ", ".join(OWNERS)))
        if p.get("match", "all") not in ("all", "first"):
            raise InputError("point %s: match must be all or first" % pid)
        if p.get("announce", "no") not in ("no", "split"):
            raise InputError("point %s: announce must be no or split" % pid)
        if p.get("extract", "none") not in EXTRACTS:
            raise InputError("point %s: extract must be one of %s" % (pid, ", ".join(EXTRACTS)))
        if p.get("wording", "any") not in ("any", "version-free"):
            raise InputError("point %s: wording must be any or version-free" % pid)
        if not p.get("paths"):
            raise InputError("point %s: paths missing" % pid)
        ex = p.get("extract", "none")
        if ex == "regex":
            try:
                rx = re.compile(p.get("pattern", ""))
            except re.error as e:
                raise InputError("point %s: bad pattern: %s" % (pid, e))
            if rx.groups != 1:
                raise InputError("point %s: pattern needs exactly one group" % pid)
            p["_rx"] = rx
        if ex in ("json-key", "absent-json-key") and not p.get("key"):
            raise InputError("point %s: key missing" % pid)
        if ex != "none" and (len(p["paths"]) != 1 or "*" in p["paths"][0]):
            raise InputError("point %s: an extracting point names exactly one path" % pid)
        if ex == "none" and p["owner"] in ("rc", "embedded"):
            raise InputError("point %s: rc and embedded points must extract" % pid)
        p["_globs"] = [glob_re(g) for g in p["paths"]]
        points.append(p)
    if not points:
        raise InputError("version points table has no point")
    docs = cfg.get("docs") or {}
    if not docs.get("allow_list"):
        raise InputError("version points table: docs.allow_list missing")
    inv = cfg.get("inventory") or {}
    skills = cfg.get("skills") or {}
    if not skills.get("fail_roots"):
        raise InputError("version points table: skills.fail_roots missing")
    return {
        "points": points,
        "allow_list": docs["allow_list"],
        "allow_re": [glob_re(g) for g in docs["allow_list"]],
        "embedded": docs.get("embedded", []),
        "ignore_re": [glob_re(g) for g in inv.get("ignore", [])],
        "d_impact_pattern": inv.get("d_impact_pattern", ""),
        "d_impact_sources": inv.get("d_impact_sources", []),
        "d_impact_tests": inv.get("d_impact_tests", []),
        "skills_fail": skills["fail_roots"],
        "skills_report": skills.get("report_roots", []),
    }


# ---- reading the tree -----------------------------------------------------------
class Tree:
    """Files of the working tree, or of one commit when `rev` is given."""

    def __init__(self, repo, rev=None):
        self.repo, self.rev = repo, rev

    def git(self, *args):
        p = subprocess.run(["git", "-C", self.repo] + list(args), capture_output=True)
        if p.returncode != 0:
            raise InputError("git %s: %s" % (" ".join(args[:2]), p.stderr.decode(errors="replace").strip()[:300]))
        return p.stdout

    def files(self):
        if self.rev:
            out = self.git("ls-tree", "-r", "--name-only", "-z", self.rev)
        else:
            out = self.git("ls-files", "-z")
        return sorted(x for x in out.decode("utf-8").split("\0") if x)

    def exists(self, path):
        if self.rev:
            p = subprocess.run(["git", "-C", self.repo, "cat-file", "-e", "%s:%s" % (self.rev, path)],
                               capture_output=True)
            return p.returncode == 0
        return os.path.isfile(os.path.join(self.repo, path))

    def read(self, path):
        if self.rev:
            return self.git("show", "%s:%s" % (self.rev, path))
        try:
            with open(os.path.join(self.repo, path), "rb") as f:
                return f.read()
        except OSError as e:
            raise InputError("read %s: %s" % (path, e))

    def text(self, path):
        try:
            return self.read(path).decode("utf-8")
        except UnicodeDecodeError:
            raise InputError("%s is not UTF-8" % path)


def extract(tree, p, version=None):
    """The version a point names (string), None for 'carries no version', or
    for path-exists a bool. Raises InputError when the point cannot be read."""
    ex = p.get("extract", "none")
    path = p["paths"][0] if p["paths"] else None
    if ex == "path-exists":
        return tree.exists(path.replace("{version}", version or ""))
    if ex == "none":
        return None
    text = tree.text(path)
    if ex == "regex":
        found = [m.group(1) for m in p["_rx"].finditer(text)]
        if not found:
            raise InputError("%s %s: pattern not found" % (p["id"], path))
        if p.get("match") == "first":
            return found[0]
        found = sorted(set(found))
        if len(found) > 1:
            raise InputError("%s %s: the pattern names several versions %s" % (p["id"], path, found))
        return found[0]
    try:
        data = json.loads(text)
    except ValueError as e:
        raise InputError("%s %s: not JSON: %s" % (p["id"], path, e))
    if not isinstance(data, dict):
        raise InputError("%s %s: not a JSON object" % (p["id"], path))
    if ex == "absent-json-key":
        return data.get(p["key"])
    if p["key"] not in data or not isinstance(data[p["key"]], str):
        raise InputError("%s %s: no string key %s" % (p["id"], path, p["key"]))
    return data[p["key"]]


def version_tokens(version):
    """Regexes that find `version` written as vX.Y.Z or bare X.Y.Z."""
    v = re.escape(version)
    return re.compile(r"(?<![\w.])v?%s(?![\w]|\.\d)" % v)


def vkey(v):
    return tuple(int(x) for x in v.split("."))


# ---- stages -----------------------------------------------------------------------
def stage_rc(t, tree, version, prev=None):
    problems, notes = [], []
    docs_versions = {}
    for p in t["points"]:
        ex, owner = p.get("extract", "none"), p["owner"]
        if owner == "rc":
            got = extract(tree, p, version)
            if got != version:
                problems.append("%s %s names %s, expected %s" % (p["id"], p["paths"][0], got, version))
        elif owner == "embedded":
            got = extract(tree, p, version)
            if got is not None:
                problems.append("%s %s carries a version (%s); embedded data must not" % (p["id"], p["paths"][0], got))
        elif owner == "docs" and ex == "path-exists":
            if extract(tree, p, version):
                problems.append("%s %s exists at the RC; it belongs to the docs commit"
                                % (p["id"], p["paths"][0].replace("{version}", version)))
        elif owner == "docs" and ex != "none":
            docs_versions[p["id"]] = extract(tree, p, version)
    distinct = sorted(set(docs_versions.values()))
    if len(distinct) > 1:
        problems.append("docs-owned points disagree on the previous release: %s"
                        % ", ".join("%s=%s" % kv for kv in sorted(docs_versions.items())))
    elif distinct:
        seen_prev = distinct[0]
        if prev and seen_prev != prev:
            problems.append("docs-owned points name %s, expected the previous release %s" % (seen_prev, prev))
        if SEMVER.match(seen_prev) and vkey(seen_prev) >= vkey(version):
            problems.append("docs-owned points name %s, which is not before %s" % (seen_prev, version))
        notes.append("previous release named by the docs-owned points: %s" % seen_prev)
    # No docs-owned path may announce the new version before publication. A
    # stable fact about it ("(vX+)", "since vX", "added in vX", a Since column:
    # the allowed forms of the Skill wording check) is not an announcement;
    # any other mention is.
    # In the files of the docs-owned machine points such a mention fails; in the
    # documentation prose (pages written during development may say what the
    # new release adds, and are published only with D) it is listed for the
    # step-3 review.
    tok = version_tokens(version)
    docs = [p for p in t["points"] if p["owner"] == "docs"]
    fail_globs = [g for p in docs if p.get("extract", "none") not in ("none", "path-exists")
                  and p.get("announce", "no") != "split" for g in p["_globs"]]
    review_globs = [g for p in docs for g in p["_globs"]]
    for f in tree.files():
        strict = any(g.match(f) for g in fail_globs)
        if not strict and not any(g.match(f) for g in review_globs):
            continue
        try:
            text = tree.text(f)
        except InputError:
            continue
        for n, line, form in announcements(text, tok):
            if strict:
                problems.append("%s:%d names %s outside a stable form before publication" % (f, n, version))
            else:
                notes.append("review: %s:%d names %s outside a stable form" % (f, n, version))
    return problems, notes


def announcements(text, tok):
    """[(line number, line, None)] for every mention of the version that is not
    inside an allowed (stable-fact) form."""
    out = []
    lines = text.split("\n")
    for n, line in enumerate(lines, 1):
        for m in tok.finditer(line):
            s, e = m.start(), m.end()
            if not line[s:e].startswith("v") and line[max(0, s - 1):s] != "v":
                # a bare X.Y.Z (JSON "version" values, artifact names) is always an announcement
                out.append((n, line, None))
                continue
            vs = s if line[s:e].startswith("v") else s - 1
            if any(any(a.start() <= vs and e <= a.end() for a in rx.finditer(line)) for _, rx in SKILL_ALLOWED):
                continue
            if _since_column(lines, n, vs, e):
                continue
            out.append((n, line, None))
    return out


def stage_docs(t, tree, version, rc):
    problems, notes = [], []
    rc_tree = Tree(tree.repo, rc)
    for p in t["points"]:
        ex, owner = p.get("extract", "none"), p["owner"]
        if owner == "rc":
            got = extract(tree, p, version)
            if got != version:
                problems.append("%s %s names %s, expected %s" % (p["id"], p["paths"][0], got, version))
        elif owner == "embedded":
            got = extract(tree, p, version)
            if got is not None:
                problems.append("%s %s carries a version (%s)" % (p["id"], p["paths"][0], got))
        elif owner == "docs" and ex == "path-exists":
            if not extract(tree, p, version):
                problems.append("%s %s is missing in the docs commit"
                                % (p["id"], p["paths"][0].replace("{version}", version)))
        elif owner == "docs" and ex != "none":
            got = extract(tree, p, version)
            if got != version:
                problems.append("%s %s names %s, expected %s" % (p["id"], p["paths"][0], got, version))
    head = tree.rev or "HEAD"
    if tree.rev is None:
        dirty = tree.git("status", "--porcelain", "--untracked-files=no").decode().strip()
        if dirty:
            problems.append("the working tree has uncommitted changes to tracked files; check a commit")
    # D (and its candidate Dc) is the only child of the RC: one parent, the RC.
    rc_full = tree.git("rev-parse", "--verify", rc + "^{commit}").decode().strip()
    head_full = tree.git("rev-parse", "--verify", head + "^{commit}").decode().strip()
    parents = tree.git("rev-list", "--parents", "-n", "1", head_full).decode().split()[1:]
    if parents != [rc_full]:
        problems.append("the docs commit %s must have exactly one parent, the RC %s (parents: %s)"
                        % (head_full[:12], rc_full[:12], ", ".join(x[:12] for x in parents) or "none"))
    changed = [x for x in tree.git("diff", "--name-only", "--no-renames", "-z", rc, head).decode().split("\0") if x]
    for f in changed:
        if not any(r.match(f) for r in t["allow_re"]):
            problems.append("%s changed between the RC and the docs commit but is outside the docs allow-list" % f)
    emb = [glob_re(g) for g in t["embedded"]]
    rc_emb = {f: rc_tree.read(f) for f in rc_tree.files() if any(r.match(f) for r in emb)}
    head_tree = Tree(tree.repo, head)
    hd_emb = {f: head_tree.read(f) for f in head_tree.files() if any(r.match(f) for r in emb)}
    if rc_emb != hd_emb:
        diff = sorted(f for f in set(rc_emb) | set(hd_emb) if rc_emb.get(f) != hd_emb.get(f))
        problems.append("embedded data differs between the RC and the docs commit: %s" % ", ".join(diff))
    notes.append("%d path(s) changed between %s and %s" % (len(changed), rc[:12], head[:12]))
    return problems, notes


def current_and_previous(tree, version=None, prev=None):
    if version is None:
        m = re.search(r'(?m)^version = "(\d+\.\d+\.\d+)"', tree.text("Cargo.toml"))
        if not m:
            raise InputError("Cargo.toml: no package version")
        version = m.group(1)
    if prev is None:
        heads = re.findall(r"(?m)^## \[(\d+\.\d+\.\d+)\]", tree.text("CHANGELOG.md"))
        older = [h for h in heads if vkey(h) < vkey(version)]
        if not older:
            raise InputError("CHANGELOG.md: no release before %s (give --prev)" % version)
        prev = max(older, key=vkey)
    return version, prev


def inventory(t, tree, version=None, prev=None):
    problems, notes = [], []
    version, prev = current_and_previous(tree, version, prev)
    toks = [version_tokens(version), version_tokens(prev)]
    known = [g for p in t["points"] for g in p["_globs"]]
    unknown = []
    for f in tree.files():
        if any(g.match(f) for g in known) or any(r.match(f) for r in t["ignore_re"]):
            continue
        try:
            text = tree.read(f).decode("utf-8")
        except (UnicodeDecodeError, InputError):
            continue
        if any(tk.search(text) for tk in toks):
            unknown.append(f)
    for f in unknown:
        problems.append("%s names %s or %s but is not in release/version-points.toml" % (f, version, prev))
    notes.append("inventory for %s (previous %s)" % (version, prev))
    # D-impacted product tests: test sources that read a docs allow-list path.
    if t["d_impact_pattern"]:
        rx = re.compile(t["d_impact_pattern"])
        src = [glob_re(g) for g in t["d_impact_sources"]]
        found = []
        for f in tree.files():
            if not any(r.match(f) for r in src):
                continue
            try:
                text = tree.read(f).decode("utf-8")
            except (UnicodeDecodeError, InputError):
                continue
            if rx.search(text):
                found.append(f)
        listed = set(t["d_impact_tests"])
        for f in found:
            if f not in listed:
                problems.append("%s reads a docs allow-list path but is not in inventory.d_impact_tests" % f)
        for f in sorted(listed - set(found)):
            notes.append("listed D-impacted test no longer matches: %s" % f)
        notes.append("D-impacted test sources: %s" % ", ".join(found))
    return problems, notes


# ---- built-in skill version wording (§2.2.1) ------------------------------------------
# A Sinter version token: vX.Y[.Z], or a bare 1.Y.Z (the JSON "version" form;
# Sinter's major version is 1 — update with the major version).
SKILL_TOKEN = re.compile(r"(?<![\w.])(v\d+\.\d+(?:\.\d+)?|1\.\d+\.\d+)(?![\w]|\.\d)")
_V = r"v\d+\.\d+(?:\.\d+)?"
SKILL_ALLOWED = [
    ("plus", re.compile(_V + r"\+")),
    ("since", re.compile(r"(?i)\b(?:since|from|added in|introduced in|new in)\s+" + _V + r"(?!\.\d)")),
    ("ja-since", re.compile(_V + r"\s*(?:から|以降|で追加|で導入)")),
    ("event-in", re.compile(r"(?i)\b(?:released|added|introduced|fixed|changed|removed|deprecated) in " + _V)),
    ("ja-event", re.compile(_V + r"\s*で(?:追加|導入|修正|公開|リリース|変更|削除)")),
    ("design-path", re.compile(r"docs/design/" + _V + r"/")),
]
SKILL_SINCE_HEADERS = ("Since", "導入")
SKILL_DENY = re.compile(r"(?i)latest release|current release|covers sinter|describe sinter v|as they exist in"
                        r"|最新リリース|現在のリリース|を対象とします")


def _since_column(lines, n, start, end):
    line = lines[n - 1]
    if not line.lstrip().startswith("|"):
        return False
    cells, pos = line.split("|"), 0
    for i, c in enumerate(cells):
        if pos <= start and end <= pos + len(c):
            if c.strip() != line[start:end]:
                return False
            k = n - 1
            while k > 0 and lines[k - 1].lstrip().startswith("|"):
                k -= 1
            head = lines[k].split("|")
            return i < len(head) and head[i].strip() in SKILL_SINCE_HEADERS
        pos += len(c) + 1
    return False


def skill_findings(path, text):
    """[(line, token_or_phrase, form)] for every token and deny phrase; form is
    the allowed form's name, or FLAGGED / DENY."""
    out = []
    lines = text.split("\n")
    for n, line in enumerate(lines, 1):
        for m in SKILL_DENY.finditer(line):
            out.append((n, m.group(0), "DENY"))
        for m in SKILL_TOKEN.finditer(line):
            form = None
            for name, rx in SKILL_ALLOWED:
                if any(a.start() <= m.start() and m.end() <= a.end() for a in rx.finditer(line)):
                    form = name
                    break
            if form is None and _since_column(lines, n, m.start(), m.end()):
                form = "since-column"
            out.append((n, m.group(1), form or "FLAGGED"))
    return out


def scan_skills(tree, roots):
    """{relative path: findings} for every UTF-8 text file under the roots, read
    from `tree`: the files of one commit when the tree has a revision (git
    ls-tree / git show), else every file on disk under the roots (tracked or
    not: a build of the working tree embeds them all)."""
    res = {}
    for root in roots:
        root = root.strip("/")
        if tree.rev:
            names = [f for f in tree.files() if f.startswith(root + "/")]
            if not names:
                raise InputError("skills root %s has no file at %s" % (root, tree.rev))
            for rel in names:
                try:
                    text = tree.read(rel).decode("utf-8")
                except UnicodeDecodeError:
                    continue  # binary assets (images)
                res[rel] = skill_findings(rel, text)
            continue
        base = os.path.join(tree.repo, root)
        if not os.path.isdir(base):
            raise InputError("skills root %s is not a directory" % root)
        for d, dirs, files in os.walk(base):
            dirs.sort()
            for name in sorted(files):
                p = os.path.join(d, name)
                try:
                    with open(p, encoding="utf-8") as f:
                        text = f.read()
                except UnicodeDecodeError:
                    continue  # binary assets (images)
                res[os.path.relpath(p, tree.repo)] = skill_findings(p, text)
    return res


def skills_check(tree, fail_roots, report_roots):
    """Skill wording problems (fail roots) and notes (report roots) of `tree`
    (a Tree, or a directory path for the working tree)."""
    if not isinstance(tree, Tree):
        tree = Tree(tree)
    problems, notes = [], []
    for roots, sink in ((fail_roots, problems), (report_roots, notes)):
        for path, finds in sorted(scan_skills(tree, roots).items()):
            for n, tok, form in finds:
                if form in ("FLAGGED", "DENY"):
                    what = "current-release wording" if form == "DENY" else "version outside an allowed form"
                    sink.append("%s:%d: %s: %s" % (path, n, what, tok))
    return problems, notes


# A version-free document (README) describes the product, not one release. On top
# of the wording rules of the skills, it has no section about one release.
RELEASE_SECTION = re.compile(r"(?i)what(?:'|\u2019)?s new\b|\bnew in this release\b|の新機能")


def version_free_check(t, tree):
    """Problems of the points with wording = "version-free": a version outside a
    stable form (a pinned current release, an artifact name, a release or
    evidence link, acceptance results) or a section about one release."""
    problems = []
    for p in t["points"]:
        if p.get("wording", "any") != "version-free":
            continue
        for path in p["paths"]:
            text = tree.text(path)
            for n, tok, form in skill_findings(path, text):
                if form in ("FLAGGED", "DENY"):
                    problems.append("%s:%d: %s must not name a release outside a stable form: %s"
                                    % (path, n, p["id"], tok))
            for n, line in enumerate(text.split("\n"), 1):
                m = RELEASE_SECTION.search(line)
                if m:
                    problems.append("%s:%d: %s must not describe one release: %s" % (path, n, p["id"], m.group(0)))
    return problems


def skills_stage(t, tree):
    """The wording check of the fail roots, as part of a stage."""
    problems, _ = skills_check(tree, t["skills_fail"], [])
    return problems, ["skill wording checked under %s at %s" % (", ".join(t["skills_fail"]), tree.rev or "the working tree")]


# ---- command line ----------------------------------------------------------------------
def build_parser():
    p = argparse.ArgumentParser(prog="check_versions.py", description=__doc__.splitlines()[0])
    mode = p.add_mutually_exclusive_group(required=True)
    mode.add_argument("--stage", choices=("rc", "docs"))
    mode.add_argument("--inventory", action="store_true")
    mode.add_argument("--skills", nargs="*", metavar="ROOT")
    p.add_argument("--version", help="the release version X.Y.Z")
    p.add_argument("--prev", help="the previous release X.Y.Z")
    p.add_argument("--rc", help="RC_COMMIT (--stage docs)")
    p.add_argument("--rev", help="check this commit instead of the working tree")
    p.add_argument("--repo", default=os.path.dirname(HERE))
    p.add_argument("--points", default=None, help="the version points table (default: <repo>/release/version-points.toml)")
    return p


def main(argv=None):
    p = build_parser()
    try:
        a = p.parse_args(argv)
    except SystemExit as e:
        return 2 if e.code else 0
    for name in ("version", "prev"):
        v = getattr(a, name)
        if v is not None and not SEMVER.match(v):
            print("--%s must be X.Y.Z" % name, file=sys.stderr)
            return 2
    if a.stage and not a.version:
        print("--stage needs --version", file=sys.stderr)
        return 2
    if a.stage == "docs" and not a.rc:
        print("--stage docs needs --rc", file=sys.stderr)
        return 2
    repo = os.path.abspath(a.repo)
    points = a.points or os.path.join(repo, "release", "version-points.toml")
    try:
        if a.skills:
            # explicit roots: the wording check alone, no table needed
            problems, notes = skills_check(Tree(repo, a.rev), a.skills, [])
            return report(problems, notes)
        t = load_points(points)
        tree = Tree(repo, a.rev)
        if a.stage == "rc":
            problems, notes = stage_rc(t, tree, a.version, a.prev)
        elif a.stage == "docs":
            problems, notes = stage_docs(t, tree, a.version, a.rc)
        elif a.inventory:
            problems, notes = inventory(t, tree, a.version, a.prev)
        else:
            problems, notes = skills_check(tree, t["skills_fail"], t["skills_report"])
        if a.stage:
            sp, sn = skills_stage(t, tree)
            problems, notes = problems + sp, notes + sn
        if a.stage or a.inventory:
            problems = problems + version_free_check(t, tree)
    except InputError as e:
        print("INPUT ERROR: %s" % e, file=sys.stderr)
        return 2
    return report(problems, notes)


def report(problems, notes):
    for n in notes:
        print("note: %s" % n)
    for pr in problems:
        print("FAIL: %s" % pr)
    print("%s: %d problem(s)" % ("OK" if not problems else "INCONSISTENT", len(problems)))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
