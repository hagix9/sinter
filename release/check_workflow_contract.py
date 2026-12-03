#!/usr/bin/env python3
"""Workflow and script argument contract (v1.18.0,
docs/design/v1.18.0/release-hardening.md §3.2, V117-L25/L27).

Finds every invocation of a repository script and checks that the script
exists and accepts the arguments, before a hosted run or a release step
discovers it:

  * `run:` blocks of .github/workflows/*.yml: the script exists; Python tools
    parse the arguments with their own `build_parser()` (`${{ ... }}` replaced
    by typed placeholders); `release/verify-local.sh` checks them itself
    (`--validate-args`, which also rejects unknown step names); for other
    scripts every `--option` must appear in the script's code; `npm run X`
    names a script of docs-site/package.json;
  * the code lines of release/verify-local.sh: every option passed to a
    Python tool exists in that tool's parser;
  * the comments of repository scripts (release/**/*.sh, release/**/*.py,
    .github/scripts/*): an option written next to a script name must exist
    (a stale header is part of the tool's contract and fails);
  * the hosted CI jobs together run every verify-local step except the
    listed exclusions (ci.yml must not silently drop a step);
  * no ci.yml job or step can be skipped or have its failure hidden
    silently: `continue-on-error` may only be false, and `if:` only
    `always()` (which runs more, never less).

RELEASE.md and docs/** code blocks are scanned in report mode (--report-docs):
stale option names there are listed for the step-3 review, not failed,
because those documents legitimately describe older releases.

Usage: check_workflow_contract.py [--repo DIR] [--report-docs]
Exit codes: 0 contract holds; 1 a violation; 2 usage error or unreadable input.
"""
import argparse
import contextlib
import glob
import importlib.util
import io
import json
import os
import re
import shlex
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
# verify-local steps that no ci.yml job runs, with the reason
CI_EXCLUDED_STEPS = {"advisories": "runs in .github/workflows/advisories.yml (same pinned osv-scanner)"}
PLACEHOLDERS = {
    "matrix.shard": "0",
    "runner.temp": "/runner-temp",
    "github.sha": "0" * 40,
    "github.workspace": "/workspace",
    "runner.environment": "github-hosted",
}
# shell variables a workflow sets for the run (env: or the runner), by type
SHELL_PLACEHOLDERS = {"RUNNER_TEMP": "/runner-temp", "EXPECT_COMMIT": "0" * 40, "GITHUB_SHA": "0" * 40,
                      "GITHUB_WORKSPACE": "/workspace"}
SCRIPT_RE = re.compile(r"(?<![\w./-])((?:\./)?(?:release|\.github/scripts|docs-site/scripts|tests/installer)/[\w./-]+\.(?:py|sh|mjs))")
OPTION_RE = re.compile(r"(?<![\w-])(--[a-z][a-z0-9-]*)")


class ContractError(Exception):
    pass


# ---- minimal workflow reader ---------------------------------------------------------
def run_blocks(path):
    """[(line number, command text)] of every `run:` value (plain or block scalar)."""
    with open(path, encoding="utf-8") as f:
        lines = f.read().split("\n")
    out, i = [], 0
    while i < len(lines):
        m = re.match(r"^(\s*)(?:-\s+)?run:\s*(.*)$", lines[i])
        if not m:
            i += 1
            continue
        indent, val = len(m.group(1)), m.group(2).strip()
        start = i + 1
        if val in ("|", ">", "|-", ">-", "|+", ">+"):
            body, i = [], i + 1
            while i < len(lines) and (not lines[i].strip() or len(lines[i]) - len(lines[i].lstrip()) > indent):
                body.append(lines[i].strip())
                i += 1
            out.append((start + 1, "\n".join(body)))
        else:
            out.append((start, val))
            i += 1
    return out


def substitute(text):
    """Replace ${{ expr }} with a placeholder of the expected type."""
    def rep(m):
        expr = m.group(1).strip()
        return PLACEHOLDERS.get(expr, "PLACEHOLDER")
    text = re.sub(r"\$\{\{\s*(.*?)\s*\}\}", rep, text)
    return re.sub(r"\$\{?([A-Z_][A-Z0-9_]*)\}?", lambda m: SHELL_PLACEHOLDERS.get(m.group(1), m.group(0)), text)


def simple_commands(text):
    """Split shell text into simple commands (argv lists); comments dropped."""
    text = re.sub(r"\\\n", " ", text)
    cmds = []
    for line in text.split("\n"):
        if not line.strip() or line.strip().startswith("#"):
            continue
        try:
            lex = shlex.shlex(line, posix=True, punctuation_chars=";&|()")
            lex.whitespace_split = True
            lex.commenters = "#"
            toks = list(lex)
        except ValueError:
            continue
        cur = []
        for t in toks:
            if t and set(t) <= set(";&|()"):
                if cur:
                    cmds.append(cur)
                cur = []
            else:
                cur.append(t)
        if cur:
            cmds.append(cur)
    return cmds


def invocations(argv):
    """[(script path, args)] in one simple command: `python3 x.py a`, `bash x.sh a`, `x.sh a`, `node x.mjs a`."""
    out = []
    i = 0
    while i < len(argv) and re.match(r"^[A-Z_][A-Z0-9_]*=", argv[i]):
        i += 1  # leading VAR=value assignments
    if i < len(argv) and argv[i] == "env":
        i += 1
        while i < len(argv) and re.match(r"^[A-Z_][A-Z0-9_]*=", argv[i]):
            i += 1
    if i >= len(argv):
        return out
    head = argv[i]
    if head in ("python3", "python", "bash", "sh", "node") and i + 1 < len(argv):
        j = i + 1
        while j < len(argv) and argv[j].startswith("-") and argv[j] in ("-I", "-u", "-B", "--test"):
            j += 1
        if j < len(argv) and SCRIPT_RE.fullmatch(argv[j]):
            out.append((argv[j][2:] if argv[j].startswith("./") else argv[j], argv[j + 1:]))
    elif SCRIPT_RE.fullmatch(head):
        out.append((head[2:] if head.startswith("./") else head, argv[i + 1:]))
    return out


# ---- what a script accepts -----------------------------------------------------------
_PARSERS = {}


def python_parser(repo, rel):
    """The script's argparse parser from build_parser(), or None."""
    key = (repo, rel)
    if key in _PARSERS:
        return _PARSERS[key]
    path = os.path.join(repo, rel)
    with open(path, encoding="utf-8") as f:
        src = f.read()
    parser = None
    if re.search(r"^def build_parser\(", src, re.M):
        sys.dont_write_bytecode = True
        name = "_contract_" + re.sub(r"\W", "_", rel)
        spec = importlib.util.spec_from_file_location(name, path)
        mod = importlib.util.module_from_spec(spec)
        old = list(sys.path)
        sys.path.insert(0, os.path.dirname(path))
        try:
            spec.loader.exec_module(mod)
        finally:
            sys.path[:] = old
        parser = mod.build_parser()
    _PARSERS[key] = parser
    return parser


def code_text(repo, rel):
    """The script's text without comment lines (shell `#`, Python docstrings kept out roughly)."""
    with open(os.path.join(repo, rel), encoding="utf-8") as f:
        src = f.read()
    keep = []
    for line in src.split("\n"):
        s = line.strip()
        if s.startswith("#") or s.startswith("//"):
            continue
        keep.append(line)
    return "\n".join(keep)


def option_known(repo, rel, opt):
    if rel.endswith(".py"):
        p = python_parser(repo, rel)
        if p is not None:
            return opt in p._option_string_actions
    return re.search(r"(?<![\w-])%s(?![\w-])" % re.escape(opt), code_text(repo, rel)) is not None


def verify_local_steps(repo):
    p = subprocess.run(["bash", os.path.join(repo, "release/verify-local.sh"), "--list"],
                       capture_output=True, text=True, cwd=repo)
    if p.returncode != 0:
        raise ContractError("verify-local.sh --list failed: %s" % p.stderr.strip())
    return [s for s in p.stdout.split() if s]


def check_invocation(repo, where, rel, args):
    """Problems of one invocation (strings)."""
    probs = []
    if not os.path.isfile(os.path.join(repo, rel)):
        return ["%s: %s does not exist" % (where, rel)]
    if rel == "release/verify-local.sh":
        p = subprocess.run(["bash", os.path.join(repo, rel), "--validate-args"] + args,
                           capture_output=True, text=True, cwd=repo)
        if p.returncode != 0:
            probs.append("%s: release/verify-local.sh refuses %s: %s" % (where, args, p.stderr.strip()))
        return probs
    if rel.endswith(".py"):
        parser = python_parser(repo, rel)
        if parser is not None:
            if any("$" in a for a in args):
                for opt in OPTION_RE.findall(" ".join(args)):
                    if opt not in parser._option_string_actions:
                        probs.append("%s: %s has no option %s" % (where, rel, opt))
            else:
                err = io.StringIO()
                try:
                    with contextlib.redirect_stderr(err):
                        parser.parse_args(args)
                except SystemExit as e:
                    if e.code:
                        probs.append("%s: %s refuses %s: %s" % (where, rel, args, err.getvalue().strip().splitlines()[-1:]))
            return probs
    for opt in OPTION_RE.findall(" ".join(args)):
        if not option_known(repo, rel, opt):
            probs.append("%s: %s has no option %s" % (where, rel, opt))
    return probs


# ---- the checks ------------------------------------------------------------------------------
def workflow_problems(repo):
    probs, only_steps = [], {}
    with open(os.path.join(repo, "docs-site/package.json"), encoding="utf-8") as f:
        npm_scripts = set(json.load(f).get("scripts", {}))
    for wf in sorted(glob.glob(os.path.join(repo, ".github/workflows/*.yml"))):
        rel_wf = os.path.relpath(wf, repo)
        for lineno, text in run_blocks(wf):
            where = "%s:%d" % (rel_wf, lineno)
            for argv in simple_commands(substitute(text)):
                if argv[:2] == ["npm", "run"] and len(argv) >= 3 and argv[2] not in npm_scripts:
                    probs.append("%s: npm run %s: no such script in docs-site/package.json" % (where, argv[2]))
                for rel, args in invocations(argv):
                    probs += check_invocation(repo, where, rel, args)
                    if rel == "release/verify-local.sh" and rel_wf.endswith("ci.yml"):
                        if "--only" in args and args.index("--only") + 1 < len(args):
                            for s in args[args.index("--only") + 1].split(","):
                                only_steps.setdefault(s, []).append(where)
                        else:
                            probs.append("%s: ci.yml runs verify-local.sh without --only" % where)
    steps = verify_local_steps(repo)
    for name in CI_EXCLUDED_STEPS:
        if name not in steps:
            probs.append("excluded step %s is not a verify-local step (stale exclusion)" % name)
    for s in steps:
        if s not in only_steps and s not in CI_EXCLUDED_STEPS:
            probs.append("verify-local step %s is run by no ci.yml job and is not excluded" % s)
        if s in only_steps and s in CI_EXCLUDED_STEPS:
            probs.append("verify-local step %s is excluded but ci.yml runs it" % s)
    return probs


# `if:` values allowed in ci.yml: they only make a job or step run in more cases
CI_ALLOWED_IF = {"always()", "${{ always() }}"}


def condition_problems(repo):
    """ci.yml keys that could skip a hosted test silently or hide its failure."""
    probs = []
    rel = ".github/workflows/ci.yml"
    with open(os.path.join(repo, rel), encoding="utf-8") as f:
        lines = f.read().split("\n")
    for n, line in enumerate(lines, 1):
        m = re.match(r"^\s*(?:-\s+)?(if|continue-on-error)\s*:\s*(.*?)\s*$", line)
        if not m:
            continue
        key, val = m.group(1), re.sub(r"\s+#.*$", "", m.group(2)).strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in "'\"":
            val = val[1:-1]
        if key == "continue-on-error" and val != "false":
            probs.append("%s:%d: continue-on-error: %s would hide a failed hosted check" % (rel, n, val or "?"))
        if key == "if" and val not in CI_ALLOWED_IF:
            probs.append("%s:%d: if: %s could skip a hosted check silently (only always() is allowed)"
                         % (rel, n, val or "?"))
    return probs


def script_code_problems(repo):
    """Python tools called from the code lines of release/verify-local.sh."""
    probs = []
    rel = "release/verify-local.sh"
    with open(os.path.join(repo, rel), encoding="utf-8") as f:
        lines = f.read().split("\n")
    text = []
    for n, line in enumerate(lines, 1):
        if line.strip().startswith("#"):
            text.append("")
        else:
            text.append(line)
    joined = "\n".join(text)
    for m in re.finditer(r"python3 (release/[\w./-]+\.py)((?:[^\n]|\\\n)*)", joined):
        n = joined.count("\n", 0, m.start()) + 1
        tool, rest = m.group(1), m.group(2)
        if not os.path.isfile(os.path.join(repo, tool)):
            probs.append("%s:%d: %s does not exist" % (rel, n, tool))
            continue
        parser = python_parser(repo, tool)
        if parser is None:
            continue
        for opt in OPTION_RE.findall(rest.split("||")[0].split(">")[0]):
            if opt not in parser._option_string_actions:
                probs.append("%s:%d: %s has no option %s" % (rel, n, tool, opt))
    return probs


def repo_scripts(repo):
    pats = ["release/**/*.sh", "release/**/*.py", ".github/scripts/*", "docs-site/scripts/*.mjs"]
    out = set()
    for pat in pats:
        for p in glob.glob(os.path.join(repo, pat), recursive=True):
            if os.path.isfile(p) and "/node_modules/" not in p and "/tests/" not in p.replace(repo, ""):
                out.add(os.path.relpath(p, repo))
    return sorted(out)


def mentions(repo, text_lines, scripts):
    """[(line number, script, option)] for `<script name> ... --option` written in the lines."""
    by_base = {}
    for s in scripts:
        by_base.setdefault(os.path.basename(s), []).append(s)
    names = sorted(by_base, key=len, reverse=True)
    rx = re.compile(r"(?<![\w-])(%s)\b" % "|".join(re.escape(n) for n in names))
    out = []
    for n, line in text_lines:
        for m in rx.finditer(line):
            rest = line[m.end():]
            # the argument list ends at a sentence or shell boundary
            rest = re.split(r"[;)`|]|\s\(|,\s|\.\s|\.$| and | or | then ", rest)[0]
            for opt in OPTION_RE.findall(rest):
                out.append((n, by_base[m.group(1)], opt))
    return out


def comment_problems(repo):
    probs = []
    scripts = repo_scripts(repo)
    targets = [s for s in scripts if s.startswith("release/") or s.startswith(".github/scripts/")]
    for rel in targets:
        with open(os.path.join(repo, rel), encoding="utf-8") as f:
            src = f.read().split("\n")
        if rel.endswith(".py"):
            # comments and the module docstring
            doc_end = 0
            m = re.match(r'(?:#[^\n]*\n)*\s*("""|\'\'\')', "\n".join(src))
            if m:
                q = m.group(1)
                body = "\n".join(src)
                end = body.find(q, m.end())
                doc_end = body.count("\n", 0, end) + 1 if end >= 0 else 0
            lines = [(n, l) for n, l in enumerate(src, 1) if n <= doc_end or l.strip().startswith("#")]
        else:
            lines = [(n, l) for n, l in enumerate(src, 1) if l.strip().startswith("#")]
        for n, cands, opt in mentions(repo, lines, scripts):
            if not any(option_known(repo, c, opt) for c in cands):
                probs.append("%s:%d: comment names %s %s, which %s does not accept"
                             % (rel, n, os.path.basename(cands[0]), opt, cands[0]))
    return probs


def docs_report(repo):
    """Stale options in RELEASE.md and docs/** fenced code blocks (report only)."""
    out = []
    scripts = repo_scripts(repo)
    files = [os.path.join(repo, "RELEASE.md")] + sorted(glob.glob(os.path.join(repo, "docs/**/*.md"), recursive=True))
    for path in files:
        with open(path, encoding="utf-8") as f:
            src = f.read().split("\n")
        inside, lines = False, []
        for n, l in enumerate(src, 1):
            if l.strip().startswith("```"):
                inside = not inside
                continue
            if inside:
                lines.append((n, l))
        for n, cands, opt in mentions(repo, lines, scripts):
            if not any(option_known(repo, c, opt) for c in cands):
                out.append("%s:%d: %s %s is not accepted by %s"
                           % (os.path.relpath(path, repo), n, os.path.basename(cands[0]), opt, cands[0]))
    return out


def build_parser():
    p = argparse.ArgumentParser(prog="check_workflow_contract.py", description=__doc__.splitlines()[0])
    p.add_argument("--repo", default=os.path.dirname(HERE))
    p.add_argument("--report-docs", action="store_true", help="also list stale options in RELEASE.md and docs/**")
    return p


def main(argv=None):
    p = build_parser()
    try:
        a = p.parse_args(argv)
    except SystemExit as e:
        return 2 if e.code else 0
    repo = os.path.abspath(a.repo)
    try:
        probs = (workflow_problems(repo) + condition_problems(repo) + script_code_problems(repo)
                 + comment_problems(repo))
        report = docs_report(repo) if a.report_docs else []
    except (OSError, ValueError, ContractError) as e:
        print("INPUT ERROR: %s" % e, file=sys.stderr)
        return 2
    for r in report:
        print("report: %s" % r)
    for pr in probs:
        print("FAIL: %s" % pr)
    print("%s: %d violation(s)" % ("OK" if not probs else "CONTRACT BROKEN", len(probs)))
    return 1 if probs else 0


if __name__ == "__main__":
    sys.exit(main())
