#!/usr/bin/env python3
"""Check that a measure-only source, or a gate commit, adds exactly ONE
measured environment and changes nothing else in the product (AC-C01).

    check-measure-patch.py trees ORIG_DIR NEW_DIR ID MAJOR ARCH
    check-measure-patch.py git REPO BASE NEW ID MAJOR ARCH

It compares content, not a diff text:

* `src/collect.rs` must be byte-identical to the original except that the
  list of `COLLECT_MEASURED` gains the tuple (ID, MAJOR, ARCH) as its LAST
  element; the same for `FENCE_MEASURED_OS` in `src/accounts.rs`. Every
  existing tuple stays, in order; no other tuple is added; the tuple must not
  already be measured.
* trees: every other file (any type, including new, removed or binary
  files) must be identical. git: deny by default. Every other changed path
  is refused unless it is known not to be built into the binary and not to
  take part in building, gating, signing, distributing or publishing a
  release: Rust test files under `src/` (`tests.rs`, `*_tests.rs`,
  `tests/`), `tests/`, `docs/`, `release/acceptance/` (the acceptance
  scripts and the MIG records that a gate commit carries), `docs-site/`
  except `docs-site/src/data/` (embedded), and Markdown files at the top
  level. Those are listed for the audit. Everything else is refused: the
  rest of `release/` (RC build, local gate, manifests, approval set,
  evidence read by the publication verifier, version checks), `.github/`
  (CI and release workflows), `submission/` (a distributed package), and
  `src/`, `build.rs`, `Cargo.*`, `skills/`, `plugins/`, `contrib/`,
  `.cargo/`, `rust-toolchain*`, `examples/`, ... (R2-1).

Exit 0 when the change is exactly that, 1 otherwise (each problem printed),
2 on usage errors.
"""
import os
import re
import subprocess
import sys

LISTS = (("src/collect.rs", "COLLECT_MEASURED"), ("src/accounts.rs", "FENCE_MEASURED_OS"))
NON_PRODUCT_GIT = re.compile(
    r"^(?:src/(?:.+/)?(?:tests\.rs|[A-Za-z0-9_]+_tests\.rs|tests/.+)"
    r"|tests/.+|docs/.+|release/acceptance/.+"
    r"|docs-site/(?!src/data/).+|[^/]+\.md)$")
TUPLE_RE = re.compile(r'\(\s*"([^"]*)"\s*,\s*"([^"]*)"\s*,\s*"([^"]*)"\s*\)')


def split_const(text, name):
    """Return (before, tuples, after) for `const NAME: ... = &[ ... ];`."""
    pat = re.compile(r"((?:pub(?:\([a-z]+\))?\s+)?const\s+" + re.escape(name) +
                     r"\s*:\s*&\[\(&str,\s*&str,\s*&str\)\]\s*=\s*&\[)(.*?)(\];)", re.S)
    found = list(pat.finditer(text))
    if len(found) != 1:
        raise ValueError(f"{name}: expected one definition, found {len(found)}")
    m = found[0]
    body = m.group(2)
    # Whole-line `//` comments inside the list (v1.20.0 dated the measured
    # entries with them) are kept apart: they hold no tuple and must stay
    # unchanged (check_pair compares them).
    comments = re.findall(r"^[ \t]*//[^\n]*$", body, re.M)
    code = re.sub(r"^[ \t]*//[^\n]*$", "", body, flags=re.M)
    tuples = TUPLE_RE.findall(code)
    rest = TUPLE_RE.sub("", code)
    if re.sub(r"[\s,]", "", rest):
        raise ValueError(f"{name}: list holds something other than string tuples")
    return text[:m.start()] + m.group(1), tuples, m.group(3) + text[m.end():], comments


def check_pair(rel, name, old, new, tup, errs):
    try:
        ob, ot, oa, oc = split_const(old, name)
        nb, nt, na, nc = split_const(new, name)
    except ValueError as e:
        errs.append(f"{rel}: {e}")
        return
    if tup in ot:
        errs.append(f"{rel}: {tup} is already measured")
        return
    if nt != ot + [tup]:
        errs.append(f"{rel}: {name} must be the old list plus {tup} at the end; old {ot}, new {nt}")
    if ob != nb or oa != na:
        errs.append(f"{rel}: text outside the {name} list changed")
    if oc != nc:
        errs.append(f"{rel}: a comment inside the {name} list changed")


def walk(d):
    out = {}
    for root, dirs, files in os.walk(d, followlinks=False):
        for n in dirs + files:
            p = os.path.join(root, n)
            rel = os.path.relpath(p, d)
            if os.path.islink(p):
                out[rel] = ("link", os.readlink(p))
            elif os.path.isfile(p):
                with open(p, "rb") as f:
                    out[rel] = ("file", f.read())
            elif os.path.isdir(p):
                out[rel] = ("dir", None)
            else:
                out[rel] = ("other", None)
    return out


def git_show(repo, rev, path):
    p = subprocess.run(["git", "-C", repo, "show", f"{rev}:{path}"], capture_output=True)
    if p.returncode:
        raise SystemExit(f"git show {rev}:{path} failed")
    return p.stdout.decode("utf-8")


def main(argv):
    if len(argv) < 2 or argv[1] not in ("trees", "git"):
        print(__doc__)
        return 2
    errs, notes = [], []
    if argv[1] == "trees":
        if len(argv) != 7:
            print(__doc__)
            return 2
        orig, new, tup = argv[2], argv[3], tuple(argv[4:7])
        a, b = walk(orig), walk(new)
        for rel in sorted(set(a) | set(b)):
            if rel in (r for r, _ in LISTS):
                continue
            if a.get(rel) != b.get(rel):
                errs.append(f"{rel}: differs (added, removed or changed)")
        for rel, name in LISTS:
            if a.get(rel, ("", None))[0] != "file" or b.get(rel, ("", None))[0] != "file":
                errs.append(f"{rel}: missing or not a regular file")
                continue
            check_pair(rel, name, a[rel][1].decode("utf-8"), b[rel][1].decode("utf-8"), tup, errs)
    else:
        if len(argv) != 8:
            print(__doc__)
            return 2
        repo, base, new, tup = argv[2], argv[3], argv[4], tuple(argv[5:8])
        p = subprocess.run(["git", "-C", repo, "diff", "--name-only", "--no-renames", base, new],
                           capture_output=True, text=True)
        if p.returncode:
            raise SystemExit("git diff failed")
        for rel in [x for x in p.stdout.splitlines() if x]:
            if rel in (r for r, _ in LISTS):
                continue
            if NON_PRODUCT_GIT.match(rel):
                notes.append(rel)
            else:
                errs.append(f"{rel}: may be built into the binary or take part in a release; refused "
                            "(only the measured lists may change)")
        for rel, name in LISTS:
            check_pair(rel, name, git_show(repo, base, rel), git_show(repo, new, rel), tup, errs)
        for n in notes:
            print(f"note: also changed (not built into the binary, for the audit): {n}")
    for e in errs:
        print("ERROR " + e)
    print("measure change: " + ("minimal" if not errs else f"{len(errs)} problem(s)"))
    return 1 if errs else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
