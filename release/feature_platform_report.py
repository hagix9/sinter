#!/usr/bin/env python3
"""Measured-environment allow-lists against the released architecture (v1.19.0 V19-REL-13).

Some features run only on the environments listed in a code allow-list or a
plugin OS profile. This report reads those lists from the source tree and
shows, for every supported platform of the README table whose architecture is
the released one, whether each feature is usable there:

    COLLECT_MEASURED   src/collect.rs    encrypted collection (discover --secrets preview|encrypt)
    FENCE_MEASURED_OS  src/accounts.rs   password_locked / password_aging expiry fence
    RPM_FORM_MEASURED  src/discover.rs   discover's Red Hat family manual-package query
    arch lists         plugins/first-party/profiles/*.toml   first-party plugin OS profiles

A feature whose allow-list holds no entry of the released architecture is
flagged (`FLAG no-released-arch`): on the released artifact it is refused on
every supported OS. Compare the report with the design and the Owner's
decisions before the RC (RELEASE.md, Steps 1-2); a flag is not by itself a
defect when the limitation is decided and documented.

    python3 -I release/feature_platform_report.py [--repo DIR] [--arch linux-x86_64] [--json] [--strict]

It reads files only; it changes nothing and contacts nothing.
Exit codes: 0 report written (also with flags, unless --strict); 1 --strict
and at least one flag; 2 an input is missing or cannot be read as expected
(fail closed: a list that cannot be parsed is never reported as empty).
"""
import argparse
import json
import os
import re
import sys

RUST_LISTS = (
    # (feature label, file, constant, os families it applies to (None = all))
    ("encrypted collection (discover --secrets)", "src/collect.rs", "COLLECT_MEASURED", None),
    ("password_locked / password_aging expiry fence", "src/accounts.rs", "FENCE_MEASURED_OS", None),
    ("discover manual packages (Red Hat family rpm query)", "src/discover.rs", "RPM_FORM_MEASURED", "redhat"),
)
PROFILE_DIR = "plugins/first-party/profiles"

# README platform names -> (os-release ID, family). The version follows the name.
PLATFORM_IDS = (
    ("Ubuntu", "ubuntu", "debian"),
    ("Rocky Linux", "rocky", "redhat"),
    ("RHEL", "rhel", "redhat"),
    ("AlmaLinux", "almalinux", "redhat"),
    ("Oracle Linux", "ol", "redhat"),
)
ARCH_ALIASES = {"amd64": "x86_64", "x86_64": "x86_64", "arm64": "aarch64", "aarch64": "aarch64"}


class Stop(Exception):
    """An input that cannot be read as expected (exit 2)."""


def read(repo, rel):
    path = os.path.join(repo, rel)
    try:
        with open(path, encoding="utf-8") as f:
            return f.read()
    except OSError as e:
        raise Stop(f"{rel}: cannot read ({e.strerror})")


_TUPLE = re.compile(r'\(\s*"([^"\\]*)"\s*,\s*"([^"\\]*)"\s*,\s*"([^"\\]*)"\s*\)')


def rust_list(text, name, rel):
    """The (id, major, arch) tuples of `const NAME: &[(&str, &str, &str)] = &[...];`."""
    m = re.findall(r"(?m)^\s*pub(?:\([a-z]+\))?\s+const\s+" + re.escape(name)
                   + r"\s*:\s*&\[\(&str,\s*&str,\s*&str\)\]\s*=\s*&\[(.*?)\];", text, re.S)
    if len(m) != 1:
        raise Stop(f"{rel}: expected exactly one definition of {name}, found {len(m)}")
    body = m[0]
    # Every non-blank, non-comment character must belong to a tuple: an entry
    # in another form must not silently disappear from the report.
    rest = _TUPLE.sub("", re.sub(r"//[^\n]*", "", body))
    if rest.replace(",", "").strip():
        raise Stop(f"{rel}: {name} holds an entry that is not a (\"id\", \"major\", \"arch\") tuple")
    return [tuple(t) for t in _TUPLE.findall(re.sub(r"//[^\n]*", "", body))]


_ARRAY = re.compile(r'^([a-z_]+)\s*=\s*\[([^\]]*)\]\s*(?:#.*)?$')


def profile_file(text, rel):
    """The OS profiles of one plugin profile file: id, version and each [profile.X]'s os_id,
    version_major, optional version_id, arch. Only the keys needed here are read."""
    head, profiles, cur = {}, {}, None
    for n, line in enumerate(text.splitlines(), 1):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        m = re.fullmatch(r"\[profile\.([A-Za-z0-9_-]+)\]", s)
        if m:
            cur = profiles.setdefault(m.group(1), {})
            continue
        if s.startswith("["):
            cur = None  # another table: nothing of it is used
            continue
        if cur is None:
            m = re.fullmatch(r'(id)\s*=\s*"([a-z0-9_]+)"', s)
            if m:
                head["id"] = m.group(2)
            continue
        m = _ARRAY.match(s)
        if m and m.group(1) in ("os_id", "version_major", "version_id", "arch"):
            items = [i.strip() for i in m.group(2).split(",") if i.strip()]
            vals = []
            for i in items:
                if re.fullmatch(r'"[^"\\]*"', i):
                    vals.append(i[1:-1])
                elif re.fullmatch(r"\d+", i):
                    vals.append(int(i))
                else:
                    raise Stop(f"{rel}:{n}: cannot read {m.group(1)}")
            cur[m.group(1)] = vals
    fm = re.search(r"([a-z0-9_]+)-([0-9][0-9.]*)\.profile\.toml$", rel)
    if not fm or head.get("id") != fm.group(1):
        raise Stop(f"{rel}: file name and id do not match")
    if not profiles:
        raise Stop(f"{rel}: no [profile.*] table")
    for pname, p in profiles.items():
        for k in ("os_id", "version_major", "arch"):
            if not p.get(k):
                raise Stop(f"{rel}: profile {pname} has no {k}")
        vm = p["version_major"]
        if len(vm) != 2 or not all(isinstance(v, int) for v in vm) or vm[0] > vm[1]:
            raise Stop(f"{rel}: profile {pname}: version_major must be [lo, hi]")
    return fm.group(1), fm.group(2), profiles


def readme_platforms(text):
    """(name, os_id, family, version, arch, status) rows of README's 'Supported platforms' table."""
    m = re.search(r"(?ms)^## Supported platforms\s*$(.*?)(?=^## )", text)
    if not m:
        raise Stop("README.md: no '## Supported platforms' section")
    rows = []
    for line in m.group(1).splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) < 4 or not line.lstrip().startswith("|") or cells[0] in ("Platform",) or set(cells[0]) <= set("-: "):
            continue
        name, arch, status = cells[0], cells[1], cells[-1]
        for prefix, os_id, fam in PLATFORM_IDS:
            vm = re.fullmatch(re.escape(prefix) + r"(?:\s+(\d+(?:\.\d+)?))?(?:\s+LTS)?", name)
            if vm:
                rows.append((name, os_id, fam, vm.group(1), ARCH_ALIASES.get(arch.lower(), arch.lower()), status))
                break
        else:
            raise Stop(f"README.md: unknown platform row {name!r}")
    if not rows:
        raise Stop("README.md: the Supported platforms table has no rows")
    return rows


def released_arch(value):
    m = re.fullmatch(r"(?:linux-)?([a-z0-9_]+)", value)
    arch = ARCH_ALIASES.get(m.group(1)) if m else None
    if not arch:
        raise Stop(f"--arch {value!r}: expected linux-x86_64 or linux-aarch64")
    return arch


def build(repo, arch_label):
    arch = released_arch(arch_label)
    plats = readme_platforms(read(repo, "README.md"))
    features = []
    for label, rel, const, fam in RUST_LISTS:
        tuples = rust_list(read(repo, rel), const, rel)
        def ok(p, tuples=tuples):
            _, os_id, _, ver, _, _ = p
            major = (ver or "").split(".")[0]
            # An entry with a dot (Ubuntu 24.04) names that release, another one a major version.
            return any(t[0] == os_id and t[1] in (major, ver) and t[2] == arch for t in tuples)
        features.append({"feature": label, "source": f"{rel} {const}",
                         "allow_list": ["%s %s %s" % t for t in tuples],
                         "families": fam, "usable": ok,
                         "released_arch_entries": sum(1 for t in tuples if t[2] == arch)})
    pdir = os.path.join(repo, PROFILE_DIR)
    try:
        names = sorted(f for f in os.listdir(pdir) if f.endswith(".profile.toml"))
    except OSError as e:
        raise Stop(f"{PROFILE_DIR}: cannot list ({e.strerror})")
    if not names:
        raise Stop(f"{PROFILE_DIR}: no profile files")
    for f in names:
        rel = f"{PROFILE_DIR}/{f}"
        pid, pver, profiles = profile_file(read(repo, rel), rel)
        def ok(p, profiles=profiles):
            _, os_id, _, ver, _, _ = p
            if not ver:
                return False
            major = int(ver.split(".")[0])
            for pr in profiles.values():
                if (os_id in pr["os_id"] and pr["version_major"][0] <= major <= pr["version_major"][1]
                        and arch in pr["arch"]
                        and ("version_id" not in pr or ver in pr["version_id"])):
                    return True
            return False
        features.append({"feature": f"plugin {pid} {pver} (OS profiles)", "source": rel,
                         "allow_list": ["%s: %s %s-%s %s" % (k, "/".join(v["os_id"]), v["version_major"][0],
                                                              v["version_major"][1], "/".join(v["arch"]))
                                        for k, v in sorted(profiles.items())],
                         "families": None, "usable": ok,
                         "released_arch_entries": sum(1 for v in profiles.values() if arch in v["arch"])})
    targets = [p for p in plats if p[4] == arch]
    out = {"schema": "sinter-feature-platform-report/1", "released_arch": arch,
           "platforms": [p[0] for p in targets], "features": [], "flags": []}
    for ft in features:
        row = {"feature": ft["feature"], "source": ft["source"], "allow_list": ft["allow_list"],
               "platforms": {}}
        for p in targets:
            if ft["families"] and p[2] != ft["families"]:
                row["platforms"][p[0]] = "n/a"
            else:
                row["platforms"][p[0]] = "usable" if ft["usable"](p) else "refused"
        if ft["released_arch_entries"] == 0:
            row["flag"] = "no-released-arch"
            out["flags"].append(ft["feature"])
        out["features"].append(row)
    return out


def text_report(r):
    lines = [f"released architecture: {r['released_arch']}",
             "supported platforms (README, this architecture): " + ", ".join(r["platforms"]), ""]
    for f in r["features"]:
        lines.append(("FLAG no-released-arch  " if f.get("flag") else "") + f["feature"])
        lines.append(f"  source: {f['source']}")
        lines.append("  allow-list: " + ("; ".join(f["allow_list"]) or "(empty)"))
        for name, state in f["platforms"].items():
            lines.append(f"  {state:8} {name}")
        lines.append("")
    if r["flags"]:
        lines.append(f"{len(r['flags'])} feature(s) have no allow-list entry for {r['released_arch']}: "
                     "refused on every supported OS with the released artifact. Compare with the design "
                     "and the Owner's decisions.")
    else:
        lines.append("no feature without an allow-list entry for the released architecture")
    return "\n".join(lines) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--repo", default=os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    ap.add_argument("--arch", default="linux-x86_64", help="released architecture (default linux-x86_64)")
    ap.add_argument("--json", action="store_true", help="print the report as JSON")
    ap.add_argument("--strict", action="store_true", help="exit 1 when a feature is flagged")
    a = ap.parse_args(argv)
    try:
        r = build(a.repo, a.arch)
    except Stop as e:
        print(f"feature_platform_report: {e}", file=sys.stderr)
        return 2
    sys.stdout.write(json.dumps(r, indent=2, sort_keys=True) + "\n" if a.json else text_report(r))
    return 1 if (a.strict and r["flags"]) else 0


if __name__ == "__main__":
    sys.exit(main())
