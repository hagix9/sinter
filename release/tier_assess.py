#!/usr/bin/env python3
"""Tier F / Tier R / Tier P assessment of a release (RELEASE.md step 2, T-1 to T-5).

docs/design/v1.15.0-release-and-acceptance.md §1.1. The tool collects the
facts the tier depends on and applies the approved rules; the independent
review checks the result and the Owner approves the tier. It never chooses
Tier P by itself: the result is P only when P is requested and every condition
holds; otherwise it is F (never a silent downgrade of the acceptance).

Facts:
  - the diff of SOURCE_CANDIDATE against the last release tag (git), with
    every changed path matched against the OS-related code areas of T-1;
  - the release kind from the two Cargo.toml versions (a minor or major
    release is always Tier F);
  - the ABI of the frozen executable (DT_NEEDED, highest GLIBC_ and OPENSSL_
    version needs, read from the ELF file itself) compared with the reference
    Tier F manifest's `abi`;
  - every crate whose Cargo.lock version changed (listed for the review), and
    every statically linked SSH, crypto or compression crate or other *-sys
    crate among them, each needing an answer whether it is reached at run
    time (an unanswered or "unknown" answer counts as reached);
  - the reference Tier F GO manifest (schema /2, full scope): SHA-256, version,
    finished_at; the days and the releases published since (T-5);
  - the answers file: each T-1 trigger that needs a human answer (yes/no with
    evidence), the T-3 targets, and the first available newer generation.

v1.17.0 adds Tier R (acceptance_scope "representative", RELEASE.md
§Acceptance tier): all eight targets, Rocky Linux and Ubuntu full, AlmaLinux
and RHEL at the pinned compatibility profile. Tier R results when R (or P)
is requested, P is not possible, and no full 8-OS trigger (acceptance-model.md
§6.3) applies:
  - the impact selection of the same diff (release/acceptance_impact.py
    --json, --impact) is recorded and maps every changed path (no "unknown"
    area); its full-scope reasons are listed for the answer below;
  - each answer in full8_triggers (major_shared_core_change,
    representative_compat_difference, arch_specific_defect,
    audit_requests_full) and triggers.os_or_image_change is "no" with
    evidence (anything else counts as yes);
  - the last full 8-OS (Tier F) GO manifest is given (--full8-manifest) and
    fewer than three minor or major releases, this one included, were
    published after it (tags vX.Y.0): at least every third minor release is
    Tier F.
Otherwise the result is Tier F. The tool never lowers a tier: Tier R is never
the result of an F request.

v1.23.0 (Owner ruling 2026-12-25): the standard Tier F targets are Rocky Linux
9/10 and Ubuntu 24.04/26.04, every check. AlmaLinux and RHEL stay supported and
are added by additional_targets {"labels": [...], "evidence": "..."}. All eight
are required when an OS question (os_or_image_change,
representative_compat_difference) is not answered "no" with evidence and no
additional target is named for it, when audit_requests_full is not answered
"no" with evidence, or when Tier R was requested and a full 8-OS trigger
refused it. The record names the supported targets left out
(not_required_targets).

Usage:
  tier_assess.py --repo DIR --last-tag vX.Y.Z --source-candidate SHA
                 --executable sinter --answers ANSWERS.json
                 [--reference-manifest REF.json --releases-since X.Y.Z,...]
                 [--impact IMPACT.json] [--full8-manifest F.json]
                 --run-date YYYY-MM-DD --request F|R|P --out DIR

Writes DIR/TIER_ASSESSMENT.json and DIR/TIER_ASSESSMENT.md. Exit 0 with the
tier printed; 2 on a usage or input error (nothing is assumed).
Standard library only (plus git).
"""
import argparse
import datetime
import hashlib
import json
import os
import re
import struct
import subprocess
import sys

LABELS = ["ubuntu2404", "ubuntu2604", "rocky9", "rocky10", "rhel9", "rhel10", "alma9", "alma10"]
NEWER = ["ubuntu2604", "rocky10", "rhel10", "alma10"]
FULL_REQUIRED = ["ubuntu2404", "ubuntu2604", "rocky9", "rocky10"]   # Tier F from v1.23.0
MAX_DAYS = 60
MAX_RELEASES = 2

# T-1: code whose change makes a release Tier F. Fail closed: every change
# to the shipped code (src/, the embedded plugins, the build script and cargo
# configuration) counts as OS-related unless the path is listed in
# NON_OS_CODE. A match cannot be answered away. NON_OS_CODE starts empty: a
# path is added only by a reviewed change that shows the module never takes
# part in platform detection, package or service handling or their parsing,
# SSH and its algorithm lists, sudo, or the assembly of target commands or
# scripts.
OS_CODE = [
    r"^src/",
    r"^plugins/",
    r"^build\.rs$",
    r"^\.cargo/",
]
NON_OS_CODE = []
# T-1: the supported OS or image set.
PLATFORM_DOCS = [r"^README\.md$", r"^docs-site/src/content/docs/[a-z]+/compatibility/platforms\.md$"]
# Statically linked SSH, crypto and compression crates.
STATIC_CRATES = {
    "ssh2", "libssh2-sys", "openssl", "openssl-sys", "openssl-src", "libz-sys", "zlib-rs",
    "flate2", "miniz_oxide", "age", "age-core", "aes", "aes-gcm", "chacha20", "chacha20poly1305",
    "curve25519-dalek", "x25519-dalek", "ed25519-dalek", "sha2", "hmac", "hkdf", "rsa",
    "ring", "rustls", "scrypt", "bcrypt-pbkdf", "zeroize",
}
ANSWERED_TRIGGERS = ("os_or_image_change",)
# Tier R: acceptance-model.md §6.3 full 8-OS triggers a human answers with
# evidence (an unanswered trigger counts as yes). os_or_image_change (above)
# also counts: a supported-OS list change or a new point release adopted.
FULL8_TRIGGERS = ("major_shared_core_change", "representative_compat_difference",
                  "arch_specific_defect", "audit_requests_full")
FULL8_MAX_MINORS = 3
REPRESENTATIVE_LEVELS = {"ubuntu2404": "full", "ubuntu2604": "full", "rocky9": "full", "rocky10": "full",
                         "rhel9": "compat-rhel", "rhel10": "compat-rhel", "alma9": "compat-alma", "alma10": "compat-alma"}


class Bad(Exception):
    pass


def git(repo, *args):
    p = subprocess.run(["git", "-C", repo, *args], capture_output=True, text=True,
                       env={"PATH": "/usr/bin:/bin:/usr/local/bin", "LC_ALL": "C", "GIT_OPTIONAL_LOCKS": "0"})
    if p.returncode != 0:
        raise Bad(f"git {' '.join(args)} failed")
    return p.stdout


def cargo_version(text):
    m = re.search(r'(?m)^\[package\][^\[]*?^version = "(\d+)\.(\d+)\.(\d+)"', text)
    if not m:
        raise Bad("Cargo.toml has no package version")
    return tuple(int(x) for x in m.groups())


def package_name(text):
    m = re.search(r'(?m)^\[package\][^\[]*?^name = "([^"]+)"', text)
    if not m:
        raise Bad("Cargo.toml has no package name")
    return m.group(1)


def lock_versions(text):
    """name -> sorted list of versions in a Cargo.lock."""
    out = {}
    for block in text.split("[[package]]")[1:]:
        n = re.search(r'(?m)^name = "([^"]+)"', block)
        v = re.search(r'(?m)^version = "([^"]+)"', block)
        if n and v:
            out.setdefault(n.group(1), []).append(v.group(1))
    return {k: sorted(v) for k, v in out.items()}


def vtuple(s):
    return tuple(int(x) for x in re.findall(r"\d+", s))


def elf_abi(path):
    """elf_abi_bytes of the file at `path`."""
    with open(path, "rb") as f:
        return elf_abi_bytes(f.read())


def elf_abi_bytes(data):
    try:
        return _elf_abi_bytes(data)
    except (struct.error, IndexError, ValueError) as e:
        raise Bad(f"the ELF file is not readable ({type(e).__name__})")


def _elf_abi_bytes(data):
    """DT_NEEDED and the highest GLIBC_/OPENSSL_ version needs of an ELF64
    little-endian executable, read from its section headers. Raises Bad on
    anything it cannot read (fail closed)."""
    if len(data) < 64:
        raise Bad("the executable is not a 64-bit little-endian ELF file")
    if data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        raise Bad("the executable is not a 64-bit little-endian ELF file")
    shoff, = struct.unpack_from("<Q", data, 0x28)
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", data, 0x3A)
    if shentsize != 64 or shnum == 0 or shoff + shnum * 64 > len(data):
        raise Bad("the ELF section headers are not readable")
    secs = []
    for i in range(shnum):
        name, typ, flags, addr, off, size, link, info, align, entsize = struct.unpack_from(
            "<IIQQQQIIQQ", data, shoff + i * 64)
        if off + size > len(data) and typ != 8:  # SHT_NOBITS has no file bytes
            raise Bad("an ELF section lies outside the file")
        secs.append((name, typ, off, size, link, info))

    def cstr(sec, off):
        base, size = secs[sec][2], secs[sec][3]
        if off >= size:
            raise Bad("an ELF string offset is outside its table")
        end = data.index(b"\0", base + off, base + size)
        return data[base + off:end].decode("ascii", "strict")

    needed, versions = [], []
    for name, typ, off, size, link, info in secs:
        if typ == 6:  # SHT_DYNAMIC
            for j in range(0, size, 16):
                tag, val = struct.unpack_from("<qQ", data, off + j)
                if tag == 0:
                    break
                if tag == 1:  # DT_NEEDED
                    needed.append(cstr(link, val))
        elif typ == 0x6FFFFFFE:  # SHT_GNU_verneed
            pos, n = off, info
            for _ in range(n):
                vn_version, vn_cnt, vn_file, vn_aux, vn_next = struct.unpack_from("<HHIII", data, pos)
                apos = pos + vn_aux
                for _ in range(vn_cnt):
                    vna_hash, vna_flags, vna_other, vna_name, vna_next = struct.unpack_from("<IHHII", data, apos)
                    versions.append(cstr(link, vna_name))
                    if vna_next == 0:
                        break
                    apos += vna_next
                if vn_next == 0:
                    break
                pos += vn_next
    if not needed:
        raise Bad("the executable has no DT_NEEDED entry (not a dynamically linked executable?)")

    def top(prefix):
        # OpenSSL 1.1 spells its versions OPENSSL_1_1_0[a-z]; normalise to dots
        norm = [prefix + v[len(prefix):].replace("_", ".") for v in versions if v.startswith(prefix)]
        vs = [v for v in norm if re.fullmatch(re.escape(prefix) + r"\d+(\.\d+)*[a-z]?", v)]
        return max(vs, key=vtuple) if vs else None
    return {"dt_needed": sorted(set(needed)), "max_glibc": top("GLIBC_") or "none",
            "max_openssl": top("OPENSSL_") or "none"}


def decide(facts, answers, request):
    """The tier and the reasons (T-1, T-2, T-3, T-5). Tier P only when
    requested and nothing requires F."""
    reasons = []
    if facts["release_kind"] in ("minor", "major"):
        reasons.append(f"T-1: a {facts['release_kind']} release")
    if facts["os_code_paths"]:
        reasons.append("T-1: OS-related code changed: " + ", ".join(facts["os_code_paths"]))
    for t in ANSWERED_TRIGGERS:
        a = (answers.get("triggers") or {}).get(t) or {}
        if a.get("answer") != "no" or not a.get("evidence"):
            reasons.append(f"T-1: {t} is not answered no with evidence")
    if facts["platform_doc_paths"]:
        reasons.append("T-1: the supported platform documentation changed: " + ", ".join(facts["platform_doc_paths"]))
    if facts["abi"] is None or facts["reference_abi"] is None:
        reasons.append("T-1: no ABI comparison with a reference Tier F manifest")
    elif facts["abi"] != facts["reference_abi"]:
        reasons.append("T-1: the ABI differs from the reference Tier F artifact")
    reach = answers.get("static_dependencies") or {}
    for name in facts["static_changes"]:
        a = reach.get(name) or {}
        if a.get("reached") != "no" or not a.get("evidence"):
            reasons.append(f"T-1: static dependency {name} changed and is (or may be) reached at run time")
    ref = facts["reference"]
    if ref is None:
        reasons.append("T-5: no reference Tier F GO manifest")
    else:
        if ref["days"] is None or ref["days"] < 0 or ref["days"] > MAX_DAYS:
            reasons.append(f"T-1/T-5: more than {MAX_DAYS} days since the reference Tier F GO (or not after it)")
        if len(facts["releases_since"]) > MAX_RELEASES:
            reasons.append(f"T-1/T-5: more than {MAX_RELEASES} releases since the reference Tier F GO")
    if request != "P":
        reasons.append("Tier P not requested")
    full8 = full8_reasons(facts, answers)
    if request == "P" and not reasons:
        tier = "P"
    elif request in ("R", "P") and not full8:
        tier = "R"
    else:
        tier = "F"
    if tier == "R" or (tier == "F" and request == "R"):
        targets = list(LABELS)
    elif tier == "F":
        targets = full_targets(answers)
    else:
        newer = answers.get("first_available_newer")
        if newer not in NEWER:
            raise Bad("answers.first_available_newer must be one of " + ", ".join(NEWER))
        t3 = answers.get("t3_targets") or []
        if not all(x in LABELS for x in t3):
            raise Bad("answers.t3_targets names an unknown target")
        want = {"ubuntu2404", "rocky9", newer, *t3}
        targets = [x for x in LABELS if x in want]
    return tier, reasons, targets, full8


def full_targets(answers):
    """The Tier F targets (Owner ruling 2026-12-25): the standard four plus the
    named additional targets; all eight when a question is open (fail closed)."""
    def no(group, name):
        x = (answers.get(group) or {}).get(name) or {}
        return x.get("answer") == "no" and bool(x.get("evidence"))
    add = answers.get("additional_targets") or {}
    labels = add.get("labels") or []
    if not isinstance(labels, list) or not all(x in LABELS for x in labels):
        raise Bad("answers.additional_targets names an unknown target")
    if labels and not add.get("evidence"):
        raise Bad("answers.additional_targets needs evidence (which change needs these targets)")
    os_open = not (no("triggers", "os_or_image_change") and no("full8_triggers", "representative_compat_difference"))
    if not no("full8_triggers", "audit_requests_full") or (os_open and not set(labels) - set(FULL_REQUIRED)):
        return list(LABELS)
    return [x for x in LABELS if x in FULL_REQUIRED or x in labels]


def full8_reasons(facts, answers):
    """Why Tier R is not enough (acceptance-model.md §6.3); empty = Tier R."""
    out = []
    imp = facts.get("impact")
    if imp is None:
        out.append("impact selection (release/acceptance_impact.py --json) not recorded")
    elif "unknown" in imp["areas"]:
        out.append("impact: unmapped changed path(s) (area unknown)")
    a = answers.get("full8_triggers") or {}
    for t in FULL8_TRIGGERS:
        x = a.get(t) or {}
        if x.get("answer") != "no" or not x.get("evidence"):
            out.append(f"full 8-OS trigger {t} is not answered no with evidence")
    x = (answers.get("triggers") or {}).get("os_or_image_change") or {}
    if x.get("answer") != "no" or not x.get("evidence"):
        out.append("full 8-OS trigger os_or_image_change (supported OS list or point release) is not answered no with evidence")
    f8 = facts.get("full8")
    if f8 is None:
        out.append("no full 8-OS (Tier F) GO manifest given")
    elif len(f8["minors_since"]) >= FULL8_MAX_MINORS:
        out.append(f"{len(f8['minors_since'])} minor or major releases since the last full 8-OS release "
                   f"{f8['version']} (at least every third minor release is Tier F)")
    return out


def minors_since(repo, base, new_v, kind):
    """X.Y.0 releases (tags) after `base` and before the candidate, plus the
    candidate when it is a minor or major release."""
    tags = git(repo, "tag", "--list", "v*").split()
    found = set()
    for t in tags:
        m = re.fullmatch(r"v(\d+)\.(\d+)\.(\d+)", t)
        if m:
            v = tuple(int(x) for x in m.groups())
            if v[2] == 0 and base < v < new_v:
                found.add(v)
    # Missing local tags must not lower the count (re-audit M-A): every
    # minor number between the base and the candidate counts as released,
    # and a major-version gap counts as at least the Tier F interval.
    if base[0] == new_v[0]:
        for minor in range(base[1] + 1, new_v[1]):
            found.add((base[0], minor, 0))
    else:
        found.update((new_v[0], -1 - i, 0) for i in range(FULL8_MAX_MINORS))
    out = [".".join(map(str, v)) if v[1] >= 0 else f"{v[0]}.x.0(major gap)" for v in sorted(found)]
    if kind in ("minor", "major"):
        out.append(".".join(map(str, new_v)))
    return out


def is_ancestor(repo, a, b):
    """True when commit `a` is `b` or an ancestor of it."""
    p = subprocess.run(["git", "-C", repo, "merge-base", "--is-ancestor", a, b], capture_output=True,
                       env={"PATH": "/usr/bin:/bin:/usr/local/bin", "LC_ALL": "C", "GIT_OPTIONAL_LOCKS": "0"})
    if p.returncode not in (0, 1):
        raise Bad(f"git merge-base failed for {a[:12]}")
    return p.returncode == 0


def main(argv):
    ap = argparse.ArgumentParser(description="Tier F / Tier P assessment (T-1 to T-5).")
    ap.add_argument("--repo", required=True)
    ap.add_argument("--last-tag", required=True)
    ap.add_argument("--source-candidate", required=True)
    ap.add_argument("--executable", required=True)
    ap.add_argument("--answers", required=True)
    ap.add_argument("--reference-manifest")
    ap.add_argument("--releases-since", default="")
    ap.add_argument("--run-date", required=True)
    ap.add_argument("--impact")
    ap.add_argument("--full8-manifest")
    ap.add_argument("--request", required=True, choices=["F", "R", "P"])
    ap.add_argument("--out", required=True)
    a = ap.parse_args(argv)
    try:
        if not re.fullmatch(r"v\d+\.\d+\.\d+", a.last_tag) or not re.fullmatch(r"[0-9a-f]{40}", a.source_candidate):
            raise Bad("--last-tag must be vX.Y.Z and --source-candidate a full commit id")
        run_date = datetime.date.fromisoformat(a.run_date)
        answers = json.load(open(a.answers, encoding="utf-8"))
        if not isinstance(answers, dict) or answers.get("schema") != "sinter-tier-answers/1":
            raise Bad("--answers is not a sinter-tier-answers/1 document")
        tag_commit = git(a.repo, "rev-parse", a.last_tag + "^{commit}").strip()
        old_v = cargo_version(git(a.repo, "show", f"{tag_commit}:Cargo.toml"))
        new_v = cargo_version(git(a.repo, "show", f"{a.source_candidate}:Cargo.toml"))
        if new_v <= old_v:
            kind = "same"
        elif new_v[0] != old_v[0]:
            kind = "major"
        elif new_v[1] != old_v[1]:
            kind = "minor"
        else:
            kind = "patch"
        paths = [p for p in git(a.repo, "diff", "--name-only", tag_commit, a.source_candidate).splitlines() if p]
        os_paths = [p for p in paths if any(re.search(rx, p) for rx in OS_CODE)
                    and not any(re.search(rx, p) for rx in NON_OS_CODE)]
        doc_paths = [p for p in paths if any(re.search(rx, p) for rx in PLATFORM_DOCS)]
        old_lock = lock_versions(git(a.repo, "show", f"{tag_commit}:Cargo.lock"))
        new_lock = lock_versions(git(a.repo, "show", f"{a.source_candidate}:Cargo.lock"))
        root = package_name(git(a.repo, "show", f"{a.source_candidate}:Cargo.toml"))
        changed_crates = sorted(n for n in set(old_lock) | set(new_lock)
                                if n != root and old_lock.get(n) != new_lock.get(n))
        # T-1 names statically linked SSH, crypto and compression crates; any
        # other *-sys crate (native code) also needs a reachability answer.
        static_changes = [n for n in changed_crates if n in STATIC_CRATES or n.endswith("-sys")]
        abi = elf_abi(a.executable)
        ref = None
        ref_abi = None
        if a.reference_manifest:
            raw = open(a.reference_manifest, "rb").read()
            doc = json.loads(raw.decode("utf-8"))
            if (doc.get("schema") != "sinter-acceptance-manifest/2"
                    or doc.get("acceptance_scope") not in ("full", "representative") or doc.get("verdict") != "GO"):
                raise Bad("--reference-manifest is not a full- or representative-scope /2 GO manifest")
            fin = doc["run"]["finished_at"]
            fin_date = datetime.date.fromisoformat(fin[:10])
            ref = {"version": doc["candidate"]["version"], "manifest_sha256": hashlib.sha256(raw).hexdigest(),
                   "finished_at": fin, "days": (run_date - fin_date).days}
            ref_abi = doc.get("abi")
        since = [x for x in a.releases_since.split(",") if x]
        if not all(re.fullmatch(r"\d+\.\d+\.\d+", x) for x in since):
            raise Bad("--releases-since must list X.Y.Z versions")
        impact = None
        if a.impact:
            idoc = json.load(open(a.impact, encoding="utf-8"))
            if not isinstance(idoc, dict) or idoc.get("schema") != "sinter-acceptance-impact-selection/1":
                raise Bad("--impact is not a sinter-acceptance-impact-selection/1 document")
            if sorted(idoc.get("changed_paths") or []) != sorted(paths):
                raise Bad("--impact was not made for this diff (changed_paths differ from last tag..source candidate)")
            if not isinstance(idoc.get("areas"), list) or not isinstance(idoc.get("reasons"), list):
                raise Bad("--impact has no areas/reasons")
            impact = {"sha256": hashlib.sha256(open(a.impact, "rb").read()).hexdigest(),
                      "full_scope": bool(idoc.get("full_scope")), "areas": idoc["areas"], "reasons": idoc["reasons"]}
        full8 = None
        if a.full8_manifest:
            raw8 = open(a.full8_manifest, "rb").read()
            d8 = json.loads(raw8.decode("utf-8"))
            if d8.get("schema") != "sinter-acceptance-manifest/2" or d8.get("acceptance_scope") != "full" or d8.get("verdict") != "GO":
                raise Bad("--full8-manifest is not a full-scope (8-OS) /2 GO manifest")
            if set(d8.get("required_targets", LABELS)) != set(LABELS):
                raise Bad("--full8-manifest did not run all eight targets")
            v8 = d8["candidate"]["version"]
            if not re.fullmatch(r"\d+\.\d+\.\d+", v8):
                raise Bad("--full8-manifest has no X.Y.Z version")
            v8t = tuple(int(x) for x in v8.split("."))
            # The manifest must belong to a real, earlier release (re-audit
            # M-A): released no later than the last tag, its tag present, its
            # source commit inside that tag's history and the tag inside the
            # last tag's history. Anything else is refused, not trusted.
            c8 = d8.get("candidate") or {}
            if v8t > old_v:
                raise Bad("--full8-manifest is for a version after the last tag (not a released full 8-OS run)")
            if c8.get("tag") != "v" + v8 or not re.fullmatch(r"[0-9a-f]{40}", str(c8.get("source_commit") or "")):
                raise Bad("--full8-manifest does not name its release tag and full source commit")
            try:
                tag8 = git(a.repo, "rev-parse", f"v{v8}^{{commit}}").strip()
            except Bad:
                raise Bad(f"--full8-manifest release tag v{v8} does not exist in --repo")
            if not (is_ancestor(a.repo, c8["source_commit"], tag8) and is_ancestor(a.repo, tag8, tag_commit)):
                raise Bad("--full8-manifest source commit / release tag is not in the history of the last tag")
            full8 = {"version": v8, "manifest_sha256": hashlib.sha256(raw8).hexdigest(),
                     "minors_since": minors_since(a.repo, v8t, new_v, kind)}
        facts = {
            "impact": impact, "full8": full8,
            "last_tag": a.last_tag, "tag_commit": tag_commit, "source_candidate": a.source_candidate,
            "old_version": ".".join(map(str, old_v)), "new_version": ".".join(map(str, new_v)),
            "release_kind": kind, "changed_paths": len(paths), "os_code_paths": os_paths,
            "platform_doc_paths": doc_paths, "changed_crates": changed_crates,
            "static_changes": static_changes, "abi": abi,
            "reference_abi": ref_abi, "reference": ref, "releases_since": since,
            "executable_sha256": hashlib.sha256(open(a.executable, "rb").read()).hexdigest(),
        }
        if kind == "same":
            raise Bad("the source candidate does not raise the version")
        tier, reasons, targets, full8_why = decide(facts, answers, a.request)
    except (Bad, OSError, ValueError, KeyError, TypeError, AttributeError) as e:
        print(f"tier_assess: {e}", file=sys.stderr)
        return 2
    scope = {"P": "patch", "R": "representative", "F": "full"}[tier]
    levels = {t: (REPRESENTATIVE_LEVELS[t] if tier == "R" else "full") for t in targets}
    # reasons_for_tier_f keeps its v1.15.0 meaning for P and F results (why the
    # release is not Tier P); for a Tier R result it is empty.
    # recorded_at (v1.22.0, V117-L21): when this record was made; release/tier_order.py refuses a build
    # start or an approval set whose tier record is later than the builder start (RELEASE.md step 2)
    recorded_at = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    result = {"schema": "sinter-tier-assessment/1", "requested": a.request, "tier": tier, "recorded_at": recorded_at,
              "acceptance_scope": scope, "required_targets": targets, "target_levels": levels,
              "not_required_targets": [x for x in LABELS if x not in targets],
              "reasons_for_tier_f": [] if tier in ("P", "R") else reasons + [r for r in full8_why if r not in reasons],
              "reasons_against_tier_p": [] if tier == "P" else reasons,
              "full8_reasons": full8_why, "facts": facts, "answers": answers}
    os.makedirs(a.out, exist_ok=True)
    with open(os.path.join(a.out, "TIER_ASSESSMENT.json"), "x", encoding="utf-8") as f:
        json.dump(result, f, indent=2, sort_keys=True)
        f.write("\n")
    md = [f"# Tier assessment: {facts['old_version']} -> {facts['new_version']}", "",
          f"- Requested: Tier {a.request}; result: **Tier {tier}** (scope {result['acceptance_scope']})",
          f"- Recorded at: {recorded_at} (UTC; the builder may start only after the Owner approved this record)",
          f"- Required targets: {', '.join(targets)}",
          f"- Supported, not required, NOT-RUN: {', '.join(x for x in LABELS if x not in targets) or 'none'}",
          f"- Target levels: {json.dumps(levels, sort_keys=True)}",
          f"- Impact selection: {json.dumps(facts['impact'], sort_keys=True) if facts['impact'] else 'not recorded'}",
          f"- Last full 8-OS release: {json.dumps(facts['full8'], sort_keys=True) if facts['full8'] else 'not given'}",
          f"- Diff {a.last_tag}..{a.source_candidate[:12]}: {len(paths)} paths; release kind {kind}",
          f"- ABI: {json.dumps(abi, sort_keys=True)}; reference: {json.dumps(ref_abi, sort_keys=True)}",
          f"- Reference Tier F: {json.dumps(ref, sort_keys=True)}; releases since: {since or 'none'}",
          f"- Crates changed in Cargo.lock: {changed_crates or 'none'}",
          f"- Static SSH/crypto/compression (and *-sys) crates changed: {static_changes or 'none'}", "",
          "## Reasons the release is not Tier P", ""]
    md += [f"- {r}" for r in reasons] or ["- none"]
    md += ["", "## Full 8-OS (Tier F) triggers (acceptance-model.md §6.3)", ""]
    md += [f"- {r}" for r in full8_why] or ["- none"]
    md += ["", "Needs the independent review and the Owner's approval of the tier (T-4)."]
    with open(os.path.join(a.out, "TIER_ASSESSMENT.md"), "x", encoding="utf-8") as f:
        f.write("\n".join(md) + "\n")
    print(f"tier {tier}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
