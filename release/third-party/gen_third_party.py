#!/usr/bin/env python3
"""Generate or check THIRD-PARTY-LICENSES for the released Sinter executable.

The document covers the third-party code compiled into the executable of the
release tarball (RELEASE.md "Third-party licenses"):

* Rust crates linked into the executable for the target, taken from
  `cargo metadata --locked --offline` (Cargo.lock and the resolved graph): the
  normal dependencies reachable from `sinter`, plus the procedural macros whose
  generated code is compiled in (their own dependencies run only at compile
  time). Build-script dependencies are not compiled into the executable.
* Native C code that the crates' build scripts compile into the executable
  (policy.json "native": the vendored libssh2 and the zlib bundled in libz-sys).
* The Rust standard library, whose notices are the Rust toolchain's own
  COPYRIGHT-library.html, shipped beside this document.

Every license text comes from the crate or library sources pinned by
Cargo.lock (the local Cargo registry, offline) or from this repository; nothing
is fetched from the network. The result is deterministic: no time stamps, no
absolute paths, sorted output.

Fails closed (exit 1) when a crate has no license text for any acceptable
license, a license is not in policy.json "accept", an expression cannot be
parsed, a linked crate builds native code without a policy.json "native" entry,
a policy override is stale, a native file has no SPDX identifier or a license
text is missing, or (--check) the committed document differs from the
generated one.

  gen_third_party.py --check [--repo DIR]   compare with the committed file
  gen_third_party.py --write [--repo DIR]   (re)write the committed file
  options: --target TRIPLE, --metadata FILE (tests), --registry-check
Exit 0 = ok; 1 = check failed or a license problem; 64 = usage.
"""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys

DOC = "release/third-party/THIRD-PARTY-LICENSES"
STD_HTML = "release/third-party/THIRD-PARTY-LICENSES-rust-std.html"
POLICY = "release/third-party/policy.json"
BUILDER_PREPARE = "release/local-gate/vm/builder-prepare.sh"
NAME_RE = re.compile(r"^(licen[cs]e|copying|copyright|notice|unlicense)", re.I)


class LicenseError(Exception):
    pass


def sha256(b):
    return hashlib.sha256(b).hexdigest()


def read(path):
    with open(path, "rb") as f:
        return f.read()


def strip_address(author):
    """An authors entry without e-mail addresses (also malformed or bare ones)."""
    name = re.sub(r"\S+@\S+", "", re.sub(r"\s*<[^>]*>?", "", author)).strip(" ,;")
    return name or "(address only)"


def text_of(b, what):
    try:
        t = b.decode("utf-8")
    except UnicodeDecodeError:
        raise LicenseError("%s is not UTF-8" % what)
    t = t.replace("\r\n", "\n").replace("\r", "\n")
    return "\n".join(line.rstrip() for line in t.split("\n")).strip("\n") + "\n"


def classify(t):
    """The license ids whose full text t holds (content, not the file name). #87 L-01: a file
    that only names or points to a license (`licensed under the Apache License, Version 2.0`,
    a link to another file) is not a license text: each id needs its grant and its conditions
    or disclaimer."""
    ids = set()
    low = " ".join(t.lower().split())
    if ("permission is hereby granted, free of charge" in low
            and "the above copyright notice and this permission notice shall be included" in low
            and 'the software is provided "as is"' in low):
        ids.add("MIT")
    if ("apache license" in low and "version 2.0" in low
            and "terms and conditions for use, reproduction, and distribution" in low
            and "end of terms and conditions" in low):
        ids.add("Apache-2.0")
        if "llvm exceptions to the apache 2.0 license" in low:
            ids.add("Apache-2.0 WITH LLVM-exception")
    if "redistribution and use in source and binary forms" in low and '"as is"' in low:
        ids.add("BSD-3-Clause" if "neither the name" in low or "names of its" in low else "BSD-2-Clause")
    if "this is free and unencumbered software" in low:
        ids.add("Unlicense")
    if "unicode license v3" in low and "permission is hereby granted, free of charge" in low:
        ids.add("Unicode-3.0")
    if "this software is provided 'as-is'" in low and "altered source versions" in low:
        ids.add("Zlib")
    return ids


def alternatives(expr):
    """`A OR B` / legacy `A/B`; each alternative is one id or `id WITH exception`."""
    e = expr.strip()
    if not e or "(" in e or ")" in e or " AND " in e:
        raise LicenseError("unsupported license expression %r" % expr)
    alts = [a.strip() for a in re.split(r"\s+OR\s+|/", e)]
    for a in alts:
        if not re.fullmatch(r"[A-Za-z0-9.+-]+( WITH [A-Za-z0-9.+-]+)?", a):
            raise LicenseError("unsupported license term %r in %r" % (a, expr))
    return alts


def cargo_metadata(repo, target, features=()):
    cmd = ["cargo", "metadata", "--locked", "--offline", "--format-version", "1", "--filter-platform", target]
    if features:
        cmd += ["--features", ",".join(features)]
    r = subprocess.run(cmd, cwd=repo, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if r.returncode != 0:
        sys.stderr.write(r.stderr.decode("utf-8", "replace")[-2000:])
        raise LicenseError("cargo metadata --locked --offline failed (rc %d); if the crates are not on this "
                           "machine yet, run `cargo fetch --locked` first" % r.returncode)
    return json.loads(r.stdout)


def distributed(meta):
    """(linked crates, code generators): ids reachable from the root package."""
    pk = {p["id"]: p for p in meta["packages"]}
    nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
    root = meta["resolve"]["root"]
    if root is None:
        raise LicenseError("no root package in cargo metadata")

    def is_pm(i):
        return any("proc-macro" in t["kind"] for t in pk[i]["targets"])

    linked, gens, todo = set(), set(), [root]
    while todo:
        for d in nodes[todo.pop()]["deps"]:
            if not any(k["kind"] is None for k in d["dep_kinds"]):
                continue  # build-script or dev dependency only
            j = d["pkg"]
            if is_pm(j):
                gens.add(j)
            elif j not in linked:
                linked.add(j)
                todo.append(j)
    return pk, nodes, root, linked, gens


def crate_ref(p, repo):
    src = p.get("source") or ""
    if src.startswith("registry+https://github.com/rust-lang/crates.io-index"):
        return "crates.io"
    if not src:
        d = os.path.relpath(os.path.dirname(p["manifest_path"]), repo)
        if d.startswith(".."):
            raise LicenseError("path crate %s outside the repository" % p["name"])
        return "vendored at %s" % d.replace(os.sep, "/")
    raise LicenseError("crate %s has an unsupported source %s" % (p["name"], src))


def lock_checksums(repo):
    out, name, ver = {}, None, None
    for line in read(os.path.join(repo, "Cargo.lock")).decode("utf-8").split("\n"):
        m = re.match(r'^(name|version|checksum) = "(.*)"$', line)
        if not m:
            if line.startswith("[[package]]"):
                name = ver = None
            continue
        k, v = m.groups()
        if k == "name":
            name = v
        elif k == "version":
            ver = v
        elif k == "checksum":
            out[(name, ver)] = v
    return out


class Texts:
    """License texts, de-duplicated by exact content and labelled in order."""

    def __init__(self):
        self.by_hash, self.order = {}, []

    def ref(self, t):
        h = sha256(t.encode("utf-8"))
        if h not in self.by_hash:
            self.by_hash[h] = "T-%03d" % (len(self.order) + 1)
            self.order.append((self.by_hash[h], t))
        return self.by_hash[h]


def crate_section(p, repo, policy, texts, checks, used_over):
    d = os.path.dirname(p["manifest_path"])
    key = "%s %s" % (p["name"], p["version"])
    alts = alternatives(p.get("license") or "")
    files = sorted(f for f in os.listdir(d) if NAME_RE.match(f) and os.path.isfile(os.path.join(d, f)))
    if p.get("license_file"):
        raise LicenseError("%s uses license-file, not supported without review" % key)
    found = {}
    for f in files:
        found[f] = (text_of(read(os.path.join(d, f)), "%s/%s" % (key, f)))
    accept = policy["accept"]
    chosen, used, reason = None, [], None
    for lic in accept:
        if lic not in alts:
            continue
        hit = [f for f in files if lic in classify(found[f])]
        if hit:
            chosen, used = lic, hit
            reason = "first acceptable alternative (policy order) whose text the crate ships"
            break
    over = policy["overrides"].get(key)
    if chosen is None:
        if over is None:
            raise LicenseError("%s (%s): no license text for an acceptable alternative (files: %s)"
                               % (key, p.get("license"), ", ".join(files) or "none"))
        if over["select"] not in alts or over["select"] not in accept:
            raise LicenseError("%s: override selects %s, not an acceptable alternative" % (key, over["select"]))
        used_over.add(key)
        chosen, reason = over["select"], "OVERRIDE (policy.json): " + over["reason"]
    elif over is not None:
        raise LicenseError("%s: stale override, the crate now ships a usable license text" % key)
    extra = [f for f in files if re.match(r"(?i)^(notice|copyright)", f) and f not in used]
    lines = ["%s %s" % (p["name"], p["version"]),
             "  source:   %s%s" % (crate_ref(p, repo), ("" if not checks.get((p["name"], p["version"]))
                                                     else ", Cargo.lock checksum sha256 " + checks[(p["name"], p["version"])])),
             "  declared: %s" % p.get("license"),
             "  selected: %s (%s)" % (chosen, reason)]
    if p.get("authors"):
        # names only: the addresses are not part of any notice the licenses require
        lines.append("  authors (Cargo.toml): %s" % "; ".join(strip_address(a) for a in p["authors"]))
    if p.get("repository"):
        lines.append("  repository: %s" % p["repository"])
    refs = []
    for f in used + extra:
        refs.append("%s = [%s]" % (f, texts.ref(found[f])))
    if over is not None and chosen == over["select"]:
        # #87 L-01: the crate's own license-named files that are no license text (a notice that
        # names or points to the licenses) are reproduced too
        for f in files:
            if f not in used + extra:
                refs.append("%s (notice) = [%s]" % (f, texts.ref(found[f])))
    if over is not None and chosen == over["select"] and over.get("package_texts"):
        # #87 L-01: license texts the crate package ships outside its top directory, pinned by SHA-256
        if over.get("text") or over.get("copyright"):
            raise LicenseError("%s: override has package texts and an upstream text or notice" % key)
        for t in over["package_texts"]:
            if t["path"].startswith("/") or ".." in t["path"].split("/"):
                raise LicenseError("%s: package text path %r is not inside the package" % (key, t["path"]))
            data = read(os.path.join(d, t["path"]))
            if sha256(data) != t["sha256"]:
                raise LicenseError("%s: %s does not have the SHA-256 policy.json pins" % (key, t["path"]))
            pt = text_of(data, "%s/%s" % (key, t["path"]))
            if chosen not in classify(pt):
                raise LicenseError("%s: %s is not a %s text" % (key, t["path"], chosen))
            refs.append("%s = [%s]" % (t["path"], texts.ref(pt)))
    elif over is not None and chosen == over["select"] and over.get("text"):
        # the upstream project's own license file (outside the crate package), pinned by SHA-256
        t = over["text"]
        if over.get("copyright"):
            raise LicenseError("%s: override has both an upstream text and a reconstructed notice" % key)
        data = read(os.path.join(repo, t["path"]))
        if sha256(data) != t["sha256"]:
            raise LicenseError("%s: %s does not have the SHA-256 policy.json pins" % (key, t["path"]))
        up = text_of(data, t["path"])
        if chosen not in classify(up):
            raise LicenseError("%s: %s is not a %s text" % (key, t["path"], chosen))
        refs.append("upstream %s text (%s) = [%s]" % (chosen, t["source"], texts.ref(up)))
    elif over is not None and chosen == over["select"]:
        std = text_of(read(os.path.join(repo, policy["standard_texts"][chosen])), chosen)
        if over.get("copyright"):
            std = over["copyright"].rstrip("\n") + "\n\n" + std
        refs.append("standard %s text%s = [%s]" % (chosen, " with the notice above" if over.get("copyright") else "",
                                                  texts.ref(std)))
        if over.get("copyright"):
            lines.append("  notice (reconstructed, see policy.json): %s" % over["copyright"])
    lines.append("  texts:    %s" % ("; ".join(refs)))
    return chosen, "\n".join(lines)


def c_notices(path):
    t = read(path).decode("utf-8", "replace")
    head = t[:6000]
    spdx = re.findall(r"SPDX-License-Identifier:\s*([A-Za-z0-9.+-]+)", head)
    cr = []
    for line in head.split("\n"):
        if re.search(r"copyright", line, re.I) and not re.search(r"copyright (holder|notice|owner)", line, re.I):
            s = re.sub(r"^[\s/*#]+|[\s*/]+$", "", line).strip()
            if s and s not in cr:
                cr.append(s)
    return spdx, cr


def native_section(name, spec, pk_by_name, repo, texts):
    p = pk_by_name.get(spec["crate"])
    if p is None:
        raise LicenseError("native %s: crate %s is not linked" % (name, spec["crate"]))
    root = os.path.dirname(p["manifest_path"])
    build = read(os.path.join(root, "build.rs")).decode("utf-8")
    fn = spec.get("build_fn")
    if fn:
        m = re.search(r"\nfn %s\b.*?\n}\n" % re.escape(fn), build, re.S)
        if not m:
            raise LicenseError("native %s: %s not found in build.rs" % (name, fn))
        build = m.group(0)
    srcs = sorted(set(re.findall(r'\.file\("(%s[^"]+)"\)' % re.escape(spec["prefix"]), build)))
    if not srcs:
        raise LicenseError("native %s: no compiled files found in build.rs" % name)
    hdr = []
    for hd in spec.get("headers", []):
        for f in sorted(os.listdir(os.path.join(root, hd))):
            if f.endswith(".h"):
                hdr.append("%s/%s" % (hd, f))
    out = ["%s" % spec["title"]]
    for k in spec["identity"]:
        out.append("  %s" % k)
    if spec.get("marker"):
        mk = spec["marker"]
        body = read(os.path.join(root, mk["file"])).decode("utf-8")
        m = re.search(re.escape(mk["function"]) + r"\(void\)\s*\{\s*return\s+(\d+);", body)
        if not m or m.group(1) != str(mk["level"]):
            raise LicenseError("native %s: patch level in %s is not %s" % (name, mk["file"], mk["level"]))
        out.append("  Sinter patch level %s (%s, %s)" % (mk["level"], mk["function"], mk["doc"]))
    out.append("  compiled files: %d sources, %d headers (crate build.rs)" % (len(srcs), len(hdr)))
    by_lic = {}
    for f in srcs + hdr:
        spdx, cr = c_notices(os.path.join(root, f))
        if not spdx:
            if spec.get("default_license"):
                spdx = [spec["default_license"]]
            else:
                raise LicenseError("native %s: %s has no SPDX-License-Identifier" % (name, f))
        for s in spdx:
            by_lic.setdefault(s, []).append((f, cr))
    for doc in spec["documents"]:
        t = text_of(read(os.path.join(root, doc)), doc)
        out.append("  %s = [%s]" % (doc, texts.ref(t)))
    for lic in sorted(by_lic):
        lt = spec["license_texts"].get(lic)
        if lt is None:
            raise LicenseError("native %s: no license text configured for %s" % (name, lic))
        t = text_of(read(os.path.join(root, lt)), lt)
        if lic not in classify(t) and lic not in spec.get("unclassified_ok", []):
            raise LicenseError("native %s: %s does not hold %s" % (name, lt, lic))
        out.append("  %s: %d files, text %s = [%s]" % (lic, len(by_lic[lic]), lt, texts.ref(t)))
        for f, cr in by_lic[lic]:
            out.append("    %s%s" % (f, ": " + " | ".join(cr) if cr else ""))
    return "\n".join(out)


def lock_digest(lock, root_name="sinter"):
    """SHA-256 of Cargo.lock with the root package's own version line left out (it changes with every
    release commit; the third-party content and the root's dependency list do not). Shared with
    verify-artifact.sh (--lock-digest)."""
    t = lock.decode("utf-8").replace("\r\n", "\n")
    head = '\n[[package]]\nname = "%s"\nversion = "' % root_name
    if t.count(head) != 1:
        raise LicenseError("Cargo.lock has no single entry for %s" % root_name)
    a = t.index(head) + len(head) - len('version = "')
    b = t.index("\n", a) + 1
    return sha256((t[:a] + t[b:]).encode("utf-8"))


def builder_toolchain(repo):
    m = re.search(r"^RUST_TOOLCHAIN=([0-9.]+)$", read(os.path.join(repo, BUILDER_PREPARE)).decode("utf-8"), re.M)
    if not m:
        raise LicenseError("RUST_TOOLCHAIN not found in %s" % BUILDER_PREPARE)
    return m.group(1)


def generate(repo, target, meta=None, info=None):
    """The document; `info` (a dict), when given, receives the selection per crate."""
    policy = json.loads(read(os.path.join(repo, POLICY)))
    if meta is None:
        meta = cargo_metadata(repo, target)
    pk, nodes, root, linked, gens = distributed(meta)
    pk_by_name = {}
    for i in linked:
        pk_by_name.setdefault(pk[i]["name"], pk[i])
    # every linked crate whose build script links native code needs a decision
    for i in sorted(linked, key=lambda i: (pk[i]["name"], pk[i]["version"])):
        p = pk[i]
        bdeps = [pk[d["pkg"]]["name"] for d in nodes[i]["deps"] if any(k["kind"] == "build" for k in d["dep_kinds"])]
        if p.get("links") or "cc" in bdeps:
            if p["name"] not in policy["native_crates"]:
                raise LicenseError("%s %s builds or links native code (links=%s) and has no policy.json "
                                   "native_crates entry" % (p["name"], p["version"], p.get("links")))
    for c in policy["native_crates"]:
        if c not in pk_by_name:
            raise LicenseError("stale policy.json native_crates entry %s" % c)
    checks = lock_checksums(repo)
    texts = Texts()
    rootp = pk[root]
    toolchain = builder_toolchain(repo)
    std_html = read(os.path.join(repo, STD_HTML))
    if not std_html.strip() or b"COPYRIGHT" not in std_html.upper() and b"Copyright" not in std_html:
        raise LicenseError("%s is empty or not a Rust copyright notice" % STD_HTML)
    if policy["rust_std"]["toolchain"] != toolchain:
        raise LicenseError("policy.json rust_std.toolchain %s != builder RUST_TOOLCHAIN %s"
                           % (policy["rust_std"]["toolchain"], toolchain))
    if policy["rust_std"]["sha256"] != sha256(std_html):
        raise LicenseError("%s does not match policy.json rust_std.sha256" % STD_HTML)
    native = [native_section(n, policy["native"][n], pk_by_name, repo, texts) for n in sorted(policy["native"])]
    used_over = set()
    crates, gen_sec, count = [], [], {}
    for group, ids in (("linked", linked), ("gen", gens)):
        for i in sorted(ids, key=lambda i: (pk[i]["name"], pk[i]["version"])):
            if pk[i]["name"] == rootp["name"]:
                continue
            lic, sec = crate_section(pk[i], repo, policy, texts, checks, used_over)
            count[lic] = count.get(lic, 0) + 1
            if info is not None:
                info.setdefault("crates", {})[pk[i]["id"]] = {
                    "selected": lic, "role": "linked" if group == "linked" else "code-generator",
                    "override": "%s %s" % (pk[i]["name"], pk[i]["version"]) in policy["overrides"]}
            (crates if group == "linked" else gen_sec).append(sec)
    stale = set(policy["overrides"]) - used_over
    if stale:
        raise LicenseError("stale policy.json overrides: %s" % ", ".join(sorted(stale)))
    rule = "=" * 78
    out = [
        "THIRD-PARTY LICENSES - Sinter (%s)" % target,
        rule,
        "",
        "Sinter itself is licensed under MIT OR Apache-2.0 (LICENSE-MIT, LICENSE-APACHE).",
        "This document lists the third-party code compiled into the `sinter`",
        "executable of the release archive for %s, with the license" % target,
        "texts and copyright notices those licenses require. It is generated by",
        "release/third-party/gen_third_party.py from Cargo.lock and the sources it",
        "pins; do not edit it by hand (release/third-party/README.md).",
        "",
        "Inputs:",
        "  Cargo.lock sha256 %s (without the %s version line)" % (lock_digest(read(os.path.join(repo, "Cargo.lock")),
                                                                  rootp["name"]), rootp["name"]),
        "  policy.json sha256 %s" % sha256(read(os.path.join(repo, POLICY))),
        "  Rust toolchain %s (release/local-gate/vm/builder-prepare.sh)" % toolchain,
        "",
        "Not part of the executable (shared libraries of the target system, loaded",
        "at run time and not distributed with Sinter):",
    ]
    for s in policy["system_libraries"]:
        out.append("  - %s" % s)
    out += ["", rule, "PART 1. Native code compiled into the executable", rule, ""]
    out += ["\n\n".join(native), "", rule, "PART 2. The Rust standard library", rule, ""]
    out += ["The Rust standard library and its dependencies are statically linked into",
            "the executable. Their licenses and notices are in",
            "THIRD-PARTY-LICENSES-rust-std.html, the COPYRIGHT-library.html of Rust %s" % toolchain,
            "(sha256 %s)." % policy["rust_std"]["sha256"], ""]
    out += [rule, "PART 3. Rust crates linked into the executable (%d)" % len(crates), rule, ""]
    out += ["\n\n".join(crates), ""]
    out += [rule, "PART 4. Procedural macros whose generated code is compiled in (%d)" % len(gen_sec), rule, ""]
    out += ["\n\n".join(gen_sec), ""]
    out += [rule, "PART 5. License texts", rule, ""]
    for label, t in texts.order:
        out += ["[%s]" % label, "-" * 78, t, ""]
    out += [rule, "Selected licenses: %s" % ", ".join("%s %d" % (k, count[k]) for k in sorted(count)), ""]
    doc = "\n".join(out)
    if info is not None:
        info.update({"meta": meta, "policy": policy, "root": root, "toolchain": toolchain,
                     "lock_checksums": checks})
    if "/Users/" in doc or "/home/" in doc or re.search(r"(^|[\s(])/(Volumes|private|tmp|var)/", doc):
        raise LicenseError("the generated document contains a local absolute path")
    return doc


def main(argv):
    ap = argparse.ArgumentParser()
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--check", action="store_true")
    g.add_argument("--write", action="store_true")
    g.add_argument("--stdout", action="store_true")
    g.add_argument("--lock-digest", metavar="FILE", help="print the Cargo.lock digest the document names ('-' = stdin)")
    ap.add_argument("--repo", default=".")
    ap.add_argument("--target", default="x86_64-unknown-linux-gnu")
    ap.add_argument("--metadata")
    a = ap.parse_args(argv)
    repo = os.path.abspath(a.repo)
    if a.lock_digest:
        try:
            data = sys.stdin.buffer.read() if a.lock_digest == "-" else read(a.lock_digest)
            print(lock_digest(data))
        except (LicenseError, OSError, UnicodeDecodeError) as e:
            print("THIRD-PARTY-LICENSES FAIL: %s" % e)
            return 1
        return 0
    try:
        meta = json.loads(read(a.metadata)) if a.metadata else None
        doc = generate(repo, a.target, meta).encode("utf-8")
    except (LicenseError, OSError, ValueError, KeyError) as e:
        print("THIRD-PARTY-LICENSES FAIL: %s" % e)
        return 1
    path = os.path.join(repo, DOC)
    if a.stdout:
        sys.stdout.write(doc.decode("utf-8"))
        return 0
    if a.write:
        with open(path, "wb") as f:
            f.write(doc)
        print("THIRD-PARTY-LICENSES written: %s sha256 %s" % (DOC, sha256(doc)))
        return 0
    try:
        cur = read(path)
    except OSError:
        print("THIRD-PARTY-LICENSES FAIL: %s is missing" % DOC)
        return 1
    if cur != doc:
        print("THIRD-PARTY-LICENSES FAIL: %s is not what Cargo.lock and policy.json give; "
              "regenerate with --write and review the diff" % DOC)
        return 1
    print("THIRD-PARTY-LICENSES OK: %s sha256 %s" % (DOC, sha256(doc)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
