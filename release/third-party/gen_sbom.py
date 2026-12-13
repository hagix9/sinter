#!/usr/bin/env python3
"""CycloneDX 1.5 SBOM of the Sinter release executable, in two stages.

candidate  From the commit alone (#87 M-02: read from `git archive` of the commit,
           never from the working tree, so an uncommitted or other input
           cannot enter it): the crates, native code and Rust standard
           library that THIRD-PARTY-LICENSES lists (the same selection, from
           gen_third_party.py), their Cargo.lock checksums, the dependency
           graph and the vendored libssh2 pedigree. The committed
           THIRD-PARTY-LICENSES must equal the regeneration. What only the
           release builder can establish (the executable's dynamic libraries,
           the OpenSSL version it binds to, the artifact hashes) is recorded as
           undetermined, never guessed.
finalize   Candidate + the release builder's collected evidence (the release
           tarball, SHA256SUMS, binary.sha256, version.txt, abi.txt,
           builder.txt, source-sums-remote.txt, source-sums-after.txt), only
           after the commit's verify-artifact.sh accepted that evidence.
           finalize then re-derives from the tarball itself: its SHA-256, the
           executable's SHA-256 (equal to the builder's frozen and fresh
           values), the license documents (equal to the candidate's), and from
           the executable's ELF: DT_NEEDED exactly the five expected libraries,
           no RPATH/RUNPATH, GLIBC <= 2.34, OPENSSL_3.0.0 only, libssh2 and
           zlib defined in the executable (static) with the libssh2 patch
           level; the builder's source sums must equal the commit's. Any
           mismatch with the candidate (commit, tree, version, target,
           toolchain) refuses. Only a finalized SBOM describes a release
           artifact.

verify-finalize  (v1.18.1 M-87-2) Transformation consistency only, NOT a
           release verification (P2-M02): from the two SBOM files alone, that
           a release SBOM is its candidate with exactly the finalize fields
           set: the values it records (artifact and executable SHA-256,
           DT_NEEDED, source sums, ABI, OpenSSL versions, libssh2 patch level)
           are checked for form and policy, the candidate is re-finalized with
           them through the same code finalize uses, and the result must equal
           the release SBOM byte for byte as canonical JSON (any other changed,
           added or removed field, component or dependency fails, and the
           serial number must be the content hash). With --tools-commit the
           running gen_sbom.py, gen_third_party.py and elfinfo.py must equal
           that commit's, so a replaced verifier is detected. It does not
           re-read the build evidence: that is finalize's own check. Its
           result is "CONSISTENT" (record mode "consistency"); it is never a
           release verification, because every value it checks comes from the
           two files themselves.

verify-release  (v1.18.1 P2-M02) The release verification: the consistency
           check above plus every binding to independent, trusted evidence,
           all mandatory: the SHA-256 of the approved candidate SBOM and of
           the release SBOM file being verified, the approved tarball,
           executable and source-sums SHA-256 (from the build evidence and the
           approval record, never from the SBOM), and the full commit SHA of
           the approved verifier (--tools-commit; it may differ from the
           artifact's source commit, which is the SBOM's sinter:commit and is
           recorded separately). The record (--record, mandatory, never
           overwritten) holds the mode, the expected and observed values, the
           tool digests and the verdict "RELEASE-VERIFIED"; the verdict line is
           printed only after the record is saved. The tools-commit check
           establishes that the running verifier's code is identical to that
           commit's; it does not establish that the commit is trustworthy or
           signed.

check-record  (v1.18.1 P2-M02) Exit 0 only for a verify-release record whose
           verdict is RELEASE-VERIFIED with every expected value equal to the
           observed one and well-formed tool digests; a consistency record, a
           failed record or an incomplete one is refused. This is a structure
           check only (v1.18.1 Phase 3, P2R1-N02): everything it reads is what
           the record itself claims, so it never establishes that a record is
           authentic. A formal use of a record (a release decision, a reuse
           decision) uses verify-record.

verify-record  (v1.18.1 Phase 3, P2R1-N02) The trust check of a saved
           verify-release record against independent evidence, all mandatory:
           the record file's SHA-256 as approved (--expect-record-sha256, from
           the approval record or SHA256SUMS, never from the record), the five
           approved SHA-256 values and the approved tools commit. The record's
           expected and observed values must equal them, its tools_commit must
           be that commit, and every tool digest it lists must equal the
           SHA-256 of that tool recomputed from the commit with git (the
           record's own digests are never trusted). A missing, malformed or
           different value is refused.

A generated SBOM is an inventory, not a vulnerability verdict.

  gen_sbom.py candidate --commit SHA [--repo DIR] [--target T] [--out FILE]
  gen_sbom.py finalize --candidate FILE --build-evidence DIR --version V
              --commit SHA --source-sums SHA256 [--repo DIR] [--out FILE]
  gen_sbom.py verify-finalize --candidate FILE --release FILE
              [--tools-commit SHA [--repo DIR]] [--record FILE]
  gen_sbom.py verify-release --candidate FILE --release FILE
              --expect-candidate-sha256 H --expect-release-sha256 H
              --expect-artifact-sha256 H --expect-executable-sha256 H
              --expect-source-sums-sha256 H --tools-commit SHA [--repo DIR]
              --record FILE
  gen_sbom.py check-record FILE
  gen_sbom.py verify-record FILE --expect-record-sha256 H
              --expect-candidate-sha256 H --expect-release-sha256 H
              --expect-artifact-sha256 H --expect-executable-sha256 H
              --expect-source-sums-sha256 H --expect-tools-commit SHA [--repo DIR]
Exit 0 = written / verified; 1 = refused or not verified; 64 = usage.
"""
import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import uuid

# Keep the release source tree free of bytecode caches, including when invoked with Python's
# isolated mode (-I), which ignores PYTHONDONTWRITEBYTECODE (P71-M01).
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import gen_third_party as gtp  # noqa: E402
import elfinfo  # noqa: E402

EXPECTED_NEEDED = ["libc.so.6", "libcrypto.so.3", "libgcc_s.so.1", "libm.so.6", "libssl.so.3"]
MAX_GLIBC = (2, 34)
TP_DOCS = ["THIRD-PARTY-LICENSES", "THIRD-PARTY-LICENSES-rust-std.html"]

UNDETERMINED = "undetermined: set by finalize from the release builder's evidence"
NS = uuid.UUID("6c1f3a3e-86a1-4c6b-9e55-6b1d7d1e2a86")  # fixed namespace: serial numbers depend on content only


def prop(name, value):
    return {"name": "sinter:" + name, "value": value}


def purl(p):
    return "pkg:cargo/%s@%s" % (p["name"], p["version"])


def git(repo, *args):
    r = subprocess.run(["git", "-C", repo] + list(args), stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if r.returncode != 0:
        raise gtp.LicenseError("git %s failed (rc %d)" % (args[0], r.returncode))
    return r.stdout


def commit_identity(repo, commit):
    """(commit, tree) of a full commit id that names a commit object of repo."""
    if not re.fullmatch(r"[0-9a-f]{40}", commit or ""):
        raise gtp.LicenseError("--commit must be a full SHA-1")
    try:
        got = git(repo, "rev-parse", "--verify", "--quiet", commit + "^{commit}").decode().strip()
    except gtp.LicenseError:
        got = None
    if got != commit:
        raise gtp.LicenseError("%s is not a commit of %s" % (commit, repo))
    return commit, git(repo, "rev-parse", "--verify", commit + "^{tree}").decode().strip()


def commit_archive(repo, commit):
    """The `git archive` tar of the commit, refused unless its embedded commit id is the commit."""
    data = git(repo, "archive", "--format=tar", commit)
    import io
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as tf:
        if tf.pax_headers.get("comment") != commit:
            raise gtp.LicenseError("the archive does not carry commit id %s" % commit)
    return data


def archive_files(data):
    """{path: bytes} of the regular files of a commit archive; links or unsafe paths refuse."""
    import io
    out = {}
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as tf:
        for m in tf.getmembers():
            if m.name.startswith("/") or ".." in m.name.split("/"):
                raise gtp.LicenseError("unsafe path in the commit archive: %r" % m.name)
            if m.isdir() or m.type == tarfile.XGLTYPE:
                continue
            if not m.isreg():
                raise gtp.LicenseError("the commit archive holds a non-regular member: %r" % m.name)
            out[m.name] = tf.extractfile(m).read()
    return out


def source_sums(files):
    """The builder's source sums record (builder-source-verify.sh: `find . -type f | sort -z | sha256sum`)."""
    rows = sorted(("./" + p).encode() for p in files)
    return b"".join(b"%s  %s\n" % (gtp.sha256(files[r[2:].decode()]).encode(), r) for r in rows)


def candidate(repo, target, commit):
    commit, tree = commit_identity(repo, commit)
    arch = commit_archive(repo, commit)
    files = archive_files(arch)
    tmp = tempfile.mkdtemp(prefix="sbom-src-")
    try:
        for p, b in files.items():
            d = os.path.join(tmp, os.path.dirname(p))
            os.makedirs(d, exist_ok=True)
            with open(os.path.join(tmp, p), "wb") as h:
                h.write(b)
        return candidate_from(tmp, target, commit, tree, files, gtp.sha256(arch))
    finally:
        shutil.rmtree(tmp)


def candidate_from(repo, target, commit, tree, files, archive_sha):
    info = {}
    doc = gtp.generate(repo, target, None, info)
    if files.get("release/third-party/THIRD-PARTY-LICENSES") != doc.encode("utf-8"):
        raise gtp.LicenseError("the commit's THIRD-PARTY-LICENSES differs from its regeneration")
    meta, policy, root = info["meta"], info["policy"], info["root"]
    pk = {p["id"]: p for p in meta["packages"]}
    nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
    sel = info["crates"]
    rootp = pk[root]
    ref = {i: purl(pk[i]) for i in sel}
    comps = []
    for i in sorted(sel, key=lambda i: (pk[i]["name"], pk[i]["version"])):
        p = pk[i]
        c = {"type": "library", "bom-ref": ref[i], "name": p["name"], "version": p["version"], "purl": ref[i],
             "licenses": [{"expression": (p.get("license") or "").replace("/", " OR ")}],
             "properties": [prop("role", sel[i]["role"]), prop("license-selected", sel[i]["selected"])]}
        if sel[i]["override"]:
            c["properties"].append(prop("license-override", "policy.json"))
        ck = info["lock_checksums"].get((p["name"], p["version"]))
        if ck:
            c["hashes"] = [{"alg": "SHA-256", "content": ck}]
            c["externalReferences"] = [{"type": "distribution", "url": "https://crates.io/crates/%s/%s" % (p["name"], p["version"])}]
        else:
            c["properties"].append(prop("source", gtp.crate_ref(p, repo)))
        if sel[i]["role"] == "code-generator":
            c["scope"] = "excluded"
            c["properties"].append(prop("note", "procedural macro: runs at compile time; its generated code is compiled in"))
        if p["name"] == "libssh2-sys" and not ck:
            lib = policy["native"]["libssh2"]
            c["pedigree"] = {
                "ancestors": [{"type": "library", "name": "libssh2-sys", "version": p["version"],
                               "purl": "pkg:cargo/libssh2-sys@%s" % p["version"],
                               "hashes": [{"alg": "SHA-256", "content": "fce5a0b125f6aeac93b304b35f7f1e9f054aad29ddac57091928e41df3ccd233"}]}],
                "notes": " ".join(lib["identity"])}
            c["properties"].append(prop("libssh2-patch-level", str(lib["marker"]["level"])))
        comps.append(c)
    # native code compiled into the executable, under the crate that builds it
    by_name = {c["name"]: c for c in comps}
    lib = policy["native"]["libssh2"]
    by_name["libssh2-sys"].setdefault("components", []).append({
        "type": "library", "bom-ref": "native:libssh2", "name": "libssh2", "version": "1.11.2_DEV",
        "licenses": [{"expression": "BSD-3-Clause AND BSD-2-Clause AND MIT AND SAX-PD-2.0"}],
        "pedigree": {
            "ancestors": [{"type": "library", "name": "libssh2", "version": "1.11.2_DEV",
                           "externalReferences": [{"type": "vcs", "url": "https://github.com/libssh2/libssh2",
                                                   "comment": "commit 373022ad26bb8f6e446fcfe9dbcfee405f25d0bb"}]}],
            "commits": [{"uid": u} for u in ("22bba2ef", "441ca6df", "44cd1c28", "abd822ee", "7be4b001", "5a3462b1")],
            "patches": [{"type": "unofficial", "diff": {"url": "vendor/libssh2-sys/SINTER-PATCH.md"}}],
            "notes": "Sinter patch level %d (%s)" % (lib["marker"]["level"], lib["marker"]["function"])},
        "properties": [prop("linkage", "static (compiled by libssh2-sys build.rs)")]})
    by_name["libz-sys"].setdefault("components", []).append({
        "type": "library", "bom-ref": "native:zlib", "name": "zlib", "version": "1.4",
        "licenses": [{"license": {"id": "Zlib"}}],
        "properties": [prop("linkage", "static on the release builder (no zlib development package; "
                                       "build-remote.sh refuses libz.so in NEEDED); confirmed by finalize")]})
    comps.append({"type": "library", "bom-ref": "rust-std", "name": "rust-std", "version": info["toolchain"],
                  "licenses": [{"expression": "MIT OR Apache-2.0"}],
                  "properties": [prop("notices", "THIRD-PARTY-LICENSES-rust-std.html sha256 %s" % policy["rust_std"]["sha256"]),
                                 prop("linkage", "static")]})
    comps.append({"type": "library", "bom-ref": "system:openssl", "name": "openssl", "scope": "excluded",
                  "properties": [prop("linkage", "dynamic system library (libssl.so.3, libcrypto.so.3); not distributed"),
                                 prop("version", UNDETERMINED)]})
    deps = []
    for i in sorted(sel, key=lambda i: ref[i]):
        on = sorted({ref[d["pkg"]] for d in nodes[i]["deps"]
                     if d["pkg"] in sel and any(k["kind"] is None for k in d["dep_kinds"])})
        deps.append({"ref": ref[i], "dependsOn": on})
    top = sorted({ref[d["pkg"]] for d in nodes[root]["deps"] if d["pkg"] in sel}
                 | {"rust-std", "system:openssl"})
    deps.insert(0, {"ref": purl(rootp), "dependsOn": top})
    for d in deps:
        if d["ref"] == "pkg:cargo/libssh2-sys@%s" % by_name["libssh2-sys"]["version"]:
            d["dependsOn"] = sorted(d["dependsOn"] + ["native:libssh2"])
        if d["ref"] == "pkg:cargo/libz-sys@%s" % by_name["libz-sys"]["version"]:
            d["dependsOn"] = sorted(d["dependsOn"] + ["native:zlib"])
    lock = gtp.read(os.path.join(repo, "Cargo.lock"))
    bom = {
        "bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
        "metadata": {
            "tools": {"components": [{"type": "application", "name": "sinter release/third-party/gen_sbom.py"}]},
            "component": {"type": "application", "bom-ref": purl(rootp), "name": "sinter", "version": rootp["version"],
                          "purl": purl(rootp), "licenses": [{"expression": "MIT OR Apache-2.0"}],
                          "properties": [prop("commit", commit), prop("tree", tree), prop("target", target),
                                         prop("toolchain", info["toolchain"]),
                                         prop("source", "git archive of the commit (sha256 %s); source sums sha256 %s"
                                              % (archive_sha, gtp.sha256(source_sums(files)))),
                                         prop("artifact", "sinter-v%s-linux-x86_64.tar.gz" % rootp["version"]),
                                         prop("artifact-sha256", UNDETERMINED),
                                         prop("executable-sha256", UNDETERMINED),
                                         prop("dynamic-libraries", UNDETERMINED)]},
            "properties": [prop("sbom-kind", "candidate"),
                           prop("cargo-lock-sha256", gtp.sha256(lock)),
                           prop("cargo-lock-third-party-sha256", gtp.lock_digest(lock, rootp["name"])),
                           prop("third-party-licenses-sha256", gtp.sha256(doc.encode("utf-8"))),
                           prop("third-party-licenses-rust-std-sha256",
                                gtp.sha256(files["release/third-party/THIRD-PARTY-LICENSES-rust-std.html"])),
                           prop("note", "inventory only; not a vulnerability verdict")]},
        "components": comps,
        "dependencies": deps,
    }
    bom["serialNumber"] = "urn:uuid:%s" % uuid.uuid5(NS, json.dumps(bom, sort_keys=True))
    return bom


def check(bom):
    """Structural checks (not a CycloneDX schema validation)."""
    refs = []

    def walk(cs):
        for c in cs:
            refs.append(c["bom-ref"])
            walk(c.get("components", []))
    walk(bom["components"])
    refs.append(bom["metadata"]["component"]["bom-ref"])
    if len(refs) != len(set(refs)):
        raise gtp.LicenseError("duplicate bom-ref")
    known = set(refs)
    for d in bom["dependencies"]:
        for r in [d["ref"]] + d["dependsOn"]:
            if r not in known:
                raise gtp.LicenseError("dependency reference %s is not a component" % r)
    if not re.fullmatch(r"urn:uuid:[0-9a-f-]{36}", bom["serialNumber"]):
        raise gtp.LicenseError("bad serialNumber")


def finalize(cand, ev, version, commit, repo, sums_sha, verify=None):
    """The release SBOM. verify(ev, version, repo, commit) -> (rc, output) runs the commit's
    verify-artifact.sh (the default); finalize never proceeds without its VERIFY-ARTIFACT OK."""
    props = {p["name"]: p["value"] for p in cand["metadata"]["component"]["properties"]}
    kind = {p["name"]: p["value"] for p in cand["metadata"]["properties"]}
    if kind.get("sinter:sbom-kind") != "candidate":
        raise gtp.LicenseError("not a candidate SBOM")
    if props.get("sinter:commit") != commit:
        raise gtp.LicenseError("the candidate is for commit %s, not %s" % (props.get("sinter:commit"), commit))
    if cand["metadata"]["component"]["version"] != version:
        raise gtp.LicenseError("the candidate is for version %s, not %s" % (cand["metadata"]["component"]["version"], version))
    if props.get("sinter:target") != "x86_64-unknown-linux-gnu":
        raise gtp.LicenseError("the candidate is for target %s, not x86_64-unknown-linux-gnu" % props.get("sinter:target"))
    commit, tree = commit_identity(repo, commit)
    if props.get("sinter:tree") != tree:
        raise gtp.LicenseError("the candidate is for tree %s, not %s (tree of %s)" % (props.get("sinter:tree"), tree, commit))
    if not re.fullmatch(r"[0-9a-f]{64}", sums_sha or ""):
        raise gtp.LicenseError("--source-sums must be a SHA-256")

    def rd(n):
        try:
            return gtp.read(os.path.join(ev, n))
        except OSError:
            raise gtp.LicenseError("build evidence %s is missing" % n)
    tar = "sinter-v%s-linux-x86_64.tar.gz" % version
    names = ["SHA256SUMS", "binary.sha256", "version.txt", "abi.txt", "builder.txt",
             "source-sums-remote.txt", "source-sums-after.txt", tar]
    raw = {n: rd(n) for n in names}
    # 1. the commit's own verify-artifact.sh accepts the evidence (archive pre-checks, members,
    #    documents equal to the commit, frozen executable hash, version, ABI verdict)
    rc, vout = (verify or run_verify_artifact)(ev, version, repo, commit)
    if rc != 0 or not vout.rstrip().endswith("VERIFY-ARTIFACT OK"):
        raise gtp.LicenseError("verify-artifact.sh did not accept the build evidence (rc %s)" % rc)
    sums, binsha, ver, abi = (raw[n].decode("utf-8") for n in ("SHA256SUMS", "binary.sha256", "version.txt", "abi.txt"))
    # 2. the artifact itself: its hash, the executable and the documents it holds
    art = gtp.sha256(raw[tar])
    m = re.fullmatch(r"([0-9a-f]{64}) [ *]%s\n?" % re.escape(tar), sums)
    if not m or m.group(1) != art:
        raise gtp.LicenseError("SHA256SUMS does not hold exactly %s with its SHA-256" % tar)
    frozen = re.match(r"([0-9a-f]{64})\b", binsha)
    fresh = re.search(r"^fresh_extraction_sha256=([0-9a-f]{64})$", binsha, re.M)
    if not frozen or not fresh or frozen.group(1) != fresh.group(1):
        raise gtp.LicenseError("binary.sha256 has no frozen executable SHA-256 equal to the builder's fresh extraction")
    if ver.strip() != "sinter %s" % version:
        raise gtp.LicenseError("version.txt is not 'sinter %s'" % version)
    import io
    n = "sinter-v%s-linux-x86_64" % version
    with tarfile.open(fileobj=io.BytesIO(raw[tar]), mode="r:gz") as tf:
        member = {}
        for x in tf.getmembers():
            if x.isreg() and x.name in [n + "/sinter"] + [n + "/" + d for d in TP_DOCS]:
                member[x.name] = tf.extractfile(x).read()
    exe = member.get(n + "/sinter")
    if exe is None or gtp.sha256(exe) != frozen.group(1):
        raise gtp.LicenseError("the executable in %s is not the frozen executable" % tar)
    docs = {d: gtp.sha256(member.get(n + "/" + d, b"")) for d in TP_DOCS}
    want = {"THIRD-PARTY-LICENSES": kind.get("sinter:third-party-licenses-sha256"),
            "THIRD-PARTY-LICENSES-rust-std.html": kind.get("sinter:third-party-licenses-rust-std-sha256")}
    for d in TP_DOCS:
        if docs[d] != want[d]:
            raise gtp.LicenseError("%s in the artifact differs from the candidate's" % d)
    # 3. the executable's ELF, read from its bytes
    try:
        e = elfinfo.Elf(exe)
        dyn, vneed, syms = e.dynamic(), e.version_needs(), e.symbols()
        patch = e.symbol_bytes("libssh2_sinter_exit_patch_level")
    except elfinfo.ElfError as x:
        raise gtp.LicenseError("executable ELF: %s" % x)
    needed = sorted(l for l in dyn["NEEDED"] if l != "ld-linux-x86-64.so.2")
    if needed != EXPECTED_NEEDED:
        raise gtp.LicenseError("DT_NEEDED is %s, not exactly %s" % (" ".join(needed), " ".join(EXPECTED_NEEDED)))
    rec = re.search(r"^NEEDED \(excluding ld-linux\): (.*)$", abi, re.M)
    if not rec or rec.group(1).split() != needed:
        raise gtp.LicenseError("abi.txt does not record the executable's DT_NEEDED")
    if not re.search(r"^abi_verdict=OK$", abi, re.M):
        raise gtp.LicenseError("the ABI verdict is not OK")
    if dyn["RPATH"] or dyn["RUNPATH"]:
        raise gtp.LicenseError("the executable has an RPATH or RUNPATH")
    glibc = sorted({v for vs in vneed.values() for v in vs if v.startswith("GLIBC_")}, key=elfinfo.version_key)
    if not glibc or elfinfo.version_key(glibc[-1]) > MAX_GLIBC:
        raise gtp.LicenseError("the executable requires %s (> GLIBC_2.34)" % (glibc[-1] if glibc else "no GLIBC"))
    ossl = sorted(set(vneed.get("libssl.so.3", []) + vneed.get("libcrypto.so.3", [])))
    if ossl != ["OPENSSL_3.0.0"]:
        raise gtp.LicenseError("the executable requires OpenSSL versions %s, not OPENSSL_3.0.0 only" % ossl)
    if not re.search(r"^max GLIBC: %s$" % re.escape(glibc[-1]), abi, re.M):
        raise gtp.LicenseError("abi.txt does not record the executable's maximum GLIBC version")

    def defined(name):
        t = syms.get(name)
        return bool(t) and t[0] == 2 and t[1] != 0
    for sym in ("libssh2_session_init_ex", "libssh2_init", "inflate", "deflate", "crc32"):
        if not defined(sym):
            raise gtp.LicenseError("%s is not defined in the executable (static libssh2/zlib not shown)" % sym)
    level = None
    body = patch[4:] if patch.startswith(b"\xf3\x0f\x1e\xfa") else patch
    if body[:1] == b"\xb8" and body[5:6] == b"\xc3":
        level = int.from_bytes(body[1:5], "little")
    lvl = [c for c in cand["components"] if c["name"] == "libssh2-sys"]
    want_level = None
    for c in lvl:
        for p in c.get("properties", []):
            if p["name"] == "sinter:libssh2-patch-level":
                want_level = int(p["value"])
    if level is None or level != want_level:
        raise gtp.LicenseError("libssh2_sinter_exit_patch_level returns %s, not %s" % (level, want_level))
    # 4. the builder built the commit's source and the toolchain of the candidate
    files = archive_files(commit_archive(repo, commit))
    mine = source_sums(files)
    if gtp.sha256(raw["source-sums-remote.txt"]) != sums_sha or raw["source-sums-remote.txt"] != mine:
        raise gtp.LicenseError("the builder's source sums are not the commit's (expected %s)" % sums_sha)
    if raw["source-sums-after.txt"] != raw["source-sums-remote.txt"]:
        raise gtp.LicenseError("the builder's source changed during the build")
    tc = props.get("sinter:toolchain")
    if not re.search(r"^rustc %s " % re.escape(tc or "-"), raw["builder.txt"].decode("utf-8"), re.M):
        raise gtp.LicenseError("builder.txt does not record rustc %s" % tc)
    return apply_finalize(cand, art, frozen.group(1), needed, sums_sha, glibc[-1], ossl, level)


FINALIZED_COMPONENT_PROPS = ("sinter:artifact-sha256", "sinter:executable-sha256", "sinter:dynamic-libraries")
ADDED_COMPONENT_PROPS = ("sinter:source-sums-sha256", "sinter:abi", "sinter:verify-artifact")


def apply_finalize(cand, art, exe_sha, needed, sums_sha, glibc_max, ossl, level):
    """The release SBOM from a candidate and the finalize values: the only fields finalize changes
    (shared by finalize and verify-finalize, so the two cannot disagree on that set)."""
    out = json.loads(json.dumps(cand))
    for p in out["metadata"]["component"]["properties"]:
        if p["name"] == "sinter:artifact-sha256":
            p["value"] = art
        elif p["name"] == "sinter:executable-sha256":
            p["value"] = exe_sha
        elif p["name"] == "sinter:dynamic-libraries":
            p["value"] = " ".join(needed)
    out["metadata"]["component"]["properties"] += [
        prop("source-sums-sha256", sums_sha),
        prop("abi", "DT_NEEDED %s; no RPATH/RUNPATH; max %s; %s" % (" ".join(needed), glibc_max, " ".join(ossl))),
        prop("verify-artifact", "VERIFY-ARTIFACT OK (verify-artifact.sh of the commit)")]
    out["metadata"]["component"]["hashes"] = [{"alg": "SHA-256", "content": exe_sha}]
    for p in out["metadata"]["properties"]:
        if p["name"] == "sinter:sbom-kind":
            p["value"] = "release"
    for c in out["components"]:
        if c["bom-ref"] == "system:openssl":
            for p in c["properties"]:
                if p["name"] == "sinter:version":
                    p["value"] = ("symbol versions required by the executable: %s; the library itself is the "
                                  "target system's" % " ".join(ossl))
        for sub in c.get("components", []):
            for p in sub.get("properties", []):
                if p["name"] == "sinter:linkage" and sub["bom-ref"] == "native:zlib":
                    p["value"] = "static: no libz in DT_NEEDED; inflate/deflate/crc32 defined in the executable"
                elif p["name"] == "sinter:linkage" and sub["bom-ref"] == "native:libssh2":
                    p["value"] = ("static: libssh2_* defined in the executable; "
                                  "libssh2_sinter_exit_patch_level returns %d" % level)
    out.pop("serialNumber", None)
    out["serialNumber"] = "urn:uuid:%s" % uuid.uuid5(NS, json.dumps(out, sort_keys=True))
    return out


TOOLS = ("gen_sbom.py", "gen_third_party.py", "elfinfo.py")


def _diff(a, b, path="$"):
    """Paths where two JSON values differ (for the refusal message)."""
    if type(a) is not type(b):
        return [path]
    if isinstance(a, dict):
        out = []
        for k in sorted(set(a) | set(b)):
            out += [path + "." + k] if (k in a) != (k in b) else _diff(a[k], b[k], path + "." + k)
        return out
    if isinstance(a, list):
        if len(a) != len(b):
            return [path + " (length %d vs %d)" % (len(a), len(b))]
        out = []
        for i, (x, y) in enumerate(zip(a, b)):
            out += _diff(x, y, "%s[%d]" % (path, i))
        return out
    return [] if a == b else [path]


def verify_finalize(cand, rel, expect_art=None, expect_exe=None):
    """Re-verify a release SBOM against its candidate (module docstring). Returns the finalize
    values it established; raises LicenseError on any difference or unknown value."""
    check(cand)
    check(rel)
    kind = lambda b: {p["name"]: p["value"] for p in b["metadata"]["properties"]}.get("sinter:sbom-kind")  # noqa: E731
    if kind(cand) != "candidate":
        raise gtp.LicenseError("the candidate SBOM is not kind candidate")
    if kind(rel) != "release":
        raise gtp.LicenseError("the release SBOM is not kind release")
    cp = {p["name"]: p["value"] for p in cand["metadata"]["component"]["properties"]}
    for n in FINALIZED_COMPONENT_PROPS:
        if cp.get(n) != UNDETERMINED:
            raise gtp.LicenseError("the candidate's %s is not undetermined" % n)
    for n in ADDED_COMPONENT_PROPS:
        if n in cp:
            raise gtp.LicenseError("the candidate already has %s" % n)
    rp = {}
    for p in rel["metadata"]["component"]["properties"]:
        if p["name"] in rp:
            raise gtp.LicenseError("the release SBOM repeats %s" % p["name"])
        rp[p["name"]] = p["value"]
    art, exe, sums_sha = rp.get("sinter:artifact-sha256"), rp.get("sinter:executable-sha256"), rp.get("sinter:source-sums-sha256")
    for n, v in (("artifact-sha256", art), ("executable-sha256", exe), ("source-sums-sha256", sums_sha)):
        if not re.fullmatch(r"[0-9a-f]{64}", v or ""):
            raise gtp.LicenseError("the release SBOM's %s is not a SHA-256" % n)
    if expect_art is not None and art != expect_art:
        raise gtp.LicenseError("artifact-sha256 %s is not the expected %s" % (art, expect_art))
    if expect_exe is not None and exe != expect_exe:
        raise gtp.LicenseError("executable-sha256 %s is not the expected %s" % (exe, expect_exe))
    needed = (rp.get("sinter:dynamic-libraries") or "").split()
    if needed != EXPECTED_NEEDED:
        raise gtp.LicenseError("dynamic-libraries %r is not exactly %s" % (rp.get("sinter:dynamic-libraries"), " ".join(EXPECTED_NEEDED)))
    m = re.fullmatch(r"DT_NEEDED (.+); no RPATH/RUNPATH; max (GLIBC_[0-9.]+); (.+)", rp.get("sinter:abi") or "")
    if not m or m.group(1).split() != needed:
        raise gtp.LicenseError("the release SBOM's abi property is not in the finalize form")
    glibc_max, ossl = m.group(2), m.group(3).split()
    key = elfinfo.version_key(glibc_max)
    if key is None or key > MAX_GLIBC:
        raise gtp.LicenseError("the abi property records %s (> GLIBC_2.34 or unreadable)" % glibc_max)
    if ossl != ["OPENSSL_3.0.0"]:
        raise gtp.LicenseError("the abi property records OpenSSL versions %s, not OPENSSL_3.0.0 only" % ossl)
    level = None
    for c in rel.get("components", []):
        for sub in c.get("components", []):
            if sub.get("bom-ref") == "native:libssh2":
                for p in sub.get("properties", []):
                    mm = re.fullmatch(r"static: libssh2_\* defined in the executable; "
                                      r"libssh2_sinter_exit_patch_level returns (\d+)", p["value"]) if p["name"] == "sinter:linkage" else None
                    if mm:
                        level = int(mm.group(1))
    want_level = None
    for c in cand.get("components", []):
        if c.get("name") == "libssh2-sys":
            for p in c.get("properties", []):
                if p["name"] == "sinter:libssh2-patch-level":
                    want_level = int(p["value"])
    if level is None or level != want_level:
        raise gtp.LicenseError("the libssh2 patch level recorded is %s, the candidate's is %s" % (level, want_level))
    expected = apply_finalize(cand, art, exe, needed, sums_sha, glibc_max, ossl, level)
    if json.dumps(expected, sort_keys=True) != json.dumps(rel, sort_keys=True):
        paths = _diff(expected, rel)
        raise gtp.LicenseError("the release SBOM differs from its re-finalized candidate at %s" % ", ".join(paths[:10] or ["$"]))
    return {"artifact_sha256": art, "executable_sha256": exe, "source_sums_sha256": sums_sha,
            "dynamic_libraries": " ".join(needed), "max_glibc": glibc_max, "openssl": " ".join(ossl),
            "libssh2_patch_level": level, "serialNumber": rel["serialNumber"]}


def tool_digests(repo=None, commit=None):
    """SHA-256 of the running verifier files; with commit, each must equal the commit's blob."""
    here = os.path.dirname(os.path.abspath(__file__))
    out = {}
    for t in TOOLS:
        b = gtp.read(os.path.join(here, t))
        out[t] = gtp.sha256(b)
        if commit is not None:
            try:
                want = git(repo, "show", "%s:release/third-party/%s" % (commit, t))
            except (subprocess.CalledProcessError, gtp.LicenseError):
                raise gtp.LicenseError("release/third-party/%s cannot be read at %s" % (t, commit))
            if want != b:
                raise gtp.LicenseError("the running %s is not the one of %s (replaced verifier)" % (t, commit))
    return out


def run_verify_artifact(ev, version, repo, commit):
    """verify-artifact.sh as committed in the commit (not the working tree's)."""
    script = git(repo, "show", "%s:release/local-gate/verify-artifact.sh" % commit)
    fd, path = tempfile.mkstemp(prefix="verify-artifact-", suffix=".sh")
    try:
        with os.fdopen(fd, "wb") as h:
            h.write(script)
        r = subprocess.run(["bash", path, ev, version, repo, commit], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        return r.returncode, r.stdout.decode("utf-8", "replace")
    finally:
        os.unlink(path)


def main(argv):
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("candidate")
    c.add_argument("--commit", required=True)
    c.add_argument("--repo", default=".")
    c.add_argument("--target", default="x86_64-unknown-linux-gnu")
    c.add_argument("--out")
    f = sub.add_parser("finalize")
    f.add_argument("--candidate", required=True)
    f.add_argument("--build-evidence", required=True)
    f.add_argument("--version", required=True)
    f.add_argument("--commit", required=True)
    f.add_argument("--source-sums", required=True)
    f.add_argument("--repo", default=".")
    f.add_argument("--out")
    v = sub.add_parser("verify-finalize")
    v.add_argument("--candidate", required=True)
    v.add_argument("--release", required=True)
    v.add_argument("--tools-commit")
    v.add_argument("--repo", default=".")
    v.add_argument("--record")
    r = sub.add_parser("verify-release")
    r.add_argument("--candidate", required=True)
    r.add_argument("--release", required=True)
    for n in RELEASE_EXPECT:
        r.add_argument("--expect-%s-sha256" % n.replace("_", "-"), required=True, dest="expect_" + n)
    r.add_argument("--tools-commit", required=True)
    r.add_argument("--repo", default=".")
    r.add_argument("--record", required=True)
    k = sub.add_parser("check-record")
    k.add_argument("record")
    t = sub.add_parser("verify-record")
    t.add_argument("record")
    t.add_argument("--expect-record-sha256", required=True)
    for n in RELEASE_EXPECT:
        t.add_argument("--expect-%s-sha256" % n.replace("_", "-"), required=True, dest="expect_" + n)
    t.add_argument("--expect-tools-commit", required=True)
    t.add_argument("--repo", default=".")
    try:
        a = ap.parse_args(argv)
    except SystemExit:
        return 64
    if a.cmd == "verify-finalize":
        return main_verify(a)
    if a.cmd == "verify-release":
        return main_verify_release(a)
    if a.cmd == "check-record":
        return main_check_record(a.record)
    if a.cmd == "verify-record":
        return main_verify_record(a)
    try:
        if a.cmd == "candidate":
            bom = candidate(os.path.abspath(a.repo), a.target, a.commit)
        else:
            bom = finalize(json.loads(gtp.read(a.candidate)), a.build_evidence, a.version, a.commit,
                           os.path.abspath(a.repo), a.source_sums)
        check(bom)
    except (gtp.LicenseError, OSError, ValueError, KeyError) as e:
        print("SBOM FAIL: %s" % e)
        return 1
    data = (json.dumps(bom, indent=2, sort_keys=True) + "\n").encode("utf-8")
    if a.out:
        with open(a.out, "wb") as h:
            h.write(data)
        kind = {p["name"]: p["value"] for p in bom["metadata"]["properties"]}["sinter:sbom-kind"]
        print("SBOM %s written: %s sha256 %s (%d components)" % (kind, a.out, gtp.sha256(data), len(bom["components"])))
    else:
        sys.stdout.write(data.decode("utf-8"))
    return 0


def main_verify(a):
    rec = {"tool": "gen_sbom.py verify-finalize", "mode": "consistency", "verdict": "FAIL",
           "note": "transformation consistency only; not a release verification"}
    try:
        rec["tools_sha256"] = tool_digests()
        if a.tools_commit:
            commit, _ = commit_identity(os.path.abspath(a.repo), a.tools_commit)
            tool_digests(os.path.abspath(a.repo), commit)
            rec["tools_commit"] = commit
            rec["tools_equal_to_commit"] = True
        else:
            rec["tools_commit"] = None
        raw_c, raw_r = gtp.read(a.candidate), gtp.read(a.release)
        rec["inputs"] = {"candidate_sha256": gtp.sha256(raw_c), "release_sha256": gtp.sha256(raw_r)}
        rec["established"] = verify_finalize(json.loads(raw_c), json.loads(raw_r))
        rec["allowed_finalize_fields"] = {
            "metadata.component.properties set": list(FINALIZED_COMPONENT_PROPS),
            "metadata.component.properties added": list(ADDED_COMPONENT_PROPS),
            "metadata.component.hashes": "SHA-256 = executable-sha256",
            "metadata.properties sinter:sbom-kind": "candidate -> release",
            "components": "system:openssl sinter:version, native:zlib and native:libssh2 sinter:linkage",
            "serialNumber": "uuid5 of the content"}
        rec["verdict"] = "CONSISTENT"
        msg = ("SBOM VERIFY-FINALIZE CONSISTENT: release %s = candidate %s re-finalized "
               "(transformation only; not a release verification: use verify-release)") % (
            rec["inputs"]["release_sha256"], rec["inputs"]["candidate_sha256"])
    except (gtp.LicenseError, OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError) as e:
        rec["error"] = str(e)
        msg = "SBOM VERIFY-FINALIZE FAIL: %s" % e
    print(msg)
    if a.record:
        try:
            fd = os.open(a.record, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
            with os.fdopen(fd, "w") as h:
                json.dump(rec, h, indent=1, sort_keys=True)
                h.write("\n")
        except OSError as e:
            print("SBOM VERIFY-FINALIZE FAIL: the record cannot be written (%s)" % type(e).__name__)
            return 1
    return 0 if rec["verdict"] == "CONSISTENT" else 1


RELEASE_EXPECT = ("candidate", "release", "artifact", "executable", "source_sums")
TOOLS_NOTE = ("tools_commit equality establishes that the running verifier's code is identical to that commit's; "
              "it does not establish that the commit is trustworthy or signed")


def write_new(path, rec):
    """the record to a temporary file in the same directory, synced, then linked to path, which must not
    exist; None when saved, else the reason (a partial record is never left at path)."""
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


def main_verify_release(a):
    """verify-release (module docstring): every expected value is mandatory and comes from the caller's
    independent evidence; the verdict line is printed only after the record is saved."""
    expected = {n: getattr(a, "expect_" + n) for n in RELEASE_EXPECT}
    rec = {"tool": "gen_sbom.py verify-release", "mode": "release", "verdict": "FAIL", "expected": expected,
           "tools_commit_requested": a.tools_commit, "tools_note": TOOLS_NOTE}
    try:
        for n, v in expected.items():
            if not re.fullmatch(r"[0-9a-f]{64}", v or ""):
                raise gtp.LicenseError("--expect-%s-sha256 is not a lowercase SHA-256" % n.replace("_", "-"))
        if not re.fullmatch(r"[0-9a-f]{40}", a.tools_commit or ""):
            raise gtp.LicenseError("--tools-commit must be a full lowercase 40-hex commit SHA (no names or abbreviations)")
        repo = os.path.abspath(a.repo)
        try:
            typ = git(repo, "cat-file", "-t", a.tools_commit).decode().strip()
        except (subprocess.CalledProcessError, gtp.LicenseError):
            typ = None
        if typ != "commit":
            raise gtp.LicenseError("--tools-commit %s is not a commit in %s" % (a.tools_commit, a.repo))
        rec["tools_sha256"] = tool_digests(repo, a.tools_commit)
        rec["tools_commit"] = a.tools_commit
        rec["tools_equal_to_commit"] = True
        raw_c, raw_r = gtp.read(a.candidate), gtp.read(a.release)
        observed = {"candidate": gtp.sha256(raw_c), "release": gtp.sha256(raw_r)}
        rec["observed"] = dict(observed)
        if observed["candidate"] != expected["candidate"]:
            raise gtp.LicenseError("the candidate SBOM %s is not the approved candidate %s (replaced candidate)" % (
                observed["candidate"], expected["candidate"]))
        if observed["release"] != expected["release"]:
            raise gtp.LicenseError("the release SBOM %s is not the release SBOM to verify %s" % (
                observed["release"], expected["release"]))
        est = verify_finalize(json.loads(raw_c), json.loads(raw_r))
        observed.update(artifact=est["artifact_sha256"], executable=est["executable_sha256"],
                        source_sums=est["source_sums_sha256"])
        rec["observed"] = dict(observed)
        rec["established"] = est
        rel = json.loads(raw_r)
        rec["artifact_source_commit"] = {p["name"]: p["value"] for p in rel["metadata"]["component"]["properties"]}.get(
            "sinter:commit")
        for n in ("artifact", "executable", "source_sums"):
            if observed[n] != expected[n]:
                raise gtp.LicenseError("the release SBOM records %s-sha256 %s, the approved value is %s" % (
                    n.replace("_", "-"), observed[n], expected[n]))
        rec["verdict"] = "RELEASE-VERIFIED"
    except (gtp.LicenseError, OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError) as e:
        rec["error"] = str(e)
    err = write_new(a.record, rec)
    if err:
        print("SBOM VERIFY-RELEASE FAIL: the record cannot be written (%s)" % err)
        return 1
    if rec["verdict"] != "RELEASE-VERIFIED":
        print("SBOM VERIFY-RELEASE FAIL: %s" % rec["error"])
        return 1
    print("SBOM VERIFY-RELEASE RELEASE-VERIFIED: release %s (candidate %s; artifact %s; executable %s; "
          "source sums %s; tools %s) record %s" % (
              rec["observed"]["release"], rec["observed"]["candidate"], rec["observed"]["artifact"],
              rec["observed"]["executable"], rec["observed"]["source_sums"], rec["tools_commit"], a.record))
    return 0


def record_structure(rec):
    """check-record's structure rules (raises LicenseError): what the record itself claims."""
    if not isinstance(rec, dict):
        raise gtp.LicenseError("not a record object")
    if rec.get("mode") != "release" or rec.get("tool") != "gen_sbom.py verify-release":
        raise gtp.LicenseError("mode %r: a %s record is not a release verification" % (
            rec.get("mode"), rec.get("tool")))
    if rec.get("verdict") != "RELEASE-VERIFIED":
        raise gtp.LicenseError("verdict %r" % rec.get("verdict"))
    exp, obs = rec.get("expected") or {}, rec.get("observed") or {}
    for n in RELEASE_EXPECT:
        if not re.fullmatch(r"[0-9a-f]{64}", str(exp.get(n))) or exp.get(n) != obs.get(n):
            raise gtp.LicenseError("%s: expected %s, observed %s" % (n, exp.get(n), obs.get(n)))
    if not re.fullmatch(r"[0-9a-f]{40}", str(rec.get("tools_commit"))) or rec.get("tools_equal_to_commit") is not True:
        raise gtp.LicenseError("the verifier is not bound to a full tools commit")
    td = rec.get("tools_sha256")
    if not isinstance(td, dict) or set(td) != set(TOOLS):
        raise gtp.LicenseError("tool digests incomplete")
    for t in TOOLS:
        if not isinstance(td[t], str) or not re.fullmatch(r"[0-9a-f]{64}", td[t]):
            raise gtp.LicenseError("tool digest of %s is not a lowercase SHA-256" % t)
    if not re.fullmatch(r"[0-9a-f]{40}", str(rec.get("artifact_source_commit"))):
        raise gtp.LicenseError("artifact_source_commit is not a full commit SHA")


def main_verify_record(a):
    """verify-record (module docstring): the record is trusted only through independent evidence."""
    try:
        want = {n: getattr(a, "expect_" + n) for n in RELEASE_EXPECT}
        for n, v in list(want.items()) + [("record", a.expect_record_sha256)]:
            if not re.fullmatch(r"[0-9a-f]{64}", v or ""):
                raise gtp.LicenseError("--expect-%s-sha256 is not a lowercase SHA-256" % n.replace("_", "-"))
        if not re.fullmatch(r"[0-9a-f]{40}", a.expect_tools_commit or ""):
            raise gtp.LicenseError("--expect-tools-commit must be a full lowercase 40-hex commit SHA")
        raw = gtp.read(a.record)
        if gtp.sha256(raw) != a.expect_record_sha256:
            raise gtp.LicenseError("the record %s is not the approved record %s (replaced or altered record)" % (
                gtp.sha256(raw), a.expect_record_sha256))
        rec = json.loads(raw)
        record_structure(rec)
        for n in RELEASE_EXPECT:
            if rec["expected"][n] != want[n]:
                raise gtp.LicenseError("the record's %s value %s is not the approved %s" % (n, rec["expected"][n], want[n]))
        if rec["tools_commit"] != a.expect_tools_commit:
            raise gtp.LicenseError("the record was made with tools %s, not the approved %s" % (
                rec["tools_commit"], a.expect_tools_commit))
        repo = os.path.abspath(a.repo)
        for t in TOOLS:
            try:
                blob = git(repo, "show", "%s:release/third-party/%s" % (a.expect_tools_commit, t))
            except (subprocess.CalledProcessError, gtp.LicenseError):
                raise gtp.LicenseError("release/third-party/%s cannot be read at %s" % (t, a.expect_tools_commit))
            if gtp.sha256(blob) != rec["tools_sha256"][t]:
                raise gtp.LicenseError("the record's digest of %s is not the one of %s (forged tool digest)" % (
                    t, a.expect_tools_commit))
    except (gtp.LicenseError, OSError, ValueError, KeyError, TypeError) as e:
        print("SBOM VERIFY-RECORD FAIL: %s" % e)
        return 1
    print("SBOM VERIFY-RECORD VERIFIED: record %s = the approved digest; release %s, candidate %s, artifact %s, "
          "executable %s, source sums %s; tool digests recomputed at %s (code identity, not a signature)" % (
              a.expect_record_sha256, want["release"], want["candidate"], want["artifact"], want["executable"],
              want["source_sums"], a.expect_tools_commit))
    return 0


def main_check_record(path):
    """exit 0 only for a complete RELEASE-VERIFIED verify-release record (module docstring); structure only."""
    try:
        rec = json.loads(gtp.read(path))
        record_structure(rec)
    except (gtp.LicenseError, OSError, ValueError, AttributeError) as e:
        print("SBOM CHECK-RECORD FAIL: %s" % e)
        return 1
    print("SBOM CHECK-RECORD OK (structure only; not proof that the record is authentic: use verify-record): "
          "release verification of %s with tools %s" % (rec["observed"]["release"], rec["tools_commit"]))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
