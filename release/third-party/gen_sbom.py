#!/usr/bin/env python3
"""CycloneDX 1.5 SBOM of the Sinter release executable, in two stages.

candidate  From the commit alone: the crates, native code and Rust standard
           library that THIRD-PARTY-LICENSES lists (the same selection, from
           gen_third_party.py), their Cargo.lock checksums, the dependency
           graph and the vendored libssh2 pedigree. What only the release
           builder can establish (the executable's dynamic libraries, the
           OpenSSL version it binds to, the artifact hashes) is recorded as
           undetermined, never guessed.
finalize   Candidate + the release builder's build evidence (SHA256SUMS,
           binary.sha256, version.txt, abi.txt): adds the artifact and
           executable hashes and the recorded dynamic linkage; refuses a
           candidate of another commit, a failed ABI verdict or missing
           evidence. Only a finalized SBOM describes a release artifact.

A generated SBOM is an inventory, not a vulnerability verdict.

  gen_sbom.py candidate --commit SHA [--repo DIR] [--target T] [--out FILE]
  gen_sbom.py finalize --candidate FILE --build-evidence DIR --version V
              --commit SHA [--out FILE]
Exit 0 = written; 1 = refused; 64 = usage.
"""
import argparse
import hashlib
import json
import os
import re
import sys
import uuid

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import gen_third_party as gtp  # noqa: E402

UNDETERMINED = "undetermined: set by finalize from the release builder's evidence"
NS = uuid.UUID("6c1f3a3e-86a1-4c6b-9e55-6b1d7d1e2a86")  # fixed namespace: serial numbers depend on content only


def prop(name, value):
    return {"name": "sinter:" + name, "value": value}


def purl(p):
    return "pkg:cargo/%s@%s" % (p["name"], p["version"])


def candidate(repo, target, commit):
    if not re.fullmatch(r"[0-9a-f]{40}", commit or ""):
        raise gtp.LicenseError("--commit must be a full SHA-1")
    info = {}
    doc = gtp.generate(repo, target, None, info)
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
                          "properties": [prop("commit", commit), prop("target", target),
                                         prop("artifact", "sinter-v%s-linux-x86_64.tar.gz" % rootp["version"]),
                                         prop("artifact-sha256", UNDETERMINED),
                                         prop("executable-sha256", UNDETERMINED),
                                         prop("dynamic-libraries", UNDETERMINED)]},
            "properties": [prop("sbom-kind", "candidate"),
                           prop("cargo-lock-sha256", gtp.sha256(lock)),
                           prop("cargo-lock-third-party-sha256", gtp.lock_digest(lock, rootp["name"])),
                           prop("third-party-licenses-sha256", gtp.sha256(doc.encode("utf-8"))),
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


def finalize(cand, ev, version, commit):
    props = {p["name"]: p["value"] for p in cand["metadata"]["component"]["properties"]}
    kind = {p["name"]: p["value"] for p in cand["metadata"]["properties"]}
    if kind.get("sinter:sbom-kind") != "candidate":
        raise gtp.LicenseError("not a candidate SBOM")
    if props.get("sinter:commit") != commit:
        raise gtp.LicenseError("the candidate is for commit %s, not %s" % (props.get("sinter:commit"), commit))
    if cand["metadata"]["component"]["version"] != version:
        raise gtp.LicenseError("the candidate is for version %s, not %s" % (cand["metadata"]["component"]["version"], version))

    def rd(n):
        try:
            return gtp.read(os.path.join(ev, n)).decode("utf-8")
        except OSError:
            raise gtp.LicenseError("build evidence %s is missing" % n)
    sums, binsha, ver, abi = rd("SHA256SUMS"), rd("binary.sha256"), rd("version.txt"), rd("abi.txt")
    tar = "sinter-v%s-linux-x86_64.tar.gz" % version
    m = re.fullmatch(r"([0-9a-f]{64}) [ *]%s\n?" % re.escape(tar), sums)
    if not m:
        raise gtp.LicenseError("SHA256SUMS does not hold exactly %s" % tar)
    exe = re.match(r"([0-9a-f]{64})\b", binsha)
    if not exe:
        raise gtp.LicenseError("binary.sha256 has no executable SHA-256")
    if ver.strip() != "sinter %s" % version:
        raise gtp.LicenseError("version.txt is not 'sinter %s'" % version)
    if not re.search(r"^abi_verdict=OK$", abi, re.M):
        raise gtp.LicenseError("the ABI verdict is not OK")
    needed = re.search(r"^NEEDED \(excluding ld-linux\): (.*)$", abi, re.M)
    if not needed or not needed.group(1).strip():
        raise gtp.LicenseError("abi.txt records no NEEDED list")
    libs = needed.group(1).split()
    if any(l.startswith("libz.") for l in libs):
        raise gtp.LicenseError("the executable needs a shared zlib; the candidate says static")
    ossl = re.search(r"^OPENSSL: (.*)$", abi, re.M)
    out = json.loads(json.dumps(cand))
    for p in out["metadata"]["component"]["properties"]:
        if p["name"] == "sinter:artifact-sha256":
            p["value"] = m.group(1)
        elif p["name"] == "sinter:executable-sha256":
            p["value"] = exe.group(1)
        elif p["name"] == "sinter:dynamic-libraries":
            p["value"] = " ".join(libs)
    out["metadata"]["component"]["hashes"] = [{"alg": "SHA-256", "content": exe.group(1)}]
    for p in out["metadata"]["properties"]:
        if p["name"] == "sinter:sbom-kind":
            p["value"] = "release"
    for c in out["components"]:
        if c["bom-ref"] == "system:openssl":
            for p in c["properties"]:
                if p["name"] == "sinter:version":
                    p["value"] = ("symbol versions required by the executable: %s; the library itself is the "
                                  "target system's" % (ossl.group(1).strip() if ossl else "not recorded"))
    out.pop("serialNumber", None)
    out["serialNumber"] = "urn:uuid:%s" % uuid.uuid5(NS, json.dumps(out, sort_keys=True))
    return out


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
    f.add_argument("--out")
    a = ap.parse_args(argv)
    try:
        if a.cmd == "candidate":
            bom = candidate(os.path.abspath(a.repo), a.target, a.commit)
        else:
            bom = finalize(json.loads(gtp.read(a.candidate)), a.build_evidence, a.version, a.commit)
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


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
