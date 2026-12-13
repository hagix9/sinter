"""release/third-party/gen_sbom.py (#86, #87 M-02).

candidate: read from `git archive` of the commit only; a short, unknown or
non-commit id refuses, and an uncommitted change of an input does not enter it.
finalize: the release SBOM only after verify-artifact.sh accepted the build
evidence, and only when the artifact itself (its SHA-256, the executable equal
to the builder's frozen hash, the license documents equal to the candidate's),
the executable's ELF (exact DT_NEEDED, no RPATH/RUNPATH, GLIBC <= 2.34,
OPENSSL_3.0.0 only, libssh2 and zlib defined, the libssh2 patch level), the
builder's source sums (equal to the commit's) and the toolchain all agree with
the candidate. Evidence of another artifact or commit refuses.

Synthetic repository, build evidence and a minimal x86-64 ELF built here (no
cargo, no builder). The candidate of the real tree is produced by
`gen_sbom.py candidate` (evidence of #86 and #87).

Run: python3 -m unittest discover -s release/tests
"""
import hashlib
import io
import json
import os
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "third-party"))
import gen_sbom as s  # noqa: E402
import gen_third_party as gtp  # noqa: E402

V = "9.9.9"
N = "sinter-v%s-linux-x86_64" % V
TAR = N + ".tar.gz"
NEEDED = ["libssl.so.3", "libcrypto.so.3", "libgcc_s.so.1", "libm.so.6", "libc.so.6", "ld-linux-x86-64.so.2"]
VNEED = {"libssl.so.3": ["OPENSSL_3.0.0"], "libcrypto.so.3": ["OPENSSL_3.0.0"],
         "libc.so.6": ["GLIBC_2.2.5", "GLIBC_2.34"], "libm.so.6": ["GLIBC_2.29"]}
SYMS = ["libssh2_session_init_ex", "libssh2_init", "inflate", "deflate", "crc32"]
PATCH3 = b"\xf3\x0f\x1e\xfa\xb8\x03\x00\x00\x00\xc3"


def sha(b):
    return hashlib.sha256(b).hexdigest()


def elf(needed=NEEDED, vneed=VNEED, syms=SYMS, patch=PATCH3, runpath=None, interp="/lib64/ld-linux-x86-64.so.2",
        machine=0x3E, cls=2, osabi=0, e_type=3):
    """A minimal x86-64 ELF with .interp, .dynamic, .gnu.version_r, .symtab and .text (the keyword
    arguments make the negative cases of verify-artifact.sh, v1.18.1 M-87-1)."""
    dynstr = bytearray(b"\0")

    def ds(t):
        o = len(dynstr)
        dynstr.extend(t.encode() + b"\0")
        return o
    dyn = b"".join(struct.pack("<qQ", 1, ds(n)) for n in needed)
    if runpath:
        dyn += struct.pack("<qQ", 29, ds(runpath))
    dyn += struct.pack("<qQ", 0, 0)
    vr = b""
    libs = list(vneed.items())
    for i, (lib, vs) in enumerate(libs):
        aux = b""
        for j, v in enumerate(vs):
            aux += struct.pack("<IHHII", 0, 0, 0, ds(v), 16 if j < len(vs) - 1 else 0)
        nxt = 0 if i == len(libs) - 1 else 16 + len(aux)
        vr += struct.pack("<HHIII", 1, len(vs), ds(lib), 16, nxt) + aux
    text = b""
    strtab = bytearray(b"\0")
    symtab = b"\0" * 24
    TEXT_ADDR = 0x1000
    for n in syms + (["libssh2_sinter_exit_patch_level"] if patch is not None else []):
        body = patch if n == "libssh2_sinter_exit_patch_level" else b"\xc3"
        o = len(strtab)
        strtab.extend(n.encode() + b"\0")
        symtab += struct.pack("<IBBHQQ", o, 0x12, 0, 6, TEXT_ADDR + len(text), len(body))
        text += body
    names = bytearray(b"\0")

    def nm(t):
        o = len(names)
        names.extend(t.encode() + b"\0")
        return o
    secs = [("", 0, b"", 0, 0), (".dynstr", 3, bytes(dynstr), 0, 0), (".dynamic", 6, dyn, 1, 16),
            (".gnu.version_r", 0x6FFFFFFE, vr, 1, 0), (".strtab", 3, bytes(strtab), 0, 0),
            (".symtab", 2, symtab, 4, 24), (".text", 1, text, 0, 0)]
    if interp is not None:
        secs.append((".interp", 1, interp.encode() + b"\0", 0, 0))
    sec_names = [nm(x[0]) for x in secs]
    shstr = nm(".shstrtab")
    secs.append((".shstrtab", 3, bytes(names), 0, 0))
    sec_names.append(shstr)
    body, offs = b"", []
    for x in secs:
        offs.append(64 + len(body))
        body += x[2]
    shoff = 64 + len(body)
    h = b"\x7fELF" + bytes([cls, 1, 1, osabi]) + b"\0" * 8
    h += struct.pack("<HHIQQQIHHHHHH", e_type, machine, 1, 0, 0, shoff, 0, 64, 56, 0, 64, len(secs), len(secs) - 1)
    sh = b""
    for i, x in enumerate(secs):
        addr = TEXT_ADDR if x[0] == ".text" else 0
        sh += struct.pack("<IIQQQQIIQQ", sec_names[i], x[1], 0, addr, offs[i] if i else 0, len(x[2]), x[3], 0, 0, x[4])
    return h + body + sh


def git(repo, *a):
    return subprocess.run(["git", "-C", repo] + list(a), check=True, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE).stdout.decode().strip()


class FinalizeFixture(unittest.TestCase):
    """Synthetic repository, candidate and build evidence (no tests of its own)."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="sbom-")
        self.addCleanup(shutil.rmtree, self.tmp)
        self.repo = os.path.join(self.tmp, "repo")
        os.makedirs(self.repo)
        git(self.repo, "init", "-q")
        with open(os.path.join(self.repo, "notes.txt"), "w") as h:
            h.write("synthetic\n")
        os.makedirs(os.path.join(self.repo, "src"))
        with open(os.path.join(self.repo, "src", "main.rs"), "w") as h:
            h.write("fn main() {}\n")
        git(self.repo, "add", "-A")
        git(self.repo, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "-m", "fixture")
        self.commit = git(self.repo, "rev-parse", "HEAD")
        self.tree = git(self.repo, "rev-parse", "HEAD^{tree}")
        self.sums = s.source_sums(s.archive_files(s.commit_archive(self.repo, self.commit)))
        self.ev = os.path.join(self.tmp, "ev")
        os.makedirs(self.ev)
        self.doc = b"THIRD-PARTY LICENSES synthetic\n"
        self.std = b"<html>Rust COPYRIGHT</html>\n"
        self.exe = elf()
        self.verify = lambda ev, v, repo, c: (0, "...\nVERIFY-ARTIFACT OK\n")

    def cand(self, **over):
        p = lambda n, v: {"name": "sinter:" + n, "value": v}  # noqa: E731
        meta = {"commit": self.commit, "tree": self.tree, "target": "x86_64-unknown-linux-gnu", "toolchain": "1.98.1"}
        meta.update(over)
        return {
            "bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
            "serialNumber": "urn:uuid:" + "0" * 8 + "-0000-0000-0000-" + "0" * 12,
            "metadata": {"component": {"bom-ref": "pkg:cargo/sinter@" + V, "name": "sinter", "version": V,
                                       "properties": [p(k, v) for k, v in meta.items()] +
                                       [p("artifact-sha256", s.UNDETERMINED), p("executable-sha256", s.UNDETERMINED),
                                        p("dynamic-libraries", s.UNDETERMINED)]},
                         "properties": [p("sbom-kind", "candidate"), p("third-party-licenses-sha256", sha(self.doc)),
                                        p("third-party-licenses-rust-std-sha256", sha(self.std))]},
            "components": [
                {"bom-ref": "pkg:cargo/libssh2-sys@0.3.4", "name": "libssh2-sys",
                 "properties": [p("libssh2-patch-level", "3")],
                 "components": [{"bom-ref": "native:libssh2", "name": "libssh2", "properties": [p("linkage", "static")]}]},
                {"bom-ref": "pkg:cargo/libz-sys@1.1.33", "name": "libz-sys",
                 "components": [{"bom-ref": "native:zlib", "name": "zlib", "properties": [p("linkage", "static")]}]},
                {"bom-ref": "system:openssl", "name": "openssl", "properties": [p("version", s.UNDETERMINED)]}],
            "dependencies": [{"ref": "pkg:cargo/sinter@" + V, "dependsOn": ["pkg:cargo/libssh2-sys@0.3.4", "system:openssl"]}],
        }

    def evidence(self, exe=None, docs=None, sums=None, frozen=None, abi=None, builder=None, after=None, files=None):
        exe = self.exe if exe is None else exe
        members = {"sinter": exe, "THIRD-PARTY-LICENSES": self.doc, "THIRD-PARTY-LICENSES-rust-std.html": self.std}
        members.update(docs or {})
        t = os.path.join(self.ev, TAR)
        with tarfile.open(t, "w:gz", format=tarfile.USTAR_FORMAT) as tf:
            for name in sorted(members):
                m = tarfile.TarInfo(N + "/" + name)
                m.size, m.mode = len(members[name]), 0o755 if name == "sinter" else 0o644
                tf.addfile(m, io.BytesIO(members[name]))
        with open(t, "rb") as h:
            th = sha(h.read())
        fz = frozen or sha(exe)
        src = self.sums if sums is None else sums
        txt = {"SHA256SUMS": "%s  %s\n" % (th, TAR),
               "binary.sha256": "%s  target/release/sinter\nfresh_extraction_sha256=%s\n" % (fz, fz),
               "version.txt": "sinter %s\n" % V,
               "abi.txt": abi if abi is not None else
               "max GLIBC: GLIBC_2.34\nOPENSSL: OPENSSL_3.0.0 \n"
               "NEEDED (excluding ld-linux): libc.so.6 libcrypto.so.3 libgcc_s.so.1 libm.so.6 libssl.so.3 \nabi_verdict=OK\n",
               "builder.txt": builder if builder is not None else "## builder\nrustc 1.98.1 (48a229cea 2026-09-01)\n"}
        txt.update(files or {})
        for n, v in txt.items():
            with open(os.path.join(self.ev, n), "w") as h:
                h.write(v)
        for n, v in (("source-sums-remote.txt", src), ("source-sums-after.txt", src if after is None else after)):
            with open(os.path.join(self.ev, n), "wb") as h:
                h.write(v)

    def fin(self, cand=None, version=V, commit=None, sums_sha=None):
        out = s.finalize(cand or self.cand(), self.ev, version, commit or self.commit, self.repo,
                         sums_sha or sha(self.sums), self.verify)
        s.check(out)
        return out

    def refused(self, msg, **kw):
        with self.assertRaises(gtp.LicenseError) as e:
            self.fin(**kw)
        self.assertIn(msg, str(e.exception))

class Finalize(FinalizeFixture):
    def test_release_sbom_from_matching_evidence(self):
        self.evidence()
        out = self.fin()
        props = {p["name"]: p["value"] for p in out["metadata"]["component"]["properties"]}
        with open(os.path.join(self.ev, TAR), "rb") as h:
            self.assertEqual(props["sinter:artifact-sha256"], sha(h.read()))
        self.assertEqual(props["sinter:executable-sha256"], sha(self.exe))
        self.assertEqual(props["sinter:dynamic-libraries"], "libc.so.6 libcrypto.so.3 libgcc_s.so.1 libm.so.6 libssl.so.3")
        self.assertIn("max GLIBC_2.34", props["sinter:abi"])
        self.assertEqual({p["name"]: p["value"] for p in out["metadata"]["properties"]}["sinter:sbom-kind"], "release")
        self.assertIn("returns 3", json.dumps(out))
        self.assertNotIn(s.UNDETERMINED, json.dumps(out))
        self.assertEqual(out, self.fin())  # deterministic serial number

    def test_candidate_mismatch(self):
        self.evidence()
        other = git(self.repo, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit-tree", self.tree, "-m", "other")
        self.refused("not %s" % other, commit=other)
        self.refused("not 9.9.8", version="9.9.8")
        self.refused("not x86_64-unknown-linux-gnu", cand=self.cand(target="aarch64-unknown-linux-gnu"))
        self.refused("is for tree", cand=self.cand(tree="0" * 40))
        self.refused("does not record rustc 1.98.2", cand=self.cand(toolchain="1.98.2"))
        c = self.cand()
        c["metadata"]["properties"][0]["value"] = "release"
        self.refused("not a candidate SBOM", cand=c)

    def test_verify_artifact_must_accept(self):
        self.evidence()
        self.verify = lambda ev, v, repo, c: (1, "FAIL unexpected members\nVERIFY-ARTIFACT FAIL\n")
        self.refused("verify-artifact.sh did not accept")
        self.verify = lambda ev, v, repo, c: (0, "no verdict line\n")
        self.refused("verify-artifact.sh did not accept")

    def test_artifact_and_hash_mismatch(self):
        self.evidence(frozen="1" * 64)
        self.refused("is not the frozen executable")
        self.evidence(docs={"THIRD-PARTY-LICENSES": b"other\n"})
        self.refused("THIRD-PARTY-LICENSES in the artifact differs")
        self.evidence(docs={"THIRD-PARTY-LICENSES-rust-std.html": b"<html>other</html>\n"})
        self.refused("THIRD-PARTY-LICENSES-rust-std.html in the artifact differs")
        self.evidence(files={"SHA256SUMS": "%s  %s\n" % ("b" * 64, TAR)})
        self.refused("SHA256SUMS does not hold exactly")
        self.evidence(files={"binary.sha256": "%s  sinter\n" % sha(self.exe)})
        self.refused("fresh extraction")
        self.evidence(files={"version.txt": "sinter 9.9.8\n"})
        self.refused("version.txt is not")

    def test_abi_mismatch(self):
        cases = [
            (dict(exe=elf(needed=NEEDED + ["libz.so.1"])), "DT_NEEDED is"),
            (dict(exe=elf(needed=NEEDED[1:])), "DT_NEEDED is"),
            (dict(exe=elf(runpath="/opt/lib")), "RPATH or RUNPATH"),
            (dict(exe=elf(vneed=dict(VNEED, **{"libc.so.6": ["GLIBC_2.35"]}))), "> GLIBC_2.34"),
            (dict(exe=elf(vneed=dict(VNEED, **{"libssl.so.3": ["OPENSSL_3.2.0"]}))), "not OPENSSL_3.0.0 only"),
            (dict(abi="NEEDED (excluding ld-linux): libc.so.6 \nabi_verdict=OK\n"), "does not record the executable's DT_NEEDED"),
            (dict(abi="max GLIBC: GLIBC_2.34\nNEEDED (excluding ld-linux): libc.so.6 libcrypto.so.3 libgcc_s.so.1 "
                      "libm.so.6 libssl.so.3 \nabi_verdict=STOP\n"), "ABI verdict is not OK"),
            (dict(abi="max GLIBC: GLIBC_2.17\nNEEDED (excluding ld-linux): libc.so.6 libcrypto.so.3 libgcc_s.so.1 "
                      "libm.so.6 libssl.so.3 \nabi_verdict=OK\n"), "maximum GLIBC"),
        ]
        for kw, msg in cases:
            with self.subTest(msg=msg):
                self.evidence(**kw)
                self.refused(msg)

    def test_static_linkage_and_patch_level(self):
        cases = [(elf(syms=[x for x in SYMS if x != "inflate"]), "inflate is not defined"),
                 (elf(syms=[x for x in SYMS if x != "libssh2_init"]), "libssh2_init is not defined"),
                 (elf(patch=None), "libssh2_sinter_exit_patch_level not found"),
                 (elf(patch=b"\xb8\x02\x00\x00\x00\xc3"), "returns 2, not 3"),
                 (elf(patch=b"\x31\xc0\xc3"), "returns None"),
                 (b"MZ not an elf", "not an ELF")]
        for exe, msg in cases:
            with self.subTest(msg=msg):
                self.evidence(exe=exe)
                self.refused(msg)

    def test_source_and_toolchain_mismatch(self):
        self.evidence(sums=self.sums + b"0" * 64 + b"  ./extra\n")
        self.refused("source sums are not the commit's", sums_sha=sha(self.sums + b"0" * 64 + b"  ./extra\n"))
        self.evidence()
        self.refused("source sums are not the commit's", sums_sha="2" * 64)
        self.evidence(after=self.sums + b"x")
        self.refused("source changed during the build")
        self.evidence(builder="rustc 1.97.0 (x 2026-01-01)\n")
        self.refused("does not record rustc 1.98.1")

    def test_missing_evidence(self):
        for n in ("abi.txt", "builder.txt", "source-sums-remote.txt", "source-sums-after.txt", TAR):
            with self.subTest(n=n):
                self.evidence()
                os.remove(os.path.join(self.ev, n))
                self.refused("%s is missing" % n)


class VerifyFinalize(FinalizeFixture):
    """v1.18.1 M-87-2: gen_sbom.py verify-finalize re-verifies a release SBOM from the two files."""

    def pair(self):
        self.evidence()
        cand = self.cand()
        return cand, self.fin(cand)

    def bad(self, rel, msg, cand=None, **kw):
        c = cand if cand is not None else self.cand()
        with self.assertRaises(gtp.LicenseError) as e:
            s.verify_finalize(c, rel, **kw)
        self.assertIn(msg, str(e.exception))

    def test_finalize_output_verifies(self):
        cand, rel = self.pair()
        got = s.verify_finalize(cand, rel, sha(open(os.path.join(self.ev, TAR), "rb").read()), sha(self.exe))
        self.assertEqual(got["dynamic_libraries"], " ".join(s.EXPECTED_NEEDED))
        self.assertEqual(got["libssh2_patch_level"], 3)

    def test_non_finalize_changes_are_detected(self):
        cand, rel = self.pair()

        def edit(fn):
            r = json.loads(json.dumps(rel))
            fn(r)
            return r
        cases = [
            ("component added", lambda r: r["components"].append({"bom-ref": "pkg:cargo/evil@1", "name": "evil"})),
            ("component removed", lambda r: r["components"].pop(1)),
            ("dependency removed", lambda r: r["dependencies"][0]["dependsOn"].pop()),
            ("component renamed", lambda r: r["components"][0].update(name="libssh2-sys-x")),
            ("toolchain changed", lambda r: [p.update(value="1.0.0") for p in r["metadata"]["component"]["properties"]
                                             if p["name"] == "sinter:toolchain"]),
            ("extra top-level field", lambda r: r.update(note="x")),
            ("serial number", lambda r: r.update(serialNumber="urn:uuid:" + "1" * 8 + "-1111-1111-1111-" + "1" * 12)),
        ]
        for label, fn in cases:
            with self.subTest(label):
                self.bad(edit(fn), "differs from its re-finalized candidate")

    def test_finalize_values_are_checked(self):
        cand, rel = self.pair()

        def setp(name, value):
            r = json.loads(json.dumps(rel))
            for p in r["metadata"]["component"]["properties"]:
                if p["name"] == name:
                    p["value"] = value
            return r
        self.bad(setp("sinter:artifact-sha256", "x"), "artifact-sha256 is not a SHA-256")
        self.bad(setp("sinter:dynamic-libraries", "libc.so.6"), "dynamic-libraries")
        abi = "DT_NEEDED %s; no RPATH/RUNPATH; max GLIBC_2.35; OPENSSL_3.0.0" % " ".join(s.EXPECTED_NEEDED)
        self.bad(setp("sinter:abi", abi), "GLIBC_2.35")
        abi = "DT_NEEDED %s; no RPATH/RUNPATH; max GLIBC_2.34; OPENSSL_3.0.0 OPENSSL_3.2.0" % " ".join(s.EXPECTED_NEEDED)
        self.bad(setp("sinter:abi", abi), "OPENSSL_3.0.0 only")
        self.bad(setp("sinter:abi", "something else"), "not in the finalize form")
        self.bad(rel, "is not the expected", expect_art="0" * 64)
        self.bad(rel, "is not the expected", expect_exe="0" * 64)

    def test_kinds_and_candidate_state(self):
        cand, rel = self.pair()
        self.bad(cand, "is not kind release")
        self.bad(rel, "is not kind candidate", cand=rel)
        c = self.cand(**{"artifact-sha256": "0" * 64})
        c["metadata"]["component"]["properties"] = [p for p in c["metadata"]["component"]["properties"]
                                                    if not (p["name"] == "sinter:artifact-sha256" and p["value"] == s.UNDETERMINED)]
        self.bad(rel, "is not undetermined", cand=c)

    def test_patch_level(self):
        cand, rel = self.pair()
        c = self.cand()
        c["components"][0]["properties"][0]["value"] = "4"
        self.bad(rel, "libssh2 patch level", cand=c)

    def test_cli_record_and_replaced_verifier(self):
        cand, rel = self.pair()
        cf, rf = os.path.join(self.tmp, "c.json"), os.path.join(self.tmp, "r.json")
        for f, b in ((cf, cand), (rf, rel)):
            with open(f, "w") as h:
                json.dump(b, h)
        tool = os.path.join(os.path.dirname(HERE), "third-party", "gen_sbom.py")
        rec = os.path.join(self.tmp, "rec.json")
        p = subprocess.run([sys.executable, "-I", tool, "verify-finalize", "--candidate", cf, "--release", rf,
                            "--record", rec], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        self.assertEqual(p.returncode, 0, p.stdout)
        self.assertIn("CONSISTENT", p.stdout)
        self.assertIn("not a release verification", p.stdout)
        self.assertNotIn("RELEASE-VERIFIED", p.stdout)
        r = json.load(open(rec))
        self.assertEqual((r["verdict"], r["mode"]), ("CONSISTENT", "consistency"))
        self.assertEqual(r["inputs"]["release_sha256"], sha(open(rf, "rb").read()))
        self.assertEqual(sorted(r["tools_sha256"]), sorted(s.TOOLS))
        # the fixture commit has no release/third-party/: the running verifier cannot be matched -> FAIL
        p = subprocess.run([sys.executable, "-I", tool, "verify-finalize", "--candidate", cf, "--release", rf,
                            "--tools-commit", self.commit, "--repo", self.repo], stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, text=True)
        self.assertEqual(p.returncode, 1, p.stdout)
        self.assertIn("cannot be read at", p.stdout)
        # a commit whose verifier differs from the running one -> FAIL (replaced verifier)
        os.makedirs(os.path.join(self.repo, "release", "third-party"))
        for t in s.TOOLS:
            with open(os.path.join(self.repo, "release", "third-party", t), "w") as h:
                h.write("# another verifier\n")
        git(self.repo, "add", "-A")
        git(self.repo, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "-m", "tools")
        p = subprocess.run([sys.executable, "-I", tool, "verify-finalize", "--candidate", cf, "--release", rf,
                            "--tools-commit", git(self.repo, "rev-parse", "HEAD"), "--repo", self.repo],
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        self.assertEqual(p.returncode, 1, p.stdout)
        self.assertIn("replaced verifier", p.stdout)
        # an existing record is never overwritten
        p = subprocess.run([sys.executable, "-I", tool, "verify-finalize", "--candidate", cf, "--release", rf,
                            "--record", rec], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        self.assertEqual(p.returncode, 1, p.stdout)


    def test_isolated_run_writes_no_bytecode_cache(self):
        # P71-M01: the formal gate sets PYTHONDONTWRITEBYTECODE=1, which `python3 -I` ignores; the tool
        # imports its sibling modules, so without its own setting their caches are written beside the
        # sources and the gate's clean-checkout check fails. A fresh copy of the tools has no cache yet.
        # (A Python with a pycache prefix, such as the macOS Command Line Tools one, never writes beside
        # the sources: there this passes without the setting too; a Linux CPython detects its removal.)
        cand, rel = self.pair()
        cf, rf = os.path.join(self.tmp, "c.json"), os.path.join(self.tmp, "r.json")
        for f, b in ((cf, cand), (rf, rel)):
            with open(f, "w") as h:
                json.dump(b, h)
        td = os.path.join(self.tmp, "tools")
        os.makedirs(td)
        for t in s.TOOLS:
            shutil.copy(os.path.join(os.path.dirname(HERE), "third-party", t), td)
        p = subprocess.run([sys.executable, "-I", os.path.join(td, "gen_sbom.py"), "verify-finalize",
                            "--candidate", cf, "--release", rf], stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, text=True)
        self.assertEqual(p.returncode, 0, p.stdout)
        self.assertIn("CONSISTENT", p.stdout)
        self.assertEqual(sorted(os.listdir(td)), sorted(s.TOOLS))


class ReleaseFixture(FinalizeFixture):
    """A release SBOM, its candidate, the evidence and a verifier commit (VerifyRelease, VerifyRecord)."""

    TOOL = os.path.join(os.path.dirname(HERE), "third-party", "gen_sbom.py")

    def setUp(self):
        super().setUp()
        self.evidence()
        self.c = self.cand()
        self.r = self.fin(self.c)
        self.cf, self.rf = os.path.join(self.tmp, "c.json"), os.path.join(self.tmp, "r.json")
        for f, b in ((self.cf, self.c), (self.rf, self.r)):
            with open(f, "w") as h:
                json.dump(b, h)
        # a verifier commit holding the running tools (it differs from the artifact's source commit)
        td = os.path.join(self.repo, "release", "third-party")
        os.makedirs(td)
        for t in s.TOOLS:
            shutil.copy(os.path.join(os.path.dirname(self.TOOL), t), td)
        git(self.repo, "add", "-A")
        git(self.repo, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "-m", "tools")
        self.tools = git(self.repo, "rev-parse", "HEAD")
        self.exp = {"candidate": sha(open(self.cf, "rb").read()), "release": sha(open(self.rf, "rb").read()),
                    "artifact": sha(open(os.path.join(self.ev, TAR), "rb").read()), "executable": sha(self.exe),
                    "source_sums": sha(self.sums)}
        self.n = 0

    def run_release(self, drop=None, tools=None, **over):
        exp = dict(self.exp, **over)
        self.n += 1
        rec = os.path.join(self.tmp, "release-%d.json" % self.n)
        cmd = [sys.executable, "-I", self.TOOL, "verify-release", "--candidate", self.cf, "--release", self.rf,
               "--tools-commit", tools or self.tools, "--repo", self.repo, "--record", rec]
        for n, v in exp.items():
            if n != drop:
                cmd += ["--expect-%s-sha256" % n.replace("_", "-"), v]
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        return p, rec, (json.load(open(rec)) if os.path.exists(rec) else None)

    def check_record(self, rec):
        return subprocess.run([sys.executable, "-I", self.TOOL, "check-record", rec],
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)



class VerifyRelease(ReleaseFixture):
    """v1.18.1 P2-M02: verify-release binds the release SBOM to independent approved values; a
    consistency result is never a release verification."""

    def test_release_verified(self):
        p, rec, r = self.run_release()
        self.assertEqual(p.returncode, 0, p.stdout)
        self.assertIn("RELEASE-VERIFIED", p.stdout)
        self.assertEqual((r["mode"], r["verdict"]), ("release", "RELEASE-VERIFIED"))
        self.assertEqual(r["expected"], self.exp)
        self.assertEqual(r["observed"], self.exp)
        self.assertEqual(r["tools_commit"], self.tools)
        self.assertEqual(r["artifact_source_commit"], self.commit)  # recorded apart from the tools commit
        self.assertNotEqual(r["tools_commit"], r["artifact_source_commit"])
        self.assertIn("does not establish that the commit is trustworthy or signed", r["tools_note"])
        self.assertEqual(sorted(r["tools_sha256"]), sorted(s.TOOLS))
        self.assertEqual(self.check_record(rec).returncode, 0)

    def test_every_expected_value_is_mandatory(self):
        for n in list(self.exp) + ["tools"]:
            with self.subTest(n):
                if n == "tools":
                    cmd = [sys.executable, "-I", self.TOOL, "verify-release", "--candidate", self.cf, "--release", self.rf,
                           "--record", os.path.join(self.tmp, "x.json")]
                    for k, v in self.exp.items():
                        cmd += ["--expect-%s-sha256" % k.replace("_", "-"), v]
                    p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
                else:
                    p, _, _ = self.run_release(drop=n)
                self.assertEqual(p.returncode, 64, p.stdout)
        p = subprocess.run([sys.executable, "-I", self.TOOL, "verify-release", "--candidate", self.cf, "--release", self.rf,
                            "--tools-commit", self.tools, "--repo", self.repo] +
                           [x for k, v in self.exp.items() for x in ("--expect-%s-sha256" % k.replace("_", "-"), v)],
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        self.assertEqual(p.returncode, 64, p.stdout)  # no --record

    def refused(self, p, rec, r, msg):
        self.assertEqual(p.returncode, 1, p.stdout)
        self.assertIn("SBOM VERIFY-RELEASE FAIL", p.stdout)
        self.assertIn(msg, p.stdout)
        self.assertNotIn("RELEASE-VERIFIED", p.stdout)
        self.assertEqual((r["mode"], r["verdict"]), ("release", "FAIL"))
        self.assertEqual(self.check_record(rec).returncode, 1)

    def test_mismatches_are_refused(self):
        z = "0" * 64
        for n, msg in (("candidate", "replaced candidate"), ("release", "not the release SBOM to verify"),
                       ("artifact", "artifact-sha256"), ("executable", "executable-sha256"),
                       ("source_sums", "source-sums-sha256")):
            with self.subTest(n):
                self.refused(*self.run_release(**{n: z}), msg)

    def test_malformed_values_are_refused(self):
        self.refused(*self.run_release(artifact="ABC"), "not a lowercase SHA-256")
        self.refused(*self.run_release(executable=self.exp["executable"].upper()), "not a lowercase SHA-256")
        for bad, msg in ((self.tools[:12], "full lowercase 40-hex"), ("HEAD", "full lowercase 40-hex"),
                         (self.tools.upper(), "full lowercase 40-hex"), ("1" * 40, "is not a commit"),
                         (git(self.repo, "rev-parse", "HEAD^{tree}"), "is not a commit")):
            with self.subTest(bad):
                self.refused(*self.run_release(tools=bad), msg)

    def test_replaced_candidate_file(self):
        c = json.loads(json.dumps(self.c))
        c["components"].append({"bom-ref": "pkg:cargo/evil@1", "name": "evil"})
        with open(self.cf, "w") as h:
            json.dump(c, h)
        self.refused(*self.run_release(), "replaced candidate")

    def test_replaced_verifier(self):
        with open(os.path.join(self.repo, "release", "third-party", "gen_sbom.py"), "a") as h:
            h.write("# changed\n")
        git(self.repo, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "-am", "other")
        self.refused(*self.run_release(tools=git(self.repo, "rev-parse", "HEAD")), "replaced verifier")

    def test_hashes_rewritten_consistently_in_the_sbom(self):
        # an SBOM whose artifact hash is rewritten and whose serial is recomputed is still consistent
        # with its candidate, so verify-finalize accepts it; verify-release refuses it
        est = s.verify_finalize(self.c, self.r)
        forged = s.apply_finalize(self.c, "1" * 64, est["executable_sha256"], est["dynamic_libraries"].split(),
                                  est["source_sums_sha256"], est["max_glibc"], est["openssl"].split(),
                                  est["libssh2_patch_level"])
        with open(self.rf, "w") as h:
            json.dump(forged, h)
        p = subprocess.run([sys.executable, "-I", self.TOOL, "verify-finalize", "--candidate", self.cf, "--release", self.rf],
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        self.assertEqual(p.returncode, 0, p.stdout)
        self.assertIn("CONSISTENT", p.stdout)
        self.refused(*self.run_release(), "not the release SBOM to verify")
        # even with the forged file's own hash supplied, the approved artifact hash does not match
        self.refused(*self.run_release(release=sha(open(self.rf, "rb").read())), "artifact-sha256")

    def test_consistency_record_is_not_a_release_verification(self):
        rec = os.path.join(self.tmp, "consistency.json")
        p = subprocess.run([sys.executable, "-I", self.TOOL, "verify-finalize", "--candidate", self.cf, "--release", self.rf,
                            "--tools-commit", self.tools, "--repo", self.repo, "--record", rec],
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        self.assertEqual(p.returncode, 0, p.stdout)
        k = self.check_record(rec)
        self.assertEqual(k.returncode, 1, k.stdout)
        self.assertIn("not a release verification", k.stdout)
        # a consistency record relabelled by hand is still incomplete
        r = json.load(open(rec))
        r.update(verdict="RELEASE-VERIFIED")
        with open(rec, "w") as h:
            json.dump(r, h)
        self.assertEqual(self.check_record(rec).returncode, 1)
        r.update(mode="release", tool="gen_sbom.py verify-release")
        with open(rec, "w") as h:
            json.dump(r, h)
        self.assertEqual(self.check_record(rec).returncode, 1)

    def test_record_is_not_overwritten(self):
        rec = os.path.join(self.tmp, "kept.json")
        with open(rec, "w") as h:
            h.write("earlier\n")
        cmd = [sys.executable, "-I", self.TOOL, "verify-release", "--candidate", self.cf, "--release", self.rf,
               "--tools-commit", self.tools, "--repo", self.repo, "--record", rec]
        for k, v in self.exp.items():
            cmd += ["--expect-%s-sha256" % k.replace("_", "-"), v]
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        self.assertEqual(p.returncode, 1, p.stdout)
        self.assertIn("cannot be written", p.stdout)
        self.assertNotIn("RELEASE-VERIFIED", p.stdout)
        self.assertEqual(open(rec).read(), "earlier\n")
        self.assertEqual([f for f in os.listdir(self.tmp) if ".tmp-" in f], [])


class VerifyRecord(ReleaseFixture):
    """v1.18.1 Phase 3 (P2R1-N02): check-record is a structure check only; verify-record trusts a saved
    record only through independent evidence (the approved record digest, values and tools commit)."""

    def setUp(self):
        super().setUp()
        p, self.rec, self.r = self.run_release()
        self.assertEqual(p.returncode, 0, p.stdout)
        self.rsha = sha(open(self.rec, "rb").read())

    def vrec(self, rec=None, rsha=None, tools=None, drop=None, **over):
        exp = dict(self.exp, **over)
        cmd = [sys.executable, "-I", self.TOOL, "verify-record", rec or self.rec, "--repo", self.repo]
        if drop != "record":
            cmd += ["--expect-record-sha256", rsha or self.rsha]
        if drop != "tools":
            cmd += ["--expect-tools-commit", tools or self.tools]
        for n, v in exp.items():
            if n != drop:
                cmd += ["--expect-%s-sha256" % n.replace("_", "-"), v]
        return subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)

    def forge(self, edit):
        r = json.load(open(self.rec))
        edit(r)
        f = os.path.join(self.tmp, "forged-%d.json" % self.n)
        self.n += 1
        with open(f, "w") as h:
            json.dump(r, h)
        return f, sha(open(f, "rb").read())

    def test_verified_against_independent_evidence(self):
        p = self.vrec()
        self.assertEqual(p.returncode, 0, p.stdout)
        self.assertIn("SBOM VERIFY-RECORD VERIFIED", p.stdout)
        self.assertIn("not a signature", p.stdout)

    def test_check_record_says_it_is_structure_only(self):
        p = self.check_record(self.rec)
        self.assertEqual(p.returncode, 0, p.stdout)
        self.assertIn("structure only", p.stdout)

    def test_every_independent_value_is_mandatory(self):
        for d in ["record", "tools"] + list(self.exp):
            p = self.vrec(drop=d)
            self.assertEqual(p.returncode, 64, (d, p.stdout))

    def test_record_not_the_approved_one(self):
        p = self.vrec(rsha="0" * 64)
        self.assertEqual(p.returncode, 1, p.stdout)
        self.assertIn("not the approved record", p.stdout)

    def test_record_values_differ_from_the_approved_ones(self):
        for n in self.exp:
            p = self.vrec(**{n: "e" * 64})
            self.assertEqual(p.returncode, 1, (n, p.stdout))
            self.assertIn("is not the approved", p.stdout)

    def test_forged_record_with_its_own_digest(self):
        """A record rewritten consistently passes check-record but not verify-record."""
        def edit(r):
            for k in ("expected", "observed"):
                r[k]["artifact"] = "a" * 64
        f, fsha = self.forge(edit)
        self.assertEqual(self.check_record(f).returncode, 0)  # the structure is fine
        p = self.vrec(rec=f, rsha=fsha)
        self.assertEqual(p.returncode, 1, p.stdout)
        self.assertIn("artifact value", p.stdout)

    def test_forged_and_invalid_tool_digests(self):
        f, fsha = self.forge(lambda r: r["tools_sha256"].update({"gen_sbom.py": "b" * 64}))
        p = self.vrec(rec=f, rsha=fsha)
        self.assertEqual(p.returncode, 1, p.stdout)
        self.assertIn("forged tool digest", p.stdout)
        f, fsha = self.forge(lambda r: r["tools_sha256"].update({"gen_sbom.py": "not-a-digest"}))
        self.assertEqual(self.check_record(f).returncode, 1)
        p = self.vrec(rec=f, rsha=fsha)
        self.assertEqual(p.returncode, 1, p.stdout)
        self.assertIn("not a lowercase SHA-256", p.stdout)

    def test_other_tools_commit(self):
        p = self.vrec(tools=self.commit)
        self.assertEqual(p.returncode, 1, p.stdout)
        self.assertIn("not the approved", p.stdout)
        p = self.vrec(tools="ABC")
        self.assertEqual(p.returncode, 1, p.stdout)
        self.assertIn("full lowercase 40-hex", p.stdout)
        f, fsha = self.forge(lambda r: r.update(tools_commit=self.commit))
        p = self.vrec(rec=f, rsha=fsha, tools=self.commit)
        self.assertEqual(p.returncode, 1, p.stdout)
        self.assertIn("cannot be read at", p.stdout)

    def test_incomplete_or_consistency_record(self):
        f, fsha = self.forge(lambda r: r.pop("tools_sha256"))
        p = self.vrec(rec=f, rsha=fsha)
        self.assertEqual(p.returncode, 1, p.stdout)
        f, fsha = self.forge(lambda r: r.update(mode="consistency", verdict="CONSISTENT"))
        p = self.vrec(rec=f, rsha=fsha)
        self.assertEqual(p.returncode, 1, p.stdout)
        self.assertIn("not a release verification", p.stdout)


class CandidateSource(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="sbom-c-")
        self.addCleanup(shutil.rmtree, self.tmp)
        self.repo = self.tmp
        git(self.repo, "init", "-q")
        with open(os.path.join(self.repo, "Cargo.lock"), "w") as h:
            h.write("committed\n")
        git(self.repo, "add", "-A")
        git(self.repo, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "-m", "fixture")
        self.commit = git(self.repo, "rev-parse", "HEAD")

    def test_only_the_commit_is_read(self):
        with open(os.path.join(self.repo, "Cargo.lock"), "w") as h:
            h.write("uncommitted change\n")
        with open(os.path.join(self.repo, "untracked.txt"), "w") as h:
            h.write("x\n")
        files = s.archive_files(s.commit_archive(self.repo, self.commit))
        self.assertEqual(files, {"Cargo.lock": b"committed\n"})

    def test_commit_identity(self):
        self.assertEqual(s.commit_identity(self.repo, self.commit)[0], self.commit)
        tree = git(self.repo, "rev-parse", "HEAD^{tree}")
        for bad, msg in ((self.commit[:12], "full SHA-1"), ("0" * 40, "is not a commit"),
                         (tree, "is not a commit")):
            with self.subTest(bad=bad):
                with self.assertRaises(gtp.LicenseError) as e:
                    s.commit_identity(self.repo, bad)
                self.assertIn(msg, str(e.exception))

    def test_source_sums_format(self):
        files = {"b.txt": b"b", "a/x": b"x"}
        self.assertEqual(s.source_sums(files), ("%s  ./a/x\n%s  ./b.txt\n" % (sha(b"x"), sha(b"b"))).encode())


class Structure(unittest.TestCase):
    def test_dangling_or_duplicate_reference(self):
        c = {"metadata": {"component": {"bom-ref": "root"}}, "serialNumber": "urn:uuid:" + "0" * 36,
             "components": [{"bom-ref": "a"}], "dependencies": [{"ref": "root", "dependsOn": ["a", "missing"]}]}
        with self.assertRaises(gtp.LicenseError):
            s.check(c)
        c["dependencies"][0]["dependsOn"] = ["a"]
        c["components"].append({"bom-ref": "a"})
        with self.assertRaises(gtp.LicenseError):
            s.check(c)


if __name__ == "__main__":
    unittest.main()
