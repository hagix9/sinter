"""release/local-gate/verify-artifact.sh (#86 L-1): the release archive holds
exactly the expected members, including the third-party license documents of
release/third-party/ equal to the commit and generated from its Cargo.lock and
policy.json; any other member, a missing, empty or edited document, a secret,
a wrong checksum or an unsafe member fails. #87 M-01: an archive that fails a
pre-check (checksum, listing, path, duplicate, link, special or wrong-type
member) is never extracted: a `tar` spy first on PATH records every call and
the tests assert that no extraction was made.
v1.18.1 M-87-1: a version or ABI mismatch (the commit's Cargo.toml, version.txt,
abi.txt, the executable member's SHA-256 and ELF read in memory) is refused
before extraction too. v1.18.1 M-90-3: the extraction call names the members
with --no-recursion (GNU tar accepts it; the suite runs on Linux and macOS).

Uses a synthetic build-evidence directory and a temporary git repository
(no builder, no network). The executable is a minimal x86-64 ELF header.

Run: python3 -m unittest discover -s release/tests
"""
import hashlib
import io
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
SCRIPT = os.path.join(REPO, "release", "local-gate", "verify-artifact.sh")
sys.path.insert(0, os.path.join(REPO, "release", "third-party"))
sys.path.insert(0, HERE)
import gen_third_party as gtp  # noqa: E402
from test_sbom import elf as abi_elf  # noqa: E402
V = "9.9.9"
N = "sinter-v%s-linux-x86_64" % V
DOCS = ["README.md", "README.ja.md", "LICENSE-MIT", "LICENSE-APACHE"]
TP = ["THIRD-PARTY-LICENSES", "THIRD-PARTY-LICENSES-rust-std.html"]
# Built at run time so that no key marker is stored in this file.
SECRET = "-----BEGIN " + "OPENSSH PRIVATE KEY-----"


ABI_TXT = ("max GLIBC: GLIBC_2.34\nOPENSSL: OPENSSL_3.0.0 \n"
           "NEEDED (excluding ld-linux): libc.so.6 libcrypto.so.3 libgcc_s.so.1 libm.so.6 libssl.so.3 \nabi_verdict=OK\n")


def sha(b):
    return hashlib.sha256(b).hexdigest()


class VerifyArtifact(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="va-")
        self.addCleanup(shutil.rmtree, self.tmp)
        self.repo = os.path.join(self.tmp, "repo")
        os.makedirs(os.path.join(self.repo, "release", "third-party"))
        self.files = {}
        for f in DOCS + ["Cargo.lock"]:
            with open(os.path.join(REPO, f), "rb") as h:
                self.files[f] = h.read()
        self.files["release/third-party/policy.json"] = b'{"synthetic": true}\n'
        for f in ("gen_third_party.py", "elfinfo.py"):
            with open(os.path.join(REPO, "release", "third-party", f), "rb") as h:
                self.files["release/third-party/" + f] = h.read()
        self.files["Cargo.toml"] = ('[package]\nname = "sinter"\nversion = "%s"\n' % V).encode()
        self.doc = ("THIRD-PARTY LICENSES - Sinter (x86_64-unknown-linux-gnu)\n\nInputs:\n"
                    "  Cargo.lock sha256 %s (without the sinter version line)\n  policy.json sha256 %s\n\nalpha 1.0.0\n"
                    "  texts:    LICENSE-MIT = [T-001]\n\n[T-001]\nCopyright (c) 2020 Example Author\n"
                    "Permission is hereby granted, free of charge, to any person\n"
                    % (gtp.lock_digest(self.files["Cargo.lock"]), sha(self.files["release/third-party/policy.json"]))).encode()
        self.files["release/third-party/THIRD-PARTY-LICENSES"] = self.doc
        self.files["release/third-party/THIRD-PARTY-LICENSES-rust-std.html"] = b"<html>Rust COPYRIGHT</html>\n"
        self.commit = self.git_commit(self.files)
        self.ev = os.path.join(self.tmp, "ev")
        os.makedirs(self.ev)
        self.exe = abi_elf()
        self.abi = ABI_TXT
        self.version_txt = "sinter %s\n" % V

    def git(self, *a):
        return subprocess.run(["git", "-C", self.repo] + list(a), check=True, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE).stdout.decode().strip()

    def git_commit(self, files):
        if not os.path.isdir(os.path.join(self.repo, ".git")):
            self.git("init", "-q")
        for p, b in files.items():
            os.makedirs(os.path.dirname(os.path.join(self.repo, p)), exist_ok=True)
            with open(os.path.join(self.repo, p), "wb") as h:
                h.write(b)
        self.git("add", "-A")
        self.git("-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "-m", "fixture")
        return self.git("rev-parse", "HEAD")

    def build(self, members=None, sums=None, frozen=None, extra=None):
        """members: {name: bytes}; None = the expected archive for the commit."""
        if members is None:
            members = {"sinter": self.exe}
            for f in DOCS:
                members[f] = self.files[f]
            for f in TP:
                members[f] = self.files["release/third-party/" + f]
        t = os.path.join(self.ev, N + ".tar.gz")
        with tarfile.open(t, "w:gz", format=tarfile.USTAR_FORMAT) as tf:
            m = tarfile.TarInfo(N + "/")
            m.type, m.mode = tarfile.DIRTYPE, 0o755
            tf.addfile(m)
            for name in sorted(members):
                m = tarfile.TarInfo(N + "/" + name)
                m.size, m.mode = len(members[name]), 0o755 if name == "sinter" else 0o644
                tf.addfile(m, io.BytesIO(members[name]))
            for fn in extra or []:
                fn(tf)
        with open(t, "rb") as h:
            th = sha(h.read())
        with open(os.path.join(self.ev, "SHA256SUMS"), "w") as h:
            h.write(sums if sums is not None else "%s  %s.tar.gz\n" % (th, N))
        fz = frozen or sha(self.exe)
        with open(os.path.join(self.ev, "binary.sha256"), "w") as h:
            h.write("%s  sinter\nfresh_extraction_sha256=%s\n" % (fz, fz))
        with open(os.path.join(self.ev, "version.txt"), "w") as h:
            h.write(self.version_txt)
        with open(os.path.join(self.ev, "abi.txt"), "w") as h:
            h.write(self.abi)

    def spy(self):
        """A `tar` first on PATH that logs its arguments and runs the real one."""
        real = shutil.which("tar")
        d = os.path.join(self.tmp, "spy")
        os.makedirs(d, exist_ok=True)
        self.spylog = os.path.join(self.tmp, "tar-calls.log")
        with open(os.path.join(d, "tar"), "w") as h:
            h.write('#!/bin/sh\nprintf "%%s\\n" "$*" >> "%s"\nexec "%s" "$@"\n' % (self.spylog, real))
        os.chmod(os.path.join(d, "tar"), 0o755)
        return d

    def run_va(self):
        env = dict(os.environ, TMPDIR=self.tmp, PATH=self.spy() + os.pathsep + os.environ["PATH"])
        if os.path.exists(os.path.join(self.tmp, "tar-calls.log")):
            os.unlink(os.path.join(self.tmp, "tar-calls.log"))
        r = subprocess.run(["bash", SCRIPT, self.ev, V, self.repo, self.commit], stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, env=env)
        return r.returncode, r.stdout.decode()

    def extractions(self):
        if not os.path.exists(self.spylog):
            return []
        with open(self.spylog) as h:
            return [line for line in h.read().splitlines() if line.split(" ")[0].lstrip("-").startswith("x")]

    def expect_refused(self, msg):
        rc, out = self.run_va()
        self.assertEqual(rc, 1, out)
        self.assertIn(msg, out)
        self.assertIn("EXTRACTION REFUSED", out)
        self.assertEqual(self.extractions(), [], out)

    def expect_fail(self, msg):
        rc, out = self.run_va()
        self.assertEqual(rc, 1, out)
        self.assertIn("VERIFY-ARTIFACT FAIL", out)
        self.assertIn(msg, out)

    def expected(self):
        m = {"sinter": self.exe}
        for f in DOCS:
            m[f] = self.files[f]
        for f in TP:
            m[f] = self.files["release/third-party/" + f]
        return m

    def test_expected_archive_passes(self):
        self.build()
        rc, out = self.run_va()
        self.assertEqual(rc, 0, out)
        self.assertIn("members: exactly the expected 8 entries", out)
        self.assertIn("THIRD-PARTY-LICENSES == %s:release/third-party/THIRD-PARTY-LICENSES" % self.commit, out)
        self.assertIn("THIRD-PARTY-LICENSES names %s:Cargo.lock" % self.commit, out)
        self.assertIn("no secret pattern in the documents", out)
        self.assertIn("executable ABI (pre-extraction): ELF64 LSB x86-64", out)
        self.assertIn("extracted tree: exactly the 8 expected entries", out)
        self.assertIn("VERIFY-ARTIFACT OK", out)
        self.assertEqual(len(self.extractions()), 1, out)
        # M-90-3: the members are named with --no-recursion (GNU tar refused "$N/" + its files otherwise)
        self.assertIn("--no-recursion", self.extractions()[0], out)

    def test_digest_tool_comes_from_the_commit(self):
        """P2-N03 (v1.18.1 Phase 3): the working tree's gen_third_party.py is never run."""
        with open(os.path.join(self.repo, "release", "third-party", "gen_third_party.py"), "w") as h:
            h.write("import sys\nprint('0' * 64)\n")  # a working-tree tool that would claim any digest
        self.build()
        rc, out = self.run_va()
        self.assertEqual(rc, 0, out)
        self.assertIn("gen_third_party.py == %s:release/third-party/gen_third_party.py" % self.commit, out)
        self.assertIn("THIRD-PARTY-LICENSES names %s:Cargo.lock" % self.commit, out)

    def test_digest_tool_missing_at_the_commit(self):
        files = dict(self.files)
        del files["release/third-party/gen_third_party.py"]
        os.remove(os.path.join(self.repo, "release", "third-party", "gen_third_party.py"))
        self.commit = self.git_commit(files)
        self.build()
        self.expect_fail("gen_third_party.py cannot be read at")

    def test_missing_license_document(self):
        m = self.expected()
        del m["THIRD-PARTY-LICENSES"]
        self.build(m)
        self.expect_fail("unexpected members")

    def test_legacy_five_file_archive(self):
        m = self.expected()
        for f in TP:
            del m[f]
        self.build(m)
        self.expect_fail("unexpected members")

    def test_empty_license_document(self):
        m = self.expected()
        m["THIRD-PARTY-LICENSES"] = b""
        self.build(m)
        self.expect_fail("THIRD-PARTY-LICENSES is empty or missing")

    def test_license_text_or_copyright_removed(self):
        for cut in (b"Permission is hereby granted, free of charge, to any person\n",
                    b"Copyright (c) 2020 Example Author\n"):
            with self.subTest(cut=cut):
                m = self.expected()
                m["THIRD-PARTY-LICENSES"] = self.doc.replace(cut, b"")
                self.build(m)
                self.expect_fail("THIRD-PARTY-LICENSES differs from the commit")

    def test_rust_std_notice_edited(self):
        m = self.expected()
        m["THIRD-PARTY-LICENSES-rust-std.html"] = b"<html>other</html>\n"
        self.build(m)
        self.expect_fail("THIRD-PARTY-LICENSES-rust-std.html differs from the commit")

    def test_dependency_changed_without_regenerating_the_document(self):
        self.files["Cargo.lock"] = self.files["Cargo.lock"].replace(b'name = "sinter"\nversion = ',
                                                                    b'name = "sinter"\nversion = ', 1) + b"\n# a new dependency\n"
        self.commit = self.git_commit(self.files)
        self.build()
        self.expect_fail("THIRD-PARTY-LICENSES was not generated from %s:Cargo.lock" % self.commit)

    def test_unexpected_extra_file(self):
        m = self.expected()
        m["NOTES.txt"] = b"extra\n"
        self.build(m)
        self.expect_fail("unexpected members")

    def test_secret_in_a_document(self):
        self.files["release/third-party/THIRD-PARTY-LICENSES"] = self.doc + (SECRET + "\n").encode()
        self.commit = self.git_commit(self.files)
        self.build()
        self.expect_fail("secret pattern in 1 document(s)")

    def test_checksum_list_does_not_match_the_archive(self):
        self.build(sums="%s  %s.tar.gz\n" % ("0" * 64, N))
        self.expect_fail("SHA256SUMS does not hold exactly the tarball")

    def test_executable_hash_differs_from_the_frozen_one(self):
        # M-87-1: found in memory, before anything is extracted
        self.build(frozen="1" * 64)
        self.expect_refused("the executable member is not the frozen executable (pre-extraction)")

    def test_version_mismatch_is_refused_before_extraction(self):
        self.build()
        self.files["Cargo.toml"] = b'[package]\nname = "sinter"\nversion = "9.9.8"\n'
        self.commit = self.git_commit(self.files)
        self.expect_refused("has version '9.9.8', not %s" % V)
        self.files["Cargo.toml"] = ('[package]\nname = "sinter"\nversion = "%s"\n' % V).encode()
        self.commit = self.git_commit(self.files)
        self.version_txt = "sinter 9.9.8\n"
        self.build()
        self.expect_refused("version.txt is not 'sinter %s'" % V)

    def test_abi_mismatch_is_refused_before_extraction(self):
        vneed235 = {"libssl.so.3": ["OPENSSL_3.0.0"], "libcrypto.so.3": ["OPENSSL_3.0.0"],
                    "libc.so.6": ["GLIBC_2.2.5", "GLIBC_2.35"], "libm.so.6": ["GLIBC_2.29"]}
        cases = [
            ("aarch64", abi_elf(machine=0xB7), None, "not an x86-64 ELF"),
            ("32-bit class", abi_elf(cls=1), None, "not a 64-bit little-endian ELF"),
            ("not an ELF", b"#!/bin/sh\necho sinter\n" + b"\0" * 64, None, "not an ELF file"),
            ("OS ABI", abi_elf(osabi=9), None, "OS ABI 9 is not SYSV or GNU"),
            ("ELF type", abi_elf(e_type=1), None, "ELF type 1 is not ET_EXEC or ET_DYN"),
            ("interpreter", abi_elf(interp="/lib/ld-musl-x86_64.so.1"), None, "interpreter"),
            ("no interpreter", abi_elf(interp=None), None, "expected exactly one .interp section"),
            ("GLIBC 2.35", abi_elf(vneed=vneed235), ABI_TXT.replace("GLIBC_2.34", "GLIBC_2.35"),
             "GLIBC requirement GLIBC_2.35"),
            ("extra library", abi_elf(needed=["libc.so.6", "libcrypto.so.3", "libgcc_s.so.1", "libm.so.6", "libssl.so.3",
                                              "libz.so.1"]), None, "DT_NEEDED"),
            ("RUNPATH", abi_elf(runpath="/opt/lib"), None, "RPATH/RUNPATH present"),
            ("OpenSSL 3.2", abi_elf(vneed={"libssl.so.3": ["OPENSSL_3.0.0", "OPENSSL_3.2.0"],
                                           "libcrypto.so.3": ["OPENSSL_3.0.0"], "libc.so.6": ["GLIBC_2.34"]}),
             None, "OpenSSL versions"),
            ("abi.txt disagrees", abi_elf(), ABI_TXT.replace("libgcc_s.so.1 ", ""), "abi.txt does not record this DT_NEEDED"),
            ("abi.txt verdict", abi_elf(), ABI_TXT.replace("abi_verdict=OK", "abi_verdict=STOP: x"), "ABI verdict is not OK"),
        ]
        for label, exe, abi, msg in cases:
            with self.subTest(label):
                self.exe = exe
                self.abi = abi if abi is not None else ABI_TXT
                self.build()
                self.expect_refused(msg)

    def test_unsafe_members(self):
        def dotdot(tf):
            m = tarfile.TarInfo("../escape")
            m.size = 1
            tf.addfile(m, io.BytesIO(b"x"))

        def symlink(tf):
            m = tarfile.TarInfo(N + "/link")
            m.type, m.linkname = tarfile.SYMTYPE, "/etc/passwd"
            tf.addfile(m)

        for fn, msg in ((dotdot, "absolute or .. path"), (symlink, "non-regular member")):
            with self.subTest(msg=msg):
                self.build(extra=[fn])
                self.expect_refused(msg)

    def test_refused_before_extraction(self):
        def member(name, typ=tarfile.REGTYPE, data=b"x", linkname=""):
            def add(tf):
                m = tarfile.TarInfo(name)
                m.type, m.linkname, m.mode = typ, linkname, 0o644
                m.size = len(data) if typ == tarfile.REGTYPE else 0
                tf.addfile(m, io.BytesIO(data) if typ == tarfile.REGTYPE else None)
            return add

        def without(name):
            m = self.expected()
            del m[name]
            return m

        cases = [
            ("absolute path", None, [member("/tmp/va-escape")], "absolute or .. path"),
            ("dot-dot path", None, [member(N + "/../va-escape")], "absolute or .. path"),
            ("extra member", None, [member(N + "/NOTES.txt")], "unexpected member"),
            ("missing member", without("README.md"), [], "missing member: %s/README.md" % N),
            ("duplicate member", None, [member(N + "/sinter", data=b"other")], "duplicate member"),
            ("symlink in place of a document", without("README.md"),
             [member(N + "/README.md", tarfile.SYMTYPE, linkname="/etc/passwd")], "is not a regular file"),
            ("hard link in place of a document", without("README.md"),
             [member(N + "/README.md", tarfile.LNKTYPE, linkname=N + "/sinter")], "is not a regular file"),
            ("FIFO in place of a document", without("README.md"),
             [member(N + "/README.md", tarfile.FIFOTYPE)], "is not a regular file"),
            ("device in place of a document", without("README.md"),
             [member(N + "/README.md", tarfile.CHRTYPE)], "is not a regular file"),
        ]
        for label, members, extra, msg in cases:
            with self.subTest(label):
                self.build(members, extra=extra)
                self.expect_refused(msg)

    def test_top_directory_must_be_a_directory(self):
        t = os.path.join(self.ev, N + ".tar.gz")
        self.build()
        with tarfile.open(t, "w:gz", format=tarfile.USTAR_FORMAT) as tf:
            m = tarfile.TarInfo(N)
            m.size = 1
            tf.addfile(m, io.BytesIO(b"x"))
        with open(t, "rb") as h:
            th = sha(h.read())
        with open(os.path.join(self.ev, "SHA256SUMS"), "w") as h:
            h.write("%s  %s.tar.gz\n" % (th, N))
        self.expect_refused("%s is not a directory" % N)

    def test_unreadable_archive_is_refused(self):
        self.build()
        t = os.path.join(self.ev, N + ".tar.gz")
        with open(t, "wb") as h:
            h.write(b"\x1f\x8b\x08\x00 not a gzip stream")
        with open(t, "rb") as h:
            th = sha(h.read())
        with open(os.path.join(self.ev, "SHA256SUMS"), "w") as h:
            h.write("%s  %s.tar.gz\n" % (th, N))
        self.expect_refused("the archive member table cannot be read")

    def test_checksum_or_frozen_hash_failure_is_refused_before_extraction(self):
        self.build(sums="%s  %s.tar.gz\n" % ("0" * 64, N))
        self.expect_refused("SHA256SUMS does not hold exactly the tarball")
        self.build()
        with open(os.path.join(self.ev, "binary.sha256"), "w") as h:
            h.write("not a hash  sinter\n")
        self.expect_refused("no frozen executable SHA-256")


if __name__ == "__main__":
    unittest.main()
