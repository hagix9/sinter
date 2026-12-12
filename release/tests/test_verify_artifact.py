"""release/local-gate/verify-artifact.sh (#86 L-1): the release archive holds
exactly the expected members, including the third-party license documents of
release/third-party/ equal to the commit and generated from its Cargo.lock and
policy.json; any other member, a missing, empty or edited document, a secret,
a wrong checksum or an unsafe member fails.

Uses a synthetic build-evidence directory and a temporary git repository
(no builder, no network). The executable is a minimal x86-64 ELF header.

Run: python3 -m unittest discover -s release/tests
"""
import hashlib
import io
import os
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
SCRIPT = os.path.join(REPO, "release", "local-gate", "verify-artifact.sh")
sys.path.insert(0, os.path.join(REPO, "release", "third-party"))
import gen_third_party as gtp  # noqa: E402
V = "9.9.9"
N = "sinter-v%s-linux-x86_64" % V
DOCS = ["README.md", "README.ja.md", "LICENSE-MIT", "LICENSE-APACHE"]
TP = ["THIRD-PARTY-LICENSES", "THIRD-PARTY-LICENSES-rust-std.html"]
# Built at run time so that no key marker is stored in this file.
SECRET = "-----BEGIN " + "OPENSSH PRIVATE KEY-----"


def elf():
    h = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\0" * 8
    h += struct.pack("<HHIQQQIHHHHHH", 2, 0x3E, 1, 0x401000, 64, 0, 0, 64, 56, 0, 64, 0, 0)
    return h + b"\0" * 64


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
        with open(os.path.join(REPO, "release", "third-party", "gen_third_party.py"), "rb") as h:
            self.files["release/third-party/gen_third_party.py"] = h.read()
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
        self.exe = elf()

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
            h.write("sinter %s\n" % V)
        with open(os.path.join(self.ev, "abi.txt"), "w") as h:
            h.write("abi_verdict=OK\n")

    def run_va(self):
        r = subprocess.run(["bash", SCRIPT, self.ev, V, self.repo, self.commit], stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, env=dict(os.environ, TMPDIR=self.tmp))
        return r.returncode, r.stdout.decode()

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
        self.assertIn("VERIFY-ARTIFACT OK", out)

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
        self.build(frozen="1" * 64)
        self.expect_fail("extracted executable differs from the frozen one")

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
                self.expect_fail(msg)


if __name__ == "__main__":
    unittest.main()
