"""release/third-party/gen_sbom.py (#86): finalize turns a candidate SBOM into
the release SBOM only with the release builder's evidence for the same commit
and version, and never with a failed ABI verdict, missing evidence or a shared
zlib; the structural check refuses dangling references.

Synthetic candidate and build evidence (no cargo, no builder). The candidate of
the real tree is produced by `gen_sbom.py candidate` (evidence of #86).

Run: python3 -m unittest discover -s release/tests
"""
import json
import os
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "third-party"))
import gen_sbom as s  # noqa: E402
import gen_third_party as gtp  # noqa: E402

C = "a" * 40
V = "9.9.9"
TAR = "sinter-v%s-linux-x86_64.tar.gz" % V
ABI = ("max GLIBC: GLIBC_2.34\nOPENSSL: OPENSSL_3.0.0\n"
       "NEEDED (excluding ld-linux): libc.so.6 libcrypto.so.3 libgcc_s.so.1 libm.so.6 libssl.so.3 \nabi_verdict=OK\n")


def cand():
    p = lambda n, v: {"name": "sinter:" + n, "value": v}  # noqa: E731
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1, "serialNumber": "urn:uuid:" + "0" * 8 + "-0000-0000-0000-" + "0" * 12,
        "metadata": {"component": {"bom-ref": "pkg:cargo/sinter@" + V, "name": "sinter", "version": V,
                                   "properties": [p("commit", C), p("artifact-sha256", s.UNDETERMINED),
                                                  p("executable-sha256", s.UNDETERMINED),
                                                  p("dynamic-libraries", s.UNDETERMINED)]},
                     "properties": [p("sbom-kind", "candidate")]},
        "components": [{"bom-ref": "pkg:cargo/a@1.0.0", "name": "a"},
                       {"bom-ref": "system:openssl", "name": "openssl", "properties": [p("version", s.UNDETERMINED)]}],
        "dependencies": [{"ref": "pkg:cargo/sinter@" + V, "dependsOn": ["pkg:cargo/a@1.0.0", "system:openssl"]}],
    }


class Finalize(unittest.TestCase):
    def setUp(self):
        self.ev = tempfile.mkdtemp(prefix="sbom-")
        self.addCleanup(shutil.rmtree, self.ev)
        self.files = {"SHA256SUMS": "%s  %s\n" % ("b" * 64, TAR), "binary.sha256": "%s  sinter\n" % ("c" * 64),
                      "version.txt": "sinter %s\n" % V, "abi.txt": ABI}

    def fin(self, c=None, version=V, commit=C):
        for n, t in self.files.items():
            with open(os.path.join(self.ev, n), "w") as h:
                h.write(t)
        out = s.finalize(c or cand(), self.ev, version, commit)
        s.check(out)
        return out

    def refused(self, msg, **kw):
        with self.assertRaises(gtp.LicenseError) as e:
            self.fin(**kw)
        self.assertIn(msg, str(e.exception))

    def test_release_sbom_from_matching_evidence(self):
        out = self.fin()
        props = {p["name"]: p["value"] for p in out["metadata"]["component"]["properties"]}
        self.assertEqual(props["sinter:artifact-sha256"], "b" * 64)
        self.assertEqual(props["sinter:executable-sha256"], "c" * 64)
        self.assertEqual(props["sinter:dynamic-libraries"], "libc.so.6 libcrypto.so.3 libgcc_s.so.1 libm.so.6 libssl.so.3")
        self.assertEqual({p["name"]: p["value"] for p in out["metadata"]["properties"]}["sinter:sbom-kind"], "release")
        self.assertNotIn(s.UNDETERMINED, json.dumps(out))
        self.assertEqual(out, self.fin())  # deterministic serial number

    def test_other_commit_or_version(self):
        self.refused("not %s" % ("d" * 40), commit="d" * 40)
        self.refused("not 9.9.8", version="9.9.8")

    def test_not_a_candidate(self):
        c = cand()
        c["metadata"]["properties"][0]["value"] = "release"
        self.refused("not a candidate SBOM", c=c)

    def test_failed_or_incomplete_evidence(self):
        cases = [("abi.txt", ABI.replace("abi_verdict=OK", "abi_verdict=STOP: interpreter"), "ABI verdict is not OK"),
                 ("abi.txt", ABI.replace("libssl.so.3 ", "libssl.so.3 libz.so.1 "), "needs a shared zlib"),
                 ("SHA256SUMS", "%s  other.tar.gz\n" % ("b" * 64), "does not hold exactly"),
                 ("version.txt", "sinter 9.9.8\n", "version.txt is not"),
                 ("binary.sha256", "none\n", "no executable SHA-256")]
        for name, text, msg in cases:
            with self.subTest(name=name, msg=msg):
                keep = self.files[name]
                self.files[name] = text
                self.refused(msg)
                self.files[name] = keep
        os.remove(os.path.join(self.ev, "abi.txt")) if os.path.exists(os.path.join(self.ev, "abi.txt")) else None
        del self.files["abi.txt"]
        self.refused("abi.txt is missing")


class Structure(unittest.TestCase):
    def test_dangling_or_duplicate_reference(self):
        c = cand()
        c["dependencies"][0]["dependsOn"].append("pkg:cargo/missing@1.0.0")
        with self.assertRaises(gtp.LicenseError):
            s.check(c)
        c = cand()
        c["components"].append({"bom-ref": "pkg:cargo/a@1.0.0", "name": "a"})
        with self.assertRaises(gtp.LicenseError):
            s.check(c)


if __name__ == "__main__":
    unittest.main()
