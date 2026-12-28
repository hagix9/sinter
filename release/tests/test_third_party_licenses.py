"""release/third-party/gen_third_party.py (#86 L-1): the THIRD-PARTY-LICENSES
document of the release archive is generated from Cargo.lock and the pinned
sources, deterministically, and every gap fails closed.

The tests use a synthetic repository and synthetic `cargo metadata` output
(no cargo, no network). The real document is checked by
`release/verify-local.sh` step `third-party` (`--check`).

Run: python3 -m unittest discover -s release/tests
"""
import hashlib
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from contextlib import redirect_stdout

HERE = os.path.dirname(os.path.abspath(__file__))
REL = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(REL, "third-party"))
import gen_third_party as g  # noqa: E402

# Abridged synthetic texts that carry what gen_third_party.classify requires of a full text
# (#87 L-01: the grant and the conditions or disclaimer, not only the license name).
MIT = ("Copyright (c) 2020 Example Author\n\nPermission is hereby granted, free of charge, to any person\n"
       "obtaining a copy of this software.\nThe above copyright notice and this permission notice shall be included\n"
       "in all copies. THE SOFTWARE IS PROVIDED \"AS IS\", WITHOUT WARRANTY OF ANY KIND.\n")
APACHE = ("                                 Apache License\n                           Version 2.0, January 2004\n"
          "   TERMS AND CONDITIONS FOR USE, REPRODUCTION, AND DISTRIBUTION\n   END OF TERMS AND CONDITIONS\n")
BSD3 = ("Copyright (c) Example\nRedistribution and use in source and binary forms, with or without modification,\n"
        "3. Neither the name of the copyright holder nor the names of its contributors\n"
        "THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS \"AS IS\"\n")
# A license-named file that only names the licenses and points elsewhere (saphyr-parser 0.0.12)
POINTER = ("Licensed under either of\n  - [Apache License, Version 2.0](.licenses/A-Apache) "
           "(http://www.apache.org/licenses/LICENSE-2.0)\n  - [MIT License](.licenses/A-MIT)\n"
           "Redistributions of this Work must include licenses of both authors.\n")
HTML = b"<html><body>COPYRIGHT of the Rust standard library</body></html>\n"
TARGET = "x86_64-unknown-linux-gnu"


def write(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(data if isinstance(data, bytes) else data.encode("utf-8"))


class Repo:
    """A synthetic repository plus a fake Cargo registry."""

    def __init__(self, tmp):
        self.root = os.path.join(tmp, "repo")
        self.reg = os.path.join(tmp, "registry")
        self.pk, self.nodes = [], {}
        write(os.path.join(self.root, "Cargo.lock"), '# lock\nversion = 4\n\n[[package]]\nname = "sinter"\nversion = "1.0.0"\n')
        write(os.path.join(self.root, "LICENSE-APACHE"), APACHE)
        write(os.path.join(self.root, "release/third-party/standard/MIT.txt"), MIT.split("\n\n", 1)[1])
        write(os.path.join(self.root, g.BUILDER_PREPARE), "#!/bin/bash\nRUST_TOOLCHAIN=1.98.1\n")
        write(os.path.join(self.root, g.STD_HTML), HTML)
        self.policy = {
            "accept": ["MIT", "Apache-2.0", "BSD-3-Clause", "Unlicense"],
            "standard_texts": {"Apache-2.0": "LICENSE-APACHE", "MIT": "release/third-party/standard/MIT.txt"},
            "overrides": {}, "native_crates": [], "system_libraries": ["libc"],
            "rust_std": {"toolchain": "1.98.1", "source": "x", "sha256": hashlib.sha256(HTML).hexdigest()},
            "native": {},
        }
        self.add("sinter", "1.0.0", "MIT OR Apache-2.0", {}, root=True)

    def add(self, name, ver, lic, files, kind="lib", deps=(), links=None, root=False, build_rs=None):
        cid = "%s %s" % (name, ver)
        d = os.path.join(self.root if root else self.reg, "%s-%s" % (name, ver))
        for f, t in files.items():
            write(os.path.join(d, f), t)
        write(os.path.join(d, "Cargo.toml"), "[package]\n")
        if build_rs is not None:
            write(os.path.join(d, "build.rs"), build_rs)
        self.pk.append({"id": cid, "name": name, "version": ver, "license": lic, "license_file": None,
                        "authors": ["Example Author"], "repository": "https://example.invalid/%s" % name,
                        "source": None if root else "registry+https://github.com/rust-lang/crates.io-index",
                        "manifest_path": os.path.join(d, "Cargo.toml"), "links": links,
                        "targets": [{"kind": [kind]}] + ([{"kind": ["custom-build"]}] if build_rs else [])})
        self.nodes[cid] = {"id": cid, "deps": [{"pkg": "%s %s" % (n, v), "dep_kinds": [{"kind": k}]}
                                               for n, v, k in deps]}
        if root:
            self.root_id = cid
        return cid

    def dep(self, parent, name, ver, kind=None):
        self.nodes[parent]["deps"].append({"pkg": "%s %s" % (name, ver), "dep_kinds": [{"kind": kind}]})

    def meta(self):
        return {"packages": self.pk, "resolve": {"root": self.root_id, "nodes": list(self.nodes.values())}}

    def generate(self):
        write(os.path.join(self.root, g.POLICY), json.dumps(self.policy))
        return g.generate(self.root, TARGET, self.meta())

    def main(self, *args):
        write(os.path.join(self.root, g.POLICY), json.dumps(self.policy))
        mp = os.path.join(os.path.dirname(self.root), "meta.json")
        write(mp, json.dumps(self.meta()))
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = g.main(list(args) + ["--repo", self.root, "--metadata", mp])
        return rc, buf.getvalue()


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="tpl-")
        self.addCleanup(shutil.rmtree, self.tmp)
        self.r = Repo(self.tmp)

    def fails(self, msg):
        with self.assertRaises(g.LicenseError) as c:
            self.r.generate()
        self.assertIn(msg, str(c.exception))


class Selection(Base):
    def test_linked_crates_with_texts_and_notices(self):
        self.r.add("alpha", "1.2.3", "MIT OR Apache-2.0", {"LICENSE-MIT": MIT, "LICENSE-APACHE": APACHE})
        self.r.dep(self.r.root_id, "alpha", "1.2.3")
        doc = self.r.generate()
        self.assertIn("alpha 1.2.3\n  source:   crates.io", doc)
        self.assertIn("selected: MIT (first acceptable alternative", doc)
        self.assertIn("Copyright (c) 2020 Example Author", doc)
        self.assertIn("LICENSE-MIT = [T-001]", doc)
        self.assertNotIn(self.tmp, doc)
        self.assertNotIn("sinter 1.0.0\n  source", doc)  # Sinter itself is not third-party

    def test_deterministic(self):
        for n in ("zeta", "beta", "mid"):
            self.r.add(n, "0.1.0", "MIT", {"LICENSE": MIT.replace("Example", n)})
            self.r.dep(self.r.root_id, n, "0.1.0")
        a, b = self.r.generate(), self.r.generate()
        self.assertEqual(a, b)
        self.assertLess(a.index("beta 0.1.0"), a.index("mid 0.1.0"))
        self.assertLess(a.index("mid 0.1.0"), a.index("zeta 0.1.0"))

    def test_identical_texts_are_printed_once(self):
        for n in ("one", "two"):
            self.r.add(n, "1.0.0", "Apache-2.0", {"LICENSE-APACHE": APACHE})
            self.r.dep(self.r.root_id, n, "1.0.0")
        doc = self.r.generate()
        self.assertEqual(doc.count("Version 2.0, January 2004"), 1)
        self.assertEqual(doc.count("LICENSE-APACHE = [T-001]"), 2)

    def test_or_with_gpl_selects_the_permissive_alternative(self):
        self.r.add("cell", "1.0.0", "Apache-2.0 OR GPL-2.0-only", {"LICENSE-APACHE": APACHE, "LICENSE-GPLv2": "GPL"})
        self.r.dep(self.r.root_id, "cell", "1.0.0")
        self.assertIn("selected: Apache-2.0", self.r.generate())

    def test_notice_files_are_always_included(self):
        self.r.add("noticed", "1.0.0", "Apache-2.0", {"LICENSE": APACHE, "NOTICE": "Example NOTICE text\n"})
        self.r.dep(self.r.root_id, "noticed", "1.0.0")
        doc = self.r.generate()
        self.assertIn("NOTICE = [T-002]", doc)
        self.assertIn("Example NOTICE text", doc)

    def test_build_only_dependencies_are_not_listed_and_proc_macros_are(self):
        self.r.add("cc", "1.0.0", "MIT", {"LICENSE": MIT})
        self.r.dep(self.r.root_id, "cc", "1.0.0", kind="build")
        self.r.add("derive", "1.0.0", "MIT", {"LICENSE": MIT}, kind="proc-macro")
        self.r.dep(self.r.root_id, "derive", "1.0.0")
        self.r.add("syn", "2.0.0", "MIT", {"LICENSE": MIT})
        self.r.dep("derive 1.0.0", "syn", "2.0.0")
        self.r.add("devonly", "1.0.0", "MIT", {"LICENSE": MIT})
        self.r.dep(self.r.root_id, "devonly", "1.0.0", kind="dev")
        doc = self.r.generate()
        self.assertNotIn("\ncc 1.0.0", doc)
        self.assertNotIn("\nsyn 2.0.0", doc)
        self.assertNotIn("\ndevonly 1.0.0", doc)
        self.assertIn("PART 4. Procedural macros whose generated code is compiled in (1)", doc)
        self.assertIn("\nderive 1.0.0", doc)


class FailClosed(Base):
    def test_missing_license_text(self):
        self.r.add("bare", "1.0.0", "MIT", {})
        self.r.dep(self.r.root_id, "bare", "1.0.0")
        self.fails("bare 1.0.0 (MIT): no license text")

    def test_text_that_does_not_match_the_declared_license(self):
        self.r.add("odd", "1.0.0", "MIT", {"LICENSE": APACHE})
        self.r.dep(self.r.root_id, "odd", "1.0.0")
        self.fails("odd 1.0.0 (MIT): no license text")

    def test_license_outside_the_policy(self):
        self.r.add("mpl", "1.0.0", "MPL-2.0", {"LICENSE": "Mozilla Public License Version 2.0\n"})
        self.r.dep(self.r.root_id, "mpl", "1.0.0")
        self.fails("mpl 1.0.0 (MPL-2.0)")

    def test_gpl_only(self):
        self.r.add("gpl", "1.0.0", "GPL-2.0-only", {"LICENSE": "GNU GENERAL PUBLIC LICENSE\n"})
        self.r.dep(self.r.root_id, "gpl", "1.0.0")
        self.fails("gpl 1.0.0 (GPL-2.0-only)")

    def test_and_and_parentheses_are_not_guessed(self):
        for lic in ("MIT AND BSD-3-Clause", "(MIT OR Apache-2.0) AND Unicode-3.0", ""):
            with self.subTest(lic=lic):
                with self.assertRaises(g.LicenseError):
                    g.alternatives(lic)

    def test_override_needs_an_acceptable_alternative_and_must_not_be_stale(self):
        self.r.add("nofile", "1.0.0", "MIT OR Apache-2.0", {})
        self.r.dep(self.r.root_id, "nofile", "1.0.0")
        self.r.policy["overrides"]["nofile 1.0.0"] = {"select": "Apache-2.0", "reason": "no file"}
        self.assertIn("OVERRIDE (policy.json): no file", self.r.generate())
        self.r.policy["overrides"]["gone 9.9.9"] = {"select": "MIT", "reason": "x"}
        self.fails("stale policy.json overrides: gone 9.9.9")
        del self.r.policy["overrides"]["gone 9.9.9"]
        self.r.policy["overrides"]["nofile 1.0.0"]["select"] = "BSD-3-Clause"
        self.fails("not an acceptable alternative")

    def test_override_with_a_pinned_upstream_text(self):
        self.r.add("nofile", "1.0.0", "MIT", {})
        self.r.dep(self.r.root_id, "nofile", "1.0.0")
        up = "Copyright (c) 2001 Upstream Example\n\n" + MIT
        write(os.path.join(self.r.root, "release/third-party/upstream/nofile.txt"), up.encode())
        pin = {"path": "release/third-party/upstream/nofile.txt", "sha256": hashlib.sha256(up.encode()).hexdigest(),
               "source": "example tag 1.0.0"}
        self.r.policy["overrides"]["nofile 1.0.0"] = {"select": "MIT", "reason": "upstream file", "text": dict(pin)}
        out = self.r.generate()
        self.assertIn("upstream MIT text (example tag 1.0.0)", out)
        self.assertIn("Copyright (c) 2001 Upstream Example", out)
        self.r.policy["overrides"]["nofile 1.0.0"]["text"]["sha256"] = "0" * 64
        self.fails("does not have the SHA-256 policy.json pins")
        self.r.policy["overrides"]["nofile 1.0.0"]["text"] = dict(pin)
        self.r.policy["overrides"]["nofile 1.0.0"]["copyright"] = "Copyright (c) someone"
        self.fails("both an upstream text and a reconstructed notice")
        del self.r.policy["overrides"]["nofile 1.0.0"]["copyright"]
        other = "Copyright (c) 2001 Upstream Example\n\nAll rights reserved.\n"
        write(os.path.join(self.r.root, "release/third-party/upstream/nofile.txt"), other.encode())
        self.r.policy["overrides"]["nofile 1.0.0"]["text"]["sha256"] = hashlib.sha256(other.encode()).hexdigest()
        self.fails("is not a MIT text")

    def test_a_pointer_notice_is_not_a_license_text(self):
        """#87 L-01: a LICENSE that only names Apache-2.0/MIT is no text of either; the generator stops."""
        self.assertEqual(g.classify(POINTER), set())
        self.assertEqual(g.classify("Licensed under the Apache License, Version 2.0 (the License).\n"), set())
        self.assertEqual(g.classify("Permission is hereby granted, free of charge, to any person\n"), set())
        self.assertEqual(g.classify(MIT), {"MIT"})
        self.assertEqual(g.classify(APACHE), {"Apache-2.0"})
        self.r.add("ptr", "0.0.12", "MIT OR Apache-2.0", {"LICENSE": POINTER, ".licenses/A-MIT": MIT,
                                                         ".licenses/B-MIT": MIT.replace("2020 Example Author", "2023 Other")})
        self.r.dep(self.r.root_id, "ptr", "0.0.12")
        self.fails("ptr 0.0.12 (MIT OR Apache-2.0): no license text for an acceptable alternative")

    def test_override_with_pinned_package_texts(self):
        b = MIT.replace("2020 Example Author", "2023 Other")
        self.r.add("ptr", "0.0.12", "MIT OR Apache-2.0", {"LICENSE": POINTER, ".licenses/A-MIT": MIT, ".licenses/B-MIT": b})
        self.r.dep(self.r.root_id, "ptr", "0.0.12")
        pins = [{"path": ".licenses/A-MIT", "sha256": hashlib.sha256(MIT.encode()).hexdigest()},
                {"path": ".licenses/B-MIT", "sha256": hashlib.sha256(b.encode()).hexdigest()}]
        self.r.policy["overrides"]["ptr 0.0.12"] = {"select": "MIT", "reason": "pointer notice", "package_texts": pins}
        out = self.r.generate()
        self.assertIn("LICENSE (notice) = [", out)
        self.assertIn(".licenses/A-MIT = [", out)
        self.assertIn(".licenses/B-MIT = [", out)
        for t in ("Redistributions of this Work must include licenses of both authors.",
                  "Copyright (c) 2020 Example Author", "Copyright (c) 2023 Other"):
            self.assertIn(t, out)
        bad = [dict(pins[0], sha256="0" * 64), pins[1]]
        self.r.policy["overrides"]["ptr 0.0.12"]["package_texts"] = bad
        self.fails("does not have the SHA-256 policy.json pins")
        self.r.policy["overrides"]["ptr 0.0.12"]["package_texts"] = [dict(pins[0], path="../escape")]
        self.fails("is not inside the package")
        self.r.policy["overrides"]["ptr 0.0.12"]["package_texts"] = [
            {"path": "LICENSE", "sha256": hashlib.sha256(POINTER.encode()).hexdigest()}]
        self.fails("LICENSE is not a MIT text")
        self.r.policy["overrides"]["ptr 0.0.12"]["package_texts"] = pins
        self.r.policy["overrides"]["ptr 0.0.12"]["copyright"] = "Copyright (c) x"
        self.fails("override has package texts and an upstream text or notice")

    def test_author_addresses_are_not_copied(self):
        self.assertEqual(g.strip_address("A Name <a@example.invalid>"), "A Name")
        self.assertEqual(g.strip_address("B Name <b@example.invalid"), "B Name")
        self.assertEqual(g.strip_address("c@example.invalid"), "(address only)")

    def test_override_for_a_crate_that_ships_a_text_is_stale(self):
        self.r.add("has", "1.0.0", "MIT", {"LICENSE": MIT})
        self.r.dep(self.r.root_id, "has", "1.0.0")
        self.r.policy["overrides"]["has 1.0.0"] = {"select": "MIT", "reason": "x"}
        self.fails("stale override")

    def test_native_code_needs_a_policy_decision(self):
        self.r.add("foo-sys", "0.1.0", "MIT", {"LICENSE": MIT}, links="foo")
        self.r.dep(self.r.root_id, "foo-sys", "0.1.0")
        self.fails("foo-sys 0.1.0 builds or links native code")
        self.r.add("bar-sys", "0.1.0", "MIT", {"LICENSE": MIT})
        self.r.dep(self.r.root_id, "bar-sys", "0.1.0")
        self.r.add("cc", "1.0.0", "MIT", {"LICENSE": MIT})
        self.r.dep("bar-sys 0.1.0", "cc", "1.0.0", kind="build")
        self.r.policy["native_crates"] = ["foo-sys"]
        self.fails("bar-sys 0.1.0 builds or links native code")

    def test_rust_std_notice_is_pinned_to_the_builder_toolchain(self):
        self.r.policy["rust_std"]["sha256"] = "0" * 64
        self.fails("does not match policy.json rust_std.sha256")
        self.r.policy["rust_std"]["sha256"] = hashlib.sha256(HTML).hexdigest()
        self.r.policy["rust_std"]["toolchain"] = "1.99.0"
        self.fails("!= builder RUST_TOOLCHAIN 1.98.1")
        self.r.policy["rust_std"]["toolchain"] = "1.98.1"
        write(os.path.join(self.r.root, g.STD_HTML), b"  \n")
        self.fails("is empty or not a Rust copyright notice")


class Native(Base):
    def native(self, files, build_rs, spec_extra=None):
        self.r.add("lib-sys", "0.1.0", "MIT", dict({"LICENSE": MIT}, **files), links="lib", build_rs=build_rs)
        self.r.dep(self.r.root_id, "lib-sys", "0.1.0")
        self.r.policy["native_crates"] = ["lib-sys"]
        spec = {"crate": "lib-sys", "title": "1.1 lib", "identity": ["lib 1.0"], "prefix": "c/src/",
                "headers": ["c/include"], "documents": ["c/COPYING"],
                "license_texts": {"BSD-3-Clause": "c/LICENSES/BSD-3-Clause.txt"}}
        spec.update(spec_extra or {})
        self.r.policy["native"] = {"lib": spec}

    BUILD = 'fn main() { cc::Build::new().file("c/src/a.c").file("c/src/b.c").compile("lib"); }\n'
    A = "/* Copyright (C) 2001 Alice\n * SPDX-License-Identifier: BSD-3-Clause\n */\nint a;\n"
    B = "/* Copyright (C) Bob <bob@example.invalid>\n * SPDX-License-Identifier: BSD-3-Clause\n */\nint b;\n"

    def base_files(self):
        return {"c/src/a.c": self.A, "c/src/b.c": self.B, "c/include/lib.h": self.A, "c/COPYING": BSD3,
                "c/LICENSES/BSD-3-Clause.txt": BSD3, "c/src/unused.c": "int u;\n"}

    def test_compiled_files_and_their_notices(self):
        self.native(self.base_files(), self.BUILD)
        doc = self.r.generate()
        self.assertIn("compiled files: 2 sources, 1 headers", doc)
        self.assertIn("c/src/a.c: Copyright (C) 2001 Alice", doc)
        self.assertIn("c/src/b.c: Copyright (C) Bob <bob@example.invalid>", doc)
        self.assertIn("c/COPYING = [T-", doc)
        self.assertNotIn("unused.c", doc)

    def test_file_without_spdx(self):
        f = self.base_files()
        f["c/src/b.c"] = "/* Copyright (C) Bob */\nint b;\n"
        self.native(f, self.BUILD)
        self.fails("c/src/b.c has no SPDX-License-Identifier")

    def test_license_without_configured_text(self):
        f = self.base_files()
        f["c/src/b.c"] = "/* SPDX-License-Identifier: ISC */\n"
        self.native(f, self.BUILD)
        self.fails("no license text configured for ISC")

    def test_license_text_that_does_not_hold_the_license(self):
        f = self.base_files()
        f["c/LICENSES/BSD-3-Clause.txt"] = MIT
        self.native(f, self.BUILD)
        self.fails("does not hold BSD-3-Clause")

    def test_patch_marker_level(self):
        f = self.base_files()
        f["c/src/a.c"] = self.A + "int lib_patch_level(void)\n{\n    return 2;\n}\n"
        self.native(f, self.BUILD, {"marker": {"file": "c/src/a.c", "function": "lib_patch_level",
                                               "level": 3, "doc": "PATCH.md"}})
        self.fails("patch level in c/src/a.c is not 3")


class LockDigest(unittest.TestCase):
    LOCK = ('version = 4\n\n[[package]]\nname = "alpha"\nversion = "1.0.0"\n\n[[package]]\nname = "sinter"\n'
            'version = "1.0.0"\ndependencies = [\n "alpha",\n]\n')

    def test_only_the_root_version_line_is_left_out(self):
        base = g.lock_digest(self.LOCK.encode())
        self.assertEqual(base, g.lock_digest(self.LOCK.replace('name = "sinter"\nversion = "1.0.0"',
                                                               'name = "sinter"\nversion = "2.0.0"').encode()))
        self.assertNotEqual(base, g.lock_digest(self.LOCK.replace(' "alpha",\n', ' "alpha",\n "beta",\n').encode()))
        self.assertNotEqual(base, g.lock_digest(self.LOCK.replace('"alpha"\nversion = "1.0.0"',
                                                                  '"alpha"\nversion = "1.0.1"').encode()))
        with self.assertRaises(g.LicenseError):
            g.lock_digest(b"version = 4\n")


class CheckMode(Base):
    def setUp(self):
        super().setUp()
        self.r.add("alpha", "1.0.0", "MIT", {"LICENSE": MIT})
        self.r.dep(self.r.root_id, "alpha", "1.0.0")

    def test_write_then_check(self):
        self.assertEqual(self.r.main("--write")[0], 0)
        rc, out = self.r.main("--check")
        self.assertEqual(rc, 0, out)
        self.assertIn("THIRD-PARTY-LICENSES OK", out)

    def test_dependency_added_without_regenerating(self):
        self.r.main("--write")
        self.r.add("added", "2.0.0", "MIT", {"LICENSE": MIT})
        self.r.dep(self.r.root_id, "added", "2.0.0")
        rc, out = self.r.main("--check")
        self.assertEqual(rc, 1)
        self.assertIn("is not what Cargo.lock and policy.json give", out)

    def test_missing_empty_or_edited_document(self):
        self.r.main("--write")
        path = os.path.join(self.r.root, g.DOC)
        with open(path, "rb") as f:
            good = f.read()
        write(path, good.replace(b"Copyright (c) 2020 Example Author\n", b""))
        self.assertEqual(self.r.main("--check")[0], 1)
        write(path, b"")
        self.assertEqual(self.r.main("--check")[0], 1)
        os.remove(path)
        rc, out = self.r.main("--check")
        self.assertEqual(rc, 1)
        self.assertIn("is missing", out)

    def test_license_problem_is_exit_1_not_a_traceback(self):
        self.r.add("bare", "1.0.0", "MIT", {})
        self.r.dep(self.r.root_id, "bare", "1.0.0")
        rc, out = self.r.main("--check")
        self.assertEqual(rc, 1)
        self.assertIn("THIRD-PARTY-LICENSES FAIL: bare 1.0.0", out)


class FeatureApi(unittest.TestCase):
    """gen_api_feature.py: only the crates the feature adds, each with a reviewed license."""

    def run_with(self, license, files):
        import gen_api_feature as f
        with tempfile.TemporaryDirectory() as d:
            for n in files:
                with open(os.path.join(d, n), "w") as h:
                    h.write("text of %s\n" % n)
            crate = {"name": "extra", "version": "1.0.0", "license": license, "repository": "https://example.invalid/",
                     "manifest_path": os.path.join(d, "Cargo.toml"),
                     "source": "registry+https://github.com/rust-lang/crates.io-index"}
            base = {("base", "1.0.0"): {}}
            keep = f.crates, f.g.lock_checksums
            f.crates = lambda repo, features: {**base, ("extra", "1.0.0"): crate} if features else base
            f.g.lock_checksums = lambda repo: {("extra", "1.0.0"): "0" * 64}
            try:
                return f.generate(d)
            finally:
                f.crates, f.g.lock_checksums = keep

    def test_the_added_crate_with_its_text(self):
        doc = self.run_with("ISC", ["LICENSE", "README"])
        self.assertIn("extra 1.0.0", doc)
        self.assertIn("text of LICENSE", doc)
        self.assertNotIn("text of README", doc)
        self.assertNotIn("base 1.0.0", doc)

    def test_an_unreviewed_license_or_no_text_is_refused(self):
        for lic, files in (("GPL-3.0-only", ["LICENSE"]), (None, ["LICENSE"]), ("MIT", [])):
            with self.assertRaises(g.LicenseError):
                self.run_with(lic, files)


if __name__ == "__main__":
    unittest.main()
