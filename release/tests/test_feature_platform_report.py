"""Tests of release/feature_platform_report.py (v1.19.0 V19-REL-13).

Synthetic source trees only (temporary directories); one test reads this
repository read-only. Run: python3 -I -m unittest discover -s release/tests -p test_feature_platform_report.py
"""
import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

HERE = os.path.dirname(os.path.abspath(__file__))
REL = os.path.dirname(HERE)
REPO = os.path.dirname(REL)
sys.path.insert(0, REL)
import feature_platform_report as fpr  # noqa: E402

README = """# x

## Supported platforms

| Platform | Architecture | Package backend | Status |
|----------|--------------|-----------------|--------|
| Ubuntu 24.04 LTS | amd64 | apt | Supported |
| Rocky Linux 10 | x86_64 | dnf | Supported |
| RHEL 10 | x86_64 | dnf | Supported |

## Next
"""

PROFILE = """# synthetic
format = 2
kind = "os_profiles"
id = "demo"

[profile.el10]
family = "redhat"
os_id = ["rocky"]
version_major = [10, 10]
arch = [ARCH]
paths = { conf_root = "/etc/demo" }
"""


def rust(name, body):
    return "/// doc\npub(crate) const %s: &[(&str, &str, &str)] = &[%s];\n" % (name, body)


class Tree:
    def __init__(self, tmp, collect='("rocky", "10", "aarch64")', fence='("rocky", "10", "x86_64")',
                 rpm="", readme=README, profiles=None):
        self.root = tmp
        files = {
            "README.md": readme,
            "src/collect.rs": rust("COLLECT_MEASURED", collect),
            "src/accounts.rs": rust("FENCE_MEASURED_OS", fence),
            "src/discover.rs": rust("RPM_FORM_MEASURED", rpm).replace("pub(crate) const", "pub const"),
        }
        for name, body in (profiles if profiles is not None else
                           {"demo-0.1.0.profile.toml": PROFILE.replace("ARCH", '"x86_64"')}).items():
            files[fpr.PROFILE_DIR + "/" + name] = body
        for rel, body in files.items():
            p = os.path.join(tmp, rel)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "w", encoding="utf-8") as f:
                f.write(body)


class Base(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = self._tmp.name
        self.addCleanup(self._tmp.cleanup)

    def run_main(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = fpr.main(list(args))
        return rc, out.getvalue(), err.getvalue()

    def report(self, **kw):
        Tree(self.tmp, **kw)
        rc, out, err = self.run_main("--repo", self.tmp, "--json")
        self.assertEqual(rc, 0, err)
        r = json.loads(out)
        return r, {f["feature"]: f for f in r["features"]}


class Report(Base):
    def test_usable_refused_and_flags(self):
        r, f = self.report()
        self.assertEqual(r["released_arch"], "x86_64")
        self.assertEqual(r["platforms"], ["Ubuntu 24.04 LTS", "Rocky Linux 10", "RHEL 10"])
        collect = f["encrypted collection (discover --secrets)"]
        self.assertEqual(collect["flag"], "no-released-arch")
        self.assertEqual(set(collect["platforms"].values()), {"refused"})
        fence = f["password_locked / password_aging expiry fence"]
        self.assertNotIn("flag", fence)
        self.assertEqual(fence["platforms"], {"Ubuntu 24.04 LTS": "refused", "Rocky Linux 10": "usable",
                                              "RHEL 10": "refused"})
        rpm = f["discover manual packages (Red Hat family rpm query)"]
        self.assertEqual(rpm["allow_list"], [])
        self.assertEqual(rpm["flag"], "no-released-arch")
        self.assertEqual(rpm["platforms"]["Ubuntu 24.04 LTS"], "n/a")
        plugin = f["plugin demo 0.1.0 (OS profiles)"]
        self.assertNotIn("flag", plugin)
        self.assertEqual(plugin["platforms"]["Rocky Linux 10"], "usable")
        self.assertEqual(plugin["platforms"]["RHEL 10"], "refused")
        self.assertEqual(sorted(r["flags"]), sorted([collect["feature"], rpm["feature"]]))

    def test_an_entry_with_a_dot_names_one_release(self):
        row = README.replace("| RHEL 10 |", "| Ubuntu 26.04 LTS | amd64 | apt | Supported |\n| RHEL 10 |")
        _, f = self.report(readme=row, fence='("ubuntu", "24.04", "x86_64"), ("rocky", "10", "x86_64")')
        p = f["password_locked / password_aging expiry fence"]["platforms"]
        self.assertEqual(p, {"Ubuntu 24.04 LTS": "usable", "Ubuntu 26.04 LTS": "refused",
                             "Rocky Linux 10": "usable", "RHEL 10": "refused"})

    def test_aarch64_only_plugin_is_flagged(self):
        _, f = self.report(profiles={"demo-0.1.0.profile.toml": PROFILE.replace("ARCH", '"aarch64"')})
        self.assertEqual(f["plugin demo 0.1.0 (OS profiles)"]["flag"], "no-released-arch")

    def test_other_released_arch(self):
        Tree(self.tmp)
        rc, out, _ = self.run_main("--repo", self.tmp, "--json", "--arch", "linux-aarch64")
        self.assertEqual(rc, 0)
        r = json.loads(out)
        self.assertEqual(r["released_arch"], "aarch64")
        self.assertEqual(r["platforms"], [])  # the synthetic README lists no aarch64 row

    def test_version_id_restricts_a_profile(self):
        prof = ('id = "demo"\n[profile.u]\nfamily = "debian"\nos_id = ["ubuntu"]\nversion_major = [24, 24]\n'
                'version_id = ["24.10"]\narch = ["x86_64"]\n')
        _, f = self.report(profiles={"demo-0.1.0.profile.toml": prof})
        self.assertEqual(f["plugin demo 0.1.0 (OS profiles)"]["platforms"]["Ubuntu 24.04 LTS"], "refused")

    def test_strict_exit_codes(self):
        Tree(self.tmp)
        self.assertEqual(self.run_main("--repo", self.tmp)[0], 0)
        self.assertEqual(self.run_main("--repo", self.tmp, "--strict")[0], 1)
        Tree(self.tmp, collect='("rocky", "10", "x86_64")', rpm='("rocky", "10", "x86_64")')
        self.assertEqual(self.run_main("--repo", self.tmp, "--strict")[0], 0)

    def test_text_report_names_flags(self):
        Tree(self.tmp)
        rc, out, _ = self.run_main("--repo", self.tmp)
        self.assertEqual(rc, 0)
        self.assertIn("FLAG no-released-arch  encrypted collection", out)
        self.assertIn("2 feature(s) have no allow-list entry for x86_64", out)


class FailClosed(Base):
    def assertStop(self, needle, **kw):
        Tree(self.tmp, **kw)
        rc, out, err = self.run_main("--repo", self.tmp)
        self.assertEqual(rc, 2, out)
        self.assertIn(needle, err)
        self.assertEqual(out, "")

    def test_entry_in_another_form(self):
        self.assertStop("not a (\"id\", \"major\", \"arch\") tuple", collect='("rocky", "10", "aarch64"), OTHER')

    def test_missing_constant(self):
        Tree(self.tmp)
        with open(os.path.join(self.tmp, "src/accounts.rs"), "w") as f:
            f.write("// nothing here\n")
        rc, _, err = self.run_main("--repo", self.tmp)
        self.assertEqual(rc, 2)
        self.assertIn("FENCE_MEASURED_OS", err)

    def test_unknown_platform_row(self):
        self.assertStop("unknown platform row", readme=README.replace("RHEL 10", "Fedora 43"))

    def test_no_platform_section(self):
        self.assertStop("Supported platforms", readme="# x\n")

    def test_profile_without_arch(self):
        self.assertStop("has no arch", profiles={"demo-0.1.0.profile.toml": PROFILE.replace("arch = [ARCH]\n", "")})

    def test_profile_id_mismatch(self):
        self.assertStop("file name and id", profiles={"other-0.1.0.profile.toml": PROFILE.replace("ARCH", '"x86_64"')})

    def test_unreadable_array(self):
        self.assertStop("cannot read arch", profiles={"demo-0.1.0.profile.toml": PROFILE.replace("ARCH", "x86_64")})

    def test_bad_arch_option(self):
        Tree(self.tmp)
        rc, _, err = self.run_main("--repo", self.tmp, "--arch", "windows-x86_64")
        self.assertEqual(rc, 2)
        self.assertIn("--arch", err)


class ThisRepository(Base):
    def test_reads_the_real_lists(self):
        # Read-only: the real lists parse and the released x86_64 artifact
        # shows the measured-environment limits the docs describe.
        rc, out, err = self.run_main("--repo", REPO, "--json")
        self.assertEqual(rc, 0, err)
        r = json.loads(out)
        self.assertEqual(r["released_arch"], "x86_64")
        self.assertIn("RHEL 9", r["platforms"])
        feats = {f["feature"] for f in r["features"]}
        self.assertTrue(any(x.startswith("plugin apache ") for x in feats), feats)
        self.assertIn("encrypted collection (discover --secrets)", feats)


if __name__ == "__main__":
    unittest.main()
