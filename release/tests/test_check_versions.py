"""release/check_versions.py and release/version-points.toml (v1.18.0,
docs/design/v1.18.0/release-hardening.md §2): version points at the RC and in
the docs commit, the inventory, and the built-in skill wording allow-list.

Run: python3 -m unittest discover -s release/tests
"""
import io
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout

HERE = os.path.dirname(os.path.abspath(__file__))
REL = os.path.dirname(HERE)
REPO = os.path.dirname(REL)
sys.path.insert(0, REL)
import check_versions as cv  # noqa: E402

POINTS = os.path.join(REL, "version-points.toml")
with open(POINTS, encoding="utf-8") as _f:
    POINTS_TEXT = _f.read()


def run(argv):
    buf = io.StringIO()
    with redirect_stdout(buf):
        rc = cv.main(argv)
    return rc, buf.getvalue()


def git(repo, *args):
    env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.invalid",
               GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.invalid",
               GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")
    p = subprocess.run(["git", "-C", repo] + list(args), capture_output=True, text=True, env=env)
    if p.returncode != 0:
        raise AssertionError("git %s: %s" % (args, p.stderr))
    return p.stdout.strip()


def tree_files(version, docs_version, embedded_version=None):
    """A synthetic repository with every point of the real table."""
    dv = docs_version
    res = '{\n  "resourceTypes": []\n}\n' if embedded_version is None else \
        '{\n  "version": "%s",\n  "resourceTypes": []\n}\n' % embedded_version
    return {
        "Cargo.toml": '[package]\nname = "sinter"\nversion = "%s"\n\n[dependencies]\nx = { version = "9.9.9" }\n' % version,
        "Cargo.lock": 'version = 4\n\n[[package]]\nname = "sinter"\nversion = "%s"\n' % version,
        "CHANGELOG.md": "# Changelog\n\n## [Unreleased]\n\n## [%s] - 2099-01-01\n\n## [%s] - 2098-01-01\n" % (version, dv),
        "skills/builtin/sinter-resource-reference/references/resources.json": res,
        "skills/builtin/sinter-overview/SKILL.md": "Features marked (v1.5.2+) need that version.\n",
        "docs-site/src/data/resources.json": '{\n  "version": "%s",\n  "resourceTypes": []\n}\n' % dv,
        "docs-site/src/data/build-webmcp.ts":
            "release: 'v%s',\nartifacts: ['sinter-v%s-linux-x86_64.tar.gz'],\nreleaseUrl: 'https://example.invalid/releases/tag/v%s',\n" % (dv, dv, dv),
        "docs-site/public/llms.txt": "> release: v%s (Linux x86_64).\n" % dv,
        "docs-site/src/data/doc-index.json": '{"d": "Recipe examples based on v%s functionality."}\n' % dv,
        "docs-site/src/data/doc-index.ja.json": '{"d": "v%s の機能に基づくレシピ例。"}\n' % dv,
        "docs-site/src/content/docs/en/index.md": "Sinter docs.\n",
        ".devcontainer/install-sinter.sh": "SINTER_VERSION=v%s SINTER_INSTALL_DIR=x sh ./install.sh\n" % dv,
        ".github/workflows/start.yml": 'run: test "$(sinter --version)" = "sinter %s"\n' % dv,
        "examples/start/README.md": "installs the v%s release into ~/.local/bin\n" % dv,
        "examples/start/README.ja.md": "公開済みの Sinter v%s を入れます\n" % dv,
        "README.md": "Sinter. Bundles exist since v1.3.0. See `sinter --version`.\n",
        "README.ja.md": "Sinter。bundle は v1.3.0 から使えます。\n",
        "release/evidence/v%s/acceptance-manifest.json" % dv: "{}\n",
        "release/version-points.toml": POINTS_TEXT,
        "src/lib.rs": "// code\n",
    }


class Fixture:
    def __init__(self, case):
        self.dir = tempfile.mkdtemp(prefix="cv-")
        case.addCleanup(shutil.rmtree, self.dir, True)
        git(self.dir, "init", "-q", "-b", "main")

    def write(self, files):
        for rel, text in files.items():
            p = os.path.join(self.dir, rel)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "w", encoding="utf-8") as f:
                f.write(text)

    def remove(self, rel):
        os.remove(os.path.join(self.dir, rel))

    def commit(self, msg):
        git(self.dir, "add", "-A")
        git(self.dir, "commit", "-q", "-m", msg)
        return git(self.dir, "rev-parse", "HEAD")

    def check(self, *argv):
        return run(list(argv) + ["--repo", self.dir])


class RealTree(unittest.TestCase):
    """The checks over the repository itself."""

    def test_table_loads(self):
        t = cv.load_points(POINTS)
        ids = [p["id"] for p in t["points"]]
        for want in ("V1", "V2", "V3", "V5", "V6", "V8", "V12", "V13", "V15"):
            self.assertIn(want, ids)
        self.assertEqual(t["skills_fail"], ["skills/builtin"])

    def test_builtin_skills_follow_the_wording_allow_list(self):
        rc, out = run(["--skills", "--repo", REPO])
        self.assertEqual(rc, 0, out)

    def test_inventory_of_the_tree_is_complete(self):
        rc, out = run(["--inventory", "--repo", REPO])
        self.assertEqual(rc, 0, out)

    def test_embedded_resource_reference_carries_no_version(self):
        t = cv.load_points(POINTS)
        v5 = [p for p in t["points"] if p["id"] == "V5"][0]
        self.assertIsNone(cv.extract(cv.Tree(REPO), v5))


class SkillWording(unittest.TestCase):
    def forms(self, line):
        return [f for _, _, f in cv.skill_findings("x", line)]

    def test_allowed_forms_pass(self):
        cases = {
            "parents: true (v1.16.0+)": "plus",
            "shown by default since v1.5.2": "since",
            "Available from v1.9.0 on.": "since",
            "added in v1.17.0": "since",
            "v1.17.0 から読み取り専用": "ja-since",
            "v1.15.0 以降": "ja-since",
            "systemd_timer (released in v1.15.0)": "event-in",
            "this was fixed in v1.16.0": "event-in",
            "v1.16.0 で修正されました": "ja-event",
            "see docs/design/v1.17.0/aws-provider-and-emulator.md": "design-path",
        }
        for line, form in cases.items():
            with self.subTest(line):
                self.assertEqual(self.forms(line), [form])

    def test_since_column(self):
        text = "| Type | Since | Purpose |\n|---|---|---|\n| `file` | v1.0.0 | files |\n"
        self.assertEqual([f for _, _, f in cv.skill_findings("x", text)], ["since-column"])
        other = "| Type | Tested | Purpose |\n|---|---|---|\n| `file` | v1.0.0 | files |\n"
        self.assertEqual([f for _, _, f in cv.skill_findings("x", other)], ["FLAGGED"])

    def test_current_release_wordings_fail(self):
        bad = [
            # the wordings the independent audit found passing the first proposal (M-11)
            "Facts in this Skill describe Sinter v1.16.0 (the latest release).",
            "## All built-in types (v1.16.0)",
            "## すべての組み込みタイプ（v1.16.0）",
            "Sinter Resource Plugins as they exist in v1.16.0 and as planned.",
            # the v1.17.0 forms
            "Covers Sinter v1.16.0. Japanese: [references/ja.md](references/ja.md).",
            "Sinter v1.16.0 を対象とします。",
            "Nothing here is implemented in the current release (v1.16.0).",
            "現在のリリース（v1.16.0）には実装されていません。",
            "この Skill の内容は Sinter v1.16.0（最新リリース）を対象とします。",
            "lists all 22 built-in types of v1.16.0",
            "many v1.16.0 types need root",
            '  "version": "1.17.0",',
            "the documentation site's resources.json (`\"version\": \"1.16.0\"`)",
            # phrases that mean "current" without a number
            "not implemented in the current release",
            "最新リリースでは",
            # historical facts written outside an allowed form
            "v1.16.0 fixed the text plan diff",
            "If saved v1.15.0 plan output",
            "From the v1.17.0 design documents",
            "inside an argument — v1.5.1 — otherwise",
        ]
        for line in bad:
            with self.subTest(line):
                forms = self.forms(line)
                self.assertTrue(any(f in ("FLAGGED", "DENY") for f in forms), (line, forms))

    def test_tokens_and_non_tokens(self):
        self.assertEqual(self.forms("an address 192.0.2.15 and port 8080"), [])
        self.assertEqual(self.forms("firewalld 0.3.0 catalog"), [])
        self.assertEqual(self.forms("RFC v2 draft"), [])

    def test_skills_mode_fails_on_a_bad_tree_and_reports_other_roots(self):
        d = tempfile.mkdtemp(prefix="cvs-")
        self.addCleanup(shutil.rmtree, d, True)
        os.makedirs(os.path.join(d, "skills/builtin/x"))
        os.makedirs(os.path.join(d, "agents/y"))
        with open(os.path.join(d, "skills/builtin/x/SKILL.md"), "w", encoding="utf-8") as f:
            f.write("ok (v1.2.0+)\nCovers Sinter v1.2.0.\n")
        with open(os.path.join(d, "agents/y/SKILL.md"), "w", encoding="utf-8") as f:
            f.write("Covers Sinter v1.2.0.\n")
        with open(os.path.join(d, "skills/builtin/x/logo.png"), "wb") as f:
            f.write(b"\x89PNG\r\n\x1a\n\xff\xfe")
        problems, notes = cv.skills_check(d, ["skills/builtin"], ["agents"])
        self.assertTrue(any("SKILL.md:2" in p for p in problems), problems)
        self.assertFalse(any("SKILL.md:1:" in p for p in problems), problems)
        self.assertTrue(notes and all(n.startswith("agents/") for n in notes), notes)
        rc, _ = run(["--skills", "skills/builtin", "--repo", d])
        self.assertEqual(rc, 1)


    def test_skills_mode_reads_the_given_revision(self):
        # audit M-1: --rev must select the commit, not the working tree. The
        # v1.17.0 RC (7636d10) said "Covers Sinter v1.16.0." in sinter-audit.
        f = Fixture(self)
        f.write({"skills/builtin/sinter-audit/SKILL.md": "Covers Sinter v1.16.0.\n",
                 "skills/builtin/sinter-audit/logo.png": "\x89PNG"})
        bad = f.commit("bad wording")
        f.write({"skills/builtin/sinter-audit/SKILL.md": "Audit (v1.16.0+).\n"})
        good = f.commit("fixed wording")
        self.assertEqual(f.check("--skills", "skills/builtin")[0], 0)
        for argv in (["--skills", "skills/builtin", "--rev", bad], ["--skills", "skills/builtin", "--rev", bad[:7]]):
            rc, out = f.check(*argv)
            self.assertEqual(rc, 1, out)
            self.assertIn("skills/builtin/sinter-audit/SKILL.md:1: current-release wording: Covers Sinter", out)
        self.assertEqual(f.check("--skills", "skills/builtin", "--rev", good)[0], 0)
        # the bad wording only in the working tree: --rev of the good commit still passes
        f.write({"skills/builtin/sinter-audit/SKILL.md": "Covers Sinter v1.16.0.\n"})
        self.assertEqual(f.check("--skills", "skills/builtin", "--rev", good)[0], 0)
        self.assertEqual(f.check("--skills", "skills/builtin")[0], 1)
        # a root with no file at that commit, and an unknown revision, are input errors
        self.assertEqual(f.check("--skills", "nowhere", "--rev", good)[0], 2)
        self.assertEqual(f.check("--skills", "skills/builtin", "--rev", "0" * 40)[0], 2)


class Stages(unittest.TestCase):
    NEW, PREV = "1.18.0", "1.17.0"

    def rc_fixture(self, **kw):
        f = Fixture(self)
        f.write(tree_files(self.PREV, "1.16.0"))
        f.commit("previous release")
        f.write(tree_files(self.NEW, self.PREV, **kw))
        rc = f.commit("Prepare v%s" % self.NEW)
        return f, rc

    def docs_commit(self, f, extra=None):
        files = tree_files(self.NEW, self.NEW)
        # D changes only allow-listed paths: keep the RC's rc-owned and embedded files
        for k in ("Cargo.toml", "Cargo.lock", "CHANGELOG.md", "src/lib.rs",
                  "skills/builtin/sinter-resource-reference/references/resources.json",
                  "skills/builtin/sinter-overview/SKILL.md", "release/version-points.toml"):
            files.pop(k)
        files.update(extra or {})
        f.write(files)
        return f.commit("docs")

    def test_rc_stage_passes_for_a_consistent_rc(self):
        f, _ = self.rc_fixture()
        rc, out = f.check("--stage", "rc", "--version", self.NEW)
        self.assertEqual(rc, 0, out)
        self.assertIn("previous release named by the docs-owned points: %s" % self.PREV, out)
        rc, out = f.check("--stage", "rc", "--version", self.NEW, "--prev", self.PREV)
        self.assertEqual(rc, 0, out)
        rc, out = f.check("--stage", "rc", "--version", self.NEW, "--prev", "1.16.0")
        self.assertEqual(rc, 1, out)

    def test_rc_stage_refuses_an_embedded_version(self):
        # the v1.17.0 failure: embedded data with a version belongs to no step
        f, _ = self.rc_fixture(embedded_version=self.PREV)
        rc, out = f.check("--stage", "rc", "--version", self.NEW)
        self.assertEqual(rc, 1)
        self.assertIn("V5", out)

    def test_rc_stage_runs_the_skill_wording_check_on_the_given_revision(self):
        # audit M-1: --stage rc checks the Skill wording of the RC itself
        f, _ = self.rc_fixture()
        f.write({"skills/builtin/sinter-audit/SKILL.md": "Covers Sinter v1.18.0.\n"})
        bad = f.commit("bad wording")
        rc, out = f.check("--stage", "rc", "--version", self.NEW)
        self.assertEqual(rc, 1, out)
        self.assertIn("sinter-audit/SKILL.md:1: current-release wording", out)
        f.write({"skills/builtin/sinter-audit/SKILL.md": "Audit (v1.18.0+).\n"})
        good = f.commit("fixed")
        rc, out = f.check("--stage", "rc", "--version", self.NEW)
        self.assertEqual(rc, 0, out)
        self.assertIn("skill wording checked under skills/builtin", out)
        rc, out = f.check("--stage", "rc", "--version", self.NEW, "--rev", bad)
        self.assertEqual(rc, 1, out)
        self.assertIn("sinter-audit/SKILL.md:1: current-release wording", out)
        self.assertEqual(f.check("--stage", "rc", "--version", self.NEW, "--rev", good)[0], 0)

    def test_rc_stage_refuses_an_unraised_version(self):
        f, _ = self.rc_fixture()
        rc, out = f.check("--stage", "rc", "--version", "1.19.0")
        self.assertEqual(rc, 1)
        for pid in ("V1 ", "V2 ", "V3 "):
            self.assertIn(pid, out)

    def test_rc_stage_refuses_an_early_announcement_in_a_docs_point_file(self):
        f, _ = self.rc_fixture()
        f.write({"docs-site/public/llms.txt": "> release: v1.17.0 (Linux x86_64).\nNow with Sinter v1.18.0!\n"})
        f.commit("early")
        rc, out = f.check("--stage", "rc", "--version", self.NEW)
        self.assertEqual(rc, 1)
        self.assertIn("docs-site/public/llms.txt:2 names 1.18.0 outside a stable form", out)
        # a stable fact about the new release is not an announcement
        f.write({"docs-site/public/llms.txt": "> release: v1.17.0 (Linux x86_64).\nX (v1.18.0+), since v1.18.0\n"})
        f.commit("stable")
        rc, out = f.check("--stage", "rc", "--version", self.NEW)
        self.assertEqual(rc, 0, out)

    def test_rc_stage_lists_prose_mentions_for_review(self):
        # pages written during development may describe the coming release; they are
        # published only with D, so a mention is listed for the step-3 review, not failed
        f, _ = self.rc_fixture()
        f.write({"docs-site/src/content/docs/en/index.md": "In v1.18.0 the tool also does y.\n",
                 "examples/start/README.md": "installs the v1.17.0 release into ~/.local/bin\nv1.18.0 adds x.\n"})
        table = POINTS_TEXT.replace('paths = ["examples/start/README.md"]\nowner = "docs"\n',
                                    'paths = ["examples/start/README.md"]\nowner = "docs"\nannounce = "split"\n')
        self.assertNotEqual(table, POINTS_TEXT)
        f.write({"release/version-points.toml": table})
        f.commit("prose")
        rc, out = f.check("--stage", "rc", "--version", self.NEW)
        self.assertEqual(rc, 0, out)
        self.assertIn("review: docs-site/src/content/docs/en/index.md:1 names 1.18.0", out)
        self.assertIn("review: examples/start/README.md:2 names 1.18.0", out)

    def test_rc_stage_refuses_a_partly_moved_docs_point(self):
        f, _ = self.rc_fixture()
        f.write({".devcontainer/install-sinter.sh": "SINTER_VERSION=v1.18.0 SINTER_INSTALL_DIR=x sh ./install.sh\n"})
        f.commit("half")
        rc, out = f.check("--stage", "rc", "--version", self.NEW)
        self.assertEqual(rc, 1)
        self.assertIn("disagree", out)

    def test_rc_stage_refuses_the_new_manifest_at_the_rc(self):
        f, _ = self.rc_fixture()
        f.write({"release/evidence/v1.18.0/acceptance-manifest.json": "{}\n"})
        f.commit("manifest")
        rc, out = f.check("--stage", "rc", "--version", self.NEW)
        self.assertEqual(rc, 1)
        self.assertIn("V15", out)

    def test_docs_stage_passes_for_a_docs_only_commit(self):
        f, rc_commit = self.rc_fixture()
        self.docs_commit(f)
        rc, out = f.check("--stage", "docs", "--version", self.NEW, "--rc", rc_commit)
        self.assertEqual(rc, 0, out)
        # the same with --rev on the RC itself fails (docs not moved yet)
        rc, out = f.check("--stage", "docs", "--version", self.NEW, "--rc", rc_commit, "--rev", rc_commit)
        self.assertEqual(rc, 1)

    def test_docs_stage_refuses_a_docs_commit_that_is_not_the_rc_child(self):
        # audit L-4: D's only parent is the RC
        f, rc_commit = self.rc_fixture()
        f.write({"docs-site/src/content/docs/en/index.md": "Sinter docs, edited after the RC.\n"})
        f.commit("between")
        d = self.docs_commit(f)
        rc, out = f.check("--stage", "docs", "--version", self.NEW, "--rc", rc_commit)
        self.assertEqual(rc, 1, out)
        self.assertIn("must have exactly one parent, the RC", out)
        rc, out = f.check("--stage", "docs", "--version", self.NEW, "--rc", rc_commit, "--rev", d)
        self.assertEqual(rc, 1, out)
        self.assertIn("must have exactly one parent, the RC", out)

    def test_docs_stage_runs_the_skill_wording_check(self):
        f, rc_commit = self.rc_fixture()
        d = self.docs_commit(f)
        # a bad wording in the working tree only does not change the verdict on --rev D
        os.makedirs(os.path.join(f.dir, "skills/builtin/sinter-audit"))
        f.write({"skills/builtin/sinter-audit/SKILL.md": "Covers Sinter v1.18.0.\n"})
        rc, out = f.check("--stage", "docs", "--version", self.NEW, "--rc", rc_commit, "--rev", d)
        self.assertEqual(rc, 0, out)
        rc, out = f.check("--stage", "docs", "--version", self.NEW, "--rc", rc_commit)
        self.assertEqual(rc, 1, out)
        self.assertIn("sinter-audit/SKILL.md:1: current-release wording", out)

    def test_docs_stage_refuses_paths_outside_the_allow_list(self):
        f, rc_commit = self.rc_fixture()
        self.docs_commit(f, {"src/lib.rs": "// changed in D\n"})
        rc, out = f.check("--stage", "docs", "--version", self.NEW, "--rc", rc_commit)
        self.assertEqual(rc, 1)
        self.assertIn("src/lib.rs changed between the RC and the docs commit", out)

    def test_docs_stage_refuses_changed_embedded_data(self):
        f, rc_commit = self.rc_fixture()
        self.docs_commit(f, {"skills/builtin/sinter-overview/SKILL.md": "changed\n"})
        rc, out = f.check("--stage", "docs", "--version", self.NEW, "--rc", rc_commit)
        self.assertEqual(rc, 1)
        self.assertIn("embedded data differs", out)

    def test_docs_stage_refuses_a_missed_point_and_a_missing_manifest(self):
        f, rc_commit = self.rc_fixture()
        self.docs_commit(f, {".github/workflows/start.yml": 'run: test "$(sinter --version)" = "sinter 1.17.0"\n'})
        f.remove("release/evidence/v1.18.0/acceptance-manifest.json")
        f.commit("drop manifest")
        rc, out = f.check("--stage", "docs", "--version", self.NEW, "--rc", rc_commit)
        self.assertEqual(rc, 1)
        self.assertIn("V13", out)
        self.assertIn("V15", out)

    def test_docs_stage_refuses_a_dirty_tree(self):
        f, rc_commit = self.rc_fixture()
        self.docs_commit(f)
        f.write({"README.md": "Sinter. edited\n"})
        rc, out = f.check("--stage", "docs", "--version", self.NEW, "--rc", rc_commit)
        self.assertEqual(rc, 1)
        self.assertIn("uncommitted", out)


class VersionFreeReadme(unittest.TestCase):
    """README.md / README.ja.md describe the product, not one release (v1.21.0)."""

    def findings(self, name, text):
        class T:
            def text(self, path):
                return text if path == name else ""
        return cv.version_free_check(cv.load_points(POINTS), T())

    def test_the_real_readmes_name_no_current_release(self):
        self.assertEqual(cv.version_free_check(cv.load_points(POINTS), cv.Tree(REPO)), [])

    def test_the_real_readmes_point_to_the_version_sources(self):
        for name in ("README.md", "README.ja.md"):
            text = cv.Tree(REPO).text(name)
            for want in ("sinter --version", "https://github.com/hagix9/sinter/releases", "CHANGELOG.md",
                         "acceptance-manifest.json", "acceptance-evidence.tar.gz"):
                self.assertIn(want, text, name)

    def test_pinned_release_wording_is_found(self):
        # negative controls: every form the READMEs carried up to v1.20.0
        cases = [
            ("README.md", "Sinter **v9.9.9** is the current release, published as one"),
            ("README.md", "`sinter-v9.9.9-linux-x86_64.tar.gz` artifact"),
            ("README.md", "Try Sinter v9.9.9 in a disposable Ubuntu container"),
            ("README.md", "## What's new in v9.9.9"),
            ("README.md", "## What\u2019s new"),
            ("README.md", "| RHEL 9 | x86_64 | dnf | Supported, acceptance-tested (RHEL 9.9 x86_64 in v9.9.9) |"),
            ("README.md", "[evidence](https://github.com/hagix9/sinter/releases/tag/v9.9.9)"),
            ("README.md", "[manifest](release/evidence/v9.9.9/acceptance-manifest.json)"),
            ("README.md", "Sinter 1.99.0 passed the acceptance"),
            ("README.md", "This is the current release."),
            ("README.ja.md", "Sinter **v9.9.9** は現在のリリースです。"),
            ("README.ja.md", "## v9.9.9 の新機能"),
            ("README.ja.md", "## 新しい版の新機能"),
            ("README.ja.md", "コンテナで Sinter v9.9.9 を試せます。"),
            ("README.ja.md", "Sinter v9.9.9 は full の受入検証を通過しました。"),
        ]
        for name, line in cases:
            with self.subTest(line=line):
                self.assertTrue(self.findings(name, "intro\n" + line + "\n"), line)

    def test_stable_facts_are_allowed(self):
        for name, line in [("README.md", "Since v1.17.0, `sinter mcp` answers both."),
                           ("README.md", "`backup` (since v1.1.0), x (v1.16.0+)"),
                           ("README.ja.md", "v1.19.0 から: `sinter snapshot`"),
                           ("README.ja.md", "（v1.15.0 から。未検証）")]:
            with self.subTest(line=line):
                self.assertEqual(self.findings(name, line + "\n"), [])

    def test_inventory_and_both_stages_enforce_it(self):
        f = Fixture(self)
        f.write(tree_files("1.18.0", "1.17.0"))
        f.write({"README.md": "Sinter **v1.17.0** is the current release.\n"})
        rc_commit = f.commit("rc")
        for argv in (["--inventory"], ["--stage", "rc", "--version", "1.18.0"],
                     ["--stage", "docs", "--version", "1.18.0", "--rc", rc_commit]):
            rc, out = f.check(*argv)
            self.assertEqual(rc, 1, out)
            self.assertIn("README.md:1: V4 must not name a release", out)

    def test_an_unknown_wording_value_is_refused(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "t.toml")
            with open(p, "w", encoding="utf-8") as out:
                out.write(POINTS_TEXT.replace('\nwording = "version-free"', '\nwording = "x"', 1))
            with self.assertRaises(cv.InputError):
                cv.load_points(p)


class Inventory(unittest.TestCase):
    def fixture(self):
        f = Fixture(self)
        files = tree_files("1.17.0", "1.16.0")
        f.write(files)
        f.commit("base")
        return f

    def test_clean_fixture_passes(self):
        f = self.fixture()
        rc, out = f.check("--inventory")
        self.assertEqual(rc, 0, out)
        self.assertIn("inventory for 1.17.0 (previous 1.16.0)", out)

    def test_a_new_version_bearing_file_fails(self):
        f = self.fixture()
        f.write({"contrib/new-tool.sh": "# needs sinter 1.17.0\n"})
        f.commit("new")
        rc, out = f.check("--inventory")
        self.assertEqual(rc, 1)
        self.assertIn("contrib/new-tool.sh names 1.17.0 or 1.16.0", out)

    def test_a_new_test_reading_docs_data_fails(self):
        f = self.fixture()
        f.write({"tests/new_docs_reader.rs": 'const P: &str = "docs-site/src/data/resources.json";\n'})
        f.commit("reader")
        rc, out = f.check("--inventory")
        self.assertEqual(rc, 1)
        self.assertIn("tests/new_docs_reader.rs reads a docs allow-list path", out)


class CommandLine(unittest.TestCase):
    def test_usage_errors_exit_2(self):
        for argv in ([], ["--stage", "rc"], ["--stage", "docs", "--version", "1.2.3"],
                     ["--stage", "rc", "--version", "1.2"], ["--inventory", "--prev", "x"],
                     ["--stage", "rc", "--inventory"], ["--bogus"]):
            with self.subTest(argv):
                with redirect_stdout(io.StringIO()), open(os.devnull, "w") as dn:
                    old = sys.stderr
                    sys.stderr = dn
                    try:
                        rc = cv.main(argv)
                    finally:
                        sys.stderr = old
                self.assertEqual(rc, 2)

    def test_bad_table_exits_2(self):
        d = tempfile.mkdtemp(prefix="cvt-")
        self.addCleanup(shutil.rmtree, d, True)
        bad = os.path.join(d, "points.toml")
        with open(bad, "w", encoding="utf-8") as f:
            f.write('schema = "sinter-version-points/1"\n[[point]]\nid = "X"\npaths = ["a"]\nowner = "rc"\nextract = "none"\n')
        with open(os.devnull, "w") as dn:
            old = sys.stderr
            sys.stderr = dn
            try:
                rc, _ = run(["--inventory", "--points", bad, "--repo", REPO])
            finally:
                sys.stderr = old
        self.assertEqual(rc, 2)

    def test_build_parser_is_exposed(self):
        self.assertTrue(callable(cv.build_parser))


if __name__ == "__main__":
    unittest.main()
