"""Threat-model tests for release/check_acceptance_manifest.py.

Every fixture is synthetic and built in a temporary directory: no network,
no cloud, no GitHub. Sensitive-looking values are obviously fake fixtures
(`fixture-*`, reserved or private ranges) and are assembled at run time so
this file itself carries no credential-shaped literal.

Run: python3 -m unittest discover -s release/tests
"""
import base64
import copy
import gzip
import hashlib
import io
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
CHECKER = os.path.join(os.path.dirname(HERE), "check_acceptance_manifest.py")
TEMPLATE = os.path.join(os.path.dirname(HERE), "acceptance-manifest.template.json")

VERSION = "9.9.9"  # synthetic candidate version
STEM = f"sinter-v{VERSION}-acceptance-evidence"
BUNDLE_NAME = STEM + ".tar.gz"
ARTIFACT_NAME = f"sinter-v{VERSION}-linux-x86_64.tar.gz"
# Set by setUpModule: commits of a small fixture crate in a temporary git
# repository, from which the checker derives the root test inventory.
REPO = None
COMMIT = None
COMMIT_ADDED = COMMIT_UNGATED = COMMIT_RENAMED = None
TARGETS = {
    "ubuntu2404": ("Ubuntu", "24.04"),
    "ubuntu2604": ("Ubuntu", "26.04"),
    "rocky9": ("Rocky Linux", "9.8"),
    "rocky10": ("Rocky Linux", "10.2"),
    "rhel9": ("Red Hat Enterprise Linux", "9.8"),
    "rhel10": ("Red Hat Enterprise Linux", "10.2"),
    "alma9": ("AlmaLinux", "9.8"),
    "alma10": ("AlmaLinux", "10.2"),
}
GATE_STEPS = [
    ("root-fmt", "cargo fmt --check", 0),
    ("root-clippy", "cargo clippy --locked --all-targets --all-features -- -D warnings", 0),
    ("root-test", "env SINTER_TEST_STRICT=1 SINTER_TEST_LOCAL_SSHD=1 cargo test --locked --all-targets --all-features", 900),
    ("installer-test", "python3 tests/installer/test_install.py", 20),
    ("checker-test", "python3 -m unittest discover -s release/tests", 60),
    ("gateway-fmt", "cargo fmt --manifest-path gateway/Cargo.toml --check", 0),
    ("gateway-clippy", "cargo clippy --manifest-path gateway/Cargo.toml --locked --all-targets --all-features -- -D warnings", 0),
    ("gateway-test", "cargo test --manifest-path gateway/Cargo.toml --locked --all-targets --all-features", 300),
]
SUITES = ["tests/audit.rs", "tests/cli.rs"]
ROOT_CMD = "env SINTER_TEST_STRICT=1 SINTER_TEST_LOCAL_SSHD=1 cargo test --locked --all-targets --all-features"
# The root-test command without the local-sshd suites enabled: pinned for
# releases up to v1.1.1, rejected for every later version.
LEGACY_ROOT_CMD = "cargo test --locked --all-targets --all-features"
# The root-test command with local sshd but without strict mode (pinned only
# between 3cafd11 and the strict contract; no release used it).
LOCAL_SSHD_ONLY_CMD = "env SINTER_TEST_LOCAL_SSHD=1 cargo test --locked --all-targets --all-features"
# Spellings of the root-test command that must not pass for a release after
# v1.1.1: each drops, weakens, reorders, or extends part of the pinned command.
WEAKENED_ROOT_CMDS = {
    "no env": "SINTER_TEST_STRICT=1 SINTER_TEST_LOCAL_SSHD=1 cargo test --locked --all-targets --all-features",
    "no strict": LOCAL_SSHD_ONLY_CMD,
    "no local sshd": "env SINTER_TEST_STRICT=1 cargo test --locked --all-targets --all-features",
    "no variables": "env cargo test --locked --all-targets --all-features",
    "legacy": LEGACY_ROOT_CMD,
    "strict=0": ROOT_CMD.replace("SINTER_TEST_STRICT=1", "SINTER_TEST_STRICT=0"),
    "strict=true": ROOT_CMD.replace("SINTER_TEST_STRICT=1", "SINTER_TEST_STRICT=true"),
    "local sshd=0": ROOT_CMD.replace("SINTER_TEST_LOCAL_SSHD=1", "SINTER_TEST_LOCAL_SSHD=0"),
    "misspelled strict": ROOT_CMD.replace("SINTER_TEST_STRICT", "SINTER_TEST_STRIC"),
    "misspelled local sshd": ROOT_CMD.replace("SINTER_TEST_LOCAL_SSHD", "SINTER_TEST_LOCAL_SSH"),
    "lowercase strict": ROOT_CMD.replace("SINTER_TEST_STRICT", "sinter_test_strict"),
    "quoted value": ROOT_CMD.replace("SINTER_TEST_STRICT=1", "SINTER_TEST_STRICT='1'"),
    "reordered variables": "env SINTER_TEST_LOCAL_SSHD=1 SINTER_TEST_STRICT=1 cargo test --locked --all-targets --all-features",
    "no --locked": ROOT_CMD.replace(" --locked", ""),
    "no --all-targets": ROOT_CMD.replace(" --all-targets", ""),
    "no --all-features": ROOT_CMD.replace(" --all-features", ""),
    "reordered flags": ROOT_CMD.replace("--locked --all-targets --all-features", "--all-features --all-targets --locked"),
    "extra flag": ROOT_CMD + " --release",
    "--no-run": ROOT_CMD + " --no-run",
    "test filter": ROOT_CMD + " ssh",
    "skip filter": ROOT_CMD + " -- --skip ssh",
    "absolute env": "/usr/bin/" + ROOT_CMD,
    "env -u": ROOT_CMD.replace("env ", "env -u SINTER_TEST_STRICT ", 1),
    "second env": ROOT_CMD.replace(" cargo", " env SINTER_TEST_STRICT=0 cargo"),
    "shell wrapper": "sh -c '" + ROOT_CMD + "'",
    "shell suffix": ROOT_CMD + " || true",
    "double space": ROOT_CMD.replace(" cargo", "  cargo"),
    "trailing space": ROOT_CMD + " ",
}
# The root test harnesses of the fixture crate and their pass counts; the sum
# (900) is the root-test count recorded in the synthetic manifest.
ROOT_BLOCKS = [
    ("unittests src/lib.rs", 400),
    ("unittests src/main.rs", 0),
    ("tests/audit.rs", 10),
    ("tests/cli.rs", 10),
    ("tests/frontends.rs", 480),
]
LINUX_SUITE = '#![cfg(target_os = "linux")]\n#[test]\nfn t() {}\n'
FIXTURE_CRATE = {
    "Cargo.toml": '[package]\nname = "fixture"\nversion = "0.1.0"\nedition = "2021"\n',
    "src/lib.rs": "pub fn f() {}\n",
    "src/main.rs": "fn main() {}\n",
    "tests/audit.rs": LINUX_SUITE,
    "tests/cli.rs": LINUX_SUITE,
    "tests/frontends.rs": "#[test]\nfn t() {}\n",
}
_repo_tmp = None


def _git(*args):
    return subprocess.run(
        ["git", "-c", "user.name=fixture", "-c", "user.email=fixture@example.invalid",
         "-c", "commit.gpgsign=false", "-C", REPO, *args],
        check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True,
    ).stdout.strip()


def _commit(base, write=None, remove=(), message="fixture"):
    if base:
        _git("checkout", "-q", "--detach", base)
    for rel, text in (write or {}).items():
        path = os.path.join(REPO, *rel.split("/"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write(text)
    for rel in remove:
        os.remove(os.path.join(REPO, *rel.split("/")))
    _git("add", "-A")
    _git("commit", "-q", "-m", message)
    return _git("rev-parse", "HEAD")


def setUpModule():
    global REPO, COMMIT, COMMIT_ADDED, COMMIT_UNGATED, COMMIT_RENAMED, _repo_tmp
    _repo_tmp = tempfile.TemporaryDirectory(prefix="sinter-fixture-repo-")
    REPO = _repo_tmp.name
    _git("init", "-q")
    COMMIT = _commit(None, FIXTURE_CRATE, message="fixture crate")
    COMMIT_ADDED = _commit(COMMIT, {"tests/extra.rs": LINUX_SUITE}, message="add a Linux-only suite")
    COMMIT_UNGATED = _commit(COMMIT, {"tests/cli.rs": "#[test]\nfn t() {}\n"}, message="cli runs everywhere")
    COMMIT_RENAMED = _commit(COMMIT, {"tests/audit_renamed.rs": LINUX_SUITE}, ["tests/audit.rs"], "rename audit")


def tearDownModule():
    _repo_tmp.cleanup()


def gate_log(blocks=None, command=ROOT_CMD, rc=0):
    """A gate log with one root-test section, as the gate harness writes it."""
    lines = ["== step root-test start 2026-09-01T00:10:00Z", "$ " + command]
    for label, n in ROOT_BLOCKS if blocks is None else blocks:
        lines += [
            f"     Running {label} (target/debug/deps/x-0000)",
            "",
            f"running {n} tests",
            f"test result: ok. {n} passed; 0 failed; 0 ignored; 0 measured; 0 filtered out",
            "",
        ]
    lines.append(f"== step root-test rc={rc} end 2026-09-01T00:20:00Z")
    return ("\n".join(lines) + "\n").encode()


def sha(b):
    return hashlib.sha256(b).hexdigest()


def gz_tar(path, entries):
    """entries: list of (TarInfo, bytes or None)."""
    with tarfile.open(path, "w:gz") as tf:
        for info, data in entries:
            if data is not None:
                info.size = len(data)
                tf.addfile(info, io.BytesIO(data))
            else:
                tf.addfile(info)


def reg(name, mode=0o644):
    i = tarfile.TarInfo(name)
    i.type = tarfile.REGTYPE
    i.mode = mode
    return i


def dir_info(name):
    i = tarfile.TarInfo(name)
    i.type = tarfile.DIRTYPE
    i.mode = 0o755
    return i


class Evidence:
    """A complete, valid synthetic evidence set that tests then break."""

    def __init__(self, tmp):
        self.tmp = tmp
        self.exe = b"synthetic sinter executable\n"
        self.files = {
            "harness/run.sh": b"#!/bin/sh\necho synthetic acceptance harness\n",
            "validation/linux-gate.log": gate_log(),
        }
        for label in TARGETS:
            self.files[f"logs/{label}.log"] = (
                f"[{label}] synthetic acceptance log\nsinter {VERSION}\nresult: 43/43 PASS\n"
            ).encode()
        self.artifact_members = None
        self.sanitize = []

    def artifact_bytes(self):
        # manifest() records the hash of one call and write() writes another,
        # so the bytes must depend only on self.exe. The gzip header carries a
        # modification time that defaults to the current time; pin it.
        buf = io.BytesIO()
        with gzip.GzipFile(fileobj=buf, mode="wb", mtime=0) as gz:
            with tarfile.open(fileobj=gz, mode="w") as tf:
                d = f"sinter-v{VERSION}-linux-x86_64"
                tf.addfile(dir_info(d))
                info = reg(d + "/sinter", 0o755)
                info.size = len(self.exe)
                tf.addfile(info, io.BytesIO(self.exe))
        return buf.getvalue()

    def manifest(self):
        art = self.artifact_bytes()
        target = lambda label, i: {
            "label": label,
            "os_name": TARGETS[label][0],
            "os_version": TARGETS[label][1],
            "arch": "x86_64",
            "image": f"public-{label}-image-v20260901",
            "started_at": f"2026-09-01T01:{i:02d}:00Z",
            "finished_at": f"2026-09-01T01:{i:02d}:30Z",
            "artifact_sha256": sha(art),
            "executable_sha256": sha(self.exe),
            "version_output": f"sinter {VERSION}",
            "checks": {"total": 43, "passed": 43, "failed": 0, "skipped": 0},
            "verdict": "PASS",
            "log": {"path": f"logs/{label}.log", "sha256": sha(self.files[f"logs/{label}.log"])},
        }
        return {
            "schema": "sinter-acceptance-manifest/1",
            "candidate": {
                "version": VERSION,
                "tag": f"v{VERSION}",
                "source_commit": COMMIT,
                "artifact": {"filename": ARTIFACT_NAME, "sha256": sha(art), "size_bytes": len(art)},
                "executable_sha256": sha(self.exe),
                "build": {
                    "baseline": "Rocky Linux 9.8 x86_64",
                    "rustc": "rustc 1.85.0 (4d91de4e4 2025-02-17)",
                    "cargo": "cargo 1.85.0 (d73d2caf9 2024-12-31)",
                    "max_glibc": "GLIBC_2.34",
                },
            },
            "harness": {
                "name": "synthetic-harness",
                "version": "1",
                "files": [{"path": "harness/run.sh", "sha256": sha(self.files["harness/run.sh"])}],
                "runner": "harness/run.sh <target-label>",
                "operator": "release maintainer",
            },
            "run": {"started_at": "2026-09-01T01:00:00Z", "finished_at": "2026-09-01T02:00:00Z"},
            "linux_validation": {
                "os_name": "Rocky Linux",
                "os_version": "9.8",
                "arch": "x86_64",
                "source_commit": COMMIT,
                "rustc": "rustc 1.85.0 (4d91de4e4 2025-02-17)",
                "cargo": "cargo 1.85.0 (d73d2caf9 2024-12-31)",
                "started_at": "2026-09-01T00:00:00Z",
                "finished_at": "2026-09-01T00:30:00Z",
                "linux_only_suites": list(SUITES),
                "steps": [
                    {"name": n, "command": c, "result": "PASS", "passed": p, "failed": 0, "ignored": 0}
                    for n, c, p in GATE_STEPS
                ],
                "verdict": "PASS",
                "log": {"path": "validation/linux-gate.log", "sha256": sha(self.files["validation/linux-gate.log"])},
            },
            "targets": [target(label, i) for i, label in enumerate(TARGETS)],
            "totals": {"targets": 8, "total": 344, "passed": 344, "failed": 0, "skipped": 0},
            "verdict": "GO",
            "evidence_bundle": BUNDLE_NAME,
            "sanitization": {"allowed_literals": list(self.sanitize)},
        }

    def write(self, mutate_doc=None, mutate_files=None, raw_manifest=None):
        """Write manifest, artifact and bundle dir; return their paths."""
        doc = self.manifest()
        if mutate_doc:
            mutate_doc(doc)
        raw = raw_manifest if raw_manifest is not None else json.dumps(doc, indent=2).encode()
        mpath = os.path.join(self.tmp, f"sinter-v{VERSION}-acceptance-manifest.json")
        with open(mpath, "wb") as f:
            f.write(raw)
        apath = os.path.join(self.tmp, ARTIFACT_NAME)
        with open(apath, "wb") as f:
            f.write(self.artifact_bytes())
        files = dict(self.files)
        files["acceptance-manifest.json"] = raw
        if mutate_files:
            mutate_files(files)
        self.bundle_files = files
        bdir = os.path.join(self.tmp, STEM)
        for rel, data in files.items():
            p = os.path.join(bdir, *rel.split("/"))
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "wb") as f:
                f.write(data)
        os.makedirs(bdir, exist_ok=True)
        return mpath, apath, bdir

    def archive(self, extra=None, replace=None):
        """Build the bundle archive from the last written bundle files."""
        entries = [(dir_info(STEM), None)]
        for rel, data in sorted(self.bundle_files.items()):
            entries.append((reg(f"{STEM}/{rel}"), data))
        if replace:
            entries = replace(entries)
        entries += extra or []
        path = os.path.join(self.tmp, BUNDLE_NAME)
        gz_tar(path, entries)
        return path


def run_checker(*args):
    p = subprocess.run(
        [sys.executable, CHECKER, *args, "--repo", REPO],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        universal_newlines=True,
        timeout=60,
    )
    return p.returncode, p.stdout, p.stderr


class Base(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="sinter-evidence-test-")
        self.tmp = self._tmp.name
        self.ev = Evidence(self.tmp)

    def tearDown(self):
        self._tmp.cleanup()

    def check(self, mutate_doc=None, mutate_files=None, archive=True, sums=False,
              extra=None, replace=None, artifact=None, raw_manifest=None):
        m, a, d = self.ev.write(mutate_doc, mutate_files, raw_manifest)
        args = [m]
        if archive:
            b = self.ev.archive(extra, replace)
            args += ["--bundle-archive", b]
            if sums:
                args += ["--sums", self.write_sums(m, b)]
        else:
            args += ["--bundle", d]
        args += ["--artifact", artifact or a]
        return run_checker(*args)

    def write_sums(self, m, b, override=None):
        with open(m, "rb") as f:
            mh = sha(f.read())
        with open(b, "rb") as f:
            bh = sha(f.read())
        lines = override or [
            f"{mh}  sinter-v{VERSION}-acceptance-manifest.json",
            f"{bh}  {BUNDLE_NAME}",
        ]
        p = os.path.join(self.tmp, f"sinter-v{VERSION}-acceptance-SHA256SUMS")
        with open(p, "w") as f:
            f.write("\n".join(lines) + "\n")
        return p

    def assertPass(self, result):
        rc, out, err = result
        self.assertEqual(rc, 0, err)
        self.assertIn("OK", out)
        self.assertEqual(err, "")

    def assertReject(self, result, *needles):
        rc, out, err = result
        self.assertEqual(rc, 1, f"expected rejection, got rc={rc}\n{out}{err}")
        self.assertNotIn("Traceback", err)
        self.assertTrue(err.startswith("FAIL "), err)
        for n in needles:
            self.assertIn(n, err)


class Positive(Base):
    def test_valid_archive_bundle_with_sums(self):
        self.assertPass(self.check(sums=True))

    def test_artifact_bytes_do_not_depend_on_the_clock(self):
        with mock.patch("time.time", return_value=1_800_000_000.0):
            first = self.ev.artifact_bytes()
        with mock.patch("time.time", return_value=1_800_000_001.0):
            second = self.ev.artifact_bytes()
        self.assertEqual(first, second)

    def test_valid_directory_bundle(self):
        self.assertPass(self.check(archive=False))

    def test_template_structure(self):
        rc, out, err = run_checker(TEMPLATE, "--template")
        self.assertEqual(rc, 0, err)

    def test_reserved_and_redacted_values_are_not_findings(self):
        self.ev.files["logs/rocky9.log"] += (
            b"docs: https://sinter.fulltrust.co.jp/en/ and https://github.com/x/y\n"
            b"peer 192.0.2.10 / 2001:db8::10 / 127.0.0.1 (documentation ranges)\n"
            b"mail: someone@example.com host: localhost user: root\n"
            b"password: [redacted] token=<redacted>\n"
            b"kernel 5.14.0-570.12.1.el9_6.x86_64 glibc 2.34 at 12:30:45\n"
            b"test engine::apply_is_idempotent ... ok\n"
            b"host key verification ok; running on x86_64; project root ok\n"
        )
        self.assertPass(self.check())

    def test_allowed_literal_clears_reviewed_false_positive(self):
        self.ev.sanitize = ["fixture-host-7"]
        self.ev.files["logs/rocky9.log"] += b"hostname: fixture-host-7\n"
        self.assertPass(self.check())

    def test_synthetic_redaction_fixture_value_can_be_declared(self):
        self.ev.sanitize = ["synthetic-redaction-probe"]
        self.ev.files["harness/run.sh"] += b"password: synthetic-redaction-probe\n"
        self.assertPass(self.check())


class PathContainment(Base):
    def test_original_exploit_empty_bundle_outside_refs(self):
        outside = os.path.join(self.tmp, "outside")
        os.makedirs(outside)
        with open(os.path.join(outside, "t1.log"), "wb") as f:
            f.write(b"x")

        def doc(d):
            d["harness"]["files"][0]["path"] = "../outside/run.sh"
            d["targets"][0]["log"]["path"] = "../outside/t1.log"
        self.assertReject(
            self.check(doc, mutate_files=lambda f: f.clear(), archive=False),
            "leaves the bundle", "empty",
        )

    def test_parent_relative_log(self):
        self.assertReject(self.check(lambda d: d["targets"][0]["log"].update(path="../x.log")), "leaves the bundle")

    def test_absolute_unix_path(self):
        self.assertReject(self.check(lambda d: d["harness"]["files"][0].update(path="/etc/hosts")), "absolute path")

    def test_absolute_windows_path(self):
        self.assertReject(
            self.check(lambda d: d["harness"]["files"][0].update(path="C:\\evidence\\run.sh")),
            "backslash",
        )
        self.assertReject(
            self.check(lambda d: d["harness"]["files"][0].update(path="C:/evidence/run.sh")),
            "absolute path",
        )

    def test_nested_traversal(self):
        self.assertReject(
            self.check(lambda d: d["harness"]["files"][0].update(path="harness/../../outside/run.sh")),
            "leaves the bundle",
        )

    def test_symlink_escape_in_directory_bundle(self):
        m, a, d = self.ev.write()
        outside = os.path.join(self.tmp, "outside.sh")
        with open(outside, "wb") as f:
            f.write(self.ev.files["harness/run.sh"])
        os.remove(os.path.join(d, "harness", "run.sh"))
        os.symlink(outside, os.path.join(d, "harness", "run.sh"))
        self.assertReject(run_checker(m, "--bundle", d, "--artifact", a), "symlink not allowed")

    def test_dangling_symlink(self):
        m, a, d = self.ev.write()
        os.symlink(os.path.join(self.tmp, "does-not-exist"), os.path.join(d, "harness", "extra"))
        self.assertReject(run_checker(m, "--bundle", d, "--artifact", a), "symlink not allowed")

    def test_hardlink_in_directory_bundle(self):
        m, a, d = self.ev.write()
        target = os.path.join(d, "harness", "run.sh")
        os.link(target, os.path.join(self.tmp, "outside-link"))
        self.assertReject(run_checker(m, "--bundle", d, "--artifact", a), "hardlink not allowed")

    def test_fifo_in_directory_bundle(self):
        m, a, d = self.ev.write()
        os.mkfifo(os.path.join(d, "harness", "pipe"))
        self.assertReject(run_checker(m, "--bundle", d, "--artifact", a), "not a regular file")

    def test_directory_referenced_as_file(self):
        def files(f):
            f["harness/sub/inner.sh"] = b"echo synthetic\n"
        def doc(d):
            d["harness"]["files"].append({"path": "harness/sub", "sha256": "0" * 64})
        self.assertReject(self.check(doc, files, archive=False), "is a directory")

    def test_missing_referenced_file(self):
        self.assertReject(self.check(mutate_files=lambda f: f.pop("logs/alma10.log")), "missing from bundle")

    def test_duplicate_and_case_conflicting_paths(self):
        def dup(d):
            d["harness"]["files"].append(dict(d["harness"]["files"][0]))
        self.assertReject(self.check(dup), "duplicate or conflicting path")

        def case(d):
            d["harness"]["files"].append({"path": "harness/RUN.sh", "sha256": "0" * 64})
        self.assertReject(self.check(case), "duplicate or conflicting path")

    def test_unreferenced_hidden_file(self):
        self.assertReject(
            self.check(mutate_files=lambda f: f.update({"harness/.env": b"EXTRA=1\n"})),
            "not referenced by the manifest",
        )

    def test_empty_bundle_directory(self):
        self.assertReject(self.check(mutate_files=lambda f: f.clear(), archive=False), "bundle: empty")


class ArchiveSafety(Base):
    def test_traversal_member(self):
        self.assertReject(self.check(extra=[(reg(f"{STEM}/../evil.sh"), b"x")]), "path traversal member")

    def test_absolute_member(self):
        self.assertReject(self.check(extra=[(reg("/tmp/evil.sh"), b"x")]), "absolute member path")

    def test_symlink_member(self):
        i = tarfile.TarInfo(f"{STEM}/harness/link")
        i.type = tarfile.SYMTYPE
        i.linkname = "/etc/hosts"
        self.assertReject(self.check(extra=[(i, None)]), "symlink/hardlink member")

    def test_hardlink_member(self):
        i = tarfile.TarInfo(f"{STEM}/harness/hard")
        i.type = tarfile.LNKTYPE
        i.linkname = "../../outside"
        self.assertReject(self.check(extra=[(i, None)]), "symlink/hardlink member")

    def test_device_and_fifo_members(self):
        for t in (tarfile.CHRTYPE, tarfile.BLKTYPE, tarfile.FIFOTYPE):
            i = tarfile.TarInfo(f"{STEM}/harness/special")
            i.type = t
            self.assertReject(self.check(extra=[(i, None)]), "special file member")

    def test_member_outside_top_level_directory(self):
        self.assertReject(self.check(extra=[(reg("other/x.log"), b"x")]), "outside the top-level directory")

    def test_duplicate_member(self):
        self.assertReject(
            self.check(extra=[(reg(f"{STEM}/logs/rocky9.log"), b"replaced")]),
            "duplicate or conflicting member",
        )

    def test_setuid_member(self):
        self.assertReject(self.check(extra=[(reg(f"{STEM}/harness/suid", 0o4755), b"x")]), "setuid")

    def test_corrupt_archive_fails_cleanly(self):
        m, a, d = self.ev.write()
        b = os.path.join(self.tmp, BUNDLE_NAME)
        with open(b, "wb") as f:
            f.write(b"\x1f\x8b\x08\x00not really gzip")
        self.assertReject(run_checker(m, "--bundle-archive", b, "--artifact", a), "--bundle-archive")

    def test_wrong_archive_name(self):
        m, a, d = self.ev.write()
        b = self.ev.archive()
        other = os.path.join(self.tmp, "sinter-v9.9.8-acceptance-evidence.tar.gz")
        os.rename(b, other)
        self.assertReject(run_checker(m, "--bundle-archive", other, "--artifact", a), "wrong bundle")


def load_checker_module():
    import importlib.util
    spec = importlib.util.spec_from_file_location("check_acceptance_manifest_under_test", CHECKER)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class RootInventoryExtraction(unittest.TestCase):
    """The root test inventory is read from `git archive` of the candidate commit:
    only directories and regular files inside the scratch directory are extracted."""

    def test_only_plain_members_inside_the_destination(self):
        mod = load_checker_module()
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as tf:
            def add(name, kind=tarfile.REGTYPE, data=b"", link=""):
                ti = tarfile.TarInfo(name)
                ti.type, ti.linkname, ti.size = kind, link, len(data)
                ti.mode = 0o755 if kind == tarfile.DIRTYPE else 0o644  # as git archive writes them
                tf.addfile(ti, io.BytesIO(data) if kind == tarfile.REGTYPE else None)
            add("crate", tarfile.DIRTYPE)
            add("crate/Cargo.toml", data=b"[package]\n")
            add("crate/link", tarfile.SYMTYPE, link="/etc/passwd")
            add("crate/up", tarfile.SYMTYPE, link="../../outside")
            add("crate/hard", tarfile.LNKTYPE, link="crate/Cargo.toml")
            add("crate/fifo", tarfile.FIFOTYPE)
            add("crate/dev", tarfile.CHRTYPE)
            add("/abs-outside", data=b"x")
            add("../dotdot-outside", data=b"x")
            add("crate/../../nested-outside", data=b"x")
        with tempfile.TemporaryDirectory(prefix="sinter-extract-test-") as scratch:
            dest = os.path.join(scratch, "dest")
            os.mkdir(dest)
            mod.extract_plain_members(buf.getvalue(), dest)
            found = sorted(os.path.relpath(os.path.join(r, n), dest)
                           for r, ds, fs in os.walk(dest) for n in ds + fs)
            self.assertEqual(found, ["crate", os.path.join("crate", "Cargo.toml")])
            self.assertEqual(os.listdir(scratch), ["dest"], "a member escaped the destination")
            self.assertTrue(os.path.isfile(os.path.join(dest, "crate", "Cargo.toml")))
            self.assertFalse(os.path.islink(os.path.join(dest, "crate", "Cargo.toml")))

    def test_an_extraction_error_fails_closed(self):
        mod = load_checker_module()
        with mock.patch.object(mod, "extract_plain_members", side_effect=tarfile.TarError("refused")):
            with self.assertRaises(mod.Invalid) as cm:
                mod.root_test_inventory(REPO, COMMIT)
        self.assertIn("cannot extract commit", str(cm.exception))

    def test_a_failed_helper_is_named_with_its_exit_status_only(self):
        mod = load_checker_module()
        real = subprocess.run

        def refusal(program, failure):
            def run(argv, **kw):
                if argv[0] != program:
                    return real(argv, **kw)
                if isinstance(failure, BaseException):
                    raise failure
                return failure
            with mock.patch.object(mod.subprocess, "run", side_effect=run):
                with self.assertRaises(mod.Invalid) as cm:
                    mod.root_test_inventory(REPO, COMMIT)
            return str(cm.exception)

        def failed(program, code):
            return subprocess.CalledProcessError(code, [program, "/secret/argv"], stderr=b"/secret/output")

        for program, what in (("git", "cannot read commit"), ("cargo", "cargo metadata failed")):
            for failure, want in (
                (failed(program, 101), "exit status 101"),
                (failed(program, -9), "ended by signal 9"),
                (FileNotFoundError(2, "No such file", "/secret/program"), "not started, errno 2"),
            ):
                msg = refusal(program, failure)
                self.assertIn(what, msg)
                self.assertIn(want, msg)
                self.assertNotIn("/secret", msg)
        msg = refusal("cargo", subprocess.CompletedProcess(["cargo"], 0, stdout=b"not json"))
        self.assertIn("exit status 0, output not understood", msg)


class Integrity(Base):
    def test_modified_log(self):
        self.assertReject(
            self.check(mutate_files=lambda f: f.update({"logs/rocky9.log": b"edited after hashing\n"})),
            "sha256 mismatch",
        )

    def test_modified_harness(self):
        self.assertReject(
            self.check(mutate_files=lambda f: f.update({"harness/run.sh": b"#!/bin/sh\nexit 0\n"})),
            "sha256 mismatch",
        )

    def test_wrong_bundle_manifest_copy(self):
        def files(f):
            f["acceptance-manifest.json"] = f["acceptance-manifest.json"].replace(b'"GO"', b'"GO" ')
        self.assertReject(self.check(mutate_files=files), "not byte-identical")

    def test_manifest_a_with_artifact_b(self):
        m, a, d = self.ev.write()
        b = self.ev.archive()
        self.ev.exe = b"a different synthetic executable\n"
        other_dir = os.path.join(self.tmp, "b")
        os.makedirs(other_dir)
        other = os.path.join(other_dir, ARTIFACT_NAME)
        with open(other, "wb") as f:
            f.write(self.ev.artifact_bytes())
        self.assertReject(run_checker(m, "--bundle-archive", b, "--artifact", other), "do not match")

    def test_duplicate_target(self):
        def doc(d):
            d["targets"].append(copy.deepcopy(d["targets"][0]))
            d["totals"].update(targets=9, total=387, passed=387)
        self.assertReject(self.check(doc), "duplicate ubuntu2404")

    def test_missing_target(self):
        def doc(d):
            d["targets"].pop()
            d["totals"].update(targets=7, total=301, passed=301)
        self.assertReject(
            self.check(doc, mutate_files=lambda f: f.pop("logs/alma10.log")),
            "required target alma10 is missing",
        )

    def test_target_observed_different_artifact(self):
        self.assertReject(
            self.check(lambda d: d["targets"][3].update(artifact_sha256="f" * 64)),
            "artifact_sha256 differs",
        )

    def test_no_go_cannot_pass(self):
        def doc(d):
            d["targets"][0]["checks"].update(passed=42, failed=1)
            d["targets"][0]["verdict"] = "FAIL"
            d["totals"].update(passed=343, failed=1)
            d["verdict"] = "NO-GO"
        self.assertReject(self.check(doc), "NO-GO evidence cannot support a release")

    def test_sums_mismatch(self):
        m, a, d = self.ev.write()
        b = self.ev.archive()
        s = self.write_sums(m, b, override=[
            f"{'0' * 64}  sinter-v{VERSION}-acceptance-manifest.json",
            f"{'0' * 64}  {BUNDLE_NAME}",
        ])
        self.assertReject(run_checker(m, "--bundle-archive", b, "--sums", s, "--artifact", a), "checksum mismatch")

    def test_non_utf8_log(self):
        def files(f):
            f["logs/rocky9.log"] = b"\xff\xfe binary"
        def doc(d):
            d["targets"][2]["log"]["sha256"] = sha(b"\xff\xfe binary")
        self.assertReject(self.check(doc, files), "not UTF-8")

    def test_missing_required_options(self):
        m, a, d = self.ev.write()
        rc, out, err = run_checker(m, "--bundle", d)
        self.assertEqual(rc, 2)
        self.assertNotIn("Traceback", err)


class LinuxGate(Base):
    def test_failed_step_blocks(self):
        self.assertReject(
            self.check(lambda d: d["linux_validation"]["steps"][2].update(result="FAIL", failed=3)),
            "root-test must PASS",
        )

    def test_missing_step_blocks(self):
        self.assertReject(
            self.check(lambda d: d["linux_validation"]["steps"].pop(3)),
            "required step installer-test is missing",
        )

    def test_weakened_command_blocks(self):
        self.assertReject(
            self.check(lambda d: d["linux_validation"]["steps"][2].update(command="cargo test")),
            "command: must be",
        )

    def test_macos_is_not_a_substitute(self):
        self.assertReject(
            self.check(lambda d: d["linux_validation"].update(arch="arm64", os_name="macOS")),
            "macOS or other hosts are not a substitute",
        )

    def test_gate_must_precede_acceptance_and_match_commit(self):
        def doc(d):
            d["linux_validation"]["finished_at"] = "2026-09-01T03:00:00Z"
            d["linux_validation"]["source_commit"] = "f" * 40
        self.assertReject(self.check(doc), "must finish before acceptance", "must equal candidate.source_commit")

    def test_linux_only_suite_absent_from_log(self):
        self.assertReject(
            self.check(lambda d: d["linux_validation"]["linux_only_suites"].append("tests/engine.rs")),
            "tests/engine.rs did not run tests",
        )

    def test_linux_only_suite_compiled_out_is_not_a_run(self):
        # What a macOS run looks like: the suite binary exists but is empty.
        self.ev.files["validation/linux-gate.log"] = (
            "     Running tests/audit.rs (target/debug/deps/x-0000)\n\nrunning 0 tests\n"
            "test result: ok. 0 passed; 0 failed; 0 ignored\n"
            "     Running tests/cli.rs (target/debug/deps/x-0000)\n\nrunning 10 tests\n"
            "test result: ok. 10 passed; 0 failed; 0 ignored\n"
        ).encode()
        self.assertReject(self.check(), "tests/audit.rs did not run tests")

    def test_missing_cargo_version(self):
        self.assertReject(self.check(lambda d: d["candidate"]["build"].pop("cargo")), "candidate.build.cargo: missing")


class GateReuse(Base):
    """v1.18.1 Phase 3: Linux gate steps reused under a step_inputs.py decision (GATE-REUSE.md)."""

    @classmethod
    def setUpClass(cls):
        sys.path.insert(0, HERE)
        import gatelog_fixture as gf
        cls.gf = gf
        tools = {k: v.decode("utf-8") for k, v in gf.tool_files().items()}
        tools["Cargo.lock"] = "# lock\nversion = 4\n"  # P6A-M02: the build-area record binds the commit's Cargo.lock
        cls.R0 = _commit(COMMIT, tools, message="step inputs tool")
        _git("commit", "-q", "--allow-empty", "-m", "release metadata only")
        cls.R1 = _git("rev-parse", "HEAD")
        cls.R2 = _commit(cls.R0, {"README.md": "# docs only\n"}, message="docs")
        cls.R3 = _commit(cls.R0, {"src/lib.rs": "pub fn f2() {}\n"}, message="product change")

    def root_body(self):
        lines = []
        for label, n in ROOT_BLOCKS:
            lines += [f"     Running {label} (target/debug/deps/x-0000)", "", f"running {n} tests",
                      f"test result: ok. {n} passed; 0 failed; 0 ignored; 0 measured; 0 filtered out", ""]
        return lines

    def log(self, commit, executed=None, **kw):
        bodies = kw.pop("bodies", {})
        bodies.setdefault("root-test", self.root_body())
        return self.gf.gate_log(REPO, commit, executed=executed, bodies=bodies, **kw)

    def setup_reuse(self, cand_commit, executed, origin=None, decision=None, origins=None, cand_kw=None):
        """Evidence whose candidate gate run executed `executed`; every other step reused from o1."""
        gf = self.gf
        olog = origin if origin is not None else self.log(self.R0)
        cand = self.log(cand_commit, executed=executed, **(cand_kw or {}))
        origins = [("o1", olog, sha(olog))] if origins is None else origins
        rec = gf.si.evaluate(REPO, cand_commit, cand, origins, gf.TOOL_RAW, gf.SPEC_RAW)
        draw = (json.dumps(rec, indent=1, sort_keys=True) + "\n").encode() if decision is None else decision(rec)
        self.ev.files["validation/linux-gate.log"] = cand
        self.ev.files["validation/reuse/o1/linux-gate.log"] = olog
        self.ev.files["validation/gate-reuse.json"] = draw
        self.decision_sha = sha(draw)
        self.record = rec

        def doc(d):
            d["candidate"]["source_commit"] = cand_commit
            lv = d["linux_validation"]
            lv["source_commit"] = cand_commit
            lv["steps"] = [s for s in lv["steps"] if s["name"] in executed]
            lv["verdict"] = "PASS-SELECTED"
            lv["log"]["sha256"] = sha(cand)
            d["linux_validation_reuse"] = {
                "decision": {"path": "validation/gate-reuse.json", "sha256": self.decision_sha},
                "origins": [{"id": "o1", "log": {"path": "validation/reuse/o1/linux-gate.log", "sha256": sha(olog)}}],
            }
        return doc

    def run_reuse(self, doc, ack="auto", more=None):
        m, a, _ = self.ev.write(doc)
        b = self.ev.archive()
        args = [m, "--bundle-archive", b, "--artifact", a]
        if ack == "auto":
            ack = self.decision_sha
        if ack:
            args += ["--gate-reuse-sha256", ack]
        if more:
            more(args)
        return run_checker(*args)

    def test_every_step_but_the_commit_bound_one_reused(self):
        doc = self.setup_reuse(self.R1, ["checker-test"])
        self.assertEqual(self.record["verdict"], "PASS")
        rc, out, err = self.run_reuse(doc)
        self.assertEqual(rc, 0, err)
        self.assertIn("reused under the acknowledged decision", out)
        self.assertIn("root-test", out)

    def test_mixed_executed_and_reused(self):
        run = ["root-clippy", "root-test", "checker-test", "gateway-test"]
        doc = self.setup_reuse(self.R2, run)
        self.assertEqual(self.record["verdict"], "PASS", json.dumps(self.record["steps"]))
        rc, out, err = self.run_reuse(doc)
        self.assertEqual(rc, 0, err)
        self.assertIn("root-fmt, installer-test, gateway-fmt, gateway-clippy", out)

    def test_acknowledgment_is_required_and_exact(self):
        doc = self.setup_reuse(self.R1, ["checker-test"])
        self.assertReject(self.run_reuse(doc, ack=None), "acknowledge exactly that decision")
        self.assertReject(self.run_reuse(doc, ack="0" * 64), "acknowledge exactly that decision")

    def test_acknowledgment_without_reuse(self):
        m, a, _ = self.ev.write()
        self.assertReject(run_checker(m, "--bundle-archive", self.ev.archive(), "--artifact", a,
                                      "--gate-reuse-sha256", "0" * 64), "reuses no Linux gate results")

    def test_altered_decision(self):
        def alter(rec):
            rec["steps"][0]["reason"] = "trust me"
            return json.dumps(rec).encode()
        self.assertReject(self.run_reuse(self.setup_reuse(self.R1, ["checker-test"], decision=alter)),
                          "differs from the checker's re-evaluation")

    def test_non_reusable_step_registered_as_reused(self):
        def alter(rec):
            for e in rec["steps"]:
                if e["name"] == "checker-test":
                    e["status"] = "REUSED"
            return json.dumps(rec).encode()
        self.assertReject(self.run_reuse(self.setup_reuse(self.R1, ["root-fmt"], decision=alter)),
                          "differs from the checker's re-evaluation", "RERUN-REQUIRED")

    def test_inconsistent_candidate_log_is_never_accepted(self):
        """P3-B01 through the checker: the candidate's selected steps all passed, the run did not."""
        doc = self.setup_reuse(self.R1, ["checker-test"],
                               cand_kw={"source_after": [self.R1, "1"], "verdict": "PASS-SELECTED"})
        self.assertEqual(self.record["verdict"], "INDETERMINATE")
        self.assertReject(self.run_reuse(doc), "is INDETERMINATE")
        doc = self.setup_reuse(self.R1, ["checker-test"], cand_kw={"verdict": "FAIL"})
        self.assertEqual(self.record["verdict"], "FAIL")
        self.assertReject(self.run_reuse(doc), "is FAIL")
        doc = self.setup_reuse(self.R1, ["checker-test"],
                               cand_kw={"facts": {"host-inputs": self.gf.host_inputs(env="refused RUSTFLAGS")}})
        self.assertEqual(self.record["verdict"], "RERUN-REQUIRED")
        self.assertReject(self.run_reuse(doc), "is RERUN-REQUIRED")

    def test_decision_exit_altered(self):
        def alter(rec):
            rec["exit"] = 0
            rec["verdict"] = "PASS"
            return json.dumps(rec).encode()
        doc = self.setup_reuse(self.R3, ["checker-test"], decision=alter)
        self.assertReject(self.run_reuse(doc), "differs from the checker's re-evaluation", "never accepted")

    def test_changed_product_source_is_never_reused(self):
        doc = self.setup_reuse(self.R3, ["checker-test"])
        self.assertEqual(self.record["verdict"], "RERUN-REQUIRED")
        self.assertReject(self.run_reuse(doc), "is RERUN-REQUIRED", "never accepted")

    def test_failed_origin(self):
        doc = self.setup_reuse(self.R1, ["checker-test"], origin=self.log(self.R0, fail="gateway-test"))
        self.assertReject(self.run_reuse(doc), "RERUN-REQUIRED")

    def test_origin_must_be_an_execution_log(self):
        doc = self.setup_reuse(self.R1, ["checker-test"])

        def point(d):
            doc(d)
            d["linux_validation_reuse"]["origins"][0]["log"]["path"] = "validation/gate-reuse.json"
        self.assertReject(self.run_reuse(point), "a reuse record is never an origin")

    def test_origin_not_in_the_bundle_is_unreachable(self):
        doc = self.setup_reuse(self.R1, ["checker-test"])

        def drop(d):
            doc(d)
            d["linux_validation_reuse"]["origins"] = []
        self.assertReject(self.run_reuse(drop), "must list the origin gate runs")

    def test_replaced_origin_log(self):
        doc = self.setup_reuse(self.R1, ["checker-test"])
        self.ev.files["validation/reuse/o1/linux-gate.log"] += b"# appended\n"
        self.assertReject(self.run_reuse(doc), "validation/reuse/o1/linux-gate.log")

    def test_dry_run_is_not_a_decision(self):
        def dry(rec):
            return json.dumps(dict(rec, mode="dry-run")).encode()
        self.assertReject(self.run_reuse(self.setup_reuse(self.R1, ["checker-test"], decision=dry)),
                          "a dry run is never a reuse decision")

    def test_full_gate_run_reuses_nothing(self):
        doc = self.setup_reuse(self.R1, [n for n, _, _ in GATE_STEPS])

        def full(d):
            doc(d)
            d["linux_validation"]["verdict"] = "PASS"
        self.assertReject(self.run_reuse(full), "nothing is reused")

    def test_selected_run_needs_its_verdict(self):
        doc = self.setup_reuse(self.R1, ["checker-test"])

        def pass_(d):
            doc(d)
            d["linux_validation"]["verdict"] = "PASS"
        self.assertReject(self.run_reuse(pass_), "must be PASS-SELECTED")

    def test_missing_step_without_reuse_still_blocks(self):
        self.assertReject(self.check(lambda d: d["linux_validation"]["steps"].pop(0)),
                          "required step root-fmt is missing")


# Synthetic sensitive values. Each is an obvious fixture; credential shapes
# are assembled at run time.
_B64 = lambda s: base64.urlsafe_b64encode(s.encode()).decode().rstrip("=")
SENSITIVE = {
    "IPv4 address": "peer 10.20.30.40 connected",
    "IPv6 address": "peer fd00:5ec7:0:1::40 connected",
    "hostname": "fetched from web01.fixture-corp.io",
    "internal DNS name": "resolver db01.fixture.internal ok",
    "hostname context": "hostname: fixture-host-7",
    "bare hostname": "artifact built on build-host-7",
    "ssh hostname": "ssh fixture-user@build-host-7 true",
    "bare cloud project": "gcloud project fixture-proj-123456",
    "uname hostname": "Linux fixture-host-7 5.14.0-570.el9.x86_64 #1 SMP",
    "username": "user=fixture-user",
    "uid username": "uid=1001(fixtureuser) gid=1001(fixtureuser)",
    # v1.19.0: an account name with ASCII upper case before "@host:~"
    "upper-case username": "copied to FixtureAdmin@fixturebox:~/x",
    "cloud project id": "project: fixture-proj-123456",
    "cloud resource path": "projects/fixture-proj-123456/zones/z1/instances/i1",
    "home path": "cwd /home/fixtureuser/sinter",
    "macOS home path": "cwd /Users/fixtureuser/sinter",
    "Windows profile path": "cwd C:\\Users\\fixtureuser\\sinter",
    "volume path": "cwd /Volumes/FixtureDisk/sinter",
    "email": "contact fixture.person@fixture-corp.io",
    "credential": "password=" + "fixture" + "-not-a-password",
    "api key": "api_key: " + "fixture" + "KeyValue0000",
    "client secret": "client_secret=" + "fixture" + "SecretValue",
    "private key": "-----BEGIN " + "OPENSSH PRIVATE KEY" + "-----",
    "JWT": _B64('{"alg":"none","fixture":1}') + "." + _B64('{"sub":"fixture"}') + "." + "c2lnbmF0dXJl",
    "authorization": "Authorization: " + "Bearer " + "fixtureTokenValue0000",
    "cookie": "Cookie: " + "session=fixture0000",
    "github token": "gh" + "p_" + "F" * 36,
    "aws key": "AK" + "IA" + "SYNTHETICFIXTURE",
}


class SensitiveData(Base):
    def test_each_category_is_rejected(self):
        for name, line in SENSITIVE.items():
            with self.subTest(name):
                ev = Evidence(self.tmp)
                ev.files["logs/rocky9.log"] += (line + "\n").encode()
                self.ev = ev
                self.assertReject(self.check(), "logs/rocky9.log:4: sensitive content")

    def test_tool_ssh_digest_is_not_a_hostname(self):
        # Ledger P75-N02: the gate log's `tool ssh <sha256>` line, with a
        # digest that starts with a letter, was reported as a hostname.
        for digest in ("f" + "0123456789abcdef" * 3 + "012345678901234",
                       "e" + "0123456789abcdef" * 7 + "012345678901234"):
            with self.subTest(len(digest)):
                ev = Evidence(self.tmp)
                ev.files["logs/rocky9.log"] += ("tool ssh " + digest + "\n").encode()
                self.ev = ev
                self.assertPass(self.check())

    def test_host_after_ssh_is_still_rejected(self):
        # The digest exemption is exact: hosts after "ssh" stay findings,
        # including hex-looking single labels and labels up to 63 octets.
        for line in ("ssh build-host-7 true",
                     "ssh deadbeef01 true",
                     "ssh " + "f" + "0123456789abcdef" * 3 + "01234567890123",   # 63 hex chars
                     "ssh " + "F" + "0123456789ABCDEF" * 3 + "012345678901234",  # upper case
                     "ssh " + "f" + "0123456789abcdef" * 3 + "012345678901234-x",
                     "tool ssh fixture-user@build-host-7"):
            with self.subTest(line):
                ev = Evidence(self.tmp)
                ev.files["logs/rocky9.log"] += (line + "\n").encode()
                self.ev = ev
                self.assertReject(self.check(), "logs/rocky9.log:4: sensitive content (hostname)")

    def test_sensitive_value_in_manifest_is_rejected(self):
        self.assertReject(
            self.check(lambda d: d["targets"][0].update(image="projects/fixture-proj-123456/images/x")),
            "sensitive content (cloud resource ID)",
        )

    def test_findings_never_echo_the_value(self):
        self.ev.files["logs/rocky9.log"] += b"peer 10.20.30.40\n"
        rc, out, err = self.check()
        self.assertEqual(rc, 1)
        self.assertNotIn("10.20.30.40", err)

    def test_allowlist_cannot_clear_credentials_or_keys(self):
        secret = "fixture" + "-not-a-password"
        self.ev.sanitize = [secret]
        self.ev.files["logs/rocky9.log"] += ("password=" + secret + "\n").encode()
        self.assertReject(self.check(), "sensitive content (credential)")

    def test_sensitive_bundle_path_is_rejected(self):
        def files(f):
            f["harness/web01.fixture-corp.io/run.sh"] = b"echo synthetic\n"
        def doc(d):
            d["harness"]["files"].append(
                {"path": "harness/web01.fixture-corp.io/run.sh", "sha256": sha(b"echo synthetic\n")}
            )
        self.assertReject(self.check(doc, files), "bundle paths:")


class RootTestEvidence(Base):
    """The gate log must show the full root suite of the candidate commit (F-1).

    The expected harnesses and Linux-only suites come from the fixture
    repository, so a partial run cannot be recorded as the full suite.
    """

    def set_log(self, blocks=None, **kw):
        self.ev.files["validation/linux-gate.log"] = gate_log(blocks, **kw)

    @staticmethod
    def root(d):
        return next(s for s in d["linux_validation"]["steps"] if s["name"] == "root-test")

    @staticmethod
    def at(commit):
        def doc(d):
            d["candidate"]["source_commit"] = commit
            d["linux_validation"]["source_commit"] = commit
        return doc

    def test_full_suite_passes(self):
        self.assertPass(self.check())

    def test_single_suite_log_is_rejected(self):
        # The F-1 exploit: one suite in the log, declared as the only
        # Linux-only suite, and root-test recorded as passed: 1.
        self.set_log([("tests/audit.rs", 1)])

        def doc(d):
            d["linux_validation"]["linux_only_suites"] = ["tests/audit.rs"]
            self.root(d)["passed"] = 1
        self.assertReject(self.check(doc), "unittests src/lib.rs did not run", "missing tests/cli.rs")

    def test_subset_of_harnesses_is_rejected(self):
        self.set_log([b for b in ROOT_BLOCKS if b[0] != "tests/frontends.rs"])
        self.assertReject(self.check(lambda d: self.root(d).update(passed=420)),
                          "tests/frontends.rs did not run")

    def test_subset_of_linux_suites_is_rejected(self):
        self.assertReject(
            self.check(lambda d: d["linux_validation"].update(linux_only_suites=["tests/cli.rs"])),
            "missing tests/audit.rs",
        )

    def test_inflated_count_is_rejected(self):
        self.assertReject(self.check(lambda d: self.root(d).update(passed=901)),
                          "recorded passed=901 but the log shows 900")

    def test_deflated_count_is_rejected(self):
        self.assertReject(self.check(lambda d: self.root(d).update(passed=899)),
                          "recorded passed=899 but the log shows 900")

    def test_missing_linux_suite_in_log_is_rejected(self):
        self.set_log([b for b in ROOT_BLOCKS if b[0] != "tests/cli.rs"])
        self.assertReject(self.check(lambda d: self.root(d).update(passed=890)), "tests/cli.rs did not run")

    def test_unknown_linux_suite_is_rejected(self):
        def doc(d):
            d["linux_validation"]["linux_only_suites"] += ["tests/frontends.rs", "tests/unknown.rs"]
        self.assertReject(self.check(doc), "tests/frontends.rs is not a Linux-only suite",
                          "tests/unknown.rs is not a Linux-only suite")

    def test_duplicate_linux_suite_is_rejected(self):
        self.assertReject(
            self.check(lambda d: d["linux_validation"]["linux_only_suites"].append("tests/cli.rs")),
            "tests/cli.rs is listed twice",
        )

    def test_zero_execution_is_rejected(self):
        self.set_log([(label, 0) for label, _ in ROOT_BLOCKS])
        self.assertReject(self.check(lambda d: self.root(d).update(passed=0)),
                          "a test step must run tests", "Linux-only suite tests/audit.rs ran no tests")

    def test_log_command_mismatch_is_rejected(self):
        self.set_log(command="cargo test --locked --all-targets --all-features --test cli")
        self.assertReject(self.check(), "the section must start with '$ " + ROOT_CMD + "'")

    def test_nonzero_rc_is_rejected(self):
        self.set_log(rc=101)
        self.assertReject(self.check(), "the step exited with rc=101")

    def test_unsectioned_log_is_rejected(self):
        self.ev.files["validation/linux-gate.log"] = gate_log().replace(b"== step root-test", b"== step other")
        self.assertReject(self.check(), "exactly one section")

    def test_unknown_and_duplicate_harness_in_log_are_rejected(self):
        self.set_log(ROOT_BLOCKS + [("tests/other.rs", 0), ("tests/audit.rs", 0)])
        self.assertReject(self.check(), "tests/other.rs is not a test harness of the candidate commit",
                          "tests/audit.rs appears more than once")

    def test_stale_evidence_for_added_suite_is_rejected(self):
        self.assertReject(self.check(self.at(COMMIT_ADDED)), "tests/extra.rs did not run",
                          "missing tests/extra.rs")

    def test_stale_evidence_for_ungated_suite_is_rejected(self):
        self.assertReject(self.check(self.at(COMMIT_UNGATED)), "tests/cli.rs is not a Linux-only suite")

    def test_stale_evidence_for_renamed_suite_is_rejected(self):
        self.assertReject(self.check(self.at(COMMIT_RENAMED)),
                          "tests/audit.rs is not a test harness of the candidate commit",
                          "tests/audit_renamed.rs did not run")

    def test_commit_missing_from_repository_is_rejected(self):
        self.assertReject(self.check(self.at("e" * 40)), "cannot read commit")

    def without_local_sshd(self, manifest=True, log=True):
        if log:
            self.set_log(command=LEGACY_ROOT_CMD)
        return (lambda d: self.root(d).update(command=LEGACY_ROOT_CMD)) if manifest else None

    def test_root_suite_without_local_sshd_is_rejected(self):
        # Otherwise identical evidence of a run in which the local-sshd
        # negotiation suites returned early and still counted as passed.
        self.assertReject(self.check(self.without_local_sshd()),
                          "steps[2].command: must be '" + ROOT_CMD + "'",
                          "the section must start with '$ " + ROOT_CMD + "'")

    def test_manifest_without_local_sshd_is_rejected(self):
        self.assertReject(self.check(self.without_local_sshd(log=False)),
                          "steps[2].command: must be '" + ROOT_CMD + "'")

    def test_log_without_local_sshd_is_rejected(self):
        self.assertReject(self.check(self.without_local_sshd(manifest=False)),
                          "the section must start with '$ " + ROOT_CMD + "'")

    def with_command(self, manifest_cmd, log_cmd):
        self.set_log(command=log_cmd)
        return lambda d: self.root(d).update(command=manifest_cmd)

    def test_weakened_root_commands_are_rejected(self):
        # Evidence of a run in which integration tests could skip and still
        # count as passed, or that ran something other than the pinned command.
        for what, cmd in WEAKENED_ROOT_CMDS.items():
            with self.subTest(what):
                self.assertReject(self.check(self.with_command(cmd, cmd)),
                                  "steps[2].command: must be '" + ROOT_CMD + "'",
                                  "the section must start with '$ " + ROOT_CMD + "'")

    def test_strict_or_local_sshd_on_one_side_only_is_rejected(self):
        # The manifest and the log are bound independently: a variable present
        # in only one of them does not make the evidence complete.
        for what in ("no strict", "no local sshd"):
            weak = WEAKENED_ROOT_CMDS[what]
            with self.subTest(what, only_in="manifest"):
                self.assertReject(self.check(self.with_command(ROOT_CMD, weak)),
                                  "the section must start with '$ " + ROOT_CMD + "'")
            with self.subTest(what, only_in="log"):
                self.assertReject(self.check(self.with_command(weak, ROOT_CMD)),
                                  "steps[2].command: must be '" + ROOT_CMD + "'")


class LegacyRootTestCommand(Base):
    """Published evidence up to v1.1.1 was pinned to the root-test command
    without SINTER_TEST_STRICT=1 and SINTER_TEST_LOCAL_SSHD=1; it stays valid,
    and only it."""

    def at_version(self, version):
        names = {
            "VERSION": version,
            "STEM": f"sinter-v{version}-acceptance-evidence",
            "BUNDLE_NAME": f"sinter-v{version}-acceptance-evidence.tar.gz",
            "ARTIFACT_NAME": f"sinter-v{version}-linux-x86_64.tar.gz",
        }
        patcher = mock.patch.multiple(sys.modules[__name__], **names)
        patcher.start()
        self.addCleanup(patcher.stop)

    def check_legacy(self):
        self.ev.files["validation/linux-gate.log"] = gate_log(command=LEGACY_ROOT_CMD)
        return self.check(lambda d: RootTestEvidence.root(d).update(command=LEGACY_ROOT_CMD), sums=True)

    def test_published_versions_keep_their_pinned_command(self):
        for version in ("1.0.0", "1.1.0", "1.1.1"):
            with self.subTest(version=version):
                self.at_version(version)
                self.assertPass(self.check_legacy())

    def test_later_versions_need_local_sshd(self):
        for version in ("1.1.2", "1.1.10", "1.2.0", "1.10.0", "2.0.0"):
            with self.subTest(version=version):
                self.at_version(version)
                self.assertReject(self.check_legacy(), "must be '" + ROOT_CMD + "'")

    def check_at(self, version, cmd):
        self.at_version(version)
        self.ev.files["validation/linux-gate.log"] = gate_log(command=cmd)
        return self.check(lambda d: RootTestEvidence.root(d).update(command=cmd), sums=True)

    def test_later_versions_need_strict_mode(self):
        for version in ("1.1.2", "1.1.10", "1.10.0", "2.0.0"):
            with self.subTest(version=version):
                self.assertReject(self.check_at(version, LOCAL_SSHD_ONLY_CMD), "must be '" + ROOT_CMD + "'")
                self.assertPass(self.check_at(version, ROOT_CMD))

    def test_published_versions_do_not_take_a_later_command(self):
        for version in ("1.0.0", "1.1.0", "1.1.1"):
            with self.subTest(version=version):
                self.assertReject(self.check_at(version, ROOT_CMD), "must be '" + LEGACY_ROOT_CMD + "'")


if __name__ == "__main__":
    unittest.main()
