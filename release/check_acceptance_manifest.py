#!/usr/bin/env python3
"""Validate a Sinter acceptance Evidence Manifest (sinter-acceptance-manifest/1
or /2).

Usage:
  check_acceptance_manifest.py MANIFEST.json
      (--bundle-archive BUNDLE.tar.gz | --bundle DIR)
      --artifact sinter-vX.Y.Z-linux-x86_64.tar.gz
      [--sums sinter-vX.Y.Z-acceptance-SHA256SUMS] [--repo DIR]
      [--full-reference REFERENCE-MANIFEST.json]   (schema /2, patch scope)
      [--owner-exceptions-sha256 HEX]   (schema /2, NOT-RUN targets under an Owner decision)
  check_acceptance_manifest.py --template release/acceptance-manifest.template.json

Schema /2 (v1.15.0, docs/design/v1.15.0-release-and-acceptance.md §1.2, §2)
adds acceptance_scope (full: the eight targets, from v1.23.0 see below; patch: the approved
required_targets, checked against a full GO reference manifest given with
--full-reference, whose bytes must hash to full_reference.manifest_sha256),
abi, required_targets, and NOT APPLICABLE checks. Under /2 a target passes
only with failed == 0, skipped == 0, total > 0 and every not-applicable check
allowed by the bundled harness/applicability.json and proven by its bundled
log; the log's end line must equal the recorded counts. Not-applicable
checks are never counted as passed. Schema /1 is unchanged.

v1.17.0 (RELEASE.md §Acceptance tier) adds, still under /2:
  - acceptance_scope "representative" (Tier R): all eight targets at the
    fixed levels of REPRESENTATIVE_LEVELS (target_levels): Rocky Linux and
    Ubuntu run every check (verdict PASS), AlmaLinux and RHEL the pinned
    compatibility profile (verdict PASS_PROFILE, checks.not_run = the
    profile's NOT_RUN count); compat_profile pins the bundled
    harness/compat-profiles.json, which must equal the file at the candidate
    commit. Each log must be the label's (start line, OS line) and run exactly
    the expected (full) or the profile's (compat) checks;
  - targets[].environment {execution native|emulated, driver}: required in
    Tier R and whenever the log carries the platform observation; the
    observation (virt=qemu or a TCG CPU = emulated) must agree, so emulated
    evidence is never accepted as native;
  - not_run_targets + owner_exceptions (full or representative scope): a
    required target that did not run is never a pass; it is accepted only
    with the Owner decision owner/owner-exceptions.json in the bundle (same
    candidate, artifact, scope, targets and reasons, fixed statement),
    acknowledged by --owner-exceptions-sha256. The verdict is then
    GO_WITH_OWNER_EXCEPTIONS and the exit code 3, never GO / 0;
  - a patch manifest's reference may be a full or representative GO manifest.

v1.23.0 (Owner ruling 2026-12-25, RELEASE.md §Acceptance tier): a full-scope
manifest of version 1.23.0 or later requires at least FULL_REQUIRED (Rocky
Linux 9/10, Ubuntu 24.04/26.04); AlmaLinux and RHEL are added when a change
needs them. Every supported target outside required_targets is listed in
not_required_targets with the fixed reason NOT_REQUIRED_REASON: it is NOT-RUN,
never PASS and never NOT APPLICABLE. Earlier versions still need all eight.

A real manifest passes only when all of the following hold (see
release/ACCEPTANCE_EVIDENCE.md):
  - the schema and every consistency rule, including the Linux validation
    gate, the required target set, and a GO verdict;
  - the gate log shows the full root test suite: every test harness that
    `cargo test --all-targets` runs at the candidate commit, with pass counts
    that add up to the recorded root-test counts, and linux_only_suites names
    exactly the Linux-only suites at that commit. Both lists are derived from
    the repository (--repo, default: this checkout) with git and cargo, never
    from the manifest;
  - the evidence bundle is safe and complete: only regular files, every path
    stays inside the bundle, no links or special files, the bundle holds
    exactly the manifest copy plus every referenced file, and every
    referenced file matches its SHA-256;
  - the artifact matches the recorded name, size, and hashes;
  - optionally, the acceptance SHA256SUMS covers the manifest and the bundle;
  - the manifest and every bundle file pass the sensitive-data scan.

The bundle archive is inspected in memory; nothing from it is extracted to
disk. Only the candidate commit's own tree is exported, to a temporary
directory, so that cargo can list its targets.
--template checks only the structure of the placeholder template.

Standard library only (plus the git and cargo executables).
Exit 0 = valid (verdict GO), 1 = invalid, 2 = usage error,
3 = valid with verdict GO_WITH_OWNER_EXCEPTIONS (never GO).
"""
import argparse
import datetime
import hashlib
import importlib.util
import io
import ipaddress
import json
import os
import re
import stat
import subprocess
import sys
import tarfile
import tempfile
import zlib

SCHEMA = "sinter-acceptance-manifest/1"
SCHEMA2 = "sinter-acceptance-manifest/2"
APPLICABILITY_PATH = "harness/applicability.json"
APPLICABILITY_SCHEMA = "sinter-acceptance-applicability/1"
NEWER_TARGETS = ("ubuntu2604", "rocky10", "rhel10", "alma10")
# Tier R (acceptance_scope "representative", v1.17.0; RELEASE.md §Acceptance
# tier): every supported target is required, at a fixed minimum level. The
# Rocky Linux (EL representative) and Ubuntu targets run every check ("full");
# AlmaLinux and RHEL run the digest-pinned compatibility profile ("compat",
# verdict PASS_PROFILE). A compat target may carry a full run (more, never
# less). The matrix is a reviewed change of this table, never manifest input.
SCOPES = ("full", "representative", "patch")
# Tier F from v1.23.0 (Owner ruling 2026-12-25): the standard required targets; the other supported targets
# are added when needed and are otherwise listed as NOT-RUN with exactly this reason.
FULL_REQUIRED = ("ubuntu2404", "ubuntu2604", "rocky9", "rocky10")
FULL_REQUIRED_FROM = (1, 23, 0)
NOT_REQUIRED_REASON = ("NOT-RUN: supported, not a standard acceptance target of this release "
                       "(Owner ruling 2026-12-25)")
REPRESENTATIVE_LEVELS = {
    "ubuntu2404": "full", "ubuntu2604": "full", "rocky9": "full", "rocky10": "full",
    "alma9": "compat", "alma10": "compat", "rhel9": "compat", "rhel10": "compat",
}
COMPAT_PROFILE_OF = {"alma9": "compat-alma", "alma10": "compat-alma", "rhel9": "compat-rhel", "rhel10": "compat-rhel"}
PROFILES_PATH = "harness/compat-profiles.json"
PROFILES_SCHEMA = "sinter-acceptance-profiles/1"
# environment.driver -> the only execution mode it can have (None: either,
# decided by the guest's own platform observation).
ENV_DRIVERS = {"gce": "native", "lima-vz": "native", "lima-qemu": "emulated", "qemu-tcg": "emulated", "ssh": None}
# A required target that did not run is never a pass. It may be published only
# under a written Owner decision that names it (owner/owner-exceptions.json in
# the bundle, acknowledged on the command line by its SHA-256); the verdict is
# then GO_WITH_OWNER_EXCEPTIONS (exit 3), never GO.
OWNER_EXCEPTIONS_PATH = "owner/owner-exceptions.json"
OWNER_EXCEPTIONS_SCHEMA = "sinter-acceptance-owner-exceptions/1"
OWNER_EXCEPTIONS_STATEMENT = (
    "The listed required targets were not run for this candidate. They are recorded NOT-RUN, never PASS, "
    "and I accept the publication of this candidate without them.")
VERDICT_EXCEPTIONS = "GO_WITH_OWNER_EXCEPTIONS"
EXIT_EXCEPTIONS = 3
PLATFORM_LINE = re.compile(r"(?m)^== observe platform.*$")
PLATFORM_FORM = re.compile(r"^== observe platform arch=([a-z0-9_]+) virt=([a-z0-9-]+) cpu_tcg=(yes|no)$")
OS_LINE = re.compile(r"(?m)^OS_NAME=(.*) OS_VERSION=(\S*) ARCH=(\S*)$")
# NOT APPLICABLE proofs: reason -> (every line of the observation's kind, the
# one fixed form, what that form must show). The same rules as the harness's
# raw-verdict.py (PROOFS); v1.16.0 adds four reasons
# (docs/design/v1.16.0-release-and-acceptance.md §2). Not a schema change: the
# manifest and the table keep their schemas; a reason not listed here is never
# proven.
NA_PROOFS = {
    "NM_NOT_INSTALLED": (
        r"^== observe nm-presence.*$",
        r"^== observe nm-presence nmcli=(present|absent) service=(active|inactive|not-found)$",
        lambda m: m.group(1) == "absent" and m.group(2) in ("inactive", "not-found")),
    "NOT_DNF_HOST": (
        r"^== observe v116-os(?: .*)?$",
        r"^== observe v116-os family=(debian|redhat|unknown) major=(\d+|unknown) dnf=(absent|file|link:\S+)$",
        lambda m: m.group(1) == "debian" and m.group(3) == "absent"),
    "NO_MODULE_STREAMS": (
        r"^== observe v116-dnf-modules(?: .*)?$",
        r"^== observe v116-dnf-modules modules_d=(absent|empty|nonempty) list=(empty|rows|error) rows=(\d+) source=(cache|refresh)$",
        lambda m: m.group(1) in ("absent", "empty") and m.group(2) == "empty" and m.group(3) == "0"),
    "TUNED_NOT_AVAILABLE": (
        r"^== observe v116-tuned(?: .*)?$",
        r"^== observe v116-tuned installed=(yes|no) candidate=(present|none)$",
        lambda m: m.group(1) == "no" and m.group(2) == "none"),
    "MODULE_UNAVAILABLE": (
        r"^== observe v116-kmod(?: .*)?$",
        r"^== observe v116-kmod loaded=(yes|no) modprobe_n_rc=(\d+)$",
        lambda m: m.group(1) == "no" and m.group(2) == "1"),
    "KERNEL_SINGLE_VERSION": (
        r"^== observe v117-kernel-core(?: .*)?$",
        r"^== observe v117-kernel-core family=(redhat|debian|unknown) versions=(\d+)$",
        lambda m: m.group(1) == "redhat" and int(m.group(2)) < 2),
    # v1.22.0 (v1-acceptance-plan.md §4.4): no installable zlib.i686 beside the host's zlib
    "MULTILIB_NOT_INSTALLABLE": (
        r"^== observe v122-dnf-multiarch(?: .*)?$",
        r"^== observe v122-dnf-multiarch family=(redhat|debian|unknown) probe=(\S+) installed=(yes|no) transaction=(additions|other|none|error|not-run) source=(cache|refresh|none)$",
        lambda m: m.group(1) == "redhat" and m.group(2) == "zlib.i686" and m.group(3) == "no" and m.group(4) in ("none", "other")),
    # v1.22.0 2-D-R1 (v1-acceptance-plan.md §4.5): groups S, B and C
    "NOT_RHEL_FAMILY": (
        r"^== observe v116-os(?: .*)?$",
        r"^== observe v116-os family=(debian|redhat|unknown) major=(\d+|unknown) dnf=(absent|file|link:\S+)$",
        lambda m: m.group(1) == "debian" and m.group(3) == "absent"),
    "SELINUX_NOT_INSTALLED": (
        r"^== observe v122-selinux(?: .*)?$",
        r"^== observe v122-selinux getenforce=(present|absent) mode=(\S+)$",
        lambda m: m.group(1) == "absent" and m.group(2) == "none"),
    "SELINUX_PRESENT": (
        r"^== observe v122-selinux(?: .*)?$",
        r"^== observe v122-selinux getenforce=(present|absent) mode=(\S+)$",
        lambda m: m.group(1) == "present" and m.group(2) in ("Enforcing", "Permissive", "Disabled")),
    "NOT_EL10_CRYPTO_CASE": (
        r"^== observe v122-crypto(?: .*)?$",
        r"^== observe v122-crypto tool=(present|absent) nosha1=(present|absent) legacy=(present|absent)$",
        lambda m: (m.group(1) == "present" and m.group(2) == "present") or m.groups() == ("absent", "absent", "absent")),
    # v1.22.0 (v1-acceptance-plan.md §4.1, §4.3): checks of APT's own options on an EL host
    "NOT_APT_HOST": (
        r"^== observe v116-os(?: .*)?$",
        r"^== observe v116-os family=(debian|redhat|unknown) major=(\d+|unknown) dnf=(absent|file|link:\S+)$",
        lambda m: m.group(1) == "redhat" and m.group(3) != "absent"),
}


def na_proven(text, reason):
    """The log proves the reason with exactly one fixed observation line."""
    if reason not in NA_PROOFS:
        return False
    kind, form, shows = NA_PROOFS[reason]
    lines = re.findall(kind, text, re.M)
    if len(lines) != 1:
        return False
    m = re.match(form, lines[0])
    return bool(m) and shows(m)
GLIBC = re.compile(r"^GLIBC_\d+\.\d+(\.\d+)?$")
OPENSSL = re.compile(r"^(none|OPENSSL_\d+\.\d+\.\d+[a-z]?)$")
SONAME = re.compile(r"^[A-Za-z0-9._+-]{1,128}$")
REFERENCE_MAX_DAYS = 60
REFERENCE_MAX_RELEASES = 2
HEX64 = re.compile(r"^[0-9a-f]{64}$")
HEX40 = re.compile(r"^[0-9a-f]{40}$")
SEMVER = re.compile(r"^\d+\.\d+\.\d+$")
RFC3339Z = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$")
LABEL = re.compile(r"^[a-z0-9][a-z0-9._-]{0,62}$")
# Bundle paths: relative POSIX, conservative characters, no empty, "." or
# ".." components (checked separately).
PATH_CHARS = re.compile(r"^[A-Za-z0-9._/-]+$")

MANIFEST_IN_BUNDLE = "acceptance-manifest.json"
LINUX_GATE_LOG = "validation/linux-gate.log"
# v1.18.1 Phase 3 (release/local-gate/GATE-REUSE.md): optional reuse of gate step results. The
# candidate's own gate run may run only some steps (verdict PASS-SELECTED); every other step must be
# REUSED under a step_inputs.py decision that this checker re-evaluates from the bundle with the
# step_inputs.py and step-inputs.json of candidate.source_commit, and the operator acknowledges the
# decision with --gate-reuse-sha256. An origin is always a gate execution log, never a reuse record.
REUSE_DECISION = "validation/gate-reuse.json"
REUSE_ORIGIN = "validation/reuse/{}/linux-gate.log"
REUSE_ORIGIN_ID = re.compile(r"^[a-z0-9][a-z0-9-]{0,31}$")
STEP_INPUTS_TOOL = "release/local-gate/step_inputs.py"
STEP_INPUTS_SPEC = "release/local-gate/step-inputs.json"
MAX_FILE_BYTES = 64 << 20
MAX_TOTAL_BYTES = 256 << 20
MAX_MEMBERS = 10000

# The supported platform set (README "Supported platforms"). Every release
# is accepted on exactly these targets; adding a platform is a reviewed
# change to this table.
REQUIRED_TARGETS = {
    "ubuntu2404": ("Ubuntu", "24.04"),
    "ubuntu2604": ("Ubuntu", "26.04"),
    "rocky9": ("Rocky Linux", "9"),
    "rocky10": ("Rocky Linux", "10"),
    "rhel9": ("Red Hat Enterprise Linux", "9"),
    "rhel10": ("Red Hat Enterprise Linux", "10"),
    "alma9": ("AlmaLinux", "9"),
    "alma10": ("AlmaLinux", "10"),
}

# The mandatory pre-acceptance Linux gate (RELEASE.md step 4). The exact
# command is pinned so a weaker substitute cannot be recorded as PASS.
LINUX_GATE_STEPS = {
    "root-fmt": ("cargo fmt --check", False),
    "root-clippy": ("cargo clippy --locked --all-targets --all-features -- -D warnings", False),
    # Integration tests whose prerequisite is missing return early and still
    # count as passed unless SINTER_TEST_STRICT=1 turns that into a failure
    # (tests/common skip_or_fail); the throwaway local-sshd suites
    # (tests/ssh_keys.rs, tests/multihost_lab.rs) run only with
    # SINTER_TEST_LOCAL_SSHD=1. Both variables are part of the pinned command.
    # `env` keeps it one command whether a shell or a harness running it as
    # argv executes the line.
    "root-test": (
        "env SINTER_TEST_STRICT=1 SINTER_TEST_LOCAL_SSHD=1 cargo test --locked --all-targets --all-features",
        True,
    ),
    "installer-test": ("python3 tests/installer/test_install.py", True),
    "checker-test": ("python3 -m unittest discover -s release/tests", True),
    "gateway-fmt": ("cargo fmt --manifest-path gateway/Cargo.toml --check", False),
    "gateway-clippy": (
        "cargo clippy --manifest-path gateway/Cargo.toml --locked --all-targets --all-features -- -D warnings",
        False,
    ),
    "gateway-test": ("cargo test --manifest-path gateway/Cargo.toml --locked --all-targets --all-features", True),
}

# The root-test step must be evidenced for the whole suite. What that suite is
# comes from the repository at the candidate commit, not from the manifest:
# cargo's target list gives the test harnesses `cargo test --all-targets` runs,
# and a tests/*.rs file carrying this attribute is a Linux-only suite (the same
# rule as the grep in RELEASE.md step 4).
ROOT_TEST_STEP = "root-test"
# Releases up to v1.1.1 were accepted when root-test was pinned without the
# variable (their gate harness exported it instead). Their published evidence
# is checked against the command they were pinned to; every later version
# needs the current one.
LEGACY_ROOT_TEST = ((1, 1, 1), "cargo test --locked --all-targets --all-features")
LINUX_ONLY_ATTR = re.compile(r'(?m)^#!\[cfg\(target_os = "linux"\)\]')
LIB_KINDS = {"lib", "rlib", "dylib", "cdylib", "staticlib", "proc-macro"}
DEFAULT_REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class Invalid(Exception):
    """A clean, user-facing validation failure (never a traceback)."""


# ---------------------------------------------------------------------------
# Sensitive-data scan
# ---------------------------------------------------------------------------

# Reserved documentation names and public project/vendor domains. Anything
# else that looks like a hostname fails unless a reviewer adds the exact
# literal to sanitization.allowed_literals.
ALLOWED_DOMAINS = (
    "example.com", "example.org", "example.net", "example", "test", "invalid",
    "localhost", "localhost.localdomain",
    "github.com", "githubusercontent.com", "sinter.fulltrust.co.jp",
    "rust-lang.org", "crates.io",
    "rockylinux.org", "almalinux.org", "redhat.com", "fedoraproject.org",
    "ubuntu.com", "canonical.com", "debian.org",
)
PUBLIC_TLDS = (
    "com|net|org|io|dev|app|co|jp|cloud|ai|info|biz|us|uk|de|fr|cn|kr|ru|"
    "xyz|me|tech|site|online|gov|edu|eu|ca|au|nl|ch|se|no|fi|it|es|br|in|"
    "tw|hk|sg|nz"
)
INTERNAL_SUFFIXES = "internal|local|lan|intranet|corp|home|localdomain|priv|private|home\\.arpa"
ALLOWED_USERS = {"root", "nobody", "sinter", "ubuntu", "rocky", "almalinux", "cloud-user", "ec2-user"}
PUBLIC_IMAGE_PROJECTS = {
    "rocky-linux-cloud", "ubuntu-os-cloud", "rhel-cloud", "almalinux-cloud",
    "debian-cloud", "centos-cloud", "fedora-cloud", "cos-cloud",
}
REDACTION_MARKERS = {"[redacted]", "<redacted>", "redacted", "***", "****", "[filtered]"}
DOC_NETS = [ipaddress.ip_network(n) for n in (
    "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32",
)]

# Categories whose findings a reviewer may clear with an exact literal in
# sanitization.allowed_literals (false positives such as a four-part
# package version). All other categories can never be allowlisted.
SUPPRESSIBLE = {
    "IPv4 address", "IPv6 address", "hostname", "username",
    "cloud resource ID", "environment-specific path",
}
# Credential-shaped findings may be cleared only for declared synthetic test
# fixtures (the harness must exercise redaction with a known value).
SYNTHETIC = re.compile(r"(?i)synthetic")

_V = r"[\"']?\s*[:=]\s*[\"']?"  # key/value separator, JSON or shell style
RULES = [
    # (category, regex, value group or 0, value filter)
    ("private key", re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----|PuTTY-User-Key-File-|b3BlbnNzaC1rZXktdjE"), 0, None),
    ("access token", re.compile(
        r"\bgh[pousr]_[A-Za-z0-9]{20,}|\bgithub_pat_[A-Za-z0-9_]{20,}|\b(?:AKIA|ASIA)[0-9A-Z]{16}\b|"
        r"\bAIza[0-9A-Za-z_-]{35}|\bxox[abprs]-[0-9A-Za-z-]{10,}|\bsk-[A-Za-z0-9_-]{20,}|"
        r"\bya29\.[0-9A-Za-z_-]{20,}|\bglpat-[0-9A-Za-z_-]{20,}|\"private_key_id\"\s*:|"
        r"\"type\"\s*:\s*\"service_account\""), 0, None),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}"), 0, None),
    ("authorization header", re.compile(r"(?i)\b(?:proxy-)?authorization" + _V + r"([^\s\"',;]+)"), 1, "secret"),
    ("bearer/basic credential", re.compile(r"(?i)\b(?:bearer|basic)\s+([A-Za-z0-9._~+/-]{12,}=*)"), 1, "secret"),
    ("cookie", re.compile(r"(?i)\b(?:set-)?cookie" + _V + r"([^\s\"',;]+)"), 1, "secret"),
    ("credential", re.compile(
        r"(?i)\b[\w-]*(?:password|passphrase|secret|token|api[_-]?key|apikey|"
        r"access[_-]?key|private[_-]?key|client[_-]?secret|credentials?|session[_-]?id)"
        + _V + r"([^\s\"',;]+)"), 1, "secret"),
    ("email address", re.compile(r"\b[A-Za-z0-9._%+-]+@((?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,63})\b"), 1, "domain"),
    ("home directory path", re.compile(
        r"/(?:Users|home)/[A-Za-z0-9._-]+|\b[A-Za-z]:[\\/]+Users[\\/]+[^\\/\s]+|/mnt/[a-z]/Users/"), 0, None),
    ("environment-specific path", re.compile(
        r"/Volumes/[^/\s]+|/private/(?:var|tmp)/|/var/folders/|\\\\[A-Za-z0-9._-]+\\[A-Za-z0-9$._-]+"), 0, None),
    ("internal DNS name", re.compile(
        r"(?<![A-Za-z0-9_.-])((?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+(?:" + INTERNAL_SUFFIXES + r"))(?![A-Za-z0-9_-])", re.I), 1, "domain"),
    ("hostname", re.compile(
        r"(?<![A-Za-z0-9_.@-])((?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+(?:" + PUBLIC_TLDS + r"))(?![A-Za-z0-9_-]|\.[A-Za-z0-9])", re.I), 1, "domain"),
    ("hostname", re.compile(r"(?i)\b(?:host(?:name)?|fqdn|node(?:name)?|server)" + _V + r"([A-Za-z0-9][A-Za-z0-9.-]*)"), 1, "host"),
    ("hostname", re.compile(
        r"(?i)\b(?:host(?:name)?|server|node|ssh|(?:built|running|executed|connected)\s+(?:on|to|at))"
        r"\s+(?:[A-Za-z0-9_.-]+@)?([A-Za-z][A-Za-z0-9-]*)(?![\w.@])"), 1, "host-token"),
    ("hostname", re.compile(r"\bLinux ([A-Za-z0-9][A-Za-z0-9.-]*) \d+\.\d+\.\d+"), 1, "host"),
    ("username", re.compile(r"\b([A-Za-z_][A-Za-z0-9_-]*)@[A-Za-z0-9][A-Za-z0-9.-]*:[~/]"), 1, "user"),
    ("username", re.compile(r"(?i)\b(?:user(?:name)?|login|owner)" + _V + r"([A-Za-z_][A-Za-z0-9_.-]*)"), 1, "user"),
    ("username", re.compile(r"\b[ug]id=\d+\(([^)\s]+)\)"), 1, "user"),
    ("username", re.compile(r"--user[= ]([A-Za-z_][A-Za-z0-9_.-]*)"), 1, "user"),
    ("cloud resource ID", re.compile(
        r"(?i)\b(?:project(?:[_-]?(?:id|number))?|account(?:[_-]?id)?|instance(?:[_-]?id)?|"
        r"subscription(?:[_-]?id)?|tenant(?:[_-]?id)?|org(?:anization)?[_-]?id|billing[_-]?account)"
        + _V + r"([A-Za-z0-9][A-Za-z0-9_.:-]*)"), 1, None),
    ("cloud resource ID", re.compile(r"\bprojects/([a-z][a-z0-9-]{4,28}[a-z0-9])\b"), 1, "image-project"),
    ("cloud resource ID", re.compile(
        r"(?i)\bproject(?:[ _-]?id)?\s+([a-z][a-z0-9-]{4,28}[a-z0-9])(?![\w.])"), 1, "gcp-id"),
    ("cloud resource ID", re.compile(r"--project[= ]([A-Za-z0-9._:-]+)"), 1, None),
    ("cloud resource ID", re.compile(r"\barn:aws[\w-]*:[\w-]*:[\w-]*:\d{12}:"), 0, None),
    ("cloud resource ID", re.compile(r"\bi-(?:[0-9a-f]{17}|[0-9a-f]{8})\b"), 0, None),
    ("IPv4 address", re.compile(r"(?<![\w.])(\d{1,3}(?:\.\d{1,3}){3})(?![\w]|\.\d)"), 1, "ipv4"),
    ("IPv6 address", re.compile(r"(?<![\w:.])((?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4})(?![\w:])"), 1, "ipv6"),
]


_HEX_DIGEST = re.compile(r"[0-9a-f]{64}|[0-9a-f]{128}")


def _domain_allowed(d):
    d = d.lower().rstrip(".")
    return any(d == a or d.endswith("." + a) for a in ALLOWED_DOMAINS)


def _ip_ignored(addr):
    return addr.is_loopback or addr.is_unspecified or any(addr in n for n in DOC_NETS)


def _is_finding(kind, value, labels):
    """Apply the value filter; True when the match is a real finding."""
    if kind is None:
        return True
    if kind == "secret":
        v = value.strip().lower()
        return not (
            v in REDACTION_MARKERS or v in ("", "true", "false", "null", "none")
            or v.startswith(("<", "$", "{{", "%"))
        )
    if kind == "domain":
        return not _domain_allowed(value)
    if kind == "host":
        v = value.lower().rstrip(".")
        return not (_domain_allowed(v) or v in labels)
    if kind == "user":
        return value not in ALLOWED_USERS
    if kind in ("host-token", "gcp-id"):
        # Whitespace-separated context: only identifier-shaped values
        # (with a digit or hyphen) count, so prose such as "host key" or
        # "project root" is not a finding.
        if not re.search(r"[0-9-]", value):
            return False
        # A lowercase SHA-256 or SHA-512 hex digest after "ssh" (the gate
        # log's `tool ssh <sha256>` line, ledger P75-N02) is not a host: it
        # is longer than any DNS label (63 octets, RFC 1035), and this rule
        # captures a single label. Only these exact shapes are skipped.
        if kind == "host-token" and _HEX_DIGEST.fullmatch(value):
            return False
        if kind == "gcp-id":
            return value not in PUBLIC_IMAGE_PROJECTS
        v = value.lower()
        return not (_domain_allowed(v) or v in labels)
    if kind == "image-project":
        return value not in PUBLIC_IMAGE_PROJECTS
    if kind == "ipv4":
        try:
            return not _ip_ignored(ipaddress.IPv4Address(value))
        except ValueError:
            return False
    if kind == "ipv6":
        if value.count(":") < 2 or not any(c.isdigit() for c in value):
            return False
        try:
            return not _ip_ignored(ipaddress.IPv6Address(value))
        except ValueError:
            return False
    raise AssertionError(kind)


# Documented public values that a rule above also matches, each recognised only
# in the one written form in which it is public: (category, exact value, the
# context the match must lie in). They are facts anyone can look up, not
# findings somebody cleared, so they do not expire. This is deliberately not
# ALLOWED_DOMAINS or ALLOWED_USERS: another host of the domain, a subdomain,
# the bare host name, http, user information or a port in the URL, another
# path, and the account name in any other form (login, uid=, --user, user@host,
# JSON) stay findings.
#   * the package repository of the PostgreSQL project (PGDG), as an https URL;
#   * the service account its packages create, as the owner of a file in YAML.
PUBLIC_VALUES = (
    ("hostname", "download.postgresql.org",
     re.compile(r"(?<![^\s\"'(])https://download\.postgresql\.org/pub/repos/yum/")),
    ("username", "postgres", re.compile(r"^\s*(?:- )?owner: postgres(?=\s*$)")),
)


def _public_value(cat, value, line, start, end):
    return any(cat == c and value == v and any(m.start() <= start and end <= m.end() for m in rx.finditer(line))
               for c, v, rx in PUBLIC_VALUES)


# Screening exceptions (AGENTS.md hygiene item 15). Each names one exact
# bundle path, exact (category, value) literals, the reason, the approval
# source and the last day it applies. A finding is exempted only in that file,
# only in that category and only for exactly that value, up to and including
# the expiry date (UTC); afterwards, and everywhere else, the scan reports it
# as before. This is not sanitization.allowed_literals, which applies to every
# file of a bundle.
#
# None is recorded. The PGDG literals of harness/acceptance-target.sh needed one
# for v1.16.0, v1.18.0 and v1.23.0 (all lapsed or removed, none revived); from
# v1.24.0 they need none, see PUBLIC_VALUES. A new exception needs its own Owner
# approval. The published evidence of a version is checked with the checker of
# its own tag.
SCREENING_EXCEPTIONS = ()


def _screening_exempt(where, cat, value, today):
    for e in SCREENING_EXCEPTIONS:
        if (where == e["path"] and (cat, value) in e["literals"]
                and today <= datetime.date.fromisoformat(e["expires"])):
            return True
    return False


def scan(text, where, allowed, labels, errors, today=None):
    """Report sensitive content by category and line; never echo the value."""
    if today is None:
        today = datetime.datetime.now(datetime.timezone.utc).date()
    seen = set()
    for lineno, line in enumerate(text.splitlines(), 1):
        for cat, rx, group, kind in RULES:
            for m in rx.finditer(line):
                value = m.group(group)
                if not _is_finding(kind, value, labels):
                    continue
                if _public_value(cat, value, line, m.start(group), m.end(group)):
                    continue
                if _screening_exempt(where, cat, value, today):
                    continue
                if value in allowed and (
                    cat in SUPPRESSIBLE or (kind == "secret" and SYNTHETIC.search(value))
                ):
                    continue
                key = (lineno, cat)
                if key not in seen:
                    seen.add(key)
                    errors.append(f"{where}:{lineno}: sensitive content ({cat})")


# ---------------------------------------------------------------------------
# Manifest structure and consistency
# ---------------------------------------------------------------------------

def req(obj, key, typ, where, errors):
    if not isinstance(obj, dict) or key not in obj:
        errors.append(f"{where}.{key}: missing")
        return None
    v = obj[key]
    if typ is int:
        ok = isinstance(v, int) and not isinstance(v, bool) and v >= 0
    else:
        ok = isinstance(v, typ)
    if not ok:
        errors.append(f"{where}.{key}: expected {typ.__name__}")
        return None
    return v


def match(v, rx, where, errors, template):
    if template or v is None:
        return
    if not rx.match(v):
        errors.append(f"{where}: invalid format")


def parse_time(v):
    if not isinstance(v, str) or not RFC3339Z.match(v):
        return None
    try:
        return datetime.datetime.strptime(v[:19], "%Y-%m-%dT%H:%M:%S")
    except ValueError:
        return None


def ordered(a, b, what, errors):
    ta, tb = parse_time(a), parse_time(b)
    if ta and tb and ta > tb:
        errors.append(what)


def ref_path_error(p):
    """Why a manifest-referenced path is unsafe, or None."""
    if not p:
        return "empty path"
    if "\\" in p or "\x00" in p:
        return "backslash or NUL in path"
    if p.startswith("/") or re.match(r"^[A-Za-z]:", p):
        return "absolute path"
    parts = p.split("/")
    if any(c in ("", ".", "..") for c in parts):
        return "path is not normalized or leaves the bundle"
    if not PATH_CHARS.match(p):
        return "unsupported characters in path"
    return None


def check_ref(p, sha, where, errors, refs, prefix=None, exact=None):
    """Validate one bundle reference and record it with its expected SHA-256
    (duplicate or case-conflicting references are rejected)."""
    if p is None:
        return
    why = ref_path_error(p)
    if why:
        errors.append(f"{where}: {why}")
        return
    if exact is not None and p != exact:
        errors.append(f"{where}: must be {exact}")
        return
    if prefix is not None and not p.startswith(prefix):
        errors.append(f"{where}: must be under {prefix}")
        return
    if p == MANIFEST_IN_BUNDLE:
        errors.append(f"{where}: conflicts with the bundle manifest copy")
        return
    low = p.lower()
    if low in refs:
        errors.append(f"{where}: duplicate or conflicting path (also {refs[low][0]})")
        return
    refs[low] = (where, p, sha)


def check(doc, template, errors, refs):
    """Schema + consistency. Returns facts used by the bundle checks."""
    facts = {}
    schema = req(doc, "schema", str, "$", errors)
    if schema not in (SCHEMA, SCHEMA2):
        errors.append(f"$.schema: must be {SCHEMA} or {SCHEMA2}")
    v2 = schema == SCHEMA2
    facts["v2"] = v2
    required = set(REQUIRED_TARGETS)
    if v2:
        required = check_scope_v2(doc, template, errors, facts)
    c = req(doc, "candidate", dict, "$", errors) or {}
    version = req(c, "version", str, "candidate", errors)
    match(version, SEMVER, "candidate.version", errors, template)
    if template or (version and not SEMVER.match(version)):
        version = None
    facts["version"] = version
    tag = req(c, "tag", str, "candidate", errors)
    if version and tag != f"v{version}":
        errors.append("candidate.tag: must be v<version>")
    commit = req(c, "source_commit", str, "candidate", errors)
    match(commit, HEX40, "candidate.source_commit", errors, template)
    art = req(c, "artifact", dict, "candidate", errors) or {}
    fname = req(art, "filename", str, "candidate.artifact", errors)
    art_sha = req(art, "sha256", str, "candidate.artifact", errors)
    match(art_sha, HEX64, "candidate.artifact.sha256", errors, template)
    size = req(art, "size_bytes", int, "candidate.artifact", errors)
    if version and fname != f"sinter-v{version}-linux-x86_64.tar.gz":
        errors.append("candidate.artifact.filename: does not match the release naming contract")
    if not template and size == 0:
        errors.append("candidate.artifact.size_bytes: must be positive")
    exe_sha = req(c, "executable_sha256", str, "candidate", errors)
    match(exe_sha, HEX64, "candidate.executable_sha256", errors, template)
    facts.update(artifact=(fname, art_sha, size), exe_sha=exe_sha)
    b = req(c, "build", dict, "candidate", errors) or {}
    for k in ("baseline", "rustc", "cargo", "max_glibc"):
        req(b, k, str, "candidate.build", errors)

    h = req(doc, "harness", dict, "$", errors) or {}
    for k in ("name", "version", "runner", "operator"):
        req(h, k, str, "harness", errors)
    files = req(h, "files", list, "harness", errors) or []
    if not files:
        errors.append("harness.files: must list the harness files")
    for i, f in enumerate(files):
        w = f"harness.files[{i}]"
        p = req(f, "path", str, w, errors)
        s = req(f, "sha256", str, w, errors)
        match(s, HEX64, f"{w}.sha256", errors, template)
        if not template:
            check_ref(p, s, w, errors, refs, prefix="harness/")

    r = req(doc, "run", dict, "$", errors) or {}
    run_start = req(r, "started_at", str, "run", errors)
    run_end = req(r, "finished_at", str, "run", errors)
    match(run_start, RFC3339Z, "run.started_at", errors, template)
    match(run_end, RFC3339Z, "run.finished_at", errors, template)
    if not template:
        ordered(run_start, run_end, "run: started_at is after finished_at", errors)

    lv = req(doc, "linux_validation", dict, "$", errors) or {}
    lvr = doc.get("linux_validation_reuse")
    facts["run_start"] = run_start
    check_linux_gate(lv, commit, run_start, template, errors, refs, facts,
                     reuse=set(LINUX_GATE_STEPS) if lvr is not None else None)
    if lvr is not None:
        check_reuse_block(lvr, template, errors, refs, facts)

    rep = v2 and facts.get("scope") == "representative"
    if rep and not template and not any(isinstance(f, dict) and f.get("path") == PROFILES_PATH for f in files):
        errors.append(f"harness.files: a representative-scope manifest lists {PROFILES_PATH}")
    targets = req(doc, "targets", list, "$", errors) or []
    if not targets:
        errors.append("targets: must not be empty")
    sums = {"total": 0, "passed": 0, "failed": 0, "skipped": 0}
    if v2:
        sums["not_applicable"] = 0
    if rep:
        sums["not_run"] = 0
    facts["na"] = {}
    facts["counts"] = {}
    facts["levels"] = {}
    facts["env"] = {}
    facts["os"] = {}
    labels = set()
    all_pass = bool(targets)
    for i, t in enumerate(targets):
        w = f"targets[{i}]"
        label = req(t, "label", str, w, errors)
        match(label, LABEL, f"{w}.label", errors, template)
        if label in labels:
            errors.append(f"{w}.label: duplicate {label}")
        labels.add(label)
        os_name = req(t, "os_name", str, w, errors)
        os_version = req(t, "os_version", str, w, errors)
        arch = req(t, "arch", str, w, errors)
        for k in ("image", "version_output"):
            req(t, k, str, w, errors)
        t_start = req(t, "started_at", str, w, errors)
        t_end = req(t, "finished_at", str, w, errors)
        match(t_start, RFC3339Z, f"{w}.started_at", errors, template)
        match(t_end, RFC3339Z, f"{w}.finished_at", errors, template)
        a = req(t, "artifact_sha256", str, w, errors)
        e = req(t, "executable_sha256", str, w, errors)
        match(a, HEX64, f"{w}.artifact_sha256", errors, template)
        match(e, HEX64, f"{w}.executable_sha256", errors, template)
        if not template:
            if label in REQUIRED_TARGETS and label in required:
                want_name, want_ver = REQUIRED_TARGETS[label]
                if os_name != want_name or not (
                    os_version == want_ver or (os_version or "").startswith(want_ver + ".")
                ):
                    errors.append(f"{w}: os_name/os_version do not match target {label}")
            elif label in REQUIRED_TARGETS:
                errors.append(f"{w}.label: {label} is not a required target of this acceptance")
            elif label is not None:
                errors.append(f"{w}.label: {label} is not a supported target")
            if arch != "x86_64":
                errors.append(f"{w}.arch: must be x86_64")
            ordered(t_start, t_end, f"{w}: started_at is after finished_at", errors)
            ordered(run_start, t_start, f"{w}: started before the run", errors)
            ordered(t_end, run_end, f"{w}: finished after the run", errors)
            if a != art_sha:
                errors.append(f"{w}: artifact_sha256 differs from the candidate artifact")
            if e != exe_sha:
                errors.append(f"{w}: executable_sha256 differs from the candidate executable")
            if version and t.get("version_output") != f"sinter {version}":
                errors.append(f"{w}.version_output: must be 'sinter {version}'")
            if label:
                facts["os"][label] = (os_name, os_version)
        level = check_target_level(t, w, label, rep, template, errors, facts) if v2 else "full"
        if v2:
            check_target_env(t, w, label, template, errors, facts)
        ch = req(t, "checks", dict, w, errors) or {}
        vals = {k: req(ch, k, int, f"{w}.checks", errors) for k in sums}
        na_ok = True
        if None not in vals.values():
            if rep:
                if not template and (vals["passed"] + vals["failed"] + vals["skipped"] + vals["not_applicable"]
                                     + vals["not_run"] != vals["total"]):
                    errors.append(f"{w}.checks: passed + failed + skipped + not_applicable + not_run != total")
                if not template and (vals["not_run"] == 0) != (level == "full"):
                    errors.append(f"{w}.checks.not_run: must be 0 for a full run and the profile's count for a compat run")
                    na_ok = False
                na_ok = check_na_list(t, w, label, vals["not_applicable"], template, errors, facts) and na_ok
            elif v2:
                if not template and vals["passed"] + vals["failed"] + vals["skipped"] + vals["not_applicable"] != vals["total"]:
                    errors.append(f"{w}.checks: passed + failed + skipped + not_applicable != total")
                na_ok = check_na_list(t, w, label, vals["not_applicable"], template, errors, facts)
            elif not template and vals["passed"] + vals["failed"] + vals["skipped"] != vals["total"]:
                errors.append(f"{w}.checks: passed + failed + skipped != total")
            for k in sums:
                sums[k] += vals[k]
            if label:
                facts["counts"][label] = dict(vals)
        verdict = req(t, "verdict", str, w, errors)
        if not template:
            if v2:
                good = (vals.get("failed") == 0 and vals.get("skipped") == 0
                        and (vals.get("total") or 0) > 0 and na_ok)
            else:
                good = vals.get("failed") == 0 and (vals.get("total") or 0) > 0
            passing = "PASS_PROFILE" if level == "compat" else "PASS"
            expect = passing if good else "FAIL"
            if verdict != expect:
                errors.append(f"{w}.verdict: must be {expect}")
            if verdict != passing:
                all_pass = False
        lg = req(t, "log", dict, w, errors) or {}
        lp = req(lg, "path", str, f"{w}.log", errors)
        ls = req(lg, "sha256", str, f"{w}.log", errors)
        match(ls, HEX64, f"{w}.log.sha256", errors, template)
        if not template and label and LABEL.match(label):
            check_ref(lp, ls, f"{w}.log", errors, refs, exact=f"logs/{label}.log")
    not_run = check_not_run_targets(doc, v2, required, labels, template, errors, refs, facts)
    if not template:
        for label in sorted(required - labels - not_run):
            errors.append(f"targets: required target {label} is missing")
    facts["labels"] = labels

    tot = req(doc, "totals", dict, "$", errors) or {}
    tvals = {k: req(tot, k, int, "totals", errors) for k in ("targets", *sums)}
    verdict = req(doc, "verdict", str, "$", errors)
    if not template:
        if tvals.get("targets") != len(targets):
            errors.append("totals.targets: does not match the number of targets")
        for k in sums:
            if tvals.get(k) != sums[k]:
                errors.append(f"totals.{k}: does not equal the sum over targets")
        expect = "GO" if all_pass and sums["failed"] == 0 and (not v2 or sums["skipped"] == 0) else "NO-GO"
        if expect == "GO" and not_run:
            expect = VERDICT_EXCEPTIONS
        if verdict != expect:
            errors.append(f"$.verdict: must be {expect}")
        elif verdict == "NO-GO":
            errors.append("$.verdict: NO-GO evidence cannot support a release")
    facts["verdict"] = verdict
    bundle_name = req(doc, "evidence_bundle", str, "$", errors)
    if version and bundle_name != f"sinter-v{version}-acceptance-evidence.tar.gz":
        errors.append("evidence_bundle: does not match the naming contract")
    facts["bundle_name"] = bundle_name

    san = doc.get("sanitization", {"allowed_literals": []})
    allowed = req(san, "allowed_literals", list, "sanitization", errors) if isinstance(san, dict) else None
    if not isinstance(san, dict):
        errors.append("sanitization: expected dict")
    facts["allowed"] = set()
    for i, lit in enumerate(allowed or []):
        if not isinstance(lit, str) or not re.match(r"^[A-Za-z0-9._:-]{3,253}$", lit):
            errors.append(f"sanitization.allowed_literals[{i}]: must be a plain literal of 3-253 characters")
        else:
            facts["allowed"].add(lit)
    return facts


def four_target_rule(doc):
    """True when the manifest's version is under the Tier F rule of v1.23.0
    (fails closed to the earlier rule, all eight targets)."""
    c = doc.get("candidate")
    v = c.get("version") if isinstance(c, dict) else None
    m = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)", v) if isinstance(v, str) else None
    return bool(m) and tuple(int(x) for x in m.groups()) >= FULL_REQUIRED_FROM


def check_not_required(doc, req_set, new_rule, errors):
    """$.not_required_targets: a full-scope manifest names every supported
    target it does not require, each as NOT-RUN with the fixed reason."""
    given = doc.get("not_required_targets")
    want = [{"label": x, "reason": NOT_REQUIRED_REASON} for x in REQUIRED_TARGETS if x not in req_set]
    if not new_rule or not want:
        if given is not None:
            errors.append("$.not_required_targets: only a full-scope manifest from v1.23.0 that leaves out a "
                          "supported target names it")
    elif given != want:
        errors.append("$.not_required_targets: must list exactly the supported targets outside required_targets "
                      "(NOT-RUN, with the fixed reason): " + ", ".join(x["label"] for x in want))


def check_scope_v2(doc, template, errors, facts):
    """acceptance_scope, required_targets, abi and (patch) full_reference of a
    /2 manifest. Returns the required target set."""
    scope = req(doc, "acceptance_scope", str, "$", errors)
    if not template and scope not in SCOPES:
        errors.append("$.acceptance_scope: must be full or patch (Tier F, Tier P) or representative (Tier R)")
    facts["scope"] = scope
    rt = req(doc, "required_targets", list, "$", errors) or []
    ok_labels = [x for x in rt if isinstance(x, str)]
    if len(ok_labels) != len(rt) or len(set(ok_labels)) != len(ok_labels):
        errors.append("$.required_targets: must be a list of distinct labels")
    req_set = set(ok_labels)
    if not template:
        unknown = sorted(req_set - set(REQUIRED_TARGETS))
        if unknown:
            errors.append(f"$.required_targets: unknown target(s) {unknown}")
        new_rule = scope == "full" and four_target_rule(doc)
        if new_rule:
            if not set(FULL_REQUIRED) <= req_set:
                errors.append("$.required_targets: full scope requires at least " + ", ".join(FULL_REQUIRED))
        elif scope in ("full", "representative") and req_set != set(REQUIRED_TARGETS):
            errors.append(f"$.required_targets: {scope} scope requires exactly the eight supported targets")
        check_not_required(doc, req_set, new_rule, errors)
        if scope == "patch":
            if req_set == set(REQUIRED_TARGETS):
                errors.append("$.required_targets: a patch scope never names all eight targets (that is full scope)")
            if "ubuntu2404" not in req_set or "rocky9" not in req_set:
                errors.append("$.required_targets: patch scope requires ubuntu2404 and rocky9")
            if not req_set & set(NEWER_TARGETS):
                errors.append("$.required_targets: patch scope requires one of " + ", ".join(NEWER_TARGETS))
    if scope == "representative":
        tl = req(doc, "target_levels", dict, "$", errors)
        if not template and tl is not None and tl != REPRESENTATIVE_LEVELS:
            errors.append("$.target_levels: must be the Tier R matrix (Rocky Linux and Ubuntu full, "
                          "AlmaLinux and RHEL compat)")
        cp = req(doc, "compat_profile", dict, "$", errors) or {}
        req(cp, "version", str, "compat_profile", errors)
        cps = req(cp, "sha256", str, "compat_profile", errors)
        match(cps, HEX64, "compat_profile.sha256", errors, template)
        facts["compat_profile"] = cp
    elif not template:
        for k in ("target_levels", "compat_profile"):
            if k in doc:
                errors.append(f"$.{k}: only a representative-scope manifest names it")
    abi = req(doc, "abi", dict, "$", errors) or {}
    dt = req(abi, "dt_needed", list, "abi", errors)
    mg = req(abi, "max_glibc", str, "abi", errors)
    mo = req(abi, "max_openssl", str, "abi", errors)
    if not template:
        if dt is not None and (not dt or not all(isinstance(x, str) and SONAME.match(x) for x in dt)
                               or dt != sorted(set(dt))):
            errors.append("abi.dt_needed: must be a non-empty sorted list of distinct library names")
        match(mg, GLIBC, "abi.max_glibc", errors, template)
        match(mo, OPENSSL, "abi.max_openssl", errors, template)
    facts["abi"] = abi
    fr = doc.get("full_reference")
    if scope == "patch":
        fr = req(doc, "full_reference", dict, "$", errors) or {}
        for k in ("version", "manifest_sha256", "finished_at"):
            req(fr, k, str, "full_reference", errors)
        rs = req(fr, "releases_since", list, "full_reference", errors)
        if not template:
            match(fr.get("version"), SEMVER, "full_reference.version", errors, template)
            match(fr.get("manifest_sha256"), HEX64, "full_reference.manifest_sha256", errors, template)
            match(fr.get("finished_at"), RFC3339Z, "full_reference.finished_at", errors, template)
            if rs is not None:
                if not all(isinstance(x, str) and SEMVER.match(x) for x in rs):
                    errors.append("full_reference.releases_since: must list X.Y.Z versions")
                elif len(rs) > REFERENCE_MAX_RELEASES:
                    errors.append(f"full_reference.releases_since: more than {REFERENCE_MAX_RELEASES} releases since the reference (Tier F required)")
    elif fr is not None and not template:
        errors.append("$.full_reference: only a patch scope names a reference")
    facts["full_reference"] = fr if isinstance(fr, dict) else None
    return req_set


def check_target_level(t, w, label, rep, template, errors, facts):
    """targets[].level (and profile) of a /2 manifest: only Tier R names a
    level; it is at least the matrix level of the label (a compat label may
    carry a full run). Returns "full", "compat" or None (invalid)."""
    if not rep:
        if not template and ("level" in t or "profile" in t):
            errors.append(f"{w}: only a representative-scope manifest names a level or profile")
        return "full"
    level = req(t, "level", str, w, errors)
    if template:
        return level
    want = REPRESENTATIVE_LEVELS.get(label)
    if level not in ("full", "compat"):
        errors.append(f"{w}.level: must be full or compat")
        return None
    if want == "full" and level != "full":
        errors.append(f"{w}.level: {label} is a representative target and needs a full run")
        return None
    if level == "compat":
        pr = req(t, "profile", dict, w, errors) or {}
        name = req(pr, "name", str, f"{w}.profile", errors)
        if name is not None and name != COMPAT_PROFILE_OF.get(label):
            errors.append(f"{w}.profile.name: {label} runs {COMPAT_PROFILE_OF.get(label)}, not {name}")
        cp = facts.get("compat_profile") or {}
        if pr.get("version") != cp.get("version") or pr.get("sha256") != cp.get("sha256"):
            errors.append(f"{w}.profile: version and sha256 must equal compat_profile (one pinned profile file)")
    elif "profile" in t:
        errors.append(f"{w}.profile: a full run names no profile")
    if label:
        facts["levels"][label] = level
    return level


def check_target_env(t, w, label, template, errors, facts):
    """targets[].environment of a /2 manifest: how the target ran (required
    for Tier R and for every log that carries the platform observation; checked
    against that observation in check_platform_bundle)."""
    env = t.get("environment")
    if env is None:
        if facts.get("scope") == "representative" and not template:
            errors.append(f"{w}.environment: missing (Tier R records native or emulated execution and the driver)")
        return
    if not isinstance(env, dict):
        errors.append(f"{w}.environment: expected dict")
        return
    ex = req(env, "execution", str, f"{w}.environment", errors)
    drv = req(env, "driver", str, f"{w}.environment", errors)
    if template:
        return
    if ex not in ("native", "emulated"):
        errors.append(f"{w}.environment.execution: must be native or emulated")
        return
    if drv not in ENV_DRIVERS:
        errors.append(f"{w}.environment.driver: must be one of {', '.join(sorted(ENV_DRIVERS))}")
        return
    if ENV_DRIVERS[drv] not in (None, ex):
        errors.append(f"{w}.environment: driver {drv} is always {ENV_DRIVERS[drv]}, not {ex}")
    if label:
        facts["env"][label] = ex


def check_not_run_targets(doc, v2, required, labels, template, errors, refs, facts):
    """$.not_run_targets and $.owner_exceptions: a required target that did not
    run, listed with its reason, only under an Owner decision in the bundle.
    Returns the set of NOT-RUN labels (empty unless all of it is consistent
    enough to be checked further; a missing target stays an error)."""
    nrt = doc.get("not_run_targets")
    oe = doc.get("owner_exceptions")
    facts["not_run"] = []
    facts["owner_exceptions"] = None
    if template or (nrt is None and oe is None):
        return set()
    if not v2 or facts.get("scope") not in ("full", "representative"):
        errors.append("$.not_run_targets: only a full or representative /2 manifest lists NOT-RUN targets "
                      "(Tier P lists its NOT RUN targets in the release notes)")
        return set()
    if not isinstance(nrt, list) or not nrt:
        errors.append("$.not_run_targets: must be a non-empty list when owner_exceptions is given")
        return set()
    out = []
    for i, e in enumerate(nrt):
        w = f"not_run_targets[{i}]"
        lb = req(e, "label", str, w, errors)
        reason = req(e, "reason", str, w, errors)
        if lb is None or reason is None:
            return set()
        if lb not in required:
            errors.append(f"{w}.label: {lb} is not a required target")
            return set()
        if lb in labels:
            errors.append(f"{w}.label: {lb} has a run in targets (a target is either run or NOT-RUN)")
            return set()
        if not reason.strip() or len(reason) > 300:
            errors.append(f"{w}.reason: must be a non-empty reason of at most 300 characters")
            return set()
        out.append((lb, reason))
    if len({lb for lb, _ in out}) != len(out):
        errors.append("$.not_run_targets: a target is listed twice")
        return set()
    if not isinstance(oe, dict):
        errors.append("$.owner_exceptions: missing (a NOT-RUN required target needs the Owner's written decision)")
        return set()
    p = req(oe, "path", str, "owner_exceptions", errors)
    s = req(oe, "sha256", str, "owner_exceptions", errors)
    match(s, HEX64, "owner_exceptions.sha256", errors, template)
    if p is None or s is None:
        return set()
    check_ref(p, s, "owner_exceptions", errors, refs, exact=OWNER_EXCEPTIONS_PATH)
    facts["not_run"] = sorted(out)
    facts["owner_exceptions"] = oe
    return {lb for lb, _ in out}


def _one(rx, text):
    lines = rx.findall(text)
    return lines[0] if len(lines) == 1 else None


def load_profiles(files, facts, errors):
    """The bundled compatibility profile file of a Tier R manifest: pinned by
    compat_profile, consistent with the matrix. Returns
    {name: (version, sha, not_run_blocks, NOT_RUN ids, run ids)} and the full
    expected check set, or (None, None)."""
    raw = files.get(PROFILES_PATH)
    cp = facts.get("compat_profile") or {}
    if raw is None:
        errors.append(f"{PROFILES_PATH}: missing (Tier R pins the compatibility profiles)")
        return None, None
    sha = hashlib.sha256(raw).hexdigest()
    try:
        doc = json.loads(raw.decode("utf-8"))
        assert isinstance(doc, dict) and doc.get("schema") == PROFILES_SCHEMA
        version, blocks, profs = str(doc["version"]), doc["blocks"], doc["profiles"]
        out, full = {}, None
        for name in sorted(set(COMPAT_PROFILE_OF.values())):
            pr = profs[name]
            skip = list(pr["not_run_blocks"])
            nr = {c for b in skip for c in blocks[b]}
            run = set(pr["run_checks"])
            assert nr and run and not (nr & run)
            assert set(pr["labels"]) == {lb for lb, n in COMPAT_PROFILE_OF.items() if n == name}
            if full is None:
                full = nr | run
            assert full == nr | run
            out[name] = (version, sha, skip, nr, run)
    except (AssertionError, ValueError, KeyError, TypeError, UnicodeDecodeError):
        errors.append(f"{PROFILES_PATH}: invalid (schema, profiles compat-alma/compat-rhel, their labels and check sets)")
        return None, None
    if sha != cp.get("sha256") or version != cp.get("version"):
        errors.append(f"{PROFILES_PATH}: differs from compat_profile (version/sha256)")
        return None, None
    return out, full


def check_platform_bundle(files, facts, errors):
    """Every log: the platform observation (when present, and always in Tier
    R) decides native or emulated; the manifest's environment must say the
    same. Emulated evidence is never accepted as native."""
    rep = facts.get("scope") == "representative"
    # A harness that prints the observation (v1.17.0 on) must have printed it
    # in every log: dropping the line cannot hide an emulated run.
    harness_observes = b"== observe platform arch=" in (files.get("harness/acceptance-target.sh") or b"")
    for label in sorted(facts["counts"]):
        log = files.get(f"logs/{label}.log")
        if log is None:
            continue
        text = log.decode("utf-8", "replace")
        lines = PLATFORM_LINE.findall(text)
        env = facts["env"].get(label)
        if not lines:
            if rep:
                errors.append(f"logs/{label}.log: no platform observation (Tier R needs the execution evidence)")
            elif harness_observes:
                errors.append(f"logs/{label}.log: no platform observation although the bundled harness prints it")
            elif env == "emulated":
                errors.append(f"logs/{label}.log: environment says emulated but the log has no platform observation")
            continue
        m = PLATFORM_FORM.match(lines[0]) if len(lines) == 1 else None
        if not m:
            errors.append(f"logs/{label}.log: not exactly one well-formed platform observation")
            continue
        arch, virt, tcg = m.groups()
        if arch != "x86_64":
            errors.append(f"logs/{label}.log: platform arch {arch} (the released artifact runs on x86_64)")
        if virt == "unknown":
            errors.append(f"logs/{label}.log: virtualization not established (virt=unknown)")
            continue
        emulated = virt == "qemu" or tcg == "yes"
        observed = "emulated" if emulated else "native"
        if env is None:
            errors.append(f"targets[{label}].environment: missing (the log records {observed} execution)")
        elif env != observed:
            errors.append(f"targets[{label}].environment.execution: {env}, but the log shows {observed} execution "
                          f"(virt={virt} cpu_tcg={tcg})")


def check_rep_bundle(files, facts, errors):
    """Tier R per-target evidence: the log is the label's (start line and the
    OS line match the label and the manifest: Rocky evidence never counts for
    AlmaLinux or RHEL), and the check set is the whole expected set (full) or
    exactly the pinned profile's (compat)."""
    profs, expected = load_profiles(files, facts, errors)
    for label in sorted(facts["counts"]):
        log = files.get(f"logs/{label}.log")
        if log is None:
            continue
        text = log.decode("utf-8", "replace")
        w = f"logs/{label}.log"
        starts = re.findall(r"(?m)^== acceptance start \S+ label=(\S+)\s*$", text)
        if starts != [label]:
            errors.append(f"{w}: the start line does not name {label} exactly once")
        osl = _one(OS_LINE, text)
        want_name, want_ver = REQUIRED_TARGETS.get(label, (None, None))
        man_name, man_ver = facts["os"].get(label, (None, None))
        if osl is None:
            errors.append(f"{w}: not exactly one OS line")
        else:
            name, ver, arch = osl
            if name != want_name or not (ver == want_ver or ver.startswith(want_ver + ".")):
                errors.append(f"{w}: the log's OS ({name} {ver}) is not target {label}")
            elif (name, ver) != (man_name, man_ver):
                errors.append(f"{w}: the log's OS ({name} {ver}) differs from the manifest's os_name/os_version")
            if arch != "x86_64":
                errors.append(f"{w}: the log's architecture is {arch}, not x86_64")
        if profs is None:
            continue
        level = facts["levels"].get(label)
        ok = set(re.findall(r"(?m)^== check (\S+) ok$", text))
        na = {c for c, _ in re.findall(r"(?m)^== check (\S+) NOT_APPLICABLE (\S+)$", text)}
        nr = re.findall(r"(?m)^== check (\S+) NOT_RUN (\S+)$", text)
        plines = re.findall(r"(?m)^== acceptance profile.*$", text)
        if level == "full":
            if plines or nr:
                errors.append(f"{w}: a full run has no profile line and no NOT_RUN check")
            elif ok | na != expected:
                errors.append(f"{w}: a full run must run every expected check "
                              f"(missing {len(expected - ok - na)}, unknown {len((ok | na) - expected)})")
        elif level == "compat":
            name = COMPAT_PROFILE_OF[label]
            version, sha, skip, pnr, run = profs[name]
            want = f"== acceptance profile {name} version={version} sha256={sha} not_run_blocks={','.join(skip)}"
            if plines != [want]:
                errors.append(f"{w}: the profile line does not name the pinned {name} (version, sha256, blocks)")
            if any(p != name for _, p in nr) or len(nr) != len({c for c, _ in nr}) or {c for c, _ in nr} != pnr:
                errors.append(f"{w}: the NOT_RUN checks are not exactly {name}'s")
            if len(nr) != facts["counts"][label].get("not_run"):
                errors.append(f"{w}: NOT_RUN lines differ from checks.not_run")
            if ok | na != run:
                errors.append(f"{w}: a compat run must run exactly {name}'s checks")


def check_owner_exceptions_bundle(files, facts, errors):
    """The Owner decision that names every NOT-RUN target: same candidate,
    artifact and scope, the same targets and reasons, the fixed statement."""
    raw = files.get(OWNER_EXCEPTIONS_PATH)
    if raw is None:
        return  # reported as a missing referenced file
    try:
        d = json.loads(raw.decode("utf-8"))
        assert isinstance(d, dict)
    except (AssertionError, ValueError, UnicodeDecodeError):
        errors.append(f"{OWNER_EXCEPTIONS_PATH}: not a JSON object")
        return
    c = d.get("candidate") if isinstance(d.get("candidate"), dict) else {}
    fname, art_sha, _ = facts.get("artifact", (None, None, None))
    want = {
        "schema": (d.get("schema"), OWNER_EXCEPTIONS_SCHEMA),
        "candidate.version": (c.get("version"), facts.get("version")),
        "candidate.source_commit": (c.get("source_commit"), facts.get("commit")),
        "candidate.artifact_sha256": (c.get("artifact_sha256"), art_sha),
        "acceptance_scope": (d.get("acceptance_scope"), facts.get("scope")),
        "decided_by": (d.get("decided_by"), "Owner"),
        "statement": (d.get("statement"), OWNER_EXCEPTIONS_STATEMENT),
    }
    for k, (got, exp) in want.items():
        if got is None or got != exp:
            errors.append(f"{OWNER_EXCEPTIONS_PATH}: {k} does not match this candidate's decision")
    if not isinstance(d.get("decided_at"), str) or not RFC3339Z.match(d["decided_at"]):
        errors.append(f"{OWNER_EXCEPTIONS_PATH}: decided_at must be an RFC 3339 UTC time")
    lst = d.get("not_run_targets")
    got = (sorted((e["label"], e["reason"]) for e in lst
                  if isinstance(e, dict) and isinstance(e.get("label"), str) and isinstance(e.get("reason"), str))
           if isinstance(lst, list) else None)
    if got is None or len(got) != len(lst) or got != facts.get("not_run"):
        errors.append(f"{OWNER_EXCEPTIONS_PATH}: not_run_targets differ from the manifest's (labels and reasons)")


def check_na_list(t, w, label, count, template, errors, facts):
    """targets[].not_applicable_checks of a /2 manifest: one {id, reason} per
    counted not-applicable check, no repeats. Whether each is allowed and
    proven is checked against the bundled table and log (check_na_bundle)."""
    lst = req(t, "not_applicable_checks", list, w, errors)
    if lst is None:
        return False
    seen = []
    ok = True
    for i, e in enumerate(lst):
        ww = f"{w}.not_applicable_checks[{i}]"
        cid = req(e, "id", str, ww, errors)
        reason = req(e, "reason", str, ww, errors)
        if cid is None or reason is None:
            ok = False
            continue
        seen.append((cid, reason))
    if not template:
        if len(seen) != count:
            errors.append(f"{w}.not_applicable_checks: {len(seen)} entries but checks.not_applicable is {count}")
            ok = False
        if len({c for c, _ in seen}) != len(seen):
            errors.append(f"{w}.not_applicable_checks: a check is listed twice")
            ok = False
    if label:
        facts["na"][label] = seen
    return ok


def check_na_bundle(files, facts, errors):
    """/2: every not-applicable check is allowed by the bundled applicability
    table and proven by the bundled log, and every log's end line equals the
    recorded counts (NOT APPLICABLE included)."""
    raw_table = files.get(APPLICABILITY_PATH)
    table = None
    if raw_table is not None:
        try:
            doc = json.loads(raw_table.decode("utf-8"))
            if isinstance(doc, dict) and doc.get("schema") == APPLICABILITY_SCHEMA:
                table = {}
                for e in doc.get("entries") or []:
                    table[(e["check"], e["reason"])] = set(e["targets"])
        except (ValueError, KeyError, TypeError, UnicodeDecodeError):
            table = None
    if table is None:
        errors.append(f"{APPLICABILITY_PATH}: missing or invalid (a /2 bundle carries the applicability table)")
    for label, counts in sorted(facts["counts"].items()):
        log = files.get(f"logs/{label}.log")
        if log is None:
            continue
        text = log.decode("utf-8", "replace")
        ends = re.findall(r"(?m)^== acceptance end \S+ passed=(\d+) failed=(\d+) skipped=(\d+)(?: not_applicable=(\d+))?(?: not_run=(\d+))?\s*$", text)
        if len(ends) != 1:
            errors.append(f"logs/{label}.log: not exactly one end line")
            continue
        p, f, sk, na, nr = (int(x) if x else 0 for x in ends[0])
        if (p, f, sk, na, nr) != (counts["passed"], counts["failed"], counts["skipped"], counts.get("not_applicable", 0),
                                  counts.get("not_run", 0)):
            errors.append(f"logs/{label}.log: end line counts differ from the manifest")
        if facts.get("scope") != "representative" and re.search(r"(?m)^== (acceptance profile|check \S+ NOT_RUN )", text):
            errors.append(f"logs/{label}.log: a profile run (NOT_RUN checks) is accepted only under Tier R")
        log_na = re.findall(r"(?m)^== check (\S+) NOT_APPLICABLE (\S+)$", text)
        if sorted(log_na) != sorted(facts["na"].get(label, [])):
            errors.append(f"logs/{label}.log: NOT_APPLICABLE lines differ from not_applicable_checks")
        for cid, reason in log_na:
            if table is None or label not in table.get((cid, reason), set()):
                errors.append(f"logs/{label}.log: NOT_APPLICABLE {cid} {reason} is not allowed for {label}")
                continue
            if not na_proven(text, reason):
                errors.append(f"logs/{label}.log: NOT_APPLICABLE {cid} {reason} is not proven by the observation line")
            if re.search(rf"(?m)^== check {re.escape(cid)} (ok|FAIL|SKIP)$", text):
                errors.append(f"logs/{label}.log: {cid} is both NOT_APPLICABLE and run")


def check_full_reference(path, doc, facts, errors):
    """A patch manifest's reference: the file's SHA-256 is recorded, it is a
    full /2 GO manifest that passes the schema rules, its version and
    finished_at are recorded, this run starts at most 60 days after it, and
    the ABI is equal. The reference is never trusted for anything else."""
    fr = facts.get("full_reference") or {}
    try:
        with open(path, "rb") as f:
            raw = f.read()
    except OSError as e:
        errors.append(f"--full-reference: cannot read ({e.strerror or type(e).__name__})")
        return
    if hashlib.sha256(raw).hexdigest() != fr.get("manifest_sha256"):
        errors.append("--full-reference: SHA-256 differs from full_reference.manifest_sha256")
        return
    try:
        ref = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        errors.append("--full-reference: not valid JSON")
        return
    if not isinstance(ref, dict) or ref.get("schema") != SCHEMA2 or ref.get("acceptance_scope") not in ("full", "representative"):
        errors.append("--full-reference: not a full-scope sinter-acceptance-manifest/2 (Tier F or Tier R)")
        return
    rerr = []
    check(ref, False, rerr, {})
    if rerr:
        errors.append("--full-reference: the reference manifest is not valid: " + rerr[0])
    if ref.get("verdict") != "GO":
        errors.append("--full-reference: the reference verdict is not GO")
    if (ref.get("candidate") or {}).get("version") != fr.get("version"):
        errors.append("--full-reference: version differs from full_reference.version")
    rfin = (ref.get("run") or {}).get("finished_at")
    if rfin != fr.get("finished_at"):
        errors.append("--full-reference: finished_at differs from full_reference.finished_at")
    start = parse_time((doc.get("run") or {}).get("started_at"))
    end = parse_time(rfin)
    if start is None or end is None or start < end:
        errors.append("--full-reference: this run does not start after the reference finished")
    elif (start - end) > datetime.timedelta(days=REFERENCE_MAX_DAYS):
        errors.append(f"--full-reference: more than {REFERENCE_MAX_DAYS} days after the reference (Tier F required)")
    if ref.get("abi") != facts.get("abi"):
        errors.append("--full-reference: abi differs from the reference (Tier F required)")


def pinned_command(name, version):
    """The pinned command of gate step `name` for candidate `version`."""
    max_version, legacy = LEGACY_ROOT_TEST
    if name == ROOT_TEST_STEP and version and tuple(map(int, version.split("."))) <= max_version:
        return legacy
    return LINUX_GATE_STEPS[name][0]


def check_linux_gate(lv, commit, run_start, template, errors, refs, facts, reuse=None):
    """The candidate's gate record. reuse (v1.18.1 Phase 3): the steps that may be missing because a
    reuse decision covers them (checked by check_gate_reuse); such a run's verdict is PASS-SELECTED."""
    w = "linux_validation"
    for k in ("os_name", "os_version", "rustc", "cargo"):
        req(lv, k, str, w, errors)
    arch = req(lv, "arch", str, w, errors)
    src = req(lv, "source_commit", str, w, errors)
    match(src, HEX40, f"{w}.source_commit", errors, template)
    start = req(lv, "started_at", str, w, errors)
    end = req(lv, "finished_at", str, w, errors)
    match(start, RFC3339Z, f"{w}.started_at", errors, template)
    match(end, RFC3339Z, f"{w}.finished_at", errors, template)
    suites = req(lv, "linux_only_suites", list, w, errors) or []
    steps = req(lv, "steps", list, w, errors) or []
    verdict = req(lv, "verdict", str, w, errors)
    lg = req(lv, "log", dict, w, errors) or {}
    lp = req(lg, "path", str, f"{w}.log", errors)
    ls = req(lg, "sha256", str, f"{w}.log", errors)
    match(ls, HEX64, f"{w}.log.sha256", errors, template)
    seen = {}
    for i, s in enumerate(steps):
        sw = f"{w}.steps[{i}]"
        name = req(s, "name", str, sw, errors)
        cmd = req(s, "command", str, sw, errors)
        result = req(s, "result", str, sw, errors)
        counts = {k: req(s, k, int, sw, errors) for k in ("passed", "failed", "ignored")}
        if template or name is None:
            continue
        if name in seen:
            errors.append(f"{sw}.name: duplicate step {name}")
            continue
        seen[name] = True
        if name not in LINUX_GATE_STEPS:
            errors.append(f"{sw}.name: unknown step {name}")
            continue
        want_cmd, is_test = pinned_command(name, facts.get("version")), LINUX_GATE_STEPS[name][1]
        if cmd != want_cmd:
            errors.append(f"{sw}.command: must be '{want_cmd}'")
        if result != "PASS":
            errors.append(f"{sw}.result: {name} must PASS before acceptance")
        if counts["failed"] not in (None, 0):
            errors.append(f"{sw}.failed: must be 0")
        if is_test and counts["passed"] == 0:
            errors.append(f"{sw}.passed: a test step must run tests")
        if name == ROOT_TEST_STEP:
            facts["root_test_counts"] = counts
    if template:
        return
    missing = [name for name in LINUX_GATE_STEPS if name not in seen]
    for name in missing:
        if reuse is None or name not in reuse:
            errors.append(f"{w}.steps: required step {name} is missing")
    facts["gate_missing"] = missing
    if arch != "x86_64":
        errors.append(f"{w}.arch: must be x86_64 (macOS or other hosts are not a substitute)")
    if src != commit:
        errors.append(f"{w}.source_commit: must equal candidate.source_commit")
    if reuse is not None and missing:
        if verdict != "PASS-SELECTED":
            errors.append(f"{w}.verdict: must be PASS-SELECTED for a gate run that did not execute every step")
    elif verdict != "PASS":
        errors.append(f"{w}.verdict: must be PASS (a failed Linux gate blocks acceptance)")
    ordered(start, end, f"{w}: started_at is after finished_at", errors)
    ordered(end, run_start, f"{w}: must finish before acceptance starts", errors)
    if not suites:
        errors.append(f"{w}.linux_only_suites: must list the Linux-only test suites")
    for i, s in enumerate(suites):
        if not isinstance(s, str) or not re.match(r"^tests/[a-z0-9_]+\.rs$", s):
            errors.append(f"{w}.linux_only_suites[{i}]: must be tests/<name>.rs")
    facts["linux_suites"] = [s for s in suites if isinstance(s, str)]
    facts["commit"] = commit
    check_ref(lp, ls, f"{w}.log", errors, refs, exact=LINUX_GATE_LOG)


def check_reuse_block(lvr, template, errors, refs, facts):
    """Structure of linux_validation_reuse (the decision and the origin gate logs it uses)."""
    w = "linux_validation_reuse"
    if not isinstance(lvr, dict):
        errors.append(f"{w}: must be an object")
        return
    for k in sorted(set(lvr) - {"decision", "origins"}):
        errors.append(f"{w}.{k}: unknown key")
    d = req(lvr, "decision", dict, w, errors) or {}
    dp = req(d, "path", str, f"{w}.decision", errors)
    ds = req(d, "sha256", str, f"{w}.decision", errors)
    match(ds, HEX64, f"{w}.decision.sha256", errors, template)
    origins = req(lvr, "origins", list, w, errors) or []
    if not origins and not template:
        errors.append(f"{w}.origins: must list the origin gate runs")
    seen, out = set(), []
    for i, o in enumerate(origins):
        ow = f"{w}.origins[{i}]"
        if not isinstance(o, dict):
            errors.append(f"{ow}: must be an object")
            continue
        oid = req(o, "id", str, ow, errors)
        lg = req(o, "log", dict, ow, errors) or {}
        lp = req(lg, "path", str, f"{ow}.log", errors)
        ls = req(lg, "sha256", str, f"{ow}.log", errors)
        match(ls, HEX64, f"{ow}.log.sha256", errors, template)
        if template or oid is None:
            continue
        if not REUSE_ORIGIN_ID.match(oid) or oid in seen:
            errors.append(f"{ow}.id: must be unique and match {REUSE_ORIGIN_ID.pattern}")
            continue
        seen.add(oid)
        want = REUSE_ORIGIN.format(oid)
        if lp != want:
            errors.append(f"{ow}.log.path: an origin is a gate execution log at {want} (a reuse record is never an origin)")
            continue
        check_ref(lp, ls, f"{ow}.log", errors, refs, exact=want)
        out.append((oid, lp, ls))
    if template:
        return
    check_ref(dp, ds, f"{w}.decision", errors, refs, exact=REUSE_DECISION)
    if not facts.get("gate_missing"):
        errors.append(f"{w}: the candidate's gate run executed every step; nothing is reused")
    facts["reuse"] = {"decision": (dp, ds), "origins": out}


def load_step_inputs(repo, commit):
    """step_inputs.py and step-inputs.json of the candidate commit (read with git, never the working tree)."""
    tool = rc_file(repo, commit, STEP_INPUTS_TOOL)
    spec = rc_file(repo, commit, STEP_INPUTS_SPEC)
    if tool is None or spec is None:
        raise Invalid(f"linux_validation_reuse: {STEP_INPUTS_TOOL} and {STEP_INPUTS_SPEC} must exist at "
                      "candidate.source_commit")
    with tempfile.TemporaryDirectory(prefix="sinter-step-inputs-") as td:
        p = os.path.join(td, "candidate_step_inputs.py")
        with open(p, "wb") as f:
            f.write(tool)
        spec_m = importlib.util.spec_from_file_location("candidate_step_inputs", p)
        mod = importlib.util.module_from_spec(spec_m)
        spec_m.loader.exec_module(mod)
    return mod, tool, spec


def check_linux_suites_ran(text, facts, errors, where):
    # Each Linux-only suite must have actually executed tests on the gate
    # host. On a non-Linux host cargo still prints "Running tests/x.rs"
    # but the cfg-gated suite reports "0 passed", which is rejected.
    blocks = re.split(r"(?m)^\s*Running ", text)
    for s in facts.get("linux_suites", []):
        ran = False
        for b in blocks[1:]:
            if b.startswith(s + " ") or b.startswith(s + "\n"):
                m = re.search(r"test result: ok\. (\d+) passed; 0 failed", b)
                ran = bool(m and int(m.group(1)) > 0)
                break
        if not ran:
            errors.append(f"{where}: Linux-only suite {s} did not run tests on the gate host")


def check_gate_reuse(args, files, facts, errors):
    """Re-evaluate the reuse decision from the bundle (module comment at REUSE_DECISION)."""
    r = facts.get("reuse")
    commit = facts.get("commit")
    if not r or not (commit and HEX40.match(commit)):
        return
    w = "linux_validation_reuse"
    if args.gate_reuse_sha256 != r["decision"][1]:
        errors.append(f"{w}: the manifest reuses Linux gate results; acknowledge exactly that decision with "
                      "--gate-reuse-sha256 <its sha256>")
    cand, dec_raw = files.get(LINUX_GATE_LOG), files.get(r["decision"][0])
    origins = [(oid, files.get(p), s) for oid, p, s in r["origins"]]
    if cand is None or dec_raw is None or any(b is None for _, b, _ in origins):
        return  # reported as missing from the bundle
    try:
        mod, tool, spec = load_step_inputs(args.repo, commit)
    except Invalid as e:
        errors.append(str(e))
        return
    try:
        fresh = mod.evaluate(args.repo, commit, cand, origins, tool, spec)
    except mod.Refused as e:
        errors.append(f"{w}: the reuse decision cannot be evaluated ({e})")
        return
    try:
        dec = json.loads(dec_raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        errors.append(f"{REUSE_DECISION}: not valid JSON")
        return
    if not isinstance(dec, dict) or dec.get("schema") != mod.DECISION_SCHEMA or dec.get("mode") != "formal":
        errors.append(f"{w}: {REUSE_DECISION} is not a formal {mod.DECISION_SCHEMA} decision "
                      "(a dry run is never a reuse decision)")
        return
    if dec != fresh:
        errors.append(f"{w}: {REUSE_DECISION} differs from the checker's re-evaluation (altered or stale decision)")
    if fresh["verdict"] != "PASS":
        bad = ", ".join(f"{e['name']} {e['status']}" for e in fresh["steps"] if e["status"] not in ("EXECUTED", "REUSED"))
        errors.append(f"{w}: the reuse decision is {fresh['verdict']} ({bad}); a step that is not executed or "
                      "reused is never accepted")
    executed = {e["name"] for e in fresh["steps"] if e["status"] == "EXECUTED"}
    if executed != set(LINUX_GATE_STEPS) - set(facts.get("gate_missing") or []):
        errors.append(f"{w}: the steps of the candidate's gate run differ from linux_validation.steps")
    reused = [e for e in fresh["steps"] if e["status"] == "REUSED"]
    used = {e["origin"] for e in reused}
    by_id = {oid: b for oid, b, _ in origins}
    for oid, p, _ in r["origins"]:
        if oid not in used:
            errors.append(f"{w}.origins: {oid} is not the origin of any reused step")
            continue
        text = by_id[oid].decode("utf-8", "replace")
        if "test result: FAILED" in text:
            errors.append(f"{p}: records a failed test run")
        end = mod.parse_log(by_id[oid])["end"]
        ordered(end[0] if end else None, facts.get("run_start"), f"{p}: must finish before acceptance starts", errors)
    facts["reused_steps"] = [e["name"] for e in reused]
    rt = next(e for e in fresh["steps"] if e["name"] == ROOT_TEST_STEP)
    if rt["status"] == "REUSED":
        raw = by_id[rt["origin"]]
        where = REUSE_ORIGIN.format(rt["origin"])
        try:
            oinv = root_test_inventory(args.repo, rt["origin_commit"])
        except Invalid as e:
            errors.append(str(e))
            oinv = None
        if oinv is not None and facts.get("root_inventory") is not None and oinv != facts["root_inventory"]:
            errors.append(f"{w}: root-test is reused but the root test inventory of the origin commit differs")
        res = mod.parse_log(raw)["steps"][ROOT_TEST_STEP].get("results") or []
        facts["root_test_counts"] = {"passed": sum(x[1] for x in res), "failed": sum(x[2] for x in res),
                                     "ignored": sum(x[3] for x in res)}
        text = raw.decode("utf-8", "replace")
        check_linux_suites_ran(text, facts, errors, where)
        check_root_test_log(text, facts, errors)


def extract_plain_members(tar, dest):
    """Extract the directories and regular files of the tar bytes `tar` into `dest`.

    Every other member (symlink, hardlink, device, FIFO) and every absolute or
    `..` path is skipped. Where tarfile has extraction filters (Python 3.12+,
    and 3.8.17 / 3.9.17 / 3.10.12 / 3.11.4 onwards) each member also goes
    through the "data" filter: the default from Python 3.14, which refuses a
    member that would leave `dest` (raising tarfile.TarError) and does not warn
    the way 3.12 / 3.13 do when no filter is given. Without filters the member
    checks above are the whole protection, as before.
    """
    data_filter = {"filter": "data"} if hasattr(tarfile, "data_filter") else {}
    with tarfile.open(fileobj=io.BytesIO(tar)) as tf:
        for m in tf.getmembers():
            norm = os.path.normpath(m.name)
            if (m.isdir() or m.isreg()) and not os.path.isabs(norm) and not norm.startswith(".."):
                tf.extract(m, dest, **data_filter)


def rc_file(repo, commit, path):
    """The bytes of `path` at `commit`, or None."""
    try:
        return subprocess.run(["git", "-C", repo, "show", f"{commit}:{path}"],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True).stdout
    except (OSError, subprocess.CalledProcessError):
        return None


def exit_note(e):
    """How a helper program failed, for a refusal: never its output, which
    holds local paths."""
    if isinstance(e, subprocess.CalledProcessError):
        if e.returncode < 0:
            return f"ended by signal {-e.returncode}"
        return f"exit status {e.returncode}"
    if isinstance(e, OSError):
        return f"not started, errno {e.errno}"
    return "exit status 0, output not understood"


def root_test_inventory(repo, commit):
    """Test harnesses and Linux-only suites of the root crate at `commit`.

    Returns (labels, linux_suites): labels as cargo prints them after
    "Running" ("unittests src/lib.rs", "tests/engine.rs"). Raises Invalid
    when the inventory cannot be established, so acceptance fails closed.
    """
    where = "linux_validation: root test inventory"
    try:
        tar = subprocess.run(
            ["git", "-C", repo, "archive", "--format=tar", commit],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True,
        ).stdout
    except (OSError, subprocess.CalledProcessError) as e:
        raise Invalid(f"{where}: cannot read commit {commit} from {repo}: git archive: {exit_note(e)} "
                      "(run the checker from a clone that contains the candidate commit)")
    with tempfile.TemporaryDirectory(prefix="sinter-root-inventory-") as tmp:
        try:
            extract_plain_members(tar, tmp)
        except (tarfile.TarError, OSError):
            raise Invalid(f"{where}: cannot extract commit {commit}")
        try:
            meta = json.loads(subprocess.run(
                ["cargo", "metadata", "--no-deps", "--offline", "--format-version", "1",
                 "--manifest-path", os.path.join(tmp, "Cargo.toml")],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True,
            ).stdout)
        except (OSError, subprocess.CalledProcessError, ValueError) as e:
            raise Invalid(f"{where}: cargo metadata failed at commit {commit}: {exit_note(e)}")
        root = os.path.realpath(tmp)
        pkgs = [p for p in meta.get("packages", [])
                if os.path.realpath(os.path.dirname(p.get("manifest_path", ""))) == root]
        if len(pkgs) != 1:
            raise Invalid(f"{where}: expected exactly one root package at commit {commit}")
        labels, linux = set(), set()
        for t in pkgs[0].get("targets", []):
            kinds = set(t.get("kind", []))
            if kinds == {"custom-build"}:
                continue
            rel = os.path.relpath(os.path.realpath(t["src_path"]), root).replace(os.sep, "/")
            if not t.get("test", True):
                raise Invalid(f"{where}: target {rel} sets test = false, which this checker does not handle")
            if kinds <= LIB_KINDS or kinds == {"bin"}:
                labels.add("unittests " + rel)
            elif kinds == {"test"}:
                labels.add(rel)
                with open(t["src_path"], encoding="utf-8", errors="replace") as f:
                    if LINUX_ONLY_ATTR.search(f.read()):
                        linux.add(rel)
            else:
                raise Invalid(f"{where}: target {rel} of kind {sorted(kinds)} is not handled by this checker")
        if not labels:
            raise Invalid(f"{where}: no test harness found at commit {commit}")
        return labels, linux


def check_linux_suite_inventory(facts, errors):
    """linux_only_suites must name exactly the Linux-only suites at the commit."""
    inv = facts.get("root_inventory")
    if inv is None:
        return
    w = "linux_validation.linux_only_suites"
    declared = set()
    for s in facts.get("linux_suites", []):
        if s in declared:
            errors.append(f"{w}: {s} is listed twice")
        declared.add(s)
    for s in sorted(inv[1] - declared):
        errors.append(f"{w}: missing {s}, a Linux-only suite at the candidate commit")
    for s in sorted(declared - inv[1]):
        errors.append(f"{w}: {s} is not a Linux-only suite at the candidate commit")


def check_root_test_log(text, facts, errors):
    """The root-test section of the gate log must show the full root suite."""
    inv = facts.get("root_inventory")
    if inv is None:
        return
    labels, linux = inv
    w = f"{LINUX_GATE_LOG}: root-test"
    starts = re.findall(r"(?m)^== step root-test start ", text)
    ends = re.findall(r"(?m)^== step root-test rc=", text)
    m = re.search(r"(?ms)^== step root-test start [^\n]*\n(.*?)^== step root-test rc=(\d+) end\b", text)
    if len(starts) != 1 or len(ends) != 1 or m is None:
        errors.append(f"{w}: the log must contain exactly one section from "
                      "'== step root-test start' to '== step root-test rc=N end'")
        return
    body, rc = m.group(1), m.group(2)
    first = next((ln for ln in body.splitlines() if ln.strip()), "")
    want = "$ " + pinned_command(ROOT_TEST_STEP, facts.get("version"))
    if first != want:
        errors.append(f"{w}: the section must start with '{want}'")
    if rc != "0":
        errors.append(f"{w}: the step exited with rc={rc}")
    heads = list(re.finditer(r"(?m)^\s+Running (\S+(?: \S+)?) \([^)\n]*\)[ \t]*$", body))
    ran, passed, ignored = {}, 0, 0
    for i, h in enumerate(heads):
        label = h.group(1)
        chunk = body[h.end():heads[i + 1].start() if i + 1 < len(heads) else len(body)]
        res = re.findall(r"(?m)^test result: (ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored", chunk)
        if label in ran:
            errors.append(f"{w}: {label} appears more than once")
            continue
        if len(res) != 1:
            errors.append(f"{w}: {label} must have exactly one test result line")
            continue
        status, p, f, ig = res[0][0], int(res[0][1]), int(res[0][2]), int(res[0][3])
        ran[label] = p
        if status != "ok" or f:
            errors.append(f"{w}: {label} did not pass")
        passed += p
        ignored += ig
    for label in sorted(labels - ran.keys()):
        errors.append(f"{w}: {label} did not run (the full root suite is required)")
    for label in sorted(ran.keys() - labels):
        errors.append(f"{w}: {label} is not a test harness of the candidate commit")
    for s in sorted(linux & ran.keys()):
        if ran[s] == 0:
            errors.append(f"{w}: Linux-only suite {s} ran no tests")
    counts = facts.get("root_test_counts") or {}
    if counts.get("passed") != passed:
        errors.append(f"{w}: recorded passed={counts.get('passed')} but the log shows {passed}")
    if counts.get("ignored") != ignored:
        errors.append(f"{w}: recorded ignored={counts.get('ignored')} but the log shows {ignored}")


# ---------------------------------------------------------------------------
# Bundle loading (directory or archive) — metadata first, nothing extracted
# ---------------------------------------------------------------------------

def load_bundle_dir(root):
    """Return {relpath: bytes} for a bundle directory, rejecting anything but
    plain regular files and directories that stay inside the root."""
    files, errors, total = {}, [], 0
    if os.path.islink(root):
        raise Invalid("--bundle: the bundle directory itself is a symlink")
    if not os.path.isdir(root):
        raise Invalid("--bundle: not a directory")
    real_root = os.path.realpath(root)
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        for name in sorted(dirnames + filenames):
            full = os.path.join(dirpath, name)
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            st = os.lstat(full)
            if stat.S_ISLNK(st.st_mode):
                errors.append(f"bundle:{rel}: symlink not allowed")
                continue
            if stat.S_ISDIR(st.st_mode):
                continue
            if not stat.S_ISREG(st.st_mode):
                errors.append(f"bundle:{rel}: not a regular file (device, FIFO, or socket)")
                continue
            if st.st_nlink > 1:
                errors.append(f"bundle:{rel}: hardlink not allowed")
                continue
            real = os.path.realpath(full)
            if os.path.commonpath([real_root, real]) != real_root:
                errors.append(f"bundle:{rel}: resolves outside the bundle")
                continue
            why = ref_path_error(rel)
            if why:
                errors.append(f"bundle:{rel}: {why}")
                continue
            if st.st_size > MAX_FILE_BYTES:
                errors.append(f"bundle:{rel}: file too large")
                continue
            total += st.st_size
            if total > MAX_TOTAL_BYTES:
                raise Invalid("bundle: total size exceeds the limit")
            with open(full, "rb") as f:
                files[rel] = f.read()
        # Do not descend into symlinked directories (already rejected above).
        dirnames[:] = [d for d in dirnames if not os.path.islink(os.path.join(dirpath, d))]
    return files, errors


def load_bundle_archive(path, stem):
    """Validate every tar member's metadata, then read regular files into
    memory. Nothing is ever written to disk."""
    files, dirs, errors, total, seen = {}, set(), [], 0, {}
    try:
        tf = tarfile.open(path, mode="r:gz")
    except (tarfile.TarError, OSError, EOFError, zlib.error) as e:
        raise Invalid(f"--bundle-archive: not a readable .tar.gz ({type(e).__name__})")
    with tf:
        try:
            members = tf.getmembers()
        except (tarfile.TarError, OSError, EOFError, zlib.error) as e:
            raise Invalid(f"--bundle-archive: corrupt archive ({type(e).__name__})")
        if len(members) > MAX_MEMBERS:
            raise Invalid("--bundle-archive: too many members")
        ok = []
        for m in members:
            name = m.name
            shown = name if PATH_CHARS.match(name or "-") else "<unprintable member name>"
            if name.startswith("/") or re.match(r"^[A-Za-z]:", name) or "\\" in name:
                errors.append(f"archive:{shown}: absolute member path")
                continue
            parts = name.split("/")
            if ".." in parts:
                errors.append(f"archive:{shown}: path traversal member")
                continue
            if m.issym() or m.islnk():
                errors.append(f"archive:{shown}: symlink/hardlink member not allowed")
                continue
            if not (m.isreg() or m.isdir()):
                errors.append(f"archive:{shown}: special file member not allowed (device, FIFO, or other)")
                continue
            if m.mode & (stat.S_ISUID | stat.S_ISGID):
                errors.append(f"archive:{shown}: setuid/setgid member not allowed")
                continue
            if parts[0] != stem:
                errors.append(f"archive:{shown}: outside the top-level directory {stem}/")
                continue
            rel = "/".join(parts[1:])
            if m.isdir():
                if rel:
                    why = ref_path_error(rel)
                    if why:
                        errors.append(f"archive:{shown}: {why}")
                    dirs.add(rel)
                continue
            why = ref_path_error(rel)
            if why:
                errors.append(f"archive:{shown}: {why}")
                continue
            low = rel.lower()
            if low in seen:
                errors.append(f"archive:{shown}: duplicate or conflicting member")
                continue
            seen[low] = rel
            if m.size > MAX_FILE_BYTES:
                errors.append(f"archive:{shown}: member too large")
                continue
            total += m.size
            if total > MAX_TOTAL_BYTES:
                raise Invalid("--bundle-archive: total size exceeds the limit")
            ok.append((rel, m))
        for rel in list(seen.values()):
            prefix = rel.split("/")
            for i in range(1, len(prefix)):
                if "/".join(prefix[:i]).lower() in seen:
                    errors.append(f"archive:{rel}: a parent path is also a file")
        if errors:
            return files, errors
        for rel, m in ok:
            try:
                fh = tf.extractfile(m)
                data = fh.read() if fh else None
            except (tarfile.TarError, OSError, EOFError, zlib.error) as e:
                raise Invalid(f"--bundle-archive: corrupt member ({type(e).__name__})")
            if data is None or len(data) != m.size:
                errors.append(f"archive:{rel}: unreadable member")
                continue
            files[rel] = data
    for d in dirs:
        if d.lower() in seen:
            errors.append(f"archive:{d}: both a directory and a file")
    return files, errors


def check_bundle(files, manifest_raw, refs, facts, errors):
    if not files:
        errors.append("bundle: empty — it must contain the manifest copy and every referenced file")
        return
    lower = {}
    for p in files:
        if p.lower() in lower:
            errors.append(f"bundle:{p}: conflicts with {lower[p.lower()]} (case)")
        lower[p.lower()] = p
    if files.get(MANIFEST_IN_BUNDLE) is None:
        errors.append(f"bundle: {MANIFEST_IN_BUNDLE} is missing")
    elif files[MANIFEST_IN_BUNDLE] != manifest_raw:
        errors.append(f"bundle: {MANIFEST_IN_BUNDLE} is not byte-identical to the manifest (wrong bundle?)")
    dirs = set()
    for p in files:
        parts = p.split("/")
        for i in range(1, len(parts)):
            dirs.add("/".join(parts[:i]))
    for where, p, want in refs.values():
        if p in dirs:
            errors.append(f"{where}: {p} is a directory, not a file")
        elif p not in files:
            errors.append(f"{where}: {p} missing from bundle")
        elif want is not None and hashlib.sha256(files[p]).hexdigest() != want:
            errors.append(f"{where}: {p} sha256 mismatch")
    expected = {MANIFEST_IN_BUNDLE} | {r[1] for r in refs.values()}
    for p in sorted(files):
        if p not in expected:
            errors.append(f"bundle:{p}: not referenced by the manifest (unlisted or hidden file)")
    if facts.get("v2"):
        check_na_bundle(files, facts, errors)
        check_platform_bundle(files, facts, errors)
        if facts.get("scope") == "representative":
            check_rep_bundle(files, facts, errors)
        if facts.get("owner_exceptions"):
            check_owner_exceptions_bundle(files, facts, errors)
    gate = files.get(LINUX_GATE_LOG)
    if gate is not None:
        text = gate.decode("utf-8", "replace")
        if "test result: FAILED" in text:
            errors.append(f"{LINUX_GATE_LOG}: records a failed test run")
        # a reused root-test is checked on its origin's log (check_gate_reuse)
        if ROOT_TEST_STEP not in (facts.get("gate_missing") or []):
            check_linux_suites_ran(text, facts, errors, LINUX_GATE_LOG)
            check_root_test_log(text, facts, errors)


def check_artifact(path, facts, errors):
    fname, sha, size = facts["artifact"]
    version = facts["version"]
    if os.path.basename(path) != fname:
        errors.append("--artifact: file name differs from candidate.artifact.filename")
    st = os.stat(path)
    if st.st_size != size:
        errors.append("--artifact: size differs from candidate.artifact.size_bytes")
    if sha256_file(path) != sha:
        errors.append("--artifact: sha256 differs from candidate.artifact.sha256 (manifest and artifact do not match)")
        return
    exe = f"sinter-v{version}-linux-x86_64/sinter"
    try:
        with tarfile.open(path, mode="r:gz") as tf:
            hits = [m for m in tf.getmembers() if m.name == exe]
            if len(hits) != 1 or not hits[0].isreg():
                errors.append(f"--artifact: must contain exactly one regular file {exe}")
                return
            data = tf.extractfile(hits[0]).read()
    except (tarfile.TarError, OSError, EOFError, zlib.error) as e:
        raise Invalid(f"--artifact: not a readable .tar.gz ({type(e).__name__})")
    if hashlib.sha256(data).hexdigest() != facts["exe_sha"]:
        errors.append("--artifact: executable sha256 differs from candidate.executable_sha256")
        return
    if facts.get("v2"):
        # /2: the recorded abi is measured again from the frozen executable;
        # a declared value alone is never trusted.
        try:
            measured = measure_abi(data)
        except Exception as e:  # noqa: BLE001 - any failure fails closed
            errors.append(f"--artifact: the executable's ABI cannot be measured ({e})")
            return
        if measured != facts.get("abi"):
            errors.append("abi: differs from the ABI measured on the frozen executable "
                          f"(measured {json.dumps(measured, sort_keys=True)})")


def measure_abi(data):
    """DT_NEEDED and highest GLIBC_/OPENSSL_ needs of the executable, with the
    parser of release/tier_assess.py (kept next to this checker)."""
    import importlib.util
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "tier_assess.py")
    spec = importlib.util.spec_from_file_location("sinter_tier_assess", path)
    if spec is None or spec.loader is None:
        raise RuntimeError("release/tier_assess.py is missing next to the checker")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.elf_abi_bytes(data)


def check_sums(path, manifest_raw, archive, facts, errors):
    version = facts["version"]
    want = {
        f"sinter-v{version}-acceptance-manifest.json": hashlib.sha256(manifest_raw).hexdigest(),
        facts["bundle_name"]: sha256_file(archive),
    }
    got = {}
    with open(path, "rb") as f:
        raw = f.read()
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise Invalid("--sums: not UTF-8 text")
    for n, line in enumerate(text.splitlines(), 1):
        m = re.match(r"^([0-9a-f]{64}) [ *]([A-Za-z0-9._-]+)$", line)
        if not m:
            errors.append(f"--sums:{n}: malformed line")
            continue
        if m.group(2) in got:
            errors.append(f"--sums:{n}: duplicate entry")
        got[m.group(2)] = m.group(1)
    if set(got) != set(want):
        errors.append("--sums: must list exactly the manifest and evidence bundle assets")
    for name, h in want.items():
        if name in got and got[name] != h:
            errors.append(f"--sums: {name} checksum mismatch")


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def decode_text(data, where, errors):
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        errors.append(f"{where}: not UTF-8 text")
        return None


def run(args):
    errors = []
    with open(args.manifest, "rb") as f:
        raw = f.read()
    text = decode_text(raw, os.path.basename(args.manifest), errors)
    if text is None:
        return errors
    try:
        doc = json.loads(text)
    except ValueError as e:
        return [f"{os.path.basename(args.manifest)}: not valid JSON ({e})"]
    if not isinstance(doc, dict):
        return ["$: top level must be an object"]
    refs = {}
    facts = check(doc, args.template, errors, refs)
    args.facts = facts
    if args.template:
        return errors
    labels = facts.get("labels", set())
    allowed = facts.get("allowed", set())
    scan(text, os.path.basename(args.manifest), allowed, labels, errors)
    version = facts.get("version")
    if not version:
        return errors + ["candidate.version: required before the bundle can be checked"]
    if facts.get("commit") and HEX40.match(facts["commit"]):
        try:
            facts["root_inventory"] = root_test_inventory(args.repo, facts["commit"])
        except Invalid as e:
            errors.append(str(e))
        check_linux_suite_inventory(facts, errors)

    if args.bundle_archive:
        stem = (facts.get("bundle_name") or "")[: -len(".tar.gz")]
        if os.path.basename(args.bundle_archive) != facts.get("bundle_name"):
            errors.append("--bundle-archive: file name differs from evidence_bundle (wrong bundle?)")
        files, berrs = load_bundle_archive(args.bundle_archive, stem)
    else:
        files, berrs = load_bundle_dir(args.bundle)
    errors.extend(berrs)
    check_bundle(files, raw, refs, facts, errors)
    check_gate_reuse(args, files, facts, errors)
    if args.gate_reuse_sha256 and not facts.get("reuse"):
        errors.append("--gate-reuse-sha256: the manifest reuses no Linux gate results")
    scan("\n".join(sorted(files)), "bundle paths", allowed, labels, errors)
    for p in sorted(files):
        t = decode_text(files[p], p, errors)
        if t is not None:
            scan(t, p, allowed, labels, errors)

    if facts.get("v2") and facts.get("commit") and HEX40.match(facts["commit"]):
        rc_table = rc_file(args.repo, facts["commit"], "release/acceptance-harness/applicability.json")
        if rc_table is None:
            errors.append(f"{APPLICABILITY_PATH}: cannot read release/acceptance-harness/applicability.json at candidate.source_commit")
        elif files.get(APPLICABILITY_PATH) is not None and files[APPLICABILITY_PATH] != rc_table:
            errors.append(f"{APPLICABILITY_PATH}: differs from the table at candidate.source_commit (tampered table?)")

    if facts.get("scope") == "representative" and facts.get("commit") and HEX40.match(facts["commit"]):
        rc_prof = rc_file(args.repo, facts["commit"], "release/acceptance-harness/compat-profiles.json")
        if rc_prof is None:
            errors.append(f"{PROFILES_PATH}: cannot read release/acceptance-harness/compat-profiles.json at candidate.source_commit")
        elif files.get(PROFILES_PATH) is not None and files[PROFILES_PATH] != rc_prof:
            errors.append(f"{PROFILES_PATH}: differs from the profiles at candidate.source_commit (not the pinned profile)")

    oe = facts.get("owner_exceptions")
    if oe:
        if args.owner_exceptions_sha256 != oe.get("sha256"):
            errors.append("owner_exceptions: the manifest records NOT-RUN required targets under an Owner decision; "
                          "acknowledge exactly that decision with --owner-exceptions-sha256 <its sha256>")
    elif args.owner_exceptions_sha256:
        errors.append("--owner-exceptions-sha256: the manifest records no Owner exceptions")

    if facts.get("v2") and facts.get("scope") == "patch":
        if not args.full_reference:
            errors.append("--full-reference: required for a patch-scope manifest")
        else:
            check_full_reference(args.full_reference, doc, facts, errors)
    elif args.full_reference:
        errors.append("--full-reference: only a patch-scope /2 manifest takes a reference")
    check_artifact(args.artifact, facts, errors)
    if args.sums:
        if not args.bundle_archive:
            errors.append("--sums: requires --bundle-archive")
        else:
            check_sums(args.sums, raw, args.bundle_archive, facts, errors)
    return errors


def main(argv):
    ap = argparse.ArgumentParser(
        description="Validate a Sinter acceptance Evidence Manifest and its bundle.",
    )
    ap.add_argument("manifest")
    ap.add_argument("--template", action="store_true", help="check only the template structure")
    ap.add_argument("--bundle", metavar="DIR", help="extracted evidence bundle directory")
    ap.add_argument("--bundle-archive", metavar="TAR_GZ", help="evidence bundle archive (inspected in memory)")
    ap.add_argument("--artifact", metavar="TAR_GZ", help="the release artifact the manifest describes")
    ap.add_argument("--sums", metavar="FILE", help="the acceptance SHA256SUMS asset")
    ap.add_argument("--full-reference", metavar="FILE",
                    help="schema /2 patch scope: the full-scope reference manifest (its SHA-256 must be recorded)")
    ap.add_argument("--owner-exceptions-sha256", metavar="HEX",
                    help="acknowledge the Owner decision recorded in the manifest (owner_exceptions.sha256); "
                         "the verdict is then GO_WITH_OWNER_EXCEPTIONS (exit 3), never GO")
    ap.add_argument("--gate-reuse-sha256", metavar="HEX",
                    help="acknowledge the Linux gate reuse decision recorded in the manifest "
                         "(linux_validation_reuse.decision.sha256; release/local-gate/GATE-REUSE.md)")
    ap.add_argument("--repo", metavar="DIR", default=DEFAULT_REPO,
                    help="Sinter repository containing the candidate commit (default: this checkout)")
    args = ap.parse_args(argv)
    if not args.template:
        if bool(args.bundle) == bool(args.bundle_archive):
            ap.error("exactly one of --bundle or --bundle-archive is required")
        if not args.artifact:
            ap.error("--artifact is required")
    try:
        errors = run(args)
    except Invalid as e:
        errors = [str(e)]
    except OSError as e:
        errors = [f"cannot read input: {e.strerror or type(e).__name__}"]
    except (RecursionError, MemoryError, ValueError) as e:
        errors = [f"input rejected ({type(e).__name__})"]
    for e in errors:
        print(f"FAIL {e}", file=sys.stderr)
    if errors:
        return 1
    if args.template:
        print(f"OK {args.manifest} (template structure)")
        return 0
    facts = getattr(args, "facts", {})
    if facts.get("verdict") == VERDICT_EXCEPTIONS:
        names = ", ".join(lb for lb, _ in facts.get("not_run") or [])
        print(f"OK {args.manifest} (verdict {VERDICT_EXCEPTIONS}; NOT-RUN under the Owner decision: {names})")
        return EXIT_EXCEPTIONS
    if facts.get("reused_steps"):
        print(f"OK {args.manifest} (verdict GO; Linux gate steps reused under the acknowledged decision, "
              f"not run for this candidate: {', '.join(facts['reused_steps'])})")
        return 0
    print(f"OK {args.manifest} (verdict GO)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
