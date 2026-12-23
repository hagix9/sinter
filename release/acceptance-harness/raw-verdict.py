#!/usr/bin/env python3
# ============================================================================
# F1: strict verdict for one target raw acceptance log  --  HARNESS-FIX COPY
#
# PASS requires ALL of:
#   1. acceptance process exit code == 0
#   2. exactly one end marker `== acceptance end ...`
#   3. the end marker reports passed == expected count
#   4. failed == 0
#   5. skipped == 0
#   6. every expected check id appears exactly once as `== check <id> ok`
#   7. no `== check <id> FAIL` / `SKIP` line
#   8. the raw log exists and is non-empty
#   9. the raw log belongs to THIS run (acceptance start >= run start)
# Any anomaly, unparsable input, contradiction, id/clock mismatch => non-PASS.
# A run stopped on a missing target prerequisite (exit 94) => PRECONDITION_MISSING.
#
# NOT APPLICABLE (v1.15.0, DESIGN §47.3): a `== check <id> NOT_APPLICABLE
# <reason>` line is accepted only when the applicability table lists (id,
# reason, label) and the log proves the reason with exactly one fixed
# observation line of that reason's kind (PROOFS below: for NM_NOT_INSTALLED
# `== observe nm-presence nmcli=absent service=<inactive|not-found>`; the
# v1.16.0 reasons of docs/design/v1.16.0-release-and-acceptance.md §2 each have
# their own). Such a check leaves the expected set; it is never counted as
# passed, and the end marker must carry `not_applicable=<n>`.
#
# COMPATIBILITY PROFILE (v1.17.0, acceptance-model.md §2.2/§3): given a
# profile file and name (arguments 7 and 8), the log must name exactly that
# profile once (`== acceptance profile <name> version=<v> sha256=<sha of the
# given file> not_run_blocks=<list>`), the label must be one of the profile's,
# every check of the profile's not_run blocks must print exactly one
# `== check <id> NOT_RUN <name>` line and no other check may, and the end marker
# must carry `not_run=<n>`. NOT_RUN checks leave the expected set and are never
# counted as passed; the verdict of such a run is PASS_PROFILE, never PASS.
# Without a profile, a profile line or a NOT_RUN line is a non-PASS.
#
# Usage: raw-verdict.py <raw.log> <expected-ids.txt> <run_start_iso> <acc_rc>
#                       [<applicability.json> <label> [<profiles.json> <profile>]]
# Prints the verdict token; exit 0 only for PASS or PASS_PROFILE.
# ============================================================================
import hashlib
import json
import os
import re
import sys

VERDICTS_NONPASS_EXIT = 1


def read(path):
    try:
        return open(path, encoding="utf-8", errors="replace").read()
    except OSError:
        return None


# reason -> (every line of the observation's kind, the one fixed form, what that form must show).
# The same rules are in release/check_acceptance_manifest.py (NA_PROOFS); a test keeps them equal.
PROOFS = {
    "NM_NOT_INSTALLED": (
        r"^== observe nm-presence.*$",
        r"^== observe nm-presence nmcli=(present|absent) service=(active|inactive|not-found)$",
        lambda m: m.group(1) == "absent" and m.group(2) in ("inactive", "not-found")),
    # v1.16.0: the PostgreSQL bundle installs PGDG RPMs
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


def load_table(path):
    """(check, reason) -> set of labels, or None when the table is unusable."""
    try:
        doc = json.loads(open(path, encoding="utf-8").read())
    except (OSError, ValueError):
        return None
    if not isinstance(doc, dict) or doc.get("schema") != "sinter-acceptance-applicability/1":
        return None
    out = {}
    for e in doc.get("entries") or []:
        if not isinstance(e, dict):
            return None
        c, r, t = e.get("check"), e.get("reason"), e.get("targets")
        if not (isinstance(c, str) and isinstance(r, str) and isinstance(t, list)
                and r in PROOFS and all(isinstance(x, str) for x in t)):
            return None
        out[(c, r)] = set(t)
    return out


def proven(text, reason):
    """The log proves the reason with exactly one fixed observation line."""
    if reason not in PROOFS:
        return False
    kind, form, shows = PROOFS[reason]
    lines = re.findall(kind, text, re.M)
    if len(lines) != 1:
        return False
    m = re.match(form, lines[0])
    return bool(m) and shows(m)


def load_profile(path, name, label, expected):
    """(sha256, version, not_run blocks, NOT_RUN ids) of a usable profile for the label, or None."""
    try:
        raw = open(path, "rb").read()
        doc = json.loads(raw)
    except (OSError, ValueError):
        return None
    if not isinstance(doc, dict) or doc.get("schema") != "sinter-acceptance-profiles/1":
        return None
    blocks, prof = doc.get("blocks"), (doc.get("profiles") or {}).get(name)
    if not isinstance(blocks, dict) or not isinstance(prof, dict) or not isinstance(doc.get("version"), str):
        return None
    labels, skip, run = prof.get("labels"), prof.get("not_run_blocks"), prof.get("run_checks")
    if not (isinstance(labels, list) and label in labels and isinstance(skip, list) and skip
            and isinstance(run, list) and all(isinstance(b, str) and b in blocks for b in skip)):
        return None
    nr = []
    for b in skip:
        if not isinstance(blocks[b], list) or not blocks[b]:
            return None
        nr += blocks[b]
    if len(nr) != len(set(nr)) or not set(nr) <= set(expected):
        return None
    # the profile's own check list must be exactly the expected set minus its NOT_RUN checks
    if sorted(run) != sorted(set(expected) - set(nr)) or len(run) != len(set(run)):
        return None
    return hashlib.sha256(raw).hexdigest(), doc["version"], skip, set(nr)


def main():
    if len(sys.argv) not in (5, 7, 9):
        print("usage: raw-verdict.py <raw.log> <expected-ids.txt> <run_start_iso> <acc_rc> [<applicability.json> <label> [<profiles.json> <profile>]]", file=sys.stderr)
        return 2
    raw_path, ids_path, run_start, acc_rc = sys.argv[1:5]
    table_path, label = (sys.argv[5], sys.argv[6]) if len(sys.argv) >= 7 else (None, None)
    prof_path, prof_name = (sys.argv[7], sys.argv[8]) if len(sys.argv) == 9 else (None, None)

    if acc_rc == "timeout":
        print("TIMEOUT"); return VERDICTS_NONPASS_EXIT

    text = read(raw_path)
    if not text or not text.strip():
        print("NO_RAW_LOG"); return VERDICTS_NONPASS_EXIT

    # ENVIRONMENT PRECONDITION (v1.22.0, V0 finding H-8): acceptance-target.sh
    # stopped before any check because a documented target prerequisite is
    # missing (exit 94, `== acceptance precondition MISSING ...`). Either sign
    # alone gives the same non-pass verdict; it is an environment failure, never
    # a product FAIL and never a pass.
    if acc_rc == "94" or re.search(r"^== acceptance precondition MISSING", text, re.M):
        print("PRECONDITION_MISSING"); return VERDICTS_NONPASS_EXIT

    ids_text = read(ids_path)
    if not ids_text:
        print("ERROR_EXPECTED_IDS"); return VERDICTS_NONPASS_EXIT
    expected = [l.strip() for l in ids_text.splitlines() if l.strip()]
    expected_set = set(expected)

    # end marker: must exist exactly once
    ends = re.findall(r"^== acceptance end .*$", text, re.M)
    if len(ends) == 0:
        print("MARKER_MISSING"); return VERDICTS_NONPASS_EXIT
    if len(ends) > 1:
        print("MARKER_DUPLICATE"); return VERDICTS_NONPASS_EXIT
    m = re.match(r"^== acceptance end \S+ passed=(\d+) failed=(\d+) skipped=(\d+)(?: not_applicable=(\d+))?(?: not_run=(\d+))?\s*$", ends[0])
    if not m:
        print("MARKER_MALFORMED"); return VERDICTS_NONPASS_EXIT
    passed, failed, skipped = int(m.group(1)), int(m.group(2)), int(m.group(3))
    na_count = int(m.group(4)) if m.group(4) is not None else None
    nr_count = int(m.group(5)) if m.group(5) is not None else None

    # freshness / run correspondence (item 9)
    starts = re.findall(r"^== acceptance start (\S+)", text, re.M)
    if len(starts) != 1:
        print("START_MARKER_BAD"); return VERDICTS_NONPASS_EXIT
    raw_start = starts[0]
    if run_start and raw_start < run_start:
        print("STALE_RAW_LOG"); return VERDICTS_NONPASS_EXIT

    ok_ids = re.findall(r"^== check (\S+) ok$", text, re.M)
    fail_ids = re.findall(r"^== check (\S+) FAIL$", text, re.M)
    skip_ids = re.findall(r"^== check (\S+) SKIP$", text, re.M)
    na = re.findall(r"^== check (\S+) NOT_APPLICABLE (\S+)$", text, re.M)
    nr = re.findall(r"^== check (\S+) NOT_RUN (\S+)$", text, re.M) if prof_path else []
    other = [l for l in re.findall(r"^== check .*$", text, re.M)
             if not re.match(r"^== check \S+ (ok|FAIL|SKIP|NOT_APPLICABLE \S+)$", l)
             and not (prof_path and re.match(r"^== check \S+ NOT_RUN \S+$", l))]
    if other:
        print("CHECK_LINE_MALFORMED"); return VERDICTS_NONPASS_EXIT

    # COMPATIBILITY PROFILE: the NOT_RUN set is exactly the profile's, for this label.
    plines = re.findall(r"^== acceptance profile.*$", text, re.M)
    nr_ids = [i for i, _ in nr]
    if not prof_path:
        if plines or nr_count is not None:
            print("PROFILE_UNEXPECTED"); return VERDICTS_NONPASS_EXIT
    else:
        prof = load_profile(prof_path, prof_name, label, expected)
        if prof is None:
            print("PROFILE_INVALID"); return VERDICTS_NONPASS_EXIT
        psha, pver, pskip, pnr = prof
        want = "== acceptance profile %s version=%s sha256=%s not_run_blocks=%s" % (prof_name, pver, psha, ",".join(pskip))
        if plines != [want]:
            print("PROFILE_LINE_MISMATCH"); return VERDICTS_NONPASS_EXIT
        if any(p != prof_name for _, p in nr):
            print("NOT_RUN_WRONG_PROFILE"); return VERDICTS_NONPASS_EXIT
        if len(nr_ids) != len(set(nr_ids)) or set(nr_ids) & (set(ok_ids) | set(fail_ids) | set(skip_ids) | {i for i, _ in na}):
            print("CHECK_DUPLICATE"); return VERDICTS_NONPASS_EXIT
        if set(nr_ids) != pnr:
            print("NOT_RUN_SET_MISMATCH missing=%s extra=%s" % (sorted(pnr - set(nr_ids)), sorted(set(nr_ids) - pnr)))
            return VERDICTS_NONPASS_EXIT
        if nr_count != len(nr_ids):
            print("NOT_RUN_COUNT_MISMATCH"); return VERDICTS_NONPASS_EXIT
        expected = [e for e in expected if e not in pnr]
        expected_set = set(expected)

    # NOT APPLICABLE: listed in the table for this label and proven in the log.
    na_ids = [i for i, _ in na]
    if na:
        table = load_table(table_path) if table_path else None
        if table is None:
            print("NOT_APPLICABLE_WITHOUT_TABLE"); return VERDICTS_NONPASS_EXIT
        for cid, reason in na:
            if label not in table.get((cid, reason), set()):
                print("NOT_APPLICABLE_NOT_ALLOWED %s %s" % (cid, reason)); return VERDICTS_NONPASS_EXIT
            if not proven(text, reason):
                print("NOT_APPLICABLE_NOT_PROVEN %s %s" % (cid, reason)); return VERDICTS_NONPASS_EXIT
            if cid not in expected_set:
                print("NOT_APPLICABLE_UNKNOWN_CHECK %s" % cid); return VERDICTS_NONPASS_EXIT
        if len(na_ids) != len(set(na_ids)) or set(na_ids) & (set(ok_ids) | set(fail_ids) | set(skip_ids)):
            print("CHECK_DUPLICATE"); return VERDICTS_NONPASS_EXIT
    if (na_count or 0) != len(na):
        print("NOT_APPLICABLE_COUNT_MISMATCH"); return VERDICTS_NONPASS_EXIT
    expected = [e for e in expected if e not in set(na_ids)]
    expected_set = set(expected)

    if acc_rc != "0":
        print("FAIL"); return VERDICTS_NONPASS_EXIT
    if fail_ids or skip_ids:
        print("FAIL"); return VERDICTS_NONPASS_EXIT
    if failed != 0 or skipped != 0:
        print("COUNTS_NONZERO"); return VERDICTS_NONPASS_EXIT

    # duplicate ok ids
    if len(ok_ids) != len(set(ok_ids)):
        print("CHECK_DUPLICATE"); return VERDICTS_NONPASS_EXIT
    if set(ok_ids) != expected_set:
        missing = sorted(expected_set - set(ok_ids))
        extra = sorted(set(ok_ids) - expected_set)
        print("CHECK_SET_MISMATCH missing=%s extra=%s" % (missing, extra))
        return VERDICTS_NONPASS_EXIT
    if passed != len(expected) or len(ok_ids) != len(expected):
        print("CHECK_COUNT_MISMATCH passed=%d ok=%d expected=%d" % (passed, len(ok_ids), len(expected)))
        return VERDICTS_NONPASS_EXIT

    print("PASS_PROFILE" if prof_path else "PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
