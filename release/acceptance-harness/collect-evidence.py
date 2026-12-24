#!/usr/bin/env python3
# ============================================================================
# Sinter release acceptance — evidence collector / GO gate (RELEASE.md
# steps 7-9). The RC commit and artifact SHA-256 come from SINTER_RC_COMMIT
# and SINTER_EXP_ART (required). GO requires all eight release target labels
# (SINTER_ACCEPTANCE_SCOPE=full, the default), or the approved Tier F list in
# SINTER_P5_TARGETS (from v1.23.0; at least FULL_REQUIRED); a Tier P patch release
# (SINTER_ACCEPTANCE_SCOPE=patch) requires exactly the approved SINTER_P5_TARGETS,
# which must include ubuntu2404, rocky9 and one newer generation.
#
# F2: never trust run.json's own "PASS" string. Re-derive the truth from the
#     evidence bytes:
#       * raw.log present; SHA-256 recomputed == recorded
#       * raw.log re-verified with the same strict rule as the driver
#         (single end marker, expected check set, failed=0, skipped=0,
#          passed==expected, label match, fresh start)
#       * label is a known target; run_id not duplicated
#       * meta.rc_commit / meta.artifact_sha256 match the RC under test
#       * raw log OBSERVED_ARTIFACT_SHA (when present) matches the artifact
#       * executed-script copies exist and their SHA-256 matches SHA256SUMS
#       * all 8 labels present; ANY non-PASS run anywhere => NO-GO
#     missing / contradiction / tamper / duplicate / unknown => NO-GO.
#
# v1.17.0: a compatibility-profile run (run.json "profile", verdict
# PASS_PROFILE; acceptance-model.md §2.2) is re-verified against the recorded
# profile copy. Under Tier F and Tier P it is never accepted (NO-GO). Under
# Tier R (SINTER_ACCEPTANCE_SCOPE=representative, RELEASE.md §Acceptance tier)
# it is accepted for an AlmaLinux or RHEL label only: the profile is the
# label's (compat-alma / compat-rhel), its recorded copy is byte-identical to
# this collector's pinned compat-profiles.json, and every integrity rule of a
# PASS run holds; Rocky Linux and Ubuntu need a full PASS. Image provenance of
# a local VM run is the base image name and its SHA-256 (source_image_sha256)
# instead of a cloud image id.
#
# Execution: the raw log's `== observe platform arch= virt= cpu_tcg=` line
# decides native or emulated (virt=qemu or a TCG CPU = emulated); it is listed
# per label, must agree with run.json "execution" when that is recorded, and is
# required under Tier R. Emulated is never shown as native.
#
# Owner exceptions (--owner-exceptions FILE, Tier F or R): a required label
# that did not run is never a pass. Only a sinter-acceptance-owner-exceptions/1
# decision for this RC, artifact and scope that names the label (with the fixed
# statement) removes it from the required set; the decision's SHA-256 enters
# the evidence digest, and the verdicts are PENDING_OWNER_APPROVAL_WITH_EXCEPTIONS
# and GO_WITH_OWNER_EXCEPTIONS, never PENDING_OWNER_APPROVAL or GO.
#
# Owner approval: a bare self-declaration is not trusted. The approval must
# bind owner + RC + artifact + the EXACT evidence set (evidence_digest) + time,
# and be HMAC-signed with a key the Owner holds out of band. Without a valid
# signature and current digest the verdict is PENDING_OWNER_APPROVAL.
#
# Usage:
#   collect-evidence.py <out-dir> [--approval-key FILE] [--owner-approval FILE]
#                            [--expected-ids FILE] [--owner-exceptions FILE] [--write-verdict]
# ============================================================================
import glob
import hashlib
import hmac
import json
import os
import re
import subprocess
import sys
import time
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_LABELS = ["ubuntu2404", "ubuntu2604", "rocky9", "rocky10",
                  "rhel9", "rhel10", "alma9", "alma10"]
SKEW_SECONDS = 300

def required_env():
    """RC commit and artifact SHA-256 of the release under test, from the
    environment only (no defaults: a missing or malformed value stops)."""
    rc = os.environ.get("SINTER_RC_COMMIT", "")
    art = os.environ.get("SINTER_EXP_ART", "")
    if not re.fullmatch(r"[0-9a-f]{40}", rc) or not re.fullmatch(r"[0-9a-f]{64}", art):
        sys.stderr.write("SINTER_RC_COMMIT (40 hex) and SINTER_EXP_ART (64 hex) are required\n")
        sys.exit(64)
    return rc, art, scope_labels(os.environ.get("SINTER_ACCEPTANCE_SCOPE", "full"),
                                 os.environ.get("SINTER_P5_TARGETS", ""))


NEWER = ["ubuntu2604", "rocky10", "rhel10", "alma10"]
# Tier F from v1.23.0: the standard required targets (as in check_acceptance_manifest.py)
FULL_REQUIRED = ["ubuntu2404", "ubuntu2604", "rocky9", "rocky10"]
# Tier R: the minimum level per label and the profile of each compat label
# (the same matrix as check_acceptance_manifest.py REPRESENTATIVE_LEVELS).
COMPAT_PROFILE_OF = {"alma9": "compat-alma", "alma10": "compat-alma", "rhel9": "compat-rhel", "rhel10": "compat-rhel"}
OWNER_EXCEPTIONS_SCHEMA = "sinter-acceptance-owner-exceptions/1"
# check_acceptance_manifest.py refuses a not_run_targets reason longer than this.
OWNER_EXCEPTION_REASON_MAX = 300
OWNER_EXCEPTIONS_STATEMENT = (
    "The listed required targets were not run for this candidate. They are recorded NOT-RUN, never PASS, "
    "and I accept the publication of this candidate without them.")
PLATFORM_RE = re.compile(r"^== observe platform arch=([a-z0-9_]+) virt=([a-z0-9-]+) cpu_tcg=(yes|no)$", re.M)


def execution_of(text):
    """native / emulated from the raw log's platform observation, or None
    when it is missing, repeated, malformed or undecidable (virt=unknown)."""
    lines = re.findall(r"^== observe platform.*$", text, re.M)
    if len(lines) != 1:
        return None
    m = PLATFORM_RE.match(lines[0])
    if not m or m.group(2) == "unknown":
        return None
    return "emulated" if (m.group(2) == "qemu" or m.group(3) == "yes") else "native"


def load_owner_exceptions(path, rc, art, scope, labels):
    """(sha256, {label: reason}) of a valid decision, or (None, problem)."""
    try:
        raw = open(path, "rb").read()
        d = json.loads(raw.decode("utf-8"))
        assert isinstance(d, dict)
    except (OSError, ValueError, AssertionError, UnicodeDecodeError):
        return None, "owner exceptions: unreadable or not a JSON object"
    c = d.get("candidate") if isinstance(d.get("candidate"), dict) else {}
    if d.get("schema") != OWNER_EXCEPTIONS_SCHEMA:
        return None, "owner exceptions: schema is not %s" % OWNER_EXCEPTIONS_SCHEMA
    if c.get("source_commit") != rc or c.get("artifact_sha256") != art:
        return None, "owner exceptions: decision is for another RC or artifact"
    if scope not in ("full", "representative") or d.get("acceptance_scope") != scope:
        return None, "owner exceptions: only for the approved full or representative scope"
    if d.get("decided_by") != "Owner" or d.get("statement") != OWNER_EXCEPTIONS_STATEMENT:
        return None, "owner exceptions: not the Owner's decision with the fixed statement"
    if not isinstance(d.get("decided_at"), str) or utc_epoch(d["decided_at"]) is None:
        return None, "owner exceptions: decided_at is not a UTC time"
    lst = d.get("not_run_targets")
    out = {}
    if not isinstance(lst, list) or not lst:
        return None, "owner exceptions: not_run_targets must be a non-empty list"
    for e in lst:
        lb = e.get("label") if isinstance(e, dict) else None
        reason = e.get("reason") if isinstance(e, dict) else None
        if lb not in labels or lb in out or not isinstance(reason, str) or not reason.strip():
            return None, "owner exceptions: each entry names a distinct required label with a reason"
        # The same limit as check_acceptance_manifest.py (len() of the str,
        # Unicode code points): a longer reason would pass here and only be
        # refused at the manifest check, so it stops here (fail closed).
        if len(reason) > OWNER_EXCEPTION_REASON_MAX:
            return None, ("owner exceptions: the reason for %s is %d characters; at most %d are allowed"
                          % (lb, len(reason), OWNER_EXCEPTION_REASON_MAX))
        out[lb] = reason
    return hashlib.sha256(raw).hexdigest(), out


def scope_labels(scope, targets):
    """The labels the GO gate requires (v1.15.0, Tier F/P). Full (the default)
    is all eight labels unless the approved list is given; from v1.23.0 (Owner
    ruling 2026-12-25) that list holds at least FULL_REQUIRED. Patch (Tier P, approved at step 2) is
    the approved list: a subset of the eight with ubuntu2404, rocky9 and at
    least one newer generation (ubuntu2604, rocky10, rhel10, alma10).
    Anything else stops (exit 64): the matrix is never narrowed silently."""
    given = [t for t in targets.split(",")] if targets else []
    def stop(msg):
        sys.stderr.write("acceptance scope: %s\n" % msg)
        sys.exit(64)
    if any(t not in DEFAULT_LABELS for t in given):
        stop("unknown target label in SINTER_P5_TARGETS")
    if len(given) != len(set(given)):
        stop("a target label is repeated in SINTER_P5_TARGETS")
    if scope == "full":
        if given and not set(FULL_REQUIRED) <= set(given):
            stop("full scope needs at least " + ", ".join(FULL_REQUIRED))
        return [t for t in DEFAULT_LABELS if t in given] if given else list(DEFAULT_LABELS)
    if scope == "representative":
        if given and set(given) != set(DEFAULT_LABELS):
            stop("representative scope needs exactly the eight targets (at their Tier R levels)")
        return list(DEFAULT_LABELS)
    if scope == "patch":
        if not given:
            stop("patch scope needs SINTER_P5_TARGETS")
        if set(given) == set(DEFAULT_LABELS):
            stop("patch scope never names all eight targets (that is full scope)")
        if "ubuntu2404" not in given or "rocky9" not in given or not any(t in given for t in NEWER):
            stop("patch scope needs ubuntu2404, rocky9 and one of ubuntu2604, rocky10, rhel10, alma10")
        return [t for t in DEFAULT_LABELS if t in given]
    stop("SINTER_ACCEPTANCE_SCOPE must be full, representative or patch")


CANON_FIELDS = ["decision", "owner", "rc_commit", "artifact_sha256", "evidence_digest", "approved_at"]


def utc_epoch(iso):
    """Parse an ISO-8601 ...Z timestamp as UTC, independent of the host TZ.
    Returns None for anything unparsable (callers fail closed)."""
    if not iso:
        return None
    s = iso.strip()
    try:
        dt = datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return None
    return int(dt.timestamp())


def raw_start_of(text):
    m = re.search(r"^== acceptance start (\S+)", text, re.M)
    return m.group(1) if m else None


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for b in iter(lambda: fh.read(65536), b""):
            h.update(b)
    return h.hexdigest()


def parse_kv(path):
    out = {}
    for line in open(path, encoding="utf-8").read().splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            out[k.strip()] = v.strip()
    return out


def canonical(fields):
    return "\n".join("%s=%s" % (k, fields.get(k, "")) for k in CANON_FIELDS)


def evidence_digest(accepted, exceptions_sha=None):
    """Deterministic digest over the accepted run set (sorted by label) and,
    only when given, the Owner exceptions decision (unchanged otherwise)."""
    lines = []
    for label in sorted(accepted):
        r = accepted[label]
        lines.append("%s\t%s\t%s\t%s" % (label, r.get("run_id", ""), r.get("verdict", ""), r.get("raw_log_sha256", "")))
    if exceptions_sha:
        lines.append("owner-exceptions\t%s" % exceptions_sha)
    return hashlib.sha256(("\n".join(lines) + "\n").encode()).hexdigest()


def verify_raw(run_dir, label, expected_ids, run_start, profile=None):
    """Call the shared strict verifier; returns (verdict_token, detail)."""
    raw = os.path.join(run_dir, "raw.log")
    if not os.path.exists(raw) or os.path.getsize(raw) == 0:
        return "NO_RAW_LOG", ""
    # The applicability table the run executed (its recorded copy, verified by
    # check_scripts); without it a NOT_APPLICABLE line fails the verdict.
    table = os.path.join(run_dir, "scripts", "applicability.json")
    extra = [os.path.join(run_dir, "scripts", "compat-profiles.json"), profile] if profile else []
    try:
        p = subprocess.run([sys.executable, os.path.join(HERE, "raw-verdict.py"),
                            raw, expected_ids, run_start or "", "0", table, label] + extra,
                           capture_output=True, text=True)
    except OSError as e:
        return "VERIFIER_ERROR", str(e)
    return p.stdout.strip(), p.stderr.strip()


def check_scripts(run_dir):
    d = os.path.join(run_dir, "scripts")
    sums = os.path.join(d, "SHA256SUMS")
    if not os.path.exists(sums):
        return ["scripts/SHA256SUMS missing"]
    problems = []
    have = set()
    for line in open(sums, encoding="utf-8"):
        m = re.match(r"^([0-9a-f]{64})\s+\*?(.+)$", line.strip())
        if not m:
            continue
        digest, name = m.group(1), os.path.basename(m.group(2))
        p = os.path.join(d, name)
        if not os.path.exists(p):
            problems.append("script %s listed but missing" % name); continue
        if sha256_file(p) != digest:
            problems.append("script %s sha mismatch" % name)
        have.add(name)
    if "acceptance-target.sh" not in have:
        problems.append("acceptance-target.sh not preserved")
    return problems


def main():
    args = sys.argv[1:]
    out = None
    approval_key = None
    approval = None
    expected_ids = os.path.join(HERE, "expected-check-ids.txt")
    write_verdict = False
    exceptions_file = None
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--approval-key":
            approval_key = args[i + 1]; i += 2
        elif a == "--owner-approval":
            approval = args[i + 1]; i += 2
        elif a == "--expected-ids":
            expected_ids = args[i + 1]; i += 2
        elif a == "--owner-exceptions":
            exceptions_file = args[i + 1]; i += 2
        elif a == "--write-verdict":
            write_verdict = True; i += 1
        else:
            out = a; i += 1
    if not out:
        print("usage: collect-evidence.py <out-dir> [--approval-key FILE] [--owner-approval FILE]", file=sys.stderr)
        return 2
    global RC_COMMIT, EXP_ART, LABELS, SCOPE
    RC_COMMIT, EXP_ART, LABELS = required_env()
    SCOPE = os.environ.get("SINTER_ACCEPTANCE_SCOPE", "full")
    exceptions, exceptions_sha, exc_problem = {}, None, None
    if exceptions_file:
        exceptions_sha, got = load_owner_exceptions(exceptions_file, RC_COMMIT, EXP_ART, SCOPE, LABELS)
        if exceptions_sha is None:
            exc_problem = got
        else:
            exceptions = got

    runs = []
    seen_ids = set()
    for path in sorted(glob.glob(os.path.join(out, "runs", "*", "run.json"))):
        try:
            meta = json.load(open(path))
        except Exception as e:
            meta = {"run_id": os.path.basename(os.path.dirname(path)), "verdict": "UNREADABLE", "error": str(e)}
        meta["_dir"] = os.path.dirname(path)
        dup = meta.get("run_id") in seen_ids
        seen_ids.add(meta.get("run_id"))
        meta["_dup_id"] = dup
        runs.append(meta)

    lines = ["# Sinter %s acceptance — collected runs" % os.environ.get("SINTER_EXP_VER", "(version unset)"), ""]
    lines.append("label\trun_id\tverdict\tfile_verdict\tsha_ok\tscripts_ok\tacceptance_end")
    problems = []
    accepted = {}

    pinned_profiles = os.path.join(HERE, "compat-profiles.json")
    pinned_sha = sha256_file(pinned_profiles) if os.path.exists(pinned_profiles) else None
    executions = {}
    for r in runs:
        lb = r.get("label", "?")
        rd = r.get("_dir", "")
        file_verdict = "-"
        sha_ok = "-"
        scripts_ok = "-"
        if r["verdict"] in ("PASS", "PASS_PROFILE"):
            prof = str(r.get("profile", "")) if r["verdict"] == "PASS_PROFILE" else None
            mine = []
            if prof is not None:
                pcopy = os.path.join(rd, "scripts", "compat-profiles.json")
                if SCOPE != "representative":
                    mine.append("%s: compatibility profile run %s (%s): not accepted under %s scope (only Tier R accepts PASS_PROFILE)"
                                % (lb, r.get("run_id"), prof or "?", SCOPE))
                elif lb not in COMPAT_PROFILE_OF:
                    mine.append("%s: a representative target needs a full PASS, not a compatibility profile run" % lb)
                elif prof != COMPAT_PROFILE_OF[lb]:
                    mine.append("%s: profile %s is not the label's %s" % (lb, prof or "?", COMPAT_PROFILE_OF[lb]))
                if not prof or not os.path.exists(pcopy) or sha256_file(pcopy) != r.get("profile_sha256"):
                    mine.append("%s: recorded profile copy missing or differs from run.json profile_sha256" % lb)
                    prof_ok = False
                else:
                    prof_ok = True
                if prof_ok and sha256_file(pcopy) != pinned_sha:
                    mine.append("%s: profile copy is not this collector's pinned compat-profiles.json" % lb)
            # F2: re-derive from bytes
            raw = os.path.join(rd, "raw.log")
            if os.path.exists(raw):
                rec = r.get("raw_log_sha256", "")
                sha_ok = "yes" if (rec and sha256_file(raw) == rec) else "NO"
                if sha_ok == "NO":
                    mine.append("%s: raw.log sha mismatch (tampered or not recorded)" % lb)
                if prof is not None and not prof_ok:
                    fv = "PROFILE_COPY_MISMATCH"
                else:
                    fv, _ = verify_raw(rd, lb, expected_ids, r.get("started_at"), prof)
                file_verdict = fv
                if fv != r["verdict"]:
                    mine.append("%s: raw re-verification = %s" % (lb, fv))
                # label correspondence inside the raw log
                try:
                    head = open(raw, encoding="utf-8", errors="replace").read()
                    if ("label=%s" % lb) not in head:
                        mine.append("%s: raw.log label does not match" % lb)
                    m = re.search(r"OBSERVED_ARTIFACT_SHA=(\S+)", head)
                    if m and m.group(1) != EXP_ART:
                        mine.append("%s: raw artifact sha %s != expected" % (lb, m.group(1)))
                    # A3/B2: RUN_ID <-> raw.log correspondence.
                    rid = r.get("run_id", "")
                    if not re.match(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$", rid or ""):
                        mine.append("%s: run_id is not of a valid form" % lb)
                    rwp = r.get("remote_raw_path", "")
                    if not rwp or rid not in rwp:
                        mine.append("%s: remote_raw_path does not bind the run_id" % lb)
                    # B2: the fetched bytes must equal the server-side hash
                    rmsha = r.get("remote_raw_sha256", "")
                    if not rmsha:
                        mine.append("%s: no server-side raw log sha recorded" % lb)
                    elif sha256_file(raw) != rmsha:
                        mine.append("%s: raw log differs from the recorded server-side sha" % lb)
                    # The boot image must have been recorded for this run (cloud image id, or the
                    # local base image's SHA-256 for a local VM run).
                    if not r.get("source_image") or not (re.fullmatch(r"[0-9]+", str(r.get("source_image_id", "")))
                                                         or re.fullmatch(r"[0-9a-f]{64}", str(r.get("source_image_sha256", "")))):
                        mine.append("%s: boot image provenance not recorded" % lb)
                    # A3: raw start must fall inside this run's [started_at, finished_at]
                    rs = utc_epoch(raw_start_of(head))
                    se = utc_epoch(r.get("started_at", ""))
                    fe = utc_epoch(r.get("finished_at", ""))
                    if rs is None:
                        mine.append("%s: raw start unparsable" % lb)
                    else:
                        if se is not None and rs + SKEW_SECONDS < se:
                            mine.append("%s: raw start precedes run start" % lb)
                        if fe is not None and rs - SKEW_SECONDS > fe:
                            mine.append("%s: raw start after run finish (foreign run?)" % lb)
                    # Execution mode from the guest's own observation.
                    ex = execution_of(head)
                    executions[lb] = ex or "not-recorded"
                    if r.get("execution") and r.get("execution") != ex:
                        mine.append("%s: run.json execution %s differs from the log's platform observation (%s)"
                                    % (lb, r.get("execution"), ex or "none"))
                    tcopy = os.path.join(rd, "scripts", "acceptance-target.sh")
                    try:
                        observes = "== observe platform arch=" in open(tcopy, encoding="utf-8", errors="replace").read()
                    except OSError:
                        observes = False
                    if ex is None and (SCOPE == "representative" or observes):
                        mine.append("%s: no decidable platform observation in the raw log (native/emulated must be recorded)" % lb)
                except OSError:
                    mine.append("%s: cannot read raw.log" % lb)
            else:
                file_verdict = "NO_RAW_LOG"
                mine.append("%s: %s but raw.log missing" % (lb, r["verdict"]))
            sp = check_scripts(rd)
            scripts_ok = "yes" if not sp else "NO"
            for x in sp:
                mine.append("%s: %s" % (lb, x))
            if r.get("rc_commit") != RC_COMMIT:
                mine.append("%s: rc_commit mismatch" % lb)
            if r.get("artifact_sha256") != EXP_ART:
                mine.append("%s: artifact sha mismatch" % lb)
            if lb in accepted:
                mine.append("%s: duplicate PASS run" % lb)
            elif not (prof is not None and SCOPE != "representative"):
                accepted[lb] = r
            problems.extend(mine)
        else:
            problems.append("%s: run %s verdict=%s" % (lb, r.get("run_id"), r.get("verdict")))
        if lb not in LABELS:
            problems.append("%s: unknown target label" % lb)
        if lb in exceptions:
            problems.append("%s: has a run but is listed in the Owner exceptions (a target is either run or NOT-RUN)" % lb)
        if r.get("_dup_id"):
            problems.append("%s: duplicate run_id %s" % (lb, r.get("run_id")))
        lines.append("\t".join(str(r.get(k, "")) for k in ("label", "run_id", "verdict")) +
                     "\t" + file_verdict + "\t" + sha_ok + "\t" + scripts_ok + "\t" + str(r.get("acceptance_end", "")))

    for lb in LABELS:
        if lb not in accepted and lb not in exceptions:
            problems.append("%s: no accepted PASS evidence" % lb)

    # ---- Owner approval authenticity --------------------------------------
    approval_state = "no owner-approval file"
    approved = False
    if approval and os.path.exists(approval):
        af = parse_kv(approval)
        dig = evidence_digest(accepted, exceptions_sha)
        if af.get("decision") != "GO":
            approval_state = "approval decision is not GO"
        elif af.get("rc_commit") != RC_COMMIT:
            approval_state = "approval rc_commit does not match RC"
        elif af.get("artifact_sha256") != EXP_ART:
            approval_state = "approval artifact does not match frozen artifact"
        elif af.get("evidence_digest") != dig:
            approval_state = "approval evidence_digest does not match current evidence (stale or wrong evidence set)"
        elif not approval_key or not os.path.exists(approval_key):
            approval_state = "no approval key provided: cannot prove approval authenticity"
        else:
            key = open(approval_key, "rb").read()
            want = hmac.new(key, canonical(af).encode(), hashlib.sha256).hexdigest()
            if not hmac.compare_digest(want, af.get("signature", "")):
                approval_state = "approval signature invalid"
            else:
                # A2: freshness in UTC only; host TZ must not change the verdict.
                ap = utc_epoch(af.get("approved_at", ""))
                newest = max([utc_epoch(r.get("finished_at", "")) or 0 for r in runs] + [0])
                now = int(time.time())
                if ap is None:
                    approval_state = "approval timestamp unparsable"
                elif ap + SKEW_SECONDS < newest:
                    approval_state = "approval predates the newest acceptance run (stale)"
                elif ap - SKEW_SECONDS > now:
                    approval_state = "approval timestamp is in the future"
                else:
                    approved = True
                    approval_state = "verified: owner=%s at %s" % (af.get("owner", "?"), af.get("approved_at"))

    if exc_problem:
        problems.append(exc_problem)
    all_pass = (len(runs) > 0 and not problems
                and all(lb in accepted or lb in exceptions for lb in LABELS))
    suffix = "_WITH_EXCEPTIONS" if exceptions else ""
    if not all_pass:
        verdict = "NO-GO"
    elif not approved:
        verdict = "PENDING_OWNER_APPROVAL" + suffix
    else:
        verdict = "GO_WITH_OWNER_EXCEPTIONS" if exceptions else "GO"

    lines += ["", "problems:" + (" none" if not problems else "")]
    for p in problems:
        lines.append("  - " + p)
    lines.append("scope: %s" % SCOPE)
    if SCOPE == "full" and LABELS != DEFAULT_LABELS:
        lines.append("not required (NOT-RUN, never PASS): " + ", ".join(x for x in DEFAULT_LABELS if x not in LABELS))
    lines.append("environment: " + (", ".join("%s=%s" % (lb, executions[lb]) for lb in sorted(executions)) or "none"))
    if exceptions_file:
        lines.append("owner exceptions: " + (("%s (decision sha256 %s); NOT-RUN, never PASS" % (", ".join(sorted(exceptions)), exceptions_sha))
                                             if exceptions else "invalid"))
    lines.append("evidence_digest: " + evidence_digest(accepted, exceptions_sha))
    lines.append("owner approval: " + approval_state)
    lines.append("overall verdict: " + verdict)
    text = "\n".join(lines) + "\n"

    try:
        with open(os.path.join(out, "summary.txt"), "w") as fh:
            fh.write(text)
        if write_verdict:
            with open(os.path.join(out, "VERDICT.txt"), "w") as fh:
                fh.write(verdict + "\n")
    except OSError as e:
        print("SAVE_FAILURE: cannot write summary/VERDICT: %s" % e, file=sys.stderr)
        return 70
    print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
