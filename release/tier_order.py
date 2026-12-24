#!/usr/bin/env python3
"""The order of the tier decision, checked mechanically (RELEASE.md §Tier assessment (step 2); V117-L21,
docs/design/v1.18.0/release-hardening.md §6.2; repeated in v1.21.0, where the build and the acceptance ran
before the Owner had approved the tier).

RELEASE.md step 2 ends with a tier assessment that the Owner has approved; only then may the builder (steps
5-6) start, and the publication (step 13) needs that order. This tool refuses every other order. It reads and
writes small JSON records only; it approves nothing and never writes an approval.

Records
  TIER_ASSESSMENT.json  release/tier_assess.py (schema sinter-tier-assessment/1) with recorded_at (UTC,
                        written by tier_assess.py from v1.22.0; a record without it is refused)
  tier approval         written by the Owner (or transcribed from the Owner's own statement), never by
                        this tool or an agent: schema sinter-tier-approval/1
                          {"schema", "tier_record_sha256", "tier", "acceptance_scope", "required_targets",
                           "approved_at", "approved_by": "Owner", "owner_statement_ref"}
  BUILD-START.json      written by `pre-build` at the moment the builder may start, and only then:
                          {"schema": "sinter-build-start/1", "rc_commit", "started_at",
                           "tier_record_sha256", "tier_approval_sha256", "tier", "acceptance_scope"}
  Owner exception       (only when the order was not kept, and only by the Owner's decision):
                          {"schema": "sinter-tier-order-exception/1", "tier_record_sha256",
                           "build_started_at", "reason", "owner_statement_ref", "decided_at"}

Usage
  tier_order.py pre-build --tier-record F --tier-approval F --rc-commit SHA --out BUILD-START.json
      every check below with started_at = now; writes BUILD-START.json (never overwrites one) and prints
      TIER_RECORD_SHA256=... for the builder record. Exit 0 the builder may start; 1 refused; 64 usage.
  tier_order.py verify --tier-record F --build-start F [--tier-approval F] [--rc-commit SHA]
                       [--manifest-scope full|representative|patch] [--manifest-targets A,B,...]
                       [--owner-exception F]
      the same order, read back from the records (step 13). Exit 0 ORDER_OK, or ORDER_EXCEPTION_OWNER when
      a valid Owner exception names exactly this tier record and build start; 1 refused; 64 usage.

Checks (all fail closed: a missing, unreadable, duplicated-key or unknown-schema record is a refusal)
  T  the tier record is a sinter-tier-assessment/1 object with tier F|R|P, the matching acceptance_scope,
     a non-empty required_targets list and recorded_at (RFC 3339 UTC, ...Z)
  A  the tier approval names the tier record's SHA-256, the same tier, scope and required targets, by the
     Owner, with an owner_statement_ref, approved_at not before recorded_at
  B  the build start names the same tier record and tier approval (SHA-256), the RC commit (when given),
     the same tier and scope; recorded_at <= approved_at <= started_at
  N  (pre-build) no record lies in the future (60 s clock tolerance)
  M  (--manifest-scope) the accepted scope is never lower than the approved tier (F > R > P);
     (--manifest-targets) the manifest requires every approved target
"""
import argparse
import datetime
import hashlib
import json
import os
import re
import sys

ASSESS = "sinter-tier-assessment/1"
APPROVAL = "sinter-tier-approval/1"
START = "sinter-build-start/1"
EXCEPTION = "sinter-tier-order-exception/1"
SCOPE = {"F": "full", "R": "representative", "P": "patch"}
RANK = {"patch": 0, "representative": 1, "full": 2}
TS = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")
HEX64 = re.compile(r"[0-9a-f]{64}")
HEX40 = re.compile(r"[0-9a-f]{40}")
SKEW = datetime.timedelta(seconds=60)


class Refused(Exception):
    pass


def now_utc():
    return datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)


def fmt(t):
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def when(v, what):
    if not isinstance(v, str) or not TS.fullmatch(v):
        raise Refused(f"{what} is not an RFC 3339 UTC time (YYYY-MM-DDTHH:MM:SSZ)")
    try:
        return datetime.datetime.strptime(v, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)
    except ValueError:
        raise Refused(f"{what} is not a valid time")


def no_dupes(pairs):
    keys = [k for k, _ in pairs]
    if len(keys) != len(set(keys)):
        raise Refused("duplicate key in a record")
    return dict(pairs)


def load(path, what):
    """(object, raw bytes) of a JSON record; any problem is a refusal."""
    if not path:
        raise Refused(f"no {what} given")
    if os.path.islink(path) or not os.path.isfile(path):
        raise Refused(f"the {what} {path} does not exist or is not a regular file")
    with open(path, "rb") as f:
        raw = f.read()
    try:
        doc = json.loads(raw.decode("utf-8"), object_pairs_hook=no_dupes,
                         parse_constant=lambda c: (_ for _ in ()).throw(Refused(f"{what}: {c} is not JSON")))
    except Refused:
        raise
    except (UnicodeDecodeError, ValueError):
        raise Refused(f"the {what} is not JSON")
    if not isinstance(doc, dict):
        raise Refused(f"the {what} is not a JSON object")
    return doc, raw


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def tier_record(path):
    doc, raw = load(path, "tier record")
    if doc.get("schema") != ASSESS:
        raise Refused(f"the tier record is not {ASSESS}")
    tier = doc.get("tier")
    if tier not in SCOPE or doc.get("acceptance_scope") != SCOPE[tier]:
        raise Refused("the tier record has no valid tier and acceptance_scope")
    t = doc.get("required_targets")
    if not isinstance(t, list) or not t or not all(isinstance(x, str) and x for x in t) or len(set(t)) != len(t):
        raise Refused("the tier record has no valid required_targets")
    if "recorded_at" not in doc:
        raise Refused("the tier record has no recorded_at (written by tier_assess.py from v1.22.0): "
                      "the time it was made cannot be shown")
    return doc, sha(raw), when(doc["recorded_at"], "the tier record's recorded_at")


def tier_approval(path, rec, rec_sha, recorded):
    doc, raw = load(path, "tier approval")
    if doc.get("schema") != APPROVAL:
        raise Refused(f"the tier approval is not {APPROVAL}")
    if doc.get("tier_record_sha256") != rec_sha:
        raise Refused("the tier approval does not name this tier record (SHA-256)")
    if (doc.get("tier"), doc.get("acceptance_scope")) != (rec["tier"], rec["acceptance_scope"]):
        raise Refused("the tier approval names another tier or scope than the tier record")
    if doc.get("required_targets") != rec["required_targets"]:
        raise Refused("the tier approval names other required targets than the tier record")
    if doc.get("approved_by") != "Owner":
        raise Refused("the tier approval is not the Owner's (approved_by)")
    ref = doc.get("owner_statement_ref")
    if not isinstance(ref, str) or not ref.strip():
        raise Refused("the tier approval has no owner_statement_ref")
    approved = when(doc.get("approved_at"), "the tier approval's approved_at")
    if approved < recorded:
        raise Refused("the tier approval is older than the tier record it names")
    return doc, sha(raw), approved


def check_start(doc, rec, rec_sha, appr_sha, rc_commit):
    if doc.get("schema") != START:
        raise Refused(f"the build start record is not {START}")
    if doc.get("tier_record_sha256") != rec_sha:
        raise Refused("the build start record does not name this tier record (SHA-256)")
    if appr_sha is not None and doc.get("tier_approval_sha256") != appr_sha:
        raise Refused("the build start record does not name this tier approval (SHA-256)")
    if (doc.get("tier"), doc.get("acceptance_scope")) != (rec["tier"], rec["acceptance_scope"]):
        raise Refused("the build start record names another tier or scope")
    rc = doc.get("rc_commit")
    if not isinstance(rc, str) or not HEX40.fullmatch(rc):
        raise Refused("the build start record has no full rc_commit")
    if rc_commit is not None and rc != rc_commit:
        raise Refused("the build start record names another RC commit")
    return when(doc.get("started_at"), "the build start record's started_at")


def full_commit(v):
    if v is not None and not HEX40.fullmatch(v):
        raise Refused("--rc-commit must be a full 40-hex commit id")
    return v


def pre_build(a):
    rc = full_commit(a.rc_commit)
    rec, rec_sha, recorded = tier_record(a.tier_record)
    _, appr_sha, approved = tier_approval(a.tier_approval, rec, rec_sha, recorded)
    started = now_utc()
    for t, what in ((recorded, "the tier record"), (approved, "the tier approval")):
        if t > started + SKEW:
            raise Refused(f"{what} lies in the future")
    if os.path.lexists(a.out):
        raise Refused(f"refusing to overwrite {a.out}")
    doc = {"schema": START, "rc_commit": rc, "started_at": fmt(max(started, approved)),
           "tier_record_sha256": rec_sha, "tier_approval_sha256": appr_sha,
           "tier": rec["tier"], "acceptance_scope": rec["acceptance_scope"]}
    data = (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode("utf-8")
    with open(a.out, "xb") as f:
        f.write(data)
    print(f"TIER_RECORD_SHA256={rec_sha}")
    print(f"TIER_APPROVAL_SHA256={appr_sha}")
    print(f"BUILD_START_SHA256={sha(data)}")
    print(f"tier {rec['tier']} ({rec['acceptance_scope']}) approved {fmt(approved)}; the builder may start")
    return "PRE_BUILD_OK"


def owner_exception(path, rec_sha, started_raw):
    doc, raw = load(path, "Owner exception")
    if doc.get("schema") != EXCEPTION:
        raise Refused(f"the Owner exception is not {EXCEPTION}")
    if doc.get("tier_record_sha256") != rec_sha or doc.get("build_started_at") != started_raw:
        raise Refused("the Owner exception does not name this tier record and this build start")
    for k in ("reason", "owner_statement_ref"):
        if not isinstance(doc.get(k), str) or not doc[k].strip():
            raise Refused(f"the Owner exception has no {k}")
    when(doc.get("decided_at"), "the Owner exception's decided_at")
    return sha(raw)


def verify(a):
    rc = full_commit(a.rc_commit)
    rec, rec_sha, recorded = tier_record(a.tier_record)
    if a.manifest_scope is not None and RANK[a.manifest_scope] < RANK[rec["acceptance_scope"]]:
        raise Refused(f"the accepted scope {a.manifest_scope} is lower than the approved tier "
                      f"({rec['acceptance_scope']}): a tier is never lowered")
    if a.manifest_targets is not None:
        # from v1.23.0 full scope no longer means one fixed set: every approved target must be required
        missing = [t for t in rec["required_targets"] if t not in a.manifest_targets.split(",")]
        if missing:
            raise Refused("the manifest does not require these approved targets: " + ", ".join(missing))
    start, _ = load(a.build_start, "build start record")
    # integrity of the build start record: never covered by an exception
    started = check_start(start, rec, rec_sha, None, rc)
    # the order: an Owner exception may cover these, and only these
    order = []
    approved = None
    try:
        _, appr_sha, approved = tier_approval(a.tier_approval, rec, rec_sha, recorded)
        if start.get("tier_approval_sha256") != appr_sha:
            order.append("the build start record does not name this tier approval (SHA-256)")
    except Refused as e:
        order.append(str(e))
    if recorded > started:
        order.append("the tier record was written after the builder started")
    if approved is not None and approved > started:
        order.append("the tier was approved after the builder started")
    if not order:
        print(f"tier {rec['tier']} recorded {fmt(recorded)}, approved {fmt(approved)}, builder started "
              f"{start['started_at']}")
        return "ORDER_OK"
    for p in order:
        print(f"order: {p}")
    if not a.owner_exception:
        raise Refused("the tier decision did not come before the build (RELEASE.md step 2)")
    ex = owner_exception(a.owner_exception, rec_sha, start.get("started_at"))
    print(f"Owner exception {ex} covers the order")
    return "ORDER_EXCEPTION_OWNER"


def main(argv):
    ap = argparse.ArgumentParser(description="Check that the tier decision came before the build.")
    sub = ap.add_subparsers(dest="cmd")
    p = sub.add_parser("pre-build")
    p.add_argument("--tier-record", required=True)
    p.add_argument("--tier-approval", required=True)
    p.add_argument("--rc-commit", required=True)
    p.add_argument("--out", required=True)
    v = sub.add_parser("verify")
    v.add_argument("--tier-record", required=True)
    v.add_argument("--build-start", required=True)
    v.add_argument("--tier-approval")
    v.add_argument("--rc-commit")
    v.add_argument("--manifest-scope", choices=sorted(RANK))
    v.add_argument("--manifest-targets", help="the manifest's required_targets, comma-separated")
    v.add_argument("--owner-exception")
    try:
        a = ap.parse_args(argv)
    except SystemExit:
        return 64
    if a.cmd is None:
        ap.print_usage(sys.stderr)
        return 64
    try:
        verdict = pre_build(a) if a.cmd == "pre-build" else verify(a)
    except Refused as e:
        print(f"tier_order: REFUSED: {e}", file=sys.stderr)
        print("verdict TIER_ORDER_REFUSED")
        return 1
    except Exception as e:  # anything unexpected is a refusal, never a pass
        print(f"tier_order: REFUSED: unexpected {type(e).__name__}", file=sys.stderr)
        print("verdict TIER_ORDER_REFUSED")
        return 1
    print(f"verdict {verdict}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
