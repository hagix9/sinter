#!/usr/bin/env python3
"""Verdict of one EL8 SSH-target group run (el8-ssh-group.sh).

  el8-ssh-verdict.py <raw.log> <el8-ssh-expected-ids.txt> <el8-result.json>

Exit 0 only for PASS_EL8_SSH_GROUP: one start and one end line of this group,
every expected id exactly once with `ok`, no other id, and end counts that
agree. The result says counts_in_matrix false and its schema and verdict words
are its own, so nothing of the 8-target matrix can read it as a target; a log
of the matrix (`== acceptance start`) is refused here. PRECONDITION_MISSING is
neither a pass nor "not applicable": the check could not be made on that image.
"""
import hashlib
import json
import re
import sys

LABELS = ("rocky8", "alma8", "rhel8")
KINDS = ("kvm-cloud-qcow2", "hyperv-converted-vhdx", "other")
CHECK = re.compile(r"^== el8-ssh check (\S+) (ok|FAIL|PRECONDITION_MISSING)$")


def judge(text, expected):
    """(verdict, label, image kind, {id: result}, reasons)"""
    lines = text.splitlines()
    start = [m for m in (re.match(r"^== el8-ssh start \S+ label=(\S+) image=(\S+)$", x) for x in lines) if m]
    end = [m for m in (re.match(r"^== el8-ssh end \S+ passed=(\d+) failed=(\d+) precondition_missing=(\d+)$", x) for x in lines) if m]
    label, kind = (start[0].group(1), start[0].group(2)) if len(start) == 1 else (None, None)
    got, why = {}, []
    if any(re.match(r"== (acceptance |check )", x) for x in lines):
        return "NOT_AN_EL8_GROUP_LOG", label, kind, {}, ["the log has markers of the 8-target matrix"]
    if len(start) != 1 or label not in LABELS or kind not in KINDS:
        return "NOT_AN_EL8_GROUP_LOG", None, None, {}, ["no single start line with a label of this group"]
    for x in lines:
        if not x.startswith("== el8-ssh check "):
            continue
        m = CHECK.match(x)
        if not m or m.group(1) in got or m.group(1) not in expected:
            return "INVALID_LOG", label, kind, got, ["unknown, repeated or malformed check line"]
        got[m.group(1)] = m.group(2)
    count = tuple(sum(1 for v in got.values() if v == w) for w in ("ok", "FAIL", "PRECONDITION_MISSING"))
    if count[1]:
        return "FAIL", label, kind, got, sorted(k for k, v in got.items() if v == "FAIL")
    miss = [x[len("== el8-ssh precondition MISSING "):] for x in lines if x.startswith("== el8-ssh precondition MISSING ")]
    if miss:
        return "PRECONDITION_MISSING", label, kind, got, miss
    if len(end) != 1 or tuple(int(v) for v in end[0].groups()) != count or not lines[-1].startswith("== el8-ssh end "):
        why.append("no single matching end line")
    why += sorted("not run: " + i for i in set(expected) - set(got))
    if why:
        return "INCOMPLETE", label, kind, got, why
    if count[2]:
        return "PRECONDITION_MISSING", label, kind, got, sorted(k for k, v in got.items() if v == "PRECONDITION_MISSING")
    return "PASS_EL8_SSH_GROUP", label, kind, got, []


def main():
    if len(sys.argv) != 4:
        print(__doc__, file=sys.stderr)
        return 2
    with open(sys.argv[1], "rb") as f:
        raw = f.read()
    with open(sys.argv[2], encoding="utf-8") as f:
        expected = [x.strip() for x in f if x.strip()]
    if not expected or len(set(expected)) != len(expected) or not all(x.startswith("el8ssh-") for x in expected):
        print("the expected-id list is not this group's", file=sys.stderr)
        return 2
    verdict, label, kind, got, why = judge(raw.decode("utf-8", "replace"), expected)
    with open(sys.argv[3], "w", encoding="utf-8") as f:
        json.dump({"schema": "sinter-el8-ssh-group/1", "group": "el8-ssh-target", "counts_in_matrix": False, "label": label,
                   "image_kind": kind, "verdict": verdict, "reasons": why, "checks": got, "expected": sorted(expected),
                   "raw_log_sha256": hashlib.sha256(raw).hexdigest()}, f, indent=2, sort_keys=True)
        f.write("\n")
    print(verdict)
    return 0 if verdict == "PASS_EL8_SSH_GROUP" else 1


if __name__ == "__main__":
    sys.exit(main())
