#!/usr/bin/env python3
"""Acceptance run summary (v1.18.1 L-89-1): the overall verdict of a multi-target
acceptance run, computed from the per-target result rows the orchestrator
wrote, never printed unconditionally.

    acceptance_summary.py --expected L1,L2,... --results accept-summary.tsv
        [--not-started not-started.tsv] [--na LABEL=REASON ...]
        [--recovery-marker PATH] [--orchestrator-rc N] [--json OUT]

results     one row per target that was started, tab-separated:
            label  tier  start  seconds  driver_rc  final  sums
            (sums = ok | FAILED: the run directory's SHA256SUMS check)
not-started label  reason   (targets the orchestrator stopped before); exactly two
            columns, a non-empty reason, one row per label. A malformed row,
            a duplicate or an unexpected label makes the run INDETERMINATE
            (v1.18.1 P2-L01): a damaged file is not a normal "not run" state.
--na        a target that is not applicable by contract, with its reason
--recovery-marker  a file whose presence means a run left recovery state
--orchestrator-rc  the exit status of the orchestrator run being summarized
            (v1.18.1 P2-M01). It is recorded as the cause and reconciled with
            the rows: a verdict the rows support only when the run ended
            normally is replaced by INDETERMINATE when the status says otherwise
              0      ALL-PASS, PARTIAL-PASS, NOT-RUN stand
              1      FAIL stands; anything else -> INDETERMINATE
              4      NOT-RUN, PARTIAL-PASS stand; anything else -> INDETERMINATE
              other  (3, a signal, a crash) -> INDETERMINATE
            A FAIL is never turned into another verdict.
--json      the JSON summary: written to a temporary file, synced, then linked
            to OUT, which must not exist (never overwritten). The summary line
            is printed only after it is saved (json=saved); if it cannot be
            saved the verdict is INDETERMINATE (json=failed, P2-L02).

Per target: PASS (driver_rc 0, final PASS-NATIVE, sums ok), FAIL (final FAIL*
or sums FAILED), NOT-RUN (no row: not started or never reached), N/A (--na),
INDETERMINATE (anything else: a missing or inconsistent column, two rows, a
row for a target also listed as not started or N/A, an unexpected label).

Overall verdict and exit code:
  0 ALL-PASS       every expected target that is not N/A passed
  1 FAIL           at least one target failed
  2 PARTIAL-PASS   some targets passed, the others did not run
  3 INDETERMINATE  any target indeterminate, or the recovery marker exists
  4 NOT-RUN        no target ran
 64 usage
A partial run is never ALL-PASS; NOT-RUN, N/A and INDETERMINATE are never PASS.
"""
import argparse
import json
import os
import sys

EXIT = {"ALL-PASS": 0, "FAIL": 1, "PARTIAL-PASS": 2, "INDETERMINATE": 3, "NOT-RUN": 4}


def rows(path):
    if not path or not os.path.exists(path):
        return []
    with open(path, encoding="utf-8") as h:
        return [line.rstrip("\n").split("\t") for line in h if line.strip()]


def not_started_rows(path):
    """label -> reason, and the problems that make the file unusable (P2-L01)."""
    out, problems = {}, []
    for n, r in enumerate(rows(path), 1):
        if len(r) != 2:
            problems.append("not-started line %d has %d columns, not 2 (label reason)" % (n, len(r)))
            if r and r[0]:
                out.setdefault(r[0], None)
            continue
        lb, reason = r
        if not lb:
            problems.append("not-started line %d has no label" % n)
        elif not reason.strip():
            problems.append("not-started line %d (%s) has no reason" % (n, lb))
            out.setdefault(lb, None)
        elif lb in out:
            problems.append("not-started line %d repeats %s" % (n, lb))
            out[lb] = None
        else:
            out[lb] = reason
    return out, problems


def reconcile(verdict, orch_rc):
    """the verdict after the orchestrator's exit status is taken into account (P2-M01)."""
    if orch_rc is None or verdict in ("FAIL", "INDETERMINATE"):
        return verdict, None
    allowed = {0: ("ALL-PASS", "PARTIAL-PASS", "NOT-RUN"), 1: ("FAIL",), 4: ("NOT-RUN", "PARTIAL-PASS")}.get(orch_rc, ())
    if verdict in allowed:
        return verdict, None
    return "INDETERMINATE", "orchestrator exit status %d is not consistent with %s" % (orch_rc, verdict)


def target(label, results, not_started, na):
    mine = [r for r in results if r[0] == label]
    if label in na:
        if mine or label in not_started:
            return "INDETERMINATE", "declared N/A but also started or listed as not started"
        if not na[label].strip():
            return "INDETERMINATE", "N/A without a reason"
        return "N/A", na[label]
    if mine and label in not_started:
        return "INDETERMINATE", "both a result row and a not-started entry"
    if not mine:
        if label in not_started and not_started[label] is None:
            return "INDETERMINATE", "malformed or repeated not-started entry"
        return "NOT-RUN", not_started.get(label) or "never reached (no result row)"
    if len(mine) > 1:
        return "INDETERMINATE", "%d result rows" % len(mine)
    r = mine[0]
    if len(r) != 7:
        return "INDETERMINATE", "result row has %d columns, not 7 (label tier start seconds rc final sums)" % len(r)
    rc, final, sums = r[4], r[5], r[6]
    if final.startswith("FAIL") or sums == "FAILED":
        return "FAIL", "driver_rc=%s final=%s sums=%s" % (rc, final, sums)
    if rc == "0" and final == "PASS-NATIVE" and sums == "ok":
        return "PASS", "driver_rc=0 final=PASS-NATIVE sums=ok"
    return "INDETERMINATE", "driver_rc=%s final=%s sums=%s" % (rc, final, sums)


def summarize(expected, results, not_started, na, recovery, input_problems=(), orch_rc=None):
    per = {lb: target(lb, results, not_started, na) for lb in expected}
    extra = sorted({r[0] for r in results if r and r[0] not in expected} |
                   {lb for lb in not_started if lb not in expected} | {lb for lb in na if lb not in expected})
    for lb in extra:
        per[lb] = ("INDETERMINATE", "not an expected target")
    count = {k: sum(1 for v in per.values() if v[0] == k) for k in ("PASS", "FAIL", "NOT-RUN", "N/A", "INDETERMINATE")}
    applicable = sum(1 for lb in expected if per[lb][0] != "N/A")
    if count["FAIL"]:
        verdict = "FAIL"
    elif count["INDETERMINATE"] or recovery or input_problems:
        verdict = "INDETERMINATE"
    elif count["PASS"] and count["PASS"] == applicable:
        verdict = "ALL-PASS"
    elif count["PASS"]:
        verdict = "PARTIAL-PASS"
    else:
        verdict = "NOT-RUN"
    rows_verdict = verdict
    verdict, why = reconcile(verdict, orch_rc)
    return {"verdict": verdict, "exit": EXIT[verdict], "applicable": applicable, "counts": count,
            "recovery_marker": bool(recovery), "input_problems": list(input_problems),
            "orchestrator_rc": orch_rc, "verdict_from_rows": rows_verdict, "reconcile": why, "targets": {lb: {"status": s, "detail": d} for lb, (s, d) in per.items()}}


def main(argv):
    ap = argparse.ArgumentParser(add_help=True)
    ap.add_argument("--expected", required=True)
    ap.add_argument("--results", required=True)
    ap.add_argument("--not-started")
    ap.add_argument("--na", action="append", default=[])
    ap.add_argument("--recovery-marker")
    ap.add_argument("--orchestrator-rc")
    ap.add_argument("--json")
    try:
        a = ap.parse_args(argv)
    except SystemExit:
        return 64
    expected = [x for x in a.expected.split(",") if x]
    if not expected or len(set(expected)) != len(expected):
        print("ACCEPTANCE-SUMMARY usage: --expected must list distinct labels")
        return 64
    orch_rc = None
    if a.orchestrator_rc is not None:
        if not a.orchestrator_rc.isdigit() or int(a.orchestrator_rc) > 255:
            print("ACCEPTANCE-SUMMARY usage: --orchestrator-rc must be an exit status 0-255")
            return 64
        orch_rc = int(a.orchestrator_rc)
    na = {}
    for x in a.na:
        lb, sep, reason = x.partition("=")
        if not sep or lb in na:
            print("ACCEPTANCE-SUMMARY usage: --na LABEL=REASON, once per label")
            return 64
        na[lb] = reason
    try:
        res = rows(a.results)
        ns, problems = not_started_rows(a.not_started)
    except (OSError, UnicodeDecodeError) as e:
        print("ACCEPTANCE-SUMMARY INDETERMINATE: the result files cannot be read (%s)" % type(e).__name__)
        return EXIT["INDETERMINATE"]
    s = summarize(expected, res, ns, na, bool(a.recovery_marker and os.path.lexists(a.recovery_marker)),
                  problems, orch_rc)
    saved = "none"
    if a.json:
        err = save_json(a.json, s)
        if err:
            s = dict(s, verdict="INDETERMINATE", exit=EXIT["INDETERMINATE"], json_error=err)
            saved = "failed"
        else:
            saved = "saved"
    for p in s["input_problems"]:
        print("INPUT-PROBLEM %s" % p)
    for lb, t in s["targets"].items():
        print("TARGET %-12s %-13s %s" % (lb, t["status"], t["detail"]))
    if s.get("reconcile"):
        print("RECONCILE %s (from the rows: %s)" % (s["reconcile"], s["verdict_from_rows"]))
    if s.get("json_error"):
        print("JSON-ERROR %s" % s["json_error"])
    c = s["counts"]
    print("ACCEPTANCE-SUMMARY %s pass=%d/%d fail=%d not_run=%d na=%d indeterminate=%d recovery_marker=%s "
          "orchestrator_rc=%s json=%s" % (
              s["verdict"], c["PASS"], s["applicable"], c["FAIL"], c["NOT-RUN"], c["N/A"], c["INDETERMINATE"],
              "yes" if s["recovery_marker"] else "no", "none" if orch_rc is None else orch_rc, saved))
    return s["exit"]


def save_json(path, s):
    """write the summary to a temporary file in the same directory, sync it, then link it to path,
    which must not exist; None when saved, else the reason. A partial file is never left at path."""
    d = os.path.dirname(os.path.abspath(path))
    tmp = os.path.join(d, ".%s.tmp-%d" % (os.path.basename(path), os.getpid()))
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    except OSError as e:
        return "temporary file: %s" % type(e).__name__
    try:
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as h:
                json.dump(s, h, indent=1, sort_keys=True)
                h.write("\n")
                h.flush()
                os.fsync(h.fileno())
            os.link(tmp, path)  # fails if path exists: an earlier summary is never overwritten
        except (OSError, ValueError, TypeError) as e:
            return "%s: %s" % ("exists" if isinstance(e, FileExistsError) else "write", type(e).__name__)
    finally:
        try:
            os.unlink(tmp)
        except OSError:
            pass
    return None


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
