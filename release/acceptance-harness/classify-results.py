#!/usr/bin/env python3
# ============================================================================
# Sinter acceptance — per-check result classes (v1.17.0,
# docs/design/v1.17.0/acceptance-model.md §3). Reads one run's raw log, the
# expected check ids, the driver's verdict token and the environment's
# eligibility record; writes results.json with one class per expected check and
# the counts per class. Classes:
#   PASS-NATIVE / PASS-EMULATED  executed now and passed (native vs full-system
#                                emulation, from the eligibility record)
#   N/A          NOT_APPLICABLE line accepted by raw-verdict.py
#   NOT-RUN      excluded by the profile, or never reached
#   PRODUCT_FAILURE  a `FAIL` line (to be triaged: a reviewer may reclassify it
#                as INFRA_FAILURE with evidence; it is never a pass)
#   INFRA_FAILURE    the run did not produce a verifiable log (ERROR, TIMEOUT,
#                INCOMPLETE, NO_RAW_LOG, CLEANUP_FAILED, ...): no check passes
#   HOLD         a security-relevant anomaly (host identity, raw log hash,
#                ineligible isolation): no check passes, evidence is kept
# PASS-REUSED is never produced here (reuse is a release-record decision, §7).
# A PASS class is given only when the verdict is PASS or PASS_PROFILE (the
# strict verifier accepted the whole log); NOT-RUN is never counted as passed.
#
# Usage: classify-results.py <raw.log|-> <expected-ids.txt> <verdict-token>
#                            <eligibility.txt> <out.json>
# eligibility.txt: key=value lines; execution=native|emulated,
# eligible=yes|no, and optionally hold=<reason>.
# ============================================================================
import json
import re
import sys

PASSING = {"PASS", "PASS_PROFILE"}
HOLD_VERDICTS = {"RAW_SHA_MISMATCH", "HOLD"}


def kv(path):
    out = {}
    try:
        for line in open(path, encoding="utf-8"):
            if "=" in line:
                k, v = line.rstrip("\n").split("=", 1)
                out[k.strip()] = v.strip()
    except OSError:
        pass
    return out


def main():
    if len(sys.argv) != 6:
        print("usage: classify-results.py <raw.log|-> <expected-ids.txt> <verdict> <eligibility.txt> <out.json>", file=sys.stderr)
        return 2
    raw_path, ids_path, verdict, elig_path, out_path = sys.argv[1:6]
    expected = [l.strip() for l in open(ids_path, encoding="utf-8") if l.strip()]
    text = ""
    if raw_path != "-":
        try:
            text = open(raw_path, encoding="utf-8", errors="replace").read()
        except OSError:
            text = ""
    env = kv(elig_path)
    execution = env.get("execution", "")
    eligible = env.get("eligible", "") == "yes"
    hold = env.get("hold", "")
    verdict = verdict.split()[0] if verdict.strip() else "ERROR"

    ok = set(re.findall(r"^== check (\S+) ok$", text, re.M))
    fail = set(re.findall(r"^== check (\S+) FAIL$", text, re.M))
    na = {i for i, _ in re.findall(r"^== check (\S+) NOT_APPLICABLE (\S+)$", text, re.M)}
    notrun = {i for i, _ in re.findall(r"^== check (\S+) NOT_RUN (\S+)$", text, re.M)}

    if hold or verdict in HOLD_VERDICTS or not eligible:
        run_class = "HOLD"
        reason = hold or ("raw log integrity: %s" % verdict if verdict in HOLD_VERDICTS else "environment not eligible")
    elif execution not in ("native", "emulated"):
        run_class, reason = "HOLD", "execution mode not recorded"
    elif verdict in PASSING:
        run_class, reason = ("PASS-NATIVE" if execution == "native" else "PASS-EMULATED"), ""
    elif fail:
        run_class, reason = "PRODUCT_FAILURE", "at least one check FAIL (triage pending)"
    else:
        run_class, reason = "INFRA_FAILURE", "verdict %s" % verdict

    results = {}
    for cid in expected:
        if run_class in ("HOLD", "INFRA_FAILURE"):
            c = run_class
        elif cid in fail:
            c = "PRODUCT_FAILURE"
        elif cid in na and (verdict in PASSING or verdict == "FAIL"):
            # raw-verdict.py checks every NOT_APPLICABLE line (table and proof) before it looks at FAIL lines,
            # so a FAIL verdict still means the N/A lines were accepted
            c = "N/A"
        elif cid in ok and (verdict in PASSING or run_class == "PRODUCT_FAILURE"):
            c = "PASS-NATIVE" if execution == "native" else "PASS-EMULATED"
        else:
            c = "NOT-RUN"
        if cid in notrun and c.startswith("PASS"):
            c = "NOT-RUN"   # contradiction guard: a NOT_RUN line is never a pass
        results[cid] = c
    counts = {}
    for c in results.values():
        counts[c] = counts.get(c, 0) + 1
    doc = {"schema": "sinter-acceptance-results/1", "verdict": verdict, "run_class": run_class,
           "reason": reason, "execution": execution, "eligible": eligible,
           "counts": dict(sorted(counts.items())), "checks": results}
    with open(out_path, "w", encoding="utf-8") as fh:
        fh.write(json.dumps(doc, indent=2) + "\n")
    print("run_class=%s %s" % (run_class, " ".join("%s=%d" % kc for kc in sorted(counts.items()))))
    return 0


if __name__ == "__main__":
    sys.exit(main())
