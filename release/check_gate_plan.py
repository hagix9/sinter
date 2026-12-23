#!/usr/bin/env python3
"""Planned gates against the release gate ledger (v1.19.0 V19-REL-13).

In v1.18.0 a gate that the acceptance plan required before the RC was never
copied into the release gate ledger, and the publication decision, which
followed that ledger, did not notice. release/planned-gates.json lists the
gates that a design, the phase plan or an Owner decision requires before the
RC or before publication. This check reads the gate ledger (the Markdown
table the release keeps outside Git, for example release-gates.md) and fails
when a planned gate has no row, or its row is still open at the stage that
requires it:

  check_gate_plan.py --ledger GATES.md --stage rc|publication [--plan FILE] [--repo DIR] [--arch ARCH]
  check_gate_plan.py --print-plan [--plan FILE] [--repo DIR] [--arch ARCH]

Ledger rows: every Markdown table whose header starts with an `ID` column and
has a status column (`状態` or `Status`). A planned gate is covered by the row
whose ID is the gate's id, or by one row that names the gate id in another
cell (an existing ledger row may cover a planned gate by citing it). Two rows
for one gate are refused. A row is closed when its status cell starts with
PASS, OWNER_ACCEPTED or NOT_APPLICABLE; anything else is open.

PRECONDITION_MISSING (raw-verdict.py: the run stopped before its first check
because the target lacked a prerequisite) is the formal reason of a gate that
was not run. A row whose status names it is reported as NOT-RUN and is open,
also when the status starts with PASS or NOT_APPLICABLE: a run that did not
happen is neither. Only OWNER_ACCEPTED, the Owner's own decision, closes such
a row, and its line says that the gate was not run.

  --stage rc           every planned gate has a row; gates due before the RC are closed
  --stage publication  every planned gate has a row and is closed

A `feature-report` gate (the measured-environment report,
release/feature_platform_report.py) is closed only when its row names
`feature-report-sha256:<digest>` of the report of this tree (the SHA-256 of
`feature_platform_report.py --json` output; `--print-plan` prints it), so a
review of an older report does not close it; when the report has flags, only
OWNER_ACCEPTED closes it. A gate with a `runbook` text also needs that text in
RELEASE.md, so the runbook cannot drop the step silently.

It reads files only; it changes nothing and contacts nothing.
Exit codes: 0 every planned gate is present (and closed where due); 1 a gate
is missing or open, a feature report digest differs, or a runbook text is
missing; 2 usage error, or an input cannot be read as expected.
"""
import argparse
import hashlib
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import feature_platform_report as fpr  # noqa: E402

SCHEMA = "sinter-planned-gates/1"
STAGES = ("rc", "publication")
KINDS = ("record", "feature-report")
CLOSED = ("PASS", "OWNER_ACCEPTED", "NOT_APPLICABLE")
# formal reasons for a gate that was not run: never a PASS, never NOT_APPLICABLE
NOT_RUN_REASONS = ("PRECONDITION_MISSING",)
STATUS_HEADERS = ("状態", "status")
DIGEST_RE = re.compile(r"feature-report-sha256:([0-9a-f]{64})")


class Stop(Exception):
    """An input that cannot be read as expected (exit 2)."""


def build_parser():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--repo", default=os.path.dirname(HERE))
    ap.add_argument("--plan", help="planned gates (default: <repo>/release/planned-gates.json)")
    ap.add_argument("--arch", default="linux-x86_64", help="released architecture for the feature report")
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--ledger", help="the release gate ledger (Markdown)")
    g.add_argument("--print-plan", action="store_true", help="list the planned gates and the feature report digest")
    ap.add_argument("--stage", choices=STAGES)
    return ap


def load_plan(path):
    try:
        with open(path, encoding="utf-8") as f:
            plan = json.load(f)
    except (OSError, ValueError) as e:
        raise Stop("%s: cannot read the plan (%s)" % (path, type(e).__name__))
    if not isinstance(plan, dict) or plan.get("schema") != SCHEMA or not isinstance(plan.get("gates"), list):
        raise Stop("%s: not a %s document" % (path, SCHEMA))
    seen = set()
    for g in plan["gates"]:
        if not isinstance(g, dict) or not re.fullmatch(r"PG-[0-9]{4}-[0-9]{2}", str(g.get("id", ""))):
            raise Stop("%s: a gate has no valid id (PG-NNNN-NN)" % path)
        if g["id"] in seen:
            raise Stop("%s: duplicate gate %s" % (path, g["id"]))
        seen.add(g["id"])
        if g.get("before") not in STAGES or g.get("kind") not in KINDS:
            raise Stop("%s: %s: before must be one of %s and kind one of %s" % (path, g["id"], STAGES, KINDS))
        if not g.get("title") or not g.get("sources"):
            raise Stop("%s: %s: title and sources are required" % (path, g["id"]))
    if not plan["gates"]:
        raise Stop("%s: no gates" % path)
    return plan


def cells(line):
    s = line.strip()
    if not (s.startswith("|") and s.endswith("|")):
        return None
    return [c.strip() for c in s[1:-1].split("|")]


def ledger_rows(text):
    """[(id, status, whole row text)] of every gate table in the ledger."""
    rows, header, lines = [], None, text.split("\n")
    for line in lines:
        c = cells(line)
        if c is None:
            header = None
            continue
        if header is None:
            low = [x.lower() for x in c]
            if low and low[0] == "id" and any(h in low for h in STATUS_HEADERS):
                header = low
            continue
        if all(re.fullmatch(r":?-{3,}:?", x) for x in c):
            continue
        if len(c) != len(header):
            raise Stop("ledger: a table row has %d cells, its header %d" % (len(c), len(header)))
        status = c[next(i for i, h in enumerate(header) if h in STATUS_HEADERS)]
        rows.append((c[0], status, line))
    if not rows:
        raise Stop("ledger: no gate table (a header starting with ID and a 状態/Status column)")
    return rows


def report_digest(repo, arch):
    try:
        r = fpr.build(repo, arch)
    except fpr.Stop as e:
        raise Stop("feature report: %s" % e)
    text = json.dumps(r, indent=2, sort_keys=True) + "\n"
    return hashlib.sha256(text.encode("utf-8")).hexdigest(), r["flags"]


def due_at(gate, stage):
    return stage == "publication" or gate["before"] == "rc"


def check(plan, rows, stage, repo, arch, runbook_text):
    problems, notes, digest = [], [], None
    for g in plan["gates"]:
        gid = g["id"]
        if g.get("runbook") and g["runbook"] not in runbook_text:
            problems.append("RUNBOOK %s: RELEASE.md no longer contains %r" % (gid, g["runbook"]))
        own = [r for r in rows if r[0] == gid]
        cited = [r for r in rows if r[0] != gid and re.search(r"(?<![\w-])%s(?![\w-])" % re.escape(gid), r[2])]
        found = own or cited
        if not found:
            problems.append("MISSING %s (due before %s): no ledger row names it -- %s" % (gid, g["before"], g["title"]))
            continue
        if len(found) > 1:
            problems.append("AMBIGUOUS %s: %d ledger rows cover it (%s)" % (gid, len(found), ", ".join(r[0] for r in found)))
            continue
        rid, status, line = found[0]
        closed = status.startswith(CLOSED)
        not_run = next((x for x in NOT_RUN_REASONS if x in status), None)
        if not_run and not status.startswith("OWNER_ACCEPTED"):
            text = "%s (row %s, due before %s): %s, the gate was not run; this never counts as PASS or NOT_APPLICABLE" % (
                gid, rid, g["before"], not_run)
            (problems if due_at(g, stage) else notes).append("NOT-RUN " + text)
            continue
        due = due_at(g, stage)
        if closed and g["kind"] == "feature-report":
            if digest is None:
                digest, flags = report_digest(repo, arch)
            named = DIGEST_RE.findall(line)
            if named != [digest]:
                problems.append("STALE %s (row %s): the row must name feature-report-sha256:%s, the report of this tree"
                                % (gid, rid, digest))
                continue
            if flags and not status.startswith("OWNER_ACCEPTED"):
                problems.append("FLAGGED %s (row %s): the report flags %d feature(s); only OWNER_ACCEPTED closes it"
                                % (gid, rid, len(flags)))
                continue
        if closed:
            notes.append("OK %s (row %s): %s" % (gid, rid, status.split()[0] + (" (not run: %s)" % not_run if not_run else "")))
        elif due:
            problems.append("OPEN %s (row %s, due before %s): status %r" % (gid, rid, g["before"], status[:60]))
        else:
            notes.append("PRESENT %s (row %s, due before %s): open" % (gid, rid, g["before"]))
    return problems, notes


def main(argv=None):
    a = build_parser().parse_args(argv)
    plan_path = a.plan or os.path.join(a.repo, "release", "planned-gates.json")
    try:
        plan = load_plan(plan_path)
        if a.print_plan:
            digest, flags = report_digest(a.repo, a.arch)
            for g in plan["gates"]:
                print("%s  before %-11s %-14s %s" % (g["id"], g["before"], g["kind"], g["title"]))
            print("feature-report-sha256:%s  (%d flag(s), %s)" % (digest, len(flags), a.arch))
            return 0
        if not a.stage:
            print("check_gate_plan: --stage is required with --ledger", file=sys.stderr)
            return 2
        try:
            with open(a.ledger, encoding="utf-8") as f:
                rows = ledger_rows(f.read())
            with open(os.path.join(a.repo, "RELEASE.md"), encoding="utf-8") as f:
                runbook_text = f.read()
        except OSError as e:
            raise Stop("cannot read %s (%s)" % (e.filename, e.strerror))
        problems, notes = check(plan, rows, a.stage, a.repo, a.arch, runbook_text)
    except Stop as e:
        print("check_gate_plan: %s" % e, file=sys.stderr)
        return 2
    for n in notes:
        print(n)
    for p in problems:
        print(p)
    print("%s: %d planned gate(s), %d problem(s) at stage %s"
          % ("FAIL" if problems else "OK", len(plan["gates"]), len(problems), a.stage))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
