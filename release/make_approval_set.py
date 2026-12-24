#!/usr/bin/env python3
"""Assemble an Owner approval set (schema sinter-approval-set/2, /3 with the
docs commit D, or /4 for Tier R and Owner exceptions) and print its digest.

RELEASE.md step 13. The set binds the three acceptance assets, the collector
that tallied the acceptance runs and every result it produced, and the
release candidate's identity to one digest, APPROVAL_SET_DIGEST.

Layout (every file is a member except APPROVAL-SET.sha256 itself):

  APPROVAL-SET-META.json                     candidate identity + collector facts
  acceptance/<the three acceptance assets>   byte copies of the files to be staged
  collector-record/collect-evidence.py       the collector that produced the results
  collector-record/runtime-scripts-SHA256SUMS
                                             the runtime record every run carried
  collector-record/runs/NN/collect.txt       stdout of collector run NN (in order,
  collector-record/runs/NN/summary.txt       a failed first result included); the
  collector-record/runs/NN/VERDICT.txt       last run also has VERDICT.txt
  collector-record/SHA256SUMS                the record files and their SHA-256
  APPROVAL-SET.sha256                        canonical member list

Canonical member list: one "<sha256>  <path>" line per member, paths relative
to the set root with "/", sorted by their UTF-8 bytes, nothing else; it
verifies with `shasum -a 256 -c`. APPROVAL_SET_DIGEST is the SHA-256 of that
file. Nothing here approves anything: release/verify_approval_set.py checks
the set and reports PENDING_OWNER_APPROVAL until the Owner names the digest.

The bundle's harness/PROVENANCE.json must name the collector record before
the set exists (ACCEPTANCE_EVIDENCE.md, post_acceptance_collector);
--collector-fragment prints that object, computed exactly as the set will
record it, without writing anything.

Usage:
  make_approval_set.py --collector-fragment --evidence DIR \
      --collector FILE --collector-run DIR [--collector-run DIR ...]
  make_approval_set.py <out-dir> --acceptance DIR --evidence DIR \
      --collector FILE --collector-run DIR [--collector-run DIR ...] --rc-tree TREE \
      [--docs-commit D --rc-repo DIR]

With --docs-commit (schema sinter-approval-set/3, v1.15.0 step 12b/13) the set
also holds docs-commit/D.patch (`git format-patch -1 --stdout D`) and META
docs_commit / docs_tree; D's only parent must be the manifest's source commit.

Schema sinter-approval-set/4 (v1.17.0, RELEASE.md step 13) is chosen, never
requested, when the manifest is a Tier R manifest (acceptance_scope
representative) or lists NOT-RUN targets under an Owner exceptions decision
(Tier F or Tier R); it is a /3 set (so it needs --docs-commit) plus:

  META acceptance                  the approved acceptance record from the
                                   manifest: scope, verdict, required targets,
                                   Tier R target_levels and compat_profile,
                                   per target level, profile, verdict and
                                   environment (native/emulated, driver), the
                                   NOT-RUN targets with their reasons and the
                                   Owner exceptions decision's SHA-256
  owner-exceptions/owner-exceptions.json
                                   (with NOT-RUN targets) the decision, copied
                                   from the bundle's owner/owner-exceptions.json;
                                   its SHA-256 must equal the manifest's and the
                                   one the last collector run names

Every other manifest keeps the /2 or /3 layout unchanged.

Tier decision order (v1.22.0, V117-L21; RELEASE.md §Tier assessment (step 2)):
for a sinter-acceptance-manifest/2 the set is assembled only when
release/tier_order.py verify accepts the order of the tier decision:

  --tier-record TIER_ASSESSMENT.json   the step-2 record (with recorded_at)
  --tier-approval FILE                 the Owner's tier approval of that record
  --build-start BUILD-START.json       written by `tier_order.py pre-build`
                                       when the builder was allowed to start
  [--tier-order-exception FILE]        the Owner's decision, only when the
                                       order was not kept

The record must be older than the builder start, the Owner's approval of it
must not be later than the builder start, the build start names the record,
the approval and RC_COMMIT, and the accepted scope is never lower than the
approved tier. Anything else stops here (exit 1): no set, no digest. The set's
layout and members do not change.
"""
import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import tier_order  # noqa: E402  (release/tier_order.py, stdlib only)

LIST = "APPROVAL-SET.sha256"
META = "APPROVAL-SET-META.json"
SCHEMA = "sinter-approval-set/2"
SCHEMA3 = "sinter-approval-set/3"
SCHEMA4 = "sinter-approval-set/4"
ALL_LABELS = ["ubuntu2404", "ubuntu2604", "rocky9", "rocky10", "rhel9", "rhel10", "alma9", "alma10"]
OWNER_EXCEPTIONS_PATH = "owner/owner-exceptions.json"
OWNER_EXCEPTIONS_MEMBER = "owner-exceptions/owner-exceptions.json"


def git(repo, *args):
    p = subprocess.run(["git", "-C", repo, *args], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if p.returncode != 0:
        die(f"git {args[0]} failed")
    return p.stdout


def sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 16), b""):
            h.update(b)
    return h.hexdigest()


def last(path, prefix):
    val = None
    with open(path, encoding="utf-8") as f:
        for line in f:
            if line.startswith(prefix):
                val = line[len(prefix):].strip()
    return val


def members(root):
    out = []
    for d, _, names in os.walk(root):
        for n in names:
            rel = os.path.relpath(os.path.join(d, n), root).replace(os.sep, "/")
            if rel != LIST:
                out.append(rel)
    return sorted(out, key=lambda s: s.encode("utf-8"))


def canonical(root, names):
    return "".join(f"{sha(os.path.join(root, p))}  {p}\n" for p in names).encode("utf-8")


def die(msg):
    sys.stderr.write(msg + "\n")
    sys.exit(1)


def runtime_record(evidence):
    """The runtime record every run carried (all runs must carry the same)."""
    runs = os.path.join(evidence, "runs")
    records = {}
    for rid in sorted(os.listdir(runs)):
        with open(os.path.join(runs, rid, "scripts", "SHA256SUMS"), "rb") as f:
            records[rid] = f.read()
    if not records or len(set(records.values())) != 1:
        die("the runs do not carry one common runtime record")
    return next(iter(records.values()))


def build_record(cr, collector, record, finals):
    """Write collector-record/ into cr; return (run_meta, evidence_digest)."""
    for d in finals:
        for n in ("collect.txt", "summary.txt"):
            if not os.path.isfile(os.path.join(d, n)):
                die(f"{d}: missing {n}")
    if not os.path.isfile(os.path.join(finals[-1], "VERDICT.txt")):
        die("the last collector run must include VERDICT.txt")
    os.makedirs(cr)
    shutil.copyfile(collector, os.path.join(cr, "collect-evidence.py"))
    with open(os.path.join(cr, "runtime-scripts-SHA256SUMS"), "wb") as f:
        f.write(record)
    run_meta = []
    for i, d in enumerate(finals, 1):
        rid = f"{i:02d}"
        dst = os.path.join(cr, "runs", rid)
        os.makedirs(dst)
        names = ["collect.txt", "summary.txt"] + (["VERDICT.txt"] if i == len(finals) else [])
        for n in names:
            shutil.copyfile(os.path.join(d, n), os.path.join(dst, n))
        run_meta.append({"id": rid, "verdict": last(os.path.join(dst, "collect.txt"), "overall verdict: ")})
    rec = [n for n in members(cr) if n != "SHA256SUMS"]
    with open(os.path.join(cr, "SHA256SUMS"), "wb") as f:
        f.write(canonical(cr, rec))
    digest = last(os.path.join(cr, "runs", run_meta[-1]["id"], "collect.txt"), "evidence_digest: ")
    return run_meta, digest


def not_run_of(man):
    """{label: reason} of the manifest's NOT-RUN targets (fails closed)."""
    nrt, oe = man.get("not_run_targets"), man.get("owner_exceptions")
    if nrt is None and oe is None:
        return {}
    if man.get("acceptance_scope") not in ("full", "representative"):
        die("NOT-RUN targets are only for a full or representative manifest")
    if not isinstance(nrt, list) or not nrt or not isinstance(oe, dict) or oe.get("path") != OWNER_EXCEPTIONS_PATH \
            or not re.fullmatch(r"[0-9a-f]{64}", str(oe.get("sha256", ""))):
        die(f"the manifest's not_run_targets need owner_exceptions naming {OWNER_EXCEPTIONS_PATH} and its SHA-256")
    out = {}
    for e in nrt:
        lb = e.get("label") if isinstance(e, dict) else None
        reason = e.get("reason") if isinstance(e, dict) else None
        if lb not in (man.get("required_targets") or []) or lb in out or not isinstance(reason, str) or not reason.strip():
            die("the manifest's not_run_targets: each entry names a distinct required label with a reason")
        out[lb] = reason
    return out


def acceptance_record(man, not_run):
    """META acceptance of a /4 set (verify_approval_set.py recomputes it)."""
    rep = man.get("acceptance_scope") == "representative"
    by_label = {t.get("label"): t for t in man.get("targets", []) if isinstance(t, dict)}
    targets = []
    for lb in ALL_LABELS:
        t = by_label.get(lb)
        if t is None:
            continue
        env = t.get("environment") if isinstance(t.get("environment"), dict) else {}
        prof = t.get("profile") if isinstance(t.get("profile"), dict) else {}
        targets.append({"label": lb, "level": t.get("level") if rep else "full", "profile": prof.get("name"),
                        "verdict": t.get("verdict"), "execution": env.get("execution"), "driver": env.get("driver")})
    oe = man.get("owner_exceptions") if not_run else None
    return {
        "manifest_schema": man.get("schema"),
        "scope": man.get("acceptance_scope"),
        "verdict": man.get("verdict"),
        "required_targets": man.get("required_targets"),
        "target_levels": man.get("target_levels") if rep else None,
        "compat_profile": man.get("compat_profile") if rep else None,
        "targets": targets,
        "not_run_targets": [{"label": lb, "reason": not_run[lb]} for lb in sorted(not_run)],
        "owner_exceptions": {"member": OWNER_EXCEPTIONS_MEMBER, "sha256": oe.get("sha256")} if oe else None,
    }


def bundled_decision(bundle_path, stem):
    """The bytes of owner/owner-exceptions.json in the evidence bundle."""
    want = f"{stem}/{OWNER_EXCEPTIONS_PATH}"
    with tarfile.open(bundle_path, mode="r:gz") as tf:
        hits = [m for m in tf.getmembers() if m.name == want]
        if len(hits) != 1 or not hits[0].isreg():
            die(f"the evidence bundle must hold exactly one regular {OWNER_EXCEPTIONS_PATH}")
        return tf.extractfile(hits[0]).read()


def tier_order_check(a, man):
    """RELEASE.md step 2 before steps 5-6: refuse the set unless tier_order.py verify accepts the order."""
    if not (a.tier_record and a.build_start):
        die("a sinter-acceptance-manifest/2 needs the tier decision order: --tier-record, --tier-approval and "
            "--build-start (release/tier_order.py; RELEASE.md step 2)")
    argv = ["verify", "--tier-record", a.tier_record, "--build-start", a.build_start,
            "--rc-commit", str(man["candidate"].get("source_commit")), "--manifest-scope", man["acceptance_scope"],
            "--manifest-targets", ",".join(man.get("required_targets") or [])]
    if a.tier_approval:
        argv += ["--tier-approval", a.tier_approval]
    if a.tier_order_exception:
        argv += ["--owner-exception", a.tier_order_exception]
    import contextlib
    import io
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = tier_order.main(argv)
    sys.stderr.write(buf.getvalue())
    if rc != 0:
        die("tier decision order refused (release/tier_order.py verify): no approval set")


def main(argv):
    ap = argparse.ArgumentParser(description="Assemble a sinter-approval-set/2, /3 or /4 directory.")
    ap.add_argument("out", nargs="?")
    ap.add_argument("--collector-fragment", action="store_true",
                    help="print the post_acceptance_collector object for harness/PROVENANCE.json and exit")
    ap.add_argument("--acceptance", help="directory with the three acceptance assets")
    ap.add_argument("--evidence", required=True, help="the acceptance OUT directory (runs/<id>/...)")
    ap.add_argument("--collector", required=True, help="collect-evidence.py that produced the runs")
    ap.add_argument("--collector-run", action="append", required=True,
                    help="directory with collect.txt and summary.txt of one collector run (in order)")
    ap.add_argument("--rc-tree")
    ap.add_argument("--docs-commit", help="the local docs commit D (schema /3)")
    ap.add_argument("--rc-repo", help="the repository holding D (with --docs-commit)")
    ap.add_argument("--docs-base", help="recovery (§4.5): the --no-ff merge of RC_COMMIT that D is on")
    ap.add_argument("--tier-record", help="the step-2 TIER_ASSESSMENT.json (manifest /2)")
    ap.add_argument("--tier-approval", help="the Owner's tier approval of that record (manifest /2)")
    ap.add_argument("--build-start", help="BUILD-START.json of tier_order.py pre-build (manifest /2)")
    ap.add_argument("--tier-order-exception", help="the Owner's decision when the order was not kept")
    a = ap.parse_args(argv)
    if a.out and os.path.exists(a.out):
        die(f"refusing to overwrite {a.out}")
    record = runtime_record(a.evidence)
    if a.collector_fragment:
        with tempfile.TemporaryDirectory(prefix="approval-record-") as t:
            cr = os.path.join(t, "collector-record")
            run_meta, digest = build_record(cr, a.collector, record, a.collector_run)
            frag = {"sha256": sha(os.path.join(cr, "collect-evidence.py")),
                    "results": [{"run": r["id"], "result": r["verdict"]} for r in run_meta],
                    "evidence_digest": digest,
                    "collector_record_sha256sums_sha256": sha(os.path.join(cr, "SHA256SUMS"))}
        print(json.dumps(frag, indent=2, sort_keys=True))
        return 0
    if not a.out or not a.acceptance or not a.rc_tree:
        die("<out-dir>, --acceptance and --rc-tree are required to assemble a set")
    if os.path.exists(a.out):
        die(f"refusing to overwrite {a.out}")
    if not re.fullmatch(r"[0-9a-f]{40}", a.rc_tree):
        die("--rc-tree must be a 40-hex tree id")
    if bool(a.docs_commit) != bool(a.rc_repo):
        die("--docs-commit and --rc-repo go together")
    if a.docs_commit and not re.fullmatch(r"[0-9a-f]{40}", a.docs_commit):
        die("--docs-commit must be a full 40-hex commit id")
    if a.docs_base and (not a.docs_commit or not re.fullmatch(r"[0-9a-f]{40}", a.docs_base)):
        die("--docs-base needs --docs-commit and must be a full 40-hex commit id")
    mans = [n for n in os.listdir(a.acceptance) if re.fullmatch(r"sinter-v\d+\.\d+\.\d+-acceptance-manifest\.json", n)]
    if len(mans) != 1:
        die("the acceptance directory must hold exactly one acceptance manifest")
    with open(os.path.join(a.acceptance, mans[0]), encoding="utf-8") as f:
        man = json.load(f)
    c = man["candidate"]
    if man.get("schema") == "sinter-acceptance-manifest/2" and not a.docs_commit:
        die("a sinter-acceptance-manifest/2 needs the docs commit D (--docs-commit, --rc-repo): schema /3")
    not_run = {}
    if man.get("schema") == "sinter-acceptance-manifest/2":
        if man.get("acceptance_scope") not in ("full", "representative", "patch"):
            die("the manifest's acceptance_scope is not full, representative or patch")
        not_run = not_run_of(man)
        tier_order_check(a, man)
    v4 = man.get("acceptance_scope") == "representative" or bool(not_run)
    if v4 and man.get("verdict") != ("GO_WITH_OWNER_EXCEPTIONS" if not_run else "GO"):
        die("the manifest verdict must be GO_WITH_OWNER_EXCEPTIONS with NOT-RUN targets and GO otherwise")
    v = c["version"]
    if mans[0] != f"sinter-v{v}-acceptance-manifest.json":
        die("the manifest file name and candidate.version disagree")
    assets = [f"sinter-v{v}-acceptance-manifest.json", f"sinter-v{v}-acceptance-evidence.tar.gz",
              f"sinter-v{v}-acceptance-SHA256SUMS"]
    for n in assets:
        if not os.path.isfile(os.path.join(a.acceptance, n)):
            die(f"missing acceptance asset {n}")
    decision = None
    if not_run:
        decision = bundled_decision(os.path.join(a.acceptance, assets[1]), assets[1][:-len(".tar.gz")])
        if hashlib.sha256(decision).hexdigest() != man["owner_exceptions"]["sha256"]:
            die("the bundled Owner exceptions decision differs from the manifest's owner_exceptions.sha256")
        lastrun = os.path.join(a.collector_run[-1], "collect.txt")
        named = (last(lastrun, "owner exceptions: ") if os.path.isfile(lastrun) else None) or ""
        if f"(decision sha256 {hashlib.sha256(decision).hexdigest()})" not in named:
            die("the last collector run was not given this Owner exceptions decision (--owner-exceptions)")
    os.makedirs(os.path.join(a.out, "acceptance"))
    for n in assets:
        shutil.copyfile(os.path.join(a.acceptance, n), os.path.join(a.out, "acceptance", n))
    if decision is not None:
        os.makedirs(os.path.join(a.out, "owner-exceptions"))
        with open(os.path.join(a.out, OWNER_EXCEPTIONS_MEMBER), "wb") as f:
            f.write(decision)
    docs = None
    if a.docs_commit:
        parents = git(a.rc_repo, "rev-list", "--parents", "-n", "1", a.docs_commit).decode().split()
        if a.docs_base:
            bp = git(a.rc_repo, "rev-list", "--parents", "-n", "1", a.docs_base).decode().split()
            if len(bp) != 3 or c["source_commit"] not in bp[1:]:
                die("--docs-base must be a merge with two parents, one of them RC_COMMIT")
            mt = git(a.rc_repo, "merge-tree", "--write-tree", bp[1], bp[2]).split(b"\n", 1)[0].strip()
            if mt != git(a.rc_repo, "rev-parse", a.docs_base + "^{tree}").strip():
                die("--docs-base's tree is not the clean merge of its two parents")
        if parents[1:] != [a.docs_base or c["source_commit"]]:
            die("the docs commit's only parent must be RC_COMMIT (or --docs-base)")
        patch = git(a.rc_repo, "format-patch", "-1", "--stdout", "--no-signature", a.docs_commit)
        tree = git(a.rc_repo, "rev-parse", a.docs_commit + "^{tree}").decode().strip()
        os.makedirs(os.path.join(a.out, "docs-commit"))
        with open(os.path.join(a.out, "docs-commit", "D.patch"), "wb") as f:
            f.write(patch)
        docs = (a.docs_commit, tree)
    cr = os.path.join(a.out, "collector-record")
    run_meta, digest = build_record(cr, a.collector, record, a.collector_run)
    meta = {
        "schema": SCHEMA4 if v4 else SCHEMA3 if docs else SCHEMA,
        "version": v, "tag": c["tag"],
        "rc_commit": c["source_commit"], "rc_tree": a.rc_tree,
        "artifact": c["artifact"], "executable_sha256": c["executable_sha256"],
        "acceptance_assets": assets,
        "collector": {
            "sha256": sha(os.path.join(cr, "collect-evidence.py")),
            "runtime_record_sha256": sha(os.path.join(cr, "runtime-scripts-SHA256SUMS")),
            "record_sha256sums_sha256": sha(os.path.join(cr, "SHA256SUMS")),
            "runs": run_meta,
            "evidence_digest": digest,
        },
    }
    if docs:
        meta["docs_commit"], meta["docs_tree"] = docs
        if a.docs_base:
            meta["docs_base"] = a.docs_base
    if v4:
        meta["acceptance"] = acceptance_record(man, not_run)
    with open(os.path.join(a.out, META), "w", encoding="utf-8", newline="\n") as f:
        json.dump(meta, f, indent=2, sort_keys=True)
        f.write("\n")
    data = canonical(a.out, members(a.out))
    with open(os.path.join(a.out, LIST), "wb") as f:
        f.write(data)
    print(hashlib.sha256(data).hexdigest())
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
