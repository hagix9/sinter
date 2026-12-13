#!/usr/bin/env python3
"""The result seal of one acceptance orchestrator run (v1.18.1 Phase 6-A-R1, P6A-M01).

The orchestrator writes its records of a run into its own run directory: the per-target rows
(accept-summary.tsv, not-started.tsv), its log (orchestrator.log), its exit record
(orchestrator-exit.txt), the aggregator's output (summary.out) and JSON (acceptance-summary.json), and
one evidence check per target (<run>.sums-check). Any of those writes can fail after the aggregator has
already saved an ALL-PASS JSON, and a failed write cannot always be corrected. So the run's result is
provisional until this seal exists:

  write   --run-dir D --run TAG --exit N --original-rc O
          checks that every record agrees (the JSON verdict and exit, the summary line, the exit record,
          the last log line) and only then writes RESULT-SEAL.json: the run, its verdict and exit, and the
          SHA-256 of every file of the run directory. Temporary file, synced, then linked (never
          overwritten), read back and verified. Exit 0 sealed, 3 not sealed.
  verify  --run-dir D --run TAG [--require-verdict V]
          what formal adoption runs: the seal exists and is well formed, names this run, the directory
          holds exactly the files it lists with the same SHA-256, and every record still agrees. Exit 0
          ACCEPTANCE-SEAL OK, 3 REFUSED (64 usage).

A run without a seal that verifies is never adopted, whatever its JSON says. A sealed FAIL, NOT-RUN or
INDETERMINATE is a valid record of that verdict; only a verified ALL-PASS seal can carry a formal pass
(--require-verdict ALL-PASS). The seal is not a signature: it binds the records to each other and makes a
later change visible; the trust in the directory itself comes from the evidence handling around it.
"""
import argparse
import hashlib
import json
import os
import re
import sys

SEAL = "RESULT-SEAL.json"
SCHEMA = "acceptance-seal/1"
EXIT = {"ALL-PASS": 0, "FAIL": 1, "PARTIAL-PASS": 2, "INDETERMINATE": 3, "NOT-RUN": 4}
REQUIRED = ("accept-summary.tsv", "not-started.tsv", "orchestrator.log", "orchestrator-exit.txt",
            "summary.out", "acceptance-summary.json")
RUN_TAG = re.compile(r"^[0-9A-Za-z_-][0-9A-Za-z._-]*$")
HEX64 = re.compile(r"^[0-9a-f]{64}$")
OTHER = re.compile(r"^[0-9A-Za-z][0-9A-Za-z._-]*\.sums-check$")


class Refused(Exception):
    pass


def sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 16), b""):
            h.update(b)
    return h.hexdigest()


def read(path):
    with open(path, "r", encoding="utf-8") as f:
        return f.read()


def files_of(d):
    """the regular files of the run directory (the seal excluded); anything else refuses"""
    out = []
    for n in sorted(os.listdir(d)):
        p = os.path.join(d, n)
        if n == SEAL:
            continue
        if os.path.islink(p) or not os.path.isfile(p):
            raise Refused("%s is not a regular file" % n)
        if n not in REQUIRED and not OTHER.match(n):
            raise Refused("unexpected file %s in the run directory" % n)
        out.append(n)
    for n in REQUIRED:
        if n not in out:
            raise Refused("%s is missing" % n)
    return out


def consistent(d, run, verdict, code, orig):
    """every record of the run agrees with (verdict, code, orig); raises Refused otherwise"""
    if verdict not in EXIT or EXIT[verdict] != code:
        raise Refused("verdict %r and exit %r do not belong together" % (verdict, code))
    try:
        js = json.loads(read(os.path.join(d, "acceptance-summary.json")))
    except (OSError, ValueError, UnicodeDecodeError) as e:
        raise Refused("the JSON summary cannot be read (%s)" % type(e).__name__)
    if not isinstance(js, dict):
        raise Refused("the JSON summary is not an object")
    v, e, o = js.get("verdict"), js.get("exit"), js.get("orchestrator_rc")
    if not (isinstance(v, str) and type(e) is int and type(o) is int):
        raise Refused("the JSON summary has no verdict, exit and orchestrator_rc of the right types")
    if (v, e, o) != (verdict, code, orig):
        raise Refused("the JSON summary says %s exit %d original %d, the run %s exit %d original %d"
                      % (v, e, o, verdict, code, orig))
    lines = [ln for ln in read(os.path.join(d, "summary.out")).splitlines() if ln.startswith("ACCEPTANCE-SUMMARY ")]
    if len(lines) != 1 or not re.match(r"^ACCEPTANCE-SUMMARY %s .*json=saved$" % re.escape(verdict), lines[0]):
        raise Refused("summary.out does not hold exactly one ACCEPTANCE-SUMMARY %s ... json=saved line" % verdict)
    rec = read(os.path.join(d, "orchestrator-exit.txt")).splitlines()
    if rec != ["run=%s original_rc=%d" % (run, orig), "run=%s final_rc=%d" % (run, code)]:
        raise Refused("the exit record is not the two lines of this run with final_rc=%d" % code)
    log = read(os.path.join(d, "orchestrator.log")).splitlines()
    ends = [ln for ln in log if " ORCHESTRATOR-EXIT " in ln]
    want = re.compile(r"^\S+ ORCHESTRATOR-EXIT original_rc=%d exit=%d run=%s$" % (orig, code, re.escape(run)))
    if len(ends) != 1 or not log or log[-1] != ends[0] or not want.match(ends[0]):
        raise Refused("the log does not end with the single ORCHESTRATOR-EXIT line of exit %d" % code)


def check_run(d, run):
    if not RUN_TAG.match(run or ""):
        raise Refused("bad run tag")
    if os.path.basename(os.path.normpath(d)) != run:
        raise Refused("the run directory is not runs/%s" % run)
    if os.path.islink(d) or not os.path.isdir(d):
        raise Refused("the run directory is not a directory")


def write(d, run, code, orig):
    check_run(d, run)
    if os.path.lexists(os.path.join(d, SEAL)):
        raise Refused("a seal already exists")
    verdict = {v: k for k, v in EXIT.items()}.get(code)
    if verdict is None:
        raise Refused("exit %r is not 0-4" % code)
    consistent(d, run, verdict, code, orig)
    names = files_of(d)
    seal = {"schema": SCHEMA, "run": run, "verdict": verdict, "exit": code, "original_rc": orig,
            "files": {n: sha(os.path.join(d, n)) for n in names}}
    path = os.path.join(d, SEAL)
    tmp = os.path.join(d, ".%s.tmp-%d" % (SEAL, os.getpid()))
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as h:
            json.dump(seal, h, indent=1, sort_keys=True)
            h.write("\n")
            h.flush()
            os.fsync(h.fileno())
        os.link(tmp, path)
    finally:
        try:
            os.unlink(tmp)
        except OSError:
            pass
    verify(d, run, None)
    return seal


def verify(d, run, require):
    check_run(d, run)
    p = os.path.join(d, SEAL)
    if os.path.islink(p) or not os.path.isfile(p):
        raise Refused("no seal: the run's result is provisional and is not adopted")
    try:
        s = json.loads(read(p))
    except (OSError, ValueError, UnicodeDecodeError) as e:
        raise Refused("the seal cannot be read (%s)" % type(e).__name__)
    if not isinstance(s, dict) or set(s) != {"schema", "run", "verdict", "exit", "original_rc", "files"}:
        raise Refused("the seal does not have exactly the fields of %s" % SCHEMA)
    if s["schema"] != SCHEMA:
        raise Refused("unknown seal schema %r" % s["schema"])
    if s["run"] != run:
        raise Refused("the seal is for run %r, not %r" % (s["run"], run))
    if not (isinstance(s["verdict"], str) and type(s["exit"]) is int and type(s["original_rc"]) is int
            and isinstance(s["files"], dict)):
        raise Refused("the seal fields have the wrong types")
    names = files_of(d)
    if sorted(s["files"]) != names:
        raise Refused("the run directory does not hold exactly the sealed files")
    for n in names:
        if not (isinstance(s["files"][n], str) and HEX64.match(s["files"][n])):
            raise Refused("the seal digest of %s is malformed" % n)
        if sha(os.path.join(d, n)) != s["files"][n]:
            raise Refused("%s changed after the seal" % n)
    consistent(d, run, s["verdict"], s["exit"], s["original_rc"])
    if require is not None and s["verdict"] != require:
        raise Refused("the sealed verdict is %s, not %s" % (s["verdict"], require))
    return s


def main(argv):
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd")
    w = sub.add_parser("write")
    v = sub.add_parser("verify")
    for x in (w, v):
        x.add_argument("--run-dir", required=True)
        x.add_argument("--run", required=True)
    w.add_argument("--exit", required=True)
    w.add_argument("--original-rc", required=True)
    v.add_argument("--require-verdict", choices=sorted(EXIT))
    try:
        a = ap.parse_args(argv)
    except SystemExit:
        return 64
    if a.cmd is None:
        print("ACCEPTANCE-SEAL usage: write | verify")
        return 64
    try:
        if a.cmd == "write":
            if not (a.exit.isdigit() and a.original_rc.isdigit() and int(a.original_rc) <= 255):
                raise Refused("exit and original rc must be exit statuses")
            s = write(a.run_dir, a.run, int(a.exit), int(a.original_rc))
            print("ACCEPTANCE-SEAL SEALED run=%s verdict=%s exit=%d" % (s["run"], s["verdict"], s["exit"]))
        else:
            s = verify(a.run_dir, a.run, a.require_verdict)
            print("ACCEPTANCE-SEAL OK run=%s verdict=%s exit=%d" % (s["run"], s["verdict"], s["exit"]))
        return 0
    except (Refused, OSError, UnicodeDecodeError) as e:
        print("ACCEPTANCE-SEAL REFUSED %s" % (e if isinstance(e, Refused) else type(e).__name__))
        return 3


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
