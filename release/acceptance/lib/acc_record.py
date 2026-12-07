#!/usr/bin/env python3
"""Run records for v1.18.0 acceptance scripts (MIG, checks, CT).

One record per run, `record.json` in the run's evidence directory:

    acc_record.py start  DIR --kind KIND --suite NAME --source-commit SHA
                          --artifact FILE --scripts DIR --env FILE
                          --virt VIRT [--run-id ID]
    acc_record.py step   DIR --id ID --expected TEXT --actual TEXT
                          --verdict VERDICT [--safety] [--exit-code N]
                          [--log FILE]
    acc_record.py finish DIR --secret-residue clean|found|not-checked
                          --cleanup ok|failed|not-run
    acc_record.py check  DIR [--formal --rc-sha256 HEX]

KIND is `formal` (RC artifact), `pre-rc` (candidate before the RC) or
`measure-only` (an isolated test build that admits one unmeasured
environment; never release evidence). VERDICT is one of PASS, FAIL, N/A,
NOT VERIFIED, INFRA_FAILURE. A step marked `--safety` that is FAIL stops
the run (fail-fast): `step` exits 3 and `finish` keeps the overall verdict
FAIL. `check --formal` refuses any record that is not `formal`, so a
measure-only or pre-RC run can never be counted as formal acceptance.
The artifact name must agree with the kind: a measure-only artifact must
carry `MEASURE-ONLY` in its file name and no other kind may. `check`
recomputes the overall verdict from the steps instead of trusting the
stored one, and `finish` writes `record.sha256` beside the record, which
`check` verifies (and `check --formal` requires). `check --formal` also
requires `--rc-sha256`, the SHA-256 of the RC artifact from its build
record, and refuses a record whose artifact digest differs: a renamed copy of
a measure-only build cannot pass as formal. The name check alone is only a
guard against mistakes; record.sha256 sits beside the record without a key,
so the final report must quote the sidecar value and the auditor re-derives
verdicts from the logs.

The record holds digests, verdicts and short texts only. It never stores a
secret: `step` refuses an expected/actual text longer than 400 characters
or containing a line that looks like a key or a password hash, and logs are
referenced by path and SHA-256, not copied.
"""
import argparse
import datetime
import hashlib
import json
import os
import re
import secrets
import sys

VERDICTS = ("PASS", "FAIL", "N/A", "NOT VERIFIED", "INFRA_FAILURE")
KINDS = ("formal", "pre-rc", "measure-only")
SECRETISH = re.compile(
    r"-----BEGIN|PRIVATE KEY|AGE-SECRET-KEY-|\$(?:1|2[abxy]|5|6|7|y|gy)\$|sk-[A-Za-z0-9]{16}|"
    r"(?:password|passphrase|secret|token|api_key)\s*[=:]\s*\S", re.I)
REQUIRED_ENV = ("os.id", "os.version_id", "os.arch")


def now():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def scripts_digest(d):
    out = {}
    for root, _dirs, files in os.walk(d):
        for n in sorted(files):
            p = os.path.join(root, n)
            if os.path.isfile(p) and not os.path.islink(p):
                out[os.path.relpath(p, d)] = sha256_file(p)
    return dict(sorted(out.items()))


def read_env(path):
    env = {}
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.rstrip("\n")
            if "=" in line and not line.startswith("#"):
                k, v = line.split("=", 1)
                env[k.strip()] = v.strip()
    missing = [k for k in REQUIRED_ENV if not env.get(k)]
    if missing:
        raise SystemExit(f"env file lacks {', '.join(missing)}")
    return env


def load(d):
    with open(os.path.join(d, "record.json"), encoding="utf-8") as f:
        return json.load(f)


def save(d, rec):
    tmp = os.path.join(d, ".record.json.tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(rec, f, indent=2, sort_keys=True)
        f.write("\n")
    os.replace(tmp, os.path.join(d, "record.json"))


def safe_text(name, t):
    if len(t) > 400:
        raise SystemExit(f"{name}: longer than 400 characters (put details in a log)")
    if SECRETISH.search(t):
        raise SystemExit(f"{name}: looks like it contains a secret; refused")
    return t


def overall(rec):
    vs = [s["verdict"] for s in rec["steps"]]
    if not vs:
        return "NOT VERIFIED"
    if "FAIL" in vs:
        return "FAIL"
    if "INFRA_FAILURE" in vs:
        return "INFRA_FAILURE"
    if "NOT VERIFIED" in vs:
        return "NOT VERIFIED"
    if all(v == "N/A" for v in vs):
        return "N/A"
    return "PASS"


def final_verdict(rec):
    """Overall verdict from the steps, the residue scan and the cleanup."""
    v = overall(rec)
    if rec.get("secret_residue") == "found":
        return "FAIL"
    if v in ("PASS", "N/A") and (rec.get("secret_residue") != "clean" or rec.get("cleanup") != "ok"):
        return "NOT VERIFIED"
    return v


def kind_name_error(kind, name):
    marked = "MEASURE-ONLY" in name.upper().replace("_", "-")
    if kind == "measure-only" and not marked:
        return "a measure-only artifact must carry MEASURE-ONLY in its file name"
    if kind != "measure-only" and marked:
        return f"artifact {name} is a measure-only build and cannot be used for kind {kind}"
    return None


def cmd_start(a):
    os.makedirs(a.dir, exist_ok=True)
    if os.path.exists(os.path.join(a.dir, "record.json")):
        raise SystemExit("record.json exists: evidence is never overwritten; use a new directory")
    if not re.fullmatch(r"[0-9a-f]{40}", a.source_commit):
        raise SystemExit("--source-commit must be a full 40-hex commit")
    err = kind_name_error(a.kind, os.path.basename(a.artifact))
    if err:
        raise SystemExit(err)
    env = read_env(a.env)
    rec = {
        "schema": "sinter-acceptance-run/1",
        "run_id": a.run_id or f"{now().replace(':', '').replace('-', '')}-{secrets.token_hex(4)}",
        "kind": a.kind,
        "suite": a.suite,
        "source_commit": a.source_commit,
        "artifact": {"name": os.path.basename(a.artifact), "sha256": sha256_file(a.artifact)},
        "scripts": scripts_digest(a.scripts),
        "environment": {"os_id": env["os.id"], "version_id": env["os.version_id"],
                        "arch": env["os.arch"], "virtualization": a.virt,
                        "record_sha256": sha256_file(a.env)},
        "started": now(),
        "steps": [],
        "finished": None,
        "secret_residue": None,
        "cleanup": None,
        "verdict": None,
    }
    if a.kind == "measure-only":
        rec["note"] = "isolated test build admitting an unmeasured environment; not release evidence"
    save(a.dir, rec)
    print(rec["run_id"])
    return 0


def cmd_step(a):
    rec = load(a.dir)
    if rec["finished"]:
        raise SystemExit("run already finished")
    if any(s["safety"] and s["verdict"] == "FAIL" for s in rec["steps"]):
        raise SystemExit("a safety step failed earlier: the run is stopped (fail-fast)")
    if any(s["id"] == a.id for s in rec["steps"]):
        raise SystemExit(f"step {a.id} already recorded")
    step = {"id": a.id, "expected": safe_text("expected", a.expected),
            "actual": safe_text("actual", a.actual), "verdict": a.verdict,
            "safety": a.safety, "exit_code": a.exit_code, "at": now()}
    if a.log:
        step["log"] = {"path": os.path.relpath(os.path.abspath(a.log), os.path.abspath(a.dir)),
                       "sha256": sha256_file(a.log)}
    rec["steps"].append(step)
    save(a.dir, rec)
    if a.safety and a.verdict == "FAIL":
        print(f"SAFETY FAIL at {a.id}: stop the run, keep the evidence, clean up the guest", file=sys.stderr)
        return 3
    return 0


def cmd_finish(a):
    rec = load(a.dir)
    if rec["finished"]:
        raise SystemExit("run already finished")
    rec["finished"] = now()
    rec["secret_residue"] = a.secret_residue
    rec["cleanup"] = a.cleanup
    v = final_verdict(rec)
    rec["verdict"] = v
    save(a.dir, rec)
    with open(os.path.join(a.dir, "record.sha256"), "w", encoding="utf-8") as f:
        f.write(f"{sha256_file(os.path.join(a.dir, 'record.json'))}  record.json\n")
    print(v)
    return 0 if v in ("PASS", "N/A") else 1


def cmd_check(a):
    rec = load(a.dir)
    errs = []
    if rec.get("schema") != "sinter-acceptance-run/1":
        errs.append("unknown schema")
    if rec.get("kind") not in KINDS:
        errs.append("unknown kind")
    if a.formal and rec.get("kind") != "formal":
        errs.append(f"kind {rec.get('kind')} is not formal acceptance evidence")
    err = kind_name_error(rec.get("kind"), (rec.get("artifact") or {}).get("name", ""))
    if err:
        errs.append(err)
    side = os.path.join(a.dir, "record.sha256")
    if os.path.isfile(side):
        with open(side, encoding="utf-8") as f:
            want = f.read().split()[:1]
        if want != [sha256_file(os.path.join(a.dir, "record.json"))]:
            errs.append("record.json does not match record.sha256 (edited after finish)")
    elif a.formal:
        errs.append("record.sha256 missing")
    if a.formal:
        got = (rec.get("artifact") or {}).get("sha256")
        if not a.rc_sha256 or not re.fullmatch(r"[0-9a-f]{64}", a.rc_sha256):
            errs.append("--formal needs --rc-sha256 <64-hex SHA-256 of the RC artifact>")
        elif got != a.rc_sha256:
            errs.append("artifact SHA-256 is not the RC artifact's")
    for s in rec.get("steps", []):
        if s.get("verdict") not in VERDICTS:
            errs.append(f"step {s.get('id')}: unknown verdict")
        if "log" in s:
            p = os.path.join(a.dir, s["log"]["path"])
            if not os.path.isfile(p) or sha256_file(p) != s["log"]["sha256"]:
                errs.append(f"step {s.get('id')}: log missing or changed")
    if not rec.get("finished"):
        errs.append("run not finished")
    elif rec.get("verdict") not in VERDICTS:
        errs.append("unknown overall verdict")
    elif rec.get("verdict") != final_verdict(rec):
        errs.append(f"stored verdict {rec.get('verdict')} differs from the recomputed {final_verdict(rec)}")
    for e in errs:
        print(f"ERROR {e}")
    print(f"{rec.get('run_id')}: kind={rec.get('kind')} verdict={rec.get('verdict')} "
          f"steps={len(rec.get('steps', []))} errors={len(errs)}")
    return 1 if errs else 0


def main(argv):
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("start")
    s.add_argument("dir")
    s.add_argument("--kind", choices=KINDS, required=True)
    s.add_argument("--suite", required=True)
    s.add_argument("--source-commit", required=True)
    s.add_argument("--artifact", required=True)
    s.add_argument("--scripts", required=True)
    s.add_argument("--env", required=True)
    s.add_argument("--virt", required=True)
    s.add_argument("--run-id")
    s = sub.add_parser("step")
    s.add_argument("dir")
    s.add_argument("--id", required=True)
    s.add_argument("--expected", required=True)
    s.add_argument("--actual", required=True)
    s.add_argument("--verdict", choices=VERDICTS, required=True)
    s.add_argument("--safety", action="store_true")
    s.add_argument("--exit-code", type=int)
    s.add_argument("--log")
    s = sub.add_parser("finish")
    s.add_argument("dir")
    s.add_argument("--secret-residue", choices=("clean", "found", "not-checked"), required=True)
    s.add_argument("--cleanup", choices=("ok", "failed", "not-run"), required=True)
    s = sub.add_parser("check")
    s.add_argument("dir")
    s.add_argument("--formal", action="store_true")
    s.add_argument("--rc-sha256")
    a = p.parse_args(argv[1:])
    return {"start": cmd_start, "step": cmd_step, "finish": cmd_finish, "check": cmd_check}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
