#!/usr/bin/env python3
"""LOW-3 tunnel parts on ONE disposable guest (root): L2 (local MCP
alternative), the tunnel paths of L13 and the tunnel part of L9.

Reuses release/tunnel-smoke/tunnel_smoke.py (copied next to this file by the
driver) for the operate setup (accounts sinter-runner, sinter-mcp, sapprover,
sinter-ro, sinter-w, store /var/lib/sinter-apply, per-run approver test key,
pinned host key of localhost) and for its MCP, approver and runner drivers.
It reconfigures the guest's operate setup: never run it on a long-lived VM
(DRAFT §5.6: not on the aarch64 Lima VM). Requires SNLOW3_DISPOSABLE=yes.

  low3_tunnel.py --sinter FILE [--old-sinter FILE] --parts l2,l13,l9
                 --recipe-dir DIR --work DIR

Parts (expected values: the plan; this script prints observations only):
  l2   REMAINING_PLAN:400, DRAFT:211, ACCPREP §3 (:90-97). The CT recipe
       (checks/ct/chrony-accept.yaml) under a policy with the CT values
       (checks/ct/policy.toml.sample: file + service, /etc/chrony.conf,
       chronyd, max_resources 2, expiry 30; accounts, recipe root and target
       name are the smoke's): sinter_request_apply over stdio
       (`sinter mcp --profile operate`, src/main.rs:713-731), `sinter approve
       --show` / `--sign` on a pseudo-terminal (src/main.rs:246-275), `sinter
       runner --once` (src/main.rs:283-296), sinter_get_run
       (src/operate/tools.rs:214, :299-330); twice (the second run is the
       idempotency observation). /etc/chrony.conf and chronyd are restored
       from the copy taken before. At best this is "L2: PASS (local MCP)";
       "ChatGPT Tunnel production" stays NOT VERIFIED (ACCPREP §3).
  l13  REMAINING_PLAN:411: a `command` recipe through the tunnel request
       tool, the approver (the plain request with the command recipe in its
       place) and the runner (the plain snapshot with the command recipe,
       signed with the test key), as tunnel_smoke does for its "command"
       case, on this real host.
  l9   REMAINING_PLAN:407, DRAFT:218: a request (`/1`) and an approval body
       (`/2`) made by the frozen v1.17.1 (--old-sinter, SHA-256 checked by
       g-l9-local.sh), then given to the approver and runner under test; and
       the two old schemas no frozen binary writes (request `/2`, approval
       body `/3`, src/operate/mod.rs:77, :85) made synthetically by rewriting
       the schema of a v1.18.0 artifact (low3_helpers.rewrite_request /
       rewrite_snapshot), labelled "synthetic".
Exit: 0 every part ran (not a verdict), 1 a part could not run, 3 stopped.
"""
import argparse
import copy
import json
import os
import re
import secrets
import shutil
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import low3_helpers as lh  # noqa: E402
import tunnel_smoke as ts  # noqa: E402

TARGET = ts.TARGET_ROOT
OLD_EXE = "/usr/local/libexec/snlow3/sinter-1.17.1"
CHRONY = "/etc/chrony.conf"


def recipe(path_name, content):
    return ("version: 1\nresources:\n  - id: f\n    type: file\n    with: { path: %s%s, mode: \"0644\", content: \"%s\\n\" }\n"
            % (TARGET, path_name, content))


RECIPES = {
    "low3-plain": recipe("low3-plain.conf", "snlow3 tunnel plain"),
    "low3-command": "version: 1\nresources:\n  - id: cmd\n    type: command\n    with:\n      program: /usr/bin/touch\n"
                    "      args: [\"%slow3-command.conf\"]\n" % TARGET,
    "low3-l9-old": recipe("low3-l9-old.conf", "snlow3 l9 old"),
    "low3-l9-new": recipe("low3-l9-new.conf", "snlow3 l9 new"),
    "low3-l9-forged": recipe("low3-l9-forged.conf", "snlow3 l9 forged"),
}


def out(line):
    print(line, flush=True)


def obs(case, text):
    out("OBS %s %s" % (case, text))


def expect(case, text, ref):
    out("EXPECT %s %s [%s]" % (case, text, ref))


def show(o):
    """An observation dict of tunnel_smoke (outcome, reason, side_effects)."""
    s = "outcome=%s" % o.get("outcome")
    if o.get("reason"):
        s += " reason=[%s]" % lh.redact(o["reason"])
    if o.get("side_effects"):
        s += " side_effects=[%s]" % "; ".join(o["side_effects"])
    return s


def write_root_file(path, text, group="root", mode=0o644):
    with open(path + ".low3", "w") as f:
        f.write(text)
    ts.must(["/usr/bin/chown", "root:" + group, path + ".low3"], "chown " + os.path.basename(path))
    os.chmod(path + ".low3", mode)
    os.replace(path + ".low3", path)


def ct_policy(a):
    return ("[operate]\nenabled = true\nrunner_user = \"%s\"\nmcp_user = \"%s\"\napprover_user = \"%s\"\n"
            "runview_group = \"%s\"\nrecipe_roots = [\"%s\"]\ndefault_expiry_minutes = 30\n\n"
            "[approval]\nrequire_sk = []\naccept_non_sk_keys = true\n\n"
            "[targets.lo]\nread_ssh_user = \"%s\"\nwrite_ssh_user = \"%s\"\nresource_types = [\"file\", \"service\"]\n"
            "paths = [\"%s\"]\nservices = [\"chronyd\"]\nprincipals = [\"smoke\"]\nmax_resources = 2\n"
            % (a.runner_user, a.mcp_user, a.approver, a.runview_group, ts.RECIPE_ROOT, a.read_user, a.write_user, CHRONY))


def mcp_call(sm, tool, args):
    """One tools/call over stdio as the MCP account. Returns (outcome, text):
    outcome accepted | refused | error, text the tool's text content."""
    a = sm.a
    msgs = [{"jsonrpc": "2.0", "id": 0, "method": "initialize",
             "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "low3", "version": "1"}}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": tool, "arguments": args}}]
    argv = ts.as_user(a.mcp_user, ts.home_of(a.mcp_user),
                      [sm.exe, "mcp", "--profile", "operate", "--store", sm.store, "--targets-file", sm.targets_file])
    rc, so, se = ts.run(argv, timeout=300, input_text="".join(json.dumps(m) + "\n" for m in msgs))
    for line in so.splitlines():
        try:
            j = json.loads(line)
        except ValueError:
            continue
        if j.get("id") != 1:
            continue
        if "error" in j:
            return "refused", json.dumps(j["error"])
        res = j.get("result") or {}
        text = "".join(c.get("text", "") for c in res.get("content") or [] if isinstance(c, dict))
        return ("refused" if res.get("isError") else "accepted"), text
    return "error", "no tools/call response (exit %d): %s" % (rc, ts.short(se))


def keep(work, name, text):
    """Keep an MCP response in the work directory, 64-hex runs redacted;
    returns the number of 64-hex runs it held."""
    with open(os.path.join(work, name), "w") as f:
        f.write(lh.redact(text))
    return lh.count_hex64(text)


def sign_and_place(sm, digest, snap, msg):
    """Sign msg with the per-run approver test key and publish the snapshot,
    as tunnel_smoke.Smoke.forge_runner does."""
    a = sm.a
    ah = ts.home_of(a.approver)
    mf = "%s/.low3-msg" % ah
    sm.write_as(a.approver, a.approver, mf, msg, 0o600)
    ts.must(ts.as_user(a.approver, ah, ["/usr/bin/ssh-keygen", "-Y", "sign", "-f", sm.key, "-n", ts.NS_APPROVAL, mf]),
            "test signature")
    sig = open(mf + ".sig", "rb").read()
    os.remove(mf)
    os.remove(mf + ".sig")
    ad = os.path.join(sm.store, "approvals")
    sm.write_as(a.approver, a.runner_user, os.path.join(ad, digest + ".json"), snap, 0o640)
    sm.write_as(a.approver, a.runner_user, os.path.join(ad, digest + ".sig"), sig, 0o640)


def json_field(path, key):
    try:
        return lh.field(json.load(open(path)), key)
    except (OSError, ValueError):
        return "<unreadable>"


def literal_block(text, key="content"):
    """The `key: |` literal block of a YAML text (the CT recipe's content)."""
    lines, out_l, ind = text.splitlines(), [], None
    for i, l in enumerate(lines):
        if re.match(r"^\s*%s: \|\s*$" % key, l):
            base = len(l) - len(l.lstrip())
            for m in lines[i + 1:]:
                if m.strip() and len(m) - len(m.lstrip()) <= base:
                    break
                if ind is None and m.strip():
                    ind = len(m) - len(m.lstrip())
                out_l.append(m[ind:] if ind is not None and m.strip() else "")
            return "\n".join(out_l).rstrip("\n") + "\n"
    return None


def systemctl(*args):
    return ts.run(["/usr/bin/systemctl"] + list(args))[1].strip()


def unit_marks(unit):
    """MainPID, NRestarts and ActiveEnterTimestampMonotonic of a unit, or
    None when the observation fails (Owner #69 C68-AUDIT-M02: the exit code
    and every value are checked; None compares as UNKNOWN, never as 'no')."""
    try:
        rc, o, _ = ts.run(["/usr/bin/systemctl", "show", "-p", "MainPID,NRestarts,ActiveEnterTimestampMonotonic", unit],
                          timeout=60)
    except (OSError, subprocess.SubprocessError):
        return None
    return lh.unit_marks_parse(rc, o)


def json_record(c, label, text):
    """Field paths of 64-hex runs and forbidden key names of one JSON text
    (Owner #68 M-02: path, type, length, class and counts; never a value)."""
    try:
        doc = json.loads(text)
    except ValueError:
        obs(c, "%s json=unparsable hex64=%d" % (label, lh.count_hex64(text)))
        return None
    paths = lh.hex64_paths(doc)
    for p, typ, n, cls in paths:
        obs(c, "%s hex64 field path=%s type=%s length=%d class=%s" % (label, p, typ, n, cls))
    fk = lh.forbidden_keys(doc)
    obs(c, "%s hex64_fields=%d forbidden_key_names=%d%s" % (label, len(paths), len(fk), (" [" + " ".join(fk) + "]") if fk else ""))
    return doc


def runner_ledger(sm, c, digest):
    """Events of this run in the runner ledger (event names only) and the
    hash chain check by `sinter runs ledger-head` (src/main.rs:354-356,
    5710-5719) as the runner account; the head digest is not printed."""
    ev = []
    try:
        for raw in open(os.path.join(sm.store, "ledger", "runner.jsonl")).read().splitlines():
            try:
                l = json.loads(raw)
            except ValueError:
                ev.append("unparsable")
                continue
            if l.get("approval_digest") == digest:
                ev.append(str(l.get("event")))
    except OSError as e:
        obs(c, "runner ledger unreadable: %s" % e.__class__.__name__)
    obs(c, "runner ledger events of this run: %s" % (" ".join(ev) or "none"))
    rc, o, e = ts.run(ts.as_user(sm.a.runner_user, ts.home_of(sm.a.runner_user),
                                 [sm.exe, "runs", "ledger-head", "--store", sm.store]), timeout=120)
    obs(c, "runs ledger-head rc=%s %s" % (rc, ts.short(lh.redact((o or e).strip()))))


# ------------------------------------------------------------------ parts
def part_l2(sm, a, work, ct_text):
    expect("L2", "Tunnel apply on a real host (signed /3 request, /4 approval, run by the runner): succeeds; "
           "values and digests not displayed", "REMAINING_PLAN:400, DRAFT:211, ACCPREP:90-97")
    out("NOTE L2 local MCP alternative of ACCPREP section 3: at best 'L2: PASS (local MCP)'; "
        "'ChatGPT Tunnel production' stays NOT VERIFIED; formal L2 is CT-6..CT-10 (+ CT-7, CT-13) PASS")
    if not os.path.isfile(CHRONY):
        obs("L2", "not-run: %s missing (Rocky 10 guest expected; nothing is installed)" % CHRONY)
        return False
    st0 = os.stat(CHRONY)
    active0, enabled0 = systemctl("is-active", "chronyd"), systemctl("is-enabled", "chronyd")
    backup = os.path.join(work, "chrony.conf.orig")
    shutil.copy2(CHRONY, backup)
    sha0 = lh.sha256_hex(open(CHRONY, "rb").read())
    want = literal_block(ct_text)
    obs("L2", "chronyd_before active=%s enabled=%s file_sha16=%s recipe_content_known=%s"
        % (active0, enabled0, sha0[:16], "yes" if want else "no"))
    smoke_policy = open(os.path.join(sm.store, "policy.toml")).read()
    try:
        write_root_file(os.path.join(sm.store, "policy.toml"), ct_policy(a))
        for n in (1, 2):
            c = "L2.run%d" % n
            outcome, text = mcp_call(sm, "sinter_request_apply", {"recipe": "ct-chrony.yaml", "targets": ["lo"]})
            h = keep(work, "%s.request.txt" % c, text)
            rid = None
            try:
                rid = json.loads(text).get("request_id")
            except ValueError:
                pass
            obs(c, "request outcome=%s hex64_in_response=%d request_id_returned=%s"
                % (outcome, h, "yes" if isinstance(rid, str) and re.fullmatch(r"[0-9a-f]{32}", rid) else "no"))
            if outcome != "accepted" or not rid:
                obs(c, "request reason=[%s]" % ts.short(lh.redact(text)))
                return False
            obs(c, "stored request %s" % ("schema=" + json_field(os.path.join(sm.store, "requests", rid + ".json"), "schema")))
            o, digest = sm.stage_approver_plain(rid)
            obs(c, "approver %s" % show(o))
            if not digest:
                return False
            obs(c, "approval body schema=%s" % json_field(os.path.join(sm.store, "approvals", digest + ".json"), "approval.schema"))
            m0, f0 = unit_marks("chronyd"), lh.sha256_hex(open(CHRONY, "rb").read())
            sm.run_runner()
            o, events = sm.run_state(digest)
            obs(c, "runner state=%s events=%d reason=[%s]" % (o.get("outcome"), events, lh.redact(o.get("reason") or "")))
            m1 = unit_marks("chronyd")
            obs(c, "chronyd restarted_by_this_run=%s (observation before=%s after=%s; MainPID, NRestarts, "
                   "ActiveEnterTimestampMonotonic compared) file_changed_by_this_run=%s"
                % (lh.unit_marks_compare(m0, m1), "ok" if m0 else "FAILED", "ok" if m1 else "FAILED",
                   "no" if lh.sha256_hex(open(CHRONY, "rb").read()) == f0 else "yes"))
            outcome, text = mcp_call(sm, "sinter_get_run", {"run_id": digest[:32]})
            h = keep(work, "%s.get_run.txt" % c, text)
            obs(c, "get_run outcome=%s hex64_in_response=%d" % (outcome, h))
            doc = json_record(c, "get_run", text)
            for l in lh.change_lines((doc or {}).get("result") if isinstance(doc, dict) else None):
                obs(c, "get_run result %s" % l)
            pub = os.path.join(sm.store, "runs", digest[:32], "public")
            for f in sorted(os.listdir(pub)) if os.path.isdir(pub) else []:
                t = open(os.path.join(pub, f), errors="replace").read()
                obs(c, "public/%s hex64=%d" % (f, lh.count_hex64(t)))
                if f.endswith(".json"):
                    json_record(c, "public/" + f, t)
            runner_ledger(sm, c, digest)
            body = open(CHRONY, "rb").read().decode("utf-8", "replace")
            obs(c, "chrony.conf matches_recipe_content=%s chronyd active=%s enabled=%s"
                % ("yes" if want is not None and body == want else "no", systemctl("is-active", "chronyd"),
                   systemctl("is-enabled", "chronyd")))
        return True
    finally:
        write_root_file(os.path.join(sm.store, "policy.toml"), smoke_policy)
        shutil.copyfile(backup, CHRONY)
        os.chown(CHRONY, st0.st_uid, st0.st_gid)
        os.chmod(CHRONY, st0.st_mode & 0o7777)
        if os.access("/usr/sbin/restorecon", os.X_OK):
            ts.run(["/usr/sbin/restorecon", CHRONY])
        ts.run(["/usr/bin/systemctl", "enable" if enabled0 == "enabled" else "disable", "chronyd"])
        ts.run(["/usr/bin/systemctl", "restart" if active0 == "active" else "stop", "chronyd"])
        obs("L2", "restored file_same=%s active=%s enabled=%s"
            % ("yes" if lh.sha256_hex(open(CHRONY, "rb").read()) == sha0 else "NO", systemctl("is-active", "chronyd"),
               systemctl("is-enabled", "chronyd")))


def plain_approval(sm, case):
    o, rid = sm.stage_request({"id": "low3-plain"})
    obs(case, "plain request %s" % show(o))
    if not rid:
        return None, None
    o, digest = sm.stage_approver_plain(rid)
    obs(case, "plain approver %s" % show(o))
    return rid, digest


def part_l13(sm):
    expect("L13", "command on the approval path (four paths): approval_unusable, reason shown", "REMAINING_PLAN:411, DRAFT:222")
    rid, digest = plain_approval(sm, "L13.tunnel")
    if not digest:
        obs("L13.tunnel", "not-run: no plain approval to build the approver and runner paths from")
        return False
    c = {"id": "low3-command", "recipe": RECIPES["low3-command"], "target_file": TARGET + "low3-command.conf"}
    o, _ = sm.stage_request(c)
    obs("L13.tunnel-request", show(o))
    obs("L13.tunnel-approver", show(sm.stage_approver_forged(c, rid)))
    forged = sm.forge_runner(c, digest)
    sm.run_runner()
    o, events = sm.run_state(forged)
    o["side_effects"] = sm.target_effects(c, False) + (["%d progress events" % events] if events else [])
    obs("L13.tunnel-runner", show(o))
    o, _ = sm.run_state(digest)
    obs("L13.tunnel", "plain run state=%s" % o.get("outcome"))
    return True


def part_l9(sm, old_sinter):
    expect("L9", "old formats (Tunnel request /1, /2; approval body /2, /3): refused, no automatic fallback",
           "REMAINING_PLAN:407, DRAFT:218")
    ran = True
    a = sm.a
    # (a) made by the frozen v1.17.1
    if old_sinter and os.path.isfile(old_sinter):
        os.makedirs(os.path.dirname(OLD_EXE), mode=0o755, exist_ok=True)
        shutil.copyfile(old_sinter, OLD_EXE)
        os.chmod(OLD_EXE, 0o755)
        old = copy.copy(sm)
        old.exe = OLD_EXE
        obs("L9.v1171", "old_binary=%s" % ts.run([OLD_EXE, "--version"])[1].strip())
        o, rid = old.mcp_request("low3-l9-old.yaml")
        obs("L9.v1171", "v1171 request %s" % show(o))
        if rid:
            obs("L9.v1171", "stored request schema=%s" % json_field(os.path.join(sm.store, "requests", rid + ".json"), "schema"))
            rc, text = sm.approve(rid, False)
            obs("L9.request-1", "approver_under_test --show rc=%d text=[%s]" % (rc, ts.short(lh.redact(text))))
            o, dig = old.stage_approver_plain(rid)
            obs("L9.v1171", "v1171 approver %s" % show(o))
            if dig:
                obs("L9.v1171", "approval body schema=%s"
                    % json_field(os.path.join(sm.store, "approvals", dig + ".json"), "approval.schema"))
                sm.run_runner()
                o, events = sm.run_state(dig)
                o["side_effects"] = (["the target file exists"] if os.path.lexists(TARGET + "low3-l9-old.conf") else []) \
                    + (["%d progress events" % events] if events else [])
                obs("L9.approval-2", "runner_under_test %s" % show(o))
            else:
                ran = False
        else:
            ran = False
    else:
        obs("L9.v1171", "not-run: no frozen v1.17.1 binary (g-l9-local.sh installs it after the SHA-256 check)")
        ran = False
    # (b) synthetic request /2 and approval body /3 (no frozen binary writes them)
    o, rid = sm.stage_request({"id": "low3-l9-new"})
    obs("L9.synthetic", "base request %s" % show(o))
    if not rid:
        return False
    plain = open(os.path.join(sm.store, "requests", rid + ".json"), "rb").read()
    nid = secrets.token_hex(16)
    data = lh.rewrite_request(plain, "sinter-operate-request/2", nid)
    sm.write_as(a.mcp_user, a.mcp_user, os.path.join(sm.store, "requests", nid + ".json"), data, 0o644)
    rc, text = sm.approve(nid, False)
    obs("L9.request-2", "synthetic approver_under_test --show rc=%d text=[%s]" % (rc, ts.short(lh.redact(text))))
    o, dig = sm.stage_approver_plain(rid)
    obs("L9.synthetic", "base approver %s" % show(o))
    if not dig:
        return False
    snap = open(os.path.join(sm.store, "approvals", dig + ".json"), "rb").read()
    fd, fsnap, msg = lh.rewrite_snapshot(snap, "sinter-approval/3", "low3-l9-forged.yaml", RECIPES["low3-l9-forged"],
                                         secrets.token_hex(16), secrets.token_hex(16))
    sign_and_place(sm, fd, fsnap, msg)
    sm.run_runner()
    o, events = sm.run_state(fd)
    o["side_effects"] = (["the target file exists"] if os.path.lexists(TARGET + "low3-l9-forged.conf") else []) \
        + (["%d progress events" % events] if events else [])
    obs("L9.approval-3", "synthetic runner_under_test %s" % show(o))
    o, _ = sm.run_state(dig)
    obs("L9.synthetic", "base (genuine /4) run state=%s" % o.get("outcome"))
    return ran


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--sinter", required=True)
    ap.add_argument("--old-sinter")
    ap.add_argument("--parts", required=True)
    ap.add_argument("--recipe-dir", required=True, help="holds ct-chrony.yaml (checks/ct/chrony-accept.yaml)")
    ap.add_argument("--work", required=True)
    a = ap.parse_args(argv)
    parts = [p for p in a.parts.split(",") if p]
    if not parts or any(p not in ("l2", "l13", "l9") for p in parts):
        print("--parts: a comma list of l2, l13, l9", file=sys.stderr)
        return 3
    if os.geteuid() != 0 or os.environ.get("SNLOW3_DISPOSABLE") != "yes":
        print("STOP: run as root on a disposable guest with SNLOW3_DISPOSABLE=yes", file=sys.stderr)
        return 3
    if not os.access("/usr/bin/getfattr", os.X_OK):
        print("STOP: /usr/bin/getfattr missing (documented target prerequisite)", file=sys.stderr)
        return 3
    os.makedirs(a.work, mode=0o700, exist_ok=True)
    ct_text = open(os.path.join(a.recipe_dir, "ct-chrony.yaml")).read()
    sha = lh.sha256_hex(open(a.sinter, "rb").read())
    sa = argparse.Namespace(sinter=a.sinter, sha256=sha, store="/var/lib/sinter-apply", approver="sapprover",
                            read_user="sinter-ro", write_user="sinter-w", runner_user="sinter-runner",
                            mcp_user="sinter-mcp", runview_group="sinter-runview")
    cases = [{"id": k, "recipe": v} for k, v in RECIPES.items()] + [{"id": "ct-chrony", "recipe": ct_text}]
    sm = ts.Smoke(sa, cases)
    rc = 0
    try:
        sm.install_binary()
        sm.setup()
        for line in sm.log:
            out("SETUP %s" % lh.redact(line))
        for p in parts:
            ok = {"l2": lambda: part_l2(sm, sa, a.work, ct_text), "l13": lambda: part_l13(sm),
                  "l9": lambda: part_l9(sm, a.old_sinter)}[p]()
            out("PART %s %s" % (p, "ran" if ok else "incomplete"))
            rc = rc or (0 if ok else 1)
    except ts.Stop as e:
        out("STOP %s" % lh.redact(str(e)))
        rc = 3
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as e:
        out("STOP harness error %s: %s" % (e.__class__.__name__, ts.short(lh.redact(str(e)))))
        rc = 3
    finally:
        sm.cleanup()
        shutil.rmtree(os.path.dirname(OLD_EXE), ignore_errors=True)
        out("CLEANUP approver test key removed; operate setup, accounts and /etc/sinter-smoke stay on this disposable guest")
    out("TUNNEL_DONE rc=%d" % rc)
    return rc


if __name__ == "__main__":
    sys.exit(main())
