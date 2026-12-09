#!/usr/bin/env python3
"""Helpers of the LOW-3 L1..L14 real-host checks (guest side, root).

Pure functions plus a small CLI used by the guest shell scripts. Nothing
here judges a case: it only extracts observations (ids, states, schema
strings, counts) from Sinter's outputs and files, and never prints a
digest, a key, a file body or a synthetic secret:

  low3_helpers.py redact                 stdin -> stdout, 64-hex runs -> <hex64>
  low3_helpers.py head FILE N            first N lines, redacted, each <= 400 chars
  low3_helpers.py hex64 FILE...          FILE count-of-64-hex-runs, per file
  low3_helpers.py count NEEDLEFILE FILE...  FILE count, per file (needles: one per
                                          line in NEEDLEFILE; never printed)
  low3_helpers.py report FILE            a `--format json` plan/apply document:
                                          one line per resource and handler
                                          (id, execution, change, disposition,
                                          unknown; reason only when not sensitive,
                                          redacted)
  low3_helpers.py ledger FILE ID         approval-ledger.jsonl lines of approval ID:
                                          event and the approved_plan_mismatch
                                          summary (ids and categories only)
  low3_helpers.py record FILE            schema strings and counts of a local
                                          approval request or record
  low3_helpers.py field FILE KEY...      a schema-like string field (dotted
                                          path) of a JSON file; values that are
                                          not short identifiers are not printed

The tunnel helpers (rewrite_request, rewrite_snapshot) build the synthetic
old-schema artifacts of L9 (see README.md): what no frozen binary writes.
"""
import hashlib
import json
import re
import sys

HEX64 = re.compile(r"[0-9a-f]{64}")
LINE_MAX = 400
SAFE_FIELD = re.compile(r"[A-Za-z0-9._/@:-]{1,80}")


def redact(text):
    """Replace every run of 64 lowercase hex digits (a digest) by <hex64>."""
    return HEX64.sub("<hex64>", text)


def short_line(line):
    line = redact(line.rstrip("\r\n"))
    return line if len(line) <= LINE_MAX else line[:LINE_MAX] + "..."


def head(text, n):
    return [short_line(l) for l in text.splitlines()[:n]]


def count_hex64(text):
    return len(HEX64.findall(text))


def count_needles(data, needles):
    """Occurrences of any needle (bytes) in data (bytes)."""
    return sum(data.count(n) for n in needles if n)


# Key names an MCP / public run document must not carry (Owner #68 M-02;
# the leak tests of src/operate/tests.rs:366-420 and :7077-7134 check the
# same things: observed content, the approver principal, "owner", boot.id).
FORBIDDEN_KEY = re.compile(r"(?i)(secret|password|passphrase|token|private|boot_?id|owner|principal|content|value)")


def hex64_paths(obj, path="$"):
    """(path, type, length, class) of every JSON string holding a 64-hex run;
    class 'whole' (the string is one 64-hex digest) or 'embedded'. Values are
    never returned (Owner #68 M-02)."""
    out = []
    if isinstance(obj, dict):
        for k in sorted(obj):
            out += hex64_paths(obj[k], "%s.%s" % (path, k if SAFE_FIELD.fullmatch(str(k)) else "<key>"))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            out += hex64_paths(v, "%s[%d]" % (path, i))
    elif isinstance(obj, str) and HEX64.search(obj):
        out.append((path, "string", len(obj), "whole" if HEX64.fullmatch(obj) else "embedded"))
    return out


def forbidden_keys(obj, path="$"):
    """Paths of keys whose name is in FORBIDDEN_KEY (names only)."""
    out = []
    if isinstance(obj, dict):
        for k in sorted(obj):
            kp = "%s.%s" % (path, k if SAFE_FIELD.fullmatch(str(k)) else "<key>")
            if FORBIDDEN_KEY.search(str(k)):
                out.append(kp)
            out += forbidden_keys(obj[k], kp)
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            out += forbidden_keys(v, "%s[%d]" % (path, i))
    return out


def change_lines(obj):
    """'id=<id> change=<c>' for every object with an id and a change, status,
    execution or state field (short identifiers only; anything else is
    shown as <other>)."""
    out = []
    def ident(v):
        return v if isinstance(v, str) and SAFE_FIELD.fullmatch(v) else ("<other>" if v is not None else None)
    def walk(o):
        if isinstance(o, dict):
            if "id" in o and any(k in o for k in ("change", "status", "execution", "state")):
                parts = ["id=%s" % ident(o.get("id"))]
                for k in ("change", "execution", "status", "state"):
                    if k in o:
                        parts.append("%s=%s" % (k, ident(o[k]) if not isinstance(o[k], bool) else o[k]))
                out.append(" ".join(parts))
            for k in sorted(o):
                walk(o[k])
        elif isinstance(o, list):
            for v in o:
                walk(v)
    walk(obj)
    return out


def report_lines(doc):
    """One observation line per resource and handler of a plan/apply JSON
    document (src/output.rs:474-490). The reason of a sensitive resource is
    already <redacted> in the document; reasons are redacted again here."""
    out = []
    res = doc.get("resources") if isinstance(doc, dict) else None
    if res is None and isinstance(doc, dict):
        # a multi-host document keeps one report per host
        for h in doc.get("hosts") or []:
            out += ["host=%s %s" % (h.get("host", "?"), l) for l in report_lines(h)]
        return out
    if isinstance(doc, dict) and "status" in doc:
        out.append("status=%s handlers_pending=%s" % (
            doc.get("status"), ",".join(str(x) for x in doc.get("handlers_pending") or []) or "none"))
    for r in res or []:
        if not isinstance(r, dict):
            continue
        reason = r.get("reason")
        line = "resource id=%s execution=%s change=%s disposition=%s unknown=%s" % (
            r.get("id"), r.get("execution"), r.get("change"), r.get("disposition"), r.get("unknown"))
        if reason:
            line += " reason=%s" % short_line(" ".join(str(reason).split()))
        out.append(line)
    for h in doc.get("handlers") or []:
        if isinstance(h, dict):
            line = "handler id=%s state=%s" % (h.get("id"), h.get("state"))
            if h.get("reason"):
                line += " reason=%s" % short_line(" ".join(str(h.get("reason")).split()))
            out.append(line)
    return out


def ledger_lines(text, approval_id):
    """Events of one approval (src/risk/approval.rs:314-360, main.rs:5440-5470):
    event name and the AB1 summary (approved_plan.rs:462-510: code, resource
    or handler, category, changed, unchanged, not_run, handlers_pending).
    The hash-chain fields are never printed."""
    out = []
    for raw in text.splitlines():
        try:
            l = json.loads(raw)
        except ValueError:
            out.append("unparsable ledger line")
            continue
        if l.get("approval_id") != approval_id:
            continue
        line = "event=%s" % l.get("event")
        m = l.get("approved_plan_mismatch")
        if isinstance(m, dict):
            parts = []
            for k in ("code", "resource", "handler", "category", "changed", "unchanged", "not_run", "handlers_pending"):
                if k in m:
                    v = m[k]
                    parts.append("%s=%s" % (k, ",".join(v) if isinstance(v, list) else v))
            line += " mismatch[" + " ".join(parts) + "]"
        out.append(line)
    return out


def record_lines(doc):
    """Schema strings and counts of a local approval request or record
    (risk/approval.rs:35-40, approved_plan.rs:48-54). No digest, no value."""
    out = []
    c = doc.get("content") if isinstance(doc.get("content"), dict) else None
    out.append("schema=%s" % doc.get("schema"))
    for name, src in (("record", doc), ("content", c)):
        if src is None:
            continue
        if "plan_schema" in src or name == "record":
            out.append("%s.plan_schema=%s" % (name, src.get("plan_schema")))
        if isinstance(src.get("plan"), list):
            out.append("%s.plan_entries=%d" % (name, len(src["plan"])))
        if isinstance(src.get("handlers_pending"), list):
            out.append("%s.handlers_pending=%s" % (name, ",".join(str(x) for x in src["handlers_pending"]) or "none"))
        if "inputs_schema" in src:
            out.append("%s.inputs_schema=%s" % (name, src.get("inputs_schema")))
    return out


def field(doc, path):
    v = doc
    for k in path.split("."):
        if not isinstance(v, dict) or k not in v:
            return "<absent>"
        v = v[k]
    if isinstance(v, str) and SAFE_FIELD.fullmatch(v) and not HEX64.search(v):
        return v
    return "<not shown>"


# ------------------------------------------------- tunnel (L9 synthetic)
def canonical(v):
    """Sinter's canonical JSON, as release/tunnel-smoke/tunnel_smoke.py:70."""
    return json.dumps(v, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_hex(b):
    if isinstance(b, str):
        b = b.encode("utf-8")
    return hashlib.sha256(b).hexdigest()


def rewrite_request(plain_bytes, schema, request_id):
    """A stored v1.18.0 operate request with its `schema` replaced (L9:
    `sinter-operate-request/2`, which no frozen binary writes) and a new
    request id. Refuses a request that is not canonical."""
    req = json.loads(plain_bytes)
    if canonical(req).encode("utf-8") != plain_bytes:
        raise ValueError("the plain request is not canonical")
    req["schema"] = schema
    req["request_id"] = request_id
    return canonical(req).encode("utf-8")


def rewrite_snapshot(plain_snapshot, body_schema, recipe_name, recipe_text, request_id, nonce):
    """A v1.18.0 approval snapshot with another recipe (so that its target
    shows any side effect) and the approval body's `schema` replaced (L9:
    `sinter-approval/3`), body and request kept consistent as
    tunnel_smoke.forge_snapshot does. Returns (digest, snapshot bytes,
    message bytes to sign)."""
    v = json.loads(plain_snapshot)
    if canonical(v).encode("utf-8") != plain_snapshot:
        raise ValueError("the plain snapshot is not canonical")
    if not isinstance(v, dict) or sorted(v) != ["approval", "request", "schema"]:
        raise ValueError("not a snapshot")
    body, req = v["approval"], v["request"]
    sha = sha256_hex(recipe_text)
    req["request_id"] = request_id
    req["recipe"] = {"name": recipe_name, "text": recipe_text, "sha256": sha}
    body["request_id"] = request_id
    body["nonce"] = nonce
    body["recipe_set"] = [{"name": recipe_name, "normalized_sha256": sha}]
    body["schema"] = body_schema
    msg = canonical(body).encode("utf-8")
    snap = canonical({"schema": v["schema"], "approval": body, "request": req}).encode("utf-8")
    return sha256_hex(msg), snap, msg


def _read(path, binary=False):
    with open(path, "rb" if binary else "r", **({} if binary else {"encoding": "utf-8", "errors": "replace"})) as f:
        return f.read()


def main(argv):
    if not argv:
        print(__doc__, file=sys.stderr)
        return 2
    cmd, args = argv[0], argv[1:]
    if cmd == "redact":
        sys.stdout.write(redact(sys.stdin.read()))
    elif cmd == "head":
        try:
            text = _read(args[0])
        except OSError:
            text = ""
        for l in head(text, int(args[1])):
            print(l)
    elif cmd == "hex64":
        for p in args:
            try:
                print("%s %d" % (p, count_hex64(_read(p))))
            except OSError:
                print("%s unreadable" % p)
    elif cmd == "count":
        needles = [l for l in _read(args[0], True).splitlines() if l.strip()]
        for p in args[1:]:
            try:
                print("%s %d" % (p, count_needles(_read(p, True), needles)))
            except OSError:
                print("%s unreadable" % p)
    elif cmd == "report":
        try:
            doc = json.loads(_read(args[0]))
        except (OSError, ValueError):
            print("no json document")
            return 0
        for l in report_lines(doc):
            print(l)
    elif cmd == "ledger":
        try:
            text = _read(args[0])
        except OSError:
            print("no ledger")
            return 0
        for l in ledger_lines(text, args[1]) or ["no ledger line for this approval"]:
            print(l)
    elif cmd == "record":
        try:
            doc = json.loads(_read(args[0]))
        except (OSError, ValueError):
            print("unreadable")
            return 0
        for l in record_lines(doc):
            print(l)
    elif cmd == "field":
        try:
            doc = json.loads(_read(args[0]))
        except (OSError, ValueError):
            print("unreadable")
            return 0
        print(" ".join("%s=%s" % (k, field(doc, k)) for k in args[1:]))
    else:
        print("unknown command %s" % cmd, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
