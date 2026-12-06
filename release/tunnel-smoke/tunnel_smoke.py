#!/usr/bin/env python3
"""Tunnel Apply refusal smoke with a frozen sinter binary (LOW-TEST-1).

Remaining plan section 12.1 L15; ADR 0005; low3-approval-binding.md. A
smoke test, not formal acceptance: it runs the real request tool
(`sinter mcp --profile operate` as the MCP account), the real approver CLI
(`sinter approve --show/--sign` as the approver, on a pseudo-terminal) and
the real runner (`sinter runner --once` as the runner account) of one frozen
binary on a disposable Linux test VM, and checks each stage against
cases.json:

  request        the MCP request tool accepts or refuses the published recipe;
  approver       the approver CLI accepts the plain request, and refuses a
                 request file the smoke writes for each refusal case (the plain
                 request with the case's published recipe in place of its own);
  runner         the runner applies the plain approval, and refuses a snapshot
                 the smoke signs with the per-run test approver key for each
                 refusal case (the plain snapshot with the case's recipe): the
                 runner's own refusal, which a real approver never signs;
  local_request  `sinter plan --approval-request` (the local approval path)
                 accepts or refuses the recipe (only where cases.json says).

No other host is contacted: a refusal happens before any contact, and the
plain case plans and applies over SSH to this VM itself (localhost, the
pinned host key). The real-host Tunnel Apply (L2) and the other L1-L14
checks stay in formal acceptance.

The smoke reconfigures the operate setup of the VM it runs on (accounts,
store, policy, keys under the test names): run it only on a disposable test
VM, as root, with SINTER_TUNNEL_SMOKE_DISPOSABLE=yes. Key material and
approval digests are never written to the output directory.

usage: tunnel_smoke.py run --sinter FILE --sha256 HEX --out DIR [options]
exit:  0 every stage PASS, 1 a stage FAIL, 3 stopped (precondition or harness
       error: nothing is judged).
"""

import argparse
import hashlib
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import time

EXIT_PASS, EXIT_FAIL, EXIT_STOP = 0, 1, 3
CASES_SCHEMA = "sinter-tunnel-smoke-cases/1"
STAGES = ("request", "approver", "runner", "local_request")
EXPECTS = {
    "request": ("accepted", "refused"),
    "approver": ("accepted", "refused"),
    "runner": ("succeeded", "refused"),
    "local_request": ("accepted", "refused", "skip"),
}
TARGET_ROOT = "/etc/sinter-smoke/target/"
RECIPE_ROOT = "/etc/sinter-smoke/recipes"
NS_APPROVAL = "sinter-approval@1"
REASON_MAX = 600
HERE = os.path.dirname(os.path.abspath(__file__))


class Stop(Exception):
    """A precondition or harness error: the run is not judged."""


# --------------------------------------------------------------- pure helpers
def canonical(v):
    """Sinter's canonical JSON (src/risk/approval.rs canonical): keys sorted,
    no whitespace, strings as serde_json writes them (non-ASCII as UTF-8,
    control characters escaped)."""
    return json.dumps(v, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_hex(b):
    if isinstance(b, str):
        b = b.encode("utf-8")
    return hashlib.sha256(b).hexdigest()


def load_cases(path):
    """The case table, checked (Stop on any defect: an unchecked table is
    never run)."""
    try:
        with open(path, encoding="utf-8") as f:
            doc = json.load(f)
    except (OSError, ValueError) as e:
        raise Stop("cases: unreadable (%s)" % e.__class__.__name__)
    if not isinstance(doc, dict) or doc.get("schema") != CASES_SCHEMA or not isinstance(doc.get("cases"), list):
        raise Stop("cases: not a %s document" % CASES_SCHEMA)
    seen = set()
    plain = 0
    for c in doc["cases"]:
        if not isinstance(c, dict) or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,39}", str(c.get("id", ""))):
            raise Stop("cases: an entry without a valid id")
        cid = c["id"]
        if cid in seen:
            raise Stop("cases: %s is listed twice" % cid)
        seen.add(cid)
        if not isinstance(c.get("recipe"), str) or not c["recipe"].startswith("version: 1\n"):
            raise Stop("cases: %s: recipe must be a version 1 recipe text" % cid)
        tf = c.get("target_file")
        if tf is not None and (not isinstance(tf, str) or not tf.startswith(TARGET_ROOT) or "/../" in tf):
            raise Stop("cases: %s: target_file must be under %s" % (cid, TARGET_ROOT))
        for n, t in (c.get("files") or {}).items():
            if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", n) or not isinstance(t, str):
                raise Stop("cases: %s: a published file name or text is invalid" % cid)
        st = c.get("stages")
        if not isinstance(st, dict) or sorted(st) != sorted(STAGES):
            raise Stop("cases: %s: stages must be exactly %s" % (cid, ", ".join(STAGES)))
        for s in STAGES:
            e = st[s]
            if not isinstance(e, dict) or e.get("expect") not in EXPECTS[s]:
                raise Stop("cases: %s: %s expect must be one of %s" % (cid, s, ", ".join(EXPECTS[s])))
            if e["expect"] == "refused":
                ra = e.get("reason_any")
                if not isinstance(ra, list) or not ra or not all(isinstance(x, str) and x.strip() for x in ra):
                    raise Stop("cases: %s: %s: a refusal needs reason_any" % (cid, s))
            if e["expect"] == "skip" and not str(e.get("why", "")).strip():
                raise Stop("cases: %s: %s: a skip needs why" % (cid, s))
        tunnel = [st[s]["expect"] for s in ("request", "approver", "runner")]
        if tunnel == ["accepted", "accepted", "succeeded"]:
            plain += 1
            if c.get("target_file") is None or not isinstance(c.get("target_content"), str):
                raise Stop("cases: %s: the plain case names target_file and target_content" % cid)
        elif tunnel != ["refused", "refused", "refused"]:
            raise Stop("cases: %s: a case is accepted on every tunnel stage (the plain case) or refused on every one" % cid)
    if plain != 1:
        raise Stop("cases: exactly one plain case (accepted, accepted, succeeded) is needed; found %d" % plain)
    return doc["cases"]


def forge_request(plain_bytes, recipe_name, recipe_text, request_id):
    """The plain request with another published recipe: what the approver
    must refuse by its own checks. Returns canonical bytes."""
    req = json.loads(plain_bytes)
    if canonical(req).encode("utf-8") != plain_bytes:
        raise Stop("the plain request is not canonical by this smoke's canonical(); refusing to forge")
    req["request_id"] = request_id
    req["recipe"] = {"name": recipe_name, "text": recipe_text, "sha256": sha256_hex(recipe_text)}
    return canonical(req).encode("utf-8")


def forge_snapshot(plain_snapshot, recipe_name, recipe_text, request_id, nonce):
    """The plain snapshot with another recipe, body and request kept
    consistent (the runner's schema, digest and body-request checks pass), so
    that only the runner's own policy can refuse it. Returns (digest, snapshot
    bytes, message bytes to sign)."""
    v = json.loads(plain_snapshot)
    if canonical(v).encode("utf-8") != plain_snapshot:
        raise Stop("the plain snapshot is not canonical by this smoke's canonical(); refusing to forge")
    if not isinstance(v, dict) or sorted(v) != ["approval", "request", "schema"]:
        raise Stop("the plain snapshot does not have the snapshot shape")
    body, req = v["approval"], v["request"]
    sha = sha256_hex(recipe_text)
    req["request_id"] = request_id
    req["recipe"] = {"name": recipe_name, "text": recipe_text, "sha256": sha}
    body["request_id"] = request_id
    body["nonce"] = nonce
    body["recipe_set"] = [{"name": recipe_name, "normalized_sha256": sha}]
    msg = canonical(body).encode("utf-8")
    snap = canonical({"schema": v["schema"], "approval": body, "request": req}).encode("utf-8")
    return sha256_hex(msg), snap, msg


def short(text):
    t = " ".join(str(text or "").split())
    return t if len(t) <= REASON_MAX else t[:REASON_MAX] + "..."


def tool_error_text(text):
    """The refusal text of an MCP tool error: error.message of the JSON
    body the tool returns (so a reason match sees the product's words, not
    their JSON escaping), else the text itself."""
    try:
        j = json.loads(text)
    except ValueError:
        return text
    e = j.get("error") if isinstance(j, dict) else None
    if isinstance(e, dict) and isinstance(e.get("message"), str):
        return "%s: %s" % (e.get("category"), e["message"])
    return text


def evaluate(expect, obs):
    """(verdict, why) of one stage. obs: outcome (accepted, refused,
    succeeded, other state, error), reason, and side_effects (a list of
    unexpected effects of a refusal: a stored request, a published approval,
    a changed target file, progress events)."""
    want = expect["expect"]
    if want == "skip":
        return "SKIP", expect.get("why", "")
    got = obs.get("outcome")
    effects = obs.get("side_effects") or []
    if want == "refused":
        if got != "refused":
            return "FAIL", "expected a refusal, got %s" % got
        reason = (obs.get("reason") or "").lower()
        if not any(r.lower() in reason for r in expect["reason_any"]):
            return "FAIL", "refused for another reason than %s" % " | ".join(expect["reason_any"])
        if effects:
            return "FAIL", "refused, but: %s" % "; ".join(effects)
        return "PASS", "refused before any contact"
    if got != want:
        return "FAIL", "expected %s, got %s" % (want, got)
    if effects:
        return "FAIL", "%s, but: %s" % (want, "; ".join(effects))
    return "PASS", want


def overall(results):
    if any(r["verdict"] == "FAIL" for r in results):
        return "FAIL"
    return "PASS" if any(r["verdict"] == "PASS" for r in results) else "FAIL"


# --------------------------------------------------------------- host helpers
def run(argv, timeout=300, input_text=None, env=None):
    p = subprocess.run(argv, input=input_text, capture_output=True, text=True, timeout=timeout, env=env)
    return p.returncode, p.stdout, p.stderr


def must(argv, what, timeout=300):
    rc, out, err = run(argv, timeout=timeout)
    if rc != 0:
        raise Stop("%s failed (exit %d): %s" % (what, rc, short(err)))
    return out


def as_user(user, home, argv):
    """argv as `user` with a clean environment and that account's HOME."""
    return ["/usr/sbin/runuser", "-u", user, "--", "/usr/bin/env", "-i", "PATH=/usr/bin:/bin:/usr/sbin:/sbin",
            "HOME=" + home, "LANG=C.UTF-8"] + argv


def home_of(user):
    import pwd
    return pwd.getpwnam(user).pw_dir


def account_exists(user):
    import pwd
    try:
        pwd.getpwnam(user)
        return True
    except KeyError:
        return False


def pty_run(argv, answer_digest, timeout=120):
    """argv on a pseudo-terminal; at the signing prompt answer the first 16
    hex digits of the shown approval digest. Returns (exit, transcript); the
    transcript is not written out (it shows the digest)."""
    import pty
    import select
    pid, fd = pty.fork()
    if pid == 0:
        os.execv(argv[0], argv)
    buf, sent, deadline = b"", False, time.time() + timeout
    while time.time() < deadline:
        r, _, _ = select.select([fd], [], [], 0.5)
        if r:
            try:
                d = os.read(fd, 65536)
            except OSError:
                break
            if not d:
                break
            buf += d
        if answer_digest and not sent and b"to sign: " in buf:
            m = re.findall(rb"approval digest: ([0-9a-f]{64})", buf)
            os.write(fd, ((m[-1][:16].decode() if m else "x") + "\n").encode())
            sent = True
    else:
        os.kill(pid, 9)
    _, st = os.waitpid(pid, 0)
    return os.waitstatus_to_exitcode(st), buf.decode(errors="replace")


class Smoke:
    def __init__(self, a, cases):
        self.a = a
        self.cases = cases
        self.store = a.store
        self.exe = "/usr/local/libexec/sinter-tunnel-smoke/sinter"
        self.results = []
        self.log = []
        self.runner_service_was_active = False
        self.key = None

    def note(self, line):
        self.log.append(line)

    # ---- setup -----------------------------------------------------------
    def install_binary(self):
        os.makedirs(os.path.dirname(self.exe), mode=0o755, exist_ok=True)
        shutil.copyfile(self.a.sinter, self.exe + ".new")
        os.chmod(self.exe + ".new", 0o755)
        os.replace(self.exe + ".new", self.exe)
        if sha256_hex(open(self.exe, "rb").read()) != self.a.sha256:
            raise Stop("the installed binary differs from --sha256")
        self.version = must([self.exe, "--version"], "sinter --version").strip()
        self.note("binary %s sha256 %s" % (self.version, self.a.sha256))

    def ensure_user(self, user):
        if not account_exists(user):
            must(["/usr/sbin/useradd", "--create-home", "--shell", "/bin/bash", user], "useradd " + user)
            self.note("account %s created" % user)

    def setup(self):
        a = self.a
        for u in (a.approver, a.read_user, a.write_user):
            self.ensure_user(u)
        with open("/etc/sudoers.d/91-sinter-tunnel-smoke", "w") as f:
            f.write("%s ALL=(root) NOPASSWD: ALL\n" % a.write_user)
        os.chmod("/etc/sudoers.d/91-sinter-tunnel-smoke", 0o440)
        out = must([self.exe, "runner", "init", "--approver", a.approver, "--store", self.store, "--apply"],
                   "sinter runner init --apply")
        self.note("runner init --apply: done (%d lines)" % len(out.splitlines()))
        rc, out, _ = run(["/usr/bin/systemctl", "is-active", "sinter-runner"])
        self.runner_service_was_active = out.strip() == "active"
        if self.runner_service_was_active:
            must(["/usr/bin/systemctl", "stop", "sinter-runner"], "systemctl stop sinter-runner")
            self.note("sinter-runner.service was active: stopped for the smoke, restarted at the end")
        mcp_home, run_home = home_of(a.mcp_user), home_of(a.runner_user)
        rkey = os.path.join(mcp_home, ".ssh", "id_ed25519")
        if not os.path.isdir(os.path.dirname(rkey)):
            must(["/usr/bin/install", "-d", "-m", "0700", "-o", a.mcp_user, "-g", a.mcp_user, os.path.dirname(rkey)], "mcp .ssh")
        if not os.path.exists(rkey):
            must(as_user(a.mcp_user, mcp_home, ["/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C",
                                                "sinter-smoke-read", "-f", rkey]), "read key")
        wkey = os.path.join(run_home, ".ssh", "id_ed25519")
        for user, pub, opt in ((a.read_user, rkey + ".pub", "restrict "), (a.write_user, wkey + ".pub", "")):
            h = home_of(user)
            must(["/usr/bin/install", "-d", "-m", "0700", "-o", user, "-g", user, h + "/.ssh"], "%s .ssh" % user)
            line = opt + open(pub).read().strip() + "\n"
            with open(h + "/.ssh/authorized_keys", "w") as f:
                f.write(line)
            must(["/usr/bin/chown", "%s:%s" % (user, user), h + "/.ssh/authorized_keys"], "chown authorized_keys")
            os.chmod(h + "/.ssh/authorized_keys", 0o600)
        kh = must(["/usr/bin/ssh-keyscan", "-t", "ed25519", "localhost"], "ssh-keyscan localhost", timeout=60)
        kh = "".join(l + "\n" for l in kh.splitlines() if l and not l.startswith("#"))
        if len(kh.splitlines()) != 1:
            raise Stop("ssh-keyscan localhost did not return exactly one ed25519 key (sshd on localhost is required)")
        import base64
        host_key_sha = sha256_hex(base64.b64decode(kh.split()[2]))
        for user, h in ((a.runner_user, run_home), (a.mcp_user, mcp_home)):
            p = h + "/.ssh/known_hosts"
            with open(p, "w") as f:
                f.write(kh)
            must(["/usr/bin/chown", "%s:%s" % (user, user), p], "chown known_hosts")
            os.chmod(p, 0o600)
        wpub = open(wkey + ".pub").read().split()[1]
        write_key_sha = sha256_hex(base64.b64decode(wpub))
        # the per-run approver test key (non-sk; accepted only by this test policy)
        ah = home_of(a.approver)
        must(["/usr/bin/install", "-d", "-m", "0700", "-o", a.approver, "-g", a.approver, ah + "/.ssh"], "approver .ssh")
        self.key = "%s/.ssh/sinter-tunnel-smoke-%s" % (ah, secrets.token_hex(4))
        must(as_user(a.approver, ah, ["/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "sinter-tunnel-smoke",
                                       "-f", self.key]), "approver test key")
        apub = open(self.key + ".pub").read().split()
        exe_text = open(os.path.join(self.store, "executor.toml")).read()
        m = re.search(r'^runner_id = "([0-9a-f]{32})"$', exe_text, re.M)
        if not m:
            raise Stop("executor.toml has no runner_id (sinter runner init writes one)")
        S = self.store
        policy = (
            "[operate]\nenabled = true\nrunner_user = \"%s\"\nmcp_user = \"%s\"\napprover_user = \"%s\"\n"
            "runview_group = \"%s\"\nrecipe_roots = [\"%s\"]\n\n"
            "[approval]\nrequire_sk = []\nrequire_verify_required = []\naccept_non_sk_keys = true\n\n"
            "[targets.lo]\nread_ssh_user = \"%s\"\nwrite_ssh_user = \"%s\"\nresource_types = [\"file\", \"directory\"]\n"
            "paths = [\"%s**\"]\nprincipals = [\"smoke\"]\n"
            % (a.runner_user, a.mcp_user, a.approver, a.runview_group, RECIPE_ROOT, a.read_user, a.write_user, TARGET_ROOT))
        executor = (
            "runner_id = \"%s\"\nwrite_key = \"%s\"\nwrite_key_sha256 = \"%s\"\nknown_hosts = \"%s\"\n\n"
            "[targets.lo]\nhost = \"localhost\"\nport = 22\nssh_user = \"%s\"\nsudo = true\nhost_key_sha256 = \"%s\"\n"
            % (m.group(1), wkey, write_key_sha, run_home + "/.ssh/known_hosts", a.write_user, host_key_sha))
        signers = "smoke namespaces=\"sinter-approval@1,sinter-cancel@1\" %s %s\n" % (apub[0], apub[1])
        for name, text, group, mode in (("policy.toml", policy, "root", 0o644), ("allowed_signers", signers, "root", 0o644),
                                        ("executor.toml", executor, a.runner_user, 0o640)):
            p = os.path.join(S, name)
            with open(p + ".smoke", "w") as f:
                f.write(text)
            must(["/usr/bin/chown", "root:" + group, p + ".smoke"], "chown " + name)
            os.chmod(p + ".smoke", mode)
            os.replace(p + ".smoke", p)
        targets = ("[targets.lo]\nhost = \"localhost\"\nport = 22\nuser = \"%s\"\nknown_hosts = \"%s\"\n"
                   "identity_files = [\"%s\"]\nsudo = false\n" % (a.read_user, mcp_home + "/.ssh/known_hosts", rkey))
        self.targets_file = mcp_home + "/smoke-targets.toml"
        with open(self.targets_file, "w") as f:
            f.write(targets)
        must(["/usr/bin/chown", "%s:%s" % (a.mcp_user, a.mcp_user), self.targets_file], "chown targets")
        os.chmod(self.targets_file, 0o600)
        # published recipes (root, 0755/0644) and a fresh target directory
        shutil.rmtree("/etc/sinter-smoke", ignore_errors=True)
        os.makedirs(RECIPE_ROOT, mode=0o755)
        os.makedirs(TARGET_ROOT, mode=0o755)
        for p in ("/etc/sinter-smoke", RECIPE_ROOT, TARGET_ROOT):
            os.chmod(p, 0o755)
        for c in self.cases:
            self.publish(c["id"] + ".yaml", c["recipe"])
            for n, t in (c.get("files") or {}).items():
                self.publish(n, t)
        self.note("store %s configured for the smoke (operate enabled, test policy, one target lo = localhost)" % S)

    def publish(self, name, text):
        p = os.path.join(RECIPE_ROOT, name)
        with open(p, "w", encoding="utf-8") as f:
            f.write(text)
        os.chmod(p, 0o644)

    # ---- stages ----------------------------------------------------------
    def files(self, sub):
        return sorted(os.listdir(os.path.join(self.store, sub)))

    def mcp_request(self, recipe):
        a = self.a
        msgs = [{"jsonrpc": "2.0", "id": 0, "method": "initialize",
                 "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "tunnel-smoke", "version": "1"}}},
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                 "params": {"name": "sinter_request_apply", "arguments": {"recipe": recipe, "targets": ["lo"]}}}]
        argv = as_user(a.mcp_user, home_of(a.mcp_user),
                       [self.exe, "mcp", "--profile", "operate", "--store", self.store, "--targets-file", self.targets_file])
        rc, out, err = run(argv, timeout=300, input_text="".join(json.dumps(m) + "\n" for m in msgs))
        resp = None
        for line in out.splitlines():
            try:
                j = json.loads(line)
            except ValueError:
                continue
            if j.get("id") == 1:
                resp = j
        if resp is None:
            return {"outcome": "error", "reason": "no tools/call response (exit %d): %s" % (rc, short(err))}, None
        if "error" in resp:
            return {"outcome": "refused", "reason": resp["error"].get("message", "")}, None
        res = resp.get("result") or {}
        text = "".join(c.get("text", "") for c in res.get("content") or [] if isinstance(c, dict))
        if res.get("isError"):
            return {"outcome": "refused", "reason": tool_error_text(text)}, None
        try:
            body = json.loads(text)
        except ValueError:
            body = {}
        rid = body.get("request_id")
        if not (isinstance(rid, str) and re.fullmatch(r"[0-9a-f]{32}", rid)):
            return {"outcome": "error", "reason": "accepted without a request id"}, None
        return {"outcome": "accepted", "reason": ""}, rid

    def stage_request(self, c):
        before = self.files("requests")
        obs, rid = self.mcp_request(c["id"] + ".yaml")
        added = sorted(set(self.files("requests")) - set(before))
        if obs["outcome"] == "refused" and added:
            obs["side_effects"] = ["a request was stored"]
        if obs["outcome"] == "accepted" and added != [rid + ".json"]:
            obs["side_effects"] = ["the stored requests do not match the returned id"]
        return obs, rid

    def approve(self, rid, sign):
        a = self.a
        base = [self.exe, "approve", "--store", self.store]
        if not sign:
            rc, out, err = run(as_user(a.approver, home_of(a.approver), base + ["--show", rid]), timeout=120)
            return rc, out + err
        argv = as_user(a.approver, home_of(a.approver), base + ["--sign", rid, "--key", self.key])
        return pty_run(argv, True)

    def stage_approver_plain(self, rid):
        rc, text = self.approve(rid, False)
        if rc != 0:
            return {"outcome": "refused", "reason": short(text)}, None
        before = self.files("approvals")
        rc, text = self.approve(rid, True)
        m = re.findall(r"approved: ([0-9a-f]{64})", text)
        if rc != 0 or len(m) != 1:
            return {"outcome": "refused", "reason": short(re.sub(r"[0-9a-f]{64}", "<digest>", text))}, None
        added = sorted(set(self.files("approvals")) - set(before))
        obs = {"outcome": "accepted", "reason": ""}
        if added != sorted([m[0] + ".json", m[0] + ".sig"]):
            obs["side_effects"] = ["the published approval files do not match the signed digest"]
        return obs, m[0]

    def write_as(self, user, group, path, data, mode):
        tmp = "/root/.sinter-tunnel-smoke.tmp"
        with open(tmp, "wb") as f:
            f.write(data)
        must(["/usr/bin/install", "-m", "%04o" % mode, "-o", user, "-g", group, tmp, path], "install " + os.path.basename(path))
        os.remove(tmp)

    def stage_approver_forged(self, c, plain_rid):
        plain = open(os.path.join(self.store, "requests", plain_rid + ".json"), "rb").read()
        rid = secrets.token_hex(16)
        data = forge_request(plain, c["id"] + ".yaml", c["recipe"], rid)
        a = self.a
        self.write_as(a.mcp_user, a.mcp_user, os.path.join(self.store, "requests", rid + ".json"), data, 0o644)
        before = self.files("approvals")
        rc1, show = self.approve(rid, False)
        rc2, sign = self.approve(rid, True)
        effects = []
        if self.files("approvals") != before:
            effects.append("an approval was published")
        if "to sign: " in sign:
            effects.append("the approver asked for the digest (it got past its checks)")
        if rc1 == 0 or rc2 == 0:
            return {"outcome": "accepted", "reason": "", "side_effects": effects}
        return {"outcome": "refused", "reason": short(show), "side_effects": effects}

    def forge_runner(self, c, plain_digest):
        snap = open(os.path.join(self.store, "approvals", plain_digest + ".json"), "rb").read()
        digest, data, msg = forge_snapshot(snap, c["id"] + ".yaml", c["recipe"], secrets.token_hex(16), secrets.token_hex(16))
        a = self.a
        ah = home_of(a.approver)
        mf = "%s/.sinter-tunnel-smoke-msg" % ah
        self.write_as(a.approver, a.approver, mf, msg, 0o600)
        must(as_user(a.approver, ah, ["/usr/bin/ssh-keygen", "-Y", "sign", "-f", self.key, "-n", NS_APPROVAL, mf]),
             "test signature")
        sig = open(mf + ".sig", "rb").read()
        os.remove(mf)
        os.remove(mf + ".sig")
        ad = os.path.join(self.store, "approvals")
        self.write_as(a.approver, a.runner_user, os.path.join(ad, digest + ".json"), data, 0o640)
        self.write_as(a.approver, a.runner_user, os.path.join(ad, digest + ".sig"), sig, 0o640)
        return digest

    def run_state(self, digest):
        d = os.path.join(self.store, "runs", digest[:32])
        st = {}
        try:
            st = json.load(open(os.path.join(d, "public", "state.json")))
        except (OSError, ValueError):
            return {"outcome": "error", "reason": "no run state"}, 0
        reason = st.get("reason") or ""
        try:
            full = json.load(open(os.path.join(d, "full", "result.json")))
            if isinstance(full, dict) and full.get("reason"):
                reason = full["reason"]
        except (OSError, ValueError):
            pass
        ev = os.path.join(d, "public", "events.jsonl")
        events = len(open(ev).read().splitlines()) if os.path.exists(ev) else 0
        return {"outcome": st.get("state", "error"), "reason": short(reason)}, events

    def run_runner(self):
        a = self.a
        rc, out, err = run(as_user(a.runner_user, home_of(a.runner_user),
                                   [self.exe, "runner", "--store", self.store, "--once"]), timeout=900)
        self.note("runner --once exit %d" % rc)
        return rc

    def local_request(self, c):
        d = "/root/sinter-tunnel-smoke-local/" + c["id"]
        shutil.rmtree(d, ignore_errors=True)
        os.makedirs(d, mode=0o700)
        rc, out, err = run([self.exe, "plan", os.path.join(RECIPE_ROOT, c["id"] + ".yaml"), "--format", "json",
                            "--approval-request", d], timeout=300)
        written = os.listdir(d)
        if rc == 0 and written:
            return {"outcome": "accepted", "reason": ""}
        obs = {"outcome": "refused" if rc != 0 else "error", "reason": short(err or out)}
        if written:
            obs["side_effects"] = ["an approval request was written"]
        return obs

    def record(self, c, stage, obs, extra=None):
        verdict, why = evaluate(c["stages"][stage], obs)
        r = {"case": c["id"], "stage": stage, "expect": c["stages"][stage]["expect"],
             "outcome": obs.get("outcome", "skip"), "verdict": verdict, "why": why, "reason": short(obs.get("reason", ""))}
        if extra:
            r.update(extra)
        self.results.append(r)

    def target_effects(self, c, plain):
        tf = c.get("target_file")
        if not tf:
            return []
        if plain:
            try:
                got = open(tf).read()
            except OSError:
                return ["the target file was not written"]
            return [] if got == c["target_content"] else ["the target file has other content"]
        return ["the target file exists"] if os.path.lexists(tf) else []

    def execute(self):
        plain = [c for c in self.cases if c["stages"]["runner"]["expect"] == "succeeded"][0]
        refusals = [c for c in self.cases if c is not plain]
        # 1. request tool
        obs, plain_rid = self.stage_request(plain)
        self.record(plain, "request", obs)
        for c in refusals:
            self.record(c, "request", self.stage_request(c)[0])
        if not plain_rid:
            raise Stop("the plain request was not stored: the approver and runner stages cannot be built")
        # 2. approver
        obs, plain_digest = self.stage_approver_plain(plain_rid)
        self.record(plain, "approver", obs)
        for c in refusals:
            self.record(c, "approver", self.stage_approver_forged(c, plain_rid))
        if not plain_digest:
            raise Stop("the plain request was not approved: the runner stage cannot be built")
        # 3. local approval path (before the runner applies the plain recipe, so that it plans a change)
        for c in self.cases:
            if c["stages"]["local_request"]["expect"] == "skip":
                self.record(c, "local_request", {})
            else:
                self.record(c, "local_request", self.local_request(c))
        # 4. runner: the plain approval and one test-signed snapshot per refusal case
        forged = {c["id"]: self.forge_runner(c, plain_digest) for c in refusals}
        self.run_runner()
        obs, events = self.run_state(plain_digest)
        obs["side_effects"] = self.target_effects(plain, True)
        self.record(plain, "runner", obs)
        for c in refusals:
            obs, events = self.run_state(forged[c["id"]])
            eff = self.target_effects(c, False)
            if events:
                eff.append("%d progress events" % events)
            obs["side_effects"] = eff
            self.record(c, "runner", obs)

    def cleanup(self):
        if self.key:
            for p in (self.key, self.key + ".pub"):
                if os.path.exists(p):
                    os.remove(p)
        if self.runner_service_was_active:
            rc, _, _ = run(["/usr/bin/systemctl", "start", "sinter-runner"])
            self.note("sinter-runner.service restarted (exit %d)" % rc)


def environment():
    def first(argv):
        try:
            return run(argv, timeout=30)[1].strip()
        except (OSError, subprocess.SubprocessError):
            return "unknown"
    osr = {}
    try:
        for line in open("/etc/os-release"):
            k, _, v = line.strip().partition("=")
            osr[k] = v.strip('"')
    except OSError:
        pass
    return {"os": "%s %s" % (osr.get("ID", "?"), osr.get("VERSION_ID", "?")), "arch": os.uname().machine,
            "virt": first(["/usr/bin/systemd-detect-virt"]) or "none",
            "selinux": first(["/usr/sbin/getenforce"]) if os.path.exists("/usr/sbin/getenforce") else "absent"}


def write_out(out, meta, results, log):
    os.makedirs(out, exist_ok=True)
    with open(os.path.join(out, "results.jsonl"), "w") as f:
        for r in results:
            f.write(json.dumps(r, sort_keys=True) + "\n")
    lines = ["== tunnel-smoke %s" % " ".join("%s=%s" % (k, "_".join(str(meta[k]).split())) for k in sorted(meta))]
    for r in results:
        lines.append("== tunnel-smoke %s %s %s (%s; expect %s, got %s)" % (r["case"], r["stage"], r["verdict"], r["why"],
                                                                          r["expect"], r["outcome"]))
    lines += ["-- " + l for l in log]
    lines.append("== tunnel-smoke overall %s" % meta.get("overall", "STOP"))
    with open(os.path.join(out, "summary.txt"), "w") as f:
        f.write("\n".join(lines) + "\n")
    names = sorted(n for n in os.listdir(out) if n != "SHA256SUMS")
    with open(os.path.join(out, "SHA256SUMS"), "w") as f:
        for n in names:
            f.write("%s  %s\n" % (sha256_hex(open(os.path.join(out, n), "rb").read()), n))


def main(argv=None):
    ap = argparse.ArgumentParser(description="Tunnel Apply refusal smoke (LOW-TEST-1)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--sinter", required=True)
    r.add_argument("--sha256", required=True)
    r.add_argument("--out", required=True)
    r.add_argument("--cases", default=os.path.join(HERE, "cases.json"))
    r.add_argument("--store", default="/var/lib/sinter-apply")
    r.add_argument("--approver", default="sapprover")
    r.add_argument("--read-user", default="sinter-ro")
    r.add_argument("--write-user", default="sinter-w")
    r.add_argument("--runner-user", default="sinter-runner")
    r.add_argument("--mcp-user", default="sinter-mcp")
    r.add_argument("--runview-group", default="sinter-runview")
    sub.add_parser("check-cases").add_argument("--cases", default=os.path.join(HERE, "cases.json"))
    a = ap.parse_args(argv)
    if a.cmd == "check-cases":
        try:
            print("%d cases: %s" % (len(load_cases(a.cases)), ", ".join(c["id"] for c in load_cases(a.cases))))
            return EXIT_PASS
        except Stop as e:
            print("tunnel-smoke: STOP: %s" % e, file=sys.stderr)
            return EXIT_STOP
    meta = {"started_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "kind": "smoke-not-formal-acceptance"}
    smoke = None
    try:
        cases = load_cases(a.cases)
        if not re.fullmatch(r"[0-9a-f]{64}", a.sha256):
            raise Stop("--sha256 must be 64 lowercase hex digits")
        try:
            got = sha256_hex(open(a.sinter, "rb").read())
        except OSError:
            raise Stop("--sinter is not readable")
        if got != a.sha256:
            raise Stop("the binary's SHA-256 differs from --sha256 (not the frozen binary)")
        if sys.platform != "linux" or os.geteuid() != 0:
            raise Stop("run as root on a Linux test VM")
        if os.environ.get("SINTER_TUNNEL_SMOKE_DISPOSABLE") != "yes":
            raise Stop("set SINTER_TUNNEL_SMOKE_DISPOSABLE=yes: the smoke reconfigures this VM's operate setup")
        if not os.access("/usr/bin/getfattr", os.X_OK):
            # a documented target prerequisite (the parent path check of plan and apply)
            raise Stop("/usr/bin/getfattr is missing: install the attr package on the guest first")
        meta.update(environment())
        meta["cases_sha256"] = sha256_hex(open(a.cases, "rb").read())
        smoke = Smoke(a, cases)
        smoke.install_binary()
        meta["sinter"] = smoke.version
        meta["binary_sha256"] = a.sha256
        smoke.setup()
        smoke.execute()
        meta["overall"] = overall(smoke.results)
        rc = EXIT_PASS if meta["overall"] == "PASS" else EXIT_FAIL
    except Stop as e:
        meta["overall"] = "STOP"
        meta["stop"] = short(e)
        print("tunnel-smoke: STOP: %s" % e, file=sys.stderr)
        rc = EXIT_STOP
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as e:
        # a harness error (a timeout, a missing file, an unexpected shape): not judged
        meta["overall"] = "STOP"
        meta["stop"] = "harness error %s: %s" % (e.__class__.__name__, short(e))
        print("tunnel-smoke: STOP: %s" % meta["stop"], file=sys.stderr)
        rc = EXIT_STOP
    finally:
        if smoke is not None:
            smoke.cleanup()
    meta["finished_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    write_out(a.out, meta, smoke.results if smoke else [], smoke.log if smoke else [])
    print(open(os.path.join(a.out, "summary.txt")).read(), end="")
    return rc


if __name__ == "__main__":
    sys.exit(main())
