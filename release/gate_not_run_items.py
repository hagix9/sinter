#!/usr/bin/env python3
"""Run the seven tests the release gate reports as "not run" (v1.22.0, track h).

The gate (release/local-gate/vm/linux-gate.sh) leaves seven tests out on purpose:
three Rust tests marked #[ignore] because they need data or a server that a
plain `cargo test` does not have, and four release-checker tests that run only
when a built binary is named in SINTER_ACCEPTANCE_REAL_BIN. This runner gives
each of them what it needs and runs it, so they are no longer "not run" but
PASS or FAIL. It does not relabel anything: an item that cannot be prepared is
NOT-RUN with its reason, and the exit status is never 0 then.

  python3 -I release/gate_not_run_items.py --repo <checkout> --bin <built sinter> --out <new directory>
      [--only <item>[,<item>...]] [--timeout <seconds per item>]

Items (the names the gate logs use):
  rust:mig_r1_negative_corpus            needs SINTER_TEST_KEY_CORPUS, a list of system files: built here
                                         from program and data directories that hold no key material
                                         (never /etc, /home, /root, /var or a user's directories)
  rust:demo_external_plugin_from_environment
                                         needs SINTER_PLUGIN_DEMO_ROOT/RECIPE/CATALOG_SHA256: a plugin root
                                         made here from the first-party firewalld 0.1.0 files of the checkout
                                         (the same layout as the unit tests); the target is the fake firewalld
  rust:ssh_conformance                   needs SINTER_OBSBATCH_SSH_*: a loopback sshd started here as the
                                         invoking user with throw-away keys (as tests/ssh_keys.rs does);
                                         NOT-RUN when no sshd or ssh-keygen exists, and on a host that is not
                                         Linux (the loopback server is the target, and targets are Linux)
  py:test_acceptance_v1120_checks.V1120Checks.test_the_plugin_section_against_a_real_binary
  py:test_acceptance_v1160.RealBinaryLoadsEveryRecipe.test_validate
  py:test_acceptance_v117.V117Checks.test_real_binary_mcp_and_timeout
  py:test_acceptance_v122_groups.RealBinary.test_recipes_load_and_the_playbooks_convert
                                         need SINTER_ACCEPTANCE_REAL_BIN=--bin, and a temporary directory
                                         whose ancestors are not writable by group or others (the plugin
                                         root ancestor check of sinter refuses such a root; a sticky
                                         ancestor such as /tmp is accepted)

The Rust items run `cargo test --locked --all-features ... -- --ignored --exact <name>` in --repo with the
caller's CARGO_TARGET_DIR. A run counts as PASS only when its output shows that exactly that one test ran
and passed (a filter that matches nothing is a FAIL, never a PASS); a Python item only when exactly one
test ran, none was skipped and it passed.

Output: <out>/results.tsv (item, PASS|FAIL|NOT-RUN, seconds, reason), one log per item, and a summary on
stdout. Exit: 0 every selected item PASS; 1 an item FAILED; 2 an item NOT-RUN (and none failed);
64 usage. Temporary keys, the sshd and the plugin root live in a private directory removed at the end.
"""
import argparse
import os
import platform
import re
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
import hashlib

PY_ITEMS = [
    "test_acceptance_v1120_checks.V1120Checks.test_the_plugin_section_against_a_real_binary",
    "test_acceptance_v1160.RealBinaryLoadsEveryRecipe.test_validate",
    "test_acceptance_v117.V117Checks.test_real_binary_mcp_and_timeout",
    "test_acceptance_v122_groups.RealBinary.test_recipes_load_and_the_playbooks_convert",
]
RUST_ITEMS = {
    "mig_r1_negative_corpus": ["--lib", "collect_class::tests::mig_r1_negative_corpus"],
    "demo_external_plugin_from_environment": ["--lib", "plugin::run_tests::demo_external_plugin_from_environment"],
    "ssh_conformance": ["--test", "obsbatch_shell", "ssh_conformance"],
}
ITEMS = ["rust:" + k for k in RUST_ITEMS] + ["py:" + k for k in PY_ITEMS]
# Directories of programs and shared data: no key material is kept there. Missing ones are skipped.
CORPUS_DIRS = ["/usr/bin", "/bin", "/usr/sbin", "/sbin", "/usr/libexec", "/usr/share/man", "/usr/share/zoneinfo",
               "/usr/share/dict", "/usr/share/terminfo", "/usr/share/misc", "/usr/share/locale", "/usr/share/doc",
               "/usr/lib/x86_64-linux-gnu", "/usr/lib64"]
CORPUS_MAX_FILES = 20000
# The demo plugin: the trust record of the unit tests (src/plugin/run_tests.rs, Setup::write_trust).
OBSERVE = '["state", "zone_defined", "service_defined", "query_service_runtime", "query_service_permanent"]'
MUTATE = '["add_service_runtime", "add_service_permanent"]'
DEMO_RECIPE = ("version: 1\nplugins:\n  - id: firewalld\n    version: 0.1.0\nresources:\n  - id: allow_http\n"
               "    type: firewalld.service\n    with:\n      zone: public\n      service: http\n      state: present\n")


class NotRun(Exception):
    """The item could not be prepared: reported as NOT-RUN with this reason."""


def safe_ancestors(path):
    """None when no ancestor of path (path included) is writable by group or others without the sticky bit;
    otherwise the first such directory (the check sinter applies to a plugin root)."""
    p = os.path.realpath(path)
    while True:
        st = os.stat(p)
        if st.st_mode & 0o022 and not st.st_mode & stat.S_ISVTX:
            return p
        parent = os.path.dirname(p)
        if parent == p:
            return None
        p = parent


def private_dir(prefer):
    """A 0700 directory whose ancestors pass safe_ancestors: under `prefer` if it qualifies, else under the
    system temporary directory (small data only: keys, a plugin root, a file list)."""
    for base in [prefer, "/tmp", tempfile.gettempdir()]:
        if base and os.path.isdir(base) and safe_ancestors(base) is None:
            d = tempfile.mkdtemp(prefix="sinter-notrun-", dir=base)
            os.chmod(d, 0o700)
            return d
    raise NotRun("no temporary directory with safe ancestors (all are writable by group or others)")


def one_rust_test_passed(out, name):
    """True only when cargo ran exactly one test, it is `name`, and it passed."""
    leaf = name.split("::")[-1]
    ran = re.findall(r"^test (\S+) \.\.\. (ok|FAILED|ignored)$", out, re.M)
    return (len(ran) == 1 and ran[0][0].split("::")[-1] == leaf and ran[0][1] == "ok"
            and re.search(r"^test result: ok\. 1 passed; 0 failed; 0 ignored;", out, re.M) is not None)


def one_py_test_passed(out):
    return (re.search(r"^Ran 1 test in ", out, re.M) is not None and re.search(r"^OK$", out, re.M) is not None
            and "skipped" not in out.split("Ran 1 test", 1)[1])


def run_logged(cmd, log, env, cwd, timeout):
    with open(log, "a", encoding="utf-8") as f:
        f.write("$ " + " ".join(cmd) + "\n")
        f.flush()
        try:
            p = subprocess.run(cmd, cwd=cwd, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                               stdin=subprocess.DEVNULL, timeout=timeout, text=True, errors="replace")
        except subprocess.TimeoutExpired as e:
            f.write((e.stdout or "") if isinstance(e.stdout, str) else "")
            f.write("\nTIMEOUT after %ss\n" % timeout)
            return 124, ""
        f.write(p.stdout)
        f.write("\nexit=%d\n" % p.returncode)
        return p.returncode, p.stdout


def cargo(a, name, extra_env, log, work):
    args = RUST_ITEMS[name]
    cmd = ["cargo", "test", "--locked", "--all-features"] + args[:-1] + ["--", "--ignored", "--exact", args[-1],
                                                                         "--nocapture"]
    env = dict(os.environ, **extra_env)
    rc, out = run_logged(cmd, log, env, a.repo, a.timeout)
    if rc == 0 and one_rust_test_passed(out, args[-1]):
        return "PASS", "1 passed"
    if rc == 0:
        return "FAIL", "cargo exit 0 but not exactly this one test ran and passed"
    return "FAIL", "cargo exit %d" % rc


def item_corpus(a, log, work):
    files = []
    for d in CORPUS_DIRS:
        if not os.path.isdir(d):
            continue
        for root, dirs, names in os.walk(d, followlinks=False):
            dirs.sort()
            for n in sorted(names):
                p = os.path.join(root, n)
                try:
                    if stat.S_ISREG(os.lstat(p).st_mode):
                        files.append(p)
                except OSError:
                    pass
                if len(files) >= CORPUS_MAX_FILES:
                    break
            if len(files) >= CORPUS_MAX_FILES:
                break
    if not files:
        raise NotRun("no corpus: none of the program/data directories exists")
    lst = os.path.join(work, "corpus.txt")
    with open(lst, "w", encoding="utf-8") as f:
        f.write("\n".join(files) + "\n")
    with open(log, "a", encoding="utf-8") as f:
        f.write("corpus: %d files from %s\n" % (len(files), ", ".join(d for d in CORPUS_DIRS if os.path.isdir(d))))
    return cargo(a, "mig_r1_negative_corpus", {"SINTER_TEST_KEY_CORPUS": lst}, log, work)


def item_demo(a, log, work):
    src = os.path.join(a.repo, "plugins", "first-party")
    cat_p = os.path.join(src, "catalogs", "firewalld-0.1.0.catalog.toml")
    plug_p = os.path.join(src, "plugins", "firewalld-0.1.0.plugin.toml")
    if not (os.path.isfile(cat_p) and os.path.isfile(plug_p)):
        raise NotRun("the first-party firewalld 0.1.0 files are not in the checkout")
    with open(cat_p, "rb") as f:
        cat = f.read()
    with open(plug_p, "rb") as f:
        plug = f.read()
    boundary = os.path.join(work, "demo")
    root = os.path.join(boundary, "plugins-root")
    for d in (boundary, root, os.path.join(root, "catalogs"), os.path.join(root, "plugins")):
        os.mkdir(d, 0o700)
    for p, b, m in ((os.path.join(root, "catalogs", "firewalld-0.1.0.catalog.toml"), cat, 0o644),
                    (os.path.join(root, "plugins", "firewalld-0.1.0.plugin.toml"), plug, 0o644)):
        with open(p, "wb") as f:
            f.write(b)
        os.chmod(p, m)
    sha = hashlib.sha256(cat).hexdigest()
    trust = ("format = 1\n\n[[catalog]]\nid = \"firewalld\"\nversion = \"0.1.0\"\nsha256 = \"%s\"\n"
             "attested_observe = %s\nallowed_mutate = %s\n\n[[plugin]]\nid = \"firewalld\"\nversion = \"0.1.0\"\n"
             "sha256 = \"%s\"\n") % (sha, OBSERVE, MUTATE, hashlib.sha256(plug).hexdigest())
    tp = os.path.join(root, "trust.toml")
    with open(tp, "w", encoding="utf-8") as f:
        f.write(trust)
    os.chmod(tp, 0o600)
    recipe = os.path.join(boundary, "r.yml")
    with open(recipe, "w", encoding="utf-8") as f:
        f.write(DEMO_RECIPE)
    return cargo(a, "demo_external_plugin_from_environment",
                 {"SINTER_PLUGIN_DEMO_ROOT": root, "SINTER_PLUGIN_DEMO_RECIPE": recipe,
                  "SINTER_PLUGIN_DEMO_CATALOG_SHA256": sha}, log, work)


def item_ssh(a, log, work):
    # The loopback server is also the target, and sinter's targets are Linux: on macOS the first remote step
    # (the target user's home directory) fails with exit 127 (observed in v1.22.0 Phase 1). That is not a
    # result of the conformance test, so it is not run there.
    if platform.system() != "Linux":
        raise NotRun("the loopback target would be %s; sinter targets Linux (run on the Linux gate)" % platform.system())
    sshd = next((p for p in ("/usr/sbin/sshd", "/usr/bin/sshd") if os.access(p, os.X_OK)), None)
    keygen = shutil.which("ssh-keygen")
    if not sshd or not keygen:
        raise NotRun("no sshd or ssh-keygen on this host")
    d = os.path.join(work, "ssh")
    os.mkdir(d, 0o700)
    for n in ("hk_ed25519", "user_ed25519"):
        r = subprocess.run([keygen, "-q", "-t", "ed25519", "-N", "", "-C", "sinter-notrun-test", "-f",
                            os.path.join(d, n)], stdin=subprocess.DEVNULL, capture_output=True)
        if r.returncode != 0:
            raise NotRun("ssh-keygen failed (exit %d)" % r.returncode)
    shutil.copyfile(os.path.join(d, "user_ed25519.pub"), os.path.join(d, "authorized_keys"))
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    with open(os.path.join(d, "sshd_config"), "w", encoding="utf-8") as f:
        f.write("Port %d\nListenAddress 127.0.0.1\nHostKey %s/hk_ed25519\nAuthorizedKeysFile %s/authorized_keys\n"
                "PidFile %s/sshd.pid\nUsePAM no\nStrictModes no\nPasswordAuthentication no\n"
                "KbdInteractiveAuthentication no\n" % (port, d, d, d))
    with open(os.path.join(d, "hk_ed25519.pub"), encoding="utf-8") as f:
        hk = " ".join(f.read().split()[:2])
    with open(os.path.join(d, "known_hosts"), "w", encoding="utf-8") as f:
        f.write("[127.0.0.1]:%d %s\n" % (port, hk))
    errlog = open(os.path.join(d, "sshd.err"), "w")
    srv = subprocess.Popen([sshd, "-D", "-e", "-f", os.path.join(d, "sshd_config")], stdin=subprocess.DEVNULL,
                           stdout=subprocess.DEVNULL, stderr=errlog, start_new_session=True)
    try:
        up = False
        for _ in range(200):
            if srv.poll() is not None:
                break
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=1) as c:
                    c.settimeout(3)
                    up = c.recv(8).startswith(b"SSH-2.0-")
            except OSError:
                up = False
            if up:
                break
            time.sleep(0.05)
        if not up:
            raise NotRun("the loopback sshd did not start (exit %s)" % srv.poll())
        user = subprocess.run(["id", "-un"], capture_output=True, text=True).stdout.strip()
        if not user:
            raise NotRun("the invoking user name is unknown")
        return cargo(a, "ssh_conformance",
                     {"SINTER_OBSBATCH_SSH_HOST": "127.0.0.1", "SINTER_OBSBATCH_SSH_PORT": str(port),
                      "SINTER_OBSBATCH_SSH_USER": user, "SINTER_OBSBATCH_SSH_KNOWN_HOSTS": os.path.join(d, "known_hosts"),
                      "SINTER_OBSBATCH_SSH_KEY": os.path.join(d, "user_ed25519")}, log, work)
    finally:
        if srv.poll() is None:
            os.killpg(srv.pid, signal.SIGTERM)
            try:
                srv.wait(10)
            except subprocess.TimeoutExpired:
                os.killpg(srv.pid, signal.SIGKILL)
                srv.wait(10)
        errlog.close()
        with open(log, "a", encoding="utf-8") as f, open(os.path.join(d, "sshd.err"), encoding="utf-8",
                                                          errors="replace") as e:
            f.write("--- loopback sshd stderr (last 20 lines)\n" + "".join(e.readlines()[-20:]))


def item_py(a, name, log, work):
    if not (os.path.isfile(a.bin) and os.access(a.bin, os.X_OK)):
        raise NotRun("--bin is not an executable file")
    tmp = os.path.join(work, "py-" + name.split(".")[0])
    os.mkdir(tmp, 0o700)
    env = dict(os.environ, SINTER_ACCEPTANCE_REAL_BIN=os.path.realpath(a.bin), TMPDIR=tmp, PYTHONDONTWRITEBYTECODE="1")
    code = ("import sys, unittest; sys.path.insert(0, sys.argv[1]); "
            "r = unittest.main(module=None, argv=['x', '-v', sys.argv[2]], exit=False); "
            "sys.exit(0 if r.result.wasSuccessful() and r.result.testsRun == 1 and not r.result.skipped else 1)")
    rc, out = run_logged([sys.executable, "-I", "-c", code, os.path.join(a.repo, "release", "tests"), name], log, env,
                         os.path.join(a.repo, "release", "tests"), a.timeout)
    if rc == 0 and one_py_test_passed(out):
        return "PASS", "1 test, not skipped"
    return "FAIL", "exit %d" % rc


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--repo", required=True)
    ap.add_argument("--bin", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--only", default="")
    ap.add_argument("--timeout", type=int, default=1800)
    try:
        a = ap.parse_args(argv)
    except SystemExit:
        return 64
    a.repo = os.path.realpath(a.repo)
    sel = [x for x in a.only.split(",") if x] or ITEMS
    bad = [x for x in sel if x not in ITEMS]
    if bad or not os.path.isfile(os.path.join(a.repo, "Cargo.toml")) or os.path.exists(a.out):
        print("usage: unknown item %s, no Cargo.toml in --repo, or --out exists" % bad, file=sys.stderr)
        return 64
    os.makedirs(a.out)
    rows = []
    work = None
    try:
        work = private_dir(os.environ.get("TMPDIR"))
        for it in sel:
            log = os.path.join(a.out, it.replace(":", "-") + ".log")
            t0 = time.time()
            try:
                if it == "rust:mig_r1_negative_corpus":
                    st, why = item_corpus(a, log, work)
                elif it == "rust:demo_external_plugin_from_environment":
                    st, why = item_demo(a, log, work)
                elif it == "rust:ssh_conformance":
                    st, why = item_ssh(a, log, work)
                else:
                    st, why = item_py(a, it[3:], log, work)
            except NotRun as e:
                st, why = "NOT-RUN", str(e)
            except Exception as e:  # an error of the runner is never a PASS
                st, why = "FAIL", "runner error: %s" % type(e).__name__
            rows.append((it, st, "%.1f" % (time.time() - t0), why))
            print("%-8s %s (%s)" % (st, it, why), flush=True)
    except NotRun as e:
        rows += [(it, "NOT-RUN", "0", str(e)) for it in sel if it not in [r[0] for r in rows]]
    finally:
        if work:
            shutil.rmtree(work, ignore_errors=True)
    with open(os.path.join(a.out, "results.tsv"), "w", encoding="utf-8") as f:
        f.write("item\tstatus\tseconds\treason\n")
        for r in rows:
            f.write("\t".join(r) + "\n")
    n = {s: sum(1 for r in rows if r[1] == s) for s in ("PASS", "FAIL", "NOT-RUN")}
    print("NOT-RUN-ITEMS PASS=%d FAIL=%d NOT-RUN=%d" % (n["PASS"], n["FAIL"], n["NOT-RUN"]))
    return 1 if n["FAIL"] else 2 if n["NOT-RUN"] else 0


if __name__ == "__main__":
    sys.exit(main())
