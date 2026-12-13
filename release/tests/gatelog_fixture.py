"""Synthetic strict-gate logs for the v1.18.1 Phase 3 reuse tests (test_step_inputs.py,
test_check_acceptance_manifest.py). Not a test module: it only builds fixtures."""
import importlib.util
import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))
REL = os.path.dirname(HERE)
SI_FILE = os.path.join(REL, "local-gate", "step_inputs.py")
SPEC_FILE = os.path.join(REL, "local-gate", "step-inputs.json")


def load_si():
    spec = importlib.util.spec_from_file_location("step_inputs_under_test", SI_FILE)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


si = load_si()
STEPS = si.STEPS
with open(SI_FILE, "rb") as _f:
    TOOL_RAW = _f.read()
with open(SPEC_FILE, "rb") as _f:
    SPEC_RAW = _f.read()
SPEC = json.loads(SPEC_RAW)
COMMANDS = {n: SPEC["steps"][n]["command"] for n in STEPS}


def tool_files():
    """The step_inputs tool and spec as repository files (a fixture commit needs both)."""
    return {"release/local-gate/step_inputs.py": TOOL_RAW, "release/local-gate/step-inputs.json": SPEC_RAW}


def default_facts():
    return {
        "host": ['PRETTY_NAME="Ubuntu 24.04.5 LTS"', 'NAME="Ubuntu"', 'VERSION_ID="24.04"', "x86_64",
                 "rustc 1.98.1 (48a229cea 2026-09-01)", "cargo 1.98.1 (797e8a9bc 2026-08-05)"],
        "strict": ["SINTER_TEST_SSH_HOST=<set>", "SINTER_TEST_SSH_PORT=<set>"],
        "cargo": [],
        "python": ["PYTHONDONTWRITEBYTECODE=<set>"],
        "platform": ["machine x86_64", "vm none", "container none"],
        "environment": ["kernel 6.8.0-50-generic", "packages dpkg " + "a" * 64 + " 812", "python Python 3.12.3",
                        "rustfmt rustfmt 1.8.0-stable (48a229cea 2026-09-01)",
                        "clippy clippy 0.1.98 (48a229cea 2026-09-01)", "git git version 2.43.0", "nproc 4",
                        "mem_kb 6000000"],
        "harness": ["b" * 64 + "  linux-gate.sh", "c" * 64 + "  relv-host-lib.sh"],
        "host-inputs": host_inputs(),
    }


def host_inputs(**over):
    """A clean == host-inputs section (linux-gate.sh); over replaces lines by key ('tool cc' for a tool)."""
    lines = {"env": "ok",
             "locale": "LANG=C.UTF-8 LC_ALL=- LC_CTYPE=- LC_COLLATE=- LC_MESSAGES=- LC_NUMERIC=- LC_TIME=- TZ=-",
             "cargo-config-outside": "none", "rustfmt-config-outside": "none", "clippy-config-outside": "none",
             "toolchain-file-outside": "none", "checkout-extra": "none", "python-user-site": "none",
             "python-site-dirs": "d" * 64, "rustc-vv": "e" * 64}
    for i, t in enumerate(si.HOST_TOOLS):
        lines["tool " + t] = "%064x" % (i + 1)
    lines.update(over)
    return ["%s %s" % (k, v) for k, v in lines.items() if v is not None]


SIMPLE_RESULTS = ["     Running unittests src/lib.rs (target/debug/deps/x-0000)", "", "running 3 tests",
                  "test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out", ""]


def root_binary_record(commit, run_id="f" * 32, h="b" * 64):
    """the == root-binary record (schema root-binary/2) of a gate run whose gateway-test ran h"""
    return ["schema root-binary/2", "run " + run_id, "commit " + commit, "binary target/debug/sinter ok",
            "after-root-test " + h, "before-gateway-test " + h, "cargo-fresh yes", "after-gateway-test " + h,
            "verdict ok"]


def gate_log(repo, commit, executed=None, fail=None, facts=None, step_inputs="auto", selection="auto",
             verdict="auto", commands=None, bodies=None, omit=(), not_selected="auto", end=True,
             start_ts="2026-09-01T00:00:00Z", end_ts="2026-09-01T00:30:00Z", source_after=None, extra=(),
             root_binary="auto", build_area="auto", run_id="f" * 32):
    """A gate log of `commit` that ran `executed` (default: every step) in the pinned order.
    fail: a step that fails (the run stops there). omit: section names left out (old logs)."""
    executed = list(STEPS) if executed is None else list(executed)
    f = default_facts()
    f.update(facts or {})
    cmds = dict(COMMANDS)
    cmds.update(commands or {})
    out = ["== gate start " + start_ts]

    def section(name, lines):
        if name not in omit:
            out.append("== " + name)
            out.extend(lines)
    section("host", f["host"])
    section("strict test environment (names only)", f["strict"])
    section("cargo environment (names only)", f["cargo"])
    section("python environment (names only)", f["python"])
    section("platform", f["platform"])
    out += ["== umask (the gate user's session, then the pinned commands)", "session 0002", "pinned 0022",
            "== disk", "/dev/vda1 40G 2G 38G 5% /"]
    section("source", [commit, "clean checkout of RC_COMMIT"])
    out += ["== linux-only suites", "tests/audit.rs"]
    section("environment", f["environment"])
    section("harness", f["harness"])
    section("host-inputs", f["host-inputs"])
    if step_inputs == "auto":
        fp, _ = si.fingerprints(repo, commit, SPEC_RAW)
        step_inputs = json.dumps(fp, sort_keys=True, separators=(",", ":"))
    section("step-inputs", [step_inputs])
    if selection == "auto":
        selection = ",".join(executed)
    section("selection", ["steps " + selection])
    if build_area == "auto":  # the record linux-gate.sh writes before the first step (P6A-M02)
        lock = si.show(repo, commit, "Cargo.lock")
        build_area = ["run " + run_id, "commit " + commit,
                      "cargo-lock " + (si.sha(lock) if lock is not None else "0" * 64), "toolchain " + "e" * 64,
                      "target-dir target", "state created", "verdict ok"]
    if build_area is not None:
        section("build-area", build_area)
    stopped = False
    for n in STEPS:
        if stopped:
            break
        if n not in executed:
            if not_selected == "auto" or n in not_selected:
                out.append("== step %s not-selected" % n)
            continue
        out.append("== step %s start 2026-09-01T00:01:00Z" % n)
        out.append("$ " + cmds[n])
        body = (bodies or {}).get(n)
        if body is None and n in ("root-test", "gateway-test"):
            body = SIMPLE_RESULTS
        out.extend(body or [])
        rc = 1 if n == fail else 0
        out.append("== step %s rc=%d end 2026-09-01T00:02:00Z" % (n, rc))
        if rc:
            out.append("GATE FAIL: " + n)
            stopped = True
    if not stopped:
        if root_binary == "auto":  # the record linux-gate.sh writes after gateway-test (P4-N04, P6A-M02)
            root_binary = root_binary_record(commit, run_id) if "gateway-test" in executed else None
        if root_binary is not None:
            out += ["== root-binary"] + list(root_binary)
        sa = [commit, "0"] if source_after is None else source_after
        out += ["== disk after", "/dev/vda1 40G 9G 31G 23% /", "== source after"] + list(sa)
        if sa[1:] != ["0"]:
            out.append("GATE FAIL: the gate changed the checkout")
    out.extend(extra)
    if end:
        if verdict == "auto":
            verdict = "FAIL" if fail or (source_after is not None and source_after[1:] != ["0"]) else (
                "PASS" if set(executed) == set(STEPS) else "PASS-SELECTED")
        out.append("== gate end %s verdict %s" % (end_ts, verdict))
    return ("\n".join(out) + "\n").encode()


def sha(b):
    import hashlib
    return hashlib.sha256(b).hexdigest()
