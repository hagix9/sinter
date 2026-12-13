#!/usr/bin/env python3
"""Local gate (release/local-gate): the Evidence Manifest `linux_validation`
record of a strict gate log, and a self-check with the candidate's own checker.

    gate-record.py <linux-gate.log> <repo> <commit> <out.json>

The record is derived from the log exactly as the v1.16.0 manifest tooling did
(host section, `== source`, `== linux-only suites`, one `== step` section per
pinned step: `test result:` lines summed for cargo steps, `Ran N` / `OK
(skipped=K)` for unittest steps), but a failed step is recorded as FAIL instead
of stopping, so a failed gate still yields its record. The log's per-step wall
times are added under `local_timing` (not a manifest field; emulated timings
are never product performance). v1.18.1 M-90-5: `local_timing.execution` is
what the log's `== platform` section observed (systemd-detect-virt in the gate
host), classified as native, virtualized, emulated, container or unknown; a log
without that section (every log before v1.18.1) records unknown. No execution
environment is assumed.

Self-check: release/check_acceptance_manifest.py of <commit> (read with git,
never the working tree) checks the record with check_linux_gate and the
root-test section with root_test_inventory + check_root_test_log, as at step
12. Only the bundle-reference bookkeeping is skipped (there is no bundle yet),
and the "finished before acceptance" ordering uses a far-future start.

v1.18.1 Phase 3 (GATE-REUSE.md): a selected-steps run (linux-gate.sh's fourth
argument, verdict PASS-SELECTED) records only the steps it ran; the self-check
then uses the commit's checker with those steps allowed to be missing, and the
record's `reuse_observation` holds what step_inputs.py (read from the commit,
never the working tree) parses from the log: the selection, the recorded input
fingerprints and the environment facts. A selected-steps record is never an
acceptance record on its own: check_acceptance_manifest.py needs the reuse
decision for the missing steps.

Exit 0 = the record is complete, the gate verdict is PASS (or PASS-SELECTED with
every selected step passed) and the self-check found nothing; 1 = a gate step
failed or the self-check found errors; 2 = the log cannot be parsed.
"""
import datetime
import hashlib
import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile

STEPS = ["root-fmt", "root-clippy", "root-test", "installer-test", "checker-test",
         "gateway-fmt", "gateway-clippy", "gateway-test"]
CARGO_TEST = {"root-test", "gateway-test"}
PY_TEST = {"installer-test", "checker-test"}


def stop(msg):
    print("GATE-RECORD-ERROR " + msg)
    sys.exit(2)


def git(repo, *a):
    return subprocess.run(["git", "-C", repo] + list(a), stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, check=True).stdout


def find(lines, rx, what):
    for i, line in enumerate(lines):
        m = re.match(rx, line)
        if m:
            return i, m
    stop(f"{what}: not found")


VIRTUALIZED = {"kvm", "microsoft", "vmware", "oracle", "xen", "amazon", "google", "apple", "parallels", "bhyve"}
EMULATED = {"qemu", "bochs"}  # systemd-detect-virt: "qemu" = QEMU without KVM acceleration (TCG)


def platform(lines):
    """local_timing.execution from the '== platform' section, or unknown.

    v1.18.1 P2-L03: exactly one section with exactly one non-empty "machine", "vm" and "container"
    line each and nothing else; a repeated section or key, an extra or malformed line, or a machine
    that contradicts the '== host' section's `uname -m` makes the classification unknown, with the
    problems listed. The classification is only what systemd-detect-virt reports: it does not
    establish how the CPU executes the gate (hardware-assisted or translated) or its performance."""
    starts = [i for i, line in enumerate(lines) if line == "== platform"]
    if not starts:
        return {"classification": "unknown", "observed": None, "problems": [],
                "source": "the gate log has no '== platform' section (logs before v1.18.1)"}
    problems, obs = [], {}
    if len(starts) > 1:
        problems.append("%d '== platform' sections" % len(starts))
    for line in lines[starts[0] + 1:]:
        if line.startswith("== "):
            break
        k, sep, v = line.partition(" ")
        if k not in ("machine", "vm", "container") or not sep:
            problems.append("unexpected line in the platform section: %r" % line[:80])
        elif k in obs:
            problems.append("%s reported twice" % k)
        elif not re.fullmatch(r"[A-Za-z0-9_.-]+", v):
            problems.append("%s answer is empty or malformed: %r" % (k, v[:80]))
            obs[k] = "unknown"
        else:
            obs[k] = v
    for k in ("machine", "vm", "container"):
        if k not in obs:
            problems.append("%s not reported" % k)
    host = host_machine(lines)
    if host and obs.get("machine") not in (None, "unknown") and obs["machine"] != host:
        problems.append("machine %s contradicts the host section (%s)" % (obs["machine"], host))
    vm, ct = obs.get("vm", "unknown"), obs.get("container", "unknown")
    if problems or "unknown" in (vm, ct, obs.get("machine", "unknown")):
        cls = "unknown"
    elif ct != "none":
        cls = "container"
    elif vm == "none":
        cls = "native"
    elif vm in VIRTUALIZED:
        cls = "virtualized"
    elif vm in EMULATED:
        cls = "emulated"
    else:
        cls = "unknown"
    return {"classification": cls, "observed": {k: obs.get(k, "unknown") for k in ("machine", "vm", "container")},
            "problems": problems,
            "source": "gate log '== platform' (systemd-detect-virt and uname -m in the gate host)",
            "cpu_execution": "not determined: systemd-detect-virt reports the detected hypervisor or container only, "
                             "not whether the CPU is hardware-assisted or translated, nor its performance",
            "note": "the hypervisor's own host architecture is not observable from the gate host"}


def host_machine(lines):
    """the `uname -m` line of the '== host' section (a bare word, not KEY=value), or None."""
    try:
        n = lines.index("== host")
    except ValueError:
        return None
    words = []
    for line in lines[n + 1:]:
        if line.startswith("== "):
            break
        if re.fullmatch(r"[A-Za-z0-9_]+", line):
            words.append(line)
    return words[0] if len(words) == 1 else None


def tparse(v):
    return datetime.datetime.strptime(v, "%Y-%m-%dT%H:%M:%SZ")


def main():
    if len(sys.argv) != 5:
        print(__doc__)
        sys.exit(64)
    log, repo, commit, out = sys.argv[1:5]
    raw = open(log, "rb").read()
    text = raw.decode("utf-8", "replace")
    lines = text.split("\n")
    lv = {}
    i, _ = find(lines, r"^== host$", "host section")
    host = lines[i:i + 8]

    def hv(key):
        for line in host:
            m = re.match(r'^%s="?(.*?)"?$' % key, line)
            if m:
                return m.group(1)
        stop(f"host {key} missing")
    lv["os_name"] = hv("NAME")
    lv["os_version"] = hv("VERSION_ID")
    n, m = find(lines[i:], r"^(x86_64|aarch64|[a-z0-9_]+)$", "arch")
    lv["arch"] = m.group(1)
    lv["source_commit"] = None
    n, _ = find(lines, r"^== source$", "source section")
    lv["source_commit"] = lines[n + 1].strip()
    lv["rustc"] = find(lines, r"^(rustc \d.*)$", "rustc")[1].group(1)
    lv["cargo"] = find(lines, r"^(cargo \d.*)$", "cargo")[1].group(1)
    lv["started_at"] = find(lines, r"^== gate start (\S+)$", "gate start")[1].group(1)
    end = [re.match(r"^== gate end (\S+) verdict (\S+)$", ln) for ln in lines]
    end = [e for e in end if e]
    lv["finished_at"] = end[-1].group(1) if end else None
    gate_verdict = end[-1].group(2) if end else "INCOMPLETE"
    n, _ = find(lines, r"^== linux-only suites$", "linux-only suites")
    suites = []
    for line in lines[n + 1:]:
        if line.startswith("== "):
            break
        if line.strip():
            suites.append(line.strip())
    lv["linux_only_suites"] = suites
    steps, timing, not_selected = [], [], []
    for name in STEPS:
        rx = r"(?ms)^== step %s start (\S+)\n(.*?)^== step %s rc=(\d+) end (\S+)$" % (re.escape(name), re.escape(name))
        ms = re.search(rx, text)
        if not ms and re.search(r"(?m)^== step %s not-selected$" % re.escape(name), text):
            not_selected.append(name)
            continue
        if not ms:
            if re.search(r"(?m)^== step %s start " % re.escape(name), text):
                steps.append({"name": name, "command": None, "result": "INCOMPLETE", "passed": 0, "failed": 0, "ignored": 0})
            continue
        t0, body, rc, t1 = ms.group(1), ms.group(2), int(ms.group(3)), ms.group(4)
        first = next((x for x in body.split("\n") if x.strip()), "")
        cmd = first[2:] if first.startswith("$ ") else None
        passed = failed = ignored = 0
        if name in CARGO_TEST:
            res = re.findall(r"(?m)^test result: (ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored;", body)
            passed, failed, ignored = (sum(int(r[k]) for r in res) for k in (1, 2, 3))
        elif name in PY_TEST:
            ran = re.findall(r"(?m)^Ran (\d+) tests? in ", body)
            okl = re.findall(r"(?m)^OK(?: \(skipped=(\d+)\))?$", body)
            bad = re.findall(r"(?m)^FAILED \((.*)\)$", body)
            if len(ran) == 1 and len(okl) == 1:
                ignored = int(okl[0] or 0)
                passed = int(ran[0]) - ignored
            elif len(ran) == 1 and bad:
                kv = dict(x.split("=") for x in bad[0].replace(" ", "").split(",") if "=" in x)
                failed = int(kv.get("failures", 0)) + int(kv.get("errors", 0))
                ignored = int(kv.get("skipped", 0))
                passed = int(ran[0]) - failed - ignored
        result = "PASS" if rc == 0 else "FAIL"
        steps.append({"name": name, "command": cmd, "result": result,
                      "passed": passed, "failed": failed, "ignored": ignored})
        timing.append({"name": name, "start": t0, "end": t1, "rc": rc,
                       "seconds": int((tparse(t1) - tparse(t0)).total_seconds())})
    lv["steps"] = steps
    lv["verdict"] = gate_verdict
    lv["log"] = {"path": "validation/linux-gate.log", "sha256": hashlib.sha256(raw).hexdigest()}

    errors = []
    # the candidate's own checker, read from git (never the working tree)
    try:
        src = git(repo, "show", f"{commit}:release/check_acceptance_manifest.py")
        cargo_toml = git(repo, "show", f"{commit}:Cargo.toml").decode()
    except subprocess.CalledProcessError:
        stop("the checker or Cargo.toml cannot be read at the commit")
    version = re.search(r'(?m)^version = "([^"]+)"', cargo_toml).group(1)
    with tempfile.TemporaryDirectory(prefix="lg-checker-") as td:
        p = os.path.join(td, "lg_checker.py")
        open(p, "wb").write(src)
        spec = importlib.util.spec_from_file_location("lg_checker", p)
        chk = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(chk)
        facts = {"version": version}
        refs = {}
        if not_selected or gate_verdict == "PASS-SELECTED":
            try:
                chk.check_linux_gate(lv, commit, "9999-12-31T23:59:59Z", False, errors, refs, facts,
                                     reuse=set(not_selected))
            except TypeError:
                errors.append("the checker at the commit does not support selected-steps gate runs")
        else:
            chk.check_linux_gate(lv, commit, "9999-12-31T23:59:59Z", False, errors, refs, facts)
        try:
            facts["root_inventory"] = chk.root_test_inventory(repo, commit)
        except chk.Invalid as e:
            errors.append(str(e))
        if "root-test" not in not_selected:
            chk.check_root_test_log(text, facts, errors)
        observation = None
        try:
            tool = git(repo, "show", f"{commit}:release/local-gate/step_inputs.py")
        except subprocess.CalledProcessError:
            tool = None
        if tool is not None:
            p2 = os.path.join(td, "lg_step_inputs.py")
            with open(p2, "wb") as f2:
                f2.write(tool)
            spec2 = importlib.util.spec_from_file_location("lg_step_inputs", p2)
            si = importlib.util.module_from_spec(spec2)
            spec2.loader.exec_module(si)
            parsed = si.parse_log(raw)
            observation = {"tool": f"git:{commit}:release/local-gate/step_inputs.py",
                           "selection": parsed["selection"], "not_selected": not_selected,
                           "step_inputs": parsed["step_inputs"], "facts": parsed["facts"],
                           "problems": parsed["problems"]}
            if not_selected:
                # a selected-steps run is only useful with a reuse decision, which needs these
                for pr in parsed["problems"]:
                    errors.append(f"selected-steps gate log: {pr}")
                if parsed["step_inputs"] is None:
                    errors.append("a selected-steps gate run must record its step inputs (== step-inputs)")
                else:
                    try:
                        spec_raw = git(repo, "show", f"{commit}:release/local-gate/step-inputs.json")
                        want, _ = si.fingerprints(repo, commit, spec_raw)
                    except (subprocess.CalledProcessError, si.Refused) as e:
                        errors.append(f"the step inputs of {commit} cannot be computed: {e}")
                    else:
                        if parsed["step_inputs"] != want:
                            errors.append("the recorded step inputs differ from their recomputation at the commit")
        elif not_selected:
            errors.append("a selected-steps gate run needs release/local-gate/step_inputs.py at the commit")
    gate_s = int((tparse(lv["finished_at"]) - tparse(lv["started_at"])).total_seconds()) if lv["finished_at"] else None
    record = {"linux_validation": lv,
              "local_timing": {"execution": platform(lines),
                               "gate_seconds": gate_s, "steps": timing},
              "self_check": {"checker": f"git:{commit}:release/check_acceptance_manifest.py",
                             "candidate_version": version, "errors": errors,
                             "mode": "selected-steps" if not_selected else "full-gate"},
              "reuse_observation": observation}
    fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    with os.fdopen(fd, "w") as f:
        json.dump(record, f, indent=1)
        f.write("\n")
    for s in steps:
        t = next((x for x in timing if x["name"] == s["name"]), None)
        print("STEP %-15s %-10s passed=%-5d failed=%-3d ignored=%-3d seconds=%s" % (
            s["name"], s["result"], s["passed"], s["failed"], s["ignored"], t["seconds"] if t else "-"))
    print(f"GATE verdict={gate_verdict} start={lv['started_at']} end={lv['finished_at']} seconds={gate_s}")
    print(f"LINUX_ONLY_SUITES {len(suites)}: {' '.join(suites)}")
    for e in errors:
        print("SELF-CHECK-ERROR " + e)
    print(f"SELF-CHECK errors={len(errors)}")
    for name in not_selected:
        print("STEP %-15s %-10s" % (name, "NOT-SELECTED"))
    full = gate_verdict == "PASS" and not not_selected and len(steps) == len(STEPS)
    subset = (gate_verdict == "PASS-SELECTED" and not_selected and len(steps) + len(not_selected) == len(STEPS)
              and observation is not None and observation["selection"] is not None
              and set(observation["selection"]) == {s["name"] for s in steps})
    ok = (full or subset) and not errors and all(s["result"] == "PASS" for s in steps)
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
