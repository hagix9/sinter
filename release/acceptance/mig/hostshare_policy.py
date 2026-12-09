#!/usr/bin/env python3
"""Shared Hyper-V host concurrency policy for the Sinter OD-MEASURE
kit (Owner #69 section 2).

Replaces the earlier blanket rule "refuse when any other VM is running"
(Owner #65): another project's running VM is never by itself a reason to
refuse. A start is allowed only when every condition below holds; anything
that cannot be determined refuses (fail closed).

Input: the KEY=VALUE lines printed by hostshare/gather-facts.ps1 (read-only
on the host; no counters needed: the dedicated standard user cannot read
performance counters, so CPU and I/O load come from Hyper-V CPUUsage of the
running VMs and from short timed compute / write probes).

    python3 hostshare_policy.py start   --plan PLAN.json < facts.txt
    python3 hostshare_policy.py monitor --plan PLAN.json < facts.txt

PLAN.json: {"run_id": "...", "vms": ["sinter-odm-r10c"], "lock_run_id": "...",
            "need_free_gib": 40, "vm_root": "<SINTER_VM_ROOT>\\"}
(vm_root: the directory that holds only Sinter VMs; host specific, from the
private kit values, never in this repository)
Exit: 0 allowed, 2 refused (one REFUSE line per reason), 3 bad input.

Conditions (start):
  facts complete and parsed (every required key, every sample)
  E: identity as expected (checked by the gather script: E_IDENTITY=ok)
  E: free space >= plan need_free_gib + MIN_FREE_GIB_MARGIN
  memory: host free - planned Sinter VMs not yet running - headroom of other
          running dynamic-memory VMs (maximum - assigned) >= 16 GiB
  CPU: median of the summed Hyper-V CPUUsage of running VMs <= CPU_VM_MAX
       and median compute probe <= PROBE_CPU_MAX_MS (sustained: every
       sample period counts, a single quiet sample does not pass)
  I/O: median timed write+flush probe <= PROBE_IO_MAX_MS
  planned VMs: named sinter-odm-*, exist, live under the Sinter VM root, Off
       before the start, have a COM port (console recovery path)
  no MAC address shared by two VMs; no IP of a planned VM used by another VM
  the Sinter project lock is held by this run (lock_run_id) and by nobody else
  no lock of another project asks for host exclusivity (a line
       exclusive=host, or a lock file named host*.lock)
Monitor mode: the same resource conditions with the planned VMs running
(their memory is already assigned), the lock still ours, and the planned
VMs' IPs unique.
"""
import json
import re
import statistics
import sys

MEM_FLOOR_GIB = 16.0
MIN_FREE_GIB_MARGIN = 20.0
CPU_VM_MAX = 75.0           # percent of the host, summed over running VMs
PROBE_CPU_MAX_MS = 200      # idle baseline about 40 ms (2026-12-10)
PROBE_IO_MAX_MS = 1000      # idle baseline about 100 ms (2026-12-10)
MIN_SAMPLES = 3
VM_NAME = re.compile(r"sinter-odm-[a-z0-9-]{1,40}")
KV = re.compile(r"([A-Za-z_]+)=(\S*)")


class BadFacts(ValueError):
    pass


def parse(text):
    """Facts text -> dict. Unknown line kinds are ignored; a malformed known
    line raises BadFacts (fail closed)."""
    f = {"vm": {}, "nic": [], "sample": [], "lock": [], "keys": {}}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        kind, _, rest = line.partition(" ")
        kv = dict(KV.findall(rest))
        if kind == "VM":
            for k in ("name", "state", "dyn", "startupGiB", "maxGiB", "assignedGiB", "cpu", "path", "com"):
                if k not in kv:
                    raise BadFacts("VM line without %s" % k)
            if kv["name"] in f["vm"]:
                raise BadFacts("duplicate VM line %s" % kv["name"])
            f["vm"][kv["name"]] = kv
        elif kind == "NIC":
            if "vm" not in kv or "mac" not in kv:
                raise BadFacts("NIC line without vm/mac")
            f["nic"].append(kv)
        elif kind == "SAMPLE":
            for k in ("vmcpu", "cpu_ms", "io_ms"):
                if k not in kv:
                    raise BadFacts("SAMPLE line without %s" % k)
            f["sample"].append(kv)
        elif kind == "LOCK":
            if "name" not in kv:
                raise BadFacts("LOCK line without name")
            f["lock"].append(kv)
        elif kind == "FACT":
            for k, v in kv.items():
                if k in f["keys"]:
                    raise BadFacts("duplicate FACT %s" % k)
                f["keys"][k] = v
    return f


def num(v, what):
    try:
        x = float(v)
    except (TypeError, ValueError):
        raise BadFacts("%s is not a number" % what)
    if x != x or x < 0:
        raise BadFacts("%s is not a valid number" % what)
    return x


def decide(facts_text, plan, mode="start"):
    """-> list of refusal reasons (empty = allowed)."""
    why = []
    try:
        f = parse(facts_text)
        k = f["keys"]
        for need in ("GATHER", "E_IDENTITY", "E_FREE_GIB", "HOST_MEM_FREE_GIB", "SINTER_LOCK"):
            if need not in k:
                raise BadFacts("missing FACT %s" % need)
        if k["GATHER"] != "complete":
            raise BadFacts("gather not complete")
        if not f["vm"]:
            raise BadFacts("no VM lines")
        if len(f["sample"]) < MIN_SAMPLES:
            raise BadFacts("fewer than %d load samples" % MIN_SAMPLES)
        free_e = num(k["E_FREE_GIB"], "E_FREE_GIB")
        free_m = num(k["HOST_MEM_FREE_GIB"], "HOST_MEM_FREE_GIB")
        vmcpu = [num(s["vmcpu"], "vmcpu") for s in f["sample"]]
        cpu_ms = [num(s["cpu_ms"], "cpu_ms") for s in f["sample"]]
        io_ms = [num(s["io_ms"], "io_ms") for s in f["sample"]]
        vms = plan.get("vms") or []
        if not vms:
            raise BadFacts("plan has no VM")
        need_e = num(plan.get("need_free_gib", 0), "need_free_gib")
        root = plan.get("vm_root") or ""
        if not re.fullmatch(r"[A-Za-z]:\\[^\s]{1,200}\\", root):
            raise BadFacts("plan vm_root malformed")
        run_id = plan.get("lock_run_id") or ""
        if not re.fullmatch(r"odm-c[0-9]+-[0-9]{8}", run_id):
            raise BadFacts("plan lock_run_id malformed")
    except BadFacts as e:
        return ["state could not be determined: %s" % e]

    if k["E_IDENTITY"] != "ok":
        why.append("E: identity differs")
    if free_e < need_e + MIN_FREE_GIB_MARGIN:
        why.append("E: free %.1f GiB < need %.1f + margin %.1f" % (free_e, need_e, MIN_FREE_GIB_MARGIN))

    planned_mem = 0.0
    for n in vms:
        v = f["vm"].get(n)
        if not VM_NAME.fullmatch(n):
            why.append("planned VM %s is not a Sinter VM name" % n)
            continue
        if v is None:
            why.append("planned VM %s missing" % n)
            continue
        if not v["path"].lower().startswith(root.lower()):
            why.append("planned VM %s outside the Sinter VM root" % n)
        if v["com"] in ("", "none"):
            why.append("planned VM %s has no COM port (console recovery path)" % n)
        if mode == "start":
            if v["state"] != "Off":
                why.append("planned VM %s is not Off before the start (double run?)" % n)
            try:
                planned_mem += num(v["maxGiB"] if v["dyn"] == "True" else v["startupGiB"], "memory of %s" % n)
            except BadFacts as e:
                return ["state could not be determined: %s" % e]
        elif v["state"] != "Running":
            why.append("planned VM %s is not Running during the monitor" % n)

    headroom = 0.0
    for n, v in f["vm"].items():
        if n in vms or v["state"] == "Off":
            continue
        if v["dyn"] == "True":
            try:
                headroom += max(0.0, num(v["maxGiB"], "max of %s" % n) - num(v["assignedGiB"], "assigned of %s" % n))
            except BadFacts as e:
                return ["state could not be determined: %s" % e]
    left = free_m - planned_mem - headroom
    if left < MEM_FLOOR_GIB:
        why.append("memory: free %.1f - planned %.1f - other dynamic headroom %.1f = %.1f GiB < %.0f GiB"
                   % (free_m, planned_mem, headroom, left, MEM_FLOOR_GIB))

    if statistics.median(vmcpu) > CPU_VM_MAX:
        why.append("CPU: running VMs use %.0f%% of the host (median of %d samples) > %.0f%%"
                   % (statistics.median(vmcpu), len(vmcpu), CPU_VM_MAX))
    if statistics.median(cpu_ms) > PROBE_CPU_MAX_MS:
        why.append("CPU: compute probe median %.0f ms > %d ms (sustained contention)"
                   % (statistics.median(cpu_ms), PROBE_CPU_MAX_MS))
    if statistics.median(io_ms) > PROBE_IO_MAX_MS:
        why.append("I/O: write probe median %.0f ms > %d ms (sustained load)"
                   % (statistics.median(io_ms), PROBE_IO_MAX_MS))

    macs = {}
    for nic in f["nic"]:
        m = nic["mac"].upper()
        if m and m != "000000000000":
            macs.setdefault(m, set()).add(nic["vm"])
    for m, owners in sorted(macs.items()):
        if len(owners) > 1:
            why.append("MAC address shared by %s" % ",".join(sorted(owners)))
    ips = {}
    for nic in f["nic"]:
        for ip in (nic.get("ip") or "").split("/"):
            if ip and ":" not in ip:
                ips.setdefault(ip, set()).add(nic["vm"])
    for ip, owners in ips.items():
        if len(owners) > 1 and owners & set(vms):
            why.append("IP of a planned VM is used by another VM (%s)" % ",".join(sorted(owners)))

    if k["SINTER_LOCK"] != "held-by:" + run_id:
        why.append("Sinter project lock is not held by this run (%s)" % k["SINTER_LOCK"])
    for l in f["lock"]:
        name = l["name"].lower()
        if name == "sinter.lock":
            continue
        if name.startswith("host") or l.get("exclusive", "").lower() == "host":
            why.append("another project asks for host exclusivity (%s)" % l["name"])
        if l.get("readable") == "no":
            why.append("lock %s could not be read (exclusivity unknown)" % l["name"])
    return why


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) != 3 or argv[0] not in ("start", "monitor") or argv[1] != "--plan":
        print("usage: hostshare_policy.py start|monitor --plan PLAN.json < facts.txt", file=sys.stderr)
        return 3
    try:
        with open(argv[2]) as fh:
            plan = json.load(fh)
    except (OSError, ValueError) as e:
        print("REFUSE plan unreadable: %s" % e.__class__.__name__)
        return 3
    why = decide(sys.stdin.read(), plan, argv[0])
    for w in why:
        print("REFUSE %s" % w)
    print("HOSTSHARE=%s mode=%s" % ("refused" if why else "allowed", argv[0]))
    return 2 if why else 0


if __name__ == "__main__":
    sys.exit(main())
