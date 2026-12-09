#!/usr/bin/env python3
"""Shared Hyper-V host concurrency policy for the Sinter OD-MEASURE
kit (Owner #69 section 2, corrected by Owner #70 sections 4 and 5).

Another project's running VM is never by itself a reason to refuse. A
start is allowed only when every condition below holds; anything that
cannot be determined refuses (fail closed).

Input: the KEY=VALUE lines printed by hostshare/gather-facts.ps1 (read-only
on the host; the dedicated standard user cannot read performance counters,
so CPU and I/O load come from Hyper-V CPUUsage of the running VMs and from
short timed compute / write probes).

    python3 hostshare_policy.py start   --plan PLAN.json < facts.txt
    python3 hostshare_policy.py monitor --plan PLAN.json < facts.txt

PLAN.json:
  {"project_id": "sinter", "run_id": "...", "lock_run_id": "...",
   "vms": ["sinter-odm-r10c"], "need_free_gib": 40,
   "vm_root": "<SINTER_VM_ROOT>\\",
   "net": {"switch": "<SWITCH_NAME_WITH_UNDERSCORES>", "ip_mode": "host-dhcp",
           "family": "ipv4"}}
(vm_root and the switch name are host specific: private kit values, never
in this repository; spaces in names are written as "_" by the gather script)
Exit: 0 allowed, 2 refused (one REFUSE line per reason), 3 bad input.

Shared reservation contract (the common host rule, see the reservation
contract document HOSTSHARE-RESERVATION.md): a project lock <project>.lock
carries hostshare_contract=1, project_id, run_id, reserved_vms,
reserved_mem_gib, reserved_disk_gib, exclusive=none|host, reserved_utc and
state; the short-lived mutex reserve.mutex is held only between the check
and the writing of the reservation. A lock without hostshare_contract=1 is a
legacy lock: its reservation is unknown. That is not a refusal by itself
(Owner #70: another project running is no reason to refuse); the run
proceeds only with the post-start recheck and the running monitor, and the
decision lists the legacy lock as a note. Legacy locks are never presented
as covered by the contract.

Conditions, mode "start" (before any VM of the plan is started):
  facts complete (GATHER=complete, every required key, >= 3 samples, lock
     listing complete, ARP listing complete)
  E: identity ok; E: free - other projects' reserved disk >= need + margin
  memory: host free - planned Sinter VMs (maximum for dynamic memory)
          - headroom of other running dynamic-memory VMs (maximum - assigned)
          - resumable demand of other saved VMs
          - pending reservations of other contract locks (reserved memory
            not yet running) >= 16 GiB
  CPU / I/O: medians of the samples within the limits
  planned VMs: Sinter names, exist, a valid VM id, under the Sinter VM root,
     COM port, Off, exactly one NIC on the planned switch
  network: no MAC shared; a static planned IP is not seen in the ARP table
     or on another VM; host-dhcp: the address is assigned by the host's
     managed switch and is checked after the start (monitor mode)
  locks: our lock is a contract lock of this run in state reserving|active;
     the mutex is held by this run; every lock readable and well formed; no
     lock asks for host exclusivity
Mode "monitor" (right after the start and during the run): the same
  resource conditions with the planned VMs running (their memory is
  assigned: only their dynamic headroom counts, no double counting), the
  lock still ours, every planned VM Running with a non-zero MAC unique on the
  host and exactly one IPv4 address that no other MAC or VM uses.
"""
import json
import math
import re
import statistics
import sys

MEM_FLOOR_GIB = 16.0
MIN_FREE_GIB_MARGIN = 20.0
CPU_VM_MAX = 75.0           # percent of the host, summed over running VMs
PROBE_CPU_MAX_MS = 200      # idle baseline about 40 ms (2026-12-10)
PROBE_IO_MAX_MS = 1000      # idle baseline about 100 ms (2026-12-10)
MIN_SAMPLES = 3
GIB_EPS = 0.05
VM_NAME = re.compile(r"sinter-odm-[a-z0-9-]{1,40}")
VM_ID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
KV = re.compile(r"([A-Za-z_0-9]+)=(\S*)")
MAC = re.compile(r"[0-9A-Fa-f]{12}")
IPV4 = re.compile(r"(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}")
SWITCH = re.compile(r"[A-Za-z0-9_.()-]{1,64}")
RUN_ID = re.compile(r"odm-c[0-9]+-[0-9]{8}")
# Hyper-V VMState values; anything else (Other, *Critical) is unknown -> refuse
RUNNING_LIKE = {"Running", "Paused", "Starting", "Stopping", "Saving", "Pausing", "Resuming", "FastSaving"}
SAVED_LIKE = {"Saved", "FastSaved"}
KNOWN_STATES = RUNNING_LIKE | SAVED_LIKE | {"Off"}
LOCK_STATES = {"reserving", "active", "releasing", "recovery-needed"}


class BadFacts(ValueError):
    pass


def num(v, what):
    try:
        x = float(v)
    except (TypeError, ValueError):
        raise BadFacts("%s is not a number" % what)
    if not math.isfinite(x) or x < 0:
        raise BadFacts("%s is not a valid number" % what)
    return x


def parse(text):
    """Facts text -> dict. Unknown line kinds are ignored; a malformed known
    line raises BadFacts (fail closed)."""
    f = {"vm": {}, "nic": [], "sample": [], "lock": {}, "arp": [], "keys": {}}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        kind, _, rest = line.partition(" ")
        kv = dict(KV.findall(rest))
        if kind == "VM":
            for k in ("name", "id", "state", "dyn", "startupGiB", "maxGiB", "assignedGiB", "cpu", "path", "com"):
                if k not in kv:
                    raise BadFacts("VM line without %s" % k)
            if kv["name"] in f["vm"]:
                raise BadFacts("duplicate VM line %s" % kv["name"])
            f["vm"][kv["name"]] = kv
        elif kind == "NIC":
            for k in ("vm", "mac", "switch", "dynmac"):
                if k not in kv:
                    raise BadFacts("NIC line without %s" % k)
            f["nic"].append(kv)
        elif kind == "ARP":
            if "ip" not in kv or "mac" not in kv:
                raise BadFacts("ARP line without ip/mac")
            f["arp"].append(kv)
        elif kind == "SAMPLE":
            for k in ("vmcpu", "cpu_ms", "io_ms"):
                if k not in kv:
                    raise BadFacts("SAMPLE line without %s" % k)
            f["sample"].append(kv)
        elif kind == "LOCK":
            for k in ("name", "readable", "malformed", "contract"):
                if k not in kv:
                    raise BadFacts("LOCK line without %s" % k)
            if kv["name"].lower() in f["lock"]:
                raise BadFacts("duplicate LOCK line %s" % kv["name"])
            f["lock"][kv["name"].lower()] = kv
        elif kind == "FACT":
            for k, v in kv.items():
                if k in f["keys"]:
                    raise BadFacts("duplicate FACT %s" % k)
                f["keys"][k] = v
    return f


def vm_full_gib(v, what):
    """Memory a VM can take when it runs: maximum (dynamic) or startup (static)."""
    if v["dyn"] not in ("True", "False"):
        raise BadFacts("dyn of %s is not True/False" % what)
    start = num(v["startupGiB"], "startup of %s" % what)
    mx = num(v["maxGiB"], "max of %s" % what)
    if v["dyn"] == "True":
        if start > mx + GIB_EPS:
            raise BadFacts("startup > maximum for %s" % what)
        return mx
    return start


def vm_headroom_gib(v, what):
    """Memory a running VM can still take (dynamic: maximum - assigned)."""
    full = vm_full_gib(v, what)
    asg = num(v["assignedGiB"], "assigned of %s" % what)
    if asg > full + GIB_EPS:
        raise BadFacts("assigned > maximum for %s" % what)
    return max(0.0, full - asg) if v["dyn"] == "True" else 0.0


def check_plan(plan):
    vms = plan.get("vms") or []
    if not isinstance(vms, list) or not vms:
        raise BadFacts("plan has no VM")
    if len(set(vms)) != len(vms):
        raise BadFacts("plan lists a VM twice")
    root = plan.get("vm_root") or ""
    if not re.fullmatch(r"[A-Za-z]:\\[^\s]{1,200}\\", root):
        raise BadFacts("plan vm_root malformed")
    run_id = plan.get("lock_run_id") or ""
    if not RUN_ID.fullmatch(run_id):
        raise BadFacts("plan lock_run_id malformed")
    net = plan.get("net") or {}
    if not SWITCH.fullmatch(str(net.get("switch") or "")):
        raise BadFacts("plan net.switch malformed")
    if net.get("ip_mode") not in ("host-dhcp", "static"):
        raise BadFacts("plan net.ip_mode must be host-dhcp or static")
    if net.get("family") != "ipv4":
        raise BadFacts("plan net.family must be ipv4 (the only test path)")
    if net["ip_mode"] == "static":
        ips = net.get("ips") or {}
        for n in vms:
            if not IPV4.fullmatch(str(ips.get(n) or "")):
                raise BadFacts("plan net.ips has no IPv4 address for %s" % n)
    return vms, root, run_id, net, num(plan.get("need_free_gib", 0), "need_free_gib")


def decide_full(facts_text, plan, mode="start"):
    """-> (refusal reasons, notes). Empty reasons = allowed."""
    if mode not in ("start", "monitor"):
        return ["state could not be determined: unknown mode"], []
    why, notes = [], []
    try:
        f = parse(facts_text)
        k = f["keys"]
        for need in ("GATHER", "E_IDENTITY", "E_FREE_GIB", "HOST_MEM_FREE_GIB", "LOCKS", "LOCK_COUNT", "ARP", "MUTEX"):
            if need not in k:
                raise BadFacts("missing FACT %s" % need)
        if k["GATHER"] != "complete":
            raise BadFacts("gather not complete")
        if k["LOCKS"] != "listed":
            raise BadFacts("lock directory listing not complete")
        if k["ARP"] != "listed":
            raise BadFacts("ARP listing not complete")
        if num(k["LOCK_COUNT"], "LOCK_COUNT") != len(f["lock"]):
            raise BadFacts("lock count differs from the LOCK lines")
        if not f["vm"]:
            raise BadFacts("no VM lines")
        if len(f["sample"]) < MIN_SAMPLES:
            raise BadFacts("fewer than %d load samples" % MIN_SAMPLES)
        free_e = num(k["E_FREE_GIB"], "E_FREE_GIB")
        free_m = num(k["HOST_MEM_FREE_GIB"], "HOST_MEM_FREE_GIB")
        vmcpu = [num(s["vmcpu"], "vmcpu") for s in f["sample"]]
        cpu_ms = [num(s["cpu_ms"], "cpu_ms") for s in f["sample"]]
        io_ms = [num(s["io_ms"], "io_ms") for s in f["sample"]]
        vms, root, run_id, net, need_e = check_plan(plan)
        for n, v in f["vm"].items():
            if v["state"] not in KNOWN_STATES:
                raise BadFacts("VM %s in an unknown state %s" % (n, v["state"]))
        for nic in f["nic"]:
            if nic["dynmac"] not in ("True", "False") or not MAC.fullmatch(nic["mac"]):
                raise BadFacts("NIC line of %s malformed" % nic["vm"])
        for a in f["arp"]:
            if not IPV4.fullmatch(a["ip"]) or not MAC.fullmatch(a["mac"]):
                raise BadFacts("ARP line malformed")

        # memory accounting (each VM counted once: running -> assigned is out
        # of the free memory and only its headroom counts; Off planned -> full)
        planned_mem = headroom = resumable = 0.0
        for n, v in f["vm"].items():
            if n in vms:
                if mode == "start" and v["state"] == "Off":
                    planned_mem += vm_full_gib(v, n)
                elif mode == "monitor" and v["state"] in RUNNING_LIKE:
                    headroom += vm_headroom_gib(v, n)
                else:
                    vm_full_gib(v, n)
                continue
            if v["state"] in RUNNING_LIKE:
                headroom += vm_headroom_gib(v, n)
            elif v["state"] in SAVED_LIKE:
                resumable += vm_full_gib(v, n)
            else:
                vm_full_gib(v, n)  # validate the values of Off VMs too

        pending_mem = pending_disk = 0.0
        own = None
        for name, l in sorted(f["lock"].items()):
            if l["readable"] != "yes":
                why.append("lock %s could not be read (reservation and exclusivity unknown)" % l["name"])
                continue
            if l["malformed"] != "no":
                why.append("lock %s is malformed (%s)" % (l["name"], l.get("reason", "?")))
                continue
            ex = l.get("exclusive", "")
            if ex not in ("", "none", "host"):
                why.append("lock %s has an unknown exclusive value" % l["name"])
                continue
            if name == "sinter.lock":
                own = l
                continue
            if (name.startswith("host") and name.endswith(".lock")) or ex == "host":
                why.append("another project asks for host exclusivity (%s)" % l["name"])
            if l["contract"] == "1":
                for need in ("reserved_mem_gib", "reserved_disk_gib", "state", "run_id", "project_id"):
                    if need not in l:
                        raise BadFacts("contract lock %s without %s" % (l["name"], need))
                if l["state"] not in LOCK_STATES:
                    raise BadFacts("contract lock %s in an unknown state" % l["name"])
                rmem = num(l["reserved_mem_gib"], "reserved_mem_gib of %s" % l["name"])
                running = 0.0
                for rv in [x for x in l.get("reserved_vms", "").split(",") if x]:
                    v = f["vm"].get(rv)
                    if v is not None and v["state"] in RUNNING_LIKE:
                        running += vm_full_gib(v, rv)
                pending_mem += max(0.0, rmem - running)
                pending_disk += num(l["reserved_disk_gib"], "reserved_disk_gib of %s" % l["name"])
            elif l["contract"] == "legacy":
                notes.append("legacy lock %s: reservation unknown (not covered by the contract; "
                             "mitigation: post-start recheck and running monitor)" % l["name"])
            else:
                raise BadFacts("lock %s has an unknown contract value" % l["name"])
    except BadFacts as e:
        return ["state could not be determined: %s" % e], notes

    if k["E_IDENTITY"] != "ok":
        why.append("E: identity differs")
    if free_e - pending_disk < need_e + MIN_FREE_GIB_MARGIN:
        why.append("E: free %.1f - reserved by others %.1f GiB < need %.1f + margin %.1f"
                   % (free_e, pending_disk, need_e, MIN_FREE_GIB_MARGIN))

    for n in vms:
        v = f["vm"].get(n)
        if not VM_NAME.fullmatch(n):
            why.append("planned VM %s is not a Sinter VM name" % n)
            continue
        if v is None:
            why.append("planned VM %s missing" % n)
            continue
        if not VM_ID.fullmatch(v["id"]):
            why.append("planned VM %s has no valid VM id" % n)
        if not v["path"].lower().startswith(root.lower()):
            why.append("planned VM %s outside the Sinter VM root" % n)
        if v["com"] in ("", "none"):
            why.append("planned VM %s has no COM port (console recovery path)" % n)
        if mode == "start" and v["state"] != "Off":
            why.append("planned VM %s is not Off before the start (double run?)" % n)
        if mode == "monitor" and v["state"] != "Running":
            why.append("planned VM %s is not Running during the monitor" % n)

    if mode == "start":
        try:
            rsv = num(plan.get("reserve_mem_gib"), "plan reserve_mem_gib")
        except BadFacts as e:
            return ["state could not be determined: %s" % e], notes
        if rsv + GIB_EPS < planned_mem:
            why.append("reservation %.1f GiB is smaller than the planned VMs %.1f GiB" % (rsv, planned_mem))
    left = free_m - planned_mem - headroom - resumable - pending_mem
    if left < MEM_FLOOR_GIB:
        why.append("memory: free %.1f - planned %.1f - dynamic headroom %.1f - resumable %.1f - "
                   "reserved by others %.1f = %.1f GiB < %.0f GiB"
                   % (free_m, planned_mem, headroom, resumable, pending_mem, left, MEM_FLOOR_GIB))

    if statistics.median(vmcpu) > CPU_VM_MAX:
        why.append("CPU: running VMs use %.0f%% of the host (median of %d samples) > %.0f%%"
                   % (statistics.median(vmcpu), len(vmcpu), CPU_VM_MAX))
    if statistics.median(cpu_ms) > PROBE_CPU_MAX_MS:
        why.append("CPU: compute probe median %.0f ms > %d ms (sustained contention)"
                   % (statistics.median(cpu_ms), PROBE_CPU_MAX_MS))
    if statistics.median(io_ms) > PROBE_IO_MAX_MS:
        why.append("I/O: write probe median %.0f ms > %d ms (sustained load)"
                   % (statistics.median(io_ms), PROBE_IO_MAX_MS))

    why += network(f, vms, net, mode)

    if own is None:
        why.append("Sinter project lock is absent")
    elif own["contract"] != "1" or own.get("run_id") != run_id:
        why.append("Sinter project lock is not a contract lock of this run")
    elif own.get("state") not in ("reserving", "active"):
        why.append("Sinter project lock is in state %s" % own.get("state"))
    if mode == "start" and k["MUTEX"] != "held-by:" + run_id:
        why.append("reservation mutex is not held by this run (%s)" % k["MUTEX"])
    return why, notes


def network(f, vms, net, mode):
    why = []
    macs = {}
    for nic in f["nic"]:
        m = nic["mac"].upper()
        if m != "000000000000":
            macs.setdefault(m, set()).add(nic["vm"])
    for m, owners in sorted(macs.items()):
        if len(owners) > 1:
            why.append("MAC address shared by %s" % ",".join(sorted(owners)))
    arp = {}
    for a in f["arp"]:
        arp.setdefault(a["ip"], set()).add(a["mac"].upper())
    vm_ips = {}
    for nic in f["nic"]:
        for field in ("ip", "ip6"):
            for ip in (nic.get(field) or "").split("/"):
                if ip:
                    vm_ips.setdefault(ip.lower(), set()).add(nic["vm"])
    for n in vms:
        nics = [x for x in f["nic"] if x["vm"] == n]
        if not nics:
            why.append("planned VM %s: NIC information missing (no conflict check possible)" % n)
            continue
        if len(nics) > 1:
            why.append("planned VM %s has %d NICs (test path ambiguous)" % (n, len(nics)))
            continue
        nic = nics[0]
        if nic["switch"] != net["switch"]:
            why.append("planned VM %s is not on the planned switch" % n)
        mac = nic["mac"].upper()
        if mode == "start":
            if mac == "000000000000" and nic["dynmac"] != "True":
                why.append("planned VM %s has a zero static MAC" % n)
            if net["ip_mode"] == "static":
                ip = net["ips"][n]
                if ip in arp or ip in vm_ips:
                    why.append("planned IP of %s is already in use on the host network" % n)
            continue
        if mac == "000000000000":
            why.append("planned VM %s has no MAC while running" % n)
            continue
        mine = {ip for ip, owners in arp.items() if mac in owners}
        mine |= {ip for ip in (nic.get("ip") or "").split("/") if ip}
        if len(mine) != 1:
            why.append("planned VM %s: %s IPv4 address (test path not established)"
                       % (n, "no" if not mine else "more than one"))
            continue
        ip = mine.pop()
        if net["ip_mode"] == "static" and ip != net["ips"][n]:
            why.append("planned VM %s has an IPv4 address other than the planned one" % n)
        if arp.get(ip, {mac}) - {mac}:
            why.append("IPv4 address of %s is also claimed by another MAC" % n)
        if vm_ips.get(ip, {n}) - {n}:
            why.append("IPv4 address of %s is also reported by another VM" % n)
        for ip6 in (nic.get("ip6") or "").split("/"):
            if ip6 and not ip6.lower().startswith("fe80") and vm_ips.get(ip6.lower(), {n}) - {n}:
                why.append("IPv6 address of %s is also reported by another VM" % n)
    return why


def decide(facts_text, plan, mode="start"):
    """-> list of refusal reasons (empty = allowed)."""
    return decide_full(facts_text, plan, mode)[0]


def vm_ids(facts_text):
    """name -> (VM id, state) from a facts text; BadFacts when unreadable."""
    f = parse(facts_text)
    if f["keys"].get("GATHER") != "complete":
        raise BadFacts("gather not complete")
    return {n: (v["id"], v["state"]) for n, v in f["vm"].items()}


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
    why, notes = decide_full(sys.stdin.read(), plan, argv[0])
    for w in why:
        print("REFUSE %s" % w)
    for n in notes:
        print("NOTE %s" % n)
    print("HOSTSHARE=%s mode=%s" % ("refused" if why else "allowed", argv[0]))
    return 2 if why else 0


if __name__ == "__main__":
    sys.exit(main())
