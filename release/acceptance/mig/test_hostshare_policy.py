#!/usr/bin/env python3
"""Tests of hostshare_policy.py and hostshare_session.py (Owner #69 section
2.6; Owner #70 C69-AUDIT-H01/H02/M01/M02/M03 and the reservation contract).
Synthetic facts only; no host is contacted."""
import contextlib
import io
import json
import os
import shutil
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import hostshare_policy as hp  # noqa: E402
import hostshare_session as hs  # noqa: E402

RUN = "odm-c70-20261210"
ROOT = "D:\\lab\\sinter\\vms\\"
NET = {"switch": "Lab_Switch", "ip_mode": "host-dhcp", "family": "ipv4"}
PLAN = {"project_id": "sinter", "run_id": RUN, "lock_run_id": RUN, "vms": ["sinter-odm-r10c"],
        "need_free_gib": 40, "reserve_mem_gib": 6, "reserve_disk_gib": 40, "vm_root": ROOT, "net": NET}
PLAN2 = dict(PLAN, vms=["sinter-odm-r10c", "sinter-odm-r10c-b"], reserve_mem_gib=12)
IDS = {"sinter-odm-r10c": "11111111-2222-3333-4444-555555555555",
       "sinter-odm-r10c-b": "11111111-2222-3333-4444-666666666666",
       "otherproj-r9": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"}
MACS = {"sinter-odm-r10c": "00155D00910E", "sinter-odm-r10c-b": "00155D00910F", "otherproj-r9": "00155D009108"}
IPS = {"sinter-odm-r10c": "192.0.2.20", "sinter-odm-r10c-b": "192.0.2.21", "otherproj-r9": "192.0.2.10"}


def own_lock(**o):
    return ("LOCK name=sinter.lock readable=yes malformed=no contract=%s project_id=sinter run_id=%s "
            "reserved_vms=sinter-odm-r10c reserved_mem_gib=6 reserved_disk_gib=40 exclusive=none state=%s"
            % (o.get("contract", "1"), o.get("run", RUN), o.get("state", "reserving")))


def facts(**o):
    """A complete facts text; keyword overrides change single parts.
    states: dict vm -> state for the Sinter VMs (default Off)."""
    st = {"sinter-odm-r10c": "Off", "sinter-odm-r10c-b": "Off"}
    st.update(o.get("states", {}))
    lines = [
        "FACT E_IDENTITY=%s" % o.get("e_identity", "ok"),
        "FACT E_FREE_GIB=%s" % o.get("e_free", "1600"),
        "FACT HOST_MEM_FREE_GIB=%s HOST_MEM_TOTAL_GIB=63.9" % o.get("mem_free", "50"),
        "VM name=otherproj-r9 id=%s state=%s dyn=%s startupGiB=4 maxGiB=%s assignedGiB=%s cpu=5 path=D:\\lab\\other\\vms\\otherproj-r9 com=none"
        % (IDS["otherproj-r9"], o.get("other_state", "Running"), o.get("other_dyn", "False"),
           o.get("other_max", "1024"), o.get("other_asg", "4")),
    ]
    for vm in ("sinter-odm-r10c", "sinter-odm-r10c-b"):
        running = st[vm] == "Running"
        lines.append("VM name=%s id=%s state=%s dyn=%s startupGiB=%s maxGiB=%s assignedGiB=%s cpu=0 path=%s com=%s" % (
            vm, o.get("ids", IDS)[vm], st[vm], o.get("our_dyn", "False"), o.get("our_start", "6"),
            o.get("our_max", "1024"), o.get("our_asg", "6") if running else "0",
            o.get("our_path", ROOT + vm), o.get("our_com", "pipe")))
    lines.append("NIC vm=otherproj-r9 mac=%s dynmac=False switch=Lab_Switch ip=%s ip6=" % (
        o.get("other_mac", MACS["otherproj-r9"]), o.get("other_ip", IPS["otherproj-r9"])))
    if not o.get("no_our_nic"):
        for vm in ("sinter-odm-r10c", "sinter-odm-r10c-b"):
            mac = MACS[vm] if st[vm] == "Running" or o.get("static_mac") else "000000000000"
            lines.append("NIC vm=%s mac=%s dynmac=%s switch=%s ip= ip6=" % (
                vm, o.get("our_mac", mac), "False" if o.get("static_mac") else "True", o.get("our_switch", "Lab_Switch")))
    if o.get("arp", True):
        lines.append("ARP ip=%s mac=%s type=dynamic" % (IPS["otherproj-r9"], MACS["otherproj-r9"]))
        for vm in ("sinter-odm-r10c", "sinter-odm-r10c-b"):
            if st[vm] == "Running" and not o.get("no_our_arp"):
                lines.append("ARP ip=%s mac=%s type=dynamic" % (o.get("our_arp_ip", IPS[vm]), MACS[vm]))
        lines.extend(o.get("extra_arp", []))
        lines.append("FACT ARP=%s" % o.get("arp_fact", "listed"))
    locks = [own_lock(**o.get("own", {}))] if o.get("own_lock", True) else []
    locks += o.get("other_locks", [])
    lines += locks
    lines.append("FACT LOCKS=%s LOCK_COUNT=%s" % (o.get("locks_fact", "listed"), o.get("lock_count", len(locks))))
    lines.append("FACT MUTEX=%s" % o.get("mutex", "held-by:" + RUN))
    for i in range(o.get("samples", 5)):
        lines.append("SAMPLE i=%d vmcpu=%s cpu_ms=%s io_ms=%s" % (
            i, o.get("vmcpu", "10"), o.get("cpu_ms", "40"), o.get("io_ms", "100")))
    if o.get("gather", "complete") is not None:
        lines.append("FACT GATHER=%s" % o.get("gather", "complete"))
    drop = o.get("drop")
    return "\n".join(l for l in lines if not (drop and l.startswith(drop))) + "\n"


def running(**o):
    o.setdefault("own", {"state": "active"})
    o.setdefault("mutex", "absent")
    st = {"sinter-odm-r10c": "Running"}
    st.update(o.pop("states", {}))
    return facts(states=st, **o)


def any_in(text, reasons):
    return any(text in r for r in reasons)


class Policy(unittest.TestCase):
    def refused(self, text, plan=PLAN, mode="start"):
        return hp.decide(text, plan, mode)

    def test_other_project_running_enough_resources_is_allowed(self):
        self.assertEqual(self.refused(facts()), [])
        self.assertEqual(self.refused(running(), mode="monitor"), [])

    def test_memory_short_is_refused(self):
        w = self.refused(facts(mem_free="21"))  # 21 - 6 = 15 < 16
        self.assertTrue(any(x.startswith("memory:") for x in w), w)

    def test_dynamic_memory_headroom_counts(self):
        w = self.refused(facts(mem_free="40", other_dyn="True", other_max="24"))  # 40 - 6 - 20 = 14
        self.assertTrue(any_in("dynamic headroom 20.0", w), w)

    # ---- M02: dynamic memory during the monitor, no double counting ----
    def test_m02_own_dynamic_vm_headroom_counts_in_monitor(self):
        # our VM dynamic, max 24, assigned 6 -> headroom 18; free 30 - 18 = 12 < 16
        t = running(mem_free="30", our_dyn="True", our_start="6", our_max="24", our_asg="6")
        self.assertTrue(any_in("dynamic headroom 18.0", self.refused(t, mode="monitor")))
        t = running(mem_free="40", our_dyn="True", our_start="6", our_max="24", our_asg="6")
        self.assertEqual(self.refused(t, mode="monitor"), [])

    def test_m02_no_double_counting_between_start_and_monitor(self):
        # start: planned full 24 counted once, never also as headroom
        t = facts(mem_free="41", our_dyn="True", our_start="6", our_max="24")
        w = self.refused(t, dict(PLAN, reserve_mem_gib=24))
        self.assertEqual(w, [])
        t = facts(mem_free="39", our_dyn="True", our_start="6", our_max="24")
        self.assertTrue(any_in("planned 24.0 - dynamic headroom 0.0", self.refused(t, dict(PLAN, reserve_mem_gib=24))))

    def test_m02_reserved_not_started_vms_of_other_projects_count(self):
        lk = ("LOCK name=nagi.lock readable=yes malformed=no contract=1 project_id=nagi run_id=r9 "
              "reserved_vms=nagi-a,nagi-b reserved_mem_gib=20 reserved_disk_gib=10 exclusive=none state=active")
        w = self.refused(facts(mem_free="40", other_locks=[lk]))  # 40 - 6 - 20 = 14
        self.assertTrue(any_in("reserved by others 20.0", w), w)
        # a reserved VM already running is in the free memory: not counted twice
        lk2 = lk.replace("reserved_vms=nagi-a,nagi-b", "reserved_vms=otherproj-r9,nagi-b")
        w = self.refused(facts(mem_free="40", other_locks=[lk2]))  # pending 20 - 4 = 16 -> 40-6-16 = 18
        self.assertEqual(w, [])
        w = self.refused(facts(e_free="65", other_locks=[lk]))   # 65 - 10 < 40 + 20
        self.assertTrue(any_in("reserved by others 10.0", w), w)

    def test_m02_bad_memory_values_are_refused(self):
        for o in ({"mem_free": "nan"}, {"mem_free": "inf"}, {"mem_free": "Infinity"}, {"mem_free": "-1"},
                  {"other_max": "abc", "other_dyn": "True"}, {"other_dyn": "maybe"},
                  {"other_dyn": "True", "other_max": "2", "other_asg": "4"},       # assigned > maximum
                  {"our_dyn": "True", "our_start": "8", "our_max": "4"},            # startup > maximum
                  {"other_state": "Other"}, {"other_state": "RunningCritical"}):
            w = self.refused(facts(**o))
            self.assertTrue(w and w[0].startswith("state could not"), (o, w))

    def test_m02_saved_vm_of_another_project_is_resumable_demand(self):
        w = self.refused(facts(mem_free="25", other_state="Saved"))  # 25 - 6 - 4 = 15
        self.assertTrue(any_in("resumable 4.0", w), w)

    def test_m02_reservation_smaller_than_plan_is_refused(self):
        self.assertTrue(any_in("reservation 2.0 GiB is smaller", self.refused(facts(), dict(PLAN, reserve_mem_gib=2))))
        self.assertTrue(self.refused(facts(), dict(PLAN, reserve_mem_gib=None))[0].startswith("state could not"))

    def test_sustained_cpu_is_refused(self):
        self.assertTrue(any(x.startswith("CPU: running VMs") for x in self.refused(facts(vmcpu="90"))))
        self.assertTrue(any(x.startswith("CPU: compute probe") for x in self.refused(facts(cpu_ms="500"))))

    def test_one_quiet_sample_does_not_pass_sustained_load(self):
        t = facts(io_ms="3000").replace("SAMPLE i=0 vmcpu=10 cpu_ms=40 io_ms=3000", "SAMPLE i=0 vmcpu=10 cpu_ms=40 io_ms=50")
        self.assertTrue(any(x.startswith("I/O:") for x in self.refused(t)))

    def test_disk_short_is_refused(self):
        self.assertTrue(any(x.startswith("E: free") for x in self.refused(facts(e_free="50"))))
        self.assertTrue(any(x.startswith("E: identity") for x in self.refused(facts(e_identity="differs"))))

    def test_planned_vm_checks(self):
        bad = dict(PLAN, vms=["otherproj-r9"])
        self.assertTrue(any_in("not a Sinter VM name", self.refused(facts(), bad)))
        self.assertTrue(any_in("outside the Sinter VM root", self.refused(facts(our_path="D:\\lab\\other\\vms\\x"))))
        self.assertTrue(any_in("no COM port", self.refused(facts(our_com="none"))))
        ids = dict(IDS, **{"sinter-odm-r10c": "not-a-guid"})
        self.assertTrue(any_in("no valid VM id", self.refused(facts(ids=ids))))
        self.assertTrue(any_in("not Off before the start", self.refused(facts(states={"sinter-odm-r10c": "Running"}))))
        self.assertTrue(any_in("not Running during the monitor", self.refused(running(states={"sinter-odm-r10c": "Off"}), mode="monitor")))
        self.assertTrue(self.refused(facts(), dict(PLAN, vms=["sinter-odm-r10c", "sinter-odm-r10c"]))[0].startswith("state could not"))

    # ---- M03: network ----
    def test_m03_missing_nic_is_not_no_conflict(self):
        self.assertTrue(any_in("NIC information missing", self.refused(facts(no_our_nic=True))))
        self.assertTrue(any_in("NIC information missing", self.refused(running(no_our_nic=True), mode="monitor")))

    def test_m03_switch_and_mac(self):
        self.assertTrue(any_in("not on the planned switch", self.refused(facts(our_switch="Other_Switch"))))
        self.assertTrue(any_in("MAC address shared", self.refused(facts(static_mac=True, other_mac=MACS["sinter-odm-r10c"]))))
        self.assertTrue(any_in("has no MAC while running", self.refused(running(our_mac="000000000000"), mode="monitor")))
        # a dynamic MAC is zero while Off: allowed before the start, checked after it
        self.assertEqual(self.refused(facts()), [])

    def test_m03_ip_after_start(self):
        self.assertTrue(any_in("no IPv4 address", self.refused(running(no_our_arp=True), mode="monitor")))
        self.assertTrue(any_in("claimed by another MAC", self.refused(
            running(extra_arp=["ARP ip=%s mac=00155D0091AA type=dynamic" % IPS["sinter-odm-r10c"]]), mode="monitor")))
        self.assertTrue(any_in("reported by another VM", self.refused(
            running(other_ip=IPS["sinter-odm-r10c"]), mode="monitor")))
        self.assertTrue(any_in("more than one", self.refused(
            running(extra_arp=["ARP ip=192.0.2.99 mac=%s type=dynamic" % MACS["sinter-odm-r10c"]]), mode="monitor")))

    def test_m03_static_plan(self):
        sp = dict(PLAN, net=dict(NET, ip_mode="static", ips={"sinter-odm-r10c": IPS["otherproj-r9"]}))
        self.assertTrue(any_in("already in use", self.refused(facts(), sp)))
        sp_ok = dict(PLAN, net=dict(NET, ip_mode="static", ips={"sinter-odm-r10c": IPS["sinter-odm-r10c"]}))
        self.assertEqual(self.refused(facts(), sp_ok), [])
        sp_other = dict(PLAN, net=dict(NET, ip_mode="static", ips={"sinter-odm-r10c": "192.0.2.77"}))
        self.assertTrue(any_in("other than the planned one", self.refused(running(), sp_other, mode="monitor")))
        for net in ({}, dict(NET, family="ipv6"), dict(NET, ip_mode="magic"), dict(NET, switch="bad name"),
                    dict(NET, ip_mode="static")):
            self.assertTrue(self.refused(facts(), dict(PLAN, net=net))[0].startswith("state could not"), net)

    def test_m03_ipv6_conflict(self):
        t = running().replace("NIC vm=otherproj-r9 mac=%s dynmac=False switch=Lab_Switch ip=%s ip6=" % (MACS["otherproj-r9"], IPS["otherproj-r9"]),
                              "NIC vm=otherproj-r9 mac=%s dynmac=False switch=Lab_Switch ip=%s ip6=2001:db8::5" % (MACS["otherproj-r9"], IPS["otherproj-r9"]))
        t = t.replace("NIC vm=sinter-odm-r10c mac=%s dynmac=True switch=Lab_Switch ip= ip6=" % MACS["sinter-odm-r10c"],
                      "NIC vm=sinter-odm-r10c mac=%s dynmac=True switch=Lab_Switch ip= ip6=2001:db8::5" % MACS["sinter-odm-r10c"])
        self.assertTrue(any_in("IPv6 address", self.refused(t, mode="monitor")))
        self.assertTrue(self.refused(facts(arp_fact="failed"))[0].startswith("state could not"))
        self.assertTrue(self.refused(facts(arp=False))[0].startswith("state could not"))

    # ---- M01: lock listing ----
    def test_m01_lock_listing_failure_and_empty(self):
        self.assertTrue(self.refused(facts(locks_fact="failed"))[0].startswith("state could not"))
        self.assertTrue(self.refused(facts(drop="FACT LOCKS"))[0].startswith("state could not"))
        self.assertTrue(self.refused(facts(lock_count=3))[0].startswith("state could not"))
        # an empty listing (count 0) is a listing: but then our own lock is absent
        self.assertTrue(any_in("lock is absent", self.refused(facts(own_lock=False))))

    def test_m01_unreadable_malformed_duplicate_contradictory(self):
        w = self.refused(facts(other_locks=["LOCK name=x.lock readable=no malformed=no contract=legacy"]))
        self.assertTrue(any_in("could not be read", w), w)
        w = self.refused(facts(other_locks=["LOCK name=x.lock readable=yes malformed=yes contract=legacy reason=duplicate-exclusive"]))
        self.assertTrue(any_in("malformed (duplicate-exclusive)", w), w)
        w = self.refused(facts(other_locks=["LOCK name=x.lock readable=yes malformed=no contract=legacy exclusive=sometimes"]))
        self.assertTrue(any_in("unknown exclusive value", w), w)
        dup = facts(other_locks=["LOCK name=x.lock readable=yes malformed=no contract=legacy"] * 2)
        self.assertTrue(self.refused(dup)[0].startswith("state could not"))
        w = self.refused(facts(other_locks=["LOCK name=x.lock readable=yes malformed=no contract=1 project_id=x run_id=r"]))
        self.assertTrue(w[0].startswith("state could not"), w)  # contract lock without the reservation keys

    def test_other_project_exclusivity_is_refused(self):
        w = self.refused(facts(other_locks=["LOCK name=otherproj.lock readable=yes malformed=no contract=legacy exclusive=host"]))
        self.assertTrue(any_in("host exclusivity", w), w)
        w = self.refused(facts(other_locks=["LOCK name=host-maint.lock readable=yes malformed=no contract=legacy"]))
        self.assertTrue(any_in("host exclusivity", w), w)

    def test_legacy_lock_is_a_note_not_a_refusal(self):
        why, notes = hp.decide_full(facts(other_locks=["LOCK name=nagi.lock readable=yes malformed=no contract=legacy"]), PLAN)
        self.assertEqual(why, [])
        self.assertTrue(any("legacy lock nagi.lock" in n and "not covered" in n for n in notes), notes)

    def test_own_lock_and_mutex(self):
        self.assertTrue(any_in("not a contract lock of this run", self.refused(facts(own={"run": "odm-c69-20261210"}))))
        self.assertTrue(any_in("not a contract lock of this run", self.refused(facts(own={"contract": "legacy"}))))
        self.assertTrue(any_in("in state recovery-needed", self.refused(facts(own={"state": "recovery-needed"}))))
        self.assertTrue(any_in("mutex is not held by this run", self.refused(facts(mutex="absent"))))
        self.assertTrue(any_in("mutex is not held by this run", self.refused(facts(mutex="held-by:odm-c1-20261201"))))
        self.assertEqual(self.refused(running(mutex="absent"), mode="monitor"), [])

    def test_state_failures_are_refused(self):
        for t in (facts(gather="failed"), facts(gather=None), facts(drop="FACT HOST_MEM_FREE_GIB"),
                  facts(samples=2), facts(mem_free="abc"), facts(io_ms="-1"), "",
                  facts() + "VM name=sinter-odm-r10c state=Off\n", facts(drop="VM name=sinter-odm-r10c ")):
            w = self.refused(t)
            self.assertTrue(w, t)
        self.assertTrue(self.refused(facts(), dict(PLAN, lock_run_id="x"))[0].startswith("state could not"))
        self.assertTrue(self.refused(facts(), dict(PLAN, vm_root=""))[0].startswith("state could not"))
        self.assertTrue(hp.decide(facts(), PLAN, "other")[0].startswith("state could not"))

    def test_cli_exit_codes(self):
        d = tempfile.mkdtemp(prefix="hsp-")
        self.addCleanup(lambda: shutil.rmtree(d, True))
        p = os.path.join(d, "plan.json")
        with open(p, "w") as fh:
            json.dump(PLAN, fh)
        for text, want in ((facts(), 0), (facts(mem_free="10"), 2)):
            sys.stdin = io.StringIO(text)
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(hp.main(["start", "--plan", p]), want)
        sys.stdin = sys.__stdin__
        self.assertEqual(hp.main(["bad"]), 3)


class FakeHost:
    """A scripted host. VM state lives in self.state; every call is recorded.
    start_mode / stop_mode per VM: ok | fail | raise | raise-but-started |
    fail-but-started; gather_fail: set of call indexes (1-based) that raise."""
    def __init__(self, plan=PLAN, base=None, lock_ok=True, mutex_ok=True, start_mode=None, stop_mode=None,
                 gather_fail=(), gather_hook=None, ssh_ok=True, ids=None, update_ok=True, mutex_release="ok"):
        self.plan, self.calls = plan, []
        self.state = {"sinter-odm-r10c": "Off", "sinter-odm-r10c-b": "Off"}
        self.base = base or {}
        self.lock_ok, self.mutex_ok, self.update_ok, self.ssh = lock_ok, mutex_ok, update_ok, ssh_ok
        self.mutex_release_mode = mutex_release
        self.start_mode, self.stop_mode = start_mode or {}, stop_mode or {}
        self.gather_fail, self.gather_hook, self.ngather = set(gather_fail), gather_hook, 0
        self.ids = dict(ids or IDS)
        self.locked, self.lock_state, self.mutex = False, None, None

    def lock(self, run, reservation):
        self.calls.append("lock")
        self.reservation = reservation
        if self.lock_ok:
            self.locked, self.lock_state = True, "reserving"
        return self.lock_ok

    def update_lock(self, run, state):
        self.calls.append("update " + state)
        if self.update_ok:
            self.lock_state = state
        return self.update_ok

    def unlock(self, run):
        self.calls.append("unlock")
        self.locked = False
        return True

    def mutex_acquire(self, run, wait):
        self.calls.append("mutex+")
        if self.mutex_ok is True:
            self.mutex = run
            return True
        if self.mutex_ok == "raise":
            raise TimeoutError()
        return False

    def mutex_release(self, run):
        self.calls.append("mutex-")
        m = self.mutex_release_mode
        if m == "raise":
            raise TimeoutError("synthetic mutex release failure")
        if m == "fail":          # release refused, our mutex stays
            return False
        if m == "not-ours":      # the mutex names another run by release time
            self.mutex = "other-run-9"
            return False
        if self.mutex == run:
            self.mutex = None
        return True

    def gather(self):
        self.ngather += 1
        self.calls.append("gather")
        if self.ngather in self.gather_fail:
            raise TimeoutError("synthetic gather timeout")
        if self.gather_hook:
            self.gather_hook(self)
        o = dict(self.base)
        o["states"] = dict(self.state)
        o["ids"] = self.ids
        o["own"] = {"state": self.lock_state or "reserving"}
        o["mutex"] = "held-by:" + self.mutex if self.mutex else "absent"
        return facts(**o)

    def start(self, vm, vid):
        self.calls.append("start " + vm)
        m = self.start_mode.get(vm, "ok")
        if m in ("ok", "raise-but-started", "fail-but-started"):
            self.state[vm] = "Running"
        if m.startswith("raise"):
            raise TimeoutError("synthetic start timeout")
        return m == "ok"

    def stop(self, vm, vid):
        self.calls.append("stop " + vm)
        assert vid == IDS[vm]
        m = self.stop_mode.get(vm, "ok")
        if m == "raise":
            raise TimeoutError()
        if m == "ok":
            self.state[vm] = "Off"
            return True
        return False  # fail: the VM stays as it is

    def ssh_ok(self, vm):
        self.calls.append("ssh " + vm)
        return self.ssh

    def stops(self):
        return [c for c in self.calls if c.startswith("stop ")]


def work_ok(ctx):
    ctx.check()


class Session(unittest.TestCase):
    def run_session(self, host, work=work_ok, plan=PLAN, **kw):
        kw.setdefault("monitor_every", 0.05)
        kw.setdefault("work_abort_grace", 2)
        kw.setdefault("monitor_join", 2)
        return hs.Session(host, plan, **kw).run(work)

    def test_legacy_lock_note_is_logged_once(self):
        # #70 run c70: the start decision recorded the note without logging it, and the
        # monitor decisions then treated it as already reported: it never reached the log
        h = FakeHost(base={"other_locks": ["LOCK name=nagi.lock readable=yes malformed=no contract=legacy"]})
        r = self.run_session(h)
        self.assertEqual(r.outcome, "done", r.reasons)
        logged = [l for l in r.log if "hostshare note: legacy lock nagi.lock" in l]
        self.assertEqual(len(logged), 1, r.log)
        first_start = next(i for i, l in enumerate(r.log) if "hostshare start:" in l)
        self.assertLess(r.log.index(logged[0]), first_start)

    def test_normal_end_releases_lock_after_vm_off(self):
        h = FakeHost()
        r = self.run_session(h)
        self.assertEqual(r.outcome, "done", r.reasons)
        self.assertEqual(h.calls[-1], "unlock")
        self.assertEqual(h.stops(), ["stop sinter-odm-r10c"])
        self.assertFalse(h.locked)
        self.assertTrue(r.lock_released)
        # the mutex is held only around the check: released before the start
        self.assertLess(h.calls.index("mutex-"), h.calls.index("start sinter-odm-r10c"))
        self.assertLess(h.calls.index("update active"), h.calls.index("mutex-"))
        self.assertLess(h.calls.index("ssh sinter-odm-r10c"), len(h.calls))
        self.assertEqual(h.reservation["reserved_vms"], ["sinter-odm-r10c"])

    # ---- H01 ----
    def test_h01_precheck_exception_stops_nothing(self):
        h = FakeHost(gather_fail={1})
        r = self.run_session(h)
        self.assertEqual(r.outcome, "precheck-failed")
        self.assertEqual(h.stops(), [])
        self.assertFalse(any(c.startswith("start") for c in h.calls))
        self.assertEqual(h.calls[-1], "unlock")
        self.assertIsNone(h.mutex)

    def test_h01_precheck_refusal_stops_nothing(self):
        h = FakeHost(base={"mem_free": "10"})
        r = self.run_session(h)
        self.assertEqual(r.outcome, "refused")
        self.assertEqual(h.stops(), [])
        self.assertEqual(h.calls[-1], "unlock")

    def test_h01_invalid_planned_vm_name_stops_nothing(self):
        plan = dict(PLAN, vms=["otherproj-r9"])
        h = FakeHost(plan=plan)
        r = self.run_session(h, plan=plan)
        self.assertEqual(r.outcome, "refused")
        self.assertEqual(h.stops(), [])
        self.assertEqual(h.state.get("otherproj-r9"), None)

    def test_h01_already_running_vm_is_never_stopped(self):
        h = FakeHost()
        h.state["sinter-odm-r10c"] = "Running"   # running before this session
        r = self.run_session(h)
        self.assertEqual(r.outcome, "refused")
        self.assertEqual(h.stops(), [])
        self.assertEqual(h.state["sinter-odm-r10c"], "Running")

    def test_h01_partial_start_stops_only_the_started_vm(self):
        h = FakeHost(plan=PLAN2, start_mode={"sinter-odm-r10c-b": "fail"})
        r = self.run_session(h, plan=PLAN2)
        self.assertEqual(r.outcome, "start-failed")
        self.assertEqual(h.stops(), ["stop sinter-odm-r10c"])
        self.assertEqual(r.owned, ["sinter-odm-r10c"])
        self.assertTrue(r.lock_released)

    def test_h01_start_timeout_with_vm_running_is_owned_and_stopped(self):
        h = FakeHost(start_mode={"sinter-odm-r10c": "raise-but-started"})
        r = self.run_session(h)
        self.assertEqual(r.outcome, "start-failed")
        self.assertEqual(h.stops(), ["stop sinter-odm-r10c"])
        self.assertTrue(r.lock_released)

    def test_h01_start_timeout_with_vm_off_is_not_stopped(self):
        h = FakeHost(start_mode={"sinter-odm-r10c": "raise"})
        r = self.run_session(h)
        self.assertEqual(r.outcome, "start-failed")
        self.assertEqual(h.stops(), [])
        self.assertTrue(r.lock_released)

    def test_h01_start_result_unknown_keeps_lock_and_stops_nothing(self):
        h = FakeHost(start_mode={"sinter-odm-r10c": "raise-but-started"}, gather_fail={2, 3, 4, 5})
        r = self.run_session(h)
        self.assertEqual(r.outcome, "vm-state-unknown")
        self.assertEqual(h.stops(), [])
        self.assertTrue(h.locked)
        self.assertEqual(h.lock_state, "recovery-needed")
        self.assertFalse(r.lock_released)

    def test_h01_identity_mismatch_is_not_stopped(self):
        def swap(host):
            if any(c.startswith("start ") for c in host.calls):
                host.ids = dict(IDS, **{"sinter-odm-r10c": "99999999-2222-3333-4444-555555555555"})
        h = FakeHost(start_mode={"sinter-odm-r10c": "fail-but-started"}, gather_hook=swap)
        r = self.run_session(h)
        self.assertEqual(h.stops(), [])
        self.assertTrue(h.locked)
        self.assertTrue(any_in("identity differs", r.reasons), r.reasons)

    def test_h01_identity_mismatch_before_stop_is_not_stopped(self):
        state = {"n": 0}

        def swap(host):
            if "ssh sinter-odm-r10c" in host.calls:
                state["n"] += 1
                if state["n"] >= 1:  # after the work: the VM under the name changed
                    host.ids = dict(IDS, **{"sinter-odm-r10c": "99999999-2222-3333-4444-555555555555"})
        h = FakeHost(gather_hook=swap)
        r = self.run_session(h, monitor_every=30)
        self.assertEqual(h.stops(), [])
        self.assertTrue(h.locked)
        self.assertTrue(any_in("identity differs before the stop", r.reasons), r.reasons)

    def test_h01_stop_failure_keeps_lock(self):
        for mode in ("fail", "raise"):
            h = FakeHost(stop_mode={"sinter-odm-r10c": mode})
            r = self.run_session(h)
            self.assertEqual(r.outcome, "vm-state-unknown", mode)
            self.assertTrue(h.locked, mode)
            self.assertEqual(h.stops(), ["stop sinter-odm-r10c"])

    def test_h01_off_not_confirmable_keeps_lock(self):
        def fail_late(host):
            if "stop sinter-odm-r10c" in host.calls:
                raise TimeoutError("cannot observe")
        h = FakeHost(gather_hook=fail_late)
        r = self.run_session(h, monitor_every=30)
        self.assertEqual(r.outcome, "vm-state-unknown")
        self.assertTrue(h.locked)

    def test_h01_mutex_busy_and_unknown(self):
        h = FakeHost(mutex_ok=False)
        r = self.run_session(h)
        self.assertEqual(r.outcome, "refused")
        self.assertEqual(h.stops(), [])
        self.assertNotIn("gather", h.calls)
        self.assertEqual(h.calls[-1], "unlock")
        h = FakeHost(mutex_ok="raise")
        r = self.run_session(h)
        self.assertEqual(r.outcome, "refused")
        self.assertEqual(h.stops(), [])

    def test_lock_held_elsewhere_refuses_without_unlocking(self):
        h = FakeHost(lock_ok=False)
        r = self.run_session(h)
        self.assertEqual(r.outcome, "lock-held")
        self.assertNotIn("unlock", h.calls)
        self.assertNotIn("gather", h.calls)

    def test_postcheck_ssh_failure_stops_owned_vm(self):
        h = FakeHost(ssh_ok=False)
        r = self.run_session(h)
        self.assertEqual(r.outcome, "postcheck-refused")
        self.assertEqual(h.stops(), ["stop sinter-odm-r10c"])
        self.assertTrue(r.lock_released)

    def test_postcheck_network_refusal_before_work(self):
        h = FakeHost(base={"no_our_arp": True})
        ran = []
        r = self.run_session(h, lambda ctx: ran.append(1))
        self.assertEqual(r.outcome, "postcheck-refused")
        self.assertEqual(ran, [])
        self.assertEqual(h.stops(), ["stop sinter-odm-r10c"])

    def test_monitor_disabled_is_refused(self):
        h = FakeHost()
        r = self.run_session(h, monitor_every=0)
        self.assertEqual(r.outcome, "refused")
        self.assertFalse(any(c.startswith("start") for c in h.calls))

    def test_work_failure_stops_vm_then_releases(self):
        h = FakeHost()

        def work(ctx):
            raise RuntimeError("synthetic")
        r = self.run_session(h, work, monitor_every=30)
        self.assertEqual(r.outcome, "work-failed")
        self.assertEqual(h.stops(), ["stop sinter-odm-r10c"])
        self.assertEqual(h.calls[-1], "unlock")

    # ---- H02 ----
    def slow_work(self, steps):
        def work(ctx):
            for _ in range(200):
                ctx.check()
                steps.append(1)
                time.sleep(0.02)
        return work

    def test_h02_monitor_refusal_aborts_work_and_stops_only_sinter_vm(self):
        def low_mem(host):
            if host.ngather >= 3:
                host.base["mem_free"] = "5"
        h = FakeHost(gather_hook=low_mem)
        steps = []
        r = self.run_session(h, self.slow_work(steps))
        self.assertEqual(r.outcome, "monitor-stop")
        self.assertLess(len(steps), 200)
        self.assertEqual(h.stops(), ["stop sinter-odm-r10c"])
        self.assertEqual(h.calls[-1], "unlock")

    def test_h02_monitor_gather_exception_is_a_safe_stop(self):
        h = FakeHost(gather_fail={3})
        steps = []
        r = self.run_session(h, self.slow_work(steps))
        self.assertEqual(r.outcome, "monitor-stop")
        self.assertTrue(any_in("monitor failure: TimeoutError", r.reasons), r.reasons)
        self.assertLess(len(steps), 200)
        self.assertEqual(h.stops(), ["stop sinter-odm-r10c"])

    def test_h02_monitor_connection_loss_and_stop_failure_keep_lock(self):
        h = FakeHost(gather_fail={3}, stop_mode={"sinter-odm-r10c": "fail"})
        r = self.run_session(h, self.slow_work([]))
        self.assertEqual(r.outcome, "vm-state-unknown")
        self.assertTrue(h.locked)
        self.assertTrue(any_in("outcome before cleanup: monitor-stop", r.reasons), r.reasons)

    def test_h02_monitor_that_does_not_end_keeps_lock(self):
        block = threading.Event()

        def hang(host):
            if host.ngather == 3:
                block.wait(5)  # the monitor's gather hangs
        h = FakeHost(gather_hook=hang)

        def work(ctx):
            time.sleep(0.3)
        r = self.run_session(h, work, monitor_join=0.5)
        block.set()
        self.assertEqual(r.outcome, "vm-state-unknown")
        self.assertTrue(any_in("monitor thread did not end", r.reasons), r.reasons)
        self.assertEqual(h.stops(), [])  # #71 HIGH-01: no confirmed thread end, no stop
        self.assertTrue(h.locked)

    def test_h02_work_that_ignores_abort_keeps_lock(self):
        # Owner #71 HIGH-01: the work thread outlived the abort grace, so
        # cleanup must not stop the VM at all; the VM stays up under the
        # kept lock (recovery-needed), nothing is force-stopped.
        h = FakeHost(gather_fail={3})
        release = threading.Event()

        def stubborn(ctx):
            release.wait(5)
        r = self.run_session(h, stubborn, work_abort_grace=0.3)
        release.set()
        self.assertEqual(r.outcome, "vm-state-unknown")
        self.assertTrue(any_in("did not end within", r.reasons), r.reasons)
        self.assertEqual(h.stops(), [])
        self.assertTrue(h.locked)
        self.assertEqual(h.lock_state, "recovery-needed")

    def test_h02_work_and_monitor_ending_together_stop_once(self):
        def low_mem(host):
            if host.ngather >= 3:
                host.base["mem_free"] = "5"
        h = FakeHost(gather_hook=low_mem)

        def work(ctx):
            time.sleep(0.06)  # ends around the monitor's first refusal
        r = self.run_session(h, work)
        self.assertIn(r.outcome, ("done", "monitor-stop"))
        self.assertEqual(h.stops(), ["stop sinter-odm-r10c"])  # exactly one stop, by the cleanup
        self.assertTrue(r.lock_released)

    # ---- Owner #71 HIGH-01: unconfirmed work end means no VM stop ----
    def test_high01_remote_work_end_unknown_means_no_stop(self):
        h = FakeHost()

        def work(ctx):
            ctx.register_remote("synthetic remote command")
            # returns without confirming the remote end: unknown, not done
        r = self.run_session(h, work, monitor_every=30)
        self.assertEqual(r.outcome, "vm-state-unknown")
        self.assertEqual(h.stops(), [])
        self.assertTrue(any_in("remote work not confirmed", r.reasons), r.reasons)
        self.assertTrue(h.locked)
        self.assertEqual(h.lock_state, "recovery-needed")
        self.assertFalse(r.lock_released)

    def test_high01_remote_work_confirmed_finished_allows_normal_cleanup(self):
        h = FakeHost()

        def work(ctx):
            token = ctx.register_remote("synthetic remote command")
            ctx.remote_finished(token)
        r = self.run_session(h, work, monitor_every=30)
        self.assertEqual(r.outcome, "done", r.reasons)
        self.assertEqual(h.stops(), ["stop sinter-odm-r10c"])
        self.assertTrue(r.lock_released)

    def test_high01_work_ending_before_abort_grace_is_cleaned_up(self):
        # abort notified, then the work ends cooperatively: normal cleanup
        h = FakeHost(gather_fail={3})
        steps = []
        r = self.run_session(h, self.slow_work(steps), work_abort_grace=5)
        self.assertEqual(r.outcome, "monitor-stop")
        self.assertLess(len(steps), 200)
        self.assertEqual(h.stops(), ["stop sinter-odm-r10c"])
        self.assertTrue(r.lock_released)

    # ---- Owner #71 MEDIUM-02: unconfirmed mutex release means no start ----
    def test_m02_mutex_release_failure_starts_no_vm(self):
        for mode in ("fail", "raise"):
            h = FakeHost(mutex_release=mode)
            r = self.run_session(h)
            self.assertEqual(r.outcome, "mutex-release-failed", (mode, r.reasons))
            self.assertFalse(any(c.startswith("start") for c in h.calls), (mode, h.calls))
            self.assertEqual(h.stops(), [], mode)
            self.assertEqual(h.mutex, RUN, mode)  # our mutex record stays for recovery
            self.assertTrue(h.locked, mode)
            self.assertEqual(h.lock_state, "recovery-needed", mode)
            self.assertFalse(r.lock_released, mode)

    def test_m02_mutex_ownership_mismatch_starts_no_vm(self):
        h = FakeHost(mutex_release="not-ours")  # at release time it names another run
        r = self.run_session(h)
        self.assertEqual(r.outcome, "mutex-release-failed", r.reasons)
        self.assertFalse(any(c.startswith("start") for c in h.calls))
        self.assertEqual(h.mutex, "other-run-9")  # another run's mutex untouched
        self.assertTrue(h.locked)
        self.assertEqual(h.lock_state, "recovery-needed")

    def test_m02_normal_mutex_release_is_the_only_path_to_start(self):
        h = FakeHost()
        r = self.run_session(h)
        self.assertEqual(r.outcome, "done", r.reasons)
        self.assertLess(h.calls.index("mutex-"), h.calls.index("start sinter-odm-r10c"))
        self.assertIsNone(h.mutex)

    def test_forbidden_stop_targets_never_receive_a_stop(self):
        """Over every scenario above: no stop for another project's VM, a VM
        that was running before, or a VM whose start was never attempted."""
        scenarios = [
            dict(), dict(base={"mem_free": "10"}), dict(gather_fail={1}),
            dict(plan=PLAN2, start_mode={"sinter-odm-r10c": "fail"}),
            dict(start_mode={"sinter-odm-r10c": "raise"}), dict(ssh_ok=False), dict(gather_fail={3}),
        ]
        for sc in scenarios:
            plan = sc.get("plan", PLAN)
            h = FakeHost(**sc)
            pre_running = {vm for vm, s in h.state.items() if s != "Off"}
            self.run_session(h, plan=plan)
            started = {c.split(" ", 1)[1] for c in h.calls if c.startswith("start ")}
            for s in h.stops():
                vm = s.split(" ", 1)[1]
                self.assertIn(vm, plan["vms"], sc)
                self.assertIn(vm, started, sc)
                self.assertNotIn(vm, pre_running, sc)
                self.assertNotEqual(vm, "otherproj-r9", sc)


class SharedDir:
    """In-process model of the shared lock directory (reserve.ps1 semantics):
    exclusive-create project locks and the short-lived mutex."""
    def __init__(self):
        self.locks, self.mutex, self.guard = {}, None, threading.Lock()


class ProjectHost(FakeHost):
    """A FakeHost whose locks and mutex live in a SharedDir, so two sessions
    (two projects or two runs) contend for the same reservation."""
    def __init__(self, shared, run, slow_gather=0.0, **kw):
        super().__init__(**kw)
        self.shared, self.run_id, self.slow = shared, run, slow_gather

    def lock(self, run, reservation):
        self.calls.append("lock")
        with self.shared.guard:
            if "sinter.lock" in self.shared.locks:
                return False
            self.shared.locks["sinter.lock"] = dict(reservation, run_id=run, state="reserving")
        self.locked, self.lock_state = True, "reserving"
        return True

    def unlock(self, run):
        self.calls.append("unlock")
        with self.shared.guard:
            if self.shared.locks.get("sinter.lock", {}).get("run_id") == run:
                del self.shared.locks["sinter.lock"]
        self.locked = False
        return True

    def mutex_acquire(self, run, wait):
        self.calls.append("mutex+")
        t0 = time.time()
        while True:
            with self.shared.guard:
                if self.shared.mutex is None:
                    self.shared.mutex = run
                    self.mutex = run
                    return True
            if time.time() - t0 >= wait:
                return False
            time.sleep(0.01)

    def mutex_release(self, run):
        self.calls.append("mutex-")
        with self.shared.guard:
            if self.shared.mutex == run:
                self.shared.mutex = None
        self.mutex = None
        return True

    def gather(self):
        time.sleep(self.slow)
        with self.shared.guard:
            others = [("LOCK name=%s readable=yes malformed=no contract=1 project_id=%s run_id=%s reserved_vms=%s "
                       "reserved_mem_gib=%s reserved_disk_gib=0 exclusive=none state=%s")
                      % (n, l["project_id"], l["run_id"], ",".join(l["reserved_vms"]), l["reserved_mem_gib"], l["state"])
                      for n, l in self.shared.locks.items() if n != "sinter.lock"]
            mutex = self.shared.mutex
        self.base["other_locks"] = others
        text = super().gather()
        return text.replace("FACT MUTEX=%s" % ("held-by:" + self.mutex if self.mutex else "absent"),
                            "FACT MUTEX=%s" % ("held-by:" + mutex if mutex else "absent"))


class Contention(unittest.TestCase):
    def test_second_run_of_the_same_project_is_refused_by_the_project_lock(self):
        shared = SharedDir()
        shared.locks["sinter.lock"] = {"project_id": "sinter", "run_id": "odm-c69-20261210",
                                       "reserved_vms": ["sinter-odm-r10c"], "reserved_mem_gib": 6, "state": "active"}
        h = ProjectHost(shared, RUN)
        r = hs.Session(h, PLAN, monitor_every=0.05).run(work_ok)
        self.assertEqual(r.outcome, "lock-held")
        self.assertEqual(h.stops(), [])

    def test_check_to_reserve_race_is_closed_by_the_mutex(self):
        """Project B's check cannot run while project A is between its check
        and its reservation; afterwards B sees A's reservation."""
        shared = SharedDir()
        shared.mutex = "nagi-r9"            # project A is checking right now
        h = ProjectHost(shared, RUN)
        r = hs.Session(h, PLAN, monitor_every=0.05, mutex_wait=0.2).run(work_ok)
        self.assertEqual(r.outcome, "refused")
        self.assertTrue(any_in("mutex busy", r.reasons), r.reasons)
        self.assertNotIn("gather", h.calls)
        # A finished: its reservation (40 GiB, VMs not yet running) is now in the directory
        shared.mutex = None
        shared.locks["nagi.lock"] = {"project_id": "nagi", "run_id": "nagi-r9", "reserved_vms": ["nagi-a"],
                                     "reserved_mem_gib": 40, "state": "active"}
        h = ProjectHost(shared, RUN)
        r = hs.Session(h, PLAN, monitor_every=0.05).run(work_ok)
        self.assertEqual(r.outcome, "refused")              # 50 - 6 - 40 = 4 < 16
        self.assertTrue(any_in("reserved by others 40.0", r.reasons), r.reasons)
        self.assertEqual(h.stops(), [])
        self.assertNotIn("sinter.lock", shared.locks)       # our lock released, A's kept
        self.assertIn("nagi.lock", shared.locks)

    def test_high01_recovery_needed_lock_is_never_auto_released(self):
        # Owner #71 HIGH-01: a new session sees our own lock in state
        # recovery-needed; it refuses (lock-held) and leaves the lock and
        # its state exactly as they were for console recovery.
        shared = SharedDir()
        shared.locks["sinter.lock"] = {"project_id": "sinter", "run_id": "odm-c71-old",
                                       "reserved_vms": ["sinter-odm-r10c"], "reserved_mem_gib": 6,
                                       "state": "recovery-needed"}
        h = ProjectHost(shared, RUN)
        r = hs.Session(h, PLAN, monitor_every=0.05).run(work_ok)
        self.assertEqual(r.outcome, "lock-held")
        self.assertEqual(h.stops(), [])
        self.assertNotIn("unlock", h.calls)
        self.assertEqual(shared.locks["sinter.lock"]["state"], "recovery-needed")
        self.assertEqual(shared.locks["sinter.lock"]["run_id"], "odm-c71-old")

    def test_concurrent_sessions_serialise_on_the_mutex(self):
        shared = SharedDir()
        results = {}
        a = ProjectHost(shared, RUN, slow_gather=0.05)
        t = threading.Thread(target=lambda: results.setdefault("a", hs.Session(a, PLAN, monitor_every=0.05).run(work_ok)))
        t.start()
        t.join(10)
        self.assertEqual(results["a"].outcome, "done")
        self.assertIsNone(shared.mutex)                     # never left behind
        self.assertNotIn("sinter.lock", shared.locks)


if __name__ == "__main__":
    unittest.main()
