#!/usr/bin/env python3
"""Tests of hostshare_policy.py and hostshare_session.py (Owner #69 section
2.6). Synthetic facts only; no host is contacted."""
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import hostshare_policy as hp  # noqa: E402
import hostshare_session as hs  # noqa: E402

RUN = "odm-c69-20261210"
PLAN = {"run_id": RUN, "lock_run_id": RUN, "vms": ["sinter-odm-r10c"], "need_free_gib": 40, "vm_root": "D:\\lab\\sinter\\vms\\"}


def facts(**o):
    """A complete facts text; keyword overrides change single parts."""
    other_state = o.get("other_state", "Running")
    lines = [
        "FACT E_IDENTITY=%s" % o.get("e_identity", "ok"),
        "FACT E_FREE_GIB=%s" % o.get("e_free", "1600"),
        "FACT HOST_MEM_FREE_GIB=%s HOST_MEM_TOTAL_GIB=63.9" % o.get("mem_free", "50"),
        "VM name=otherproj-r9 state=%s dyn=%s startupGiB=4 maxGiB=%s assignedGiB=4 cpu=5 path=D:\\lab\\other\\vms\\otherproj-r9 com=none"
        % (other_state, o.get("other_dyn", "False"), o.get("other_max", "1024")),
        "VM name=sinter-odm-r10c state=%s dyn=False startupGiB=6 maxGiB=1024 assignedGiB=0 cpu=0 path=%s com=%s"
        % (o.get("our_state", "Off"), o.get("our_path", "D:\\lab\\sinter\\vms\\sinter-odm-r10c"), o.get("our_com", "pipe")),
        "NIC vm=otherproj-r9 mac=%s ip=%s" % (o.get("other_mac", "00155D009108"), o.get("other_ip", "192.0.2.10")),
        "NIC vm=sinter-odm-r10c mac=00155D00910E ip=%s" % o.get("our_ip", ""),
        "FACT SINTER_LOCK=%s" % o.get("lock", "held-by:" + RUN),
        "LOCK name=sinter.lock exclusive= readable=yes",
    ]
    if "other_lock" in o:
        lines.append(o["other_lock"])
    for i in range(o.get("samples", 5)):
        lines.append("SAMPLE i=%d vmcpu=%s cpu_ms=%s io_ms=%s" % (
            i, o.get("vmcpu", "10"), o.get("cpu_ms", "40"), o.get("io_ms", "100")))
    if o.get("gather", "complete") is not None:
        lines.append("FACT GATHER=%s" % o.get("gather", "complete"))
    drop = o.get("drop")
    return "\n".join(l for l in lines if not (drop and l.startswith(drop))) + "\n"


class Policy(unittest.TestCase):
    def refused(self, text, plan=PLAN, mode="start"):
        return hp.decide(text, plan, mode)

    def test_other_project_running_enough_resources_is_allowed(self):
        self.assertEqual(self.refused(facts()), [])

    def test_memory_short_is_refused(self):
        w = self.refused(facts(mem_free="21"))  # 21 - 6 = 15 < 16
        self.assertTrue(any(x.startswith("memory:") for x in w), w)

    def test_dynamic_memory_headroom_counts(self):
        w = self.refused(facts(mem_free="40", other_dyn="True", other_max="24"))  # 40 - 6 - 20 = 14
        self.assertTrue(any("other dynamic headroom 20.0" in x for x in w), w)

    def test_sustained_cpu_is_refused(self):
        self.assertTrue(any(x.startswith("CPU: running VMs") for x in self.refused(facts(vmcpu="90"))))
        self.assertTrue(any(x.startswith("CPU: compute probe") for x in self.refused(facts(cpu_ms="500"))))

    def test_one_quiet_sample_does_not_pass_sustained_load(self):
        t = facts(io_ms="3000").replace("SAMPLE i=0 vmcpu=10 cpu_ms=40 io_ms=3000", "SAMPLE i=0 vmcpu=10 cpu_ms=40 io_ms=50")
        self.assertTrue(any(x.startswith("I/O:") for x in self.refused(t)))

    def test_disk_short_is_refused(self):
        self.assertTrue(any(x.startswith("E: free") for x in self.refused(facts(e_free="50"))))
        self.assertTrue(any(x.startswith("E: identity") for x in self.refused(facts(e_identity="differs"))))

    def test_name_and_network_conflicts_are_refused(self):
        bad = dict(PLAN, vms=["otherproj-r9"])
        self.assertTrue(any("not a Sinter VM name" in x for x in self.refused(facts(), bad)))
        self.assertTrue(any("outside the Sinter VM root" in x for x in self.refused(facts(our_path="D:\\lab\\other\\vms\\x"))))
        self.assertTrue(any("MAC address shared" in x for x in self.refused(facts(other_mac="00155D00910E"))))
        w = self.refused(facts(our_state="Running", our_ip="192.0.2.10"), mode="monitor")
        self.assertTrue(any("IP of a planned VM" in x for x in w), w)

    def test_double_run_is_refused(self):
        self.assertTrue(any("not Off before the start" in x for x in self.refused(facts(our_state="Running"))))
        self.assertTrue(any("lock is not held by this run" in x
                            for x in self.refused(facts(lock="held-by:odm-c68-20261209"))))

    def test_reservation_conflict_is_refused(self):
        self.assertTrue(any("lock is not held by this run" in x for x in self.refused(facts(lock="absent"))))

    def test_other_project_exclusivity_is_refused(self):
        w = self.refused(facts(other_lock="LOCK name=otherproj.lock exclusive=host readable=yes"))
        self.assertTrue(any("host exclusivity" in x for x in w), w)
        w = self.refused(facts(other_lock="LOCK name=host-maint.lock exclusive= readable=yes"))
        self.assertTrue(any("host exclusivity" in x for x in w), w)
        w = self.refused(facts(other_lock="LOCK name=x.lock exclusive= readable=no"))
        self.assertTrue(any("could not be read" in x for x in w), w)
        self.assertEqual(self.refused(facts(other_lock="LOCK name=otherproj.lock exclusive= readable=yes")), [])

    def test_state_failures_are_refused(self):
        for t in (facts(gather="failed"), facts(gather=None), facts(drop="FACT HOST_MEM_FREE_GIB"),
                  facts(samples=2), facts(mem_free="abc"), facts(io_ms="-1"), "",
                  facts() + "VM name=sinter-odm-r10c state=Off\n", facts(drop="VM name=sinter-odm-r10c")):
            w = self.refused(t)
            self.assertTrue(w, t)
        self.assertTrue(self.refused(facts(), dict(PLAN, lock_run_id="x"))[0].startswith("state could not"))
        self.assertTrue(self.refused(facts(), dict(PLAN, vm_root=""))[0].startswith("state could not"))
        self.assertTrue(any("no COM port" in x for x in self.refused(facts(our_com="none"))))

    def test_monitor_mode(self):
        self.assertEqual(self.refused(facts(our_state="Running", mem_free="20"), mode="monitor"), [])
        self.assertTrue(self.refused(facts(our_state="Running", mem_free="15"), mode="monitor"))
        self.assertTrue(any("not Running during the monitor" in x for x in self.refused(facts(), mode="monitor")))

    def test_cli_exit_codes(self):
        d = tempfile.mkdtemp(prefix="hsp-", dir="/tmp")
        self.addCleanup(lambda: __import__("shutil").rmtree(d, True))
        p = os.path.join(d, "plan.json")
        with open(p, "w") as fh:
            json.dump(PLAN, fh)
        import io
        import contextlib
        for text, want in ((facts(), 0), (facts(mem_free="10"), 2)):
            sys.stdin = io.StringIO(text)
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(hp.main(["start", "--plan", p]), want)
        sys.stdin = sys.__stdin__
        self.assertEqual(hp.main(["bad"]), 3)


class FakeHost:
    """Records the session's calls; answers scripted."""
    def __init__(self, lock_ok=True, facts_text=None, start_ok=True, stop_ok=True, monitor=None, off_after_stop=True):
        self.calls, self.lock_ok, self.start_ok, self.stop_ok = [], lock_ok, start_ok, stop_ok
        self.facts_text = facts_text or facts()
        self.monitor = list(monitor or [])
        self.off_after_stop = off_after_stop
        self.locked = False

    def lock(self, run):
        self.calls.append("lock")
        if self.lock_ok:
            self.locked = True
        return self.lock_ok

    def unlock(self, run):
        self.calls.append("unlock")
        self.locked = False
        return True

    def gather(self):
        self.calls.append("gather")
        if self.monitor and any(c.startswith("start ") for c in self.calls):
            return self.monitor.pop(0)
        return self.facts_text

    def start(self, vm):
        self.calls.append("start " + vm)
        return self.start_ok

    def stop(self, vm):
        self.calls.append("stop " + vm)
        return self.stop_ok

    def is_off(self, vm):
        self.calls.append("is_off " + vm)
        return self.off_after_stop


class Session(unittest.TestCase):
    def run_session(self, host, work=lambda: 0):
        return hs.Session(host, PLAN, monitor_every=0).run(work)

    def test_normal_end_releases_lock_after_vm_off(self):
        h = FakeHost(monitor=[facts(our_state="Running")])
        r = self.run_session(h)
        self.assertEqual(r.outcome, "done")
        self.assertEqual(h.calls[-1], "unlock")
        self.assertLess(h.calls.index("is_off sinter-odm-r10c"), h.calls.index("unlock"))
        self.assertFalse(h.locked)

    def test_refused_precheck_releases_lock_and_starts_nothing(self):
        h = FakeHost(facts_text=facts(mem_free="10"))
        r = self.run_session(h)
        self.assertEqual(r.outcome, "refused")
        self.assertFalse(any(c.startswith("start") for c in h.calls))
        self.assertEqual(h.calls[-1], "unlock")

    def test_lock_held_elsewhere_refuses_without_unlocking(self):
        h = FakeHost(lock_ok=False)
        r = self.run_session(h)
        self.assertEqual(r.outcome, "lock-held")
        self.assertNotIn("unlock", h.calls)
        self.assertNotIn("gather", h.calls)

    def test_work_failure_stops_vm_then_releases(self):
        h = FakeHost(monitor=[facts(our_state="Running")])
        def work():
            raise RuntimeError("synthetic")
        r = self.run_session(h, work)
        self.assertEqual(r.outcome, "work-failed")
        self.assertIn("stop sinter-odm-r10c", h.calls)
        self.assertEqual(h.calls[-1], "unlock")

    def test_monitor_refusal_stops_only_sinter_vm(self):
        h = FakeHost(monitor=[facts(our_state="Running", mem_free="5")])
        r = self.run_session(h, lambda: 0)
        self.assertEqual(r.outcome, "monitor-stop")
        self.assertEqual([c for c in h.calls if c.startswith("stop")], ["stop sinter-odm-r10c"])
        self.assertEqual(h.calls[-1], "unlock")

    def test_vm_not_off_after_stop_keeps_lock(self):
        h = FakeHost(monitor=[facts(our_state="Running")], off_after_stop=False)
        r = self.run_session(h)
        self.assertEqual(r.outcome, "vm-state-unknown")
        self.assertNotIn("unlock", h.calls)
        self.assertTrue(h.locked)


if __name__ == "__main__":
    unittest.main()
