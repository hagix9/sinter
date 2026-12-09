#!/usr/bin/env python3
"""Lock, precheck, start, monitor, stop and release for one Sinter run on
the shared Hyper-V host (Owner #69 sections 2.3-2.5).

Order (the check-to-reserve race inside Sinter is closed by taking the
Sinter project lock FIRST; the lock file carries the reservation: run id,
VMs and memory):
  1. take the Sinter project lock (exclusive create); held elsewhere -> stop
     here, nothing released (it is not ours)
  2. gather facts, hostshare_policy start; refused -> release the lock
  3. start the planned Sinter VMs
  4. monitor check with the VMs running; during the work, every
     monitor_every seconds again (a refusal stops the Sinter VMs only)
  5. always: stop the planned Sinter VMs, confirm each is Off, and only then
     release the lock; a VM whose state cannot be confirmed Off keeps the
     lock (state "vm-state-unknown": recover on the console, then release)

Another project's start between our check and our start cannot be prevented
by Sinter alone (there is no shared reservation convention on the host):
the monitor check right after the start and during the run is the
mitigation; a shared reservation file is a proposal for the Owner.

The host side is an object with lock(run), unlock(run), gather(),
start(vm), stop(vm) and is_off(vm) (the kit wraps the PowerShell scripts;
tests use a fake). Never stops or touches a VM that is not in the plan.
"""
import threading
import time

import hostshare_policy as hp


class Result:
    def __init__(self, outcome, reasons=None, log=None):
        self.outcome, self.reasons, self.log = outcome, list(reasons or []), list(log or [])


class Session:
    def __init__(self, host, plan, monitor_every=300):
        self.host, self.plan, self.monitor_every = host, plan, monitor_every
        self.log, self.reasons = [], []
        self.monitor_stop = threading.Event()
        self.monitor_refused = False

    def note(self, s):
        self.log.append("%s %s" % (time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), s))

    def check(self, mode):
        why = hp.decide(self.host.gather(), self.plan, mode)
        self.note("hostshare %s: %s" % (mode, "allowed" if not why else "refused: " + "; ".join(why)))
        return why

    def stop_all(self):
        for vm in self.plan["vms"]:
            self.host.stop(vm)

    def monitor_loop(self):
        while not self.monitor_stop.wait(self.monitor_every):
            why = self.check("monitor")
            if why:
                self.reasons += why
                self.monitor_refused = True
                self.stop_all()
                return

    def body(self, work):
        """Steps 2-4; returns the outcome. Cleanup is run() 's job."""
        why = self.check("start")
        if why:
            self.reasons += why
            return "refused"
        for vm in self.plan["vms"]:
            if not self.host.start(vm):
                self.reasons.append("start of %s failed" % vm)
                return "start-failed"
        why = self.check("monitor")
        if why:
            self.reasons += why
            return "monitor-stop"
        t = None
        if self.monitor_every > 0:
            t = threading.Thread(target=self.monitor_loop, daemon=True)
            t.start()
        outcome = "done"
        try:
            work()
        except Exception as e:  # the work's own failure; cleanup follows
            self.reasons.append("work failed: %s" % e.__class__.__name__)
            outcome = "work-failed"
        finally:
            self.monitor_stop.set()
            if t:
                t.join(timeout=max(5, self.monitor_every))
        return "monitor-stop" if self.monitor_refused else outcome

    def run(self, work):
        run_id = self.plan["lock_run_id"]
        if not self.host.lock(run_id):
            self.note("Sinter lock held elsewhere: nothing started, nothing released")
            return Result("lock-held", ["Sinter project lock held"], self.log)
        outcome = "harness-error"
        try:
            outcome = self.body(work)
        finally:
            off = True
            if outcome != "refused":  # refused: nothing was started
                self.stop_all()
                off = all(self.host.is_off(vm) for vm in self.plan["vms"])
            if off:
                self.host.unlock(run_id)
                self.note("Sinter VMs Off; Sinter lock released")
            else:
                outcome = "vm-state-unknown"
                self.reasons.append("Sinter VM not confirmed Off; lock kept")
                self.note("a Sinter VM is not confirmed Off: the lock is KEPT (console recovery, then release)")
        return Result(outcome, self.reasons, self.log)
