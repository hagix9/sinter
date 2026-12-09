#!/usr/bin/env python3
"""Lock, reserve, precheck, start, monitor, stop and release for one Sinter
run on the shared Hyper-V host (Owner #69 section 2; corrected by Owner #70
C69-AUDIT-H01 / H02 and the shared reservation contract of section 5).

Order:
  1. take the Sinter project lock (exclusive create, contract fields,
     state=reserving); held elsewhere -> stop, nothing released
  2. take the short-lived shared reservation mutex (bounded wait); busy ->
     release our lock, nothing started
  3. gather facts, record the identity (VM id) and state of every planned VM,
     hostshare_policy start; refused or undeterminable -> release the mutex
     and our lock, NO stop operation of any kind (nothing was started)
  4. mark the reservation active in our lock, release the mutex (the mutex is
     never held during the run)
  5. start the planned VMs one by one (the host verifies the VM id); a start
     that times out or raises is "unknown", never "not started"
  6. post-start recheck (policy monitor: resources, MAC, IPv4 uniqueness) and
     the strict host key SSH probe of every started VM; only then the work
  7. the work runs in its own thread with a context (ctx.abort, ctx.check());
     the monitor thread re-checks every monitor_every seconds. A refusal, an
     exception, a gather failure or a timeout of the monitor is a safe-stop
     condition: ctx.abort is set, no new step may start, the work must end
     within work_abort_grace; the monitor never stops a VM itself
  8. cleanup has one owner (the main thread): stop only the VMs this session
     owns (started by it, identity verified), confirm each Off by a fresh
     gather with the same VM id; release the lock only when every owned VM is
     confirmed Off, no start result is unresolved, and both the monitor and
     the work threads have ended. Otherwise the lock (and the reservation) is
     KEPT with state recovery-needed and the reasons are reported.
     If the work thread, the monitor thread, or any remote/subprocess work
     the work registered (ctx.register_remote) has NOT confirmed its end,
     cleanup does not stop any VM at all (Owner #71 HIGH-01): the owned VMs
     stay up, the lock and the reservation are KEPT in state
     recovery-needed, and nothing is force-stopped or force-unlocked. The
     end of the local work thread alone is never proof that registered
     remote work ended.

Never stops a VM that is not in the plan, a VM that was not Off before the
start, a VM whose start was never attempted, a VM whose identity differs, or
a VM whose ownership cannot be established. No wait is unbounded.

The reservation mutex must be RELEASED before any VM is started. If the
release fails, raises, or its ownership cannot be confirmed, no VM is
started, the lock is KEPT in state recovery-needed, and the outcome is
mutex-release-failed (Owner #71 MEDIUM-02). A new session never clears a
recovery-needed lock by itself (Owner #71 HIGH-01).

The host object provides lock(run_id, reservation), update_lock(run_id,
state), unlock(run_id), mutex_acquire(run_id, wait_s), mutex_release(run_id),
gather(), start(vm, vm_id), stop(vm, vm_id), ssh_ok(vm). The kit wraps the
PowerShell scripts; the tests use a fake.
"""
import threading
import time

import hostshare_policy as hp


class Aborted(Exception):
    pass


class Result:
    def __init__(self, outcome, reasons=None, log=None, owned=None, stops=None, lock_released=False):
        self.outcome, self.reasons, self.log = outcome, list(reasons or []), list(log or [])
        self.owned, self.stops, self.lock_released = sorted(owned or []), list(stops or []), lock_released


class Context:
    """Handed to the work: check() before every new step or change.

    Remote or subprocess work the work launches must be registered with
    register_remote(label) before it starts and marked finished with
    remote_finished(token) only after its end is confirmed (the process
    was waited for, the remote command's completion was observed). The
    local work thread ending is not proof that registered remote work
    ended: cleanup refuses every VM stop while any token is pending
    (Owner #71 HIGH-01).
    """
    def __init__(self):
        self.abort = threading.Event()
        self._remote = {}
        self._remote_lock = threading.Lock()
        self._remote_seq = 0

    def check(self):
        if self.abort.is_set():
            raise Aborted("safe stop requested by the monitor")

    def register_remote(self, label):
        with self._remote_lock:
            self._remote_seq += 1
            token = self._remote_seq
            self._remote[token] = str(label)
            return token

    def remote_finished(self, token):
        with self._remote_lock:
            if token not in self._remote:
                raise ValueError("unknown remote-work token")
            del self._remote[token]

    def pending_remote(self):
        with self._remote_lock:
            return sorted(self._remote.values())


class Session:
    def __init__(self, host, plan, monitor_every=120, mutex_wait=120, work_abort_grace=600, monitor_join=600):
        self.host, self.plan = host, plan
        self.monitor_every, self.mutex_wait = monitor_every, mutex_wait
        self.work_abort_grace, self.monitor_join = work_abort_grace, monitor_join
        self.log, self.reasons, self.notes = [], [], []
        self.ctx = Context()
        self.monitor_stop = threading.Event()
        self.lock_reason = threading.Lock()
        self.pre = {}            # vm -> (id, state) before any start
        self.attempted = []      # start was called
        self.owned = set()       # started by this session, identity verified
        self.unresolved = set()  # start result unknown and state not determinable
        self.stops = []
        self.mutex_release_failed = False  # release result unknown/failed: never start (MEDIUM-02)

    def note(self, s):
        self.log.append("%s %s" % (time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), s))

    def add_reason(self, r):
        with self.lock_reason:
            self.reasons.append(r)

    def check(self, mode):
        why, notes = hp.decide_full(self.host.gather(), self.plan, mode)
        for n in notes:
            if n not in self.notes:
                self.notes.append(n)
                self.note("hostshare note: " + n)
        self.note("hostshare %s: %s" % (mode, "allowed" if not why else "refused: " + "; ".join(why)))
        return why

    def fresh_ids(self):
        """name -> (id, state), or None when the state cannot be determined."""
        try:
            return hp.vm_ids(self.host.gather())
        except Exception as e:  # gather failure, timeout, unreadable facts
            self.note("state gather failed: %s" % e.__class__.__name__)
            return None

    # ---- step 7: the monitor (never stops anything) ----
    def monitor_loop(self):
        while not self.monitor_stop.wait(self.monitor_every):
            try:
                why = self.check("monitor")
            except Exception as e:
                why = ["monitor failure: %s" % e.__class__.__name__]
                self.note("hostshare monitor failed: %s" % e.__class__.__name__)
            if why:
                for w in why:
                    self.add_reason(w)
                self.ctx.abort.set()
                return

    # ---- steps 5-6 ----
    def start_all(self):
        for vm in self.plan["vms"]:
            self.ctx.check()
            vid = self.pre[vm][0]
            self.attempted.append(vm)
            try:
                ok = self.host.start(vm, vid)
            except Exception as e:
                self.note("start of %s raised %s: result unknown" % (vm, e.__class__.__name__))
                ok = None
            if ok is True:
                self.owned.add(vm)
                continue
            # False or unknown: find out what actually happened
            ids = self.fresh_ids()
            if ids is None or vm not in ids:
                self.unresolved.add(vm)
                self.add_reason("start of %s: result and state unknown" % vm)
            elif ids[vm][0] != vid:
                self.unresolved.add(vm)
                self.add_reason("start of %s: VM identity differs after the start" % vm)
            elif ids[vm][1] == "Off":
                self.add_reason("start of %s failed (VM still Off)" % vm)
            else:
                self.owned.add(vm)  # it did start: ours (Off before, under our lock)
                self.add_reason("start of %s reported failure but the VM is %s" % (vm, ids[vm][1]))
            return False
        return True

    def body(self, work):
        """Steps 2-7; returns the outcome. Cleanup is run()'s job."""
        run_id = self.plan["lock_run_id"]
        try:
            got = self.host.mutex_acquire(run_id, self.mutex_wait)
        except Exception as e:
            self.add_reason("reservation mutex state unknown: %s" % e.__class__.__name__)
            self.release_mutex(run_id)
            return "refused"
        if not got:
            self.add_reason("reservation mutex busy (bounded wait %ss)" % self.mutex_wait)
            return "refused"
        try:
            try:
                facts = self.host.gather()
                self.pre = {vm: v for vm, v in hp.vm_ids(facts).items() if vm in self.plan["vms"]}
                why, notes = hp.decide_full(facts, self.plan, "start")
            except Exception as e:
                self.add_reason("precheck failed: %s" % e.__class__.__name__)
                return "precheck-failed"
            for n in notes:
                if n not in self.notes:  # reported once, at the first decision that sees it (#70 run c70)
                    self.notes.append(n)
                    self.note("hostshare note: " + n)
            self.note("hostshare start: %s" % ("allowed" if not why else "refused: " + "; ".join(why)))
            if why:
                for w in why:
                    self.add_reason(w)
                return "refused"
            if self.monitor_every <= 0:
                self.add_reason("monitor disabled: refused (the running monitor is a safety condition)")
                return "refused"
            try:
                if not self.host.update_lock(run_id, "active"):
                    self.add_reason("reservation could not be marked active")
                    return "precheck-failed"
            except Exception as e:
                self.add_reason("reservation update failed: %s" % e.__class__.__name__)
                return "precheck-failed"
        finally:
            self.release_mutex(run_id)
        if self.mutex_release_failed:
            # Owner #71 MEDIUM-02: the reservation state is not settled, so
            # no VM may be started. run() keeps the lock (recovery-needed).
            self.add_reason("reservation mutex release not confirmed before the start: no VM started")
            return "mutex-release-failed"
        if not self.start_all():
            return "start-failed"
        try:
            why = self.check("monitor")
        except Exception as e:
            why = ["post-start recheck failed: %s" % e.__class__.__name__]
        if not why:
            for vm in self.plan["vms"]:
                try:
                    if not self.host.ssh_ok(vm):
                        why.append("strict host key SSH probe of %s failed" % vm)
                except Exception as e:
                    why.append("strict host key SSH probe of %s raised %s" % (vm, e.__class__.__name__))
        if why:
            for w in why:
                self.add_reason(w)
            return "postcheck-refused"
        return self.run_work(work)

    def release_mutex(self, run_id):
        """Release the reservation mutex; return True only when the host
        confirms the release. Any other result (False, not-ours, exception)
        sets mutex_release_failed, which blocks every VM start and keeps
        the lock in recovery-needed (Owner #71 MEDIUM-02)."""
        try:
            ok = bool(self.host.mutex_release(run_id))
        except Exception as e:
            self.mutex_release_failed = True
            self.add_reason("reservation mutex release failed: %s" % e.__class__.__name__)
            return False
        if not ok:
            self.mutex_release_failed = True
            self.add_reason("reservation mutex not released (recovery: remove only if it names this run)")
        return ok

    def run_work(self, work):
        result = {}

        def target():
            try:
                work(self.ctx)
                result["outcome"] = "done"
            except Aborted:
                result["outcome"] = "aborted"
            except Exception as e:  # the work's own failure; cleanup follows
                result["outcome"] = "work-failed"
                self.add_reason("work failed: %s" % e.__class__.__name__)

        self.work_thread = threading.Thread(target=target, daemon=True)
        self.monitor_thread = threading.Thread(target=self.monitor_loop, daemon=True)
        self.monitor_thread.start()
        self.work_thread.start()
        while self.work_thread.is_alive() and not self.ctx.abort.is_set():
            self.work_thread.join(timeout=0.5)
        if self.ctx.abort.is_set():
            self.work_thread.join(timeout=self.work_abort_grace)
            if self.work_thread.is_alive():
                self.add_reason("work did not end within %ss after the safe-stop request" % self.work_abort_grace)
                self.note("work thread still running after the grace period")
            return "monitor-stop"
        return result.get("outcome", "work-failed")

    # ---- step 8: the only place that stops VMs ----
    def cleanup(self):
        self.ctx.abort.set()
        self.monitor_stop.set()
        threads_ok = True
        mt = getattr(self, "monitor_thread", None)
        if mt is not None:
            mt.join(timeout=self.monitor_join)
            if mt.is_alive():
                threads_ok = False
                self.add_reason("monitor thread did not end (bounded join %ss): owned VMs are NOT stopped" % self.monitor_join)
        wt = getattr(self, "work_thread", None)
        if wt is not None and wt.is_alive():
            threads_ok = False
            self.add_reason("work thread did not end: owned VMs are NOT stopped")
        pending = self.ctx.pending_remote()
        if pending:
            # The local thread ending does not prove registered remote or
            # subprocess work ended (Owner #71 HIGH-01).
            threads_ok = False
            self.add_reason("end of registered remote work not confirmed (%s): owned VMs are NOT stopped"
                            % ", ".join(pending))
        if not threads_ok:
            # No stop of any kind: a stop could cut a change, a restore or
            # evidence collection short. The owned VMs stay up, and run()
            # keeps the lock and reservation in state recovery-needed.
            # Nothing is force-stopped or force-unlocked here.
            self.note("work/monitor/remote end not confirmed: no VM stop; lock and reservation KEPT (recovery-needed)")
            return False
        all_off = True
        for vm in [v for v in self.plan["vms"] if v in self.owned]:
            vid = self.pre[vm][0]
            ids = self.fresh_ids()
            if ids is not None and (vm not in ids or ids[vm][0] != vid):
                all_off = False
                self.add_reason("%s: identity differs before the stop: not stopped" % vm)
                continue
            if ids is not None and ids[vm][1] == "Off":
                continue
            try:
                self.stops.append(vm)
                ok = self.host.stop(vm, vid)
            except Exception as e:
                ok = False
                self.add_reason("stop of %s raised %s" % (vm, e.__class__.__name__))
            ids = self.fresh_ids()
            if not ok or ids is None or vm not in ids or ids[vm] != (vid, "Off"):
                all_off = False
                self.add_reason("%s not confirmed Off" % vm)
        return all_off and threads_ok and not self.unresolved

    def run(self, work):
        run_id = self.plan["lock_run_id"]
        reservation = {
            "project_id": self.plan.get("project_id", "sinter"),
            "reserved_vms": list(self.plan["vms"]),
            "reserved_mem_gib": self.plan.get("reserve_mem_gib"),
            "reserved_disk_gib": self.plan.get("reserve_disk_gib", self.plan.get("need_free_gib", 0)),
            "exclusive": "none",
        }
        try:
            got = self.host.lock(run_id, reservation)
        except Exception as e:
            self.note("lock attempt raised %s: lock state unknown, nothing started" % e.__class__.__name__)
            return Result("lock-unknown", ["Sinter lock state unknown"], self.log)
        if not got:
            self.note("Sinter lock held elsewhere: nothing started, nothing released")
            return Result("lock-held", ["Sinter project lock held"], self.log)
        outcome = "harness-error"
        try:
            outcome = self.body(work)
        except Exception as e:
            self.add_reason("session error: %s" % e.__class__.__name__)
            outcome = "harness-error"
        finally:
            clean = self.cleanup()
            released = False
            if clean and not self.mutex_release_failed:
                try:
                    released = bool(self.host.unlock(run_id))
                except Exception as e:
                    self.add_reason("unlock raised %s" % e.__class__.__name__)
                if released:
                    self.note("owned Sinter VMs Off (%s); Sinter lock released" % (",".join(sorted(self.owned)) or "none"))
                else:
                    self.add_reason("Sinter lock not released")
            if not released:
                try:
                    self.host.update_lock(run_id, "recovery-needed")
                except Exception:
                    pass
                self.add_reason("outcome before cleanup: %s" % outcome)
                if self.mutex_release_failed:
                    # The reservation state is unsettled; keep our own
                    # reservation for recovery and touch nothing else.
                    outcome = "mutex-release-failed"
                elif clean:
                    outcome = "lock-release-failed"
                else:
                    outcome = "vm-state-unknown"
                self.note("lock and reservation KEPT (state recovery-needed): console recovery, then release")
        return Result(outcome, self.reasons, self.log, self.owned, self.stops, released)
