# Shared Hyper-V host reservation contract (version 1)

Owner decision OD-C69-WIN-2 (Owner #70, section 5). A common rule for every
project that runs VMs on the shared Windows Hyper-V host, not a Sinter-only
rule. Host-specific values (lock directory, volume identity, VM root, switch
name) live in each project's private values, never in a repository.

## 1. Files in the shared lock directory

| File | Owner | Lifetime | Purpose |
|---|---|---|---|
| `<project>.lock` | one project | the whole run | the project's exclusive lock and its reservation |
| `reserve.mutex` | whoever holds it | seconds (check + reservation only) | closes the race between "check resources" and "record the reservation" |

A project never changes or removes another project's lock or another run's
mutex. A lock or mutex is never removed because it is old: a stale file is
reported to its owner (or the Owner), who recovers it.

## 2. Contract keys of `<project>.lock`

```
hostshare_contract=1
project_id=<lowercase project id>
run_id=<run id>
owner=<short owner description>
reserved_vms=<vm>[,<vm>...]
reserved_mem_gib=<GiB the reserved VMs can take: maximum for dynamic memory>
reserved_disk_gib=<GiB of the shared VM volume the run may still write>
exclusive=none|host
reserved_utc=<ISO 8601 UTC>
state=reserving|active|releasing|recovery-needed
created_utc=<ISO 8601 UTC>
```

Each key appears at most once. A duplicate key or a value outside the
documented form makes the lock *malformed*: a reader refuses to start (it
cannot know the reservation). Other lines are allowed and ignored.

Owner and state check: the `run_id` and `project_id` name the run; the
project's own agent confirms the run is alive (its process, its VMs by
name and VM id). Nobody else infers ownership from age. Ownership of a
lock or the mutex is the pair (`project_id`, `run_id`), each exactly
once (Owner #71 MEDIUM-01): the same `run_id` under another `project_id`
is never ownership, and missing, duplicate or unreadable ownership
fields fail closed (NOT-OURS). No action force-takes or force-removes a
lock or mutex whose ownership is unclear.

## 3. Protocol for a normal (non-exclusive) run

1. Create `<project>.lock` with exclusive create (`state=reserving`). If it
   exists, the project is already running: stop.
2. Create `reserve.mutex` with exclusive create (content: `project_id`,
   `run_id`, `created_utc`). If it exists, retry for a bounded time (default
   120 s), then give up without starting anything.
3. Gather the host facts and decide (memory, disk, CPU, I/O, network,
   other projects' reservations and exclusivity requests).
4. If allowed: set `state=active` in the own lock, then remove the mutex.
   If refused: remove the mutex, then the own lock. Nothing was started.
5. Start the VMs, re-check right after the start, monitor during the run.
6. At the end: stop only the own VMs, confirm them Off, remove the own lock.
   If a VM cannot be confirmed Off, keep the lock with
   `state=recovery-needed`.

The mutex is never held during a run. Normal runs of different projects run
in parallel under their own locks and recorded reservations.

## 4. Memory, disk and exclusivity accounting

- Memory: free host memory − planned VMs (maximum for dynamic memory)
  − headroom (maximum − assigned) of running dynamic-memory VMs − the full
  memory of saved VMs − every other contract lock's reserved memory not yet
  running (reserved_mem_gib − memory of its reserved VMs that run) ≥ 16 GiB.
  A running VM is counted once (its assigned memory is already out of the
  free memory).
- Disk: free space of the shared VM volume − other contract locks'
  `reserved_disk_gib` ≥ the run's need + a margin.
- `exclusive=host` (or a lock file named `host*.lock`) stops every other
  project's start.

## 5. Work that stays host-exclusive (`exclusive=host`)

Host reboot; Hyper-V host settings; changes of a shared virtual switch; host
firewall changes; shared storage changes; host-wide fault injection;
performance and load tests; any work for which a project explicitly asks
for host exclusivity.

## 6. Locks that do not follow this contract (legacy)

A lock without `hostshare_contract=1` is a legacy lock: its reservation is
unknown. It is not by itself a reason to refuse (another project running is
no reason to refuse a normal run). A project that starts next to a legacy
lock relies on:

- the compatibility of the file (the legacy lock is still an exclusive
  per-project lock; `exclusive=host` in it is still honoured);
- the facts it can observe (free memory, the running VMs' assigned and
  maximum memory, saved VMs);
- the re-check right after its own start;
- the monitor during its run (a refusal or a failure of the monitor stops
  the run safely).

A legacy project can still start VMs between another project's check and
start: the common mutex alone does not prevent conflicts between all
projects until every project follows this contract. Reports must not claim
otherwise.

## 7. Reference implementation

`hostshare/reserve.ps1` (lock, update, unlock, mutex-acquire,
mutex-release), `hostshare/gather-facts.ps1` (read-only facts),
`hostshare_policy.py` (decision), `hostshare_session.py` (Sinter's session).
