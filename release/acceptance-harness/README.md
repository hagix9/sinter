# Release acceptance harness

The scripts that run RELEASE.md steps 7–9 (target acceptance of the frozen
artifact) on real cloud machines. They are a minimal, fail-closed driver, not
a provisioning system: the target instances must already exist, and nothing
here creates, deletes or modifies them beyond start/stop and an optional
temporary external IP that is removed again.

## Configuration

Everything environment- or release-specific comes from the environment;
nothing is hardcoded and nothing has a default. Copy `harness.env.example`
to a place **outside the repository**, fill it in and load it with
`set -a; . <file>; set +a`. A missing or malformed value (including an
instance name or label that is not a plain name) stops the run with exit 64
before any cloud call.

| Variable | Meaning |
|----------|---------|
| `SINTER_PROJECT`, `SINTER_ZONE` | cloud project and zone of the targets |
| `SINTER_SPECS` | one `<instance>:<label>:<need_ip>:<make_cache>` per line |
| `SINTER_ARTIFACT` | the frozen tarball `sinter-v<version>-linux-x86_64.tar.gz` |
| `SINTER_RC_COMMIT` | full 40-hex release-candidate commit |
| `SINTER_EXP_ART`, `SINTER_EXP_EXE` | step-6 tarball / executable SHA-256 |
| `SINTER_EXP_VER` | expected `sinter --version` line |
| `SINTER_SANITIZE_PATTERNS` | optional: a local, untracked `<regex><TAB><replacement>` file with extra identifiers to mask in published logs |
| `SINTER_ACCEPTANCE_SCOPE`, `SINTER_P5_TARGETS` | collector only (from v1.15.0): the approved tier, `full` (default), `representative` (Tier R, v1.17.0) or `patch`, and the comma-separated target set. `full` without a list needs all eight labels; from v1.23.0 the approved Tier F list is given and holds at least `ubuntu2404`, `ubuntu2604`, `rocky9`, `rocky10`. `representative` needs exactly the eight labels (or none given); `patch` needs `ubuntu2404`, `rocky9` and one of `ubuntu2604`, `rocky10`, `rhel10`, `alma10`. Anything else stops with exit 64 |

`GCLOUD` may name a different `gcloud` executable (the tests use a fake one).

## Flow

`run-all.sh <out>` runs `run-target.sh` once per spec, sequentially and
fail-fast (no retry). For one target, `run-target.sh`:

1. verifies the local tarball against `SINTER_EXP_ART` (refuses to start on a
   mismatch);
2. records the boot disk's source image and image id (`source_image`,
   `source_image_id` in `run.json`); no provenance → `ERROR`;
3. starts the instance, uploads the harness and the tarball, and re-checks
   the tarball hash on the target;
4. runs `target-prep.sh` after removing any earlier `/tmp/prep.rc`; it stops
   the automatic-update timers and waits (at most `SINTER_PREP_QUIET_SECONDS`,
   default 900; the call itself is bounded by `SINTER_PREP_TIMEOUT`, default
   1200) for any package manager already running; a stale, missing or non-zero
   result → `ERROR`. From v1.22.0 (block `pkg-prep`, V0 findings H-8/H-9)
   it refreshes the APT package lists once on the Debian family before
   anything is installed (Sinter never runs `apt-get update`; a failed
   refresh stops it, exit 8) and installs `attr` when `getfattr` is missing
   (still missing: exit 3);
5. optionally refreshes dnf metadata; a non-zero `dnf makecache` → `ERROR`;
6. runs the frozen `acceptance-target.sh` in a private per-run directory,
   hashes the raw log on the target, fetches it (from v1.22.0 the script
   first checks the documented target prerequisites, block
   `acc-precondition`: a missing `/usr/bin/getfattr` stops it before any
   check with `== acceptance precondition MISSING ...`, exit 94, verdict
   `PRECONDITION_MISSING`, an environment failure and never a product FAIL), and stops with
   `RAW_SHA_MISMATCH` unless the fetched copy has the same SHA-256;
7. derives the verdict with `raw-verdict.py`, cleans up only its own per-run
   directory, and stops the instance on every path.

Every run writes `runs/<run-id>/` (`driver.log`, `run.json`, `result`, the
raw log and a `scripts/` copy with its SHA-256 sums) and appends to
`INDEX.tsv`; a used run directory is never reused. `collect-evidence.py`
gathers the PASS runs; GO requires a verified PASS for every label of the
approved target set (Tier F: Rocky Linux 9/10 and Ubuntu 24.04/26.04 plus any
added target, from v1.23.0; Tier R: all eight, AlmaLinux/RHEL as
`PASS_PROFILE` of their own pinned profile; the set comes only from
`SINTER_ACCEPTANCE_SCOPE` and `SINTER_P5_TARGETS`, never from the runs found)
and an Owner approval signed with `approve.py` (with the same
`SINTER_ACCEPTANCE_SCOPE`, and `--owner-exceptions` when the collector has
one). A required label without a run is NO-GO unless an Owner decision
(`--owner-exceptions FILE`, `sinter-acceptance-owner-exceptions/1`, RELEASE.md
§Required targets that cannot run) names it; the verdicts are then
`PENDING_OWNER_APPROVAL_WITH_EXCEPTIONS` and `GO_WITH_OWNER_EXCEPTIONS`, never
`PENDING_OWNER_APPROVAL` or `GO`, and the decision's SHA-256 is part of the
evidence digest. The summary lists the scope and each label's execution mode
(`environment: <label>=native|emulated|not-recorded`). `sanitize.py <label> <raw> <out>` writes the publishable log: it
masks the project, the zone and the instance names from `SINTER_SPECS` as
literals, plus generic hosts, users, paths and addresses, and writes nothing
if any of the run's identifiers would remain.

## Checks

`acceptance-target.sh` defines the checks; `derive-expected-checks.sh`
writes their ids to `expected-check-ids.txt` (60 from v1.12.0, 76 from
v1.15.0, 104 from v1.16.0 RC 2, 105 from RC 3 with `v116-secrets-keygen`, 112 from v1.17.0 with the seven `v117-*` checks below, 116 from the v1.22.0 kit revision
(OD-P2B-2): three checks replaced by seven `v122-*` checks, below; 119 with the three
`v122-dnf-arch-qualified*` checks of the DNF `NAME.ARCH` regression fix, below; 154 with the
13 checks of the v1.22.0 configuration groups, sections `v122-kb-*`, and the 22 checks of the
groups W, T, L, package side effects and target dependency guidance, below; 158 with the four
`v123-*` checks of v1.23.0, below). From RC 3 the
changed v1.16.0 checks (`v116-bundle-nested`, `v116-locale`, `v116-tuned-verify`, `v116-pg-plan`,
`v116-secrets-keygen`) add `   DIAG` lines on a FAIL: the command, its exit code, the JSON results
(or the start of a non-JSON stdout) and stderr, each capped; a private key is never printed. Each prints one `== check <id> ok|FAIL` line, or
`== check <id> NOT_APPLICABLE <reason>` (below). From v1.17.0 the log's second line is the
guest's own platform observation, `== observe platform arch=<uname -m> virt=<systemd-detect-virt>
cpu_tcg=<yes|no>` (`virt=qemu` or a TCG CPU = full-system emulation); it is no check, and the
collector and the manifest checker derive native or emulated from it. From v1.12.0 two sections cover the plugin
commands (`plugin-checks`: list, verify, install, remove and the partial mutate
permission, against a plugin root inside the run's private directory, never the
default root, and without running `firewall-cmd`) and `recipe_vars`
(`recipe-vars-checks`: a project in the run's directory writing files under the
acceptance state directory, removed again). Applying firewalld rules on a real
firewalld is not part of this matrix.

From v1.15.0 the `v1150-checks` section adds `timer-create`,
`timer-idempotent`, `timer-running`, `timer-absent`, `timer-calendar-invalid`,
`service-timer-name` (a disposable `sinter-acc-timer` unit), `risk-static-refusal`
(a network-affecting apply without approval is refused before any connection),
`nm-profile-crud` (an inactive NetworkManager profile bound to a non-existent
interface, applied over the loopback SSH management path, verified with
`nmcli` and removed), and `discover-readonly` / `discover-roundtrip` (planted
files with a synthetic credential under `/etc/sinter-acc-disc`; the package
database and `/etc` digests are unchanged, the credential never appears, and an
audit of the generated recipe reports no drift). Everything is removed again.

From v1.15.0 P7-R1 the `fw03-checks` section runs firewalld 0.3.0 on
disposable objects (zone `sintacc`, dummy interface `sintacc0`, RFC 5737
networks) over SSH to 127.0.0.1 with the declared loopback management path:
`fw03-zone`, `fw03-interface`, `fw03-source`, `fw03-reload`,
`risk-approved-apply` (approval request, `sinter approve` on a
pseudo-terminal, apply; approve refuses a pipe, a wrong digest and an altered
request; apply refuses no approval, another change and reuse) and
`fw03-no-residue`. `target-prep.sh` installs and starts firewalld where it is
missing; unless the zone of the default-route interface allows ssh or 22/tcp
and a new loopback SSH session works, it puts firewalld back as it was and
stops. A firewalld just started may not be on D-Bus yet ("Waiting on dbus
connection...", AlmaLinux 10 in v1.15.0 and in v1.16.0 RC 3): from v1.16.0
RC 4 `firewall-cmd --state` is asked again every 3 s, each call bounded by
`timeout -k 5 10`, for at most `SINTER_PREP_FW_WAIT` seconds (default 60, at
most 300; not a number: 60; `run-target.sh` runs the script through `sudo`
without passing it, so the driver's runs use 60, as with
`SINTER_PREP_QUIET_SECONDS`). The answer is compared unchanged: only exactly
`running` passes, as before RC 4; the
`firewalld state wait:` line records the tries, the time waited and the first
and last answers. The zone configuration of the VM's management path (and of every other
zone) is observed after every change; at the end of the checks the section
removes what it created and compares the firewall with its state before (a
harness killed in the middle leaves them on the disposable VM). It never
removes a zone, zone file or interface that existed before it started. A missing prerequisite
(firewalld not running, firewalld 0.3.0 not in the sinter under test) fails
all six checks; they are never SKIP or NOT APPLICABLE. They pass only after
firewalld 0.3.0 is registered and the reload rule on a loopback path is
measured (`docs/design/v1.15.0-release-and-acceptance.md` §3.2).

From v1.16.0 the `v1160-checks` section (before `fw03-checks`;
`docs/design/v1.16.0-release-and-acceptance.md` §2–§4) adds 28 `v116-*` checks:
nested bundles, the plan carry across recipes (a `group` and a `user` resource
before a directory they own), `parents: true`, the audit of a fresh host
(drift, exit 7), an undeclared template variable (exit 2), the backups of a
partial run; the writable-parent exception in a 0777 directory of its own
(`/opt/sinter-acc-writable`: publish, replace, a planted 0600 file that plan
does not show and `file_merge` does not widen, the refused mode-only change
and directory, the staging cleanup); `file_merge`, `dnf_repository` (a
disabled `file:///` section; refused off DNF 4), `dnf_module` (`nodejs` on EL 9),
`crypto_policy` (EL 9 `DEFAULT:NO-SHA1` and back; EL 10 the missing module
refused), `sysctl` (`vm.dirty_expire_centisecs`, the `boot` dimension with a
later file), `hostname`, `tuned`, `timezone`, `locale`, `kernel_module`
(`dummy`), the shipped PostgreSQL bundle (embedded byte for byte as heredocs
written into the work directory; PGDG over the network) and `v116-no-residue`.

The v1.22.0 kit revision (Owner decision OD-P2B-2; mapping and reasons in
`docs/design/v1.22.0/phase2b-scope-and-acceptance.md` §4) moves the checks that
encoded the v1.16-v1.21 switches to the limited allowance of DESIGN §1.6
(`accept_risk: [<rule>]` on the resource and `--accept-risk <rule>` on the run,
both needed). In the `v116-writable` block, `v122-writable-publish` replaces
`v116-writable-publish` (both halves; the run lists the allowance),
`v122-writable-half-refused` refuses the declaration without the flag, the flag
without the declaration and neither (plan 4, apply 5, nothing written) and
`v122-writable-old-form-refused` expects the load error (exit 2) of the
top-level `allow_writable_parents`; `v116-writable-refusals`, `-planted` and
`-staging-cleanup` keep their ids and expectations, now with both halves.
`v122-dnf-repository-package-trust-refused` (gpgcheck: false without the
declaration is a load error, also with the flag; declared without the flag is
refused at plan and apply on DNF 4) and `-allowed` (both halves: the section is
written with `gpgcheck=0`, read by dnf, listed as an allowance, compliant,
removed; off DNF 4 the type is refused) replace
`v116-dnf-repository-gpgcheck-refused` and run on every label.
`v122-crypto-policy` replaces `v116-crypto-policy` (on EL 9 the way back to
`DEFAULT` needs both halves; each half alone is refused) and
`v122-crypto-policy-old-form-refused` expects the load error of
`with.allow_weaker` on every label. The kit is not frozen by this revision:
freezing and binding it to a candidate is part of stage V1.

The Phase 2-D revision (V0 findings, `docs/design/v1.22.0/v1-acceptance-plan.md`
§3.1) adds no check id. The `tuned` and PostgreSQL restores remove exactly the
packages their block added, dependencies included, and the rpm key imports it
added (`v6_pkg_snap`/`v6_pkg_back`; a snapshot that cannot be read removes
nothing); `v116-no-residue` also compares the installed packages and the key
imports with the section start (`pkgs=`). A refusal that ends a plan prints no
run report, so the run notes of `v122-writable-half-refused`,
`v122-crypto-policy` (with a flag-only apply) and
`v122-dnf-repository-package-trust-refused` are judged in the refused apply;
whether the plan printed them is only recorded (`== observe v122-*-plan-notes`).
Screening exceptions for the embedded bundle (`SCREENING_EXCEPTIONS` in
`release/check_acceptance_manifest.py`, applied by the release checker's scan
and so by the publishable-harness test): one record, the exact literals
`download.postgresql.org` (hostname) and `postgres` (account name) in the
bundle path `harness/acceptance-target.sh` only; reason "v1.23.0 acceptance:
PostgreSQL bundle (PGDG) on RHEL-family targets"; approval "Owner instruction v1.23.0 Phase 4 section 1.2, 2026-12-25". Two ends, kept apart: the code checks only the
date, so after 2027-01-31 (UTC) the scan reports the findings again by
itself; and the record is removed at the completion of the v1.23.0
publication as a release task (`release/ACCEPTANCE_EVIDENCE.md` step 17d),
even before that date. It is not `sanitization.allowed_literals` (which
applies to every file of a bundle) and covers no other file, category or
value (tested). The v1.16.0 exception (same literals, "at the latest
2026-12-31") lapsed with the v1.16.0 publication and is not revived. The
published logs must pass the scan without any exception (tested: every
label's stand-in log after `sanitize.py`).

### Time budget (v1.16.0; revised after RC 3 p5 round 2)

RC 3 p5 round 2: on rhel9 the blocks before PostgreSQL took about 664 s of a
budget of 1200 s that all blocks shared, so the PostgreSQL block, which starts
only with 540 s left, found 536 s and its four checks failed without the
bundle running. One block's slowness took the time of another; the timings
needed to see why were not recorded. The section now runs in three windows:

| window | variable | seconds | blocks |
|---|---|---|---|
| base | `V6_BUDGET` | 1200 | every block before PostgreSQL |
| pg | `V6_PG_WINDOW` | 900 | the PostgreSQL bundle (starts with at least `V6_PG_NEED=540` s left) |
| tail | `V6_TAIL_WINDOW` | 240 | secrets keygen and the residue check |
| ceiling | `V6_HARD` | 2340 | the sum: strict ceiling of the whole section |

A window starts when its first block starts and no block can use the budgeted
command time of a later one. Restore steps and the reads that run without the
budget do not use a window; they delay the next window's start, and the
ceiling, counted from the section's start, then takes that time from the last
window (tail) first; each command may also run 5 s past its cap (`timeout -k 5`). Every command of the section runs under `timeout` with
min(its own cap, what is left of its window, what is left of the ceiling) and
nothing new starts once either is spent (its checks fail; caps: `sinter`
300 s, the PostgreSQL apply 900 s and re-apply 600 s, the TuneD install 600 s,
`dnf module list` 120/180 s, other `dnf`/`apt` reads 60-120 s, local tools
30-60 s). Restore steps have their own caps (30-120 s) and run also after the
budget. Time is read from `/proc/uptime` (monotonic; a time or timezone change
does not move it), `date +%s` only where it is missing.

Why these values: the base window is 1.8 times the longest base part measured
(rhel9 round 2, at least 664 s; the whole section incl. PostgreSQL was
499-1004 s on EL, 105-205 s on Ubuntu, RC 3 rounds 1-2); the PostgreSQL window
is 900 s, its old minimum 540 s plus 360 s for the re-apply and the audit,
which before had only what the earlier blocks left. These are bounds, not
waits: a healthy run takes the same time as before.

Diagnostics: each block ends with one line
`== timing v116 block=<id> window=<w> start=<UTC> end=<UTC> at=+<s> elapsed=<s>
left_start=<s> left_end=<s> cmds=<n> cmd_time=<s> timeouts=<n> refused=<n>
nonzero=<n> slowest=<tool>:<s> restores=<n> restore_time=<s> retries=<n>
checks=ok:<n>,fail:<n>,na:<n> ran=yes|no [why=budget|clock|existing-postgresql|not-applicable]`
(`ran=no why=budget` also when every budgeted command of the block was
refused; `why=not-applicable` when the block gave only NOT_APPLICABLE checks;
`retries` counts the one fallback the section has, the `dnf module list` cache
read followed by a refresh), and before it one `== timing v116-cmd block=<id>
tool=<tool>[:<word>] cap=<s> granted=<s> rc=<rc> elapsed=<s>
timeout=yes|no|refused` for every command of the block, restores included
(`tool=restore:<tool>`), that took 1 s or more or did not exit 0; the section
ends with `== timing v116 section ...` (windows, ceiling, clock source and
`clock_ok`). The tool and the subcommand word come from fixed lists (any
other tool is `other`, any other word is left out): no argument, path, key,
name or value is logged. The clock source is chosen once; a reading that is
not a number marks the clock bad and every window counts as spent from then on
(fail closed). Commands that do not run through `v6t`/`v6r` (local reads such
as `stat`, `rpm -q`, `getent`) are not timed one by one; their time is the
block's `elapsed` minus `cmd_time` and `restore_time`. `ran=no why=budget` marks checks that failed because the bundle
was not started (nothing of the product was judged) apart from checks whose
product run failed; both stay FAIL (raw-verdict.py reads only `== check` and
the fixed `== observe` lines, so the timing lines change no verdict).

Worst case of the section: the ceiling 2340 s + the restore of the one block in
progress (largest: TuneD or PostgreSQL, 420 s) + the reads that also run after
the budget, because restores and the final comparison need the original
state (hostname 45 s, TuneD 30 s, locale manager environment 60 s, crypto
policy 30 s: 165 s) + the final residue reads (about 90 s) = 3015 s, about
50.3 min.

Per target (worst): the base checks 23 min (v1.15.0 p5 measured 12-23 min,
rhel10 the longest) + 50.3 min = 73.3 min on the target. v1.22.0 adds the
`v122-kb-*` sections: `KB_BUDGET=1200` s for all of their commands together and
about 300 s for restores after it, so 98.3 min. (The V0 runs of the same
steps took 3-6 min in all on EL and less on Ubuntu; these are bounds, not
waits.) The groups W, T, L, side effects and target dependency add an
estimated 18-25 min (EL) or 15-22 min (Ubuntu). They have a limit for every
command but none for all of them together, so 40 min are planned for them (the
estimate plus 60 %, not a bound): 138.3 min in all. A normal run is expected to need
about 45-75 min (sum of the measured parts and the estimates; not measured as a
whole). The runner waits `POLL_TRIES=480` polls of `POLL_INT=15` s plus a 4-5 s
ssh each, about 152 min (13.7 min margin; it was 280, about 89 min, until v1.22.0;
a test keeps the margin at 10 min or more). It stops waiting as soon as the run ends,
so a normal run takes no longer. The R8 kit's `TMO_TARGET` must cover start, upload,
preparation (measured 1-14 min in RC 3; from RC 4 at most about 80 s more
for the firewalld state wait), the 138.3 min and fetch and stop
(about 2 min): about 155 min; a kit of v1.22.0 must set at least 9600 s
(160 min; it was 5700 s for the worst case of 73.3 min). A run that needs more ends as
`TIMEOUT`, never as a pass.
Not covered: a preparation that waits its full
`SINTER_PREP_QUIET_SECONDS` for a running package manager together with the
worst case above; such a run ends as `TIMEOUT` (non-PASS, no change to the
host beyond the disposable VM), as before. Each block records what it changes first and
puts it back at its end, also after a failure; restores still armed run from an
EXIT/TERM trap. A disposable name that exists before is a failed prerequisite
and is never removed. The `== observe v116-*` lines record the raw facts of the
plan's §4 (stat record, ctime, `find --version`, the link count of a removed
directory, `dd`, `systemd-analyze cat-config sysctl.d`, the DNF link, module
files, crypto modules, TuneD and hostname state) for the evidence; they are not
checks. `sudo` restarts nothing, no firewall or network setting changes and
nothing reboots.

NOT APPLICABLE: `applicability.json` lists the only allowed
(check, reason, targets) entries; in v1.15.0 `nm-profile-crud` with
`NM_NOT_INSTALLED` on `ubuntu2404` and `ubuntu2604`. The check first prints
exactly one `== observe nm-presence nmcli=<present|absent>
service=<active|inactive|not-found>` line; only `nmcli=absent` with a listed
entry yields NOT APPLICABLE. An installed but stopped NetworkManager runs the
check (and fails it). The end line adds `not_applicable=<n>`. `raw-verdict.py`
(given the table and the label) and the manifest checker both verify the
table and the observation line; a NOT_APPLICABLE line without them is a FAIL.
v1.16.0 adds four reasons, each with its own fixed observation line (the
`proof` of the table; the same rules in `raw-verdict.py` and the manifest
checker): `NOT_DNF_HOST` for the four `v116-pg-*` checks on the Ubuntu targets
(`== observe v116-os family=debian major=<n> dnf=absent`), `NO_MODULE_STREAMS`
for `v116-dnf-module` on the three EL 10 targets (`== observe v116-dnf-modules
modules_d=<absent|empty> list=empty rows=0 source=<cache|refresh>`),
`TUNED_NOT_AVAILABLE` for the three `v116-tuned-*` checks on Ubuntu (`== observe
v116-tuned installed=no candidate=none`, from `apt-cache policy`), and
`MODULE_UNAVAILABLE` for `v116-kernel-module` on every target (`== observe
v116-kmod loaded=no modprobe_n_rc=1`). v1.17.0 adds `KERNEL_SINGLE_VERSION` for
`v117-kernel-core-multiversion` on the six EL targets (`== observe v117-kernel-core
family=redhat versions=<0|1>`) and lists the same check with `NOT_DNF_HOST` on
Ubuntu. v1.22.0 lists the three `v122-dnf-arch-qualified*` checks with
`NOT_DNF_HOST` on Ubuntu, and adds `MULTILIB_NOT_INSTALLABLE` for
`v122-dnf-arch-qualified` and `v122-dnf-arch-qualified-remove` on the six EL
targets (`== observe v122-dnf-multiarch family=redhat probe=zlib.i686
installed=no transaction=<none|other> source=<cache|refresh>`: dnf's own dry run
of `install zlib.i686` finds no i686 build, or would change installed packages).
The `v122-kb-*` sections add `NOT_RHEL_FAMILY` (`v122-sysctl-slash-name` on Ubuntu,
from the `v116-os` line), `SELINUX_NOT_INSTALLED` and `SELINUX_PRESENT` (the two
`v122-selinux-boolean*` checks, on Ubuntu and on EL, from `== observe v122-selinux
getenforce=<present|absent> mode=<...>`) and `NOT_EL10_CRYPTO_CASE`
(`v122-crypto-policy-el10-weaker` on Ubuntu and EL 9, from `== observe v122-crypto
tool=<...> nosha1=<...> legacy=<...>`), and list the two `v122-nm-*` checks with
`NM_NOT_INSTALLED` on Ubuntu.
The groups W, T and package side
effects (below) add `NOT_DNF_HOST` on Ubuntu for their eight DNF checks and
`NOT_APT_HOST` on the six EL targets for their five APT checks (`== observe
v116-os family=redhat major=<n> dnf=<file|link:path>`).
Any other observation runs the check.

Tests: `python3 -m unittest discover -s release/tests`
(`test_acceptance_harness.py` drives these scripts against a fake `gcloud`;
`test_acceptance_v1150.py` covers the v1.15.0 raw verdict, NOT APPLICABLE,
the target set and the new check section statically;
`test_acceptance_fw03_checks.py` runs the firewalld section against a fake
`sinter`, `firewall-cmd`, `ip` and `ssh` with one defect at a time;
`test_acceptance_v1160.py` runs the v1.16.0 section against a fake `sinter`
and fake host tools sharing one synthetic host, with one defect at a time, the
NOT APPLICABLE cases with and without table entry and proof, and the raw
verdict of the resulting logs;
`test_acceptance_v190_checks.py` and `test_acceptance_v1120_checks.py` run the
check sections against a fake `sinter` with one defect at a time, and the
plugin section against a built binary when `SINTER_ACCEPTANCE_REAL_BIN` is set;
`test_acceptance_v122_groups.py` runs the `v122-kb-*` sections and
`test_acceptance_el8_ssh.py` the EL8 SSH-target group against the synthetic host
of `v122_kb_fakehost.py`: one product defect at a time, every product call broken
in turn, a stop in the middle, and the host compared before and after).

## Local drivers, compatibility profiles and result classes (v1.17.0)

`docs/design/v1.17.0/acceptance-model.md` §2–§7. The checks stay the shared
kit-14 harness above (`acceptance-target.sh`; the 105 checks of v1.16.0 are
unchanged, v1.17.0 adds seven); what is new
is a driver that needs no cloud and a way to record a smaller scope honestly.
`run-target.sh` (GCE) is unchanged.

### `run-target-ssh.sh`: any running host over plain ssh

`run-target-ssh.sh <label> <out> <make_cache yes|no> [run_id]` performs steps
1 and 3–7 of the flow above against a host that is already running: the local
tarball hash, upload over the ssh channel with a hash check on the target for
every file, `target-prep.sh`, the optional `dnf makecache`, the frozen
`acceptance-target.sh` in a private per-run directory, the raw-log hash round
trip, `raw-verdict.py` and the cleanup of only its own directory. It creates,
starts and stops nothing.

| Variable | Meaning |
|----------|---------|
| `SINTER_SSH_HOST`, `SINTER_SSH_PORT`, `SINTER_SSH_USER` | the target |
| `SINTER_SSH_IDENTITY` | the client key for that user |
| `SINTER_SSH_KNOWN_HOSTS` | a known_hosts file that already pins the target's host key |
| `SINTER_SSH_JUMP` | optional jump host (`ssh -W`, StrictHostKeyChecking=yes against the controller's own known_hosts) |
| `SINTER_ARTIFACT`, `SINTER_RC_COMMIT`, `SINTER_EXP_ART`, `SINTER_EXP_EXE`, `SINTER_EXP_VER` | as for `run-target.sh`; the tarball may be `…-linux-x86_64.tar.gz` or `…-linux-aarch64.tar.gz` |
| `SINTER_PROFILE` | optional compatibility profile name (below); absent = full |

Every connection is `ssh -F /dev/null` with `StrictHostKeyChecking=yes`, the
pinned file only (no global known hosts, no host key update) and one identity;
no `limactl shell` and no Lima-generated ssh config (which turns host key
checking off). The run directory is created exclusively: a run id never runs
twice. Exit 0 only for `PASS` or `PASS_PROFILE`.

### `run-lima-target.sh`: a fresh Lima instance per run

`run-lima-target.sh run <out> <label> <image-file> <image-sha256> [make_cache]`
runs on the controller and drives a VM host over ssh (the host's own key
checked by the controller's known_hosts). `lima-host.sh` is copied to the host
per run and checked by SHA-256; it only manages instances named `sacc-*` and
refuses any other name, so long-lived VMs on the same host are never touched.
`up` keeps the instance after step 7 (for a build); `down <run-dir>` removes it.

| Variable | Meaning |
|----------|---------|
| `SINTER_LIMA_SSH` | ssh destination of the VM host |
| `SINTER_LIMA_VOLUME`, `SINTER_LIMA_VOLUME_UUID` | mount point and recorded volume UUID of the dedicated volume |
| `SINTER_LIMA_WS`, `SINTER_LIMA_HOME`, `SINTER_LIMA_BASE_DIR` | project workspace on that volume, its `LIMA_HOME` and the read-only base images |
| `SINTER_LIMA_LIMACTL` | path of `limactl` on the host |
| `SINTER_LIMA_ARCH` | `aarch64` (Lima `vz`, native) or `x86_64` (Lima `qemu`, TCG full-system emulation, `vmOpts.qemu.cpuType: max`; results `PASS-EMULATED`) |
| `SINTER_LIMA_CPUS`, `SINTER_LIMA_MEM_GIB`, `SINTER_LIMA_DISK_GIB` | instance size (aarch64 2, 3, 20; x86_64 4, 4, 20) |
| `SINTER_LIMA_TIMEOUT_FACTOR` | multiplies the driver's own waits (instance start, prep, ssh, acceptance poll): 1 native, 4 under TCG; recorded in `eligibility.txt`; no pass criterion and no cap inside `acceptance-target.sh` changes |
| `SINTER_LIMA_MAX_VMS`, `SINTER_LIMA_MAX_X86`, `SINTER_LIMA_MIN_FREE_GIB` | host limits (2, 1, 40) |

Per run: precheck on the host (the volume mounted with the recorded UUID, free
space, available memory, running project VMs) and a lock directory per
instance (x86_64 also the host-wide `locks/x86.lock`); a per-run APFS clone
(`cp -c`) of the read-only base image, checked against its digest, is what
Lima copies (it keeps the file mode, so the 0444 base itself would give qemu a
read-only disk); an instance from the digest-pinned base image with `mounts: []`,
guest port forwards ignored, Lima's loading of the host user's public keys off,
a per-run client key (generated on the controller, removed after the run) and a
provisioning script that prints the guest's host keys to the serial console
between `SINTER-HOSTKEYS-BEGIN <nonce>` / `END <nonce>` lines (the nonce is
per run). `hostkey-pin.py` takes the trusted keys only from that console log
(also from cloud-init's `BEGIN SSH HOST KEY KEYS` block when the image prints
it there; both must agree), compares every key `ssh-keyscan` returns for the
forwarded port and writes the pinned known_hosts; anything else is `HOLD`.
Pilot finding: on Lima `vz` the kernel console is not the serial console, so
cloud-init's fingerprint block does not appear in the serial log; the nonce
block does. `env-record.sh` records from inside the guest the §4.2 platform
facts (architecture, virtualization, CPU, kernel, systemd, SELinux, firewalld,
every mount) and, after the run, the repository metadata timestamps from the
package manager's cache; a host share in the guest's mount table (9p,
virtiofs, sshfs, NFS, SMB and similar) makes the run ineligible (`HOLD`) before
any check runs. The harness then runs through `run-target-ssh.sh` with the host
as jump host. The serial log and the host's view are fetched, the instance is
stopped and deleted, the lock released, the host's per-run directory removed
and `SHA256SUMS` written over the run directory. A run interrupted at any point
is `INFRA_FAILURE` (unless it is already `HOLD`) and is never re-run by the
driver. Not verified by the driver: services on the host's loopback that a
user-mode-networked guest could reach (recorded `NOT VERIFIED`).

### v1.17.0 checks (`v117-checks`)

Seven checks in three gated blocks, after the firewalld section; none installs,
removes or changes a package, a kernel or anything outside the run's private
directory:

| Block | Check | What it shows |
|---|---|---|
| `v117-mcp` | `v117-mcp-legacy` | `sinter mcp` over stdio, protocol 2025-03-26: `initialize`, `notifications/initialized`, `tools/list` give exactly the eight read-only tools (readOnlyHint, not destructive) and no Skills |
| | `v117-mcp-modern` | protocol 2026-07-28 (`_meta` on every request, no `initialize`): `server/discover` and `tools/list`, results `complete`, same eight tools |
| | `v117-mcp-skills-builtin` | `sinter mcp --skills local` with a registry path that does not exist in the run's directory: `skills/list` gives only built-in Skills (`skill://sinter/…`, origin `sinter built-in`, public cache scope) |
| `v117-package` | `v117-package-timeout` | a package resource with `timeout_seconds: 0` is a load error (`validate` exit 2, the 1..3600 message); 900 loads |
| | `v117-kernel-core-multiversion` | EL with two or more kernel-core versions: the plan of `kernel-core` present exits 0 with change none. Fewer than two: NOT_APPLICABLE `KERNEL_SINGLE_VERSION` (the harness never installs a kernel); Ubuntu: NOT_APPLICABLE `NOT_DNF_HOST` |
| `v117-obsbatch` | `v117-obsbatch-plan`, `v117-obsbatch-audit` | plan and audit of six read-only resources over SSH (loopback management path) with observation batching (default) and with `SINTER_OBSERVATION_BATCH=0` give the same exit code (plan 0, audit 7) and the same per-resource results |

### v1.22.0 DNF arch-qualified names (`v122-multiarch-checks`)

Three checks in the gated block `v122-dnf-multiarch`, after the v1.17.0 section
(docs/design/v1.22.0/v1-acceptance-plan.md §4.4, DESIGN §27.3). The product
installs and removes the probe; the harness observes with `rpm -q` and one dnf
dry run, adds no repository and never upgrades, downgrades or removes a package
that was installed before. The probe is `zlib.i686` beside the host's own
`zlib`; it runs only when `dnf install --assumeno zlib.i686` (cache first, one
refresh when the cache is missing) lists additions only.

| Check | What it shows |
|---|---|
| `v122-dnf-arch-qualified` | `audit` of `zlib.i686` / `zlib.<host arch>` / `zlib` present: exit 7, drift / compliant / compliant; `plan` of `zlib.i686`: change; `apply`: change, exactly one `zlib-….i686` installed, the host's zlib unchanged, nothing of the snapshot replaced; a second `apply`: no change; `audit`: exit 0, all three compliant |
| `v122-dnf-arch-qualified-remove` | `apply` of `zlib.i686` absent: change; only that i686 NEVRA is gone and nothing new appeared; the host's zlib unchanged; `audit` compliant. Then the harness removes, with one `rpm -e` (never `--nodeps`), exactly the packages the install added (the i686 dependencies) and only when every package of the snapshot is still installed; the installed set must equal the snapshot (`restored=yes`). The restore also runs from the EXIT/TERM trap |
| `v122-dnf-arch-qualified-unavailable` | every DNF host: `apply` of `zlib.s390x` (`zlib.ppc64le` on s390x), an architecture the repositories never offer: exit 5, change none, the reason names dnf's no-match refusal; the installed set is unchanged |

NOT_APPLICABLE: Ubuntu `NOT_DNF_HOST` (all three); EL `MULTILIB_NOT_INSTALLABLE`
(the first two) when the dry run finds no `zlib.i686` (EL 10 may ship none, and
aarch64 hosts have no i686 build) or would change installed packages. A
`zlib.i686` already installed before the run, or an unrecognised dry run,
fails both checks (never a pass for something not exercised). The block runs
on Alma and RHEL too (profile version 4).

### v1.22.0 configuration groups (`v122-kb-*`)

Thirteen checks (v1-acceptance-plan.md §4.5) after the multiarch section, in the
fixed order of the plan, one gated block each: `v122-ansible` (X), `v122-account-names`
(A), `v122-user-fields` (U), `v122-sysctl-slash` (S), `v122-service-masked` (M),
`v122-selinux-boolean` (B), `v122-nm-mtu-zone` (N) and `v122-crypto-el10` (C). X first:
it needs the kernel module `dummy` not loaded. Only disposable names (`sinter-acc-*`,
`sac*`) are used, and one that exists before is a failed check and is not touched.
The state is recorded first and restored at the end of the block and from the
EXIT/TERM trap; the last step compares the host with the record. Every step prints
`V122_KB <check>/<step> [observed]` or `... MISMATCH got=[...] want=[...]`, and a check
passes only with its fixed number of steps.

- The network checks never name or change the management interface or its
  profile. `v122-nm-mtu-zone` uses a profile on a disposable interface name.
  `v122-nm-checkpoint-rollback` needs a change that Sinter classes as affecting the
  management path (only then is a checkpoint taken): its disposable profile is on
  `lo`, the path of the in-VM loopback ssh connection that the check itself uses.
- `v122-ansible-equivalence` compares with the documented state of the Ansible
  modules (`sinter convert`, then apply); Ansible is not installed and not run.
- `semanage` (exact restore of SELinux booleans) comes from `target-prep.sh`, block
  `kb-prep`: package `policycoreutils-python-utils`, only when missing. The packages
  it added are recorded and removed exactly at the end. The name was measured on
  Rocky 9 and 10; for Alma and RHEL it is assumed (the preparation stops with
  exit 9 when it does not hold).

### EL8 SSH-target group (`el8-ssh-group.sh`, separate from the matrix)

EL 8 is formally verified as an SSH target in a group of its own
(v1-acceptance-plan.md §5). It is not one of the eight targets: `run-all.sh`, the
collector and the manifest do not know it, its 16 ids (`el8-ssh-expected-ids.txt`,
all `el8ssh-*`), its log markers (`== el8-ssh ...`) and its verdict
(`el8-ssh-verdict.py`: `PASS_EL8_SSH_GROUP` in `el8-result.json`, with
`"counts_in_matrix": false`) are its own, `raw-verdict.py` gives no PASS for its
log and `el8-ssh-verdict.py` none for a matrix log (tested both ways).

It runs on an EL 9 x86_64 controller VM (`python3`, `ssh`) from a copy of this
directory, against one disposable EL 8 VM:

    SINTER_EL8_HOST=... SINTER_EL8_PORT=22 SINTER_EL8_USER=... \
    SINTER_EL8_IDENTITY=/path/key SINTER_EL8_KNOWN_HOSTS=/path/known_hosts \
    SINTER_EL8_IMAGE_KIND=kvm-cloud-qcow2 SINTER_EL8_OUT=/path/new-directory \
      bash el8-ssh-group.sh rocky8 <tarball> <tarball sha256> <sinter sha256> "<version line>"

Labels: `rocky8`, `alma8`, `rhel8`; the target's os-release must agree. The user is
not root and has `sudo -n`. The host key must be in the known_hosts file before the
run, obtained over a trusted path (VM console or provisioning record); the script
never learns a key. The image kind is recorded because the images differ in
provenance (§5). Exit 0 only for `PASS_EL8_SSH_GROUP`; 2 = usage, nothing contacted.

Content: target dependency notice and bootstrap (`attr` is taken away first and put
back), the user and service checks (the text of the `v122-kb-accounts` and
`v122-kb-service` sections, run over SSH), weak dependencies and the approval that
binds them, the side-effect report, package-trust refused and allowed, multiarch, and
`el8ssh-restored`. Before the package set is recorded the script makes `libattr`
current (`dnf upgrade libattr`), because installing `attr` updates it on an older
image and an update cannot be put back exactly. There is no NOT_APPLICABLE and no SKIP. `PRECONDITION_MISSING` is a
result of its own, never a pass: before the multiarch checks the script aligns
`glibc*`, `libgcc`, `libstdc++` and `zlib` with `dnf upgrade` from the image's own
repositories, as preparation, and proves that the installed x86_64 versions equal
the i686 candidates; when that cannot be shown (or a repository file belongs to no
package) the three multiarch checks are `PRECONDITION_MISSING`. The alignment stays in
the disposable VM; everything else is put back. Expected time 6-15 min (an estimate from
the V0 parts, not measured as a whole); bound: 60 min of commands (`KB_BUDGET=3600`)
plus restores.

### v1.23.0 running state, detail levels, backup history (`v123-kb-running`)

Four checks on every target, never NOT_APPLICABLE, after the `v122-kb-*` sections and with their
helpers. Block `v123-audit-running` (a disposable unit `sinter-acc-web.service` that serves one page on
the loopback address; nothing else is contacted, `sinter-acc.invalid` is a name that never resolves):

- `v123-audit-running-state`: the seven check types as declared, not as declared and without root; exit 0,
  7, 0 and (strict) 8; a check that passed is only counted; plan and apply ignore them; the unit, its files
  and its times are the same afterwards; a URL's query is not shown.
- `v123-audit-detail-levels`: `-d` is `--detail`, `-dd` is `--full-detail`; the same exit codes; JSON unchanged;
  `--format junit` is well-formed XML with the counts of the JSON document and the same exit code.
- `v123-audit-loaded-config`: a file newer than the service it notifies is `NOT_CONFIRMED` (strict 8), and
  no longer after a restart. The check also records the known limit: the next apply does not restart it.

Block `v123-backup-history`: `backup.timestamp: false` keeps each state once.

### v1.22.0 groups W, T, L, package side effects, target dependency (Phase 2-D-R1)

22 checks in six sections after `v122-multiarch-checks`: `v122-kita-common`
(helpers, no check) and five gated blocks. Expectations:
docs/design/v1.22.0/v1-acceptance-plan.md §4.1-§4.3. Written against stand-ins,
then run as a development check on disposable VMs (2026-12-23, plan §4 and §5);
not yet run with a formal release candidate.

| Block | Checks (EL / Ubuntu) |
|---|---|
| `v122-weak-deps` | `v122-weak-deps-cli-refused` (all), `v122-weak-deps-approval-bound`, `v122-weak-deps-dnf` (EL), `v122-recommends-apt` (Ubuntu) |
| `v122-package-trust` | `v122-package-trust-ordinary`, `-refused`, `-allowed`, `-rpm-macro`, `-unsigned-install` (EL), `v122-package-trust-apt` (Ubuntu) |
| `v122-pkg-lock` | `v122-pkg-lock-wait` (all) |
| `v122-pkg-side-effects` | `v122-pkg-side-effect-apt-plan`, `-apt-apply`, `-mismatch` (Ubuntu), `v122-pkg-side-effect-dnf-apply` (EL) |
| `v122-target-dep` | `v122-target-dep-affected-refused`, `-unaffected-run`, `-notice`, `-local-ssh`, `-audit-notice`, `-bootstrap`, `-require-flag` (all; never NOT_APPLICABLE) |

Rules of these blocks:

- **Restore.** Each scenario records the installed set (name, architecture,
  version), on APT also the removed-but-configured packages and the auto
  marks, removes exactly what was added, reinstalls exactly what was removed in
  the same version, puts changed files back and compares. The same restore runs
  from the EXIT/TERM/HUP/INT trap. A restore that is not exact fails the check.
  Only `attr` is ever removed on purpose (when other packages need it: that
  package alone, `rpm -e --nodeps` / `dpkg --force-depends`, and the same version
  back), plus the one package of the APT scenario below; no repository is added except a local `file://` one with the
  harness's own test package.
- **APT scenario from the state found.** Whichever of `chrony` and
  `systemd-timesyncd` is absent while the other is installed is the package to
  install, when `apt-get -s install` (logged as `V122_SE_SIMULATION`) removes
  exactly the other one and changes no version, and the installed version is
  still in the archive. Ubuntu 26.04 ships chrony, so it takes the direction
  "timesyncd removes chrony". When neither direction holds, the harness
  installs one of two small conflicting packages (`libcurl4-*-dev`, or
  `ssmtp` / `msmtp-mta`) and uses that pair. No provable scenario is a SKIP
  (`V122_SE_PICK` says why), so the target does not pass. Units and
  configuration of the time service are restored and compared.
- **Independent facts.** Reported changes are compared by kind, name,
  architecture and version with `dpkg-query` / `rpm -qa` before and after, and
  a preview with apt's own simulation. `comparison: partial` is accepted in two
  forms only: an APT removal without an architecture (`fields: ["arch"]`) and a
  DNF version change without the old version (`fields: ["from"]`; the kit has no
  real scenario for it, because it never changes the version of an installed
  package); each
  accepted one is logged as `V122_SE_PARTIAL … why=…`.
- **Plan against result.** The product never compares the plan's preview with
  the result. `-mismatch` installs one predicted dependency between plan and
  apply, and the harness compares the two reports itself
  (`V122_SE_PLAN_VERSUS_RESULT`). DNF plans resolve nothing, so EL has no such
  preview (`NOT_APT_HOST`).
- **Build tools.** `target-prep.sh` (block `trust-prep`) installs `rpm-build`
  and `createrepo_c` from the enabled repositories, because on an image with
  older packages that updates installed ones (measured on Rocky Linux 9). When
  they are still missing and installing them during the check would change an
  installed package, the unsigned-install check is a SKIP, which never passes.
- **Locks.** The harness itself holds the DNF lock file or the dpkg frontend
  lock for up to 60 and 200 s and always releases it.

Expected time (estimate, not measured): EL about 18-25 minutes, Ubuntu about
15-22 minutes per target, on top of the other blocks; the driver's wait and
the sum of all blocks are in "Time budget" above.

### Architecture

The expected architecture is taken from the artifact name: `x86_64` needs
`x86-64` in `file` output and `uname -m` = `x86_64` (as before); `aarch64`
needs `ARM aarch64` and `aarch64`. Any other name fails `artifact-arch`. The
released artifact is x86_64; an aarch64 build of the same commit verifies OS
behaviour on native aarch64 VMs and never replaces an x86_64 result.

### Compatibility profiles (`compat-profiles.json`)

Versioned and digest-pinned: `acceptance-target.sh` takes the profile file and
name as optional arguments 6 and 7 (passed by `run-acceptance-wrapper.sh`
arguments 7 and 8) and prints `== acceptance profile <name> version=<v>
sha256=<digest> not_run_blocks=<list>`. The harness blocks are marked
`if acc_run <block>; then … fi # acc_run <block>`; a block that the profile
lists does not run and each of its checks prints `== check <id> NOT_RUN
<profile>`; every block that runs keeps its own prerequisites; without a
profile every block runs. Profile version 2: `compat-alma` (alma9, alma10)
runs 49 checks and `compat-rhel` (rhel9, rhel10) 52 (Alma's plus the tuned
block): the design's §2.2 subsets (45 and 48) plus the four RPM-relevant v1.17.0
checks (`v117-package-timeout`, `v117-kernel-core-multiversion`,
`v117-obsbatch-plan`, `v117-obsbatch-audit`); the three MCP checks are COMMON
and NOT_RUN there. Profile version 3 (v1.22.0 OD-P2B-2): 52 and 55, with the
two `v122-dnf-repository-package-trust-*` and the two `v122-crypto-policy*`
checks in place of `v116-crypto-policy` (the gated block
`v116-dnf-repository-gpgcheck` is gone; the `v116-writable` block, still not
run there, holds six checks). Profile version 4 (v1.22.0 DNF `NAME.ARCH`): 55 and
58, with the three `v122-dnf-arch-qualified*` checks of the new block
`v122-dnf-multiarch`, which runs on every label. Profile version 5 (v1.22.0 Phase
2-D-R1): 90 and 93, with the 13 checks of the eight `v122-kb-*` blocks and the 22 checks
of the five blocks of the groups W, T, L, side effects and target dependency, which run on
every label. Profile version 6 (v1.23.0): 94 and 97, with the four `v123-*` checks, which run on
every label. `raw-verdict.py … <profiles.json> <name>` accepts such a log only
when the profile line names that file's digest, the label is the profile's and
the NOT_RUN set is exactly the profile's; its verdict is `PASS_PROFILE`, never
`PASS`. `collect-evidence.py` re-verifies a `PASS_PROFILE` run and accepts it
only under Tier R (`SINTER_ACCEPTANCE_SCOPE=representative`), only for an
AlmaLinux or RHEL label running its own profile, and only when the run's
recorded profile copy is byte-identical to the collector's
`compat-profiles.json`; under Tier F and Tier P it is NO-GO.

### Result classes (`classify-results.py`)

`results.json` gives every check one class of the design's §3. `PASS-NATIVE`
or `PASS-EMULATED` (by the recorded execution mode) and `N/A` are given only
when the verdict is `PASS` or `PASS_PROFILE` (the strict verifier accepted the
whole log). Verdict `FAIL`: each `FAIL` line is `PRODUCT_FAILURE` (to be
triaged) and every other check `NOT-RUN` (an `ok` line of a failed run is not
counted as passed). Any other non-pass verdict (`TIMEOUT`, `INCOMPLETE`,
`ERROR`, `PRECONDITION_MISSING`, `MARKER_*`, `CHECK_LINE_MALFORMED`, `CLEANUP_FAILED`,
`VERIFIER_ERROR`, ...): `FAIL` lines `PRODUCT_FAILURE`, every other check
`INFRA_FAILURE`; `STALE_RAW_LOG` (another run's log): every check
`INFRA_FAILURE`. `HOLD` (host identity, raw-log hash, ineligible environment)
passes nothing. `NOT-RUN` (out of the profile, not reached) is never counted
as passed. `PASS-REUSED` is a release-record decision and is
never produced by the drivers.

### Impact-based scope (`release/acceptance-impact.toml`)

`python3 release/acceptance_impact.py <base>..<head> [--json]` maps the changed
paths to impact areas and lists the selected checks per label. An unmatched
path, shared code of many resource types (engine, model, resource dispatch,
accounts, audit) or of the SSH, platform, package-manager and file-safety
cores, a change of the table, the tool, the harness checks or the profiles, a
Cargo.lock change of an SSH/crypto/libc/filesystem crate, or an unknown crate
diff selects the full scope; every check must belong to at least one group.

Tests: `test_acceptance_local.py` (profiles, profile verdicts, result classes,
host-key pinning, the SSH driver and the Lima driver against fake `ssh`,
`limactl`, `diskutil` and `ssh-keyscan`: host key mismatch and missing
fingerprint are HOLD, a hash mismatch stops, a host share is ineligible,
NOT_RUN is never a pass), `test_acceptance_impact.py` and
`test_acceptance_tier_r.py` (Tier R in the manifest checker, the collector,
`approve.py` and `tier_assess.py`: missing target, NOT_RUN counted as passed,
emulated recorded as native, profile digest mismatch, a Rocky Linux log for an
AlmaLinux label, Owner exceptions missing, unacknowledged or mismatched).
