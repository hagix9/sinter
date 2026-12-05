# Apache official plugin P4-R1 (apache 0.2.0): OS profiles, safe auto-start, typed inputs, runtime checks

Status: design for v1.18.0 P4-R1 (2026-12-05), not released. Extends
`plugin-platform.md` §6.4, §6.9, §7.3 and §7.3.1 (P4, apache 0.1.0). The
Owner decisions are OD-A1 to OD-A4 of the Owner instruction 2026-12-05 #3,
with the same-day addition that removes Debian from the scope.

## 1. Scope

| Item | P4-R1 |
|---|---|
| Plugin | `apache` 0.2.0 replaces 0.1.0 (never released; same type names) |
| OS (OD-A2) | Rocky Linux 9 / 10, AlmaLinux 9 / 10, Ubuntu 24.04 / 26.04. RHEL 9 / 10 are listed in the EL profiles under the existing acceptance exception: never reported as PASS without a run |
| Debian | out of scope (no profile, no test, no VM). Code shared by the Debian family (`/etc/apache2` layout, envvars parser, enable links) is written for Ubuntu and selected only by Ubuntu profiles; a Debian host stays `os_unsupported` |
| Not in scope | `apache.module` (a2enmod), editing `httpd.conf` / `apache2.conf` / `ports.conf` / envvars, enabling or disabling package sites (`000-default`), TLS, arbitrary directives, SELinux booleans or port labels |

## 2. Measured per-OS facts (M0, no Sinter, fresh guests)

M0 ran on the shared Windows host's Hyper-V guest (native x86_64, re-disked
per label from the existing base images; 2026-12-05). The aarch64 facts are
P4's (Rocky Linux 10.2, Lima, native virtualization). Evidence:
`audit-artifacts/v1.18.0-impl/p4r1/m0/`.

| Check item | EL 9 / 10 (Rocky, Alma) | Ubuntu 24.04 | Ubuntu 26.04 |
|---|---|---|---|
| 1 Package / install | `httpd` (dnf; 2.4.62 on 9.9, 2.4.63 on 10.3); installed **stopped and disabled** | `apache2` 2.4.58 (apt); installed **active and enabled** | `apache2` 2.4.66; active and enabled |
| 2 Unit | `httpd.service`, `Type=notify`, `Restart=no`, `Environment=LANG=C`, no `EnvironmentFile`, no drop-in | `apache2.service`, `Type=forking`, `Restart=on-abort`, `Environment=APACHE_STARTED_BY_SYSTEMD=true` | `apache2.service`, `Type=notify`, `Restart=on-abnormal`, same `Environment`, hardening (`ProtectSystem=full`, `ReadWritePaths=/var/log/apache2 …`) |
| 3 Files / dirs | `/etc/httpd/conf/httpd.conf` (`ServerRoot "/etc/httpd"`, `Listen 80`), `conf.d/`, `conf.modules.d/`; `/etc/sysconfig/httpd` **absent** | `/etc/apache2/apache2.conf` (no `ServerRoot`; `PidFile ${APACHE_PID_FILE}`, `DefaultRuntimeDir ${APACHE_RUN_DIR}`, users from `${APACHE_RUN_USER}`), `ports.conf` (`Listen 80`), `envvars`, `{sites,conf,mods}-{available,enabled}` | same; envvars uses `/run` instead of `/var/run` |
| 4 Modules | `LoadModule` lines in `conf.modules.d/*.conf`; `proxy_module` and `proxy_http_module` loaded by default (`00-proxy.conf`) | symbolic links in `mods-enabled` (`a2enmod`); proxy and proxy_http **not** enabled by default | same |
| 5 Sites | any `*.conf` in `conf.d` | `IncludeOptional sites-enabled/*.conf`; each enabled site is a link `../sites-available/<name>` (root:root 0644 target) | same |
| 6 Includes | `Include conf.modules.d/*.conf`, `IncludeOptional conf.d/*.conf`; relative to `ServerRoot` | `IncludeOptional mods-enabled/*.load|*.conf`, `Include ports.conf`, `IncludeOptional conf-enabled/*.conf`, `IncludeOptional sites-enabled/*.conf`; relative to the compiled `HTTPD_ROOT=/etc/apache2` | same |
| 7 Validation | `httpd -t -f <file>` (exit 0 / 1) | `apache2 -t` fails without the envvars variables (`DefaultRuntimeDir` must be a valid directory); with `Define APACHE_*` lines prepended to a staged copy and an empty environment: `Syntax OK` | same |
| 8 reload / restart / start | `ExecReload=httpd $OPTIONS -k graceful`: parent kept, children replaced, pidfile rewritten, `AH00493`; WA-10 (new `Listen` cannot bind): parent logs `no listening sockets available` + `AH00019` and exits; unit `failed`, `Result=exit-code`, `ExecMainStatus=1`, **same `InvocationID`**, `ExecMainPID` = old parent, stale pidfile. With `Type=notify` the unit can stay `reloading` (no main process) until the start timeout, and `systemctl reload` then fails or times out (measured: rc 1 on Alma 9, > 60 s on Rocky 9 / 10) | `ExecReload=apachectl graceful` (runs `-t` first, then `-k graceful`); same parent / child / pidfile facts; WA-10: reload rc 0, then the same parent exit and unit signature | same (Type=notify; WA-10 reload rc 0) |
| 8b Stops by others | `systemctl stop`: `inactive`, `Result=success`, pidfile removed; `kill -TERM` of the parent: `inactive`, `Result=success` | same | same (`InvocationID` kept after a stop) |
| 9 Logs / security | `/var/log/httpd/error_log` (`ErrorLog "logs/error_log"`); SELinux enforcing; `http_port_t` = 80, 81, 443, 488, 8008, 8009, 8443, 9000; a port outside it fails to bind with EACCES; proxying to `127.0.0.1:8080` (`http_cache_port_t`) answers 503 with the default booleans (`httpd_can_network_connect` off) | `/var/log/apache2/error.log`; AppArmor loaded, no apache2 profile in enforce mode | same |
| 10 Publication / restore | managed dir `conf.d` (regular files) | managed dir `sites-enabled`: Sinter publishes **regular files** `sinter-<name>.conf`; package links stay links | same |

## 3. OS profiles (OD-A2)

Profiles stay registry data (`plugins/first-party/profiles/apache-0.2.0.profile.toml`,
pinned by sha256). Only combinations with a real-host measurement are listed,
plus RHEL in the EL profiles (acceptance exception):

| Profile | os_id | major | arch | Layout |
|---|---|---|---|---|
| `el9` | rocky, almalinux, rhel | 9 | x86_64 | EL |
| `el10` | rocky, almalinux, rhel | 10 | x86_64 | EL |
| `el10a` | rocky | 10 | aarch64 | EL |
| `ubuntu2404` | ubuntu | 24 (VERSION_ID exactly `24.04`) | x86_64 | Ubuntu |
| `ubuntu2604` | ubuntu | 26 (VERSION_ID exactly `26.04`) | x86_64 | Ubuntu |

Anything else (Debian, Fedora, other arches, other majors) is `os_unsupported`.
The Ubuntu profiles carry the generic optional key `version_id` (a list of
exact os-release `VERSION_ID` values inside `version_major`): the interim
releases 24.10 and 26.10 were never measured and are `os_unsupported`
(AUDIT-P4R1 L-4). The EL profiles keep the major range (minor releases share
one package stream).

New, generic profile tables (`osprofile.rs`; every key and value has a fixed
syntax, nothing is executed):

- `ops` — the catalog operation a type's logical operation uses on this OS
  (`check = "check_apache2"`, `reload = "reload_apache2"`, `start = "start_apache2"`).
  Verified at load: the target exists in the type's catalog with the same
  class and role as the logical operation. Recipes keep `op: reload`; the
  trust file must enable the operation the selected profile uses.
- `names` — `process` (the master's command name: `httpd` / `apache2`).
- `defines` — `APACHE_*` variables (Ubuntu): injected as `Define NAME VALUE`
  lines at the top of the staged main file for the validator, used to
  resolve `${NAME}` in `PidFile`, and compared with the statically parsed
  envvars (§6).
- `service` — the unit as the profile expects systemd to load it
  (`fragment`, `exec_start`, `exec_reload`, `environment`, optional
  `env_file` with its `env_format` `sysconfig` / `envvars`, optional
  `wrapper` link, optional path `aliases`). Used by OD-A4 (§6) and OD-A1 (§4).

Ubuntu differences implemented (not just names): the validator `apache2`
with the injected defines; `sites-enabled` as the managed directory with
link-aware mirroring (an unmanaged entry that is a link whose text is
exactly `../sites-available/<one name>` is mirrored as a copy of the
regular, root-owned target; any other link refuses the tree); the main
file's `PidFile ${APACHE_PID_FILE}` resolved through the defines (and the
`/var/run` alias of 24.04 checked with `readlink`); `mods-enabled` checks
for ProxyPass (§5); the envvars static parser (§6); `apache2.service`
handler, start and probe process `apache2`.

## 4. OD-A1: safe start after a restore

Accepted current behaviour: `needs_start`. Added: one start, only when every
condition below holds; otherwise `needs_start` stays, with the reason.

Unit state is read only with the fixed argv
`systemctl show --property=<fixed list> -- <unit>` through the read-only
probe channel (no shell, no file sourcing). It records `ActiveState`,
`SubState`, `Result`, `InvocationID`, `MainPID`, `ExecMainPID`,
`ExecMainCode`, `ExecMainStatus`, `NRestarts`.

| Owner condition | How it is decided |
|---|---|
| 1 running before this apply | at the first view of a config resource of the unit in this apply (before any publication): `ActiveState=active`, `SubState=running`, `MainPID` = the pidfile's pid named `process`. Kept in controller memory per unit (S0). Absent → no start. "Before the apply" is decided at that view (AUDIT-P4R1 L-1): when a resource dispatched earlier in the same run did something (any result other than succeeded with no change) and is not on the allow-list of steps known to leave the service alone (`directory`, `file` without `validate`, a config resource of the same plugin) — for example a package install that started the service, a `command`, a `service` resource — S0 is not the state before the apply and the start is refused (`needs_start`, naming the resources). Handlers run after all resources and cannot precede S0 |
| 2 stopped by this change | just before the reload: same `InvocationID` and `MainPID` as S0 (S1). After the probe verdict (`reload_failed` or `reload_unknown` with no master): poll the unit (bounded, ≤ 120 s) until it is no longer `reloading`/`activating`/`deactivating`; then require `ActiveState=failed`, `Result=exit-code`, `ExecMainCode=1` (exited), `ExecMainPID` = S0 master, `InvocationID` = S0, `NRestarts` = S0, and an `emerg` or `alert` line in the error log written after the reload began. A stop by an operator or another tool gives `inactive`/`success`; a kill gives `Result=signal`; a restart by someone else gives a new `InvocationID`: all keep `needs_start` |
| 3 restored safely | `publish::restore` returned `Restored` for every plan of this handler (conflict check, validation of the whole previous tree, write-back verified) |
| 4 whole configuration valid | a fresh validation of the live tree (unmanaged files included, the same staged-tree validator) immediately before the start |
| 5 no competing operation | the unit is re-read immediately before the start: unchanged from the decision (same `InvocationID`, still `failed`); no running master named `process` (pidfile and `ps`); and every OD-A4 runtime check (§6, the systemd manager environment included) holds again on that read (AUDIT-P4R1 M-2: a drop-in, an environment file, the wrapper link or the manager environment changed during the apply would make the start read something the validator did not) — otherwise no start, `needs_start` with the check that failed |
| 6 confirmed after the start | exactly one `systemctl start -- <unit>` (catalog operation `start` / `start_apache2`, enabled in the trust file; not a recipe handler). Then a bounded poll (≤ deadline): `active`/`running`, a new `InvocationID`, `MainPID` = pidfile pid named `process`, the load check `Loaded` for every restored file, no new `emerg`/`alert`. v1.18.0 R0 (OD-6, §12): the restored files are checked against the restore plan before the start (no start otherwise) and again after it (unchanged since the check before), the three confirmations (files, service, load) are kept apart, and a running service that is not confirmed on the restored files is `restore_failed` / class `failed` |
| 7 apply stays failed | the handler stays Failed; the class is `restore_class=started` (`restored` code) with the text "the previous configuration was restored and the service was started once"; exit code 5 as before |

Forbidden and absent by construction: a start without all of the above, a
second start, any retry loop, a start when the trust file does not allow the
start operation (then `needs_start`), a start of a service stopped by
someone else.

## 5. OD-A3: typed inputs

All rendering stays in `render.apache@1`; nothing is a free-form directive.

| Input | Field | Rendered | Checks |
|---|---|---|---|
| Redirect | `redirect`: list (≤ 16) of records `{ path, to, status }` (new field kind `of = "redirect"`) | `Redirect <status> <path> <to>` inside the `<VirtualHost>` | `path`: `/` + `[A-Za-z0-9._~/-]`, no `//`, `.` or `..` component, ≤ 256; `to`: `http://` or `https://`, a host name (or IPv4), optional port, optional path of the same set; status 301/302/303/307/308 (default 301) |
| ProxyPass / ProxyPassReverse | `proxy`: list (≤ 16) of records `{ path, backend, reverse }` (`of = "proxy"`) | `ProxyPass <path> <backend>` and, unless `reverse = false`, `ProxyPassReverse <path> <backend>` | `path` as above and ending in `/`; `backend`: `http://` host[:port] path ending in `/` (no https: no SSLProxyEngine); no duplicate path; paths sorted longest first; a redirect path and a proxy path may not be prefixes of each other |
| Site enable/disable (apache.site equivalent) | `enabled` (bool, default true) on `apache.vhost` | `false`: the Sinter file holds only the header and a disabled note | the same pipeline (validate, publish, reload, restore); package sites are not managed |
| Listen | `listen` (bool, default false) | `Listen <port>` for every port of the vhost, before `<VirtualHost>` | duplicate `Listen` is refused by the validator (measured); before publication, every port the live Sinter file does not already listen on must be free (`ss -H -l -t -n`, read-only probe shape) and, on EL profiles, in the profile's `selinux_http_ports` (the policy's default `http_port_t`); a bind failure that still happens (race) is WA-10 and is recovered by OD-A1 |

Modules: EL loads `mod_proxy` / `mod_proxy_http` by default (measured).
Ubuntu does not; Sinter does not run `a2enmod`. With `proxy` on an Ubuntu
profile the view requires `mods-enabled/proxy.load` and
`mods-enabled/proxy_http.load` to be links to `../mods-available/<same>`;
otherwise `path_refused` naming `a2enmod proxy proxy_http`. An
`apache.module` type is an Owner decision. On EL with SELinux enforcing a
backend outside the ports httpd may connect to needs a boolean or port
label the operator sets; Sinter never changes SELinux.

## 6. OD-A4: runtime equals validated configuration

Checked in every view (plan, apply, audit; read-only) and again before an
OD-A1 start. Any mismatch is `path_refused`.

| Item | Check |
|---|---|
| systemd unit | `systemctl show` (fixed argv): `LoadState=loaded`, `FragmentPath` = profile, `DropInPaths` empty (any drop-in refuses: it can change `Environment`, `ExecStart`, `ExecReload`), `ExecStart`/`ExecReload` exactly one command whose `argv[]` equals the profile, `Environment` equals the profile, `EnvironmentFiles` empty, `RootDirectory`/`RootImage` empty |
| EL `/etc/sysconfig/httpd` | absent, or every line blank, a comment or `NAME=VALUE` (static grammar); `OPTIONS` empty. (The EL units do not read the file; the check is the Owner's and stays fail-closed) |
| systemd manager environment | `systemctl show-environment` (fixed argv, read-only probe; its output is not logged and no value is ever shown). Every line must be `NAME=VALUE` with a valid name. Refused when it sets a variable the unit expands in `ExecStart`/`ExecReload` (`$OPTIONS` on EL) or, on a profile with the `apachectl` wrapper (Ubuntu), any `APACHE_*` variable (`APACHE_CONFDIR`, `APACHE_ENVVARS`, `APACHE_ARGUMENTS`, `APACHE_HTTPD`, ...): systemd passes the manager environment (`systemctl set-environment`, `DefaultEnvironment=`, `systemd.setenv=`) to every unit (AUDIT-P4R1 M-1). The reason names the variable and `systemctl unset-environment`. A failed or truncated read is `observe_failed` |
| `$OPTIONS` in `ExecStart` | not set by the unit `Environment`, an environment file or the systemd manager environment (all three checked; the earlier statement that it is unset because only the first two were checked was inaccurate, AUDIT-P4R1 M-1) |
| Ubuntu envvars | static grammar only: comments, blank lines, `unset HOME`, the package's `SUFFIX` block, `export NAME=VALUE` for `APACHE_RUN_USER`, `APACHE_RUN_GROUP`, `APACHE_PID_FILE`, `APACHE_RUN_DIR`, `APACHE_LOCK_DIR`, `APACHE_LOG_DIR`, `LANG` (value `[A-Za-z0-9._/:-]` with an optional literal `$SUFFIX`, expanded to empty), `export LANG`. Anything else (`APACHE_ARGUMENTS`, sourcing, other variables, command substitution) refuses. The parsed `APACHE_*` values must equal the profile's `defines` |
| Ubuntu `APACHE_CONFDIR` / `-d` / `-f` | the unit `Environment` is exactly `APACHE_STARTED_BY_SYSTEMD=true` (no `APACHE_CONFDIR`, `APACHE_ENVVARS`, `APACHE_ARGUMENTS`), `ExecStart` is exactly `/usr/sbin/apachectl start`, the wrapper link `/usr/sbin/apachectl` reads `apache2ctl` |
| ServerRoot | every `ServerRoot` of the main file equals the profile (unchanged from P4); none on Ubuntu (compiled `/etc/apache2`) |
| PidFile | main file: literal or `${NAME}` of a profile define, equal to the profile pidfile (through a checked alias); **new runtime cross-check:** when the unit is active, the pidfile's pid must equal systemd's `MainPID` — a `PidFile` in any included file (not scanned) that moved the pidfile is detected here |

Shell evaluation and sourcing are never used.

Points in time (AUDIT-P4R1 L-1, M-2): the checks run at every view (plan,
apply, audit) and again on the condition-5 read immediately before an
OD-A1 start. A change between that read and systemd's own start is outside
what a read-only check can close (the same window as any check-then-act).

## 7. Re-evaluated P4 limits

| Item | P4-R1 |
|---|---|
| ServerRoot / PidFile check scope | PidFile: closed at run time by the `MainPID` cross-check. ServerRoot in an included file: still not scanned (LOW, unchanged; a `ServerRoot` after the includes would change later relative includes for the validator and the service alike) |
| conf.d relative includes read live | unchanged (LOW): the validator reads the same live files the service reads |
| R3-L1 external reload/restart | OD-A1 detects external restarts by `InvocationID`; a restore without a reload still does not load-check (LOW) |
| RI-2 / RI-3 | the `needs_start` sentence is rewritten once (RI-2); nginx shares `restore_after_reload` and keeps `needs_start` (it has no start operation) |
| config-type vs `file` overlap | unchanged: two resources managing one path are refused by the existing path-overlap check |

## 8. Acceptance criteria

1. Every supported profile has a real-host run of: `apache.install` from a
   package-absent fresh guest; vhost publish/reload/effect; idempotency;
   syntax refusal; Redirect; ProxyPass (with the module prerequisite on
   Ubuntu); Listen add with free port, refused busy port; WA-10 recovery by
   OD-A1 (start once, apply failed); external stop → `needs_start` (no
   start); OD-A4 refusals (drop-in; sysconfig `OPTIONS` on EL; envvars
   `APACHE_ARGUMENTS` on Ubuntu); SELinux enforcing / AppArmor untouched.
2. FakeTarget tests for every refusal and every OD-A1 branch; the negative
   tests fail on the previous code.
3. RHEL rows say NOT VERIFIED. aarch64 rows other than Rocky 10 are not
   listed (unsupported).
4. macOS full test, fmt, clippy, `check_versions.py --inventory` pass.

## 9. Matrix template

Values: `PASS (real)` = run on the real OS/arch; `PASS (FT)` = FakeTarget
only; `NOT VERIFIED`; `N/A`; `FAIL`. An empty or unverified cell is never
shown as PASS.

| Feature \ OS-arch | Rocky 9 x86_64 | Rocky 10 x86_64 | Rocky 10 aarch64 | Alma 9 x86_64 | Alma 10 x86_64 | Ubuntu 24.04 x86_64 | Ubuntu 26.04 x86_64 | RHEL 9 / 10 |
|---|---|---|---|---|---|---|---|---|
| install from absent | | | | | | | | NOT VERIFIED |
| vhost publish + effect | | | | | | | | NOT VERIFIED |
| idempotent re-apply | | | | | | | | NOT VERIFIED |
| syntax refusal | | | | | | | | NOT VERIFIED |
| Redirect | | | | | | | | NOT VERIFIED |
| ProxyPass(+Reverse) | | | | | | | | NOT VERIFIED |
| enabled=false | | | | | | | | NOT VERIFIED |
| Listen (free / busy) | | | | | | | | NOT VERIFIED |
| WA-10 + OD-A1 start | | | | | | | | NOT VERIFIED |
| external stop → needs_start | | | | | | | | NOT VERIFIED |
| OD-A4 refusals | | | | | | | | NOT VERIFIED |

## 10. Real-host findings during implementation

Found by the first real-host runs and fixed before acceptance (the failed
runs are kept as first-failure evidence):

1. `systemctl show --property=...` leaves out `EnvironmentFiles` (and other
   list properties) when it is empty, so the first build refused every
   target. Properties that systemd may omit when empty now read as empty;
   the state properties (`ActiveState`, `SubState`, `Result`,
   `InvocationID`, `MainPID`, `ExecMainPID`, `NRestarts`, ...) must still be
   present, and an omitted `ExecStart` reads as empty and therefore
   mismatches the profile (fail closed).
2. Audit ran the publication prechecks (§5): after a WA-10 failure with the
   port still held, audit returned an error instead of drift. Audit now
   skips the `Listen` and module prechecks; plan and apply keep them.
3. After a one-time start that failed, the resource reason ended with "the
   service is not running (Sinter did not start it)", and the handler
   reason said "(not retried)" twice. The resource reason now says that one
   start was attempted and did not succeed, and "(not retried)" appears once
   per operation.
4. Ubuntu 24.04 and 26.04: `/var/log` is `root:syslog 775`, so the
   trusted-parent check refuses the error log. The effect probe confirms
   reloads without the error-log criterion (noted in the provenance), and
   OD-A1 condition 3 (an `emerg`/`alert` line) cannot be read, so the safe
   start is never attempted on Ubuntu and the class stays `needs_start`
   (fail closed). The FakeTarget test of the Ubuntu start models a trusted
   log; it checks the operation mapping only. Trusting a `syslog`-writable
   parent would be a change to the core path-trust rule (Owner decision).
5. Target prerequisites seen on the Ubuntu cloud images: the `attr` package
   (`/usr/bin/getfattr`, already a documented Sinter prerequisite) is
   absent, and the image's package lists are stale (`apt-get install`
   fails with 404 until `apt-get update`). Sinter does not install the
   former or refresh the latter.

## 11. Audit remediation (AUDIT-P4R1)

| Finding | Treatment |
|---|---|
| M-1 manager environment | fixed: `systemctl show-environment` probe, refusal of the watched variables (§6) |
| M-2 OD-A4 before the start | fixed: condition 5 runs every OD-A4 check again (§4) |
| L-1 "running before the apply" | fixed to the safe side: an earlier acting resource refuses the start (§4, condition 1) |
| L-4 Ubuntu interim releases | fixed: `version_id` 24.04 / 26.04 only (§3) |
| L-2 surviving mutants | tests added for the four mutants (condition-5 `InvocationID`, pidfile = `MainPID` after the start, `emerg` after the start, the `sites-enabled` link form) |
| Other LOW/INFO | recorded with the reason and the re-evaluation point in the implementation report |

## 12. R0: OD-6 remediation (Owner instruction 2026-12-06 #2 §3.1)

The safe start's confirmation of the restored configuration (condition 6)
used to observe the restored files with `filter_map(... .ok())`: a file
that could not be observed was dropped, and when every observation failed
(or when the plan had only files the publication created, so nothing
existed after the restore) the load check ran on an empty set and passed.
It also did not compare the content again after the restore. Since R0 the
created-files-only case is no longer passed on an empty comparison: it is
decided by the files' absence before and after the start and the new
invocation, and reported as `safe_start_load=by_bracket` (LOW-1 below).

| Owner requirement | Implementation (`src/plugin/run.rs` `safe_start`, `src/plugin/publish.rs` `check_restored`) |
|---|---|
| no silent dropping of observation errors | `check_restored` observes every file of the merged plan; any error is a refusal (before the start: no start, `needs_start`; after it: not confirmed) |
| a file that must exist is missing / a file that must be absent remains | `RestoredCheck::Differs` / `StillExists`, before and after the start |
| content equals the expected pre-image | the bytes (the whole pre-image, so also its SHA-256), owner, group and mode of each replaced file, the SELinux label through the same `check_label` as the restore's step 5 (one function now serves both) |
| type, symlink, unmanaged change | the held-descriptor observer (trusted parents, no final link, regular files only, preservable attributes); a third-party change before the start means no start and is never overwritten; one during the start (identity, times or bytes differ from the observation before the start) is "not confirmed" |
| mtime unavailable | a restored file whose modification time cannot be used means no start (`unusable_mtime`); a pidfile time that cannot be read keeps the load `Unknown`, never `Loaded` |
| new invocation, MainPID, pidfile, process | unchanged (service confirmation) |
| positive load confirmation | the existing criteria are kept (generation start ≥ every restored mtime: pidfile write and oldest child) and supplemented by the bracket: the files are the same unchanged objects before and after the start, and a fresh start reads its configuration at start. No content probe of what the service serves exists for a start; none is added |
| unconfirmed is not success | service never confirmed → `StartFailed` → `needs_start` (as before); service confirmed but load or files not → new internal `StartOutcome::Unconfirmed` → `restore_failed`, class `failed`, handler `Failed`, run `apply_failed` (exit 5), resource `reverted on disk: …`; never `started` |
| original apply stays failed, one start | unchanged; no path retries the start |
| distinguish the three confirmations | provenance `safe_start_files=`, `safe_start_service=`, `safe_start_load=` (`confirmed` / `not_confirmed`, and `by_bracket` for the load, below); `safe_start=confirmed` only when files and service are confirmed and the load is `confirmed` or `by_bracket` |
| plan of created files only (AUDIT-R0 LOW-1) | when the restore removed every file, no modification time exists to compare the generation with, so the load comparison has no target. The success decision is unchanged (the files are verified absent before and after the start, and the service runs under a new invocation that started after that), but the load is reported as `safe_start_load=by_bracket` and the reason says that the load rests on that bracket, never as a comparison that was made |
| log-unreadable note on the resource row | `resource_mark` adds the same note as the handler reason when `safe_start_log_check=unreadable` |

Compatibility: no new JSON key, reason code, restore class or exit code;
the restore enum (`RestoreOutcome`) is unchanged. New provenance words and
reason texts only. Ubuntu `needs_start` is unchanged (condition 3), and no
path-trust rule was relaxed.
