---
title: Apache Plugin
description: The first-party Apache plugin (format 2) installs httpd and manages Sinter-owned virtual-host files in conf.d. Each file is validated with httpd -t on a staged copy, published atomically and reloaded gracefully only when it changed, and the reload is confirmed by an effect probe.
---

*New in v1.18.0.*

The first-party `apache` plugin 0.2.0 adds two resource types:

| Type | What it manages |
|------|-----------------|
| `apache.install` | The distribution's package (`httpd` on EL, `apache2` on Ubuntu) and its service (running, enabled by default). |
| `apache.vhost` | One Sinter-owned file, `sinter-<name>.conf`, that holds one `<VirtualHost>` block: in `/etc/httpd/conf.d` on EL, in `/etc/apache2/sites-enabled` on Ubuntu. |

Like every Resource Plugin, it is data. Sinter itself writes the Apache
syntax. The plugin can run only the programs listed in its catalog, one
variant per OS family (the OS profile says which one a host uses):

| Operation | EL | Ubuntu | Role |
|-----------|----|--------|------|
| `check` / `check_apache2` | `/usr/sbin/httpd -t -f <staged copy>` | `/usr/sbin/apache2 -t -f <staged copy>` | validator |
| `reload` / `reload_apache2` | `systemctl reload -- httpd.service` | `systemctl reload -- apache2.service` | reload handler (a graceful restart) |
| `start` / `start_apache2` | `systemctl start -- httpd.service` | `systemctl start -- apache2.service` | the one start after a restore (optional, see [When a reload fails](#when-a-reload-fails)) |

## Supported systems

Only combinations measured on a real host with the distribution's package
have a profile:

| OS | Architecture | Package | Profile |
|----|--------------|---------|---------|
| Rocky Linux 9, AlmaLinux 9 | x86_64 | `httpd` 2.4.62 | `el9` |
| Rocky Linux 10, AlmaLinux 10 | x86_64 | `httpd` 2.4.63 | `el10` |
| Rocky Linux 10 | aarch64 | `httpd` 2.4.63 | `el10a` |
| Ubuntu 24.04 | x86_64 | `apache2` 2.4.58 | `ubuntu2404` |
| Ubuntu 26.04 | x86_64 | `apache2` 2.4.66 | `ubuntu2604` |

RHEL 9 and 10 (x86_64) use the EL profiles. They ship the same packages,
but no RHEL host was measured, so **RHEL 9 and 10 are not verified**. The
Ubuntu profiles match the measured releases only (`VERSION_ID` exactly
`24.04` or `26.04`); the interim releases 24.10 and 26.10 are not supported.
On any other OS, version or architecture (for example Debian, AlmaLinux or
Ubuntu on aarch64, Ubuntu 24.10, or Rocky Linux 8), both types refuse the resource with `os_unsupported`
before anything runs. Sinter never installs Apache from another repository.

By OS and architecture (a profile matches the os-release `ID`, the major
version, the exact `VERSION_ID` where the profile names one, and the
architecture; no match, or more than one, is `os_unsupported`):

| OS | x86_64 | aarch64 |
|----|--------|---------|
| Rocky Linux 9 (9.x) | supported (`el9`) | not supported |
| AlmaLinux 9 (9.x) | supported (`el9`) | not supported |
| Rocky Linux 10 (10.x) | supported (`el10`) | supported (`el10a`; `apache.install` not verified, see [Verification](#verification)) |
| AlmaLinux 10 (10.x) | supported (`el10`) | not supported |
| RHEL 9 / 10 | matched by `el9` / `el10`, **not verified** | not supported |
| Ubuntu 24.04 / 26.04 | supported (`ubuntu2404` / `ubuntu2604`; the one start after a restore is never made, see [below](#the-one-start-after-a-restore)) | not supported |
| Ubuntu 24.10 / 26.10, Debian, Rocky Linux 8, any other | not supported | not supported |

Like every Sinter target, the host needs the `attr` package
(`/usr/bin/getfattr`, see [Platforms](/en/compatibility/platforms/)); the
Ubuntu cloud images do not have it, and without it every file Sinter observes
is refused. Sinter does not refresh package lists: on Ubuntu run
`apt-get update` first, or `apache.install` fails on stale lists (measured on
the cloud images: `404 Not Found`).

## Set up the plugin root

`sinter plugin install` writes format-1 plugins only, and refuses
`apache@0.2.0`. The Apache plugin has a validator, and only you can attest a
validator in `trust.toml`, so you set it up by hand:

1. Copy these two files from
   [`plugins/first-party/`](https://github.com/hagix9/sinter/tree/main/plugins/first-party)
   into the plugin root without changing a byte (mode 0600, owned by you):
   `catalogs/apache-0.2.0.catalog.toml` and `plugins/apache-0.2.0.plugin.toml`.
   The OS profiles are compiled into Sinter and do not go in the plugin root.
2. Add the entries to `trust.toml` (a new `trust.toml` starts with the line
   `format = 1`):

   ```toml
   [[catalog]]
   id = "apache"
   version = "0.2.0"
   sha256 = "c2276edc02df87b2cdcd101acfc2a3ff8a9775cc7cd7a84ebde063c92e0a5b96"
   attested_observe = []
   attested_validator = ["check", "check_apache2"]
   allowed_mutate = ["reload", "reload_apache2"]

   [[plugin]]
   id = "apache"
   version = "0.2.0"
   sha256 = "661a1c7fa81bd50010b570c86bbc81f3d2ba830240bb45e15a170a52ee27c2b9"
   ```

   To let a restore start a service that its failed reload stopped, also add
   `"start", "start_apache2"` to `allowed_mutate`.
3. Check the result with `sinter plugin verify apache@0.2.0`.

When you list the validators in `attested_validator`, you accept that apply
runs `httpd -t -f` (or `apache2 -t -f`) as root on the target, on a
validation tree that Sinter builds in the configuration root and removes
afterwards. The run gate asks for every variant of every supported OS, so
both validators and both reload operations must be listed even when all your
hosts are of one family. Without them, `plan` and `apply` refuse the run with
exit 2 before they contact a host. They also refuse it when the files differ
from their pins. `audit` needs neither permission.

## A recipe

```yaml
version: 1
plugins:
  - { id: apache, version: 0.2.0 }
handlers:
  - { id: reload-httpd, type: plugin, plugin: apache, op: reload }
resources:
  - id: httpd
    type: apache.install
    with: {}
  - id: docs
    type: apache.vhost
    with:
      name: docs
      port: [80]
      server_name: [docs.example.org, www.docs.example.org]
      document_root: /var/www/docs
      redirect:
        - { path: /old, to: "https://docs.example.org/new" }
      proxy:
        - { path: /api/, backend: "http://127.0.0.1:8008/" }
    notify: [reload-httpd]
    depends_on: [httpd]
```

The handler names the logical operation `reload`; on Ubuntu Sinter runs
`reload_apache2`. An `apache.vhost` resource must notify a `plugin` handler
of the `reload` operation, or the recipe is refused. Without it, a changed
file would never be loaded.

| Field | Meaning |
|-------|---------|
| `name` | The file is `sinter-<name>.conf` (lowercase letters, digits and `-`). |
| `port` | 1 to 4 TCP ports: `<VirtualHost *:<port> ...>`. The service must listen on them, through the package's `Listen` or through `listen`. |
| `server_name` | 1 to 16 host names. The first is `ServerName`, the others are `ServerAlias`. Plain DNS names only, with no wildcard. |
| `document_root` | `DocumentRoot`. It must be below `/var/www`. |
| `indexes` | Directory listings, `Options Indexes` (default `false`, which writes `Options None`; listings expose file names). |
| `redirect` | Up to 16 tables `{ path, to, status }`: `Redirect <status> <path> <to>`. `path` is a URL path (`/...`), `to` an `http` or `https` URL with a host name, `status` 301 (default), 302, 303, 307 or 308. |
| `proxy` | Up to 16 tables `{ path, backend, reverse }`: `ProxyPass <path> <backend>` and, unless `reverse: false`, `ProxyPassReverse`. `path` and the backend's path end with `/`; the backend is an `http` URL. Rendered longest path first. |
| `listen` | `true` also writes `Listen <port>` for every port, after the port checks below (default `false`: the package's `Listen` is used). |
| `enabled` | `false` disables the site: the file then holds only a comment and defines nothing (validated, published and reloaded like any change). It applies to this Sinter-owned site only: the package's default sites (`welcome.conf` on EL, `000-default` on Ubuntu) are never enabled, disabled or otherwise managed. |

The file also has a `<Directory>` section for the document root with
`AllowOverride None` and `Require all granted`. Every value must be literal.
`{{ }}` is refused in `with` and in the plugin's own files. Sinter writes each
value as one token, and refuses any value that could end a directive, open a
section, quote, escape or expand a variable (`$`, `%`, `#`, quotes, `<`,
`>`, `\`, spaces). A redirect path that is a prefix of a proxy path (or the
reverse) is refused, because the order Apache applies them in is not fixed by
the file. There is no field for free-form directives.

Sinter never writes `Include`, `LoadModule`, `ServerRoot` or `PidFile`, and
writes `Listen` only through `listen`. Modules stay the package's: on EL
`mod_proxy` and `mod_proxy_http` are loaded by default; on Ubuntu `proxy`
needs them enabled first (`a2enmod proxy proxy_http`, the package's links in
`mods-enabled`), and Sinter refuses the resource until they are; it never
runs `a2enmod`. On EL with SELinux enforcing, httpd may not connect to a
backend port the policy does not allow it, and the proxy answers 503 (the
boolean `httpd_can_network_connect` is off by default). Whether to allow it
is your decision as the operator: the boolean is a host-wide setting that
lets httpd connect to any port, not only to your backend. Sinter never
changes SELinux booleans or port labels, and a `proxy` that Sinter applied
means only that the file was validated, published and reloaded, not that the
backend answers through it. If you decide to allow it, do it outside Sinter
(for example `setsebool -P httpd_can_network_connect 1`, after reading your
distribution's SELinux documentation), then check the backend through the
proxy yourself.

### Sites Sinter does not manage

Sinter validates and manages only its own `sinter-<name>.conf` files. It does
not check whether a file it does not manage (the package's default site, or a
site you wrote) defines a virtual host for the same port and the same
`ServerName` or `ServerAlias`. `httpd -t` accepts such an overlap, so plan,
apply and audit do not report it. Apache then answers a request on that port
from the first matching virtual host in the order it reads the files (the
included files in name order), and a request whose host name matches no
virtual host from the first virtual host of that port, which may be the
package's default site (on Ubuntu `000-default` comes before
`sinter-<name>.conf`). Make sure that no unmanaged file names the same host
on the same port.

### Ports (`listen`)

For every port the file starts to listen on, plan and apply check before
anything is validated or published:

- on EL, the port is in the SELinux policy's default `http_port_t` list
  (80, 81, 443, 488, 8008, 8009, 8443, 9000); any other port is refused,
  whatever the SELinux mode, because a graceful restart that cannot bind it
  stops the service;
- the port is not already listened on, read with `ss -H -l -t -n` (also a
  port that httpd itself listens on through the package's `Listen`: a second
  `Listen` for it is an error).

A port taken by another process after this check (a race) is the reload
failure described below.

### The Ubuntu layout

On Ubuntu the managed directory is `sites-enabled`. Sinter publishes a
regular file there, `sinter-<name>.conf`, and never touches the package's
sites: their links into `sites-available` stay links, and the validation
tree holds the regular bytes of each link's target. The package's main file
takes its pidfile, run directory and users from variables that `apache2ctl`
reads from `/etc/apache2/envvars`. Sinter never sources that file: the
profile holds the measured values, the validation tree's main file starts
with them as `Define` lines, and the runtime check below proves that the
file on the host sets exactly those values. `PidFile ${APACHE_PID_FILE}`
resolves through them (on 24.04 through the `/var/run` link to `/run`,
checked with `readlink`).

### Runtime checks

Before plan and apply use a host, Sinter checks statically that the
configuration it validates is the one the service reads. It reads the unit
with a fixed `systemctl show --property=...` and refuses (`path_refused`)
when:

- the unit has a systemd drop-in, or its unit file, `ExecStart`,
  `ExecReload`, `Environment`, `EnvironmentFile`, `RootDirectory` or
  `RootImage` differs from the profile (for example `-f`, `-d` or `-D` added
  to the command line);
- on EL, `/etc/sysconfig/httpd` sets `OPTIONS`, or has a line that is not a
  plain `NAME=VALUE` assignment (the distribution has no such file; an empty
  `OPTIONS=` is accepted);
- on Ubuntu, `/etc/apache2/envvars` has anything but the package's lines
  (for example `APACHE_ARGUMENTS`, another variable, sourcing or a command
  substitution), or values other than the profile's; or `/usr/sbin/apachectl`
  is not the package's link to `apache2ctl`;
- the systemd manager environment (`systemctl show-environment`, also
  read-only) sets a variable the service would read: `OPTIONS` on EL (the
  unit's command line expands `$OPTIONS`), or any `APACHE_*` variable on
  Ubuntu (`APACHE_CONFDIR`, `APACHE_ENVVARS`, `APACHE_ARGUMENTS`,
  `APACHE_HTTPD`, ...: `apache2ctl` reads them). systemd passes this
  environment, set with `systemctl set-environment`, `DefaultEnvironment=`
  or `systemd.setenv=`, to every service. The reason names the variable
  (never its value); remove it with `systemctl unset-environment NAME`;
- the service is running, but the pidfile does not name systemd's main
  process (a `PidFile` in an included file, which Sinter does not scan,
  would move it).

The same checks run again just before the one start after a restore (see
below): a change made during the apply keeps the service stopped.

## What plan, apply and audit do

- **plan** reads the file, `httpd.conf` and the files it includes. It shows
  the change as a diff, and validates and reloads nothing.
- **apply**, when the file differs:
  1. builds a validation tree with a copy of the configuration and the new
     file, and runs `httpd -t` on it;
  2. checks that the live file did not change in the meantime;
  3. publishes the file atomically (mode 0644, root:root, the SELinux label
     the policy gives the path), then reads it back and verifies it;
  4. in the handler phase, reloads httpd once and confirms the reload with
     the effect probe (see below).
  When the file already has the desired bytes and metadata, nothing is
  validated, written or reloaded.
- **audit** compares the file with the desired bytes, mode and owner, and
  checks whether the running httpd has loaded it. It never validates,
  reloads or restores. It runs the runtime checks, but not the port and
  module checks: those decide whether an apply may publish, so a busy port
  is reported as drift, not as an audit error.
- `sinter mcp` (and the Tunnel Apply path) refuses every recipe that
  declares `plugins`.

## Files Sinter never changes

Sinter writes only `sinter-<name>.conf` in the managed directory
(`/etc/httpd/conf.d` or `/etc/apache2/sites-enabled`). It never changes the
main file, other files in the managed directory, the package's sites,
modules, `envvars`, `/etc/sysconfig/httpd`, or anything else in the
configuration root. It reads them to build the validation tree and to check
which files an `Include` reads. httpd resolves a relative `Include` against
`ServerRoot`, not against the directory of the main file, and the validation
tree keeps the product's `ServerRoot`, so such includes are read where they
are. The resource is refused (`path_refused`) when:

- the main file has no include of the managed directory
  (`IncludeOptional conf.d/*.conf` or `IncludeOptional sites-enabled/*.conf`)
  at the server level. The distribution's file has one.
- a `ServerRoot` in the main file is not the profile's (`"/etc/httpd"` or
  `/etc/apache2`, written literally, at the server level), or a `PidFile`
  names another file than the profile's pidfile (literally, or as
  `${APACHE_PID_FILE}` on Ubuntu). Sinter could not tell which files an
  include reads, or which process is the running server.
- an include points outside the configuration root, or uses a variable.
- the managed file is a symbolic link, is not a regular file, or has more
  than one hard link. Replacing such a file would leave its other names with
  the old content.

## The reload and its effect probe

`systemctl reload` sends a graceful restart and can exit 0 while httpd keeps
the old configuration, or even while httpd exits. Sinter therefore counts a
reload as successful only when the probe sees all of these on the target:

- the parent process (from the pidfile, `/run/httpd/httpd.pid` or
  `/run/apache2/apache2.pid`, and named `httpd` or `apache2`) is unchanged;
- a new generation of child processes started after the reload;
- the old children are gone, within 10 seconds plus a 120-second drain
  allowance;
- no `:emerg]` or `:alert]` line was written to the error log
  (`/var/log/httpd/error_log` or `/var/log/apache2/error.log`) after the
  reload notice (`AH00493`). Such a line decides only after
  3 seconds, or at the last check, because httpd may still be shutting down.

The probe uses read-only commands: `ps`, `tail` and `date`. If the probe sees
the old children still serving, the handler fails with
`reload_not_effective`. If httpd stopped or restarted instead, it fails with
`reload_failed`. If the probe cannot decide, the result is indeterminate
(`reload_unknown`). It is never reported as success.

## When a reload fails

A configuration error that `httpd -t` detects never reaches the live file:
apply fails with `validation_failed` and changes nothing. A graceful restart
can still fail after publication: `-t` does not bind ports, so a `Listen`
whose port is taken (or, on EL, not allowed by SELinux) passes validation.
The parent then logs `no listening sockets available, shutting down` and
exits. Measured on every supported system: `systemctl reload` exits 0, 1, or
blocks until the unit's start timeout (EL with `Type=notify`), and the unit
ends `failed` with result `exit-code`, the same invocation and the old parent
as its main process. A reload cannot bring it back; only a start can.

Sinter then restores the previous configuration:

1. It takes every file this run published for the failed reload (all the
   `apache.vhost` resources that notified it), and checks that each one still
   has exactly what Sinter wrote. A file that someone changed in the
   meantime is never overwritten.
2. It validates the previous configuration with the validator on a staged
   tree.
3. It puts the previous files back (same owner, mode and SELinux label) and
   removes the files this run created, then reads them back.
4. Only when every file is back and httpd is still running, it reloads httpd
   once more and checks the effect with the probe. If some files could not be
   put back, it does not reload again (a mix of old and new files is never
   loaded) and lists the files it restored.

The run still exits with failure. The handler result gives the reload error
first, then the restore result, with a `restore_class=` word that says what
the restore could do:

| Result | `restore_class` | Meaning |
|--------|-----------------|---------|
| `restored` | `reload` | The previous configuration is back on disk and httpd is confirmed running it. |
| `restored` | `started` | The previous configuration is back on disk, the service this reload stopped was started once (see below) and confirmed running it. The change is not in effect and the run still fails. |
| `restore_failed` | `needs_start` | The previous configuration is back on disk, but the service is not running, and Sinter did not start it (the reason says which condition did not hold) or its one start did not bring a confirmed service. **The service stays stopped.** A start reads the whole live configuration, unmanaged files included, so fix the cause first (for example remove or correct the `Listen` that cannot be bound), or the start fails the same way; then start it by hand (`systemctl start httpd` or `apache2`). It is never reported as running. |
| `restore_impossible` | `impossible` | Nothing was restored: a file was changed by someone else, the previous configuration no longer validates, or the file was published by an earlier run. |
| `restore_failed` | `failed` | The restore was attempted but failed (the result lists the files restored before the failure), the reload after it did not take effect, or the one start brought a running service that is not confirmed on the restored files (see below). |
| `restore_unknown` | `unknown` | The restore or the reload after it could not be confirmed (exit 6). |

The handler's provenance also says what Sinter read of the service after
the restore, whatever the class: `service_after_restore=running`, `stopped`
or `unknown`.

### The one start after a restore

When every file is back but the service is not running, Sinter starts it
once, only when all of these hold; otherwise the class is `needs_start` and
the reason names the first condition that did not hold:

1. the trust file allows the start operation of the host's OS (`start` or
   `start_apache2` in `allowed_mutate`);
2. the unit was running when this apply began, and was unchanged (same
   invocation and main process) just before the reload: a service someone
   stopped is never started. "When this apply began" is the unit state Sinter
   reads at the first configuration resource of the unit that changes
   something, before it publishes. When an earlier resource of the same run
   did something that may touch the service (a package install, a
   `service` or `command` resource; a `directory`, a `file` without
   `validate` and the plugin's own configuration resources do not count),
   that state is not known to be the state before the apply, and Sinter does
   not start the service;
3. this reload stopped it: within 120 seconds the unit leaves its
   transition and is `failed` with result `exit-code`, the same invocation,
   the old parent as its main process and no restart in between, and the
   error log has an `emerg` or `alert` line after the reload (and was not
   rotated);
4. the whole live configuration now validates (the validator on a staged
   tree of the restored files);
5. nothing acted after the restore: the unit is still the failed one of the
   same invocation, no parent is running, and every runtime check above
   (unit, drop-ins, environment files, the manager environment, links)
   still holds.

On Ubuntu condition 3 cannot be met: the error log is below `/var/log`,
which the `syslog` group can write, so Sinter does not read it as trusted
and the class stays `needs_start` (measured on 24.04 and 26.04). This is a
known limit of this version: Sinter does not relax its path-trust rule to
read the log, so on Ubuntu a service stopped by a failed reload is always
left for you to start by hand.

Before the start, Sinter reads the restored files once more: each file this
run created must be absent, and each replaced file must have exactly its
previous bytes, owner, mode and SELinux label (read without following a
symbolic link; a link, a file that is not a regular file or a file that
cannot be read is refused, never skipped), with a modification time it can
use. If not, it does not start the service (`needs_start`, provenance
`safe_start_files=not_confirmed`).

Sinter then runs the start operation exactly once and, for up to 30
seconds, confirms three things separately:

- the service (`safe_start_service=`): the unit runs under a new invocation
  and the pidfile names its main process;
- the load (`safe_start_load=`): the configuration generation of that process
  started at or after the modification time of every restored file (the
  pidfile's last write and the oldest child, as in the reload-pending check
  below; no file is left out because it could not be read). When the restore
  removed every file (the apply had only created files), there is no file
  time to compare: the load is then reported as `by_bracket`, resting on the
  files' absence before and after the start and the new invocation;
- the files (`safe_start_files=`): after the start, every restored file still
  has its restored state and is the same file, unchanged, as before the start
  (identity, times and bytes). httpd reads its configuration when it starts,
  so the configuration the new process read is the restored one.

It also checks that the error log has no new `emerg` or `alert` line. Only
when all of this holds is the class `started` (provenance
`safe_start=confirmed`). These checks do not probe what the service serves.
Sinter never retries: a start that fails, or whose service is not confirmed,
is `needs_start` with `one start ... (not retried)` in the reason; a start
whose service runs but whose load or files are not confirmed is
`restore_failed` with class `failed` (`the service is not confirmed on the
restored files after the start`): the service runs, but which configuration
it runs is not known, so check it by hand (a restart loads what is on disk).
The handler and the run stay failed in every case: the start puts back the
previous configuration, not the change. The provenance also shows
`safe_start=attempted` and the unit state after the reload
(`unit_after_reload=`). When the error log could not be read after the
start, the handler reason and the resource reason say that no
`emerg`/`alert` check was made, and the provenance adds
`safe_start_log_check=unreadable`.

The one start can fail although the live configuration validated: like the
reload, `-t` does not bind ports, so an unmanaged `Listen` on a port that
cannot be bound (taken by another process, or on EL not allowed by SELinux)
makes the start fail the same way (`needs_start`, not retried). Fix that
before you start the service by hand.

The resources say the same at the start of their `reason`, in the JSON and
text output alike. When the service is not running, the reason ends with
`the service is not running (Sinter did not start it)`, or with
`the service is not running (one start was attempted and did not succeed; not retried)`
after a start that failed. The JSON keys, enum
values, statuses, reason codes and exit codes are unchanged; the `reason` and
provenance strings are new text:

| Prefix | Meaning |
|--------|---------|
| `reverted: ` | The file is back and the running httpd was confirmed on it. |
| `reverted on disk: ` | The file is back, but httpd was not confirmed on it (it is stopped, the reload after the restore failed, or the one start was not confirmed on it). |
| `reverted without a reload: ` | The reload never ran; the file is back and httpd never loaded the new one. |
| `not reverted: ` | The file stays as this run published it. |

If the reload never happens (a later resource failed, an earlier handler
failed, or the run was cancelled with the handlers skipped), Sinter restores
the files this run published for it without a reload, because httpd never
loaded them; the outcome is a note on each resource and the run fails. If
another reload of httpd already ran in the same run, or any other step ran
after the publication that might have started, restarted or reloaded httpd,
Sinter does not restore them and says so. Only these steps are known not to:
other Apache config resources, `file` resources without `validate`,
`directory` resources, and steps that did not run. Any other resource or
handler (for example a `command` or `service` resource, or a `service`,
`command` or other plugin's handler), even a failed one, keeps the files on
disk.

Sinter observes only its own run. When it restores without a reload, it means
that Sinter did not reload or restart httpd for these files in this run. A
reload or restart by someone else in between (an operator, a timer, a
package script) is outside what Sinter observes, and could have loaded the
new files before they were put back.

When files were not restored, they stay on disk, and a restart or reboot
loads them (or fails to start). The next `plan`, `apply` and `audit` then
report **reload pending**. Sinter compares the file's modification time with
the start time of the oldest running child and the last write of the
pidfile (all on the target clock). If either is older, the running httpd has
not loaded the file: plan reports a change, audit reports drift on
`runtime`, and apply validates the live configuration again without writing
anything, then reloads and probes again. A failure stays a failure until a
reload takes effect. Audit also reports `runtime` drift when httpd is not
running, including when the pidfile is left behind by a parent that exited.

To recover, fix the cause (free the port, start httpd) and run apply again,
or restore the previous file and reload httpd by hand.

The reload-pending check has known limits:

- When httpd is not running, plan and apply do not report a pending reload
  (httpd reads the file when it starts); apply reports the file as unchanged
  but not verified, and audit reports drift.
- A modification time set back by hand (`cp -p`, `touch -d`) can hide a
  pending reload.
- A publication and reload less than about two seconds apart cannot be told
  apart.
- A forward step of the target's clock after the publication (NTP
  correction, VM resume) can make an unloaded file look loaded.
- Only the main file is checked for `ServerRoot` and `PidFile`. A `PidFile`
  in a file it includes is detected only while the service runs (the
  pidfile then does not name systemd's main process); a `ServerRoot` there is
  not detected.
- The runtime checks read what systemd and the files say when plan or apply
  starts; a change made between that read and the reload is not seen.
- The port checks read `ss` once; a port taken afterwards is the reload
  failure above, handled by the restore and the one start.

## Verification

Measured with Sinter on fresh guests installed from the distributions' cloud
images: Rocky Linux 9 and 10, AlmaLinux 9 and 10, Ubuntu 24.04 and 26.04 on
native x86_64 (Hyper-V), and Rocky Linux 10 on aarch64 (native
virtualization), with SELinux enforcing (EL) and AppArmor loaded (Ubuntu),
neither changed. On every one of them:

- `apache.install` from a host without the package (on Ubuntu after
  `apt-get update`), then a second apply with no change (on the aarch64 host
  the package was installed by hand, see below);
- a first publication and a change, each validated on a staged tree,
  published and reloaded gracefully, confirmed by the served content; a
  second apply and audit with no change; plan and audit with no graceful
  restart and the file unchanged;
- an invalid unmanaged file: `validation_failed`, nothing published;
- `redirect` (301 served) and `proxy`: on Ubuntu refused until
  `a2enmod proxy proxy_http`, then served by the backend; on EL a 503, because
  SELinux keeps `httpd_can_network_connect` off (not changed);
- `enabled: false` and back (on EL 404, then 200; on Ubuntu the package's
  default site answers while the site is disabled);
- `listen` on 8443 (served), refused for a port outside `http_port_t` (EL)
  and for a port already in use, before anything was published;
- a systemd drop-in, `OPTIONS` in `/etc/sysconfig/httpd` (EL) and an extra
  line in `envvars` (Ubuntu): refused;
- a port taken between the check and the reload (WA-10): `reload_failed`,
  the file restored, `restore_class=needs_start` and the service left
  stopped without the start permission; audit then reports drift and plan
  refuses the busy port; after the operator started the service the change
  applied;
- with the start permission on EL: the service this reload stopped was
  started once and confirmed (`restore_class=started`, the run still
  failed); a start that failed the same way was not retried
  (`needs_start`); a service the operator stopped was never started.

On Ubuntu the safe start was never attempted: the error log's directory is
below `/var/log`, which the `syslog` group can write, so Sinter does not
read the log as trusted, cannot see the `emerg` line of condition 3, and
leaves the service `needs_start`. The effect probe then confirms a reload
without the error-log criterion.

The measurements of apache 0.1.0 on Rocky Linux 10 aarch64 (a file edited by
someone else, an old child kept past the drain allowance, a later resource
failing before the handler, the controller killed after publication) were
not repeated for 0.2.0; that code is unchanged.

Not verified:

- RHEL 9 and 10 (no RHEL host was measured).
- `apache.install` installing the package on the aarch64 host: its long-lived
  dnf cache had two directories for one repository, so Sinter's dnf metadata
  check refused the package step (fail closed); the package was installed by
  hand and only the service step was measured there.
