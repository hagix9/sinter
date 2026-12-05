---
title: Apache Plugin
description: The first-party Apache plugin (format 2) installs httpd and manages Sinter-owned virtual-host files in conf.d. Each file is validated with httpd -t on a staged copy, published atomically and reloaded gracefully only when it changed, and the reload is confirmed by an effect probe.
---

*New in v1.18.0 (not released yet).*

The first-party `apache` plugin 0.1.0 adds two resource types:

| Type | What it manages |
|------|-----------------|
| `apache.install` | The distribution's `httpd` package (installed) and `httpd.service` (running, enabled by default). |
| `apache.vhost` | One Sinter-owned file, `/etc/httpd/conf.d/sinter-<name>.conf`, that holds one `<VirtualHost>` block. |

Like every Resource Plugin, it is data. Sinter itself writes the Apache
syntax. The plugin can run exactly two programs, both listed in its catalog:
`httpd -t` (the validator) and `systemctl reload httpd.service` (the reload
handler, a graceful restart).

## Supported systems

Only the combination measured on a real host is supported:

| OS | Architecture | httpd | SELinux |
|----|--------------|-------|---------|
| Rocky Linux 10 | aarch64 | the distribution package (2.4.63, event MPM) | enforcing |

On any other OS, version or architecture, both types refuse the resource with
`os_unsupported` before anything runs. This includes Rocky Linux 9, RHEL,
AlmaLinux, x86_64, Debian and Ubuntu. Debian and Ubuntu name the package and
the unit `apache2`, take the pidfile and the user from
`/etc/apache2/envvars`, and enable sites with symbolic links; none of this is
measured, and the plugin has no profile for it. Sinter never installs httpd
from another repository.

## Set up the plugin root

`sinter plugin install` writes format-1 plugins only, and refuses
`apache@0.1.0`. The Apache plugin has a validator, and only you can attest a
validator in `trust.toml`, so you set it up by hand:

1. Copy these two files from
   [`plugins/first-party/`](https://github.com/hagix9/sinter/tree/main/plugins/first-party)
   into the plugin root without changing a byte (mode 0600, owned by you):
   `catalogs/apache-0.1.0.catalog.toml` and `plugins/apache-0.1.0.plugin.toml`.
   The OS profile is compiled into Sinter and does not go in the plugin root.
2. Add the entries to `trust.toml`:

   ```toml
   [[catalog]]
   id = "apache"
   version = "0.1.0"
   sha256 = "8cc3ba920022fd652a531f8312e03fed90b6374ea0116e98640e538f8721db31"
   attested_observe = []
   attested_validator = ["check"]
   allowed_mutate = ["reload"]

   [[plugin]]
   id = "apache"
   version = "0.1.0"
   sha256 = "170050df85df67e7d7d12efb6a88d9dd53424422967d44917ce4b096e28d9e62"
   ```

3. Check the result with `sinter plugin verify apache@0.1.0`.

When you list `check` in `attested_validator`, you accept that apply runs
`/usr/sbin/httpd -t -f <staged copy>` as root on the target. The staged copy
is a validation tree that Sinter builds in `/etc/httpd` and removes
afterwards. Without the attestation, or without `reload` in `allowed_mutate`,
`plan` and `apply` refuse the run with exit 2 before they contact a host. They
also refuse it when the files differ from their pins. `audit` needs neither
permission.

## A recipe

```yaml
version: 1
plugins:
  - { id: apache, version: 0.1.0 }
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
    notify: [reload-httpd]
    depends_on: [httpd]
```

An `apache.vhost` resource must notify a `plugin` handler of the `reload`
operation, or the recipe is refused. Without it, a changed file would never be
loaded.

| Field | Meaning |
|-------|---------|
| `name` | The file is `sinter-<name>.conf` (lowercase letters, digits and `-`). |
| `port` | 1 to 4 TCP ports: `<VirtualHost *:<port> ...>`. httpd must already listen on them. |
| `server_name` | 1 to 16 host names. The first is `ServerName`, the others are `ServerAlias`. Plain DNS names only, with no wildcard. |
| `document_root` | `DocumentRoot`. It must be below `/var/www`. |
| `indexes` | Directory listings, `Options Indexes` (default `false`, which writes `Options None`; listings expose file names). |

The file also has a `<Directory>` section for the document root with
`AllowOverride None` and `Require all granted`. Every value must be literal.
`{{ }}` is refused in `with` and in the plugin's own files. Sinter writes each
value as one token, and refuses any value that could end a directive, open a
section, quote, escape or expand a variable.

Sinter never writes `Listen`, `Include`, `LoadModule`, `ServerRoot` or
`PidFile`. The ports and modules stay those of the package's configuration
(the distribution's `httpd.conf` listens on port 80). `Redirect`,
`ProxyPass` and the Debian `apache.site` type are not in 0.1.0.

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
  reloads or restores.
- `sinter mcp` (and the Tunnel Apply path) refuses every recipe that
  declares `plugins`.

## Files Sinter never changes

Sinter writes only `sinter-<name>.conf` in `/etc/httpd/conf.d`. It never
changes `httpd.conf`, other files in `conf.d`, or anything else in
`/etc/httpd`. It reads them to build the validation tree and to check which
files an `Include` reads. httpd resolves a relative `Include` against
`ServerRoot`, not against the directory of the main file, and the validation
tree keeps the product's `ServerRoot`, so such includes are read where they
are. The resource is refused (`path_refused`) when:

- `httpd.conf` has no `IncludeOptional conf.d/*.conf` (or `Include`) at the
  server level. The distribution's file has one.
- a `ServerRoot` in `httpd.conf` is not `"/etc/httpd"` (written literally, at
  the server level), or a `PidFile` names another file than
  `/run/httpd/httpd.pid`. Sinter could not tell which files an include reads,
  or which process is the running httpd.
- an include points outside `/etc/httpd`, or uses a variable.
- the managed file is a symbolic link, is not a regular file, or has more
  than one hard link. Replacing such a file would leave its other names with
  the old content.

## The reload and its effect probe

`systemctl reload` sends a graceful restart and can exit 0 while httpd keeps
the old configuration, or even while httpd exits. Sinter therefore counts a
reload as successful only when the probe sees all of these on the target:

- the parent process (from `/run/httpd/httpd.pid`, and named `httpd`) is
  unchanged;
- a new generation of child processes started after the reload;
- the old children are gone, within 10 seconds plus a 120-second drain
  allowance;
- no `:emerg]` or `:alert]` line was written to `/var/log/httpd/error_log`
  after the reload notice (`AH00493`). Such a line decides only after
  3 seconds, or at the last check, because httpd may still be shutting down.

The probe uses read-only commands: `ps`, `tail` and `date`. If the probe sees
the old children still serving, the handler fails with
`reload_not_effective`. If httpd stopped or restarted instead, it fails with
`reload_failed`. If the probe cannot decide, the result is indeterminate
(`reload_unknown`). It is never reported as success.

## When a reload fails

A configuration error that `httpd -t` detects never reaches the live file:
apply fails with `validation_failed` and changes nothing. A graceful restart
can still fail after publication. The measured case: an unmanaged `Listen`
whose port is in use, or not allowed by SELinux, makes `systemctl reload`
exit 0, then the httpd parent logs `no listening sockets available, shutting
down` and exits. The unit is `failed`, the pidfile is left behind, and a
reload cannot bring it back; only a start can.

Sinter then restores the previous configuration:

1. It takes every file this run published for the failed reload (all the
   `apache.vhost` resources that notified it), and checks that each one still
   has exactly what Sinter wrote. A file that someone changed in the
   meantime is never overwritten.
2. It validates the previous configuration with `httpd -t` on a staged tree.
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
| `restore_failed` | `needs_start` | The previous configuration is back on disk, but httpd is not running (the parent exited). A reload cannot bring it back, and Sinter has no start operation, so **httpd stays stopped**. A start reads the whole live configuration, unmanaged files included, so fix the cause first (for example remove or correct the `Listen` that cannot be bound), or the start fails the same way; then start it by hand (`systemctl start httpd`). It is never reported as running. |
| `restore_impossible` | `impossible` | Nothing was restored: a file was changed by someone else, the previous configuration no longer validates, or the file was published by an earlier run. |
| `restore_failed` | `failed` | The restore was attempted but failed (the result lists the files restored before the failure), or the reload after it did not take effect. |
| `restore_unknown` | `unknown` | The restore or the reload after it could not be confirmed (exit 6). |

The handler's provenance also says what Sinter read of the service after
the restore, whatever the class: `service_after_restore=running`, `stopped`
or `unknown`. A stopped service is never started by Sinter.

The resources say the same at the start of their `reason`, in the JSON and
text output alike. When the service is not running, the reason ends with
`the service is not running (Sinter does not start it)`. The JSON keys, enum
values, statuses, reason codes and exit codes are unchanged; the `reason` and
provenance strings are new text:

| Prefix | Meaning |
|--------|---------|
| `reverted: ` | The file is back and the running httpd was confirmed on it. |
| `reverted on disk: ` | The file is back, but httpd was not confirmed on it (it is stopped, or the reload after the restore failed). |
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
- Only `httpd.conf` is checked for `ServerRoot` and `PidFile`; a file it
  includes that sets them is not detected.
- `OPTIONS` in `/etc/sysconfig/httpd` (passed to `httpd` by the unit) is not
  read. The distribution leaves it empty. With `-D` names, sections inside
  `<IfDefine>` are validated differently from what the service runs; with
  `-f`, `-d` or `-C`, the service reads another main file, root or directive
  than Sinter checks and publishes for, and the probe can still see a new
  generation. Keep `OPTIONS` empty for managed hosts.

## Verification

Measured on Rocky Linux 10.2 aarch64 (native virtualization), with the
distribution's httpd 2.4.63 (event MPM) and SELinux enforcing:

- `apache.install` starting and enabling `httpd.service`, and a second apply
  with no change;
- a first publication and a change (`ServerAlias`), each validated on a
  staged tree, published with the policy type (`httpd_config_t`) and
  reloaded gracefully (same parent, new children), confirmed by the served
  content;
- a second apply and audit with no change; plan and audit leaving the file,
  the pidfile and the reload count unchanged, with the file loaded, changed
  and reload pending;
- an invalid unmanaged file in `conf.d`, and an invalid file reached by a
  relative `Include` (resolved against `ServerRoot`): `validation_failed`,
  the live file unchanged, no reload; a `ServerRoot` moved away in
  `httpd.conf`: refused;
- an unmanaged `Listen` on a port in use, and on a port SELinux does not
  allow: the parent exited after the graceful restart, `reload_failed`, the
  file restored, `restore_failed` with `restore_class=needs_start`, httpd left
  stopped; plan and audit then report the change again, an apply while
  stopped is never success (exit 6), and after the operator started httpd the
  change applied and was confirmed;
- a file edited by someone else after the graceful restart:
  `restore_impossible`, the edit kept; a file edited before Sinter's own check
  after publication: `publish_failed` with `restore_impossible`;
- an old child kept busy by a slow download past the drain allowance:
  `reload_not_effective`, the file restored (`restored`), one more graceful
  restart confirmed by the probe;
- a later resource failing before the handler: the file restored without a
  reload (no graceful restart); a later `command` resource, or a `file`
  resource with `validate`, after the publication: nothing restored, reload
  pending reported;
- the controller killed after publication and before the handler: reload
  pending in plan, drift in audit, then a re-validating apply that reloaded
  and was confirmed, and audit compliant;
- httpd stopped: an unchanged file reported as not verified and audit drift;
  a change while stopped restored with `restore_class=needs_start` (exit 6);
- no SELinux denial recorded by the audit log.

The port SELinux does not allow was refused with `Permission denied`, but no
denial was written to the audit log (probably a `dontaudit` rule), so that
cause is inferred from the port label, not observed.

Not verified:

- Every other OS, version and architecture (refused as `os_unsupported`),
  including x86_64, Debian and Ubuntu (their refusals are checked by tests
  only).
- `apache.install` installing the package. On the test host Sinter's dnf
  metadata check refused the package step (the host's dnf cache had two
  directories for one repository), so the package was installed by hand from
  the distribution repository and only the service step was measured.
