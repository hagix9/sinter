---
title: Nginx Plugin
description: The first-party Nginx plugin (format 2) installs nginx and manages Sinter-owned server files in conf.d. Each file is validated with nginx -t on a staged copy, published atomically and reloaded only when it changed, and the reload is confirmed by an effect probe.
---

*New in v1.18.0; plugin 0.1.1 from v1.20.0.*

The first-party `nginx` plugin 0.1.1 adds two resource types:

| Type | What it manages |
|------|-----------------|
| `nginx.install` | The distribution's `nginx` package (installed) and `nginx.service` (running, enabled by default). |
| `nginx.site` | One Sinter-owned file, `/etc/nginx/conf.d/sinter-<name>.conf`, that holds one `server {}` block. |

Like every Resource Plugin, it is data. Sinter itself writes the Nginx syntax.
The plugin can run exactly two programs, both listed in its catalog:
`nginx -t` (the validator) and `systemctl reload nginx.service` (the reload
handler).

## Supported systems

Only the combinations measured on a real host are supported:

| OS | Architecture | nginx | SELinux |
|----|--------------|-------|---------|
| Rocky Linux 10 | aarch64 | the distribution package (1.26.3) | enforcing |
| Rocky Linux 10 | x86_64 (plugin 0.1.1) | the distribution package (1.26.3) | enforcing |

On any other OS, version or architecture, both types refuse the resource with
`os_unsupported` before anything runs. This includes Rocky Linux 9, RHEL,
AlmaLinux and Ubuntu, which are not measured yet. Sinter never installs nginx
from another repository.

Plugin 0.1.0 (v1.18.0) stays available and unchanged; it supports aarch64 only.
0.1.1 has the same types and operations. To move to it, add the two files and
the two entries below beside the old ones and change the version in the recipe.

## Set up the plugin root

`sinter plugin install` writes format-1 plugins only, and refuses
`nginx@0.1.1`. The Nginx plugin has a validator, and only you can attest a
validator in `trust.toml`, so you set it up by hand:

1. Copy these two files from
   [`plugins/first-party/`](https://github.com/hagix9/sinter/tree/main/plugins/first-party)
   into the plugin root without changing a byte (mode 0600, owned by you):
   `catalogs/nginx-0.1.1.catalog.toml` and `plugins/nginx-0.1.1.plugin.toml`.
   The OS profile is compiled into Sinter and does not go in the plugin root.
2. Add the entries to `trust.toml` (a new `trust.toml` starts with the line
   `format = 1`):

   ```toml
   [[catalog]]
   id = "nginx"
   version = "0.1.1"
   sha256 = "d617ef18021b364a1dc61b8f88cd788aa3c53f459737314a2209b74c52e8cc51"
   attested_observe = []
   attested_validator = ["check"]
   allowed_mutate = ["reload"]

   [[plugin]]
   id = "nginx"
   version = "0.1.1"
   sha256 = "c41f4d3d63aa8d3d1c038daa92bb13888556a7404f79363097c95edb7e2fa429"
   ```

3. Check the result with `sinter plugin verify nginx@0.1.1`.

When you list `check` in `attested_validator`, you accept that apply runs
`/usr/sbin/nginx -t -q -c <staged copy>` as root on the target. The staged
copy is a validation tree that Sinter builds in `/etc/nginx` and removes
afterwards. Without the attestation, or without `reload` in `allowed_mutate`,
`plan` and `apply` refuse the run with exit 2 before they contact a host. They
also refuse it when the files differ from their pins. `audit` needs neither
permission.

## A recipe

```yaml
version: 1
plugins:
  - { id: nginx, version: 0.1.1 }
handlers:
  - { id: reload-nginx, type: plugin, plugin: nginx, op: reload }
resources:
  - id: nginx
    type: nginx.install
    with: {}
  - id: docs
    type: nginx.site
    with:
      name: docs
      listen: [80]
      server_name: [docs.example.org]
      root: /var/www/docs
      index: [index.html]
    notify: [reload-nginx]
    depends_on: [nginx]
```

A `nginx.site` resource must notify a `plugin` handler of the `reload`
operation, or the recipe is refused. Without it, a changed file would never be
loaded.

| Field | Meaning |
|-------|---------|
| `name` | The file is `sinter-<name>.conf` (lowercase letters, digits and `-`). |
| `listen` | 1 to 4 TCP ports. |
| `server_name` | Optional host names: plain DNS names only, with no wildcard and no regular expression. |
| `root` | The document root. It must be below `/var/www`. |
| `index` | Optional index file names. |
| `ipv6` | Also listen on `[::]:<port>` (default `false`). |
| `autoindex` | Directory listings (default `false`; they expose file names). |

Every value must be literal. `{{ }}` is refused in `with` and in the plugin's
own files. Sinter writes each value as one token, and refuses any value that
could end a directive, open a block, quote, or expand an Nginx variable.

## What plan, apply and audit do

- **plan** reads the file, `nginx.conf` and the files it includes. It shows
  the change as a diff, and validates and reloads nothing.
- **apply**, when the file differs:
  1. builds a validation tree with a copy of the configuration and the new
     file, and runs `nginx -t` on it;
  2. checks that the live file did not change in the meantime;
  3. publishes the file atomically (mode 0644, root:root, the SELinux label
     the policy gives the path), then reads it back and verifies it;
  4. in the handler phase, reloads nginx once and confirms the reload with
     the effect probe (see below).
  When the file already has the desired bytes and metadata, nothing is
  validated, written or reloaded.
- **audit** compares the file with the desired bytes, mode and owner, and
  checks whether the running nginx has loaded it. It never validates,
  reloads or restores.
- `sinter mcp` (and the Tunnel Apply path) refuses every recipe that
  declares `plugins`.

## Files Sinter never changes

Sinter writes only `sinter-<name>.conf` in `/etc/nginx/conf.d`. It never
changes `nginx.conf`, other files in `conf.d`, or anything else in
`/etc/nginx`. It reads them to build the validation tree and to check the
includes. The resource is refused (`path_refused`) when:

- `nginx.conf` has no `include /etc/nginx/conf.d/*.conf;` inside `http {}`.
  The distribution's file has one.
- an include points outside `/etc/nginx` and the module directory.
- the managed file is a symbolic link, is not a regular file, or has more
  than one hard link. Replacing such a file would leave its other names with
  the old content.

## The reload and its effect probe

`systemctl reload` can exit 0 while nginx keeps the old configuration. Sinter
therefore counts a reload as successful only when the probe sees all of these
on the target:

- the master process (from `/run/nginx.pid`) is unchanged;
- a new generation of worker processes started after the reload;
- the old workers are gone, within 10 seconds plus a 120-second drain
  allowance;
- no `[emerg]` or `[alert]` line was written to `/var/log/nginx/error.log`
  after the reload.

The probe uses read-only commands: `ps`, `tail` and `date`. If the probe sees
the old workers still serving, the handler fails with `reload_not_effective`.
If nginx stopped or restarted instead, it fails with `reload_failed`. If the
probe cannot decide, the result is indeterminate (`reload_unknown`). It is
never reported as success.

## When a reload fails

A configuration error that `nginx -t` detects never reaches the live file:
apply fails with `validation_failed` and changes nothing. A reload can still
fail after publication, for example when a port is already in use. Sinter
then restores the previous configuration:

1. It takes every file this run published for the failed reload (all the
   `nginx.site` resources that notified it), and checks that each one still
   has exactly what Sinter wrote. A file that someone changed in the
   meantime is never overwritten.
2. It validates the previous configuration with `nginx -t` on a staged tree.
3. It puts the previous files back (same owner, mode and SELinux label) and
   removes the files this run created, then reads them back.
4. Only when every file is back, it reloads nginx once more and checks the
   effect with the probe. If some files could not be put back, it does not
   reload again (a mix of old and new files is never loaded) and lists the
   files it restored.

The run still exits with failure. The handler result gives the reload error
first, then the restore result:

| Result | Meaning |
|--------|---------|
| `restored` | The previous configuration is back on disk and nginx is confirmed running it. |
| `restore_impossible` | Nothing was restored: a file was changed by someone else, the previous configuration no longer validates, or the file was published by an earlier run. |
| `restore_failed` | The restore was attempted but failed (the result lists the files restored before the failure), or nginx did not come back on the previous configuration (or is not running: Sinter does not start it). |
| `restore_unknown` | The restore or the reload after it could not be confirmed (exit 6). |

The handler result also names the class of the restore (`restore_class=reload`,
`needs_start` when nginx is no longer running, `impossible`, `failed` or `unknown`; when
the reload never ran, the site's reason names `no_reload` or `no_reload_blocked`), and the
`reason` of each site starts with `reverted: `, `reverted on disk: `, `reverted without a reload: ` or
`not reverted: `. The [Apache plugin guide](/en/guides/apache-plugin/) explains each
prefix. The JSON keys, enum values, statuses, reason codes and exit codes are
unchanged; the `reason` and provenance strings are new text, and the provenance
also names `service_after_restore=running`, `stopped` or `unknown`.

If the reload never happens (a later resource failed, an earlier handler
failed, or the run was cancelled with the handlers skipped), Sinter restores
the files this run published for it without a reload, because nginx never
loaded them; the outcome is a note on each resource and the run fails. If
another reload of nginx already ran in the same run, or any other step ran
after the publication that might have started, restarted or reloaded nginx,
Sinter does not restore them and says so. Only these steps are known not to:
other nginx config resources, `file` resources without `validate`,
`directory` resources, and steps that did not run. Any other resource or
handler (for example a `command` or `service` resource, or a `service`,
`command` or other plugin's handler), even a failed one, keeps the files on
disk.

When files were not restored, they stay on disk, and a restart or reboot
loads them (or fails to start). The next `plan`, `apply` and `audit` then
report **reload pending**. Sinter compares the file's modification time with
the start time of the oldest running worker (both on the target clock). If
the workers are older, the running nginx has not loaded the file: plan
reports a change, audit reports drift on `runtime`, and apply validates the
live configuration again without writing anything, then reloads and probes
again. A failure stays a failure until a reload takes effect. Audit also
reports `runtime` drift when nginx is not running.

To recover, fix the cause (free the port, start nginx) and run apply again,
or restore the previous file and reload nginx by hand.

The reload-pending check has known limits:

- When nginx is not running (no pidfile), plan and apply do not report a
  pending reload (nginx reads the file when it starts); apply reports the
  file as unchanged but not verified (the exit code stays 0), and audit
  reports drift.
- If every worker was restarted after a crash, the old configuration can look
  loaded.
- A modification time set back by hand (`cp -p`, `touch -d`) can hide a
  pending reload.
- A publication and reload less than about two seconds apart cannot be told
  apart.
- A forward step of the target's clock after the publication (NTP
  correction, VM resume) can make an unloaded file look loaded.
- A stale pidfile whose process id was reused by another process after a
  crash is read as that process.

## Verification

Measured on Rocky Linux 10.2 aarch64 (plugin 0.1.0) and on Rocky Linux 10.3
x86_64 (2026-12-19), both with native virtualization, the distribution's nginx
1.26.3 and SELinux enforcing:

- `nginx.install` starting and enabling `nginx.service`, and a second apply
  with no change;
- a first publication and a port change, each validated on a staged tree,
  published with the policy label (`httpd_config_t`) and reloaded, confirmed
  by the listening port and the served content;
- a second apply and audit with no change;
- an invalid unmanaged file in `conf.d`: `validation_failed`, the live file
  unchanged;
- a port already in use: `reload_not_effective` from the `[emerg]` line;
  the replaced file restored (`restored`, previous bytes, owner, mode and
  label verified), one more reload confirmed by the probe, the previous
  configuration still served; the run stays failed, plan shows the change
  again, audit reports drift, and a second apply while the port was busy
  failed and restored again;
- two sites notifying the same reload, one of them on the busy port: both
  restored together (the replaced file put back, the new file removed) and
  one more reload;
- a file edited by someone else after the reload: `restore_impossible`, the
  edit kept, the run failed; a file edited before Sinter's own check after
  publication: `publish_failed` with `restore_impossible`;
- nginx stopped before a change: the file restored, the result
  `restore_unknown` (exit 6; see the limits);
- a published file newer than the running workers (as after an interrupted
  run): reload pending in plan, drift in audit, then a re-validating apply
  that reloaded and was confirmed, and audit compliant;
- plan and audit leaving the file, the workers and the reload count
  unchanged;
- after the port was freed, the change applied and confirmed;
- a managed file with a second hard link refused;
- no SELinux denial during the run.

With nginx stopped, `nginx -t` (the validator) creates an empty
`/run/nginx.pid`; Sinter cannot read a process id from it and reports the
service state as unknown (`reload_unknown`, `restore_unknown`) rather than
"not running". Start nginx by hand, then apply again.

Not verified:

- Every other OS, version and architecture (refused as `os_unsupported`).
- x86_64 and Ubuntu.
- `nginx.install` installing the package. On the test host Sinter's dnf
  metadata check refused the package step (the host's dnf cache had two
  directories for one repository), so the package was installed by hand from
  the distribution repository and only the service step was measured.
