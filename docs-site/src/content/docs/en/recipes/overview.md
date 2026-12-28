---
title: Recipe Overview
description: Recipe examples built from functionality supported by Sinter v1.24.0.
---

All examples below use only resource types and fields implemented in v1.24.0.
The resource types are platform-neutral: Sinter picks `apt` or `dnf` from the
target. Package and service names are not always the same on Ubuntu and
RHEL-family targets (for example `apache2` / `httpd`); select such resources
with `when` on `facts.os.family`, as in the platform-conditional example.

## Package + service baseline

```yaml
version: 1

resources:
  - id: nginx
    type: package
    with:
      name: nginx
      state: present

  - id: nginx_service
    type: service
    with:
      name: nginx
      state: running
      enabled: true
    depends_on: [nginx]
```

## Managed config file with handler

```yaml
version: 1

resources:
  - id: app_conf
    type: file
    with:
      path: /etc/myapp/config.ini
      content: |
        [server]
        listen = 8080
      mode: "0640"
      owner: root
      group: root
    notify: [restart_app]

  - id: app_service
    type: service
    with:
      name: myapp
      state: running
      enabled: true

handlers:
  - id: restart_app
    service: myapp
    action: restart
```

The handler restarts `myapp` once, at the end of the apply, and only when the
file actually changed.

## systemd unit file with handler

```yaml
version: 1

resources:
  - id: app_unit
    type: file
    with:
      path: /etc/systemd/system/myapp.service
      content: |
        [Unit]
        Description=My app

        [Service]
        ExecStart=/opt/myapp/bin/myapp

        [Install]
        WantedBy=multi-user.target
      mode: "0644"
      owner: root
      group: root
    notify: [restart_app]

  - id: app_service
    type: service
    with:
      name: myapp.service
      state: running
      enabled: true
    depends_on: [app_unit]

handlers:
  - id: restart_app
    service: myapp.service
    action: restart
```

Sinter runs `systemctl daemon-reload` for you — no `command` resource is
needed. Because the unit file changed, the manager is reloaded before the
`service` resource decides. The manager is checked again before the handler
runs, but it is reloaded again only if new changes or a stale manager state
require it; the same already-synchronized change causes no second reload.
`depends_on` puts the unit file before the service: Sinter does not reorder
resources. A
reload only re-reads unit definitions; the `restart` handler is what applies a
changed unit file to an already-running process. When nothing changed, a
second apply performs no reload and no restart. See
[service](/en/reference/resources/service/#automatic-manager-synchronization).

## Guarded one-shot command

```yaml
version: 1

resources:
  - id: mark_provisioned
    type: command
    with:
      program: /usr/bin/touch
      args: ["/var/lib/myapp/provisioned"]
      creates: /var/lib/myapp/provisioned
```

`creates` makes the command idempotent — it runs only when the marker is
absent.

## Platform-conditional resource

```yaml
version: 1

resources:
  - id: debian_only
    type: package
    when: "facts.os.family == 'debian'"
    with:
      name: unattended-upgrades
      state: present
```

## Registered command results

```yaml
version: 1

resources:
  - id: probe
    type: command
    with:
      program: /usr/bin/test
      args: ["-f", "/etc/myapp/ready"]
      success_codes: [0, 1]
      changed_when: "false"
      register: probe_result

  - id: follow_up
    type: file
    depends_on: [probe]   # a register is read only by a direct dependent
    when: "registers.probe_result.exit_code == 0"
    with:
      path: /etc/myapp/confirmed
      content: "ready\n"
```

See the [Recipe Format reference](/en/reference/recipe-format/) and the
[Resource Reference](/en/reference/resources/) for the full schema.

## Many directories and services from one list

From v1.20.0 the common values are written once and an item names only what
differs; `depends_on` may name a whole loop. In YAML:

```yaml
version: 1

resources:
  - id: app_dirs
    type: directory
    with:
      path: "{{ item.path }}"
      owner: root
      group: "{{ item.group ?? 'root' }}"
      mode: "{{ item.mode ?? '0755' }}"
    loop:
      - { path: /srv/exampleapp }
      - { path: /srv/exampleapp/shared, mode: "0775" }
      - { path: /srv/exampleapp/private, mode: "0750" }

  - id: app_services
    type: service
    depends_on: [app_dirs]
    with:
      name: "{{ item.name }}"
      state: "{{ item.state ?? 'running' }}"
      enabled: "{{ item.enabled ?? true }}"
    loop:
      - { name: exampleapp-web }
      - { name: exampleapp-report, state: stopped, enabled: false }
```

The same recipe in TOML:

```toml
version = 1

[[resources]]
id = "app_dirs"
type = "directory"
loop = [
  { path = "/srv/exampleapp" },
  { path = "/srv/exampleapp/shared", mode = "0775" },
  { path = "/srv/exampleapp/private", mode = "0750" },
]
[resources.with]
path = "{{ item.path }}"
owner = "root"
group = "{{ item.group ?? 'root' }}"
mode = "{{ item.mode ?? '0755' }}"

[[resources]]
id = "app_services"
type = "service"
depends_on = ["app_dirs"]
loop = [
  { name = "exampleapp-web" },
  { name = "exampleapp-report", state = "stopped", enabled = false },
]
[resources.with]
name = "{{ item.name }}"
state = "{{ item.state ?? 'running' }}"
enabled = "{{ item.enabled ?? true }}"
```

A value that is wrong (a misspelt `state`, a `mode` that is not four octal
digits, a missing key) is refused when the recipe is loaded, before any
connection. See [Shared values and exceptions](/en/concepts/resources/#shared-values-and-exceptions).

## Official recipes

Complete recipes in [`examples/recipes/`](https://github.com/hagix9/sinter/tree/main/examples/recipes)
that use built-in resource types only. Read a recipe and change its values
before you use it.

| File | What it sets up | Version |
|------|-----------------|---------|
| `many-directories-and-services.yaml` / `.toml` | Many directories, unit files and services from lists, with common values and exceptions | v1.20.0 |
| `chrony-source.yaml` | An additional time source for chrony, checked before it is published | v1.21.0 |
| `rsyslog-dropin.yaml` | An rsyslog rule in a drop-in, checked with `rsyslogd -N1` | v1.20.0 |
| `logrotate-app.yaml` | A logrotate rule for one application log | v1.20.0 |
| `journald-storage.yaml` | A persistent journal with size limits — **corrected in v1.21.0, see below** | v1.19.0 |
| `kernel-module-deny.yaml` | Denies loading a kernel module | v1.19.0 |
| `app-from-archive.yaml` | An application from a tar archive, downloaded and unpacked with a SHA-256 | v1.25.0 |
| `contractor-account.yaml` | An account with an end date | v1.25.0 |
| `selinux-web-content.yaml` | A directory and a port for a web server under SELinux enforcing | v1.25.0 |
| `systemd-timer.yaml` | A periodic job as a service and a timer | v1.19.0 |

**What was measured, v1.20.0 (x86_64):** on RHEL 9 / 10 and AlmaLinux 9 / 10 with the
v1.20.0 release artifact; on Ubuntu 24.04 / 26.04 and Rocky Linux 9 / 10 with a v1.20.0
development build, not with the release artifact. Each recipe was applied,
applied again without change and audited, and its effect was checked. All
checks passed except the one below.

**What was measured, v1.21.0:** `chrony-source.yaml` (now with `validate`) and
`journald-storage.yaml` changed after that, so the v1.20.0 results do not cover their
v1.21.0 form. That form was measured with the **v1.21.0 release artifact on all eight
supported targets** (x86_64, a fresh local KVM virtual machine each): each recipe was
applied, applied again without change and audited, and its effect was checked. For
`chrony-source.yaml` a wrong configuration, a missing, hanging or failing check
program and an error in a line the recipe does not manage were refused before
publication, and the existing file and the running service stayed as they were. The
other official recipes were not measured again for v1.21.0.

### Known limitation: `journald-storage.yaml`

**Corrected since v1.21.0.** The recipe of v1.19.0 and v1.20.0 did not always make
the journal persistent right after `apply`. In the v1.20.0 acceptance the check
that a journal file exists under `/var/log/journal` **failed** on AlmaLinux 9 / 10
and RHEL 9 / 10, while `apply`, the second run and `audit` passed.

- **Cause:** `systemd-journald` writes to `/var/log/journal` only after a flush
  request, which a host normally gets once, at boot. When `/var/log/journal` did not
  exist then, the flush did nothing, and a restart of `systemd-journald` with
  `Storage=persistent` still writes to `/run/log/journal`, which is lost at a reboot
  or a crash. It depends on that directory, not on the distribution: without it the
  old recipe failed in the same way on Rocky Linux 9 / 10 and Ubuntu 24.04.
- **Correction:** the recipe of v1.21.0 creates the directory, lets
  `systemd-tmpfiles` set the owner, mode, ACL and label the distribution defines,
  restarts `systemd-journald`, runs `journalctl --flush` and checks that the start
  message of the restarted journald can be read from `/var/log/journal`; an older
  message does not count. Messages from before the `apply` are on disk
  right after it, without a reboot.
- **When a step fails:** the `apply` fails (exit 5; exit 6 after a timeout or a lost
  connection). Remove the cause and apply the same recipe again: it starts over with
  the first step, deletes no log, and ends in the same state. The recipe writes
  `/etc/systemd/journald.conf.d/60-sinter-storage.applied` only after the last step.
  Until then `plan` shows the open steps and `audit` reports drift (exit 7). On a
  finished host an `apply` changes nothing and does not restart journald.
- **A host where the old recipe ran:** apply the new one; it runs the steps. Without
  it, run `sudo journalctl --flush`; with `Storage=persistent` in place, a reboot also
  makes the journal persistent.
- **Plain CLI only:** the steps are commands, and the recipe reads the state of the host
  with [probes](/en/reference/recipe-format/#probes-v1180). MCP and the MCP tunnel
  refuse it, and `sinter approve` cannot approve it. This restriction is intended.
- **What `audit` sees:** the drop-in, the `.applied` file and whether journald has
  flushed since the last boot. It does not look into `/var/log/journal`: if that
  directory was deleted by hand, `audit` does not report it before the next
  boot. This command must list at least one
  `system.journal` file (`journalctl --disk-usage` also counts the journal in `/run`):

```sh
sudo sh -c 'ls -l /var/log/journal/*/system.journal'
```

Each step was made to fail (the directory, its attributes, the restart, the flush, a
timeout and a lost connection), and the same recipe was applied again; with and without
an existing `/var/log/journal`, right after the `apply` and again after a reboot: with
the v1.21.0 release artifact on all eight supported targets (x86_64), and before that
with a development build on aarch64 virtual machines (AlmaLinux 9, Rocky Linux 9 / 10,
Ubuntu 24.04).

## RHEL-family recipes (v1.5.1)

Complete recipes for Rocky Linux / RHEL 8, 9 and 10 live in
[`examples/recipes/`](https://github.com/hagix9/sinter/tree/main/examples/recipes) of the repository; each file explains itself. They use
`facts.os.version_major` to branch per release and were measured on Rocky Linux
8.10, 9.8 and 10.2 for v1.5.1.

| File | What it sets up |
|------|-----------------|
| `python-el8.yaml` | Python 3.6, 3.11 (+ pip) and 3.12 on EL8 by their real package names |
| `postgresql-os.yaml` | PostgreSQL 16 from the OS (stream `postgresql:16` on EL8/EL9), validated `postgresql.conf` / drop-in (`--config-file={{ staged }}`), `pg_hba.conf` with SCRAM, a `postgresql_role` |
| `postgresql-pgdg17.yaml` | PostgreSQL 17 from PGDG with a pinned, fingerprint-checked key and repository files (`gpgcheck`/`repo_gpgcheck` on) |
| `epel-crb.yaml` | EPEL + CRB/PowerTools and packages from each, with a second apply reporting no change |
| `signed-repo.yaml` | Any signed RPM repository: key file, repository file, package |
| `apache-htpasswd.yaml` | httpd with Basic authentication: the package-created `apache` account declared first, a secret htpasswd file, a config file validated by `httpd -t` |

## Recipes for people who come from Ansible

*New in v1.25.0.* [`examples/from-ansible/`](https://github.com/hagix9/sinter/tree/main/examples/from-ansible)
has recipes for purposes that `sinter convert ansible` leaves to you, such as Tomcat from its archive
or a vendor's repository with its key. See
[Write it by hand](/en/guides/convert-ansible/#write-it-by-hand).

## OpenStack 2026.1 all-in-one

[`examples/openstack/`](https://github.com/hagix9/sinter/tree/main/examples/openstack) builds OpenStack 2026.1
on one Rocky Linux 10.2 host (a verification and demo setup, not hardened for production). The
[OpenStack tutorial](/en/tutorials/openstack-aio/overview/) walks through it step by step, with the commands
of the 2026-10-17 real-host acceptance. Its repository files use `gpgcheck=0` (the RPMs are unsigned) and declare
`accept_risk: [package-trust]`, so `sinter plan` and `sinter apply` of it pass `--accept-risk package-trust`
(Sinter v1.22.0 or later; not yet run on a real host with that Sinter).

:::note[Official recipe collections]
Curated recipe collections (for example a `linux-baseline` set) are a future
product improvement and do not exist yet — this page documents only what
v1.24.0 implements.
:::
