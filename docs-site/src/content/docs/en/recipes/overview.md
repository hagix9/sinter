---
title: Recipe Overview
description: Recipe examples built from functionality supported by Sinter v1.20.0.
---

All examples below use only resource types and fields implemented in v1.20.0.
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
that use existing resource types only. Read a recipe and change its values
before you use it.

| File | What it sets up | Version |
|------|-----------------|---------|
| `many-directories-and-services.yaml` / `.toml` | Many directories, unit files and services from lists, with common values and exceptions | v1.20.0 |
| `chrony-source.yaml` | An additional time source for chrony, checked before it is published | v1.21.0 |
| `rsyslog-dropin.yaml` | An rsyslog rule in a drop-in, checked with `rsyslogd -N1` | v1.20.0 |
| `logrotate-app.yaml` | A logrotate rule for one application log | v1.20.0 |
| `journald-storage.yaml` | A persistent journal with size limits — **see the known limitation below** | v1.19.0 |
| `kernel-module-deny.yaml` | Denies loading a kernel module | v1.19.0 |
| `systemd-timer.yaml` | A periodic job as a service and a timer | v1.19.0 |

**What was measured (x86_64):** on RHEL 9 / 10 and AlmaLinux 9 / 10 with the v1.20.0
release artifact; on Ubuntu 24.04 / 26.04 and Rocky Linux 9 / 10 with a v1.20.0
development build, not with the release artifact. Each recipe was applied,
applied again without change and audited, and its effect was checked. All
checks passed except the one below.

### Known limitation: `journald-storage.yaml`

On **AlmaLinux 9 / 10 and RHEL 9 / 10** this recipe did **not** make the journal
persistent right after `apply`: the check that a journal file exists under
`/var/log/journal` **failed** on all four systems in the v1.20.0 acceptance.
`apply`, the drop-in file, the handler (a restart of `systemd-journald`), the
second run without change and `audit` passed.

- **Cause:** when `/var/log/journal` does not exist yet, restarting
  `systemd-journald` alone may not start persistent storage. The journal then
  stays in `/run/log/journal`, which is lost at a reboot or a crash.
- **Effect:** if the host fails before the journal becomes persistent, the log
  messages of that time may be lost.
- **Other systems:** the same can happen on Rocky Linux and Ubuntu when no
  persistent journal exists yet. The recipe passed there, but whether the
  directory existed before was not recorded.
- **`audit` is not proof:** it compares the drop-in file and the service. A
  clean `audit` does not show that the journal is on disk.

After the first `apply`, run this on the managed host:

```sh
sudo journalctl --flush
```

Then check that the journal really is on disk. The command must list at least
one `system.journal` file:

```sh
sudo sh -c 'ls -l /var/log/journal/*/system.journal'
```

`journalctl --disk-usage` is not enough: it also counts the journal in `/run`.

| Way to recover | Measured on | Not measured on |
|----------------|-------------|-----------------|
| `journalctl --flush` | AlmaLinux 10 | AlmaLinux 9, RHEL 9, RHEL 10, Rocky Linux, Ubuntu |
| Reboot of the host | RHEL 10 | AlmaLinux 9, AlmaLinux 10, RHEL 9, Rocky Linux, Ubuntu |

The recipe itself is unchanged in v1.20.0; a corrected recipe is a candidate for
a later version.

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

## OpenStack 2026.1 all-in-one

[`examples/openstack/`](https://github.com/hagix9/sinter/tree/main/examples/openstack) builds OpenStack 2026.1
on one Rocky Linux 10.2 host (a verification and demo setup, not hardened for production). The
[OpenStack tutorial](/en/tutorials/openstack-aio/overview/) walks through it step by step, with the commands
of the 2026-10-17 real-host acceptance.

:::note[Official recipe collections]
Curated recipe collections (for example a `linux-baseline` set) are a future
product improvement and do not exist yet — this page documents only what
v1.20.0 implements.
:::
