---
title: Convert an Ansible Playbook
description: Turn the parts of an Ansible playbook that Sinter can express into a candidate recipe with sinter convert ansible, and get a report of everything else. Works offline.
---

*New in v1.22.0.*

`sinter convert ansible` reads one playbook and writes two new files: a
**candidate recipe** and a **report**. The recipe holds what Sinter can declare
with the same meaning. The report lists every task and handler, including
the ones that were not converted, with the reason.

The command works offline. It does not contact a host, run Ansible, evaluate
Jinja2, or read roles, included files, inventories or variable files. It does not
apply anything.

It is a help for moving step by step, not a replacement for Ansible. Converting
every playbook completely is not a goal: what has no exact counterpart is left
for you to decide, and is never replaced by a `command` resource.

## A small example

```yaml title="site.yml"
- name: Web server
  hosts: web
  become: true
  tasks:
    - name: Install nginx
      ansible.builtin.dnf:
        name: nginx
        state: present

    - name: Add the health page
      ansible.builtin.copy:
        dest: /usr/share/nginx/html/health.html
        content: "ok\n"
        owner: root
        group: root
        mode: "0644"
      notify: Reload nginx

    - name: Allow more connections
      ansible.posix.sysctl:
        name: net.core.somaxconn
        value: "1024"

    - name: Write the main configuration
      ansible.builtin.template:
        src: nginx.conf.j2
        dest: /etc/nginx/nginx.conf

    - name: Start nginx
      ansible.builtin.service:
        name: nginx
        state: started
        enabled: true

  handlers:
    - name: Reload nginx
      ansible.builtin.service:
        name: nginx
        state: reloaded
```

```sh
sinter convert ansible site.yml --output site.sinter.yaml
```

```text
convert ansible: 6 items: 4 converted, 1 partial, 1 unconverted
convert ansible: recipe written to site.sinter.yaml (checked with the recipe loader; not applied)
convert ansible: report written to site.sinter.yaml.convert.json
  partial site.yml:19 task "Allow more connections": sysctl_persistent_file_differs (/etc/sysctl.conf)
  unconverted site.yml:24 task "Write the main configuration": unsupported_module
next: sinter validate site.sinter.yaml; then sinter plan against a test host and review before apply
INCOMPLETE CONVERSION: 2 of 6 items are partial or unconverted; the recipe does not do everything the playbook does (see site.sinter.yaml.convert.json)
```

The exit code is 4, because two items need your attention. This is the recipe,
without its header comment:

```yaml title="site.sinter.yaml"
version: 1
resources:
  # [1] site.yml:5 task "Install nginx" (ansible.builtin.dnf) CONVERTED
  - id: "pkg-nginx"
    type: package
    with:
      name: "nginx"
      state: "present"
  # [2] site.yml:10 task "Add the health page" (ansible.builtin.copy) CONVERTED
  - id: "file-usr-share-nginx-html-health-html"
    type: file
    with:
      path: "/usr/share/nginx/html/health.html"
      content: "ok\n"
      owner: "root"
      group: "root"
      mode: "0644"
    notify: ["handler-reload-nginx"]
  # [3] site.yml:19 task "Allow more connections" (ansible.posix.sysctl) PARTIAL: sysctl_persistent_file_differs (/etc/sysctl.conf)
  - id: "sysctl-net-core-somaxconn"
    type: sysctl
    with:
      name: "net.core.somaxconn"
      value: "1024"
  # [4] site.yml:24 task "Write the main configuration" (ansible.builtin.template) UNCONVERTED: unsupported_module
  # [5] site.yml:29 task "Start nginx" (ansible.builtin.service) CONVERTED
  - id: "svc-nginx"
    type: service
    with:
      name: "nginx"
      state: "running"
      enabled: true
handlers:
  # [6] site.yml:36 handler "Reload nginx" (ansible.builtin.service) CONVERTED
  - id: "handler-reload-nginx"
    type: service
    service: "nginx"
    action: reload
```

- The `sysctl` task is **partial**. Ansible writes `/etc/sysctl.conf` and
  Sinter writes its own file in `/etc/sysctl.d`. A line that Ansible left in
  `/etc/sysctl.conf` can win at the next boot; see
  [Which file wins at boot](/en/reference/resources/sysctl/#which-file-wins-at-boot).
- The `template` task is **not converted**. Write a
  [`template`](/en/reference/resources/template/) resource by hand.

## Usage

```sh
sinter convert ansible <PLAYBOOK> --output <RECIPE> [--report <REPORT>]
```

| Argument | Meaning |
|---|---|
| `<PLAYBOOK>` | The playbook: a local file of at most 1 MiB with one YAML document. YAML anchors and aliases are refused, and so is a symbolic link. |
| `-o`, `--output <RECIPE>` | Required. The new recipe file. |
| `--report <REPORT>` | The new report file (JSON). Default: the recipe name followed by `.convert.json`. |

**Existing files are never overwritten.** If the recipe or the report already
exists, the command stops with exit code 2 and writes nothing. To convert again,
choose a new name or remove the old files.

Both files are written with mode 0600. Their directory must belong to you and
must not be writable by group or others. File names must be printable ASCII
without spaces and must not start with a dot.

The recipe contains values from the playbook, such as the `content` of a
`copy` task. If the playbook holds a secret in plain text, so can the recipe. The
`password` of a `user` task is never copied.

### Exit codes

| Code | Meaning | Files |
|---|---|---|
| 0 | Every item was converted. | both written |
| 2 | The command line, the playbook or an output path was refused. | nothing written |
| 4 | At least one item is partial or not converted. | both written |
| 5 | A file could not be written, or the generated recipe did not load. | the message says what was written |

## Read the report

Each task, handler, block, include, role and imported playbook is one item with
one status:

| Status | Meaning | What you do |
|---|---|---|
| `converted` | The recipe declares the same end state. | Read the notes. |
| `partial` | A resource was written, but it does not do everything the task does. `reasons` names what is missing. | Decide whether the difference matters, and add what is missing. |
| `unconverted` | Nothing was written for this item. `reasons` says why. | Write it by hand, or leave it in Ansible. |

The terminal shows the partial and unconverted items. **Notes are only in the
report.** They describe differences that can matter on some hosts, also for
converted items, so read them even when the exit code is 0. With
[jq](https://jqlang.org/):

```sh
jq -r '.items[] | "\(.line) \(.status) \(.name): \([.notes[].code] | join(", "))"' site.sinter.yaml.convert.json
```

```text
5 converted Install nginx: package_backend_by_target, package_weak_deps_host_default
10 converted Add the health page: parents_not_created, handler_runs_at_end_of_apply
19 partial Allow more connections:
24 unconverted Write the main configuration:
29 converted Start nginx: systemd_only
36 converted Reload nginx:
```

The `text` next to each note code explains it. `play_notes` tells you
which options to use when you run the recipe, for example `--sudo` when the play
has `become: true`.

## What to do next

1. Read the report. Complete the partial items and write the missing ones.
2. Check the recipe. This contacts no host:

   ```sh
   sinter validate site.sinter.yaml
   ```

   ```text
   ok: 4 resource(s), 1 handler(s), 0 var(s)
   ```

3. Compare it with a test host. `plan` changes nothing:

   ```sh
   sinter plan site.sinter.yaml --host web01.example.com --sudo
   ```

   `hosts` is not converted. Name the host with `--host`, or use an
   [inventory](/en/reference/cli/#multiple-hosts) and add `targets` to the recipe.
4. Read every change in the plan. On a host that Ansible already configured, a
   change you did not expect usually means a difference to look at.
5. Run `apply` on the test host, then `audit`.

## Modules that are converted

Short names (`copy`) and full names (`ansible.builtin.copy`) both work. A
task with an argument that Sinter cannot reproduce is not converted, even if
its module is in this table.

| Ansible module | Sinter resource | Conditions and usual result |
|---|---|---|
| `package`, `apt`, `dnf`, `yum` | `package` | One resource per package name. `latest`, versions, patterns and package groups are not converted. |
| `dnf` with one `@module:stream` | `dnf_module` | Partial: the default profile is not installed. |
| `copy` | `file` | `content`, or a `src` that is a regular file in `files/` or beside the playbook. Directories and Ansible Vault files are not converted. |
| `file` | `directory`, `link`, `file` | `state` `directory`, `link`, `touch` or `absent`. `recurse: true` is not converted. `touch` is partial unless both timestamps are `preserve`. |
| `lineinfile` | `file_merge` | An exact line, or a `regexp` that names one key, such as `^workers\s*=`. |
| `blockinfile` | `file_merge` | Partial with Ansible's marker lines; see below. |
| `service`, `systemd`, `systemd_service` | `service` | `started`, `stopped`, `enabled`; `masked` for the systemd modules. `restarted` and `reloaded` only in a handler. |
| `user` | `user` | Partial unless `create_home: false`. Also partial with a `password`, or with `groups` without `append: true`. |
| `group` | `group` | An existing group is never renumbered. |
| `hostname` | `hostname` | Always partial: only the static name is set. |
| `yum_repository` | `dnf_repository` | Partial, because Sinter keeps keys that the task does not name. Removal is converted. |
| `ansible.posix.sysctl` | `sysctl` | Always partial: another file is written. |
| `ansible.posix.seboolean` | `selinux_boolean` | Without `persistent: true` only the running value is set, as in Ansible. |
| `community.general.ini_file` | `ini_file` | One option. Without a section it becomes `file_merge`. Removing a whole section is not converted. |
| `community.general.timezone` | `timezone` | `name` only. |
| `community.general.modprobe` | `kernel_module` | Loading only, without `params`. Partial with `persistent: present` or `absent`. |
| `community.general.kernel_blacklist` | `kernel_module` | Always partial: another file is written. Removal is not converted. |

A handler is converted when it uses `service`, `systemd` or `systemd_service`
with `state: restarted` or `state: reloaded`. If a task notifies a handler that
was not converted, the task is partial.

## Differences to know

### Weak dependencies

Ansible's `dnf` module installs weak dependencies unless the task says
otherwise. Sinter leaves the choice to the host's `dnf.conf`. The result differs
only on a host with `install_weak_deps=False`. The converter adds no field
and writes the note `package_weak_deps_host_default`. To get Ansible's
behaviour, add `install_weak_deps: true` to the resource; see
[Weak dependencies and Recommends](/en/reference/resources/package/#weak-dependencies-and-recommends).

### Blocks that Ansible already wrote

Sinter marks a block with its own lines (`BEGIN` / `END SINTER MANAGED BLOCK`).
It does not recognise a block with Ansible's default marker, and adds a
second one. Before the first `apply`, remove Ansible's block from the file or
change its marker lines to Sinter's, with the name in the resource's `marker`
field. For this reason the item is partial (`block_marker_differs`). A task that removes a block with Ansible's marker is
not converted.

### Repositories without signature checks

A `yum_repository` task with `gpgcheck: false` or `repo_gpgcheck: false` is not
converted (`package_trust_allowance_required`). Sinter accepts such a setting
only when the resource declares `accept_risk: [package-trust]` **and** you run
`plan` and `apply` with `--accept-risk package-trust`. The converter never
writes `accept_risk` itself: this is the administrator's decision. The same applies to
other settings that weaken package signature or TLS checks. See
[accept_risk](/en/reference/recipe-format/#accept_risk-v1220).

### Several tasks for one object

A recipe declares each object once. If two tasks declare the same package,
service or whole file, neither is converted (`duplicate_target`). This includes
two `ini_file` tasks for one file: write one `ini_file` resource with both
settings. A task that edits a part of a file that an earlier `copy` task writes
is not converted either (`sinter_validation_failed`): put the final text in the
`file` resource.

## What is not converted

- Roles, `include_*`, `import_*` and imported playbooks. They are listed, not read.
- Every play after the first one. Convert it from a playbook of its own.
- Tasks with Jinja2 (`{{ … }}`) in their arguments. No variable is resolved.
- Tasks with `when`, `loop`, `with_*`, `until`, `ignore_errors`, `delegate_to`,
  `changed_when`, `environment` and similar keywords. Accepted are `name`, `notify`,
  `no_log`, `tags`, `become` as root, and `register` (partial).
- `block`, `rescue` and `always`, and every task inside them.
- `command`, `shell`, `template`, `cron` and every module that is not in the table.
- Arguments in the `key=value` form. Write them as a YAML map first.
- All tasks of a play that uses a keyword such as `serial`, `strategy`,
  `environment`, `collections` or a `become_user` other than `root`, because it can
  change what each task does.

A file that is not a playbook, such as the `tasks/main.yml` of a role, is refused
with exit code 2.

## Limits

- The conversion rules follow the behaviour that Ansible **documents**. The
  results were not compared with a run of Ansible.
- `converted` means that the recipe declares the same end state. It does not prove that the
  playbook and the recipe behave the same on every host. Always check the plan.
- Sinter stops at the first resource that fails, and runs notified handlers once at the
  end of `apply`.
- A module of your own with the name of a standard one, for example in
  `library/`, is not detected.
