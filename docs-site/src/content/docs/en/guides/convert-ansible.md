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
Jinja2 (only [plain references](#variables-and-loops) are looked up), or read
roles, included files, inventories or variable files. It does not apply
anything.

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
  # [4] site.yml:24 task "Write the main configuration" (ansible.builtin.template) UNCONVERTED: template_not_converted (the template uses {{ ansible_processor_vcpus }}; write a template resource with recipe variables)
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
- The `template` task is **not converted**: its template uses a fact. Write a
  [`template`](/en/reference/resources/template/) resource by hand.

## Usage

```sh
sinter convert ansible <PLAYBOOK> --output <RECIPE> [--report <REPORT>]
                       [--firewalld-plugin [--plugin-root <DIR>]]
```

| Argument | Meaning |
|---|---|
| `<PLAYBOOK>` | The playbook: a local file of at most 1 MiB with one YAML document. YAML anchors and aliases are refused, and so is a symbolic link. |
| `-o`, `--output <RECIPE>` | Required. The new recipe file. |
| `--report <REPORT>` | The new report file (JSON). Default: the recipe name followed by `.convert.json`. |
| `--firewalld-plugin` | Convert `firewalld` tasks to resources of the plugin; see [Firewall rules](#firewall-rules). |
| `--plugin-root <DIR>` | With `--firewalld-plugin`: where the plugin is installed, as for `sinter plan`. |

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
10 converted Add the health page: handler_runs_at_end_of_apply
19 partial Allow more connections:
24 unconverted Write the main configuration:
29 converted Start nginx: systemd_only
36 converted Reload nginx:
```

### What the report does not know

`summary.levels` keeps four questions apart:

| Field | Question |
|---|---|
| `written` | How many items gave a resource or a handler, some with a named difference? |
| `same_meaning` | How many of them declare the same end state? |
| `purpose_reached` | Does the recipe do on your host what the playbook is for? Always `not_checked`. |
| `confirmed_on_host` | Was that seen on a real host? Always `not_checked`. |

The converter contacts no host, so it cannot answer the last two. A package
may not exist on your release, or a path may hold something else than the playbook
says. `sinter plan` and `sinter apply` on a test host answer them.

### Notes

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
| `package`, `apt`, `dnf`, `yum` | `package` | One resource per package name. `latest`, versions, patterns and package groups are not converted. A removal is partial; see [Removing packages](#removing-packages). |
| `dnf` with one `@module:stream` | `dnf_module` | Partial: the default profile is not installed. |
| `copy` | `file` | `content`, or a `src` that is a regular file in `files/` or beside the playbook. Directories and Ansible Vault files are not converted. |
| `file` | `directory`, `link`, `file` | `state` `directory`, `link`, `touch` or `absent`. `recurse: true` is not converted. `touch` is partial unless both timestamps are `preserve`. `absent` is partial; see [Removing files](#removing-files). |
| `lineinfile` | `file_merge` | An exact line, or a `regexp` that names one key, such as `^workers\s*=`. `^workers=` is partial, because Sinter also finds the key with blanks before the `=`. |
| `blockinfile` | `file_merge` | Partial with Ansible's marker lines; see below. |
| `service`, `systemd`, `systemd_service` | `service` | `started`, `stopped`, `enabled`; `masked` for the systemd modules. `restarted` and `reloaded` only in a handler. |
| `user` | `user` | Partial unless `create_home: false`. `expires` and `password_expire_*` work too; see [Account expiry](#account-expiry). Also partial with a `password`, or with `groups` without `append: true`. |
| `group` | `group` | An existing group is never renumbered. |
| `hostname` | `hostname` | Always partial: only the static name is set. |
| `yum_repository` | `dnf_repository` | Partial, because Sinter keeps keys that the task does not name. Removal is converted. |
| `ansible.posix.sysctl` | `sysctl` | Always partial: another file is written. |
| `template` | `file` | Only a template that needs no Jinja2; see [Templates](#templates). |
| `ansible.posix.authorized_key` | `directory` and `file_merge` | Only adding public keys; see [SSH keys](#ssh-keys). |
| `ansible.posix.seboolean` | `selinux_boolean` | Without `persistent: true` only the running value is set, as in Ansible. |
| `community.general.sefcontext` | `selinux_fcontext` | Adding a rule is always partial; see [SELinux rules](#selinux-rules). |
| `community.general.seport` | `selinux_port` | Always partial; see [SELinux rules](#selinux-rules). |
| `get_url` | `file` | Only `https` with a SHA-256 in the task; see [Downloads and archives](#downloads-and-archives). |
| `community.general.ini_file` | `ini_file` | One option. Without a section it becomes `file_merge`. Removing a whole section is not converted. |
| `community.general.timezone` | `timezone` | `name` only. |
| `community.general.modprobe` | `kernel_module` | Loading only, without `params`. Partial with `persistent: present` or `absent`. |
| `community.general.sudoers` | `file` | A file in `/etc/sudoers.d/`, checked with `visudo`. |
| `ansible.posix.firewalld` | `firewalld.*` | Only with `--firewalld-plugin`; see [Firewall rules](#firewall-rules). |
| `community.general.kernel_blacklist` | `kernel_module` | Always partial: another file is written. Removal is not converted. |

A handler is converted when it uses `service`, `systemd` or `systemd_service`
with `state: restarted` or `state: reloaded`. If a task notifies a handler that
was not converted, the task is partial. Since v1.25.0 `listen` works too, and so does a
handler name with a loop item (`notify: Restart {{ item }}`).

## Variables and loops

*New in v1.25.0.* A loop over a list that is written in the playbook becomes one
resource per item. A plain reference to a variable from the `vars` of the play is
replaced by its value:

```yaml title="users.yml"
- hosts: all
  become: true
  vars:
    admins:
      - { name: alice, uid: 2001 }
      - { name: bob, uid: 2002 }
  tasks:
    - name: Admin accounts
      ansible.builtin.user:
        name: "{{ item.name }}"
        uid: "{{ item.uid }}"
        create_home: false
      loop: "{{ admins }}"
```

```yaml title="users.sinter.yaml"
  - id: "user-alice"
    type: user
    with:
      name: "alice"
      uid: 2001
      create_home: false
  - id: "user-bob"
    type: user
    with:
      name: "bob"
      uid: 2002
      create_home: false
```

- Loops: `loop`, `with_items`, `with_list`, `with_dict` and
  `loop: "{{ name | dict2items }}"`. `loop_control` may set `loop_var` and `label`.
  If one item cannot be converted, the whole task is not converted, and the
  reason names the item. Several `ini_file` options of one file become one resource.
- References: `{{ name }}`, `{{ name.key }}` and `{{ name['key'] }}`, also inside a
  text such as `"{{ doc_root }}/index.html"`. Filters and expressions are not
  evaluated.
- Play variables are used only when nothing in the playbook can override them. With
  `roles`, `vars_files`, `set_fact`, `include_vars`, or included files, they are not
  used. A value given with `ansible-playbook -e` is not known to the converter; the
  note `play_vars_resolved` marks the items that depend on this.
- A variable with a name such as `db_password` or `api_token` is never copied into
  the recipe. Use a [secret](/en/reference/recipe-format/) instead.
- Quote file modes in variables (`"0644"`). An unquoted `0644` is not converted.

## Conditions, blocks and short forms

These work since v1.25.0:

- `when` becomes `when:` if it only compares the OS family (`RedHat`, `Debian`),
  the distribution, or its major version with a fixed value. You can join
  comparisons with `and`, `or` or a list. For numbers, write
  `ansible_distribution_major_version | int >= 9`.
- A `block` that only groups tasks passes its `when`, `tags` and `become` on to
  the tasks. The block counts as converted only when all its tasks are.
- Arguments such as `dnf: name=httpd state=present` are read like a YAML map.
  Free text, backslashes and quotes inside a value are not converted.
- A symbolic mode is converted when it sets user, group and others with `=`,
  for example `u=rw,g=r,o=r`. Modes with `+` or `-` are not.

## Differences to know

### Removing files

Ansible's `file` with `state: absent` removes whatever is at the path, also a
directory with everything in it, or a symbolic link. Sinter removes one regular
file, and stops with an error at anything else, already in `plan`. Since
v1.25.0 such a task is therefore **partial** (`removes_regular_file_only`): check
what is at the path.

- A symbolic link: write a `link` resource with `state: absent`.
- An empty directory: write a `directory` resource with `state: absent`.
- A directory with content: Sinter never removes it. If the playbook itself uses the
  path as a directory, the task is not converted (`directory_removal_not_supported`).

### Removing packages

Ansible's package manager also removes what depends on the package. Sinter removes
exactly the package you name, and stops with an error when another installed package
depends on it. For example, `httpd` on Rocky Linux 9 stays because `mod_http2` depends on
it. Since v1.25.0 a removal is therefore **partial** (`package_dependents_not_removed`).
Put a `package` resource with `state: absent` for each dependent package before it; the
error names them.

### SELinux labels of new files

Ansible gives a file it creates the SELinux type that the policy names for its path, and
since v1.25.0 Sinter does the same. An existing file keeps its label with both. The SELinux
*user* can differ (`system_u` or `unconfined_u`): it does not decide what a service may read in the policy of
Enterprise Linux, and `restorecon` leaves it as it is.

### SELinux rules

*New in v1.25.0.* A `sefcontext` task becomes a
[`selinux_fcontext`](/en/reference/resources/selinux_fcontext/) resource, and a `seport` task
one [`selinux_port`](/en/reference/resources/selinux_port/) resource per port or range.

- **The rule alone does not change files that exist**, in Ansible and in Sinter. Playbooks
  usually run `restorecon` next. If the task right after `sefcontext` runs
  `restorecon -R` on exactly the same tree, it becomes `relabel: true` of the rule. Without
  `-x` that item is partial, because Sinter stays on one file system. No other command is
  converted.
- If the SELinux policy itself gives the port to another type, Ansible covers that with a
  local rule. Sinter refuses in `plan`. For example, `8080` belongs to `http_cache_port_t`.
  This is why `seport` is always partial.
- A path pattern is partial for the same reason: Sinter refuses one that would cover rules of
  the policy with another type, or a `.ssh` directory. A directory of its own, such as
  `/srv/app(/.*)?`, gives the same result as Ansible.
- Removing a port is partial too: Sinter removes the local rule whatever its type is.
- `substitute`, `seuser`, `selevel`, the type `<<none>>`, the protocols `sctp` and `dccp`, and
  `reload: false` are not converted.

### Account expiry

*New in v1.25.0.* `expires` of a `user` task is a number of seconds. Both tools keep only
the day in UTC, so `4070952000` becomes `expires: "2099-01-01"`, and a negative number
becomes `expires: never`.

A day that is not in the future on the day you convert is not converted
(`user_expires_past`). Ansible would end the account at once. If you want that, write
`expires: expired` yourself.

The rules for the age of the password are converted too: `password_expire_min`,
`password_expire_max`, `password_expire_warn` and `password_expire_account_disable` become
`min_days`, `max_days`, `warn_days` and `inactive_days` of `password_aging`, with the same
numbers. `-1` empties the field, and a field that the task does not name stays as it is.

Neither is converted for `root` (`user_root_never_expires`): Sinter never gives `root` an end
or a password age.

### Downloads and archives

*New in v1.25.0.* A `get_url` task becomes a `file` resource with `url` and `sha256` if the
task has an `https` address and the digest itself:

```yaml
    - name: Get the settings
      ansible.builtin.get_url:
        url: https://downloads.example.com/app.conf
        dest: /etc/app.conf
        checksum: sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
        mode: "0644"
```

| Task | Result |
|---|---|
| no `checksum` | not converted (`download_checksum_missing`): add the SHA-256 and convert again |
| another algorithm, or the address of a checksum file | not converted (`download_checksum_unsupported`): look the SHA-256 up once |
| `http`, or an address with a query, a user name or a password | not converted (`download_url_refused`) |
| `headers`, `url_username`, `url_password`, client certificates | not converted (`download_request_option`): get the file on the controller and use `source` |
| `validate_certs: false` | not converted: Sinter always checks the certificate |
| `dest` is a directory | not converted: write the full path |

The managed host downloads with `curl`, without a proxy, and at most 100 MiB in 300 seconds. See
[`file`](/en/reference/resources/file/) to change these limits.

`unarchive` is **never converted**. Ansible unpacks over a directory that exists, keeps what is
in it, and checks no digest. Sinter unpacks a tar archive with a known SHA-256 into a new directory.
Write a [`directory`](/en/reference/resources/directory/) resource with `archive` and
`sha256`; the report says what else the task needs.

### Firewall rules

*New in v1.25.0.* Firewall rules are resources of the plugin `firewalld`, not
built-in ones. A recipe with them loads only where the plugin is installed, so you must ask
for them:

```sh
sinter plugin install firewalld@0.3.0
sinter convert ansible site.yml --output site.sinter.yaml --firewalld-plugin
```

If the plugin is not installed, the command stops with exit code 2 and writes
nothing. For `plan` and `apply` the plugin also needs your permission to change things. The
report names the exact command (`play_notes`). See
[Resource plugins](/en/reference/resource-plugins/).

The plugin always sets the running **and** the permanent configuration:

| Task | Result |
|---|---|
| `permanent: true` and `immediate: true`, with a `zone` | converted |
| `permanent: true` only | partial: Sinter also changes the running firewall at once |
| no `permanent: true` | not converted: the rule would outlive a restart |
| no `zone` | partial: the recipe names `public`. Check the default zone of the host |
| `rich_rule`, `masquerade`, `port_forward`, `icmp_block`, `target`, `timeout` | not converted |

Services, ports, port ranges (opening only), protocols, sources, interfaces and
zones are converted. The `firewalld` service must be running.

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

### Templates

A `template` task becomes a `file` resource when the template needs no Jinja2:

- Without any `{{ }}`, `{% %}` or `{# #}`, the template file itself is the `source`.
- With nothing but [plain references](#variables-and-loops) (`{{ http_port }}`),
  the finished text is the `content`. Change the values in the recipe from now on.

Every other template is reported (`template_not_converted`) with the variables
and statements it uses. Write a
[`template`](/en/reference/resources/template/) resource for it. A text that
could hold a secret is never copied into the recipe.

### SSH keys

An `authorized_key` task becomes the user's `.ssh` directory and one exact line
per key in `authorized_keys`. Only public keys written in the playbook are
converted.

- If the user is not created with a `home` by an earlier task, the path below
  `/home` is an assumption and the item is partial. Check it.
- A line with the same key but other options or another comment stays in the
  file. Remove it if its options must not apply any more.
- `state: absent` and `exclusive: true` are not converted: a key left behind
  would still give access. Remove such keys by hand, or declare the whole file.

## Write it by hand

For many tasks that are not converted, Sinter reaches the same purpose in another way. These
recipes in
[`examples/from-ansible/`](https://github.com/hagix9/sinter/tree/main/examples/from-ansible)
show how. Each file explains what is different. They were applied to real hosts with
Rocky Linux 9 or Ubuntu 24.04.

| In the playbook | Recipe | How Sinter does it |
|---|---|---|
| `unarchive` or `get_url`, `file` with `recurse`, an init script, `wait_for` | `tomcat.yaml` | A new directory for each version, settings and data outside it, a systemd unit, a check in `audit` |
| `rpm_key`, `yum_repository` | `rpm-vendor-repo.yaml` | The key as a file with a SHA-256, valid for this repository |
| `apt_key`, `apt_repository`, `deb822_repository` | `apt-vendor-repo.yaml` | The same, with `Signed-By` |
| `user` with `expires` in the past or `password_expire_*` | `account-rules.yaml` | A day, and `password_aging` |
| `sefcontext`, `restorecon`, `seport` | `web-directory-selinux.yaml` | Directory, rule, then files: no relabelling after each change |
| `lineinfile`, `replace`, `blockinfile` with a pattern | `one-setting.yaml` | A key, a marked block, or a file of your own in a `.d` directory |
| `template` with a loop over hosts | `load-balancer.yaml` | A list in `vars` and a template with `syntax: 2` |
| `mount` | `data-disk.yaml` | A systemd mount unit |

## What is not converted

- Roles, `include_*`, `import_*` and imported playbooks. They are listed, not read.
- Every play after the first one. Convert it from a playbook of its own.
- Tasks with Jinja2 (`{{ … }}`) in their arguments, except for
  [plain references to literal values](#variables-and-loops). Facts are not resolved.
- Conditions (`when`), except for [comparisons of the OS](#conditions-blocks-and-short-forms).
- Loops over anything but a literal list, and tasks with `until`, `ignore_errors`, `delegate_to`,
  `changed_when`, `environment` and similar keywords. Accepted are `name`, `notify`,
  `no_log`, `tags`, `become` as root, and `register` (partial).
- Blocks with `rescue`, `always` or keywords such as `environment`, and every task inside them.
- `command` and `shell` (except for [`restorecon` after a rule](#selinux-rules)), `unarchive`, `cron`, `firewalld` without `--firewalld-plugin`, templates that need Jinja2, and every module that is not in the table.
- All tasks of a play that uses a keyword such as `serial`, `strategy`,
  `environment`, `collections` or a `become_user` other than `root`, because it can
  change what each task does.

A file that is not a playbook, such as the `tasks/main.yml` of a role, is refused
with exit code 2.

## Limits

- The conversion rules follow the behaviour that Ansible **documents**. The
  recipes of seven playbooks were compared with a run of Ansible on Rocky Linux 9 and Ubuntu 24.04
  (v1.25.0), not every module and argument.
- `converted` means that the recipe declares the same end state. It does not prove that the
  playbook and the recipe behave the same on every host. Always check the plan.
- Sinter stops at the first resource that fails, and runs notified handlers once at the
  end of `apply`.
- A module of your own with the name of a standard one, for example in
  `library/`, is not detected.
