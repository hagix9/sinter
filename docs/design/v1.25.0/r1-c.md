# v1.25.0 development R1, track C: conversion of Ansible playbooks

State: the five parts of the task are done, part 4 only in small (five more
official cases). Details and figures: [ansible-convert.md](ansible-convert.md); the
cases: [ansible-cases.md](ansible-cases.md); rules of the converter:
[../v1.22.0/ansible-convert.md](../v1.22.0/ansible-convert.md).

## 1. Decisions

| Decision | Reason |
|---|---|
| Four levels in ledger, tool, overview and report: syntax, meaning, purpose, seen on Linux. Completely converted = meaning and purpose | IA-02: output, even with the same words, is not the goal |
| The converter says `not_checked` for purpose and host | It knows the playbook, not the host |
| Removing a path is partial; not converted when the path is a directory for certain (it ends with `/`, or the play names something below it) | Sinter removes only a regular file here. No recursive removal was added |
| Removing a package is partial | Sinter stops when another package depends on it; seen with `httpd` |
| A file created outside `/etc` is partial | Its SELinux type can differ; seen as 403 from nginx |
| `--firewalld-plugin`, and `--plugin-root` only with it | Ruling of the Owner. Without the option the tasks stay unconverted, as before |
| A firewalld task for the running rules only is not converted | The plugin always writes the permanent rules too |
| No `restorecon` command is written | The converter never writes a command; the report names it |

## 2. Cases that changed, and why

Every case with complete output was checked against what the engine does, and 46
of them on Linux.

| Case | Before R1 | Now | Why |
|---|---|---|---|
| `file-remove-tree` | converted | partial, not reached | The path is a directory; plan and apply stop |
| `file-remove` | converted | partial, reached | True for a regular file only |
| `pkg-remove` | converted | partial, not reached | `mod_http2` depends on `httpd` |
| `base-ntp`, `base-ntp-doc` | converted | converted, not reached | EL 9 has no package `ntp`; Ansible fails too |
| `pkg-module-stream` | partial | partial, not reached | Enables the stream, installs no profile |
| `file-copy-backup` | partial | partial, not reached | No old copy stays beside the file |
| `user-remove` | partial | partial, not reached; by hand "partly" instead of "yes" | The home directory stays |
| `krn-sysctl-remove` | partial | partial, not reached | The line in `/etc/sysctl.conf` stays |
| `repo-yum-remove` | partial | partial, not reached | Nothing cleans the metadata |
| `web-lamp7-httpd` | partly | partial, not reached | EL 9 has no package `php-mysql`; Ansible fails too |
| `fw-service`, `fw-port-closed`, `fw-port-range`, `fw-zone-service` | not converted | partial, reached | New option; the running rules change too |
| `fw-new-zone` | not converted | converted, reached | New option |
| `fw-interface` | not converted | partial, not run | New option; no second interface in the guests |
| `fw-source` | not converted | not converted | Running rules only; the reason is new |
| `web-doc-unit-loop` | partly | converted, reached | `notify` with a loop item |
| `web-doc-listen` | not converted | partly, 2 of 3 items | `listen` |
| `web-tomcat`, `web-jboss`, `db-lamp7-mariadb` | partly | partly, one task more | Firewall option |
| `fw-protocol`, `fw-forward`, `fw-icmp-block`, `fw-zone-target`, `fw-port-redirect` | – | new | More official cases; four of them need new resources of the plugin |

Our own playbook 13 went from 7 to 6 converted tasks (the page below `/srv/www`),
and in the fixtures 01 and 10 three package removals became partial. These are the only
expectations of older tests that changed, each because the earlier claim was wrong.

### 2.1 After the merge of tracks E and F

| Case | Before | Now | Why |
|---|---|---|---|
| `sel-fcontext` | not converted | partial, not reached | A target with rules of the policy would be refused. The rule alone labels no file that exists, in both tools (seen) |
| `sel-port` | not converted | partial, reached (seen) | A port of the policy (8080) would be refused; 8888 is none |
| `user-expiry` | not converted | not converted | The day of the example is in 2015; the reason says so |
| `deploy-download` | not converted | not converted | The example uses `http` |
| `deploy-unpack`, `deploy-unpack-url` | not converted | not converted | Ansible merges into an existing directory and knows no digest |
| `user-password-age` | by hand partly | by hand yes | `password_aging` exists since v1.22.0; only the converter lacks it |
| `web-tomcat`, `web-jboss`, `web-wp7-app`, `repo-apt-key-file` | partly / not | the same counts | `http`, no digest, a query in the address; the reasons are new |

Decisions: `seport` and `sefcontext` (present) are always partial, because Sinter refuses to cover rules
of the policy; which ones depends on the host. A `restorecon` command is taken into the rule only right after it and
for exactly its tree; no command is ever written. An expiry in the past is not
turned into `expired`. `unarchive` is never converted.

## 3. Results on Linux

Section 8 of [ansible-convert.md](ansible-convert.md). Jobs: `ccmp-rocky9b`,
`ccmp-ubuntu2404b`, `ccmp-rocky9-f`, `ccmp-ubuntu2404-f`, `ccmp-rocky9-g`. The run
`ccmp-ubuntu2404` is not valid for the playbooks 01, 12 and 13 (the inventory lacked their
groups), and `ccmp-rocky9` was stopped before a guest existed (not enough memory on the
host). The raw results are in the audit evidence, without text of the official
sources.

Job `cnew3` for the features of tracks E and F: section 8.6 there. `cnew` and `cnew2` ran nothing.

## 4. Not verified

The conversions of section 2.1 on other systems than Rocky Linux 9, and with an engine
built from the merged tree.

Section 9 of [ansible-convert.md](ansible-convert.md). Also: the engine in the guests was built from an earlier
commit with the same engine sources; the converter ran only on macOS; the whole test suite and the
documentation site were not run here. `release.tests.test_acceptance_v122_groups`: its classes
`Static` and `RealBinary` pass, the class `Groups` did not end within 50 minutes on the
busy Mac.

## 5. Hand-over

**Conversions to the features of the other tracks** (done, section 2.1; still open: the SELinux
mode, keys and packages from an address, `password_expire_*`)

| Track | Cases that profit |
|---|---|
| E: account expiry, password age | `user-expiry`, `user-password-age` |
| E: SELinux | `sel-enforcing`, `sel-fcontext`, `sel-port`, the SELinux tasks of `web-wp7-app`; if a file can get the policy type, `selinux_type_not_set` can go |
| F: download with checksum | `deploy-download`, the key and package cases with a URL (`repo-rpm-key`, `repo-deb822-key`, `pkg-rpm-url`, `pkg-deb-url`), `web-tomcat`, `web-jboss`, `web-wp7-app`, `db-rabbitmq` |
| F: unpacking | `deploy-unpack`, `deploy-unpack-url`, the archives of `web-tomcat`, `web-jboss`, `web-wp7-app` |

A `get_url` without `checksum` must stay unconverted.

**Decisions of the Owner still open**

1. Should Sinter give a new file the SELinux type of the policy, as Ansible does?
   Recommended: yes, as part of the SELinux work. It changes what `file` does on a host
   with SELinux, so it was not done here.
2. Roles, static imports and several plays: a design first.
3. Public keys from `.pub` files beside the playbook (3 cases).
4. The order of the proposals in section 5 of [ansible-convert.md](ansible-convert.md).
