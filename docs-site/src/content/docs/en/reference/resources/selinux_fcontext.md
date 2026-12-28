---
title: selinux_fcontext
description: Declare one local SELinux file context rule with semanage, and apply it to existing files with restorecon.
---

**Purpose:** declare which SELinux type files of a path pattern get, and, if
you ask for it, give that type to the files that exist.

New in v1.25.0.

## Synopsis

```yaml
- id: web-label
  type: selinux_fcontext
  with:
    target: "/srv/web(/.*)?"
    setype: httpd_sys_content_t
    relabel: true
```

```toml
[[resources]]
id = "web-label"
type = "selinux_fcontext"

[resources.with]
target = "/srv/web(/.*)?"
setype = "httpd_sys_content_t"
relabel = true
```

## Parameters

| Parameter | Required | Type | Default | Description |
|-----------|----------|------|---------|-------------|
| `target` | yes | string | — | The path pattern as `semanage fcontext` takes it: absolute, a regular expression, for example `/srv/web(/.*)?` for a directory and everything below it. |
| `setype` | for `present` | string | — | The SELinux type, for example `httpd_sys_content_t`. Not allowed with `state: absent`. |
| `file_type` | no | string | `any` | The files the rule is for: `any`, `file`, `directory`, `link`, `socket`, `pipe`, `char` or `block`. |
| `relabel` | no | boolean | `false` | `true`: also give the files that exist the type the policy says (`restorecon`). Written literally. |
| `state` | no | string | `present` | `present`, or `absent` to remove the local rule. |

- `target` may use variables but not facts, registers or sensitive values. It
  begins with at least one fixed directory; `|` is allowed inside parentheses
  only; `.`, `..`, spaces and a final `/` are refused, and so is a target below
  `/etc/selinux`, `/var/lib/selinux`, `/proc`, `/sys` or `/dev`.
- One resource per `target` and `file_type`.

## What is compared and changed

| On the host | `present` | `absent` |
|---|---|---|
| a local rule for exactly this target, same type | unchanged | removed |
| a local rule for exactly this target, other type | changed; the plan shows both types | removed |
| no local rule, the policy itself has the same rule | unchanged | unchanged |
| no local rule, the policy itself has a rule for exactly this target with another type | **refused** | unchanged |
| neither | added | unchanged |

Rules of the policy itself are never changed or removed. `semanage` would cover
one without a word; Sinter refuses instead.

### What a local rule covers

SELinux does **not** prefer the more specific rule. A local rule goes before
every rule of the policy that has a wildcard: a local `/home/admin(/.*)?` also
decides about `/home/admin/.ssh`, and after a relabel the account can no longer
log in with its key. So these targets are refused, in plan, apply and audit, also
when the local rule is already there:

- one that reaches a `.ssh` directory, `/etc/ssh`, `/etc/pam.d`,
  `/etc/security`, `/etc/systemd`, `/usr/lib/systemd` or `/boot`, or the whole of
  a tree of the operating system such as `/etc`, `/usr`, `/usr/local`, `/var/lib` or
  `/home`;
- the home directory of an account that can log in or has a `.ssh` directory
  (`/srv/app/data(/.*)?` is possible where `/srv/app` is the home);
- one with rules of the policy of another type for the target or something in it,
  for example `/var/lib/pgsql(/.*)?`. The message names the rule for exactly this
  target, or gives the number of rules and one of them;
- one that Sinter cannot compare with the policy: `{m,n}`, `^`, `$`, `(?...)`,
  `\d` and the like.

A `.` in a target stands for any one character, also for `/`: `/etc/shado.` is a rule
for `/etc/shadow`, and `/srv/www.example.com(/.*)?` also for `/srv/www/example.com`. A
target that reaches a rule of the policy only in this way is refused too; write `\.`
for a dot, as in `/srv/www\.example\.com(/.*)?`.

There is no option to override this. Declare a directory of its own, such as
`/srv/www(/.*)?` or `/opt/app/data(/.*)?`, or a single file. The policy of the RHEL
family has a rule of its own for `/srv/www` (`httpd_sys_content_t`): another type
is possible below it, for example for `/srv/www/upload(/.*)?`, not for all of it.

Some rules of the policy are for a name at any place, for example
`/srv/([^/]*/)?ftp(/.*)?`. They reach every directory below `/srv`, so they are no
reason to refuse; in your target the local rule goes before them, and plan and
apply say how many there are. If you have such a directory there, declare it too,
**after** the general target: among local rules the one set last wins.

A target below a path that the policy treats as another one (an equivalence,
for example `/usr/lib64` as `/usr/lib`) is refused, with the path to write
instead: such a rule would never apply.

## Existing files: `relabel`

Without `relabel` the rule counts only for files that are labelled later by
`restorecon` or a relabel of the host; existing files keep their type, and
neither plan nor audit looks at them.

With `relabel: true`, Sinter compares the files at and below the fixed part of
the target (`/srv/web` for `/srv/web(/.*)?`) with the whole policy, and
`apply` corrects them:

- The fixed part must be at least two levels deep and not a whole tree of the
  operating system such as `/var/lib` or `/usr/bin`. If it is a symlink, the
  resource is refused.
- `restorecon -R -x` runs: links get a label themselves and are not followed,
  and other file systems mounted below are left alone.
- **Every** file in that tree gets the type the policy gives it, not only the
  files the pattern matches. Only the type counts, as with `restorecon` by
  hand; a file with a type that the policy lists as customizable (for example
  `container_file_t`) keeps it.
- Do not use it on a tree that untrusted users can write to while it runs.
- If the directory does not exist, there is nothing to relabel; the rule is set.

What Sinter makes after the rule gets its type from the rule. What exists keeps
its label. So declare this resource before the directory and the files, with
`depends_on`; `relabel: true` is for a tree that may exist already. This is needed also
for a directory labelled by hand, for example a container volume with `container_file_t`:
a new file in it gets the type of the policy, not that of the directory. It can also stand
between the directory and the files:

```yaml
- id: web-dir
  type: directory
  with: { path: /srv/web, mode: "0755" }
- id: web-label
  type: selinux_fcontext
  depends_on: [web-dir]
  with: { target: "/srv/web(/.*)?", setype: httpd_sys_content_t, relabel: true }
- id: web-index
  type: file
  depends_on: [web-label]
  with: { path: /srv/web/index.html, content: "hello\n", mode: "0644" }
```

## The state of SELinux

| Host | Result |
|---|---|
| no SELinux (for example Ubuntu) | error: SELinux is not installed |
| SELinux disabled | error: reports Disabled; Sinter does not enable it |
| the state cannot be read | error |
| `semanage` missing | error that names the package `policycoreutils-python-utils` |
| permissive | works; plan and apply say that rules are not enforced now |

None of these is reported as "no change". Sinter never changes the mode.

## Plan, apply and audit

- All three read the policy store, which only root can read: connect as root
  or use `--sudo`. They change nothing except in `apply`; `semanage port -l`
  and the like open the lock file of the policy store.
- `plan` shows the rule before and after and, when the rule is already there,
  how many files would be relabelled. When the rule itself changes, the files
  are compared again after it is set.
- `apply` runs `semanage fcontext` (it reloads the policy; usually some
  seconds, limit 300 seconds) and then `restorecon` (limit 900 seconds), and reads
  everything again. If the relabel fails, the rule is set, the resource fails,
  and the next apply finishes it.
- `audit` reports drift in `rule` and, with `relabel: true`, in `labels`.
- A type that the policy does not have is refused by `semanage` during apply.

## Remote AI (MCP and the tunnel)

Not available through MCP manifests or the ChatGPT tunnel.

## Supported OS

Rocky Linux, RHEL and AlmaLinux 9 and 10. Not on Ubuntu (no SELinux).
