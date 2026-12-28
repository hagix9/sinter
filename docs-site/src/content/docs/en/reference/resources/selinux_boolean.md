---
title: selinux_boolean
description: Set one SELinux boolean, at runtime and persistently, with setsebool.
---

**Purpose:** declare the value of one SELinux boolean (for example
`httpd_can_network_connect`), now and, by default, across reboots.

New in v1.22.0.

## Synopsis

```yaml
- id: httpd-network
  type: selinux_boolean
  with:
    name: httpd_can_network_connect
    value: true
```

```toml
[[resources]]
id = "httpd-network"
type = "selinux_boolean"

[resources.with]
name = "httpd_can_network_connect"
value = true
```

## Parameters

| Parameter | Required | Type | Default | Description |
|-----------|----------|------|---------|-------------|
| `name` | yes | string | — | The boolean's name as `getsebool -a` lists it: an ASCII letter, then letters, digits and `_`, at most 128 bytes. |
| `value` | yes | boolean | — | `true` (on) or `false` (off), written literally. |
| `persist` | no | boolean | `true` | `true`: set the running value and the persistent value (`setsebool -P`). `false`: the running value only. Written literally. |

- `name` may use variables but not facts, registers or sensitive values; it
  is resolved and checked when the recipe is loaded. `value` and `persist`
  must be literal `true` or `false`, so what the resource does is visible in
  the recipe text.
- One resource per boolean; a second one with the same name is a
  validation error.
- Use the boolean's current name. An old alias that `setsebool` still
  accepts is not listed by `getsebool -a` and is refused as unknown.

## Expected behavior

- **Precheck (read-only).** `/usr/sbin/getenforce` must exist and report
  `Enforcing` or `Permissive`. A host without SELinux (for example Ubuntu)
  and a host with SELinux `Disabled` are errors that say why; Sinter never
  reports such a host as already compliant and never enables SELinux.
- **Observation (read-only).** The running value comes from
  `/usr/sbin/getsebool -a` (parsed strictly; a pending value that differs
  from the current one counts as not set). A boolean that the loaded policy
  does not define is an error. With `persist: true` Sinter also reads
  `SELINUXTYPE` from `/etc/selinux/config`, refuses a non-default
  `store-root` in `/etc/selinux/semanage.conf`, and reads the local
  customizations in `/var/lib/selinux/<type>/active/booleans.local`
  (`NAME=0|1` lines, as libsemanage writes them).
- **What is compared.** `runtime`: the running value. `persistent` (only
  with `persist: true`): the boolean's **local customization** in the policy
  store. The policy's own default is not read (that needs `semanage
  boolean -l`, which is not always installed): a boolean without a local
  customization counts as different, so the first apply runs `setsebool -P`
  once even when the policy default already matches. After that the local
  customization exists and the resource is unchanged.
- **Plan** shows the current and the declared values and that
  `/usr/sbin/setsebool` exists when a change is needed.
- **Apply** runs `/usr/sbin/setsebool -P <name> on|off` (or without `-P`
  for `persist: false`) as root, with no shell. `-P` rebuilds and reloads
  the policy, which can take a minute or more; the timeout is 300 seconds
  (60 without `-P`). A non-zero exit is a failure. An exit of zero is not
  trusted on its own: both values are observed again and must be the
  declared ones, otherwise the resource fails. If the tool is killed, times
  out or the connection is lost, the result says the boolean may or may
  not have been changed.
- A second apply changes nothing and runs no `setsebool`.
- **Audit** reports drift in `runtime` and, with `persist: true`,
  `persistent`. A host without SELinux, SELinux disabled, an unknown
  boolean and every failed observation are errors, never drift.

## What Sinter does not do

- It does not enable SELinux or change its mode, relabel files, load
  policy modules, or manage ports or file contexts (see
  [`selinux_port`](/en/reference/resources/selinux_port/) and
  [`selinux_fcontext`](/en/reference/resources/selinux_fcontext/)).
- It does not remove a local customization (there is no `state: absent`).
- With `persist: false` it neither reads nor changes the persistent value;
  the running value returns to it at the next boot or policy reload.

A change notifies handlers like any other resource.

## Privilege

Changing a boolean needs root: connect as root or use `--sudo`. With
`persist: true`, plan and audit read the policy store, which is normally
readable by root only, so they need root (or `--sudo`) as well.

## Sensitive resources

With `sensitive: true` the name and the values are withheld from diffs,
reasons and audit details.

## Remote AI (MCP and the tunnel)

Not available through MCP manifests or the ChatGPT tunnel: a boolean can
weaken SELinux confinement, and the type has not had its own review for
those paths. Apply it from the terminal.

## Supported OS

Rocky Linux, RHEL and AlmaLinux 9 and 10 with SELinux enforcing or
permissive. Not supported on Ubuntu (no SELinux).

This resource is tested against Sinter's scripted target only. **Not
verified on real hosts:** the output and exit codes of `getenforce`,
`getsebool -a` and `setsebool` on every OS, the format and permissions of
`booleans.local`, whether `setsebool -P` writes a local customization
when the value equals the policy default, and how long `setsebool -P`
takes.
