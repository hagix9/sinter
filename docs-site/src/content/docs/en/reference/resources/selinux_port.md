---
title: selinux_port
description: Declare the SELinux type of one TCP or UDP port or range with semanage.
---

**Purpose:** let a confined service use a port that the SELinux policy does not
give it, for example a web server on port 28080.

New in v1.25.0.

## Synopsis

```yaml
- id: web-port
  type: selinux_port
  with:
    port: 28080
    protocol: tcp
    setype: http_port_t
```

```toml
[[resources]]
id = "web-port"
type = "selinux_port"

[resources.with]
port = 28080
protocol = "tcp"
setype = "http_port_t"
```

## Parameters

| Parameter | Required | Type | Default | Description |
|-----------|----------|------|---------|-------------|
| `port` | yes | integer or string | — | A port from 1 to 65535, or a range such as `"28100-28110"`. |
| `protocol` | no | string | `tcp` | `tcp` or `udp`. |
| `setype` | for `present` | string | — | The SELinux port type, for example `http_port_t`. Not allowed with `state: absent`. |
| `state` | no | string | `present` | `present`, or `absent` to remove the local rule. |

- `port` may use variables but not facts, registers or sensitive values.
- One resource per protocol and port (or range).
- The rule says which services may use the port. It opens nothing in the
  firewall and configures no service.

## What is compared and changed

| On the host | `present` | `absent` |
|---|---|---|
| a local rule for exactly this port, same type | unchanged | removed |
| a local rule for exactly this port, other type | changed; the plan shows both types | removed |
| no local rule, the policy itself gives the port this type | unchanged | unchanged |
| no local rule, the policy itself gives the port to another type | **refused** | unchanged |
| a local range that overlaps but is not the same | **refused** | **refused** |
| otherwise | added | unchanged |

Rules of the policy itself are never changed, removed or covered. `semanage`
would cover them without a word: for example `http_port_t` on 8080 would take
that port from `http_cache_port_t`, and services that may use only this type
would lose it. Many ports below 10000 belong to a type in this way (8181, for example, to
`intermapper_port_t`); plan shows it. Use another port. The wide default ranges of the policy
(`unreserved_port_t`, `ephemeral_port_t`, `reserved_port_t`,
`hi_reserved_port_t`) do not count as a conflict.

Over SSH, a local rule of the type `ssh_port_t` is neither removed nor changed:
`sshd` could not listen on that port after its next start. Do that in a run on
the host itself.

To see the types: `semanage port -l`.

## The state of SELinux

As for [`selinux_fcontext`](/en/reference/resources/selinux_fcontext/#the-state-of-selinux):
a host without SELinux, with SELinux disabled, with an unreadable state or
without `semanage` is an error, never "no change"; permissive works and is
said. Sinter never changes the mode.

## Plan, apply and audit

- All three read the policy store, which only root can read: connect as root or
  use `--sudo`. Reading the ports of the policy (`semanage port -l -n`) opens
  the lock file of the store and changes no rule.
- `apply` runs `semanage port` (it reloads the policy; usually some seconds,
  limit 300 seconds) and reads the rules again; the exit code alone is not success.
- `audit` reports drift in `rule`.
- Declare the rule before the service that needs it (`depends_on`).
- A type that the policy does not have is refused by `semanage` during apply.

## Remote AI (MCP and the tunnel)

Not available through MCP manifests or the ChatGPT tunnel.

## Supported OS

Rocky Linux, RHEL and AlmaLinux 9 and 10. Not on Ubuntu (no SELinux).
