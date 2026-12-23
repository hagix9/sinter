---
title: link
description: Manage a symbolic link.
---

**Purpose:** ensure a symbolic link at `path` points to `target` — or is
absent.

## Synopsis

```yaml
- id: vimrc
  type: link
  with:
    path: /etc/vim/vimrc.local
    target: /opt/myapp/vimrc.local
```

## Parameters

| Parameter | Required | Type | Default | Description |
|-----------|----------|------|---------|-------------|
| `path` | yes | string (absolute path) | — | Symlink path. |
| `target` | when `present` | string | — | Link target. Required when `state` is `present`. |
| `state` | no | string | `present` | `present` or `absent`. |
| `on_conflict` | no | string (literal) | `replace` | *v1.18.0+.* `refuse`: when the object exists and differs, `plan` reports a conflict and `apply` fails this resource before any change. See [Restore fields](/en/reference/recipe-format/#restore-fields-v1180). |

## Expected behavior

- `present`: creates the symlink if absent, or re-points an existing symlink
  whose target differs.
- `absent`: removes the symlink. Refuses to remove non-symlink objects as a
  link.
- A symlink that really changes a systemd manager input (a unit file, drop-in,
  alias/mask/`.wants`/`.requires` link, or `system.conf`) makes Sinter run
  `systemctl daemon-reload` automatically before the next service or handler
  that needs it, and at the end of a successful apply. See
  [service](/en/reference/resources/service/#automatic-manager-synchronization).

## Idempotency

Fully idempotent — a symlink already pointing at `target` is left alone.

## Failure behavior

- `path` is an existing non-symlink (file, directory) → failure; Sinter will
  not replace it implicitly.
- Unexpected symlinks in the *parent* path are rejected before mutation.
- A new link is created with `ln -sT`, so a directory symlink already sitting
  at the link path cannot make the link appear inside the directory it points to.

## Platform notes

Applies to all supported targets. Link creation uses the same parent-path trust
boundary as [`file`](/en/reference/resources/file/#trust-boundary).
A link directly in a directory other accounts can write to is refused, also
when the resource declares the allowance
[`writable-parent`](/en/reference/recipe-format/#writable-parent) (it may be
declared on `link`, but covers whole files only).

## Related

[file](/en/reference/resources/file/) ·
[directory](/en/reference/resources/directory/)
