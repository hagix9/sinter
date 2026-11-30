# Tunnel apply (ADR 0005): configuration, `sinter runner init` and operation

Status: v1.17.0 development line, Phase 2. **Not released.** This page
describes the implementation on branch `work/v1.17.0`; the published
documentation site is updated at release time. Design and decisions:
[ADR 0005](../../adr/0005-tunnel-apply-approved-execution.md) (§11 governs,
§12 records the implementation).

## 1. What it does

```text
MCP client (tunnel or local)                 Owner, outside MCP              systemd service
sinter mcp --profile operate  ── request ──►  sinter approve --sign  ──►  sinter runner
(sinter-mcp; requests/ only)                  (ssh-keygen -Y sign;         (sinter-runner; reads
                                               approvals/)                  approvals/ only)
```

- The MCP side can only **request** an apply of an administrator-published
  recipe on named targets; it plans read-only with a read identity that has
  no sudo.
- The Owner reviews the request on the controller terminal: Sinter re-derives
  everything locally and shows the escaped recipe, every planned change, the
  targets with their pinned host keys and the expiry, then asks for the first
  16 hex digits of the approval digest and signs with `ssh-keygen -Y sign`
  (namespace `sinter-approval@1`).
- The runner verifies the signature against a root-owned `allowed_signers`,
  claims the approval once before any contact, re-plans every host read-only
  with the write identity and applies only if every change record is exactly
  the approved one. Anything else is refused, expired or a mismatch, and
  nothing is changed.
- A message, a tool confirmation, an MCP elicitation or a Skill is never an
  approval. Tunnel cancel wishes have no effect; only a signed cancellation
  (`sinter runs cancel --sign`) stops approved work.

Supported: **Linux with systemd** (W2). On macOS the runner refuses to start;
it runs only against Sinter's fake target in tests.

Refused through the tunnel in v1.17.0: `command` resources and handlers,
`include`, `source`, secret references and every sensitive resource,
`postgresql_role`, every Resource Plugin type and `plugin` handlers,
connection-risk resources (`nm_connection`, DESIGN §43 classes above N), the
built-in types `sinter mcp` does not offer (systemd_timer, file_merge,
crypto_policy, hostname, kernel_module, tuned), and any resource whose plan
is unknown or failed. One request covers one published recipe (bundles are
requested per recipe) on one or more targets.

## 2. Accounts and the store layout

Three accounts with distinct uids (checked at every start):

| Account | Runs | Groups |
|---|---|---|
| `sinter-runner` | `sinter runner` (systemd) | own group, `sinter-runview` |
| `sinter-mcp` | `sinter mcp --profile operate` (tunnel child or `sudo -u sinter-mcp` for local clients) | own group, `sinter-runview`; **never** the runner group or the approver's group |
| approver (one named account) | `sinter approve`, `sinter runs` | own primary group, `sinter-runview`, the runner group |

The approver joins the runner group because Linux gives a new file its
creator's group and the layout allows no setgid directory: the approver CLI
sets group `sinter-runner` on the approvals it publishes.

Store `/var/lib/sinter-apply` (any deviation is fatal for the runner, for
`sinter mcp --profile operate` and for the approver CLI; ACLs, symbolic links,
setuid/setgid/sticky bits, extra hard links and unexpected entries are
refused; the file system must keep ownership: ext4, XFS, Btrfs or tmpfs on
Linux):

| Path | Owner:group | Mode (dir / file) |
|---|---|---|
| `/var/lib/sinter-apply/` | root:root | 0755 |
| `policy.toml`, `allowed_signers` | root:root | 0644 |
| `executor.toml` | root:sinter-runner | 0640 |
| `requests/` | sinter-mcp:&lt;approver group&gt; | 0750 / 0644 |
| `approvals/` | &lt;approver&gt;:sinter-runner | 0750 / 0640 |
| `used/` (and `request/`, `refused/`, `cancel/`) | sinter-runner:sinter-runner | 0700 / 0600 |
| `runs/`, `runs/<id>/`, `runs/<id>/public/` | sinter-runner:sinter-runview | 0750 / 0640 |
| `runs/<id>/full/` | sinter-runner:sinter-runner | 0700 / 0600 |
| `ledger/`, `ledger/runner.jsonl` | sinter-runner:sinter-runview | 0750 / 0640 |
| write key `/var/lib/sinter-runner/.ssh/id_ed25519` | sinter-runner | 0700 / 0600 |
| read key and read targets file under `/var/lib/sinter-mcp/` | sinter-mcp | 0700 / 0600 |
| approver ledger `$XDG_STATE_HOME/sinter/approver-ledger.jsonl` | approver | 0700 / 0600 |

## 3. `sinter runner init`

```sh
sinter runner init --approver <account>            # prints every step, changes nothing
sudo sinter runner init --approver <account> --apply   # performs them (root, Linux)
```

The steps: the `sinter-runview` group; the `sinter-runner` and `sinter-mcp`
system accounts (homes under `/var/lib`, no login shell); the approver's
memberships; the runner's write key (`ssh-keygen -t ed25519`, no
passphrase: the runner is unattended); the store layout above; templates of
`policy.toml` (operate **disabled**), `allowed_signers` and `executor.toml`
(never overwritten); the systemd unit `sinter-runner.service`. It then prints
the OpenSSH version (8.2 or later is required) and the write key's
`write_key_sha256`. Run it in a test VM first.

## 4. Configuration

`policy.toml` (root, 0644; its SHA-256 is part of every approval, and any
change refuses approvals made before it):

```toml
[operate]
enabled = true                      # default false
runner_user = "sinter-runner"
mcp_user = "sinter-mcp"
approver_user = "owner"
runview_group = "sinter-runview"
recipe_roots = ["/etc/sinter/recipes"]   # root-owned, not writable by others
# default_expiry_minutes = 30, max_expiry_minutes = 60,
# high_risk_max_expiry_minutes = 10, request_quota_per_target = 20,
# request_rate_per_hour = 60, max_hosts = 10

[approval]
require_sk = ["all"]                # default: FIDO2 sk-* keys with user presence
require_verify_required = ["high"]  # default: PIN (UV flag) for high-risk changes
# accept_non_sk_keys = true         # Owner opt-in needed for anything short of "all":
#                                   # then any process of the approver account can approve

[targets.web01]
read_ssh_user = "sinter-ro"         # the read profile's remote account (sudo = false)
write_ssh_user = "sinter-w"         # the executor's remote account; must differ
resource_types = ["file", "directory", "package", "service"]   # default: none
paths = ["/etc/myapp/**"]           # `*` within a component, `**` across components
packages = ["nginx"]
services = ["nginx"]
principals = ["owner"]              # allowed_signers principals for this target
# two_person = true                 # two principals and two keys
# accept_read_root = true           # Owner opt-in: voids the read/write separation
```

High-risk class (shorter expiry, user verification by default): `user`,
`group`, `sysctl`, `link`, repository and module types, `state: absent`, and
paths under systemd unit directories, cron, profile, loader configuration,
`/usr/local/{bin,sbin}`, sysctl, modprobe, PAM, security and package
repository configuration. Always refused paths: `/etc/sudoers*`,
`/etc/ssh/**`, `**/.ssh/**`, `/etc/passwd`, `/etc/shadow`, `/etc/group`,
`/etc/gshadow` (also as `link` targets).

`allowed_signers` (root, 0644): one principal per line and the namespaces,
nothing else (no `cert-authority`, no validity options):

```text
owner namespaces="sinter-approval@1,sinter-cancel@1" sk-ssh-ed25519@openssh.com AAAA...
```

`executor.toml` (root:sinter-runner, 0640):

```toml
runner_id = "<32 hex, made by runner init>"
write_key = "/var/lib/sinter-runner/.ssh/id_ed25519"
write_key_sha256 = "<64 hex printed by runner init>"
known_hosts = "/var/lib/sinter-runner/.ssh/known_hosts"

[targets.web01]
host = "web01.example.com"
port = 22
ssh_user = "sinter-w"
sudo = true
host_key_sha256 = "<SHA-256 hex of the host key blob>"
```

The read targets file of `sinter-mcp` (`/var/lib/sinter-mcp/targets.toml`,
0600) is the ordinary `--targets-file` format with `sudo = false` and the
policy's `read_ssh_user`. Give the read key `restrict` in the target's
`authorized_keys` and check that `sudo -n true` fails for the read account.

`serve.toml` (only when the tunnel should carry the operate tools):

```toml
[mcp]
targets_file = "/var/lib/sinter-mcp/targets.toml"

[operate]
enabled = true                      # default false: the MCP command is unchanged
store = "/var/lib/sinter-apply"
```

## 5. Operation

```sh
# MCP client: sinter_request_apply {recipe, targets[, vars]} → request id
sinter approve --list                       # requests, states, cancel wishes
sinter approve --show <request-id>          # the full escaped review; writes nothing
sinter approve --sign <request-id> --key ~/.ssh/id_ed25519_sk [--expires MIN]
sinter approve --cosign <approval-digest> --key <second key>    # two_person
sinter runs list | show <run-id> [--full]   # --full: root or sinter-runner
sinter runs cancel <run-id> --sign --key <key> [--skip-handlers]
sinter runs ledger-head                     # export the head off the host regularly
systemctl enable --now sinter-runner
```

Run states: `claimed`, `preflight`, `applying`, then `succeeded`, `failed`,
`indeterminate`, `cancelled_partial`; or `mismatch` (the host changed since
the plan; nothing changed), `refused`, `expired`, `cancelled`,
`claimed_no_run` (claimed, never started; no host was contacted). After a
restart, an unfinished run is `indeterminate` and is never re-executed:
re-plan, request and approve again.

A signed cancellation (`sinter runs cancel --sign`) acts as follows:

- approval not claimed yet: the runner looks for signed cancellations again
  immediately before every claim, so the approval is never claimed and no
  host is contacted (`cancelled`, "nothing ran");
- claimed, during the preflight re-plan: the run ends `cancelled` before any
  change ("nothing was changed");
- applying: the run stops before the next resource (never inside one);
  handlers of changes already applied run unless `--skip-handlers`
  (`cancelled_partial`);
- finished or interrupted: nothing to do (`cancel_ignored` in the ledger).

One authorised principal's signed cancellation is enough to stop the work,
also on a `two_person` target (stopping needs no second approver). A cancel
wish sent through MCP never stops anything.

Only one runner may run per store: it holds `used/runner.lock`, and a second
`sinter runner` (for example a manual `--once` while the service runs) refuses
to start.

Who can read what: MCP (sinter-mcp) and the approver read the public run
views, which never name an approver principal (refusal details and who
cancelled are in `runs/<id>/full/`, runner and root only). The runner ledger
is readable by `sinter-runview` (sinter-mcp included) and records key
fingerprints, never principal names; `allowed_signers` itself is readable by
every account. Principal names appear in the approver's own ledger.

Store checks: the layout table is checked at every start of the runner,
`sinter mcp --profile operate` and the approver CLI; each approval and
cancellation file is checked again (owner, group, mode, single link, no ACL)
when the runner reads it. A change to the store root's entries after start
is detected at the next start.

The ledger is tamper-evident only: export `sinter runs ledger-head` to the
Owner or an off-host store regularly (ADR 0005 §11 L-6).

## 6. Not supported in v1.17.0

Detached review (`sinter approve --export/--review/--import`), several
recipes in one request (bundles), `--continue-from`, `sinter runs kill`,
signed ledger checkpoints and connection-risk resources through the tunnel
are not implemented; each is refused or absent. Reasons and proposed target
versions: ADR 0005 §12.2. User guide: `docs-site/src/content/docs/en/guides/tunnel-apply.md`
(Japanese: `.../ja/guides/tunnel-apply.md`).
