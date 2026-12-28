---
title: Multiple tunnels (named profiles)
description: Run several OpenAI Secure MCP Tunnels on one controller, each with its own targets, tools, Skills, operate store, key and OS account.
---

Since v1.17.0, one controller can run several tunnels side by side. Each
tunnel gets a **named profile**: a root-owned file
`/etc/sinter/tunnels/<name>.toml` that decides which hosts, MCP tools,
Skills and operate store that tunnel can reach, which key it uses and which
Linux account it runs as. systemd runs each profile as
`sinter-tunnel@<name>.service`.

If you run one tunnel for yourself, **nothing changes**: `sinter serve`,
`sinter serve --config`, `serve init`, `serve check` and `serve rotate-key`
keep working with your existing `serve.toml` (see the
[ChatGPT tunnel guide](/en/guides/chatgpt-tunnel/)). You do not need profiles.

:::caution[Not verified with a real ChatGPT tunnel]
Multi-profile operation was verified on Linux with a stand-in (fixture)
tunnel client, not with the official `tunnel-client` connected to a real
tunnel. Running several official clients at once is documented by OpenAI
only indirectly ("use distinct tunnel IDs for independent instances") and
was not tested.
:::

## Who is who

| Term | Meaning |
|---|---|
| Tunnel | An OpenAI Secure MCP Tunnel: one tunnel ID and one Restricted key |
| Profile | Sinter's local configuration of one tunnel |
| Service user | The Linux account a profile runs as |
| Approver | Someone whose SSH key is in an operate store's `allowed_signers` |
| ChatGPT user | Whoever uses the tunnel's app in ChatGPT |

Sinter cannot tell ChatGPT users apart: no user identity reaches it through
the tunnel. **Everyone who can use one tunnel has that tunnel's authority.**
People who need different authority need different tunnels, and so
different profiles. Who can use a tunnel is decided in the OpenAI Platform
and the ChatGPT workspace, not by Sinter.

## A profile file

```toml
# /etc/sinter/tunnels/staging.toml  (root:root 0644; it holds no key)
[profile]
enabled = true                      # default false: a new profile does not start
description = "Staging, operators"
service_user = "sinter-tun-staging" # sinter serve refuses any other account

[tunnel]
id = "tunnel_..."                   # this tunnel only; never shared
api_key_file = "/etc/sinter/tunnels/keys/staging/runtime-key"  # owner sinter-tun-staging, 0600
client = "/opt/tunnel-client/tunnel-client"

[mcp]
targets_file = "/etc/sinter/targets-staging.toml"  # the only hosts this tunnel can name
tools = ["sinter_get_version", "sinter_validate_manifest", "sinter_list_targets",
         "sinter_plan_host", "sinter_audit_host"]  # absent: all tools
skills = "tunnel"
skills_namespaces = ["team-ops"]    # besides the built-in Skills; [] = built-in only

[operate]                           # optional: tunnel apply for this profile
enabled = true
store = "/var/lib/sinter-apply-staging"
```

What each part enforces:

- **Hosts**: MCP tools take only target *names* from this profile's targets
  file. No tool argument can name a host, an address, a user or another
  profile; anything else is an unknown target or an unexpected parameter.
- **Tools**: `tools` is enforced on the tool list *and* on every call, for
  both MCP protocol versions. A tool outside the list answers exactly like a
  tool that does not exist.
- **Skills**: only the listed registry namespaces (plus the built-in Skills)
  are served. Snapshots are shared between profiles, never copied; scripts
  are never run.
- **Operate**: the store's `policy.toml` must say `profile = "staging"`
  (below). Requests, runs and cancellations of one store are invisible to
  another store's tools.
- **Key**: one key file per profile, owned by its service user, mode 0600;
  never in arguments, environment or output.

There is no inheritance between profiles: each file is complete.

## Setting up a profile

On the controller, as root:

```sh
# 1. The account the profile runs as (once per profile)
useradd --system --create-home --home-dir /var/lib/sinter-tun-staging \
  --shell /usr/sbin/nologin sinter-tun-staging

# 2. Profile and key (asks for the tunnel ID and the Restricted key;
#    the key is not shown). Written DISABLED.
sinter serve init --name staging --systemd --service-user sinter-tun-staging \
  --client /opt/tunnel-client/tunnel-client \
  --targets-file /etc/sinter/targets-staging.toml
```

Run as root, `init` creates the profile's key directory itself and refuses
one that already exists (remove a leftover directory first); it never starts,
enables or installs anything.

`init` prints a drop-in (`User=`/`Group=`) and the filled
`sinter-tunnel@.service` template. Install them, review the profile, then
enable it:

```sh
install -m 0644 sinter-tunnel@.service /etc/systemd/system/
install -d /etc/systemd/system/sinter-tunnel@staging.service.d
install -m 0644 user.conf /etc/systemd/system/sinter-tunnel@staging.service.d/
systemctl daemon-reload
# edit /etc/sinter/tunnels/staging.toml: [profile] enabled = true
sinter serve check --all
sinter serve start --name staging
```

`init` never installs, enables or starts anything. Autostart at boot is a
separate decision: `systemctl enable sinter-tunnel@staging`.

## Personal: one tunnel

Keep using `serve.toml` and `sinter serve` as before. To move to a profile
later, copy the file by hand to `/etc/sinter/tunnels/<name>.toml`, add a
`[profile]` table, give the key file to the service user, and install the
template. Sinter never migrates, rewrites or deletes the old file or unit.

## Small team: administrator, operators, auditor

One tunnel per group of people with the same authority:

| Profile | Used by | Targets | Tools | Operate |
|---|---|---|---|---|
| `ops` | operators | `targets-ops.toml` | all read-only tools + operate request tools | store `sinter-apply-ops`; the administrator approves |
| `audit` | auditor | `targets-audit.toml` (read accounts only) | `sinter_list_targets`, `sinter_audit_host`, `sinter_get_version` | none |

- The administrator is the **approver**: their FIDO2 key is in the `ops`
  store's `allowed_signers`. Nobody approves through ChatGPT.
- Each profile has its own service user, key, targets file and tunnel.
  The auditor's tunnel simply has no operate tools and no write path.
- In ChatGPT, give each group access only to its tunnel's app.

## Several environments: production, staging, development

Tunnel apply itself is described in [Tunnel Apply](/en/guides/tunnel-apply/).

| | production | staging | development |
|---|---|---|---|
| Profile / tunnel | `prod` | `staging` | `dev` |
| Service user | `sinter-tun-prod` | `sinter-tun-staging` | `sinter-tun-dev` |
| Read SSH identity | per-environment key in the targets file | per-environment | per-environment |
| Operate store | `/var/lib/sinter-apply-prod` | `/var/lib/sinter-apply-staging` | `/var/lib/sinter-apply-dev` |
| Write key (runner) | `id_ed25519-prod` | `id_ed25519-staging` | `id_ed25519-dev` |
| Approval policy | `require_sk = ["all"]`, `require_verify_required = ["all"]`, `two_person = true` | `require_sk = ["all"]` | `require_sk = ["all"]` |
| Approvers | production owners | team leads | developers |

Set up each store with `sinter runner init --profile <name>` (as root;
prints the steps, `--apply` performs them):

```sh
sinter runner init --profile prod --approver alice \
  --mcp-user sinter-tun-prod --runview-group sinter-runview-prod
```

This creates `/var/lib/sinter-apply-prod` with `profile = "prod"` in its
policy, a write key for this store only, and the template unit
`sinter-runner@.service`. All profile runners share the `sinter-runner`
account and the host lock directory `/var/lib/sinter-apply-hostlocks`.
The store's MCP account must be the profile's service user. Start the
runner with `systemctl start sinter-runner@prod`.

**One host in several stores.** Before it claims an approval, each run
locks every target host by its **pinned host key**. A busy host means the
approval waits, is not claimed, and is retried at the next poll until it
expires; the second run re-plans the host after the first one, so a change
made in between refuses the run (`mismatch`). Two stores that reach one
shared host (even under different target names) are serialised **only if**:

- every runner uses the same `host_lock_dir` (checked by `sinter serve
  check --all` and at runner start);
- the runner's `known_hosts` holds exactly one key for each target name,
  the pinned one (checked before every claim; otherwise the approval is
  refused);
- every name of that host pins **the same key type** (use the host's
  ssh-ed25519 key everywhere). Sinter cannot see that two names are one
  host: an ed25519 pin under one name and an ecdsa pin under another are
  two different locks.

This lock is between runners only. From v1.25.0 the runner and a manual `sinter apply` also take a
[lock on the host itself](/en/reference/cli/#the-host-lock-of-apply), which does not depend on
names or pinned keys, but is not complete mutual exclusion either. The runners share one
account, so that account can read every store's write key.

**An approval is bound to its store.** It names the store's runner and the
SHA-256 of its policy (which names the profile). Copied into another store,
it is refused. Changing a store's policy, profile or targets after an
approval refuses the run; approve again.

## Operations

| Task | How |
|---|---|
| List profiles | `sinter serve list` (no keys; tunnel IDs shortened) |
| Check everything | `sinter serve check --all` (as root). Refuses duplicate tunnel IDs, shared key files or key-owning accounts, shared service users, shared stores, runner IDs, MCP accounts or run-view groups, different host lock directories, and one host name pinned with two keys. One broken profile never hides the others. As root it runs `tunnel-client doctor` only if the client is root-owned and not writable by group or others (path included); otherwise it reports `doctor NOT RUN`. |
| Start / stop one | `sinter serve start --name prod` / `sinter serve stop --name prod` |
| Start all enabled | `sinter serve start --all` (only enabled profiles that pass the checks) |
| Stop all | `sinter serve stop --all` |
| Status | `sinter serve status [--name prod]` shows systemd's process state. It never says "connected": Sinter cannot see the tunnel's connection. |
| Rotate a key | As the service user: `sudo -u sinter-tun-prod sinter serve rotate-key --name prod`, restart the profile, then revoke the old key in the OpenAI Platform. |
| Add a profile | New account, `serve init --name`, drop-in, enable, `check --all`, start. |
| Disable a profile | `[profile] enabled = false`, then `serve stop --name`. A disabled profile refuses to start. |
| Revoke a tunnel | Stop the profile, delete the Restricted key in the OpenAI Platform (deleting the file does not revoke it), delete or detach the tunnel there. |
| Staff joins | Grant access to the right tunnel's app in ChatGPT; for approvers, add their key to that store's `allowed_signers` and the principal to the policy. |
| Staff moves | Remove access to the old tunnel's app, grant the new one; move their `allowed_signers` line. |
| Staff leaves | Remove ChatGPT access; remove their `allowed_signers` lines (pending approvals by them are then refused); rotate any key they could read. |
| Recovery | A crashed client is restarted by systemd (at most 5 times in 300 s). After the start limit: fix the cause, `systemctl reset-failed sinter-tunnel@prod`, start. A runner restart never re-runs anything. |
| Audit requests and runs | `sinter runs list --store /var/lib/sinter-apply-prod`, `sinter runs show <id>`, the runner ledger `ledger/runner.jsonl` of each store, and `journalctl -u sinter-tunnel@prod -u sinter-runner@prod`. |

**Stopping a tunnel does not stop tunnel applies.** An approved or running
apply continues when you stop or disable its tunnel. To stop it, sign a
cancellation: `sinter runs cancel <run-id> --sign --key ~/.ssh/id_ed25519_sk --store <store>`.

## Exit codes

`serve --name`, `check`, `start`: `0` OK, `2` refused (invalid, disabled,
wrong account, cross-profile problem), `3` a client check or `systemctl`
failed (`serve`: the client ended by itself). systemd does not restart a
profile after exit `2`.
