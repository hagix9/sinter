# ADR 0007: Named multi-tunnel profiles with per-profile authority separation

- Status: **Implemented on the v1.17.0 development line (2026-12-01), not
  released; awaiting independent audit.** Self-review done by the
  implementer; no independent audit result exists yet.
- Date: 2026-12-01
- Baseline: Sinter `c839ca9` (work/v1.17.0).
- Related: ADR 0002 (the tunnel, `sinter serve`, §8.4 no per-user
  authorization, §8.5 one instance per tunnel ID), ADR 0003 (threat model),
  ADR 0004 (MCP protocol eras, Skills), ADR 0005 (tunnel apply, accounts,
  store layout, approvals), DESIGN §43.
- Decisions D1–D11 below are the lead session's binding design decisions of
  2026-12-01; where the implementation interprets one, the interpretation is
  stated. No decision was deviated from.

## 1. Context

One `serve.toml` already described one tunnel, and several configurations
could run side by side (`--health.listen-addr 127.0.0.1:0`, no shared state).
Nothing named, listed, checked or isolated them, the shipped unit ran
`tunnel-client` directly, and ADR 0005 knew one operate store with one runner
and no lock across stores. A small team (an administrator, operators, an
auditor) and an operator of several environments (production, staging,
development) need several tunnels whose authority is separated: which hosts,
which MCP tools, which Skills, which operate store, which key, which OS
account — without changing anything for the personal single-tunnel setup.

## 2. Identity vocabulary (D11)

| Term | What it is | What it is not |
|---|---|---|
| **Tunnel** | An OpenAI Secure MCP Tunnel with its own tunnel ID and Restricted runtime key, attached to ChatGPT workspaces by OpenAI's controls | A person, a profile or an OS account |
| **Profile** | A root-owned Sinter file `/etc/sinter/tunnels/<name>.toml` = one tunnel's local configuration | An identity: it says what the tunnel may reach, not who uses it |
| **OS principal** | The Linux account the profile runs as (`[profile] service_user`) | A ChatGPT user |
| **Approver** | The person holding an `allowed_signers` key of an operate store | Anyone reachable through a tunnel |
| **ChatGPT person** | Whoever uses the tunnel's app in ChatGPT | Known to Sinter: no identity reaches a stdio backend |

Sinter never claims per-person identification inside a shared tunnel. Every
person who can use one tunnel's app has that tunnel's authority (ADR 0002
§8.4); people who need different authority need different tunnels, and
therefore different profiles.

## 3. Decision

### 3.1 Profile = one serve configuration (D1)

- Named profiles live in `/etc/sinter/tunnels/<name>.toml`; `--profiles-dir
  <dir>` overrides the directory (tests, a personal non-root setup).
- Name: `^[a-z][a-z0-9-]{0,31}$`. The name selects the file; it is never read
  from MCP input.
- The directory: absolute, a real directory (no symbolic link), owned by root
  (or by the euid when `--profiles-dir` is given), not group/other writable.
- The file: opened with `O_NOFOLLOW|O_NONBLOCK` and checked on the open
  descriptor — regular file, exactly one hard link (interpretation: added, so
  that a second name in another directory cannot alter the trust anchor),
  owned by root (or the euid with `--profiles-dir`), not group/other writable,
  at most 64 KiB; the content is read from that descriptor (no
  check-then-open race). The profile holds no key, so 0644 is the documented
  mode (the service user must read it).
- Legacy: `sinter serve`, `--config`, the default `serve.toml`, `serve init`,
  `serve check`, `serve rotate-key` keep their behaviour and file format; no
  new key is required, nothing is rewritten, moved, deleted, stopped or
  promoted. The `--mcp.command` of a configuration without the new keys is
  byte-identical to v1.16.0 (tested). Two defensive changes reach the legacy
  path: the key file is opened with `O_NOFOLLOW` and its identity compared
  with the checked one (a valid setup is unaffected), and a legacy file *may*
  carry `[profile]` (absent: enabled, exactly as before).

### 3.2 New optional configuration keys (D2)

All tables keep `deny_unknown_fields`; every new key is optional.

| Key | Meaning |
|---|---|
| `[profile] enabled` | Named profile: default **false** (written disabled by `init`). Legacy file without `[profile]`: enabled. |
| `[profile] description` | Free text for `list` (≤ 200 characters, no control characters). |
| `[profile] service_user` | `sinter serve` refuses unless the euid's account is this user. |
| `[mcp] tools = [..]` | Allowlist of MCP tool names (absent: today's set). Unknown or duplicate name, or an empty list: configuration error. Operate tool names may be listed (they are served only with operate). |
| `[mcp] skills_namespaces = [..]` | Registry namespaces served besides the built-in Skills (absent: every enabled namespace of `tunnel` scope; `[]`: built-in only). Needs `skills = "tunnel"`. |

There is no inheritance and no shared include between profiles: each profile
is complete in itself, so no profile can widen another.

### 3.3 Trust anchor and MCP enforcement (D3)

The trust anchor is the root-owned profile file plus the OS account it runs
as. `sinter serve --name <name>` (systemd `%i`) builds the MCP command from
the profile alone:

```
<sinter> mcp [--targets-file <t>] [--skills tunnel [--skills-registry <r>]
  [--skills-namespaces a,b | --no-registry-skills]]
  [--profile operate --store <s>] [--allow-tools x,y] --tunnel-profile <name>
```

`sinter mcp` enforces the allowlist on `tools/list` **and** on every
`tools/call`, on the legacy (2025-03-26, including batches) and the modern
(2026-07-28) path: a tool outside the list is answered exactly like a tool
that does not exist (`-32602 invalid params: unknown or missing tool name`),
which reveals nothing about other profiles or the list. The Skills allowlist
narrows the catalog itself (only allowed namespaces are even loaded), so
`skills/list`, `skills/get`, `resources/list`, `resources/read` and
`resources/directory/read` cannot reach another namespace. `--tunnel-profile`
is informational for the read-only tools; with `--profile operate` the
store's policy must name the same profile (checked by `serve` before start
and again by `sinter mcp`).

**Targets.** Host access remains the opaque target names of the profile's
own targets file (ADR 0002 §8.2). No MCP argument can name a host, an
address, a port, a user, an identity, a known_hosts file, a store or a
profile: `target` is resolved only in the registry loaded at start (an
address or `user@host` is an unknown target), and every unexpected argument
is refused (`unexpected parameter`; operate tools likewise). Tested for both
host tools and every operate request tool.

**Skills.** Each profile may also name its own `[mcp] skills_registry`.
Shared, immutable, digest-checked registry snapshots are reused
by every profile; nothing is copied per profile (the 136 AWS Skills exist
once). Scripts are still never executed; scope `local` never reaches a
tunnel; credentials are never served (registry screening unchanged).

### 3.4 Operate per profile (D4)

Each profile with operate has its own store (e.g.
`/var/lib/sinter-apply-<name>`) with its own `policy.toml` (and so its own
recipe roots, target allowlists and approval policy),
`allowed_signers`, `executor.toml` (distinct `runner_id` and write key), its
own MCP account and run-view group, and its own runner instance
(`sinter-runner@<name>.service` = `sinter runner --store
/var/lib/sinter-apply-<name>`).

- New optional policy key `[operate] profile = "<name>"` (name rule as
  above). A named tunnel serves a store only if its policy names that
  profile; an unnamed (legacy) tunnel is refused a store that names a
  profile; a store without the key is the single store of ADR 0005.
- **Binding into approvals without a schema change:** the policy (which now
  contains the profile) is bound by `policy_digest`, the runner by
  `runner_id` and the write key fingerprint. An approval made for store A and
  copied into store B is refused: another runner id ("the approval names
  another runner"), another policy/profile ("the policy changed"), or other
  `allowed_signers` (signature refused before any claim). Changing the
  profile, the policy or the executor targets after approval refuses the run
  (re-approval needed). All tested.
- The approver's review shows `tunnel profile: <name>` and the policy
  digest.
- Isolation of requests, runs, withdrawals and cancellations is by store and
  OS permissions (ADR 0005 §11 C-6 table per store; MCP account A is not in
  store B's run-view group or approver group). Through store A's tools, a
  request or run id of store B is not found (tested for get/withdraw/get
  run). A cancel wish naming B's run id is recorded only in A's own
  `requests/` and is inert: no runner reads wishes (ADR 0005), store B is
  untouched (tested).
- `sinter runner init --profile <name>` prints (and with `--apply` performs)
  the store `/var/lib/sinter-apply-<name>`, `profile = "<name>"` in the policy
  template, a per-store write key `id_ed25519-<name>`, the runner's
  membership in the store's run-view group, the host lock directory and the
  template unit `sinter-runner@.service`. `--store` other than the profile
  store is refused (the template names it).

### 3.5 Cross-store host lock (D5)

Several stores can reach the same host, under the same or different target
names. The lock key is the pinned host key, not the host itself: two names
of one host collide only if they pin the **same** key (the same key type).
The preconditions under which the lock serialises every run on one host
are listed below (audit M-2). The runner now takes, for every approval, `flock(LOCK_EX|LOCK_NB)` on
`<host_lock_dir>/<host_key_sha256>.lock` for every target (keys: the
approved targets' pinned host keys plus the live executor's for the same
names; deduplicated and sorted) **before the claim**, and holds them until
the run has ended (apply, backups, handlers). Busy: every lock taken is
released, nothing is claimed, no host contacted, the outcome is `HostBusy`
and the approval is looked at again at the next poll until it expires (then
`expired`, never run late). No lock is ever waited for while another is held,
so runners cannot deadlock. A lock file without a holder is harmless (flock
locks die with their descriptor). After lock and claim, the existing live
re-plan catches drift a preceding apply caused (mismatch, no change).

- `executor.toml` gains optional `host_lock_dir` (default
  `/var/lib/sinter-apply-hostlocks`). It is checked fail closed at runner
  start: absolute, no symbolic link on the path (descriptor walk), owned by
  the runner account with mode exactly 0700, no ACL; a lock file must be a
  regular 0600 file of the runner account with one link. A changed
  `host_lock_dir` while running stops processing (no claim) until restart.
- Default: all profile runners share the account `sinter-runner` (separate
  stores and write keys), which the 0700 directory enforces: a runner of
  another account cannot open it and refuses to start. At start the runner
  also creates and locks a probe file there, so a directory that the unit
  sees read-only refuses the start (audit L-3).
- **Preconditions of serialisation (audit M-2), and how they are enforced:**
  1. Every runner uses the same `host_lock_dir`. Enforced by `sinter serve
     check --all` (every profile's store) and at runner start (the
     neighbouring stores `<dir>/sinter-apply` and `<dir>/sinter-apply-*`);
     a store elsewhere that names another directory is not seen by the
     runner.
  2. The key a connection negotiates is the pinned key. Enforced before the
     lock and the claim: the runner's `known_hosts` must hold exactly one key
     for the target's connection identity (`host` or `[host]:port`), and it
     must be the pinned `host_key_sha256`; with one known key the runner's
     host-key preference negotiates exactly that key. Otherwise the approval
     is refused before any claim.
  3. One host name and port carries one pin everywhere. Enforced by `check
     --all` (across stores), at runner start (own and neighbouring stores)
     and before each claim (own store).
  4. **Every name of one host pins the same key type** (ssh-ed25519
     recommended). Sinter cannot see that two different names are one host,
     so this one is the administrator's: if `web01.example` pins the host's
     ed25519 key and `192.0.2.10` its ecdsa key, the two pins are different
     lock keys and the runs are **not** serialised.
- Not covered by the lock: a manual `sinter apply` by an administrator (it
  does not go through the runner), and remote commands that continue on a
  host after a run was cancelled or timed out (the lock ends with the run;
  the next run's re-plan then sees any change and ends `mismatch`).
- The same lock also serialises two targets of one store naming one host.
- The units' `ReadWritePaths` include the lock directory.

### 3.6 Disable and stop (D6)

`[profile] enabled = false`: `sinter serve --name X` refuses (exit 2) and
`start --all` skips it. Stopping or disabling a tunnel never stops an
approved or running tunnel apply (the runner has no tunnel dependency, ADR
0005 §4.4); the only way to stop approved work is a signed cancellation
(`sinter runs cancel --sign`). The runner side is unchanged (`[operate]
enabled` in the policy). `serve stop` says so.

### 3.7 CLI (D7)

| Command | Behaviour |
|---|---|
| `sinter serve [--name X [--profiles-dir D]]` | Run a profile (Linux): load + enabled + `service_user` (and never as root) + preflight + start. |
| `serve init --name X [--systemd] [--service-user U]` | Write `<dir>/X.toml` **disabled** and the key; as root `--service-user` is required and the key and its directory `<dir>/keys/X/` belong to `U` (must exist; never root), the profile is root 0644; `--systemd` prints the drop-in and the filled template. Never installs, enables or starts. |
| `serve check --name X \| --all` | Preflight as an administrator (the key checked against the profile's `service_user` when set; the operate store checked without the `sinter-mcp` identity, which only the tunnel's own start can satisfy and does check), `tunnel-client doctor`, and with `--all` the cross-profile refusals; per-profile results, a broken profile never hides the others. Exit 0/2/3. |
| `serve start --name X \| --all` | `/usr/bin/systemctl start sinter-tunnel@X.service` (absolute path, cleared environment). Disabled: refused (exit 2). `--all`: only enabled profiles passing the static checks and the cross-profile refusals (no client is run as root here). |
| `serve stop --name X \| --all` | `systemctl stop sinter-tunnel@X.service`; `--all` stops every loaded `sinter-tunnel@*.service`. Needs no valid profile file. |
| `serve status [--name X]` | `systemctl show` (LoadState, ActiveState, SubState, Result, NRestarts, ExecMainStartTimestamp, UnitFileState) and `connection: not reported`. |
| `serve list` | Name, enabled, service user, shortened tunnel ID, targets file, store, Skills, number of allowed tools, description. |
| `serve rotate-key --name X` | Runs as the profile's service user (not root); replaces only that profile's key (one link, 0600, owner). |

Cross-profile refusals (`check --all`, `start --all`): duplicate tunnel IDs,
a shared `api_key_file` (same path or same file by device/inode, so a hard
link is caught), a shared `service_user`, a shared operate store, a shared
`runner_id`, MCP account or run-view group between operate stores. An
unreadable `executor.toml` is a problem, not a pass (run as root).

Authority for start/stop is systemd's and polkit's; Sinter adds none and
supervises nothing. No output contains a key; the tunnel ID is shortened in
listings; `status` never says "connected".

### 3.8 Keys (D8)

Per-profile `api_key_file`, owned by the profile's service user, 0600, never
in argv (only `file:` references), environment or logs; the symlink,
hard-link (named profiles), owner, mode and size checks of ADR 0002 §6.3
stay, and the open is `O_NOFOLLOW` with an identity re-check. Keys are never
shared (refused by `check --all`). Rotation runs as that user.

### 3.9 systemd (D9)

- New `contrib/systemd/sinter-tunnel@.service`: `ExecStart=<SINTER_BIN>
  serve --name %i`, `Restart=on-failure`, `RestartSec=10`,
  `StartLimitIntervalSec=300`, `StartLimitBurst=5`, `KillMode=control-group`,
  `TimeoutStopSec=15`, `NoNewPrivileges`, `PrivateTmp`, `UMask=0077`,
  `[Install] WantedBy=multi-user.target` (so `systemctl enable` is the
  explicit autostart act). Interpretation: `RestartPreventExitStatus=2`
  added, so a configuration refusal (invalid, disabled, wrong account) is not
  retried in a loop; the client ending by itself (exit 3) is restarted.
  `User=sinter-tunnel-%i` is a fail-safe default (a missing account fails the
  unit; nothing runs as root, and `serve --name` refuses root anyway); the
  per-profile drop-in from `init --systemd` sets `User=`/`Group=`.
- New `contrib/systemd/sinter-runner@.service`: the runner hardening of ADR
  0005 per store, `ReadWritePaths=/var/lib/sinter-apply-%i
  /var/lib/sinter-apply-hostlocks`.
- The legacy `sinter-tunnel.service` (no `[Install]`, runs `tunnel-client`
  directly) is unchanged; the single-store `sinter-runner.service` gains the
  host lock directory in `ReadWritePaths`.

### 3.10 Migration (D10)

Documented manual copy only: copy the legacy `serve.toml` to
`/etc/sinter/tunnels/<name>.toml`, add `[profile]` (`enabled`,
`service_user`), move the key ownership to the service user, install the
template and drop-in. No command migrates; the legacy file and unit are left
untouched.

## 4. What OpenAI's service decides and what Sinter enforces

| Property | Who decides | Status |
|---|---|---|
| Who can attach the tunnel's app in ChatGPT and call it | OpenAI (Tunnels Use permission, workspace association) | Not controllable by Sinter |
| End-user identity reaching the stdio backend | OpenAI | None documented (tunnel-client docs, developer guide, read 2026-12-01); none used |
| One active client per tunnel ID (stdio) | OpenAI documentation: multiple active instances sharing a tunnel ID are not supported | Documented; Sinter refuses duplicate tunnel IDs across profiles and systemd allows one instance per unit name; a duplicate on another host is undetectable |
| Several clients for **different** tunnel IDs on one host | tunnel-client docs: "use distinct tunnel IDs for independent instances"; each needs its own health address (Sinter passes `127.0.0.1:0`) | Documented indirectly; **NOT VERIFIED with the official client** (verified with a fixture client only) |
| One Restricted key for several tunnels | Not documented | **NOT VERIFIED**; Sinter requires one key per profile regardless |
| Limits: 600 MCP requests/min per tunnel ID and calling application; 10 MiB per message; 120 s deadline; 1,000 pending per tunnel; 1,000 tunnels per workspace and per organization; more processes do not multiply the rate | OpenAI developer guide (Secure MCP Tunnels, read 2026-12-01) | Documented; not measured; connections per tunnel: not documented |
| Connection state of a tunnel | tunnel-client (no trusted channel to Sinter) | Sinter reports process state only ("connection: not reported") |
| Which hosts, tools, Skills, store, key and account a tunnel gets | **Sinter** (profile file, OS account, store permissions, MCP enforcement) | Enforced and tested (macOS unit/integration; Linux fixture evidence) |
| What runs on a host | **Sinter** runner: signed approval bound to policy digest + runner id, independent re-verification, host lock, re-plan | Enforced; MCP-side checks are never trusted by the runner |

## 5. Consequences and residual limitations

- Per-person authorization inside one tunnel remains impossible (§2).
- A profile file edited by root takes effect at the next start; a running
  tunnel keeps the configuration it started with.
- The host lock serialises runs on one host only under the preconditions of
  §3.5 (same lock directory, enforced where Sinter can see the stores; one
  known and pinned key per connection identity, enforced; the same key type
  for every name of a host, the administrator's responsibility).
- All profile runners share one runner account by default: a compromise of
  that account exposes every store's write key and `executor.toml` (the
  price of the shared host lock directory; separate runner accounts would
  need separate lock directories and lose the serialisation).
- The profiles directory's ancestors are not walked (only the directory and
  the file are checked, the file on its descriptor); keep `/etc/sinter`
  root-owned and not writable by others.
- `sinter-tunnel@.service` has the hardening of the legacy unit plus
  `UMask=0077`; stronger sandboxing (`ProtectSystem=strict`, `PrivateDevices`,
  ...) needs a verification with the official client and is future work.
- `serve check --name/--all` as root runs `tunnel-client doctor` only when
  root alone controls the client (the file, its path and a symbolic link's
  target are root-owned and not writable by group or others); otherwise it
  reports `doctor NOT RUN` (exit 2) (audit M-3). `serve init --name` as root
  writes the key with descriptor-based ownership and hands the key directory
  to the service user last (audit M-1); an existing key directory is
  refused.
- Upgrade within the v1.17.0 development line: a `sinter-runner.service`
  written by an earlier development build (before this change) lacks the
  host lock directory in `ReadWritePaths=`, and the runner now refuses to
  start without `/var/lib/sinter-apply-hostlocks` (owner the runner account,
  0700). Re-run `sinter runner init` (it never overwrites the unit: edit
  `ReadWritePaths=` by hand) or create the directory and extend the unit. No
  released version is affected (tunnel apply is new in v1.17.0).
- The runner logs `HostBusy` for a waiting approval at every poll (every 5 s
  by default) in its journal; the ledger records only claims and outcomes.
- The `--mcp.command` flags are `--skills-namespaces <list>` /
  `--no-registry-skills` (D3 named `--skills-namespace`; an explicit empty
  list needed its own flag).
- `check --all` and `start --all` see only the profiles directory; a tunnel
  started by hand with `--config` elsewhere is invisible to them.
- `status` cannot show whether ChatGPT is connected.
- Running several official clients concurrently, restart behaviour of the
  official client under the template, and any OpenAI-side limit interaction
  are NOT VERIFIED (no real tunnel was used; real tunnels, keys and
  connections were not approved).

## 6. Future extension: verifiable user identity

If the tunnel ever delivers a verifiable per-request user identity (signed
by OpenAI, bound to the request, checkable offline by Sinter), a profile
could gain an optional `[access]` table mapping identities to tool and
target subsets, enforced in `sinter mcp` exactly where the tool allowlist is
enforced today, and recorded in requests as an attribution field (never as
an approval: approvals stay signatures of `allowed_signers` keys). Until
then nothing in Sinter reads or trusts an identity claim from MCP input
(including values such as `openai/subject`, ADR 0002 U-S5).

## 7. Verification

- macOS: unit and integration tests (see the CHANGELOG entry and the
  evidence NOTES of the v1.17.0 RC `mt` workstream).
- Linux (Rocky 10 aarch64 VM, native virtualization): three profiles under
  `sinter-tunnel@.service` with separate accounts and a **fixture**
  tunnel-client; two operate stores sharing one runner account and host lock
  directory. Results and their limits are in the evidence NOTES; the official
  client with a real tunnel is NOT VERIFIED.
