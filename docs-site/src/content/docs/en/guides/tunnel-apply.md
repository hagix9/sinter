---
title: Tunnel Apply (Owner-approved changes)
description: Let an MCP client request an apply, have the Owner approve it with an SSH signature outside MCP, and let a separate runner apply exactly what was signed.
---

Since v1.17.0, an MCP client (local, or ChatGPT through the tunnel) can
**request** an apply of a recipe that you have published. Nothing changes on
a host until **you** review the request on the controller and sign an
approval with `ssh-keygen -Y sign`; a separate service, `sinter runner`,
then applies exactly the signed changes and nothing else.

```text
MCP client ──► sinter mcp --profile operate ──► request (requests/)
                (account sinter-mcp, read-only SSH identity, no sudo)
Owner      ──► sinter approve --sign  (controller terminal, ssh-keygen -Y sign)
                                     ──► signed approval (approvals/)
systemd    ──► sinter runner          (account sinter-runner, write SSH identity)
                verify signature → claim once → re-plan read-only → apply exact changes
```

:::caution[Upgrade to v1.17.1 before using Tunnel apply]
Sinter v1.17.0 does not refuse through the tunnel several fields and values
that let a published recipe run code as root on the target, or leave a way
to root for local accounts or the kernel, once you sign it. v1.17.1 refuses
them (findings F-1 and A-1, re-checks S-1 to S-5):

- the `validate` block of a `file` or `template` resource (F-1; also of
  `file_merge`, which has it since v1.21.0): it names any program, which the
  runner runs with the write identity (with sudo);
- a non-empty `env` of a `package`, `dnf_module` or `command` resource, and
  the recipe-wide `env:` that is merged into it (A-1): names such as
  `LD_PRELOAD`, `PYTHONPATH` or `APT_CONFIG` reach the package manager the
  runner runs as root;
- a `mode` of a `file`, `template` or `directory` with a setuid or setgid
  bit (four digits whose first digit is `2` to `7`, such as `"4755"`,
  `"2775"` or `"3775"`), also without `content`: it changes an existing
  file;
- a `user` whose `group` or `groups` name `root`, `wheel`, `sudo`, `admin`,
  `docker`, `lxd`, `incus`, `libvirt`, `kvm`, `disk`, `shadow`, `adm`,
  `systemd-journal`, `tty`, `input`, `kmem`, `video`, `staff` or `sys`, an
  unusual login `shell`, or a `user`/`group` named `root`;
- a `sysctl` for `kernel.core_pattern`, `kernel.modprobe`, `kernel.hotplug`,
  `kernel.poweroff_cmd`, `kernel.usermodehelper.*`, `fs.suid_dumpable`,
  `fs.protected_*`, `kernel.yama.ptrace_scope`,
  `kernel.unprivileged_bpf_disabled`, `fs.binfmt_misc.*`,
  `vm.unprivileged_userfaultfd` and other parameters that weaken a
  protection;
- the `dnf_repository` type (its `baseurl`, `mirrorlist`, `metalink` and
  `gpgkey` can point the package manager at another repository and key;
  packages from it run scripts as root);
- the `selinux_boolean` type (new in v1.22.0: a boolean can weaken
  SELinux confinement, and the type has not been reviewed for the approval
  path);
- the `selinux_fcontext` and `selinux_port` types (new in v1.25.0, for the
  same reason);
- a `path` built from variables whose value, once the variables are applied,
  is an always-refused path (such as a `.ssh` directory) or lies outside the
  path allow-list: v1.17.0 checked the path as written, with `{{ … }}`, so a
  recipe default or a published variables file could point it there, and a
  high-risk path built this way was class `low`. v1.17.1 checks the value
  that is applied, and `sinter approve` shows it next to the recipe text
  (`applies to: path = …`). A `link` `target`, a `user` `home` and any
  `state` must be written literally (without `{{ … }}`), and a `user`
  `home` must also be in the path allow-list and not an always-refused
  path (independent audit H-1 and L-5).

v1.17.0 showed most of these as class `low`. In v1.17.1, `sinter_request_apply`,
`sinter approve` and the runner refuse them before any host is contacted,
with a reason such as

- `<id>: validate runs a program on the target and is refused through the tunnel like a command resource (ADR 0003 §5.3)`
- `<id>: env sets environment variables of a program run with the write identity on the target (for example the package manager) and is refused through the tunnel like a command resource (ADR 0003 §5.3)`
- `<id>: a setuid or setgid mode (04000/02000) is refused through the tunnel: …`

A signed approval does not lift a refusal. An empty `env: {}` is accepted.
v1.17.1 also classes high a mode others can write, more configuration that
root runs or loads, and the directories at the top of the high-risk trees
themselves (for example `/etc/systemd`, `/root`, `/etc/pam.d`,
`/usr/local/bin`, `/etc/yum.repos.d`): a change there needs the high-risk
signature rules. Approvals signed with v1.17.0 are refused after the upgrade;
request again. `sinter apply` on the terminal is unchanged.

**If you still run v1.17.0 with the `operate` profile**, until you upgrade:

- do not publish a recipe, or a variables file used with one, that contains
  the word `validate` or `env` anywhere. Recipes can be YAML or TOML and keys
  can be quoted (`"validate":`, `validate =`, `[resources.with.env]`), so
  search for the words, not for `validate:`:

  ```sh
  grep -rlnwiE 'validate|env' /etc/sinter/recipes
  ```

  (check every directory in `recipe_roots`; a match is a reason to look, and
  each match must be removed or the recipe kept out of the published roots);
- do not publish recipes with the setuid/setgid modes, groups, shells,
  `root` accounts, kernel parameters or `dnf_repository` listed above, and
  do not list `dnf_repository` in `resource_types`;
- do not publish recipes, or variables files used with them, in which a
  `path`, a `link` `target`, a `user` `home` or a `state` contains `{{`;
  v1.17.0 checks such a path only as written, not where it points;
- when you review a request with `sinter approve --show`, do not sign it if
  the recipe text contains any of them in any spelling, or a path built from
  variables;
- apply such recipes on the terminal with `sinter apply` instead.
:::

## What it guarantees, and what it does not

- Authority comes only from your signature, made with a key no process
  reachable from the tunnel can read. A chat message, a tool confirmation,
  an MCP elicitation or a Skill is never an approval.
- The signature covers the normalized recipe, every planned change, the
  targets with their pinned host keys, the executor, the policy and the
  expiry. The runner re-plans every host just before applying; if anything
  differs (the host drifted), the run ends `mismatch` and nothing is changed.
- One approval runs at most once. A disconnect, a reconnect or a restart
  never re-executes anything.
- A cancellation wish from MCP has no effect; only a cancellation you sign
  stops approved work.
- It does not make an unsafe recipe safe: you approve what is shown, so read
  it.

Supported: **Linux with systemd** on the controller (OpenSSH 8.2 or later).
Tested with Sinter's fake target and on a Rocky Linux 10 aarch64 VM.
**Not verified**: ChatGPT through the real Secure MCP Tunnel (only local
relay-equivalent tests were run), FIDO2 `sk-*` keys end to end (no hardware
in the tests), other distributions, and a runner killed in the middle of a
resource on a real host.

## Safe setup example

One controller, one target `web01`, one approver account `owner`, changes
limited to an nginx configuration. Try it in a test VM first.

1. **Accounts, store and unit.** Print the steps, then perform them:

   ```sh
   sinter runner init --approver owner              # changes nothing
   sudo sinter runner init --approver owner --apply  # root, Linux
   ```

   This creates the `sinter-runner` and `sinter-mcp` accounts and the
   `sinter-runview` group, the runner's write key, the store
   `/var/lib/sinter-apply` with its permissions, templates of
   `policy.toml` (operate **disabled**), `allowed_signers` and
   `executor.toml`, and the unit `sinter-runner.service`. It prints the
   write key's `write_key_sha256`.

2. **Two remote accounts on the target.** A read account (for example
   `sinter-ro`) without sudo, whose key in `authorized_keys` has
   `restrict`; check that `sudo -n true` fails for it. A different write
   account (for example `sinter-w`) for the runner's write key, with the sudo
   rights your recipes need.

3. **Policy** (`/var/lib/sinter-apply/policy.toml`, root, 0644):

   ```toml
   [operate]
   enabled = true
   runner_user = "sinter-runner"
   mcp_user = "sinter-mcp"
   approver_user = "owner"
   runview_group = "sinter-runview"
   recipe_roots = ["/etc/sinter/recipes"]   # root-owned, not writable by others

   [approval]
   require_sk = ["all"]                    # FIDO2 sk-* keys (default)
   require_verify_required = ["high"]      # PIN for high-risk changes (default)

   [targets.web01]
   read_ssh_user = "sinter-ro"
   write_ssh_user = "sinter-w"
   resource_types = ["file", "directory", "package", "service"]
   paths = ["/etc/nginx/conf.d/**"]
   packages = ["nginx"]
   services = ["nginx"]
   principals = ["owner"]
   ```

   Any change to this file invalidates approvals made before it.

   Keep `paths` narrow. Allowing a path lets published recipes write files
   that programs running as root read or execute there; a glob such as
   `/etc/**` covers logrotate, udev, polkit and similar configuration. The
   runner (at start) and `sinter approve` (before signing) warn about a glob
   that is very broad or covers a high-risk path; the list of high-risk
   paths cannot be complete, so treat every allowed path as access for the
   root programs that read it. Allowing `user`, `group` or `sysctl` is close
   to granting root on that target. `dnf_repository` is refused through the
   tunnel whatever the policy says (its repository URLs and key are free);
   define repositories on the terminal with `sinter apply`. Do not allow a
   directory above the high-risk trees (such as `/etc` itself): whoever owns
   a directory can replace what is below it. From v1.22.0 a resource that
   declares an administrator allowance (`accept_risk:`, see
   [accept_risk](/en/reference/recipe-format/#accept_risk-v1220)) is refused
   through the tunnel whatever the policy says, and the tunnel has no way to
   pass `--accept-risk`: such a change is made on the terminal with
   `sinter plan|apply --accept-risk …`. v1.22.0 also classes high
   `/etc/crypto-policies`, `/etc/tuned`, `/etc/distro.repos.d`,
   `/var/lib/rpm`, `/var/lib/dpkg`, `/proc` and `/sys` (with everything below
   them), and judges a `sysctl` name with a `/` inside a segment also as if
   the `/` were a `.` against the refused kernel parameters.

4. **Your signing key** in `/var/lib/sinter-apply/allowed_signers` (root,
   0644), one line per principal:

   ```text
   owner namespaces="sinter-approval@1,sinter-cancel@1" sk-ssh-ed25519@openssh.com AAAA...
   ```

5. **Executor** (`/var/lib/sinter-apply/executor.toml`, root:sinter-runner,
   0640): the `runner_id`, the write key and its `write_key_sha256` from
   step 1, the runner's `known_hosts`, and per target the host, port,
   `ssh_user = "sinter-w"`, `sudo` and the pinned `host_key_sha256`.

6. **Read targets file** for `sinter-mcp`
   (`/var/lib/sinter-mcp/targets.toml`, 0600): the ordinary targets-file
   format with `user = "sinter-ro"` and `sudo = false`.

7. **Publish a recipe**: put it in `/etc/sinter/recipes` (owned by root, not
   writable by others). Only published recipes can be requested; MCP
   cannot send recipe text of its own. The client can read the text of a
   published file (`sinter_get_recipe`), so put no secret in one. A file that
   declares anything `sensitive`, or that cannot be parsed, is not returned
   at all.

   :::caution
   Sinter cannot recognize a plain secret that has no `sensitive` mark. A
   password written as an ordinary value in a published recipe or variables
   file is returned to the client, and through the tunnel to ChatGPT, like any
   other text. Read a file for such values before you publish it.
   :::

8. **Start the runner**: `sudo systemctl enable --now sinter-runner`.

9. **Start the operate profile** for the client:
   - a local client: `sudo -u sinter-mcp sinter mcp --profile operate
     --targets-file /var/lib/sinter-mcp/targets.toml`;
   - through the tunnel: in `serve.toml` set `[mcp] targets_file =
     "/var/lib/sinter-mcp/targets.toml"` and `[operate] enabled = true`
     (with `store` if not the default), and run `sinter serve` as
     `sinter-mcp`. Without `[operate] enabled = true` the tunnel keeps the
     read-only tools.

Every start of the runner, the operate profile and the approver CLI checks
the store layout (owners, modes, no ACLs, links or unexpected entries) and
refuses to run on any deviation.

## Request → approve → run → result

1. **Request** (MCP client). `sinter_list_recipes` and `sinter_list_inventory`
   show what can be requested. `sinter_request_apply` with `recipe`,
   `targets` and optionally a published `vars` file checks the policy, plans
   read-only and stores a request; the answer contains the request id. Status:
   `queued (awaiting the Owner's signed approval)`.

   A published `vars` file is checked first, for every requested target and
   before any host is contacted (v1.18.0+). The request is refused with
   `vars_refused`, naming the file and each problem with its layer and a
   reason code, when the file has a `groups:` layer (`vars_groups_layer`: the
   tunnel has no group membership, so the layer could not be applied), a
   `hosts:` key that is not a target of the operate policy
   (`vars_unknown_host`), a name the recipe does not declare
   (`vars_undeclared`, also a likely typo), a value of the wrong type
   (`vars_type`) or an override of a sensitive variable (`vars_sensitive`).
   The approver and the runner repeat the check and reach the same result.
   Values then come from the recipe default, `vars:` and the target's
   `hosts:` entry; `hosts:` entries of policy targets that the request does
   not name are ignored. Before v1.18.0 the tunnel left out the `groups:`
   layer and undeclared names without a message. Put every value a tunnel
   apply needs in `vars:` or `hosts:`, and check in the reviewed diff that the
   planned values are the intended ones before signing. A file that does not
   parse is refused with `vars_refused` and `vars_parse` (v1.18.0+).

   Environments (v1.18.0+). The policy decides a target's environment:

   ```toml
   [operate]
   environment_common = "common"      # optional
   [targets.web01]
   environment = "prod"
   ```

   Publish `environment-common.yaml` and `environment-prod.yaml` (variables
   file format, exactly one extension per name) in a recipe root. A request
   for `web01` must pass `"environment": "prod"`: without it the request is
   refused with `environment_required_by_target`, with another name with
   `environment_mismatch`, and a target without `environment` refuses every
   request that names one (`environment_not_configured`). The files are taken
   from the policy (common first), never chosen by the requester; an
   environment file cannot be passed as `vars`. They pass the same checks as
   a `vars` file, and a `vars` file may not override an environment value
   (`environment_value_shadowed`). The approval shows the environment, its
   files and each host's resolved-variables digest, and binds them; the
   approver and the runner re-derive them and refuse any difference before
   contact. Requests and approvals made by an older Sinter are refused.

2. **Review and approve** (you, on the controller terminal):

   ```sh
   sinter approve --list                         # requests and cancel wishes
   sinter approve --show <request-id>            # full escaped review; writes nothing
   sinter approve --sign <request-id> --key ~/.ssh/id_ed25519_sk [--expires MIN]
   ```

   Sinter re-derives everything locally and shows the recipe, every planned
   change, the targets with their host keys and the expiry. You type the
   first 16 hex digits of the approval digest; `ssh-keygen -Y sign` asks for
   the key touch (and PIN for high-risk changes). It prints
   `approved: <digest> (run id <first 32 hex>)`. On a `two_person` target a
   second principal adds `sinter approve --cosign <digest> --key <key>`.

3. **Run** (the runner, automatically). It verifies the signature, claims the
   approval once before contacting any host, re-plans every host read-only
   with the write identity, and applies only if every change is exactly the
   approved one.

4. **Result**. From MCP: `sinter_get_request`, `sinter_get_run`,
   `sinter_list_runs`. On the controller: `sinter runs list`, `sinter runs
   show <run-id>` (`--full` as root or `sinter-runner` for details that
   tunnel-facing views never show). `sinter_get_run` identifies a run by its
   run id; it does not return the approval digest.

| Run state | Meaning |
|---|---|
| `claimed`, `preflight`, `applying` | in progress |
| `succeeded` | every approved change applied |
| `failed` | a change failed (the result names it) |
| `indeterminate` | the outcome is unknown (for example the runner stopped during a run) |
| `cancelled` | stopped by your signed cancellation before any change |
| `cancelled_partial` | stopped by your signed cancellation between resources |
| `mismatch` | the host changed since the plan; nothing was changed |
| `refused`, `expired` | the approval was not valid (signature, policy, expiry); nothing ran |
| `claimed_no_run` | claimed, never started; no host was contacted |

## Cancel and withdraw

- Before approval, the client can withdraw its request
  (`sinter_withdraw_request`).
- `sinter_request_cancel` only records a wish; you see it in
  `sinter approve --list`. It stops nothing. At most 100 wishes for runs that
  do not exist (yet) are kept; after that, new ones are refused.
- You stop approved work with a signed cancellation:

  ```sh
  sinter runs cancel <run-id> --sign --key ~/.ssh/id_ed25519_sk [--skip-handlers]
  ```

  Not claimed yet: never claimed, no host contacted (`cancelled`). During
  the preflight re-plan: `cancelled`, nothing changed. While applying: stops
  before the next resource, never inside one; handlers of changes already
  applied run unless `--skip-handlers` (`cancelled_partial`). Finished:
  nothing to do. One authorised principal is enough, also on a `two_person`
  target.

## Disconnect and reconnect

The run does not depend on the MCP session, the tunnel or the client. If
the connection drops, the runner continues. Reconnect (or restart `sinter
mcp`) and read the state with `sinter_get_run` or `sinter_list_runs`; on the
controller use `sinter runs show`. Reconnecting never re-sends or re-runs
anything.

## Starting and stopping the runner

```sh
sudo systemctl enable --now sinter-runner   # start (and at boot)
sudo systemctl stop sinter-runner           # stop
sudo -u sinter-runner sinter runner --once  # process what is pending once (service stopped)
```

Only one runner may run per store; a second one refuses to start. Stopping
the service during a run makes that run `indeterminate` (a remote command
may still finish on the host). After any restart, an unfinished run is
marked `indeterminate` and is never re-executed. There is no `sinter runs
kill`.

**Several tunnel profiles.** With [named tunnel profiles](/en/guides/multi-tunnel/),
each profile has its own store (`/var/lib/sinter-apply-<name>`, with
`profile = "<name>"` in its `policy.toml`) and its own runner instance
(`sinter-runner@<name>`). The runners share the `sinter-runner` account and
the host lock directory `/var/lib/sinter-apply-hostlocks` (`host_lock_dir`
in `executor.toml`): a host reachable from two stores is never applied by
both at once, provided the runners share that directory and every name of
the host pins the same key type with exactly that key in the runner's
`known_hosts` (see [Multiple tunnels](/en/guides/multi-tunnel/)); the second
approval waits unclaimed until the host is free or the approval expires. If
you change `host_lock_dir`, change the unit's `ReadWritePaths=` too. The runner needs that directory (owner
`sinter-runner`, mode 0700; `sinter runner init` creates it) to start.

:::caution[Known limitation: one machine under two names with different host keys]
The lock belongs to the pinned host key (`host_key_sha256`), not to the machine.
Targets with the same pinned key share one lock, whatever they are called. Sinter
cannot see that two targets are one machine when both of these are true:

- the machine is written under different names, for example once by its host name and
  once by its IP address or another alias;
- different host keys of that machine are pinned for them, for example the ed25519 key
  for one and the RSA or ECDSA key for the other.

These are then two locks, and the runners of two stores can change that machine at the
same time. The runner of one store works through its approvals one after the other, so
a single store is not affected in this way. Neither the runner nor
`sinter serve check --all` reports the case: they refuse different keys only for the
same host name and port.

To avoid it:

- write each machine with the same `host` in every `executor.toml`;
- if you need several names, pin the same host key for all of them (use the ed25519 key
  everywhere), with only that key in the runner's `known_hosts`.

To check, list what is pinned in all stores, then compare the keys of two names that
could be one machine. The same key printed for both means the same machine (or a copy
of it that kept the host keys). `ssh-keyscan` does not prove who answered: use its
output only for this comparison, not to fill `known_hosts`.

```sh
sudo sh -c 'grep -HE "^ *(\[targets\.|host *=|port *=|host_key_sha256 *=)" /var/lib/sinter-apply*/executor.toml'
ssh-keyscan -t ed25519 web01.example.com 192.0.2.10
```

From v1.25.0 the runner and `sinter apply` also take a
[lock on the machine itself](/en/reference/cli/#the-host-lock-of-apply), which covers this case
too when both work as root: the second one is refused with `host_lock_busy`, and its approval is spent. It is not
complete mutual exclusion; see there what it does not hold back.
:::

## When a run is indeterminate

1. Do not request the same change again blindly.
2. Read the details: `sudo sinter runs show <run-id> --full`.
3. Look at the host: `sinter audit` or `sinter plan` with the recipe (or
   `sinter_audit_host` / `sinter_plan_host` from MCP).
4. Check backups: `sinter_list_backups` lists the backup metadata the run
   recorded (paths and run ids, never content). Restoring is manual; there
   is no automatic restore.
5. When the host state is understood, request again; a fresh plan and a new
   approval are required.

## When a request or a run is refused: new approval or recipe change

A refusal says which of two things is needed (v1.18.0):

- **A new plan and approval** when the host or the recipe changed since the
  approval (`mismatch`, and the per-resource `approved_plan_mismatch`
  categories other than the ones below). Request again.
- **A recipe change** when no approval can let the resource run: a resource
  whose plan is unknown (`unknown_at_approval`, `approval_unusable`) and
  every type the tunnel refuses (`command`, `include`, `source`, the list
  below).
  Requesting or approving the same recipe again will not help. Keep those
  resources out of the recipe you request through the tunnel: put them in a
  separate recipe applied locally (`sinter apply`, with a local approval
  where one is needed and possible). A failed plan (`plan_failed`) is fixed
  first, then requested again.
- **`undeterminable`**: what the resource would apply was determined when
  it was approved but not at the run. Usually a value became unreadable on
  the host after the approval (the reason says which): fix that, then
  request again with a new plan and approval. Only if the resource reads a
  value this path cannot bind does the recipe have to change.

## Not supported through the tunnel

Refused through the tunnel: `command` resources and handlers, `include`,
`source` (so every `template`, whatever its `syntax`), secret references and
sensitive resources, `postgresql_role`, Resource Plugin types, resources
expanded from a plugin and `plugin` handlers, connection-risk resources
(`nm_connection`), the types `sinter mcp` does not offer (`systemd_timer`,
`file_merge`, `crypto_policy`, `hostname`, `kernel_module`, `tuned`), and
anything whose plan is unknown or failed. Since v1.17.1 also every `file` or
`template` resource that declares `validate`, every resource with a
non-empty `env` (including the recipe-wide `env:`), `dnf_repository`,
setuid/setgid modes, privileged groups and shells, the `root` account and
the kernel parameters listed in the caution at the top of this page. From
v1.18.0 also every recipe that declares `probes:`
(`refused_until_approved_plan_binding`) and every resource that reads
`uptime_seconds` or `swap.free_bytes` anywhere, a `when` included
(`refused_volatile_fact`), every resource that reads `resources.<id>.*` or `registers.*` (any producer
type; this does not change after AB1) and every `depends_on` entry with
`allow_skipped`
(`refused_until_approved_plan_binding`, at the request tool, the approver,
co-sign and the runner, before any contact), and a request whose plan has a
`when` error (refused after the plan, before the request is stored). From
v1.22.0 also every `service` handler whose unit is not in the target's
`services` list (exact match, as for a `service` resource). The list is
not complete; the operate policy is the reference. The
[recipe format](/en/reference/recipe-format/#where-each-v1180-feature-can-be-used)
compares the plain CLI, local approvals, MCP and the tunnel feature by
feature.

From v1.21.1 a refusal of a sensitive resource names its causes as attribute
paths, for example `(caused by: content is a secret reference, env.DB_PASSWORD
reads a sensitive variable)`. It never shows a value, a secret reference or the
name of a sensitive variable; a key with unusual characters is shown quoted and
escaped. The refusal and its exit code are unchanged, and the request tool, the
approver and the runner give the same text.

Not implemented: approving on another machine (`sinter approve --export`,
`--review`, `--import`), several recipes in one request (request a bundle
recipe by recipe), `--continue-from`, `sinter runs kill`, signed ledger
checkpoints. The design records the reasons and proposed versions
(ADR 0005 §12.2).

## Audit trail

The runner keeps a hash-chained ledger (tamper-evident, not tamper-proof).
Export its head off the host regularly:

```sh
sinter runs ledger-head
```

The runner ledger and every view MCP can read record key fingerprints,
never approver names; names appear only in your own approver ledger.
