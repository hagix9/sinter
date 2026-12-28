# ADR 0005: Tunnel apply — proposals (W1) and approved execution (W2)

- Status: **Implemented on the v1.17.0 development line (Phase 2, 2026-12-01),
  not released; awaiting independent audit.** §12 records the implementation,
  its interpretations of §11 and what is not implemented. Earlier status:
  **Proposed — design only (v1.17.0 development line).** Supersedes the
  "undecided" status of ADR 0003 §5.2 (W2) with a concrete design; ADR 0003's
  threat model (§3, §4), proposal policy (§5.3) and failure rules (§5.6) remain
  in force and are referenced, not repeated. Nothing here is implemented.
  Implementation requires the Owner's approval of this record after an
  independent security review.
- Date: 2026-11-30
- Precedence: §11 (security review before Phase 2) governs over §10, and
  §10 (hardening after audit R2) governs over earlier sections where they
  are more specific; the earlier text is kept for history.
- Baseline: Sinter `92f216e7`; approval primitive DESIGN §43.4 (released
  v1.15.0, `src/risk/approval.rs`).
- Related: ADR 0002 (tunnel), ADR 0003 (threat model, W1/W2 concept, §8.2 open
  items), ADR 0004 (MCP protocol, Skills), DESIGN §43.

## 1. Goal and non-negotiables

Goal: from ChatGPT or another MCP client connected through the tunnel (or
local stdio), the Owner can inspect inventory, recipes and bundles, validate,
plan, **request** an apply, have an **approved** apply executed on the
controller, follow its progress, fetch its result and history, request
cancellation, reconnect after a drop and fetch the result, continue safely
where possible, and inspect backups — with no reduction of the existing
safety properties.

Non-negotiables (from the Owner's instruction; each maps to a control in §4):
apply disabled by default; read and change permissions separated; an AI/MCP
client can never forge an approval; explicit approval by the Owner or a
trusted approver; approval bound to the digest of normalized recipe, concrete
plan, target host, executor identity and operation kind; expiry; single use;
replay/double-execution prevention; drift detection after plan; re-validation
immediately before apply; server-side enforcement; allow-listed hosts,
resources, paths, operations; no secret or credential exposure; extra
controls for high-risk operations; no detour to arbitrary shell; persisted
progress and final result; no unapproved re-execution because of a
disconnect; safe handling of unknown end states; tamper- and leak-resistant
audit log. Existing CLI and local apply unchanged.

## 2. Key insight: authority never comes from the tunnel

ADR 0003 left W2 blocked on caller identity (T6): the tunnel delivers no
user identity to the stdio child. This design does not need it. The tunnel
side can only create **requests**. Execution authority comes exclusively
from an **approval signature** made with a key that no process reachable
from the tunnel can read, by a person, after reviewing the full normalized
recipe and plan rendered by Sinter (not by the AI). Who typed the request is
irrelevant to safety; what was approved is exactly what runs.

## 3. Components and OS accounts

| Component | Runs as | Can read | Can write | Network |
|---|---|---|---|---|
| `sinter mcp --profile operate` (stdio child of `tunnel-client` or local client) | `sinter-mcp` | recipes in the published recipe roots, read-only targets file, run store (read) | request queue only (`requests/`; the runner never reads it — §10 request snapshot) | SSH for read-only plan/audit with the **read-only identity** |
| Approver CLI `sinter approve` / `sinter approve --sign` | the Owner (or a named approver) | request queue, run store | signed approvals and request snapshots (`approvals/`, a directory only the approver group can write; no setgid helper) | none |
| Runner `sinter runner` (systemd service, `Type=simple`, no tunnel dependency) | `sinter-runner` | approval snapshots (never `requests/`), write targets file, executor manifest, write SSH identity | run store (`runs/`), ledger, used markers | SSH with the **write identity** |
| Tunnel (`sinter serve` → `tunnel-client`) | `sinter-mcp` (as today) | — | — | outbound to OpenAI |

- File permissions enforce the separation (directories owned by different
  accounts, mode 0750/0700, no ACL widening; checked at start like plugin
  root protection, fail closed on any deviation). A compromised `sinter-mcp`
  can at worst write requests and read redacted run records.
- The write SSH identity and the write targets file exist only for
  `sinter-runner`. `sinter-mcp` keeps the read-only identity of ADR 0002 §8
  (preferably `sudo = false` for plan/audit where possible).
- On a single-user controller (development), the same design runs with
  three accounts created by `sinter runner init` (documented), or the Owner
  can keep W1 only (approve and apply on the terminal, ADR 0003 §5.1).

> ADR 0007 (2026-12-01): one store per tunnel profile is supported
> (`/var/lib/sinter-apply-<name>`, `[operate] profile = "<name>"` in
> `policy.toml`, bound into approvals through the policy digest; own MCP
> account, run-view group, `runner_id`, write key and `sinter-runner@<name>`
> instance). The runner now takes a cross-store host lock
> (`executor.toml` `host_lock_dir`, keyed by `host_key_sha256`) before the
> claim and holds it until the run ends; a busy host means no claim and a
> retry at the next poll. The approval schema is unchanged.

## 4. Lifecycle

```
request (MCP)  ──►  review + approve (approver, outside MCP)  ──►  claim (runner)
   │                         │                                         │
   │ queued                  │ approved (signed, expires)              │ preflight: verify signature, expiry,
   │                         │                                         │ single-use, policy, re-plan digest
   ▼                         ▼                                         ▼
 sinter_get_request    sinter_get_request                        applying ──► succeeded | failed |
                                                                   │          indeterminate | cancelled_partial
                                                                   └─► mismatch (no mutation) | expired | refused
```

### 4.1 Request (tunnel side, MCP tools)

`sinter mcp --profile operate` adds request-only tools to the eight
read-only tools. It is disabled by default (`[operate] enabled = false` in the
MCP configuration; `serve` passes the profile only if configured).

| Tool | Effect on hosts | Notes |
|---|---|---|
| `sinter_list_inventory` | none | names, groups, OS facts from the targets file; never addresses, users, keys |
| `sinter_list_recipes`, `sinter_get_recipe` | none | only recipes/bundles under administrator-published roots; secrets shown as references. Since v1.25.0 (Owner decision) a file that declares anything `sensitive` is refused as a whole; a plain secret without that mark cannot be recognised and is returned |
| `sinter_validate_manifest`, `sinter_plan`, `sinter_plan_host`, `sinter_audit_host` | read-only (existing) | unchanged boundary tests |
| `sinter_request_apply` | none | inputs: published recipe/bundle name (or an inline proposal if `allow_inline_proposals`), target names, vars file name; runs the proposal policy (ADR 0003 §5.3 + this §6), plans read-only, stores a request; returns request id, content digest prefix and the exact human instruction for approval (expiry is chosen by the approver, §10) |
| `sinter_get_request`, `sinter_list_requests` | none | status, digest, policy findings |
| `sinter_get_run`, `sinter_list_runs` | none | state, progress (resources done/total, current resource id, timestamps), final result (redacted like plan output), history; since v1.18.0 `sinter_get_run` does not return `approval_digest` (§12.3) |
| `sinter_withdraw_request` | none | withdraws a request that is **not yet approved** (§4.5); nothing else |
| `sinter_request_cancel` | none | records a cancellation *wish* for an approved or running run; it has **no effect** until the Owner confirms it out of band (§4.5) |
| `sinter_list_backups` | read-only | backup paths/run ids recorded by runs; content never returned |

All `operate` tools have `readOnlyHint: false` only where they create a
record (`sinter_request_apply`, `sinter_withdraw_request`,
`sinter_request_cancel`) so that ChatGPT and
Codex ask for confirmation — this confirmation is a UX step, **not** an
approval.

### 4.2 Approval (outside MCP)

The approval binds, through one canonical JSON digest (extension of the §43.4
host content digest):

`{schema, request_id, nonce, sinter_version, operation: "apply",
recipe_set: [{name, normalized_sha256}], vars_digest, model_digest,
targets: [{name, host_key_sha256, ssh_user, sudo}], executor:
{account: "sinter-runner", write_identity_fingerprint},
plan: [{host, resources: [{id, type, class, change_digest}]}],
policy_digest, created_at, expires_at}`

- Bundles and several hosts: one request may cover a bundle on a set of
  hosts (closing §43.7's limitation): the plan lists every (host, recipe,
  resource) and the digest covers all of it. The runner refuses to execute
  any subset that is not exactly the approved set (except cancellation).
- **Tunnel approvals are asymmetric signatures only (Owner decision A-01).**
  Every approval that can authorise `sinter runner` is an OpenSSH SSH
  signature (`ssh-keygen -Y sign -n sinter-approval@1`) over the canonical
  approval digest file, made with an approver's private key that no
  process reachable from the tunnel can read. The runner verifies with
  `ssh-keygen -Y verify -f <allowed_signers> -I <principal> -n
  sinter-approval@1` against a root-owned `allowed_signers` file. **HMAC is
  never used to authorise a tunnel apply**; the runner does not read
  `approval.key` and refuses any approval that is not a valid signature.
- The existing HMAC primitive of DESIGN §43.4 (`approval.key`, `plan
  --approval-request`, `sinter approve`, `apply --approval`) keeps its
  current, separate purpose: **local** approval on the controller by the same
  account that runs `sinter apply`. Its records are not accepted by the
  runner, and runner signatures are not accepted by `apply --approval`; the
  two stores live in different directories with different owners
  (`$XDG_STATE_HOME/sinter` of the operator vs `/var/lib/sinter-runner`).
- How the approver signs (both produce the same signature file):
  1. **On the controller terminal**: `sinter approve --sign <request-id>
     --key <ssh-key>` run as the approver account renders the full
     normalized recipes, the full plan (every host, resource, change and
     class), the targets with host key fingerprints, the operation kind and
     the expiry, asks for the first 16 hex of the digest, then invokes
     `ssh-keygen -Y sign` (so a FIDO2 key prompts for a touch).
     (v1.19.0 batch 1, text only: after the rendering, which ends in
     `approval digest: …`, a separate line `confirmation value: <first 16
     hex digits> (…)` names the value to type; `--show` prints it too,
     before "(shown only; nothing was signed)". The comparison, the
     signature and every signed byte are unchanged; DESIGN §43.4.)
  2. **Detached (client has no approval UI, Owner away from the
     controller)**: `sinter approve --export <request-id>` writes a
     self-contained review bundle (normalized recipes, full plan, targets,
     digest, expiry); the Owner reviews it on any machine with Sinter
     (`sinter approve --review <bundle>` renders exactly what channel 1
     renders and recomputes the digest from the bundle contents) and signs
     there. The signature is delivered by a path the approver controls (scp
     to the approvals drop directory owned by the approver group, or `sinter
     approve --import` on the controller). **Signatures pasted into a chat are
     never accepted by the MCP side**; the MCP process cannot write the
     approvals directory.
  3. Future (not v1.17.0): a second-device approval page served by the
     Gateway lane — out of scope while the Gateway is frozen.
- An AI or MCP client cannot create or forge an approval: it has no approver
  key, cannot write `allowed_signers`, the approvals directory or the run
  store, and the digest covers everything executed.
- Key policy (`approval-policy` section of `operate-policy.toml`):
  `allowed_signers` principals per target; `require_sk = ["high"]` (FIDO2
  `sk-ssh-ed25519` / `sk-ecdsa` keys required for the high-risk class;
  checked from the signature's key type); optional `require_verify_required
  = true` (checked from the UV/UP flags inside the SSHSIG signature, §10);
  `two_person = true` per target (two signatures from different principals
  **and** different keys over the same digest).
- MCP elicitation, a chat message, a tool confirmation dialog or a Skill are
  never approvals (client-controlled; ADR 0004 §2.2).
- Expiry: default 30 minutes, max configurable (≤ 24 h); high-risk classes
  default 10 minutes.
- High-risk class (connection-risk classes of DESIGN §43, any resource
  outside the per-target low-risk allow-list, `user`/`group` privilege
  changes, `sysctl`, `kernel_module`, `crypto_policy`, deletes, plugin mutate
  ops): signature from a FIDO2 key when `require_sk` covers `high` (default
  on), a second principal when `two_person = true`; a non-`sk` signature is
  refused for these classes.

### 4.3 Claim, preflight and execution (runner)

1. Runner sees an approval; recomputes the canonical digest from the
   approver-owned request snapshot (§10; never from the tunnel-side request or
   the approval file's own claims) and verifies
   the SSH signature(s) over it against `allowed_signers` (principal,
   namespace, key type per policy). Anything else (HMAC record, unsigned
   file, wrong namespace, unknown principal) → `refused`.
2. Checks expiry; claims single use by exclusive creation of
   `used/<digest>` **before any contact** (existing §43.4 semantics) and
   appends `claimed` to the ledger.
3. Re-runs the proposal policy against the approved content (server-side
   enforcement; a request that passed policy at request time but violates a
   policy changed since is refused).
4. Re-checks, immediately before contact, that the approver principal is
   still in `allowed_signers` and the target still in the policy (a revoked
   key or target → `refused`).
5. Connects with the write identity; verifies host key equals the approved
   `host_key_sha256`; re-plans read-only; compares the full content digest;
   any difference → state `mismatch`, no mutation, the Owner must re-request
   (drift detection after plan).
6. Applies with the existing engine; each change re-checks its change digest
   at its turn (existing). Progress events are appended to
   `runs/<run-id>/events.jsonl` (fsync per event) and `state.json` is
   replaced atomically.
7. Final result written to `result.json` (redacted exactly like plan/apply
   JSON output; no secret values; diff of sensitive resources withheld);
   ledger `applied|failed|indeterminate`.

### 4.4 Disconnects, restarts, unknown states

- The tunnel/MCP process takes no part in execution; a tunnel drop changes
  nothing. A reconnected client calls `sinter_get_run <run-id>` or
  `sinter_list_runs`; all state is in the run store.
- Runner crash or host reboot during `applying`: on start the runner finds
  runs in `claimed`/`preflight`/`applying` without a final record and marks
  them `indeterminate` with the last completed resource; it **never
  re-executes** (the approval is used). Same for SSH loss mid-resource:
  `indeterminate` (existing exit-6 semantics).
- "Continue/resume" is always a **new** request: the Owner asks for a new
  plan from the current state (which shows only the remaining changes) and
  approves it. `sinter_request_apply --continue-from <run-id>` only
  pre-fills the same recipe set and targets; it carries no authority.
- Connection-risk resources follow §43 / §43.6 guarded procedures; when the
  result cannot be observed after the connection is lost, the run is
  `indeterminate` and the report says which management path was affected
  (answers ADR 0003 §8.2 last row).

### 4.5 Withdrawal, cancellation, stop and disconnect (Owner decision A-04)

The tunnel carries no trustworthy caller identity, so nothing a tunnel
caller does may stop or alter someone else's approved work.

| Situation | Who can do it | Effect |
|---|---|---|
| Withdraw a request **not yet approved** | tunnel (`sinter_withdraw_request`) or controller | request marked `withdrawn`; nothing ran; worst case for abuse is a re-request (no change to any host) |
| Cancel a request **approved but not yet claimed** | **Owner only**: a signed cancellation (`sinter runs cancel --sign <id>`, same signature rules as approvals, namespace `sinter-cancel@1`) or the controller terminal as the approver | approval marked `cancelled` and its `used` marker created, so it can never run |
| Interrupt a **running** apply | **Owner only** (signed cancellation or controller terminal); a tunnel `sinter_request_cancel` only records a wish in the tunnel-side queue, shown to the Owner by the approver CLI / `sinter runs` (the runner never reads it) | runner stops before the next resource; never inside a resource or a §43.6 guarded procedure; result `cancelled_partial` |
| Owner force stop | Owner on the controller (`systemctl stop sinter-runner` / `sinter runs kill`) | current resource interrupted → run `indeterminate`; startup sweep never resumes it |
| Tunnel / MCP disconnect | — | **no effect** on any run; never treated as a cancellation, never a reason to re-run |
| Runner crash / host reboot | — | run `indeterminate` (§4.4); no re-execution |

Handlers after a cancellation: handlers whose notifying resource was applied
and that are in the approved plan run unless the signed cancellation says
`--skip-handlers` (default runs them, because skipping a reload can leave a
service with a changed but unloaded configuration).

After any interruption (`cancelled_partial`, `indeterminate`): the run record
lists applied, skipped and unknown resources; the ledger records who stopped
it and how; recovery is always **re-plan → new request → new approval** from
the current host state; nothing is assumed applied or not applied without
observation; for connection-risk resources the report names the affected
management path and the guarded-procedure state.

### 4.6 Backups and rollback

- Runs list the backups they took (`backup.paths`, store path, run id).
  `sinter_list_backups` returns metadata only.
- Sinter has no automatic restore (DESIGN §36). Rollback through the tunnel
  is a new request whose recipe restores the previous content (e.g. a
  generated recipe from a backup manifest, `sinter backup recipe <run-id>`,
  future), approved like any other change. A dedicated `restore` operation
  kind, if ever added, gets its own approval kind and review.

## 5. Policy (server-side, applied at request time and again at claim)

Extends ADR 0003 §5.3 (unchanged refusals remain):

- Per-target allow-lists: resource types, paths (globs), packages, services,
  plugin types; operation kinds (`apply`, `cancel`); max resources per run;
  allowed time windows (optional).
- Always refused through the tunnel in v1.17.0 (ADR 0003 §5.3 unchanged,
  §10): `command` resources and handlers, `include`, `source`, secret
  references, `postgresql_role`, plugin mutate ops and `plugin` handlers, any
  path in ADR 0003 §5.3's deny list. (Possible later relaxations — secrets
  decrypted only by the runner, allow-listed plugin mutate ops — need their
  own Owner decision.)
- Also always refused through the tunnel since v1.17.1 (§11): the `validate`
  block of `file`/`template` resources (P0, finding F-1) and a non-empty
  `env` of any resource, including the recipe-wide `env:` merged into
  `package`, `dnf_module` and `command` (P0-R1, audit A-1), and the value
  rules of P0-R2 (setuid/setgid modes, root-equivalent groups, shells
  outside a fixed list, the `root` account, dangerous kernel parameters),
  and the `dnf_repository` type (P0-R3, re-check S-5). Since v1.17.1
  (independent audit H-1) the path rules and the class read the applied
  value: the frozen `path` (variables applied at load), recorded under
  `desired.resolved` with the applied `name` of a `package` or `service`
  when the declared text is interpolated, and shown by the approver; a
  `link` `target`, a `user` `home` (now under the path rules, L-5) and
  every `state` must be literals; anything not available as a value is
  refused.
- Secrets in runner-executed applies: the runner is unattended, so only age identities usable without a TTY passphrase (a recipient key file readable by `sinter-runner` only) can be used; a recipe needing a passphrase-protected identity is refused at claim with a clear reason (apply it on the terminal instead). The decrypted value never enters the run store, the ledger or MCP output.
- Inline proposals (`allow_inline_proposals`) are off by default: only
  administrator-published recipes can be requested.
- The request cannot name connection details, users, `--sudo`, keys or
  targets files; these come from the runner's files.
- Policy file: `operate-policy.toml` owned by root, read by both `sinter-mcp`
  and `sinter-runner`; its digest is in the approval digest.

## 6. Audit log

- Ledger (existing §43.4 hash chain) extended with `requested`, `approved`
  (approver principal, channel, key fingerprint), `claimed`, `preflight`,
  `mismatch`, `cancel_requested`, `applied|failed|indeterminate|
  cancelled_partial`, `expired`, `refused`.
- Tamper resistance beyond tamper evidence: the ledger is owned by
  `sinter-runner`, append-only by `chattr +a` where available (documented,
  optional), and each record's chain head can be exported (`sinter ledger
  head`) to the Owner or an off-host store; signed checkpoints with the
  runner's key every N records. Retention and off-host copies stay operator
  decisions (ADR 0003 §8.2).
- Leakage: no secret values, no private keys, no targets-file addresses in
  MCP-visible records; the run store has a redacted view (MCP) and a full
  view (controller, `sinter-runner` group).

## 7. Answers to ADR 0003 §8.2 open items

| Topic | Decision |
|---|---|
| Approval mechanism | asymmetric SSH signatures only for tunnel applies; HMAC stays local-only (§4.2) |
| Cancellation rights | withdraw unapproved: tunnel; cancel/interrupt approved work: Owner signature only (§4.5) |
| Proposal process configuration | `sinter mcp --profile operate` + `[operate]` section; disabled by default |
| Remote execution of an approved apply | `sinter runner`, separate account, write identity + targets file, systemd |
| Binding for bundles / several hosts | one request = one approved set; exact-set execution |
| Caller identification | not needed for authority (§2); tunnel session metadata recorded only as information |
| Progress | read-only run store views |
| Results | redacted `result.json` |
| Execution when the tunnel drops | independent; no dependency |
| State after reconnecting | `sinter_get_run` / `sinter_list_runs` |
| No double execution across restarts | used marker before contact + startup sweep to `indeterminate` |
| History retention | operator decision; export of chain heads |
| Resource Plugins | refused through the tunnel for apply in v1.17.0 (all plugin types, including future format-2 types; observe only); a later Owner decision may change this |
| Changes whose result cannot be observed after connection loss | `indeterminate` + management-path note |
| MCP protocol revision | ADR 0004: operate tools exist on both legacy and modern paths (they are ordinary tools); verification of tunnel relay of modern traffic remains open |

## 8. What this does not change

- `sinter apply`, `plan --approval-request`, `sinter approve`, `apply
  --approval` keep working exactly as today.
- `sinter mcp` without `--profile operate` keeps eight read-only tools.
- No HTTP listener, no inbound port, no OAuth server in Sinter.

## 9. Verification required before implementation is called done

- Unit/property tests: digest canonicalisation, signature verification
  (valid, wrong principal, wrong namespace, expired, replayed, altered plan),
  exact-set execution, policy re-check at claim, startup sweep.
- Permission tests: `sinter-mcp` cannot write approvals/runs/ledger; runner
  refuses to start with widened permissions.
- Fault injection on the fake target: SSH loss mid-resource, runner kill,
  disk-full on the run store (fail closed: no mutation without the ability to
  record), cancel timing.
- Mutation testing only for the approval/claim boundary, within the AGENTS
  limits (≤5 mutants, stated hypotheses).
- Real-host: on lightweight local VMs or approved GCE later; tunnel relay
  verification with ChatGPT (ADR 0002 §14).
- Independent security review of this ADR and of the implementation.

## 10. Hardening from independent audit R2 (2026-11-30)

- **Request snapshot (M-1).** `sinter approve --sign/--import` copies the
  exact canonical request into the approver-owned approvals directory next to
  the signature. The runner reads **only that snapshot** (`O_NOFOLLOW`,
  regular file, size cap 1 MiB, strict schema, unknown keys refused, errors
  never echo content). Tampering with or deleting the tunnel-side request
  after approval has no effect. An existing valid approval wins over any
  later withdraw marker; the approver CLI refuses to sign a request already
  marked withdrawn; the ledger records the order. Tests: tamper/delete after
  approval → run executes from the snapshot; symlinked request → refused
  without reading the target.
- **Executor manifest and expiry (M-2).** A root-owned, non-secret executor
  manifest (`/etc/sinter/runner/executor.toml`: per target ssh_user, sudo,
  write-key public fingerprint, pinned host key) is readable by approver and
  runner. The approver CLI fills these digest fields from the manifest, never
  from the request; the runner checks its live configuration equals the
  manifest before contact. `expires_at` is chosen and confirmed by the
  approver at signing; the runner enforces the policy maximum of
  `expires_at - created_at` and rejects a `created_at` in the future (clock
  skew margin 2 min). `used/` markers are kept at least max expiry + margin.
- **Signature checks (M-3).** Sinter parses the SSHSIG blob itself (namespace,
  hash algorithm, key type, and for `sk-*` keys the FIDO flags): `require_sk`
  checks the key type, `require_verify_required` checks the **user-verified
  (UV) and user-presence (UP) flags** in the signature, not the key type.
  `ssh-keygen -Y verify` (absolute path `/usr/bin/ssh-keygen`, `env -i`,
  minimum OpenSSH version recorded at `runner init`, strict output parsing) is
  used in addition for the cryptographic check, or a native Rust SSHSIG
  verifier with test vectors. `two_person` requires two distinct principals
  **and** two distinct key fingerprints. Signed cancellation
  (`sinter-cancel@1`) binds `{run_id, approval_digest, action, nonce,
  issued_at, expires_at}`, is single use (used marker), and is delivered like
  approvals.
- **Refusals stay as in ADR 0003 §5.3 for v1.17.0 (M-4).** The relaxations
  drafted in §5 (secret references with runner-only decryption, allow-listed
  plugin mutate ops, `source` inside published roots) are **not adopted in
  v1.17.0**: through the tunnel, secret references, plugin mutate operations,
  `plugin` handlers, `source`, `include`, `command` resources/handlers and
  `postgresql_role` remain refused, exactly as ADR 0003 §5.3. Each relaxation
  is a future change that needs its own Owner decision and an update of ADR
  0003. Since v1.17.1 the `validate` block (F-1) and a non-empty `env` (A-1)
  are refused too (§11). (The §5 bullets on secrets and plugin mutate ops describe that future
  option only.)
- **Safe rendering (M-5).** One renderer for the terminal and `--review`:
  every control, ANSI/OSC escape, carriage return, bidi and zero-width
  character is shown escaped (`\u{…}`), long lines are wrapped with explicit
  continuation markers, output has a size cap with visible truncation marks;
  the bundle stores raw bytes, the reviewer always sees the escaped form.
  Tests with escape-sequence and bidi payloads in recipe text and in
  host-controlled diff content.
- **Runner operations (L-7).** At start the runner checks that the uids of
  runner, mcp and approver are distinct and that `sinter-mcp` is in neither the
  runner nor the approver group; the request queue has a per-target quota and
  rate limit (disk-fill protection).
- Request input hygiene (N-5): the approver CLI reads tunnel-written
  requests with `O_NOFOLLOW`, regular-file check, 1 MiB size cap and strict
  schema (unknown keys refused), and never echoes content in errors.
- Naming (L-6): `sinter_list_inventory` extends the existing
  `sinter_list_targets` (same opaque names plus group and OS facts); it is not
  a second registry.

## 11. Security review before Phase 2 (2026-11-30, REVIEW-ADR0005)

Governs over §10 and earlier sections.

- **Read identity cannot become a write path (H-1).** With `--profile
  operate`, every read target profile MUST have `sudo = false` and a remote
  account different from the executor manifest's `ssh_user` for that target;
  `sinter mcp --profile operate` and `sinter runner` both refuse to start
  otherwise. The read key is documented with `restrict` (no PTY, no
  forwarding) in `authorized_keys`, and `runner init` records whether `sudo -n
  true` fails for the read account (informational). An explicit
  `operate.accept_read_root = true` exists only as a documented Owner opt-in
  that voids the W2 separation claim for that target. Test: operate with a
  `sudo = true` read profile → refused at start.
- **Local clients and agents (H-2).** `sinter mcp --profile operate` refuses
  to start unless its effective uid is the configured `sinter-mcp` uid and
  differs from the approver and runner uids; local clients launch it through
  `sudo -u sinter-mcp` or an equivalent launcher. Tunnel approvals require an
  `sk-*` key with the user-presence flag for **every** class by default
  (`require_sk = ["all"]`) and user verification for the high-risk class; a
  non-`sk` approver key is an explicit Owner opt-in whose documentation states
  that any process of the approver account can then approve. AI agents running
  as the approver account are inside the approver's trust boundary except for
  the hardware touch/PIN; the touch prompt shows the digest prefix the human
  compares. Tests: operate started as the approver uid → refused; non-`sk`
  signature under the default policy → refused.
- **What the approver sees is what the digest binds (H-3).** The approver
  CLI reads the request once into memory and renders, digests and snapshots
  from those same bytes; verifies `sha256(normalized recipe text) ==
  normalized_sha256` for every recipe (and against the root-owned published
  file for published recipes) and the vars digest; recomputes every
  `change_digest` from the displayed `{id, type, class, desired, observed,
  steps}`; recomputes `desired` and `class` locally from the verified recipe,
  vars and model; refuses on any difference before showing a signable prompt.
  The runner's re-plan compares full change records, not only digests.
  Tests (C-7): a request whose displayed change differs from its
  `change_digest` → refused before any signable prompt; a recipe whose text
  does not hash to the listed `normalized_sha256` (or differs from the
  published file) → refused before any signable prompt; a request edited
  between display and signing cannot change what is signed (one read).
- **One reader of tunnel input (M-1).** The runner never parses `requests/`.
  Requests and cancel wishes are shown only by the approver CLI / `sinter
  runs` on the Owner side; the runner ledger records only what the runner
  observes (approved snapshot onward); the approver CLI appends `requested`,
  `approved`, `withdrawn` and `cancel_wish_seen` events to an approver-side
  ledger.
- **Digest v2 is unkeyed SHA-256 (M-2).** Neither runner nor approver uses
  `approval.key`; every sensitive resource (`sensitive: true`, secret
  material) is refused through the tunnel in v1.17.0.
- **Single use per request too (M-3).** The claim step creates, besides
  `used/<digest>`, the exclusive marker `used/request/<request_id>-<nonce>`;
  the nonce is generated by the approver CLI; the approver refuses to sign a
  request that already has a snapshot unless the earlier one was cancelled.
  Test: two valid signatures for one request → the second is refused.
- **Bundles and several hosts (M-4).** The runner re-plans **all** hosts of
  the set before mutating any (all-or-nothing preflight); resources whose plan
  is `unknown`/`deferred` are refused through the tunnel in v1.17.0 (request
  per recipe instead); a failure on one host stops the hosts not yet started
  (`cancelled_partial`).
- **Permission layout and platform scope (M-5).** The implementation carries a
  layout table (path, owner, group, mode) for `requests/`, `approvals/`,
  `runs/<id>/{public,full}`, `used/`, ledgers, keys, policy,
  `allowed_signers`, `executor.toml`, with a `sinter-runview` group for the
  redacted view and the write key 0600 runner-only. The runner refuses a store
  on a filesystem that ignores ownership (macOS `MNT_IGNORE_OWNERSHIP`) or
  carries ACLs. **W2 in v1.17.0 is supported on Linux with systemd**; on macOS
  the runner runs only against Sinter's fake target for development and tests.

  Layout (C-6). `<store>` is `/var/lib/sinter-apply` by default. v1.17.0
  supports one named approver account (`<approver>`); several approvers would
  need a group-writable `approvals/`, which is not offered. No ACLs, no setgid
  bits; every path is checked (owner, group, mode, type, no symlink) at start
  of the runner, of `sinter mcp --profile operate` and of the approver CLI,
  and any deviation is fatal.

  | Path | Owner | Group | Mode (dir / file) | Written by | Read by |
  |---|---|---|---|---|---|
  | `<store>/` | root | root | 0755 | root (`runner init`) | all |
  | `<store>/policy.toml`, `<store>/allowed_signers` | root | root | — / 0644 | root | all |
  | `<store>/executor.toml` (write targets) | root | sinter-runner | — / 0640 | root | runner |
  | `<store>/requests/` (requests, cancel wishes) | sinter-mcp | `<approver>`'s primary group | 0750 / 0640 | sinter-mcp | approver CLI (never the runner) |
  | `<store>/approvals/` (signed approvals, request snapshots, signed cancels) | `<approver>` | sinter-runner | 0750 / 0640 | approver CLI | runner |
  | `<store>/used/` (digest and request markers, never deleted) | sinter-runner | sinter-runner | 0700 / 0600 | runner | runner |
  | `<store>/runs/`, `runs/<id>/`, `runs/<id>/public/` | sinter-runner | sinter-runview | 0750 / 0640 | runner | runner, members of sinter-runview (sinter-mcp, approver) |
  | `<store>/runs/<id>/full/` (unredacted results) | sinter-runner | sinter-runner | 0700 / 0600 | runner | runner (root for `sinter runs show --full`) |
  | `<store>/ledger/runner.jsonl` | sinter-runner | sinter-runview | 0750 / 0640 | runner | sinter-runview |
  | approver ledger (`$XDG_STATE_HOME/sinter/approver-ledger.jsonl`) | `<approver>` | `<approver>` | 0700 / 0600 | approver CLI | approver |
  | write SSH key (`~sinter-runner/.ssh/`) | sinter-runner | sinter-runner | 0700 / 0600 | root (`runner init`) | runner |
  | read SSH key and read targets file (`~sinter-mcp/`) | sinter-mcp | sinter-mcp | 0700 / 0600 | root | sinter-mcp |

  The approver's signing key stays where the approver keeps it (an `sk-*`
  key by default) and is never inside `<store>`.
- **Durability order (M-6).** Claim: create the `used/` markers (O_EXCL, fsync
  file and directory) → runner ledger `claimed` (fsync; any error aborts before
  contact) → run directory + `state.json` (temp, fsync, rename, fsync dir) →
  contact. The startup sweep reports used markers without a run as
  `claimed_no_run` (no contact happened, never re-executed).
- **Policy defaults (M-7).** Allow-lists default to empty (deny); repository
  types, systemd units/timers/drop-ins and `link` are high-risk; ADR 0003 §5.3
  path rules also apply to `link` targets and unit `Exec*` paths; `user`
  shells/groups/keys and `sysctl` keys such as `kernel.core_pattern` are
  high-risk.
- **Plugins (M-8).** All plugin resource types are refused through the tunnel
  for apply in v1.17.0.
- **Pre-publication `validate` (F-1, v1.17.1, P0).** The `validate` block of a
  `file`/`template` resource names a free absolute program with free
  arguments and runs it on the target with the write identity at
  publication: it is command-equivalent. v1.17.0 neither refused it nor
  classified it high (the independent audit reproduced a request, signature
  and runner execution of `/bin/sh -c …` from a published recipe). The
  operate policy (`src/operate/policy.rs` `refusals`) refuses every resource
  whose `with` contains the key `validate`, whatever its value, on the key's
  presence before any evaluation, with "`<id>: validate runs a program on the
  target and is refused through the tunnel like a command resource (ADR 0003
  §5.3)`"; `class_of` makes it high (defence in depth). The refusal is
  enforced at every point the policy runs: `sinter_request_apply` (before any
  host is contacted and before a request is stored), `sinter approve`
  (`verify_request_locally`, before anything is signable) and the runner
  (`verify_request_locally` after the claim and before any contact: a
  validly signed approval made before the fix ends `refused`, ledger
  `refused`, no re-plan, no apply). No policy key can re-enable it. The
  terminal (`sinter apply`) is unchanged, and the read-only plan (request
  tool, read-only MCP tools) never runs the validator. A fixed, Core-defined
  validator for a first-party program profile is a different form and needs
  its own Owner decision before it is accepted through the tunnel.
  Regression tests R1–R7 and the indirect paths (loops, `when`, variables,
  bundles, `include`, plugin types) are in `src/operate/tests.rs` (`f1_*`).
- **Environment of root-run programs (A-1, v1.17.1, P0-R1).** The `env` of a
  `package`, `dnf_module` or `command` resource (and the recipe-wide `env:`,
  merged into it when the model is loaded) has free names apart from `PATH`,
  `LANG`, `LC_ALL` and `HOME`, and is set after `sudo` (`env -i … K=V
  program`), so it reaches the package manager run as root: `LD_PRELOAD`,
  `PYTHONPATH`, `APT_CONFIG` and the like make it command-equivalent. v1.17.0
  neither refused it nor classified it high. The operate policy refuses every
  resource whose frozen `env` is not empty (absent, `null` and `{}` add
  nothing and are accepted; any other shape is refused), with "`<id>: env
  sets environment variables of a program run with the write identity on the
  target (for example the package manager) and is refused through the tunnel
  like a command resource (ADR 0003 §5.3)`", at the same three points as
  `validate` and before any contact; `class_of` makes it high. A deny-list of
  names was rejected (it would miss names); an allow-list of harmless names
  (for example a proxy variable) would need its own Owner decision. The
  terminal is unchanged. Tests `a1_*` in `src/operate/tests.rs`.
- **Values that escalate on the target (re-check S-1…S-5, v1.17.1, P0-R2).**
  The refusals so far covered what the runner itself runs; these cover what
  a change leaves for local accounts or the kernel to run as root. Refused,
  with a reason each, at the same three points before any contact
  (DESIGN §24.6 lists the values): a setuid/setgid `mode` (S-1, HIGH in the
  re-check: class `low`, any target that allows `file`; also on existing
  files whose metadata only is managed); `user` membership of a
  root-equivalent group, a shell outside a fixed list and the `root`
  account (S-3); kernel parameters that run programs as root or weaken
  protections (S-4). Values these rules read must be literals (fail
  closed). o+w modes are high. `HIGH_PATHS` covers more configuration that
  root runs or loads, and a broad path allow-list is warned about by the
  runner at start and by the approver CLI before signing (S-2; refusing it
  would break existing policies). Tests `s1_*`, `s3_*`, `s4_*`
  (`src/operate/tests.rs`) and the policy unit tests `s2_*`, `s4_*`.
- **`dnf_repository` refused (re-check S-5, v1.17.1, P0-R3).** P0-R2 left its
  values unrestricted as a known limitation; re-check 2 noted that this is
  a risk acceptance, not a fix. The type is now refused through the tunnel
  (`ALWAYS_REFUSED`, fail closed) with "`<id>: dnf_repository is refused
  through the tunnel: its repository URLs and signing key are free, so
  packages from another source could run scripts as root (apply it on the
  terminal)`", at the same three points before any contact, whatever the
  target allow-list says; it stays high. The terminal is unchanged.
  **Future work (proposal, needs an Owner decision):** accept it again only
  with a per-target allow-list of repository URL prefixes (https only) for
  `baseurl`/`mirrorlist`/`metalink`, `gpgcheck: true` required (already
  enforced by the type), and `gpgkey` limited to local
  `file:///etc/pki/rpm-gpg/` keys or an allow-listed URL. Also in P0-R3
  (re-check 2): more `HIGH_PATHS` (DESIGN §24.6), the groups `kmem` and
  `video`, and the kernel parameters `fs.binfmt_misc.*` and
  `vm.unprivileged_userfaultfd`. Tests `s5_*`, `r3_*`.
- **Roots of high-risk trees (V118-L3-HIGHPATH-ROOT, v1.17.1).** A
  `HIGH_PATHS` entry `/x/**` matched only below `/x`, so a `directory` or
  `file` whose path is the root itself (`/etc/systemd`, `/root`,
  `/etc/pam.d`, `/usr/local/bin`, `/etc/yum.repos.d`, …) was class `low`,
  although changing its owner or group lets the new owner replace the
  configuration root loads below it. `class_of` now treats the root of every
  `/x/**` entry (also `/x/`) as high; a same-prefix sibling (`/xy`) is not
  affected, nothing that was high becomes low and no refusal changes. The
  path allow-list warning samples the roots too. Tests `highpath_root_*`
  (`src/operate/tests.rs` and the policy unit tests). Parent directories
  above the roots (`/etc`, `/usr/local`, …) stay outside this rule.
- LOW items adopted: random `runner_id` in the digest (L-1); `used/` markers
  are never deleted (L-2); any live policy digest difference → refused (L-3);
  strict SSHSIG parsing rules (L-4); no setgid helper (L-5); the ledger is
  tamper-evident only unless chain heads are exported off-host, which is a
  documented operational requirement (L-6); `sinter runs kill` only for root or
  `sinter-runner`, `KillMode=control-group` (L-7); the runner uses only its
  own clock for expiry and the approver warns on clock difference (L-8);
  systemd hardening (`NoNewPrivileges`, `ProtectSystem=strict`,
  `ReadWritePaths=` store only, `PrivateTmp`, `UMask=0077`, start limits) (L-9).

## 12. Implementation (Phase 2, 2026-12-01; not released)

Code: `src/operate/` (module documentation names each control), engine hooks
in `src/engine.rs` (`StopControl`) and `src/risk/engine.rs`
(`expect_host_key`), CLI in `src/main.rs`, serve in `src/serve.rs`.
Operations guide: `docs/design/v1.17.0/tunnel-apply-operations.md`.
Evidence: `audit-artifacts/v1.17.0-phase2-2026-12-01/` (outside the
repository).

Interpretations of §10/§11 made by the implementation (for the audit; none
widens what the tunnel side can do):

| # | Topic | Implementation | Reason |
|---|---|---|---|
| I-1 | C-6 request files | `requests/` stays sinter-mcp:&lt;approver group&gt; 0750; files are **0644** (not 0640) | Linux gives a new file its creator's group; the table allows no setgid directory and L-7 forbids sinter-mcp in the approver's group. The directory limits readers exactly as 0640 files would. |
| I-2 | approver group membership | the approver is a member of `sinter-runner` | needed to give published approvals group `sinter-runner` (same reason); it also lets the approver read `executor.toml`, which §10 M-2 requires. The approver still cannot read `used/`, `full/` or the write key (all owner-only). |
| I-3 | H-1 across accounts | `policy.toml` names `read_ssh_user` and `write_ssh_user` per target | sinter-mcp cannot read `executor.toml` and the runner cannot read the read targets file; each side checks its own file against the root-owned policy, so together they enforce "sudo = false and a different remote account". |
| I-4 | M-3 marker | `used/request/<request_id>` (keyed by the request id only) | the approver generates a new nonce per approval, so `<request_id>-<nonce>` would not stop a second approval of one request; keying by the request id does (stricter). A cancelled-before-claim approval does not create it, so the request can be approved again, as §11 M-3 allows. |
| I-5 | cancellation | signed only (`sinter-cancel@1`); no unsigned terminal cancel; one authorised signature suffices even for `two_person` targets | a cancellation only stops work. Force stop is `systemctl stop sinter-runner` (→ `indeterminate`); `sinter runs kill` is not implemented. |
| I-6 | change records | `{id, type, class, desired, observed, steps}`: `class` is the operate class (`low`/`high`, §11 M-7); `desired` the normalized declared fields; `observed` the plan outcome (change, flags, full diff) without message text; `steps` empty (types with planned steps are refused) | the approver recomputes `desired`, `class`, the model digest and every change digest locally (H-3); the runner compares the full records of a fresh read-only plan. |
| I-7 | connection-risk resources | refused through the tunnel (narrower than §4.4) | the §43.6 guarded procedures are not wired into the runner in v1.17.0. |
| I-8 | file systems | Linux: ext4, XFS, Btrfs, tmpfs only; macOS: refused when mounted `noowners` | fail closed for FAT/NTFS/FUSE/network file systems (M-5). |

Not implemented in Phase 2 (each is refused or absent, never approximated):
detached review (`--export`, `--review`, `--import`, §4.2 channel 2); bundles
in one request (request per recipe); `--continue-from`; signed ledger
checkpoints and `chattr +a` (L-6: the head export is the control);
`sinter runs kill`; the tunnel relay verification with ChatGPT (ADR 0002
§14); the docs site page (written for the release, §12.2).

NOT VERIFIED: `sk-*` approver keys end to end (no FIDO2 hardware: the
default policy's refusal of non-`sk` keys, the flag parsing on synthetic
blobs and the non-`sk` opt-in are tested); the runner on distributions other
than Rocky Linux 10 aarch64; a runner killed in the middle of a resource on a
real host (fault injection on the fake target only).

### 12.1 Remediation after the independent audit (AUDIT-PHASE2, 2026-12-01)

The audit's verdict was CONDITIONAL GO with conditions C-1..C-4. Changes:

- **C-1 (H-1, cancel before claim).** The runner processes pending signed
  cancellations at the start of each approval's handling and again
  immediately before the claim; a cancelled approval is never claimed and no
  host is contacted. The cancel watcher runs from the claim (not only during
  apply): a cancellation of the running run raises its stop flag (during
  preflight the run ends `cancelled` before any change; during apply it stops
  before the next resource), any other cancellation is processed as for a run
  not in progress. One authorised principal's cancellation suffices, also on
  a `two_person` target (I-5, documented in the operations guide).
- **C-2 (M-1).** One runner per store: `used/runner.lock` is held with
  `flock(LOCK_EX|LOCK_NB)` for the runner's lifetime; a second runner refuses
  to start, so it cannot sweep a run in progress.
- **C-3 (M-2).** MCP-readable run views (`runs/<id>/public/`) never name an
  approver principal: refusals before the claim get a fixed public reason
  (detail in `full/`), `cancelled_by` is in `full/` only. The runner ledger
  (sinter-runview, which includes sinter-mcp, can read it; C-6 unchanged)
  records key fingerprints instead of principal names (I-9). Principal names
  remain in `allowed_signers` (world-readable by design) and in the approver
  ledger (0600). A fingerprint in the runner ledger can be mapped back to a
  principal through `allowed_signers`; principals are not secret, and the
  point of C-3 is only that tunnel-facing views do not carry them (REAUDIT
  L-R1). Ledger lines written before this change (development test stores
  only; nothing was released) still contain principal names; such a store is
  re-created rather than edited, because the ledger is hash-chained.
- **L-R2 (REAUDIT-PHASE2).** A run cancelled before the claim is recorded
  with `claimed: false`. The approver CLI signs a new approval for the same
  request only after such a cancellation; after a cancellation that came
  after the claim (preflight or apply), the request's single-use marker is
  spent, so the CLI refuses and the requester must submit a new request.
  Test: `lr2_reapproval_only_after_a_cancel_before_the_claim`.
- **C-4 (M-3).** Tests for: a principal in `allowed_signers` that the target
  does not list (approval and cancellation), the live `executor.toml`
  re-check (host key, sudo), a cancellation of another run during a run, a
  signed cancellation through the watcher during preflight and apply, and
  refusal reasons checked in every negative test.
- **LOW.** L-1: a stop because progress could not be recorded is not an
  Owner cancellation (no handlers, no manager synchronization, its own
  reason). L-2: a cancellation whose expiry precedes its issue time is
  refused without arithmetic underflow. L-3: a cancellation whose approval or
  signature cannot be read is refused once. L-4: `handlers_pending` of every
  host is part of the approval body (bound by the digest; the approver
  cannot recompute it, the runner's re-plan must reproduce it). L-5: each
  approval and cancellation file is checked for an ACL when the runner reads
  it; the store root's entries are checked at start only (documented). L-6
  (skills lock contention in an unrelated test) is outside this phase.

### 12.2 Deferral ledger (v1.17.0 RC, 2026-12-01)

The items below are **not implemented in v1.17.0** and are not
approximated: each is refused or absent, and the user documentation says
so. The target versions are proposals for the Owner's release planning, not
decisions.

| Item | ADR reference | Behaviour in v1.17.0 | Reason for deferral | Proposed target |
|---|---|---|---|---|
| Detached review / remote approval (`sinter approve --export`, `--review`, `--import`) | §4.2 channel 2 | absent: approvals are made on the controller terminal (`sinter approve --sign`) | a second channel for approval bytes needs its own threat review (clock of the review machine, §11 L-8; transport of the request snapshot) | v1.18.0 or later, after an independent review of the channel |
| Bundles in one request (several recipes approved together) | §4.1, §11 M-4 | refused: one request covers one published recipe; a bundle is requested per recipe | a later recipe of a bundle is planned with deferred or unknown resources, so the exact-set approval cannot cover it (DESIGN §43.7) | not before a bundle re-plan design that makes later recipes decidable |
| `--continue-from` (resume a partial run) | §4.4 | absent: after `failed`, `indeterminate` or `cancelled_partial`, re-plan, request and approve again | resuming needs proven partial-state semantics; a fresh plan and approval is the safe path | later; not before real-host evidence of interrupted runs |
| `sinter runs kill` | §4.5, §11 L-7 | absent: force stop is `systemctl stop sinter-runner` (the run becomes `indeterminate`; a remote command may continue) | needs a privilege design (root or `sinter-runner` only, `KillMode=control-group`) | v1.18.0 |
| Signed ledger checkpoints, `chattr +a` | §6, §11 L-6 | absent: the ledger is hash-chained (tamper-evident); export `sinter runs ledger-head` off the host regularly | checkpoints signed with the runner's own key add nothing against a compromised runner; the off-host head export is the control | not planned; reconsider only with an off-host signer |
| Connection-risk resources through the tunnel (`nm_connection`, DESIGN §43 classes above N) | §4.4, I-7 | refused | the §43.6 guarded procedures are not wired into the runner | later, with real-host acceptance of the guarded procedures |
| Tunnel relay of the operate tools with ChatGPT | ADR 0002 §14 | not verified (local relay-equivalent tests only) | a real-host step with the OpenAI tunnel needs a separate Owner approval | release acceptance, if approved |

The documentation-site pages for MCP, Skills and Tunnel Apply (EN and JA)
were written for v1.17.0 (`docs-site/src/content/docs/{en,ja}/guides/`);
they are published with the release, not before.

### 12.3 `approval_digest` is not returned by `sinter_get_run` (v1.18.0, OD-C69-DIGEST-1)

Owner decision (Sinter #70, option (c)): the MCP response of
`sinter_get_run` no longer contains the `approval_digest` field. No
shortened digest replaces it; an MCP client tracks a run by its run id (the
first 32 hex digits of the digest, returned as before as `run.run_id`).

- **Contract.** `tools::RUN_WITHHELD_FIELDS` lists the fields the MCP view
  of a run state or result removes (`approval_digest` only). The stored
  state is not changed; only the response is built without the field.
  State, progress, result, events and errors are returned as before.
- **Unchanged (internal).** The approval body, signatures and their
  verification, approval file names (`approvals/<digest>.{json,sig}`), the
  used marker, the cancellation body and its signature check, the runner
  ledger, the run id derivation, the 16-digit confirmation on the approver's
  terminal, and the local `runs/<id>/public/state.json` (read by
  `sinter-runview` and `sinter runs show` on the controller) keep the full
  digest.
- **Authority.** A public identifier is never an approval authority: a
  cancellation takes effect only with the approval directory's body and an
  allowed signer's signature (`sshsig::check`); knowing a digest or a run id
  grants nothing.
- **Other tools.** `sinter_get_request`, `sinter_list_requests`,
  `sinter_list_runs` and `sinter_list_backups` did not return the digest and
  still do not (test `c70_get_run_never_returns_the_approval_digest`).
- **Clients.** No client in this repository reads the field. Whether an
  external client reads it has not been verified; it is therefore not
  claimed compatible (an external client that read `approval_digest` must
  use `run.run_id`).
