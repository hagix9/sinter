# v1.18.0 design: provider execution model (shared by KVM/libvirt, AWS and later providers)

Status: **DESIGN — not implemented, not approved.** 2026-12-02, revision r2
2026-12-03. Written by the KVM/libvirt design task; the AWS design task owns
the AWS-specific parts (`docs/design/v1.19.0/aws-config-management.md`,
ADR 0009). Revision r2 (§16) addresses the independent audit
`AUDIT-KVM-EXECMODEL-HARDENING` (CONDITIONAL GO: H-1, M-1..M-9) and aligns
this model with the AWS design: the former "[AWS to confirm]" points are
answered in aws-config-management §10 / ADR 0009 §2.10 and are integrated
below (§4.1, §6.3, §6.5, §8.1, §8.2, §8.3). Revision r3 (2026-12-03) addresses
the re-check `RECHECK-KVM-EXECMODEL-HARDENING` (R-1, R-L1, R-L3, R-L5; §16).
Revision r4 (2026-12-03) takes over the resolved AWS audit item H-2
(aws-config-management §10.1–§10.2: account fixed per emulator kind in code,
verified account and emulator version in the approval identity, emulator
identity lock keyed on the endpoint digest) and the re-check 2 item N-3
(§16.2). Nothing here changes released behaviour.

Related: ADR 0006 (provider targets, `Provider` trait, ownership, EC2 → host
bridge), ADR 0005 (signed approvals, runner, `host_key_sha256` pin), ADR 0007
(per-profile stores, cross-store host lock), ADR 0010 (KVM/libvirt provider),
`docs/design/v1.19.0/kvm-libvirt.md`, ADR 0009 and
`docs/design/v1.19.0/aws-config-management.md` (AWS), `docs/design/v1.17.0/resource-plugin-foundation.md`
§4 (what plugins and providers share and do not share).

## 1. Goal and non-goals

Goal: one Sinter recipe set (a bundle) can describe, plan, approve, apply and
audit the whole stack:

1. infrastructure through a provider (network, image, disk, machine, initial
   configuration through cloud-init / user data);
2. the hand-over from a created machine to an SSH host target (address, port,
   user, host key) without trusting an unverified address or key;
3. the existing OS resources and application plugins on that host;
4. a full-stack audit, and a second run that reports no change.

Non-goals:

- A provider-neutral `vm` / `disk` / `network` resource. KVM, EC2, Hyper-V,
  Proxmox VE and OpenStack disagree on sizing (vCPU+MiB vs instance types /
  flavors), images (qcow2 volumes vs AMIs vs VHDX vs Glance), networks (libvirt
  NAT vs VPC/subnet/security groups vs vSwitch vs Neutron) and lifecycle
  (define/undefine vs run/terminate). One resource over all of them would
  either be the intersection (useless) or a union with provider-specific
  holes (unsafe: fields that silently do nothing on some providers). Provider
  resources stay provider-specific (`libvirt.domain`, `aws.ec2_instance`).
- A state file. Identity stays "natural key or ownership marker" (ADR 0006
  §3.3); the run record keeps outputs for evidence, not as the source of truth.
- Running provider code in plugins. Providers are Rust crates behind cargo
  features (ADR 0006 §3.2); plugins stay data (resource-plugin-foundation §4).

## 2. What is shared and what is not

| Concern | Shared (Core) | Provider-specific |
|---|---|---|
| Resource types and fields | typed field schema machinery, diff, validation errors | the types themselves, their fields and limits |
| Ordering | one execution graph for the whole bundle: explicit `depends_on`, implicit edges from references, reverse order for deletes, cycle refusal | nothing |
| Values between resources | output schemas, `Known`/`Unknown` values, reference syntax and type checks, propagation rules (§4) | which outputs a type has and when each becomes known |
| State vocabulary | the common lifecycle states (§5.1) and change classes | mapping from native states |
| Ownership | the contract: marker, explicit import, explicit delete, ambiguity refused, foreign-tool markers refused (§5.2); scopes bound to operate stores (§5.4) | the marker's form (tags, XML metadata, identity-bound on-host owner record) |
| Hand-over to SSH | `HostBinding` (§6): constraint set, host-key sources, reachability, runner-side checks | which constraint values a provider can guarantee (reserved address, MAC, console fingerprint) |
| Approvals | approval body extension, staged/chained modes, high-risk classes (§7) | provider identity in the digest (SSH host key of a libvirt host; for AWS the fields of aws-config-management §10.1, §7.1) |
| Locks | lock keyed by provider identity + binding, reuse of ADR 0007 `host_lock_dir` (§8.1) | whether a provider-side lock exists (libvirt: on-host lock; AWS: none in the first release) |
| Failure handling | step results, Indeterminate, no automatic rollback, the three recovery classes, unknown-outcome mutations never re-sent, bounded waits, remote deadlines (§8) | timeouts per operation, retryable (read) error classes |
| Audit | plan and audit cannot mutate, drift report, full-stack audit composition (§9) | observation calls and how "read-only" is enforced (AWS read-only client; libvirt observe templates) |
| MCP | read-only boundary, request-only apply (§10) | nothing |
| Transport | none — explicitly not shared | AWS: SDK over the contained HTTPS connector (ADR 0006 §3.5); libvirt: SSH to the libvirt host + fixed `virsh`/`qemu-img` templates (ADR 0010) |
| Packaging | feature gating rule: every provider is a default-off cargo feature until the Owner decides otherwise | crate per provider |

## 3. Execution graph

### 3.1 Nodes and edges

- A **node** is either a provider resource (`<profile>/<type>/<id>`) or a
  **host stage** (one recipe set applied to one host target, which may be a
  static inventory host or a `HostBinding`, §6).
- Edges come from:
  1. `depends_on: [<id>, …]` (explicit);
  2. every reference `${<type>.<id>.<output>}` in a field (implicit);
  3. a host stage whose target is a binding depends on the binding's machine
     resource;
  4. the provider's own structural rules (a volume's backing image, a
     domain's volumes and networks) — added by the provider at validate time
     and shown in `--plan` output so the order is never implicit to the user.
- Validation refuses: cycles (the error names the cycle), references to
  unknown ids or unknown outputs, references whose output type does not match
  the field type, references into another bundle, references from a provider
  resource to a host stage's results (host → provider data flow is not
  supported: it would make infrastructure depend on mutable guest state).

### 3.2 Order of execution

- Creates and updates: topological order; ties broken by declaration order
  (deterministic, so plans and approvals are reproducible).
- Deletes (`state: absent`): reverse topological order, after all creates
  and updates of the same run that do not depend on the deleted node. A run
  that both creates and deletes resources that depend on each other is
  refused (split it into two runs).
- Sequential execution (as today, `src/main.rs`) — parallel execution of
  independent nodes is a later performance item (register FR-039); the model
  does not depend on it.
- Fail-fast (as today): the first failed node stops the run; later nodes are
  `not_run`; nothing is rolled back (§8).

### 3.3 Per-node phases

```
observe ──► plan (pure) ──► [approval gate] ──► apply step 1..n ──► wait (bounded) ──► re-observe ──► outputs
   │                                                     │                 │
   └─ Indeterminate if observation is incomplete         └─ per-step result  └─ timeout → Indeterminate
```

- `observe` is read-only and is the only input of `plan`; `plan` is a pure
  function `(desired, observed) → steps + class` (ADR 0006 §3.2).
- `apply` executes the planned steps only; each step re-checks the
  precondition it was planned under (the existing change-digest re-check).
- `wait` is a bounded poll of the provider's observation with a deadline and
  backoff; reaching the deadline makes the node Indeterminate (never assumed
  done).
- `re-observe` after apply produces the outputs; outputs are taken from the
  observation, never from what the step "should" have produced.

## 4. Outputs and values

### 4.1 Output schema

Each provider type declares its outputs with a type and a **known-at** class:

| known-at | Meaning | Example |
|---|---|---|
| `plan` | derivable from the desired fields alone | domain name, declared MAC, reserved address in an owned network, pinned host-key fingerprint |
| `apply` | assigned during apply by the provider | libvirt domain UUID, EC2 instance id, DHCP lease address, generated host key fingerprint |
| `observe` | read from the existing object | everything, for a node that already exists and is not being replaced |

Outputs are never secret. A type that produces a secret (a generated private
key) exposes only its public part or fingerprint as an output.

Examples agreed with the AWS design (aws-config-management §10.3):
`aws.s3_bucket` `name`, `arn` (plan); `aws.sqs_queue` `name` (plan), `url`,
`arn` (apply or observe); EC2 (design only) `instance_id` (apply),
`private_ip` (plan when declared on the ENI = `reserved`, else apply),
`public_ip` (apply; display only unless an owned Elastic IP). libvirt:
kvm-libvirt §6.5.

### 4.2 Values

```text
Value = Known(v) | Unknown { reason, known_after: <node id> }
```

- At plan time an output is `Known` when its known-at class is `plan`, or the
  node exists and is not being replaced; otherwise `Unknown`.
- An `Unknown` value **cannot be read as a concrete value**: there is no
  accessor that returns a default, an empty string or a placeholder. Code that
  needs the value gets an error. In the mock this is enforced by
  `Unknown.get()` raising and `Unknown != Unknown` (evidence
  `audit-artifacts/v1.18.0-design-2026-12-02/kvm/mock/`).
- Propagation: a field that references an `Unknown` output is `Unknown` in the
  consumer's desired state. The consumer's plan shows the field as
  `(known after apply: <node>.<output>)`. If the field is part of the
  consumer's **identity** (a name, a key used to find the object) the
  consumer cannot be planned and is `deferred` (§4.3).
- Change digests (ADR 0005 §4.2, `change_digest`) cover the reference
  expression and the producer's node id, not a value that does not exist yet.
  At apply time the runner resolves the reference and re-checks the field's
  type and constraints before use.
- Values are carried in memory between nodes of one run and written to the
  run record (`runs/<run-id>/outputs.json`, redacted like plan output). A
  later run never reads them back as truth; it re-observes.

### 4.3 Deferred nodes

A node is `deferred` when its plan depends on values that are `Unknown`
**and** the type cannot plan without them (identity fields, or a host stage
whose connection is not fully known, §6.4). A deferred node:

- has no concrete plan and no change digest in the current approval;
- is shown in the plan with the list of missing values and the producing
  nodes;
- is executed only after the values are known and only under an approval
  that covers it (staged mode: a second approval; chained mode: the policy of
  §7.3).

## 5. State, ownership and classes

### 5.1 Common lifecycle vocabulary

| Common state | libvirt domain | EC2 instance | Hyper-V VM (future) | Proxmox VE (future) | OpenStack server (future) |
|---|---|---|---|---|---|
| `absent` | no domain | no instance / `terminated` | no VM | no VMID | no server / `DELETED` |
| `creating` | — (define is atomic) | `pending` | `Starting` after New-VM | `create` task running | `BUILD` |
| `stopped` | `shut off` | `stopped` | `Off` | `stopped` | `SHUTOFF` |
| `running` | `running` | `running` | `Running` | `running` | `ACTIVE` |
| `paused` | `paused`, `pmsuspended` | — | `Paused`, `Saved` | `paused` | `PAUSED`, `SUSPENDED` |
| `transition` | `in shutdown` | `stopping`, `shutting-down` | `Stopping` | task running | `REBOOT`, … |
| `failed` | `crashed` | — | `Critical` | — | `ERROR` |
| `unknown` | observation incomplete | API error | — | — | — |

Desired states offered to recipes are only `running`, `stopped` and `absent`.
`transition` and `creating` are waited on (bounded). `failed` and `unknown`
are never acted on automatically: the node is Indeterminate and the operator
decides.

### 5.2 Ownership contract (all providers)

1. A provider changes or deletes only objects that carry **its ownership
   marker** for the run's ownership scope (`<provider-profile>/<scope>`).
2. An object found by natural key without a marker is **never** changed: the
   plan refuses with a collision error, unless the recipe says
   `import: <provider id>` (exact immutable id: libvirt UUID, EC2 instance
   id) and the approval shows the adoption as a high-risk change.
3. An object with **another scope's** marker is refused even with `import`
   (two Sinter scopes must not fight over one object; moving an object
   between scopes is a manual, out-of-band act).
4. Delete is explicit (`state: absent` + the type's explicit permission flag,
   e.g. `allow_destroy: true`); objects missing from a recipe are never
   deleted.
5. Two objects with the same identity → error, no change.
6. Marker forms: AWS tags `sinter:id`/`sinter:owner` (ADR 0006 §3.3);
   libvirt `<metadata>` in domain XML plus an on-host owner record for
   storage volumes, images and networks (ADR 0010 §3.4).
7. A marker or record proves ownership only together with the object's
   identity, and the identity consists **only of fields that never change
   after creation** (libvirt: pool UUID, name, volume key, filesystem UUID/inode/birth time,
   format; network UUID; AWS: the natural key from the recipe plus the tag).
   Values that the provider's own updates change (capacity, header hashes,
   attributes) are informational and are updated in the same step as that
   update. A record whose identity does not match the live object is a
   collision, never ownership (audit M-1). A field the host cannot provide
   (e.g. no birth time) is never treated as equal: the identity is weak and
   every delete needs an explicit high-class re-confirmation (re-check R-1).
8. Objects carrying another tool's ownership markers (AWS default:
   `aws:cloudformation:*`; administrator-configurable list) are refused even
   with `import` and can only be audited read-only (ADR 0009 §2.9).

### 5.3 Change classes (approval risk)

The ADR 0005 classes apply: `none`, `low`, `high`. Always `high` for
providers: any delete, adoption (`import`), forced power-off, replacement of an
immutable field, a restart of a running machine, a network change that can
affect other machines (adding/removing an owned network's DHCP reservation is
`low`; changing forward mode or address range is `high` and refused while
machines not owned by the run are attached), and any change to a machine's
network attachment.

### 5.4 Ownership scopes and operate stores (audit M-6)

ADR 0007 separates requests, runs, approvers and runner identities per tunnel
profile store. Provider objects must not become a way around that
separation:

- Each store's policy lists the provider profiles and ownership scopes it
  may use: `providers = [{profile = "lab-kvm", scopes = ["web", "db"]}]`.
  A request whose resources use another profile or scope is refused at
  request time and again by the runner at claim (ADR 0005 §4.3 steps 3–4).
- The policy digest is in the approval (as today), so a change of the list
  invalidates outstanding approvals.
- Two stores must not list the same `profile/scope`: the runner start check
  and the approver CLI **refuse** an overlap, unless the Owner lists that
  exact `profile/scope` pair as an allowed overlap in the root-owned executor
  configuration (re-check R-L3, OD-X7; mock `test_store_overlap_refused_unless_allowed`).
- Run ids used by `--continue-from` and binding records are resolved only in
  the requesting store's own runner-owned records; an id from another store
  is "not found" (negative test, mock `test_continue_from_only_in_own_store`).

## 6. Hand-over from a machine to an SSH host target (`HostBinding`)

### 6.1 Recipe form

```yaml
# bundle excerpt
- host_stage:
    id: web01-os
    target:
      from_provider:
        resource: libvirt.domain.web01      # or aws.ec2_instance.web01
        address: reserved                    # libvirt: reserved | lease ; AWS (EC2, design only): reserved | private_ip
        user: admin                          # must equal the user created by cloud-init
        port: 22
        host_key: generated                  # generated | pinned | console
    recipes: [base.yaml, web.yaml]
```

The `from_provider` block is the only way to turn provider outputs into a
host target. It accepts no free-form address, no port or user that differs
from what the machine resource declared, and no `known_hosts` path.

### 6.2 Binding constraints (what the approval contains)

A binding is authorised by a **constraint set**, not by a concrete address
or key that does not exist yet:

| Constraint | Source | Checked by the runner after creation |
|---|---|---|
| machine identity | the machine node created **in this run** (UUID / instance id recorded at create), or an existing owned machine's immutable id | observed id equals the recorded id; owner marker equals the approved scope |
| provider identity | provider profile identity in the approval (libvirt host `host_key_sha256`; AWS: profile, kind, mode, emulator kind and version, verified account, region, endpoint digest — aws-config-management §10.1, §7.1) | the provider connection used to read the address is that identity |
| interface | declared MAC on an **owned** network (libvirt; bridge NICs cannot be bound in the first release) / primary ENI of the instance (AWS) | the address belongs to that interface; libvirt: the MAC is unique on the host |
| address | `reserved` (exact address, known at plan), or a CIDR of an owned network / subnet | equality, or membership; and the address source is in the allowed list (§6.3) |
| port, user | port 22 in the first release (a profile range later); user = the user the seed created | equality |
| continuation (optional) | `continues_run` + `domain_uuid` when a later run binds a machine an earlier run of the same store created | the runner-owned record of that run holds the domain UUID and the generated key fingerprint (§6.3) |
| host key | `generated`, `pinned` (fingerprint), or `console` (§6.3) | the key the guest presents equals the expected key |
| reachability | `direct` or `via_provider_host` | the connection path is exactly that |

The constraint set is part of the canonical approval body (§7.1). It is
validated at plan time (no bridge NIC, port 22, allowed address sources and
reachability, `generated`/`pinned` only) and checked by the runner after
creation. The mock (r2) shows that every single constraint violation is
refused — including the provider identity and the connection path (audit
NV-2) and a machine without a creation record (L-5) — and that the digest
changes when any constraint changes (`ApprovalBinding`, 10 tests).

### 6.3 Trust classes of addresses and host keys

Address sources, in decreasing trust:

1. `reserved` — the address is declared in the recipe and assigned by the
   provider (libvirt DHCP host reservation in an **owned** NAT network; a
   fixed private IP declared on the primary ENI in an owned subnet, AWS).
   Known at plan. Trust note (audit L-4): "assigned by the provider" is not
   anti-spoofing — another guest on the same L2 network can still claim the
   address or MAC (libvirt has no `clean-traffic` filter in the first release).
   The address constraint keeps the runner inside the owned network; **the
   host key is the final check** of which machine answers.
2. `lease:owned-network` (libvirt) — DHCP lease from libvirt's own dnsmasq
   for the declared MAC on an owned network. `lease:provider-api` (AWS) — the
   ENI's private IP read with `DescribeInstances` for the instance id created
   in this run, authenticated by the provider identity (aws-config-management
   §10.4).
3. `declared-static` (future, not in the first release) — an address the
   recipe declares for a bridge NIC (libvirt) inside a profile
   `allowed_bridge_cidrs`; lower trust than `reserved` because nothing on the
   provider side assigns it (audit M-3).
4. `guest-agent` (qemu-guest-agent, Hyper-V KVP), `arp`, public IPs and DNS
   names (AWS, unless an owned Elastic IP) — **reported by the guest, the LAN
   or outside the owned scope**: refused as binding sources; display only.

Host key sources:

1. `generated` (default) — the runner generates an ed25519 host key pair at
   apply time, in memory, injects it through the seed (libvirt NoCloud seed;
   AWS user data — EC2 is design-only, ADR 0009 §4), and pins its public key
   for the first connection. The approval binds the **policy** "key generated
   by the runner of the approved run", not a fingerprint.
   - **Persistence across runs (audit M-2).** Before the machine is started,
     the runner writes the public fingerprint to its own run record, keyed by
     run id and machine id (libvirt domain UUID / EC2 instance id). A later run
     **of the same store** that continues the first one (`--continue-from`,
     approval field `continues_run` + machine id) binds against that recorded
     fingerprint. This is the recovery path after an Indeterminate address or
     SSH wait; without it the only way out would be deleting the machine.
   - **Key exposure per provider.** The private key is readable by whoever can
     read the seed: libvirt — root on the libvirt host, and, on a host
     **without sVirt** (SELinux/AppArmor), every QEMU process on that host,
     because libvirt's DAC driver chowns the seed to the `qemu` user (audit
     M-9); AWS — every principal allowed `ec2:DescribeInstanceAttribute` in the
     account (aws-config-management §10.5).
   - **Rotation on first contact.** After the first verified session the
     runner can generate a new host key on the guest over that session, pin
     the new fingerprint under the binding's alias and record that the seed /
     user data contains a retired key. **Mandatory** for AWS
     (aws-config-management §10.5) and for libvirt hosts without sVirt
     (`generated` is refused there unless `rotate_on_first_contact = true`);
     optional elsewhere. The approval shows whether rotation happens.
   - **Limit of rotation (re-check R-L1).** Rotation protects against a seed or
     user data read *after* the first contact. If the key is stolen *before*
     the first contact by someone who can also impersonate the machine on its
     network (address/MAC spoofing is not prevented, see `reserved` above),
     the attacker answers the first session and the "rotated" key is the
     attacker's. The approval notice says so; libvirt additionally refuses
     bindings on hosts without sVirt unless the binding network carries only
     domains of the same scope (kvm-libvirt §6.6). This is checked **twice**
     (re-check 2 N-3): at plan time, and again by the runner immediately before
     it opens the connection, from a fresh read of the domains attached to the
     network; missing or unreadable attachment data refuses the binding.
   - The private key never appears in plans, approvals, run records, MCP output
     or logs; provider-specific rules remove it from the seed after the binding
     is verified (libvirt: keyless replacement seed with the same instance-id,
     kvm-libvirt §6.6) and bound how long a seed with a key may stay
     (`seed_retention_max`).
2. `pinned` — the recipe names a fingerprint (and the private key is supplied
   through Sinter's age secrets channel for injection). Use this when the
   approver must see the exact fingerprint before signing. This also covers
   ADR 0006 §3.6 (c) "administrator-supplied known_hosts entry" for
   provider-created machines (§15).
3. `console` — the fingerprint the guest prints on its serial console, read
   through the authenticated provider channel (libvirt: the serial log file on
   the pinned libvirt host; AWS: `GetConsoleOutput`). Weaker (depends on guest
   output format and timing); a **cross-check only** in the first release for
   both providers (aws-config-management §10.5). This narrows ADR 0006 §3.6
   (b), which allowed the console fingerprint alone (§15).
4. Trust on first use, `StrictHostKeyChecking=no`, `accept-new`, or keys from
   `ssh-keyscan` → **never** (mock: `trust-on-first-use` and `console` as sole
   policy are refused at plan).

After the first verified connection (and after a rotation), Sinter records
the fingerprint in the run's outputs and writes a known_hosts line under a
Sinter-owned `HostKeyAlias` (`sinter-<provider>/<profile>/<id>`) in a
runner-owned known_hosts file for that binding, so the alias, not the
(possibly reused) address, identifies the host in later runs. A guest whose
host key changes later (e.g. regenerated by cloud-init after a datasource
change) is refused, never re-trusted automatically.

### 6.4 When a host stage can be planned

A host stage can be planned in the same run as the machine only when **all**
connection fields are Known: an existing owned machine (outputs observed), or
a new machine with `address: reserved` **and** `host_key: pinned`. With
`generated` host keys or lease addresses the host stage is `deferred` (§4.3).
The OS-level plan of a machine that does not exist yet is inherently unknown
(packages, files and services of a fresh image are not observed), so even a
plannable connection does not give a concrete host plan for a new machine;
see §7.2 for how approvals treat this.

### 6.5 Reachability

- `direct`: the controller/runner connects to the bound address. AWS uses
  `direct` only (aws-config-management §10.6); SSM Session Manager or a
  bastion would be new transports and are out of scope. In AWS emulator mode
  no binding is dialled at all: `from_provider` is refused unless it maps to
  Sinter's fake target (ADR 0006 §5 M-6.1).
- `via_provider_host` (libvirt): the runner opens an SSH `direct-tcpip`
  channel through the already-verified SSH session to the provider host, to
  exactly the bound `address:22`. This is a **new Core primitive** (Sinter
  refuses `ProxyJump`/`ProxyCommand` today, `src/sshconfig.rs`); it accepts a
  destination only from a verified binding, never from a recipe field, a
  ssh_config entry or MCP input. Needed for libvirt NAT networks, which are
  not routed to the controller. Requirements (audit M-4), all part of the
  independent security review (OD-X4):
  1. **No local listener.** libssh2 needs an fd for the inner session
     (`Session::set_tcp_stream`); Sinter connects it through an in-process
     `socketpair(AF_UNIX)` pump to the channel. No TCP port (loopback or other)
     is opened on the controller, so no other process or user on the controller
     can use the path.
  2. **Provider-host privilege.** sshd on the provider host must allow local
     forwarding for the Sinter account; that lets anyone with that account's
     key relay to any destination the host reaches. The recommended sshd
     configuration (`Match User` + `AllowTcpForwarding local` + `PermitOpen`
     listing the reserved guest addresses, no agent/X11/tunnel forwarding) is
     documented in kvm-libvirt §10.3; preflight reads the effective policy
     (`sshd -T`) when it can and otherwise shows "forwarding policy NOT
     VERIFIED" in the approval.
  3. One channel per binding; Core refuses any other destination before the
     channel request is sent.
  4. Without a provider profile no code path opens a direct-tcpip channel; a
     test fixes this for the default build (audit L-8).

## 7. Approvals

### 7.1 Approval body extension (ADR 0005 §4.2)

```text
{ …existing fields…,
  providers: [{profile, kind, identity}],          # libvirt: host target name + host_key_sha256
                                                    # aws: profile, kind, mode, emulator kind+version
                                                    #      (emulator mode), account, region, endpoint digest
                                                    #      (aws-config-management §10.1)
  provider_plan: [{node, type, class, change_digest, steps}],
  bindings: [{id, machine_node, constraints{…§6.2…}, continues_run?, machine_id?,
              rotate_on_first_contact, notices[]}],     # notices: e.g. "seed readable by the qemu uid"
  host_stages: [{id, binding|target, recipe_set: [{name, normalized_sha256}],
                 status: planned|deferred, plan?: […]}],
  mode: "staged" | "chained" }
```

AWS identity fields (re-check R-L5, AWS H-2 resolved; aws-config-management
§10.1): `{profile, kind: "aws", mode, emulator kind, emulator version, account,
region, endpoint digest}`.

- The **account is fixed per emulator kind in code** (AWS Emulator
  `000000000000`, Moto `123456789012`). It is therefore known at plan, goes
  into the approval as that fixed value, and the preflight
  (`GetCallerIdentity`) must return exactly it; a mismatch stops the run
  before any other call. The approval thus contains a **verified** account.
- The **emulator version** in the identity is the version checked against
  the pin at launch (AWS Emulator `--version`; Moto from the pinned wheel).
- Changing any field changes the approval digest. A future real-AWS mode
  (not approved) would pin the account in the profile and compare it with the
  preflight result; that is outside this design.

The approver CLI renders bindings as a table (machine, address rule, MAC,
host-key policy, reachability) next to the provider plan; deferred host
stages are rendered with their full normalized recipes and the words
"plan not known until the machine exists".

### 7.2 Staged mode (default; the ADR 0006 §3.6 rule)

1. Approval A covers the provider plan and the bindings. Host stages that are
   deferred are listed but **not executed**.
2. The runner applies the provider plan, verifies every binding (§6.2) and
   records the bound targets (address, port, user, fingerprint, alias) in the
   run record. The run ends `succeeded` with `host_stages: pending`.
3. `sinter_request_apply --continue-from <run-id>` (or the CLI equivalent)
   creates request B for the host stages; the targets come **only** from the
   bound targets of run A (verified, in the runner-owned records of the
   **same store**; an id from another store is not found, §5.4), never from
   the request. Request B is planned read-only against the real machine and
   approved like any host apply, with the concrete `host_key_sha256`.
4. Cost: a second human approval per new machine. Benefit: every host change
   is approved with a concrete plan, exactly as today.

### 7.3 Chained mode (opt-in, Owner decision OD-X3)

One approval covers provider plan, bindings and the host stages' **normalized
recipe sets** for machines created in this run, without a concrete host plan.
Allowed only when all of these hold (checked by the runner, refused otherwise):

- every machine bound by a chained host stage is created by this run from an
  image whose digest is in the approval (so "the state before the host stage"
  is the approved image plus the approved seed);
- the host stages contain only resource types in a policy allow-list for
  chained mode, and no high-risk class (no `user`/`group` privilege change,
  `sysctl`, `kernel_module`, `crypto_policy`, `nm_connection`, plugin mutate
  ops, deletes) unless the policy lists them explicitly;
- the binding constraints pass (§6.2) and the host key is `generated` or
  `pinned`;
- the runner records the concrete host plan it computed before applying it,
  so the run record shows exactly what was done.

Chained mode trades the "concrete plan approved" property of ADR 0005 for a
single approval on fresh machines. It is not in the first implementation.

### 7.4 What can never happen

- No approval mode lets the runner connect to an address that is not the
  output of a binding verified in this run (or a static inventory target
  with its pinned key).
- MCP/tunnel requests cannot supply an address, port, user, host key,
  known_hosts path, provider endpoint or credential; they name recipes,
  bundles, targets and provider profiles only (ADR 0005 §4.1).
- A binding cannot widen during apply: a lease outside the approved CIDR, a
  different MAC, a different presented key → binding refused, host stage not
  run, machine left as created (§8.3).
- A store cannot act on provider objects of a profile or scope its policy
  does not list (§5.4).

## 8. Failures, timeouts, locks and recovery

### 8.1 Locks

- Provider identity lock: one lock per provider identity (libvirt host
  `host_key_sha256`; AWS emulator mode: the **endpoint digest**, because AWS
  Emulator does not separate regions or accounts and every emulator of a kind
  shares the same fixed account, so `account/region` would both under- and
  over-serialize — aws-config-management §10.2; a future real-AWS mode would
  use the pinned account + region) in the ADR 0007 `host_lock_dir`,
  taken at claim, held until the run ends. Two runs never mutate the same
  provider identity concurrently, across stores and profiles **on the same
  controller**.
- Binding lock: the host stage takes the existing host lock keyed by the bound
  `host_key_sha256`.
- Provider-side lock:
  - libvirt: an exclusive lock directory on the libvirt host (ADR 0010 §3.7).
    A run that ends Indeterminate (a remote command may still be running)
    leaves it in state `stale`; the next mutating run is refused until the
    operator clears it by naming the stale run id (audit M-5).
  - AWS: **none in the first release** (AWS-D7, aws-config-management §10.2):
    the controller identity lock, ownership tags, natural keys / `ClientToken`
    and re-observation before every mutation. Two controllers on different
    machines can race; this is a documented limitation. A lock object on the
    AWS side is a later item with its own design.
- A busy lock means "not claimed, retry at the next poll" for the runner and
  exit with a clear error for the CLI; locks are never broken automatically.

### 8.2 Timeouts and unknown outcomes

- Every step has a deadline (per provider and operation, configurable within
  a maximum in the provider profile): API/command call, wait for state, wait
  for address, wait for SSH, wait for cloud-init completion (observed through
  `cloud-init status --wait` with a timeout over the bound SSH connection, a
  read-only command). Reaching a deadline makes the node Indeterminate; the
  run stops (fail-fast); nothing is retried with a different target.
- **The deadline must hold on the provider side too** (audit M-5). A
  controller-side timeout only stops waiting. Providers whose operations run
  as processes on a provider host (libvirt) wrap every mutating command in a
  remote deadline (`timeout --kill-after`, kvm-libvirt §5, §11); API providers
  rely on the service (AWS) and never assume that a timed-out call did
  nothing.
- **A mutating call with an unknown outcome is never re-sent** (ADR 0009
  §2.5, aws-config-management §3.6–§3.7): timeout, I/O failure after sending
  or an unparsable response → the node is Indeterminate, the provider
  re-observes, and the next plan shows the real state. Read calls may be
  retried with bounded attempts. The libvirt provider applies the same rule to
  its mutating templates.

### 8.3 Partial failure and recovery classes

Recovery classes (common vocabulary, from aws-config-management §6.7), shown
per step in the approval:

| Class | Meaning | libvirt examples | AWS examples |
|---|---|---|---|
| recoverable | the previous state can be restored exactly by another call | `define`↔`undefine` of a domain that was never started, `start`↔`shutdown`, reservation add/remove, seed replacement | tag and attribute changes, versioning Enabled↔Suspended |
| compensating only | a later call can produce an equivalent state, not the same object | delete + refetch an image, re-create of a deleted domain (new UUID, new NVRAM) | delete + recreate a queue; `RunInstances` (terminate) |
| irrecoverable | data or identity is lost | `vol-delete` of a disk, `undefine --nvram` of a used domain, network destroy for attached guests | delete a non-empty bucket, `TerminateInstances`, volume delete |

| Situation | Result | Automatic action | Recovery |
|---|---|---|---|
| failure before any provider mutation | `failed` | none | fix and re-run |
| machine created, start/boot/address/SSH times out | Indeterminate | none; machine stays owned; libvirt on-host lock stale | operator clears the lock; `--continue-from <run-id>` in the same store binds with the fingerprint recorded by that run (§6.3) |
| binding verification refused (wrong MAC/address/key) | `failed` (binding) | none; host stage not run; machine **not deleted** | operator inspects; a new run re-verifies or the operator deletes explicitly |
| host stage fails (OS configuration) | `failed` | none; machine **not deleted** | fix recipe, re-request host stage |
| runner crash mid-step | Indeterminate at restart (ADR 0005 §4.4) | none; never re-executed | new request from current state |
| seed / user data still holds a host private key after failure | reported in the result and by audit as "seed retained" with its age | none | replaced by the keyless seed at the next successful binding verification, or the machine is deleted explicitly; after `seed_retention_max` audit reports a finding and other changes to that machine are refused |

Sinter never performs a compensating or irrecoverable step as an automatic
consequence of another step's failure.

### 8.4 Idempotent creation

- Every create is preceded by an observation by identity (natural key or
  name + marker + identity fields); a retried run finds the object and
  continues.
- AWS: `ClientToken` derived from approval digest + node id where the API has
  one (EC2, design only); S3/SQS rely on natural-key semantics
  (`CreateQueue` with identical attributes returns the same URL;
  `BucketAlreadyOwnedByYou`), treated as "exists, re-observe", never as
  success of a different desired state (aws-config-management §6.6).
- libvirt: `define` with a name that exists and carries this scope's marker is
  a no-op; a name that exists without a marker, or an owner record whose
  identity does not match, is a collision (§5.2).

## 9. Audit and the "second run changes nothing" property

- **Plan and audit cannot mutate** (ADR 0009 §2.4): AWS plan/audit use a
  read-only client whose interceptor refuses every non-`Get*/Head*/List*/Describe*`
  operation before serialization; libvirt plan/audit use only observe
  templates (no `define`, `start`, `net-*` mutations, `vol-*` mutations exist
  in the observe set), checked by a boundary test with the fake executor.
- `sinter audit` on a bundle with provider nodes runs: provider observe →
  provider drift (managed fields only; libvirt read-back through the
  classifier, kvm-libvirt §9.3) → bindings re-verified read-only
  (owned machine, MAC, address rule, presented key equals the recorded alias
  key) → host audits through the verified bindings → one report with three
  sections (infrastructure, OS, application plugins).
- A binding that cannot be verified makes the host audit of that machine
  `not_auditable` (never "no drift").
- The acceptance criterion for every provider: apply → apply again reports
  zero changes for provider nodes **and** host stages; audit reports zero drift;
  a deliberate out-of-band change (e.g. vCPU count, reservation removed,
  file changed in the guest) is reported in the right section.

## 10. MCP and tunnel boundary

- Provider plan/audit through MCP is read-only and needs its own boundary
  review before it is enabled (same rule as plugins, §38.12).
- Provider apply through the tunnel is request-only; the runner executes only
  signed approvals (ADR 0005). Deletes, imports and forced power-off are
  high-risk (FIDO2 / two-person policy applies).
- MCP output never contains provider credentials, seed content, generated
  private keys, full libvirt XML of unmanaged objects or user data; it shows
  outputs (ids, addresses, fingerprints) and redacted plans.
- A tunnel profile's MCP process sees and requests only provider profiles and
  scopes listed in its store's policy (§5.4); the runner re-checks at claim.

## 11. Provider interface (refines ADR 0006 §3.2)

```rust
trait Provider {
    fn schema(&self) -> &ProviderSchema;                   // types, fields, outputs (+ known-at), step tables
    fn preflight(&mut self, p: &Profile) -> Result<Identity, ProviderError>;  // identity bound into approvals
    fn observe(&mut self, r: &ResourceRef) -> Result<Observed, ProviderError>;
    fn plan(&self, d: &Desired, o: &Observed) -> Plan;      // pure
    fn apply(&mut self, s: &PlanStep, permit: &MutationPermit) -> Result<Outcome, ProviderError>;
    fn wait(&mut self, r: &ResourceRef, until: &WaitCond, deadline: Instant) -> Result<Observed, ProviderError>;
    fn outputs(&self, r: &ResourceRef, o: &Observed) -> Outputs;  // Known only; Unknown is a Core concept
    fn binding_facts(&mut self, r: &ResourceRef) -> Result<BindingFacts, ProviderError>; // id, MAC, address + source, console fp
}
```

Transport is the provider's business: `aws` uses the SDK through the
contained connector; `libvirt` uses a `HostTransport` that reuses Sinter's
SSH engine (pinned host key, existing executor, `env -i`, direct exec, no
shell) with a closed set of command templates. Future `proxmox`/`openstack`
would use a contained HTTPS transport like `aws`; `hyperv` would use SSH to
a Windows host with fixed PowerShell templates (§12).

## 12. Future providers (design check only, nothing planned)

| Provider | Transport | Machine type | Address/host-key sources | Notes |
|---|---|---|---|---|
| Hyper-V | SSH to the Windows host + fixed PowerShell cmdlet templates (no free script) | `hyperv.vm` | ARP-derived addresses are spoofable → needs static addressing via cloud-init network config or KVP with a host-side check; `generated` host key via NoCloud seed ISO works (verified in Sinter's own Hyper-V acceptance driver, which pins a per-run host key) | Default Switch changes the IPv4 at every guest reboot (observed): binding must re-verify by key, not by address |
| Proxmox VE | REST API (token) over the contained HTTPS transport, or SSH + `qm` templates | `proxmox.vm` | cloud-init built in; guest-agent addresses are guest-reported | tags available for ownership |
| OpenStack | REST (Keystone token) | `openstack.server` | Neutron port fixed IPs (`reserved`), console log for `console` | metadata for ownership |

The shared model above was checked against each: none needs a provider-neutral
machine resource; all fit `HostBinding` with the same constraint vocabulary.

## 13. Implementation stages (proposal)

| Stage | Content | Exit criterion |
|---|---|---|
| E0 (design) | this document, ADR 0010, AWS design | independent audit GO |
| E1 Core model | graph with provider nodes, `Known`/`Unknown`, references, deferred nodes, outputs in run records, approval body fields — **with a fake provider only**. E1/E2 are Core and therefore in the default build | unit/property tests; no provider crate |
| E2 Bindings | `HostBinding`, runner checks, `via_provider_host` direct-tcpip primitive (socketpair, no listener), staged mode, store scope allow-list, runner records for continuation | negative tests for every constraint (port the mock cases), including provider identity and reachability (audit NV-2), cross-store run ids (M-6), no listener (M-4), unreachable without a provider profile (L-8) |
| E3 Providers | `aws` (emulator) and `libvirt` crates on top of E1/E2, each default-off | per-provider acceptance (emulator; nested-KVM host) |
| E4 Chained mode, console fingerprints, more providers | after Owner decision | — |

## 14. Owner decisions (shared part)

| ID | Question | Recommendation |
|---|---|---|
| OD-X1 | Adopt the shared model (graph, `Known`/`Unknown`, outputs, `HostBinding`) for both AWS and libvirt instead of per-provider bridges | adopt |
| OD-X2 | Default approval mode `staged`; host stages of new machines need a second approval | adopt |
| OD-X3 | Chained mode (one approval, no concrete host plan for fresh machines) | defer; decide after E2 |
| OD-X4 | `via_provider_host` (SSH direct-tcpip through the verified provider host) as a new Core primitive | adopt for libvirt NAT; independent security review |
| OD-X5 | Default host-key source `generated`; `pinned` optional; `console` cross-check only | adopt |
| OD-X6 | Stage E1 (Core model with fake provider) placement: v1.19.0 together with the providers, not v1.18.0 | adopt (see ADR 0010 §5) |
| OD-X7 | Store policy lists allowed provider profiles and scopes; two stores sharing a `profile/scope` are refused unless the Owner lists that exact pair as an allowed overlap | adopt |
| OD-X8 | Rotation on first contact: mandatory for AWS `generated` and for libvirt hosts without sVirt, optional elsewhere | adopt |
| OD-X9 | Record the two narrowings of ADR 0006 §3.6 (console fingerprint only as cross-check; admin known_hosts expressed as `pinned`) | adopt (§15) |

## 15. Changes to ADR 0006 §3.6 (audit L-9)

ADR 0006 §3.6 allowed three host-key sources for provider-created machines:
(a) a key Sinter generated and injected through user data, (b) the console
output fingerprint read through the API, (c) an administrator-supplied
known_hosts entry. This model, agreed with ADR 0009 / aws-config-management
§10.5, changes:

| ADR 0006 §3.6 | This model | Reason |
|---|---|---|
| (a) generated key in user data | `generated`, plus fingerprint persistence across runs of the same store and rotation on first contact where the seed/user data is readable beyond the provider identity's trust boundary | recovery after Indeterminate without deleting the machine (audit M-2); exposure of user data (AWS) and of seeds on hosts without sVirt (audit M-9) |
| (b) console fingerprint as a source on its own | cross-check only in the first release | depends on guest output format and timing; not a sufficient authenticator alone |
| (c) administrator-supplied known_hosts entry | expressed as `pinned` (fingerprint in the recipe, optional private key from the age channel); no `known_hosts` path field in `from_provider` | one typed field that the approver sees, instead of a file path whose content is not part of the approval |

## 16. Revision r2 (2026-12-03)

| Audit item | Change in this document |
|---|---|
| M-2 | §6.3 fingerprint persistence across runs of the same store, rotation, seed removal; §8.3 recovery row |
| M-3 | §6.2 owned-network NICs only, port 22; §6.3 `declared-static` as a future, lower class |
| M-4 | §6.5 socketpair pump without listener, provider-host forwarding privilege, preflight, one destination, default-build test |
| M-5 | §8.1 stale on-host lock; §8.2 remote deadlines; unknown outcomes never re-sent |
| M-6 | §5.4 store scope allow-list, claim re-check, same-store run ids; §7.2, §7.4, §10 |
| M-9 | §6.3 key exposure per provider, rotation rule |
| M-1 | §5.2 items 7–8 (identity-bound records, foreign-tool markers) |
| L-4 | §6.3 reservation is not anti-spoofing; host key is the final check |
| L-8 | §6.5 item 4, §13 E1/E2 in the default build |
| L-9 | §15 changes to ADR 0006 §3.6 |
| NV-2 | §6.2, §13 E2 exit criterion |
| NV-4 / AWS alignment | header, §2, §4.1 outputs, §5.2 item 8, §6.3 `lease:provider-api` and AWS rotation, §6.5 AWS `direct` only and emulator rule, §8.1 no AWS provider-side lock (AWS-D7), §8.2 unknown-outcome rule (ADR 0009 §2.5), §8.3 recovery classes (aws-config-management §6.7), §8.4 natural-key semantics, §9 read-only client |

### 16.1 Revision r3 (2026-12-03, re-check)

| Re-check item | Change in this document |
|---|---|
| R-1 | §5.2 item 7: identity only from fields that never change; provider-updated values informational and updated in the same step; missing fields never equal (weak identity, re-confirmation for deletes) |
| R-2 | (libvirt-specific; kvm-libvirt §6.5, §9.3) |
| R-L1 | §6.3 limit of rotation, exclusive binding network on libvirt hosts without sVirt |
| R-L3 | §5.4 overlap of `profile/scope` between stores refused unless the Owner allows the pair; OD-X7 |
| R-L5 | §7.1 AWS identity fields as in aws-config-management §10.1 (H-2 resolved in r4, §16.2) |

### 16.2 Revision r4 (2026-12-03, AWS H-2 resolved; re-check 2)

| Item | Change in this document |
|---|---|
| AWS H-2 (resolved by the AWS task) | "pending AWS H-2" notes removed; §7.1 lists the identity with the account fixed per emulator kind in code and verified by the preflight, and the pinned emulator version; §6.2 and §2 refer to it; §8.1 AWS emulator identity lock keyed on the endpoint digest (aws-config-management §10.2) |
| N-3 | §6.3: the exclusive binding network on libvirt hosts without sVirt is checked at plan time **and** again immediately before the connection, from a fresh read of the network's attached domains |
