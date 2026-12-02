# ADR 0010: KVM/libvirt provider — SSH to the libvirt host with fixed command templates

- Status: **Proposed — design only (2026-12-02; revision r2 2026-12-03 after
  the independent audit `AUDIT-KVM-EXECMODEL-HARDENING`, CONDITIONAL GO:
  H-1 and M-1..M-9 are reflected here and in the design, §7; revision r3
  2026-12-03 after the re-check `RECHECK-KVM-EXECMODEL-HARDENING`: H-1 closed,
  new MEDIUM R-1/R-2 and LOW R-L1..R-L5 reflected, §8; revision r4 after
  re-check 2 (GO): LOW N-1..N-3, §9).** Nothing is implemented.
  Implementation needs the Owner's decisions (`docs/design/v1.19.0/kvm-libvirt.md`
  §17, `docs/design/v1.18.0/provider-execution-model.md` §14) and an
  independent audit of this record and both design documents. Real-host
  behaviour on KVM is **NOT VERIFIED** (no KVM-capable host without an
  unapproved configuration change).
- Date: 2026-12-02
- Related: ADR 0005 (signed approvals, runner, host-key pin), ADR 0006
  (provider targets, `Provider` trait, ownership, EC2 → host bridge), ADR 0007
  (cross-store host lock), ADR 0008 (plugin platform: providers are not
  plugins), `docs/design/v1.19.0/kvm-libvirt.md`,
  `docs/design/v1.18.0/provider-execution-model.md`.
- Evidence (local): `audit-artifacts/v1.18.0-design-2026-12-02/kvm/`
  (environment survey; mock tests r4 85/85 passed; r3 84/84, r2 79/79 and
  r1 48/48 kept as `mock-r3/`, `mock-r2/`, `mock-r1/`; `SHA256SUMS`).

## 1. Question

How should Sinter create and manage KVM virtual machines (network, image,
disk, VM, cloud-init, start, address, SSH, host key) through libvirt, and
hand them to its existing OS configuration, while (a) users who do not use KVM
get no new dependency, (b) the existing safety properties (pinned host keys,
no shell, signed approvals, ownership, explicit deletes) hold, and (c) the
model is shared with AWS and later providers?

## 2. Options

Scores: ++ strong, + good, 0 neutral, − weak, −− unacceptable.

| # | Option | Dependencies | Performance | Safety | Supported controller / host OS | Maintenance | Verdict |
|---|---|---|---|---|---|---|---|
| A | libvirt C API through a Rust binding (`virt` crate) linked into Sinter, remote URI to the libvirt host | −− links `libvirt.so` and its C dependency tree into the controller; macOS needs Homebrew libvirt; forces C library on everyone unless feature-gated, and even gated it complicates release builds | ++ (in-process RPC) | − remote access goes through libvirt's own transports: `qemu+ssh://` runs the system `ssh` with its own known_hosts and config (ProxyCommand etc.), outside Sinter's pinned host key and executor; `qemu+tls` needs a PKI and an open port | − controller needs a libvirt build per OS/arch | − binding tracks libvirt C API versions | reject |
| B | `virsh` on the controller with `-c qemu+ssh://…` | − libvirt client tools on the controller | + | − same transport problem as A; argv built locally for a remote effect | − | 0 | reject |
| C | **SSH to the libvirt host with Sinter's own SSH engine; fixed `virsh`/`qemu-img` command templates executed there; XML generated and verified by Core** | ++ nothing new in the default build; feature `libvirt` adds one XML parser crate; nothing on the controller from libvirt | + one SSH exec per batch; a process start per `virsh` call on the host (ms); irrelevant next to boot/download times | ++ pinned host key, existing executor (`env -i`, direct exec, no shell), closed templates with typed slots, Core-generated paths; libvirt host is an ordinary Sinter target; approvals bind its `host_key_sha256` | ++ controller: macOS + Linux as today; libvirt host: any Linux with libvirt ≥ 8.0 | + templates and parsers per libvirt version range, covered by recorded-output fixtures | **adopt** |
| D | libvirt remote protocol over TCP/TLS directly to libvirtd | − client or protocol implementation | ++ | − opens a management listener on the libvirt host; certificate management | 0 | − | reject |
| E | Pure-Rust implementation of the libvirt RPC protocol over an SSH channel to the libvirt UNIX socket | ++ no C | ++ | + (same SSH session) | ++ | −− large protocol surface to implement, review and keep current | keep as a future option only if measurements show C is too slow |
| F | Agent/helper daemon on the libvirt host | 0 | ++ | − new privileged service, update channel | 0 | − | reject (agentless principle) |

Additional criteria the Owner asked for:

- **Not forcing KVM on others**: only C (and E) keep the default build free of
  any libvirt-related dependency; C additionally needs no new crate in the
  default build.
- **Supported OS**: C works wherever Sinter's SSH works on the controller
  (macOS, Linux) and on any Linux libvirt host; A/B need libvirt on the
  controller (Homebrew on macOS, not available on all distributions as the
  same version).
- **Safety**: C is the only option where every libvirt-host action passes
  through the controls Sinter already has (host-key pin, executor, sudo
  semantics, approvals bound to the host key).

## 3. Decision

### 3.1 Transport

Option C. The provider profile (`kind = "libvirt"`) names an existing SSH
target (the libvirt host) and its administrator allow-lists; the provider uses
that target's SSH session. The libvirt URI is fixed per profile
(`qemu:///system`; `qemu:///session` later). No recipe field, MCP input or
ssh_config entry can change the URI, host, port or key.

### 3.2 Commands

Every command is a Core-defined template (exact argv, typed slots, absolute
program path per OS profile, ELF check, `env -i`, no shell), following the
program-profile rules of `resource-plugin-foundation.md` §2.1–§2.2, but as
Core code, not plugin data. Programs: `virsh`, `qemu-img`, `curl` (image
fetch only, `curl -q`, https-only, source host allow-list), `sha256sum`,
`gpgv`, `ip` (read-only), and the wrappers `timeout` and `prlimit`: every
mutating template runs under a remote deadline (`timeout --kill-after`) so a
lost SSH session cannot leave it running past the lock (audit M-5).
`undefine` is always `undefine --nvram`.
`virsh` subcommands that execute or attach arbitrary content are absent:
no `qemu-monitor-command`, `qemu-agent-command`, `qemu-attach`,
`attach-device` with free XML, `console` for input, `send-key`,
`--remove-all-storage`, `--wipe-storage`, `edit`, `net-edit`, `vol-download`
to arbitrary paths, `secret-*`.

### 3.3 XML

Two separate checks (audit H-1); neither is relaxed to serve the other:

1. **Strict generation verifier** — only for XML Core has just built from
   typed fields with an element API: allow-list of element paths, attributes
   **and element text** (every element has a text rule or must be empty);
   tail text, comments, processing instructions, CDATA, XML declarations,
   DTDs and entities, duplicate MACs refused; `qemu:` namespace, `hostdev`,
   `filesystem`, `emulator`, kernel/initrd/cmdline, non-volume disks,
   non-network/bridge interfaces, `seclabel`, graphics refused. The verified
   XML is staged in a root 0700 directory on the libvirt host and defined with
   `virsh define --validate`. Disks are always `type='volume'` (pool +
   volume), so no host path appears in domain XML.
2. **Read-back classifier** — for `virsh dumpxml --inactive` output, which
   always contains libvirt defaults (UUID, KiB units, `currentMemory`,
   `emulator`, controllers, addresses, versioned machine types, firmware
   paths): extracts the managed projection with typed text checks, normalises
   benign defaults with a version-scoped allow-list (`emulator` only when equal
   to the host default from `virsh capabilities`; firmware/NVRAM only under the
   OS profile's directories), and classifies the rest as `dangerous`
   (`hostdev`, `filesystem`, `qemu:` elements, non-volume disks, non-pty
   consoles, kernel/initrd, foreign emulator, `seclabel none`, a disk in a
   pool or a NIC on a network/bridge outside the profile's allow-lists —
   re-check R-2, …) or `unclassified` (unknown elements, comments and PIs
   inside or outside the root, duplicated singleton elements, unexpected
   text). Precedence dangerous > unclassified > drift > ok; `dangerous` refuses
   start, `unclassified` makes mutations on that domain Indeterminate; disk/NIC
   drift is always fixed by `redefine` before any start.
   Allow-lists are maintained with **recorded** outputs of real libvirt 8.0 /
   9.x / 10.x hosts; the design's mock fixtures are hand-written and their
   real-host shape is NOT VERIFIED.

### 3.4 Ownership

Domains: `<metadata><sinter:owner>` (namespace `urn:sinter:libvirt:1`)
plus the UUID recorded at creation. Volumes, images and networks: on-host
owner records under `/var/lib/sinter/libvirt/owners/` (libvirt volumes have
no metadata) — a deliberate, documented exception to "no state file"
(OD-K5). **A record is bound to the object's immutable identity**, not to
its name; a mismatch is a collision (audit M-1). The record **stores** the
identity fields plus informational fields; only the identity fields are
**compared** (re-check 2 N-1):

- compared (never change after creation): pool UUID, name, volume key,
  filesystem id (the pool filesystem's UUID; `st_dev` only as fallback,
  re-check 2 N-2), inode, birth time, format; networks: UUID;
- stored only (informational, never compared): creation capacity, current
  capacity, header hash, backing hash — capacity and header hash are updated
  in the same step as Sinter's own resize. Where the host cannot report
a birth time, the identity is weak (never "equal") and every delete needs
`reconfirm_identity: true` (high) (re-check R-1). NVRAM files have no record:
any NVRAM file named like an absent domain is a collision (R-L4). Deleting an
image requires a read of every pool and every domain's backing chain on the
host; anything unreadable makes the plan Indeterminate. Unowned
objects with a requested name are collisions; adoption only with an exact
`import_uuid` / `import: true` and a high-risk approval; another scope's
marker is always refused.

### 3.5 Resources (first release)

`libvirt.pool` (reference and verification only), `libvirt.image`,
`libvirt.volume`, `libvirt.network` (owned NAT with DHCP reservations),
`libvirt.domain` with a typed `cloud_init` block (Core schema shared with
other providers). Snapshots, clones, pool creation, VLANs, host bridge
management, live migration and PCI/GPU passthrough are future items, each
needing its own design (passthrough needs `hostdev`, refused by the verifier).

### 3.6 Hand-over to OS configuration

Through the shared `HostBinding` of the provider execution model: the
approval binds constraints (domain created in this run, owner, MAC, address
from a reservation or a lease on an owned network, host key generated by the
runner and injected through the seed, or pinned), the runner verifies them
after creation, and reaches NAT guests through an SSH `direct-tcpip` channel
on the verified libvirt-host session to exactly the bound address. Trust on
first use, `ssh-keyscan`, ARP- or guest-agent-reported addresses are never
binding sources. Default approval mode is **staged**: host stages of new VMs
are approved separately with the concrete host plan and host key.
Refinements from the audit:

- Bindings only on NICs of owned NAT networks, port 22; bridge NICs cannot be
  bound in the first release (M-3).
- The direct-tcpip path uses an in-process socketpair pump, never a local TCP
  listener; the libvirt host's sshd must allow local forwarding for the Sinter
  account, which the design documents with a restrictive `PermitOpen`
  configuration and preflight reads when possible (M-4).
- The generated key's fingerprint is written to the runner-owned run record
  before start, so a later run of the same store can continue after an
  Indeterminate wait; the staged ISO is deleted right after upload and the key
  zeroized; after verification the seed is replaced by a keyless seed with
  the same instance-id; a retained seed has a time limit (M-2).
- The seed volume is 0600 root, but libvirt's DAC driver gives it to the
  `qemu` user while the domain runs: on hosts without sVirt, `generated`
  requires rotation of the host key at first contact (M-9); because rotation
  does not help against a key stolen before the first contact combined with
  impersonation on the network, such hosts also require the binding network to
  carry only domains of the same scope, and the approval states the limit
  (re-check R-L1).

### 3.7 Locks and failures

Controller-side ADR 0007 host lock keyed by the libvirt host's
`host_key_sha256`, plus an on-host lock directory. Every step has a bounded
deadline enforced on the libvirt host as well (remote `timeout`); a timeout is
Indeterminate; a run ending Indeterminate leaves the on-host lock `stale`
until the operator clears it by naming the run (M-5); a mutating command with
an unknown outcome is never re-sent; nothing is rolled back automatically;
an OS-configuration failure never deletes the VM; irreversible steps are
never taken as a consequence of another step's failure. Power-off follows one
rule for `stopped`, restarts and `absent`: graceful shutdown with a deadline
first, `destroy` only with `force_stop: true` (M-7).

### 3.8 Packaging

Cargo feature `libvirt`, default off; a separate artefact if released. The
default binary contains no libvirt code; the Core parts of the execution model
(graph, values, bindings, direct-tcpip) are in every build and unreachable
without a provider profile. Optional dependencies share the single
`Cargo.lock` (advisories apply to every build).

### 3.9 Stores and scopes

The ownership scope (`<provider-profile>/<scope>`) is bound to the operate
store that may use it: each store's policy lists its allowed provider profiles
and scopes; requests and the runner's claim check it; run ids for
continuation are resolved only in the requesting store (audit M-6, provider
execution model §5.4). The same `profile/scope` in two stores is refused
unless the Owner allows that exact pair (re-check R-L3).

### 3.10 Account on the libvirt host

Root through Sinter's `sudo` in the first release (owner records, staging and
lock are root-owned); a non-root `libvirt`-group layout is a later design.

## 4. Consequences

- Positive: no new dependency for non-KVM users; all libvirt-host actions go
  through Sinter's existing SSH controls; XML injection is prevented by
  construction and by verification; the same execution model serves AWS and
  later providers.
- Negative: Sinter maintains parsers for `virsh` outputs per libvirt version
  range (mitigated by recorded-output fixtures and Indeterminate on unknown
  formats); per-call process starts on the libvirt host (milliseconds); a new
  Core primitive (`direct-tcpip` through the provider host) needs an
  independent security review; on-host owner records are target-side state.
- Risks to watch: libvirt account privileges are root-equivalent on the
  libvirt host (documented, shown in approvals); the forwarding right the
  Sinter account needs on the libvirt host (§3.6); hosts without sVirt
  (§3.6); the read-back classifier's allow-list must follow libvirt releases
  (unclassified output fails closed, which can block changes after a libvirt
  upgrade until fixtures are added); nested-KVM test environments give
  functional results only.

## 5. Development order (Owner question 8)

| Option | Content | Assessment |
|---|---|---|
| 1 | v1.18.0: execution-model foundation + KVM initial support | Adds a provider, a new Core primitive and a new acceptance environment (nested KVM, not yet approved) to the release that already carries the plugin platform (ADR 0008). v1.18.0 would grow without bound and its acceptance would depend on an environment that does not exist yet. **Not recommended.** |
| 2 | v1.18.0: foundation + server plugins; v1.19.0: KVM and AWS | Putting the execution-model foundation in v1.18.0 still widens v1.18.0, and the foundation would ship without any provider to validate it against. |
| 3 | Foundation first, then providers in stages | Right principle; needs a concrete cut. |

**Recommendation: option 3 with the cut of option 2, foundation moved to
v1.19.0:**

- **v1.18.0**: unchanged scope (plugin platform and server plugins, ADR 0008)
  plus these design documents only. No provider code.
- **v1.19.0**: execution-model stages E1 (graph, values, outputs, deferred
  nodes, approval fields, fake provider) and E2 (bindings, staged mode,
  `direct-tcpip`), then AWS (emulator) and libvirt (K1–K5) as default-off
  features developed in parallel. libvirt ships as experimental only if its
  real-host acceptance (nested KVM, after Owner approval of the environment)
  is complete; otherwise it moves to v1.19.x/v1.20.0 without delaying AWS or
  E1/E2.
- Later: chained approvals, `console` fingerprints, snapshots/clones/pools,
  Hyper-V/Proxmox VE/OpenStack providers.

## 6. Not decided here

Chained approval mode; real-host environment (R1 Hyper-V nested on Sinter's
VM, R2 nested Lima on the M3 Mac); whether `qemu:///session` is offered; the
release vehicle of the `libvirt` feature. See the Owner decision tables.

## 7. Revision r2 (2026-12-03)

Changes after the independent audit (CONDITIONAL GO, BLOCKER 0, HIGH 1,
MEDIUM 9): H-1 → §3.3 (strict verifier and read-back classifier); M-1 →
§3.4; M-2, M-3, M-4, M-9 → §3.6; M-5, M-7 → §3.7; M-6 → §3.9; M-8 → design
§9.2 (fd checks of every component, staged copy only); L-1, L-2 → §3.2;
L-6 → §3.10; L-8 → §3.8. The full mapping with design sections and mock tests
is in `docs/design/v1.19.0/kvm-libvirt.md` §18 and
`docs/design/v1.18.0/provider-execution-model.md` §16. The AWS design
(ADR 0009) answers the shared-model questions; the shared model was aligned
with it (no AWS provider-side lock, unknown-outcome mutations never re-sent,
recovery classes, EC2 host-key rotation, AWS reachability `direct` only).

## 8. Revision r3 (2026-12-03)

Changes after the re-check (H-1 closed; CONDITIONAL GO with two new MEDIUM
items): R-1 → §3.4 (identity only from fields that never change; weak identity
without birth time, re-confirmation for every delete); R-2 → §3.3 (references
outside the allow-lists are `dangerous`; device drift fixed before start);
R-L1 → §3.6; R-L2 → §3.3; R-L3 → §3.9; R-L4 → §3.4; R-L5 → provider execution
model §7.1 (AWS identity fields; pending AWS H-2 at r3, resolved in r4, §9). Mapping with design sections
and mock tests: `docs/design/v1.19.0/kvm-libvirt.md` §19.

## 9. Revision r4 (2026-12-03)

Re-check 2 judged the design GO. LOW items: N-1 → §3.4 (recorded vs compared
fields separated); N-2 → §3.4 and design §8/§15 (filesystem UUID instead of
`st_dev`, reboot/remount stability NOT VERIFIED); N-3 → design §6.6 (exclusive
binding network checked at plan time and immediately before the connection).
The provider execution model now follows the resolved AWS H-2
(aws-config-management §10.1–§10.2). Mapping: `docs/design/v1.19.0/kvm-libvirt.md` §20.
