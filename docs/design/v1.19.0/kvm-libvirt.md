# v1.19.0 design: KVM/libvirt virtual machine management

Status: **DESIGN — not implemented, not approved.** 2026-12-02, revision
r2 2026-12-03 (after the independent audit `AUDIT-KVM-EXECMODEL-HARDENING`:
CONDITIONAL GO; H-1 and M-1..M-9 are addressed in this revision, see §18),
revision r3 2026-12-03 (re-check `RECHECK-KVM-EXECMODEL-HARDENING`: H-1 closed;
new MEDIUM R-1, R-2 and LOW R-L1..R-L5 addressed, see §19), revision r4
2026-12-03 (re-check 2 `RECHECK2-KVM-EXECMODEL`: GO; LOW N-1..N-3 addressed,
see §20).
No product code exists. Real-host verification on a KVM host is **NOT
VERIFIED** (no KVM-capable host is available without a configuration change
the Owner has not approved, §3). The design was exercised with mock tests
outside the product (§14.1).

Decision record: ADR 0010. Shared execution model:
`docs/design/v1.18.0/provider-execution-model.md` (cited below as **PEM**).
Related: ADR 0005 (signed approvals, runner), ADR 0006 (providers, ownership,
bridge), ADR 0007 (host lock), `docs/design/v1.17.0/resource-plugin-foundation.md`
(program-profile rules reused for command templates).

Evidence (local, not in the repository):
`audit-artifacts/v1.18.0-design-2026-12-02/kvm/` (`env/`: environment survey;
`mock/`: mock sources, test log, sample XML; `SHA256SUMS`).

## 1. Goal

One Sinter bundle that, on a Linux KVM host managed over SSH:

1. creates an owned NAT network (or attaches to an allow-listed existing
   bridge), fetches and verifies an OS image, creates qcow2 disks on it and
   defines a VM;
2. writes a typed cloud-init seed (login user, public keys, a per-run host
   key);
3. starts the VM, gets its address from a trusted source, waits for SSH and
   verifies the host key without trust on first use;
4. hands the VM to the existing OS resources and application plugins;
5. audits infrastructure, OS and applications, and reports no change on a
   second run.

Non-goals for the first release: snapshots, clones, storage pool creation,
VLANs, host bridge creation, live migration, PCI/GPU passthrough, Windows
guests, remote libvirt hosts reached by anything other than Sinter's SSH,
libvirt session mode on the controller.

## 2. Terms

- **libvirt host**: a Linux host running `libvirtd`/`virtqemud` with KVM,
  registered as an ordinary Sinter SSH target (pinned host key).
- **provider profile** `kind = "libvirt"`: names the libvirt host target and
  carries the administrator allow-lists (pools, networks, bridges, image import
  roots, limits). Recipes never contain host addresses, URIs or paths of the
  libvirt host.
- **ownership scope**: `<profile>/<scope>` as in ADR 0006 §3.3.

## 3. Local verification environments (survey 2026-12-02, read-only)

Facts only; identifiers of the machines are in the local environment file,
not here.

| Environment | Finding | KVM usable now? |
|---|---|---|
| Development MacBook (Apple M3, macOS 27) | `VZGenericPlatformConfiguration.isNestedVirtualizationSupported = true` (queried through Virtualization.framework); Lima 2.2 offers `nestedVirtualization: true` for `vmType: vz` ("only supported on Apple M3 or later"); no existing Lima VM has it enabled; no libvirt installed | **No** today; **possible** with a new aarch64 Lima VM created with nested virtualization (needs Owner approval to create the VM) |
| Mac mini acceptance candidate (Apple M1, macOS 27) | `isNestedVirtualizationSupported = false` (queried the same way). Its Lima `vz` VMs therefore cannot expose `/dev/kvm`. The direct `/dev/kvm` check inside its Rocky 10 aarch64 VM was **not run**: the VM's lock was held by another Sinter task during this survey (not taken over) | **No** (hardware/framework limit) |
| Shared Windows host, Hyper-V (Intel 11th gen, 12 logical CPUs, 64 GiB) | Hyper-V running; Sinter's only VM (generation 2) has `ExposeVirtualizationExtensions = False`, state Off; no other VM at check time; host free memory ≈ 50 GiB, project disk ≈ 1.8 TiB free; no libvirt anywhere | **No** today; **possible** for x86_64 nested KVM if the Owner approves `Set-VMProcessor -ExposeVirtualizationExtensions $true` on Sinter's own VM (VM must be off; not done, not approved) |
| Bare-metal Linux x86_64 or aarch64 host | none available | — |
| GCE nested virtualization | not approved (paid) | — |

Consequence: everything that needs a real KVM host is **NOT VERIFIED** in this
design. §15 lists the conditions for real-host verification.

Limits of this survey (audit NV-3): "no existing Lima VM has it enabled" rests
on the default template and `limactl list`, not on each VM's own `lima.yaml`;
the Hyper-V survey did not query `DynamicMemoryEnabled` or the VM
configuration version. These read-only checks must be added before the Owner
decides on R1/R2 (§15).

## 4. Access method (summary; full comparison in ADR 0010 §2)

| Method | Controller dependency | Safety | Verdict |
|---|---|---|---|
| A. libvirt C API through a Rust binding (`virt` crate) on the controller, remote URI | links `libvirt.so` (C, large) into Sinter; macOS needs Homebrew libvirt | libvirt's own SSH transport (`qemu+ssh://`) runs the system `ssh` with its own known_hosts handling → outside Sinter's pinned host key and executor | rejected for v1 |
| B. `virsh` on the controller with a remote URI | libvirt client on the controller | same transport problem as A; argv built on the controller | rejected |
| C. **SSH to the libvirt host (Sinter's engine) + fixed `virsh`/`qemu-img` templates run there, XML generated by Core** | **none new** for users who do not enable the feature (default-off cargo feature `libvirt`; one small XML parser crate inside the feature) | pinned host key, existing executor (`env -i`, direct exec, no shell), closed templates, typed slots, Core-generated XML verified before use | **adopted** |
| D. libvirt remote protocol (`qemu+tls`/`qemu+tcp`) to libvirtd | libvirt client or a reimplementation of the RPC protocol | opens a management port; TLS PKI to manage | rejected |
| E. Pure-Rust libvirt RPC over an SSH channel to the libvirt socket | none, but a protocol implementation to maintain | good, but large maintenance and review cost | future option if C's performance is insufficient |
| F. On-host helper agent | an agent on the libvirt host | contradicts agentless design | rejected |

## 5. Architecture

```
controller / runner                                   libvirt host (SSH target, pinned key)
┌──────────────────────────────┐   Sinter SSH (ssh2)  ┌──────────────────────────────────────┐
│ planner, approvals, run store │ ───────────────────► │ env -i /usr/bin/virsh -c qemu:///system│
│ libvirt provider crate        │   exec, no shell     │   <fixed subcommand template>          │
│  - typed schema, plan (pure)  │                      │ /usr/bin/qemu-img <fixed template>     │
│  - XML builder, verifier,     │   staged files       │ staging dir (root 0700), owner records │
│    read-back classifier       │                      │                                        │
│  - seed ISO writer            │ ───────────────────► │ pools (allow-listed), owned networks   │
│  - command templates          │                      │                                        │
│ HostBinding / direct-tcpip ───┼── via the same session ──► VM <address>:22 (bound only)       │
└──────────────────────────────┘                      └──────────────────────────────────────┘
```

- Connection: the libvirt host is a normal Sinter target; the provider uses
  the same SSH session for observation (batched, see §13) and mutation.
  Privilege: `qemu:///system` requires root or membership in the `libvirt`
  group, which is root-equivalent on the libvirt host. **First release: root
  through Sinter's `sudo` is mandatory** (audit L-6), because owner records,
  the staging directory and the on-host lock are root-owned (§8, §9.2,
  §10.4); a non-root `libvirt`-group layout is a later item with its own
  design. The approval shows the account.
- Command templates (Core code, not plugin data; same rules as the program
  profiles of resource-plugin-foundation §2.1): every command is an exact argv
  with typed slots (`name`, `uuid`, `pool`, `volume`, `network`, `mac`,
  `staged_path` generated by Core, `int(range)`, `enum`). Examples:
  `virsh -c qemu:///system dominfo -- {name}`,
  `virsh -c qemu:///system dumpxml --inactive -- {name}`,
  `virsh -c qemu:///system define --validate {staged_path}`,
  `virsh -c qemu:///system start -- {name}`,
  `virsh -c qemu:///system shutdown -- {name}`,
  `virsh -c qemu:///system vol-create-as {pool} {volume} {int}G --format qcow2 --backing-vol {volume} --backing-vol-format qcow2`,
  `virsh -c qemu:///system net-dhcp-leases {network}`,
  `qemu-img info --output=json --force-share -f {enum} {staged_path|pool_volume_path}`.
  No template takes a free-form string, a path from the recipe, a URI, an
  option, or XML from anywhere but the Core builder.
- Remote deadlines (audit M-5): every **mutating** template is executed as
  `/usr/bin/timeout --signal=TERM --kill-after=<k>s <deadline>s <argv…>`, so
  the command on the libvirt host ends by itself even when the SSH session is
  lost (Sinter's controller-side deadline only returns Indeterminate; it
  cannot stop a remote process). The `timeout` implementation is recorded per
  OS profile (GNU coreutils; uutils `timeout` on newer Ubuntu rejects
  non-UTF-8 arguments, which the templates never produce because every slot is
  printable ASCII). Long-running steps (`curl`, `qemu-img convert`) are
  additionally wrapped in `prlimit --as=<limit> --cpu=<limit>` (audit L-3).
  Observe templates also carry a remote deadline.
- `undefine` always runs as `virsh undefine --nvram -- {name}` (audit L-1):
  the UEFI variable store is owned by the domain and removed with it.
- The URI is fixed per profile (`qemu:///system`, or `qemu:///session` for an
  unprivileged account as a later option); it is never a recipe field.
- Feature gating: `--features libvirt` builds the provider; the default binary
  has no libvirt code. Non-KVM users get no new dependency (PEM §2).

## 6. Resources

Naming follows existing rules: built-in OS types are bare snake_case
(`nm_connection`), namespaced types use `<namespace>.<type>` (`firewalld.zone`,
`aws.ec2_instance`). Provider types therefore use the `libvirt.` namespace
(the Owner's candidate names `libvirt_domain` etc. map to `libvirt.domain`).

### 6.1 Overview

| Type | First release | Identity | Ownership marker | Delete |
|---|---|---|---|---|
| `libvirt.pool` | **reference only**: verifies an existing pool listed in the profile (type `dir`, active, autostart, target path inside an allowed root, not group/other writable) | pool name | none (not owned) | never |
| `libvirt.image` | yes | `{pool, name}` + `sha256` | on-host owner record bound to the volume's immutable identity (§8) | `state: absent` + `allow_delete`, refused while any volume or domain anywhere on the host uses it as backing; Indeterminate if any pool or domain cannot be read (§8) |
| `libvirt.volume` | yes (qcow2 overlay on an image, or empty qcow2) | `{pool, name}` | on-host owner record bound to the volume's immutable identity (§8) | `state: absent` + `allow_delete`, refused while attached |
| `libvirt.network` | yes (owned NAT network with DHCP reservations) | network name | `<metadata>` in network XML (libvirt ≥ 9.7, to be verified) + on-host owner record | `state: absent` + `allow_destroy`, refused while any domain not owned by the scope is attached |
| `libvirt.domain` | yes | domain name (+ UUID after creation) | `<metadata><sinter:owner>` in domain XML | `state: absent` + `allow_destroy`; keeps volumes unless they are separately `absent` |
| `cloud_init` | **not a resource**: a typed Core block used by `libvirt.domain.cloud_init`; EC2 is design-only in v1.19.0 (ADR 0009 §4), and when `aws.ec2_instance` is designed its user data uses the same block (aws-config-management §10.5); the seed ISO is a domain-owned volume | — | — | with the domain, or by verification (§9.4) |
| `libvirt.snapshot` | future | — | — | — |

Future (not designed in detail): pool creation (`dir` under allowed roots),
clones (full copy of an owned volume), isolated/routed owned networks, VLAN
on owned networks, snapshots (external, disk-only), UEFI Secure Boot
templates, TPM, live migration (needs two libvirt hosts and a migration
transport review), GPU/PCI passthrough (needs `hostdev`, refused by the
verifier today; own ADR).

### 6.2 `libvirt.image`

```yaml
- libvirt.image:
    id: rocky9
    provider: lab-kvm
    pool: sinter
    name: rocky9-base.qcow2
    source:
      url: https://download.example.org/…/Rocky-9-GenericCloud-Base.qcow2   # https only
      sha256: "<64 hex>"                     # mandatory
      checksum_url: https://download.example.org/…/CHECKSUM   # optional, with signature:
      signature_url: https://download.example.org/…/CHECKSUM.asc
      signing_key_fingerprint: "<40 hex>"    # pinned; keyring file from the profile
    format: qcow2
```

- Fetch runs **on the libvirt host** with a Core template
  (`curl -q --proto =https --proto-redir =https --fail --location --max-redirs 3 --max-filesize <profile max> --max-time <deadline> -o {staged_path} -- {url}`,
  under the remote deadline and `prlimit` of §5; `-q` first so no `.curlrc`
  is read, audit L-2). URL validated: `https`, no userinfo, no control
  characters, length ≤ 2048, and the host must be in the profile's
  `image_source_hosts` allow-list (prevents using the libvirt host to send
  requests to arbitrary internal https services, audit L-2). Because
  `--max-filesize` does not stop a transfer without `Content-Length` on older
  curl (e.g. EL9's 7.76), the staging directory has its own size budget: the
  fetch runs with `prlimit --fsize=<profile max>` and the staged file size is
  checked before hashing.
- Alternative `source.path`: a file already placed in an
  administrator-declared import root (offline sites). It is opened with the
  fd walk of §9.2 (every component root-owned, not group/other writable, no
  symlink, no `..`) and **copied from that verified fd into the staging
  directory**, hashing while copying; every later step (hash comparison,
  `qemu-img info`, `convert`) works only on the staged copy, never on the
  import path again (no check-then-reopen race, audit M-8).
- Verification before publication: `sha256sum` of the staged file equals the
  recipe's value; when a signature is configured, `gpgv --keyring <profile
  keyring>` verifies the checksum file and the signing key fingerprint equals
  the pinned value, and the checksum file's entry equals the recipe's
  `sha256`. Policy option `require_signature = true` in the profile (default
  recommended: true for `url`, OD-K6).
- Content checks (qcow2 attacks): `qemu-img info --output=json -f qcow2`
  must report format qcow2, **no backing file, no external data file**,
  virtual size within the profile limit; then the image is rewritten with
  `qemu-img convert -f qcow2 -O qcow2` into the pool target (drops any
  header extension the checks did not cover), the result is checked again and
  published read-only (0444) with `virsh pool-refresh`. Format is always
  explicit (`-f`, XML `driver type`): qemu never probes formats. `qemu-img`
  runs on content that has already passed the hash (and signature) check, but
  still as root; it is limited with `prlimit` (address space, CPU time) and a
  remote deadline (audit L-3). Running it as an unprivileged user is a later
  hardening item.
- Immutable: a different `sha256` for the same name is refused (new name =
  new image). Outputs: `name`, `pool`, `sha256`, `virtual_size` (all `plan`
  or `observe`).

### 6.3 `libvirt.volume`

```yaml
- libvirt.volume:
    id: web01-root
    provider: lab-kvm
    pool: sinter
    name: web01-root.qcow2
    backing: ${libvirt.image.rocky9.name}   # or omitted for an empty disk
    capacity_gib: 30
```

- Created with `virsh vol-create-as … --backing-vol … --backing-vol-format qcow2`
  (no host path is ever passed by Sinter); the owner record is written in the
  same step.
- Capacity: grow only (`vol-resize`), shrink refused; the guest filesystem is
  not resized (cloud-init `growpart` does that on first boot). The resize step
  updates the owner record's informational `capacity_current` and
  `header_sha256` atomically in the same step; capacity is never an identity
  field (§8, re-check R-1), so Sinter's own resize never turns its volume into
  a collision.
- Changing `backing` of an existing volume is refused (no rebase).
- Delete only when owned, `allow_delete: true`, not attached to any domain.

### 6.4 `libvirt.network`

```yaml
- libvirt.network:
    id: lab
    provider: lab-kvm
    name: sv-lab
    mode: nat                       # only nat in the first release
    cidr: 10.123.0.0/24             # private IPv4, /16../28
    dhcp_hosts:
      - { mac: "52:54:00:12:34:56", ip: 10.123.0.10 }
```

- Creates an owned NAT network with a Sinter-chosen bridge name
  (`sv` + 8 hex of the network name; never an existing interface).
- Refused: overlap with any address range on the libvirt host (routes and
  interfaces, read with `ip -j addr`/`ip -j route`) or any other libvirt
  network; public ranges; `forward` modes other than `nat`; modification of
  networks not owned (e.g. `default`).
- Reservations are updated live (`net-update … ip-dhcp-host`, class `low`);
  CIDR or mode change of an existing owned network is `high` and refused while
  domains outside the scope are attached.
- Bridge attachment to an **existing** host bridge is not a network
  resource: a domain NIC may name a bridge only from the profile's
  `allowed_bridges`. **A bridge NIC cannot be the source of a `HostBinding`
  in the first release** (audit M-3): there is no address source Sinter can
  trust on a bridge (no owned DHCP server, ARP is spoofable). A VM that must be
  configured by Sinter needs a NIC on an owned NAT network; bridge NICs can be
  added for its service traffic. Future: profile `allowed_bridge_cidrs` +
  address source `declared-static` (lower trust than `reserved`, PEM §6.3),
  port fixed to 22 or a profile range. Sinter never creates, changes or deletes host bridges,
  NetworkManager connections or firewall rules for libvirt (host network
  changes are out of scope; `nm_connection` exists for administrators who
  want to manage the bridge as an ordinary OS resource in a separate, approved
  recipe).

### 6.5 `libvirt.domain`

```yaml
- libvirt.domain:
    id: web01
    provider: lab-kvm
    name: web01
    state: running                  # running | stopped | absent
    vcpus: 2
    memory_mib: 2048
    disks:
      - ${libvirt.volume.web01-root}
    nics:
      - { network: ${libvirt.network.lab.name}, mac: "52:54:00:12:34:56" }
    cloud_init:
      hostname: web01
      login_user: admin
      authorized_keys: [ "ssh-ed25519 AAAA… admin@example" ]
      host_key: generated           # generated | pinned
      sudo: nopasswd-all            # none | nopasswd-all (explicit; shown in the approval)
    allow_restart: false            # needed to apply vcpu/memory changes to a running VM
    allow_destroy: false            # needed for state: absent
    force_stop: false               # hard power-off after the graceful timeout
    import_uuid: null               # adopt an existing unowned domain (high risk)
```

- XML is built by Core from these fields only (§9.3), checked by the
  **strict generation verifier**, staged and defined with
  `virsh define --validate`. After define (and at every observation),
  `dumpxml --inactive` is read back and passed to the **read-back
  classifier** (§9.3), never to the strict verifier: libvirt adds defaults
  (UUID, `currentMemory`, KiB units, `emulator`, controllers, PCI addresses,
  versioned machine types, firmware paths), which the classifier normalises
  into the managed projection and which are not drift.
- MAC addresses are unique across **all** domains of the libvirt host (owned
  or not); a duplicate is refused at plan and re-checked at binding time
  (audit L-4).
- Fixed choices (not fields): `type='kvm'`, `cpu mode='host-passthrough'`,
  `firmware='efi'` (aarch64 requires UEFI; x86_64 q35), virtio disk/NIC/RNG,
  serial console on a pty, no graphics, sVirt default labelling, disks only as
  `type='volume'` (pool + volume), `on_crash=destroy`.
- State changes: `start`, `shutdown` (graceful, bounded), `destroy` (power-off;
  only with `force_stop` after the graceful deadline, `high`), `resume`.
  `reboot` is not a desired state; restart happens only as part of an approved
  config change with `allow_restart`.
- `state: absent` on a running domain uses the **same** stop rule (audit
  M-7): graceful shutdown with a deadline first; power-off only if the
  deadline passes **and** `force_stop: true`; otherwise the step is
  Indeterminate and the domain is not undefined. Then
  `undefine --nvram` (volumes kept). The mock's r1 plan that powered off
  immediately was wrong and is corrected (§14.1).
- NVRAM (audit L-1, re-check R-L4): the UEFI variable file is part of the
  domain and is removed by `undefine --nvram`. NVRAM files have no owner
  record; when a domain with the requested name is absent but an NVRAM file
  for that name exists, the plan **always** refuses it as a collision (no reuse
  of a variable store whose origin Sinter cannot prove).
- Device drift before start (re-check R-2): when the read-back projection's
  disks or NICs differ from the desired ones, the plan puts the `redefine`
  that restores them **before** any `start`/`resume`; a running domain with
  device drift gets the redefine (applies at the next restart) and is
  restarted only with `allow_restart`. Sinter never starts a domain whose
  inactive definition has disks or NICs other than the desired ones (mock
  `test_device_drift_fixed_before_start`). Disks or NICs that reference a pool,
  network or bridge outside the profile's allow-lists are not drift but
  `dangerous` (§9.3) and refuse start.
- Read-back classification (§9.3) gives `ok`, `drift` (managed fields
  differ), `dangerous` (unmanaged dangerous additions made outside Sinter,
  e.g. `hostdev`, `filesystem`, a `qemu:` namespace element, a file-backed
  disk, a non-default emulator, firmware outside the firmware directories, a
  disk in a pool or a NIC on a network/bridge the profile does not allow) or
  `unclassified` (anything the version-scoped allow-list does not know,
  comments, processing instructions, unexpected text). `dangerous` is
  reported as drift and not "fixed" silently; start is refused until the
  operator resolves it. `unclassified` makes every mutating step on that
  domain Indeterminate (fail closed) until the fixture set for that libvirt
  version is extended.
- Outputs (PEM §4.1):

  | Output | known-at (new VM) |
  |---|---|
  | `name`, `mac[]`, `ssh_port`, `ssh_user`, `host_key_policy` | plan |
  | `address` | plan if the NIC's network is owned and has a reservation for the MAC; else apply (lease) |
  | `uuid`, `state` | apply |
  | `host_key_sha256` | plan if `pinned`; apply if `generated` |

### 6.6 `cloud_init` block (shared Core schema)

- Fields: `hostname`, `login_user` (not root), `authorized_keys` (1..8
  single-line public keys), `host_key` (`generated` | `pinned` with an age
  secret reference for the private key), `sudo` (`none` | `nopasswd-all`;
  mandatory and explicit, because it is a privilege grant; the approval shows
  it, audit L-7). Nothing else in the first release: no `runcmd`, `bootcmd`,
  `write_files`, `packages`, passwords, `chpasswd`, includes, vendor data or
  `network-config` (bridge NICs are not bound in the first release, §6.4,
  audit M-3) — OS configuration is done by Sinter over SSH after the binding is
  verified.
- Rendered as `#cloud-config` followed by JSON (valid YAML), so no value can
  change the document structure; every string is screened for secret-like
  content; the only private key allowed is the per-run host key in its slot.
  The rendered document always sets `ssh_pwauth: false`, `disable_root: true`,
  `ssh_deletekeys: true`, `ssh_genkeytypes: []`.
- NoCloud seed: ISO 9660 volume labelled `cidata` with `user-data` and
  `meta-data` (`instance-id` = domain UUID-independent stable id
  `sinter-<16 hex of hash(scope,id)>`). The ISO is produced **by Core in Rust**
  (a small deterministic writer, fuzz-tested) and uploaded with `virsh
  vol-upload` from the staging directory, so the libvirt host needs no
  `genisoimage`/`xorriso` (OD-K11). The seed volume is created with
  `<permissions><mode>0600</mode><owner>0</owner><group>0</group>` (mock
  `build_seed_volume_xml`).
- Lifetime of the per-run host private key (audit M-2, L-11):
  1. generated in runner memory; its **public fingerprint is written to the
     runner-owned run record** (`runs/<run-id>/bindings.json`, keyed by run id
     and domain UUID) before the domain is started, so a later run of the same
     store can verify the guest (PEM §6.3);
  2. the staged ISO (root 0700 staging, file 0600) is deleted immediately
     after `vol-upload`, also on failure; the in-memory key is zeroized after
     the upload;
  3. after the binding is verified, the seed volume is **replaced** (not
     detached) by a keyless seed with the **same instance-id**
     (`ssh_keys` removed, `ssh_deletekeys: false`, `ssh_genkeytypes: []`).
     Detaching the seed could make cloud-init fall back to DataSourceNone with
     a new instance-id at the next boot and regenerate host keys; keeping the
     instance-id keeps per-instance modules from running again;
  4. a seed that still contains a private key (failure before step 3) is
     reported in the run result and by every audit as "seed retained" with
     its age; the profile sets `seed_retention_max` (default 24 h) after which
     audit reports it as a finding and the next run of the scope refuses
     other changes to that domain until the seed is replaced or the domain is
     deleted.
- Who can read the seed (audit M-9): libvirt's DAC driver chowns the seed
  volume to the `qemu` user while the domain runs. On a host with sVirt
  (SELinux or AppArmor security driver, read from `virsh capabilities`
  `secmodel`) each QEMU process is confined to its own disks. **Without
  sVirt, any other QEMU process on the host (including unmanaged VMs) can read
  the seed.** Rule: on such hosts `host_key: generated` is refused unless the
  profile sets `rotate_on_first_contact = true`; then the first verified
  session generates a new host key on the guest, pins the new fingerprint
  under the binding's alias, and the approval and run record say "seed
  readable by the qemu uid (no sVirt); key rotated at first contact" (the same
  rotation the AWS design makes mandatory for EC2 user data,
  aws-config-management §10.5). `pinned` keys are not affected by this rule
  but are shown with the same notice.
- Limit of rotation (re-check R-L1): rotation protects against a seed read
  **after** the first contact. If the key is stolen **before** the first
  contact by someone who can also impersonate the guest on the owned network
  (address/MAC spoofing is possible, §10.1), the attacker answers the first
  session and the "rotated" key is the attacker's. The approval notice states
  this limit, and on hosts without sVirt a binding is refused unless the owned
  network used for it carries only domains of the same scope (no other scope,
  no unmanaged VM; mock `test_binding_network_exclusive_without_svirt`). The
  check runs **twice** (re-check 2 N-3): at plan time, and again in the
  runner's binding verification immediately before the connection is opened,
  from a fresh read of the network's attached domains (all domains of the
  host, owned or not); missing or unreadable attachment data refuses the
  binding (mock `test_exclusive_network_rechecked_before_connect`).
- Records: plans and run records show the rendered document with the private
  key replaced by `<withheld: per-run host key>` (mock `redact_for_record`).

## 7. Plan, apply and audit flow

### 7.1 Observation (read-only, batched)

One batched observation per libvirt host per run (existing observation
batching, `docs/design/v1.17.0/ssh-observation-batching.md`): `virsh version`,
`list --all --name`, per managed name `dominfo`, `domstate --reason`,
`dumpxml --inactive`, `net-list --all`, `net-dumpxml`, `net-dhcp-leases`,
`pool-dumpxml` for allowed pools, `vol-list --details`, owner records, `ip -j
addr`, `ip -j route`, `capabilities` (security driver `secmodel`, default
emulator per arch), the MAC addresses of **all** domains (L-4), and — only
when an image or volume delete is planned — every pool (allowed or not) and
every domain's disk sources and `backingStore` chains (M-1). Output parsing:
closed parsers per command (XML through the parser in the feature, with DTDs
and entities refused; read-back domain XML through the classifier of §9.3;
key/value outputs with exact formats per libvirt version range; unknown
formats → Indeterminate, never guessed).

### 7.2 Apply sequence for a new VM (one run)

| # | Step | Recovery class (PEM §8.3) | Change class |
|---|---|---|---|
| 1 | controller lock + on-host lock (§10.4); preflight: `secmodel`, default emulator, sshd forwarding policy (§10.3) | — | — |
| 2 | network define + start + autostart (if new) + owner record | recoverable (destroy/undefine) | low |
| 3 | image fetch → size/hash/signature check → qcow2 checks → convert → publish read-only + owner record (if new) | compensating only (delete + refetch) | low |
| 4 | volume create (overlay) + owner record with identity (§8) | irrecoverable to undo (delete destroys data) | low (create) |
| 5 | generate host key (memory) → write fingerprint to the run record → render seed → write ISO → upload as 0600 seed volume → delete staged ISO → zeroize key | recoverable | low |
| 6 | build XML → strict verify → stage → `define --validate` → read back → classify (`ok` required) | recoverable (undefine) | low |
| 7 | `start`, wait `running` (bounded) | recoverable (shutdown) | low |
| 8 | wait for address (reservation, or lease for the declared MAC on the owned network) | — | — |
| 9 | binding verification (PEM §6.2) through `via_provider_host`; host key must equal the recorded generated key; rotation if required (§6.6) | — | — |
| 10 | wait `cloud-init status --wait` (bounded, read-only over the bound connection) | — | — |
| 11 | replace the seed volume by the keyless seed with the same instance-id (§6.6) | recoverable | low |
| 12 | record outputs, write the known_hosts entry under the alias; release locks | — | — |
| 13 | host stages (staged mode: next approval) | — | per host plan |

A failure at any step stops the run; nothing created is removed
automatically (PEM §8.3). Re-running continues from the observed state. A
run that stopped between steps 7 and 11 (e.g. the address or SSH wait timed
out on a slow nested host) is continued by a new request with
`--continue-from <run-id>` in the same store: its binding uses the
fingerprint recorded by the first run for that domain UUID (PEM §6.3, mock
`test_continue_after_indeterminate_uses_runner_record`), so recovery does not
require deleting the VM.

### 7.3 Idempotency and audit

- Second apply: every node observes as desired → zero changes; host stages
  plan through the recorded alias and pinned key → zero changes.
- Audit: provider drift (managed fields, unmanaged dangerous additions,
  ownership), binding re-verification, host audits (PEM §9).

## 8. Identity, ownership, import, collision

- Domain: name is the lookup key; ownership is the `<sinter:owner>` metadata
  element (namespace `urn:sinter:libvirt:1`) containing the scope; the UUID is
  recorded at creation (run record) and compared at every later binding.
- Volumes, images and networks: libvirt storage volumes carry no metadata,
  and network metadata depends on the libvirt version (to be verified).
  Ownership is an **on-host owner record**:
  `/var/lib/sinter/libvirt/owners/<pool-uuid>/<sha256(volume name)>.json`
  (networks: `owners/net/<network uuid>.json`; root 0700 directory, 0600
  files, written atomically in the same step that creates the object). This
  is target-side state, a deliberate exception to "no state file" justified by
  libvirt having no tags for volumes (OD-K5).
- **The record is bound to the object's immutable identity, not to its name**
  (audit M-1, refined by re-check R-1). Content: `{scope, type,
  created_run_id, created_utc, pool_uuid, name, vol_key, fs_id, fs_id_kind,
  ino, btime, format, capacity_at_create, capacity_current, backing_sha256,
  header_sha256}` (networks: `{scope, uuid, name, bridge, cidr}`), where
  `vol_key` is libvirt's volume key and `ino`/`btime` come from `statx` of the
  volume file at creation.
  - **Identity (compared at every observation)** = only fields that never
    change after creation: `pool_uuid`, `name`, `vol_key`, `fs_id`, `ino`,
    `btime`, `format` (networks: `uuid`). Any difference (e.g. the volume was
    deleted and re-created with the same name outside Sinter) is a
    **collision**: no change, no delete, the plan says which field differs
    (mock `test_record_bound_to_identity_not_name`).
  - `fs_id` (re-check 2 N-2): `st_dev` can change after a reboot or remount on
    device-mapper, NFS or btrfs, which would turn every owned volume into a
    collision (safe, but it stops operation). Sinter therefore records and
    compares the **filesystem UUID** of the pool filesystem (read from the
    mount table, e.g. `findmnt -no UUID --target <pool dir>`) and uses `st_dev`
    only where the filesystem reports no UUID; `fs_id_kind` records which one
    it holds. Whether `fs_id`, `ino` and `btime` stay unchanged across reboot
    and remount is **NOT VERIFIED** and is a real-host check (§15 item 4). The
    mock keeps the field name `dev` for this value.
  - **Informational, never compared**: `capacity_at_create`,
    `capacity_current`, `header_sha256`, `backing_sha256`. Sinter's own resize
    updates `capacity_current` and `header_sha256` in the same step (§6.3;
    mock `test_own_resize_is_not_a_collision`).
  - **Missing birth time**: preflight checks that `statx` returns
    `STATX_BTIME` on the pool filesystem. Where it does not, a missing btime
    is never treated as equal: the identity is **weak**; non-destructive
    changes are allowed, but **every delete** of such a volume or image needs
    `reconfirm_identity: true` in the recipe, which is a high-class step shown
    in the approval like an import (mock `test_missing_btime_is_weak_not_equal`).
    A record with a btime and a live object without one (or the reverse) is a
    collision.
- Delete preconditions, in addition to a matching record: the volume exists
  in an allowed pool and is not attached to any domain. Deleting an
  **image** additionally requires a scan of **every** pool on the host
  (allowed or not, read-only) and of **every** domain's disk sources and
  `backingStore` chains; if the image appears anywhere the delete is refused;
  if any pool or domain cannot be read the plan is Indeterminate (fail closed;
  mock `test_image_delete_scans_all_pools_and_domains`). Files outside every
  libvirt pool that use the image as backing cannot be found by libvirt; the
  pool target directories are therefore required to be root-owned and not
  shared with other tools (§9.2), and the plan says that out-of-pool files
  are not covered.
- Collision: an existing domain/network/volume with the requested name and no
  marker of this scope → plan refused with a collision error (mock
  `test_name_collision_unowned_refused`, `test_unowned_volume_never_touched`).
  Another scope's marker → refused even with `import`.
- Import: `import_uuid: <uuid>` adopts an unowned domain (sets the metadata;
  `high`); volumes of an imported domain are adopted only when listed as
  `libvirt.volume` with `import: true` and the exact pool/name (each `high`;
  the owner record is written with the identity observed at adoption).
- Ownership scopes and operate stores (audit M-6): the scope string is
  `<provider-profile>/<scope>`; which store may use which provider profile
  and scopes is declared in that store's policy (PEM §5.4). The runner
  re-checks it at claim.

## 9. Safety design

### 9.1 Deletion and power operations

- Never implicit; `state: absent` + `allow_destroy`/`allow_delete`; `high`
  class (FIDO2 / two-person policies apply through ADR 0005).
- `undefine --nvram` keeps volumes; `--remove-all-storage` and
  `--wipe-storage` are not in any template.
- Forced power-off (`destroy`) only after a bounded graceful shutdown and only
  with `force_stop: true` — for `state: stopped`, for restarts **and** for
  `state: absent` (audit M-7; mock `test_destroy_is_graceful_first_and_keeps_volumes`,
  `test_graceful_timeout_without_force_is_indeterminate`).
- OS configuration failure never deletes a VM (PEM §8.3).

### 9.2 Paths and symlinks

- Recipes never contain libvirt-host paths for disks: disks are pool+volume
  references; libvirt resolves them inside the pool.
- Names: domain/network `^[a-z][a-z0-9-]{0,47}$`, volume
  `^[a-z0-9][a-z0-9._-]{0,62}$` without `..`; pools only from the profile
  allow-list.
- **fd-based checks** (audit M-8): pool target directories and image import
  paths are opened with an fd walk from an administrator-declared root:
  `O_NOFOLLOW` (and `O_DIRECTORY` for directories) on every component, and
  `fstat` of **every** component — root, every intermediate directory and the
  final file — must show owner uid 0 and no group/other write bit. Pools are
  also required to be type `dir`, active and autostarted.
- **No check-then-reopen**: a file that was verified through an fd is copied
  from that fd into the staging directory (hash computed while copying,
  `O_CREAT|O_EXCL|O_NOFOLLOW`, mode 0600) and every later step (hash
  comparison, `qemu-img info`, `convert`, upload) works on the staged copy
  only (mock `test_copy_to_staging_defeats_swap_after_check`). Templates never
  receive the original import path.
- The staging directory on the libvirt host is root-owned 0700, created by
  the existing staging code and checked through its fd before use (mock
  `test_staging_must_be_private_and_size_limited`).

### 9.3 Safe XML generation and read-back classification (audit H-1)

Two different checks with different inputs; the strict verifier is never
relaxed to accept libvirt's output.

**(a) Strict generation verifier** — input: only the XML Core has just built.

- XML is built with an element API from typed values (never string
  concatenation or templates); text is escaped by construction; markup in a
  value stays text (mock `test_description_markup_stays_text`).
- Closed schema: unknown fields are refused (`qemu_args`, `emulator`,
  `hostdev`, `kernel` → refused, mock `test_unknown_field_refused`).
- The verifier walks the produced XML against an allow-list of element paths,
  attributes **and element text**: every element either has a text rule
  (name pattern, owner pattern, integer ranges for memory and vCPUs, fixed
  values for `on_*`, `os/type`, RNG backend, printable description) or must
  have no text; tail text, comments, processing instructions, CDATA, an XML
  declaration, DTDs and entities are refused; duplicate MACs are refused.
  Refused elements include the `qemu:` namespace (`qemu:commandline`,
  `qemu:capabilities`), `hostdev`, `filesystem`, `emulator`, `os/kernel`,
  `initrd`, `cmdline`, `type='file'|'block'|'network'` disks, `interface
  type='direct'|'hostdev'|'user'|'ethernet'`, `seclabel`, graphics (mock
  `DomainXmlVerifier`, 13 tests, including `test_text_of_every_element_checked`
  and `test_tail_pi_comment_cdata_refused`).

**(b) Read-back classifier** — input: `virsh dumpxml --inactive` output.

- Parsed with comments and processing instructions kept as nodes; DTDs and
  entities refused.
- Extracts the **managed projection** with typed text checks: name, UUID,
  owner, memory (KiB, must be a whole number of MiB), `currentMemory` (must
  equal memory), vCPUs, disks (pool, volume, device), NICs (kind, source,
  MAC); compares it with the desired state → `drift`.
- Normalises **benign libvirt defaults** with a version-scoped allow-list and
  attribute/text checks: `uuid`, `currentMemory`, `vcpu placement='static'`,
  versioned machine types (`pc-q35-*`, `virt-*`), `os/firmware` features,
  `os/loader` and `os/nvram` only under the OS profile's firmware and NVRAM
  directories, `boot dev='hd'`, `features/acpi|apic|gic`, `cpu check/migratable`,
  `clock`, `pm`, `emulator` **only if equal to the host's default emulator from
  `virsh capabilities`**, controllers (`usb`, `sata`, `pci`, `scsi`,
  `virtio-serial` with known models), PCI/drive addresses, ps2/usb inputs,
  `memballoon`, `audio type='none'`, an empty `backingStore`, and
  `seclabel type='dynamic'` with relabelling on.
- Classifies **dangerous additions**: disks in a pool, NICs on a network or
  bridge that the provider profile does not allow (the strict verifier's rule
  applied to read-back, re-check R-2), `hostdev`, `filesystem`, `redirdev`,
  `shmem`, `smartcard`, `graphics`, `parallel`, `vsock`, any `qemu:` namespace
  element, `os/kernel|initrd|cmdline|dtb`, disks other than `type='volume'`,
  interfaces other than `network`/`bridge`, serial/console other than `pty`,
  a non-default emulator, firmware/NVRAM outside the allowed directories,
  `seclabel type='none'` or `relabel='no'`, an RNG backend other than
  `/dev/urandom`/`/dev/random`, `domain type` other than `kvm`, a
  `backingStore` source.
- Everything else — unknown elements (e.g. a `watchdog` or a guest-agent
  `channel` added out of band), unknown attribute values, comments and
  processing instructions (inside **or outside** the root element), duplicated
  singleton elements (`name`, `uuid`, `memory`, `currentMemory`, `vcpu`,
  `description`, the owner element), unexpected or tail text, invalid managed
  text — is **unclassified** (re-check R-L2).
- Result precedence: `dangerous` > `unclassified` > `drift` > `ok`. Use in the
  plan: `dangerous` → reported, start refused; `unclassified` → every mutating
  step on that domain Indeterminate (fail closed); `drift` → planned change,
  with disk/NIC drift always fixed by `redefine` before any start (§6.5);
  `ok` → no change.
- Fixtures: the classifier's allow-list is maintained per libvirt version
  range with **recorded** `dumpxml --inactive` outputs from real libvirt 8.0,
  9.x and 10.x hosts (x86_64 and aarch64) in the product's fixtures. The mock's
  three fixtures (libvirt 8.0 / EL9 libvirt 10 x86_64 / libvirt 10 aarch64)
  were **written by hand from the libvirt documentation and typical
  distribution defaults; their real-host shape is NOT VERIFIED** (mock
  `ReadbackClassifier`, 7 tests).
- `virsh define --validate` adds libvirt's RNG validation (real-host check:
  NOT VERIFIED).

### 9.4 Secrets in cloud-init

- The cloud-init block has no free-form fields; secret screening on all
  strings (mock `CloudInit.test_refusals`).
- The only secret in a seed is the per-run host private key. Its lifetime is
  fixed in §6.6: runner memory (zeroized after upload), the staged ISO (0600,
  root, deleted right after upload, also on failure), the seed volume (0600
  at creation; replaced by the keyless seed after verification), and the
  guest. It is never logged, recorded, shown, or returned through MCP; only
  its public fingerprint is recorded. A retained seed is reported with its age
  and limited by `seed_retention_max`.
- On hosts without sVirt the seed is readable by every QEMU process;
  `generated` then requires `rotate_on_first_contact` (§6.6, audit M-9).
- `pinned` host keys come from Sinter's age secrets channel; they follow the
  existing secret rules (never in argv, plans or records).

### 9.5 Image integrity

- `sha256` mandatory; signature verification with a pinned key fingerprint
  (recommended mandatory for URLs, OD-K6); https only, no redirect to http,
  source host allow-list; size and time limits enforced on the libvirt host;
  qcow2 header checks (no backing file, no external data file); rewrite with
  `qemu-img convert` under `prlimit`; explicit formats everywhere; published
  read-only.

### 9.6 Host keys

- PEM §6.3: `generated` (default), `pinned`, `console` (cross-check only);
  never TOFU, `ssh-keyscan` or `accept-new`.
- The guest's host key must stay the verified key across reboots: the keyless
  replacement seed keeps the instance-id (§6.6); real-host check item 7 in
  §15 verifies it after a reboot.
- The libvirt host itself is an ordinary pinned target; its `host_key_sha256`
  is the provider identity in the approval.

### 9.7 Network changes

- Only owned NAT networks are created or changed; existing networks
  (including libvirt `default`) and host bridges are read-only; address
  overlap with anything on the host is refused; bridge NICs only to
  allow-listed bridges and never as binding sources in the first release
  (audit M-3). Firewall rules that libvirt itself installs for an owned NAT
  network are libvirt's; Sinter does not add rules.

### 9.8 Host privileges

- First release: root through `sudo` (audit L-6); root-equivalent either way.
  `qemu:///session` (unprivileged) and a non-root `libvirt`-group layout are
  later options.
- Commands run with `env -i`, absolute program paths per OS profile, the ELF
  check of resource-plugin-foundation §2.2 rule 5, remote deadlines, and no
  shell.
- SSH forwarding on the libvirt host (needed by §10.3) is a privilege of the
  Sinter account on that host; the recommended sshd configuration limits it
  (§10.3).

### 9.9 MCP and approvals

- Through MCP: libvirt plan/audit read-only only after its own boundary
  review; no tool accepts URIs, XML, paths, addresses or keys.
- Apply only through signed approvals (ADR 0005); deletes, imports, forced
  power-off, restarts, network CIDR changes are `high`.
- The runner's approval digest binds the libvirt host's `host_key_sha256`,
  the provider plan, the bindings and the host stages (PEM §7.1); the store's
  provider/scope allow-list is re-checked at claim (PEM §5.4).

## 10. Value passing, bindings and approvals (KVM specifics)

### 10.1 What is known when

- MAC: declared (recommended) or derived deterministically from
  `sha256(scope, domain id, nic index)` with the `52:54:00` prefix — known at
  plan either way; unique across all domains of the host (L-4).
- Address: `reserved` when the NIC's network is an owned NAT network with a
  `dhcp_hosts` entry for the MAC → known at plan; otherwise a lease → known
  after apply, constrained to the owned network's CIDR and the MAC. Bridge
  NICs: no binding (M-3).
- Host key: `generated` → unknown at plan (policy bound; after creation the
  recorded fingerprint is known to later runs of the same store); `pinned` →
  known.
- With `reserved` + `pinned` the host stage's connection is fully known at
  plan; the host plan of a fresh VM is still not concrete (PEM §6.4).
- Trust note (audit L-4): a DHCP reservation does not stop another guest on
  the same L2 network from claiming the address or MAC (no `clean-traffic`
  nwfilter in the first release). The address constraints keep the runner from
  connecting **outside** the owned network; the **host key is the final
  check** of which guest answers.

### 10.2 Binding constraints in the approval

`{domain: web01, domain_uuid (continuation only), continues_run (continuation
only), owner: <scope>, nic_kind: owned-network, mac: 52:54:00:12:34:56,
address_sources: ["reserved", "lease:owned-network"], reserved_address or
cidr, host_key_policy: generated|pinned (+ fingerprint), rotate_on_first_contact,
ssh_port: 22, ssh_user, reachability: via_provider_host, provider_identity:
<libvirt host host_key_sha256>}` — validated at plan
(`validate_binding_constraint`: bridge NIC, port other than 22, address source
outside the two allowed, reachability other than `via_provider_host`, TOFU or
`console` policy → refused) and checked by the runner exactly as in the mock
(`ApprovalBinding`, 12 tests: 13 single-violation cases; provider identity and
connection path (audit NV-2); domain not created by the approved run, also with
a missing UUID (L-5); CIDR mode; no key generated in this run; continuation
from the runner record of the same store (M-2); sVirt rule (M-9); digest
changes when a constraint changes).

### 10.3 Reachability (`via_provider_host`)

NAT networks are not routed to the controller: the runner reaches the VM
through an SSH `direct-tcpip` channel on the verified libvirt-host session to
exactly the bound `address:22` (PEM §6.5, OD-X4). Preconditions and limits
(audit M-4):

- **No local listener.** The inner SSH session to the guest is connected to
  the channel through an in-process `socketpair(AF_UNIX)` pump (libssh2's
  `Session::set_tcp_stream` needs an fd); Sinter never opens a TCP port on
  the controller (`127.0.0.1` or otherwise) for this, so other processes or
  users on the controller cannot reach the guest through Sinter. This is a
  review item of the independent security review (OD-X4/OD-K7).
- **sshd on the libvirt host must allow forwarding for the Sinter account**
  (`AllowTcpForwarding` yes or local). Allowing it lets anyone holding that
  account's key relay to any destination the libvirt host reaches. Recommended
  configuration (documented, not changed by Sinter):

  ```
  Match User <sinter-account>
      AllowTcpForwarding local
      PermitOpen 10.123.0.10:22 10.123.0.11:22   # the reserved guest addresses, one entry each
      X11Forwarding no
      AllowAgentForwarding no
      PermitTunnel no
      GatewayPorts no
  ```

  `PermitOpen` takes host:port entries, not CIDRs, so the recommended form
  lists the reserved addresses of the owned networks (another reason to
  prefer `reserved` over leases). A host that uses leases needs a wider
  `PermitOpen`; the residual relay right of the account is then documented in
  the profile and shown in the approval. Preflight reads
  the effective policy with `sshd -T -C user=<account>,host=<controller>,addr=<controller ip>`
  when it is readable (root); if not readable, the approval shows "libvirt host
  forwarding policy NOT VERIFIED".
- Only one destination per binding; a channel open to any other address or
  port is refused by Core before the request is sent.
- Without a provider profile there is no code path to open a direct-tcpip
  channel (test required, audit L-8).

Bridge NICs are not bound in the first release, so `direct` reachability is
not used by the libvirt provider.

### 10.4 Locks

- Controller side: ADR 0007 host lock keyed by the libvirt host's
  `host_key_sha256` (one mutating run per libvirt host).
- libvirt-host side: an exclusive lock directory
  `/run/sinter/libvirt.lock.d` created with `mkdir` by the provider
  (`{run_id, store, started_utc, state}` inside); refused when present.
- A run that ends `succeeded` or `failed` with every remote command known to
  have finished removes the lock. A run that ends **Indeterminate** (a remote
  command may still be running, even though remote deadlines make that
  bounded) leaves the lock in state `stale` (audit M-5): the next mutating run
  is refused and shows the lock content; the operator clears it with an
  explicit command that names the stale run id (`sinter provider unlock
  <profile> --run <id>`, high class when issued through approvals). Locks are
  never broken automatically (mock `test_on_host_lock_stale_after_indeterminate`).
- libvirt itself serialises operations per object.

## 11. Timeouts and failure handling

Every mutating template runs under a remote deadline (`timeout
--kill-after`, §5) equal to the value below; the controller-side deadline is
the remote deadline plus the kill margin plus a transport margin. Defaults
(profile may lower; maximum in Core):

| Operation | Default deadline | Kill margin | On timeout |
|---|---|---|---|
| any observe command (`dominfo`, `dumpxml`, `net-*`, `pool-*`, `vol-list`, `capabilities`, `ip -j`, owner records) | 30 s | 5 s | Indeterminate |
| `curl` image fetch | 1800 s, size cap 20 GiB (`prlimit --fsize`) | 10 s | failed; staged file removed by the next run under the lock |
| `sha256sum` of a staged image | 600 s | 10 s | Indeterminate |
| `gpgv` checksum signature | 60 s | 5 s | failed |
| `qemu-img info` | 60 s | 5 s | Indeterminate |
| `qemu-img convert` | 1800 s | 10 s | Indeterminate (lock left stale) |
| `vol-create-as`, `vol-resize`, `vol-delete` | 120 s | 10 s | Indeterminate |
| `vol-upload` (seed) | 60 s | 5 s | Indeterminate |
| `net-define`, `net-start`, `net-autostart`, `net-update`, `net-destroy`, `net-undefine` | 60 s | 5 s | Indeterminate |
| `define --validate`, `undefine --nvram`, `metadata` | 60 s | 5 s | Indeterminate |
| `start`, `resume` | 60 s | 5 s | Indeterminate |
| graceful shutdown wait (poll `domstate` every 5 s) | 120 s | — | Indeterminate, or `destroy` with `force_stop` |
| `destroy` | 30 s | 5 s | Indeterminate |
| address wait (poll `net-dhcp-leases` every 2 s, backoff to 10 s, audit L-10) | 300 s | — | Indeterminate (VM kept) |
| SSH wait + binding (connect attempts every 5 s) | 300 s | — | Indeterminate / refused |
| `cloud-init status --wait` | 900 s | 10 s | Indeterminate |

Emulated or nested environments may need longer deadlines; acceptance records
such results INCONCLUSIVE rather than relaxing product deadlines
(AGENTS local-first policy).

## 12. Dependencies

- Default build: no libvirt code and no new crate. Note (audit L-8): the
  Core parts of the execution model (graph, values, `HostBinding`,
  direct-tcpip) are in the default build; without a provider profile they are
  unreachable, which a test must fix in place. Optional dependencies of the
  `libvirt` feature are still recorded in the single `Cargo.lock`, so their
  advisories also appear in the default build's advisory checks; there are
  not two lockfile states.
- `libvirt` feature: one XML pull parser crate (e.g. `quick-xml`,
  `default-features = false`, exact pin), no C library, no async runtime, no
  HTTP client on the controller (images are fetched on the libvirt host).
- libvirt host: libvirt ≥ 8.0 (EL9 ships 10.x, Ubuntu 24.04 10.0 — to be
  verified per target), QEMU/KVM, OVMF/AAVMF firmware, `qemu-img`, `curl`,
  `sha256sum`, `gpgv` (when signatures are required), `ip` (iproute2),
  `timeout` and `prlimit` (coreutils/util-linux), an SELinux or AppArmor
  security driver for `generated` host keys without rotation (§6.6), sshd
  with local forwarding allowed for the Sinter account (§10.3). No
  `genisoimage`, no Python, no agent.

## 13. Performance (estimates, not measured)

- Each `virsh` invocation costs a process start on the libvirt host (≈ tens
  of ms) plus one SSH exec round trip; observation is batched into one SSH
  exec per libvirt host, so a plan for N domains costs one round trip plus
  O(N) local process starts on the libvirt host. The full pool/domain scan of
  §8 runs only when an image or volume delete is planned.
- Dominant costs of a new VM are outside Sinter: image download (minutes, once
  per image), first boot and cloud-init (tens of seconds; the Hyper-V
  acceptance driver of Sinter saw 15–50 s from start to SSH on native
  hardware), and the host stage itself.
- The libvirt C API (option A) would save milliseconds per call, which does
  not change these totals; option E (RPC over SSH) is the escape hatch if a
  real measurement shows observation of large fleets is too slow.
- Nested KVM performance is not product performance and must be labelled as
  such in any measurement.

## 14. Tests

### 14.1 Mock tests (done, outside the product)

`Codex/tmp/v1180-kvm/mock/` (copied to the evidence directory), Python 3.9
stdlib only. Revision r4 (2026-12-03): **85 tests, all passed** on the
development Mac (r4 adds `test_exclusive_network_rechecked_before_connect`,
N-3). Revisions r3 (84 tests), r2 (79 tests) and r1 (48 tests) are kept
unchanged as `mock-r3/`, `mock-r2/` and `mock-r1/` in the evidence directory. The r3 tests run
against the r2 code fail in 10 tests (7 failures, 3 errors), which shows that
they detect the R-1/R-2/R-L defects (`r3-tests-against-r2-code.log`). The
table counts r4 tests; "r3:"/"r4:" mark later additions.

| Group | r2 tests | What it shows (r2 additions in bold) |
|---|---|---|
| `DomainXmlGeneration` | 8 | closed schema, name/volume/MAC validation, limits, allow-listed pools/networks/bridges, markup stays text, deterministic output, no host path in XML |
| `DomainXmlVerifier` (strict) | 13 | hostile XML refused (`qemu:commandline`, `hostdev`, `filesystem`, `emulator`, kernel, file disk, direct NIC, seclabel, VNC listener, DTD/entities, unknown attributes/values, missing owner); **text of every element (name, vCPU, memory, owner, os type), tail text, PI, comment, CDATA, XML declaration, duplicate MAC; a read-back fixture is refused (why the split is needed); seed volume 0600** |
| `ReadbackClassifier` | 7 | **three hand-written dumpxml fixtures classify `ok` with the right projection; managed drift (vCPU, memory, currentMemory, owner, MAC, volume); 19 dangerous additions (r3: disk in a pool, NIC on a network or bridge outside the allow-lists); dynamic seclabel benign; 12 unclassified cases incl. comment, PI, watchdog, guest-agent channel, tail/invalid text, unknown machine/input/address, r3: markup outside the root (3) and duplicated name/vcpu/owner (3); precedence; wrong arch** |
| `NetworkXml` | 2 | NAT network with reservations; overlap, public, too large/small, IPv6, gateway/outside/dynamic-range/duplicate reservations refused |
| `DomainStateMachine` | 14 | create/no-op, collision, other scope, import, restart permission, force stop class, crashed/unknown Indeterminate, resume; **absent = graceful first, power-off only with `force_stop`, graceful timeout Indeterminate (M-7); NVRAM collision (L-1; r3: any leftover file, R-L4); read-back status gates mutation (H-1); MAC unique on the host (L-4); r3: disk/NIC drift redefined before start, running domain not restarted without `allow_restart` (R-2)** |
| `VolumeRules` | 7 | unowned untouched, delete rules, grow only, no rebase; **record bound to identity: each identity field detected (M-1); image delete scans all pools and domains, unreadable → Indeterminate (M-1); r3: own resize is not a collision, missing btime is weak (never equal) and every delete needs `reconfirm_identity`, btime presence mismatch is a collision (R-1)** |
| `LocksAndRemoteDeadlines` | 3 | controller lock; **on-host lock left stale after Indeterminate, cleared only by naming the run (M-5); remote deadline wrapper and its argument rules (M-5)** |
| `StoreScopes` | 3 | **store provider/scope allow-list; `--continue-from` only within the requesting store (M-6); r3: the same profile/scope in two stores refused unless the Owner allows that pair (R-L3)** |
| `ValuePassing` | 6 | Unknown cannot be used, deferred host stage, reservation + pinned key make the target known, existing VM, topological order and cycles, fail-fast without rollback |
| `ApprovalBinding` | 12 | 13 single-violation cases; r4: **exclusive network re-checked from a fresh read inside the binding check (N-3)**; r3: **rotation-limit notice and exclusive binding network on hosts without sVirt (R-L1)**; **provider identity and path (NV-2); missing UUID / not created by the approved run (L-5); bridge NIC, port, address source, reachability, TOFU/console refused at plan (M-3); continuation from the runner record (M-2); sVirt rule (M-9)**; CIDR mode; digest coverage |
| `CloudInit` | 4 | structure, redaction, 10 refusal cases; **explicit `sudo` and `pinned` (L-7); keyless replacement seed with the same instance-id (M-2)** |
| `PathRules` | 6 | fd walk refuses `..`, symlinks, absolute paths, empty/`.` components; **writable root, intermediate directory or file; owner not the trusted uid; copy from the verified fd to private staging survives a swap of the original; staging must be 0700 and size-limited (M-8)** |

Limits: the mock is not the product; libvirt's RNG schema was not applied to
the generated XML (no libvirt locally); XML was checked well-formed with
`xmllint` only; the read-back fixtures are hand-written (§9.3, NOT VERIFIED);
the owner-uid check is exercised with the test user as the trusted uid plus
a negative case with uid 0 (no root on the development Mac).

### 14.2 Product tests (when implemented)

- Unit/property tests porting every mock case; fuzzing of the strict
  verifier, the read-back classifier, the seed ISO writer and every output
  parser.
- Fake libvirt host: Sinter's fake executor with **recorded** `virsh`/`qemu-img`
  outputs per libvirt version (8.0, 9.x, 10.x; x86_64 and aarch64),
  including `dumpxml --inactive` of domains defined by Sinter (classifier
  fixtures), error and partial outputs.
- Negative tests from the audit: provider identity and reachability in every
  binding (NV-2); no direct-tcpip without a provider profile (L-8); no local
  TCP listener while a direct-tcpip channel is open (M-4); cross-store run id
  refused (M-6).
- Boundary tests: no template accepts a free string; MCP cannot supply URIs,
  XML, paths, addresses or keys; validators/handlers never run in plan/MCP.

## 15. Real-host verification: conditions (NOT VERIFIED today)

A real-host run needs **one** of:

| Option | Architecture | What the Owner must approve | Notes |
|---|---|---|---|
| R1 | x86_64, nested KVM in a Hyper-V generation 2 VM on the shared Windows host | `Set-VMProcessor -ExposeVirtualizationExtensions $true` on **Sinter's own** VM while it is off, more vCPU/RAM within the host's per-project limits; nothing else on the host changes | before deciding, read-only checks still missing (NV-3): `DynamicMemoryEnabled` (nested virtualization needs static memory), VM configuration version; nested: functional results only; libvirt NAT inside the L1 guest needs no MAC spoofing on the host switch |
| R2 | aarch64, nested KVM in a new Lima `vz` VM with `nestedVirtualization: true` on the M3 development Mac | creating the VM (disk on the external SSD) | M1 Mac mini cannot do this (framework reports unsupported); per-VM `lima.yaml` of existing VMs not checked (NV-3) |
| R3 | bare-metal Linux host | hardware | the only option for native performance numbers |
| R4 | GCE nested virtualization | paid resources | last resort under the cloud-cost rules |

Required checks (each recorded with architecture and "nested" label):

1. `/dev/kvm` present, `virt-host-validate qemu` passes; libvirt version and security driver recorded.
2. Image fetch + size cap + sha256 + signature (real mirror), qcow2 checks, publication read-only; `source.path` import through the staged copy.
3. Network create (owned NAT), overlap refusal against real host routes.
4. Volume overlay create, grow, delete refusal while attached; owner record identity fields; delete refused after the volume was re-created by hand with the same name; **`fs_id`, `ino` and `btime` unchanged after a host reboot and a pool remount** (N-2); `STATX_BTIME` availability recorded.
5. Domain define/start/shutdown/destroy-with-flag; `define --validate`; **record `dumpxml --inactive` outputs and run the classifier on them (fixtures for the product)**; out-of-band `hostdev`/`watchdog` additions classified dangerous/unclassified.
6. Seed with generated host key; binding via direct-tcpip (no local listener observed with `lsof`/`ss`); refusal when the presented key differs (tampered seed), when the MAC differs, when the lease is outside the CIDR; sshd forwarding policy read by preflight.
7. **Host key unchanged after the seed is replaced and after a guest reboot** (M-2); `rotate_on_first_contact` on a host without sVirt.
8. Host stage (staged mode) with an existing OS recipe; second run zero changes; audit zero drift; out-of-band change detected in each section.
9. Collision with an unowned domain/volume/NVRAM of the same name; import with `import_uuid`.
10. Partial failure: kill the run during boot → Indeterminate, VM kept, on-host lock stale, operator clears it, `--continue-from` run binds with the recorded fingerprint and converges.
11. Remote deadlines: a deliberately slow `qemu-img convert`/`curl` is ended on the libvirt host by `timeout` after the SSH session is cut.
12. Concurrent runs on one libvirt host → second refused by the lock.
13. Rocky 9/10 and Ubuntu 24.04 libvirt hosts at least (EL9 and Ubuntu 22.04's libvirt 8.0 for the low end).

## 16. Implementation phases and estimates (person-days, implementation + tests)

| Phase | Content | Audit items that must be in the design before the phase starts | Estimate |
|---|---|---|---|
| K0 | Core prerequisites from PEM E1/E2 (shared with AWS): graph, values, bindings, direct-tcpip, staged mode | M-3, M-4, M-6, NV-2 (E2) | counted in PEM |
| K1 | provider crate skeleton, profile, command templates with remote deadlines, batched observation and parsers, fake libvirt host | M-5 | 7–9 |
| K2 | `libvirt.image` (fetch, verify, staged import, convert), `libvirt.volume`, identity-bound owner records, full backing scan | M-1, M-8 | 6–8 |
| K3 | `libvirt.network` (NAT, reservations, overlap checks) | — | 3–4 |
| K4 | `libvirt.domain` (strict verifier, read-back classifier with recorded fixtures, lifecycle, drift, import), seed ISO writer, cloud-init block, seed lifetime, sVirt rule | H-1, M-2, M-7, M-9 | 11–14 |
| K5 | binding integration, audit composition, docs, acceptance kit | — | 5–7 |
| K6 | real-host acceptance on one nested environment (per architecture) | — | separate (environment approval) |

## 17. Owner decisions

| ID | Question | Recommendation |
|---|---|---|
| OD-K1 | Access method C (SSH to the libvirt host + fixed `virsh`/`qemu-img` templates, Core-generated XML) | adopt (ADR 0010) |
| OD-K2 | Cargo feature `libvirt`, default off; separate artefact like `aws` | adopt |
| OD-K3 | First-release resource set: `libvirt.pool` (reference), `libvirt.image`, `libvirt.volume`, `libvirt.network` (NAT), `libvirt.domain` with the `cloud_init` block | adopt |
| OD-K4 | Approval mode `staged` only in the first release (PEM OD-X2/X3) | adopt |
| OD-K5 | On-host owner records for volumes/images/networks, bound to the object identity (target-side state exception) | adopt |
| OD-K6 | Signature verification mandatory for URL images (`require_signature = true` default); image source host allow-list | adopt |
| OD-K7 | `via_provider_host` direct-tcpip primitive (PEM OD-X4), in-process socketpair, no local listener; documented sshd `PermitOpen` configuration | adopt, with independent review |
| OD-K8 | Release order (ADR 0010 §5): v1.18.0 unchanged (plugin platform) + this design; v1.19.0 Core model + AWS (emulator) + libvirt provider as experimental | adopt |
| OD-K9 | Real-host environment: R1 (Hyper-V nested on Sinter's own VM) for x86_64, R2 (new nested Lima VM on the M3 Mac) for aarch64 | decide after the NV-3 read-only checks; nothing done until approved |
| OD-K10 | Network scope: owned NAT + allow-listed existing bridges; no host bridge or firewall management; bridge NICs never bound in the first release | adopt |
| OD-K11 | Seed ISO written by Core (Rust) instead of requiring `genisoimage`/`xorriso` on the host | adopt |
| OD-K12 | Hosts without sVirt: `generated` only with `rotate_on_first_contact` (else refused) | adopt |
| OD-K13 | Root through sudo mandatory on the libvirt host in the first release | adopt |
| OD-K14 | `seed_retention_max` default 24 h; after it, audit finding and further changes to that domain refused | adopt |
| OD-K15 | Hosts whose pool filesystem gives no birth time: volumes/images get a weak identity; every delete needs `reconfirm_identity: true` (high) | adopt |
| OD-K16 | Hosts without sVirt: bindings only on owned networks that carry domains of the same scope only | adopt |

## 18. Revision r2 (2026-12-03): changes after the independent audit

| Audit item | Change | Where |
|---|---|---|
| H-1 | strict generation verifier (text of every element, tail text, PI, comment, CDATA, declaration, duplicate MAC) separated from a read-back classifier (managed projection, version-scoped benign defaults, dangerous, unclassified; precedence; use in plan); fixtures hand-written, real shape NOT VERIFIED; product fixtures recorded from real libvirt 8.0/9.x/10.x | §6.5, §9.3, §14, §15 item 5; ADR 0010 §3.3; mock `xmlgen.verify_domain_xml`, `readback.classify`, `fixtures/` |
| M-1 | owner records bound to immutable identity (`vol_key`, dev/ino/btime, format, capacity, header hash; networks by UUID); mismatch = collision; image delete scans every pool and every domain's backing chain, unreadable = Indeterminate | §6.1, §8; ADR 0010 §3.4; mock `owned`, `plan_image_delete` |
| M-2 | generated key's fingerprint in the runner-owned run record (continuation in the same store); staged ISO deleted right after upload, key zeroized; seed replaced by a keyless seed with the same instance-id; retention limit and audit finding; reboot check | §6.6, §7.2, §9.4, §9.6, §15 item 7; PEM §6.3, §8.3; mock `record_generated_key`, `render_keyless_user_data` |
| M-3 | bindings only on owned NAT networks; bridge NICs never bound; `network-config` removed from the first release; port 22 fixed; future `declared-static` | §6.4, §6.6, §9.7, §10.1–§10.3; PEM §6.2–§6.3; mock `validate_binding_constraint` |
| M-4 | in-process socketpair pump, no local TCP listener; sshd `AllowTcpForwarding`/`PermitOpen` recommendation; preflight reads `sshd -T` or shows NOT VERIFIED | §10.3, §9.8, §12; PEM §6.5; ADR 0010 §3.6 |
| M-5 | remote deadlines (`timeout --kill-after`, `prlimit`) on every template; full timeout table; on-host lock left stale after Indeterminate, explicit operator clear | §5, §10.4, §11; PEM §8.1–§8.2; ADR 0010 §3.7; mock `wrap_remote`, `OnHostLock` |
| M-6 | store policy lists allowed provider profiles and scopes; claim re-check; `--continue-from` only within the store | §8, §9.9; PEM §5.4, §7.2; ADR 0010 §3.9; mock `check_store_scope`, `resolve_continue_from` |
| M-7 | `state: absent` stops gracefully first; power-off only with `force_stop`; mock corrected | §6.5, §9.1; ADR 0010 §3.7; mock `plan_domain`, `execute_stop` |
| M-8 | fd walk checks uid 0 and mode on every component; verified fd copied to private staging, later steps use only the copy | §6.2, §9.2; mock `paths.safe_open_under`, `copy_fd_to_staging` |
| M-9 | seed volume 0600 root; `secmodel` preflight; without sVirt `generated` needs `rotate_on_first_contact`; approval notice | §6.6, §9.4, §12; PEM §6.3; mock `host_key_policy_decision`, `build_seed_volume_xml` |
| L-1 | `undefine --nvram`; leftover NVRAM without record = collision | §5, §6.5 |
| L-2 | `curl -q`, `--max-redirs`, source host allow-list, `prlimit --fsize` | §6.2 |
| L-3 | `prlimit` and remote deadline for `qemu-img` | §5, §6.2 |
| L-4 | MAC unique host-wide; reservation is not anti-spoofing, host key is the final check | §6.5, §10.1; PEM §6.3 |
| L-5 | binding requires an explicit creation record; `None` UUID refused | §10.2; mock |
| L-6 | root via sudo mandatory in the first release | §5, §9.8 |
| L-7 | explicit `sudo` field; `pinned` covered by the mock | §6.5, §6.6; mock |
| L-8 | single `Cargo.lock`; Core parts in the default build; test that direct-tcpip is unreachable without a provider profile | §10.3, §12 |
| L-9 | PEM aligned with ADR 0009; changes to ADR 0006 §3.6 recorded | PEM §15 |
| L-10, L-11 | poll intervals/backoff; seed retention | §11, §6.6 |
| NV-2 | provider identity and reachability in the binding checks and tests | §10.2, §14.2; mock |
| NV-3 | survey limits stated; missing read-only checks listed before R1/R2 | §3, §15 |
| NV-4 | AWS design and ADR 0009 now present; PEM aligned with them | PEM |

## 19. Revision r3 (2026-12-03): changes after the re-check

| Re-check item | Change | Where |
|---|---|---|
| R-1 (MEDIUM, regression of M-1) | identity compared only on fields that never change (`pool_uuid`, `name`, `vol_key`, `dev`, `ino`, `btime`, `format`; networks `uuid`); capacity and header hash informational, updated in the same step as Sinter's own resize; preflight checks `STATX_BTIME`; missing btime = weak identity, never equal; every delete then needs `reconfirm_identity: true` (high); btime present on one side only = collision | §6.3, §8, §17 OD-K15; PEM §5.2 item 7; ADR 0010 §3.4; mock `owned`, `_delete_identity_gate`, `plan_volume`, `plan_image_delete` |
| R-2 (MEDIUM) | read-back disks in a pool, NICs on a network or bridge outside the profile's allow-lists are `dangerous` (start refused); disk/NIC drift is fixed by `redefine` before any start; running domains with device drift are restarted only with `allow_restart` | §6.5, §9.3; ADR 0010 §3.3; mock `readback._project_devices`, `plan_domain` |
| R-L1 | approval notice states the limit of rotation (key stolen before first contact + impersonation); on hosts without sVirt the binding network may carry only domains of the same scope | §6.6, §17 OD-K16; PEM §6.3; mock `host_key_policy_decision`, `check_binding_network_exclusive` |
| R-L2 | comments/PIs outside the root element and duplicated singleton elements → `unclassified` | §9.3; mock `readback._outside_root_markup`, `SINGLETONS` |
| R-L3 | the same `profile/scope` in two stores is refused unless the Owner allows that exact pair | PEM §5.4, OD-X7; mock `check_store_overlap` |
| R-L4 | any NVRAM file named like an absent domain is a collision (no NVRAM owner records) | §6.5; mock `plan_domain(nvram_exists=…)` |
| R-L5 | AWS provider identity fields aligned with aws-config-management §10.1, marked as pending the resolution of AWS audit item H-2 (resolved in r4, §20) | PEM §7.1 |

## 20. Revision r4 (2026-12-03): AWS H-2 and re-check 2

Re-check 2 (`RECHECK2-KVM-EXECMODEL`) judged this design GO and listed three
LOW items; the AWS task resolved its H-2.

| Item | Change | Where |
|---|---|---|
| N-1 | ADR 0010 §3.4 now separates recorded fields from compared fields | ADR 0010 §3.4 |
| N-2 | `st_dev` replaced by the pool filesystem's UUID (`fs_id`, `st_dev` only as fallback); reboot/remount stability is a real-host check, NOT VERIFIED | §8, §15 item 4 |
| N-3 | exclusive binding network (hosts without sVirt) checked at plan time and again immediately before the connection from a fresh read; missing data refuses | §6.6; PEM §6.3; mock `check_binding` → `check_binding_network_exclusive`, `plan_binding_network_check` |
| AWS H-2 | provider execution model §7.1/§6.2/§8.1 follow aws-config-management §10.1–§10.2 (fixed account per emulator kind, verified account and emulator version in the identity, endpoint-digest lock) | PEM §16.2 |
