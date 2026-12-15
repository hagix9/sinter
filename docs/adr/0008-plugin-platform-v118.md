# ADR 0008: Resource Plugin platform for v1.18.0 — data-only plugins over Core capabilities

- Status: **Proposed — design only (v1.18.0 development line, 2026-12-02);
  revision R1 2026-12-03** after the independent audit
  (`AUDIT-PLUGIN-PLATFORM.md`, CONDITIONAL GO): §3.8 corrected, §3.9–§3.12
  added for conditions C-1…C-4.
  Implementation status (2026-12-04): P0, P1 and P2 are implemented on
  development branches and not released (`plugin-platform.md` §15).
  Implementation status (2026-12-06): P0 to P4 are implemented in v1.18.0:
  plugin file format 2 for first-party plugins, the managed publication
  pipeline, `nginx` 0.1.0 and `apache` 0.2.0 (DESIGN §38.17–§38.20). Not
  implemented and not part of v1.18.0 (Owner instruction 2026-12-06 #4 §2):
  the Samba (P5), MariaDB (P6) and Squid (P7b) plugins, `config.directive`
  (P7a) and Caddy; their designs are kept. D2 (separate distribution) and D3
  (third-party plugins) remain later phases.
  Implementation needs the Owner's decisions in
  `docs/design/v1.18.0/plugin-platform.md` §13 and an independent audit of
  this record, the design and the threat model
  (`docs/design/v1.18.0/plugin-threat-model.md`).
- Date: 2026-12-02
- Supersedes: nothing. Refines `docs/design/v1.17.0/resource-plugin-foundation.md`
  (Owner decision A-03, audit R2 H-1), which stays in force where this record
  does not say otherwise.
- Related: DESIGN §36, §38, §44, §50, §66; ADR 0003 (tunnel threat model),
  ADR 0004 (Skills), ADR 0005 (approved execution), ADR 0006 (providers),
  ADR 0007 (multi-tunnel profiles); register §2 (FR-015, FR-019, FR-028,
  FR-051), §15.

## 1. Question

How should Sinter v1.18.0 let first-party plugins manage Samba, Apache HTTP
Server, Nginx, MariaDB and Squid, and how should plugins be distributed and
executed, without creating a general execution path (shell, SQL, files)
and without weakening the plugin trust contract (§38), the approval model
(ADR 0005) or the MCP boundary (§38.12, §41)?

## 2. Options compared

Scores: ++ strong, + good, 0 neutral, − weak, −− unacceptable. "Safety"
means: can a plugin cause an effect that the Core-defined, typed operations
and the Owner's trust entry did not allow?

| # | Option | Safety | Compatibility | Ease of distribution | Performance | Maintenance | Verdict |
|---|---|---|---|---|---|---|---|
| D1 | First-party plugin **embedded** in the Sinter binary (data, digest-pinned in the compiled-in registry; today's model, §38.15) | ++ (bytes fixed per release, reviewed, registry digest) | ++ (plugin and Core move together; no version skew) | + (nothing to fetch; `sinter plugin install` writes the embedded bytes) | ++ | + (a product change needs a Sinter release) | **Adopt** (primary) |
| D2 | First-party plugin **distributed separately** (same data format, published outside the binary) | 0 without signatures (a digest in the binary cannot cover bytes released later); + with a release-signing key | − (needs `requires_core` negotiation and a skew matrix) | ++ | ++ | − (second release train, key management) | **Defer**; needs FR-019 (signature design) |
| D3 | **Third-party** data plugin (external developer, Owner-attested trust entry) restricted to first-party program profiles and to *narrowing* first-party directive schemas (A-03, R2 H-1) | + (cannot add programs, directives, slot types or channels) | + | + | ++ | 0 (review of attestation UX) | **Adopt as a later phase** (Owner decision OD-P3); never through MCP/tunnel |
| D3x | Third-party **program profile** (Owner-attested new program, A-03 §2.1 "Who can add profiles") | − (Sinter cannot know what a new program's options do; attestation only) | + | + | ++ | − | **Refused in v1.18.0** (stricter than A-03; Owner decision OD-P3) |
| D4 | **Declarative definitions** (the plugin is TOML data composed of Core capabilities) | ++ (the safety argument is in Core code + allow-lists) | + (format versioned; `format = 1` keeps working) | + | ++ | + (product logic stays data; Core grows by generic capabilities only) | **Adopt** — this is the mechanism for D1 and D3 |
| D5 | **External-process plugin** (plugin ships an executable speaking a protocol; register FR-015) | −− on the controller (same uid reaches SSH keys, agent, approvals; would need OS sandboxing per controller OS) | 0 | + | 0 | −− | **Reject** for v1.18.0 (unchanged FR-015 NO-GO) |
| D5' | External **programs** run on the target only through registered program profiles (validators, handlers, observers: `nginx -t`, `testparm`, `systemctl reload`) | + (fixed templates, typed slots, Core-generated paths; §2.1 of the v1.17.0 design) | + | n/a | + | + | **Adopt** — this is not a plugin execution model but the existing catalog channel, extended |
| D6 | **WASM** module for pure computation (parsers, comparisons; register FR-028) | 0 (no host safety gain: effects still go through Core capabilities; adds a runtime and supply chain) | 0 | + | 0 | − (wasmtime-class dependency, fuel/memory limits) | **Defer** (future, pure functions only, no host I/O imports) |
| D7 | Rust **dylib** / `cdylib` loaded at run time | −− (arbitrary code in-process) | −− (no stable Rust ABI) | 0 | ++ | −− | **Rejected** (Owner instruction) |
| D8 | Rust crate compiled into Core per product (register FR-016) | ++ | ++ | − | ++ | −− (product logic accumulates in Core, DESIGN §66.1) | **Rejected** as an extension model; allowed only for generic capabilities |

## 3. Decision

1. **Plugins stay data.** A plugin (format 1 or the new format 2) is TOML
   that Core verifies and executes through Core-implemented, typed
   capabilities. No plugin supplies code, scripts, programs, argv, SQL text,
   environment, working directory, standard input or file paths outside
   declared, Core-checked roots. Arbitrary code execution by a plugin is not
   possible in v1.18.0, for first- or third-party plugins.
2. **Core grows by generic capabilities, written once in Rust with their own
   tests**: a renderer/editor per configuration dialect family
   (`config.block` for Nginx/Apache, `config.ini` for Samba/MariaDB,
   `config.directive` for Squid-style line files), the managed-publication
   pipeline (stage in the destination directory → validate a staged tree →
   publish atomically → handler → effect probe), a typed SQL channel
   (MySQL/MariaDB dialect), OS profiles, semantic slot types, and a
   reload-effect probe. Product knowledge (paths, units, directive schemas,
   exec-capable directive lists, validator templates) is **first-party
   registry data**, embedded and digest-pinned.
3. **Distribution in v1.18.0: embedded first-party only (D1).** The release
   registry lists every first-party catalog, program-profile file, directive
   schema and plugin by SHA-256; `sinter plugin install` keeps writing only
   embedded bytes. Separately distributed first-party plugins (D2) wait for
   a signature design (FR-019).
4. **Third-party plugins (D3)** are a later phase (Owner decision): data
   only, referencing first-party program profiles and narrowing first-party
   directive schemas; Owner-attested in the trust file; CLI only; refused by
   MCP and the tunnel. **Third-party program profiles (D3x) are refused in
   v1.18.0.** (v1.19.0: ADR 0011 §9, Owner decision of 2026-12-16,
   admits signed third-party format-1 plugins with their own catalogs
   through a separate trust store; they cannot reference first-party
   catalogs or program profiles, and format 2 stays first-party only.)
5. **No external-process plugins (D5), no dylib (D7); WASM (D6) deferred.**
6. **Unknown is refused (fail closed)** at every layer: unknown format,
   key, capability, slot type, directive, dialect without a first-party
   exec-class list, OS profile, program profile, unit, include target
   outside declared roots, or plugin not pinned → refused before contact
   (exit 2) or before any mutation of that resource.
7. **Existing boundaries are unchanged**: §38 trust, digests and registry;
   C1 partial mutate permission; the mutation permit; ADR 0005 refusals
   (plugin types and `plugin` handlers stay refused through the tunnel and
   MCP in v1.18.0; ADR 0005 §11 M-8); §36 prohibitions (no automatic restore
   of §4.12 backups — see §4 below).
8. **Reload is verified, not assumed.** A plugin handler that reloads a
   service succeeds only when a product-specific effect probe shows the new
   configuration took effect. The Nginx PoC (design §6.6 T6) measured that
   `systemctl reload nginx` exits 0 and the unit stays `active` while the
   new configuration was **not** loaded: the daemon was refused the bind
   (EACCES) because of the SELinux label of the port; a port already in use
   was not measured. DESIGN §18's reload verification ("command reports
   success and service still active") is therefore insufficient for these
   products. The same limit applies to the built-in `service` handler; its
   treatment in v1.18.0 is Owner decision OD-P12.
9. **F-1 is fixed first (P0, condition C-1).** The free `file`/`template`
   `validate` block is command-equivalent; the independent audit reproduced
   that the tunnel accepts it, classifies it `low` and the runner executes
   it. Before the plugin pipeline is built, the operate policy refuses
   `validate` through the tunnel (presence of the key), `class_of` makes it
   `high`, and regression tests R1–R7 pin this (design §13.1). Plugins
   never use the free `validate` block.
10. **Target-side operations stay within DESIGN §20 (condition C-2).**
    Staging, publication and restore use the existing fixed script
    `fsstage.sh` (§23.5) unchanged; pre-images stay in controller memory
    (nothing on the target); effect probes are Core-fixed read-only argv
    commands; the staged validation tree is built by one new fixed,
    digest-pinned script `fsvtree.sh` (`make`, `put`, `discard`), which is
    an amendment of the §20 limited exception and needs Owner decision
    OD-P11 (design §6.7).
11. **Plugin provenance survives expansion (condition C-3).** Every
    built-in resource a plugin resource expands into carries a Core-set
    origin record; MCP, the operate policy (request, approver, runner
    claim), `class_of` (high) and the approval digest decide on it, before
    and after expansion (design §6.1.1).
12. **No leftover is read by the product (condition C-4).** Sinter's
    staging and tree directories have fixed hidden names and are placed
    only where no include of the live or candidate configuration can match
    them (Apache directory-form includes refuse the placement); leftovers
    after abnormal termination are reported and block later applies on
    that root until removed (design §6.8).
13. **Validators are their own class** (`validator`, audit D-1): attested
    like observe operations, run only in apply under the mutation permit
    against a staged tree, never in plan, audit or MCP.

## 4. Consequences

- A sixth product is a data change (registry + plugin + fixtures) when the
  dialect family already exists; a new dialect family is a Core change with
  its own review. Squid is the extensibility test: its plugin commit must
  touch nothing under `src/` (`config.directive` is built and fixture-tested
  in the foundation phase before Squid).
- Restoring the previous configuration after a failed reload is a new
  behaviour that DESIGN §36 currently forbids for §4.12 backups. The design
  proposes a narrow, in-resource pre-image restore (same run, same
  resource, exact bytes Sinter itself replaced, result always `failed`,
  bound into the approval as `restore_on_reload_failure`) as Owner
  decision OD-P4; until decided, Sinter reports the failure with the
  backup location and restores nothing.
- DESIGN §20 gains a third fixed script if OD-P11 is approved; without it,
  include-based products cannot be validated before publication and their
  plugins are not registered.
- The MariaDB SQL channel carries a MEDIUM item to its own audit (P6):
  client-command injection through the command-line client and password
  capture by server-side logs (design §7.5, threat model TP-34, TP-35).
- The approval digest gains a plugin component (design §8.4) so that a
  later Owner decision can allow plugin applies through the runner without
  changing the approval schema again; v1.18.0 does not enable it.
- The KVM and AWS designs share the typed schema/diff, outcome model,
  output-value references and approval-component interface listed in
  design §9; providers keep ADR 0006's `Provider` trait and are not plugins.

## 5. Verification required before this ADR is called implemented

- Negative tests for every rule of the threat model (exec-class directives,
  includes outside roots, wrapper-sourced files, `#!` validators, validators
  in plan/audit/MCP, units outside the list, path traversal, symlink and
  TOCTOU in editors, secrets in argv/logs, unknown OS profile, expanded
  resources at every boundary, leftovers and include placement, label
  check, probe criteria).
- The F-1 regression tests R1–R7 (design §13.1) and the `fsvtree.sh`
  script tests (digest pin, §20 argument list, `sh`/`dash`/`bash`).
- Fuzzed round-trip for each editor (unmanaged bytes preserved).
- Fixture suite per first-party plugin (`sinter plugin test`).
- Real-host measurement per OS label of every validator, handler and effect
  probe before registry entry (as §38.4 requires for catalogs today).
- Independent security audit of the platform phase and of the SQL channel.
