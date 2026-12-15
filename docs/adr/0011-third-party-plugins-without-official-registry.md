# ADR 0011: Third-party Resource Plugins without the official registry

- Status: **Accepted** for the decisions recorded in §9 (Owner instruction
  R5, 2026-12-16, `next-impl-r5/approval/OWNER-INSTRUCTION-R5.md` §3, with
  `next-impl-r4/G/G-DECISION-TABLE-R4.md` as the decision table). Being
  implemented in v1.19.0 in stages S0–S8 (`G-IMPL-PLAN-R4`). Until the
  loader stage (S4) lands, the trust logic of the loader, `install`,
  `remove`, `list`, `verify`, MCP and the tunnel is unchanged, and the
  pinning tests (`src/plugin/third_party_tests.rs`, `tests/plugin_cli.rs`
  PIN-1…PIN-7) still hold. G-1 is a release BLOCKER for v1.19.0 until its
  independent security audit and real-host acceptance are complete (OD-G10,
  OQ-8). Where §1–§8 below (the proposal of 2026-12-15) differ from §9,
  §9 is the decision.
- Date: 2026-12-15 (proposed); 2026-12-16 (accepted, §9)
- Supersedes: nothing. Narrows ADR 0008 §3.4 ("third-party plugins
  reference first-party program profiles only") and DESIGN §38.4
  ("third-party catalogs are not supported") as §9 states, once the loader
  stage is implemented. Everything else in ADR 0008,
  DESIGN §38 and ADR 0005 stays in force.
- Related: DESIGN §38.3–§38.16; ADR 0005 (SSH signatures, `allowed_signers`);
  ADR 0008 (plugin platform); `docs/design/v1.18.0/plugin-threat-model.md`
  (TP-01…TP-52); `docs/design/v1.17.0/resource-plugin-foundation.md` §2.1
  (A-03); register FR-019 (signatures) and FR-051 (third-party catalogs).
- Companion design: `docs/design/v1.19.0/third-party-plugins.md` (findings
  with file:line evidence, UX/CLI, formats, phases). Developer guide draft:
  `docs/design/v1.19.0/third-party-plugin-guide.ja.md` / `.en.md`. Sample:
  `docs/design/v1.19.0/third-party-plugin-sample/` (data only).

## 要約（日本語）

v1.19.0 の必須要件 G-1 は「第三者が Sinter 本体の変更・新リリース・公式開発者の
個別承認・公式レジストリ登録なしに、自作プラグインを開発・配布・導入できる」こと
である。現行実装はこれを満たさない。catalog（実行するプログラムと argv を定める
ファイル）はリリースに焼き込まれた first-party registry に完全一致する SHA-256 が
なければ、Owner が `trust.toml` で pin しても拒否される（`src/plugin/verify.rs:1224-1231`）。
format 2 plugin も同様（`src/plugin/v2.rs:851-860`）。`sinter plugin install` は
埋め込み済み first-party の `ID@VERSION` しか受け付けない。現在可能なのは、
既存 first-party catalog の操作だけを使う format 1 plugin を手で置き、手で digest を
計算して `trust.toml` に書く狭い経路のみで、新しい製品（新しいプログラム）は扱えない。

推奨案は **B: ローカル信頼アンカー（発行者の SSH 署名鍵）+ 署名付きパッケージ
manifest + plugin ごとの digest pin + オフライン導入優先**。中央サーバ・アカウント・
公式 registry は不要で、信頼の根は利用者（Owner）の端末上の登録だけである。
既存の Core 検証規則（データのみ、固定 program/argv、型付き slot、closed exit map、
observe/mutate 分離、明示的 mutate 許可、MCP/Tunnel 拒否）はそのまま第三者にも
適用し、署名は「誰が作ったか」の証明であって安全性の保証ではないと明記する。
§7 の Owner 決定（OD-G1〜OD-G10）は 2026-12-16 の Owner 指示 R5 で決まり、
§9 に記録した（第三者 catalog を許可、SSHSIG、無署名は専用 root の開発用ストアのみ、
`.tar.gz`、初版はローカル導入、format 1、自前 catalog 必須、信頼の正本は `third-party.toml` 1 つ）。

## 1. Question

How can a third party develop, distribute and install a Sinter Resource
Plugin without a change to Sinter, without a new Sinter release, without an
individual approval by the Sinter project and without a central registry,
store, server or account (Owner requirement G-1, v1.19.0), while keeping the
plugin trust contract (DESIGN §38), the approval model (ADR 0005) and the
MCP/tunnel boundary (DESIGN §38.12, ADR 0008 §3.7)?

"Add it to the official registry" is not an answer: G-1 forbids it.

## 2. Context: the current model is first-party only (evidence)

Line numbers refer to branch `work/v1.19.0-g-plugins` at `36aaf3ac` plus the
test module registration of this phase (two lines in `src/plugin/mod.rs`).
The full table is in the companion design §2.

| # | Fact | Evidence |
|---|---|---|
| C-1 | Plugins are data. Format 1: catalog (program, argv template, typed slots, timeout, closed exit map, class `observe`/`mutate`/`validator`), plugin definition (types, fields, prechecks, facets, `deny`), trust file. Every struct denies unknown keys. | `src/plugin/format.rs:13-152`; DESIGN §38.3 |
| C-2 | The Owner's `trust.toml` pins plugins and catalogs by id, version and SHA-256 and lists `attested_observe`, `allowed_mutate`, `attested_validator`. | `src/plugin/format.rs:13-48`; `verify.rs:804-` |
| C-3 | **A catalog is used only when the compiled-in first-party registry lists its exact id, version and SHA-256**, whatever `trust.toml` says. | `src/plugin/mod.rs:94-119` (`FIRST_PARTY_CATALOGS`); `verify.rs:1211-1231` ("not a reviewed first-party catalog of this Sinter") |
| C-4 | A **format-2** plugin is used only when the compiled-in format-2 registry lists its exact bytes; its registry data (OS profiles) only from the compiled-in data registry. | `src/plugin/v2.rs:22-26`, `145-181`, `851-860`, `950-958` |
| C-5 | A **format-1 plugin file** is not registry-checked, only its catalog is: a hand-written plugin of another author over a first-party catalog loads today. The repository already relies on this (`install_tests.rs:428-430` "installed and pinned by hand (the loader accepts it; it is not a first-party plugin)"). | `src/plugin/mod.rs:557-650`; `verify.rs:1345-1395`; pinned by `third_party_tests.rs` |
| C-6 | `sinter plugin install` writes **only the embedded first-party bytes** of `ID@VERSION`; no path, archive or URL is a target; format 2 is refused; validators are never attested by install. | `src/plugin/install.rs:1-23`, `342-353`, `476-494`, `576`; `manage.rs:934-945`; `main.rs:443-520` |
| C-7 | `list`/`verify` judge only embedded plugins; a loader-accepted plugin of another author is reported `unsupported-by-this-sinter` (exit 2). | `src/plugin/manage.rs:557-572`, `790-800`; pinned by `third_party_tests.rs` |
| C-8 | The plugin root is protected: fd walk from `/` with `O_NOFOLLOW`, owner root-or-self, not group/other writable (ancestors: sticky exception), regular files with one link, stable stat around the read, 64 KiB per file, 64 trust entries; ACLs are seen only through the Linux mode mask (not on macOS). | `src/plugin/protect.rs:1-20`, `142-200`, `238-300`; `verify.rs:16-17`; DESIGN §38.5 (line 2927) |
| C-9 | Writes: private temp file, fsync, hard link (never replaces a plugin/catalog file), trust file by rename, `<root>/.lock` with `flock(LOCK_EX|LOCK_NB)`, re-plan under the lock, undo of what this run created, exit 0/2/5. | `src/plugin/install.rs:885-1060`; `protect.rs:466-580`, `645-735`; DESIGN §38.16 (line 3057) |
| C-10 | Core rules (not data) bound every catalog: program directly under `/usr/bin` or `/usr/sbin`, a forbidden-program list (shells, interpreters, privilege, transfer, file tools), ≤16 argv tokens, whole-token slots only after `--`, prefixed slots only `--opt={slot}`, typed operand classes (`ident` never starts with `-`), closed exit maps, a mutating-token lint for observe/validator operations, timeouts ≤120 s. | `src/plugin/verify.rs:39-150`, `212-219`, `356-368`, `862-1171` |
| C-11 | Execution: two channels only (observe; mutate with `MutationPermit`), calls built only from verified operations, operands re-checked, baseline environment; plan/apply refuse before contact when a needed mutate op is not allowed (C1). | `src/plugin/exec.rs:1-50`; `targetfs.rs:1258-1290`; `run.rs:1599-1640`; DESIGN §38.8, §38.11 |
| C-12 | MCP refuses `plugins:`, plugin types and plugin-origin resources; the tunnel policy refuses every plugin type and classes origin resources `high`. | `src/mcp.rs:417-425`, `504-530`; `src/operate/policy.rs:10-29`, `1243`, `1313` |
| C-13 | Signatures: Sinter already verifies OpenSSH SSHSIG signatures strictly against an `allowed_signers` file with a namespace (approvals). No plugin signature code exists. | `src/operate/sshsig.rs:1-15`; ADR 0005 §4.2; register FR-019 |
| C-14 | Sinter has no HTTP client and no archive (tar/gzip) reader; plugin data never comes from the network. | `Cargo.toml` `[dependencies]`; `install.rs:5-6` |

What a third party can do today without changing Sinter: write a format-1
plugin over an existing first-party catalog (firewalld 0.1.0/0.2.0/0.3.0, or
the observe/mutate operations of nginx 0.1.0 / apache 0.2.0), have the user
copy it into the plugin root, compute its SHA-256 and add a `[[plugin]]`
entry to `trust.toml` by hand (C-5). That is distribution without the
official registry, but only for programs Sinter already ships; `verify`
calls it unsupported (C-7); the user must compute digests and edit
`trust.toml`. A plugin for a new product (Samba, chrony, SELinux booleans…)
needs a new catalog and is refused (C-3).

**What blocks G-1**: (1) the first-party-only catalog gate C-3; (2) the
format-2 gate C-4; (3) `install` accepting only embedded targets C-6; (4)
no publisher identity, signature, rotation or revocation (C-13: the
mechanism exists for approvals only); (5) `list`/`verify`/provenance know
only "first-party" (C-7, `mod.rs:267`); (6) `trust.toml` has no field for
an origin or a publisher and denies unknown keys, so an older Sinter would
refuse a trust file extended in place (C-2).

## 3. Options

Scores as in ADR 0008: ++ strong … −− unacceptable. "G-1" = meets the
Owner requirement.

| # | Option | G-1 | Safety | UX | Cost / new deps | Verdict |
|---|---|---|---|---|---|---|
| A | Status quo + documentation of the hand-pinned path (C-5) | −− (no new programs; hand digests) | ++ | −− | none | Not sufficient; keep as documented interim |
| B | **Local trust anchors**: the user registers a publisher's SSH public key (fingerprint shown); a package carries a signed manifest that pins the catalog and plugin digests; install verifies, shows permissions, and writes per-plugin pins; offline package first | ++ | + (Core rules unchanged; signer identity; rotation/revocation; pins prevent substitution) | + | reuses `sshsig.rs`; optional `.tar.gz` reader (OD-G4) | **Recommended** |
| C | Digest-only TOFU: install from a package, Sinter computes and pins digests after the user approves; no publisher keys | + | 0 (no identity; every update is a fresh trust decision) | + | none | Accept only as the explicit `--unsigned` development mode of B (OD-G3) |
| D | `github:owner/repo@version` resolved to a release asset with pinned digest | + (convenience) | 0 alone (transport is not authenticity) | ++ | HTTP client + TLS stack | Later convenience layer on top of B (OD-G5); never a trust source |
| E | Official central registry / store | −− (forbidden by G-1) | + | ++ | server | Rejected |
| F | Executable plugins (external process, WASM, dylib) | + | −− (ADR 0008 D5/D6/D7) | + | large | Rejected (unchanged) |
| G | Third-party "program profiles" only through a curated first-party list | −− (needs a Sinter release per program) | ++ | − | none | Rejected for G-1 |

## 4. Decision (proposed 2026-12-15; accepted with the changes of §9)

Adopt **B**, offline first, with C as an explicit development mode and D
deferred:

1. **Data only, unchanged.** A third-party plugin is a format-1 catalog and
   plugin definition, verified by exactly the Core rules of C-10. No script,
   no hook, no program file, no install-time action on the controller or
   any target; nothing runs during install, update, verify or remove.
   Format 2 (expansion, config types, validators, OS-profile registry data)
   stays first-party only in the first implementation (OD-G6).
2. **Trust is local.** The root of trust is the user's plugin root on the
   controller: one third-party trust file, `third-party.toml`, which also
   holds the publisher keys (§9, R4-D1), written only by `sinter plugin`
   commands after an interactive confirmation and protected like
   `trust.toml` (C-8). No server, account,
   store or Sinter-project signature is involved.
3. **Separate tiers.** The compiled-in first-party registry is unchanged.
   A third-party catalog is admitted only through the new third-party trust
   file, and every result, report and provenance record names the tier
   (`first-party` or `third-party`), the publisher id and the key
   fingerprint.
4. **Signature = identity, not safety.** A valid signature proves that the
   holder of a registered key published these bytes; it does not prove that
   an observe operation is read-only or that a mutate operation is safe
   (DESIGN §38.13 applies unchanged). The confirmation screen says so.
5. **Pins prevent substitution.** Each installed `id@version` is pinned by
   the SHA-256 of its manifest, catalog and plugin. A second package with
   the same `id@version` and different bytes is refused; recipes keep
   naming an exact version (DESIGN §38.7), so nothing changes behind a
   recipe.
6. **Permissions are explicit and re-approved.** Install attests observe
   operations by confirmation and allows mutate operations only by
   `--allow-mutate` / `--allow-mutate-for` (as today, C-6). An update that
   adds an operation, changes an operation's program/argv/slots/exit map, or
   adds a type is a new permission and is shown as a diff; it is never
   carried over silently.
7. **Boundaries unchanged.** CLI only; MCP and the tunnel keep refusing
   every plugin type (C-12). Plan/apply/audit, C1, the mutation permit,
   approvals and the provenance in results stay as they are, extended by
   the tier fields.
8. **Compatibility.** The new trust data lives in new files that an older
   Sinter does not read; an older Sinter refuses a recipe enabling a
   third-party plugin with the existing "not trusted" message and keeps
   working for first-party plugins. `trust.toml` keeps `format = 1`.

## 5. Threat model (G-4)

"TP" items are the v1.18.0 threat model; "TG" items are new.

| Id | Threat / requirement | Control in design B | Residual |
|---|---|---|---|
| TG-01 | Official vs third-party confusion | Separate tiers (§4.3); `list`, `verify`, `describe`, plan/apply/audit JSON and text name tier, publisher, fingerprint; a third-party id may not equal a first-party id of this Sinter (OD-G7) | A future Sinter may ship a first-party plugin with the same id: the loader refuses the ambiguity, never picks one silently |
| TG-02 | Who may register a publisher | Only `sinter plugin publisher add` on a terminal (no `--yes` without the full fingerprint, ADR 0005 style), writing a protected file; never MCP, tunnel, recipe, package or environment | A user who confirms an attacker's key |
| TG-03 | Digest | SHA-256 of manifest, catalog and plugin; computed by Sinter, never typed by the user; checked at install, verify and load (load: catalog and plugin as today) | — |
| TG-04 | Key rotation | A package may name a successor key signed by the current key; Sinter shows it and adds it only on confirmation (OD-G8). Otherwise the user adds the new key explicitly | Lost key with no successor: the user re-trusts by hand |
| TG-05 | Revocation | `sinter plugin publisher revoke` marks the key revoked in `third-party.toml` in one commit; the loader refuses every plugin pinned under it (fail closed) from the next run on, until removed or re-approved under another key. No online revocation list (no server); no re-registration of a revoked key (OQ-5) | Revocation reaches a user only when they act; a run that loaded its plugins before the revocation commit finishes (R4-OQ-A) |
| TG-06 | observe/mutate separation | Unchanged Core rules (C-10, C-11); observe lint; attestation per operation | DESIGN §38.13: an observe op that mutates (TG-15) |
| TG-07 | Explicit mutate permission | As today: never by `--yes`, only `--allow-mutate[-for]`; C1 refusal before contact | — |
| TG-08 | Update widens permissions | Update diff; new/changed operations and types need new confirmation and new mutate flags; mutate permissions never carried to a changed operation | — |
| TG-09 | Install-time OS change, install scripts, native code | Packages contain no executable content; install writes only plugin-root files; nothing runs; no dylib/WASM/process plugin | — |
| TG-10 | argv / path / env injection | Core argv templates and typed slots (C-10); baseline environment; no path slot class; `ident` never starts with `-` | Program semantics of an allowed binary (TP-05 class) |
| TG-11 | Archive traversal, symlink/hardlink, device files, sizes | Archive (`.tar`, `.tar.gz`; OD-G4 (b)) read in memory, never extracted by path; only fixed member names; regular files only, plus empty directory entries of the fixed names; no links, devices, PAX/GNU long names; ≤8 files, ≤64 KiB per TOML, ≤256 KiB total, ≤512 KiB decompressed, one gzip member; duplicates refused | — |
| TG-12 | Version substitution / downgrade | Pin per `id@version` (§4.5); update refuses a lower version than the highest installed from the same publisher unless `--allow-downgrade` (shown); the signed manifest names id and version | — |
| TG-13 | Atomic install/update/remove, locking, recovery | Reuse C-9 (temp + fsync + link/rename, `.lock`, re-plan under lock, undo, exit 0/2/5); every command commits exactly one store file (`third-party.toml` or `dev/dev.toml`) by rename, data files first, the previous store kept as `.prev` (never read by the loader), file and parent directory fsynced, a `generation` counter (§9) | A failed fsync after the commit is reported as in effect but not durable (5), as today |
| TG-14 | Secret protection | Third-party catalogs may not declare sensitive slots or stdin secrets (first implementation); plugin values never in argv logs beyond what is logged today; packages and trust files contain no secrets | — |
| TG-15 | Observe-claimed operation with side effects | Lint is a second line only; confirmation shows each observe argv and the §38.13 warning; audit can be run without allowing any mutate | Not technically preventable (DESIGN §38.13) |
| TG-16 | External catalog/validator executing arbitrary commands | Programs only under `/usr/bin`/`/usr/sbin`, forbidden list, no validator class for third parties, no `role = "handler"` without explicit mutate permission; the operation still runs a host program with root (`--sudo`) | A permitted host program with dangerous options inside its fixed argv: the user's attestation |
| TG-17 | Trust file ownership/ACL/symlink | New files under the same protected reader and writer (C-8, C-9) | macOS ACLs not detected (DESIGN §38.5) |
| TG-18 | Consistency with existing attestation | Same `attested_observe` / `allowed_mutate` semantics; same loader; same C1 | — |
| TG-19 | Independent distribution ≠ unconditional trust | Nothing is trusted by being downloadable; a package is inert until the user registers the publisher (or chooses `--unsigned`) and confirms permissions; a recipe still enables each plugin | — |
| TG-20 | MCP/Tunnel approval boundary | Unchanged refusal (C-12); no MCP tool can install, trust or enable | — |
| TG-21 | plan/apply/audit, idempotence | Unchanged engine; tier and publisher in provenance; facets keep observe→ensure→observe | Idempotence depends on the third party's exit maps (not measured by the Sinter project) |
| TG-22 | Malicious package metadata (display spoofing) | Manifest text fields length-capped, control characters refused, shown escaped; the fingerprint is computed by Sinter | — |

## 6. Consequences

- Sinter can no longer say "every program a plugin runs was reviewed by the
  Sinter project"; it can say "every program a plugin runs is a fixed,
  Core-verified template from a catalog the user explicitly trusted, from a
  publisher the user registered". Documentation must state the difference.
- The project's real-host measurements stay a first-party property; a
  third-party plugin is NOT VERIFIED by the project unless its publisher
  provides evidence.
- No new network code in the first implementation; `github:` sources are a
  later convenience (OD-G5).
- New code: package reader, manifest verifier, third-party trust file, tier
  in the loader and reports, `update`, `publisher add|list|revoke`. It needs
  its own tests (negative tests for every TG row) and an independent
  security audit before release.

## 7. Owner decisions required before implementation (decided 2026-12-16, §9)

| Id | Decision | Target | Reason | Impact |
|---|---|---|---|---|
| OD-G1 | Admit third-party **catalogs** (new programs) under local user trust. **Decided (a)** | ADR 0008 §3.4, DESIGN §38.4, `verify.rs:1224` | G-1 cannot be met otherwise (new products need new programs) | Narrows A-03/ADR 0008; residual risk TG-15/TG-16 documented |
| OD-G2 | Trust anchor = OpenSSH SSHSIG publisher keys in an `allowed_signers`-format file, namespace `sinter-plugin@v1`, reusing `src/operate/sshsig.rs` (Ed25519/ECDSA/sk; RSA refused). **Decided (a), amended by R4-D1:** the keys live in `third-party.toml`; the `allowed_signers` bytes are generated at verification time, no persistent `publishers` file | ~~new `<root>/publishers`~~ `third-party.toml` `[[publisher_key]]` | Reuse an audited parser; no new crypto dependency; publishers need only `ssh-keygen` | Requires `ssh-keygen` on the controller for install/verify (already required for approvals) |
| OD-G3 | Unsigned packages: refuse, or allow with `--unsigned` (digest-only, TOFU, every update fully re-approved). **Decided (b), stricter (C-3, R4-D4 (b)):** a separate development store `dev/` in a dedicated root only, read only with `--dev-plugins`, never promoted | install/update | Local development and simple distribution | Weaker identity; clearly marked `publisher = unsigned` |
| OD-G4 | Package containers: directory and `.tar` (small Core reader, no new dependency); `.tar.gz` needs a decompressor dependency (e.g. `flate2` with `miniz_oxide`, pure Rust). **Decided (b)** with DEP-1 (a) | install/update | `.tar.gz` is what authors expect | New supply-chain item if `.tar.gz` |
| OD-G5 | `github:owner/repo@version` (and HTTPS URLs). **Decided (a): later** | later phase | Convenience only; trust stays in B | Needs an HTTP/TLS client dependency and network-access policy; deferred by default |
| OD-G6 | Third-party scope in the first implementation: format 1 only; no `validator` class; `role = "handler"` allowed only with explicit mutate permission; no sensitive slots; format 2 later. **Decided (a)** | loader | Keep the first step reviewable | Config-file products (Samba via files) wait for a later phase |
| OD-G7 | Identifier rule: third-party id must not equal an embedded first-party id; catalog id must equal the plugin id ~~(or name a first-party catalog)~~. **Decided (a) without the parenthesis (OQ-2, C-1):** a third-party plugin needs its own catalog | loader/install | Avoid confusion and cross-publisher catalog sharing | Some names unavailable to third parties |
| OD-G8 | Key rotation by successor key signed by the current key (shown, confirmed). **Decided (a)**; no approval carried over (R4-D2) | publisher file | Continuity of updates | Extra format surface |
| OD-G9 | Separate trust files (~~`publishers`,~~ `third-party.toml`) instead of extending `trust.toml`. **Decided (a), amended by R4-D1:** one store file, `third-party.toml`, is the only trust source of the signed tier | plugin root layout | Older Sinter keeps reading `trust.toml` | Two more protected files |
| OD-G10 | Release: G-1 is mandatory for v1.19.0; implementation + independent security audit + real-host acceptance of install/update/remove must fit v1.19.0, or the Owner moves G-1. **Decided (a)**, v1.19.0 held until done | v1.19.0 plan | Trust-boundary change | Schedule |

## 8. Verification required before this ADR is called implemented

- Negative tests for every TG row (archive members, links, sizes, wrong
  namespace, unknown key, revoked key, substitution, downgrade, widening
  update, id collision, MCP/tunnel refusal of third-party types).
- The pinning tests of `src/plugin/third_party_tests.rs` updated
  deliberately (they assert today's refusals).
- Linux and macOS controller tests of the protected files; real-host run of
  the sample plugin's install → plan → apply → audit → update → remove on
  one Linux target (the sample's exit codes must be measured first).
- Independent security audit of the trust-boundary change.

## 9. Owner decisions (R5, 2026-12-16) and the accepted design

Source: Owner instruction R5 §3 (2026-12-16), which takes
`G-DECISION-TABLE-R4.md` as the decision table. The detailed design is the
R3 design set with the R4 delta (`G-DESIGN-R3.md`, `G-DESIGN-R4-DELTA.md`,
`G-TEST-DESIGN.md`, `G-TEST-DESIGN-R4-DELTA.md`, `G-IMPL-PLAN-R4.md`; kept
with the audit evidence of v1.19.0, outside the repository). Where they
differ, the R4 delta and this section prevail.

### 9.1 Decisions

| Id | Decision |
|---|---|
| OD-G1 | (a) Third-party catalogs (new programs) are admitted under local user trust. |
| OD-G2 | (a) SSHSIG, namespace `sinter-plugin@v1`, the existing parser and `ssh-keygen -Y verify` (Ed25519, ECDSA, sk keys; RSA and certificate authorities refused), moved unchanged to a shared module (C-7). Keys are stored as R4-D1 says. |
| OD-G3 | (b) `--unsigned` only into the development store (C-3, R4-D4 (b)). |
| OD-G4 | (b) Directory, `.tar` and `.tar.gz` packages. `.tar.gz` uses `flate2` with its pure-Rust backend (DEP-1 (a)): exact version pin, reviewed `Cargo.lock` diff, licences, advisories, `unsafe` and `build.rs` recorded; a new unresolved advisory or policy violation holds the stage. |
| OD-G5 | (a) No `github:` or HTTPS source in this version: the user downloads a release asset and passes the file. |
| OD-G6 | (a) Format 1 only; no `validator` class; no sensitive slots; `role = "handler"` only with an explicit mutate permission. No format 2 for third parties. |
| OD-G7 | (a) A third-party id never equals an embedded first-party id; the catalog id equals the plugin id (own catalog required, OQ-2, C-1). A third-party plugin cannot reference a first-party catalog through the signed path; the existing hand-pinned path through `trust.toml` is unchanged (OQ-6). |
| OD-G8 | (a) Key rotation by a successor key announced under the current key and confirmed by the user; a rotation never carries an approval or a mutate permission to the new key (R4-D2). |
| OD-G9 | (a) Separate from `trust.toml`; one store file `third-party.toml` (R4-D1). |
| OD-G10 | (a) G-1 is completed in v1.19.0; v1.19.0 is held until its independent security audit and real-host acceptance pass (OQ-8). |
| OQ-1 / C-2 | Third-party data files live under `<root>/third-party/`, not beside the first-party files (this changes companion design §3.3). |
| OQ-2 / C-1 | Own catalog required (above). |
| OQ-3 | A publisher id follows the principal rule of `allowed_signers` (letters, digits, `.`, `_`, `-`, `@`; may not start with `-`; ≤64 bytes); plugin ids keep `[a-z][a-z0-9_]*` (≤32). |
| OQ-4 | Development approvals do not expire. |
| OQ-5 | A revoked key cannot be added again (no `--unrevoke`); the publisher registers a new key. |
| OQ-6 | A hand-pinned plugin of another author in `trust.toml` stays `unsupported-by-this-sinter` in `verify`. |
| OQ-7 | Real-host acceptance on one Rocky 10 KVM guest under the stated safety conditions (separate from the first real use of `lab-vm`). |
| OQ-8 | v1.19.0 publication is held until G-1 is complete. |
| C-3 | The development store is stricter than the original OD-G3 text (separate store, `--dev-plugins`, no promotion). |
| C-4 | Dependency review by the existing advisory procedure plus a manual review (no `cargo deny` gate is introduced). |
| C-5 | The design sample declares `compat.sinter = ">=1.19.0, <2.0.0"`. |
| C-6 | `Provenance.catalog_registry` keeps its name and gains values (`third-party`, `unsigned-dev`); `tier`, `publisher` and `key` are added; a first-party result keeps ending in `registry=first-party`. Recorded in the CHANGELOG when implemented. |
| C-7 | The SSHSIG code moves to `crate::sshsig` without a behaviour change; `operate::sshsig` keeps its interface and messages. |
| C-8 | A non-interactive third-party `--yes` needs `--catalog-sha256` (stricter than §4.6 of the proposal). |
| R4-D1 | (a) `third-party.toml` holds the publisher keys (`[[publisher_key]]`) and is the only trust source; `allowed_signers` content is generated for each verification (in a private 0700 directory, as today); no persistent `publishers` file. A `publishers` file in the root is never read. |
| R4-D2 | (a) `--keep-mutate` is refused when the signing key changes; mutate operations are allowed again explicitly. |
| R4-D3 | (a) A pin, catalog approval and mutate grant whose (id, version, catalog_sha256, key) do not match exactly refuse the plugin (fail closed; `verify` reports `inconsistent-grant`). |
| R4-D4 | (b) Development store isolation as in the R4 delta §4 (not an OS sandbox; a warning on every run; `--dev-plugins` only on the CLI execution commands, never on `serve`, the runner, MCP or the tunnel), and in addition `install --unsigned` refuses a root that has `trust.toml` or `third-party.toml`, and an install that would write `trust.toml` or `third-party.toml` (first-party or signed) refuses a root that has a development store (no mixing in either direction; implemented with the install commands, S5). |
| R4-OQ-A | (a) A run that loaded its plugins before a revocation commit is not stopped; the next run refuses (documented residual). |
| DEP-1 | (a) `flate2` with `default-features = false, features = ["rust_backend"]`, pinned with `=`. |
| KEY-1 | (a) Test keys are Ed25519, generated during tests or acceptance in a private 0700 directory and deleted afterwards; private keys never enter evidence, logs or Git. |
| PUB-1 | (c) Local acceptance only: no external repository, push or publication of the sample. |

### 9.2 Accepted design in short

- **Three approvals, one store.** `third-party.toml` holds publisher keys
  (L1, with state `active`, `retired` or `revoked`), the package pins, the
  catalog approvals (L2) and the mutate grants (L3), plus key rotations,
  tombstones and the highest installed version per id. Registering a key
  makes nothing runnable. An approval (L2) and a grant (L3) are bound to the
  tuple (id, version, catalog_sha256, key); each granted operation also
  carries the SHA-256 of its canonical definition (`def_sha256`). The loader
  admits a plugin only when the pin, its L2 and its L3 match exactly in one
  snapshot of the file; anything else is refused (R4-D3).
- **No implicit carry-over.** A new key, a re-signature, a content change or
  a widened permission is a new tuple and needs a new approval;
  `--keep-mutate` copies only operations with the same `def_sha256` under
  the same key.
- **One commit per command.** Data files are placed first (never replacing
  an existing file), then the store file is replaced by rename after its
  previous content is saved as `third-party.toml.prev`; the file and its
  directory are fsynced, the store `generation` increases by one, and every
  write command holds `<root>/.lock` and re-plans under it. The loader never
  reads `.prev` or temporary names. An inconsistent or unparsable store
  refuses every third-party plugin of that store (fail closed) and leaves
  first-party plugins unaffected.
- **Layout.** `third-party.toml` at the root; data under
  `third-party/{catalogs,plugins,packages/<id>-<version>}/`; the development
  store under `dev/` (`dev/dev.toml` and the same data layout).
- **Packages.** Directory, `.tar` or `.tar.gz`, read once into memory and
  never extracted by path; the signed manifest pins every other file by
  SHA-256. Nothing in a package runs.
- **Revocation** takes effect from the next run; a run already loaded
  finishes (R4-OQ-A).
- **Not changed:** `trust.toml`, the first-party registry and its refusals,
  the Core rules, C1, the MCP and tunnel refusals, format 2 (first-party
  only).
