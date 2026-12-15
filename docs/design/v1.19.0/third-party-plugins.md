# v1.19.0 design: third-party Resource Plugins without the official registry (Phase G)

Status: **DESIGN — Proposed 2026-12-15; decided 2026-12-16 (ADR 0011 §9),
being implemented.** Decision record: ADR 0011 §9 (Owner instruction R5).
Where this document differs from ADR 0011 §9 (notably §3.3 below: one
store file `third-party.toml` with the publisher keys, no `publishers`
file, third-party data under `third-party/`), §9 is the decision. Developer
guide draft: `third-party-plugin-guide.ja.md` / `third-party-plugin-guide.en.md`.
Sample data: `third-party-plugin-sample/`.

## 要約（日本語）

- §2 は現行実装の調査結果（G-2）を file:line 付きでまとめる。第三者 plugin を阻む
  のは catalog の first-party registry 照合（`verify.rs:1224-1231`）、format 2 の
  registry 照合（`v2.rs:851-860`）、`install` が埋め込み `ID@VERSION` しか受け付けない
  こと、発行者の鍵・署名・失効の仕組みがないことである。
- 既に満たしている部分: データのみの plugin、Core 固定の argv/slot 規則、observe と
  mutate の分離、明示的 mutate 許可（C1）、保護された plugin root、原子的な
  install/remove とロック、MCP/Tunnel での拒否、SSH 署名検証器（承認用）。これらは
  新しい仕組みを作らず再利用する。
- §3 以降は CLI/UX 設計（`install` の入力拡張、`update`、`publisher` サブコマンド、
  事前表示、更新差分と再承認、dry-run、オフライン導入）とファイル形式案。
- 利用者は digest を計算せず、`trust.toml` も手で編集しない。

## 1. Requirement (Owner, G-1)

A third party must be able to develop, distribute and install their own
plugin without changing Sinter, without a new Sinter release, without an
individual approval by the official developer and without registration in
the official registry. No central store, server or account may be required.

## 2. Findings (G-2): the current implementation

Evidence is file:line on `work/v1.19.0-g-plugins` (base `36aaf3ac`; the
only source change of this phase is the test module line in
`src/plugin/mod.rs`, which shifts `mod.rs` lines after 62 by two; the
numbers below are after that change).

### 2.1 Formats, registries and trust

| Topic | Finding | Evidence |
|---|---|---|
| Format 1 | Catalog: `format`, `id`, `version`, `[[op]]` with `id`, `class` (`observe`/`mutate`/`validator`), `program`, `argv`, `timeout_secs`, typed `slots`, closed `exit` map, optional `stdout_map` (observe), optional `role = "handler"`. Plugin: `catalog` ref, `[[type]]` with `fields`, `precheck`, `facet` (`observe`, `want`, `ensure`), `deny`. Every struct `deny_unknown_fields`. | `src/plugin/format.rs:10-152`; DESIGN §38.3 |
| Format 2 | `requires_core` capabilities, compiled-in registry data (OS profiles), doc en/ja, expansion types, config types (managed publication, validators). Only first-party: a format-2 file must be listed by the compiled-in format-2 registry. | `src/plugin/v2.rs:1-26`, `40-60`, `145-181`, `845-860`, `950-958` |
| Why format 2 is refused | (a) loader: "not a first-party format-2 plugin of this Sinter (only embedded first-party plugins may use format 2 in v1.18.0)"; (b) `install`: "install supports plugin file format 1 only", because a validator needs the Owner's `attested_validator`, which install never writes | `v2.rs:851-860`; `install.rs:484-494`, `573-576` |
| Capability catalog registry | `FIRST_PARTY_CATALOGS`: apache 0.2.0, firewalld 0.1.0/0.2.0/0.3.0, nginx 0.1.0 by SHA-256. A catalog pinned in `trust.toml` but not listed is refused. | `src/plugin/mod.rs:94-119`; `verify.rs:1211-1231`; tests `tests.rs:313-326`, `402-407` |
| Embedded bundle | Exact bytes of every first-party plugin + catalog, self-checked against the registry; "Embedding grants nothing": the loader never reads embedded bytes. | `src/plugin/bundle.rs:1-40` |
| Plugin file check | A format-1 plugin file is pinned by `trust.toml` only; it is not registry-checked. A plugin by another author over a first-party catalog loads. | `mod.rs:557-650`; `verify.rs:1345-1395`; `install_tests.rs:428-430`; `third_party_tests.rs` (new) |
| Validator attestation | `attested_validator` in a catalog trust entry; validators run only in apply, under the mutation permit, against a staged tree; install never writes it. | `format.rs:36-40`; `verify.rs:1155-1157`; `install.rs:573-576`; ADR 0008 §3.13 |
| `trust.toml` | Under the plugin root (`--plugin-root`, else `$XDG_CONFIG_HOME/sinter/plugins`, else `$HOME/.config/sinter/plugins`); ≤64 KiB, ≤64 entries per list, unique ids, lower-hex sha256, operation ids checked. | `mod.rs:329-345`; `verify.rs:16-17`, `804-830` |
| Root protection | Walk from `/` per component with `O_NOFOLLOW`; ancestors root-or-self owned, not group/other writable unless sticky; root/`catalogs`/`plugins` strictly; files regular, one link, not group/other writable, stable identity around the read; ACL only via the Linux mode mask (not detected on macOS); non-Unix refuses plugins. | `src/plugin/protect.rs:1-20`, `142-200`, `238-300`, `1065-1080`; DESIGN §38.5 |

### 2.2 Commands

| Command | Behaviour | Evidence |
|---|---|---|
| `sinter plugin list` | Read-only; embedded plugins + what the root holds; statuses `available`, `installed`, `trust-incomplete`, `missing-file`, `digest-mismatch`, `not-trusted`, `refused`, `unsupported-by-this-sinter`. | `main.rs:443-447`; `manage.rs:1-12`, `540-600` |
| `sinter plugin verify` | Read-only; root protection, trust, digests vs trust and vs embedded, registry, loader. A non-embedded plugin is `unsupported-by-this-sinter` (exit 2) even when the loader accepts it. | `main.rs:448-452`; `manage.rs:641-660`, `790-800` |
| `sinter plugin install ID@VERSION` | Only embedded first-party bytes; target must parse as `ID@VERSION` (a path, archive, URL or `github:` is not a target); plan → show → confirm (`yes` / `--yes` attests observe ops) → lock → re-plan → write; mutate only by `--allow-mutate` / `--allow-mutate-for`; `--dry-run`; `--json`; exit 0/2/5. Nothing is fetched. | `main.rs:453-462`, `497-525`; `install.rs:1-23`, `342-353`, `463-600`, `885-1060`; `manage.rs:934-945` |
| `sinter plugin remove ID@VERSION` | Rewrites `trust.toml` without the entries (keeps `trust.toml.prev`, drops comments), removes files only when they are the first-party bytes, keeps a catalog another plugin uses. | `main.rs:463-469`; `install.rs:1171-1500` |
| `sinter plugin describe` | Embedded first-party only; reads nothing else. | `main.rs:470-476` |
| `update` | Does not exist. | `main.rs:443-477` |
| Digest checks | Loader: plugin digest vs pin before parsing, catalog digest vs pin and registry before parsing. Install: embedded bytes vs bundle and registry; existing files must equal them. | `mod.rs:572-580`, `611-618`; `verify.rs:1211-1231`; `install.rs:300-330` |
| Atomicity / locking / recovery | Temp file 0600 + fsync + hard link (never replaces), trust by rename, directory fsync, `.lock` with `flock(LOCK_EX|LOCK_NB)`, re-plan under lock, undo of created files/dirs, partial = exit 5 with report; fault-injection tests. | `install.rs:110-140`, `885-1060`, `1343-1500`; `protect.rs:466-580`, `645-735`; DESIGN §38.16 |
| Archive extraction | None exists (no archive input, no tar/gzip dependency, no HTTP client). | `Cargo.toml`; `install.rs:5-6` |

### 2.3 Execution and boundaries

| Topic | Finding | Evidence |
|---|---|---|
| Fixed program / argv | Program directly under `/usr/bin` or `/usr/sbin`, not in the forbidden list (shells, interpreters, `env`, `sudo`, transfer and file tools, …); ≤16 argv tokens; slots only as whole tokens after `--` or as `--opt={slot}`; typed operand classes; closed exit map (mutate/validator map to `ok` only); observe lint against mutating-looking tokens. | `verify.rs:39-150`, `212-219`, `346-368`, `862-1171` |
| Exit semantics | Any exit not in the map is an error; a failed or unknown mutation is never success. | `exec.rs:201-277`; DESIGN §38.10 |
| observe vs mutate | Two channels; mutate needs `MutationPermit`; audit never gets one. | `exec.rs:1-14`; `targetfs.rs:1258-1290`; DESIGN §38.8 |
| Explicit mutate permission | C1: a mutate op not in `allowed_mutate` stays disabled; plan/apply refuse before contact. | `run.rs:1599-1640`; DESIGN §38.4 |
| MCP | Refuses `plugins:`, plugin types, origin records; no plugin root. | `mcp.rs:417-425`, `504-530`; DESIGN §38.12 |
| Tunnel | Policy refuses every plugin type and `plugin` handlers; origin resources are `high`. | `operate/policy.rs:10-29`, `1243`, `1313` |
| Signatures | SSHSIG parser + `allowed_signers` with namespaces, used for approvals only. | `operate/sshsig.rs:1-15`, `149-240` |

### 2.4 What already satisfies part of G-1

- Distribution without the official registry already works for a **format-1
  plugin over an existing first-party catalog**: no Sinter change, no
  release, no approval (C-5 in ADR 0011). It needs manual digest and trust
  editing, `verify` calls it unsupported, and it cannot add a program.
- The data-only model, the Core argv rules, observe/mutate separation, C1,
  root protection, atomic writes, locking, recovery and the MCP/tunnel
  refusals are adequate for third-party data and are reused unchanged.
- The SSHSIG verifier is reused for publisher signatures (no new crypto).

### 2.5 What blocks G-1

1. `verify.rs:1224-1231`: a catalog not in `FIRST_PARTY_CATALOGS` is refused.
2. `v2.rs:851-860`, `950-958`: format 2 and its registry data are first-party only.
3. `install.rs:342-353`, `manage.rs:934-945`: install accepts only embedded `ID@VERSION`.
4. No publisher identity, signature, rotation or revocation for plugins.
5. `manage.rs:790-800`, `mod.rs:267`: reports know only first-party.
6. `format.rs:13-22`: `trust.toml` cannot carry tier/publisher and denies unknown keys.

Finding (NON-BLOCKER, current behaviour): `sinter plugin verify` reports a
loader-accepted, hand-pinned plugin of another author as
`unsupported-by-this-sinter` with exit 2 (pinned by
`g_a_hand_pinned_plugin_of_another_author_over_a_first_party_catalog_loads_today`).
The design below makes `verify` check third-party plugins too.

## 3. Package and files (proposed)

### 3.1 Package

A package is a directory or a `.tar` / `.tar.gz` (OD-G4) with exactly:

```text
sinter-plugin.toml            package manifest (signed)
sinter-plugin.toml.sig        SSHSIG, namespace sinter-plugin@v1 (absent only with --unsigned, OD-G3)
catalogs/<id>-<version>.catalog.toml   optional (absent when a first-party catalog is used)
plugins/<id>-<version>.plugin.toml
README.md, LICENSE            optional; shown size-capped, never installed
```

Reader rules: read in memory, never extracted by path; member names from
this fixed list only; regular files only (no links, directories, devices,
FIFOs, PAX/GNU extensions); no duplicates; ≤8 members; TOML ≤64 KiB each;
README/LICENSE ≤64 KiB; total ≤256 KiB; UTF-8; file mode/owner in the
archive ignored (Sinter writes 0600/0644 itself).

### 3.2 Manifest `sinter-plugin.toml`

```toml
format = 1

[package]
id = "example_sebool"            # = plugin id; may not be a first-party id (OD-G7)
version = "0.1.0"
publisher = "example-dev"        # principal of the publisher key
summary = { en = "SELinux booleans (sample)", ja = "SELinux boolean（サンプル）" }
license = "Apache-2.0"
homepage = "https://example.invalid/sinter-example-sebool"   # informational only

[compat]
sinter = ">=1.19.0, <2.0.0"      # Sinter versions this package was tested with
plugin_format = 1
os = ["el9", "el10"]             # informational, shown; not enforced in format 1

[[file]]
path = "catalogs/example_sebool-0.1.0.catalog.toml"
sha256 = "<64 hex>"

[[file]]
path = "plugins/example_sebool-0.1.0.plugin.toml"
sha256 = "<64 hex>"

[permissions]                    # declared; must equal what Sinter computes from the catalog
observe = ["selinux_enabled", "boolean_value"]
mutate = ["set_on_persistent", "set_off_persistent"]

# Optional, OD-G8: successor key, signed by this (current) key.
# [rotation]
# next_key = "ssh-ed25519 AAAA... example-dev-2027"
```

Dependencies: a package is self-contained; it may reference one catalog,
its own or a first-party catalog of this Sinter (`catalog = { id, version }`
in the plugin file, as today). No package-to-package dependencies in the
first implementation. `compat.sinter` outside the running version → refused
with the range shown (override `--ignore-compat` shown in the plan).

### 3.3 Plugin root (new files, OD-G9)

Superseded by ADR 0011 §9 (OQ-1, R4-D1): the layout below is the proposal of
2026-12-15. Decided: no `publishers` file; `third-party.toml` holds the
publisher keys, pins, approvals and grants; third-party data files live in
`third-party/{catalogs,plugins,packages}/`; unsigned packages only in `dev/`.

```text
<plugin-root>/
  trust.toml                 unchanged (first-party; format 1)
  publishers                 allowed_signers format: one line per key,
                             principal = publisher id,
                             namespaces="sinter-plugin@v1"
  third-party.toml           format 1: [[publisher_state]] (fingerprint, revoked),
                             [[package]] (id, version, publisher, fingerprint
                             or "unsigned", manifest/catalog/plugin sha256,
                             attested_observe, allowed_mutate, installed_at)
  catalogs/, plugins/        as today (third-party files beside first-party files)
  packages/<id>-<version>/   sinter-plugin.toml + .sig kept for verify (read-only copies)
```

All written only by `sinter plugin` commands through the protected writer
(C-8, C-9), under `.lock`. The loader: a plugin pinned in `trust.toml` is
first-party (unchanged path); else a `[[package]]` entry in
`third-party.toml` with an active publisher (or `unsigned`) admits its
catalog for this load, tier `third-party`; both pinned for the same id →
refused.

## 4. CLI / UX (proposed)

Existing names are kept: `list`, `verify`, `install`, `remove`, `describe`,
`--plugin-root`, `--allow-mutate`, `--allow-mutate-for`, `--yes`,
`--dry-run`, `--json`, exit codes 0/2/5.

```text
sinter plugin publisher add example-dev ./example-dev.pub     # shows fingerprint, asks
sinter plugin publisher list
sinter plugin publisher revoke example-dev [--fingerprint SHA256:...]

sinter plugin install ./sinter-example-sebool-0.1.0.tar.gz --dry-run
sinter plugin install ./sinter-example-sebool-0.1.0.tar.gz              # audit only
sinter plugin install ./sinter-example-sebool-0.1.0/ --allow-mutate-for example_sebool.boolean
sinter plugin install firewalld@0.3.0                                    # first-party, unchanged
sinter plugin install github:author/sinter-samba@1.0.0                  # OD-G5 (later phase)

sinter plugin list                        # adds tier, publisher, fingerprint columns
sinter plugin verify example_sebool       # all installed versions; or id@version
sinter plugin describe ./pkg.tar.gz       # describe a package before installing
sinter plugin update example_sebool ./sinter-example-sebool-0.2.0.tar.gz [--dry-run]
sinter plugin remove example_sebool@0.1.0
```

`install SOURCE`: a source containing `/` or ending in `.tar`, `.tar.gz` or
naming an existing directory is a package; `ID@VERSION` stays first-party;
`github:` is refused until OD-G5. The user never computes a digest and
never edits a trust file.

Pre-install display (text; the same in `--json`):

```text
Package   example_sebool 0.1.0  (THIRD-PARTY, not reviewed by the Sinter project)
Publisher example-dev  ssh-ed25519 SHA256:<fingerprint>  [registered 2026-12-20]
Signature valid (namespace sinter-plugin@v1)
Digests   manifest <sha256>  catalog <sha256>  plugin <sha256>
Compat    Sinter >=1.19.0, <2.0.0 (this is 1.19.0)  plugin format 1
Types     example_sebool.boolean
Observe operations you attest are read-only (run in plan, audit, apply):
  selinux_enabled  /usr/sbin/selinuxenabled
  boolean_value    /usr/sbin/getsebool -- {boolean}
Mutate operations allowed by this command:
  (none: audit only)  [use --allow-mutate / --allow-mutate-for]
Not allowed: set_on_persistent, set_off_persistent
A valid signature shows who published these files. It does not show that
they are safe, or that an observe operation cannot change the host.
Type 'yes' to attest the observe operations above:
```

`update ID SOURCE`: installs the new version beside the old one (files are
`id-version` named) and shows a diff against the highest installed version:
added/removed types; added operations; operations whose program, argv,
slots, exit or stdout map changed (shown as changed, treated as new);
permissions requested. Observe changes need a new confirmation; mutate
permissions are carried only for operations whose definition is unchanged
and only when `--keep-mutate` is given; widened permissions always need
new flags. Refused: a different publisher key (unless the new key is a
confirmed successor, OD-G8), a lower version (`--allow-downgrade`), the
same version with other bytes. Recipes are not edited: they keep naming the
old version until the user changes them; `remove` of the old version is a
separate command.

`--dry-run` for every writing command; `--json` reports carry
`tier`, `publisher`, `fingerprint`, `signature`, `compat`, `diff`.

## 5. Implementation phases (after approval)

| Phase | Content | Depends on |
|---|---|---|
| G-impl-1 | Package reader (directory, `.tar`), manifest + SSHSIG verify (reuse `sshsig.rs`), `publishers`/`third-party.toml`, loader tier, `install`/`verify`/`list`/`remove` for packages, provenance tier fields | OD-G1, G2, G6, G7, G9 |
| G-impl-2 | `update` with diff/re-approval, downgrade/substitution rules, revocation, rotation | OD-G8 |
| G-impl-3 | `.tar.gz` | OD-G4 |
| later | `github:` / HTTPS fetch; third-party format 2 | OD-G5, separate ADR |

Each phase: negative tests per ADR 0011 TG row, macOS + Linux controller
tests, one real Linux target for the sample plugin, independent security
audit.

## 6. Tests added in this phase (pin current behaviour)

`src/plugin/third_party_tests.rs` (test-only; no product change):

1. a third-party catalog pinned by the Owner is refused by the release registry;
2. the design sample passes every Core rule with a test registry (only the registry refuses it);
3. a hand-pinned plugin of another author over a first-party catalog loads today, and `verify` reports it as `unsupported-by-this-sinter`;
4. `install` takes only an embedded `ID@VERSION`; paths, archives, `github:` and URLs are not targets.

The format-2 refusal is already pinned by
`v2_tests.rs::a_trusted_format2_plugin_that_is_not_first_party_is_refused`.
