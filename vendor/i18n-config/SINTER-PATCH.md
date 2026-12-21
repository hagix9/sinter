# Sinter patch of i18n-config 0.4.8

## Provenance

- Crate: the crates.io package `i18n-config` 0.4.8, published 2025-07-09
  (`i18n-config-0.4.8.crate`, SHA-256
  `3e06b90c8a0d252e203c94344b21e35a30f3a3a85dc7db5af8f8df9f3e0c63ef`, the
  checksum Sinter's `Cargo.lock` recorded for it before this patch).
- Crate source: `kellpossible/cargo-i18n` commit
  `ae88dc79fda061e1bbf96b8d8e8fe8d23f1e52e7`, path `i18n-config`
  (`.cargo_vcs_info.json`, kept unchanged). `src/lib.rs`, `src/fluent.rs`,
  `src/gettext.rs`, `LICENSE.txt` and `Cargo.toml.orig` of the package are
  byte-identical to that commit (checked 2026-12-21).
- Licence: MIT (`LICENSE.txt`, kept unchanged, "Copyright 2020 Luke
  Frisken"). The Sinter changes are under the same terms.

The package is extracted unchanged except for the changes below and this
file. Removed: `Cargo.lock` (a lockfile of the package alone, ignored for a
dependency, and it named basic-toml) and `.gitignore` (it would hide files of
this directory from Sinter's repository). `README.md` (the upstream README: it carries four external badge images, which Sinter's public-image check would publish as new external image references, and no build needs it; `Cargo.toml` still names it in `readme`, which Cargo reads only when packaging). `Cargo.toml.orig` is kept as
published (it still names basic-toml; Cargo does not read it).

## Why

RUSTSEC-2026-0374: `basic-toml` 0.1.10 is unmaintained and has no fixed
version. Sinter reached it only at build time: `age` 0.13.0 ->
`i18n-embed-fl` 0.10.1 / `i18n-embed` 0.16.0 -> `i18n-embed-impl` 0.8.4
(procedural macros) -> `i18n-config` 0.4.8 -> `basic-toml`. The macros read
`age`'s `i18n.toml` while `age` compiles; nothing of it is linked into the
`sinter` executable. `age` and its cryptography are not changed.

When this patch was made (2026-12-21), `i18n-config` 0.4.8, `i18n-embed`
0.16.0, `i18n-embed-fl` 0.10.1, `i18n-embed-impl` 0.8.4 and `age` 0.13.0 were
the latest crates.io releases. The upstream repository's master
(`f1ccc23201ee`, 2026-11-21) already uses `toml` 1.x instead of basic-toml,
together with other unreleased changes, under the same version number 0.4.8;
it is not published.

## Changes

1. `Cargo.toml`: the dependency `basic-toml = "0.1"` is replaced by
   `toml = "0.8.23"`, the version already in Sinter's dependency tree (Sinter
   uses it for recipes). No new crate or crate version enters `Cargo.lock`.
2. `src/lib.rs`: `basic_toml::from_str` -> `toml::from_str` (twice:
   `Crate::from` for `Cargo.toml`, `I18nConfig::from_file` for `i18n.toml`),
   and the error type in `I18nConfigError::CannotDeserializeToml` from
   `basic_toml::Error` to `toml::de::Error` (the same change upstream made).
   The callers in `i18n-embed-impl` and `i18n-embed-fl` only display the
   error.
3. `src/lib.rs`: a test module `sinter_patch_tests` at the end (not
   upstream): `age`'s exact `i18n.toml`, a full `i18n.toml`, malformed and
   incomplete files, and `Cargo.toml` with `[package]` and the `workspace`
   alias. The same tests pass with the unpatched 0.4.8 (basic-toml) and with
   this patch.

Exact diff of the source (besides the added test module):

```diff
-    CannotDeserializeToml(PathBuf, basic_toml::Error),
+    CannotDeserializeToml(PathBuf, toml::de::Error),
-        let cargo_toml: RawCrate = basic_toml::from_str(&toml_str)
+        let cargo_toml: RawCrate = toml::from_str(&toml_str)
-        let config: I18nConfig = basic_toml::from_str(toml_str.as_ref()).map_err(|err| {
+        let config: I18nConfig = toml::from_str(toml_str.as_ref()).map_err(|err| {
```

```diff
-[dependencies.basic-toml]
-version = "0.1"
+# Sinter patch: basic-toml (RUSTSEC-2026-0374, unmaintained) replaced by toml,
+# the version already in Sinter's dependency tree. See SINTER-PATCH.md.
+[dependencies.toml]
+version = "0.8.23"
```

The tests run outside Sinter's build (Cargo cannot test a dependency that only
a procedural macro uses with `-p`): copy this directory, add an empty
`[workspace]` table to the copy's `Cargo.toml`, copy Sinter's `Cargo.lock`
next to it and run `cargo test --offline` there.

## How to drop it

When a released `i18n-config` (or `i18n-embed-fl` / `i18n-embed-impl` /
`age`) no longer depends on basic-toml and is otherwise acceptable:

1. Remove the `i18n-config` line from `[patch.crates-io]` in Sinter's
   `Cargo.toml` and delete `vendor/i18n-config/`.
2. Update the lockfile (`cargo update -p i18n-config`, or the crate that
   brings the new release), check that `cargo tree -i basic-toml` finds
   nothing, review every changed package of `Cargo.lock`, and regenerate
   `release/third-party/THIRD-PARTY-LICENSES` (`gen_third_party.py --write`).
3. Run the secrets / crypto tests and the full test suite.
