# Sinter patch of libssh2-sys 0.3.3

## Provenance

- Crate: the crates.io package `libssh2-sys` 0.3.3
  (`libssh2-sys-0.3.3.crate`, SHA-256
  `0f5eb74291e8691cab524a01274a1b1e7742b1a94f29d8b101d8aadc8372c1cd`, the
  checksum recorded in Sinter's `Cargo.lock` before the patch).
- Crate source: `rust-lang/ssh2-rs` commit
  `1abdbdb031cfea7e9e3dca7980ea36845bba1da8`, path `libssh2-sys`
  (`.cargo_vcs_info.json`, kept unchanged).
- Bundled libssh2: the `libssh2-sys/libssh2` submodule of that commit,
  libssh2 commit `090f23d1852a0b62e081bd12c4d05adc1c4af47a` ("Fix
  sftp_symlink when getting SSH_FXP_STATUS response"), present in
  `libssh2/libssh2`; `libssh2/include/libssh2.h` says version `1.11.1_DEV`
  (after the 1.11.1 release, before the next one).
- Licences, kept as shipped: the crate `MIT OR Apache-2.0`
  (`LICENSE-MIT`, `LICENSE-APACHE`); libssh2 BSD-3-Clause
  (`libssh2/COPYING`). The patches are under the same terms.

The package is extracted unchanged except for the changes listed below, this
file, and the removal of files the build does not read. `build.rs` compiles
only `libssh2/src/*.c` with `libssh2/include` and reads
`libssh2/libssh2.pc.in`; removed from `libssh2/`: `.editorconfig`, `.github`,
`.gitignore`, `CMakeLists.txt`, `Makefile.am`, `NEWS`, `README.md`,
`acinclude.m4`, `appveyor.yml`, `ci`, `cmake`, `config.rpath`, `configure.ac`,
`docs`, `example`, `get_ver.awk`, `git2news.pl`, `libssh2-style.el`,
`m4`, `maketgz`, `os400`, `tests` (its OpenSSH test fixtures include
throwaway private keys), `vms`. Every remaining file is byte-identical to the
package except `build.rs`, `Cargo.toml`, `lib.rs`, `libssh2/src/channel.c` and
`libssh2/src/packet.c`. The PEM header strings in `libssh2/src/pem.c`,
`wincng.c`, `libgcrypt.c` and `os400qc3.c` are parser constants, not keys.

## Why

libssh2 stores the value of an `exit-status` channel request in
`channel->exit_status` (`packet.c`) and `libssh2_channel_get_exit_status`
returns that field. It keeps no flag saying whether the request arrived, and
the field starts at 0. The `ssh2` crate's `Channel::exit_status` never fails
and its `Channel::exit_signal` turns a signal name that is not UTF-8 into "no
signal". So, unpatched, a channel the server closed without `exit-status` and
`exit-signal`, with a malformed one, with two different ones, or with a
signal name that is not UTF-8 (alone or next to `exit-status 0`) read as a
successful exit (A-D1, Owner #83; the remaining cases found by the #84 M-01
protocol fixture). Sinter treats any status outside 0..=255 and any reported
signal it cannot name as an unknown outcome (Indeterminate: not changed,
dependents and handlers not run, never re-run), never as success
(`src/executor.rs`, `classify_remote_exit`).

## Changes

1. `libssh2/src/channel.c`, `_libssh2_channel_open`: the new channel's
   `exit_status` is set to `-1` right after `LIBSSH2_CALLOC` (#83).
2. `libssh2/src/packet.c`, `exit-status` request (#84):
   - a second `exit-status` that differs from the first, and a reported value
     of `-1` (0xFFFFFFFF, which would read as "none received"), set the field
     to `-2` (contradictory);
   - an `exit-status` request too short to hold the value sets it to `-2`
     (malformed), also after a valid one.
3. `libssh2/src/packet.c`, `exit-signal` request (#84):
   - the name is kept only as printable ASCII: every other byte (NUL
     included) becomes `?`, so it is always valid UTF-8 and never "no signal";
   - a name longer than the packet, and a request too short to hold a name
     length, are recorded as the empty name (a signal Sinter cannot name);
   - the length check cannot overflow; a previous name is freed only once the
     new one is allocated (upstream overwrote, and leaked, it); on an
     allocation failure the previous name is kept and the session reports the
     error.
4. `libssh2/src/channel.c`: `int libssh2_sinter_exit_patch_level(void)`
   returns `2`; `lib.rs` declares it. Sinter calls it before every SSH
   connection (`src/executor.rs`, `require_patched_libssh2`) and refuses to
   connect unless it returns the level it requires. A libssh2 without these
   patches does not define the function, so Sinter cannot be linked against
   it.
5. `build.rs` and `Cargo.toml` (#84 H-01): only the bundled sources are ever
   built. Removed: the vcpkg lookup (MSVC; with the `vcpkg` build dependency),
   the `pkg-config` lookup of a system libssh2 (with the `pkg-config` build
   dependency) and the `git submodule update --init` call. Setting
   `LIBSSH2_SYS_USE_PKG_CONFIG` is a build error, never a silent fallback;
   missing bundled sources are a build error. OpenSSL and zlib are found and
   linked exactly as before (`openssl-sys`, `libz-sys`, `DEP_*_INCLUDE`).

A real `exit-status` request still sets the field as before; nothing else in
libssh2 reads it. `exit-signal` names that are printable ASCII are unchanged.

## Verification

- `src/executor.rs` tests `the_linked_libssh2_is_the_patched_one` (calls the
  marker of the library linked into the test binary) and
  `the_libssh2_exit_status_patch_is_in_the_build` (patch lines, build
  script, `[patch.crates-io]`, path source in `Cargo.lock`).
- `tests/ssh.rs` (real OpenSSH, Linux strict gate) and the #84 M-01 protocol
  fixture (real SSH connections to an isolated test server that sends each
  malformed or contradictory termination; evidence `odm-c84-*`).

## Maintenance

- Advisories / SBOM: the dependency is a path dependency, so registry-based
  scanners (cargo-deny, cargo-audit, OSV by crate name and checksum) do not
  match it. Identify it as crate `libssh2-sys` 0.3.3 (crates.io, checksum
  above) plus libssh2 commit `090f23d1…` (version `1.11.1_DEV`) and the
  patches here. Check RUSTSEC (`libssh2-sys`, `ssh2`), OSV / GHSA
  (`libssh2-sys`, `ssh2`) and libssh2 CVEs / the libssh2 security page by
  hand at every release until the patch is removed.
- Security update of libssh2: take the new upstream `libssh2-sys` package (or
  libssh2 release), re-apply changes 1–5, keep the marker level unless the
  meaning of the patches changes (then raise it in both places), update this
  file and rerun the tests above, `tests/ssh.rs` on Linux and the M-01
  fixture.
- Upstream status (checked 2026-12-12): libssh2 `master` (not released; the
  latest release is 1.11.1) adds `libssh2_channel_has_exit_status`; the
  `ssh2` crate (0.9.7) does not expose it and still turns a non-UTF-8 signal
  name into "no signal". `libssh2-sys` 0.3.4 and `ssh2` 0.9.7 exist and were
  not taken (no update beyond the A-D1 / #84 fix was approved).
- Removal condition: a released libssh2 that reports whether `exit-status`
  arrived (and treats contradictory / malformed requests as such), exposed by
  `libssh2-sys` / `ssh2` together with the raw signal name, and Sinter using
  it so that the same M-01 cases stay non-success. Then drop
  `[patch.crates-io]`, the direct `libssh2-sys` dependency and the marker
  check.
