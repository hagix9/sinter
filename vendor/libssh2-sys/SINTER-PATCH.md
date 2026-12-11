# Sinter patch of libssh2-sys 0.3.3

Source: the crates.io package `libssh2-sys` 0.3.3
(`libssh2-sys-0.3.3.crate`, SHA-256
`0f5eb74291e8691cab524a01274a1b1e7742b1a94f29d8b101d8aadc8372c1cd`, the
checksum recorded in Sinter's `Cargo.lock` before the patch), extracted
unchanged except for the single change below, this file, and the removal of
files the build does not read. `build.rs` compiles only `libssh2/src/*.c` with
`libssh2/include` and reads `libssh2/libssh2.pc.in`; removed from `libssh2/`: `.editorconfig`, `.github`,
`.gitignore`, `CMakeLists.txt`, `Makefile.am`, `NEWS`, `README.md`,
`acinclude.m4`, `appveyor.yml`, `ci`, `cmake`, `config.rpath`, `configure.ac`,
`docs`, `example`, `get_ver.awk`, `git2news.pl`, `libssh2-style.el`,
`m4`, `maketgz`, `os400`, `tests` (its OpenSSH test fixtures
include throwaway private keys), `vms`. Every remaining file is byte-identical
to the package except `libssh2/src/channel.c`. The PEM header strings in
`libssh2/src/pem.c`, `wincng.c`, `libgcrypt.c` and `os400qc3.c` are parser
constants, not keys. Bundled libssh2:
`1.11.1_DEV`. Licences of the package and of libssh2 are kept as shipped
(`LICENSE-MIT`, `LICENSE-APACHE`, `libssh2/COPYING`).

## Change

`libssh2/src/channel.c`, `_libssh2_channel_open`: the new channel's
`exit_status` is set to `-1` right after it is allocated with `LIBSSH2_CALLOC`.

## Why

libssh2 stores the value of an `exit-status` channel request in
`channel->exit_status` (`packet.c`) and `libssh2_channel_get_exit_status`
returns that field. It keeps no flag saying whether the request arrived, and the
field starts at 0. A channel the server closed without `exit-status` and
without `exit-signal` (or with a signal name that is not UTF-8, which the `ssh2`
crate turns into "no signal") therefore read as a successful exit. With the
field starting at -1, Sinter treats any value outside 0..=255 as an unknown
outcome (Indeterminate), never as success (`src/executor.rs`,
`completion_from_exit_status`).

A real `exit-status` request overwrites the field as before; nothing else in
libssh2 reads it.

## Maintenance

- Advisories: the dependency is now a path dependency, so registry-based
  scanners may not match it. Check RUSTSEC / OSV for `libssh2-sys` and libssh2
  by hand at each release until the patch is removed.
- Remove the patch when an upstream release offers a way to tell whether the
  exit status was received; then drop `[patch.crates-io]` from `Cargo.toml`.
- The patched copy is what the build uses: `build.rs` links a system libssh2
  only when `LIBSSH2_SYS_USE_PKG_CONFIG` is set (never set by Sinter's builds;
  setting it would bypass the patch), and vcpkg only on MSVC targets. Its
  `git submodule update --init` call, made because `libssh2/.git` is absent,
  changes nothing (Sinter has no submodules; in a source archive it fails
  and is ignored).
- `src/executor.rs` test `the_libssh2_exit_status_patch_is_in_the_build`
  fails if the patch line, the `[patch.crates-io]` entry or the path source
  in `Cargo.lock` goes missing.
