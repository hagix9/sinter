# Sinter patch of libssh2-sys 0.3.4

## Provenance

- Crate: the crates.io package `libssh2-sys` 0.3.4
  (`libssh2-sys-0.3.4.crate`, SHA-256
  `fce5a0b125f6aeac93b304b35f7f1e9f054aad29ddac57091928e41df3ccd233`).
- Crate source: `rust-lang/ssh2-rs` commit
  `a054e888561f3c8d161bac1ee735ab0e0ea60807`, path `libssh2-sys`
  (`.cargo_vcs_info.json`, kept unchanged).
- Bundled libssh2: upstream `libssh2/libssh2` commit
  `373022ad26bb8f6e446fcfe9dbcfee405f25d0bb` (master, 2026-11-06), present in
  `libssh2/`; `libssh2/include/libssh2.h` says version `1.11.2_DEV` (after
  the 1.11.1 release, before the next one). Every file kept under `libssh2/`
  is byte-identical to that commit (checked file by file against the upstream
  repository), except the Sinter changes and the upstream fixes of change 6.
- Licences, kept as shipped: the crate `MIT OR Apache-2.0`
  (`LICENSE-MIT`, `LICENSE-APACHE`); libssh2 BSD-3-Clause
  (`libssh2/COPYING`, `libssh2/LICENSES`). The patches are under the same
  terms.

History: Owner #83 vendored `libssh2-sys` 0.3.3 (libssh2 1.11.1 plus four
backported commits, `090f23d1`). Owner #84 found that this base lacks the
upstream fixes of CVE-2026-66033 and CVE-2026-66035 (pre-authentication,
reachable by a malicious server or a man in the middle before Sinter checks
the host key) and many other memory-safety fixes, and moved to 0.3.4 (Owner
decision, option A), re-applying the same changes.

The package is extracted unchanged except for the changes listed below, this
file, and the removal of files the build does not read. `build.rs` compiles
only `libssh2/src/*.c` with `libssh2/include`, and reads
`libssh2/src/libssh2_config_cmake.h.in` and `libssh2/libssh2.pc.in`; removed
from `libssh2/`: `.clang-tidy.yml`, `.editorconfig`, `.github`, `.gitignore`,
`CMakeLists.txt`, `Makefile.am`, `NEWS`, `README.md`,
`acinclude.m4`, `appveyor.sh`, `appveyor.yml`, `cmake`, `configure.ac`,
`docs`, `example`, `libssh2-style.el`, `m4`, `os400`, `scripts`, `tests`
(its OpenSSH test fixtures include throwaway private keys), `vms`. Every
remaining file is byte-identical to the package except `build.rs`,
`Cargo.toml`, `lib.rs`, `libssh2/src/channel.c`, `libssh2/src/packet.c` and,
for change 6 only, `libssh2/src/kex.c`, `knownhost.c`, `libssh2_priv.h` and
`transport.c`.
The PEM header strings in `libssh2/src/pem.c` and `crypto.h` are parser
constants, not keys.

## Why

libssh2 stores the value of an `exit-status` channel request in
`channel->exit_status` (`packet.c`) and `libssh2_channel_get_exit_status`
returns that field, which starts at 0. Upstream master (this snapshot) adds
`libssh2_channel_has_exit_status`, but the `ssh2` crate does not expose it,
and its `Channel::exit_signal` turns a signal name that is not UTF-8 into "no
signal". Measured over real SSH with the unpatched 0.3.4 sources (#84 M-01
fixture): a channel closed without exit information, an empty signal name, a
non-UTF-8 signal name (alone or next to `exit-status 0`), two different
statuses ending in 0, and a reported -1 followed by 0 all read as a
successful exit. Sinter treats any status outside 0..=255 and any reported
signal it cannot name as an unknown outcome (Indeterminate: not changed,
dependents and handlers not run, never re-run), never as success
(`src/executor.rs`, `classify_remote_exit`).

## Changes

1. `libssh2/src/channel.c`, `_libssh2_channel_open`: the new channel's
   `exit_status` is set to `-1` right after `SSH2_CALLOC` (#83).
2. `libssh2/src/packet.c`, `exit-status` request (#84):
   - a second `exit-status` that differs from the first, and a reported value
     of `-1` (0xFFFFFFFF, which would read as "none received"), set the field
     to `-2` (contradictory);
   - an `exit-status` request too short to hold the value sets it to `-2`
     (malformed), also after a valid one; upstream stored 0. The protocol
     error upstream reports for it is kept.
   - `exit_status_received` is set as upstream (only for a well-formed value).
3. `libssh2/src/packet.c`, `exit-signal` request (#84):
   - the name is kept only as printable ASCII: every other byte (NUL
     included) becomes `?`, so it is always valid UTF-8 and never "no signal";
   - a malformed request (no name, or a name longer than the packet) and an
     empty name are recorded as the empty name, a signal Sinter cannot name
     (upstream ignored the first and cleared the signal for the second); the
     protocol errors upstream reports are kept;
   - a previous name is freed only once the new one is allocated; on an
     allocation failure the previous name is kept and the session reports the
     error;
   - (#85, D-85-1, level 3) on an allocation failure the exit status is also
     set to -2 (unknown). Upstream, and level 2, recorded nothing: when the
     request had `want_reply` set, the reply sent afterwards overwrote the
     error code, so an earlier exit-status 0 read as a normal exit although a
     signal had been reported. -2 is never replaced by a later exit-status.
4. `libssh2/src/channel.c`: `int libssh2_sinter_exit_patch_level(void)`
   returns `3` (2 before #85 D-85-1); `lib.rs` declares it. Sinter calls it before every SSH
   connection (`src/executor.rs`, `require_patched_libssh2`) and refuses to
   connect unless it returns the level it requires. A libssh2 without these
   patches does not define the function, so Sinter cannot be linked against
   it.
5. `build.rs` and `Cargo.toml` (#84 H-01): only the bundled sources are ever
   built. Removed: the vcpkg lookup (MSVC; with the `vcpkg` build dependency),
   the `pkg-config` lookup of a system libssh2 (with the `pkg-config` and
   `semver` build dependencies, used only by it) and the
   `git submodule update --init` call. Setting `LIBSSH2_SYS_USE_PKG_CONFIG`
   is a build error, never a silent fallback; missing bundled sources are a
   build error. OpenSSL and zlib are found and linked exactly as upstream
   (`openssl-sys`, `libz-sys`, `DEP_*_INCLUDE`).

6. Upstream security fixes committed to libssh2 master after `373022ad`
   (#84), taken unchanged (the `src/` part of each commit, applied in this
   order; the result of the five files equals upstream `373022ad` with these
   commits cherry-picked), limited to code Sinter reaches:
   - `22bba2ef` kex: do not match pseudo KEX methods (`ext-info-c`,
     `kex-strict-*`) sent by the server (GHSA-92x4-f995-pjxq; before host-key
     verification);
   - `441ca6df` transport: reject packets with an empty payload (before
     host-key verification);
   - `44cd1c28` and its correction `abd822ee` knownhost: compare host keys
     with an explicit length (GHSA-vcj4-mjh7-vqrr; Sinter checks host keys
     with libssh2's known-hosts API);
   - `7be4b001` channel: no double adjustment of the read window on a
     repeated flush (GHSA-qjch-p85v-2w2r; exec channels);
   - `5a3462b1` kex: on a re-key, switch cipher / MAC / compression only in
     `kex_finish` (a server re-keying to another cipher crashed the client).
   The GHSA advisories were not published when checked (2026-12-12). Not
   taken: `3bf32257` (custom banner; Sinter sets none); private-key file
   parsing and signing (`41d8bb69`, `ba116d0e`, `e46fa4be`, `b2816ba7`,
   `6019f6f0`), whose input is the operator's own key file or a local
   OpenSSL failure, not the server; SFTP, WinCNG, libgcrypt, the agent reply
   cap and non-security changes. Remove these with the next `libssh2-sys` that
   contains them.

A real, single `exit-status` request still sets the field as before; nothing
else in libssh2 reads it. `exit-signal` names that are printable ASCII are
unchanged.

The algorithms Sinter allows are set by Sinter (`src/executor.rs`,
`SSH_KEX_ALGORITHMS` and the other lists) and did not change with 0.3.4; the
hybrid ML-KEM key exchanges this snapshot adds are not enabled.

## Verification

- `src/executor.rs` tests `the_linked_libssh2_is_the_patched_one` (calls the
  marker of the library linked into the test binary),
  `the_libssh2_exit_status_patch_is_in_the_build` (patch lines, bundled
  version, build script, `[patch.crates-io]`, path source in `Cargo.lock`)
  and `ssh_policy_matches_the_linked_libssh2`.
- `tests/ssh.rs` (real OpenSSH, Linux strict gate) and the #84 M-01 protocol
  fixture (real SSH connections to an isolated test server that sends each
  malformed or contradictory termination; evidence `odm-c84-*`).

## Maintenance

- Advisories / SBOM: the dependency is a path dependency, so registry-based
  scanners (cargo-deny, cargo-audit, OSV by crate name and checksum) do not
  match it, and crate-level advisories never cover the bundled C library.
  Identify it as crate `libssh2-sys` 0.3.4 (crates.io, checksum above) plus
  libssh2 commit `373022ad…` (version `1.11.2_DEV`) and the patches here.
  At every release, check RUSTSEC and OSV / GHSA (`libssh2-sys`, `ssh2`) and,
  by hand, libssh2 CVEs (NVD, the libssh2 security page and the upstream
  repository) against that commit, until the patch is removed.
- Security update of libssh2: take the new upstream `libssh2-sys` package (or
  libssh2 release), re-apply changes 1–5, keep the marker level unless the
  meaning of the patches changes (then raise it in both places), update this
  file and rerun the tests above, `tests/ssh.rs` on Linux and the M-01
  fixture (including a run with the unpatched sources, which must still show
  why each change is needed).
- Upstream status (checked 2026-12-12): no libssh2 release after 1.11.1;
  master has `libssh2_channel_has_exit_status`; `ssh2` 0.9.6 / 0.9.7 do not
  expose it and still turn a non-UTF-8 signal name into "no signal". Sinter
  stays on `ssh2` 0.9.6 (it requires `libssh2-sys` ^0.3.2).
- Removal condition: a released libssh2 that reports whether `exit-status`
  arrived and treats contradictory / malformed requests and empty or
  unreadable signal names as such, exposed by `libssh2-sys` / `ssh2`
  together with the raw signal name, and Sinter using it so that the same
  M-01 cases stay non-success. Then drop `[patch.crates-io]`, the direct
  `libssh2-sys` dependency and the marker check.
