# v1.25.0 R2, track C: state and hand-over

Design of item 2: `r2-cloud.md`. AWS Emulator, our own mock and a real service are named apart everywhere. **No real service was used for
a result in this file.**

## 1. State

| Item | State |
|---|---|
| Cloudflare, check with the real service | script, Owner's steps and plugin packages are ready and tested **against our mock only**; the integrating agent runs it after the Owner has stored a token |
| AWS Emulator: create, change, delete S3 buckets | works, feature `api-emulator-write`, plugin `aws_s3` 0.1.0; tested with the real AWS Emulator, never with AWS |
| Tunnel | nothing changed; section 3 |
| Licence of both plugin repositories | `MIT OR Apache-2.0`: licence files, metadata, manifests |
| Cloudflare writes | sketch only (`r2-cloud.md` section 9) |

Decisions taken here:

- Writes have a cargo feature of their own. `api` alone cannot write, also not to the emulator.
- `attest_writes` and `allow_delete` are new keys of `api.toml`. The approval of a write names the catalog, never the recipe alone.
- Only an exact list of three requests can be sent. A new write needs a change of Sinter, not only of a plugin.
- An answer that is lost, broken or not listed is *unknown* (exit 6), is not sent again and ends the run. A refused connection is *failed*.
- `apply --api` never reads an answer from a pipe. Without a terminal only the approval mode `auto` works.
- Tags are left out: they need a list of names and values, which plugin format 2 does not have.
- `aws_s3` is a new package beside `aws_s3_read`, so that a catalog attested for reading stays one that cannot write.

## 2. Results on Linux

Disposable Rocky Linux 9 x86_64 VMs, release builds of commit `2c8b9dc3`.

| Build | Size (bytes) | Crates | More than the build before |
|---|---|---|---|
| default | 25299360 | 188 | |
| `api` | 29332488 | 202 | ureq, ureq-proto, rustls, rustls-webpki, rustls-pki-types, webpki-roots, ring, untrusted, getrandom 0.2, http, httparse, bytes, percent-encoding, utf8-zero |
| `api-emulator-write` | 29398112 | 202 | no crate |

The strings of the writer (`ListVersionsResult`, `api_write_sending`) are in the third build only.

| Subject | Against | Result |
|---|---|---|
| `sinter apply --api` with `aws_s3`: create, change, delete, refusals, lost request, lost answer, SIGKILL, second runs | **AWS Emulator** 1.0.1406-1, Regions us-west-2 and eu-central-1 | 30 steps each, all as expected |
| reading with `aws_s3_read`, with both API builds | **AWS Emulator**, same | 24 steps each (four runs), all as expected |
| packets of Sinter that tried to leave the machine during these runs | packet filter of the VM | 0 |
| `check-real.sh` and the Owner's token script | **our mock** with made-up data, on Linux (port 443) and on the Mac | 7 tests each, passed |
| unit tests `plugin::` with `api-emulator-write` (15 of them for writes, with a mock) | our mocks | 589 passed, 1 ignored |
| commands of section 3 that need no gateway, default features | local | `serve_*` 20 + 6 + 9, `mcp*` 46 + 8 + 6, `approve_modes` 19, `operate::` 231, all passed |
| `plugin_cli` 33, `plugin_quickstart_docs` 2, lib `skills::` 33, `risk::` 120, `approval_mode` 12, `serve` 104, `mcp` 82 | local | passed; the page test first failed because of a text in this track's own Japanese page, which was corrected |
| `cargo fmt --check`, clippy `-D warnings` with default, `api`, all features | | clean |

The first emulator runs showed differences. All were in the test tool: wrong expectations, and a relay that did not cover an
emulator that closes the connection after its answer. No expectation about a refusal or about the state of a bucket was loosened.

## 3. Tunnel: what shows that R2 broke nothing

R2 track C changed no code of the tunnel, MCP, `serve`, the runner or the gateway. To run after the integration, on Linux x86_64 as an
ordinary account, default features:

```sh
cargo test --locked --test serve_cli --test serve_profiles_cli --test serve_setup_cli
cargo test --locked --test mcp --test mcp_conformance --test mcp_tunnel_sessions --test approve_modes
cargo test --locked --lib operate::
cargo test --locked --lib serve
cargo test --locked --lib mcp
cargo build --locked
SINTER_BIN="$PWD/target/debug/sinter" cargo test --locked --manifest-path gateway/Cargo.toml --all-targets --all-features
```

Then the smoke run with the release binary, on a disposable VM only (`release/tunnel-smoke/README.md`; the guest needs `attr` and an SSH server on localhost):

```sh
sudo env SINTER_TUNNEL_SMOKE_DISPOSABLE=yes python3 -I tunnel_smoke.py run --sinter ./sinter --sha256 "$(sha256sum sinter | cut -c1-64)" --out ./smoke-out
```

| Subject | Covered by |
|---|---|
| Authentication, keys | `serve_cli` (`key_file_problems…`, `client_problems…`), `serve_setup_cli` (`check_and_rotate_key`, `check_online…`); gateway `auth`, `auth_concurrency`, `revocation_recheck`, `oauth_http` |
| Separation of sessions | `mcp_tunnel_sessions` (`conversations_on_one_connection_and_after_a_reconnect_share_nothing`); gateway `isolation`, `abuse` |
| Targets | `mcp_tunnel_sessions` (`parallel_tunnels_keep_their_tools_and_targets_apart`), `mcp` (`unknown_target…`, `host_tools_reject_connection_parameters`, `startup_fails_closed_on_bad_targets_file`) |
| Approval | `operate::` (request, sign, cosign, expiry, replay, tampering), `approve_modes`, `mcp_tunnel_sessions` (`auto_mode_changes_no_answer…`); **smoke**: request, approver and runner as separate accounts, 11 cases |
| Secrets | `mcp` (`canary_secrets_never_disclosed`, `overlapping_profile_values…`), `serve_setup_cli` (`init_on_a_terminal_never_shows_the_key…`); gateway `secrets`, `logging`, `log_capture`, `p7_log_grep` |
| Disconnection | `mcp_tunnel_sessions` (`a_server_killed_during_a_host_plan…`); gateway `lifecycle`, `bounds` |
| Cancellation | `operate::` (`sign_cancel`, `cancel_during_apply…`, `c1_…`, `bd1_…`), `serve_setup_cli` (`ctrl_c_at_the_key_prompt…`); gateway `lifecycle` (`cancel_…`), `abuse` (`f03_…`) |
| Abnormal end | `operate::` (`crash_after_claim…`, `crash_during_apply_is_indeterminate…`, `bd1_crash…`), `mcp_conformance` |
| API plugins stay refused | `mcp` (`an_external_api_plugin_is_refused_by_every_manifest_tool`, `…_with_the_arguments_of_serve`) |

Not covered by any of these: the real ChatGPT, the real `tunnel-client`, the OpenAI platform. That is the formal CT. Its runbook
(`a-ct-runbook.md`) was read against R2: no fact in it changed, so it was not edited. Cloudflare is no part of the tunnel.

## 4. Not verified, and hand-over

- **NOT VERIFIED:** Cloudflare itself; AWS itself (not planned); the emulator on arm64, on Windows and in a Region other than the two used; a bucket with
  content that arrives between the last look and the delete (S3 refuses it by its own rule; only our mock was used for that answer);
  the tunnel smoke run and the gateway tests on this branch.
- **For the integration:** the feature is off by default, and no release build uses it. The third-party notice for `api` is unchanged, because no crate was added.
  No workflow builds `api` or `api-emulator-write`; what is known about them comes from the runs in section 2.
- **Open for the Owner:** whether `aws_s3` 0.1.0 is published with v1.25.0, since a released Sinter can only check it.
