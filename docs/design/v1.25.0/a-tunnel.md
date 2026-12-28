# Secure MCP Tunnel in v1.25.0 (Track A)

State: the defects of §2 are fixed, the tests of §3 are added, the formal CT is prepared and **NOT RUN**
([runbook](a-ct-runbook.md)). No connection to ChatGPT, OpenAI or a tunnel was made for this work.

## 1. Coverage

Paths: **M** `sinter mcp`, **S** `sinter serve`, **O** Tunnel Apply (request, approval, runner), **G** the separate
`gateway/` package. "new" marks a test of v1.25.0; "Linux" one that runs on Linux only.

| Subject | Enforced by | Proved by |
|---|---|---|
| Authentication | M: none, by design (ADR 0002 §8.4): whoever reaches the tunnel is one caller. S: the key only as a checked file (`serve::check_key_file_as`). O: `sshsig::check` with `allowed_signers`; account checks in `operate::accounts`. G: `auth.rs`, `oauth.rs` | S: `key_file_checks`, `g3_key_*`. O: `unsigned_approval_is_refused`, `forged_signature_is_refused`, `wrong_namespace_is_refused`, `revoked_signer_is_refused`, `operate_refuses_the_approver_and_runner_uids`. G: `mcp_auth_and_session_isolation` |
| Authorization | M: `--allow-tools` checked at each call; O: `principals` per target, policy digest bound to the approval | `tool_allowlist_is_enforced_at_call_time_on_both_eras_and_in_batches`, `serve_name_passes_the_profile_allowlist_to_mcp`, `c4_principal_not_allowed_*`, `policy_change_after_approval_is_refused` |
| Limits on targets | `targets.rs` (opaque names only), `operate/policy.rs`, pinned host key | `unknown_target_fails_closed_and_sanitized`, `host_tools_reject_connection_parameters`, `no_mcp_argument_can_name_an_arbitrary_host_or_profile`, `request_tool_rejects_connection_parameters`, `changed_host_key_is_refused_before_anything` |
| Secret protection | Redaction in `mcp.rs`; cleared environment in `serve::client_env`; `operate/tools.rs` | `canary_secrets_never_disclosed`, `f02_host_plan_redacts_text_diffs`, `no_stage_path_in_any_diagnostic`, `c3_mcp_views_and_ledger_name_no_principal`, `arguments_and_environment_carry_no_key` (Linux); new: `a_recipe_with_sensitive_values_is_not_returned`, `errors_of_the_operate_tools_name_no_directory_of_the_controller`, `a_staging_failure_does_not_name_the_directory` |
| Session separation | M keeps no state between messages; one process per tunnel, one store per profile. G: a session belongs to an account | `immutable_registry_across_requests`, `mt_requests_runs_withdrawals_and_cancels_of_another_store_are_not_found`, `oauth_cross_account_isolation`; new: `conversations_on_one_connection_and_after_a_reconnect_share_nothing` |
| Disconnect | M ends at end of input; O: runs belong to the runner, not to the connection | `sequential_requests_and_clean_shutdown`, G `caller_disconnect_cancels_owned_work`; new: the test above (a message cut off) and `a_server_killed_during_a_host_plan_leaves_no_manifest` |
| Reconnect | No handshake is needed by a new process; O: state is in the store | `e2e_request_approve_run_result`, G `restart_sessions_gone_identity_survives`; new: as for session separation |
| Abnormal end | S: SIGTERM, SIGKILL after 10 s, parent-death signal. O: claim before run, never run again | `a_client_that_ignores_sigterm_is_killed_after_10_seconds`, `the_death_signal_stops_the_client_when_serve_is_killed` (Linux), `crash_after_claim_is_claimed_no_run_and_never_rerun`, `crash_during_apply_is_indeterminate_after_restart_and_never_rerun` |
| Expiry | S: `--max-duration`. O: the runner's own clock. G: token and session lifetime | `time_limit_stops_and_exits_0` (Linux), `expired_approval_is_refused_on_the_runner_clock`, `mt_busy_host_is_retried_until_expiry_without_a_claim`, `oauth_expired_token_does_not_ride_session` |
| Parallel connections | M: sequential per process, own staging directory. O: one runner per store, host lock | `concurrent_staging_does_not_collide`, `c2_second_runner_cannot_start_while_one_runs`, `mt_host_lock_serialises_two_stores_on_one_host_under_two_aliases`; new: `parallel_tunnels_keep_their_tools_and_targets_apart` |
| Beyond the granted rights | No apply tool exists; refusals in `mcp.rs` and `operate/policy.rs` | `accept_risk_is_refused_through_the_tunnel`, `refused_manifests_never_reach_the_host`, `cancel_wish_alone_does_not_stop_anything`, `denied_and_unlisted_paths_are_refused`; new: `a_tool_call_without_an_id_records_nothing`, `a_host_tool_called_without_an_id_contacts_nothing`, `cancel_wishes_for_unknown_runs_are_limited` |

Known limits, not changed:

- One connection is served in order: a target that does not answer delays the other callers of the same tunnel until
  the SSH time limits end the call.
- A plain secret in a published file that nobody marked `sensitive` cannot be recognised and is returned by `sinter_get_recipe`. The
  user documentation (Tunnel Apply, ChatGPT tunnel, MCP reference), the security Skill and ADR 0005 say so.
- No test covers a real tunnel client, two clients on one tunnel ID, or an expired or revoked tunnel key.

## 2. Defects fixed

Each test failed on the code before the fix.

| Defect | Test |
|---|---|
| A `tools/call` without `id` ran the tool: it contacted a host or recorded an apply request, and nobody got the answer. The 2026-07-28 path already ignored it | `a_tool_call_without_an_id_records_nothing`, `a_host_tool_called_without_an_id_contacts_nothing` |
| A server killed during a host plan or audit left the client's manifest in the temporary directory | `a_server_killed_during_a_host_plan_leaves_no_manifest` |
| The answer named the staging directory when it could not be made | `a_staging_failure_does_not_name_the_directory` |
| Errors of the operate tools named the store and the recipe directories | `errors_of_the_operate_tools_name_no_directory_of_the_controller` |
| `sinter_get_recipe` returned values declared `sensitive`, against ADR 0005 §4.1 | `a_recipe_with_sensitive_values_is_not_returned` |
| A client could write any number of cancellation wishes for runs that do not exist | `cancel_wishes_for_unknown_runs_are_limited` |

## 3. `approval.mode: auto`

The mode is read by local commands only (`sinter apply`, `sinter approve`, `sinter backup restore`). Tests:

- `auto_mode_changes_no_answer_of_the_tunnel_server`: with `auto` in the working directory's `sinter.yaml` (valid and
  broken), the user settings and the environment, `sinter mcp`, started as `serve` starts it and once without the
  environment filter, gives the same bytes as without them. `serve` configuration has no such key.
- `auto_mode_approves_nothing_on_the_tunnel_path`: in a process where `auto` is in force for local commands, a request
  alone never runs, the approver is still asked, "no" signs nothing, and an unsigned approval is refused.
- `the_policy_and_the_request_tool_take_no_approval_mode`: the policy file and the request tool refuse such a key.
- `b1_mode_is_for_apply_only_and_the_remote_paths_never_read_it` (extended): no source of the remote paths, and none of
  the commands in `main.rs` that serve them, names the setting.
- Gateway `child_contract` (extended): neither `XDG_CONFIG_HOME` nor such variables reach `sinter mcp`, whose arguments
  are fixed and never include the operate profile. This test, like most of the gateway's, needs `--all-features`; without
  it, `cargo test` did not even compile `revocation_recheck`, whose `required-features` entry was missing and is added.

## 4. Dependence on one vendor

| Part | Depends on | Neutral route |
|---|---|---|
| `sinter mcp` (stdio) | Nothing; plain MCP | It is the neutral route: any local MCP client, also over the user's own SSH |
| Tunnel Apply | Nothing but OpenSSH signatures | Works with any client of `sinter mcp --profile operate` |
| `sinter serve`, named profiles, systemd units | OpenAI: `tunnel-client`, its options, tunnel ID and key | Optional. Not needed for the two rows above |
| `gateway/` (HTTPS, OAuth) | Nothing mandatory: issuer, audience and key URL are configuration; one tool definition carries an OpenAI `_meta` field that others can ignore | Exists as code with tests; production use is frozen (RW-007) |
| The formal CT | OpenAI, by its definition | None: it tests that one connection |

`the_mcp_server_and_tunnel_apply_name_no_outside_service` keeps the first two rows so. Cloudflare is needed by none of them. For a remote client other than ChatGPT there is no supported ready-made route
today: the gateway is frozen. A second tunnel vendor in `serve` would be a new trust boundary and is not started.

## 5. Owner decisions open

1. Decided: the formal CT is run at the v1.25.0 RC, without an exception. It still needs the approval text (runbook §7), a Linux
   x86_64 controller and the Owner's session (runbook §3).
2. Decided: `sinter_get_recipe` refuses a whole file with a `sensitive` declaration. Showing owed handlers in a tunnel plan is
   postponed until after v1.25.0.
3. The limit of 100 wishes for unknown runs is a constant; it could become a policy field.
4. P-1 (offer the MCP versions 2025-06-18 and 2025-11-25) and P-2 (`outputSchema`) stay undone until E0/E1 show a need.
5. A supported neutral remote route: leave the gateway frozen (assumed), or take it up again.

## 6. NOT VERIFIED, and what to run on Linux

- Everything with the real ChatGPT, the real `tunnel-client`, the OpenAI Platform and a Restricted key.
- Run on Linux (Ubuntu 24.04, disposable VM, development build, 2026-12-26): the whole test suite with the
  Linux-only tests, and the gateway with the real binary. `release/tunnel-smoke` (real accounts, SSH to localhost)
  first failed for `interpolated-mode`: the refusal was right, the table still expected an older wording. The table
  is corrected.
- To repeat on Linux x86_64 at the RC commit:

```sh
cargo test --locked --test serve_cli --test serve_profiles_cli --test serve_setup_cli
cargo test --locked --test mcp --test mcp_conformance --test mcp_tunnel_sessions --test approve_modes
cargo test --locked --lib operate::
cargo build --locked
SINTER_BIN="$PWD/target/debug/sinter" cargo test --locked --manifest-path gateway/Cargo.toml --all-targets --all-features
```

- `release/tunnel-smoke` on a disposable VM, with the RC binary.
