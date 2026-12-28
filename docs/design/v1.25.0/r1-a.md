# v1.25.0 R1, track A: tunnel, formal CT preparation, Jenkins, Tier R

Base: `work/v1.25.0` 5758da24. No product behaviour changed; one release tool, tests and documentation did.

## State

| # | Subject | State |
|---|---|---|
| 1 | The six fixes and the tests of disconnect, reconnect, expiry, cancellation and abnormal end | kept, unchanged. `approval.mode: auto` never skips the tunnel's approval: the tests of `a-tunnel.md` §3 were read and run again |
| 2 | A plain secret without a `sensitive` mark cannot be recognised and is returned | stated in the MCP reference, Tunnel Apply and ChatGPT guides (EN, JA), the security Skill (EN, JA), ADR 0005, `a-tunnel.md`; the test of `sinter_get_recipe` pins it |
| 3 | No external service is required | true: `sinter mcp` and Tunnel Apply need none, only `sinter serve` needs OpenAI's client and service, by its purpose. Said in the ChatGPT guide; a test keeps service names out of the MCP server and Tunnel Apply |
| 4 | Formal CT | runbook finished, with the Owner's steps in Japanese ([a-ct-runbook.md](a-ct-runbook.md) §3). **NOT RUN** |
| 5 | Jenkins | run with a real Jenkins: freestyle jobs (two deviations with known causes), then both documented pipelines as printed, all as expected ([jenkins-junit-check.md](jenkins-junit-check.md)) |
| 6 | Tier R failure | cause still unknown, **not solved**. The earlier explanation (a failing helper) is refuted for this test (`../v1.24.0/quality-items.md` §3) |

## Decisions taken here

- Jenkins first got only the plugin `junit` and what it requires, as briefed, so freestyle jobs with the same command and the same result plugin were
  used. The limit was lifted afterwards, and `ajenkins4` ran the documented pipelines with `workflow-aggregator`.
- The runbook lets the Owner enter the tunnel ID and the key with `sinter serve init`, not by hand into a file: the key is not shown, the file gets
  mode 0600, and the answer tells at once whether the key can read the tunnel. The agent never sees or reads it.
- `sinter serve` writes no file with the client's health address. The runbook finds the port with `ss` instead of adding an option.
- `release/run_unittest_shard.py` writes the reason of a failure at once. This does not explain the old failure; it keeps the next one readable.

## Tests on the development Mac (Apple silicon)

All passed, none ignored: `--lib operate::` 233 and `skills::` 33; the `b1_mode…` test of the binary; `approve_modes` 19, `mcp` 46,
`mcp_conformance` 8, `mcp_tunnel_sessions` 6, `serve_cli` 9, `serve_profiles_cli` 5, `serve_setup_cli` 9; `cli_vars`,
`dependency_semantics` and `json_contract` 50 together (they read the documentation); the release tests
`test_run_unittest_shard` and `test_check_versions` together 55, `test_acceptance_impact` 22. The site check `check-webmcp.mjs` passed; the
site itself was not built. `cargo fmt --check`, clippy with
`--all-targets -D warnings` and `check_versions.py --inventory` are clean. The whole suite was not run.

## Results on Linux (disposable VMs, Rocky Linux 9 x86_64, development build)

| VM job | Result |
|---|---|
| `ajenkins` | CT commands with a **stand-in** client and a synthetic key: all as written in the runbook. Jenkins part: no row ran (defect of the check script: no Jenkins URL set) although the job ended with 0 |
| `ajenkins2` | Jenkins rows 1 to 7, real Jenkins |
| `ajenkins3` | Jenkins row 6 again and the history of one recipe over three builds; the CT commands again, with `ss` without sudo |
| `ajenkins4` | Both documented pipelines, real Jenkins: 17 runs, all as expected but one, which was repeated with corrected test data |

Four VMs were created one after another and all removed; the reservation was released each time.

## NOT VERIFIED

- Everything with the real ChatGPT, OpenAI Platform and `tunnel-client`, including every screen named in the runbook and the times given there.
- GitLab; other versions of Jenkins and its plugins.
- The changed Rust tests on Linux (test code only; run on the Mac).
- The cause of the Tier R failure.

## Hand-over

- Before the RC: fill runbook §1 and the values of §3, and read OpenAI's pages again. `tunnel-client` was v0.0.23 on 2026-12-26.
- Owner decisions open: the approval text of the formal CT; P-1, P-2 and the frozen gateway as in `a-tunnel.md` §5.
