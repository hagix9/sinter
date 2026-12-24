# audit: running-state checks and detail levels

Status: **implemented on `work/v1.23.0` (Phase 2, corrected in Phase 2-R1), not released.** The contract is DESIGN §72; the purpose is DESIGN §1.7. This page
keeps the survey and the reasons.

## 1. 要約（日本語）

- レシピに `checks:` を書くと、`sinter audit` が稼働状態を確認する。plan と apply は何もしない。
- 結果は `PASS`、`UNHEALTHY`（異常。終了コード 7）、`NOT_CONFIRMED`（確認できない。strict で 8）。観測そのものができないときは `ERROR`（6）。DRIFT とは別に数える。
- 通常の表示では、正常な check は件数だけを出す（Owner 決定 2026-12-24、恒久）。
- 設定ファイルが、通知先サービスの最後の起動や再読み込みより新しいときは、宣言なしで `NOT_CONFIRMED` と出す（FR-038 の検出）。
- `--detail`（`-d`）は 1 行ずつ、`--full-detail`（`-dd`）は期待値・実測値・根拠。判定は変わらない。
- `--format junit` は、同じ結果を CI 向けの JUnit XML で出力する（DESIGN §72.6）。JSON 文書だけから作るので、判定・観測・秘匿は JSON と同じ。属性と要素は、Jenkins の xunit plugin の `junit-10.xsd` に合わせる。

## 2. Survey

A = there already, B = existing parts combined, C = small change, D = medium, E = large design change, F = not known well enough.

| Subject | Class | Where, or what it took |
|---|---|---|
| Package installed or absent | A | `audit_package` |
| Package version | A to show (dnf), E to require | The rpm answer already names it. A wanted version is a new contract of `package` |
| File existence, content, attributes | A | `audit_file_impl`, `compare_metadata` |
| Service active, enabled, masked | A | `audit_service` |
| Process | C, done | `/proc/*/exe`, no arguments |
| TCP and UDP listening | C, done | `ss`, found as the management-path check finds it |
| Listener belongs to the service | C, done | Control group of the unit and of each process |
| Interface and address | C, done | `ip -j addr show`: one whole list, looked at twice when it is not as declared |
| Reachability of a destination | C, done | One TCP connection from the target |
| DNS | C, done | `getent ahosts`: what the host itself would get |
| HTTP and HTTPS | C, done | One curl GET |
| Users and groups | A | `audit_user`, `audit_group` |
| Kernel parameters | A | `sysctl`: file, running value, value at boot |
| Mount and options | B, done | The parser of the `mount` probe |
| File newer than the service | C, done | Times already read, plus one `systemctl show` per service |
| Proof that a configuration is loaded | A for nginx and Apache, E in general | Differs per service |
| Validity of a whole live configuration | D, left out | A program per service; some read or write more than a check may |
| Agreement between resources, wider | F | No list of cases yet |

## 3. Decisions

| Question | Decision | Why |
|---|---|---|
| New resource types or one key? | One key, `checks:` | plan and apply would have to give every such resource a meaning |
| Extend `probes:`? | No | A probe feeds expressions and plan; a check gives a verdict |
| Is the port of a service derived from its files? | No | A guess would call customised settings wrong |
| A timeout to a declared destination | `UNHEALTHY` | The recipe says that it answers in that time |
| A newer file | `NOT_CONFIRMED` | Times do not prove what a process has read |
| Over MCP and the Tunnel | Refused | A caller could look around or connect through the target |
| Something is not in the answer | `UNHEALTHY` only when the answer is whole and without an error | A failed look is not a finding (audit A04) |
| The connection is lost | `ERROR`, exit 6 | The same as for a resource |
| Name of the fuller level | `--full-detail`, `-dd` | Owner decision; `-d` was free in every command |
| `--verbose` for detail? | No, `--detail` | `--verbose` is shared with plan and apply, has a project default and cannot be given twice |

## 4. Left for a later version

- Running a lost handler again at the next apply (FR-038). It needs state between runs or a rule that restarts a service because of a
  time; both change what apply does.
- A wanted package version, `sshd -t` and similar whole-configuration checks, checks in included files, a profile for MCP.
