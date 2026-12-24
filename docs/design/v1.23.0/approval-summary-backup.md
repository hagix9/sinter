# Approval modes, closing summary, backups per host, audit scope

Status: **implemented on `work/v1.23.0`, not released.** The contracts are DESIGN §43.4 (approval modes) and
§40.12 (backup directories); this page keeps the reasons and what was left out.

## 1. 要約（日本語）

- `sinter approve` の尋ね方を、承認する人が選べる（strict / short / confirm / auto）。既定は従来どおり strict。
- `plan`・`apply`・`audit` の最後に、ホスト別の集計と対象の一覧を出す。JSON と MCP は変えない。
- `backup.timestamp` で保存先の並べ方を選ぶ。書かなければ v1.22.0 と同じ。`false` は同じ状態を 1 つだけ残す。
- audit は「構成が一致しているか」を見る。稼働中の正常性は見ていないことを、出力と文書に明記した。

## 2. Decisions

| Question | Decision | Why |
|---|---|---|
| Where is the approval mode set? | The approver's own user settings file or `--mode` | A recipe, project file, inventory or target may come from somebody else; none may make an approval easier |
| What is the default? | `strict` | Nobody's approval becomes easier by an update |
| Which requests keep a code in `confirm` and `auto`? | Class R or C, accepted risks, and any request whose class cannot be read | They can cut the connection or weaken a safety rule; a habitual `y` is not enough |
| Is the 4-character code a secret? | No. It only shows that the screen was read | The binding is the full digest in the approval, checked again by `apply` |
| Default backup layout | Unchanged | Scripts and habits know `<store>/<run-id>/` |
| When are two states the same? | Only when everything compared is equal and could be read | A backup that is not taken cannot be made up for |
| Old copies | Dated, never deleted | Pruning needs a rule only the operator can give |
| Who stores? | The managed host | A central store would collect every host's secrets in one place |
| Summary in JSON? | No | The document already has all of it; adding would change a contract for no gain |

## 3. Left out, with reasons

- **Repeating a lost handler** (FR-038): needs state kept between runs. Now the text says which handlers did not run and that the
  next apply does not make up for them.
- **Running-state checks in `audit`**: built in Phase 2, see [audit-checks.md](audit-checks.md). As written in Phase 1: (the purpose is DESIGN §1.7), candidates in this order: (1) configuration newer than the service's start or reload;
  (2) declared listening address and the process that holds it; (3) a declared `tcp` or `http` check from the host itself;
  (4) the whole configuration's validity, `sshd` first. All opt-in and read-only, no arbitrary command, a state that could not
  be read is "unknown" and never "good", and separate from DRIFT. Open for the Owner: whether an abnormal running state exits
  with 7, like drift and told apart in JSON (recommended), or with a new code.
- **Pruning and restoring backups**: described as steps by hand.
