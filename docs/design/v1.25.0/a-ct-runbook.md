# Formal CT for v1.25.0: runbook

**State: NOT RUN.** Nothing here has been observed with ChatGPT. Owner ruling: the formal CT is run at the v1.25.0 release
candidate; there is no exception any more.

Formal CT: the real ChatGPT calls Sinter through the Secure MCP Tunnel, and Sinter is the binary of the formal release
candidate (RC). A run with a mock, a stand-in client, or a macOS or development build is never the formal CT. The history is in
the v1.22.0 records (`31-PHASE4A-OWNER-ACTIONS-MCP.md`, `MCP-REINV-REPORT.md` §9).

Limits: one session, at most three hours, cost 0, one retry per configuration. No target, no apply and no approval is part of it.

- **E0**: the sample server built into OpenAI's own client. No Sinter. It tells whether a new tunnel plugin works in this account at all.
- **WC-0**: one read with a plugin that already works. The baseline.
- **E1**: the Sinter RC with the single tool `sinter_get_version`. This is the test.

The Owner's part is §3, in Japanese. The agent's part is §2 and §4.

## 1. Fixed only at the RC

Write these down before the session; without them it does not start.

| Item | Value |
|---|---|
| RC commit, and what `sinter --version` prints | |
| SHA-256 of the RC archive and of the `sinter` in it | |
| Linux x86_64 controller (`sinter serve` runs on Linux only) and who reserved it | |
| Official `tunnel-client`: version, SHA-256, how its origin was checked | |
| Names of the tunnel and of the two plugins (`ztc-<date>`, `ztc-e0-<date>`, `ztc-e1-<date>`; none contains "Sinter") | |
| What OpenAI's pages say that day about plans, and the plan of the account | |
| The SSH command the Owner will type to reach the controller, tried by the agent from the same Mac | |

A new RC needs a new run of E1.

## 2. Before the session (agent)

As the account that will run the test on the controller, called `ct` here; its home is `/home/ct`:

1. Put the RC binary at `/home/ct/bin/sinter` and the checked client at `/home/ct/bin/tunnel-client`, both mode 0755. Compare both
   SHA-256. The client comes from its GitHub release; its README describes the check (`SHA256SUMS.txt` and
   `gh attestation verify … --repo openai/tunnel-client`).
2. `/home/ct/bin/tunnel-client run --help`: every option of §4 exists in this version. If one does not, correct this file first.
3. `mkdir -m 700 /home/ct/ct`. It has to be empty: `init` never replaces a file.
4. Run the Linux tests of `a-tunnel.md` §6 on the RC commit.
5. Fill §1, and fill the four `<…>` values of §3 so that the Owner can copy each line.

## 3. Owner の操作（日本語）

全体で最大 3 時間。各手順の時間は、待ち時間を含まない目安で、実測ではありません。**費用、支払い方法、プラン変更、必要以上に広い権限の
画面が出たら、押さずに止めて、チャットで知らせてください。** 鍵の値、tunnel ID の全体、アカウント名は、チャットに書かないでください。
画面の写真は要りません。エラーが出たら、その文だけを文字で書いてください。

画面の表示名は、OpenAI の公開文書（英語、2026-12-26 に確認）によります。**実際の画面は、まだ誰も確認していません。** 日本語表示や更新で
名前が違うことがあります。意味が同じものが見つからないときは、推測で押さずに止めてください。

使う値（始める前にエージェントが埋めます）：

| 値 | 内容 |
|---|---|
| `<日付>` | 例 `20270110` |
| `<接続コマンド>` | Mac のターミナルから controller に入る `ssh …` の 1 行 |
| `<RC の版>` | E1 で表示されるはずの版 |
| `<既存の Plugin>` | WC-0 で使う、いま動いている Plugin と、その読み取りの依頼文 |

| # | 場所 | 操作 | 期待する結果 | 時間 | 違ったとき | その間・直後にエージェントがすること |
|---|---|---|---|---|---|---|
| 1 | チャット | §7 の文例をもとに、承認を自分の言葉で送る | エージェントが「準備済み」と、上の 4 つの値を返す | 5 分 | 値が欠けていれば始めない | §2 を終えておく |
| 2 | ブラウザー：`https://chatgpt.com/plugins` | 既存の Plugin の一覧を見る。何も変更しない | 使っている接続がいつもどおり並ぶ | 2 分 | 既存の接続に異常があれば中止 | 記録だけ |
| 3 | ブラウザー：`https://platform.openai.com/settings/organization/tunnels` | Tunnel を 1 本作る。名前 `ztc-<日付>`。対象に、ChatGPT で使う workspace を選ぶ | 一覧に `ztc-<日付>` が出る。tunnel ID（`tunnel_` で始まる）を写せる | 5 分 | 権限がないと出たら、組織の設定で自分に Tunnels の Read・Manage・Use が要る。反映に最大 30 分。待っても同じなら HOLD | 30 秒ほど待つ（作成直後は使えない） |
| 4 | ブラウザー：`https://platform.openai.com/settings/organization/api-keys` | 新しい鍵を作る。種類は **Restricted**、権限は **Tunnels の Read と Use だけ**。ほかは付けない | 鍵が一度だけ表示される。画面は手順 5 が終わるまで閉じない | 5 分 | Tunnels の権限が選べないときは、All の鍵や Admin key で代えずに HOLD | なし |
| 5 | Mac のターミナル | `<接続コマンド>` を入力して Enter。続けて、下の「手順 5 の入力」の 1 行を貼り付けて Enter。`Tunnel ID` と聞かれたら tunnel ID、`Restricted API key` と聞かれたら鍵を貼り付けて Enter（鍵は画面に出ない） | `check:` の 3 行がすべて `OK` で終わる（下の例）。`exit` で抜け、鍵の画面を閉じる | 5 分 | `FAILED` の行をチャットに書く（鍵は含まれない）。直後なら 30 分まで待って再確認。貼り間違いなら、エージェントが作られたファイルを消してからやり直す。接続できないときは中止 | 設定に「ツールは `sinter_get_version` だけ」を加え、`serve check --online` で再確認する。鍵ファイルの中身は読まない。その後 E0 を起動し「E0 開始」と知らせる |
| 6 | ブラウザー：`https://chatgpt.com/plugins` | 「E0 開始」の後に、＋ → **Add custom MCP server** → 名前 `ztc-e0-<日付>` → **Connection** で **Tunnel** を選び `ztc-<日付>` を選ぶ（なければ tunnel ID を貼る）→ 認証は「なし」（No authentication）→ 警告を読んで **I understand and want to continue** → **Create as a plugin** → できた Plugin を Install・接続する | 接続でき、ツールが 3 つ（`server_info`、`echo`、`uppercase`）出る | 10 分 | エラー文を文字で書く。エージェントの確認後、1 回だけやり直す。それでもだめなら **HOLD**。E1 には進まず手順 11 へ。＋ や項目自体がないときも同じ（プランか権限の問題で、プランは変えない） | 接続の様子を数字で記録 |
| 7 | ChatGPT の新しい会話 | 入力欄で `@` を打ち `ztc-e0-<日付>` を選び、「`server_info` を 1 回だけ呼んでください。ほかのツールは呼ばないでください。」と送る。答えが出たら「1」とチャットに書く。同じ会話でもう 1 回（「2」）。「再起動済み」の連絡の後、同じ会話で 3 回目（「3」）。別の新しい会話で 4 回目（「4」） | 4 回とも結果が出る。呼び出しの確認を求められたら、ツール名が `server_info` のときだけ許可する | 15 分 | 答えが出ない回は番号と表示文を書く。別のツールを呼ぼうとしたら許可しない | 各回の前後に呼び出し数を記録。2 回目の後に client を再起動し「再起動済み」と知らせる |
| 8 | ChatGPT | `<既存の Plugin>` で、読み取りを 1 回だけ頼む | いつもどおり答える | 3 分 | 動かなければ書く。ChatGPT 側の障害の可能性として記録する | E0 を止め、E1（Sinter の RC）を起動し「E1 開始」と知らせる |
| 9 | ブラウザー：`https://chatgpt.com/plugins` | 「E1 開始」の後に、手順 6 と同じ操作を名前 `ztc-e1-<日付>` で行う | 接続でき、ツールは **`sinter_get_version` の 1 つだけ** | 10 分 | エラー文を書く。1 回だけやり直す。ツールが 2 つ以上あれば、呼ばずに止める（FAIL） | 接続の様子を数字で記録 |
| 10 | ChatGPT の新しい会話 | 手順 7 と同じ 4 回を、`@ztc-e1-<日付>` と `sinter_get_version` で行う | 4 回とも `<RC の版>` が出る | 15 分 | 版が違う、答えが出ない、別のツールが動いたときは、そのまま書く | 手順 7 と同じ。最後に RC の SHA-256 を再確認し、E1 を止める |
| 11 | ブラウザー：手順 2・3・4 の各画面 | **今日作ったものだけ**を消す：Plugin 2 つ、Tunnel `ztc-<日付>`、鍵 | 手順 2 で見た既存の接続が変わらず残る | 10 分 | 消し方が見つからない、名前に確信がないときは、消さずに知らせる。鍵の失効だけは必ず行う（ファイルを消しても鍵は失効しない） | controller の鍵ファイルと設定を消し、残ったプロセスがないことを確かめ、結果（PASS・FAIL・HOLD）を報告する |

手順 5 の入力（1 行）：

```sh
/home/ct/bin/sinter serve init --config /home/ct/ct/serve.toml --client /home/ct/bin/tunnel-client --check-online
```

正しく終わったときの表示。この形は、代役の client と合成の鍵を使い、Linux で実際に確認しました（本物の OpenAI とではありません）：

```text
Tunnel ID (starts with tunnel_): （貼り付けた ID が見える）
Restricted API key (Tunnels Read + Use; input is not shown):
wrote /home/ct/ct/runtime-key (owner uid …, mode 0600, … bytes)
wrote /home/ct/ct/serve.toml (owner uid …, mode 0600, … bytes)
check: configuration, key file (not read), client and targets file: OK
check: tunnel-client doctor: OK
check: online lookup of the tunnel with this key: OK (via tunnel-client, api.openai.com)
```

`doctor` の行の下に `CHECK …` の行が続きます。最後の `next steps:` にある操作は、エージェントが行うので不要です。

まだ誰も見ていない画面についての仮定：

- このアカウントで **Add custom MCP server** を使える。OpenAI のヘルプは、対象を Business と Enterprise/Edu の Web 版とし、Business では管理者か
  所有者だけが作れると書いています。ほかのプランについては書かれていません。使えなければ E0 で分かり、HOLD になります。
- 認証に「なし」を選べる。文書には「認証を設定する」とだけあります。
- Tunnel と鍵の作成画面の細かい項目、Install のボタン、Plugin・Tunnel・鍵の削除の場所。文書に手順がないか、画像だけです。
- 読み取り専用のツールでも、呼び出しの確認が出ることがある。

## 4. What the agent runs

One client at a time, in a shell on the controller that stays open. `C=/home/ct/ct/serve.toml`, `B=/home/ct/bin`.

After the Owner's step 5 (`init` writes no `[mcp]` section when no targets file is given, so this is the only one):

```sh
printf '\n[mcp]\ntools = ["sinter_get_version"]\n' >> $C
$B/sinter serve check --config $C --online; echo $?        # 0
```

E0 (the tunnel ID is in `$C`; do not print it):

```sh
T=$(sed -n 's/^id = "\(.*\)"$/\1/p' $C)
$B/tunnel-client run --embedded-mcp-stub --embedded-mcp-server-name ztc-stub --embedded-mcp-listen-addr 127.0.0.1:0 \
  --control-plane.tunnel-id "$T" --control-plane.api-key file:/home/ct/ct/runtime-key \
  --health.listen-addr 127.0.0.1:0 --health.url-file /home/ct/ct/e0-url > /home/ct/ct/e0.log 2>&1 &
K=$!; sleep 3
U=$(cat /home/ct/ct/e0-url); curl -fsS "$U/readyz"
```

E1. `sinter serve` lets the client choose a free loopback port and writes no URL file, so look the port up:

```sh
$B/sinter serve --config $C --max-duration 1h > /home/ct/ct/e1.log 2>&1 &
P=$!; sleep 3; K=$(pgrep -P $P)
N=$(ss -Hltnp | sed -n "s/.*127\.0\.0\.1:\([0-9]*\) .*pid=$K,.*/\1/p"); U=http://127.0.0.1:$N
```

Before and after each call, and once after each connection:

```sh
curl -fsS "$U/metrics" | grep '^command_end_to_end_latency_milliseconds_count'
curl -fsS "$U/health/mcp"
```

That name was seen with `tunnel-client` v0.0.21. Check in E0 that it exists and rises with a call. If the version used has another name,
write that one down; if nothing counts calls, stop before E1 (HOLD).

Stop and restart (the PIDs recorded above; for E0 only `$K`):

```sh
kill -TERM $P; wait $P; echo $?                            # 0
kill -0 $P 2>/dev/null || echo gone; kill -0 $K 2>/dev/null || echo gone
```

At the end: SHA-256 of `$B/sinter` again, write down the figures of §6, then `rm -rf /home/ct/ct` (key, configuration, logs).

What was checked with these commands on 2026-12-26, on Rocky Linux 9 x86_64 with a development build of this branch's product code, a
**stand-in** for the client and a synthetic key (VM job `ajenkins`): `init` with `--check-online` on a terminal, the added section, `serve check`,
two starts of `sinter serve`, finding the port (there with `sudo ss`), one tool listed, the version returned twice per run, SIGTERM with exit 0 and no process left, the
time limit, and `serve check` without the key file (exit 2). The options of the real client were only compared with the public
documentation of v0.0.23; neither E0 nor any real connection was run.

## 5. Judgement

| Where | What is observed |
|---|---|
| ChatGPT (Owner) | Install and connect: yes/no and the error text; number of tools; each call: tool name, result |
| Client `/metrics`, before and after each call | Counts for `server/discover`, `initialize`, `tools/list`, `tools/call` |
| Client `/health/mcp`, exit code of `sinter serve` | State; 0 after a stop |
| Controller | RC SHA-256 again after the last call |

A call counts only if ChatGPT shows the result **and** the count of `tools/call` rose by one.

| Result | When |
|---|---|
| **PASS** | E1 with the RC binary: connected, one tool listed, all four calls correct and counted, the third after a restart; RC SHA-256 the same before and after. Judged from the evidence of this run only |
| **FAIL** | E0 worked and E1 did not, after one retry; or a wrong version, another tool listed or called, a secret shown, or a process left after the stop |
| **HOLD** | E0 did not work (the cause is outside Sinter; E1 is not run), the time ran out, a stop condition was met, or something in §1 is missing |

After "E0 worked, E1 did not", in the time that is left: the probe `mcp_probe.py` of the v1.22.0 evidence as the
server, first `--versions dual`, then `--versions modern`. If only `dual` works, the next step is the version
negotiation described as P-1 in `MCP-REINV-REPORT.md` §10 (not implemented).

With HOLD or FAIL the release needs a fix and a new run, or a new decision of the Owner for v1.25.0.

## 6. Evidence

Keep: the table of §1, times, the numbers per call, exit codes, error texts typed by hand, the result per
step. Do not keep: the key, the tunnel ID in full, account or workspace names, conversation links, client logs (`e0.log` and `e1.log` hold the
tunnel ID), screenshots (if one is unavoidable, the image rules of the project apply).

## 7. Approval text (example; the Owner writes it)

> v1.25.0 の正式 CT を `a-ct-runbook.md` のとおり承認します。範囲は E0、WC-0、E1 と、「E0 成功・E1 失敗」のときだけの probe です。
> RC は `<commit>`、`<SHA-256>`、controller は `<名前>`。エージェントは公式の `tunnel-client` を取得・照合し、controller で動かしてよい。
> 費用 0、3 時間まで、やり直しは各 1 回。

## 8. Sources

Public pages, read without a sign-in on 2026-12-26; read them again on the day: OpenAI's
[Secure MCP Tunnels](https://developers.openai.com/api/docs/guides/secure-mcp-tunnels),
[Connect to ChatGPT](https://developers.openai.com/plugins/deploy/connect-chatgpt),
[Connecting custom MCP servers in ChatGPT](https://help.openai.com/en/articles/12584461-connecting-custom-mcp-servers-in-chatgpt), and
README, `docs/configuration.md`, `docs/permissions.md`, `docs/troubleshooting.md` and `docs/end-user-guide.md` of
[`openai/tunnel-client`](https://github.com/openai/tunnel-client) at v0.0.23. They give 15 minutes in one place and 30 in another for a new
permission; this file uses 30.
