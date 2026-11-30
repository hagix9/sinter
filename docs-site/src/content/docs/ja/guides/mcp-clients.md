---
title: sinter mcp の使い方
description: 従来の 2025-03-26 プロトコルまたは 2026-07-28 プロトコルで MCP クライアントを sinter mcp につなぎ、読み取り専用プロファイルと operate プロファイルを選ぶ。
---

`sinter mcp` は stdio で動く Sinter の MCP サーバーです。v1.17.0 から、1 つの
プロセスが 2 つのプロトコル版に応答し、プロファイルが 2 つあります。このガイドは
使い方の説明です。ツールの一覧とセキュリティモデルは
[Core MCP リファレンス](/ja/reference/mcp/)を参照してください。

## 1 つのプロセスで 2 つのプロトコル版

| | 従来（legacy） | 新方式（modern） |
|---|---|---|
| 版 | MCP `2025-03-26` | MCP `2026-07-28` |
| クライアントの話し方 | `initialize` のあとに要求 | すべての要求の `_meta` に `io.modelcontextprotocol/protocolVersion` と `io.modelcontextprotocol/clientCapabilities` を付ける。ハンドシェイクなし |
| メソッド | `initialize`、`ping`、`tools/list`、`tools/call`、JSON-RPC バッチ | `server/discover`、`tools/list`、`tools/call`。`--skills` 指定時は `skills/list`、`skills/get`、`resources/list`、`resources/read`、`resources/directory/read` も |
| tool の結果 | `content[0].text` の JSON テキスト | 同じテキストに加えて `structuredContent`、`resultType`、キャッシュのヒント |
| Skills | なし | `--skills` 指定時（[MCP で Skills を使う](/ja/guides/skills/)） |
| 現在の主な利用者 | Secure MCP Tunnel 経由の ChatGPT、以前のクライアント | 2026-07-28 を実装したクライアント |

Sinter 側で版を選ぶ必要はありません。サーバーは要求ごとに版を読み取ります。
`initialize` を送るクライアントには、以前の Sinter と同じ動作をします（どの版を
求められてもプロトコル `2025-03-26`）。新方式の `_meta` を送るクライアントには
2026-07-28 の規則で応答します。`_meta` の版がそれ以外なら、エラー `-32022` と
対応版の一覧を返すので、クライアントは版を選び直せます。`server/discover` で
探りを入れる両対応クライアントには discover の結果が返り、新方式のまま使えます。

どちらの版でも提供しないもの: prompts、completion、logging、sampling、roots、
elicitation、subscriptions、Tasks 拡張。`ping` とバッチは従来の版だけにあります。
メソッドとエラーコードの全一覧と、それぞれの根拠は設計文書の conformance matrix
（`docs/design/v1.17.0/mcp-conformance.md`）にあります。

## クライアントの設定

stdio のクライアントは、サーバーをコマンドとして起動します。

```json
{ "mcpServers": { "sinter": { "command": "sinter", "args": ["mcp", "--targets-file", "/etc/sinter/targets.toml"] } } }
```

新方式のクライアントに Skills を提供するには、引数に `"--skills", "local"` を
加えます。stdout にはプロトコルのフレームだけを出し、診断は stderr に出します。

どのクライアントがどの版を話すかは時期によって変わります。Sinter の両対応
サーバーはどちらでも動きます。v1.17.0 で実施したのはローカルのテスト（stdio
上の従来・新方式・探りを入れるクライアントをスクリプトで再現したもの）だけで、
特定の他社クライアントでの検証済みとはしていません。

## プロファイル

### 読み取り専用（既定）

```sh
sinter mcp --targets-file /etc/sinter/targets.toml
```

読み取り専用の 8 つのツールです。レシピの検証・構造確認・plan、名前付き
ターゲットの一覧、名前付きターゲットへの SSH での plan と audit ができます。
apply、シェル、コマンド実行、秘密の復号はなく、ターゲットは管理者の targets
file にあるものだけです。ChatGPT の tunnel を含め、ほとんどの用途はこの
プロファイルで足ります。

### operate（Tunnel Apply）

```sh
sudo -u sinter-mcp sinter mcp --profile operate --targets-file /var/lib/sinter-mcp/targets.toml
```

要求だけを行うツールが加わります。クライアントは管理者が公開したレシピの apply
を依頼し、実行を追い、取り消しの希望を記録できます。承認や開始は決してできま
せん。承認は Owner が MCP の外で署名し、別の runner が実行します。operate
ポリシーで有効にしない限り使えず、`sinter-mcp` アカウントでだけ動き、sudo なしの
読み取り用 targets file が必要です。設定と全体の流れは
[Tunnel Apply](/ja/guides/tunnel-apply/) を参照してください。

## ChatGPT の tunnel 経由

[Secure MCP Tunnel 経由の ChatGPT](/ja/guides/chatgpt-tunnel/) では、`sinter
mcp` は公式 `tunnel-client` の子プロセスとして動きます。ChatGPT はそこで従来の
版を使い、この経路は変わっていません。tunnel が 2026-07-28 の要求、Skills、
operate のツールを ChatGPT まで中継するかは**検証していません**。tunnel は従来の
プロトコル専用として扱ってください。

## 表示されるエラー

| コード | 意味 |
|---|---|
| `-32700` | 行が JSON ではない |
| `-32600` | 要求オブジェクトではない（`method` がないなど）、空のバッチ、バッチ内の新方式の要求、`id` が `null` の新方式の要求、8 MiB を超えるメッセージ |
| `-32601` | その版にないメソッド（新方式の `_meta` なしの `server/discover`、`_meta` 付きの `ping`、`--skills` なしの Skills メソッドなど） |
| `-32602` | パラメータが不正: 未知の tool、`arguments` がオブジェクトでない、新方式の `_meta` の必須項目がない、未知の Skill やリソース、不正なカーソル |
| `-32022` | `_meta` のプロトコル版に対応していない。`data.supported` に `2026-07-28` が入る |

実行して失敗した tool（不正なレシピ、未知のターゲット、拒否される resource
type）は、JSON-RPC エラーではなく `isError: true` の結果を返します。
