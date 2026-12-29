---
title: Secure MCP Tunnel 経由の ChatGPT
description: OpenAI Secure MCP Tunnel を通して、ChatGPT を自分の読み取り専用 sinter mcp につなぐ。sinter serve または文書化された systemd unit を使う。
---

このガイドは、公式の OpenAI `tunnel-client` を使い、OpenAI の **Secure MCP
Tunnel** を通して ChatGPT を **ご自身の** [`sinter mcp`](/ja/reference/mcp/) に
つなぐ方法を説明します。`sinter serve` とその設定コマンドは Sinter v1.14.0 で
公開されました。

```text
ChatGPT（カスタム MCP アプリ: 接続 = Tunnel）
  → OpenAI Secure MCP Tunnel   （controller からの外向き HTTPS のみ）
  → 公式 tunnel-client         （sinter serve または systemd が起動）
  → sinter mcp                 （stdio の子プロセス。読み取り専用の 8 ツール）
  → 名前付き SSH ターゲット     （targets file にあるものだけ）
```

## これは何か、何ではないか

- **Core MCP**（`sinter mcp`）は読み取り専用のツールサーバーです。ツールは 8 つ
  で、apply もコマンド実行もなく、ターゲットは管理者の targets file にあるもの
  だけです。[MCP リファレンス](/ja/reference/mcp/)を参照してください。
- **`sinter serve`** は公式の `tunnel-client` をフォアグラウンドで起動するだけで、
  `tunnel-client` が `sinter mcp` を子プロセスとして動かします。listener を開かず、
  HTTP クライアントも持たず、tunnel の処理を実装せず、何も再起動せず、中央サーバー
  でもエージェントでもありません。起動して得られるのは読み取り専用ツールへの接続
  だけです。
- **WebMCP** はドキュメントサイトがブラウザに提供する読み取り専用の検索ツール
  です（[WebMCP リファレンス](/ja/reference/webmcp/)）。ホストやこの tunnel とは
  関係ありません。
- **このガイドの内容でホストを変更することはできません。** tunnel が運ぶのは
  読み取り専用の tool です。v1.17.0 からは任意の operate プロファイルで、
  クライアントが apply を*依頼*し、あなたが tunnel の外で SSH 署名により承認し、
  別の runner が実行できます（[Tunnel Apply](/ja/guides/tunnel-apply/)）。有効に
  しない限り使えず、tunnel を通した ChatGPT への中継は検証していません。

経路上に Sinter プロジェクトが運用するものはありません。Sinter の gateway、
relay、OAuth サーバー、アカウントデータベースは存在しません。

## 始める前に

- Linux の controller（ほかの OS では `sinter serve` は exit 3）。
- ご自身でインストールした公式の `tunnel-client`（Sinter は同梱・改変・
  ダウンロードしません）。
- OpenAI Platform でご自身が作成した既存の tunnel と、Tunnels Read と Use の
  権限を持つ Restricted API key。Sinter はどちらも作成できません。
- ChatGPT が plan と audit をしてよいホストを並べた
  [targets file](/ja/reference/mcp/#named-target--targets-file)（各ホストに
  `known_hosts` が必要）。
- ChatGPT 側で、接続先をこの tunnel にしたカスタム MCP アプリ（ご自身で追加）。

## ChatGPT でアプリをつなぐ

2026-12-13 に読んだ OpenAI の公式ページの内容です（変わることがあるので、
ご自身でも確認してください）:
[Connecting custom MCP servers in ChatGPT](https://help.openai.com/en/articles/12584461-connecting-custom-mcp-servers-in-chatgpt)、
[Connect to ChatGPT](https://developers.openai.com/plugins/deploy/connect-chatgpt)、
[Secure MCP Tunnels](https://developers.openai.com/api/docs/guides/secure-mcp-tunnels)、
[Add a custom MCP server](https://developers.openai.com/api/docs/guides/developer-mode)。

- **プランと設定。** ヘルプ記事が挙げているのは web 版の ChatGPT Business と
  Enterprise/Edu で、Plus と Pro には触れていません。workspace の設定、役割
  （RBAC）、管理者の選択によって、カスタムアプリを作れない、または使えない
  ことがあります。Plus のアカウントで新しいカスタム MCP アプリを作って使える
  かどうかは確定していません。Sinter はそれを保証せず、不可能だとも言いません。
- **Developer Mode。** 現在の Plugins の手順では、サーバーを Plugins から直接
  追加します。ヘルプ記事には、先に Developer Mode を有効にする必要はないと
  あります。
- **Tunnel の関連付け。** Tunnel は ChatGPT の workspace に関連付ける必要が
  あり、アプリを作る人には Tunnels の Read と Use の権限が必要です。
- **サーバー側を変えた後**（Sinter の新しい版、profile やツール一覧の変更）:
  Plugins でその接続を開いて **Refresh** を選び、ツール一覧が変わったことを
  確かめてから、**新しい会話**でもう一度試します。Sinter は `server/discover`
  と `tools/list` を即座に古いもの（`ttlMs` 0、`cacheScope` private）として
  返すので、client はそれらを取り直せます。それでも ChatGPT は、Refresh する
  まで自分の snapshot を使い続けることがあります。
- **アプリの作り直しに頼らない。** アプリを削除して追加し直すことは、確実な
  解決策ではありません。正常に動いているアプリを削除する必要もありません。
- **Tunnel がつながっても、ツール呼び出しが成功したとは限らない。**
  `tunnel-client` が接続し、ChatGPT がサーバーを発見してツール一覧を取得した
  ことは、ChatGPT がツールを呼び出すことを示しません。実際の呼び出しは別に
  確かめてください。新しい会話で `sinter_get_version` を頼み、client の
  `/metrics`（`request_method="tools/call"` の `command_end_to_end_latency_milliseconds_count`）を見ます。

## 誰が使えるか

stdio サーバーには、ユーザー、ワークスペース、接続の識別情報が届きません。
ChatGPT からこの tunnel を使える人は全員、同じ targets file に対して同じ読み取り
専用の権限を持ちます。Sinter は ChatGPT ユーザーの認証も認可も追加しません。
境界は OpenAI 側にあります（組織の Tunnels Use 権限と、tunnel のワークスペース）。
利用者ごとに権限を分けたい場合は、tunnel、targets file、OS ユーザーを分けて
ください。v1.17.0 からは名前付きプロファイルでこの構成を扱えます
（[複数の tunnel](/ja/guides/multi-tunnel/)）。

## 設定と実行

1. 設定ファイルと鍵ファイルを書きます（ターミナルで実行。鍵はエコーなしで読み、
   0600 のファイルに保存します。設定ファイルには鍵を書かず、既存のファイルは
   置き換えません）。

   ```bash
   sinter serve init --client /usr/local/bin/tunnel-client --targets-file /etc/sinter/targets.toml
   ```

   tunnel ID（識別子で、秘密ではありません）と鍵を尋ね、検査と
   `tunnel-client doctor` を実行します。`--check-online` を付けると、鍵で tunnel
   を読めるかを公式クライアントにも確かめさせます。

2. 起動も書き込みもせずに、いつでも設定を確認できます。

   ```bash
   sinter serve check --online
   ```

3. 必要な間だけ、フォアグラウンドで接続を開始します。

   ```bash
   sinter serve --max-duration 1h
   ```

   Ctrl+C、`SIGTERM`、`SIGHUP`、`--max-duration` の終了で停止します（10 秒後に
   `SIGKILL`）。exit 0: 要求どおり、または制限時間で停止。2: 設定が不正で何も
   起動していない。3: クライアントを起動できなかった、または自分で終了した。

4. 鍵を替えるときは `sinter serve rotate-key`。

`sinter serve` は何かを起動する前に、設定ファイル、鍵ファイル（通常ファイルで、
非公開、自分の所有。内容は読みません）、クライアントの実行ファイル、targets file
を確認します。クライアントには許可リストだけの空の環境を渡すので、鍵が環境変数
を通じてクライアントや `sinter mcp` に届くことはありません。

## systemd で動かす

1 台の controller で複数の tunnel を動かす場合は、テンプレートユニット
`sinter-tunnel@.service` がインスタンスごとに名前付きプロファイルを 1 つ動かし
ます（`sinter serve --name %i`）。[複数の tunnel](/ja/guides/multi-tunnel/) を参照してください。
以下の単一ユニットは変わりません。

`contrib/systemd/sinter-tunnel.service` は、`sinter serve` を使わずに公式
クライアントを直接動かし、鍵は systemd の credential として渡します。`[Install]`
節がないので起動時には始まりません。明示的に開始・停止してください
（`systemctl start sinter-tunnel`、`systemctl stop sinter-tunnel`）。
`sinter serve init --systemd`（root で実行）は鍵を `LoadCredential=` 用に root
所有で保存し、値を埋めた unit を表示します（インストールはしません）。unit の
先頭に書かれたプレースホルダーをすべて置き換えてからインストールしてください。

| プレースホルダー | 値 |
|------------------|----|
| `<SERVICE_USER>` | 両方のプロセスを動かす、専用の非特権ユーザー |
| `<KEY_FILE>` | Restricted key（Tunnels Read + Use）を書いたファイル。systemd が credential としてサービスに渡す |
| `<TUNNEL_CLIENT>` | 公式 `tunnel-client` の絶対パス |
| `<TUNNEL_ID>` | tunnel ID 全体（`tunnel_` で始まる） |
| `<SINTER_BIN>` | `sinter` バイナリの絶対パス |
| `<TARGETS_FILE>` | targets file の絶対パス |

**再起動の挙動。** unit は `Restart=always` です。一度開始すると、
`systemctl stop sinter-tunnel` を実行するまで、正常終了（status 0）を含めて
終了するたびに再起動します。そのため接続はクライアント 1 回分より長く続きます。
これは接続時間を厳密に区切ることより自動復旧を優先した設定です。クライアントの
終了で接続も終わらせたい場合は、代わりに `Restart=no`（制限時間として
`RuntimeMaxSec=` を併用してもよい）を使ってください。この構成は実機で確認して
いません。`tunnel-client` v0.0.19 以降は、終了した `sinter mcp` の子プロセスを
クライアント自身が再起動します（実機では未確認）。

## 確認済みのことと未確認のこと

v1.25.0（2026-12-29）では、ChatGPT Plus、Rocky Linux 9 x86_64 の controller 上のリリース成果物、`tunnel-client` v0.0.23 で
接続を 1 回試験しました。公開したツールは `sinter_get_version` だけで、ChatGPT から呼び出し、`sinter serve` の再起動後も
呼び出せました。v1.25.0 で試験していないもの: ChatGPT からの `plan`・`audit`・`apply`、長時間の接続、自動の再接続、
ほかのプラン、接続元のネットワークを制限した Tunnel。

`CHANGELOG.md` の v1.14.0 の項より:

- v1.14.0 の公開前に開発ビルドで 1 回確認しました。一時的な Ubuntu 24.04
  x86_64 の controller 1 台、`tunnel-client` v0.0.21 で、ChatGPT が
  `sinter_get_version`、`sinter_list_targets`、`sinter_validate_manifest`、
  `sinter_inspect_manifest`、`sinter_plan_host`、`sinter_audit_host` を実ターゲット
  1 台に対して呼び出し、Ctrl+C で exit 0 となり、プロセスは残りませんでした。
- 設定コマンドは実際の Restricted key で 1 回確認しました（`init --check-online`、
  `check --online`、`rotate-key --check-online`）。
- 未確認: 公開されたビルドそのものの実機での動作、ほかの controller の
  ディストリビューション、`init` が書いた設定での ChatGPT からの呼び出し、
  クライアント検査の失敗時に HTTP ステータスを読む処理（修正後）の実サービス
  での動作、`tunnel-client` v0.0.21 での systemd unit（それ以前に Sinter v1.5.2 と
  `tunnel-client` v0.0.16 で確認済み）。

## 制限

- 異常終了の後にすべてのプロセスが終わることは保証しません。tunnel ID ごとの
  ロックはありません（1 つの tunnel につき 1 インスタンスで運用してください）。
  ユーザーごとの認可はありません。
- 読み取り専用のツール一覧、名前付きターゲットのモデル、必須の `known_hosts`、
  秘密情報の参照の拒否は `sinter mcp` のものそのままです。
- `sensitive` の印がない平文の秘密は見分けられず、応答に含まれて ChatGPT に届く
  ことがあります（[セキュリティモデル](/ja/reference/mcp/#セキュリティモデル)）。
- `sinter serve` には OpenAI のクライアントとサービスが必要です。この接続が
  OpenAI のものだからです。Sinter のほかの部分には必要ありません。`sinter mcp` は、
  読み取り専用のツールも [Tunnel Apply](/ja/guides/tunnel-apply/) も、外部の
  サービスなしで、ローカルの MCP クライアントから stdio で使えます。
- このガイドは企業のセキュリティレビューではありません。組織としてのレビューは
  別の判断です。
