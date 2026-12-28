---
title: Core MCP
description: sinter mcp — stdio経由でSinterの操作を観測する読み取り専用のModel Context Protocolエンドポイント。
---

Core MCPはSinterのオペレーショナルなMCP surfaceです: `sinter mcp`が
stdio上で動作する最小限のstrictly **読み取り専用**なMCP（Model Context
Protocol）エンドポイントを提供し、MCP対応クライアントやエージェントが
recipeの検証、構造の確認、supplied-factsターゲットへのplan、実ホストの
named targetへの観測を行えます — いかなる変更も行いません。

本サイトの**ドキュメント WebMCP**とは無関係です。WebMCPはブラウザ側の
機能で、ドキュメントページの検索のみを行います。Core MCPはSinter自身の
操作を公開します。

## サーバの起動

```sh
sinter mcp                          # ターゲットなし。host toolはfail closed
sinter mcp --targets-file targets.toml
```

トランスポートはstdin/stdout上のnewline-delimited JSON-RPC 2.0です。
stdoutはプロトコルフレームのみを運び、diagnosticはstderrへ出力されます。

プロトコルリビジョン（v1.17.0 から）: 1つのプロセスで両方の世代に
応答します。

- **従来の `2025-03-26`**（変更なし）: `initialize`、`ping`、`tools/list`、
  `tools/call`、JSON-RPC batch、`notifications/*`。Secure MCP Tunnel 経由の
  ChatGPT と従来のクライアントはこの経路を使います。
- **`2026-07-28`**: すべての要求が `_meta` の
  `io.modelcontextprotocol/protocolVersion` と
  `io.modelcontextprotocol/clientCapabilities` を持ちます。メソッドは
  `server/discover`、`tools/list`、`tools/call`（結果に `resultType` と
  `structuredContent` が加わる）と、`--skills` を指定したときの Skills
  拡張です。この経路では `ping`、batch、logging、sampling、roots、tasks は
  提供しません。別の版を指定した要求にはエラー `-32022`（対応版を含む）、
  必須の `_meta` がない要求には `-32602` を返します。
- `_meta.progressToken` を付けた `tools/call` には、開始と終了の 2 回、
  大まかな progress 通知を送ります。要求は 1 つずつ処理するため、
  `notifications/cancelled` は受け付けますが効果はありません。

両方の版の使い方とエラーコード: [sinter mcp の使い方](/ja/guides/mcp-clients/)。

## Skills（`--skills`）

```sh
sinter mcp --skills local                 # ローカルの stdio クライアント向け
sinter mcp --skills tunnel                # トンネルに見せてよい範囲
sinter mcp --skills local --skills-registry /path/to/registry
```

`--skills` を指定すると、`2026-07-28` のクライアントに MCP Skills 拡張
（`io.modelcontextprotocol/skills`、段階は **Beta**）を提供します:
`skills/list`、`skills/get`、`resources/list`、`resources/read`、
`resources/directory/read`。提供するのは Sinter の組み込み Skills
（namespace `sinter`）と、管理者の registry のうち有効で scope が合う
namespace です（`local` は scope `local` と `tunnel` を、`tunnel` は scope
`tunnel` だけを提供）。各 Skill のエントリーには、すべてのファイルの
SHA-256 digest とサイズが、実際に返すバイト列から計算して載ります。

Skills は参照情報です。提供しても権限は与えず、何も承認せず、tool も
有効にしません。tool は 8 つの読み取り専用 tool のままです。クライアントの
対応状況はさまざまです（ADR を参照）。従来のクライアントには Skills は
見えません。外部 Skills の取り込み、スコープ、資格情報スクリーニング:
[MCP で Skills を使う](/ja/guides/skills/)。

operate プロファイル（`--profile operate`、既定は無効）は、Owner が承認する
apply のための要求専用 tool を加えます。[Tunnel Apply](/ja/guides/tunnel-apply/)
を参照してください。以下の tool の表は既定の読み取り専用プロファイルの
ものです。

クライアント設定例（stdioサーバ）:

```json
{ "mcpServers": { "sinter": { "command": "sinter", "args": ["mcp"] } } }
```

## ツール

8つのツールはすべて読み取り専用です。apply、exec、shellツールは
意図的に存在しません。すべてのツールに MCP annotation
`readOnlyHint: true`、`destructiveHint: false`、`openWorldHint: false` が付いています。

| ツール | 目的 |
|--------|------|
| `sinter_get_version` | crateバージョンとread-only capabilityの表明。 |
| `sinter_classify_platform` | `/etc/os-release`の内容からプラットフォームを分類（family、package backend）。実際のplatform modelを使用。 |
| `sinter_validate_manifest` | 実際の`load_model`パーサでrecipeテキストを検証。構造化されたdiagnosticsを返す。レシピに警告があれば`warnings`も返す（`sinter validate`と同じ内容）。 |
| `sinter_inspect_manifest` | recipeの構造的サマリ: resource identity、type、依存関係、sensitive flag。値は返しません。 |
| `sinter_plan` | **supplied-facts**なターゲットスナップショット（`ubuntu2404`、`ubuntu2604`、`rocky9`、`rocky10`）に対してrecipeをplan。in-processのscripted targetを使用 — 実際のplanningコードを使いますが、SSHも実ホストも使わず、`Mode::Plan`のみ。 |
| `sinter_list_targets` | 管理者が設定したSSHターゲットプロファイルのopaqueな名前を一覧（名前のみ — 接続情報は返しません）。 |
| `sinter_plan_host` | **named** SSHターゲットプロファイルに対してrecipeをplan。productionの`Mode::Plan`パスによる実ホストの読み取り専用観測。 |
| `sinter_audit_host` | named SSHターゲットがrecipeを満たすかを、productionの`run_audit`パスで監査。`no_drift`/`drift`とリソースごとの`PASS`/`DRIFT`/`NOT_AUDITABLE`/`NOT_APPLICABLE`/`ERROR`詳細を報告。 |

## ツールの引数

8つのツールの入力スキーマはすべて`additionalProperties: false`を宣言して
います。サーバがこれを強制するのは2つのhost toolだけで、ほかの6つは
互換性のため、知らない引数を従来どおり無視します。

| ツール | 引数 | 未知の引数 |
|--------|------|------------|
| `sinter_get_version` | なし | 無視 |
| `sinter_classify_platform` | `os_release`（必須）、`arch`、`hostname` | 無視 |
| `sinter_validate_manifest` | `manifest`（必須） | 無視 |
| `sinter_inspect_manifest` | `manifest`（必須） | 無視 |
| `sinter_plan` | `manifest`、`target`（4つのスナップショットのいずれか。必須）、`sudo`（スナップショット上でsudoを模擬。SSHなし） | 無視 |
| `sinter_list_targets` | なし | 無視 |
| `sinter_plan_host` | `manifest`、`target`（プロファイル名。どちらも必須） | 何かを読む・接続する前に**拒否** |
| `sinter_audit_host` | `manifest`、`target`（プロファイル名。どちらも必須） | 何かを読む・接続する前に**拒否** |

8つ以外のツール名は、何かを実行する前に拒否されます。

## Named target（`--targets-file`）

`--targets-file`は管理者が所有するSSHプロファイルのTOMLレジストリを
指します。起動時に一度だけ読み込まれ、稼働中はimmutableです:

```toml
[targets.web01]
host = "web01.example.com"
port = 22                                        # 省略可、デフォルト22
user = "deploy"
known_hosts = "/secure/path/known_hosts"
identity_files = ["/secure/path/id_ed25519"]     # 省略可
sudo = false                                     # 省略可の権限ポリシー

[targets.db01]
host = "10.0.0.20"
user = "ops"
known_hosts = "/secure/path/known_hosts"
sudo = true
```

- プロファイル名: `[A-Za-z0-9_-]`、英数字で開始、最大64文字。
- ファイルがない、読めない、malformed、構造的に不正な場合、
  `sinter mcp`は起動時に中断します — 部分的なレジストリで動作しません。
- `--targets-file`なしの場合、host toolは登録されますがfail closedです:
  `sinter_list_targets`は空リストを返し、host呼び出しは
  `unknown target`を報告します。
- `identity_files`を省略または空にした場合、既存のSinter SSH認証動作に
  従い、デフォルトのidentity解決を使うことがあります。認証を無効化する
  ものではありません。
- `probe_paths = ["/srv/app/**", ...]`（*v1.18.0 から*、省略可）: レシピの
  [probe](/ja/reference/recipe-format/)が、この target で
  `sinter_plan_host` と `sinter_audit_host` を通して観測してよい絶対パスの glob
  （最大 64 個）。空または省略（既定）では、型を問わず probe を許しません。`package` と
  `service` の probe はパスを持たず `probe_paths` で範囲を決められないので、
  `probe_paths` があっても MCP では拒否します。範囲の中でも、operate の
  policy が常に拒否するパス（`/etc/ssh/**`、`.ssh`、sudoers、アカウントのデータベース）、
  `read` と `digest` は拒否し、probe は `when` の中でだけ読め、probe の値は返しません。
  `when` の結果（skip したリソース）は返るので、MCP のクライアントに有無を知られて
  よいパスだけを書いてください。

## planとauditの違い

- `sinter_plan_host`は「何が変わるか」を答えます — 観測のみの
  非権威的なpreview。
- `sinter_audit_host`は「ターゲットが現在recipeを満たすか」を答えます —
  リソースごとのcompliance/drift分類。観測のみ。

どちらもnamed targetへの実SSH観測であり、終始読み取り専用です。

どちらも`systemctl daemon-reload`を実行することはありません。plan出力
（`sinter_plan`と`sinter_plan_host`）には、追加的なトップレベルの
`manager_reloads`リストが加わります。これはapplyが行うreloadの一覧で、各
エントリはphaseが`planned`、executionが`not_run`、`unknown: true`です。
保留中のsystemd入力の変更に依存するserviceのユニットは、「変更なし」ではなく
unknown（applyでのマネージャ同期まで保留）として報告されます。
`sinter_audit_host`は、保留中のマネージャreloadを独立した`manager_reload`
drift次元として報告します。
[service](/ja/reference/resources/service/#マネージャの自動同期)と
[JSON出力の契約](/ja/reference/cli/#json-出力の契約)を参照してください。

## resource typeの対応状況

各組み込みresource typeは、5つのmanifestツール（`sinter_validate_manifest`、
`sinter_inspect_manifest`、`sinter_plan`、`sinter_plan_host`、
`sinter_audit_host`）のすべてで受け付けられるか、すべてで何かを読み込む・
接続する前に拒否されるかのどちらかです。planとauditが観測コマンドだけを
送り、planの出力が既に伏せているもの以上を開示しないtypeを受け付けます。
受け付ける各typeは、実際に送られたコマンドをboundary testで確認しています
（実ホストではなくscripted targetに対して）。

| type | validate / inspect / plan / plan_host / audit_host | ホストでの観測、または拒否の理由 |
| --- | --- | --- |
| `file`、`template` | 受け付ける | `stat`、ファイルの読み取り、ハッシュ。`source:`、`url:`、`content: { secret: … }`は拒否。host planのテキスト差分は伏せる |
| `directory`、`link` | 受け付ける | `stat`、`readlink`。`archive:`は拒否 |
| `package` | 受け付ける | `dpkg-query` / `rpm -q` |
| `service` | 受け付ける | `systemctl show` |
| `command` | 受け付ける | 実行しない。auditは`NOT_AUDITABLE` |
| `user`、`group` | 受け付ける | `getent`（`shadow`は読まないため、`password_locked`、`password_aging`、`expires`は拒否）。`password_hash: { secret: … }`は拒否 |
| `postgresql_role` | 受け付ける | `pg_authid`への固定の`SELECT`1つ。`password_verifier: { secret: … }`は拒否 |
| `dnf_repository` | 受け付ける（v1.17.0） | `/etc/yum.repos.d/`直下の`.repo`ファイルと`/usr/bin/dnf`のリンクだけを読む。`dnf`は実行しない。認証情報を含むファイルはresourceをsensitiveにする（値は伏せる） |
| `dnf_module` | 受け付ける（v1.17.0） | `/etc/dnf/modules.d/<name>.module`だけを読む。`dnf`は実行しない（メタデータの更新なし） |
| `sysctl` | 受け付ける（v1.17.0） | `sysctl -n -- <name>`、`systemd-analyze cat-config sysctl.d`、`/etc/sysctl.d`の自身のファイル |
| `timezone` | 受け付ける（v1.17.0） | `/etc/localtime`とzoneファイルの`stat` / `readlink` |
| `locale` | 受け付ける（v1.17.0） | localeファイルを読む。planは`locale -a`も実行する。`localectl`はapplyのみ |
| `nm_connection` | 受け付ける（v1.17.0） | `nmcli -t -e yes -f … connection show` / `device`とNetworkManagerの読み取り専用D-Bus呼び出し（introspection、`GetPermissions`、`GetDeviceByIpIface`）。secretの設定は読まない。NetworkManagerが既に動作している必要がある |
| `systemd_timer` | 拒否 | `systemd-analyze calendar`が読み取り専用であることが未確認（DESIGN §42.4） |
| `file_merge` | 拒否 | planとauditが、ターゲットのアカウントが読める任意のファイルについて、keyの現在値や特定の行の有無を開示してしまう |
| `ini_file` | 拒否 | planとauditが、ターゲットのアカウントが読める任意のファイルについて、管理するkeyの現在値を開示してしまう |
| `crypto_policy` | 拒否 | `update-crypto-policies --show`が読み取り専用であることが実ホストで未確認 |
| `hostname` | 拒否 | `hostnamectl`はD-Bus経由でsystemd-hostnamedに問い合わせ、そのサービスを起動しうる（bus activation） |
| `kernel_module` | 拒否 | `modprobe -n`が何も変更しないことが、すべての対応OSで証明されていない |
| `tuned` | 拒否 | `tuned-adm`はTuneDデーモンと通信し、`tuned-adm verify`（audit）に副作用がないことが未測定 |
| `selinux_boolean` | 拒否（v1.22.0 で追加） | MCP 向けのレビューが未了。観測で SELinux のポリシーストアを読み、すべての対応ターゲットでは未測定 |
| `selinux_fcontext`、`selinux_port` | 拒否（v1.25.0 で追加） | MCP 向けのレビューが未了。root で SELinux のポリシーストアを読み、`selinux_fcontext` はファイルのツリーをたどることがある |
| Resource Pluginのtype | 拒否 | `plugins:`は拒否。MCPにはplugin rootがない |

受け付けるtypeのMCP経由での実ホスト測定はまだ行っていません。根拠は
scripted targetに対するboundary testです。

## セキュリティモデル

- **ツールは読み取り専用で、実行時の検査が変更を防ぎます。** 変更系の
  ツールはありません。そのうえで、host toolはmutation permitを生成できない
  `TargetFs`上で`Mode::Plan`のengineを構築し、すべての変更操作がその
  permitを要求します。変更を止めているのはこの実行時の検査です。
  `run_audit`はpermitを生成し得るengineをさらに拒否します。commandリソース
  は実行されず`NOT_AUDITABLE`と分類されます。host toolが実際に送る
  コマンドが観測だけであることをテストで確認しています。
- **host toolが見られる範囲。** プロファイルのSSHアカウント（プロファイルの
  sudo設定を含む）がターゲット上で読める情報を観測します。Sinterはそれ以上
  の制限を加えません。
- **接続権限はサーバ側に留まります。** 呼び出し側はopaqueな名前のみで
  ターゲットを参照でき、host、port、user、known_hosts、identity file、
  sudoをツール引数で指定・上書きできません。2つのhost toolは`manifest`と
  `target`以外の引数を拒否します。ほかのツールについては
  [ツールの引数](#ツールの引数)を参照してください。
- **厳格なホスト鍵検証。** プロファイルの`known_hosts`は必須です。
  未知または変更されたホスト鍵は接続失敗となります。自動登録も
  insecureなフォールバックもありません。
- **manifestの権限は制約されています。** MCP manifestはinline content
  のみ受け付けます: `include:`と`source:`はパース済み構造上でロード前に
  拒否されるため、MCP manifestはcontrollerローカルのファイルシステム
  読み取り権限を与えません。stagingはprivateな0700ディレクトリと
  `create_new`の0600ファイルを使います。通常のCLI recipeは引き続き
  完全な`include:`/`source:`をサポートします。
- **MCP経由では管理者許可を扱いません**（v1.22.0 から）。`accept_risk:` を宣言した
  リソース（[accept_risk](/ja/reference/recipe-format/#accept_riskv1220-から) を参照）を
  含むマニフェストは、どのマニフェストツールも読み込みの前に拒否し、どの MCP ツールも
  `--accept-risk` を渡せません。許可は端末の `sinter plan` / `sinter apply` でだけ与えます。
  削除されたトップレベルの `allow_writable_parents` も拒否します。
- **MCP経由では暗号化シークレットを扱いません。** 暗号化シークレットを
  参照するmanifest — `{ secret: … }`のようなmapとして書かれた`content`、
  `password_hash`、（v1.5.1）`password_verifier`（[sinter secrets](/ja/reference/secrets/)を参照）— は、
  ロード前にパース済み構造上で拒否され、メッセージは復号がMCP経由では
  許可されないことを示します。参照テキストはechoされません。manifestを
  受け取るすべてのツールがこの単一の境界を通ります。MCPサーバーは
  identityを開かず、ファイルを復号することもないため、シークレットを使う
  recipeのplan・apply・auditはMCPではなくCLIで行います。
- **入力はboundedです。** manifestテキストは4MiBまで。SSHのセットアップ、
  ソケット、コマンドごとの操作はすべて時間制限付きです。
- **redaction。** プロファイル内部情報とstagingパスはツール向け
  diagnosticから除去され、host planのfile/template content diffは
  manifestのsensitiveフラグに関係なく常にredactされます。
- **印のない平文の秘密は見分けられません。** Sinterは、`sensitive`の印、
  `{ secret: … }`、または秘密を入れる項目であることで秘密と判断し、文字列の
  中身からは判断しません。印を付けずに平文で書いたパスワードは、Sinterには
  普通の値です。`sinter_get_recipe`は公開したファイルと一緒にそれを返し、ほかの
  応答にも含まれることがあります（期待値を示すauditなど）。公開するレシピと変数ファイル、クライアント
  から送るmanifestには、そのような値を書かないでください。
- **応答のない呼び出しは何もしません。** `id`のない`tools/call`は、
  ツールを呼び出しません。
- **承認モードは使いません。** `approval.mode`（プロジェクトファイル、
  自分の設定、`--mode`）はローカルのコマンド（`sinter apply`、
  `sinter approve`、`sinter backup restore`）のものです。MCPサーバーは
  読みません。

## MCPが意図的に行わないこと

- applyや修復 — mutationツールは存在しません。
- 任意コマンドやshellの実行。
- 任意ホストへの接続 — 管理者が命名したプロファイルのみ到達可能です。
- controllerファイルの読み取り — MCP manifestでは`include:`/`source:`が
  拒否されます。
- シークレットの復号や取り扱い — MCP manifestでは暗号化シークレットの
  参照が拒否されます。
- リモートのfileやtemplate bodyの返却 — content diffはMCP境界で常に
  redactされます。

## 制限事項

- stdioトランスポートのみ。組み込みのネットワークリスナはありません。
  リモートクライアントへの公開には、Sinterの外で運用する別の
  トランスポートブリッジが必要です。
- リクエストは逐次処理。サーバは単一のstdioプロセスです。
- Skills 拡張（Beta）と `2026-07-28` の経路は v1.17.0 で加わりました。Secure MCP
  Tunnel がこれらを中継するかは確認していません。
- SinterはLinux x86_64アーティファクトのみを配布します。他の
  プラットフォームでの`sinter mcp`はソースビルドのcapabilityであり、
  配布物ではありません。
