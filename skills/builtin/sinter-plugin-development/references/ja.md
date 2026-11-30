# Resource Plugins

Sinter v1.16.0 を対象とします。

## 現状の要約

プラグインは**データのみ**です（v1.9.0+）。プラグインのコードが Sinter 内で実行
されることはありません。プラグインが実行できるプログラムはすべて、固定された
プログラム、検査されたオペランドを持つ argv テンプレート、閉じた終了コード対応表
から成るケイパビリティカタログに由来します。**受け付けるのは Sinter に組み込まれた
レビュー済みのファーストパーティカタログだけ**で、サードパーティのカタログは
固定（pin）されていても拒否されます。現在それは `firewalld` だけです。したがって
独自のカタログを書いても、リリース版の Sinter では使えません。format 2 の
「プラグイン基盤」（設定エディタ、validate フック、SQL チャネル、サードパーティの
信頼、`sinter plugin test`）は**計画中の設計にすぎず**
（`docs/design/v1.17.0/resource-plugin-foundation.md`）、利用できません。

## 層

| 層 | 内容 | 管理者 |
|---|---|---|
| Core | エンジン、検証規則、2 つの実行チャネル、mutation permit、結果 | Sinter のリリース |
| ケイパビリティカタログ | 操作: プログラム、argv テンプレート、スロット、タイムアウト、終了コード対応表、クラス `observe` / `mutate` | レビュー済みファーストパーティ、組み込みレジストリ |
| プラグイン定義 | タイプ `<plugin>.<name>`: フィールド、事前チェック、カタログ操作を指すファセット | データ |
| `trust.toml` | SHA-256 による固定。証明済みの observe 操作と許可した mutate 操作 | コントローラの所有者 |
| レシピ | `plugins: [{ id, version }]` とプラグインのタイプ | レシピ作成者 |

## ファイル（すべて TOML、`format = 1`。未知のキーは拒否）

```text
<plugin-root>/
  trust.toml                              (mode 0600)
  catalogs/<id>-<version>.catalog.toml
  plugins/<id>-<version>.plugin.toml
```

- `trust.toml`: `[[catalog]]` に `id`、`version`、`sha256`、`attested_observe`、
  `allowed_mutate`。`[[plugin]]` に `id`、`version`、`sha256`。
- カタログ: `id`、`version`、`[[op]]` に `id`、`class`、`program`、`argv`、
  `timeout_secs`、`slots`、`exit`（コード -> 状態）、observe のみ `stdout_map`。
- プラグイン: `id`、`version`、`catalog = { id, version }`、`[[type]]` に
  `name`、`fields`（`ident`、`port_spec`、`port_single`、`enum`）、`precheck`、
  任意の `deny`、`[[type.facet]]` に `name`、`observe`、`want`、`ensure`。
  プラグインファイルにはプログラム、argv、環境変数、作業ディレクトリ、標準入力の
  キーがありません。ファイルにシークレットを含めてはいけません。

## Core で固定された規則（データは厳しくできるが緩められない）

- プログラムは `/usr/bin` か `/usr/sbin` の直下。シェル、インタプリタ、権限昇格
  ツール、リモート・転送ツール、汎用ファイルツールは拒否。
- argv は最大 16 トークン、スロットは最大 4（`ident` は 64 バイトまで、
  `port_spec` は 16 まで）。オペランドがオプション、パス、リスト、代入、シェル
  構文になることはありません。
- タイムアウト 1〜120 秒、終了コード対応表は 1〜16 項目、mutate 操作は `ok` にのみ
  対応。
- リテラルが変更に見える observe 操作は拒否（補助的な lint であり、安全性の根拠
  ではない）。
- `deny` 規則（タイプごとに最大 8）は拒否するだけです。例: `ssh` サービスや
  `22/tcp` の削除。あらゆる締め出しの経路を防ぐものではありません。
- `observe` とされた操作がホスト上で読み取り専用であることを Sinter は証明でき
  ません。それはカタログのレビューと所有者の証明（attestation）に依存します。

## プラグインルートの保護

`--plugin-root DIR` または `$XDG_CONFIG_HOME/sinter/plugins`（なければ
`~/.config/sinter/plugins`）。レシピ、変数ファイル、MCP が選ぶことはありません。
ルート、そのファイル、その祖先は root か実行ユーザの所有で、グループやその他が
書き込めない必要があります（祖先はスティッキーでも可）。シンボリックリンクは拒否、
ファイルは最大 64 KiB、読み取り中に変化したファイルは拒否されます。root で実行する
と root 所有のファイルだけを受け付けます。問題があれば何かが実行される前に終了
コード 2 です。Unix 以外のコントローラではプラグインは拒否されます。

## コマンド（v1.12.0+）

```sh
sinter plugin list                               # 組み込みのファーストパーティファイルとルートの内容
sinter plugin install firewalld@0.3.0 --dry-run  # 計画を表示し、何も変更しない
sinter plugin install firewalld@0.3.0            # 端末で "yes" を入力（なければ --yes）
sinter plugin verify firewalld@0.3.0             # 固定値、レジストリ、ローダに対する読み取り専用の検査
sinter plugin remove firewalld@0.3.0
```

- install は組み込みのバイト列を書き込み（何もダウンロードしない）、ファイルは
  0600、ディレクトリは 0700 で、既存ファイルを置き換えず、既存の信頼エントリを
  広げも狭めもしません。書き込みは一度に 1 つ（`<root>/.lock`）。
- 確認は observe 操作が読み取り専用であることの証明です。mutate 操作は名前で指定
  しない限り許可されません: `--allow-mutate OP[,OP]` または
  `--allow-mutate-for TYPE[,TYPE]`。`--yes` が許可することはなく、「すべて許可」
  もありません。
- remove は固定されたバイト列のファイルだけを取り除き、`trust.toml.prev` を残します。
- 終了コード 0: 完了・対象なし・dry run、2: 拒否（変更なし）、5: 変更開始後の失敗。
  `--json` で JSON を 1 つ出力します。
- どの `sinter plugin` コマンドもレシピを読まず、ターゲットに接続しません。MCP には
  プラグインのツールがなく、`plugins` を含むマニフェストを拒否します。

プラグインのインストールと mutate 操作の許可はコントローラ所有者の判断です。AI
クライアントは計画と選択肢を説明しますが、権限を選びません。

## プラグインリソースの実行

- `plan` と `audit` は事前チェックと observe 操作だけを実行します。`apply` は
  観測状態が異なるファセットについてだけ mutate 操作を実行し、その後再観測します。
- 部分的な mutate 許可（v1.12.0+）: `allowed_mutate` にない mutate 操作があっても
  `audit` は動きますが、`plan` と `apply` はターゲットに接続する前にその操作名を
  示して終了コード 2 で拒否します。
- 既存のステータス、終了コード、JSON キーを使い、`notes` か `reason` に来歴の行
  （プラグイン、カタログ、SHA-256）が 1 つ入ります。
- mutate 操作の未登録の終了コードは変更の可能性がある失敗、送信後のタイムアウトや
  接続喪失は不確定です。

## ファーストパーティの firewalld

| バージョン | タイプ | 補足 |
|---|---|---|
| 0.1.0（v1.9.0+） | `firewalld.service`（present） | runtime と permanent |
| 0.2.0（v1.12.0+） | `.service`、`.port`、`.port_range`（present）、`.protocol` | `ssh` / `22/tcp` の削除は拒否 |
| 0.3.0（v1.15.0+） | 0.2.0 + `.interface`、`.source`、`.zone`、`plugin` ハンドラ `reload` | 接続リスク制御を強制 |

操作にはターゲット上の root が必要です。rich rule は未サポートです。Rocky Linux
9.8、Rocky Linux 10.2、Ubuntu 24.04（0.3.0 の終了コードは 26.04 も）で測定済み
です。それ以外のバージョンは未検証で、Sinter はバージョンを確認しません。

## 計画中（利用不可）

v1.17.0 の設計文書より（提案段階、未実装、未リリース）:

- Core のエディタ（`config.ini`、`config.directive`、`config.block`）、staging
  ファイルへの validate フック、include を考慮した読み取り、型付きの SQL チャネル、
  OS プロファイル、意味付きスロット型を備えたプラグイン format 2。
- サードパーティの信頼フローと `sinter plugin test`。
- 実証用プラグイン（Samba、Apache、Nginx、MariaDB。Squid はデータのみ）。
- MCP でのプラグインタイプの公開は、後のメジャー設計に先送りされています。

これらを使えるものとして説明してはいけません。組み込みタイプにも firewalld
プラグインにもない製品については、Sinter はまだサポートしていないと伝えます。
