# Resource Plugins

## 現状の要約

プラグインは**データのみ**です（v1.9.0+）。プラグインのコードが Sinter 内で実行
されることはありません。プラグインが実行できるプログラムはすべて、固定された
プログラム、検査されたオペランドを持つ argv テンプレート、閉じた終了コード対応表
から成るケイパビリティカタログに由来します。受け付けるのは次の 2 つです。Sinter に
組み込まれ、`trust.toml` で固定する**レビュー済みのファーストパーティ**のカタログと
プラグイン、および v1.19.0 からの、ローカルのファイルから導入する**署名済みのサード
パーティパッケージ**（次の節）。`trust.toml` に固定したサードパーティのカタログは拒否
します。ファーストパーティのプラグインは
`firewalld`（ファイル形式 1）と、v1.18.0 からの `nginx` 0.1.0 と `apache` 0.2.0
（ファイル形式 2）です。プラグインのファイル形式 2 はファーストパーティのプラグインに限って
実装されています（v1.18.0+）。OS プロファイル、追加のフィールド種別、組み込み
リソースへの展開、検証つきの手順で Sinter 所有の設定ファイルを公開する config
タイプを持ちます。プラグインのダウンロード（URL、GitHub）、公開レジストリ、
`sinter plugin test`、型付きの SQL
チャネル、汎用の設定エディタ（`config.ini`、`config.directive`、`config.block`）は
**利用できません**。

## サードパーティのプラグイン（v1.19.0+）

Sinter を変更せずに、だれでもプラグインを書き、署名し、配布できます。パッケージは
ディレクトリ、`.tar`、`.tar.gz` のどれかで、マニフェスト（`sinter-plugin.toml`）、
カタログとプラグインのファイル各 1 つ（ファイル形式 1。外部 HTTPS API 用の
パッケージは下を参照）、SSH 署名
（`ssh-keygen -Y sign -n sinter-plugin@v1`、Ed25519 か ECDSA）を含みます。

```sh
sinter plugin describe ./PKG.tar.gz                              # 内容を確認する
sinter plugin publisher add NAME KEY.pub --fingerprint SHA256:...  # 公開者を信頼する
sinter plugin install ./PKG.tar.gz                               # audit だけを承認する
sinter plugin permit ID@VERSION --allow-mutate OP                # 変更操作を許可する
```

ほかに `update`、`unpermit`、`publisher revoke` / `rotate`、`remove` があります。記録は
`trust.toml` とは別の `third-party.toml` にあります。Core で固定された規則は同じです。
サードパーティのカタログは `validator` 操作を持てず、ファーストパーティのプラグインの id は
使えません。有効な署名が示すのは公開者で、安全であることではありません。`--unsigned` と
`--dev-plugins` は使い捨てのターゲットでの開発用で、OS の sandbox ではありません。MCP と
tunnel はプラグインを提供しません。作者向けの手引きとサンプルは Sinter のリポジトリの
`docs/design/v1.19.0/third-party-plugin-guide.ja.md` と `examples/third-party-plugin/`、
写して書き換える出発点は `examples/plugin-starter/` です（`rename.sh` で id や版を変え、
`check.sh` でサーバーなしに確かめ、`package.sh` でパッケージ化と署名をします）。

外部 HTTPS API（v1.22.0+）: `compat.plugin_format = 2` と `transport = "https"` の
パッケージは、Web の API への要求を記述します。Sinter は検査、表示、導入、検証を行い
ますが、**操作は 1 つも実行できません**。それを使うレシピは拒否され、何も送信されず、
認証情報も読まれません。サービスを管理する手段として説明してはいけません。`read` は
作者の宣言で、証明ではありません。`aws` と `cloudflare` は予約された id です。見本は
`examples/plugin-starter-api/` です。

## 層

| 層 | 内容 | 管理者 |
|---|---|---|
| Core | エンジン、検証規則、2 つの実行チャネル、mutation permit、結果 | Sinter のリリース |
| ケイパビリティカタログ | 操作: プログラム、argv テンプレート、スロット、タイムアウト、終了コード対応表、クラス `observe` / `mutate` | レビュー済みファーストパーティ（組み込みレジストリ）、またはサードパーティパッケージの公開者 |
| プラグイン定義 | タイプ `<plugin>.<name>`: フィールド、事前チェック、カタログ操作を指すファセット | データ |
| `trust.toml` | SHA-256 による固定。証明済みの observe 操作と許可した mutate 操作 | コントローラの所有者 |
| レシピ | `plugins: [{ id, version }]` とプラグインのタイプ | レシピ作成者 |
| OS プロファイル（形式 2） | OS ファミリごと: os-release の `ID` の許可リスト、メジャーバージョンの範囲、アーキテクチャ、パッケージ名とユニット名、操作の variant | Sinter に組み込まれたファーストパーティのレジストリのデータ |

## ファイル（すべて TOML。未知のキーは拒否）

```text
<plugin-root>/
  trust.toml                              (mode 0600)
  catalogs/<id>-<version>.catalog.toml
  plugins/<id>-<version>.plugin.toml
```

- `trust.toml`（`format = 1`）: `[[catalog]]` に `id`、`version`、`sha256`、
  `attested_observe`、`allowed_mutate`、v1.18.0 からは省略可能な
  `attested_validator`。`[[plugin]]` に `id`、`version`、`sha256`。
- カタログ（`format = 1`）: `id`、`version`、`[[op]]` に `id`、`class`
  （`observe`、`mutate`、v1.18.0 から `validator`）、`program`、`argv`、
  `timeout_secs`、`slots`、`exit`（コード -> 状態）、observe のみ `stdout_map`。
- プラグイン（ファイル形式 1）: `id`、`version`、`catalog = { id, version }`、`[[type]]` に
  `name`、`fields`（`ident`、`port_spec`、`port_single`、`enum`、`ifname`、`cidr`、`ifaddr`）、`precheck`、
  任意の `deny`、`[[type.facet]]` に `name`、`observe`、`want`、`ensure`。
  プラグインファイルにはプログラム、argv、環境変数、作業ディレクトリ、標準入力の
  キーがありません。ファイルにシークレットを含めてはいけません。
- プラグイン（ファイル形式 2。ファーストパーティのみ、v1.18.0+）: `format = 2`、
  `requires_core`（この Sinter が提供すべき機能。なければ接続前に拒否）、説明つきの
  タイプとフィールド（`doc = { en, ja }`）、検証済みの例、フィールド種別 `name`、
  `int`、`bool`、`size`、`path_under`、`list`、`secret`、`default` つきの
  `optional`。タイプは、カタログのファセットを使うか、`[[type.expand]]` で組み込みの
  `package` / `service` リソース（`<id>/<part>`。レシピが書けない Core の由来記録
  つき）に展開するか、`[type.config]` で Sinter 所有のファイルを 1 つ扱います。
  config は Core のレンダラ（`render.nginx@1`、`render.apache@1`）で生成し、
  staging したツリーで `validator` の操作が検査し、ポリシーの SELinux ラベルで
  アトミックに公開し、`plugin` ハンドラで reload して、その効果をプローブで確認
  します。reload に失敗すると元のファイルに戻します。どの OS プロファイルにも
  合わないターゲットは `os_unsupported` で、そのリソースについては何も実行しません。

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
- `deny` 規則（タイプごとに最大 16）は拒否するだけです。例: `ssh` サービスや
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

## コマンド（v1.12.0+。`describe` は v1.18.0+）

```sh
sinter plugin list                               # 組み込みのファーストパーティファイルとルートの内容
sinter plugin describe apache@0.2.0 --lang ja    # タイプ、フィールド、OS プロファイル、操作、例
sinter plugin install firewalld@0.3.0 --dry-run  # 計画を表示し、何も変更しない
sinter plugin install firewalld@0.3.0            # 端末で "yes" を入力（なければ --yes）
sinter plugin verify firewalld@0.3.0             # 固定値、レジストリ、ローダに対する読み取り専用の検査
sinter plugin remove firewalld@0.3.0
```

- install が書くのはファイル形式 1 のプラグインだけです。`nginx@0.1.0` と
  `apache@0.2.0` は拒否します。これらの validator はコントローラ所有者が attest する
  必要があるため、各ガイドの手順でファイルを手作業でコピーして固定し、
  `sinter plugin verify` で確認します。install は `attested_validator` を追加せず、
  既存のものはそのまま残します。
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
  プラグインのツールがなく、`plugins`、プラグインのタイプ、プラグインから展開した
  リソースを含むマニフェストを拒否します。tunnel も（読み取り専用の plan と audit
  でも）拒否します。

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

## ファーストパーティの nginx と apache（v1.18.0+、ファイル形式 2）

| プラグイン | タイプ | 対応するターゲット（実測済み） |
|---|---|---|
| `nginx` 0.1.0 | `nginx.install`、`nginx.site`（`conf.d/sinter-<name>.conf`）、`plugin` ハンドラ `reload` | Rocky Linux 10 aarch64 のみ |
| `nginx` 0.1.1（v1.20.0 以降） | 0.1.0 と同じ | Rocky Linux 10 の aarch64 と x86_64 |
| `apache` 0.2.0 | `apache.install`、`apache.vhost`（`sinter-<name>.conf`）、`plugin` ハンドラ `reload` | Rocky Linux / AlmaLinux 9、10 の x86_64、Rocky Linux 10 aarch64、Ubuntu 24.04 / 26.04 の x86_64 |

それ以外の OS、バージョン、アーキテクチャは、何かを実行する前に
`os_unsupported` になります。RHEL 9 / 10 は EL のプロファイルに合いますが未検証です。
site と vhost は `reload` の `plugin` ハンドラを notify する必要があります。自由
記述のディレクティブはありません。validator（`nginx -t`、`httpd -t -f`、
`apache2 -t -f`）はターゲット上で root として実行され、`attested_validator` に
列挙したときだけ使われます。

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

設計または提案の段階（`docs/design/v1.17.0/`、`docs/design/v1.18.0/`）で、この
Sinter には実装されていません:

- Samba、MariaDB、Squid、Caddy のプラグイン、汎用の Core エディタ（`config.ini`、
  `config.directive`、`config.block`）。
- 型付きの SQL チャネル。
- 公開のプラグインレジストリ、プラグインのダウンロード、サードパーティのプラグインでの
  nginx・apache と同じ種類のファイル形式 2（`config`、`expand`）、`sinter plugin test`。
- 外部 HTTPS API のプラグインの操作の実行。
- MCP や tunnel でのプラグインタイプの公開。

これらを使えるものとして説明してはいけません。組み込みタイプにも firewalld、nginx、
apache のプラグイン（対応するターゲット上）にもない製品については、Sinter はまだ
サポートしていないと伝え、上の規則の範囲でサードパーティのプラグインを作れることを
伝えます。
