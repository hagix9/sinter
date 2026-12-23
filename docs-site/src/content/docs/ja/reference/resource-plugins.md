---
title: Resource Plugins
description: データのみの Resource Plugins、プラグインルート、sinter plugin コマンド、公式 firewalld・nginx・apache プラグイン。
---

*v1.9.0 から利用できます。`sinter plugin` コマンド、firewalld 0.2.0、mutate の部分許可は v1.12.0 から、firewalld 0.3.0 と `plugin` handler は v1.15.0 からです。*

Resource Plugin は、`<plugin>.<name>` という名前のリソースタイプをデータとして追加します。
プラグインのコードが Sinter の中で動くことはありません。プラグインが実行できるプログラムは
すべて capability catalog から来ます。catalog には、固定のプログラム、オペランドを検査する
引数テンプレート、各終了ステータスの意味が記載されています。

Sinter v1.17.0 は、公式プラグインを 3 つ（それぞれの catalog とともに）持っています。

| プラグイン | リソースタイプ | リリース |
|------------|----------------|----------|
| `firewalld` 0.1.0 | `firewalld.service`（present のみ） | v1.9.0 以降 |
| `firewalld` 0.2.0 | `firewalld.service`、`firewalld.port`、`firewalld.port_range`、`firewalld.protocol` | v1.12.0 以降 |
| `firewalld` 0.3.0 | 0.2.0 のタイプと `firewalld.interface`、`firewalld.source`、`firewalld.zone`、handler の操作 `reload` | v1.15.0 以降 |
| `nginx` 0.1.0（ファイル形式 2） | `nginx.install`、`nginx.site`、handler の操作 `reload`（Rocky Linux 10 aarch64 のみ） | v1.18.0 以降 |
| `nginx` 0.1.1（ファイル形式 2） | 0.1.0 と同じ。Rocky Linux 10 x86_64 にも対応 | v1.20.0 以降 |
| `apache` 0.2.0（ファイル形式 2） | `apache.install`、`apache.vhost`、handler の操作 `reload` | v1.18.0 以降 |

v1.18.0 では、ファイル形式 2 の最初のプラグイン `nginx` 0.1.0 が加わります。
`nginx.install` と `nginx.site` があり、validator と reload handler を持ちます。準備、
レシピ、限界は [Nginx プラグインのガイド](/ja/guides/nginx-plugin/) を参照してください。
validator を attest できるのは利用者本人だけなので、`sinter plugin install` はこのプラグインを拒否します。

v1.18.0 では `apache` 0.2.0 (`apache.install` と `apache.vhost`。Rocky Linux と
AlmaLinux 9、10 の x86_64、Rocky Linux 10 aarch64、Ubuntu 24.04、26.04 の x86_64) も加わり、同じ方法で準備します。[Apache プラグインのガイド](/ja/guides/apache-plugin/) を参照してください。

Samba、MariaDB、Squid、Caddy のプラグイン、汎用の `config.directive`、および別配布の
公式プラグインは、設計または提案の段階で、利用できません。v1.19.0 から、署名付きの
第三者パッケージを別のストアに導入できます
（[第三者・開発用プラグイン](#第三者開発用プラグイン)）。

`trust.toml` では他者の catalog に対応していません。そこに pin した catalog は、この Sinter に
組み込まれたレビュー済みの公式 catalog である場合にだけ使われ、それ以外は拒否されます。
第三者パッケージは別の `third-party.toml` に記録されます。v1.12.0 より前のリリースは
firewalld 0.2.0 を、v1.15.0 より前のリリースは firewalld 0.3.0 を拒否します。

`plugins:` のないレシピの動作はこれまでと同じで、プラグインルートは読みません。

## プラグインルート

プラグインルートは、コントローラー上のディレクトリです。

```text
<plugin-root>/
  trust.toml                              (mode 0600)
  catalogs/firewalld-0.2.0.catalog.toml
  plugins/firewalld-0.2.0.plugin.toml
```

`validate`、`plan`、`apply`、`audit` と `sinter plugin` の各コマンドで `--plugin-root DIR` として
指定します。省略時は `$XDG_CONFIG_HOME/sinter/plugins`、なければ `~/.config/sinter/plugins` です。
レシピ、変数ファイル、MCP の入力がこれを選ぶことはできません。

ルートとその中のすべてのファイルは、root か実行ユーザーの所有で、グループやその他から
書き込めない必要があります。その上のディレクトリにも同じ条件が適用されます（sticky でも
構いません）。シンボリックリンクは拒否されます。問題があれば、何も実行する前に exit 2 で
レシピを拒否します。

- Sinter を root で実行する場合（`sudo` 経由など）は、`HOME` がどこを指していても、root 所有の
  プラグインファイルだけを受け付けます。
- Linux では、他者に書き込みを許す POSIX ACL のエントリは ACL マスクによって拒否されます。
  macOS でも、変更を許す ACL の項目があれば拒否されます（v1.19.0 から。
  [ファイルと権限](/ja/guides/third-party-plugins/#b7-ファイルと権限)を参照）。
- Unix 以外のコントローラーではプラグインを拒否します。

## プラグインをインストールする

*v1.12.0 から。* Sinter は公式の plugin と catalog のバイト列をそのまま持っています。
`sinter plugin install` はそれをプラグインルートに書き込み、`trust.toml` にエントリを追加します。
何もダウンロードしません。

```sh
sinter plugin list                               # この Sinter が持つものと、インストール済みのもの
sinter plugin install firewalld@0.2.0 --dry-run  # 計画を表示するだけで、何も変えない
sinter plugin install firewalld@0.2.0            # "yes" と入力して確定する
sinter plugin verify firewalld@0.2.0
```

計画には、書き込むファイルと trust のエントリ、catalog のすべての observe 操作、許可されないまま
残る mutate 操作が表示されます。

- **確定は表明です。** `yes` の入力（端末がない場合は `--yes`）は、catalog の observe 操作を
  読み取り専用として受け入れる、という表明です。ホスト上でそれを Sinter が証明することは
  できず、分類は catalog のレビューに基づきます。
- **既定では mutate 操作を 1 つも許可しません。** `--yes` が許可することもありません。名前で
  `--allow-mutate OP[,OP...]`、またはリソースタイプ単位で `--allow-mutate-for TYPE[,TYPE...]`
  （そのタイプの変更操作すべて）を指定します。すべてを許可するオプションはありません。
- ファイルは mode 0600、ディレクトリは mode 0700 で作ります。既存のファイルを置き換えることは
  なく、既存の trust エントリの許可を広げたり狭めたりもしません。許可を変えるには
  `trust.toml` を自分で編集してください。
- 書き込みは同時に 1 つだけです。同じルートへの 2 つ目の install や remove は拒否されます。

`sinter plugin remove firewalld@0.2.0` は、プラグインを取り除きます。pin した公式のバイト列の
ままのファイルだけを消し、ほかの信頼済みプラグインが使う catalog は残し、それまでの trust
ファイルを `trust.toml.prev` に残します。変更されたファイルがあれば拒否し、何も変えません。

終了コード: 0 は完了、何もすることがない、または dry run。2 は拒否で、変更は残りません。
5 は変更を始めた後の失敗です（変更したものをレポートに列挙します）。`--json` は JSON を
1 つ出力し、計画とメッセージは標準エラーに出します。

`sinter plugin list` と `sinter plugin verify` は読むだけです。`verify` は、検査するものがない
場合（ルートがない、trust ファイルがない、何も pin されていない）、ファイルが pin と違う場合、
ローダーがプラグインを拒否する場合に exit 2 です。`sinter plugin` のどのコマンドもレシピを
読まず、ターゲットに接続しません。MCP にプラグインのツールはありません。

*v1.18.0 から。* `sinter plugin describe ID@VERSION [TYPE] [--lang en|ja] [--json]` は、
この Sinter に組み込まれたファイルから公式プラグインを表示します（タイプ、フィールドと
その説明、OS プロファイル、操作、例、MCP と tunnel での扱い）。プラグインルートは開きません。
`sinter plugin install` が書くのはファイル形式 1 のプラグイン（firewalld）だけで、ファイル
形式 2 のプラグイン（`nginx` 0.1.0、`apache` 0.2.0）は拒否します。これらは validator を
持ち、validator を `trust.toml` で attest（`attested_validator`）できるのは利用者本人だけ
なので、各ガイドの手順で手作業で準備し、`sinter plugin verify` で確認します。`install` は
`attested_validator` を追加せず、既存のものはそのまま残します。

v1.12.0 より前のように手作業で用意したプラグインルートも、そのまま使えます。
[`plugins/first-party/`](https://github.com/hagix9/sinter/tree/main/plugins/first-party) の
ファイルを 1 バイトも変えずにコピーし、`trust.toml` で pin します。

```toml
format = 1

[[catalog]]
id = "firewalld"
version = "0.2.0"
sha256 = "d32ac3947279ec2581a7049f9fa931d29c904c91ea2484cafaa6759fe09c3641"
attested_observe = ["state", "zone_defined", "service_defined", "query_service_runtime", "query_service_permanent", "query_port_runtime", "query_port_permanent", "query_protocol_runtime", "query_protocol_permanent"]
allowed_mutate = ["add_port_runtime", "add_port_permanent"]

[[plugin]]
id = "firewalld"
version = "0.2.0"
sha256 = "e5819cfe0e2c017648f628a27d0ed6e4a18ed402f3ff6de072e61a724f0aa99a"
```

## mutate の部分許可

*v1.12.0 から。* observe と mutate の許可は別々です。プラグインのタイプが使う observe 操作は
すべて attest されている必要があり、そうでなければプラグイン全体を拒否します。
`allowed_mutate` に含まれない mutate 操作があっても、プラグインは拒否されません。

- `audit` は使えます（observe 操作だけを実行するため）。
- `plan` と `apply` は、許可されていない mutate 操作を必要としうるリソースがあると、
  ターゲットに接続する前に（`ssh -G`、接続、バックアップ、観測のどれもせずに）exit 2 で
  実行を拒否します。メッセージにはその操作の名前が出ます。

一部の mutate 操作を許可しても、ほかの操作、ほかのタイプの操作、プラグイン全体が許可される
ことはありません。

## レシピでプラグインを有効にする

レシピのトップレベルでプラグインを宣言します。

```yaml
plugins:
  - { id: firewalld, version: 0.2.0 }
```

そのうえで、`resources` の中でそのタイプを使います。

```yaml
- id: allow_https
  type: firewalld.port
  with: { zone: public, port: 443/tcp, state: present }
```

`plugins` はトップレベルのレシピでだけ使えます。include したファイルが宣言すると拒否されます。

## プラグインのリソースの動き

- `plan` と `audit` は observe 操作だけを実行します。
- `apply` は、観測した状態が違う部分にだけ mutate 操作を実行し、その後もう一度観測します。
- 結果は既存のステータスと終了コードを使い、JSON のキーは増えません。各プラグインリソースは、
  既存の `notes` か `reason` に出所の行（plugin、catalog とそれぞれの SHA-256）を 1 行持ちます。
- `sinter mcp` は、`plugins` を宣言するマニフェストをすべて拒否します。

catalog が observe と分類した操作が、ホスト上で読み取り専用であることを Sinter は証明でき
ません。その分類は catalog のレビューに基づきます。

## firewalld のタイプ

各タイプは、runtime と permanent の設定をそれぞれ別に扱います。何かを観測する前に、デーモンが
動いていること、ゾーン（service ではそのサービスも）が存在することを確認します。reload は
せず、ゾーンやインターフェースも変えません。操作にはターゲットでの root が必要です。root で
ログインするか、`--sudo` を使ってください。

| タイプ（版） | フィールド | `state` |
|--------------|------------|---------|
| `firewalld.service`（0.1.0、0.2.0） | `zone`、`service`、`state` | 0.1.0: `present`、0.2.0: `present` または `absent` |
| `firewalld.port`（0.2.0） | `zone`、`port`（`8443/tcp` のようにプロトコル付きの 1 ポート）、`state` | `present` または `absent` |
| `firewalld.port_range`（0.2.0） | `zone`、`port`（`8000-8099/udp` のような範囲）、`state` | `present` のみ |
| `firewalld.protocol`（0.2.0） | `zone`、`protocol`（`gre` など）、`state` | `present` または `absent` |

`ssh` サービスの削除と `22/tcp` の削除は拒否されます。Sinter 自身が使う接続を切るおそれが
あるためです。ポート範囲に `absent` はありません。範囲の一部だけが許可されていると
firewalld は「no」と答えるためです。ポートを閉じるには、`firewalld.port` で 1 つずつ指定して
ください。

## firewalld 0.3.0

firewalld 0.3.0 は v1.15.0 から使えます。0.2.0 のすべてを引き継ぎ、`firewalld.interface`（zone の interface）、`firewalld.source`（zone のネットワーク。`198.51.100.0/24` のような正規の CIDR）、`firewalld.zone`（permanent の zone。既定の zone は削除できない）と、handler の操作 `reload` を加えます。

```yaml
handlers:
  - id: fw-reload
    type: plugin
    plugin: firewalld
    op: reload
```

`plugin` handler は、有効にした plugin の handler 操作を 1 つ実行します。その操作が trust ファイルで許可されていなければ、plan と apply はどのホストにも接続する前に実行を拒否します。firewalld 0.3.0 の変更はすべて接続リスクの制御を通ります（[CLI: 接続リスクの承認](/ja/reference/cli/)）。interface と source の変更には常に承認が要り、削除は管理接続に当たる場合に承認が要り、Sinter が判定できないものは拒否します。reload は、permanent の設定が管理接続を許したままの場合だけ実行します。rich rule には対応していません。

## 第三者・開発用プラグイン

*v1.19.0 から利用できます。*

第三者プラグインはパッケージ（ディレクトリ、`.tar`、`.tar.gz`）で、manifest
`sinter-plugin.toml`、専用の catalog と plugin（形式 1。v1.22.0 からは
[外部 HTTPS API 用の形式 2](/ja/guides/api-plugins/) も。形式 2 は検査だけで、実行できません）、manifest の SSH 署名
（`sinter-plugin.toml.sig`、namespace `sinter-plugin@v1`）を含みます。Sinter はダウンロード
しません。`github:` や URL は拒否されます。ファイルを自分で取得して渡してください。

初めて書くときは [はじめてのプラグイン](/ja/guides/plugin-quickstart/) から始めてください。
プラグインの書き方・署名・配布と、導入して使う方法は
[第三者プラグインガイド](/ja/guides/third-party-plugins/)、ファイルの全項目は
[プラグインファイルの形式](/ja/reference/plugin-format/) にあります。

> 有効な署名は、これらのファイルを誰が公開したかを示すだけです。安全であること、observe
> 操作がホストを変更しないことは示しません。

```text
sinter plugin describe PACKAGE [--json]
sinter plugin publisher add PUBLISHER KEY.pub [--fingerprint SHA256:...]
sinter plugin install PACKAGE [--allow-mutate OP]... [--allow-mutate-for TYPE]...
                      [--catalog-sha256 HEX] [--ignore-compat] [--unsigned]
sinter plugin update  PACKAGE [--keep-mutate] [--allow-downgrade] [...]
sinter plugin permit  ID@VERSION --allow-mutate OP | --allow-mutate-for TYPE
sinter plugin unpermit ID@VERSION [OP]... [--all]
sinter plugin remove  ID@VERSION [--forget] [--dev]
sinter plugin publisher list | revoke PUBLISHER [--key SHA256:...]
sinter plugin publisher rotate PUBLISHER NEW_KEY.pub [--retire-old]
sinter plugin list | verify [--dev-plugins]
```

どのコマンドも `--plugin-root`、`--yes`、`--dry-run`、`--json` を取ります（`publisher list` は
`--plugin-root` と `--json` だけ）。終了コードは、0 が完了・何もすることがない・dry run、2 が
拒否（何も変更していない）、5 が変更開始後の失敗（残ったものを報告に列挙）です。

記録の場所：発行者の鍵、導入したパッケージ、catalog の承認、mutate の許可は、すべて
`<plugin-root>/third-party.toml` 1 つにあります（モード 0600、`generation` カウンタ付き、直前の
内容は `third-party.toml.prev`）。パッケージのファイルは `third-party/` に置かれます。承認は
パッケージの id、version、catalog の SHA-256、署名鍵の組に結び付き、mutate の許可はさらに
操作ごとの定義のダイジェストにも結び付きます。どれかが変わると、その承認は適用されません。

- `describe PACKAGE` は導入前のパッケージを表示します：manifest、digest（catalog の digest は、
  内容を確認した後で `install --catalog-sha256` に渡す値）、すべての操作とそのプログラム・引数、
  資源型、Core 規則で受理されるか（Core 規則か compat の範囲で受理されないときは exit 2）。
  プラグインルートを開かず、プロセスを起動せず、署名も検査しません（検査は `install` が行います）。
- `publisher add` は公開鍵（OpenSSH 形式 1 行。Ed25519 または ECDSA、RSA は拒否）を登録します。
  指紋は発行者と別の経路で確かめてください。`--yes` では指紋全体の `--fingerprint` が必要です。
  鍵の登録は catalog を承認せず、操作も許可しません。
- `install` は、発行者と鍵、ダイジェスト、互換範囲、catalog が対象で実行するすべての
  プログラム（この Sinter の公式 catalog が実行しないものは `NEW`）、読み取り専用だと表明する
  observe 操作、許可する mutate 操作を表示します。確認すると catalog を承認します。`--yes` では
  計画に表示したダイジェストを `--catalog-sha256` で渡す必要があります。`--yes` は mutate 操作を
  許可しません。許可するのは `--allow-mutate` と `--allow-mutate-for` だけです。`compat.sinter`
  の範囲にこの Sinter が入らないパッケージは、`--ignore-compat` がなければ拒否されます。
- 公式プラグインや公式 catalog、`trust.toml` の id と同じ id は拒否されます。第三者プラグインは
  自分の catalog だけを使い、validator を持てません。
- `update` は別の版を導入済みの版と並べて導入し、変更点（操作と型の追加・削除・変更、`DOWNGRADE`）を表示して、その catalog を改めて承認します。mutate の
  許可は引き継ぎません。`--keep-mutate` を付けると、定義が変わっていない操作の許可だけを、
  両方の版を同じ鍵が署名している場合に限って引き継ぎます。低い版には `--allow-downgrade` が
  必要です。同じ版を別の登録済みの鍵が署名したものは pin し直し、古い承認を消してもう一度
  確認を求めます。
- `permit` と `unpermit` は、導入済みパッケージの mutate の許可だけを変えます。
- `publisher revoke` は鍵を 1 回の書込で失効させます。その鍵が署名したプラグインは、次に
  プラグインを読み込む実行から拒否されます。すでに読み込んだ実行は、そのまま最後まで動きます。
  記録は残るので、`list` と `verify` は `revoked-key` と表示します。失効した
  鍵は、同じプラグインルートに二度と登録できません。`publisher rotate` は次の鍵を
  追加し、`--retire-old` で今の鍵を退役させます（その鍵が署名した導入済みパッケージは引き続き
  読み込まれ、新しい導入には使えません）。承認は新しい鍵に移りません。
- `remove` はパッケージの記録とファイルを消します。tombstone が残り、同じ版を別の中身で
  導入し直すことを防ぎます。`--forget` で消せます。
- `verify` は、導入済みのパッケージをローダーと同じ方法で確かめ、保存した署名を検証し直し
  （`/usr/bin/ssh-keygen`、OpenSSH 8.1 以降が必要）、どの記録も指していないファイル
  （`orphan-file`、`orphan-temp`、`orphan-dir`）を報告します。何も消しません。

書込は、ルートの `.lock` を待たずに取り、ロックの下で計画をやり直して何かが変わっていれば
拒否し、新しいパッケージのファイルを書き（既存のファイルは置き換えません）、最後に
`third-party.toml` を 1 回で置き換えます。中断したコマンドのファイルは消されるか、`verify` で
報告されます。ローダーはそれを読みません。

第三者プラグインのリソースの結果には `registry=third-party publisher=... key=SHA256:...
store_generation=N` が付きます。

### 開発用ストア

`install --unsigned` は、無署名のパッケージを専用のプラグインルートの開発用ストア `dev/` に
入れます。`trust.toml` か `third-party.toml` があるルートは拒否し、開発用ストアがあるルートは
公式・署名付きの導入を拒否します。レシピが開発用プラグインを使うのは、`validate`、`plan`、
`apply`、`audit` に `--dev-plugins` を付けたときだけで、毎回警告を表示します。`serve`、runner、
MCP、トンネルは読み込みません。昇格の手段はありません。署名して通常どおり導入してください。

> 開発用ストア（`--unsigned`／`--dev-plugins`）は OS の sandbox ではありません。Sinter が
> 隔離するのは「どの信頼記録を読むか」だけです。開発用 plugin の操作は、通常の plugin と同じく
> 対象ホスト上の実プログラムを SSH 経由で（`--sudo` なら root で）実行し、対象を変更できます。
> 署名がないため、誰が作ったかも保証されません。使い捨ての対象（試験用 VM・コンテナ）と専用の
> plugin root で使ってください。

### JSON の報告

`--json` は 1 つの文書（`format` 1）を出力します。項目は `command`、`result`（`planned`、
`installed`、`updated`、`removed`、`permitted`、`unpermitted`、`added`、`revoked`、`rotated`、
`nothing-to-do`、`refused`、`partial`）、`dry_run`、`plugin_root`、`plugin`、`tier`
（`third-party` か `unsigned-dev`）、`publisher`、`key`（`sha256`、`fingerprint`、`type`）、
`signature_valid`、`digests`（`manifest`、`catalog`、`plugin`）、`compat`（`sinter`、`this`、
`ok`、`ignored`）、`programs`（`path`、`new`）、`attested_observe`、`allowed_mutate`、
`mutate_not_allowed`、`carried_mutate`、`changes`（update：操作と型の `+`／`-`／`~` 行と、`upgrade` か `DOWNGRADE`）、`directories_created`、`files_written`、`files_removed`、
`store`、`store_change`、`generation`、`verify` です。当てはまらない項目は空か省略です。
`plugin list --json` と `plugin verify --json` には `stores` オブジェクト
（`third_party_generation`、`dev_generation`、`plugins`（`id`、`version`、`tier`、`publisher`、
`key`、`status`、`allowed_mutate`、`installed_at`、`approved_at`、`granted_at`、`key_state`、`key_state_changed_at`、`reason`）、`development_hidden`、`findings`）が加わります。

## 検証

firewalld 0.1.0 と 0.2.0 は、次のシステムの実機で測定し、Sinter を通して実行しました。

| OS | firewalld |
|----|-----------|
| Rocky Linux 9.8 | 1.3.4 |
| Rocky Linux 10.2 | 2.4.3 |
| Ubuntu 24.04 | 2.1.1 |

firewalld 0.3.0 の終了コードは、同じ 3 つのシステムと Ubuntu 26.04（firewalld 2.3.1）で測定しました。

検証していないこと:

- ほかの OS と firewalld の版。Sinter は版を確認しません。
- [リリース受入](/ja/compatibility/platforms/)は、v1.12.0 から `sinter plugin` の
  コマンドと、mutate の許可がない場合の `plan` と `apply` の拒否を確認します。v1.15.0 からは、
  宣言した loopback の管理経路で、使い捨ての対象（zone、ダミーの interface、source のネットワーク、
  reload の handler）にだけ firewalld 0.3.0 を実行します。firewalld 0.1.0 と 0.2.0 の変更と、
  実際の管理経路での変更は行いません。v1.17.0 では、どちらも
  Ubuntu 24.04/26.04、Rocky Linux 9/10、AlmaLinux 9/10 で実行しました。RHEL 9/10 は
  実行していません。
- 実機での Sinter 自身のタイムアウト（結果が分からない変更で、indeterminate として報告されます）。
  テストでだけ確認しています。
- ハードリンクのないファイルシステムのコントローラーへのインストール（その場合 install は
  拒否されます）。
