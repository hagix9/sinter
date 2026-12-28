---
title: プラグインファイルの形式
description: 第三者 Resource Plugin が使う format 1 の catalog・plugin ファイルとパッケージ manifest の全項目と、外部 HTTPS API 用の形式 2（検査だけ、実行はできない）のリファレンス。操作、argv、slot、exit map、stdout_map、フィールドの種類、precheck、facet、deny と、Sinter が検査するすべての上限。
---

*format 1 は v1.9.0 から、第三者パッケージは v1.19.0 から利用できます。外部 HTTPS API 用の[形式 2](#形式-2外部-https-api) は v1.22.0 からで、検査だけです。*

このページは、第三者 Resource Plugin を構成する 3 つのファイルの全項目と、Sinter が
使う前に検査する規則の一覧です（最後の節を除き、形式 1 の説明です）。プラグインの作り方・署名・導入・実行は
[はじめてのプラグイン](/ja/guides/plugin-quickstart/) と
[第三者プラグインガイド](/ja/guides/third-party-plugins/)、コマンドは
[Resource Plugins](/ja/reference/resource-plugins/#第三者開発用プラグイン) にあります。

どのファイルのどの表も、未知のキーを拒否します。規則に反するファイルは、何かに
接続する前にファイル全体が拒否されます。資源についてのメッセージはフィールド名を
示し、値は示しません。

## catalog ファイル

`catalogs/<id>-<version>.catalog.toml` は、プラグインが使える操作を並べます。

| キー | 必須 | 規則 |
|------|------|------|
| `format` | はい | `1` |
| `id` | はい | `[a-z][a-z0-9_]*`、32 バイトまで。第三者 catalog はプラグインと同じ id。 |
| `version` | はい | `MAJOR.MINOR.PATCH`（10 進、先頭の 0 なし）。第三者 catalog はプラグインと同じ版。 |
| `[[op]]` | はい | 1〜48 個、id はそれぞれ異なること。 |

### 操作（`[[op]]`）

| キー | 必須 | 規則 |
|------|------|------|
| `id` | はい | `[a-z][a-z0-9_]*`、64 バイトまで。 |
| `class` | はい | `observe` か `mutate`。（`validator` は first-party catalog だけにあり、第三者 catalog にあれば拒否します。） |
| `program` | はい | `/usr/bin/` か `/usr/sbin/` 直下の絶対パス。ファイル名は `A-Z a-z 0-9 . _ + -` の 1〜64 文字で、英数字で始まること。シェル、インタプリタ、汎用の道具は拒否します（[拒否するプログラム](#拒否するプログラム)）。 |
| `argv` | はい | 16 トークンまで（[argv のトークン](#argv-のトークン)）。 |
| `timeout_secs` | はい | 1〜120。 |
| `slots` | いいえ | `argv` が使う値の slot。4 個まで（[slot](#slot)）。 |
| `exit` | はい | 1〜16 項目（[exit map](#exit-map)）。 |
| `stdout_map` | いいえ | observe 操作だけ。16 項目まで（[stdout_map](#stdout_map)）。 |
| `role` | いいえ | `"handler"`：slot のない mutate 操作で、`plugin` handler だけが実行する。facet の `ensure` には使えません。 |

操作は対象ホストで（SSH 経由で、ローカル対象ならローカルで）、接続したユーザーか、
`--sudo` なら root で実行します。環境変数は `PATH`、`LANG=C.UTF-8`、
`LC_ALL=C.UTF-8`、`HOME` だけです。標準入力は渡さず、標準エラー出力は読みません。

### argv のトークン

| 形 | 意味 |
|----|------|
| `"literal"` | 空白と `{`・`}` を含まない、印字可能な ASCII 1〜128 文字。 |
| `"--"` | リテラル。1 回だけ書けます。これより後でだけ、トークン全体を slot にできます。 |
| `"{name}"` | slot `name` の値を 1 つの引数として渡します。リテラル `--` の後だけで使えるので、値がオプションとして解釈されることはありません。 |
| `"--option={name}"` | オプションの接頭辞と slot `name` の値。接頭辞は `--`、英小文字 1 字、続いて英小文字・数字・`-`、最後が `=`。 |

slot が長いリテラルの一部になることはなく、各 slot はちょうど 1 回使います。
`argv` で使う slot と `slots` で宣言する slot は一致しなければなりません。

observe 操作では、変更らしいリテラルやオプション接頭辞（`--add`、`--remove`、`--set`、
`--reload`、`set`、`start`、`on`、`off` など）を lint で拒否します。lint は補助に
すぎず、Sinter は observe 操作が読み取り専用であることを証明できません。利用者が
catalog を承認するときにそれを表明します。

### slot

`slots = { name = { class = "...", max_len = N } }`。slot 名は `[a-z][a-z0-9_]*`、
32 バイトまで。

| `class` | `max_len` | 受け付ける値 |
|---------|-----------|--------------|
| `ident` | 1〜64 | 英数字で始まり、英数字・`_`・`.`・`-` が続く。オプション、パス、リスト、シェル構文にはなりません。 |
| `port_spec` | 1〜16 | `PORT/PROTO` か `LOW-HIGH/PROTO`。ポートは 1〜65535（先頭の 0 なし）、`LOW < HIGH`、プロトコルは `tcp`・`udp`・`sctp`・`dccp`。 |
| `ifname` | 1〜15 | インターフェース名。英数字・`_`・`.`・`-` で、英数字で始まる。 |
| `cidr` | 1〜43 | 正規形のプレフィックス付きネットワーク、ホスト部は 0（`198.51.100.0/24`、`2001:db8::/32`）。 |
| `ifaddr` | 1〜43 | 正規形のプレフィックス付きアドレス（ホスト部あり可）。 |

パスの class と `sensitive` 属性はありません。値は操作を実行する直前にもう一度
検査します。

### exit map

`exit = { "0" = "present", "1" = "absent" }`。キーは終了コード 0〜255 を先頭の 0 なしの
10 進で書き、値は状態名 `[a-z][a-z0-9_]*`（32 バイトまで）です。

| 操作 | 規則 |
|------|------|
| `stdout_map` のない observe | 終了コードが状態になります。表にないコード、シグナル、タイムアウトはエラーです。 |
| `stdout_map` のある observe | 表のすべての終了コードを `ok` に対応させます。状態は出力から決まります。 |
| mutate | 表のすべての終了コードを `ok`（成功）に対応させます。それ以外の終了コードは失敗（「変更が一部行われた可能性がある」）、シグナル・タイムアウト・接続断は結果不明（indeterminate）です。どちらも再試行しません。 |

### stdout_map

`stdout_map = { "yes" = "on", "no" = "off" }`（observe 操作だけ）。表にある終了コードの
後、Sinter は標準出力の末尾の改行（`\n`、`\r`）を取り除き、各テンプレートと比べます。
出力がどれか 1 つのテンプレートと完全に一致しなければ、観測はエラーです。Sinter の
取り込み上限を超える出力もエラーです。

- テンプレートは印字可能な ASCII と空白の 1〜256 文字。
- テンプレート中の `{name}` は、同じ操作のその slot の値に置き換わります（例：
  `"{zone}"` は出力が zone の値のとき一致）。その操作の slot でない名前は拒否します。
- 値は状態名 `[a-z][a-z0-9_]*`（32 バイトまで）。

操作が報告できる状態は、`stdout_map` の値か、`stdout_map` がなければ exit map の値です。

## plugin ファイル

`plugins/<id>-<version>.plugin.toml` は、catalog の操作から資源型を定義します。
プログラム、argv、環境変数、作業ディレクトリ、標準入力のキーはありません。

| キー | 必須 | 規則 |
|------|------|------|
| `format` | はい | `1`。（外部 HTTPS API 用は[形式 2](#形式-2外部-https-api)。） |
| `id`、`version` | はい | catalog と同じ規則。 |
| `catalog` | はい | `{ id = "...", version = "..." }`。第三者プラグインは自分の catalog（同じ id と版）を指します。 |
| `[[type]]` | はい | 1〜16 個、名前はそれぞれ異なること。 |

### 型（`[[type]]`）

| キー | 必須 | 規則 |
|------|------|------|
| `name` | はい | `<plugin id>.<name>`、`<name>` は `[a-z][a-z0-9_]*`（32 バイトまで）。組み込み型でないこと、有効な他のプラグインが提供する型でないこと。 |
| `fields` | はい | 1〜8 個（[フィールド](#フィールド)）。 |
| `precheck` | いいえ | 8 個まで（[precheck](#precheck)）。 |
| `[[type.facet]]` | はい | 1〜8 個、名前はそれぞれ異なること（[facet](#facet)）。 |
| `deny` | いいえ | 16 項目まで（[deny](#deny)）。 |

### フィールド

`fields = { name = { kind = "..." } }`。フィールド名は `[a-z][a-z0-9_]*`（32 バイト
まで）。資源は `with:` ですべてのフィールドを与え（すべて必須）、それ以外のキーは
書けません。

| `kind` | 埋める slot の class | 値 |
|--------|----------------------|-----|
| `ident` | `ident` | `ident` の slot class と同じ。 |
| `enum` | `ident` | `values = [...]` のどれか。1〜16 個の異なる名前 `[a-z][a-z0-9_]*`（32 バイトまで）。facet が `want = "field:<name>"` で求められる唯一の種類です。 |
| `port_spec` | `port_spec` | プロトコル付きのポートかポート範囲。 |
| `port_single` | `port_spec` | プロトコル付きのポート 1 つ（範囲なし）。 |
| `ifname` | `ifname` | インターフェース名。 |
| `cidr` | `cidr` | 正規形のネットワーク。 |
| `ifaddr` | `ifaddr` | 正規形のプレフィックス付きアドレス。 |

`values` を持つのは `enum` だけです。型が使うすべての操作（precheck、facet、
`ensure`）のすべての slot は、同じ名前のフィールドで埋まり、フィールドの種類は slot の
class に合わなければなりません。フィールドの値は、埋める slot のうち最も短い
`max_len` に収まる必要があり、`enum` では列挙したすべての値が収まる必要があります。

### precheck

`precheck = [{ op = "zone_exists", expect = "present" }]`。`op` は catalog の observe
操作で利用者が表明したもの、`expect` はその操作が報告できる状態です。`plan`、`apply`、
`audit` は facet より前にすべての precheck を実行し、状態が違うか観測がエラーなら、
何も変えずにその資源を拒否します。

### facet

```toml
[[type.facet]]
name = "file"
observe = "marker_present"
want = "field:state"
ensure = { present = "create_marker" }
```

| キー | 規則 |
|------|------|
| `name` | `[a-z][a-z0-9_]*`、32 バイトまで、型の中で異なること。 |
| `observe` | 利用者が表明した observe 操作。 |
| `want` | 観測が報告できる状態、または `enum` フィールドの `field:<name>`（そのフィールドのすべての値が、観測が報告できる状態であること）。 |
| `ensure` | 状態 → mutate 操作。求めるすべての状態に項目が要り、すべてのキーは観測が報告できる状態であること。handler 操作は拒否します。 |

`plan` と `audit` は observe 操作だけを実行します。`apply` は、facet の観測した状態が
求める状態と違うときだけその `ensure` 操作を実行し、その facet をもう一度観測し、
最初の失敗で止まります。利用者が許可していない mutate 操作があっても、型は `audit` に
使えます。`plan` と `apply` は、それを必要とし得る資源を、対象に接続する前に拒否します。

### deny

`deny = [{ zone = "trusted", state = "absent" }]`。各項目は、1 つ以上のフィールドと、
そのフィールドが受け付ける値を書きます。ある項目のすべての組と値が等しい資源は、
何かを実行する前に拒否します（値がリテラルなら読み込み時にも）。項目は型が受け付ける
範囲を狭めることしかできません。

## manifest

`sinter-plugin.toml` は、パッケージの署名対象のファイルです。

| 表・キー | 規則 |
|----------|------|
| `format` | `1` |
| `[package]` `id`、`version` | catalog・plugin と同じ。 |
| `[package]` `publisher` | 署名鍵を登録した発行者 id。英数字・`.`・`_`・`-`・`@` の 1〜64 文字で、`-` で始まらないこと。 |
| `[package]` `summary` | `{ en = "...", ja = "..." }`、`ja` は任意。それぞれ 1〜120 文字。 |
| `[package]` `license`、`homepage` | 1〜200 文字。`homepage` は任意。テキストの項目は制御文字と双方向書式文字を拒否します。 |
| `[compat]` `sinter` | `">=1.19.0, <2.0.0"` のような版の範囲。install と update で検査します（`--ignore-compat` で上書き）。 |
| `[compat]` `plugin_format` | `1`。[外部 HTTPS API](#形式-2外部-https-api) 用は `2` |
| `[compat]` `os` | 任意。利用者に表示する一覧（8 項目まで）。強制はしません。 |
| `[[file]]` | catalog と plugin の `path` と `sha256`。 |
| `[permissions]` | `observe` と `mutate`：操作 id。catalog の observe・mutate 操作と一致すること。 |
| `[rotation]` `next_key` | 任意。発行者の次の公開鍵。表示するだけです。 |

パッケージ（ディレクトリ、`.tar`、`.tar.gz`、`.tgz`）は、ファイル 8 個・ディレクトリ
4 個まで、入力 1 MiB まで、展開後 512 KiB までです。各 TOML は 64 KiB まで、署名は
16 KiB までです。

## 拒否するプログラム

次のファイル名は、`/usr/bin` と `/usr/sbin` のどちらでも、どの class でも拒否します：
`sh`、`bash`、`dash`、`zsh`、`ksh`、`mksh`、`csh`、`tcsh`、`fish`、`busybox`、
`toybox`、`env`、`sudo`、`su`、`doas`、`pkexec`、`setpriv`、`runuser`、`chroot`、
`nsenter`、`unshare`、`systemd-run`、`machinectl`、`ssh`、`scp`、`sftp`、`rsync`、
`nc`、`ncat`、`socat`、`curl`、`wget`、`python`、`python3`、`perl`、`ruby`、
`node`、`php`、`lua`、`tclsh`、`awk`、`gawk`、`mawk`、`sed`、`xargs`、`find`、
`nohup`、`timeout`、`nice`、`ionice`、`watch`、`script`、`expect`、`tee`、`dd`、
`install`、`cp`、`mv`、`rm`、`ln`、`chmod`、`chown`、`eval`、`exec`。

mutate 操作で `firewall-cmd`、`nmcli`、`ip`、`busctl` を実行する catalog は、管理
接続を変え得ます。審査済みの接続リスク分類（first-party の catalog だけが持ちます）が
なければ、`plan` と `apply` はその資源を拒否します。

## すべてのプラグインに当てはまる制限

- 形式 1 の catalog は HTTP API を直接呼べません。`curl` と `wget` は拒否され、認証情報を渡す
  手段も argv しかなく、argv は秘密には使えません。対象ホストの許可されたプログラムが
  自分でサービスに接続することはできますが、Sinter に見えるのはその終了コードと出力
  だけです。
- Sinter は、observe 操作がホストを変えないことを証明できません。
- 署名が正しいことは、誰がファイルを公開したかを示すだけで、安全であることは示し
  ません。

## 形式 2：外部 HTTPS API

*検査は v1.22.0 から。v1.25.0 からは、機能 `api` を付けてビルドした Sinter が、このプラグインで
読み取れます（`GET` だけ）。変える操作を送る Sinter はありません。*

形式 2 のパッケージは、Web の API への要求を記述します。
[外部 HTTPS API のプラグイン](/ja/guides/api-plugins/)から始めてください。（公式の nginx と
apache のプラグインのファイルにも `format = 2` とありますが、`transport` がない別の
構成で、第三者のパッケージでは使えません。）

| ファイル | 形式 1 との違い |
|---|---|
| `sinter-plugin.toml` | `format = 1` のまま。`[compat]` は `plugin_format = 2`、`os = []`、`sinter` は 1.22.0 以降。`[permissions]` にすべての操作を並べる |
| catalog | `format = 2`、`transport = "https"`、表 `[api]`、操作のキーが違う |
| plugin のファイル | `format = 2`、`transport = "https"`、`requires_core` |

### 必要な機能（`requires_core`）

plugin のファイルに、Sinter に求める機能を `名前@版` で並べます。必要なのに書かれて
いない機能も、この Sinter にない機能も、名前を示して拒否されます。`describe` は、機能
ごとに、この Sinter が検査できるか（`schema`）と読み取りに使えるか（`execution`、
配布しているプログラムではすべて `no`）を示します。

| 機能 | 必要な場合 |
|---|---|
| `api.https@1` | 常に |
| `api.auth.bearer@1` | `auth = "bearer"` |
| `api.auth.aws_sigv4@1` | `auth = "aws-sigv4"`。機能 `api` を付けた Sinter も、[AWS Emulator](/ja/guides/api-plugins/#aws-emulator-から読み取る) に対してだけ実行する |
| `api.body.json@1` | JSON の本文を送るか、JSON の応答を読む |
| `api.body.xml@1` | XML の本文を送るか、XML の応答を読む |
| `api.read_post@1` | 見る操作が `POST` を使う |
| `api.list@1` | `extract` に `list` がある（v1.25.0 から） |
| `api.read_only@1` | 型に `read_only = true` がある（v1.25.0 から） |
| `api.within@1` | 型に `within` がある（v1.25.0 から） |

`api.observed`、`api.value.map`、`api.value.list` は予約された名前で、拒否されます。

### `[api]`

| キー | 規則 |
|---|---|
| `auth` | `"bearer"` か `"aws-sigv4"` |
| `bind` | 管理者が渡す予定の、名前の付いた値（0〜8 個）。レシピからは渡せない。例：`zone_id = { class = "hex", max_len = 32 }`。`text` と `bool` 以外の[値の種類](#値の種類)。`aws-sigv4` では `account`（`digits`、12）と `region`（`label`）が必要 |
| `[[api.host]]` | `id` と `name` を持つホスト（1〜4 個）。`name` は 2〜8 ラベルの小文字の DNS 名。`{bind.x}` は 1 つのラベル全体としてだけ使え（種類は `label`）、最後の 2 ラベルには使えない。IP アドレス、ポート、ワイルドカード、`localhost` や内部用の名前、認証情報を発行するホストは拒否。`aws-sigv4` では `signing_name` も必要。使わないホストは書けない |
| `[[api.identity]]` | `op`、`pointer`、`equals`：slot のない見る操作、その応答を指す JSON Pointer、固定の値か `{bind.x}`。`bearer` で変える操作があるときは必須で、少なくとも 1 つは `bind` の値と比べる。`aws-sigv4` では Sinter 自身の確認を使うので拒否 |

### 操作（形式 2 の `[[op]]`）

| キー | 規則 |
|---|---|
| `id`、`class` | 形式 1 と同じ。`observe` か `mutate`。48 個まで |
| `host` | `[[api.host]]` の `id` |
| `method` | observe：`GET`、`HEAD`、または `read` に `action` を書いた `POST`。mutate：`PUT`、`PATCH`、`POST`、`DELETE` |
| `path` | 0〜16 個の区切りの並び。固定の文字 `A-Z a-z 0-9 . _ ~ -` か、全体が `"{slot}"` または `"{bind.x}"` |
| `query` | 8 組まで。値は固定、`"{slot}"`、`"{bind.x}"` のどれか |
| `headers` | `accept` と `content-type` だけ。`aws-sigv4` では `x-amz-target` と `x-amz-expected-bucket-owner` も。認証情報は書けない |
| `body` | `{ json = {...} }` か `{ xml = "..." }`。`GET` と `HEAD` では使えない。16 KiB まで。`"{slot}"` だけの文字列は、型の付いた JSON の値になる |
| `body_digest` | 任意。`"content-md5"` |
| `timeout_secs` | 1〜60 |
| `slots` | 8 個まで。どれも 1 回以上使う。[値の種類](#値の種類)を付ける |
| `status` | observe：`200`〜`299`、`404`、`410` → 状態の名前。`extract` で値を読む応答のコードは → `"ok"`。mutate：`200`〜`299` → `"ok"` |
| `success` | 必須。`200`〜`299` の応答に使う。`{ empty = true }`、`{ json_equals = { pointer = "/success", value = true } }`、`{ json_object = { has = ["/Url"], without = ["/__type"], empty_ok = false } }`、`{ xml_root = "Name" }` のどれか 1 つ。`HEAD` は `empty` |
| `error_code` | エラーコードの場所。`{ json = "/pointer" }` か `{ xml = "Error/Code" }`。`after = "#"` で最後の `#` の後だけを使う |
| `error_map` | observe：`"400:Code" = "state"` |
| `rejected` | mutate：`"409"` か `"400:Code"`。何も変わらなかったと証明できる応答だけ。`400` と `403` にはコードが必要。`408`、`425`、`429`、3xx、5xx は拒否 |
| `extract` | observe：`{ pointer = "/a/b", as = "..." }` か `{ xml = "Root/Child", as = "..." }`。`as = "enum"` には `value_map` が必要で、状態になる。ほかの種類は値になる。`absent_if_missing = true` なら、値がないことが状態 `absent` になる。`list` は[一覧](#一覧extractlist)を参照 |
| `read` | observe では必須。次の節を参照 |

### 一覧（`extract.list`）

*v1.25.0 から。* 検索で対象を探すサービスに使います。応答の JSON の一覧に要素が 1 つだけ
あるとき、その要素から値を読みます（`pointer` は要素の中から始まります）。

```toml
extract = { pointer = "/ttl", as = "int", min = 1, max = 86400, absent_if_missing = true, list = { at = "/result", total = "/info/count", pages = "/info/pages", same = { "/name" = "{name}" } } }
```

| キー | 規則 |
|---|---|
| `at` | 一覧の場所 |
| `total`、`pages` | 一致した件数とページ数の場所。少なくとも一方が必要 |
| `same` | 要素が持つべき値（1〜8 個）。文字列として比べる。どれも `query` の値でなければならない。要求が、ちょうどその要素を求めるようにするため |

要素がなければ状態 `absent`、1 つならその値です。2 つ以上ある、件数と要素の数が合わない、
2 ページ以上ある、求めていない要素がある場合は、**判定できない**とします。Sinter が読むのは
1 ページだけなので、最大のページの大きさと、狭い条件で検索してください。

### `read`

| キー | 規則 |
|---|---|
| `effect` | `"none"`、または `"documented"` と `effect_note`（1〜200 文字） |
| `reference` | サービス自身の説明の `https` の URL。300 バイトまで。表示するだけで、開かない |
| `action` | `POST` では必須。`x-amz-target` の最後の部分か、固定の文字で書いた最後の区切り |

`POST` で読む操作は、動作の名前か最後の区切りが `create`、`put`、`update`、`delete`、
`send`、`start` のような変更を表す語で始まると拒否されます。`GET` と `HEAD` のパスでは
警告になります。どれも、読むだけの操作だという証明にはなりません。`describe` は
`declared by the author, not verified`（作者の宣言、未検証）と、根拠 `method` か `action`
を示します。

### 値の種類

`bind`、`slots`（キーは `class`）、型のフィールド（キーは `kind`）で使います。

| 種類 | キー | 値 |
|---|---|---|
| `ident` | `max_len` 1〜128 | 形式 1 の `ident` と同じ |
| `name` | `max_len` 1〜253 | 小文字の DNS 名。ラベルの先頭に `_` を使える |
| `label` | `max_len` 1〜63 | DNS のラベル 1 つ |
| `hex` | `max_len` 1〜64 | `0-9a-f` |
| `digits` | `max_len` 1〜32 | `0-9` |
| `int` | `min`、`max` | 整数 |
| `bool` | | `true` か `false` |
| `enum` | `values`、1〜32 個 | 並べた語 |
| `text` | `max_len` 1〜2048 | 制御文字のない文字列。JSON の本文だけで使える |

### 形式 2 の型

- フィールドはすべて必須です。slot には同じ名前のフィールドの値が入ります。種類は同じ
  でなければならず（`enum` は `ident` にも使えます）、フィールドが slot より広い値を
  許してはいけません。
- **状態**の facet は形式 1 と同じです。**値**の facet は `want = "field:NAME"` と
  `ensure = { absent = "OP", differs = "OP" }` を書きます（どちらか一方でもよい）。書いて
  いない場合の差は、`apply` では解消できないことになります。
- `precheck` と `deny` は形式 1 と同じです。`expand`、`config`、validator、handler、秘密の
  フィールドはありません。
- `read_only = true`（v1.25.0 から）：比べるだけの型です。facet に `ensure` を書きません。
- `within = { name = "zone_name" }`（v1.25.0 から）：フィールド（種類は `name`）は、`bind` の
  値そのものか、その下の名前でなければなりません。それ以外は、要求を送る前に拒否します。
- 型、precheck、`api.identity` のどれからも使われない操作は、警告になります。
