---
title: レシピフォーマット
description: 完全なレシピスキーマ — トップレベルフィールド、式、probe、補間、v1.18.0 の機能を使える場所。
---

レシピは YAML または TOML で書けます。どちらも同じ意味モデルに
コンパイルされます。以下の YAML の例は TOML にも等しく適用されます。

## 骨格

```yaml
version: 1                    # 必須

vars:                         # 省略可
  <name>: { value: ..., sensitive: <bool>, required: <bool> }

include: [...]                # 省略可。レシピファイルのリスト

resources: [...]              # 省略可。リソースのリスト

handlers: [...]               # 省略可。ハンドラのリスト

targets: { hosts: [...], groups: [...] }   # 省略可。v1.1.0 以降（インベントリ実行）

backup: { paths: [...] }      # 省略可。v1.1.0 以降（apply 前にコピー）

env: { NAME: value }          # 省略可。package/command の既定環境変数

plugins: [{ id, version }]    # 省略可。v1.9.0 以降（トップレベルのレシピのみ）

allow_writable_parents: [/opt/myapp]   # 省略可（トップレベルのレシピのみ）
```

許可されるトップレベルフィールド: `version`、`vars`、`include`、
`resources`、`handlers`、（v1.1.0 以降）`targets` と `backup`、`env`、（v1.9.0 以降）
`plugins`、および `allow_writable_parents`。それ以外はスキーマエラーです。

## env

レシピ内のすべての `package` / `command` リソースに既定で与える環境変数の
マップです。すべてのリソースに共通する設定（多くは HTTP(S) プロキシ）を
一度だけ書くためにあります。

```yaml
version: 1

env:
  HTTP_PROXY: "http://proxy.example.com:3128"
  HTTPS_PROXY: "http://proxy.example.com:3128"
  NO_PROXY: "localhost,127.0.0.1,.internal.example.com"

resources:
  - id: install
    type: package
    with: { name: curl, state: present }
  - id: one-off
    type: command
    with:
      program: /usr/local/bin/fetch
      env: { HTTPS_PROXY: "http://other-proxy:3128" }  # このリソースだけ上書き
```

- **適用範囲。** 受け取るのは `package` と `command` だけです（外部プロセスに
  環境変数を与える唯一のリソースだからです）。接続処理、パッケージの問い合わせ、
  サービス、ファイル操作には渡しません。
- **優先順位。** リソース自身の `env` が、その名前についてレシピ `env` を上書き
  します。他の名前は引き続き適用されます。リソースの値が既定で置き換わることは
  ありません。
- **名前は大文字小文字を区別します**（Linux と同様）。`HTTP_PROXY` と
  `http_proxy` は別の変数で、書いたとおりに渡されます。dnf と apt はどちらの
  綴りも解釈します。Sinter は大文字小文字を変換しません。
- **予約名** `PATH`、`LANG`、`LC_ALL`、`HOME` は拒否されます。ベースラインは
  Sinter が必ず設定します。
- **値**はリソース `env` と同様に `vars`/`facts` を補間できます（例:
  `"{{ vars.proxy }}"`）。`sensitive` な変数から導かれる値を使うと、継承する
  各リソースが sensitive になり、値はすべての出力で伏せられます。
- `env` は実行するレシピ本体にのみ書けます（include されたファイルには書けません）。

ホスト単位の `env` はありません。インベントリが定義するのはホスト・ポート・
資格情報だけで、ホスト変数はありません（`/ja/reference/cli/#複数ホスト`）。ホスト
ごとに異なるプロキシは、そのホスト用の別レシピ（または独自のリソースを持つ
include 断片）で表現します。

## targets

*Sinter v1.1.0 以降で利用できます。*

```yaml
targets:
  groups: [web]        # インベントリのグループ名
  hosts: [db01]        # インベントリのホスト名（グループとの和集合）
```

`--inventory` と組み合わせたときに、このレシピを実行してよいインベントリの
ホストを指定します。1 つ以上の名前が必要で、名前は静的です。`targets` は
実行するレシピにだけ書け、include されるファイルには書けません。
`--inventory` 使用時に `targets` の**ない**レシピはエラーです（インベントリに
あることは実行の許可になりません）。インベントリなし（`--host` または
localhost）では `targets` は無視され、従来の単一ターゲット動作のままです。
[複数ホスト](/ja/reference/cli/#複数ホスト)参照。

## backup

*Sinter v1.1.0 以降で利用できます。*

```yaml
backup:
  paths:
    - /etc/ssh/sshd_config
    - /etc/nginx
```

`apply` が何かを変更する前に、選択された各ターゲット上でコピーする静的な
絶対パスです。バックアップが失敗すると、リソースを 1 つも実行せずに apply
が止まります。`plan` は一覧表示のみ、`audit` は扱いません。include された
ファイルにも書けますが重複は不可で、`/` は指定できません。
[apply 前のバックアップ](/ja/reference/cli/#apply-前のバックアップ)参照。

*v1.10.0 から利用できます。* レシピでコピーの保存先を指定できます。

```yaml
backup:
  directory: /var/backups/sinter/web      # このファイルのパスの保存先
  paths:
    - /etc/nginx/nginx.conf
    - path: /var/lib/pgsql/.pgpass        # このパスだけの保存先
      directory: /var/backups/sinter/pg
```

パスの `directory`、同じファイルの `backup.directory`（include されたファイルには及びません）、プロジェクトファイル、
既定の保存先の順に決まります。保存先は静的な絶対パスで、各ターゲット上のパスです。宣言したパスと重なるものと、他の保存先を含むものは
拒否し、既定の保存先と同じ検査を行います。`plan` が各パスと保存先を表示するので、他の人のレシピを実行する前に確認してください。
サービスが読むディレクトリを保存先にしないでください。ディレクトリのすべてのエントリを読み込むサービスは、そこにある run ディレクトリで失敗することがあります。

パスごとに、どのリソースのためのバックアップかを書くこともできます。

```yaml
backup:
  paths:
    - path: /var/lib/app/data
      resources: [migrate]        # このレシピのリソース id
    - /etc/app/app.conf
```

```toml
[backup]
paths = [
  { path = "/var/lib/app/data", resources = ["migrate"] },
  "/etc/app/app.conf",
]
```

`resources` を書いても、通常の実行は変わりません。宣言したバックアップはすべて取得します。
違いが出るのは[部分実行](/ja/reference/cli/)のときだけです。指定したリソースのどれかを実行する
ならバックアップを取得し、すべてを `--skip-resource` で除外したなら取得しません（skipped と
報告されます）。id にはリソース、またはループ（その全インスタンス）を指定します。`resources` を
書かない場合、実行するリソースがそのパスに触れないとパスから判断できるときだけ、Sinter は
バックアップを取得しません。

## vars

```yaml
vars:
  port:
    value: 8080
    sensitive: false
  token:
    value: abc123
    sensitive: true
```

- `value` はリテラルです。変数が他の変数を補間することはできないため、
  前方参照や循環は存在し得ません。
- `required: true`（*v1.10.0 から*）は、変数ファイルで値を与える必要があることを示します。
  型は `value` で示します。`sensitive: true` とは併用できません。
- `sensitive: true` は、その値とそこから派生するすべてを、あらゆる
  出力と診断情報でマスクします。
- 変数ファイル（`--vars-file`）を使うと、宣言済みの変数に、実行・インベントリの
  グループ・1 台のホストを単位として別の `value` を与えられます。`sensitive` の
  変数は設定できません。
  [ホスト変数とグループ変数](/ja/reference/cli/#ホスト変数とグループ変数)を
  参照してください（v1.6.0 から利用できます）。

### 型付きの変数（*v1.18.0 から*）

```yaml
vars:
  app_port: { type: int, min: 1, max: 65535, value: 8080 }
  db_host: { type: string, format: fqdn, required: true }
  extra_opts: { type: map, values: { type: string }, optional: true }
```

- `type` は `string`、`int`、`float`、`bool`、`list`、`map` のどれかです。値は変換しません
  （`8080` は `"8080"` ではなく、`1` は `1.0` ではありません）。`type` が無ければ今までどおり
  `value` から型が決まり、制約は書けません。
- 制約: `int` は `min` / `max` / `enum`、`string` は `enum` / `format`（`name`、`fqdn`、
  `ipv4`、`ipv6`、`ip`、`cidr`、`abs_path`、`port`、`duration`）、`list` は `items` /
  `max_items`、`map` は `fields`（このキーだけ。項目に `optional: true` を書けます）か
  `values`（任意のキー）。
- `type` があれば、`required` の変数は `value` を省略できます。`optional: true` の変数は、
  どの層も値を与えなければ *absent* です。`defined(vars.x)` か `vars.x ?? 既定値` を通して
  だけ読めます。それ以外の参照はレシピの読み込みで拒否します（`absent_unguarded`）。
- bundle・環境ファイル・変数ファイル・`--var` を合成した最終の値を、ホストに接続する前に
  検査します: `schema_type_mismatch`、`schema_enum`、`schema_range`、`schema_format`、
  `schema_unknown_field`、`schema_missing_field`、`schema_limit`、`required_missing`。
  メッセージに値は出ません。
- 型付きの値には上限があります: 入れ子 8 段、リストの要素・マップのキー 1024、文字列 64 KiB、
  値全体 256 KiB（`schema_limit`）。
- ローカル承認は、型付きの変数のスキーマを値と一緒に拘束し、absent の変数は absent として
  拘束します。`sinter approve` の後に値を与えたりスキーマを変えたりすると、`apply --approval`
  は接続の前に止まります（`approval_vars_mismatch`）。

## probes（*v1.18.0 から*）

対象を読むだけの、閉じた観測です。名前を付けて宣言し、式で
`probes.<名前>.<フィールド>` として読みます。probe はコマンド、シェル、レシピの
argv を実行しません。型ごとに決まった 1 つの観測だけをします。

```yaml
version: 1
probes:
  data: { type: directory, path: /srv/app/data }
  token: { type: file, path: /etc/app/token, read: { max_bytes: 128 } }
  nginx: { type: package, name: nginx }
resources:
  - id: seed
    type: command
    when: probes.data.kind == "absent" || probes.data.empty
    with: { program: /usr/local/bin/app-seed }
```

| 型 | キー | フィールド |
|----|------|-----------|
| `path`、`file`、`directory`、`symlink` | `path`、`read`、`digest`、`refresh` | `kind`（`absent`、`file`、`directory`、`symlink`、`other`）、`uid`、`gid`、`mode`、`size`、`mtime`、`empty`（ディレクトリ）、`target`（リンク）。`read: { max_bytes: N }`（1〜65536）で `content`、`digest: true` で `sha256` |
| `package` | `name`、`refresh` | `installed`、`instances` |
| `service` | `name`、`refresh` | `exists`、`load_state`、`active_state`、`enabled` |
| `mount` | `path`、`refresh` | `is_mountpoint`、`source`、`fstype`、`options`（`/proc/self/mountinfo` から） |
| `free_space` | `path`、`refresh` | `avail_bytes`、`size_bytes`、`fstype`（`stat -f`） |
| `postgresql_data_dir` | `path`、`major_version`（必須）、`owner`、`group`（どちらも既定は `postgres`）、`refresh` | `state`、`initialized`、`pg_version`、`uid`、`gid`、`mode` |

- パスはシンボリックリンクをたどらずに観測します（リンクは `kind: symlink`）。
  ファイルのリソースと同じ親ディレクトリの検査をし、無いディレクトリの下のパスは
  `absent` です。`content` と `sha256` は通常のファイルだけから、一致しなければならない
  2 回の `lstat` の間で読みます。
- 取れない probe は **unavailable** で、`absent` にはしません（権限が無い、信頼できない
  親、タイムアウト、大きすぎる、UTF-8 でない、読む間に変わった）。facts と同じく式は
  不明（`probe_unavailable`）になり、plan はそのリソースを不明と示し、apply は変更の前に
  そのリソースを失敗にし、audit はそのリソースのエラーにします。
- `postgresql_data_dir` は PostgreSQL のデータディレクトリを次の順で分類します:
  `symlink`（ディレクトリ自身がリンク）、`not_empty_unrecognized`（ディレクトリでない）、
  `absent`、`bad_ownership`（所有者かグループが期待と違う、または mode が `0700` /
  `0750` 以外。このときは中身を見ない）、`running`（`postmaster.pid` がある）、`empty`、
  `version_mismatch`（`PG_VERSION` が別の版）、`initialized`（`PG_VERSION` が
  `major_version`、`global/pg_control` が通常のファイル）、それ以外は
  `not_empty_unrecognized`。`initialized` は初期化済みのディレクトリで true で、
  `running` のときも true です。どこかを観測できないと probe は unavailable になるので、
  `probes.pg.state == "absent" || probes.pg.state == "empty"` のような条件は false では
  なく不明になります。それで守った initdb は黙って skip されず、失敗します。守ったリソースの
  直前にディレクトリを確かめ直すものはなく、エラーにすべき状態（`version_mismatch`、
  `bad_ownership`）は skip にしかならないので、`creates:` を 2 つ目の guard として
  残してください。前のリソースがホストを変える（サーバーのパッケージを導入するなど）ときは、
  probe に `refresh: on_use` を付けてください。付けないとスナップショットが古くなり、新しい
  ホストでは守ったリソースが失敗します。付けると apply はそのリソースの直前にディレクトリを
  読み直します（それでも別の観測で、リソースと一体ではありません）。マウントポイントの最上位のディレクトリは `lost+found` のため
  `not_empty_unrecognized` になります。データディレクトリはマウントポイントの下に置いて
  ください。PostgreSQL のクラスタ専用のリソース（`postgresql_cluster`）は v1.18.0 には
  ありません。
- probe は facts といっしょに、どのリソースよりも前に 1 回取ります（plan と apply が
  共有するスナップショット）。何かを変えた、または変えたかもしれないリソースは、影響し
  うる probe を **stale**（`probe_stale`、「apply の後に分かる」）にします。`file`、
  `directory`、`link`、`template` はそのパスと同じ・上・下のパスの probe を、ほかの型は
  すべての probe を stale にします。`refresh: on_use` は、apply でその probe を読む
  リソースの直前に取り直します。
- `content` と `sha256` は sensitive です。読めるのは `when` だけで（`with` の値、
  テンプレートの本文、`changed_when` はレシピの読み込みで拒否）、出力しません。
  JSON の出力は `probe_records` に各 probe（取得元、身元、世代、状態、ほかのフィールド）
  を示します。
- 上限: probe 64 個、`content` 64 KiB、観測 1 回 30 秒。取り始めてから 120 秒を過ぎると
  次の probe を始めず、`refresh: on_use` の取り直しも 1 回の実行で 256 回か合計 120 秒を
  超えると始めません（始めた probe は最後まで取るので、観測の多い probe は 120 秒を超える
  ことがあります。始めなかった probe は `budget_exhausted` で unavailable）。1 つずつ順に
  取ります。probe を宣言できるのはトップレベルのレシピだけです。
- **普通の CLI だけで使えます。** v1.18.0 では、probe を宣言したレシピは承認の経路で
  使えません。`plan --approval-request`、`apply --approval`、Tunnel の依頼ツール・
  承認者・runner は、接続の前に拒否します（`refused_until_approved_plan_binding`）。
  probe の値はまだ承認に結び付けられないためです。MCP の `plan_host` と `audit_host` は、
  target の profile の `probe_paths`（既定は空）の中の probe を `when` の中でだけ受け付け、
  `read` と `digest` を拒否し、probe の値を返しません。`sinter_plan` は probe を拒否します。

## plugins

*v1.9.0 から利用できます。* [Resource Plugins](/ja/reference/resource-plugins/) を `id` と
`version` で有効にします。書けるのはトップレベルのレシピだけで、include されたファイルに
`plugins` を書くと拒否します。

## allow_writable_parents

Sinter は通常、親ディレクトリを他のアカウントが（スティッキービットなしで）書き込める
パス（モード `0777`、共有グループの `0775` など）を拒否します。Sinter の確認と変更の間に、
他のアカウントがそこにあるエントリを差し替えられるからです。このフィールドには、それでも
このレシピが **ファイル全体を公開する、またはファイルを削除する** ことを許すディレクトリを
列挙します。

```yaml
version: 1
allow_writable_parents: [/opt/myapp/drop]
resources:
  - id: drop_conf
    type: file
    with:
      path: /opt/myapp/drop/app.conf
      content: "level = 2\n"
```

```toml
allow_writable_parents = ["/opt/myapp/drop"]
```

規則:

- 重複のない静的な絶対パスを最大 32 個（`{{ }}`、`.`/`..`、連続または末尾の `/` は不可）。
  `/` は拒否します。書けるのはトップレベルのレシピだけです。include されたファイルに書くと
  拒否し、バンドルファイルにはこのフィールドはなく、バンドルの各レシピは自分のリストだけを
  使います。MCP のマニフェストでは使えません。
- `sinter validate` は、列挙したディレクトリごとに警告を 1 つ表示します。
- 列挙したディレクトリが受け入れられるのは、パスの **直接の親** であり、シンボリックリンクで
  ない実ディレクトリで、root（`--sudo` なしなら接続ユーザーも可）が所有し、他のアカウントの
  ディレクトリの中になく、ACL がなく、その上のディレクトリがすべて通常の検査に通り、実行が
  root（root ログインまたは `--sudo`）であるときだけです。
- 使えるのは `file`、`template`、`file_merge` だけで、ファイル全体を（所有者・グループ・
  モードとともに）作成・置換するか、削除（`state: absent`）するときだけです。そこでは plan
  でも apply でも次を拒否します: 所有者・グループ・モードだけの変更、`validate` コマンド、
  `directory`（`parents: true` が作る親も含む）、`link`、その他のリソースタイプ、その
  ディレクトリ内のパスの `backup`。
- 既存のエントリは、ないか、root（`--sudo` なしなら接続ユーザーも可）が所有しハード
  リンクが 1 つの通常ファイルでなければなりません。シンボリックリンクや他のアカウントの
  ファイルは拒否します。256 KiB を超える既存ファイルは拒否します（リンクをたどらずにその
  大きさまで読むため）。読むたびに、その検査に通ったファイルそのもの（同じデバイス・inode・
  変更時刻で、ハードリンクが 1 つのまま、root 所有のまま）でなければなりません。検査の後で
  改名やリンクで持ち込まれたファイルは拒否し、読みません。
- そのディレクトリにあるファイルの既存の内容は **決して表示しません**。他のアカウントは、
  同じファイルシステム上で手の届くファイル（root だけが読めるファイルも含む）を管理対象の
  名前に改名でき、上の検査からは Sinter が書いたファイルと区別できないからです。plan は
  大きさだけを示し（"… bytes, content differs (not shown)"）、"content diff not shown: …"
  という注記を付けます。`sensitive` でないリソースでも同じです。audit はもともと内容を
  表示しません。
- `file_merge` は既存の内容を残すので、そのようなディレクトリでは、既存のファイルを
  より多くのアカウントが読めるようにする公開を（plan でも apply でも同じメッセージで）
  拒否します: 既存のモードにない読み取りビットを加える `mode` の宣言（`0600` → `0644`）、
  または既存のものと異なる `owner` や `group` の宣言です。これらを指定しない（既存の値を
  保つ）か、既存の値を宣言してください。より狭いモードは許可します。ファイルがまだない
  場合は、宣言した `owner`、`group`、`mode` を適用します。
- このフィールドを使った結果にはすべて "parent … is writable by other accounts; allowed by
  allow_writable_parents" という注記が付きます（テキストと JSON）。公開のたびに、Sinter は
  自分の空の `.sinter-stage.*` ディレクトリを削除します。削除するのは、その名前で空であり、
  ステージングディレクトリの所有者（root）・ランダムなグループ・inode を持つエントリ 1 つだけ
  です（他のアカウントにはそのようなエントリを作れません）。その間に他のアカウントが改名・
  中身の追加・差し替えをした場合は削除せずに残し、注記で場所を報告します（公開は有効なまま
  です。都合のよいときに削除してください）。Sinter の確認と削除のわずかな間に、他のアカウントが
  自分の空ディレクトリをその名前に差し替えた場合は、そちらが削除されます。そのアカウント自身にも
  削除できるものであり、中身のあるディレクトリは決して削除しません。この削除は実機ではまだ計測していません（GNU
  `find -inum -empty -delete`、削除したディレクトリのリンク数）。

ディレクトリを列挙することで受け入れること: そこに書き込めるアカウントは、Sinter が書いた
後のファイルを置換・改名・削除でき、ファイルのモードが許す範囲で読め、管理対象の名前に
別のファイルを置けます（Sinter はそれを置換するか、`file_merge` なら読めるアカウントを
広げずに編集します）。Sinter が保証する
のは、そのディレクトリを理由に root がその外の何かを書き込み・変更・削除せず、その外への
リンクをたどらないこと、そこで見つけたファイルの内容を表示しない（`file_merge` はより広く
読めるようにもしない）こと、そして公開した内容が宣言どおりだったことだけです。このフィールドがなくても、`sinter audit`
はそのようなパスを読み取り専用で観測します（[audit](/ja/reference/cli/) を参照）。

## resources

| フィールド | 必須 | 型 | 補足 |
|-----------|------|-----|------|
| `id` | はい | string | 一意。`depends_on`、`notify`、`registers` でも使われる。 |
| `type` | はい | string | 22 の組み込みタイプ（[`file`](/ja/reference/resources/file/)、[`directory`](/ja/reference/resources/directory/)、[`link`](/ja/reference/resources/link/)、[`template`](/ja/reference/resources/template/)、[`command`](/ja/reference/resources/command/)、[`package`](/ja/reference/resources/package/)、[`service`](/ja/reference/resources/service/)、[`systemd_timer`](/ja/reference/resources/systemd_timer/)、[`nm_connection`](/ja/reference/resources/nm_connection/)、[`group`](/ja/reference/resources/group/)、[`user`](/ja/reference/resources/user/)、[`postgresql_role`](/ja/reference/resources/postgresql_role/)、[`file_merge`](/ja/reference/resources/file_merge/)、[`dnf_repository`](/ja/reference/resources/dnf_repository/)、[`dnf_module`](/ja/reference/resources/dnf_module/)、[`crypto_policy`](/ja/reference/resources/crypto_policy/)、[`sysctl`](/ja/reference/resources/sysctl/)、[`hostname`](/ja/reference/resources/hostname/)、[`tuned`](/ja/reference/resources/tuned/)、[`timezone`](/ja/reference/resources/timezone/)、[`locale`](/ja/reference/resources/locale/)、[`kernel_module`](/ja/reference/resources/kernel_module/)）のいずれか、または有効にした [Resource Plugin](/ja/reference/resource-plugins/) の `<plugin>.<name>` タイプ（v1.9.0 から）。 |
| `with` | はい | map | タイプ固有のパラメータ（各リソースページを参照）。 |
| `when` | いいえ | string | このリソースと依存先をゲートする boolean 式。 |
| `loop` | いいえ | list | アイテムごとに 1 回展開。フィールド内で `{{ item }}`。 |
| `depends_on` | いいえ | list | 先に完了している必要があるリソース id。 |
| `notify` | いいえ | list | 変更時に起動されるハンドラ id。 |
| `sensitive` | いいえ | bool | このリソースのすべての値をマスクする。 |

## handlers

| フィールド | 必須 | 補足 |
|-----------|------|------|
| `id` | はい | リソースとハンドラをまたいで一意。 |
| `type` | いいえ | ハンドラの種別。既定は `service`。`service`、`ca_trust`、`command` と（v1.15.0 から）`plugin` が実装されています。それ以外の値は検証で拒否されます。 |
| `service` | はい（種別 `service`） | 対象サービス。他の種別では指定できません。 |
| `action` | はい（種別 `service`） | `restart` または `reload`。他の種別では指定できません。 |
| `with` | はい（種別 `command`） | `program`（絶対パス）、`args`（文字列のリスト）、`timeout_seconds`（1〜3600）。他の種別では指定できません。 |
| `plugin` | はい（種別 `plugin`） | 有効にした [Resource Plugin](/ja/reference/resource-plugins/#firewalld-030) の id（`[a-z0-9_-]`、1〜64 バイト）。他の種別では指定できません。 |
| `op` | はい（種別 `plugin`） | そのプラグインのカタログにあり、トラストファイルで許可されたハンドラ操作（同じ文字種）。他の種別では指定できません。 |
| `sensitive` | いいえ | ハンドラの詳細をマスクする。 |

ハンドラは apply の最後に 1 回だけ実行されます。変更されたリソースが
通知した場合に限られます。

各ハンドラの実行前に、管理対象のユニット入力が変更されている場合、または
ユニットが `NeedDaemonReload=yes` を報告している場合、Sinter は systemd
システムマネージャを同期（`systemctl daemon-reload`）し、ユニットを再観測して
からアクションを実行し、検証します。reload は restart ではありません。変更した
ユニットファイルを実行中のプロセスに反映するには、`restart` ハンドラを
notify してください。Sinter はリソースの順序を並べ替えないため、ユニット
ファイルを書くリソースは、それを使うサービスより前に置く必要があります
（`depends_on` または宣言順）。
[service](/ja/reference/resources/service/#マネージャの自動同期)を参照して
ください。

## 補間

文字列には `{{ expression }}` を埋め込めます:

```yaml
content: "listen = {{ vars.port }}"
```

フィールド全体が 1 つの `{{ ... }}` トークンの場合、型付きの値が
保持されます（整数は整数のまま、など）。

## 式

`when`、`changed_when`、補間で使われます:

- 入力: `vars.<name>`、`facts.hostname`、`facts.os.name`、
  `facts.os.family`、`facts.os.version`、`facts.os.version_major`、
  `facts.arch`、`registers.<name>.<field>`、`item`、`result.<field>`
  （`changed_when` 内）。
- `facts.os.version_major`（v1.5.1）は**整数**です。`VERSION_ID` の最初の `.` より
  前の部分です（`8.10` → `8`、`24.04` → `24`）。`VERSION_ID` が数字だけの版の
  ときにだけ存在し、そうでなければ使うとエラーになります（推測した数値には
  なりません）。family と組み合わせて使ってください:
  `when: "facts.os.family == 'redhat' && facts.os.version_major < 10"`。
- 追加の facts（*v1.18.0+*）: `facts.os.id`、`facts.os.id_like`（リスト）、
  `facts.kernel.release`、`facts.kernel.version`、`facts.cpu.count`、
  `facts.memory.total_bytes`、`facts.swap.total_bytes`、`facts.swap.free_bytes`、
  `facts.virtualization.type`、`facts.virtualization.container`（ないときは `none`）、
  `facts.boot.firmware`（`uefi` か `bios`）、`facts.uptime_seconds`、`facts.boot.id`。
  資源が参照したときだけ、固定の読み取り専用のコマンドで読みます。対象が返さない
  fact は **unavailable** です。式は unknown（`fact_unavailable`）になり、plan は資源を
  unknown と示し、apply は変更の前にその資源を失敗させ、audit はその資源のエラーを
  報告します（`when`、`with` の値、テンプレート本文のどこで読んでも同じ）。false として
  読むことはありません。結果がその fact に依存する限り式は unknown のままです
  （`x || true` は true のまま）。`hostname` 資源が名前を変えた後は、その実行の
  残りで `facts.hostname` は unknown（`fact_stale`）です。JSON 出力は取得した fact を
  `fact_records` に並べます。実ホストの MCP の出力（`sinter_plan_host` と Tunnel の
  `sinter_get_run`）は `boot.id` の値を示しません。その記録は状態を残し、
  `"value_withheld": true` を示します（CLI の出力は値を示します。ホストの証明のためだけに
  読んだ `boot.id` は一覧に出しません）。ローカルの承認（`plan --approval-request`、
  `apply --approval`）はこれらの facts を受け付けます。その apply は、承認と照合した
  再計画の facts と controller ファイル（テンプレート本文、`file` の `source`）を使い、
  対象が再起動した場合やホスト名が異なる場合は変更の前に止まります
  （`snapshot_host_changed`）。資源のどこであっても `uptime_seconds` と
  `swap.free_bytes` は拒否し（`refused_volatile_fact`）、シンボリックリンク、16 MiB を
  超えるもの、読み取り中に変わったテンプレートや `source` も拒否します
  （`refused_controller_file`）。AB1 から、トンネルの承認も同じ規則です（依頼
  `sinter-operate-request/3`、承認 `sinter-approval/4`）。承認は各資源の適用する内容と
  読んだ facts も拘束し、apply は各変更の直前に照合します（`approved_plan_mismatch`）。
- `&&` と `||` は短絡評価です。左のオペランドで結果が決まるとき、右は評価しません。
- 演算子: `==` `!=` `<` `<=` `>` `>=` `&&` `||` `!` と括弧。v1.18.0 からは
  `in` / `not in`（リストの要素、map のキー、部分文字列）、`??`（存在しないキー、
  リストの範囲外の添字、null のときの既定値）、`is null` / `is not null` も使えます。
- 参照は構造化された値の中を読めます（*v1.18.0 から*）: `vars.cfg.vhosts[0].server_name`、
  `vars.limits["nofile"]`、`item.name`、`template.backends[1].addr`。存在しないキーや
  添字はエラー（`missing_key`、`index_out_of_range`）です。`defined(...)` か `??` を
  通して読む場合だけエラーになりません。添字はリテラルだけで、`vars.m[vars.k]` は
  使えません。
- 関数（*v1.18.0 から*、閉じた一覧）: `defined`、`length`、`lower`、`upper`、`trim`、
  `starts_with`、`ends_with`、`version_compare`、`keys`、`values`、`items`。
  ユーザ定義関数なし。裸の識別子なし。算術と暗黙の型変換もありません。
- 上限（*v1.18.0 から*）: 1 つの式は 4 KiB まで、括弧と `!` の入れ子は 32 段まで
  （`expression_too_deep`、`expression_too_long`）。1 回の評価は 10,000 ステップまで、
  1 回の読み込み、または 1 ホストでの 1 回の実行の評価全体は 20,000,000 単位まで
  （`evaluation_limit`）。plan と apply は別々に数えるので、plan が成功した実行でも
  apply が `evaluation_limit` で止まることがあります（評価中のリソースを変更する前に
  止まり、それより前のリソースは適用されたままです）。
- `outputs` と `resources` は予約名です（*v1.18.0 から*）。
- `when`/`changed_when` は boolean を生成する必要があります。
  truthiness による型変換はありません。
- 順序比較は数値と文字列にのみ適用されます。等値比較は同じ型の
  オペランドが必要です（int/float は数値として比較可能）。
- 未知の値との比較は unknown を返します。リソースは推測されるのでは
  なく indeterminate になります。

## 条件、register、依存

`when`、`register`、`depends_on` の組み合わせの挙動です（v1.5.1 でも挙動は
変わりません。この節は 1 か所にまとめて示すためのものです）。

| 状況 | 結果 |
|------|------|
| `when` が false | リソースは `skipped_by_condition`。自分の条件は依存より先に評価します。 |
| 依存先が自分の `when` で飛ばされた | 依存するリソースは **blocked** になります（飛ばされたリソースは `depends_on` を満たしません）。ただし、依存するリソース自身の `when` が先に false になる場合は除きます。 |
| `creates` / `removes` の guard で実行されなかった `command` | 依存先からは**満たした**ものとして扱います。`register` には未実行の結果（`executed: false`、`exit_code: null`）が入ります。 |
| 自分の `when` で飛ばされたリソースの `registers.<name>` を `when` で読む | **エラー**（`undefined register`）。apply ではそのリソースが失敗して止まり、plan はプランのエラーで終わります。 |
| plan | command は実行しないので、register を読む `when` は Unknown になり、リソースは unknown と報告されます。 |

リリースごとの安全な分岐（例: EL8 / EL9 にだけある手順）:

- リリース固有の手順の register を読むリソースは、その手順を `depends_on` に
  直接書き（`validate` が要求します）、自分の `when` の先頭に同じリリースの条件を
  置いてください。自分の条件は依存より先に評価されるので、ほかのリリースでは
  blocked ではなく skipped になり、register は手順が実行されたときだけ読まれます:
  `when: "facts.os.version_major < 10 && registers.state.exit_code == 1"`。
- リリース固有の手順が実行済みであればよいだけのリソース（例: module を有効に
  する手順のあとに導入する `package`）は、その手順を `depends_on` に書かないで
  ください。ほかのリリースでは、飛ばされた手順がそのリソースを blocked にします。
  代わりに、その手順より**後**に宣言してください。宣言順と fail-fast で順序が
  保たれ、失敗すれば実行が止まります。
- [`examples/recipes/postgresql-os.yaml`](https://github.com/hagix9/sinter/blob/main/examples/recipes/postgresql-os.yaml) と [`epel-crb.yaml`](https://github.com/hagix9/sinter/blob/main/examples/recipes/epel-crb.yaml) を参照してください。

## v1.18.0 の機能を使える場所

通常の CLI（`validate`、`plan`、`apply`、`audit`）は、このページのすべてに対応します。
承認付きの経路、読み取り専用の MCP ツール、Tunnel apply が受け付けるものはそれより
少なくなります。下の拒否は、どれもホスト上の何かを変える前に起こり、署名済みの承認や
ローカルの承認で解除されることはありません。

| 機能 | 通常の CLI | ローカルの承認（`plan --approval-request`、`sinter approve`、`apply --approval`） | MCP（`sinter mcp`、読み取り専用） | Tunnel apply（依頼ツール、承認者、runner） |
|------|------------|------------------------------------------------------------------------------|-----------------------------------|------------------------------------------|
| 環境、`--var`、bundle の `vars` | 対応 | 対応。環境と解決したすべての変数を拘束（`approval_vars_mismatch`） | project file、変数ファイル、`--var` はない（マニフェストだけ） | 環境は operate policy が決める。`--var` はない。公開した変数ファイルは静的な検査を通る（`vars_refused`） |
| 型付きの変数 | 対応 | 対応。スキーマと値を拘束 | 対応（レシピの既定値） | 対応。静的な検査で確認 |
| 式（`in`、`??`、関数、構造化された参照） | 対応 | 対応。各リソースが適用する内容を拘束（AB1） | 対応 | 対応。ただし tunnel の規則が判定する値（`state`、`mode`、アカウント名、グループとシェル、カーネルパラメータ名、`link` の `target`、`user` の `home`）は `{{ }}` を使わずに書く必要がある。変数で組み立てた `path` は適用される値で判定 |
| v1.18.0 で追加した facts | 対応 | 対応。ただし `uptime_seconds` と `swap.free_bytes` は拒否（`refused_volatile_fact`） | `sinter_plan_host` / `sinter_audit_host` が読む。`boot.id` の値は出力に出さない | ローカルの承認と同じ |
| probes（`postgresql_data_dir` を含む。上の probes の節） | 対応 | 依頼の作成時と `apply --approval` で拒否（`refused_until_approved_plan_binding`）。`sinter approve` 自体は probe を検査しない | `sinter_plan_host` / `sinter_audit_host` で、対象の `probe_paths` の内側、パスを持つ種類だけ（`package` と `service` は拒否）、`when` の中だけ、`read` / `digest` なし、値は返さない。`sinter_plan` は拒否 | 拒否（依頼ツール、承認者、runner） |
| `syntax: 2` の `template` | 対応 | 対応。syntax、テンプレート本文、出力を拘束 | 拒否（テンプレートは `source:` が必要） | 拒否（テンプレートは `source:` が必要） |
| Resource Plugins（`nginx`、`apache`、`firewalld`） | 対応 | 対応。各リソースの適用する内容とプラグインの由来を拘束 | 拒否（読み取り専用の plan と audit でも） | 拒否（プラグインから展開したリソースも） |
| plan が unknown になるリソース（実行される `command`、`registers.*` を読むものなど） | 対応 | 拒否（`approval_unusable`）。承認なしで apply する | — | 拒否 |

`when` と `register` の動作は「条件、register、依存」の節のとおりです。

## 厳格性

- YAML フロントエンドはエイリアス/アンカー、マージキー、重複キー、
  非有限の浮動小数点を拒否します。
- TOML フロントエンドは日時と非有限の浮動小数点を拒否します。
- リソースやハンドラ id の重複は拒否されます。リソース id と衝突する
  ハンドラ id はエラーです。
- 2 つのステートフルなファイルシステムリソースが完全に同じパスを
  管理することはできません。
