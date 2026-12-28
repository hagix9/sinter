---
title: レシピフォーマット
description: 完全なレシピスキーマ — トップレベルフィールド、式、probe、補間、経路ごとに使える機能。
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
```

許可されるトップレベルフィールド: `version`、`vars`、`include`、
`resources`、`handlers`、（v1.1.0 以降）`targets` と `backup`、`env`、（v1.9.0 以降）
`plugins`。それ以外はスキーマエラーです。（以前のバージョンのトップレベル
`allow_writable_parents` は、v1.22.0 でリソース単位の
[`accept_risk`](#accept_riskv1220-から) に置き換わりました。
[`accept_risk` への移行](#accept_risk-への移行v1220)を参照してください。）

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

*v1.18.0 から。* **既知の秘密と重なるバックアップは拒否します。** ただし v1.24.0 からは、秘密が 1 つの
ファイルで [`recipients`](#recipients-と-encrypt) があれば、暗号化して保存します。通常のコピーは
ターゲット上の平文です（モード 0700 は暗号化ではありません）。`backup.paths` の項目が既知の秘密と一致する、
それを含む、またはその下にある場合、`plan` と `apply` はレシピを拒否します（終了コード 2、
`backup_covers_secret`。接続、読み取り、コピー、変更の前）。既知の秘密は次のとおりです。

- `sensitive: true`、sensitive な変数の使用、秘密の内容（`{ secret: … }`）、またはそれらの
  リソースの register や結果の使用がある `file`、`template`、`file_merge`、`systemd_timer`、
  `sysctl`、`dnf_repository` リソースのパス。同じ条件の `kernel_module` リソースのすべての
  ファイル
- `password_hash` を持つ `user` リソースに対する `/etc/shadow` と `/etc/shadow-`
- Sinter が知らないファイルに、リソースが秘密を書く可能性のある場所。sensitive な `hostname`、
  `locale`、`timezone`、`tuned`、`crypto_policy`、`nm_connection`、`dnf_module`、
  `selinux_*` では、`/etc` の下のその型のファイル（メッセージに表示します）と `/var`、
  `/run`、`/boot`。`password_verifier` を持つ `postgresql_role`（検証子はクラスタのデータ
  ディレクトリに保存されます）では、`/etc` の外のすべてと、名前に `postgres`、`pgsql`、
  `pgdata`、`pg_` を含むパス。v1.23.0 までは、このようなレシピでは一切バックアップを宣言
  できませんでした
- リソースの有無に関係なく、ホスト自身の秘密: shadow ファイルと SSH ホスト秘密鍵（したがって
  `/`、`/etc`、`/etc/ssh` は拒否。`/etc/security` は、古いパスワードハッシュのファイル
  `/etc/security/opasswd` が空でないホストでだけ拒否。`/etc/ssh/sshd_config` は拒否しない）、および秘密らしい名前
  のパス（`ssh_host_*`、`id_*`、`.ssh` ディレクトリ内のファイル、`*.key`、`*.p12`、
  `*.pfx`、`*.jks`、`*.keystore`）。公開鍵（`*.pub`、`authorized_keys`、`known_hosts`）は除く。
  さらに `.ssh` ディレクトリそのものと、`private` という名前のディレクトリ（例:
  `/etc/pki/tls/private`）およびその配下のパス
- v1.21.1 から、`*.pem` と `*.pub` という名前のパス（上の規則で拒否されないもの）は
  内容で判定します。plan と apply は何かをコピーする前に対象ホストのファイルを読み、
  公開証明書（1 つまたはチェーン）、CRL、公開鍵、SSH 公開鍵だけを含む場合（改行は LF
  でも CRLF でも可）にだけバックアップします。秘密鍵、証明書と秘密鍵の混在、壊れた
  ブロックや未知のブロック、読めないファイル、通常ファイルでないものは拒否します。
  v1.21.1 より前は、`*.pem` はすべて拒否し、`*.pub` は名前だけで通していました。
  Sinter は証明書の信頼性、有効期限、署名を検証しません。

`state: absent`、`when`、`--skip-resource`、`--skip-recipe` でも拒否は解除されません（以前の
apply が秘密を書き込んでいる可能性があるため）。バンドルでは、同じホストで実行する他の
レシピの秘密に対してもバックアップを検査します。`validate` は警告し（レシピごと）、`audit`
は影響を受けません。上書きオプションはありません。`recipients` を書いてそのファイル自体を
指定するか、そのパスを外すか、秘密を含まない狭いパスを列挙してください（例: `/etc` ではなく `/etc` 配下の設定ファイル）。

**限界: これは既知の秘密の検査であり、秘密の検出機能ではありません。** バックアップは、
`apply` が変更する前の内容を保全するためのものです。暗号化するのは、検査で見つかった
ファイルと `encrypt: true` を付けたファイルだけです。検査に使うのはレシピの宣言と上の分類だけで、宣言した
ディレクトリの下のファイルを読んだり分類したりはしません。次の秘密は検出できない場合が
あります。

- 以前の別の実行、またはこの実行に含まれないレシピが書いた秘密
- `command`・プラグイン・パッケージが書いた秘密、上に挙げていない名前の鍵
- バックアップするディレクトリ（例: ホームディレクトリ）の下にある利用者の秘密鍵
- Sinter の外で作られたハードリンクやバインドマウントによる、秘密への別の経路

名前による判定は、鍵のような名前の公開ファイル（例: `*.key` という名前で保存した証明書）を拒否する
ことも、別の名前の秘密（例: PostgreSQL の `.pgpass`）を見逃すこともあります。拒否を避けるために広いディレクトリを
宣言しないでください。ディレクトリは丸ごとコピーされ、その中の秘密も平文でコピー
されます。バックアップのパスを宣言する前に、秘密が含まれないことを確認するか、秘密の
ファイル自体を `encrypt: true` を付けて指定してください。

*v1.10.0 から利用できます。* レシピでコピーの保存先を指定できます。

```yaml
backup:
  directory: /var/backups/sinter/web      # このファイルのパスの保存先
  paths:
    - /etc/nginx/nginx.conf
    - path: /var/lib/pgsql/data/postgresql.conf   # このパスだけの保存先
      directory: /var/backups/sinter/pg
```

パスの `directory`、同じファイルの `backup.directory`（include されたファイルには及びません）、プロジェクトファイル、
既定の保存先の順に決まります。保存先は静的な絶対パスで、各ターゲット上のパスです。宣言したパスと重なるものと、他の保存先を含むものは
拒否し、既定の保存先と同じ検査を行います。`plan` が各パスと保存先を表示するので、他の人のレシピを実行する前に確認してください。
サービスが読むディレクトリを保存先にしないでください。ディレクトリのすべてのエントリを読み込むサービスは、そこにあるディレクトリで失敗することがあります。

`timestamp`（v1.23.0 から）：`true` は、ホスト名の下に実行ごとの日時付きディレクトリを作ります。
`false` は、`<保存先>/<ホスト>/latest/` の下に同じ状態を 1 つだけ残し、最新のコピーを元の名前で保存します。
**v1.24.0 からは、これが既定です**（以前の既定は `<保存先>/<run-id>/`）。レシピの値はプロジェクトファイルの値より優先し、include されたファイルは
自分の値を使います。
[ホストごとの保存と、同じ状態を 1 つだけ残す保存](/ja/reference/cli/#ホストごとの保存と同じ状態を-1-つだけ残す保存)参照。

```yaml
backup:
  directory: /data/backups/sinter
  timestamp: true
  paths:
    - /etc/ssh/sshd_config
```

### `recipients` と `encrypt`

*v1.24.0 から。* `recipients` は age の公開鍵（`age1…`）のリストで、レシピかプロジェクトファイルに
書きます。秘密として拒否されるはずのファイルを、暗号化して保存します。パスに `encrypt: true` を
付けると、ほかのファイルも暗号化します。

```yaml
backup:
  recipients: [age1...]
  paths:
    - /etc/pki/tls/private/web.key
    - { path: /etc/app/settings.ini, encrypt: true }
```

秘密鍵は書かないでください（拒否します）。`recipients` の無い `encrypt: true` も拒否します。
それでも拒否するものと仕組みは、[暗号化バックアップ](/ja/reference/cli/#暗号化バックアップ)を参照してください。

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

## checks（*v1.23.0 から*）

`sinter audit` が、リソースとは別に、稼働中のシステムについて確認する内容です。`plan` と `apply` は宣言を
読むだけで、何もしません。check は利用者のコマンドを実行せず、何も変更しません。

```yaml
version: 1
resources:
  - { id: nginx, type: service, with: { name: nginx, state: running, enabled: true } }
checks:
  web_port:    { type: port, port: 8443, service: nginx }
  web_process: { type: process, program: /usr/sbin/nginx }
  data:        { type: mount, path: /data, fstype: xfs, options: [rw] }
  uplink:      { type: interface, name: eth0, address: 192.0.2.10 }
  db_name:     { type: dns, name: db.example.com, addresses: [192.0.2.20] }
  db:          { type: tcp, host: db.example.com, port: 5432, timeout_seconds: 3 }
  health:      { type: http, url: "https://app.example.com:8443/health", status: 200 }
```

| 種類 | フィールド | `PASS` になる条件 |
|---|---|---|
| `port` | `port`。任意で `protocol`（`tcp` が既定、または `udp`）、`address`、`service` | 待ち受けている。`service` を書いたときは、待ち受けているのがそのユニットのプロセスだけ |
| `process` | `program`（絶対パス） | そのファイルを実行しているプロセスがある |
| `mount` | `path`。任意で `fstype`、`options` | マウントされていて、種類と、書いたオプションがすべて、マウントかファイルシステムにある。カーネルがファイルシステムを読み取り専用にした場合、`rw` は一致しない |
| `interface` | `name`。任意で `address` | 有効で、そのアドレスを持つ |
| `dns` | `name`。任意で `addresses`、`timeout_seconds` | 対象ホストで名前解決でき、書いたアドレスをすべて含む |
| `tcp` | `host`、`port`。任意で `timeout_seconds` | 対象ホストから接続できる。データは送らない |
| `http` | `url`。任意で `status`（200）、`timeout_seconds` | 対象ホストからの GET 1 回で、その状態コードが返る |

- 値はすべて、レシピを読み込む時点で決まるものだけです。変数は使えますが、facts、register、機密の値は
  使えません。check は 64 件までです。`timeout_seconds` は 1〜60 秒（省略時 10 秒）です。確認を始めて
  180 秒を過ぎたら、残りの check は始めません。
- 何も前提にしません。書いたポート、アドレス、URL だけを確認します。
- `dns`、`tcp`、`http` は、対象ホストから、書いた宛先へ 1 回だけ通信します。`http` はリダイレクトを
  追わず、プロキシを使わず、証明書を必ず検証します。本文とヘッダーは残さず、URL のクエリは `?...` と
  表示します。ユーザー名やパスワードを含む URL は拒否します。GET を送るので、GET で何も変わらない URL を
  指定してください。
- `service` を書いた `port` と、`process` には、ほかのアカウントのプロセスを見るために `--sudo` か root が
  必要です。ない場合は `NOT_CONFIRMED` になります。
- `UNHEALTHY` になるのは、観測に成功して、期待と違うと分かったときだけです。プログラムの失敗や、不完全かも
  しれない応答は `NOT_CONFIRMED` になります。`dns` は、存在しない名前と、ネームサーバの障害を区別できません。
  どちらも「対象ホストで名前解決できない」という結果です。対象ホスト自身が使っていない種類（IPv4 か IPv6）の
  アドレスは応答に含まれないので、`NOT_CONFIRMED` になります。
- `process` は、対象ホストのコンテナの中で、同じパスのファイルを実行しているプロセスも数えます。
- 対象ホストで使うプログラムは `ss`、`systemctl`、`find`、`readlink`、`ip`、`cat`、`head`、`getent`、
  `timeout`、`bash`、`curl` です。ない場合は `NOT_CONFIRMED` になります。Sinter は導入しません。
- checks を宣言できるのは最上位のレシピだけです。MCP と Tunnel は、checks のあるレシピを拒否します。

結果の意味：[audit の出力を読む](/ja/reference/cli/#audit-の出力を読む)

## plugins

*v1.9.0 から利用できます。* [Resource Plugins](/ja/reference/resource-plugins/) を `id` と
`version` で有効にします。書けるのはトップレベルのレシピだけで、include されたファイルに
`plugins` を書くと拒否します。

## accept_risk（*v1.22.0 から*）

Sinter の安全規則のいくつかは、現実の危険を防ぐものですが、管理者があえてその危険を
引き受けなければならない場合があります。パッケージ署名のない社内ミラー、古い相手のための
弱いシステム暗号ポリシー、他のアカウントが書き込めるディレクトリへのファイル全体の公開
などです。それらの規則に限って、Sinter には限定された管理者許可が 1 つあります。許可は
**2 つの半分** からなり、両方がそろったときだけ効果があります。

1. リソースが `with` と並べて（`when` と同じ位置に）宣言する:
   `accept_risk: [<rule>, …]`
2. 実行が端末で有効にする: `sinter plan … --accept-risk <rule>` と
   `sinter apply … --accept-risk <rule>`（繰り返し指定可）

```yaml
version: 1
resources:
  - id: internal-mirror
    type: dnf_repository
    accept_risk: [package-trust]
    with:
      name: internal
      baseurl: https://mirror.example.invalid/el9/
      gpgcheck: false
```

```toml
[[resources]]
id = "internal-mirror"
type = "dnf_repository"
accept_risk = ["package-trust"]
[resources.with]
name = "internal"
baseurl = "https://mirror.example.invalid/el9/"
gpgcheck = false
```

```sh
sinter plan  site.yaml --accept-risk package-trust
sinter apply site.yaml --accept-risk package-trust
```

規則（閉じた一覧です。未知の規則は読み込みエラーになり、この一覧を示します）:

| 規則 | 許可すること | 宣言できるタイプ |
|---|---|---|
| `package-trust` | DNF、YUM、RPM、APT の設定でパッケージの署名検証や通信の検証を無効にする変更（[パッケージの信頼](#パッケージの信頼v1220-から)を参照） | `file`、`template`、`file_merge`、`ini_file`、`dnf_repository` |
| `crypto-policy-weaker` | 暗号を弱める可能性があるとして Sinter が通常は拒否する `crypto_policy` の変更（[crypto_policy](/ja/reference/resources/crypto_policy/) を参照） | `crypto_policy` |
| `writable-parent` | 他のアカウントが書き込めるディレクトリの直下でファイル全体を公開・削除すること（[下記](#writable-parent)を参照） | `file`、`template`、`file_merge`、`ini_file`、`directory`、`link`（使えるのは `file`、`template`、`file_merge` だけで、ほかはそこでは引き続き拒否します） |

フィールドとフラグの規則:

- `accept_risk` は、重複のない規則 id のリテラルの一覧です。`{{ }}` も変数も使えず、
  空にもできません。規則が適用されないタイプに宣言すると読み込みエラーです。ループでは
  各アイテムに宣言がコピーされます。ハンドラには宣言できません。
- `--accept-risk` は `sinter plan` と `sinter apply` にだけあります。ほかのコマンド
  （`audit`、`validate` など）では使い方の誤りです。プロジェクトの既定値にも環境変数にも
  なりません。
- 許可が効くのは、リソースごと・規則ごとに 2 つの半分がそろったときだけです。片方だけなら、
  規則は許可がないときとまったく同じに拒否し、どちらの半分が足りないかを示します。plan と
  apply は、実行が有効にしていない宣言（"declared but not enabled for this run"）と、
  どのリソースも宣言していないフラグ（"enabled but no resource declares it"）について、
  規則ごとに注記も付けます。
- 使った許可はすべて一覧に出ます。plan と apply（テキスト）は使うごとに 1 行、
  `allowance package-trust on internal-mirror (host web01): …` を表示し、JSON は
  `"allowances": [{"rule", "resource", "host", "reason"}]` を持ちます。許可を使わない
  実行の表示は変わらず、JSON に `allowances` キーはありません。
- `plan --approval-request` / `apply --approval` では、宣言と有効にした規則が承認済み
  プランに結び付けられます。異なる `--accept-risk` フラグや変えた宣言での apply は、何も
  変更する前に `approved_plan_mismatch` になります。許可を使わないプランのダイジェストは
  v1.22.0 より前と同じです。
- MCP のマニフェストとトンネルのリクエストは、`accept_risk` を持つリソースを拒否し、
  どちらも `--accept-risk` を渡せません。許可は、オペレーターの資格情報で端末の CLI を
  実行する者からしか来ません。Sinter は端末の前の人と、同じアカウントを使うプログラムを
  区別できません。人の判断が必要な場合は、許可を結び付ける承認フローを使ってください。

### パッケージの信頼（*v1.22.0 から*）

内容の規則 `package-trust` は、次のファイルを書くすべてのリソースについて、変更が
パッケージの信頼を無効にするかどうかを判断します。

| 形式 | パス |
|---|---|
| DNF/YUM の INI | `/etc/dnf/dnf.conf`、`/etc/yum.conf`、`/etc/dnf/libdnf5.conf.d/*.conf`、`/etc/yum.repos.d/*.repo`、`/etc/distro.repos.d/*.repo`、`/etc/dnf/repos.override.d/*.repo` |
| RPM マクロ | `/etc/rpm/macros`、`/etc/rpm/macros.*` |
| APT の 1 行形式のソース | `/etc/apt/sources.list`、`/etc/apt/sources.list.d/*.list` |
| APT の deb822 形式のソース | `/etc/apt/sources.list.d/*.sources` |
| APT の設定 | `/etc/apt/apt.conf`、`/etc/apt/apt.conf.d/*` |

（`*` はパスの 1 要素です。）信頼を弱めるもの（「検出事項」）:

- DNF/YUM: いずれかのセクションの `gpgcheck`、`pkg_gpgcheck`、`localpkg_gpgcheck`、
  `repo_gpgcheck`、`sslverify` が偽の値（`0`、`false`、`no`、`off`、大文字小文字を
  問わない）。真だったこれらのキーを削除することも含みます（DNF の既定値はすべてが真では
  ありません）。
- RPM: `%_pkgverify_level` が `none` または `digest`。
- APT の 1 行形式: `deb` / `deb-src` 行の `[...]` オプションにある `trusted=yes`、
  `allow-insecure=yes`、`allow-weak=yes`、`allow-downgrade-to-insecure=yes`。
- APT の deb822 形式: `Trusted`、`Allow-Insecure`、`Allow-Weak`、
  `Allow-Downgrade-To-Insecure` が `yes`。
- APT の設定: `Acquire::AllowInsecureRepositories`、
  `Acquire::AllowDowngradeToInsecureRepositories`、`Acquire::AllowWeakRepositories`、
  `APT::Get::AllowUnauthenticated` が真、`Acquire::https::Verify-Peer` または
  `Verify-Host`（ホストごとの指定も含む）が偽。平坦な形でも `{ }` の入れ子の形でも
  同じです。
- これらの形式のファイルで、Sinter が確実に読めず、これらの設定の名前を含むもの（たとえば
  `apt.conf.d` の対応しない波かっこ、`#include`、DNF のファイルの最初のセクションより前の行）。

判断は、変更前のファイル（現在の内容。ないときは空）と変更後の内容を比べます。許可が
必要なのは、変更が **加える** 検出事項だけです。ファイルに既にあり、変更が触れない弱い設定が
変更を妨げることはなく、弱い設定を強める・取り除くだけの変更は通常の変更です。Sinter は
`plan` で判断し（終了コード 4、"plan: Sinter's package trust check would refuse this
change at apply"）、`apply` でも実際に公開する内容でもう一度判断します。`dnf_repository`
のリテラルの `gpgcheck: false` は、レシピの読み込み時に判断します。拒否のメッセージは
ファイル、セクション・項目・キー、規則を示し、値は決して示しません。

```text
ini_file /etc/dnf/dnf.conf: [main] gpgcheck would switch package signature checking off (rule package-trust). Declare accept_risk: [package-trust] on this resource and run with --accept-risk package-trust if you mean it.
```

`sensitive` なリソースではパスも示しません。DNF のファイルは `ini_file` と同じ INI
パーサーで読むので、検査と編集はファイルを同じように解釈します。ほかのパス（`/etc/dnf`、
`/etc/yum`、`/etc/rpm`、`/etc/pki/rpm-gpg`、`/etc/apt` の残りや NetworkManager の
ファイルを含む）は通常の設定です。`file_merge` と `ini_file` はほかのファイルと同じように
編集します（v1.22.0 から。以前のバージョンはそこでの部分編集を拒否していました）。

### writable-parent

Sinter は通常、親ディレクトリを他のアカウントが（スティッキービットなしで）書き込める
パス（モード `0777`、共有グループの `0775` など）を拒否します。Sinter の確認と変更の間に、
他のアカウントがそこにあるエントリを差し替えられるからです。`writable-parent` を宣言し
有効にしたリソースは、それでもそのようなディレクトリの直下で **ファイル全体を公開する、
またはファイルを削除する** ことができます。

```yaml
version: 1
resources:
  - id: drop_conf
    type: file
    accept_risk: [writable-parent]
    with:
      path: /opt/myapp/drop/app.conf
      content: "level = 2\n"
```

規則:

- `sinter validate` は、これを宣言したリソースごとに警告を 1 つ表示します。
- ディレクトリが受け入れられるのは、パスの **直接の親** であり、シンボリックリンクで
  ない実ディレクトリで、root（`--sudo` なしなら接続ユーザーも可）が所有し、他のアカウントの
  ディレクトリの中になく、ACL がなく、その上のディレクトリがすべて通常の検査に通り、実行が
  root（root ログインまたは `--sudo`）であるときだけです。
- 使えるのは `file`、`template`、`file_merge` だけで、ファイル全体を（所有者・グループ・
  モードとともに）作成・置換するか、削除（`state: absent`）するときだけです。そこでは plan
  でも apply でも次を拒否します: 所有者・グループ・モードだけの変更、`validate` コマンド、
  `directory`（`parents: true` が作る親も含む）、`link`、`ini_file`、その他のリソース
  タイプ、そのディレクトリ内のパスの `backup`（バックアップに許可はありません）。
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
- この許可を使った結果にはすべて "parent … is writable by other accounts; allowed by
  accept_risk writable-parent" という注記が付き（テキストと JSON）、実行の許可の一覧にも
  載ります。公開のたびに、Sinter は
  自分の空の `.sinter-stage.*` ディレクトリを削除します。削除するのは、その名前で空であり、
  ステージングディレクトリの所有者（root）・ランダムなグループ・inode を持つエントリ 1 つだけ
  です（他のアカウントにはそのようなエントリを作れません）。その間に他のアカウントが改名・
  中身の追加・差し替えをした場合は削除せずに残し、注記で場所を報告します（公開は有効なまま
  です。都合のよいときに削除してください）。Sinter の確認と削除のわずかな間に、他のアカウントが
  自分の空ディレクトリをその名前に差し替えた場合は、そちらが削除されます。そのアカウント自身にも
  削除できるものであり、中身のあるディレクトリは決して削除しません。この削除は実機ではまだ計測していません（GNU
  `find -inum -empty -delete`、削除したディレクトリのリンク数）。

`writable-parent` で受け入れること: そこに書き込めるアカウントは、Sinter が書いた
後のファイルを置換・改名・削除でき、ファイルのモードが許す範囲で読め、管理対象の名前に
別のファイルを置けます（Sinter はそれを置換するか、`file_merge` なら読めるアカウントを
広げずに編集します）。Sinter が保証する
のは、そのディレクトリを理由に root がその外の何かを書き込み・変更・削除せず、その外への
リンクをたどらないこと、そこで見つけたファイルの内容を表示しない（`file_merge` はより広く
読めるようにもしない）こと、そして公開した内容が宣言どおりだったことだけです。この許可がなくても、`sinter audit`
はそのようなパスを読み取り専用で観測します（[audit](/ja/reference/cli/) を参照）。

## `accept_risk` への移行（*v1.22.0*）

v1.22.0 は以前の 2 つのスイッチを `accept_risk` に置き換え、互換の形は残していません。
まだそれを使うレシピは読み込みに失敗し、メッセージが新しい形を示します。どちらも使わない
レシピには影響がありません。

`crypto_policy` の `allow_weaker` — 変更前:

```yaml
  - id: legacy-peers
    type: crypto_policy
    with:
      policy: LEGACY
      allow_weaker: true
```

変更後（`sinter plan|apply … --accept-risk crypto-policy-weaker` で実行します）:

```yaml
  - id: legacy-peers
    type: crypto_policy
    accept_risk: [crypto-policy-weaker]
    with:
      policy: LEGACY
```

古いフィールドは "allow_weaker was replaced in v1.22.0: declare accept_risk:
[crypto-policy-weaker] on this resource and run with --accept-risk
crypto-policy-weaker" で失敗します。

トップレベルの `allow_writable_parents` — 変更前:

```yaml
allow_writable_parents: [/opt/myapp/drop]
```

変更後（`--accept-risk writable-parent` で実行します）: そのようなディレクトリの直下で
ファイル全体を公開する各リソースに許可を宣言します。

```yaml
version: 1
resources:
  - id: drop_conf
    type: file
    accept_risk: [writable-parent]
    with:
      path: /opt/myapp/drop/app.conf
      content: "level = 2\n"
```

古いキーは "allow_writable_parents was replaced in v1.22.0 (it lists …): declare
accept_risk: [writable-parent] on each resource …" で失敗します。古い一覧と違い、許可は
承認済みプランに結び付けられます。

新たにできること、新たに検査されること:

- `gpgcheck: false` の `dnf_repository`（以前は常に拒否）: `accept_risk:
  [package-trust]` を宣言し、`--accept-risk package-trust` で実行します。
- `.repo` ファイルに `gpgcheck=0` を書く `file` や `template`、APT のソースに
  `[trusted=yes]` を加える `file_merge`（以前は検査なしで受け入れていました）: 同じ 2 つの
  半分がなければ `package-trust` が拒否します。
- `/etc/dnf/dnf.conf`、`*.repo`、RPM マクロ、NetworkManager の設定に対する `file_merge`
  と `ini_file`（以前は読み込み時に拒否）: 通常の部分編集です。パッケージの信頼を弱める
  変更だけが許可を必要とします。

## resources

| フィールド | 必須 | 型 | 補足 |
|-----------|------|-----|------|
| `id` | はい | string | 一意。`depends_on`、`notify`、`registers` でも使われる。 |
| `type` | はい | string | 26 の組み込みタイプ（[`file`](/ja/reference/resources/file/)、[`directory`](/ja/reference/resources/directory/)、[`link`](/ja/reference/resources/link/)、[`template`](/ja/reference/resources/template/)、[`command`](/ja/reference/resources/command/)、[`package`](/ja/reference/resources/package/)、[`service`](/ja/reference/resources/service/)、[`systemd_timer`](/ja/reference/resources/systemd_timer/)、[`nm_connection`](/ja/reference/resources/nm_connection/)、[`group`](/ja/reference/resources/group/)、[`user`](/ja/reference/resources/user/)、[`postgresql_role`](/ja/reference/resources/postgresql_role/)、[`file_merge`](/ja/reference/resources/file_merge/)、[`ini_file`](/ja/reference/resources/ini_file/)、[`dnf_repository`](/ja/reference/resources/dnf_repository/)、[`dnf_module`](/ja/reference/resources/dnf_module/)、[`crypto_policy`](/ja/reference/resources/crypto_policy/)、[`sysctl`](/ja/reference/resources/sysctl/)、[`hostname`](/ja/reference/resources/hostname/)、[`tuned`](/ja/reference/resources/tuned/)、[`timezone`](/ja/reference/resources/timezone/)、[`locale`](/ja/reference/resources/locale/)、[`kernel_module`](/ja/reference/resources/kernel_module/)、v1.22.0 からは [`selinux_boolean`](/ja/reference/resources/selinux_boolean/)、v1.25.0 からは [`selinux_fcontext`](/ja/reference/resources/selinux_fcontext/) と [`selinux_port`](/ja/reference/resources/selinux_port/) も）のいずれか、または有効にした [Resource Plugin](/ja/reference/resource-plugins/) の `<plugin>.<name>` タイプ（v1.9.0 から）。 |
| `with` | はい | map | タイプ固有のパラメータ（各リソースページを参照）。 |
| `when` | いいえ | string | このリソースと依存先をゲートする boolean 式。 |
| `loop` | いいえ | list | アイテムごとに 1 回展開。フィールド内で `{{ item }}`。 |
| `depends_on` | いいえ | list | 先に完了している必要があるリソース id。v1.20.0 からは[ループ](/ja/concepts/resources/#ループ)の id で全インスタンスを指せる。v1.18.0 からは `{ id: <id>, allow_skipped: true }` の形も書ける（[リソースの結果と `allow_skipped`](#リソースの結果と-allow_skippedv1180-から)）。 |
| `notify` | いいえ | list | 変更時に起動されるハンドラ id。 |
| `sensitive` | いいえ | bool | このリソースのすべての値をマスクする。 |
| `accept_risk` | いいえ | list | v1.22.0 から: このリソースが宣言する管理者許可（規則 id のリテラルの一覧）。実行が `--accept-risk <rule>` も渡したときだけ効く（[accept_risk](#accept_riskv1220-から)を参照）。 |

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
  （`changed_when` 内）、すべての種類の `registers.<name>.observed.<field>` / `.result.<field>`
  （[v1.18.0 から](#すべてのリソースの-registerv1180-から)）、v1.18.0 からは `resources.<id>.<field>`
  （[リソースの結果と `allow_skipped`](#リソースの結果と-allow_skippedv1180-から)）。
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
- `outputs` は予約名です（*v1.18.0 から*）。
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
| 依存先が自分の `when` で飛ばされた | 依存するリソースは **blocked** になります（飛ばされたリソースは `depends_on` を満たしません）。ただし、依存するリソース自身の `when` が先に false になる場合と、（v1.18.0 から）その `depends_on` の要素に `allow_skipped: true` がある場合は除きます。 |
| `creates` / `removes` の guard で実行されなかった `command` | 依存先からは**満たした**ものとして扱います。`register` には未実行の結果（`executed: false`、`exit_code: null`）が入ります。 |
| 自分の `when` で飛ばされたリソースの `registers.<name>` を `when` で読む | v1.18.0 からは **エラーになりません**。register があり（`status` は `skipped`、`skipped` が true、`command` の `executed` は false。`observed` / `result` と `command` の `exit_code` は null）、`when` は普通に評価されます。読む側のリソースは、飛ばされたリソースへの普通の `depends_on` によって **blocked** になります（`dependency_blocked`）。`allow_skipped: true` なら実行されます。null と文字列や数の比較はエラーなので、先に `registers.<name>.skipped` を確かめます。v1.18.0 より前は **エラー**（`undefined register`）。apply ではそのリソースが失敗して止まり、plan はプランのエラーで終わっていました。 |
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

### リソースの結果と `allow_skipped`（*v1.18.0 から*）

```yaml
version: 1
vars:
  legacy: { type: bool, value: false }
resources:
  - id: legacy_conf
    type: file
    when: "vars.legacy"
    with:
      path: /etc/example/legacy.conf
      content: "legacy = true\n"
  - id: app_conf
    type: file
    depends_on:
      - { id: legacy_conf, allow_skipped: true }
    with:
      path: /etc/example/app.conf
      content: "legacy_conf = {{ resources.legacy_conf.status }}\n"
  - id: reload_marker
    type: file
    when: "resources.app_conf.changed"
    depends_on: [app_conf]
    with:
      path: /etc/example/reload-needed
      content: "app.conf changed\n"
```

- `resources.<id>.<field>`（または `resources.<id>["field"]`）は、同じ実行でこの
  リソースより前に処理したリソースの結果を読みます。フィールドは次の 3 つだけです。
  - `status`: `succeeded`、`failed`、`indeterminate`、`skipped`、
    `guard_satisfied`、`blocked` のどれか
  - `changed`: boolean
  - `skipped_reason`: 自分の `when` で飛ばされたときは `"when_false"`、それ以外は null

  ほかのフィールドは、レシピの読み込み時に拒否されます（`unknown_field`）。
  `resources` や `resources.<id>` を値として使うことも拒否されます。
- **飛ばされたかどうかは `resources.<id>.status == "skipped"` で確かめてください。**
  `resources.<id>.skipped_reason == "when_false"` とは書かないでください。
  飛ばされなかったときは値が null で、null は文字列と比較できないので、条件が
  エラーになります（plan ではそのリソースが失敗し、apply はそこで止まります）。
  理由そのものが必要なら `(resources.<id>.skipped_reason ?? "") == "when_false"`
  か `resources.<id>.skipped_reason is null` と書きます。
- id は、このリソースの `depends_on` に直接書く必要があります（register と同じ
  規則）。書いていなければ読み込み時に拒否されます（exit 2）。ループの各要素
  （`x[0]`）と、プラグインが展開するリソースは指定できません。条件が自分自身や
  後のリソースの結果を読むことはありません。
- 参照を書ける場所は、`when`、`with` の値（`{{ }}`）、テンプレートの本文（syntax 1 の
  `{{ }}`、syntax 2 のすべての式。`{% raw %}` とコメントは本文の文字）です。
  `changed_when` では読めません（`changed_when may not reference resources.*`）。
  `changed_when` が読むのは自分の `result` だけです。
- **plan は、plan で分かることだけを読みます。** skip、blocked、満たされた guard は
  plan で決まり、`changed` は plan の予測です（内容が違う `file` なら `true`）。
  実行されるリソースの `status` は plan では Unknown（`apply_time_value`）です。
  成功するかは apply が実行して初めて分かるからです。plan が unknown のリソース
  （plan で実行しない `command`）や plan が失敗したリソースは、すべてのフィールドが
  Unknown です。そのような値に依存する条件のリソースは plan で unknown（`POSSIBLE`）になり、
  apply が実際の結果で決めます。
- sensitive なリソースの値は sensitive です。audit にはリソースの結果がないので、
  それを読む `when` のリソースは `not_auditable` になります。
- **`allow_skipped`。** `depends_on` の要素 `{ id: <id>, allow_skipped: true }`
  （書けるキーはこの 2 つだけ）は、その依存先が自分の `when` で飛ばされた場合
  （`skipped_by_condition`）だけを満たしたものとみなします。失敗、indeterminate、
  blocked、unknown の依存先は、今までどおり依存するリソースを止めます。飛ばされた
  リソースは handler に通知しません。文字列の要素は今までどおりです。同じ id を
  マップと別の要素の両方に書くと拒否されます。
- **条件の記録。** plan と apply の JSON、MCP の plan では、`when` を評価したリソースに
  [`condition`](/ja/reference/cli/#plan-と-apply) が付きます。テキストの出力は
  変わりません。
- **型の誤りは読み込み時に見つかります。** `when` の中で、両辺の型が分かっていて
  比較できない比較（`resources.a.changed == "yes"`）、`&&`・`||`・`!` の boolean で
  ない被演算子、boolean でない条件（`when: "resources.a.status"`）は、`validate`、
  `plan`、`apply` が拒否します（exit 2）。v1.18.0 より前は、そのようなレシピは
  読み込めて、条件を評価したときに失敗していました。評価するまで型が分からない値
  （マップの値、facts、register、`skipped_reason`）は、評価のときに確かめます。
- **`when` のエラーで plan 全体が止まることはなくなりました。** plan で評価できない
  `when`（存在しないキー、範囲外の添字、実行時の型の誤り、手数の上限）は、そのリソースを
  `failed`（`condition.result` が `error`）にします。依存するリソースは
  `blocked_by_dependency` になり、ほかのリソースは plan を続け、plan は `plan_error`
  （exit 4）で終わります。v1.18.0 より前は、そのリソースで plan が止まっていました。
  実行全体の `evaluation_limit` は今までどおり plan 全体を止めます。apply は変わりません
  （失敗したリソースで実行が止まります）。
- **承認の経路では使えません。** `resources.<id>.*` を読むリソースと、
  `allow_skipped` を書いた `depends_on` の要素は、承認の 4 つの経路のすべてで、
  どのホストにも接続する前に `refused_until_approved_plan_binding` で拒否されます。
  - `plan --approval-request`: 依頼は書かれません。
  - `sinter approve`: レシピではなく依頼だけを見ます。依頼を書く側が入れる
    `unbound:resources.<id>` / `unbound:allow_skipped.<id>` の印で拒否します（古い
    Sinter は未知の fact として拒否します）。この拒否はレシピではなく印によるものです。
    印のない依頼（controller の鍵で手作りしたもの）も、次の段で止まります:
    `apply --approval` の接続前の静的な検査（承認は未使用のまま）、engine 自身の防御、
    content の digest（再 plan の content には印が入るので、印のない承認と一致しない）、
    tunnel では依頼の中のレシピを読み直す承認者・co-sign・runner。
  - `apply --approval`: 承認は未使用のまま残ります。
  - Tunnel apply: 依頼ツール（依頼は保存されません）、承認者、co-sign、runner。

  このようなレシピは承認なしの `plan` と `apply` で使ってください。`when` のエラーを
  含む plan も承認されません（ローカルでは `approval_unusable` の `plan_failed`。
  tunnel は plan の後、依頼を保存する前、何かを変更する前に拒否します）。

### すべてのリソースの register（*v1.18.0 から*）

```yaml
version: 1
resources:
  - id: app_conf
    type: file
    with:
      path: /etc/example/app.conf
      content: "mode = production\n"
      register: app_conf
  - id: first_install_note
    type: file
    depends_on: [app_conf]
    when: "registers.app_conf.observed.kind == 'absent'"
    with:
      path: /etc/example/first-install
      content: "app.conf was created by this run\n"
```

- `with.register: <name>` は、`command` だけでなく、すべての組み込みのリソースの種類に
  書けます。プラグインの種類と handler では拒否されます（未知のフィールド）。既存の規則は
  すべての種類に適用されます。名前は種類をまたいで一意、ループの中には書けず、register を
  読むリソースは生成元を `depends_on` に直接書きます。
- `registers.<name>` のフィールドは決まっています。
  - すべての種類: `status`（`succeeded`、`failed`、`indeterminate`、`skipped`、
    `guard_satisfied`、`blocked`）、`changed`（boolean）、`skipped`（生成元が自分の
    `when` で飛ばされたときだけ true）、`reason`（null か、`when_false`、
    `dependency_blocked`、`guard_satisfied`、`execution_failed`、
    `execution_indeterminate`、`verification_failed` のどれかのコード）
  - 種類ごとの `observed.<field>`（生成元の直前に観測）と `result.<field>`（直後に観測）:

    | 生成元の種類 | `observed` / `result` のフィールド |
    |--------------|------------------------------------|
    | `file`、`template` | `kind`（`file`、`directory`、`symlink`、`absent`、`other`）、`sha256`（通常のファイルでなければ null） |
    | `directory` | `kind` |
    | `link` | `kind`、`target`（シンボリックリンクでなければ null） |
    | `package` | `installed` |
    | `service` | `active_state` |
    | ほかの種類 | なし |

  - `command` は `executed`、`exit_code`、`stdout`、`stderr`、`stdout_complete`、
    `stderr_complete`、`execution` をそのまま持ち、共通のフィールドも持ちます。

  生成元の種類にないフィールドは、どこに書いてもレシピの読み込み時に拒否されます
  （exit 2、`unknown_field`）。`registers.<name>.observed` だけでは値になりません。
- 飛ばされたかどうかは `registers.<name>.skipped` で確かめてください。`reason` と
  `observed` / `result` のフィールドは null になることがあり、null は文字列や数と比較
  できません。必要なら `(registers.<name>.reason ?? "")` か `is null` と書きます。
- 生成元を観測するのは、その register を読むリソースがあるときだけで、Sinter が既に
  使っている読み取り専用の観測だけを使います（そのためにコマンドは実行しません）。
  取れない値、4 KiB を超える文字列、1,024 要素を超えるリストは取得できないもの
  （Unknown、`register_field_unavailable`）になり、切り詰めはしません。実行されなかった
  生成元（skip、blocked、満たされた guard）の `observed` / `result` は null です。
  `command` は未実行の結果を持ちます（skip か blocked なら `execution` は `not_run`）。
- **plan** は `observed.*` を知っています。ただし、同じ実行の前のリソースがそれを変える
  予定のとき、unknown のとき、失敗したとき（生成元のパスと同じ・上・下の `file`、
  `directory`、`link`、`template`、ほかの種類、`package` と `service` では前のどの変更でも）は
  Unknown（`apply_time_value`）です。plan は `changed` の予測と、skip、blocked、満たされた
  guard も知っています。`result.*`、実行されるリソースの `status`、コマンドの出力は
  Unknown（`apply_time_value`、`register_not_run`）です。Unknown の値が必要なリソースは
  plan で unknown（`POSSIBLE`）になります。テンプレートの本文の描画が Unknown のときも、plan の
  失敗ではなくリソースの unknown になりました。**audit** が知っているのは `observed.*` だけで、
  ほかのフィールドが必要なリソースは `not_auditable` です。plan と audit が register の
  ためにコマンドを実行することはありません。
- sensitive な生成元の register は sensitive で、そこから計算した値もすべて sensitive です。
- **`register_limit_bytes`**（`command` だけ、`register` が必要）: 1024 から 1048576 の
  整数のリテラルで、既定は 65536（64 KiB）。register が保持する stdout と stderr の
  それぞれのバイト数です。長い出力は null になり、`*_complete` は false で、使うとエラー
  です。v1.18.0 より前は 1 MiB の取り込みの上限まで保持していました。同じにするには
  `register_limit_bytes: 1048576` と書きます。`changed_when` の `result.stdout` は変わりません。
- **承認の経路では使えません。** `registers.<name>.*` を読むリソース（どの生成元の種類、
  どのフィールド、どこに書いても）は、リソースの結果と同じ 4 つの経路で、どのホストにも
  接続する前に `refused_until_approved_plan_binding` で拒否されます。
  `plan --approval-request`（依頼は書かれない）、`sinter approve`（依頼の中の
  `unbound:registers.<name>` の印で）、`apply --approval`（承認は未使用のまま）、
  Tunnel apply（依頼ツール、承認者、co-sign、runner）です。AB1 の後も tunnel で register を
  受け付ける予定はありません。だれも読まない register の生成元は拒否されません。
- 互換性（v1.18.0）: `command` の register の存在しないフィールドは、評価時の失敗ではなく
  読み込みのエラー（exit 2）になりました。register の上限の既定は 1 MiB ではなく 64 KiB です。
  plan でテンプレートの本文が Unknown のときは、plan の失敗ではなくリソースの unknown です。
  自分の `when` で飛ばされたリソースの register を読んでも、`undefined register` のエラーには
  なりません。読む側のリソースは失敗ではなく、飛ばされたリソースへの依存によって blocked に
  なります（`allow_skipped: true` なら実行されます）。
- 既知の制限（v1.18.0）: レシピ全体の `env:` に書いた `registers.*` の参照は、後で
  `with.env` に合成されるため、読み込み時に生成元への直接の `depends_on` を検査しません。
  順序によっては実行時に `undefined register` のエラーになるので、生成元を `depends_on` に
  書いてください。bundle の plan では、同じホストで先に plan したレシピの変更を
  `observed.*` の古さの判定に含めません（probes と facts と同じ制限）。そのため plan が
  apply の観測と違う値を既知として表示することがあります。apply は常に自分で観測します。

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
| plan が unknown になるリソース（実行される `command` など） | 対応 | 拒否（`approval_unusable`）。承認なしで apply する | — | 拒否 |
| [register](#すべてのリソースの-registerv1180-から)（`registers.<name>.*`、どの生成元の種類でも） | 対応 | 接続の前に拒否（`refused_until_approved_plan_binding`）。`plan --approval-request`、`sinter approve`（`unbound:registers.<name>` の印で）、`apply --approval` | 対応（plan はコマンドを実行しない。コマンドのフィールドは Unknown） | 接続の前に拒否（依頼ツール、承認者、co-sign、runner）。AB1 の後も変える予定はない |
| [リソースの結果](#リソースの結果と-allow_skippedv1180-から)（`resources.<id>.*`）と `allow_skipped` | 対応 | 接続の前に拒否（`refused_until_approved_plan_binding`）。`plan --approval-request`（依頼は書かれない）、`sinter approve`（依頼の中の `unbound:` の印で）、`apply --approval`（承認は未使用のまま） | 対応。plan は各リソースの `condition` を記録 | 接続の前に拒否（依頼ツール、承認者、co-sign、runner） |
| `when` のエラーを含む plan（そのリソースは `failed`、exit 4） | 対応（exit 4） | 拒否（`approval_unusable`、`plan_failed`） | CLI と同じく報告 | plan の後、依頼の保存や変更の前に拒否 |

`when` と `register` の動作は「条件、register、依存」の節のとおりです。

## 復元用のフィールド（*v1.18.0 から*）

*v1.18.0 で公開。* `password_locked` と `password_aging` に必要な失効の柵は、v1.20.0 から実測した OS で使えます。v1.19.0 までの linux-x86_64 版は、どの対応 OS でも拒否します（[対応プラットフォーム](/ja/guides/migration/#対応プラットフォーム) を参照）。 `sinter secrets restore-recipe` が書くレシピ候補は
これらのフィールドを使います（[移行と復旧](/ja/guides/migration/) を参照）。手で書くことも
できます。どれもリテラルだけを受け付け（`{{ }}` は不可）、書いた値がそのまま使われます。

| フィールド | 対象 | 値 | 意味 |
|---|---|---|---|
| `on_conflict` | `file`、`directory`、`link` | `replace`（既定）または `refuse` | 対象が既に存在し、内容が異なるときの動作。`replace`（従来の動作。既存のレシピは変わりません）は、異なる内容・所有者・グループ・モード・リンク先を置き換えます。種類の異なる対象（たとえば `file` を宣言したパスにあるシンボリックリンク、`directory` を宣言したパスにあるファイル）は **置き換えません**。それはどちらの値でも拒否し、そのリソースは失敗します。`refuse` では、管理する次元（内容、所有者、グループ、モード、リンク先）のどれかが異なると、`plan` は競合を報告し、`apply` はそのリソースを **何も変更する前に** 失敗させます。既に同じ対象は unchanged なので、復元が成功した後の再適用では何も変わりません。 |
| `selinux_relabel` | `file`、`directory` | `true` または `false`（既定） | 読み取り専用の SELinux **タイプ**確認の対象にします（比べるのはタイプだけで、user・role・range の違いは一致として扱います）。`audit` は現在のラベルをポリシーの既定（`matchpathcon`）と比べ、違いを `selinux_type` のドリフトとして報告します。同じレシピの `/usr/sbin/restorecon` の command リソース（`restorecon -v -- <パス>`、または以前の `-R -v --` の形）が成功した後、`apply` はその command が指定した対象パスがポリシーのタイプになったことを確かめ、なっていなければその command を失敗させます。このフィールド自体はラベルを変更しません。変更するのは `restorecon` の command だけです。SELinux が適用されない対象（SELinux 無効、または EL 以外）ではラベルを比較せず、その旨を注記し判定は変えません。SELinux のモードや OS ファミリーが判定できない場合、ラベルを読めない場合はエラーです。`restore-recipe --selinux-relabel` は復元するすべての file と directory にこれを書きます。このフィールドがない場合、`audit` は違いを drift ではなく [`selinux_type`](/ja/reference/cli/#selinux_type) の項目として示します（*v1.25.0 から*）。 |
| `source_host` | `content` が秘密参照の `file` | 同じホスト: `{ ssh_host_key_sha256: "SHA256:…", machine_id: <秘密のパス> }`。再構築したホスト: `{ ssh_host_key_sha256: "SHA256:…", machine_id: null, recovery: { target_ssh_host_key_sha256: "SHA256:…" } }`（ほかのキーは不可。2 つの指紋は異なる） | restore-recipe がホストを識別するファイル（SSH ホスト鍵、`/etc/krb5.keytab`）にだけ書きます。ファイルをマシンに結び付けます。同じホスト: `plan` はターゲットのホスト鍵が記録したものであり、machine id が `match` であることを求めます。鍵が違う、`mismatch`、`unavailable` のいずれも拒否します（値は出しません）。再構築したホスト（`--rebuilt-host-recovery`）: `plan` はターゲットのホスト鍵が固定した鍵であることを求め、machine id は比較せず、同じサーバーであることを暗号学的に証明していないという WARNING を表示します。 |
| `password_locked` | `user`（`password_hash` の有無を問わない。*v1.22.0+*） | `true` または `false` | `true`: アカウントを最終的にロック状態にします（`usermod -L`）。`false`: Sinter が設定するハッシュを使える状態にします。**Sinter は既存のロックを解除しません**。別のハッシュでロックされたアカウントに `false` を求めると拒否し、同じハッシュでロックされている場合は `plan` が何も適用しないことを示し、`audit` は `password_locked` の差分を報告します。 |
| `password_aging` | `user`（`password_hash` の有無を問わない。*v1.22.0+*） | `password_hash` があるときは `last_change`、`min_days`、`max_days`、`warn_days`、`inactive_days`、`expire_date` をちょうど持つマップ。ないときは `min_days`、`max_days`、`warn_days`、`inactive_days`、`expire_date` の 1 つ以上（`last_change` は不可）。`expires` を宣言したとき（*v1.25.0+*）は、どちらの場合も `expire_date` を除く。各値は 0–2147483647 の整数、または空欄を表す `-1` / `null` | shadow の有効期限と失効の欄 3–8（`last_change` と `expire_date` は 1970-01-01 からの日数）。欄ごとに比較し、名前と値を表示します（秘密ではありません）。v1.25.0 からは `expire_date` にも [`expires` の保護](/ja/reference/resources/user/#アカウントの有効期限)が働きます。未来でない日付は、ホストにすでに設定済みの場合を除き拒否します。 |

```yaml
version: 1
resources:
  - id: app_config
    type: file
    sensitive: true
    with:
      path: /opt/myapp/config.toml
      content: { secret: secrets/app-config.age }
      owner: root
      group: root
      mode: "0600"
      on_conflict: refuse
  - id: alice
    type: user
    with:
      name: alice
      password_hash: { secret: secrets/alice-hash.age }
      password_locked: false
      password_aging: { last_change: 20400, min_days: 0, max_days: 99999, warn_days: 7, inactive_days: null, expire_date: null }
```

`password_locked` または `password_aging` を持つ `user` の適用方法:

- **失効の柵。** ハッシュ、ロック、有効期限のどれかが異なると、apply は `chage -E 1`
  （アカウントを失効させ、どの方法でもログイン不可）、`chpasswd -e`（ハッシュが異なる
  場合だけ）、`usermod -L`（ロックする場合）、`chage -d -m -M -W -I`、最後に
  `chage -E <expire_date>` の順に実行します。途中の状態でパスワードログインできることは
  ありません。最初の手順の後で失敗すると、アカウントは失効したまま残り、そのユーザーは
  失敗になります。原因を直して `apply` を再実行してください（`chage -E -1` で手作業で
  柵を外さないでください）。すべての次元が既に同じなら何も実行しません。新しい
  アカウントは先に（パスワードなし、つまりロック状態で）作ってから、すべての手順を
  通します。
- **拒否するアカウント（上書き不可）。** Sinter が接続に使うアカウント（名前または uid）、
  `--sudo` の呼び出し元、uid 0 のすべてのアカウント、接続アカウントを判定できない場合に
  ついて、`plan` は柵が必要な変更をすべて拒否します。柵によって Sinter が締め出される
  ためです。これらのパスワード、ロック、有効期限は Sinter では復元できません。別の
  管理用アカウントかコンソールを使ってください。
- **実測したプラットフォームだけ。** この 2 つのフィールドを適用するのは、`chage` と
  `usermod -L` の形を実測した環境だけです（Rocky Linux 10（aarch64）と、v1.20.0 からは x86_64 の Rocky Linux 9 / 10、AlmaLinux 9 / 10、Ubuntu 24.04 / 26.04、v1.21.1 からは SSH の接続先として x86_64 の Rocky Linux 8 と AlmaLinux 8（8.10 で実測。RHEL 8 は対象外）、v1.22.0 からは x86_64 の RHEL 9 / 10（9.9 と 10.3 で実測））。それ以外の環境、
  および `/usr/bin/chage`（`password_locked: true` の場合は `/usr/sbin/usermod` も）が
  ない場合、`plan` はそのユーザーを拒否し、ハッシュも適用しません。
- 手で書く `user` では、従来どおり `password_hash` だけを使うこともできます。動作は
  [user](/ja/reference/resources/user/) のとおりです。
- *v1.22.0+:* `password_hash` がない場合、この 2 つのフィールドはロックと指定した
  有効期限の欄だけを `usermod -L` と `chage` で管理し、失効の柵は使いません
  （パスワードを設定しないので、どの手順でもログイン可能にはなりません）。上の拒否
  するアカウント、実測したプラットフォーム、ロックを解除しない規則、トンネルでの拒否は
  そのまま適用します。[user](/ja/reference/resources/user/) を参照してください。

復元レシピは秘密参照を含むため、MCP とトンネルは、秘密を含む他のレシピと同様に拒否します。
`on_conflict: refuse` は動作を減らすだけです（`replace` でしない変更を起こすことはありません）。

## 厳格性

- YAML フロントエンドはエイリアス/アンカー、マージキー、重複キー、
  非有限の浮動小数点を拒否します。
- TOML フロントエンドは日時と非有限の浮動小数点を拒否します。
- リソースやハンドラ id の重複は拒否されます。リソース id と衝突する
  ハンドラ id はエラーです。
- 2 つのステートフルなファイルシステムリソースが完全に同じパスを
  管理することはできません。
