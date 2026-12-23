---
title: dnf_repository
description: .repo ファイルの中の DNF リポジトリ 1 つについて、宣言したキーだけを管理する。パッケージの署名検査は弱めない。
---

:::caution[実機では一部だけ検証済み]
v1.19.0 のオプションを付けたリポジトリ 1 つについて、書き込み、DNF が同じ値を読むこと、
2 回目の適用で変更がないこと、`audit`、削除を、RHEL と AlmaLinux の 9 / 10（v1.20.0 の
リリース成果物）と Rocky Linux 9 / 10（v1.20.0 の開発版）の x86_64 で実測しました。
`enabled: false` で試したため、そのリポジトリからのダウンロードと、ほかのオプションの
組み合わせは実測していません。Sinter が確実に
読めないものは拒否し、推測しません。
:::

**目的:** DNF リポジトリを 1 つ宣言する。対象は `/etc/yum.repos.d/` にある `.repo`
ファイルの `[id]` セクションです。Sinter はそのセクションの、宣言したキーだけを管理し、
ファイルのそれ以外のセクション、キー、コメント、空行は 1 バイトも変えません。

## 書式

```yaml
- id: crb
  type: dnf_repository
  with:
    name: crb
    file: /etc/yum.repos.d/rocky.repo
    enabled: true
```

```toml
[[resources]]
id = "crb"
type = "dnf_repository"

[resources.with]
name = "crb"
file = "/etc/yum.repos.d/rocky.repo"
enabled = true
```

## パラメータ

| パラメータ | 必須 | 型 | デフォルト | 説明 |
|-----------|------|-----|-----------|------|
| `name` | はい | 静的な string | — | リポジトリ ID（セクション名）。`[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}`。`main` は拒否します（DNF 自身の設定セクションです）。 |
| `state` | いいえ | string | `present` | `present` か `absent`。 |
| `file` | いいえ | 静的な string | `/etc/yum.repos.d/<name>.repo` | セクションのあるファイル。`/etc/yum.repos.d/` の直下にあり、`.repo` で終わる単純なファイル名。 |
| `description` | いいえ | string | — | セクションの `name=` キー。1 行、1〜256 バイト。制御文字、Unicode の行区切り・段落区切り（U+0085、U+2028、U+2029）、双方向制御文字（U+202A〜U+202E、U+2066〜U+2069）は使えません。 |
| `baseurl` | いいえ | string またはリスト | — | `baseurl=`。 |
| `mirrorlist` | いいえ | string | — | `mirrorlist=`。 |
| `metalink` | いいえ | string | — | `metalink=`。 |
| `enabled` | いいえ | boolean | — | `enabled=1` か `enabled=0`。 |
| `gpgcheck` | いいえ | boolean | — | `true` だけを受け付けます（`gpgcheck=1`）。 |
| `repo_gpgcheck` | いいえ | boolean | — | `true` だけを受け付けます（`repo_gpgcheck=1`）。 |
| `gpgkey` | いいえ | string またはリスト | — | `gpgkey=`。 |
| `excludepkgs` | いいえ | string またはリスト | — | `excludepkgs=`（v1.19.0 から）。パッケージ名または glob。 |
| `includepkgs` | いいえ | string またはリスト | — | `includepkgs=`（v1.19.0 から）。`excludepkgs` と同じ。 |
| `priority` | いいえ | integer | — | `priority=`（v1.19.0 から）。1〜99、小さいほど優先。 |
| `cost` | いいえ | integer | — | `cost=`（v1.19.0 から）。0〜1000000。 |
| `module_hotfixes` | いいえ | boolean | — | `module_hotfixes=1` か `0`（v1.19.0 から）。 |
| `skip_if_unavailable` | いいえ | boolean | — | `skip_if_unavailable=1` か `0`（v1.19.0 から）。 |
| `metadata_expire` | いいえ | integer または string | — | `metadata_expire=`（v1.19.0 から）。秒数（`-1` は無期限）、数値の後に `s`・`m`・`h`・`d`、または `never`。 |
| `countme` | いいえ | boolean | — | `countme=1` か `0`（v1.19.0 から）。 |
| `timeout` | いいえ | integer | — | `timeout=`（v1.19.0 から）。秒数、1〜86400。 |
| `retries` | いいえ | integer | — | `retries=`（v1.19.0 から）。0〜1000。 |
| `proxy` | いいえ | string | — | `proxy=`（v1.19.0 から）。`_none_`、またはユーザーやパスワードを含まない `http`・`https`・`socks4`・`socks4a`・`socks5`・`socks5h` の URL。 |

- `name` と `file` には変数を使えますが、fact と register は使えません。
- `state: present` では、`description` から `proxy` までのフィールドの少なくとも 1 つが必要です。`state: absent` では `name` と `file` だけを指定できます。
- 管理するのは宣言したキーだけです。宣言していないキーはそのまま残り、drift にもなりません。`baseurl`、`mirrorlist`、`metalink` は互いに代わりになるキーですが、1 つを宣言しても、ほかの 2 つをセクションから**削除しません**。
- ディストリビューションのファイルが定義するリポジトリ（たとえば `rocky.repo` の `crb`）を管理するには、`file` にそのファイルを指定します。セクションがファイルに無く、`baseurl`、`mirrorlist`、`metalink` のどれも宣言していない場合、リソースは失敗し、`file` を指定するよう伝えます。
- URL（`baseurl`、`mirrorlist`、`metalink`）: `https://`、`http://`、`file:///` のいずれか。空白を含まない印字可能な ASCII、2048 バイト以下、バックスラッシュなし。`$releasever`、`$basearch` などの `$var` は使えます。認証情報を含む URL（`user@host`、`user:password@host`）は拒否します。リポジトリ URL の中の認証情報には対応していません。
- `gpgkey`: `file:///` か `https://` だけです。`http://` の鍵 URL は拒否します。パッケージの検査に使う鍵を、認証されていない経路で受け取ってはならないためです。
- `baseurl` と `gpgkey` の要素にはカンマを含められません（DNF はリストの値をカンマで分割します）。リストは 32 個までです。
- sensitive な変数から作った値があると、リソースは sensitive になり、diff と audit の詳細は伏せられます。
- オプション（v1.19.0 から）は宣言したときだけ管理します。宣言しないレシピの動作は以前と同じです。`excludepkgs` と `includepkgs` の要素は `[A-Za-z0-9_.+*?:~^@[]-]` の 1〜256 文字（空白とカンマは不可。複数はリストで、256 個まで）で、空白かカンマで区切った要素として比べ、空白区切りの 1 行で書きます。空のリストは空の値を書きます。整数は値で（`priority=010` は `10` と同じ）、真偽値は意味で、`metadata_expire` は秒数で（`1h` は `3600` と同じ）比べます。フィールド `exclude` は拒否し（`excludepkgs` を使う）、セクションが DNF の別名 `exclude` を使っているときに `excludepkgs` を宣言すると拒否します。宣言したオプションと大文字小文字だけが違うキーがセクションにあるときも拒否します。
- 認証情報は受け付けません。`username`、`password`、`proxy_username`、`proxy_password`、`sslclientkey`、`sslclientcert` は検証エラーで、ユーザーやパスワードを含む `proxy` の URL も同じです。`proxy` を書くことはパッケージの取得元の変更とみなします（下記）。TLS のオプション（`sslverify`、`sslcacert`）、帯域のオプション、`ip_resolve` は管理しません。

## 許可なしに署名検査を弱めない

- `gpgcheck: false` と `repo_gpgcheck: false` には管理者許可 [`package-trust`](/ja/reference/recipe-format/#パッケージの信頼v1220-から) が必要です（v1.22.0 から。以前は常に拒否）。リソースに `accept_risk: [package-trust]` が無ければ、リテラルの `false` はレシピの読み込み時に検証のエラーです。宣言があれば、plan と apply には `--accept-risk package-trust` も必要で、plan はその許可を一覧に示します。変数から来る `false` は plan と apply で判断します。
- Sinter が新しく作るセクションには、`gpgcheck` を宣言していなければ `gpgcheck=1` を書きます。`enabled` を宣言していなければ `enabled=1` を書きます。セクションを作るには `baseurl`、`mirrorlist`、`metalink` のいずれかが必要です。
- リポジトリを有効にする編集（セクションが `enabled=0`、`enabled` キーなし、または解釈できない値のときの `enabled: true`）と、`baseurl`、`mirrorlist`、`metalink`、`proxy` を書く編集は、編集後のセクションに明示的な `gpgcheck=1` が無く、許可 `package-trust` も効いていない（宣言と有効化。実行はそれを一覧に示します）なら、plan の段階で拒否します。同じ変更で有効にするには `gpgcheck: true` を宣言してください。ファイルの中では `1`、`true`、`yes`（大文字小文字は問わない）を有効として扱います。
- すでに有効で `gpgcheck=0`（または `gpgcheck` キーなし）のリポジトリを、リソースが有効化も取得元の変更もしない場合、それは Sinter の決めることではありません。エラーにはせず、plan、apply、audit に「このリポジトリは署名検査が有効でない」という注記を付けます。
- Sinter が書くのは `gpgkey=` の設定だけです。鍵のダウンロード、取り込み（`rpm --import`）、信頼の設定はしません。鍵ファイルは `file` リソースで配置してください。設定した鍵は、そのリポジトリのパッケージを最初にインストールするときに DNF 自身が取り込みます。

## 期待される動作

- Sinter はリポジトリの**ファイル**を読みます。DNF には問い合わせません。そのため、次のものは観測しません: コマンドラインでの上書き（`--enablerepo`、`--disablerepo`、`--setopt`）、同じリポジトリ ID の別ファイルでの定義、DNF 5 の上書き用ディレクトリ。
- ファイルは、NUL バイトと CR 改行を含まない正しい UTF-8 で、256 KiB 以下の通常ファイルでなければなりません（シンボリックリンクは拒否し、たどりません）。名前は 1 つだけでなければなりません。ハードリンクが 2 つ以上あるファイルは、plan、apply、audit のどれでも拒否します。置き換えると、もう一方の名前に古い内容が残るためです。
- **他のファイルは見ません。** リポジトリを作るときも削除するときも、`/etc/yum.repos.d/` の別のファイルが同じ id を定義しているかどうかは確認しません。特に、`state: absent` で署名検査のある定義を削除した後は、別のファイルにある同じ id の定義（`gpgcheck=0` かもしれません）を DNF が使うようになります。id が複数の場所で定義されている可能性があるときは、`grep -l '^\[<id>\]' /etc/yum.repos.d/*.repo` で確認してください。
- 確実に読める必要があるのは、そのリポジトリのセクションだけです。次の場合は拒否します: その ID のセクションヘッダーがファイルに 2 つある。セクションの中に同じキーが 2 回ある。セクションの行が、空行、コメント（1 桁目が `#` か `;`）、`key=value`、キーの直後の字下げされた継続行のどれでもない。管理対象のキーと大文字小文字だけが違うキーがある。また、ファイルのどこであっても、`[` で始まるのに `[id]` の形でない行があれば拒否します。拒否の文には行番号だけを書き、ファイルの内容は書きません。
- すでにあるキーは、その場所のまま値を置き換えます。無いキーは、セクションの最後のキーの後に追加します。キーを書き換えるのは値が違うときだけです。真偽値は意味で、リストは要素の並びで比べるので、空白や改行の違いだけでは変更になりません。リストは 1 行に 1 要素で書きます。
- 新しいファイルの内容は、新しいセクションだけです（所有者 `root:root`、mode `0644`）。すでにあるファイルの所有者、グループ、mode は変えません。すでにあるファイルに新しいセクションを作るときは、末尾に追加します。
- `state: absent` はセクションを削除します。ヘッダーから最後のキーまでが対象です。ヘッダーの上のコメントと、最後のキーの後の空行・コメント行は残ります。セクションが 1 つも残らなくても、ファイル自体は削除しません。セクションやファイルが無ければ、何もしません。
- 変更は [`file`](/ja/reference/resources/file/) リソースと同じコードで行います（親パスの検査、ステージング、アトミックな置き換え、検証）。観測してから置き換えるまでの間にファイルが変わっていれば、上書きしません。ターゲットが報告するファイルの SHA-256 が、Sinter が読んだバイト列の SHA-256 と同じであることを確認し、rename の直前にファイルの同一性をもう一度確認します。その確認と rename の間のごく短い時間に入った書き込みは検出できません。
- **表示するのは宣言したキーだけです。** plan は、値が違う宣言済みのキーごとに、ファイルにある値と宣言した値を表示します（`enabled: 0` → `enabled: 1`）。セクションを作る・削除するときは `state` を表示し、新しいセクションでは宣言したキーも表示します。audit の詳細も宣言したキーだけです。このリソースが管理しない行（別のセクション、宣言していないキー、コメント）は表示しません。
- 宣言したキーがファイルで持っている値は**表示します**（たとえば `baseurl` を宣言していて値が違うときの、現在の `baseurl`）。その URL のパスやクエリ文字列にアクセストークンが含まれる場合は、リソースに `sensitive: true` を指定してください。
- ファイルのどこかのセクションに `password`、`username`、`proxy_password`、`proxy_username`、`sslclientkey` のキーや、認証情報を含む URL（`user@host`）があると、diff と audit の詳細を全体として伏せます。URL のパスやクエリ文字列の中のトークンは、認証情報としては認識しません。
- 変更の後、Sinter はリポジトリのメタデータを**更新しません**。そのリポジトリに依存する `package` リソースは、インストールのときに自分でメタデータを取得します。
- 同じ `name` の `dnf_repository` が 2 つある場合と、`dnf_repository` のファイルが `file`、`template`、`link`、`directory` リソースのパスでもある場合は、検証のエラーです。1 つのファイルに複数のリポジトリを宣言することはできます。
- `dnf_repository` と同じファイルに対する [`file_merge`](/ja/reference/resources/file_merge/) や [`ini_file`](/ja/reference/resources/ini_file/) は、宣言の順序に関係なく検証のエラーです。v1.22.0 から、それらはほかのリポジトリファイルや DNF の設定を編集できます。それらのファイルを書くものはすべて内容の規則 [`package-trust`](/ja/reference/recipe-format/#パッケージの信頼v1220-から) が検査するので、部分編集で許可なしに署名検査を無効にすることはできません。
- リポジトリのファイルを変えるには root が必要です（root で接続するか `--sudo` を使う）。plan はそのことを伝えます。
- audit: セクションがあり、宣言したすべてのキーが宣言した値であれば（`state: absent` ではセクションが無ければ）適合です。drift では、違っているフィールドをそれぞれ示します（`enabled`、`gpgcheck`、`baseurl` など。セクションが無い・あってはならない場合は `state`。ファイルが無い場合も drift）。読めない、大きすぎる、シンボリックリンクである、あいまいなファイルや、拒否された親ディレクトリ、対応していないホストは、drift ではなくエラーです。
- MCP では使えません。

## 対応する環境

DNF 4 だけです: Rocky Linux、RHEL、AlmaLinux の 9 と 10。パッケージマネージャが DNF でない
ホスト（Ubuntu、Debian）と、DNF 5 のホスト（`/usr/bin/dnf` が `dnf5` へのリンク）では、
理由を示して拒否します。`/usr/bin/dnf` が DNF 4 のプログラムへのシンボリックリンクでない
ホストも拒否します。Sinter は推測しません。

## 例

ディストリビューションが定義するリポジトリを有効にする:

```yaml
version: 1
resources:
  - id: crb
    type: dnf_repository
    with:
      name: crb
      file: /etc/yum.repos.d/rocky.repo
      enabled: true
```

署名されたサードパーティのリポジトリを定義し、そこからインストールする。鍵ファイルは
`file` リソースです。配布する前に、鍵のフィンガープリントを確かめてください。

```yaml
version: 1
resources:
  - id: example-key
    type: file
    with:
      path: /etc/pki/rpm-gpg/RPM-GPG-KEY-example
      source: repo/RPM-GPG-KEY-example
      owner: root
      group: root
      mode: "0644"

  - id: example-repo
    type: dnf_repository
    depends_on: [example-key]
    with:
      name: example
      description: Example packages
      baseurl: https://repo.example.com/el$releasever/$basearch/
      gpgcheck: true
      gpgkey: file:///etc/pki/rpm-gpg/RPM-GPG-KEY-example

  - id: example-app
    type: package
    depends_on: [example-repo]
    with:
      name: example-app
      state: present
```

同じリポジトリを TOML で書く:

```toml
[[resources]]
id = "example-repo"
type = "dnf_repository"
depends_on = ["example-key"]

[resources.with]
name = "example"
description = "Example packages"
baseurl = "https://repo.example.com/el$releasever/$basearch/"
gpgcheck = true
gpgkey = "file:///etc/pki/rpm-gpg/RPM-GPG-KEY-example"
```

リポジトリを無効にする、別のリポジトリを削除する:

```yaml
version: 1
resources:
  - id: no-crb
    type: dnf_repository
    with:
      name: crb
      file: /etc/yum.repos.d/rocky.repo
      enabled: false

  - id: no-example
    type: dnf_repository
    with:
      name: example
      state: absent
```

```toml
[[resources]]
id = "no-crb"
type = "dnf_repository"

[resources.with]
name = "crb"
file = "/etc/yum.repos.d/rocky.repo"
enabled = false

[[resources]]
id = "no-example"
type = "dnf_repository"

[resources.with]
name = "example"
state = "absent"
```
