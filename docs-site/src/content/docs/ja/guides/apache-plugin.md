---
title: Apache プラグイン
description: 公式 Apache プラグイン (format 2)。httpd をインストールし、Sinter 管理の仮想ホスト ファイルを管理します。ファイルは複製した設定上の httpd -t で検証し、原子的に公開し、変更したときだけ graceful reload します。reload は効果 probe で確認します。
---

*v1.18.0 の新機能です。*

公式の `apache` プラグイン 0.2.0 は、次の 2 つのリソースタイプを追加します。

| タイプ | 管理するもの |
|--------|--------------|
| `apache.install` | ディストリビューションのパッケージ (EL では `httpd`、Ubuntu では `apache2`) とそのサービス (起動、既定で自動起動を有効化)。 |
| `apache.vhost` | `<VirtualHost>` ブロックを 1 つ持つ Sinter 管理のファイル `sinter-<name>.conf` を 1 つ。EL では `/etc/httpd/conf.d`、Ubuntu では `/etc/apache2/sites-enabled` に置きます。 |

ほかの Resource Plugin と同じく、プラグインはデータです。Apache の構文は Sinter
自身が書きます。プラグインが実行できるのはカタログに載っているプログラムだけで、OS
ファミリーごとに 1 つの版があります (どれを使うかは OS プロファイルが決めます)。

| 操作 | EL | Ubuntu | 役割 |
|------|----|--------|------|
| `check` / `check_apache2` | `/usr/sbin/httpd -t -f <複製した設定>` | `/usr/sbin/apache2 -t -f <複製した設定>` | validator |
| `reload` / `reload_apache2` | `systemctl reload -- httpd.service` | `systemctl reload -- apache2.service` | reload handler (graceful restart) |
| `start` / `start_apache2` | `systemctl start -- httpd.service` | `systemctl start -- apache2.service` | 復旧後の 1 回だけの起動 (任意。[reload が失敗したとき](#reload-が失敗したとき) を参照) |

## 対応システム

ディストリビューションのパッケージで実機測定した組み合わせだけがプロファイルを持ちます。

| OS | アーキテクチャ | パッケージ | プロファイル |
|----|----------------|------------|--------------|
| Rocky Linux 9、AlmaLinux 9 | x86_64 | `httpd` 2.4.62 | `el9` |
| Rocky Linux 10、AlmaLinux 10 | x86_64 | `httpd` 2.4.63 | `el10` |
| Rocky Linux 10 | aarch64 | `httpd` 2.4.63 | `el10a` |
| Ubuntu 24.04 | x86_64 | `apache2` 2.4.58 | `ubuntu2404` |
| Ubuntu 26.04 | x86_64 | `apache2` 2.4.66 | `ubuntu2604` |

RHEL 9 と 10 (x86_64) は EL のプロファイルを使います。同じパッケージですが、RHEL の
ホストは測定していないので **RHEL 9 と 10 は未確認**です。Ubuntu のプロファイルは測定した
リリースだけに一致します (`VERSION_ID` がちょうど `24.04` または `26.04`)。中間リリースの
24.10 と 26.10 には対応しません。それ以外の OS、バージョン、アーキテクチャ (たとえば
Debian、aarch64 の AlmaLinux や Ubuntu、Ubuntu 24.10、Rocky Linux 8) では、両タイプとも何も実行する
前に `os_unsupported` でリソースを拒否します。Sinter はほかのリポジトリから Apache を
インストールしません。

OS とアーキテクチャの組み合わせは次のとおりです (プロファイルは os-release の `ID`、
メジャーバージョン、プロファイルが指定する場合はちょうどの `VERSION_ID`、アーキテクチャで
一致を判定します。一致が 0 件または 2 件以上なら `os_unsupported` です)。

| OS | x86_64 | aarch64 |
|----|--------|---------|
| Rocky Linux 9 (9.x) | 対応 (`el9`) | 非対応 |
| AlmaLinux 9 (9.x) | 対応 (`el9`) | 非対応 |
| Rocky Linux 10 (10.x) | 対応 (`el10`) | 対応 (`el10a`。`apache.install` は未確認。[検証](#検証) を参照) |
| AlmaLinux 10 (10.x) | 対応 (`el10`) | 非対応 |
| RHEL 9 / 10 | `el9` / `el10` に一致。**未確認** | 非対応 |
| Ubuntu 24.04 / 26.04 | 対応 (`ubuntu2404` / `ubuntu2604`。復旧後の 1 回だけの起動は行いません。[後述](#復旧後の-1-回だけの起動) を参照) | 非対応 |
| Ubuntu 24.10 / 26.10、Debian、Rocky Linux 8、その他 | 非対応 | 非対応 |

Sinter のほかの対象ホストと同じく、`attr` パッケージ (`/usr/bin/getfattr`。
[プラットフォーム](/ja/compatibility/platforms/) を参照) が必要です。Ubuntu の cloud image
にはこれがなく、ないと Sinter が観測するファイルはすべて拒否されます。Sinter はパッケージ
一覧を更新しません。Ubuntu では先に `apt-get update` を実行してください。古い一覧のままだと
`apache.install` は失敗します (cloud image で測定: `404 Not Found`)。

## プラグインルートの準備

`sinter plugin install` が書くのは format 1 のプラグインだけで、`apache@0.2.0` は拒否
します。Apache プラグインには validator があり、validator を `trust.toml` で attest
できるのはあなただけなので、手で準備します。

1. [`plugins/first-party/`](https://github.com/hagix9/sinter/tree/main/plugins/first-party)
   から次の 2 ファイルを、1 バイトも変えずにプラグインルートへコピーします (モード 0600、
   所有者はあなた)。`catalogs/apache-0.2.0.catalog.toml` と
   `plugins/apache-0.2.0.plugin.toml` です。OS プロファイルは Sinter に組み込まれて
   いるので、プラグインルートには置きません。
2. `trust.toml` にエントリを追加します (新しく作る `trust.toml` は、1 行目に
   `format = 1` を書きます)。

   ```toml
   [[catalog]]
   id = "apache"
   version = "0.2.0"
   sha256 = "c2276edc02df87b2cdcd101acfc2a3ff8a9775cc7cd7a84ebde063c92e0a5b96"
   attested_observe = []
   attested_validator = ["check", "check_apache2"]
   allowed_mutate = ["reload", "reload_apache2"]

   [[plugin]]
   id = "apache"
   version = "0.2.0"
   sha256 = "661a1c7fa81bd50010b570c86bbc81f3d2ba830240bb45e15a170a52ee27c2b9"
   ```

   失敗した reload が止めたサービスを復旧で起動させるには、`allowed_mutate` に
   `"start", "start_apache2"` も加えます。
3. `sinter plugin verify apache@0.2.0` で結果を確認します。

`attested_validator` に validator を書くと、apply が対象ホストで `httpd -t -f`
(または `apache2 -t -f`) を root で実行することを受け入れたことになります。対象は、
Sinter が設定ルートの中に作り、後で消す検証用のツリーです。実行ゲートは、対応するすべての
OS のすべての版を求めます。ホストがすべて同じファミリーでも、両方の validator と両方の
reload 操作を書いてください。書いていないと、`plan` と `apply` はホストに接続する前に
終了コード 2 で実行を拒否します。ファイルが固定した digest と違う場合も拒否します。
`audit` にはどちらの許可も要りません。

## レシピ

```yaml
version: 1
plugins:
  - { id: apache, version: 0.2.0 }
handlers:
  - { id: reload-httpd, type: plugin, plugin: apache, op: reload }
resources:
  - id: httpd
    type: apache.install
    with: {}
  - id: docs
    type: apache.vhost
    with:
      name: docs
      port: [80]
      server_name: [docs.example.org, www.docs.example.org]
      document_root: /var/www/docs
      redirect:
        - { path: /old, to: "https://docs.example.org/new" }
      proxy:
        - { path: /api/, backend: "http://127.0.0.1:8008/" }
    notify: [reload-httpd]
    depends_on: [httpd]
```

handler は論理操作 `reload` を名指しします。Ubuntu では Sinter が `reload_apache2` を
実行します。`apache.vhost` リソースは、`reload` 操作の `plugin` handler に notify
しなければなりません。notify がないレシピは拒否します。notify がないと、変えたファイルが
読み込まれないからです。

| フィールド | 意味 |
|------------|------|
| `name` | ファイル名は `sinter-<name>.conf` です (英小文字、数字、`-`)。 |
| `port` | TCP ポート 1〜4 個。`<VirtualHost *:<port> ...>` になります。サービスはそのポートで待ち受けていなければなりません (パッケージの `Listen`、または `listen`)。 |
| `server_name` | ホスト名 1〜16 個。最初が `ServerName`、残りが `ServerAlias` です。通常の DNS 名だけで、ワイルドカードは使えません。 |
| `document_root` | `DocumentRoot`。`/var/www` の下でなければなりません。 |
| `indexes` | ディレクトリ一覧 `Options Indexes` (既定 `false` で、`Options None` を書きます。一覧ではファイル名が見えます)。 |
| `redirect` | 最大 16 個の表 `{ path, to, status }`。`Redirect <status> <path> <to>` になります。`path` は URL のパス (`/...`)、`to` はホスト名を持つ `http` か `https` の URL、`status` は 301 (既定)、302、303、307、308。 |
| `proxy` | 最大 16 個の表 `{ path, backend, reverse }`。`ProxyPass <path> <backend>` と、`reverse: false` でなければ `ProxyPassReverse` になります。`path` と backend のパスは `/` で終わり、backend は `http` の URL です。長いパスから順に書きます。 |
| `listen` | `true` にすると、後述のポート確認の後、各ポートの `Listen <port>` も書きます (既定 `false` で、パッケージの `Listen` を使います)。 |
| `enabled` | `false` でサイトを無効にします。ファイルはコメントだけになり、何も定義しません (ほかの変更と同じく検証、公開、reload します)。対象はこの Sinter 管理のサイトだけです。パッケージの既定のサイト (EL の `welcome.conf`、Ubuntu の `000-default`) を有効・無効にしたり管理したりすることはありません。 |

ファイルには、ドキュメントルートの `<Directory>` セクション (`AllowOverride None` と
`Require all granted`) も入ります。値はすべてリテラルでなければなりません。`with` と
プラグイン自身のファイルでは `{{ }}` を拒否します。Sinter は各値を 1 つのトークンとして
書き、ディレクティブを終える、セクションを開く、引用、エスケープ、変数展開になりうる値
(`$`、`%`、`#`、引用符、`<`、`>`、`\`、空白) を拒否します。redirect のパスが proxy の
パスの接頭辞である場合 (またはその逆) も拒否します。Apache がどちらを先に適用するかが
ファイルから決まらないからです。自由形式のディレクティブのフィールドはありません。

Sinter は `Include`、`LoadModule`、`ServerRoot`、`PidFile` を書かず、`Listen` は
`listen` を通してだけ書きます。モジュールはパッケージのままです。EL では `mod_proxy` と
`mod_proxy_http` が既定で読み込まれます。Ubuntu の `proxy` には先にそれらの有効化
(`a2enmod proxy proxy_http`、`mods-enabled` のパッケージのリンク) が必要で、有効になる
まで Sinter はリソースを拒否します。`a2enmod` は実行しません。EL で SELinux が enforcing
の場合、ポリシーが許さない backend のポートには httpd が接続できず、proxy は 503 を返し
ます (boolean `httpd_can_network_connect` は既定で off)。これを許すかどうかは運用者の
判断です。この boolean はホスト全体の設定で、backend だけでなく任意のポートへの接続を
httpd に許します。Sinter は SELinux の boolean もポートのラベルも変更しません。Sinter が
適用した `proxy` は、ファイルを検証、公開、reload したことだけを意味し、backend が proxy
経由で応答することは意味しません。許すと決めた場合は Sinter の外で行い (たとえば
ディストリビューションの SELinux の文書を読んだうえで
`setsebool -P httpd_can_network_connect 1`)、proxy 経由の backend の応答はご自身で確認して
ください。

### Sinter が管理しないサイト

Sinter が検証し管理するのは、自分の `sinter-<name>.conf` だけです。管理していない
ファイル (パッケージの既定のサイトや、ご自身で書いたサイト) が、同じポートで同じ
`ServerName` や `ServerAlias` の virtual host を定義しているかどうかは確認しません。
`httpd -t` はこの重なりを受け付けるので、plan、apply、audit も報告しません。その場合
Apache は、そのポートへの要求に、ファイルを読む順 (include されたファイルは名前の順) で
最初に一致した virtual host で応答し、どのホスト名にも一致しない要求には、そのポートの
最初の virtual host で応答します。それがパッケージの既定のサイトのこともあります
(Ubuntu では `000-default` が `sinter-<name>.conf` より先です)。管理外のファイルが同じ
ポートで同じホスト名を使っていないことを確認してください。

### ポート (`listen`)

ファイルが新たに待ち受けるポートごとに、plan と apply は検証や公開の前に次を確認します。

- EL では、ポートが SELinux ポリシーの既定の `http_port_t` の一覧 (80、81、443、488、
  8008、8009、8443、9000) にあること。graceful restart が bind できないとサービスが
  止まるので、ほかのポートは SELinux のモードにかかわらず拒否します。
- ポートがまだ待ち受けられていないこと (`ss -H -l -t -n` で読みます)。パッケージの
  `Listen` で httpd 自身が待ち受けているポートも含みます (同じポートの 2 つ目の `Listen`
  は誤りです)。

この確認の後にほかのプロセスがポートを取った場合 (競合) は、後述の reload の失敗になります。

### Ubuntu の構成

Ubuntu の管理ディレクトリは `sites-enabled` です。Sinter はそこに通常のファイル
`sinter-<name>.conf` を公開し、パッケージのサイトには触れません。`sites-available` への
リンクはリンクのままで、検証用のツリーには各リンク先の通常のバイト列を置きます。パッケージの
メインファイルは、pidfile、実行ディレクトリ、ユーザーを、`apache2ctl` が
`/etc/apache2/envvars` から読む変数で受け取ります。Sinter はこのファイルを source
しません。測定した値をプロファイルが持ち、検証用ツリーのメインファイルの先頭にそれらを
`Define` 行として置き、後述の実行時確認で、ホストのファイルがちょうどその値を設定している
ことを確かめます。`PidFile ${APACHE_PID_FILE}` はそれらで解決します (24.04 では
`/var/run` から `/run` へのリンクを通り、`readlink` で確認します)。

### 実行時確認

plan と apply がホストを使う前に、Sinter は検証する設定がサービスの読む設定であることを
静的に確認します。ユニットを固定の `systemctl show --property=...` で読み、次の場合に
拒否します (`path_refused`)。

- ユニットに systemd の drop-in がある、またはユニットファイル、`ExecStart`、
  `ExecReload`、`Environment`、`EnvironmentFile`、`RootDirectory`、`RootImage` が
  プロファイルと違う (たとえばコマンドラインに `-f`、`-d`、`-D` を加えた)。
- EL で、`/etc/sysconfig/httpd` が `OPTIONS` を設定している、または単純な
  `NAME=VALUE` の代入でない行がある (ディストリビューションにこのファイルはありません。
  空の `OPTIONS=` は受け入れます)。
- Ubuntu で、`/etc/apache2/envvars` にパッケージの行以外のもの (たとえば
  `APACHE_ARGUMENTS`、ほかの変数、source、コマンド置換) がある、値がプロファイルと違う、
  または `/usr/sbin/apachectl` が `apache2ctl` へのパッケージのリンクでない。
- systemd の manager 環境 (`systemctl show-environment`。これも読み取りのみ) が、
  サービスが読む変数を設定している。EL では `OPTIONS` (ユニットのコマンド行が
  `$OPTIONS` を展開します)、Ubuntu ではすべての `APACHE_*` 変数 (`APACHE_CONFDIR`、
  `APACHE_ENVVARS`、`APACHE_ARGUMENTS`、`APACHE_HTTPD` など。`apache2ctl` が読みます)。
  systemd は `systemctl set-environment`、`DefaultEnvironment=`、`systemd.setenv=` で
  設定されたこの環境をすべてのサービスに渡します。reason は変数名を示します (値は示しません)。
  `systemctl unset-environment NAME` で消してください。
- サービスは動いているが、pidfile が systemd の main process を指していない (Sinter が
  読まない include されたファイルの `PidFile` があると、こうなります)。

同じ確認を、復旧後の 1 回だけの起動 (後述) の直前にもう一度行います。apply の途中で
変わっていれば、サービスは停止したままです。

## plan、apply、audit の動作

- **plan** はファイル、メインファイル、そこから include されるファイルを読みます。変更を
  差分で示し、検証も reload もしません。
- **apply** はファイルが違うとき、次を行います。
  1. 設定の複製と新しいファイルで検証用のツリーを作り、そこで `httpd -t` を実行します。
  2. その間に実際のファイルが変わっていないことを確認します。
  3. ファイルを原子的に公開し (モード 0644、root:root、パスに対してポリシーが与える
     SELinux ラベル)、読み戻して確認します。
  4. handler フェーズでサービスを 1 回 reload し、効果 probe (後述) で確認します。
  ファイルが既に望むバイト列とメタデータを持っていれば、検証も書き込みも reload もしません。
- **audit** はファイルを望むバイト列、モード、所有者と比べ、動作中のサービスがそれを
  読み込んだかを確認します。検証、reload、復旧はしません。実行時確認は行いますが、ポートと
  モジュールの確認は行いません。それらは apply が公開してよいかを決めるもので、使用中の
  ポートは audit のエラーではなくドリフトとして報告します。
- `sinter mcp` (と Tunnel Apply の経路) は、`plugins` を宣言したレシピをすべて拒否します。

## Sinter が変更しないファイル

Sinter が書くのは管理ディレクトリ (`/etc/httpd/conf.d` または
`/etc/apache2/sites-enabled`) の `sinter-<name>.conf` だけです。メインファイル、管理
ディレクトリのほかのファイル、パッケージのサイト、モジュール、`envvars`、
`/etc/sysconfig/httpd`、設定ルートのその他のものは変更しません。検証用のツリーを作るため
と、`Include` が読むファイルを確かめるために読むだけです。httpd は相対パスの `Include`
を、メインファイルのディレクトリではなく `ServerRoot` を基準に解決します。検証用のツリーは
製品の `ServerRoot` をそのまま使うので、そうした include はその場所のファイルを読みます。
次の場合、リソースを拒否します (`path_refused`)。

- メインファイルのサーバー設定レベルに管理ディレクトリの include
  (`IncludeOptional conf.d/*.conf` または `IncludeOptional sites-enabled/*.conf`) が
  ない。ディストリビューションのファイルにはあります。
- メインファイルの `ServerRoot` がプロファイルのもの (`"/etc/httpd"` または
  `/etc/apache2`。サーバー設定レベルにリテラルで記述) でない、または `PidFile` が
  プロファイルの pidfile 以外を指す (リテラル、または Ubuntu では `${APACHE_PID_FILE}`)。
  include が読むファイルや、動作中のサーバーのプロセスを Sinter が特定できなくなるから
  です。
- include が設定ルートの外を指す、または変数を使う。
- 管理するファイルがシンボリックリンクである、通常のファイルでない、またはハードリンクが
  2 つ以上ある。そうしたファイルを置き換えると、ほかの名前に古い内容が残るからです。

## reload と効果 probe

`systemctl reload` は graceful restart を送ります。httpd が古い設定のままでも、
httpd が終了してしまっても、終了コード 0 を返すことがあります。そのため Sinter は、
probe が対象ホストで次のすべてを確認したときだけ reload を成功とみなします。

- 親プロセス (pidfile `/run/httpd/httpd.pid` または `/run/apache2/apache2.pid` の
  もので、名前が `httpd` または `apache2`) が変わっていない。
- reload の後に、新しい世代の子プロセスが起動した。
- 古い子プロセスが、10 秒と 120 秒の drain 猶予の間に消えた。
- reload の通知 (`AH00493`) の後に、エラーログ (`/var/log/httpd/error_log` または
  `/var/log/apache2/error.log`) に `:emerg]` や `:alert]` の行が書かれていない。
  httpd が終了処理中のことがあるので、この行で判定するのは 3 秒後か最後の確認のときです。

probe が使うのは読み取り専用のコマンド `ps`、`tail`、`date` だけです。古い子プロセスが
まだ応答していれば、handler は `reload_not_effective` で失敗します。httpd が停止または
再起動していれば `reload_failed` で失敗します。probe が判定できなければ結果は不確定
(`reload_unknown`) です。成功とは報告しません。

## reload が失敗したとき

`httpd -t` が見つける設定の誤りは、実際のファイルに届きません。apply は
`validation_failed` で失敗し、何も変えません。それでも公開の後に graceful restart が
失敗することはあります。`-t` はポートを bind しないので、ポートが使用中の (EL では
SELinux が許さない) `Listen` も検証を通ります。そのとき親プロセスは
`no listening sockets available, shutting down` と記録して終了します。対応するすべての
システムで測定しました。`systemctl reload` は 0 か 1 で終わるか、ユニットの起動タイム
アウトまで待ち (EL の `Type=notify`)、ユニットは結果 `exit-code` の `failed` になり、
invocation は同じで、main process は古い親のままです。reload では戻せず、戻せるのは
start だけです。

Sinter はそのとき、前の設定を復旧します。

1. 失敗した reload のためにこの実行が公開したファイル (それに notify したすべての
   `apache.vhost` リソース) を集め、それぞれが Sinter の書いた内容のままかを確認します。
   その間にほかの人が変えたファイルは上書きしません。
2. 前の設定を、複製したツリー上の validator で検証します。
3. 前のファイルを戻し (所有者、モード、SELinux ラベルも同じ)、この実行が作ったファイルを
   消して、読み戻します。
4. すべてのファイルが戻り、httpd がまだ動いているときだけ、もう 1 回 reload して probe で
   効果を確認します。戻せないファイルがあれば再度 reload はせず (新旧のファイルが混ざった
   設定は読み込ませません)、戻したファイルを一覧にします。

実行は失敗で終わります。handler の結果は、reload の誤りを先に、復旧の結果を後に示し、
復旧で何ができたかを `restore_class=` の語で示します。

| 結果 | `restore_class` | 意味 |
|------|-----------------|------|
| `restored` | `reload` | 前の設定がディスクに戻り、httpd がそれで動いていることを確認しました。 |
| `restored` | `started` | 前の設定がディスクに戻り、この reload が止めたサービスを 1 回だけ起動して (後述)、それで動いていることを確認しました。変更は反映されておらず、実行は失敗のままです。 |
| `restore_failed` | `needs_start` | 前の設定はディスクに戻りましたが、サービスが動いていません。Sinter が起動しなかった (どの条件を満たさなかったかを reason に示します) か、1 回の起動で確認できるサービスにならなかったかです。**サービスは停止したまま**です。start は管理外のファイルを含む実際の設定全体を読むので、先に原因を直してください (たとえば bind できない `Listen` を消すか直す)。直さないと start も同じ理由で失敗します。その後、手で起動してください (`systemctl start httpd` または `apache2`)。動いているとは報告しません。 |
| `restore_impossible` | `impossible` | 何も戻していません。ほかの人がファイルを変えた、前の設定が検証を通らない、またはファイルを公開したのが前の実行である、のいずれかです。 |
| `restore_failed` | `failed` | 復旧を試みましたが失敗したか (失敗の前に戻したファイルを一覧にします)、復旧後の reload が効かなかったか、1 回の起動で動いたサービスが戻したファイルで動いていることを確認できませんでした (後述)。 |
| `restore_unknown` | `unknown` | 復旧またはその後の reload を確認できませんでした (終了コード 6)。 |

handler の provenance には、分類にかかわらず、復旧の後に Sinter が読んだサービスの状態も
示します (`service_after_restore=running`、`stopped`、`unknown`)。

### 復旧後の 1 回だけの起動

すべてのファイルが戻ったのにサービスが動いていないとき、Sinter は次のすべてを満たす場合に
だけ 1 回起動します。満たさなければ分類は `needs_start` で、reason は最初に満たさなかった
条件を示します。

1. trust ファイルが、ホストの OS の start 操作 (`allowed_mutate` の `start` または
   `start_apache2`) を許している。
2. この apply の開始時にユニットが動いていて、reload の直前にも変わっていなかった
   (invocation と main process が同じ)。誰かが止めたサービスは起動しません。「apply の
   開始時」とは、そのユニットの設定リソースのうち最初に変更のあるものを、公開の前に
   Sinter が読んだときの状態です。同じ実行でそれより前のリソースがサービスに触れうる
   ことをした場合 (パッケージのインストール、`service` や `command` のリソース。
   `directory`、`validate` のない `file`、そのプラグインの設定リソースは数えません)、
   その状態が apply 前の状態とは言えないので、Sinter はサービスを起動しません。
3. この reload がサービスを止めた。120 秒以内にユニットが遷移を終え、結果 `exit-code` の
   `failed` で、invocation は同じ、main process は古い親、その間に再起動がない。さらに
   reload の後のエラーログに `emerg` か `alert` の行がある (ログはローテートされていない)。
4. 実際の設定全体が検証を通る (戻したファイルの複製ツリー上の validator)。
5. 復旧の後に何も動いていない。ユニットは同じ invocation の失敗したユニットのままで、
   親プロセスは動いておらず、上の実行時確認 (ユニット、drop-in、環境ファイル、manager
   環境、リンク) がすべてまだ成り立つ。

Ubuntu では条件 3 を満たせません。エラーログは `syslog` グループが書き込める `/var/log`
の下にあるので、Sinter はそれを信頼できるものとして読まず、分類は `needs_start` のままです
(24.04 と 26.04 で測定)。これはこの版の既知の制限です。Sinter はログを読むために
パス信頼の規則を緩めないので、Ubuntu で失敗した reload が止めたサービスは、常に手で
起動する必要があります。

起動の前に、Sinter は戻したファイルをもう一度読みます。この実行が作ったファイルは存在
してはならず、置き換えたファイルは前のバイト、所有者、モード、SELinux ラベルとちょうど
同じでなければなりません (最後のシンボリックリンクはたどりません。リンク、通常のファイル
でないもの、読めないファイルは拒否し、飛ばしません)。さらに、使える更新時刻を持っている
必要があります。満たさなければサービスを起動しません (`needs_start`。provenance は
`safe_start_files=not_confirmed`)。

Sinter はそれから start 操作をちょうど 1 回実行し、最大 30 秒、次の 3 つを別々に確認
します。

- サービス (`safe_start_service=`): ユニットが新しい invocation で動き、pidfile がその
  main process を指している。
- 読み込み (`safe_start_load=`): そのプロセスの設定の世代が、戻したすべてのファイルの
  更新時刻以降に始まっている (後述の reload pending の確認と同じく、pidfile の最後の
  書き込みと最も古い子プロセスで判定します。読めないファイルを除外することはありません)。
  復元ですべてのファイルを削除した場合 (apply がファイルを作っただけの場合) は比べる
  更新時刻がないので、起動の前後でファイルが無いことと新しい invocation に基づく
  `by_bracket` と表示します。
- ファイル (`safe_start_files=`): 起動の後も、戻したすべてのファイルが戻した状態のまま
  で、起動の前と同じファイルが変わらずにある (識別子、時刻、バイト)。httpd は起動時に
  設定を読むので、新しいプロセスが読んだ設定は戻した設定です。

あわせて、エラーログに新しい `emerg` や `alert` の行がないことも確認します。これがすべて
成り立つときだけ、分類は `started` です (provenance は `safe_start=confirmed`)。これらの
確認は、サービスが何を配信しているかの probe ではありません。再試行はしません。失敗した
起動や、サービスを確認できなかった起動は `needs_start` で、reason に
`one start ... (not retried)` を含みます。サービスは動いているが読み込みかファイルを確認
できなかった起動は、分類 `failed` の `restore_failed` です
(`the service is not confirmed on the restored files after the start`)。サービスは動いて
いますが、どの設定で動いているかは分からないので、手で確認してください (再起動すると
ディスク上のファイルを読みます)。handler と実行はどの場合も失敗のままです。起動で戻るのは
前の設定で、変更ではないからです。provenance には `safe_start=attempted` と、reload 後の
ユニットの状態 (`unit_after_reload=`) も示します。起動の後にエラーログを読めなかった
ときは、handler の reason とリソースの reason に `emerg`/`alert` の確認をしていないことを
示し、provenance に `safe_start_log_check=unreadable` を加えます。

実際の設定全体が検証を通っても、1 回の起動は失敗することがあります。reload と同じく
`-t` はポートを bind しないので、bind できないポート (ほかのプロセスが使っている、または
EL で SELinux が許さない) の管理外の `Listen` があると、起動も同じ理由で失敗します
(`needs_start`、再試行なし)。手で起動する前に、それを直してください。

リソースの `reason` の先頭にも、JSON とテキスト出力の両方で同じことを示します。サービスが
動いていないときは、reason の末尾が `the service is not running (Sinter did not start it)`
に、起動が失敗した後は
`the service is not running (one start was attempted and did not succeed; not retried)`
になります。JSON のキー、enum の値、status、reason code、終了コードは変わりません。
`reason` と provenance の文字列は新しい文になります。

| 接頭辞 | 意味 |
|--------|------|
| `reverted: ` | ファイルが戻り、動作中の httpd がそれで動いていることを確認しました。 |
| `reverted on disk: ` | ファイルは戻りましたが、httpd がそれで動いていることは確認していません (停止している、復旧後の reload が失敗した、または 1 回の起動をそのファイルで確認できなかった)。 |
| `reverted without a reload: ` | reload は実行されませんでした。ファイルは戻り、httpd は新しいファイルを読み込んでいません。 |
| `not reverted: ` | ファイルはこの実行が公開したままです。 |

reload が実行されない場合 (後のリソースが失敗した、前の handler が失敗した、handler を
飛ばして実行が取り消された)、httpd は新しいファイルを読み込んでいないので、Sinter は
この実行がそのために公開したファイルを reload なしで戻します。結果は各リソースの注記に
なり、実行は失敗します。同じ実行の中で httpd の別の reload が既に実行された場合や、公開の
後に httpd を起動、再起動、reload しうるほかの手順が実行された場合、Sinter は戻さず、
その旨を示します。そうしないと分かっているのは、ほかの Apache 設定リソース、`validate`
のない `file` リソース、`directory` リソース、実行されなかった手順だけです。それ以外の
リソースや handler (たとえば `command` や `service` のリソース、`service`、`command`、
ほかのプラグインの handler) が実行されると、失敗したものであっても、ファイルはディスクに
残ります。

Sinter が観測するのは自分の実行だけです。reload なしで戻したというのは、この実行の中で
Sinter がこれらのファイルのために httpd を reload も再起動もしなかったという意味です。
その間にほかの誰か (運用者、タイマー、パッケージのスクリプト) が行った reload や再起動は
Sinter の観測の外にあり、ファイルが戻る前に新しいファイルを読み込んだ可能性があります。

ファイルを戻さなかった場合、ファイルはディスクに残り、再起動やリブートで読み込まれます
(または起動に失敗します)。次の `plan`、`apply`、`audit` は **reload pending** を報告
します。Sinter は、ファイルの更新時刻を、最も古い子プロセスの起動時刻と pidfile の最後の
書き込み時刻と比べます (いずれも対象ホストの時計)。どちらかが古ければ、動作中の httpd は
ファイルを読み込んでいません。plan は変更を、audit は `runtime` のドリフトを報告し、apply
は何も書かずに実際の設定を再び検証してから、reload と probe をやり直します。reload が
効くまで、失敗は失敗のままです。audit は httpd が動いていないときも `runtime` のドリフトを
報告します。終了した親プロセスの pidfile が残っている場合も含みます。

復旧するには、原因を取り除いて (ポートを空ける、httpd を起動する) apply をもう一度実行
するか、前のファイルを戻して手で httpd を reload してください。

reload pending の確認には、既知の限界があります。

- httpd が動いていないとき、plan と apply は reload pending を報告しません (httpd は
  起動時にファイルを読みます)。apply はファイルを変更なし、ただし未確認と報告し、audit は
  ドリフトを報告します。
- 手で戻した更新時刻 (`cp -p`、`touch -d`) は reload pending を隠すことがあります。
- 公開と reload の間隔がおよそ 2 秒未満だと区別できません。
- 公開後に対象ホストの時計が進む (NTP の補正、VM の再開) と、読み込まれていないファイルが
  読み込まれたように見えることがあります。
- `ServerRoot` と `PidFile` を確認するのはメインファイルだけです。include されたファイルの
  `PidFile` は、サービスが動いている間だけ検出します (pidfile が systemd の main process
  を指さなくなります)。そこにある `ServerRoot` は検出しません。
- 実行時確認は、plan や apply の開始時に systemd とファイルが示す内容を読みます。その読み
  取りから reload までの間の変更は見えません。
- ポートの確認は `ss` を 1 回読みます。その後に取られたポートは上記の reload の失敗になり、
  復旧と 1 回の起動で扱います。

## 検証

ディストリビューションの cloud image から作った新しいゲストで、Sinter を使って測定しました。
ネイティブ x86_64 (Hyper-V) の Rocky Linux 9、10、AlmaLinux 9、10、Ubuntu 24.04、26.04
と、aarch64 (ネイティブ仮想化) の Rocky Linux 10 です。SELinux は enforcing (EL)、
AppArmor は読み込み済み (Ubuntu) で、どちらも変えていません。すべてで次を確認しました。

- パッケージのないホストからの `apache.install` (Ubuntu では `apt-get update` の後) と、
  変更のない 2 回目の apply (aarch64 のホストではパッケージを手でインストール。後述)。
- 初回の公開と変更。それぞれ複製したツリーで検証し、公開し、graceful reload して、配信
  内容で確認。変更のない 2 回目の apply と audit。plan と audit で graceful restart が
  なく、ファイルが変わらないこと。
- 管理外の不正なファイル。`validation_failed` で、何も公開しない。
- `redirect` (301 を配信) と `proxy`。Ubuntu では `a2enmod proxy proxy_http` まで拒否し、
  その後 backend が応答。EL では 503 (SELinux の `httpd_can_network_connect` が off の
  ため。変更していません)。
- `enabled: false` と元に戻す操作 (EL では 404 の後 200。Ubuntu ではサイトを無効にして
  いる間、パッケージの既定のサイトが応答)。
- 8443 の `listen` (配信)。`http_port_t` にないポート (EL) と使用中のポートは、何も公開
  する前に拒否。
- systemd の drop-in、`/etc/sysconfig/httpd` の `OPTIONS` (EL)、`envvars` の余分な行
  (Ubuntu)。拒否。
- 確認と reload の間にポートが取られた場合 (WA-10)。`reload_failed`、ファイルは戻り、
  start の許可がなければ `restore_class=needs_start` でサービスは停止したまま。その後
  audit はドリフトを報告し、plan は使用中のポートを拒否。運用者がサービスを起動した後、
  変更が反映されました。
- EL で start の許可がある場合。この reload が止めたサービスを 1 回起動して確認
  (`restore_class=started`、実行は失敗のまま)。同じ理由で失敗した起動は再試行せず
  (`needs_start`)。運用者が止めたサービスは起動しませんでした。

Ubuntu では 1 回だけの起動を一度も試みませんでした。エラーログのディレクトリが
`syslog` グループの書き込める `/var/log` の下にあるので、Sinter はログを信頼できるものと
して読まず、条件 3 の `emerg` 行を確認できず、サービスを `needs_start` のままにします。
効果 probe は、エラーログの基準なしで reload を確認します。

apache 0.1.0 で Rocky Linux 10 aarch64 に対して行った測定 (ほかの人によるファイルの編集、
drain 猶予を過ぎて残る古い子プロセス、handler の前の後続リソースの失敗、公開後の
controller の強制終了) は 0.2.0 では繰り返していません。そのコードは変わっていません。

未確認:

- RHEL 9 と 10 (RHEL のホストは測定していません)。
- aarch64 のホストでの `apache.install` によるパッケージのインストール。長く使っている
  ホストの dnf キャッシュに 1 つのリポジトリのディレクトリが 2 つあったので、Sinter の dnf
  メタデータの確認がパッケージの手順を拒否しました (fail closed)。パッケージは手で
  インストールし、そのホストではサービスの手順だけを測定しました。
