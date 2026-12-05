---
title: Apache プラグイン
description: 公式 Apache プラグイン (format 2)。httpd をインストールし、conf.d の Sinter 管理の仮想ホスト ファイルを管理します。ファイルは複製した設定上の httpd -t で検証し、原子的に公開し、変更したときだけ graceful reload します。reload は効果 probe で確認します。
---

*v1.18.0 の新機能です (未リリース)。*

公式の `apache` プラグイン 0.1.0 は、次の 2 つのリソースタイプを追加します。

| タイプ | 管理するもの |
|--------|--------------|
| `apache.install` | ディストリビューションの `httpd` パッケージ (インストール) と `httpd.service` (起動、既定で自動起動を有効化)。 |
| `apache.vhost` | `<VirtualHost>` ブロックを 1 つ持つ Sinter 管理のファイル `/etc/httpd/conf.d/sinter-<name>.conf` を 1 つ。 |

ほかの Resource Plugin と同じく、プラグインはデータです。Apache の構文は Sinter
自身が書きます。プラグインが実行できるプログラムは、カタログに載っている 2 つだけです。
`httpd -t` (validator) と `systemctl reload httpd.service` (reload handler。graceful
restart) です。

## 対応システム

実機で測定した組み合わせだけに対応します。

| OS | アーキテクチャ | httpd | SELinux |
|----|----------------|-------|---------|
| Rocky Linux 10 | aarch64 | ディストリビューションのパッケージ (2.4.63、event MPM) | enforcing |

ほかの OS、バージョン、アーキテクチャでは、両タイプとも何も実行する前に
`os_unsupported` でリソースを拒否します。Rocky Linux 9、RHEL、AlmaLinux、x86_64、
Debian、Ubuntu も含みます。Debian と Ubuntu では、パッケージとユニットの名前が
`apache2` で、pidfile とユーザーを `/etc/apache2/envvars` から読み、サイトを
シンボリックリンクで有効にします。これらは測定しておらず、プロファイルもありません。
Sinter はほかのリポジトリから httpd をインストールしません。

## プラグインルートの準備

`sinter plugin install` が書くのは format 1 のプラグインだけで、`apache@0.1.0` は拒否
します。Apache プラグインには validator があり、validator を `trust.toml` で attest
できるのはあなただけなので、手で準備します。

1. [`plugins/first-party/`](https://github.com/hagix9/sinter/tree/main/plugins/first-party)
   から次の 2 ファイルを、1 バイトも変えずにプラグインルートへコピーします (モード 0600、
   所有者はあなた)。`catalogs/apache-0.1.0.catalog.toml` と
   `plugins/apache-0.1.0.plugin.toml` です。OS プロファイルは Sinter に組み込まれて
   いるので、プラグインルートには置きません。
2. `trust.toml` にエントリを追加します。

   ```toml
   [[catalog]]
   id = "apache"
   version = "0.1.0"
   sha256 = "8cc3ba920022fd652a531f8312e03fed90b6374ea0116e98640e538f8721db31"
   attested_observe = []
   attested_validator = ["check"]
   allowed_mutate = ["reload"]

   [[plugin]]
   id = "apache"
   version = "0.1.0"
   sha256 = "170050df85df67e7d7d12efb6a88d9dd53424422967d44917ce4b096e28d9e62"
   ```

3. `sinter plugin verify apache@0.1.0` で結果を確認します。

`attested_validator` に `check` を書くと、apply が対象ホストで
`/usr/sbin/httpd -t -f <複製した設定>` を root で実行することを受け入れたことになります。
複製した設定は、Sinter が `/etc/httpd` の中に作り、後で消す検証用のツリーです。
attest がない場合や、`allowed_mutate` に `reload` がない場合、`plan` と `apply` は
ホストに接続する前に終了コード 2 で実行を拒否します。ファイルが固定した digest と
違う場合も拒否します。`audit` にはどちらの許可も要りません。

## レシピ

```yaml
version: 1
plugins:
  - { id: apache, version: 0.1.0 }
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
    notify: [reload-httpd]
    depends_on: [httpd]
```

`apache.vhost` リソースは、`reload` 操作の `plugin` handler に notify しなければ
なりません。notify がないレシピは拒否します。notify がないと、変えたファイルが読み込まれ
ないからです。

| フィールド | 意味 |
|------------|------|
| `name` | ファイル名は `sinter-<name>.conf` です (英小文字、数字、`-`)。 |
| `port` | TCP ポート 1〜4 個。`<VirtualHost *:<port> ...>` になります。httpd が既に待ち受けているポートでなければなりません。 |
| `server_name` | ホスト名 1〜16 個。最初が `ServerName`、残りが `ServerAlias` です。通常の DNS 名だけで、ワイルドカードは使えません。 |
| `document_root` | `DocumentRoot`。`/var/www` の下でなければなりません。 |
| `indexes` | ディレクトリ一覧 `Options Indexes` (既定 `false` で、`Options None` を書きます。一覧ではファイル名が見えます)。 |

ファイルには、ドキュメントルートの `<Directory>` セクション (`AllowOverride None` と
`Require all granted`) も入ります。値はすべてリテラルでなければなりません。`with` と
プラグイン自身のファイルでは `{{ }}` を拒否します。Sinter は各値を 1 つのトークンとして
書き、ディレクティブを終える、セクションを開く、引用、エスケープ、変数展開になりうる値を
拒否します。

Sinter は `Listen`、`Include`、`LoadModule`、`ServerRoot`、`PidFile` を書きません。
ポートとモジュールはパッケージの設定のままです (ディストリビューションの `httpd.conf` は
ポート 80 で待ち受けます)。`Redirect`、`ProxyPass`、Debian 用の `apache.site` タイプは
0.1.0 にはありません。

## plan、apply、audit の動作

- **plan** はファイル、`httpd.conf`、そこから include されるファイルを読みます。変更を
  差分で示し、検証も reload もしません。
- **apply** はファイルが違うとき、次を行います。
  1. 設定の複製と新しいファイルで検証用のツリーを作り、そこで `httpd -t` を実行します。
  2. その間に実際のファイルが変わっていないことを確認します。
  3. ファイルを原子的に公開し (モード 0644、root:root、パスに対してポリシーが与える
     SELinux ラベル)、読み戻して確認します。
  4. handler フェーズで httpd を 1 回 reload し、効果 probe (後述) で確認します。
  ファイルが既に望むバイト列とメタデータを持っていれば、検証も書き込みも reload もしません。
- **audit** はファイルを望むバイト列、モード、所有者と比べ、動作中の httpd がそれを
  読み込んだかを確認します。検証、reload、復旧はしません。
- `sinter mcp` (と Tunnel Apply の経路) は、`plugins` を宣言したレシピをすべて拒否します。

## Sinter が変更しないファイル

Sinter が書くのは `/etc/httpd/conf.d` の `sinter-<name>.conf` だけです。`httpd.conf`、
`conf.d` のほかのファイル、`/etc/httpd` のその他のものは変更しません。検証用のツリーを
作るためと、`Include` が読むファイルを確かめるために読むだけです。httpd は相対パスの
`Include` を、メインファイルのディレクトリではなく `ServerRoot` を基準に解決します。
検証用のツリーは製品の `ServerRoot` をそのまま使うので、そうした include はその場所の
ファイルを読みます。次の場合、リソースを拒否します (`path_refused`)。

- `httpd.conf` のサーバー設定レベルに `IncludeOptional conf.d/*.conf` (または
  `Include`) がない。ディストリビューションのファイルにはあります。
- `httpd.conf` の `ServerRoot` が `"/etc/httpd"` (サーバー設定レベルにリテラルで記述)
  でない、または `PidFile` が `/run/httpd/httpd.pid` 以外を指す。include が読む
  ファイルや、動作中の httpd のプロセスを Sinter が特定できなくなるからです。
- include が `/etc/httpd` の外を指す、または変数を使う。
- 管理するファイルがシンボリックリンクである、通常のファイルでない、またはハードリンクが
  2 つ以上ある。そうしたファイルを置き換えると、ほかの名前に古い内容が残るからです。

## reload と効果 probe

`systemctl reload` は graceful restart を送ります。httpd が古い設定のままでも、
httpd が終了してしまっても、終了コード 0 を返すことがあります。そのため Sinter は、
probe が対象ホストで次のすべてを確認したときだけ reload を成功とみなします。

- 親プロセス (`/run/httpd/httpd.pid` のもので、名前が `httpd`) が変わっていない。
- reload の後に、新しい世代の子プロセスが起動した。
- 古い子プロセスが、10 秒と 120 秒の drain 猶予の間に消えた。
- reload の通知 (`AH00493`) の後に、`/var/log/httpd/error_log` に `:emerg]` や
  `:alert]` の行が書かれていない。httpd が終了処理中のことがあるので、この行で判定する
  のは 3 秒後か最後の確認のときです。

probe が使うのは読み取り専用のコマンド `ps`、`tail`、`date` だけです。古い子プロセスが
まだ応答していれば、handler は `reload_not_effective` で失敗します。httpd が停止または
再起動していれば `reload_failed` で失敗します。probe が判定できなければ結果は不確定
(`reload_unknown`) です。成功とは報告しません。

## reload が失敗したとき

`httpd -t` が見つける設定の誤りは、実際のファイルに届きません。apply は
`validation_failed` で失敗し、何も変えません。それでも公開の後に graceful restart が
失敗することはあります。測定した例です。管理外の `Listen` のポートが使用中か、SELinux で
許されていないと、`systemctl reload` は 0 で終わり、その後 httpd の親プロセスが
`no listening sockets available, shutting down` と記録して終了します。ユニットは
`failed` になり、pidfile は残り、reload では戻せません。戻せるのは start だけです。

Sinter はそのとき、前の設定を復旧します。

1. 失敗した reload のためにこの実行が公開したファイル (それに notify したすべての
   `apache.vhost` リソース) を集め、それぞれが Sinter の書いた内容のままかを確認します。
   その間にほかの人が変えたファイルは上書きしません。
2. 前の設定を、複製したツリー上の `httpd -t` で検証します。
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
| `restore_failed` | `needs_start` | 前の設定はディスクに戻りましたが、httpd が動いていません (親プロセスが終了した)。reload では戻せず、Sinter には start 操作がないので、**httpd は停止したまま**です。start は管理外のファイルを含む実際の設定全体を読むので、先に原因を直してください (たとえば bind できない `Listen` を消すか直す)。直さないと start も同じ理由で失敗します。その後、手で起動してください (`systemctl start httpd`)。動いているとは報告しません。 |
| `restore_impossible` | `impossible` | 何も戻していません。ほかの人がファイルを変えた、前の設定が検証を通らない、またはファイルを公開したのが前の実行である、のいずれかです。 |
| `restore_failed` | `failed` | 復旧を試みましたが失敗したか (失敗の前に戻したファイルを一覧にします)、復旧後の reload が効きませんでした。 |
| `restore_unknown` | `unknown` | 復旧またはその後の reload を確認できませんでした (終了コード 6)。 |

handler の provenance には、分類にかかわらず、復旧の後に Sinter が読んだサービスの状態も
示します (`service_after_restore=running`、`stopped`、`unknown`)。停止したサービスを
Sinter が起動することはありません。

リソースの `reason` の先頭にも、JSON とテキスト出力の両方で同じことを示します。サービスが
動いていないときは、reason の末尾が `the service is not running (Sinter does not start it)`
になります。JSON のキー、enum の値、status、reason code、終了コードは変わりません。
`reason` と provenance の文字列は新しい文になります。

| 接頭辞 | 意味 |
|--------|------|
| `reverted: ` | ファイルが戻り、動作中の httpd がそれで動いていることを確認しました。 |
| `reverted on disk: ` | ファイルは戻りましたが、httpd がそれで動いていることは確認していません (停止している、または復旧後の reload が失敗した)。 |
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
- `ServerRoot` と `PidFile` を確認するのは `httpd.conf` だけです。そこから include
  されるファイルがそれらを設定しても検出しません。
- `/etc/sysconfig/httpd` の `OPTIONS` (unit が `httpd` に渡す) は読みません。
  ディストリビューションの既定は空です。`-D` があると `<IfDefine>` の中の区画の検証が
  サービスの実行と食い違い、`-f`、`-d`、`-C` があるとサービスは Sinter が確認して公開した
  ものと別の main file、ルート、ディレクティブを読みますが、probe は新しい世代を見ることが
  あります。管理するホストでは `OPTIONS` を空にしてください。

## 検証

Rocky Linux 10.2 aarch64 (ネイティブ仮想化)、ディストリビューションの httpd 2.4.63
(event MPM)、SELinux enforcing で次を測定しました。

- `apache.install` による `httpd.service` の起動と自動起動の有効化、変更のない 2 回目の apply。
- 初回の公開と変更 (`ServerAlias`)。それぞれ複製したツリーで検証し、ポリシーのタイプ
  (`httpd_config_t`) で公開し、graceful reload (親は同じ、子は新しい) して、配信内容で確認。
- 変更のない 2 回目の apply と audit。ファイルが読み込み済み、変更あり、reload pending の
  それぞれで、plan と audit がファイル、pidfile、reload の回数を変えないこと。
- `conf.d` の管理外の不正なファイルと、相対パスの `Include` (`ServerRoot` 基準で解決) で
  読まれる不正なファイル。`validation_failed` で、実際のファイルは不変、reload なし。
  `httpd.conf` の `ServerRoot` を別の場所に変えると拒否。
- 管理外の `Listen` が使用中のポートを指す場合と、SELinux が許さないポートを指す場合。
  graceful restart の後に親プロセスが終了し、`reload_failed`、ファイルは戻り、
  `restore_class=needs_start` の `restore_failed`、httpd は停止したまま。その後の plan と
  audit は変更を再び報告し、停止中の apply は成功にならず (終了コード 6)、運用者が httpd を
  起動した後の apply で変更が反映され確認されました。
- graceful restart の後にほかの人が編集したファイル。`restore_impossible` で、編集は残る。
  公開後の Sinter 自身の確認の前に編集したファイル。`publish_failed` と `restore_impossible`。
- 遅いダウンロードで古い子プロセスが drain 猶予を過ぎても残る場合。`reload_not_effective`、
  ファイルは戻り (`restored`)、もう 1 回の graceful restart を probe で確認。
- handler の前に後続のリソースが失敗した場合。ファイルは reload なしで戻る (graceful
  restart なし)。公開の後に `command` リソースや `validate` のある `file` リソースが
  実行された場合。何も戻さず、reload pending を報告。
- 公開の後、handler の前に controller を強制終了した場合。plan は reload pending、audit は
  ドリフト、再検証する apply で reload して確認し、audit は準拠。
- httpd の停止中。変更のないファイルは未確認、audit はドリフト。停止中の変更は
  `restore_class=needs_start` で戻る (終了コード 6)。
- 監査ログに SELinux の拒否の記録なし。

SELinux が許さないポートは `Permission denied` で拒否されましたが、監査ログに拒否は
記録されませんでした (おそらく `dontaudit` 規則)。原因はポートのラベルからの推定で、
観測したものではありません。

未確認:

- ほかのすべての OS、バージョン、アーキテクチャ (`os_unsupported` で拒否)。x86_64、Debian、
  Ubuntu を含みます (拒否は test でのみ確認)。
- `apache.install` によるパッケージのインストール。テストホストでは Sinter の dnf メタデータの
  確認がパッケージの手順を拒否した (ホストの dnf キャッシュに 1 つのリポジトリのディレクトリが
  2 つあった) ので、パッケージはディストリビューションのリポジトリから手でインストールし、
  サービスの手順だけを測定しました。
