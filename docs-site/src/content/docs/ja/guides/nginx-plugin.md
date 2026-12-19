---
title: Nginx プラグイン
description: 公式 Nginx プラグイン (format 2)。nginx をインストールし、conf.d の Sinter 管理の server ファイルを管理します。ファイルは複製した設定上の nginx -t で検証し、原子的に公開し、変更したときだけ reload します。reload は効果 probe で確認します。
---

*v1.18.0 の新機能です。プラグイン 0.1.1 は v1.20.0 から使えます。*

公式の `nginx` プラグイン 0.1.1 は、次の 2 つのリソースタイプを追加します。

| タイプ | 管理するもの |
|--------|--------------|
| `nginx.install` | ディストリビューションの `nginx` パッケージ (インストール) と `nginx.service` (起動、既定で自動起動を有効化)。 |
| `nginx.site` | `server {}` ブロックを 1 つ持つ Sinter 管理のファイル `/etc/nginx/conf.d/sinter-<name>.conf` を 1 つ。 |

ほかの Resource Plugin と同じく、プラグインはデータです。Nginx の構文は
Sinter 自身が書きます。プラグインが実行できるプログラムは、catalog に記載された
次の 2 つだけです。検証用の `nginx -t` (validator) と、reload handler の
`systemctl reload nginx.service` です。

## 対応システム

実機で測定した組み合わせだけに対応します (プラグイン 0.1.1 は v1.20.0 以降)。

| OS | アーキテクチャ | nginx | SELinux |
|----|----------------|-------|---------|
| Rocky Linux 10 | aarch64 | ディストリビューションのパッケージ (1.26.3) | enforcing |
| Rocky Linux 10 | x86_64 (プラグイン 0.1.1) | ディストリビューションのパッケージ (1.26.3) | enforcing |

それ以外の OS、バージョン、アーキテクチャでは、どちらのタイプも何も実行する前に
`os_unsupported` でリソースを拒否します。Rocky Linux 9、RHEL、AlmaLinux、Ubuntu
もまだ測定していないため拒否します。Sinter がほかのリポジトリから nginx を
インストールすることはありません。

プラグイン 0.1.0 (v1.18.0) は変更せずに残してあり、aarch64 だけに対応します。
0.1.1 のタイプと操作は 0.1.0 と同じです。移行するには、古いものの横に次の 2 ファイルと
2 エントリを追加し、レシピのバージョンを変えます。

## プラグインルートの準備

`sinter plugin install` は format 1 のプラグインだけを書き込み、`nginx@0.1.1` は
拒否します。Nginx プラグインには validator があり、validator を `trust.toml` で
attest できるのは利用者本人だけなので、手作業で準備します。

1. [`plugins/first-party/`](https://github.com/hagix9/sinter/tree/main/plugins/first-party)
   から次の 2 ファイルを、1 バイトも変えずにプラグインルートへコピーします
   (モード 0600、所有者は本人)。
   `catalogs/nginx-0.1.1.catalog.toml` と `plugins/nginx-0.1.1.plugin.toml` です。
   OS プロファイルは Sinter に組み込まれており、プラグインルートには置きません。
2. `trust.toml` にエントリを追加します (新しく作る `trust.toml` は、1 行目に
   `format = 1` を書きます)。

   ```toml
   [[catalog]]
   id = "nginx"
   version = "0.1.1"
   sha256 = "d617ef18021b364a1dc61b8f88cd788aa3c53f459737314a2209b74c52e8cc51"
   attested_observe = []
   attested_validator = ["check"]
   allowed_mutate = ["reload"]

   [[plugin]]
   id = "nginx"
   version = "0.1.1"
   sha256 = "c41f4d3d63aa8d3d1c038daa92bb13888556a7404f79363097c95edb7e2fa429"
   ```

3. `sinter plugin verify nginx@0.1.1` で結果を確認します。

`attested_validator` に `check` を書くと、apply が対象ホストで
`/usr/sbin/nginx -t -q -c <複製した設定>` を root で実行することを受け入れたことに
なります。複製した設定は、Sinter が `/etc/nginx` に作り、終わったら削除する検証用の
ツリーです。この attest がないとき、または `allowed_mutate` に `reload` がないとき、
`plan` と `apply` はホストに接続する前に終了コード 2 で実行を拒否します。ファイルが
pin と違うときも拒否します。`audit` にはどちらの許可も要りません。

## レシピ

```yaml
version: 1
plugins:
  - { id: nginx, version: 0.1.1 }
handlers:
  - { id: reload-nginx, type: plugin, plugin: nginx, op: reload }
resources:
  - id: nginx
    type: nginx.install
    with: {}
  - id: docs
    type: nginx.site
    with:
      name: docs
      listen: [80]
      server_name: [docs.example.org]
      root: /var/www/docs
      index: [index.html]
    notify: [reload-nginx]
    depends_on: [nginx]
```

`nginx.site` のリソースは、`reload` 操作の `plugin` handler を notify しなければ
なりません。notify がないとレシピは拒否されます。変更したファイルが読み込まれない
ままになるためです。

| フィールド | 意味 |
|------------|------|
| `name` | ファイル名は `sinter-<name>.conf` です (英小文字、数字、`-`)。 |
| `listen` | TCP ポート 1〜4 個。 |
| `server_name` | 省略可のホスト名。通常の DNS 名だけで、ワイルドカードと正規表現は使えません。 |
| `root` | ドキュメントルート。`/var/www` の下でなければなりません。 |
| `index` | 省略可のインデックスファイル名。 |
| `ipv6` | `[::]:<port>` でも待ち受けます (既定 `false`)。 |
| `autoindex` | ディレクトリ一覧 (既定 `false`。ファイル名が見えます)。 |

値はすべてリテラルでなければなりません。`with` の中でも、プラグイン自身のファイルの
中でも、`{{ }}` は拒否します。Sinter は各値を 1 つのトークンとして書きます。
ディレクティブを終える値、ブロックを開く値、引用符を含む値、Nginx の変数を展開する
値は拒否します。

## plan、apply、audit の動作

- **plan** は、ファイル、`nginx.conf`、それが include するファイルを読みます。
  変更を差分で示し、検証も reload もしません。
- **apply** は、ファイルが違うときに次のことを行います。
  1. 設定の複製と新しいファイルで検証用のツリーを作り、`nginx -t` を実行します。
  2. その間に実際のファイルが変わっていないことを確認します。
  3. ファイルを原子的に公開します (モード 0644、root:root、ポリシーがそのパスに
     与える SELinux ラベル)。その後、読み戻して確認します。
  4. handler の段階で nginx を 1 回だけ reload し、効果 probe で確認します
     (後述)。

  ファイルがすでに望むバイト列とメタデータを持つときは、検証も書き込みも reload も
  しません。
- **audit** は、ファイルを望むバイト列、モード、所有者と比べ、実行中の nginx が
  それを読み込んだかを確認します。検証も reload も復旧もしません。
- `sinter mcp` (と Tunnel Apply の経路) は、`plugins` を宣言するレシピをすべて
  拒否します。

## Sinter が変更しないファイル

Sinter が書くのは `/etc/nginx/conf.d` の `sinter-<name>.conf` だけです。
`nginx.conf`、`conf.d` のほかのファイル、`/etc/nginx` のそれ以外のものは変更しません。
これらは検証用ツリーを作るためと include を確認するために読みます。次のとき、
リソースは拒否されます (`path_refused`)。

- `nginx.conf` の `http {}` の中に `include /etc/nginx/conf.d/*.conf;` がない。
  ディストリビューションのファイルにはあります。
- include が `/etc/nginx` とモジュールディレクトリの外を指している。
- 管理対象のファイルがシンボリックリンク、通常ファイル以外、またはハードリンクが
  2 つ以上ある。そのようなファイルを置き換えると、ほかの名前には古い内容が残ります。

## reload と効果 probe

`systemctl reload` は、nginx が古い設定のままでも 0 で終わることがあります。
そのため Sinter は、probe が対象ホストで次のすべてを確認できたときだけ、reload を
成功とします。

- master プロセス (`/run/nginx.pid` から) が変わっていない。
- reload の後に新しい世代の worker プロセスが起動した。
- 古い worker が、10 秒と 120 秒の drain 猶予のうちに終わった。
- reload の後に `/var/log/nginx/error.log` へ `[emerg]` または `[alert]` の行が
  書かれていない。

probe は読み取り専用のコマンド (`ps`、`tail`、`date`) だけを使います。古い worker が
応答し続けていれば、handler は `reload_not_effective` で失敗します。nginx が停止または
再起動していれば `reload_failed` で失敗します。probe が判断できないときは不確定
(`reload_unknown`) です。成功として報告することはありません。

## reload が失敗したとき

`nginx -t` が検出する設定の誤りは、実際のファイルには届きません。apply は
`validation_failed` で失敗し、何も変えません。それでも公開の後で reload が失敗する
ことはあります (ポートが使用中など)。そのとき Sinter は前の設定に戻します。

1. 失敗した reload のためにこの実行で公開したすべてのファイル (その reload を
   notify したすべての `nginx.site` リソース) を対象にします。それぞれが Sinter の
   書いた内容のままであることを確かめます。その間にほかの人が変えたファイルは
   上書きしません。
2. 前の設定を、複製したツリー上の `nginx -t` で検証します。
3. 前のファイルを戻し (所有者、モード、SELinux ラベルも同じ)、この実行で作った
   ファイルを削除して、読み戻して確認します。
4. すべてのファイルが戻ったときだけ、nginx をもう一度 reload し、効果 probe で
   確認します。戻せなかったファイルがあるときは、もう一度は reload せず (古い
   ファイルと新しいファイルが混ざった設定を読み込ませないため)、戻したファイルを
   一覧にします。

実行はそれでも失敗で終わります。handler の結果には、まず reload の誤りを、
次に復旧の結果を書きます。

| 結果 | 意味 |
|------|------|
| `restored` | 前の設定がディスクに戻り、nginx がそれで動いていることを確認しました。 |
| `restore_impossible` | 何も戻していません。ほかの人がファイルを変えた、前の設定が検証を通らない、またはファイルを公開したのが前の実行である、のいずれかです。 |
| `restore_failed` | 復旧を試みましたが失敗したか (失敗の前に戻したファイルを一覧にします)、nginx が前の設定で動いていることを確認できませんでした (nginx が停止している場合も含みます。Sinter は起動しません)。 |
| `restore_unknown` | 復旧またはその後の reload を確認できませんでした (終了コード 6)。 |

handler の結果は復旧の分類も示します (`restore_class=reload`、nginx が動いていない
ときの `needs_start`、`impossible`、`failed`、`unknown`。reload が実行されなかったときは
サイトの reason に `no_reload` か `no_reload_blocked` を示します)。各サイトの `reason` の先頭は `reverted: `、
`reverted on disk: `、`reverted without a reload: `、`not reverted: ` のいずれかです。
各接頭辞の意味は [Apache プラグインのガイド](/ja/guides/apache-plugin/) を参照してください。
JSON のキー、enum の値、status、reason code、終了コードは変わりません。`reason` と
provenance の文字列は新しい文になり、provenance には `service_after_restore=running`、
`stopped`、`unknown` も示します。

reload が行われない場合 (後のリソースが失敗した、先の handler が失敗した、
handler を飛ばす指定で実行を取り消した) は、nginx がまだ読み込んでいないので、
Sinter はこの実行で公開したファイルを reload なしで戻します。結果は各リソースの
注記に書き、実行は失敗になります。同じ実行で nginx の reload が別に行われていた
とき、または公開の後に nginx を起動・再起動・reload した可能性のある別の処理が
実行されていたときは、戻さずにその旨を書きます。そうしないと分かっている処理は、
ほかの nginx の設定リソース、`validate` のない `file` リソース、`directory`
リソース、実行されなかった処理だけです。それ以外のリソースや handler (たとえば
`command` や `service` のリソース、`service` や `command` や別の plugin の
handler) は、失敗した場合も含めて、ファイルをディスクに残します。

戻せなかったファイルはディスクに残り、再起動や reboot の後に読み込まれます
(または起動に失敗します)。次の `plan`、`apply`、`audit` は **reload pending** を報告します。
Sinter は、ファイルの更新時刻と、実行中で最も古い worker の起動時刻を、どちらも
対象ホストの時計で比べます。worker の方が古ければ、実行中の nginx はファイルを
読み込んでいません。plan は変更あり、audit は `runtime` の drift を報告します。
apply は何も書かずに実際の設定をもう一度検証し、reload と probe をやり直します。
reload が効くまで、失敗は失敗のままです。nginx が動いていないときも、audit は
`runtime` の drift を報告します。

復旧するには、原因を取り除いて (ポートを空ける、nginx を起動する) apply をもう一度
実行するか、前のファイルを戻して手作業で nginx を reload します。

reload pending の確認には次の既知の限界があります。

- nginx が動いていない (pidfile がない) とき、plan と apply は reload pending を
  報告しません (nginx は起動時にファイルを読みます)。apply はファイルを「変更なし、
  ただし確認していない」と報告し (終了コードは 0 のまま)、audit は drift を報告します。
- クラッシュで worker がすべて再起動していると、古い設定が読み込み済みに見える
  ことがあります。
- 手作業で戻した更新時刻 (`cp -p`、`touch -d`) は、未反映の reload を隠すことが
  あります。
- 公開と reload の間隔がおよそ 2 秒未満のときは区別できません。
- 公開の後で対象ホストの時計が進む方向に補正される (NTP、VM の再開) と、
  読み込まれていないファイルが読み込み済みに見えることがあります。
- クラッシュの後、古い pidfile のプロセス ID が別のプロセスに再利用されると、
  そのプロセスを master として読みます。

## 検証

Rocky Linux 10.2 aarch64 (プラグイン 0.1.0) と Rocky Linux 10.3 x86_64
(2026-12-19) の、どちらもネイティブ仮想化、ディストリビューションの nginx 1.26.3、
SELinux enforcing の環境で、次のことを測定しました。

- `nginx.install` による `nginx.service` の起動と自動起動の有効化、および変更の
  ない 2 回目の apply
- 初回の公開とポートの変更。どちらも複製したツリーで検証し、ポリシーのラベル
  (`httpd_config_t`) で公開して reload し、待ち受けポートと配信内容で確認
- 変更のない 2 回目の apply と audit
- `conf.d` に置いた Sinter 管理外の誤ったファイル: `validation_failed` になり、
  実際のファイルは変わらない
- 使用中のポート: `[emerg]` の行から `reload_not_effective` になる。置き換えた
  ファイルを復旧し (`restored`。前のバイト列、所有者、モード、ラベルを確認)、
  もう 1 回の reload を probe で確認し、前の設定のまま配信が続く。実行は失敗の
  まま。plan は変更を再び表示し、audit は drift を報告する。ポートが使用中の
  ままの 2 回目の apply も失敗し、再び復旧した
- 同じ reload を通知する 2 つの site のうち 1 つが使用中のポート: 両方を一緒に
  復旧し (置き換えたファイルを戻し、新しいファイルを削除)、reload は 1 回だけ
  追加
- reload の後に他者が編集したファイル: `restore_impossible`。編集は残し、実行は
  失敗。公開の後の Sinter 自身の確認より前に編集された場合は、`publish_failed`
  と `restore_impossible`
- 変更の前に nginx を停止: ファイルは復旧し、結果は `restore_unknown`
  (終了コード 6。下の注意を参照)
- 稼働中の worker より新しい公開済みファイル (中断した実行の後と同じ状態):
  plan は reload pending、audit は drift、その後の再検証 apply は reload して
  確認され、audit は一致
- plan と audit で、ファイル、worker、reload の回数が変わらないこと
- ポートを空けた後、変更を適用して確認
- ハードリンクが 2 つある管理対象ファイルの拒否
- 実行中に SELinux の拒否がないこと

nginx が停止しているとき、`nginx -t` (validator) は空の `/run/nginx.pid` を
作ります。Sinter はそこからプロセス ID を読めないので、サービスの状態を
「停止」ではなく不明 (`reload_unknown`、`restore_unknown`) と報告します。
nginx を手作業で起動してから、もう一度 apply してください。

未確認:

- それ以外のすべての OS、バージョン、アーキテクチャ (`os_unsupported` で拒否)。
- x86_64 と Ubuntu。
- `nginx.install` によるパッケージのインストール。テストホストでは、ホストの
  dnf キャッシュに 1 つのリポジトリのディレクトリが 2 つあったため、Sinter の
  dnf メタデータ確認がパッケージの手順を拒否しました。パッケージは
  ディストリビューションのリポジトリから手作業でインストールし、サービスの手順
  だけを測定しました。
