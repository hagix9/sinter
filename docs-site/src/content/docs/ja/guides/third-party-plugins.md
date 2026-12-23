---
title: 第三者プラグインを書く
description: 第三者 Resource Plugin を書き、署名し、試験し、配布・更新する方法と、利用者が発行者の鍵を登録し、確認して導入し、許可し、使い、更新・失効・確認する方法。Sinter の変更、Sinter のリリース、登録簿は不要です。
---

*v1.19.0 から利用できます。*

Sinter の変更、Sinter の新しいリリース、Sinter プロジェクトの承認、公式の登録簿の
どれもなしに、Resource Plugin を書き、配布し、導入できます。中央のサーバー・ストア・
アカウントはありません。誰を信頼するかは、利用者が自分の機械で決めます。

初めての方は [はじめてのプラグイン](/ja/guides/plugin-quickstart/) から始めてください。
写して書き換える出発点があり、サーバーなしで確かめられます。外部の HTTPS API を
記述するプラグイン（[形式 2](/ja/guides/api-plugins/)）は、検査と署名はできますが、まだ
実行できません。このページは形式 1 の説明です。

第 A 部はプラグインの作者向け、第 B 部はプラグインを導入して使う人向けです。
プラグインのファイルの全項目は [プラグインファイルの形式](/ja/reference/plugin-format/)、
すべてのコマンドとオプションは
[Resource Plugins](/ja/reference/resource-plugins/#第三者開発用プラグイン) にあります。
プロジェクトの受入試験用の例（サンプルプラグイン、作成・署名スクリプト、受入スクリプト）は、
Sinter リポジトリの `examples/third-party-plugin/` ディレクトリにあります。

以下のすべてに次の 2 点が当てはまります。

- 署名が正しいことは、誰がこのファイルを公開したかを示すだけです。ファイルが安全で
  あることも、observe 操作がホストを変えないことも示しません。
- 開発用ストア（`--unsigned`、`--dev-plugins`）は OS のサンドボックスではありません。
  Sinter が分けているのは、どの信頼記録を読むかだけです。開発用プラグインの操作も、
  他のプラグインと同じく対象ホストで SSH 経由で実際のプログラムを実行し（`--sudo`
  なら root で）、ホストを変更できます。署名がないので、誰が書いたかを保証する人も
  いません。使い捨ての対象（試験用 VM やコンテナ）と専用のプラグインルートで使って
  ください。

プラグインは**データだけ**です（コード、スクリプト、実行ファイル、インストール時の
フックはありません）。Sinter は固定の Core 規則で検査し、Sinter が実装する 2 つの
経路（observe＝状態を読む、mutate＝変える）でだけ実行します。プラグインを導入しても
どのホストでも何も実行されません。導入・更新・一覧・検証の間に Sinter が起動する
プログラムは、署名検査の `ssh-keygen` だけです。

## 第 A 部：プラグインを書く

### A1. パッケージの構成

```text
example_marker-0.1.0/
  sinter-plugin.toml                          manifest（署名対象）
  sinter-plugin.toml.sig                      SSH 署名（namespace sinter-plugin@v1）
  catalogs/example_marker-0.1.0.catalog.toml  操作（program、argv、終了コード）
  plugins/example_marker-0.1.0.plugin.toml    資源型
  README.md、LICENSE                          任意。表示に読むだけで保存しない
```

パッケージはこのディレクトリか、その `.tar`、`.tar.gz`、`.tgz` です。アーカイブの
中身は、最上位のディレクトリ `<id>-<version>/` 1 段の下か、最上位（`./`）に置きます。
次のものは、何かを書く前に拒否します。

- 絶対パス、`..`、バックスラッシュ、100 バイトを超える名前、同名のメンバー 2 つ、
  上の一覧にないメンバー
- シンボリックリンク・ハードリンク、デバイス、FIFO、PAX と GNU の長い名前の
  ヘッダー、macOS の AppleDouble（`._*`）
- ファイル 9 個以上かディレクトリ 5 個以上、入力 1 MiB 超、展開後 512 KiB 超、
  64 KiB を超える TOML、16 KiB を超える署名

アーカイブは素の ustar 形式で作ります。

```sh
COPYFILE_DISABLE=1 tar --format ustar -czf example_marker-0.1.0.tar.gz example_marker-0.1.0
```

（`COPYFILE_DISABLE=1` は macOS が AppleDouble を加えないようにするものです。GNU tar
も同じオプションを受け付けます。）サンプルの `build-package.sh` が、digest と署名も
含めてこれを行います。

### A2. catalog

catalog は操作の一覧です。どのプログラムをどの引数で実行し、終了コードと出力が何を
意味するかを書きます。小さな例：

```toml
format = 1
id = "example_marker"
version = "0.1.0"

[[op]]
id = "marker_present"
class = "observe"
program = "/usr/bin/stat"
argv = ["--", "/var/tmp/sinter-example-marker/ready"]
timeout_secs = 10
exit = { "0" = "present", "1" = "absent" }

[[op]]
id = "create_marker"
class = "mutate"
program = "/usr/bin/touch"
argv = ["--", "/var/tmp/sinter-example-marker/ready"]
timeout_secs = 10
exit = { "0" = "ok" }
```

主な規則（全規則は [形式リファレンス](/ja/reference/plugin-format/#catalog-ファイル)）：

- `class` は `observe` か `mutate`。第三者 catalog に `validator` 操作はありません。
- `program` は `/usr/bin/` か `/usr/sbin/` 直下の絶対パス。シェル、インタプリタ、
  `env`、`sudo`、ネットワーク・転送の道具（`curl`、`wget`、`ssh`、`rsync` など）、
  `cp`、`mv`、`rm`、`chmod`、`tee`、`dd` などは拒否します。
- `argv` は 16 トークンまで。値の slot は、リテラル `--` の後の単独トークン `{name}`
  か `--option={name}` です。slot が長いリテラルの一部になることはありません。
- slot には型があります（`ident`、`port_spec`、`ifname`、`cidr`、`ifaddr`）。
  `sensitive` 属性もパス型もありません。argv で秘密を渡さないでください。
- `exit` は終了コードから状態への閉じた対応表で、それ以外の終了はエラーです。
  mutate 操作は `ok` にだけ対応させます。
- observe 操作は、末尾を整えた出力全体を状態に対応させられます（`stdout_map`）。
  たとえば `yes` か `no` を出すプログラムには `stdout_map = { "yes" = "on", "no" = "off" }`。
- observe の argv に変更らしい語（`--add`、`set`、`on` など）があれば lint で拒否
  しますが、lint は補助にすぎません。**Sinter は observe 操作が読み取り専用であること
  を証明できません。** 利用者が catalog を承認するときにそれを表明します。
- `timeout_secs` は 1〜120。
- mutate 操作で `firewall-cmd`、`nmcli`、`ip`、`busctl` を実行する catalog は管理
  接続を変え得ます。審査済みの接続リスク分類（first-party のみ）がないと、`plan` と
  `apply` はその資源を拒否します。

### A3. plugin

plugin は catalog の操作から資源型を定義します。

```toml
format = 1
id = "example_marker"
version = "0.1.0"
catalog = { id = "example_marker", version = "0.1.0" }

[[type]]
name = "example_marker.marker"
fields = { state = { kind = "enum", values = ["present"] } }

[[type.facet]]
name = "file"
observe = "marker_present"
want = "field:state"
ensure = { present = "create_marker" }
```

- このページの型は format 1 です。第三者プラグインは自分の catalog（同じ id と版）だけを使い、
  first-party の catalog は参照できません。
- id は `[a-z][a-z0-9_]*`（32 バイトまで）、版は `MAJOR.MINOR.PATCH`、型名は
  `<plugin id>.<name>`。
- 利用者の Sinter の first-party プラグイン（または利用者の `trust.toml`）がすでに
  使う id は拒否します（id 衝突）。
- `fields` は資源が与える値を宣言します（`ident`、`enum`、`port_spec`、`port_single`、
  `ifname`、`cidr`、`ifaddr`）。フィールドは同じ名前の操作の slot を埋めます。
- `precheck` は、ほかの何よりも先に実行する observe 操作と、それが報告すべき状態を
  書きます。
- 各 `facet` は 1 つの側面を観測し、求める状態（状態名か、`enum` フィールドの
  `field:<name>`）と、求める各状態にする mutate 操作（`ensure`）を書きます。
- `deny` は、型が拒否するフィールド値の組み合わせを書きます。

### A4. manifest

`sinter-plugin.toml` には、`[package]`（`id`、`version`、`publisher`、`summary` の en
と任意の ja、`license`、任意の `homepage`）、`[compat]`（`">=1.19.0, <2.0.0"` の
ような `sinter` の範囲、`plugin_format = 1`、任意の `os` 一覧）、catalog と plugin
それぞれの SHA-256 を書いた `[[file]]`、`[permissions]`（observe と mutate の操作 id。
catalog と一致すること）を書きます。任意の `[rotation] next_key` で次の公開鍵を
告知できますが、Sinter は表示するだけで登録はしません。どの表も未知のキーを拒否
します。サンプルの `sinter-plugin.toml.in` がひな形です。

### A5. 署名

自分の鍵を使います（アカウントは不要）。Ed25519 と ECDSA は受け付け、RSA は拒否
します。

```sh
ssh-keygen -t ed25519 -f <KEY_DIR>/sinter-plugin-signing -C example-dev
ssh-keygen -Y sign -f <KEY_DIR>/sinter-plugin-signing -n sinter-plugin@v1 sinter-plugin.toml
# sinter-plugin.toml.sig ができる。その後でアーカイブを作る
ssh-keygen -l -E sha256 -f <KEY_DIR>/sinter-plugin-signing.pub   # 利用者が照合する指紋
```

署名は manifest を対象とし、manifest は各ファイルの digest を持つので、署名後に
どのファイルを変えてもパッケージは拒否されます。公開鍵と `SHA256:` 指紋は、
パッケージとは別の経路（自分の Web サイト、リポジトリの README など）で照合できる
場所に公開してください。秘密鍵をパッケージやリポジトリに入れてはいけません。

### A6. 試験

```sh
sinter plugin describe ./example_marker-0.1.0.tar.gz        # 利用者に見える内容、Core 規則
sinter plugin install ./example_marker-0.1.0.tar.gz --unsigned --plugin-root <DEV_ROOT>
sinter audit recipe.yaml --plugin-root <DEV_ROOT> --dev-plugins --host <TEST_HOST>
sinter apply recipe.yaml --plugin-root <DEV_ROOT> --dev-plugins --host <TEST_HOST>
```

開発用ストアは専用のプラグインルートと使い捨ての対象で使います。終了コード、出力行、
冪等性（2 回目の apply が何も変えないこと）を、OS とプログラムの版ごとに**実機で
測定**してください。Sinter プロジェクトは第三者プラグインを測定しません。測定結果は
自分で公開してください。サンプルの `e2e-local-acceptance.sh` で、1 台のホスト上の
一連の流れを確認できます。

### A7. 配布と更新

ファイルはどこで配布してもかまいません（リリースページ、Web サーバー、ファイル
共有）。Sinter はダウンロードしません。`github:` 参照と URL は拒否し、利用者は
手元のファイルから導入します。

新しい版は新しいパッケージ（新しい版番号）です。同じ版で中身の違うものは、remove
の後でも拒否します（利用者が `--forget` 付きで remove した場合を除く）。新しい版は
旧版と並べて導入し、利用者は catalog を改めて承認します。mutate の許可は、定義が
変わっていない操作について、利用者が求めたとき（`--keep-mutate`）だけ引き継ぎ、
署名鍵が変わった場合は引き継ぎません。

### A8. プラグインにできないこと

- 導入時に何かを実行すること、スクリプトやネイティブコードを含めること（dylib、
  WASM、外部プロセスのプラグインはありません）。
- 自分で HTTP API を呼ぶこと（[形式 2](/ja/guides/api-plugins/) は呼び出しを記述しますが、
  まだ何も実行できません）。`curl`、`wget` などは拒否され、認証情報を安全に渡す
  手段もありません（argv は使えません）。対象ホストの許可されたプログラムが自分で
  サービスに接続することはできますが、Sinter に見えるのはその終了コードと出力だけで、
  アカウントや接続先を承認に結び付けることはできません。
- observe と称してホストを変えること（利用者は observe 操作を表明して承認します。
  その信頼を裏切らないでください）。
- argv やパッケージに秘密を入れること。

## 第 B 部：プラグインを導入して使う

### B1. 発行者の鍵を登録する

公開鍵とその指紋は、パッケージとは別の、信頼できる経路で発行者から入手します。

```sh
sinter plugin publisher add example-dev ./example-dev.pub                  # 指紋を表示して確認
sinter plugin publisher add example-dev ./example-dev.pub --yes --fingerprint SHA256:...
sinter plugin publisher list
```

`--yes` には `--fingerprint` が必要で、鍵の指紋と一致しなければなりません。鍵を
登録しても、catalog の承認も操作の許可もされません。

### B2. 確認して導入する

```sh
sinter plugin describe ./example_marker-0.1.0.tar.gz     # 操作、プログラム、digest
sinter plugin install  ./example_marker-0.1.0.tar.gz --dry-run
sinter plugin install  ./example_marker-0.1.0.tar.gz     # 確認してから承認
sinter plugin install  ./example_marker-0.1.0.tar.gz --yes --catalog-sha256 <計画に出た digest>
```

計画には、発行者と鍵、digest、compat の範囲、すべての操作とそのプログラム・引数
（first-party の catalog が実行しないプログラムには `NEW`）、読み取り専用と表明する
observe 操作、書くファイルが出ます。承認すると catalog が audit 用に承認され、
observe 操作だけが使えます。**install だけでは mutate 操作は許可されません**。許可
するには操作を名指しします（`--allow-mutate OP`、`--allow-mutate-for TYPE`）。
`--yes` だけで許可されることはありません。後から許可・取消するには：

```sh
sinter plugin permit example_marker@0.1.0 --allow-mutate create_marker
sinter plugin unpermit example_marker@0.1.0 --all
```

許可は、そのパッケージ、catalog digest、署名鍵、操作の定義に結び付きます。

### B3. 使う

レシピでプラグインを明示的に有効にします。

```yaml
version: 1
plugins:
  - { id: example_marker, version: 0.1.0 }
resources:
  - id: marker
    type: example_marker.marker
    with: { state: present }
```

`audit` は observe 操作だけを実行します。`plan` と `apply` は、許可していない
mutate 操作を必要とし得る資源を、対象に接続する前に拒否します。結果には出所が
`registry=third-party publisher=… key=SHA256:… store_generation=N` の形で出ます。
`serve`、runner、MCP、ChatGPT tunnel では第三者・開発用プラグインは使えません。

### B4. 更新・削除・失効

```sh
sinter plugin update ./example_marker-0.2.0.tar.gz            # 変更点を表示して再承認
sinter plugin update ./example_marker-0.2.0.tar.gz --keep-mutate
sinter plugin remove example_marker@0.1.0                     # tombstone を残す
sinter plugin publisher revoke example-dev                    # その鍵の全パッケージ
sinter plugin publisher rotate example-dev ./next.pub --retire-old
```

- `update` は変更点（操作と型の `+`、`-`、`~`、`DOWNGRADE`）を表示します。低い版
  には `--allow-downgrade` が要ります。
- `revoke` は次の実行から効きます。すでにプラグインを読み込んだ実行は、そのまま最後
  まで動きます（Sinter は実行中のコマンドを止めません）。必要ならその実行を自分で
  止めてください。
- `rotate --retire-old`：旧鍵で署名したパッケージは引き続き読み込めますが、旧鍵で
  新しく導入することはできません。

### B5. 確認

`sinter plugin list` と `sinter plugin verify` は、ストアのプラグインごとに状態を表示
します（`installed`、`retired-key`、`revoked-key`、`inconsistent-grant`、`refused`。
verify は保存した署名も検査し、`signature-invalid`）。`verify` はどのストアも参照
しないファイル（`orphan-file`、`orphan-temp`、`orphan-dir`）を報告しますが、削除は
しません。

中断したコマンドの後も、ストアは実行前か実行後のどちらかに完全に一致します。残る
ファイル：

- コミット後に中断した `remove`：同じ `sinter plugin remove ID@VERSION` をもう一度
  実行します。tombstone は保存したすべてのファイル（署名を含む）の digest を記録して
  おり、その内容のファイルだけを削除します。
- コミット後に中断した re-pin（同じ版を別の鍵で `update`）は、旧鍵の署名ファイルを
  残します。どの記録も参照しないため、どのコマンドも削除しません（後の `remove` の
  計画に「残す」と表示されます）。読み込みには影響せず、`verify` が報告します（版を
  削除するまでは `orphan-file`、削除後は `orphan-dir`）。ご自身で削除してください。
- 削除できなかった一時名（`.NAME.tmp-...`）は `orphan-temp` と報告します（データ
  ファイルの隣では、そのファイルの 2 つ目のハードリンクであることがあり、その場合は
  `verify` がそのファイルも報告します）。ご自身で削除してください。

### B6. 開発用ストア

`install --unsigned` は、署名のないパッケージを、`trust.toml` も `third-party.toml`
もないプラグインルートの `dev/` に入れます。開発用ストアのある root には、署名付き
パッケージも first-party も導入できません。開発用プラグインは `validate`、`plan`、
`apply`、`audit`、`vars explain` に `--dev-plugins` を付けたときだけ読み込まれ、実行の
たびに警告が出て、結果には `unsigned-dev` と記されます。署名ストアへ昇格する手段は
ありません。OS のサンドボックスではありません（冒頭の 2 点を参照）。

### B7. ファイルと権限

- `third-party.toml`（モード 0600）が唯一の信頼の記録です（発行者の鍵、パッケージ、
  catalog の承認、mutate の許可）。各コマンドは root の `.lock` を取って 1 回だけ
  書きます（直前の内容は `third-party.toml.prev`）。手で編集しないでください。
  記録が食い違うと、該当するプラグインは拒否されます（fail closed）。
- パッケージのデータは `third-party/`（catalog、plugin、署名付き manifest）、開発用
  は `dev/` にあります。
- プラグインルート、その中のディレクトリとファイル、およびその祖先は、あなたが所有し、
  group や others が書き込めないものでなければなりません。macOS では ACL も確認します。
  誰か（あなた自身を含む）に書き込み、追記、項目の追加や削除、属性・権限・所有者の
  変更を許す ACL の項目があるものは、「an ACL entry allows changing it」として拒否
  します。ACL を読めないものも拒否します。deny の項目（macOS はホームフォルダに
  `everyone deny delete` を付けます）と読み取りだけの項目は受け入れます。Sinter は
  ACL を変更しません。項目はご自身で削除してください（例：`chmod -a "<項目>" <path>`。
  一覧は `ls -le`）。Linux では、書き込みを許す POSIX ACL の項目は mode の group
  ビットに現れ、これは既に検査しています。NFSv4 ACL、管理された（MDM）Mac、Windows は
  確認していません。
