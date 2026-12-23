# 第三者 Resource Plugin：作者と運用者のためのガイド

> **利用者向けの版はドキュメントサイトに移りました（v1.22.0）。** 保守している
> ガイドは `docs-site/src/content/docs/ja/guides/third-party-plugins.md`（サイトの
> 「第三者プラグインを書く」）、ファイルのリファレンスは
> `docs-site/src/content/docs/ja/reference/plugin-format.md` です。このファイルは
> v1.19.0 の設計時の記録として残します（v1.19.0 でリリース済み）。
>
> ADR 0011 は決定済みの
> 部分について Accepted です（Owner 決定 R5、2026-12-16）。コマンドの正式な一覧は
> docs-site の Resource Plugins リファレンス「第三者・開発用プラグイン」節で、この
> ガイドは使い方を説明します。第 A 部は plugin の作者向け、第 B 部は plugin を導入して
> 使う人向けです。英語版：`third-party-plugin-guide.en.md`。設計：
> `third-party-plugins.md`。手元で一通り試せる例（サンプル plugin、作成・署名
> スクリプト、受入スクリプト）：`examples/third-party-plugin/`。
>
> 以下のすべてに次の 2 点が当てはまります。
>
> - 署名が正しいことは、誰がこのファイルを公開したかを示すだけです。ファイルが安全で
>   あることも、observe 操作がホストを変えないことも示しません。
> - 開発用ストア（--unsigned、--dev-plugins）は OS のサンドボックスではありません。
>   Sinter が分けているのは、どの信頼記録を読むかだけです。開発用 plugin の操作も、
>   他の plugin と同じく対象ホストで SSH 経由で実際のプログラムを実行し（--sudo なら
>   root で）、ホストを変更できます。署名がないので、誰が書いたかを保証する人も
>   いません。使い捨ての対象（試験用 VM やコンテナ）と専用の plugin root で使って
>   ください。

## 前提

Sinter の変更、Sinter の新しいリリース、Sinter プロジェクトの承認、公式の登録簿の
どれもなしに、Resource Plugin を書き、配布し、導入できます。中央のサーバー・ストア・
アカウントはありません。誰を信頼するかは、利用者が自分の機械で決めます。

plugin は**データだけ**です（コード、スクリプト、実行ファイル、インストール時の
フックはありません）。Sinter は固定の Core 規則で検査し、Sinter が実装する 2 つの
経路（observe＝状態を読む、mutate＝変える）でだけ実行します。plugin を導入しても
どのホストでも何も実行されません。導入・更新・一覧・検証の間に Sinter が起動する
プログラムは、署名検査の `ssh-keygen` だけです。

# 第 A 部：plugin を書く

## A1. パッケージの構成

```text
example_marker-0.1.0/
  sinter-plugin.toml                          manifest（署名対象）
  sinter-plugin.toml.sig                      SSH 署名（namespace sinter-plugin@v1）
  catalogs/example_marker-0.1.0.catalog.toml  操作（program、argv、終了コード）
  plugins/example_marker-0.1.0.plugin.toml    資源型
  README.md、LICENSE                          任意。表示に読むだけで保存しない
```

パッケージはこのディレクトリか、その `.tar`／`.tar.gz`／`.tgz` です。アーカイブの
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
も同じオプションを受け付けます。）サンプルでは
`examples/third-party-plugin/build-package.sh` が digest と署名も含めて行います。

## A2. catalog の規則

`[[op]]` はそれぞれ Core 規則（DESIGN §38.6）で検査します。

- `class` は `observe` か `mutate`。第三者 catalog に `validator` はありません。
- `program` は `/usr/bin/` か `/usr/sbin/` 直下の絶対パス。シェル、インタプリタ、
  `env`、`sudo`、転送ツール、`cp`、`mv`、`rm`、`chmod`、`tee`、`dd` などは拒否します。
- `argv` は 16 トークンまで。リテラルは空白を含まない印字可能な ASCII 1〜128 文字。
  値の slot は、リテラル `--` の後の単独トークン `{name}` か `--option={name}` です。
  slot が長いリテラルの一部になることはないので、値がパスになることはありません。
- slot には型があります（`ident`、`port_spec`、`ifname`、`cidr`、`ifaddr`）。`ident`
  の値は英数字で始まるので、オプションにはなりません。`sensitive` 属性もパス型も
  ありません。
- `exit` は終了コードから状態への閉じた対応表で、それ以外の終了はエラーです。
  mutate 操作は `ok` にだけ対応させます。
- observe 操作は出力行を状態に対応させられます（`stdout_map`）。observe の argv に
  変更らしい語（`--add`、`set`、`on` など）があれば lint で拒否しますが、lint は
  補助にすぎません。**Sinter は observe 操作が読み取り専用であることを証明できません。**
  利用者が catalog を承認するときにそれを表明します。
- `timeout_secs` は 1〜120。
- mutate 操作で `firewall-cmd`、`nmcli`、`ip`、`busctl` を実行する catalog は管理
  接続を変え得ます。審査済みの接続リスク分類（first-party のみ）がないと、plan と
  apply はその資源を拒否します。

## A3. plugin の規則

- format 1 のみ。第三者 plugin は自分の catalog（同じ id と版）だけを使い、
  first-party の catalog は参照できません。
- id は `[a-z][a-z0-9_]*`（32 バイトまで）、版は `MAJOR.MINOR.PATCH`、型名は
  `<plugin id>.<name>`。
- 利用者の Sinter の first-party plugin（または利用者の `trust.toml`）がすでに使う
  id は拒否します（id 衝突）。
- `fields`（`ident`、`port_spec`、`port_single`、`enum`）、`precheck`（observe 操作と
  期待する状態）、`facet`（observe、`want`、`ensure`＝状態→mutate 操作）、`deny`
  （拒否する組み合わせ）。

## A4. manifest

`sinter-plugin.toml` には、`[package]`（`id`、`version`、`publisher`、`summary` の en
と任意の ja、`license`、任意の `homepage`）、`[compat]`（`">=1.19.0, <2.0.0"` の
ような `sinter` の範囲、`plugin_format = 1`、任意の `os` 一覧）、catalog と plugin
それぞれの SHA-256 を書いた `[[file]]`、`[permissions]`（observe と mutate の操作 id。
catalog と一致すること）を書きます。任意の `[rotation] next_key` で次の公開鍵を
告知できますが、Sinter は表示するだけで登録はしません。どの表も未知のキーを拒否
します。サンプルの `sinter-plugin.toml.in` を参照してください。

## A5. 署名

自分の鍵を使います（アカウントは不要）。Ed25519 と ECDSA は受け付け、RSA は拒否
します。

```sh
ssh-keygen -t ed25519 -f ~/keys/sinter-plugin-signing -C example-dev
ssh-keygen -Y sign -f ~/keys/sinter-plugin-signing -n sinter-plugin@v1 sinter-plugin.toml
# sinter-plugin.toml.sig ができる。その後でアーカイブを作る
ssh-keygen -l -E sha256 -f ~/keys/sinter-plugin-signing.pub   # 利用者が照合する指紋
```

署名は manifest を対象とし、manifest は各ファイルの digest を持つので、署名後に
どのファイルを変えてもパッケージは拒否されます。公開鍵と `SHA256:` 指紋は、
パッケージとは別の経路（自分の Web サイト、リポジトリの README など）で照合できる
場所に公開してください。秘密鍵をパッケージやリポジトリに入れてはいけません。

## A6. 試験

```sh
sinter plugin describe ./example_marker-0.1.0.tar.gz       # 利用者に見える内容、Core 規則
sinter plugin install ./example_marker-0.1.0.tar.gz --unsigned --plugin-root ~/dev-root
sinter audit  recipe.yaml --plugin-root ~/dev-root --dev-plugins --host test-vm
sinter apply  recipe.yaml --plugin-root ~/dev-root --dev-plugins --host test-vm
```

開発用ストアは専用の plugin root と使い捨ての対象で使います。終了コード、出力行、
冪等性（2 回目の apply が何も変えないこと）を、OS とプログラムの版ごとに**実機で
測定**してください。Sinter プロジェクトは第三者 plugin を測定しません。測定結果は
自分で公開してください。`examples/third-party-plugin/e2e-local-acceptance.sh` で
1 台のホスト上の一連の流れを確認できます。

## A7. 配布と更新

ファイルはどこで配布してもかまいません（リリースページ、Web サーバー、ファイル
共有）。Sinter はダウンロードしません。`github:` 参照と URL は拒否し、利用者は
手元のファイルから導入します。

新しい版は新しいパッケージ（新しい版番号）です。同じ版で中身の違うものは、remove
の後でも拒否します（利用者が `--forget` 付きで remove した場合を除く）。新しい版は
旧版と並べて導入し、利用者は catalog を改めて承認します。mutate の許可は、定義が
変わっていない操作について、利用者が求めたとき（`--keep-mutate`）だけ引き継ぎ、
署名鍵が変わった場合は引き継ぎません。

# 第 B 部：plugin を導入して使う

## B1. 発行者の鍵を登録する

公開鍵とその指紋は、パッケージとは別の、信頼できる経路で発行者から入手します。

```sh
sinter plugin publisher add example-dev ./example-dev.pub                  # 指紋を表示して確認
sinter plugin publisher add example-dev ./example-dev.pub --yes --fingerprint SHA256:...
sinter plugin publisher list
```

`--yes` には `--fingerprint` が必要で、鍵の指紋と一致しなければなりません。

## B2. 確認して導入する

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

## B3. 使う

レシピで plugin を明示的に有効にします。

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
`serve`、runner、MCP、ChatGPT tunnel では第三者・開発用 plugin は使えません。

## B4. 更新・削除・失効

```sh
sinter plugin update ./example_marker-0.2.0.tar.gz            # 変更点を表示して再承認
sinter plugin update ./example_marker-0.2.0.tar.gz --keep-mutate
sinter plugin remove example_marker@0.1.0                     # tombstone を残す
sinter plugin publisher revoke example-dev                    # その鍵の全パッケージ
sinter plugin publisher rotate example-dev ./next.pub --retire-old
```

- `update` は変更点（操作と型の `+`／`-`／`~`、`DOWNGRADE`）を表示します。低い版
  には `--allow-downgrade` が要ります。
- `revoke` は次の実行から効きます。すでに plugin を読み込んだ validate／plan／
  apply／audit は、そのまま最後まで動きます（Sinter は実行中のコマンドを止めません）。
  必要ならその実行を自分で止めてください。
- `rotate --retire-old`：旧鍵で署名したパッケージは引き続き読み込めますが、旧鍵で
  新しく導入することはできません。

## B5. 確認

`sinter plugin list` と `sinter plugin verify` は、ストアの plugin ごとに状態を表示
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

## B6. 開発用ストア

`install --unsigned` は、署名のないパッケージを、`trust.toml` も `third-party.toml`
もない plugin root の `dev/` に入れます。開発用ストアのある root には、署名付き
パッケージも first-party も導入できません。開発用 plugin は validate／plan／apply／
audit／explain に `--dev-plugins` を付けたときだけ読み込まれ、実行のたびに警告が
出て、結果には `unsigned-dev` と記されます。署名ストアへ昇格する手段はありません。
OS のサンドボックスではありません（冒頭の 2 点を参照）。

## B7. ファイルと制限

- `third-party.toml`（モード 0600）が唯一の信頼の記録です（発行者の鍵、パッケージ、
  catalog の承認、mutate の許可）。各コマンドは root の `.lock` を取って 1 回だけ
  書きます（直前の内容は `third-party.toml.prev`）。手で編集しないでください。
  記録が食い違うと、該当する plugin は拒否されます（fail closed）。
- パッケージのデータは `third-party/`（catalog、plugin、署名付き manifest）、開発用
  は `dev/` にあります。
- できないこと：導入時に OS を変えること、スクリプト、ネイティブコード（dylib、WASM、
  外部プロセスの plugin はありません）、observe と称してホストを変える操作、argv や
  パッケージに秘密を入れること。
- 権限（v1.19.0）：plugin root、その中のディレクトリとファイル、およびその祖先は、
  あなたが所有し、group や others が書き込めないものでなければなりません。macOS では
  ACL も確認します。誰か（あなた自身を含む）に書き込み、追記、項目の追加や削除、属性・
  権限・所有者の変更を許す ACL の項目があるものは、「an ACL entry allows changing it」
  として拒否します。ACL を読めないもの（ACL に対応しないファイルシステムなど）も拒否
  します。deny の項目（macOS はホームフォルダに `everyone deny delete` を付けます）と
  読み取りだけの項目は受け入れます。Sinter は ACL を変更しません。項目はご自身で削除
  してください（例：`chmod -a "<項目>" <path>`。一覧は `ls -le`）。そのため、以前の
  版で使えていた root が、更新後に拒否されることがあります。first-party の plugin、
  third-party の plugin、Skills registry のすべてが対象です。Linux では、書き込みを
  許す POSIX ACL の項目は mode の group ビットに現れ、これは既に検査しています。
  NFSv4 ACL、管理された（MDM）Mac、Windows は確認していません。
