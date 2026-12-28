---
title: はじめてのプラグイン
description: 出発点のプラグインを写し、自分の id を付け、サーバーなしで確かめ、署名し、導入し、実行し、新しい属性を加えた次の版を出し、アンインストールするまで。Sinter プロジェクトの外の作者向けで、Sinter の変更は不要です。
---

出発点のプラグインの写しから、署名済みのパッケージ、次の版、アンインストールまでを
説明します。必要なものは、Linux か macOS と、Sinter のバイナリ（v1.19.0 以降）、
`ssh-keygen`、`tar`、そして手順 6 で使う使い捨ての Linux です。Sinter を変更したり、
ソースを読んだり、プロジェクトに申請したりする必要はありません。

:::caution[外部 HTTPS API のプラグインは別のものです]
このページのプラグインが動かすのは、対象ホストに既にあるプログラムです。Web の API
（AWS、Cloudflare など）の呼び出しを記述するプラグインは
[形式 2](/ja/guides/api-plugins/) です。Sinter は形式 2 を検査し、署名を確かめ、導入
できます。読み取りに使えるのは機能 `api` を付けてビルドした Sinter だけで、実際の
サービスへ書き込める Sinter はありません。
:::

## 1. 出発点のプラグインを写す

[Sinter リポジトリ](https://github.com/hagix9/sinter)の `examples/plugin-starter/`
にあります。リポジトリの写しの中で実行します。

```sh
cp -R examples/plugin-starter ~/my-plugin
cd ~/my-plugin
```

| ファイル | 内容 |
|---|---|
| `hello_marker/catalogs/…catalog.toml` | **何を実行してよいか**：見る操作（`stat`）と変える操作（`touch`）が 1 つずつ |
| `hello_marker/plugins/…plugin.toml` | **レシピに何を書けるか**：属性 `state: present` を持つ型 |
| `hello_marker/sinter-plugin.toml` | manifest：id、版、発行者、使う操作 |
| `recipe.yml` | このプラグインを使うレシピ |
| `rename.sh` | id、版、発行者を、必要な場所すべてで一度に変える |
| `package.sh` | パッケージを作る。鍵を渡すと署名もする |
| `check.sh` | 一時ディレクトリで、検査、パッケージ化、導入、レシピの検証、削除を行う |

このプラグインは、空のファイル `/var/tmp/sinter-hello-marker` を 1 つ存在させます。
まず動くことを確かめ、それから自分のものにします。id に使えるのは `a-z`、`0-9`、`_`
です。

```sh
./check.sh "$(command -v sinter)"
./rename.sh hello_marker my_marker 0.1.0 --publisher my-name
./check.sh "$(command -v sinter)"
```

最後に次の 2 行が出ます。

```text
OK: my_marker@0.1.0 passed every check that needs no target host
Not checked: plan, apply and audit (use a disposable Linux host).
```

Sinter 自身のプラグインの id（`firewalld`、`nginx`、`apache`）は拒否されます。v1.22.0 からは、
予約された id の `aws` と `cloudflare` も拒否されます。

## 2. サーバーなしで確かめる

`check.sh` が済ませた内容です。1 つずつ実行すると次のようになります。

```sh
./package.sh my_marker .
sinter plugin describe ./my_marker-0.1.0.tar.gz
```

`describe` は何も変更しません。プラグインが実行できるプログラムと、型と属性をすべて
示し、`Core rules: ok` か、破っている規則を示します。`catalog` の digest も出るので、下の
`CATALOG_SHA256` に入れます。次に、専用の開発用ストアへ導入してレシピを検証します。

```sh
sinter plugin install ./my_marker-0.1.0.tar.gz --unsigned --yes \
  --catalog-sha256 CATALOG_SHA256 --plugin-root ~/dev-plugins
sinter validate recipe.yml --plugin-root ~/dev-plugins --dev-plugins
sinter plugin remove my_marker@0.1.0 --dev --forget --yes --plugin-root ~/dev-plugins
```

導入しても、どのホストでも何も実行されません。開発用ストアは、自分の機械で未署名の
パッケージを試すためのもので、サンドボックスではありません。`--forget` を付けると、
内容を変えた後に同じ版をもう一度導入できます。公開した版には使わないでください。

## 3. 書き換える

- **操作**は catalog に書きます。`/usr/bin/` か `/usr/sbin/` 直下のプログラムの絶対
  パス、固定の引数、終了コードの意味です。ファイルのパスを変えるなら、ここです。
- **型と属性**は plugin のファイルに書きます（`fields`）。`facet` は、望む状態と、見る
  操作、変える操作を結び付けます。
- **manifest** には `summary`、`license` と、すべての操作を並べる `[permissions]` が
  あります。パッケージの `sha256` は `package.sh` が入れます。
- manifest の **`[compat]`** には、対象とする Sinter の版を書きます（例：
  `sinter = ">=1.19.0, <2.0.0"`）。試験した版を書いてください。`describe` は、この範囲と、
  この Sinter（`sinter --version`）が範囲内かどうかを示します。範囲外なら、`describe` は
  終了コード 2 で終わり、`install` と `update` はパッケージを拒否します。

書き換えるたびに `check.sh` を実行してください。手順 7 では属性を 1 つ加え、書く行を
すべて示します。レシピの値をプログラムへ渡すには、型の付いた *slot* を使います。
[catalog の説明](/ja/guides/third-party-plugins/#a2-catalog)と、全項目の
[プラグインファイルの形式](/ja/reference/plugin-format/) を見てください。シェル、
インタプリタ、`curl`、`ssh`、`rm` などは拒否されます。引数で秘密を渡さないでください。

## 4. 署名する

発行者の鍵を 1 度だけ作り、秘密鍵はどのリポジトリにも入れないでください。`package.sh`
は既にあるアーカイブを上書きしないので、未署名のものを先に消します。

```sh
mkdir -m 700 ~/keys
ssh-keygen -t ed25519 -C my-name -f ~/keys/sinter-plugin-signing
rm my_marker-0.1.0.tar.gz
./package.sh my_marker . --key ~/keys/sinter-plugin-signing
ssh-keygen -l -E sha256 -f ~/keys/sinter-plugin-signing.pub
```

`.tar.gz`、公開鍵、その `SHA256:…` の指紋を、自分のサイトやリポジトリなどで公開します。

## 5. 導入し、内容を見て、許可する

利用者が行う操作です。自分でも試してください。発行者の名前は、manifest の `publisher`
と同じでなければなりません。

```sh
sinter plugin publisher add my-name ~/keys/sinter-plugin-signing.pub \
  --yes --fingerprint SHA256:FINGERPRINT
sinter plugin install ./my_marker-0.1.0.tar.gz --yes --catalog-sha256 CATALOG_SHA256
sinter validate recipe.yml
sinter plugin permit my_marker@0.1.0 --allow-mutate create_marker --yes
sinter plugin list
sinter plugin verify my_marker@0.1.0
```

- `--yes` を付けないと、行う内容を示して端末で確認を求めます。
- `permit` するまで `plan` と `apply` はこのプラグインを拒否します。`audit` は使えます。
- `list` は、導入済みのもの、署名した人、許可した変える操作を示します。`verify` は、
  保存したファイルと署名をもう一度検査します。

## 6. 実行する

`plan`、`apply`、`audit` は操作を実行するので、**使い捨ての Linux**（試験用の VM や
コンテナ）で試してください。そこに Sinter を入れ、手順 5 のとおりプラグインを導入
します。macOS は対象にできません。

```sh
sinter plan recipe.yml      # 変更あり
sinter apply recipe.yml     # ファイルを作る
sinter apply recipe.yml     # 変更なし
sinter audit recipe.yml     # 適合
```

2 回目の `apply` は「変更なし」になるはずです。ならない場合は、見る操作が、変える
操作の結果を正しく見分けていません。

対象で root が必要な操作なら、これらのコマンドに `--sudo` を付けます。`sudo sinter` は
使わないでください。root のプラグインを探し、root が所有するファイルしか受け付けません。

## 7. 新しい属性を加えた次の版

公開した版は変えないでください。同じ版で内容が違うものを、Sinter は拒否します。まず
番号を上げます。

```sh
./rename.sh my_marker my_marker 0.2.0
```

例として、属性 `content` を加えます。ファイルが空なら `empty`、中身があれば `filled`
です。catalog の末尾に操作を加えます。`test -s` は中身があるかどうかを答え、
`truncate` は大きさを決めます。

```toml title="my_marker/catalogs/my_marker-0.2.0.catalog.toml の末尾に加える"
[[op]]
id = "marker_filled"
class = "observe"
program = "/usr/bin/test"
argv = ["-s", "/var/tmp/sinter-hello-marker"]
timeout_secs = 10
exit = { "0" = "filled", "1" = "empty" }

[[op]]
id = "fill_marker"
class = "mutate"
program = "/usr/bin/truncate"
argv = ["--no-create", "--size=1024", "--", "/var/tmp/sinter-hello-marker"]
timeout_secs = 10
exit = { "0" = "ok" }

[[op]]
id = "empty_marker"
class = "mutate"
program = "/usr/bin/truncate"
argv = ["--no-create", "--size=0", "--", "/var/tmp/sinter-hello-marker"]
timeout_secs = 10
exit = { "0" = "ok" }
```

属性を宣言し、その値を操作に結び付けます。plugin のファイルの全体です。

```toml title="my_marker/plugins/my_marker-0.2.0.plugin.toml を置き換える"
format = 1
id = "my_marker"
version = "0.2.0"
catalog = { id = "my_marker", version = "0.2.0" }

[[type]]
name = "my_marker.marker"

[type.fields]
state = { kind = "enum", values = ["present"] }
content = { kind = "enum", values = ["empty", "filled"] }

[[type.facet]]
name = "file"
observe = "marker_present"
want = "field:state"
ensure = { present = "create_marker" }

[[type.facet]]
name = "content"
observe = "marker_filled"
want = "field:content"
ensure = { empty = "empty_marker", filled = "fill_marker" }
```

新しい操作を manifest に並べ、レシピに属性を書きます。属性はすべて必須なので、利用者の
レシピにも追加が必要なことを知らせてください。

```toml title="my_marker/sinter-plugin.toml の [permissions] を置き換える"
[permissions]
observe = ["marker_present", "marker_filled"]
mutate = ["create_marker", "fill_marker", "empty_marker"]
```

```yaml title="recipe.yml を置き換える"
version: 1
plugins:
  - { id: my_marker, version: 0.2.0 }
resources:
  - id: marker
    type: my_marker.marker
    with: { state: present, content: filled }
```

検査し、署名し、内容を見ます。`describe` が示す新しい catalog の digest を、下の
`NEW_CATALOG_SHA256` に入れます。

```sh
./check.sh "$(command -v sinter)"
./package.sh my_marker . --key ~/keys/sinter-plugin-signing
sinter plugin describe ./my_marker-0.2.0.tar.gz
```

利用者は次のように更新します。新しい版は古い版の隣に入り、どちらを使うかはレシピが
選びます。

```sh
sinter plugin update ./my_marker-0.2.0.tar.gz --yes \
  --catalog-sha256 NEW_CATALOG_SHA256 --keep-mutate --allow-mutate fill_marker,empty_marker
sinter validate recipe.yml
sinter plugin remove my_marker@0.1.0 --yes
```

`--keep-mutate` は、変わっていない操作の許可を引き継ぎます。新しい操作は、名前を挙げた
ものだけが許可されます。0.2.0 で手順 6 をもう一度行ってください。1 回目の `apply` が
ファイルに中身を入れ、2 回目は何も変えません。

## 8. アンインストールする

```sh
sinter plugin remove my_marker@0.2.0 --yes
sinter plugin publisher revoke my-name --yes
```

`remove` はこの機械からプラグインを消すだけです。ホストは変わらず、目印のファイルも
残ります。`revoke` は鍵を信頼しないようにします。同じ発行者のほかのプラグインを使い
続けるなら、実行しないでください。**取り消しはできません。** 失効した鍵は、同じプラグイン
ルートに二度と登録できません。この機械で自分の鍵を使い続けるなら、実行しないでください。

## 拒否されたとき

拒否の終了コードは 2 で、何も変更されません。

| メッセージ | 対処 |
|---|---|
| `an ancestor of the plugin root is writable by group or others` | ほかの利用者がプラグインを差し替えられます。外付けや共有のボリュームでよく起きます。プロジェクトはそこに置いたままで構いません。プラグインルート（既定はホームディレクトリの中）、`check.sh` なら `TMPDIR` を、自分か root だけが変更できるディレクトリの下に置きます |
| `was installed before with other bytes` | 版を上げます。公開していない版に限り、`remove … --forget` を使えます |
| `[permissions] does not match the catalog` | catalog の操作をすべて、`observe` と `mutate` に分けて並べます |
| `no publisher key is registered` | 先に `sinter plugin publisher add` を実行します |
| `could need mutate operations that are not allowed` | メッセージにある操作を `sinter plugin permit ID@VERSION --allow-mutate …` で許可します |
| `is not trusted (no entry in the trust file)` か `trust.toml: not installed` | その版のプラグインが、このプラグインルートに導入されていません（`sinter plugin list` で確かめます）。開発用ストアにあるなら `--dev-plugins` を付けます |
| `is for Sinter …; this is …` | プラグインの `[compat]` の範囲に、この Sinter が入っていません。範囲内の Sinter か、お使いの版に対応した版のプラグインを使います |
| `package.sh: … exists` | 古いアーカイブを消すか、版を上げます |

## 次に読むもの

- [第三者プラグインを書く](/ja/guides/third-party-plugins/)：すべての規則、配布、鍵の
  失効、プラグインにできないこと。
- [Resource Plugins](/ja/reference/resource-plugins/#第三者開発用プラグイン)：
  すべてのコマンドとオプション。
- [外部 HTTPS API のプラグイン](/ja/guides/api-plugins/)：形式 2。検査だけができます。
