---
title: 外部 HTTPS API のプラグイン
description: Web の API を Resource Plugin（形式 2、transport https）として記述し、Sinter に検査させる方法。機能 api を付けてビルドした Sinter は、読み取って比べることもできます（validate、plan、audit の --api）。実際のサービスへ書き込む Sinter はありません。
---

*検査は v1.22.0 から。読み取りは v1.25.0 から、機能 `api` を付けて自分でビルドした
Sinter だけ。*

API のプラグインは、ホスト上のプログラムの代わりに、Web サービスへの要求を記述
します。Sinter にできることは次のとおりです。

| | 配布している Sinter | `--features api` でビルド |
|---|---|---|
| 検査、署名、導入、説明 | できる | できる |
| サービスの状態をレシピと比べる（`--api` を付けた `plan`、`audit`） | できない。何も送信しない | できる。`GET` だけ |
| サービスを変える（`apply`） | できない | **できない** |

**API のプラグインで実際のサービスを変えられる Sinter はありません。** 公開されている
ホストに接続するコードは `GET` しか送れません。試験用の例外が 1 つあり、
`--features api-emulator-write` を付けてビルドした Sinter は、同じマシンの
[AWS Emulator の S3 バケットを変更](#aws-emulator-のバケットを変更する)できます。

ホスト上のプログラムで済むなら、今すぐ動く
[形式 1 のプラグイン](/ja/guides/plugin-quickstart/)を書いてください。

## 最初の API プラグインを検査する

[Sinter リポジトリ](https://github.com/hagix9/sinter/tree/main/examples/plugin-starter-api)の
見本 `examples/plugin-starter-api/` は、架空のサービスの設定を 1 つ記述しています。
リポジトリの写しの中で実行します。

```sh
cp -R examples/plugin-starter-api ~/my-api-plugin
cp examples/plugin-starter/rename.sh examples/plugin-starter/package.sh ~/my-api-plugin/
cd ~/my-api-plugin
./rename.sh example_api my_api 0.1.0 --publisher my-name
./package.sh my_api .
sinter plugin describe ./my_api-0.1.0.tar.gz
```

`describe` は通信しません。プラグインが宣言している内容と、`Core rules: ok` か、直す
ところを、ファイル・操作・キーの名前と共に示します。出力の一部です。

```text
External API plugin (format 2, transport https). No operation of this plugin can run in this Sinter: it has no HTTPS operations. The files were read and checked; no host was contacted and no credential was read.
…
Operations (class, id, method, host and path; declared, not run):
  observe  account_get  GET api.example.com/v1/accounts/{bind.account_id}
           read-only: declared by the author, not verified (basis: method); effect: none; see https://docs.example.com/api#account-get
…
Core rules: ok
```

`Core rules: ok` は、ファイルが規則に従っているという意味です。サービスが書いた
とおりに答えるという意味ではありません。サービスには問い合わせていません。

## サービスの状態をレシピと比べる

*v1.25.0 から、機能 `api` を付けてビルドした Sinter だけ。配布しているプログラムには
入っていません。*

```sh
cargo build --release --features api
```

`bearer` のトークンを使うプラグインで読み取れます。`aws-sigv4` では、**同じマシンの
AWS Emulator の S3 だけを読み取り、AWS には接続しません**（[後述](#aws-emulator-から読み取る)）。
ほかの機能（`POST` での読み取り）が必要なプラグインは拒否されます。
`sinter plugin describe` が、機能ごとに `execution` を示します。

**1. 読み取りしかできないトークン。** サービスの側で、読み取りの最小の権限で作り、
Sinter の設定ディレクトリ（`$XDG_CONFIG_HOME/sinter`、なければ `~/.config/sinter`）に
暗号化して置きます。

```sh
mkdir -p -m 700 ~/.config/sinter/secrets
sinter secrets encrypt -r AGE_PUBLIC_KEY -o ~/.config/sinter/secrets/example-read.age -
```

コマンドはトークンの入力を待ちます。貼り付けて Enter を押し、Ctrl-D を押します。
（age の鍵については [sinter secrets](/ja/reference/secrets/) を参照。）

**2. プロファイル。** `~/.config/sinter/api.toml` を書きます。ほかの人が書き込める
ファイルは使えません。トークンはこのファイルに書きません。

```toml
[api.example]
plugin = "my_api"
attest_reads = "SHA-256 of the catalog"
hosts = ["api.example.com"]
bind = { account_id = "0123456789" }
auth = { kind = "bearer", read = "secrets/example-read.age" }
# ca_file = "/etc/pki/company-ca.pem"
```

- `attest_reads` は、catalog を読み、その読み取りを認めたというあなたの宣言です。書かずに
  実行すると拒否され、書くべき行が表示されます。catalog の新しい版は digest が変わるので、
  もう一度確かめることになります。
- `hosts` はプラグインのホストと、`bind` はプラグインの値と、過不足なく一致させます。
- `ca_file` は、このプロファイルで、組み込みのルート証明書を**置き換えます**。TLS を検査する
  社内プロキシなどに使います。証明書の検査を省く設定はありません。

**3. レシピ。** プラグイン 1 つと、値を直接書いたリソースだけを書きます。ホスト、変数、
`when`、ほかの種類のリソースは書けません。

```yaml
version: 1
plugins:
  - { id: my_api, version: 0.1.0 }
resources:
  - id: mode
    type: my_api.project_mode
    with: { project: site, mode: strict }
```

**4. 比べる。**

```sh
sinter validate recipe.yaml --api example   # どこにも接続しない
sinter plan recipe.yaml --api example
sinter audit recipe.yaml --api example      # 違いがあれば終了コード 7
```

Sinter は最初に、プラグインの `identity` に従って、トークンが誰のものかをサービスに
尋ねます。確認できなければ、ほかには何も読みません（終了コード 3）。

| 結果（`plan` / `audit`） | 意味 |
|---|---|
| `no_difference` / `PASS` | すべて最後まで読み取れて、宣言どおり |
| `different` / `DRIFT` | 1 つ以上の値が違う |
| `not_determined` / `ERROR` | 最後まで読み取れなかった。エラー、途中までの一覧、複数の候補など。**「違いなし」とは扱いません**（終了コード 4 / 6） |

`--format json` と、`audit` では `--format junit` も使えます。`apply --api` は拒否されます。

Sinter が自動で行うことです。

- 送るのは `GET` だけ、相手はプロファイルのホストだけ、公開アドレスだけです。リダイレクトには
  従わず、環境変数に何があってもプロキシを使いません。
- 一時的に断られた要求（429、502、503、504、接続できない）は、2 回まで繰り返します。
  `Retry-After` は 30 秒まで待ちます。それより長い指定なら、尋ねるのをやめてそう示します。
- 1 MiB を超える応答、宣言した JSON や XML ではない応答、トークンを含む応答はエラーです。
  トークンと応答の文章はどこにも出力しません。表示するのは宣言した属性の値だけです
  （`sensitive: true` では表示しません）。

MCP、トンネル、`sinter serve`、runner は、これまでどおり API のプラグインを拒否します。

### AWS Emulator から読み取る

[AWS Emulator](https://github.com/aws/aws-emulator) は、AWS の一部のサービスのように
応答する、手元のマシンで動く AWS のプログラムです。Sinter は、その S3 バケットをレシピと
比べられます。プロファイルは次のように書きます。

```toml
[api.emulator]
plugin = "aws_s3_read"
attest_reads = "SHA-256 of the catalog"
hosts = ["s3.us-west-2.amazonaws.com"]
bind = { account = "000000000000", region = "us-west-2" }
auth = { kind = "aws-sigv4", read = "secrets/emulator.age" }
emulator = "https://127.0.0.1:9297"
ca_file = "/path/of/the/emulator/ca.pem"
```

- `emulator` には、`http://` か `https://`、`127.0.0.1` のようなループバックアドレス、
  ポートを書きます。名前（`localhost` も）、ほかのアドレス、パスの付いたものは拒否します。
  `hosts` の名前は要求の中に書くだけで、名前解決はしません。
- `account` は、Emulator のアカウント `000000000000` だけです。バケットを読む前に、
  Emulator に尋ねて確かめます（`sts:GetCallerIdentity`）。
- `secrets/emulator.age` は、Emulator が書いたファイル `emulator_credentials` を、上と同じ
  方法で暗号化したものです。ID が `EMULATOR` で始まらない鍵は拒否します。
  **AWS の鍵は決して置かないでください。**
- 「存在しない」（`absent`）とするのは、コード `NoSuchBucket` の付いた 404 だけです。
  拒否、別の Region、最後まで理解できない応答は `not_determined` です。

この結果は AWS については何も示しません。Emulator は権限を一部しか検査しません。

### AWS Emulator のバケットを変更する

*v1.25.0 から、機能 `api-emulator-write` を付けてビルドした Sinter だけ。配布している
プログラムにはありません。*

```sh
cargo build --release --features api-emulator-write
```

`sinter apply --api` で、`aws_s3` のようなプラグインを使い、バケットの作成、バージョニングの
変更、削除ができます。Sinter の書き込む部分が接続できるのは、ループバックアドレスだけです。
**AWS には届きません。** プロファイルは上のものに 2 行を加えます。

```toml
attest_writes = "SHA-256 of the catalog"   # 書き込みの内容を見て、認める
allow_delete = true                    # レシピでバケットを消してよい場合だけ
```

```yaml
version: 1
plugins:
  - { id: aws_s3, version: <version> }
resources:
  - id: logs
    type: aws_s3.bucket
    with: { bucket: example-logs, versioning: enabled }
  - id: old
    type: aws_s3.bucket_absent
    with: { bucket: example-old }
```

`sinter apply recipe.yaml --api emulator` は、まずすべてを読み取り、送る要求を 1 つずつ示して、
コマンドの[承認モード](/ja/reference/cli/)に従って確認を求めます。端末がなければ、モード
`auto` でしか動きません。その後、書き込みごとに状態を読み直し、要求を 1 回だけ送り、もう一度
状態を読みます。

| 終了コード | 意味 |
|---|---|
| 0 | すべて宣言のとおり。もう一度実行しても書き込みは送らない |
| 4 | 読み取れないものがある、消すバケットが空でない、または承認しなかった。**何も書いていない** |
| 5 | 書き込みが拒否された、または計画の後に状態が変わった。残りは試していない |
| 6 | **最後の書き込みが実行されたか分からない**（応答が失われた場合など）。もう一度送ることはしない。`plan` で確かめてから、もう一度 apply する |

バケットを消すのは、レシピが「ない」と宣言し、プロファイルに `allow_delete = true` があり、
表示されたコードを入力し、中にオブジェクト、古いバージョン、削除マーカー、途中のアップロードが
1 つもない場合だけです。Sinter がバケットを空にすることはありません。レシピからリソースを
取り除いても、何も消えません。

## 書くもの

- **catalog** には、接続先のホスト、認証の方式、それぞれの要求を書きます。メソッド、
  パス、クエリ、本文と、応答から成功、エラー、現在の状態を見分ける方法です。
- **plugin のファイル**には、形式 1 と同じく型と属性を書き、Sinter に求める機能を
  `requires_core` に書きます。
- **manifest** は形式 1 と同じもので、`plugin_format = 2`、`os = []` とします。

すべてのキーは[形式 2 のリファレンス](/ja/reference/plugin-format/#形式-2外部-https-api)に
あります。特に大切な規則は次のとおりです。

- **レシピは、ホスト、URL、ヘッダー、認証情報を渡せません。** ホストは catalog に
  書きます。アカウント番号のようにアカウントごとに違う値は `bind` の値とし、管理者が
  プロファイルに書きます。
- **認証情報はどのファイルにも書きません。** `auth` に書くのは方式の名前（`bearer` か
  `aws-sigv4`）だけです。
- **何かを変えるプラグインは、誰の認証情報かを確かめる方法を書きます。** `bearer` では、
  `api.identity` で、サービスの応答と `bind` の値を比べます。
- **HTTP 200 だけでは成功としません。** すべての操作の `success` に、正しい応答の形を
  書きます。変える操作の `rejected` には、何も変わらなかったと証明できる応答だけを
  書きます。

## 「read」の宣言の意味

見る操作には、必ず `read` を書きます。サービスが副作用を文書にしているかどうかと、
サービス自身の説明への URL です。

```toml
read = { effect = "none", reference = "https://docs.example.com/api#mode-get" }
```

**これは作者の宣言であり、証明ではありません。** `GET` であっても、サービスが要求を
どう扱うかを Sinter は知ることができません。`DeleteThing` という名前の動作を `POST` で
「読む」と書くような、見て分かる矛盾は拒否し、それ以外は
`declared by the author, not verified`（作者の宣言、未検証）と示します。URL は開きません。
読むだけで回数、記録、料金などに意味のある影響があるなら、`effect = "documented"` と
`effect_note` で書いてください。

## 署名と導入

署名と発行者の鍵は[はじめてのプラグイン](/ja/guides/plugin-quickstart/#4-署名する)と
同じです。導入すると、ファイルと署名が保存されます。操作は何も許可されません。実行
できるものがまだないので、`permit` は拒否されます。新しい版には `sinter plugin update` を
使いますが、同じ理由で拒否される `--keep-mutate` と `--allow-mutate` は付けません。
（もう一方の見本の `check.sh` は形式 1 専用です。）`list` と `verify` は次のように示します。

```text
installed (external API plugin: checked, execution not available)
```

読み取りに使える Sinter では `execution read only` と示します。`--api` を付けなければ、
このプラグインを使うレシピは、`validate`、`plan`、`apply`、`audit` のどれでも、何かに
接続する前に終了コード 2 で拒否されます。同じプラグインルートのほかのプラグインには
影響しません。

## 名前と古い版

- id の `aws` と `cloudflare` は、Sinter 自身のプラグインのために予約されています。
  `aws_api` のような別の名前にしてください。この id で既に導入済みのプラグインは、
  そのまま使え、削除もできますが、その id のままでは更新できません。
- v1.22.0 より前の Sinter は、API のパッケージを
  `compat.plugin_format 2 is not supported` と示して拒否します。`[compat]` に
  `sinter = ">=1.22.0, <2.0.0"` と書いてください。
- 形式 1 のプラグインは変わりません。書き換える必要はありません。
