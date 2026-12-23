---
title: 外部 HTTPS API のプラグイン
description: Web の API を Resource Plugin（形式 2、transport https）として記述し、Sinter に検査させる方法。この版の Sinter は検査、署名の確認、導入だけを行い、実行はできず、何も送信しません。
---

*v1.22.0 から：検査だけ。*

API のプラグインは、ホスト上のプログラムの代わりに、Web サービスへの要求を記述
します。この機能の最初の段階です。**この版では、API のプラグインの操作は 1 つも
実行できません。** Sinter はプラグイン用の HTTPS の操作を持たず、そのための認証情報を
読まず、どのサービスにも接続しません。これでサービスを管理することは、まだできません。

ファイルを書き、すべての規則を検査し、パッケージに署名し、ほかの人に見てもらうことは
できます。後の段階で、ファイルの変更が必要になることがあります。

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
  レシピの外で渡す予定です。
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
