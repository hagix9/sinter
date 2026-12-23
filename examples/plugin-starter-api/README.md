# Starter for an external API plugin (format 2)

A minimal package that declares one setting of a fictional service at
`api.example.com`: one type, one read, one change and one identity check.

**Sinter cannot run it yet.** This Sinter reads, checks, describes, installs
and verifies such a package. It has no HTTPS operations: nothing is sent, no
credential is read, and a recipe that enables the plugin is refused (exit 2).
Do not present a plugin of this kind as usable for managing a service.

| File | Contents |
|---|---|
| `example_api/sinter-plugin.toml` | package manifest, `compat.plugin_format = 2` |
| `example_api/catalogs/` | hosts, authentication scheme and operations |
| `example_api/plugins/` | the resource type and its fields |

Package and check it (`package.sh` of the format-1 starter works for both):

```sh
../plugin-starter/package.sh example_api OUT_DIR
sinter plugin describe OUT_DIR/example_api-0.1.0.tar.gz
```

`describe` lists every problem it finds with the file, the item and the key.
Exit 0 means that the files pass the rules. It does not mean that the service
answers as declared: nothing was contacted.

For your own plugin, change the id with `rename.sh` of the format-1 starter (`aws`
and `cloudflare` are reserved), then the host, the operations and the type. Never
write a credential into a file of the package.

Guide: `docs-site/src/content/docs/en/guides/api-plugins.md`.

## 日本語

外部 HTTPS API のプラグイン（形式 2）の最小の見本です。架空のサービス
`api.example.com` の設定を 1 つ記述しています。

**この Sinter では、まだ実行できません。** できるのは、検査、表示、導入、検証だけです。
HTTPS の操作はなく、何も送信せず、認証情報も読みません。このプラグインを使うレシピは
拒否されます（終了コード 2）。サービスを管理できるものとして紹介しないでください。

上の 2 つのコマンドでパッケージにし、検査します。終了コード 0 は、ファイルが規則に
従っているという意味で、サービスが書いたとおりに答えるという意味ではありません。

自分のプラグインにするときは、形式 1 の見本の `rename.sh` で id を変え（`aws` と
`cloudflare` は予約済み）、ホスト、操作、型を書き換えます。認証情報はどのファイルにも
書かないでください。

手順：`docs-site/src/content/docs/ja/guides/api-plugins.md`
