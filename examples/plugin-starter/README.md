# Plugin starter

A small, complete Resource Plugin to copy and change, with the scripts that
rename, check, package and sign it. It keeps one empty file,
`/var/tmp/sinter-hello-marker`, present.

```sh
./check.sh /path/to/sinter     # no server needed; uses a temporary directory
```

Step by step, up to a second version and the uninstall: "Your First Plugin" in
the documentation (`docs-site/src/content/docs/en/guides/plugin-quickstart.md`).

- `rename.sh DIR NEW_ID NEW_VERSION [--publisher NAME]` changes the id, version
  or publisher in every place at once: for your own plugin, and for each new
  version.
- `package.sh SOURCE_DIR OUT_DIR [--key PRIVATE_KEY]` packages any plugin and
  computes its digests.
- `check.sh` does not run `plan`, `apply` or `audit`; try those on a
  disposable Linux machine.
- Plugins for external HTTPS APIs are another format (2); this Sinter checks
  them and runs none of their operations. Start from
  `examples/plugin-starter-api/`.
- Never commit a private key.

`examples/third-party-plugin/` is a different thing: the project's own
acceptance fixture.

## 日本語

写して書き換えるための、小さいが完全な Resource Plugin と、改名・確認・パッケージ化・
署名のスクリプトです。空のファイル `/var/tmp/sinter-hello-marker` を 1 つ存在させます。

次の版とアンインストールまでの手順は、文書の「はじめてのプラグイン」
（`docs-site/src/content/docs/ja/guides/plugin-quickstart.md`）にあります。

- `rename.sh` は、id・版・発行者を必要な場所すべてで一度に変えます。自分のプラグインに
  するときと、新しい版を作るときに使います。
- `package.sh` は、どのプラグインでもパッケージにし、digest を計算します。
- `check.sh` は `plan`・`apply`・`audit` を実行しません。使い捨ての Linux で試して
  ください。
- 外部の HTTPS API のプラグインは別の形式（形式 2）です。この Sinter は検査するだけで、
  操作は実行しません。`examples/plugin-starter-api/` から始めてください。
- 秘密鍵をコミットしないでください。
