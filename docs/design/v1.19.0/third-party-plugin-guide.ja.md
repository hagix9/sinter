# 第三者 Resource Plugin 開発ガイド（設計ドラフト）

> **設計ドラフト。v1.19.0 の開発版で一部実装済み（リリース前、独立監査前）。**
> ADR 0011 は決定済みの部分について Accepted です（Owner 決定 R5、2026-12-16）。
> `sinter plugin install <パッケージ>`、`update`、`remove`、`permit`、`unpermit`、
> `publisher` サブコマンド、`--dev-plugins` は実装済みです（段階 S0〜S6）。現在の
> コマンドの説明は、Resource Plugins リファレンスの「第三者・開発用プラグイン」の節です。
> 以下で「設計案」とある節は、ガイドの改訂（段階 S7）まで実装と異なる場合があります。
> 英語版: `third-party-plugin-guide.en.md`。設計: `third-party-plugins.md`。
>
> 以下のすべてについて、次の 2 点が成り立ちます。
>
> - 有効な署名は、これらのファイルを誰が公開したかを示すだけです。安全であること、
>   observe 操作がホストを変更しないことは示しません。
> - 開発用ストア（`--unsigned`／`--dev-plugins`）は OS の sandbox ではありません。Sinter が
>   隔離するのは「どの信頼記録を読むか」だけです。開発用 plugin の操作は、通常の plugin と
>   同じく対象ホスト上の実プログラムを SSH 経由で（`--sudo` なら root で）実行し、対象を
>   変更できます。署名がないため、誰が作ったかも保証されません。使い捨ての対象（試験用
>   VM・コンテナ）と専用の plugin root で使ってください。

## 1. 目的と前提

Sinter 本体を変更せず、Sinter の新リリースも、Sinter プロジェクトの個別承認や
公式 registry への登録もなしに、自分の Resource Plugin を作り、配布し、利用者が
導入できるようにすることが目的です。中央サーバ・ストア・アカウントは不要です。
信頼するかどうかは、利用者が自分の端末で決めます。

Sinter の plugin は**データだけ**です。コード、スクリプト、実行ファイル、
インストール時フックは含められません。Sinter が Core の固定規則で検証し、
Core が実装した 2 つのチャネル（observe と mutate）でだけ実行します。

## 2. 現在（v1.19.0）できること

v1.19.0 で第三者ができるのは、**既存の first-party catalog の操作だけを使う**
format 1 plugin を書き、利用者が手で plugin root に置き、SHA-256 を計算して
`trust.toml` に `[[plugin]]` を追記する方法だけです（ADR 0011 §2 C-5）。
新しいプログラムを使う catalog は、`trust.toml` で pin しても拒否されます
（「not a reviewed first-party catalog of this Sinter」）。`sinter plugin verify`
はこの手書き plugin を `unsupported-by-this-sinter` と表示します。

## 3. パッケージの構成（設計案）

```text
sinter-example-sebool-0.1.0/
  sinter-plugin.toml                         パッケージ manifest（署名対象）
  sinter-plugin.toml.sig                     SSH 署名（namespace sinter-plugin@v1）
  catalogs/example_sebool-0.1.0.catalog.toml 操作の定義（プログラム・argv・exit）
  plugins/example_sebool-0.1.0.plugin.toml   resource type の定義
  README.md, LICENSE                         任意（導入はされない）
```

配布はこのディレクトリそのもの、または `.tar`（`.tar.gz` は Owner 決定 OD-G4
次第）です。リンク・ディレクトリ以外の特殊ファイル・上記以外の名前は拒否され、
各 TOML は 64 KiB、合計 256 KiB までです。

サンプル: `docs/design/v1.19.0/third-party-plugin-sample/`（データのみ。Sinter に
埋め込まれず、導入もされません）。

## 4. catalog（操作）の規則

catalog の各 `[[op]]` は Sinter の Core 規則で検証されます（DESIGN §38.6）。

- `class` は `observe`（状態を読むだけ）か `mutate`（変更する）。第三者には
  `validator` は使えません（OD-G6）。
- `program` は `/usr/bin/` または `/usr/sbin/` 直下の絶対パス。シェル、
  インタプリタ、`env`、`sudo`、転送・ファイル操作ツールなどは禁止。
- `argv` は最大 16 トークン。値を入れる slot は `--` の後の単独トークン
  `{name}` か、`--option={name}` の形だけ。
- slot は型付き（`ident`、`port_spec`、`ifname`、`cidr`、`ifaddr`）。`ident` は
  英数字で始まり、`-` で始まる値（オプション注入）は通りません。パス型はありません。
- `exit` は閉じた対応表。表にない終了コードはエラーです。mutate は `ok` のみ。
- observe は `stdout_map` で出力の行を状態に対応付けできます。
- observe の argv に「変更らしい」語（`--add`、`set`、`on` など）があると
  lint で拒否されます。ただし lint は二次防御であり、**observe が本当に
  読み取りだけかを Sinter は証明できません**（DESIGN §38.13）。
- `timeout_secs` は 1〜120。

## 5. plugin（resource type）の規則

- type 名は `<plugin id>.<name>`。id は `[a-z][a-z0-9_]*`（32 バイト以内）、
  version は `MAJOR.MINOR.PATCH`。
- `fields`（`ident`、`port_spec`、`port_single`、`enum`）、`precheck`
  （observe と期待状態）、`facet`（observe、`want`、`ensure` = 状態 → mutate 操作）、
  `deny`（拒否する値の組み合わせ）。
- 第三者の plugin id は、その Sinter の first-party plugin の id と同じにできません
  （OD-G7）。

## 6. manifest と互換性宣言

`sinter-plugin.toml` には id、version、publisher、説明（en/ja）、ライセンス、
互換 Sinter バージョン範囲（`compat.sinter`）、plugin format、ファイルの
SHA-256、宣言する権限（observe / mutate の操作名）を書きます。例は
`third-party-plugins.md` §3.2 とサンプルの `sinter-plugin.toml` を参照して
ください。宣言した権限は Sinter が catalog から計算した内容と一致しなければ
なりません。パッケージ間の依存は（最初の実装では）ありません。

## 7. ローカル検証（設計案）

公開前に、自分の端末で次を確認します。

```text
sinter plugin describe ./sinter-example-sebool-0.1.0/     # 型・操作・権限の表示
sinter plugin install ./sinter-example-sebool-0.1.0/ --dry-run --unsigned
sinter audit --host <host> recipe.yaml                    # observe のみ（mutate 未許可でも可）
sinter plan  --host <host> recipe.yaml                    # mutate を許可した後（未許可なら接続前に拒否）
```

exit code、出力行、冪等性（2 回目の apply で変更なし）は、対象の OS と
プログラムのバージョンごとに**実機で測定**してください。Sinter プロジェクトは
第三者 plugin を測定しません。測定結果は README に書くことを推奨します。

## 8. 署名

署名鍵は自分で作ります（アカウント登録は不要）。

```text
ssh-keygen -t ed25519 -f ~/.ssh/sinter-plugin-signing -C example-dev
ssh-keygen -Y sign -f ~/.ssh/sinter-plugin-signing -n sinter-plugin@v1 sinter-plugin.toml
# -> sinter-plugin.toml.sig
```

公開鍵（`.pub`）と、その fingerprint を、利用者が別の経路で確認できる場所
（自分の Web サイト、リポジトリの README など）に載せてください。秘密鍵は
パッケージやリポジトリに入れないでください。鍵を替えるときは、旧鍵で署名した
manifest に後継鍵を書く方法（OD-G8）か、利用者に新しい鍵の登録を依頼します。

**署名は「誰が公開したか」を示すだけで、安全性を保証しません。**

## 9. 配布と導入（設計案）

GitHub Releases、自分の Web サーバ、社内ファイル共有など、どこからでも配布
できます。利用者の操作:

```text
sinter plugin publisher add example-dev ./example-dev.pub     # fingerprint を確認して yes
sinter plugin install ./sinter-example-sebool-0.1.0.tar       # 内容と権限を確認して yes（監査のみ）
sinter plugin install ./sinter-example-sebool-0.1.0.tar --allow-mutate-for example_sebool.boolean
```

利用者は digest を計算せず、`trust.toml` も編集しません。レシピは今までどおり
`plugins: [{ id: example_sebool, version: 0.1.0 }]` で明示的に有効化します。
MCP と ChatGPT Tunnel からは、第三者 plugin も含めて plugin 型は使えません。

## 10. 更新

新しい版は旧版と並べて導入され、差分（型・操作・権限の追加や変更）が表示
されます。権限が広がる更新は必ず再承認が必要です。同じ version で中身が違う
パッケージ、別の鍵での署名、古い version への置き換えは拒否されます。

## 11. 禁止事項

- インストール時に OS を変更すること、任意のスクリプトを実行させること
- Sinter プロセス内でネイティブコードを動かすこと（dylib、WASM、外部プロセス
  plugin は提供されません）
- observe と称して変更を行う操作
- 秘密情報を argv やパッケージに含めること
