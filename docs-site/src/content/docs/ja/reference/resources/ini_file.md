---
title: ini_file
description: INI 形式のファイル 1 つについて、名前付きセクションの宣言したキーだけを管理し、それ以外は 1 バイトも変えない。
---

:::caution[実機では一部だけ検証済み]
キーの設定・削除・追加、2 回目の実行で変更がないこと、`audit` の差分検出、あいまいな
ファイルの拒否は、使い捨てのファイルを使い、対応する 8 つのプラットフォーム（x86_64）すべてで
実測しました（RHEL と AlmaLinux の 9 / 10 は v1.20.0 のリリース成果物、Ubuntu 24.04 / 26.04 と
Rocky Linux 9 / 10 は v1.20.0 の開発版）。
置き換えたあとも既存ファイルの SELinux ラベルが保たれること、ファイルを読むプログラムが
結果をどう解釈するかは、まだ実機で確かめていません。Sinter が確実に読めないものは拒否し、
推測しません。
:::

**目的:** 既存の INI 形式のファイル 1 つ（アプリケーションの `.ini`、`/etc/my.cnf.d/*.cnf`、
キーを字下げしていない `smb.conf` など）の名前付き `[section]` で、個々のキーを設定または
削除します。管理するのは宣言したキーだけで、それ以外のキー、セクション、コメント、空行と
ファイル内の順序は 1 バイトも変えません。

## 書式

```yaml
- id: app-ini
  type: ini_file
  with:
    path: /etc/app/app.ini
    settings:
      - { section: main, key: workers, value: "4" }
      - { section: main, key: legacy_mode, state: absent }
```

```toml
[[resources]]
id = "app-ini"
type = "ini_file"

[resources.with]
path = "/etc/app/app.ini"
settings = [
  { section = "main", key = "workers", value = "4" },
  { section = "main", key = "legacy_mode", state = "absent" },
]
```

## パラメータ

| パラメータ | 必須 | 型 | 既定値 | 説明 |
|-----------|------|----|--------|------|
| `path` | はい | string（絶対パス） | — | 対象のファイル。`file.path` と同じ規則。静的な値に限る（変数は可、facts と registers は不可）。 |
| `settings` | はい | リスト | — | 1〜256 個。各要素は `{ section, key, value }`（state は既定の `present`）または `{ section, key, state: absent }`。 |
| `create` | いいえ | boolean | `false` | ファイルが無いときに作ってよいか。作るときは宣言したセクションをすべて書く。 |
| `create_sections` | いいえ | boolean | `false` | 既存のファイルに無いセクションを、ファイルの末尾に追加してよいか。 |
| `owner` | いいえ | string | — | 所有者名。指定しなければ既存のファイルの所有者のまま。 |
| `group` | いいえ | string | — | グループ名。指定しなければ既存のファイルのグループのまま。 |
| `mode` | いいえ | string | — | 引用符で囲んだ 4 桁の 8 進数（例 `"0600"`）。指定しなければ既存のファイルの mode のまま。 v1.20.0 からは `item` と変数の式も可（[共通の規則](/ja/reference/resources/#共通の規約)）。 |

- `section` は `[A-Za-z0-9_.:@+ -]` の 1〜64 文字で、先頭と末尾は空白でないこと。`key` は
  `[A-Za-z0-9_.-]` の 1〜128 文字。どちらもリテラルに限ります（リソースが何を所有するかを
  決めるため）。セクションの外のキー（セクションの無いファイル）は扱いません。
- `value` は文字列（数値や真偽値は引用符で囲む）で 1 行。空でもよく（`key=`）、前後に空白を
  付けず、制御文字（タブも）、Unicode の行区切り・段落区切り、双方向制御文字を含みません。
  変数から作ってもよく、sensitive な変数を使うとリソースは sensitive になります。
- `state: absent` はキーとその継続行を削除します。すでに無いキー（無いセクションや無い
  ファイルの中も含む）は変更なしです。空の値、`state: absent`、宣言しないキーは別物で、
  宣言しないキーには触れません。
- 同じ `(section, key)` は `settings` に 1 回だけ書けます。

## 期待される動作

- 管理する各セクションは、[`dnf_repository`](/ja/reference/resources/dnf_repository/) と同じ
  厳格な読み取りで読みます。次のときは plan、apply、audit のどれでも拒否します: そのセクションの
  ヘッダーがファイルに 2 つある、セクション内に同じキーが 2 回ある、空行・コメント（1 桁目の
  `#` か `;`）・`key=value`・キーの直後の字下げした継続行のどれでもない行がある、管理する
  キーと大文字小文字だけが違うキーがある。ファイルのどこかに `[` で始まるのに `[name]`
  ヘッダーでない行があるときも拒否します。管理しないセクションは検査しません。拒否の
  メッセージは行番号を示し、ファイルの内容は示しません。
- 厳格に読むため、管理するセクションの中の字下げしたキー（`smb.conf` によくある）、値の無い
  オプション（MariaDB の `skip-name-resolve`）、`!include` 行、繰り返すキー（systemd の
  ユニット、WireGuard の `[Peer]`）は推測せずに拒否します。
- ファイルは NUL を含まず CR 改行を使わない正しい UTF-8 で、256 KiB 以下の通常ファイル
  （シンボリックリンクは拒否し、たどらない）で、名前が 1 つだけ（2 つ目のハードリンクは
  拒否）であることが必要です。
- 値が違うキーはその場で置き換えます。` = ` で書かれていたキーはその区切りを保ち、それ以外は
  `key=value` と書きます。無いキーはセクションの最後のキーの後に、セクションの最初のキーと
  同じ区切り（` = ` か `=`）で追加します。値は前後の空白を除いた文字列で比べます。複数行の値は
  宣言した 1 行に置き換えます。
- 無いファイルは `create: true` でなければ拒否します（`true` なら宣言したセクションを書き、
  `owner`、`group`、`mode` を適用します）。既存のファイルに無いセクションは
  `create_sections: true` でなければ拒否します（`true` ならファイルの末尾に空行 1 つを挟んで
  追加します）。`absent` だけの設定は何も作りません。
- 書き込む前に、編集後のテキストを厳格に読み直し、管理するすべてのキーが宣言どおりで
  あることを確かめます。
- 既存のファイルは、`owner`、`group`、`mode` を宣言しない限り、所有者、グループ、mode、
  SELinux ラベルを保ちます。変更は [`file`](/ja/reference/resources/file/) リソースと同じ
  コードを通ります（親パスの検査、ステージング、アトミックな置き換え、Sinter が読んだバイト
  列のままかの再確認、検証）。
- 同じ入力で 2 回目の apply をしても何も変わりません。plan、apply、audit は同じキーを報告します。
- **表示するのは管理するキーだけです。** plan は、違いのある管理キーごとに
  `[section] key: <ファイルの値>` → `[section] key: <宣言した値>` を示します（値が無いときは
  `(not set)`、`(absent)`、`(the section does not exist)`、`(the file does not exist)`）。
  管理しない行は表示しません。
- 次のときは diff と audit の詳細を丸ごと伏せます: リソースが sensitive、ファイル（変更前か
  変更後）のどこかのセクションに `password`、`username`、`proxy_password`、
  `proxy_username`、`sslclientkey` のキーか認証情報付きの URL がある、管理するキーの名前が
  認証情報らしい（`pass`、`secret`、`token`、`credential`、`apikey`、`api_key`、
  `private`、`auth` を含むか、`user` / `username`）。それ以外で表示してはいけないものには
  `sensitive: true` を付けてください。
- DNF、YUM、RPM、NetworkManager の設定（v1.22.0 より前は拒否）は通常のパスです。たとえば
  `/etc/dnf/dnf.conf` の `install_weak_deps`、`/etc/dnf/automatic.conf`、
  `/etc/dnf/plugins/*.conf`、`NetworkManager.conf` です。DNF のファイルでパッケージの
  署名検査を無効にする変更（`gpgcheck`、`repo_gpgcheck`、`pkg_gpgcheck`、
  `localpkg_gpgcheck`、`sslverify` を偽にする、または真だったものを削除する）は、
  リソースが `accept_risk: [package-trust]` を宣言し、実行が `--accept-risk package-trust`
  を渡さない限り、内容の規則
  [`package-trust`](/ja/reference/recipe-format/#パッケージの信頼v1220-から) が plan と
  apply で拒否します。検査は編集と同じパーサーでファイルを読みます。リポジトリと接続
  プロファイルには、引き続き
  [`dnf_repository`](/ja/reference/resources/dnf_repository/) と
  [`nm_connection`](/ja/reference/resources/nm_connection/) を勧めます（リポジトリの署名
  検査と接続の危険を判断するためです）。
- 1 つのパスに `ini_file` は 1 つです。同じパスの 2 つ目の `ini_file`、`file`、`template`、
  `directory`、`link`、`systemd_timer`、`sysctl`、`file_merge`、または `timezone`、
  `locale`、`kernel_module` が所有するパスは、宣言の順序によらず検証エラーです。
- 他のアカウントが書き込めるディレクトリでは、許可 `writable-parent` があっても
  `ini_file` は拒否します（その許可はファイル全体だけが対象です）。
- audit: 管理するすべてのキーが宣言した状態で、宣言した `owner`、`group`、`mode` が一致すれば
  準拠です。無いファイルや無いセクションは、`present` のキーごとのドリフトです（audit は
  `create` を適用しません）。読めない、大きすぎる、シンボリックリンク、ハードリンク、曖昧な
  ファイルはエラーで、ドリフトにはしません。
- MCP と ChatGPT トンネルからは使えません（v1.19.0）。

## 対応する環境

サポート対象のすべての環境（編集は Sinter 自身が行い、対象のプログラムにファイルを解釈
させません）。

## 例

あらかじめ存在する MariaDB のドロップインファイルのサーバー設定:

```yaml
version: 1
resources:
  - id: mariadb-tuning
    type: ini_file
    with:
      path: /etc/my.cnf.d/server.cnf
      settings:
        - { section: mysqld, key: max_connections, value: "200" }
        - { section: mysqld, key: bind-address, value: "127.0.0.1" }
        - { section: mysqld, key: old_passwords, state: absent }
```

2 つのセクションを持つ新しいアプリケーションのファイル（グループだけが読める）:

```yaml
version: 1
resources:
  - id: app-ini
    type: ini_file
    with:
      path: /etc/app/app.ini
      create: true
      owner: root
      group: app
      mode: "0640"
      settings:
        - { section: main, key: workers, value: "4" }
        - { section: log, key: level, value: info }
```
