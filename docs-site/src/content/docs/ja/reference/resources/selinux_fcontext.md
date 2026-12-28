---
title: selinux_fcontext
description: SELinux のファイルコンテキストのローカルな規則を 1 つ semanage で宣言し、既存のファイルへ restorecon で適用する。
---

**目的:** パスのパターンに当たるファイルが、SELinux のどのタイプになるかを宣言
します。指定すれば、すでにあるファイルにもそのタイプを付けます。

v1.25.0 で追加。

## 書式

```yaml
- id: web-label
  type: selinux_fcontext
  with:
    target: "/srv/web(/.*)?"
    setype: httpd_sys_content_t
    relabel: true
```

```toml
[[resources]]
id = "web-label"
type = "selinux_fcontext"

[resources.with]
target = "/srv/web(/.*)?"
setype = "httpd_sys_content_t"
relabel = true
```

## パラメータ

| パラメータ | 必須 | 型 | 既定値 | 説明 |
|-----------|------|----|--------|------|
| `target` | はい | string | — | `semanage fcontext` と同じパスのパターン。絶対パスの正規表現。ディレクトリとその下のすべてなら `/srv/web(/.*)?`。 |
| `setype` | `present` で必須 | string | — | SELinux のタイプ。例: `httpd_sys_content_t`。`state: absent` では書けません。 |
| `file_type` | いいえ | string | `any` | 規則の対象: `any`、`file`、`directory`、`link`、`socket`、`pipe`、`char`、`block`。 |
| `relabel` | いいえ | boolean | `false` | `true`: すでにあるファイルにも、ポリシーが示すタイプを付ける（`restorecon`）。リテラルで書く。 |
| `state` | いいえ | string | `present` | `present`、またはローカルの規則を削除する `absent`。 |

- `target` には変数を使えますが、facts、register、機密の値は使えません。先頭に
  固定のディレクトリが 1 つ以上必要です。`|` は括弧の中だけで使えます。`.`、
  `..`、空白、末尾の `/` は拒否します。`/etc/selinux`、`/var/lib/selinux`、
  `/proc`、`/sys`、`/dev` の下も拒否します。
- `target` と `file_type` の組につき、リソースは 1 つです。

## 比較するものと変えるもの

| ホストの状態 | `present` | `absent` |
|---|---|---|
| この target ちょうどのローカルの規則があり、タイプが同じ | 変更なし | 削除 |
| この target ちょうどのローカルの規則があり、タイプが違う | 変更（plan が両方を示す） | 削除 |
| ローカルの規則はなく、ポリシー自体に同じ規則がある | 変更なし | 変更なし |
| ローカルの規則はなく、ポリシー自体のこの target ちょうどの規則が別のタイプ | **拒否** | 変更なし |
| どちらもない | 追加 | 変更なし |

ポリシー自体の規則は、変えず、消しません。`semanage` は何も言わずに上から覆い
ますが、Sinter は拒否します。

### ローカルの規則が覆うもの

SELinux は、より具体的な規則を優先**しません**。ローカルの規則は、ワイルドカード
を含むポリシーのすべての規則より優先されます。ローカルの `/home/admin(/.*)?` は
`/home/admin/.ssh` にも効き、ラベルを付け直すと、そのアカウントは鍵でログイン
できなくなります。そのため、次の target は plan、apply、audit で拒否します。
ローカルの規則がすでにある場合も同じです。

- `.ssh` ディレクトリ、`/etc/ssh`、`/etc/pam.d`、`/etc/security`、
  `/etc/systemd`、`/usr/lib/systemd`、`/boot` に届くもの。`/etc`、`/usr`、
  `/usr/local`、`/var/lib`、`/home` など、OS のツリー全体に及ぶもの。
- ログインできるアカウント、または `.ssh` ディレクトリを持つアカウントのホーム
  ディレクトリ（`/srv/app` がホームのとき、`/srv/app/data(/.*)?` は使えます）。
- target 自体、またはその中のものについて、ポリシーに別のタイプの規則があるもの。
  例: `/var/lib/pgsql(/.*)?`。メッセージは、target ちょうどの規則、または規則の数と
  1 つの例を示します。
- Sinter がポリシーと比べられないもの: `{m,n}`、`^`、`$`、`(?...)`、`\d` など。

target の `.` は、`/` を含む任意の 1 文字を表します。`/etc/shado.` は `/etc/shadow`
の規則になり、`/srv/www.example.com(/.*)?` は `/srv/www/example.com` にも効きます。
この読み方でだけポリシーの規則に届く target も拒否します。ドットそのものは、
`/srv/www\.example\.com(/.*)?` のように `\.` と書いてください。

これを無効にするオプションはありません。`/srv/www(/.*)?` や
`/opt/app/data(/.*)?` のような専用のディレクトリか、1 つのファイルを宣言して
ください。RHEL 系のポリシーには `/srv/www` 自体の規則（`httpd_sys_content_t`）が
あります。別のタイプは、全体ではなく、`/srv/www/upload(/.*)?` のようにその下に
対して使えます。

ポリシーには、任意の場所の名前に対する規則もあります。例:
`/srv/([^/]*/)?ftp(/.*)?`。`/srv` の下のすべてのディレクトリに届くため、拒否の
理由にはしません。target の中ではローカルの規則が優先され、その数を plan と apply
が示します。そのようなディレクトリがある場合は、一般的な target の**あと**で宣言
してください。ローカルの規則どうしでは、最後に設定したものが優先されます。

ポリシーが別のパスとして扱うパス（同値。例: `/usr/lib64` は `/usr/lib`）の下の
target は、代わりに書くパスを示して拒否します。そのような規則は効かないためです。

## すでにあるファイル: `relabel`

`relabel` がなければ、規則は、あとで `restorecon` やホスト全体のラベル付け直しが
行われたファイルにだけ効きます。すでにあるファイルのタイプはそのままで、plan も
audit もそれを見ません。

`relabel: true` では、target の固定部分（`/srv/web(/.*)?` なら `/srv/web`）と
その下のファイルを、ポリシー全体と比べ、`apply` が直します。

- 固定部分は 2 階層以上で、`/var/lib` や `/usr/bin` のような OS の大きなツリー
  そのものではないことが必要です。それがシンボリックリンクなら拒否します。
- `restorecon -R -x` を実行します。リンクは自身にラベルが付くだけで、たどりません。
  下にマウントされた別のファイルシステムには触れません。
- パターンに当たるファイルだけでなく、そのツリーの**すべて**のファイルが、
  ポリシーの示すタイプになります。手で `restorecon` を実行したときと同じく、比べる
  のはタイプだけです。ポリシーが customizable とするタイプ（例:
  `container_file_t`）のファイルはそのまま残ります。
- 実行中に、信頼できない利用者が書き込めるツリーには使わないでください。
- ディレクトリがなければ、付け直すものはありません。規則は設定します。

規則の後に Sinter が作るものは、規則のタイプになります。既にあるものはラベルを保ちます。
そのため、このリソースを `depends_on` でディレクトリとファイルより前に宣言してください。
`relabel: true` は、ツリーが既にあるかもしれない場合のためのものです。手でラベルを付けた
ディレクトリ（`container_file_t` にしたコンテナのボリュームなど）でも、この宣言が必要です。その中に
新しく作るファイルは、ディレクトリのタイプではなく、ポリシーのタイプになります。次のように、
ディレクトリとファイルの間に置くこともできます。

```yaml
- id: web-dir
  type: directory
  with: { path: /srv/web, mode: "0755" }
- id: web-label
  type: selinux_fcontext
  depends_on: [web-dir]
  with: { target: "/srv/web(/.*)?", setype: httpd_sys_content_t, relabel: true }
- id: web-index
  type: file
  depends_on: [web-label]
  with: { path: /srv/web/index.html, content: "hello\n", mode: "0644" }
```

## SELinux の状態

| ホスト | 結果 |
|---|---|
| SELinux がない（Ubuntu など） | エラー: SELinux がインストールされていない |
| SELinux が無効 | エラー: Disabled。Sinter は有効にしません |
| 状態を読めない | エラー |
| `semanage` がない | パッケージ `policycoreutils-python-utils` を示すエラー |
| permissive | 動作します。規則が今は強制されないことを plan と apply が示します |

どれも「変更なし」とは報告しません。Sinter がモードを変えることはありません。

## plan・apply・audit

- どれも、root しか読めないポリシーストアを読みます。root で接続するか `--sudo`
  を使ってください。変更は `apply` だけが行います。`semanage port -l` などの
  読み取りは、ポリシーストアのロックファイルを開きます。
- `plan` は規則の前後を示し、規則がすでにあるときは、付け直すファイルの数も示し
  ます。規則自体を変えるときは、設定したあとでファイルを比べ直します。
- `apply` は `semanage fcontext`（ポリシーを読み込み直します。通常は数秒、上限
  300 秒）、続いて `restorecon`（上限 900 秒）を実行し、すべてを読み直します。
  付け直しが失敗したときは、規則は設定済みでリソースは失敗となり、次の apply が
  残りを行います。
- `audit` は `rule` と、`relabel: true` では `labels` のドリフトを報告します。
- ポリシーにないタイプは、apply のときに `semanage` が拒否します。

## リモート AI（MCP と tunnel）

MCP のマニフェストと ChatGPT の tunnel では使えません。

## 対応 OS

Rocky Linux、RHEL、AlmaLinux 9 と 10。Ubuntu には対応しません（SELinux がありま
せん）。
