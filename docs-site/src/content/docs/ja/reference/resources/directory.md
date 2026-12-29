---
title: directory
description: ディレクトリを目的のメタデータで存在させる。
---

**目的:** ディレクトリが目的の所有者・グループ・モードで存在する
（または存在しない）ことを保証する。

## 書式

```yaml
- id: appdir
  type: directory
  with:
    path: /opt/myapp
    mode: "0755"
    owner: root
    group: root
```

## パラメータ

| パラメータ | 必須 | 型 | デフォルト | 説明 |
|-----------|------|-----|-----------|------|
| `path` | はい | string（絶対パス） | — | 管理対象ディレクトリのパス。 |
| `state` | いいえ | string | `present` | `present` または `absent`。 |
| `owner` | いいえ | string | — | 所有者名。 |
| `group` | いいえ | string | — | グループ名。 |
| `mode` | いいえ | string | — | 引用符付きの 4 桁 8 進数。例: `"0755"`。 v1.20.0 からは `item` と変数の式も可（[共通の規則](/ja/reference/resources/#共通の規約)）。 |
| `parents` | いいえ | boolean（リテラル） | `false` | 存在しない親ディレクトリも作成します。[親ディレクトリがない場合](#親ディレクトリがない場合)を参照してください。 |
| `archive` | いいえ | string (絶対パス) | — | v1.25.0 から。管理対象ホスト上のアーカイブ。ディレクトリをここから作る: .tar、.tar.gz、.tgz、.tar.xz、.txz。sha256 が必要。展開は一度だけで、今あるディレクトリは置き換えない。外へ出るリンク、ハードリンク、特殊ファイル、setuid ビット、危険な名前や重複した名前、上限を超える結果は、path に何かが現れる前に拒否する。/etc など OS の場所の下、parents や on_conflict との併用、MCP、トンネルでは使えない。[アーカイブの展開](#アーカイブの展開)を参照。 |
| `sha256` | `archive` と一緒に必須 | 引用符付き string | — | archive と一緒に必須。アーカイブの SHA-256（16 進 64 桁）。 |
| `strip_top` | いいえ | boolean (リテラル) | `false` | archive と一緒のときだけ。アーカイブの最上位がディレクトリ一つだけのとき、その中身を path の内容にする。 |
| `max_bytes` | いいえ | integer | `1073741824` | archive と一緒のときだけ。展開後の最大バイト数。上限 17179869184（16 GiB）。 |
| `max_entries` | いいえ | integer | `100000` | archive と一緒のときだけ。エントリ数の上限。最大 1000000。 |
| `timeout_seconds` | いいえ | integer | `300` | archive と一緒のときだけ。展開の時間制限。1〜3600。 |
| `on_conflict` | いいえ | string（リテラル） | `replace` | *v1.18.0 から。* `refuse`: 対象が既に存在して異なると、`plan` が競合を報告し、`apply` は何も変更する前にこのリソースを失敗させます。[復元用のフィールド](/ja/reference/recipe-format/#復元用のフィールドv1180-から)を参照。 |
| `selinux_relabel` | いいえ | boolean（リテラル） | `false` | *v1.18.0 から。* `true` にすると、このディレクトリを読み取り専用の SELinux タイプ確認の対象にします。`audit` は現在のラベルのタイプをポリシーの既定と比べ、違いを `selinux_type` のドリフトとして報告します。同じレシピの `/usr/sbin/restorecon` の command の後、`apply` は対象パスがポリシーのタイプになったことを確かめます。ラベル自体は変更しません。[復元用のフィールド](/ja/reference/recipe-format/#復元用のフィールドv1180-から)を参照。 |

## 期待される動作

- `present`: そのディレクトリだけを作成します — `parents: true` を指定
  しない限り、親はあらかじめ存在している必要があります。
- `absent`: ディレクトリを削除します。空でないディレクトリや
  ディレクトリ以外のオブジェクトは拒否されます。
- `owner`/`group`/`mode` が省略された場合、メタデータは保持されます。

## 親ディレクトリがない場合

既定では、親ディレクトリがなければエラーになります。指定していない
ディレクトリを Sinter が勝手に作ることはありません。`parents: true` を
指定すると、そのディレクトリと、その上にある存在しないディレクトリを
すべて作成します。

```yaml
- id: data
  type: directory
  with:
    path: /srv/app/var/data
    owner: app
    group: app
    mode: "0750"
    parents: true
```

```toml
[[resources]]
id = "data"
type = "directory"
with = { path = "/srv/app/var/data", owner = "app", group = "app", mode = "0750", parents = true }
```

- `owner`、`group`、`mode` は、指定したディレクトリ（`/srv/app/var/data`）
  だけに適用されます。
- 存在しない親（`/srv/app`、`/srv/app/var`）は、モード `0755`、変更を実行する
  アカウント（`--sudo` なら root）の所有で作成されます。親に別の所有者や
  モードが必要なら、その親を `directory` リソースとして別に宣言してください。
- すでに存在する親は変更しません。モードも所有者も変えません。
- 親は上から順に 1 つずつ作成します。各段階で、その上のパスが Sinter の
  [親パスの検査](/ja/reference/resources/file/)を通ることを確認します。
  途中にファイルやシンボリックリンクがある場合や、他のアカウントが書き込める
  親がある場合は拒否し、その下には何も作りません。
- `plan` は何も作成せず、`apply` が作成するディレクトリを表示します。
- 親を作成した後の処理が失敗した場合、リソースは失敗になり、結果に作成済みの
  ディレクトリが示されます。
- `parents` は `true` か `false` で書きます（式は使えません）。`state: absent`
  では効果がなく、削除されるのは指定したディレクトリだけです。
- `file`、`template`、`link` は親ディレクトリを作成しません。その前に
  `directory` リソースを置いてください。

## アーカイブの展開

v1.25.0 から。管理対象ホスト上のアーカイブからディレクトリを作れます。通常は
[`url`](/ja/reference/resources/file/#ダウンロードurl) か `source` を使う `file` で
アーカイブを置き、`link` で使う版を示します。

```yaml
version: 1
resources:
  - id: app_archive
    type: file
    with:
      path: /opt/dist/app-1.4.tar.gz
      url: https://dl.example.com/app-1.4.tar.gz
      sha256: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
  - id: app
    type: directory
    with:
      path: /opt/app-1.4
      archive: /opt/dist/app-1.4.tar.gz
      sha256: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
      strip_top: true
      owner: root
      group: root
    depends_on: [app_archive]
  - id: app_current
    type: link
    with: { path: /opt/app, target: /opt/app-1.4 }
    depends_on: [app]
```

- **新しいディレクトリだけを作り、置き換えはしません。** アーカイブは `path` の隣の専用
  ディレクトリで複製、照合、一覧の確認、展開を行い、完成したものに一度に名前を付けます。
  失敗したときは、ディスクへの書き込みの失敗も含めて、`path` に何もありません。別の版は別のディレクトリに展開し、リンクを変えます。
  展開したファイルがディスクに書けたことを 1 つずつ確かめるため、時間はファイル数に応じて増えます。
- **2 回目からは比較します。** Sinter はディレクトリに `.sinter-unpacked` を書きます。
  アーカイブの SHA-256 と、すべての名前、内容、所有者、モード、リンクから作ったダイジェストです。
  `plan`、`apply`、`audit` はこれを計算し直します。変更・追加・削除されたファイル、別の
  アーカイブ、別の所有者やモード、記録がないことは、どれも違いとして扱います。`audit` は
  ドリフトを報告し、`plan` と `apply` は失敗して、ディレクトリはそのまま残ります。プログラムが
  書き換えるデータ（ログ、キャッシュ）は別のディレクトリに置いてください。ACL、拡張属性、
  SELinux ラベル、ファイルの時刻は比べません。毎回、全体を読みます。
- **`path` に何かが現れる前に拒否するもの:** SHA-256 の違い、絶対パスの名前と `..` を含む名前、
  ディレクトリの外へ出る（または途中で上に出る）シンボリックリンク、すべてのハードリンク、デバイスなどの特殊ファイル、
  setuid・setgid・sticky ビット、二度現れる名前、制御文字・バックスラッシュ・UTF-8 でない
  バイトを含む名前、`max_entries` を超えるエントリ、アーカイブの大きさに関係なく `max_bytes` を
  超える内容、壊れたアーカイブ。どれに当たるかを示しますが、名前は出しません。
- **所有者とモード。** すべて `owner` と `group`（既定は変更を実行するアカウント）のものになり、
  アーカイブに書かれた所有者は使いません。`mode` はそのディレクトリ自身のモードです（既定
  `0755`）。その下はアーカイブのモードから、グループとその他の書き込みを除いたものです。
- **SELinux。** すべてのディレクトリ、ファイル、リンクは、その場所に現れる前に、最終的な
  パスに対してポリシーが定めたタイプになります。ラベルは比較に含まれないため、後の `chcon` は
  変更とは扱いません。`audit` がタイプを比べるのは、そのディレクトリ自身だけです。
- **root で実行する場合、展開は権限のないアカウントが行います。** root でない場合は自分の
  アカウントが行います。
- **別のアカウントのディレクトリの下**（`/home/app` など）では、root はそのアカウントとして
  作業し、展開したものと記録はそのアカウントの所有になります。後の変更は比較で見つかりますが、
  そのアカウントは記録を書き直すこともできます。そのアカウントに変更させないディレクトリは、
  root が所有する親の下に置いてください。
- **必要なもの:** 管理対象ホストの `tar` と `gzip` または `xz`、アーカイブもう一つ分と結果が入る
  空き容量。`zip` などの形式には対応していません。
- **使えない場所:** `/etc`、`/boot`、`/usr`（`/usr/local`、`/usr/share`、`/usr/src` は除く）など
  OS の場所の下、隠しディレクトリの下、ほかのアカウントが書き込めるディレクトリの中。
  `parents`、`on_conflict` とは併用できず、MCP とトンネルでも使えません。
- 強制終了された apply は、`path` の隣に `.sinter-unpack.*` を残すことがあります。再利用は
  されないので、削除してください。

## 冪等性

完全に冪等です。

## 失敗時の動作

- 親ディレクトリが存在しない → 失敗（`parents: true` を指定した場合を除く）。
- パス中の予期しないシンボリックリンク → 変更前に拒否。

## プラットフォームに関する補足

すべての対応ターゲットに適用されます。ディレクトリ作成は
[`file`](/ja/reference/resources/file/#信頼境界) と同じ親パスの信頼境界を使います。
他者が書き込めるディレクトリの直下のディレクトリ（`parents: true` がそこに作るものも
含む）は、許可 [`writable-parent`](/ja/reference/recipe-format/#writable-parent) が
あっても拒否します。この例外はファイル全体だけが対象です。直接の親を他者が書き込める
ディレクトリは、audit が `lstat` だけで注記付きで観測します。

## 関連

[file](/ja/reference/resources/file/) ·
[link](/ja/reference/resources/link/)
