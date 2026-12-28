---
title: file
description: 通常ファイルの内容とメタデータを管理する。
---

**目的:** 通常ファイルが目的の内容・所有者・モードで存在すること、
または存在しないことを保証する。

## 書式

```yaml
- id: motd
  type: file
  with:
    path: /etc/motd
    content: "managed by sinter\n"
    mode: "0644"
    owner: root
    group: root
```

## パラメータ

| パラメータ | 必須 | 型 | デフォルト | 説明 |
|-----------|------|-----|-----------|------|
| `path` | はい | string（絶対パス） | — | 管理対象ファイルのパス。 |
| `state` | いいえ | string | `present` | `present` または `absent`。 |
| `content` | いいえ | string、または `{ secret: <path> }` | — | リテラルな内容、または暗号化されたシークレット（[sinter secrets](/ja/reference/secrets/#レシピでシークレットを使う) を参照）。`source` とは排他。 |
| `source` | いいえ | string | — | `path` にコピーするコントローラ側ファイル。相対パスはレシピファイルのディレクトリから解決されます。`content` とは排他。v1.18.0 から、実行が最初に必要としたときに読み込みごとに一度だけ読みます。上限は 16 MiB（一回の読み込みの controller ファイル全体で 64 MiB）で、切り詰めず、読み取り中に変わったものは拒否します。承認経路（`--approval`）はシンボリックリンクも拒否します。 |
| `url` | いいえ | string | — | v1.25.0 から: 管理対象ホストが内容をダウンロードする `https` のアドレス。`sha256` が必要。`content`、`source` とは排他。[ダウンロード](#ダウンロードurl)を参照。 |
| `sha256` | `url` と一緒に必須 | 引用符付き string | — | 内容の SHA-256。16 進 64 桁。 |
| `max_bytes` | いいえ | integer | `104857600`（100 MiB） | `url` と一緒のときだけ: 受け入れる最大の大きさ。上限 8 GiB。 |
| `timeout_seconds` | いいえ | integer | `300` | `url` と一緒のときだけ: ダウンロードの時間制限。1〜3600。 |
| `owner` | いいえ | string | — | 所有者名。 |
| `group` | いいえ | string | — | グループ名。 |
| `mode` | いいえ | string | — | 引用符付きの 4 桁 8 進数。例: `"0644"`。 v1.20.0 からは `item` と変数の式も可（[共通の規則](/ja/reference/resources/#共通の規約)）。 |
| `validate` | いいえ | map | — | 公開前に staging ファイルへ実行する検証コマンド（`program`、`args`、`timeout_seconds`）。（`{{ staged }}` で staging ファイルのパスを引数の中に置ける。v1.5.1 から） |
| `on_conflict` | いいえ | string（リテラル） | `replace` | *v1.18.0 から。* `refuse`: 対象が既に存在して異なると、`plan` が競合を報告し、`apply` は何も変更する前にこのリソースを失敗させます。[復元用のフィールド](/ja/reference/recipe-format/#復元用のフィールドv1180-から)を参照。 |
| `selinux_relabel` | いいえ | boolean（リテラル） | `false` | *v1.18.0 から。* `true` にすると、このファイルを読み取り専用の SELinux タイプ確認の対象にします。`audit` は現在のラベルのタイプをポリシーの既定と比べ、違いを `selinux_type` のドリフトとして報告します。同じレシピの `/usr/sbin/restorecon` の command の後、`apply` は対象パスがポリシーのタイプになったことを確かめます。ラベル自体は変更しません。[復元用のフィールド](/ja/reference/recipe-format/#復元用のフィールドv1180-から)を参照。 |
| `source_host` | いいえ | map | — | *v1.18.0 から。* `content` が秘密参照の `file` だけ。`sinter secrets restore-recipe` が SSH ホスト鍵に書きます。[復元用のフィールド](/ja/reference/recipe-format/#復元用のフィールドv1180-から)を参照。 |

## 期待される動作

- `present`: ファイルを作成または更新します。内容は rename によって
  アトミックに公開されます。`owner`/`group`/`mode` が省略された
  場合、既存のメタデータは保持されます。
- `absent`: 対象が通常ファイルであれば削除します。他のオブジェクト種別
  （ディレクトリ、シンボリックリンク、デバイス）をファイルとして
  削除することは拒否されます。
- 親ディレクトリはあらかじめ存在し、信頼境界チェックを通過する必要が
  あります。パス中の予期しないシンボリックリンクは拒否されます。
- ファイルが systemd マネージャの入力（ユニットファイル、drop-in、
  alias/mask/`.wants`/`.requires` リンク、`system.conf`）を実際に変更すると、
  それを必要とする次のサービスまたはハンドラの前、および成功した apply の
  最後に、Sinter が `systemctl daemon-reload` を自動的に実行します。
  [service](/ja/reference/resources/service/#マネージャの自動同期)を参照して
  ください。

## 公開前の検証（validate）

```yaml
- id: sshd_conf
  type: file
  with:
    path: /etc/ssh/sshd_config.d/60-app.conf
    content: "PermitRootLogin no\nMaxAuthTries 4\n"
    owner: root
    group: root
    mode: "0600"
    validate:
      program: /usr/sbin/sshd
      args: ["-t", "-f"]
      timeout_seconds: 60        # 省略可。既定 300
```

`validate` は、Sinter が内容を組み立てたがまだ公開していない **staging
ファイル**に対して検証コマンドを実行し、終了コード 0 のときだけ公開します。
コマンドは `program args... <staging ファイル>` の形で、シェルを介さず argv
のみ、操作自身の権限で実行され、本番パスを見ることはありません。各ソフトの
**適用しない**構文チェックを使ってください。

| ソフトウェア | `validate` |
|--------------|-----------|
| OpenSSH | `program: /usr/sbin/sshd`, `args: ["-t", "-f"]` |
| sudo | `program: /usr/sbin/visudo`, `args: ["-cf"]` |
| rsyslog | `program: /usr/sbin/rsyslogd`, `args: ["-N1", "-f"]` |
| Samba | `program: /usr/bin/testparm`, `args: ["-s"]` |

これらのコマンドは、staging ファイルを**単体の設定として**検査します。設定全体ではない
drop-in（`sshd_config.d/*.conf`、`rsyslog.d/*.conf`）では、drop-in が解釈できることは
示せますが、それを含む設定全体が正しいことまでは示せません。ツールが主設定と staging
ファイルをまとめて検査できるなら、そちらを使ってください（例: 下の
`httpd -t -c "Include {{ staged }}"`。v1.5.1 が必要です）。

- 非ゼロ終了・シグナル・タイムアウトのときは内容を**公開しません**。宛先は
  そのままです。タイムアウトや応答不明は indeterminate として報告されます
  （ファイルは変わりません）。
- `program` は絶対パスでなければなりません。`program`/`args` は `vars`/`facts`
  を補間できます。`sensitive` な変数から導かれる値を使うとリソースが
  sensitive になり、検証コマンドの出力は表示されません。
- `validate` を書かなければ、従来どおり公開されます。ただし v1.24.0 から、`/etc/sudoers` と
  `/etc/sudoers.d` のファイルは、その場合も `/usr/sbin/visudo -cf` で検査します。先に sudo を
  インストールしてください。

### Ubuntu 26.04 の sudoers（sudo-rs）

Ubuntu 26.04 は sudo-rs を使います。その `visudo` は、従来の sudo が受け付ける内容の一部を
拒否します。通常の規則は使えます。ユーザーとグループ、特定のコマンドへの `NOPASSWD:`、別名、
`secure_path`、`env_keep`、`use_pty`、`timestamp_timeout` などの設定です。次の内容は拒否され、
何も書き込みません。

- 最後の行の末尾に改行がない（`content` を `|` で書くか、`\n` で終える）
- sudo-rs が知らない設定（`logfile`、`log_output`、`requiretty`、`syslog`、`mailto` など）
- 正規表現、コマンドの引数のワイルドカード（最後の引数が `*` だけの場合を除く）、コマンドの
  ダイジェスト、netgroup、アドレスで指定したホスト
- `LOG_OUTPUT:`、`MAIL:` などのタグ、`TIMEOUT=`、`NOTBEFORE=`、`INTERCEPT:`、`ROLE=`
- Windows の改行、UTF-8 ではない文字

v1.25.0 からは、このような原因と、検査したのが sudo-rs であることをメッセージで示します。従来の
sudo だけが知る内容を使い続けるには、Ubuntu が代替として用意している従来の sudo に切り替えて、
もう一度 apply します。

```bash
sudo update-alternatives --set sudo /usr/bin/sudo.ws
```

切り替える間は、root のセッションを開いたままにしてください。`/etc/sudoers-rs` があると、sudo-rs は
`/etc/sudoers` の代わりにそれを読みます。Sinter はこのファイルを sudoers として管理・検査しません。

### staging ファイルを引数の中に置く（`{{ staged }}`）

`{{ staged }}` は v1.5.1 で追加されました。それより前の版は
これを式のエラー（`bare names are not allowed`）として拒否します。

検証ツールによっては、ファイルのパスを最後の別の引数ではなく、引数の一部として
渡す必要があります（`postgres` は `--config-file=PATH` の形しか受け付けません）。
staging ファイルのパスを置きたい場所に `{{ staged }}`（中括弧の内側の空白は可）と
書くと、そこが staging ファイルのパスに置き換わり、末尾にはパスを**付けません**。

```yaml
    validate:
      program: /usr/bin/postgres
      # root で postgres を実行するときは -C を第 1 引数にする
      args: ["-C", "port", "-D", "/var/lib/pgsql/data", "--config-file={{ staged }}"]
```

- `{{ staged }}` を書けるのは `validate.args` だけで、複数の引数に書けます。
  `program` に書くと読み込みのエラーになり、それ以外の場所ではプレースホルダー
  になりません（`staged` は変数ではありません）。
- コマンドは引き続き argv だけで実行され、プレースホルダーがシェルを持ち込むことは
  ありません。`\{{ staged }}` は `{{ staged }}` という文字列そのものです。
- 引数に補間した値がプレースホルダーを作り出すことはできません。

| ソフトウェア | `validate` |
|--------------|-----------|
| PostgreSQL（`postgresql.conf` または `conf.d` の drop-in） | `program: /usr/bin/postgres`, `args: ["-C", "port", "-D", "<データディレクトリ>", "--config-file={{ staged }}"]`（PGDG は `/usr/pgsql-17/bin/postgres`） |
| Apache httpd（`conf.d` のファイルを、設定全体と合わせて検証） | `program: /usr/sbin/httpd`, `args: ["-t", "-c", "Include {{ staged }}"]` |

## ダウンロード（`url`）

v1.25.0 から。管理対象ホスト自身がファイルをダウンロードし、SHA-256 がレシピの値と一致した
ときだけ受け入れます。

```yaml
- id: exporter_archive
  type: file
  with:
    path: /opt/dist/node_exporter-1.9.1.tar.gz
    url: https://dl.example.com/node_exporter-1.9.1.linux-amd64.tar.gz
    sha256: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    max_bytes: 52428800
    owner: root
    group: root
    mode: "0644"
```

- **今あるファイルの SHA-256 が同じなら、何もダウンロードしません。** サーバーにも接続しません。
  別の版を入れるときは `url` と `sha256` を一緒に変えます。
- **`plan` と `audit` はダウンロードしません。** 今あるファイルを `sha256` と比べます。`plan` は
  アドレス、ダイジェスト、上限を示します。サーバーにファイルがあるかは `apply` で初めて分かります。
- **失敗しても何も変わりません。** 内容が違う、大きすぎる、エラーの状態コード、切断、時間切れの
  どれでも今あるファイルは残り、理由が示されます。内容は配置先の隣の専用ディレクトリに書かれ、
  所有者とモードが付いた状態で一度に置き換わります。`validate`、`on_conflict`、バックアップは
  ほかのファイルと同じです。両方のファイルが入る空き容量が必要です。
- **`https` だけです。** リダイレクト（最大 5 回）の先も同じで、TLS 1.2 以降を使います。証明書は
  管理対象ホストの信頼ストアで検証し、無効にはできません。私設 CA の証明書は先にそこへ入れます。
- **管理対象ホストに `/usr/bin/curl`**（パッケージ `curl`）と、サーバーへの直接の経路が必要です。
  ホストのプロキシ変数と `.curlrc` は無視します。プロキシには対応していません。root で実行する
  場合、`curl` は権限のないアカウントで動きます。試行は 1 回です。ホストからサーバーに届かない
  ときは、コントローラでダウンロードして `source` を使います。
- **認証情報は使えません。** URL はホストのプロセス一覧と出力に見えるため、ユーザー名、パスワード、
  クエリ（`?`）、フラグメントを含むもの、`sensitive` な値から作ったものは拒否します。URL のパスに
  含まれる秘密は Sinter には見分けられません。そのようなアドレスは使わないでください。
- **パッケージマネージャの設定には使えません**（`/etc/yum.repos.d`、`/etc/apt` など、信頼する
  パッケージを決めるもの）。内容が `plan` の時点で分かっている必要があるためです。MCP と
  トンネルでも使えません。
- `url` と `sha256` には変数と facts を使えます（版やアーキテクチャなど）。

## シークレットの内容

```yaml
- id: api_key
  type: file
  with:
    path: /etc/app/api.key
    content: { secret: secrets/api.key.age }
    owner: root
    group: root
```

ファイルのバイト列は、レシピのテキストではなく、リポジトリ内の暗号化された
[age](https://age-encryption.org/v1) ファイルから取られます。ファイルは
[`sinter secrets encrypt`](/ja/reference/secrets/) で作ります。要点は次のとおりです。
完全な契約（identity の探索、パスフレーズ、制限）は
[sinter secrets](/ja/reference/secrets/#レシピでシークレットを使う) にあります。

- **参照。** その参照を含むレシピファイルのディレクトリ（include されたレシピならそのレシピ
  自身のディレクトリ）を基準とする、静的な**相対**パスで、作業ディレクトリは基準に
  なりません。拒否されるもの: 絶対パス、`.`・`..`・空の要素、バックスラッシュ、制御文字、
  `{{ }}` 補間、そのディレクトリ以下のシンボリックリンク、通常ファイルではない対象、厳密に
  `{ secret: <path> }` ではない値。`content` と `source` は引き続き排他です。参照を
  受け付けるのは `file.content`、`user.password_hash`、`postgresql_role.password_verifier` だけです。
- **`validate`** は、参照と、ファイルが正しい age ファイルであることだけを確認します。
  復号はせず、鍵も要りません。
- **`plan`、`apply`、`audit`** はシークレットをメモリ上で復号し、ターゲットと SHA-256 で
  比較し、**正確なバイト列**として公開します（バイナリ、NUL バイト、末尾改行がない
  状態も保たれます。最大 16 MiB）。コントローラ上に平文の一時ファイルは作られず、
  内容はコマンドラインではなく標準入力でターゲットに届きます。
- **常に sensitive** です（`sensitive:` の指定に関わらず）。内容の diff は伏せられ、診断も
  伏せられ、**新規**ファイルの既定モードは `0600` です（既存ファイルは、宣言しない限り
  メタデータを保持します）。
- **鍵がなければ変更しない（フェイルクローズ）。** identity が使えない（または
  パスフレーズを入力できない）場合、`plan` は失敗し（終了コード 4）、`apply` はそのリソースを
  失敗させて実行を止め、apply が部分的なファイルを書くことはありません。`audit` は
  ターゲットにファイルが存在すれば `ERROR`、なければ `DRIFT` を報告します。`state: absent` は鍵を必要としません。原因は
  標準エラーに 1 度だけ出力され、レポート自体は伏せられたままです。何かが変わる前に
  鍵の不在を知るため、先に `plan` を実行してください。
- **制限。** 1 つのシークレットは 16 MiB まで。書き込みは 300 秒のコマンド期限内に完了する
  必要があります（[制限](/ja/reference/secrets/#制限)を参照）。MCP のマニフェスト系ツールは
  シークレット参照を拒否します（[Core MCP](/ja/reference/mcp/) を参照）。

## 冪等性

完全に冪等です — すでに一致している content、mode、所有者に対して
変更は行われません。

## 失敗時の動作

- 安全でない親パスや予期しないシンボリックリンク → 変更前に失敗。
- Sinter が保持できない非対応のセキュリティメタデータ（ACL/xattr/
  SELinux コンテキスト）は、暗黙の喪失ではなく拒否となります。
- **SELinux のタイプ**（*v1.25.0 から*。以前の版では親ディレクトリのタイプのまま）。
  **新しく**作るファイル、ディレクトリ、リンクは、どのリソース型が作るものも、ホストの
  ポリシーがそのパスに定めたタイプになります。`semanage fcontext` のローカルの規則も含みます。
  ファイルは、そのパスに現れる前に正しいタイプになっています。宣言は不要で、SELinux のない
  ホストでは何も変わりません。**既にある**ものは、`chcon` で付けたものも含めてラベルを
  保ちます。Sinter は `restorecon` を実行しません。タイプが分からない、または付けられない
  ときは、結果に注記が出ます。`audit` は、管理するパスのタイプがポリシーと違うものを
  すべて示します（[`selinux_type`](/ja/reference/cli/#selinux_type)）。
- **停電**（*v1.25.0 から*）: 新しいファイルがその名前になる前に、内容をディスクに書き終えます。
  そのため、既にあったファイルの内容は、停電の後も古いものか新しいもののどちらかで、空や途中までには
  なりません。どちらになるかは約束しません。直前の数秒の変更は、Sinter が完了と報告したものでも
  失われることがあります。停電の後は、もう一度 `apply` してください。
- diff 出力は内容の変更を表示しますが、リソースまたは内容が
  sensitive の場合は `redacted` と表示されます。
- 鍵が使えない `content: { secret: … }` は、変更前に失敗します
  （[シークレットの内容](#シークレットの内容)を参照）。

## 信頼境界

すべての対応ターゲットに適用されます。管理対象のパスは、Sinter が受け入れた
親パスの連鎖を通してのみ観測され、推測せずに拒否します。

- 親は実ディレクトリであり、root（`--sudo` を使わない場合は接続ユーザー）が
  所有し、グループ/その他書き込み不可でなければなりません。ただし共有
  ディレクトリは除きます。パスは第三のアカウントが所有するディレクトリを
  横断してはなりません。
- **共有ディレクトリ**（`/tmp`、`/var/tmp`）: 誰でも書き込めるディレクトリでも、
  root 所有（`--sudo` を使わない場合は接続ユーザー所有も可）で **スティッキー
  ビット** を持つ場合は親として受け入れられます。その中で Sinter は root 所有の
  エントリだけを管理します。新しいファイルは排他的に作成されます — 内容・所有者・
  モード・拡張属性はプライベートなステージングファイルに固定し、最終パスへ
  ハードリンクします — ため、他のアカウントが先に取った名前を置き換えることは
  ありません（リソースは失敗し、再実行で収束します）。`/tmp` 直下で別アカウントの
  ディレクトリ配下の場合、操作はそのアカウントとして実行されますが、レシピが
  `owner` をそのアカウントに設定している場合に限られます。それ以外は `plan` と
  `apply` で拒否されます。
- **root が非特権アカウントのディレクトリを管理する場合**（root ログインまたは
  `--sudo`）: `/home/alice/page` のようなパスは、最初の信頼できない祖先が
  非特権アカウントの通常のディレクトリ（グループ/その他書き込み不可、ACL なし、
  その配下に第三のアカウント所有物なし、シンボリックリンクなし）であるときに
  受け入れられます。そこでのファイル操作はそのアカウントとして実行され
  （`setpriv`、ケイパビリティは剥奪）、そのアカウントのツリーを使って root に
  別の場所へ書き込ませることはできません。この場合、ターゲットに `setpriv`
  （util-linux）が必要です。
- **setgid ディレクトリ**: setgid ビットを持つディレクトリへの `file` または
  `link` のステージングは、何かを書き込む前に拒否されます（そこで作成した
  ディレクトリはグループを継承するため、Sinter は自分のものだと証明できません）。
  ディレクトリ、メタデータのみの変更、削除は従来どおり管理されます。
- スティッキービットなしで誰でも書き込めるディレクトリ、別アカウント所有の
  共有ディレクトリ、別アカウントのツリー内の共有ディレクトリは拒否されたままです。
- **許可のある書き込み可能ディレクトリ**: スティッキービットなしで他者が書き込める
  ディレクトリについて、リソースが
  [`accept_risk: [writable-parent]`](/ja/reference/recipe-format/#writable-parent) を
  宣言し、実行が `--accept-risk writable-parent` で有効にできます。root で実行すると、ファイル全体の作成・置換・削除に限り、直接の親として
  受け入れます。所有者・グループ・モードだけの変更と `validate` はそこでは拒否したままで、
  既存のファイルは root 所有・ハードリンク 1 つ・256 KiB 以下（読むときにも同じファイル）
  でなければならず、結果にはすべてそのディレクトリの注記が付きます。そこにあるファイルの
  既存の内容を plan は決して表示しません（大きさと "content diff not shown: …" という注記
  だけ）。他のアカウントが任意のファイルをその名前に改名できたかもしれないからです。
- **audit** は、問題が「他者が書き込める直接の親」だけであるパスを（列挙の有無に
  かかわらず）リンクをたどらずに観測し（`lstat` と、一致しなければならない 2 回の
  `lstat` の間に `dd iflag=nofollow` で最大 256 KiB まで読んだ内容）、注記付きで
  compliant または drift を報告します。それ以外はすべてエラーのままです。

## 関連

[template](/ja/reference/resources/template/) ·
[directory](/ja/reference/resources/directory/) ·
[link](/ja/reference/resources/link/)
