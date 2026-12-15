---
title: user
description: ローカルの Linux ユーザーを存在（または不在）させ、uid・プライマリグループ・シェル・ホーム記録・補助グループを宣言する。
---

**目的:** **ローカル**の Linux ユーザー（`/etc/passwd`）を宣言する。存在
（`present`）または不在（`absent`）、そして指定した項目 — uid、プライマリ
グループ、シェル、ホームディレクトリの記録、補助グループ — だけを対象と
します。指定しない項目は変更も監査もされません。

## 書式

```yaml
- id: app_group
  type: group
  with:
    name: app
    gid: 990
    system: true

- id: app_user
  type: user
  depends_on: [app_group]
  with:
    name: app
    uid: 990
    group: app
    groups: [systemd-journal]
    shell: /usr/sbin/nologin
    home: /var/lib/app
    system: true

- id: app_state
  type: directory
  depends_on: [app_user]
  with:
    path: /var/lib/app
    owner: app
    group: app
    mode: "0750"
```

## パラメータ

| パラメータ | 必須 | 型 | デフォルト | 説明 |
|-----------|------|-----|-----------|------|
| `name` | はい | string | — | ユーザー名。静的。`[A-Za-z_][A-Za-z0-9_-]*`、最大 32 文字。ASCII の大文字は書いたとおりに保持し、小文字にはしません。`OpsAdmin` と `opsadmin` は別のアカウントです。対象 OS が大文字を受け付けるかは OS 側の規則で、拒否された場合はそのまま報告します（`--badname` は付けません）。 |
| `state` | いいえ | string | `present` | `present` または `absent`。 |
| `uid` | いいえ | integer | 管理しない | 必須の uid（1〜4294967294）。`0` は不可。 |
| `group` | いいえ | string | 管理しない | プライマリグループ（**名前**で指定）。事前に存在している必要があります（依存関係を参照）。 |
| `groups` | いいえ | string のリスト | 管理しない | 補助グループ（名前）。**追加のみ**: ユーザーをこれらに追加し、どのグループからも削除しません。プライマリグループを重複して指定できません。 |
| `groups_absent` | いいえ | string のリスト | 管理しない | *v1.19.0 から、未公開。* ユーザーを所属**させない**補助グループ（名前）。外すのはここに挙げたグループだけです（[補助グループからの削除](#補助グループからの削除)を参照）。`[]` は何も外しません。プライマリグループや `groups` と同じ名前は指定できません。 |
| `shell` | いいえ | string | 管理しない | ログインシェルの絶対パス（`/usr/sbin/nologin`）。`/etc/shells` との照合は行いません。パスの規則は `home` と同じです。 |
| `home` | いいえ | string | 管理しない | ホームディレクトリとして記録する絶対パス。**記録のみ**を設定し、作成も移動も行いません。[パスの規則](#home-と-shell-のパスの規則)を参照。 |
| `create_home` | いいえ | boolean | `false` | ホームディレクトリを作成（`useradd -m`）。作成時のみ有効。`false` のときは `-M` を明示的に渡します。 |
| `system` | いいえ | boolean | `false` | システムユーザーとして作成（`useradd --system`）。作成時のみ有効で、監査も後からの変更もしません。 |
| `password_hash` | いいえ | `{ secret: <path> }` | 管理しない | パスワードの**ハッシュ**（パスワード自体ではない）。暗号化シークレットとして保持します。[パスワードハッシュ](#パスワードハッシュ)を参照。 |
| `password_locked` | いいえ | boolean（リテラル） | 管理しない | *v1.18.0 から。* `password_hash` が必要。`true`: アカウントを最終的にロック状態にします。Sinter はロックを解除しません。[復元用のフィールド](/ja/reference/recipe-format/#復元用のフィールドv1180-から)を参照。 |
| `password_aging` | いいえ | map | 管理しない | *v1.18.0 から。* `password_hash` が必要。shadow の欄 3–8（`last_change`、`min_days`、`max_days`、`warn_days`、`inactive_days`、`expire_date`）を失効の柵のもとで適用します。現時点では Rocky Linux 10 aarch64 だけ。[復元用のフィールド](/ja/reference/recipe-format/#復元用のフィールドv1180-から)を参照。 |

未知のフィールドはスキーマエラーです。平文のパスワード、SSH 鍵、
`move_home`、`remove_home`、`force`、`non_unique` のフィールドはありません。
これらはこのリソースの対象外です。

### `home` と `shell` のパスの規則

どちらもコロン区切りの `/etc/passwd` レコードに保存されるため、同じ規則が適用されます。
`/` そのものではない絶対パスで、空・`.`・`..` の要素、連続または末尾の `/`、NUL、
`:` や `,`、制御文字を含みません。規則に反するリテラルはスキーマエラーです（`validate` が
失敗します）。`{{ }}` 補間を使う値は評価後に検査され、結果が不正ならコマンドを実行する前に
エラーになります。どちらの場合も、アカウントが黙って変更されることはありません。

項目を宣言しない場合、作成時にはディストリビューション既定の `useradd` が
適用されます（たとえば `group` を省略すると同名のプライベートグループ。同名のグループがすでにある場合、または `group` の依存先が作る場合は、拒否して `group:` の宣言を求めます）。
ホームディレクトリ自体は [`directory`](/ja/reference/resources/directory/)
リソースで管理してください。

## 期待される動作

- **ローカルのみ。** ユーザーは `getent -s files passwd` で観測します。別の
  ID ソースだけが提供するユーザーは**エラー**です。それを覆い隠すローカル
  ユーザーを作ることはありません。`group`/`groups` に指定したグループも同様
  です。
- `present` でユーザーがいない → `useradd` を 1 回
  （`[--system] [-u uid] [-g group] [-G g1,g2] [-s shell] [-d home] (-m|-M) name`）。
  別のローカルユーザーが使用中の `uid` での作成は拒否されます。
- `present` でユーザーがいる → 最大 1 回の `usermod`
  （`-g`、`-s`、`-d`、足りないグループだけの `-a -G`）。`-m` は渡さないため、
  **ホームディレクトリは移動しません**。
- **既存ユーザーの uid 不一致は拒否**され、修復されません（`usermod -u` は
  ホーム外のファイルの所有者を直しません）。`audit` は `uid` の `DRIFT` を
  報告します。
- `groups` による補助グループのメンバーシップは**追加のみ**です。すでに所属
  しているグループや宣言していないグループには触れません。完全一致（exact）
  には対応していません。外すのは `groups_absent` に挙げたグループだけです
  （下記）。
- `absent` でユーザーがいる → `-r` も `-f` もなしの `userdel name`。ホーム
  ディレクトリとメールスプールは残り、その uid が所有するファイルも残ります
  （結果に明記されます。ファイルシステムは検索しません）。ディストリ
  ビューションの `userdel` が同名のプライベートグループも削除した場合は、
  その旨が結果に記載されます。`root`、uid 0、この実行が使うアカウント、
  セッションを実行・接続しているアカウントは拒否されます。実行中のプロセスが
  あるユーザーでは `userdel`/`usermod` が失敗し、失敗として報告されます。

## 補助グループからの削除

*v1.19.0 から、未公開。スクリプト化された fake ターゲットでのみ検証しており、
実機では未検証です。* `groups_absent` には、ユーザーを所属させない補助グループを
挙げます。

```yaml
- id: app_user
  type: user
  with:
    name: app
    groups: [app-readers]
    groups_absent: [legacy-admins]
```

- 変更するのは挙げたグループだけです。`groups` の「追加のみ」の意味は変わらず、
  「すべてのグループから外す」機能はありません。`groups_absent: []` は宣言しない
  のと同じです。
- 挙げたグループのうちユーザーが所属しているものごとに
  `/usr/bin/gpasswd -d USER GROUP` を 1 回ずつ、ほかの項目の `usermod`（従来どおり
  最大 1 回）より先に実行します。所属していないグループや存在しないグループは
  変更不要で、何も実行しません。2 回目の apply ではコマンドを実行しません。
- 名前はバイト単位で比較します（`Wheel` と `wheel` は別のグループ）。各名前は
  `groups` と同じ規則に従います。重複、`groups` と同じ名前、宣言した `group`、
  `state: absent` との併用はエラーです（リテラルは `validate` で、補間した値は
  評価後に）。
- コマンドを実行する前に**拒否**するもの: ユーザーの現在のプライマリグループ
  （gid が一致）を挙げた場合（member の記載を消しても gid による所属が残るため）、
  `root`、uid 0、この実行が使うアカウント、セッションを実行・接続している
  アカウントからの削除、別の ID ソース（NSS）だけが提供するグループ、
  `/usr/bin/gpasswd` がないターゲット。
- ユーザーが変更され、リテラルの `groups_absent` に特権グループの一覧
  （`wheel`、`sudo`、`docker` など）のグループがある場合は、`plan` と `apply` に
  型付きの警告 `privileged_membership_removed` を固定のグループ名だけで出します
  （バイト単位で比較するので `Wheel` は `wheel` ではありません）。
- ドリフトの項目は `groups_absent` です（`member of: …` → `not a member of: …`）。
  `audit` は所属していれば `DRIFT`、所属していないか存在しないグループなら
  準拠、NSS だけのグループなら `ERROR` を報告します。`plan` と `audit` は
  アカウントを変更しません。
- 削除は最初の失敗で止まります。一部だけ成功した場合も失敗（成功ではない）と
  して報告し、元に戻さず、再試行も所属の再追加もしません。apply を再実行すれば
  収束します。コマンドの後でアカウントを再観測し、所属が残っていれば検証失敗
  です。
- 削除が失敗したとき、削除の後で同じリソースの後続の手順（`usermod`、
  パスワード、有効期限の fence）が失敗したとき、または結果を検証できなかったときは、各グループの
  所属を読み取り専用で再観測し（同じ `getent` の照会）、コマンドの結果とは
  分けて報告します。JSON のリソースオブジェクトに `groups_absent_observation`
  が付きます（グループごとに `command` が `succeeded`/`failed`/`indeterminate`/
  `not_run`、`observed` が `not_member`/`member`/`unknown`）。注記にも同じ
  内容を書きます（sensitive なリソースでは数だけで、グループ名は
  `"<redacted>"`）。終了コードだけでグループを外したとは報告しません。再観測に
  失敗したグループは `unknown` で、change は削除を観測できたときだけ `changed`
  です。失敗は失敗のままです（`apply_failed`、終了コード 5。コマンドが完了
  しなかったときは `indeterminate`、終了コード 6）。
- `groups_absent` は MCP トンネル経由では拒否されます。ターミナルから適用して
  ください。

## パスワードハッシュ

`password_hash` には[暗号化シークレット](/ja/reference/secrets/#レシピでシークレットを使う)が必要です。

```yaml
- id: app_user
  type: user
  with:
    name: app
    password_hash: { secret: secrets/app-password-hash.age }
```

Sinter は平文のパスワードを見ず、`password` フィールドもありません。手元のツール
（`mkpasswd -m sha-512`、`openssl passwd -6` など）でハッシュを作り、その 1 行を
`sinter secrets encrypt` で保存して参照します。**ハッシュは秘密情報**
（オフラインで解読され得る）なので、レシピには書かず、表示もしません。

- **受け付ける値:** `$y$`（yescrypt）または `$6$`（sha512crypt）のハッシュ 1 つだけ
  （`$6$[rounds=N$]salt$hash`、N は 1000〜999999999）、256 バイト以下。文字は
  `[./0-9A-Za-z]` のみ、末尾の改行は 1 つまで。それ以外（DES、`$1$`、`$5$`、bcrypt、平文のパスワード、余分な
  空白、先頭の `!` や `*`）は値を表示せずに拒否します。
- **salt:** `$6$` の salt は `[./0-9A-Za-z]` の 1〜16 文字で、crypt(5) より厳格です。
  `openssl passwd -6 -salt 'my_salt'` で作ったハッシュは拒否されるため、salt はツールに
  生成させてください。
- **EL9:** RHEL / Rocky / AlmaLinux 9 では `$y$` を拒否します（shadow-utils と libxcrypt が
  yescrypt なしでビルドされているため）。`$6$` を使ってください。他のプラットフォームは
  確認しません。yescrypt を検証できないディストリビューション（サポート対象より古いもの）
  では `$y$` ハッシュは保存されてもログインできません。
- **root 権限が必要です。** `/etc/shadow` は root だけが読めます。root として、
  または `--sudo` で実行してください（root ログインは `--sudo` 不要です）。非 root
  ユーザーで `--sudo` がないと `plan` / `apply` / `audit` は失敗し（`audit` は
  `ERROR`）、「変更なし」とは決して報告しません。この確認の前にシークレットは開きません。
- **常に sensitive**（`sensitive:` の指定に関わらず）で、これは**リソース全体**に及び、
  パスワードだけではありません。plan の差分は伏せられ、ノートとエラーは固定文（アカウント名は
  `[redacted]` と表示され、拒否の理由は一般的な文言）で、ツールの stderr は出しません。
  `audit` はドリフトした項目（`uid`、`shell`、`groups`、`password_hash` など）の名前は示しますが、
  **すべて**の項目で両側が `[redacted]` になり、値は出ません。したがって `password_hash` を
  宣言したユーザーでは、観測値・宣言値の id、パス、グループ名はどの出力にも現れません。
- **`validate` は復号しません。** 参照と age ファイルの存在だけを確認します。`plan` /
  `apply` / `audit` は [`sinter secrets`](/ja/reference/secrets/) と同じ identity 探索で
  復号します。鍵が使えなければそのリソースは失敗し（`audit` は `ERROR`）、「変更なし」には
  なりません。
- **`state: absent` とは併用できません**（スキーマエラー）。

適用と観測の方法:

- 保存されているフィールドは、`sudo` 配下の `getent -s files shadow <name>` で読み、
  宣言したハッシュと**メモリ上で**比較します。先頭の `!`（ロック）は比較で無視するため、
  宣言したハッシュをすでに持つロック済みのアカウントは準拠とみなされ、ロックされたままです。
  shadow レコードが読めない・ない、またはローカルファイルにないアカウントはエラーです。
- 不一致のときだけ、`sudo -n` 配下で `/usr/sbin/chpasswd -e` を実行し、`name:hash` を
  **標準入力**で渡します（コマンドラインには載せず、`usermod -p` もシェルも使いません）。
  ハッシュがすでに一致していれば何も書きません。書き込みのたびに最終変更日（パスワード
  エージング）が更新されます。
- 新しいユーザーは先に作成（`useradd`）してからパスワードを設定します。アカウントを
  作成・変更した後でパスワードの設定が失敗した場合は、その旨を結果に示します
  （change は `changed`、失敗）。再実行で完了します。
- **宣言したハッシュは強制されます**: ユーザーが変更したパスワードは次の `apply` で
  置き換えられます。
- **ロックされたアカウント:** *異なる*ハッシュでロックされたアカウント（`!<hash>`）は
  **拒否**します。`chpasswd -e` はフィールドを置き換え、黙ってロックを解除してしまうため
  です。v1.18.0 からは、`password_locked: true` なら失効の柵のもとでハッシュを
  設定してロックを保ち、`password_locked: false` でもロックは解除しません
  （[復元用のフィールド](/ja/reference/recipe-format/#復元用のフィールドv1180-から)を参照）。
  パスワードが全くない状態（空のフィールド、`!`、
  `!!`、`*`、`!*` などのマーカー）には、そのままハッシュを設定します。つまり `!!` のアカウントは
  パスワードが有効になります。
- コントローラは比較のため、アカウントの*現在の*ハッシュを一時的にメモリに保持します。
  これは宣言したハッシュと同じく秘密情報であり、隠さず文書化しています。この
  `password_hash` の動作は 2026-10-04 に実機受入検証されました（Ubuntu 26.04
  の `sudo-rs` を含む）。[対応プラットフォーム](/ja/compatibility/platforms/#未リリースのシークレット機能の実機受入検証)を参照。

## 依存関係

依存関係は明示的です。推測は行いません。参照の解決が保留されるのは、アカウントを作る
リソースが、依存する側のリソース自身の `depends_on` に**直接**挙げられていて、その
`state` が `present`（既定）と評価される場合だけです。ほかの依存関係の連鎖を介してしか
たどれないリソースや、`absent` のリソースが作るアカウントは考慮されず、未知のアカウントの
plan エラーはそのままです。保留は `plan` だけにあり、`apply` は依存関係の順に実行して
アカウントを実際に検索します。

- `group`/`groups` が `group` リソースで作られるグループを指す場合、その
  リソースを自身の `depends_on` に挙げる必要があります。`plan` では、そのような
  ユーザーは失敗せず**保留**（apply まで unknown）され、それに依存する
  すべても同様です。依存関係のないグループ欠落は、その旨を示す plan エラー
  です。
- `owner`/`group` が `user`/`group` リソースで作られるアカウントを指す
  `file`・`directory`・`template` は、そのリソースを自身の `depends_on` に
  挙げていれば `plan` で保留されます。`depends_on` がなければ、まだ存在しない
  所有者の plan は従来どおり未知のアカウントのエラーで失敗します。

## 冪等性

宣言したすべての項目に一致するユーザーは何も変更しません。収束後の 2 回目の
`apply` は `useradd`/`usermod`/`userdel` を実行しません。

## audit

`audit` は宣言した項目 — `state`、`uid`、`group`、`groups`、`groups_absent`、`shell`、`home`、
`password_hash` — を個別にドリフトとして報告します。通常のユーザーでは値を表示しますが、
`password_hash` を持つユーザー（常に sensitive）では、すべての項目で両側が `[redacted]` になり、
`password_hash` には値がありません。別の ID ソースだけが提供するアカウントは
`ERROR` です。`create_home` と `system` は作成時のオプションで、監査されません。

## 失敗時の動作

- アカウントコマンドの失敗は、変更の*可能性あり*・検証不明の失敗です。失敗した
  コマンドの後は再観測しません。終了コード 0 の場合は再観測し、宣言した状態に
  ならなければ検証失敗です。
- 拒否（番号振り直し、保護対象アカウント、使用中の ID、グループ欠落、外部
  提供のアカウント、プライマリグループの削除）はコマンド実行前に行われ、`plan` では plan エラーです。
- 失敗したユーザーに依存するリソースは実行されません。

## プラットフォームに関する補足

`/usr/sbin/useradd`、`usermod`、`userdel`、`chpasswd`、`getent` と（`groups_absent` では）
`/usr/bin/gpasswd` を argv のみ・シェルなしで使います。上記の `password_hash` の動作は 2026-10-04 に Ubuntu 24.04 / 26.04、
Rocky Linux・RHEL・AlmaLinux 9 / 10 の実機で受入検証されました。このリソースの
`useradd` / `usermod` / `userdel` の各次元は実機では検証しておらず、スクリプト
化された fake ターゲットでのみ立証されています。`groups_absent` も同様で、
`gpasswd` のパス、所属していないときの終了コード、`--` を受け付けるか、
`/etc/gshadow` の更新、lock が競合したときの動作は実機で検証していません。

## 関連

[group](/ja/reference/resources/group/) ·
[directory](/ja/reference/resources/directory/) ·
[リソース](/ja/concepts/resources/)
