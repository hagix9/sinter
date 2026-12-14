---
title: 移行と復旧（暗号化収集と復元）
description: 既存サーバーから指定したファイル・ディレクトリ・パスワードハッシュを sinter discover で 1 つの age 暗号化成果物に収集し、sinter secrets restore-recipe と plan・apply・audit で同じサーバーまたは別のサーバーへ復元します。
---

*v1.18.0 の新機能（公開済み）。公開している linux-x86_64 版では、暗号化収集と失効の柵は、どの対応 OS でも拒否します。[対応プラットフォーム](#対応プラットフォーム) を参照してください。* 暗号化収集と復元は、
稼働中の既存サーバーを Sinter の管理下に取り込み、必要なもの（設定、アプリケーションの
秘密情報、SSH のユーザー鍵、選択したパスワードハッシュ、同じサーバーに限り SSH
ホスト鍵）を新しいサーバーや再構築したサーバーへ移すための機能です。収集したものは
すべて **1 つの age 暗号化成果物** に入ります。復元では成果物から **レシピ候補** を作り、
内容を確認してから通常の `plan`・`apply`・`audit` で適用します。

:::caution[ローカル CLI 専用]
秘密情報の収集と復元は、**コントローラ上で管理者がローカル CLI で明示的に実行する
場合だけ** 行えます（`sinter discover --secrets …` と `sinter secrets inspect` /
`restore-recipe`）。**MCP、ドキュメント WebMCP、`sinter serve`、ChatGPT トンネル、
Tunnel apply からは利用できません**。復元レシピ（秘密参照を含む）は MCP とトンネルで
拒否されます。この機能によって、これらの経路の権限が広がることはありません。
:::

## この機能の範囲

- 指定したファイルとディレクトリ、および指定したローカルユーザーのパスワードハッシュを
  扱う **汎用** の収集機能です。製品ごとの専用収集機能はありません。`/etc/nginx/`、
  `/etc/letsencrypt/…`、`/opt/myapp/config.toml`、`~/.ssh/` も同じオプションで扱います。
- **バックアップ製品ではありません**。**データベースの整合性のあるバックアップでも、
  稼働中サーバーの時点スナップショットでもありません**。ファイルは 1 つずつ順に読む
  ため、実行中に作成・削除されたファイルが入るかどうかは保証されず、稼働中の
  データベースの整合性も取りません。ディスクイメージやベアメタル復旧でもありません。
  データベースや大きなアーカイブは専用のツールで移してください。
- 生成されるレシピは **候補** です。自動では何も適用されず、収集元のホストも変更
  しません（discover は読み取り専用の接続で動きます）。

## 既定では秘密情報を収集しない

`--secrets` を付けない `sinter discover` の動作は従来どおりで、平文の discover が秘密の
内容を出力することはありません（[discover](/ja/reference/cli/#discoverv1150-から) を参照）。
暗号化収集は別の明示的なモード（`--secrets encrypt`）で、その場合も次のとおりです。

- 読むのは指定したファイル、ディレクトリ、ローカルアカウントだけです
  （`--include-secret`、`--include-password-hash`）。
- **SSH 秘密鍵**（および Sinter が秘密鍵と判定するもの）は **`--allow-private-keys`**
  がある場合だけ収集します。個別ファイルの指定（`/home/alice/.ssh/id_ed25519`）でも
  ディレクトリ全体の指定（`/home/alice/.ssh/`）でも同じです。許可がなければ、明示した
  鍵は接続前に実行を拒否し、ディレクトリ内で見つかった鍵は除外して一覧に出します。
  `--allow-private-keys` には root でのログインか `--sudo` が必要です（sshd のホスト鍵の
  集合を `sshd -T` で読むため。[SSH ホスト鍵](#ssh-ホスト鍵同じサーバーに限る) を参照）。
  Sinter が秘密鍵と判定できるもの、できないものは
  [鍵の検出とその限界](#鍵の検出とその限界) にまとめています。
- **SSH ホスト秘密鍵**（`/etc/ssh/ssh_host_*_key`）には **追加の** 許可
  `--allow-host-keys` が必要で、`--allow-private-keys` と `--secret-purpose restore`
  も要ります（[SSH ホスト鍵](#ssh-ホスト鍵同じサーバーに限る) を参照）。
- 暗号化収集では毎回 **端末で確認** します（`/dev/tty`。標準入力は使いません）。
  ホストラベル、SSH ホスト鍵の指紋、用途、許可、見つかった秘密鍵・ホスト鍵のパス、
  全ユーザー、recipient の全文、出力先を表示し、`yes` と各 recipient の末尾 8 文字を
  入力します。`--yes` も非対話モードもありません。

**収集時の許可と復元時の許可は別です。** `--allow-private-keys` 付きで収集した
成果物でも、`restore-recipe` に改めて `--allow-private-keys` を付けなければ秘密鍵の
エントリは出力されません（`--allow-host-keys` も同じ）。復元で収集時の許可を広げる
ことはできません。

## 平文の扱い

- **暗号化はコントローラのメモリ上で** 行い、指定した recipient 宛ての標準の `age`
  形式にします。管理対象ホストには **age のインストールは不要** で、**鍵も渡しません**。
  age の identity（秘密鍵）がホストへ送られることはありません。ホストは既存の SSH
  接続（ホスト鍵は厳格に検査）を通じて固定の読み取りコマンドで読み、シンボリック
  リンクはたどりません。
- **平文の一時ファイルはどこにも作りません**（ホストにも、コントローラにも、`TMPDIR`
  にも）。失敗したときに **平文へフォールバックすることもありません**。コントローラの
  ディスクに書くのは暗号文だけで、出力ディレクトリ内の `.sinter-tmp-<pid>-<nanos>` を
  既存ファイルを置き換えずに最終名で公開するか、失敗時に削除します。
- 平文を標準出力、ログ、JSON、diff、エラー、記録に出しません。失敗・除外した
  エントリのパスは端末（stderr）と暗号化の内側にだけ出し、平文のファイルには書きません。
- コントローラで保持する平文は 1 エントリ（最大 16 MiB）ずつで、使い終わると消去
  します。メモリはディスクではありません。スワップ、ハイバネーション、クラッシュ
  ダンプへの対策は限定的です（コアダンプ無効、Linux では dump 不可）。コントローラでは
  暗号化スワップを使い、ハイバネーションを使わないでください。
- 収集のためにターゲットへ書き込むことはありませんが、ターゲット側の記録機能が平文を
  残す可能性があります。最初の秘密の読み取りの前に（`--secrets encrypt` の場合）セッションの
  記録を検査し、記録が見つかった場合 **または記録がないと判断できない場合** は exit 3 で
  止まり、何も読みません。
  - 接続アカウント（root でログインした場合は root も）のログインシェルとしての `tlog` と、
    SSSD のセッション記録: すべての接続で検査します。
  - sudo の I/O ログ: `--sudo` の場合だけ検査します。sudo-rs（Ubuntu 26.04）は未実測として
    拒否します。`/etc/sudo.conf` が読み込んでよいのは標準の `sudoers_policy`、
    `sudoers_audit`、`sudoers_io` だけで、それ以外のプラグインがあれば拒否します。
    `sudoers_io` が実際に記録するかどうかは、呼び出し元の読み取り専用の `sudo -n -l` で
    判定します。`log_input`、`log_output`、`log_subcmds` の Defaults（全体、またはユーザー、
    ホスト、実行ユーザー、コマンドごと）か `LOG_INPUT:` / `LOG_OUTPUT:` タグがあれば拒否し、
    解釈できない出力は判定不能として拒否します。
  - sudo を使わない接続（root での直接ログイン、`--sudo` なしのログイン）では
    `/etc/sudo.conf` を読みません。収集のコマンドに sudo のプラグインは関わらないため、
    パッケージ既定の `Plugin sudoers_io` の行を理由に拒否することはありません。
  - 既知の制限: `--sudo` で `log_output` が有効な場合、検査より前に sudo 経由で動く
    事実の観測（秘密の内容は含まない）は sudo の記録に残ります。秘密を読む前に検査が
    拒否することは変わりません。

## 収集

```sh
# 1 台のサーバーの移行: 設定、アプリケーションの秘密、1 ユーザーの .ssh、
# 2 ユーザーのパスワードハッシュ
sinter discover web1 --sudo \
  --secrets encrypt --secret-purpose restore \
  --include-secret /etc/nginx \
  --include-secret /opt/myapp/config.toml \
  --include-secret /home/alice/.ssh --allow-private-keys \
  --exclude-secret '**/*.bak' \
  --include-password-hash alice --include-password-hash deploy \
  --recipient age1<your-recipient> \
  --secrets-output ./web1-2026-12-06.age \
  --output ./web1-base.yaml --snapshot ./web1.snapshot.json \
  --procedure ./web1-procedure.txt
```

- `--include-secret PATH` はファイル **またはディレクトリ**（再帰的に走査。その下
  16 階層まで）を指定します。繰り返し指定できます。絶対パスで指定し、空白や日本語などの
  非 ASCII の名前も使えます。glob は使えません。
- `--exclude-secret PATTERN` は収集ルートからの相対 glob です（1 つの成分の中の `*`、
  `?`、`[…]`、成分全体としての `**`）。除外が優先します。
- `--secrets preview` は内容を読まずに選択範囲を走査します。記録の検査と端末での確認は
  行いません。エントリごとに `preview: <kind> <size> <class> <decision> <path>` を 1 行
  出し（`<decision>` は `collect` か除外の理由。クラスはパスだけで判定）、最後に
  `preview: content checks run at collection; nothing was read or written` を出します。
  `--secrets-output`、`--snapshot`、`--procedure` とは併用できません。
- 除外・失敗したエントリは stderr にパスと理由で一覧にし、最後に理由ごとの件数を
  1 行にまとめます。既知の制限: パスの規則は `*.pem` を秘密鍵とみなすため、公開 CA 証明書の
  ディレクトリ（`/etc/pki` の下など）は `permission_missing` として一覧に出ます。
  `--exclude-secret` か `--allow-private-keys` を使ってください。
- 実行すると成果物 `FILE.age`（モード 0600、既存ファイルには書かない）と平文の
  sidecar `FILE.age.meta.json`（成果物 ID、形式、版、時刻、recipient、暗号文の SHA-256
  とサイズ。**ホスト、パス、ユーザー名、平文の digest は含まない**）を書き、**暗号文の
  SHA-256 を表示** します。成果物と別の場所に記録してください
  （[真正性](#真正性と取り違え) を参照）。
- 通常の discover の平文レシピ候補 `--output` は、`--secrets-output` を指定した場合は
  省略できます。`--snapshot FILE` は 1 つの `sinter-discover-snapshot/1` JSON
  （通常の discover の結果と、成果物の ID、ファイル名、暗号文 digest）を書きます。
  `--procedure FILE` は固定のテンプレートから移行・復旧の手順書（英語と日本語）を
  書きます。どちらにも秘密、暗号化したエントリのパス、暗号化した選択のユーザー名は
  入りません。
- **recipient の allow-list。** すべての暗号化収集（`--secrets encrypt`。選択や許可に
  関係なく）には、コントローラ上の root 所有のファイル `/etc/sinter/discover-recipients`
  （macOS では `/private/etc/sinter/discover-recipients`）が必要で、すべての recipient
  （1 行に 1 つの `age1…`）を列挙していなければなりません。ファイルがない、空、安全でない、
  形式が不正、または列挙されていない recipient がある場合は、接続前に拒否します（exit 2）。
  何も読みません。`restore-recipe` も同じファイルの recipient にだけ再暗号化し、何かを
  復号する前に検査します。場所を変えるオプションや環境変数はありません。allow-list は
  追加の層であり `--allow-private-keys` の代わりではありません。下の規則で判定できない
  内容も、列挙した recipient にしか渡らないようにするためのものです。

### 暗号化収集の終了コード

| コード | 意味 |
|---|---|
| 0 | 選んだエントリをすべて収集した（許可のない秘密鍵をディレクトリ内で除外したなど、方針による除外は許され、一覧に出る） |
| 2 | 使い方の誤り、または選択の拒否（禁止パス、許可のない鍵、allow-list がないなど）。接続前 |
| 3 | 接続・ホスト鍵の失敗、またはターゲットで記録を検出・判定不能。何も読んでいない |
| 4 | (a) 指定したルートやユーザーがホストにない、または禁止されている。またはホスト上の事前確認による拒否（OS やアーキテクチャが未実測または判定不能、root なしの `--allow-private-keys`、sshd の HostKey 集合が判定不能、シンボリックリンクのホスト鍵、ホスト鍵の収集で `/etc/machine-id` が読めない）: 何も読まず、何も公開しない。(b) 収集中に 1 つ以上のエントリが失敗した（読み取り中の変更、読めない、上限超過、許可が必要な内容）: 成果物は **公開する**。暗号化の内側で `partial` と記録し、stderr の先頭に `PARTIAL ARTIFACT: <n> entries failed` を出す |
| 5 | 操作の失敗（暗号化、ディスク、SSH の切断、中断、実行時間の上限）: **何も公開しない** |

`partial` の成果物が完全なものとして扱われることはありません。`inspect`、
`restore-recipe`、レシピのヘッダ、復元レポートのすべてで、先頭に partial の表示が
出ます。原因を直して収集をやり直してください。自動の再試行はありません。

## SSH のユーザー鍵（`.ssh`）

- 個別のファイル（`id_ed25519`、`authorized_keys`、`config`、`known_hosts`、`*.pub`、
  証明書）も `.ssh` ディレクトリ全体も、同じオプションで収集します。公開ファイルに許可は
  不要で、秘密鍵には `--allow-private-keys` が必要です（判定は安全側に倒します:
  `.ssh` や `.gnupg` の下で既知の公開ファイル名でないもの、`id_*`、`*.key`、`*.pem`
  など、および場所を問わず秘密鍵らしい内容。[鍵の検出とその限界](#鍵の検出とその限界)
  を参照）。
- 他のアカウントのホームにあるファイルは **そのアカウントとして** 読みます。利用者が、
  自分では読めないものを Sinter に読ませることはできません。
- 復元時には `.ssh` の規則を検査します。`.ssh` ディレクトリはそのアカウントの所有で
  group/other から書き込めないこと、秘密鍵は group/other から読めないこと、
  `authorized_keys` と `config` は group/other から書き込めないこと、写像後の所有者が
  ホームディレクトリの所有者と一致すること。違反したエントリは拒否します。
- 対象外: SSH agent のソケット、実行中のセッション、メモリ上の鍵、ハードウェア
  トークン内部の鍵。
- *v1.19.0 から*、`--allow-private-keys` は、sshd の設定が示すホスト鍵と、稼働中の sshd が
  提示する鍵が完全に一致することも確かめます（ターゲット上の `ssh-keygen -y` で公開鍵を
  導き、`sshd -T` が示す待ち受けに `ssh-keyscan` で問い合わせます）。設定にあるのに
  提示されない鍵（HostKey を変えたあと sshd を reload していない）や、提示されるのに設定に
  ない鍵があれば、何も読む前に収集を拒否します。sshd を reload してからやり直してください。
  OpenSSH 9.8 以降では、直前の問い合わせでコントローラのアドレスが `PerSourcePenalties`
  の対象になることがあります。問い合わせに応答がなければ、30 秒待ち、何も変わっていない
  ことを確かめてから 1 回だけ問い合わせ直し、それでも応答がなければ拒否します。この
  再試行は実機ではまだ確認していません。

## SSH ホスト鍵（同じサーバーに限る）

ホスト秘密鍵は、すべてのクライアントに対して **サーバー** を識別する鍵です。Sinter は
ユーザー鍵と区別して扱います。

- **ホスト鍵とみなすもの。** `/etc/ssh/ssh_host_*_key` と `/etc/krb5.keytab`、
  有効な sshd 設定のすべての `HostKey`（`--allow-private-keys` を付けると root で
  `sshd -T` を読みます。読めなければ収集を拒否し、条件を緩めることはありません）、
  `/etc/ssh` の下にある任意の形式の秘密鍵（DER を含む）、および埋め込まれた公開鍵が
  Sinter が接続した収集元のホスト鍵と一致する OpenSSH 秘密鍵（場所を問わない）。
  これらを通常の秘密鍵として収集・復元することはありません。シンボリックリンクの
  ホスト鍵があると収集を拒否します（リンク先を拘束できないため）。判定できないので
  対象外になるもの: 別の sshd インスタンスや `sshd -h` の HostKey、`default_keytab_name`
  で場所を変えた keytab、ターゲットで異なるホスト鍵のパス、設定を変えて再読込して
  いない稼働中の sshd が使い続けている鍵（`sshd -T` はディスク上の設定を読みます。
  Sinter は稼働中のデーモンとの照合をしません。稼働中の sshd が提示する公開鍵は
  `ssh-keyscan` などで読み取りのみで列挙できます（アルゴリズムごとに 1 本で、秘密鍵の
  場所は分かりません）が、Sinter はまだこれを行いません）。このため、ホスト鍵を収集する前に、HostKey を変えたら sshd を再読込
  し、sshd を `-h` や `-f` 付きで起動しないでください（例: `/etc/sysconfig/sshd` の
  `OPTIONS`）。`/etc/ssh` の外にあり、`sshd -T` にも出ず、接続したホスト鍵と一致する OpenSSH 形式の鍵でもない鍵は、
  ホストの同一性ではなく通常の秘密鍵として扱われます。そのようなファイルは自分で
  指定するか、`--exclude-secret` で除外してください。
- **収集** には `--allow-private-keys` **と** `--allow-host-keys` **と**
  `--secret-purpose restore`、さらにインベントリの具体的な名前によるホスト指定が必要です
  （`--host` のラベルは汎用の `cli-host` なので拒否し、`inventory-host` も拒否します）。
  収集元の SSH ホスト鍵の指紋と `/etc/machine-id` を暗号化の内側に記録します。
  `/etc/machine-id` を読めない場合は収集を拒否します。
- **復元** には改めて `--allow-private-keys --allow-host-keys`、用途 `restore`、
  収集元のラベルと同じ `--target-host`、**および** 記録した指紋と一致する
  `--confirm-source-host-key SHA256:…`（確認画面と `inspect` に表示）が必要です。
  経路は 2 つに分かれています。
  - **同じホスト**（既定）: `plan` はターゲットの SSH ホスト鍵が記録した収集元の鍵で
    あることを求め、記録した machine id とターゲットのものを比較します。受け入れるのは
    `match` だけです。ホスト鍵が違う、machine id が違う、ターゲットの machine id を
    読めない、承認の経路を通る、のいずれも変更の前に拒否します（値は出しません）。
  - **再構築したホスト**（`restore-recipe --rebuilt-host-recovery SHA256:…`。
    `known_hosts` で確認した、再構築したマシンの現在のホスト鍵を指定）: レシピはその鍵に
    固定され（`source_host.recovery`）、`plan` はその鍵でも記録した収集元の鍵でもない
    ホストを拒否します（ホスト鍵を復元した後の再適用を通すため、収集元の鍵も受け入れます）。machine id は
    **比較しません**（再構築したマシンは新しい値を持つため）。`plan` と `apply` は
    `WARNING: rebuilt-host recovery` の行を表示します（`--verbose` は不要。JSON 出力では
    `warnings`）。この行は、ターゲットが示している鍵を明示します: 固定した再構築後の鍵か、
    ホスト鍵を戻した後なら記録した収集元の鍵です（このとき固定した鍵は別に示します）。
    ターゲットが同じサーバーであることを
    Sinter は暗号学的に証明できません。結び付けているのは利用者の `known_hosts` の
    エントリと固定した鍵です。
- 各エントリの区分は、記録した区分、収集元のパス、**写像後のターゲットのパス**、内容から
  決め、最も厳しいものを採ります。ホスト鍵を別のパスへ書くことはなく（`--map-path` →
  `host_identity_remapped`）、ホスト鍵のパス（`/etc/ssh/ssh_host_*_key`、
  `/etc/krb5.keytab`、`/etc/ssh` の下の鍵）へ写像した鍵はターゲットでホスト鍵として
  扱い、この規則に従います。
- ホスト鍵は **同じサーバーの移行・復旧専用** です。**クローン、増設、用途 `deploy` では
  決して復元しません**。

:::danger[ホスト鍵の共有]
SSH ホスト秘密鍵を復元すると、新しいサーバーはすべてのクライアントから古いサーバーと
区別できなくなります。古いサーバーを廃止する場合や置き換える場合だけ使ってください。
**同じ鍵で両方を動かしてはいけません**（クライアントには区別できないため、どちらかの
コピーを持つ攻撃者がもう一方になりすませます）。クローンや増設には使わず、古い
マシンが侵害された可能性があれば鍵をローテーションしてください。
:::

再構築したマシンのホスト鍵が新しい場合は、`plan` の前にそのラベルの `known_hosts` を
意図して更新し、その鍵を `--rebuilt-host-recovery` に指定してください。レシピにはそれは
できません。手で編集したレシピは利用者自身の宣言です。`source_host` があれば Sinter は
検査しますが、それを持たない手書きの `file` リソースは通常のファイルです。

実機で確認済み（Rocky Linux 10.2 aarch64、SELinux enforcing、v1.18.0 の開発ライン）:
明示したホスト鍵の収集と、元のパスへの同じホストの復旧（`plan`、`apply`、`audit`、
2 回目の `apply`。記録された指紋と一致する machine id を使用）。鍵、モード、所有者、
SELinux のコンテキストは変わりませんでした。このホストの `/etc/ssh` には
`security.sehash`（`restorecon` が記録する digest）が付いています。親ディレクトリの
検査はこの属性と SELinux のラベルを名前の完全一致に限って信頼し、ACL、`trusted.*`、
その他の `security.*` 属性は引き続き拒否します。**未確認:** ホストにある鍵と内容の異なる
ホスト鍵を `/etc/ssh` に書き込む操作（再構築したホストの経路は今のところ unit テストのみ）、
ほかの OS。machine id 不一致による拒否は、このホストで合成した machine id を使って
確認しました。

## パスワードハッシュ

- 対象は **指定したローカルユーザーだけ** です: `--include-password-hash NAME`
  （繰り返し指定可、最大 64）。ユーザーごとに `getent -s files shadow NAME` の 1 レコードを
  読みます。**`/etc/shadow` をファイルとして収集することはありません**。親ディレクトリ
  （`--include-secret /etc`）、シンボリックリンク、ハードリンク、bind mount、バックアップ
  コピーを経由しても同じです。`shadow`、`gshadow`、`shadow-`、`gshadow-`、`nshadow`、
  `opasswd`、パッケージやエディタのバックアップ（`.rpmsave`、`.bak`、`~` など）、
  `/var/backups/*shadow*`、圧縮コピーは名前で拒否し、実ファイルの識別子（デバイスと
  inode）はどこに現れても拒否し、shadow や gshadow の形式の内容は暗号化の前に拒否します。
  内容の規則は本物の shadow / gshadow の行に一致し、コロンを含むだけの設定ファイルには
  一致しません。shadow の行は 3〜9 フィールドで、名前に空白がなく、第 2 フィールドは
  crypt 文字列、ロックの形、または（9 フィールドのときだけ）空で、それ以降は数字か空です。
  gshadow の行はちょうど 4 フィールドで、メンバーはカンマ区切りの並びです。
- 存在しないユーザーは、秘密を読む前に実行を止めます（exit 4、何も公開しない）。
- 運ぶのは `$y$`（yescrypt）と `$6$`（sha512crypt）のハッシュだけで、バイト単位で
  そのまま保持します。Sinter がハッシュを解析、推測、変換することはありません。

| 収集元のパスワード欄 | 運ぶか | 復元後 |
|---|---|---|
| `$y$…` / `$6$…` | 運ぶ（暗号化） | ハッシュを設定。`password_locked: false` |
| `!$6$…`、`!!$y$…`（ロック済み） | 運ぶ。ハッシュは `!` を **除いたもの**、ロックは別の欄 | ハッシュを設定し、アカウントは **ロック状態**（`usermod -L` が `!` を 1 つ書く） |
| その他の形式（`$1$`、`$5$`、bcrypt、DES） | 運ばない | 復元しない。報告でパスワードの再設定を求める |
| `!`、`!!`、`*`（パスワードなし） | 運ばない | 新しいアカウントはパスワードなし（ロック状態）で作る。既存アカウントの欄は変えない |
| 空 | 運ばない | 復元しない。パスワードなしのログインは **できなくなる**（認証条件の変更として報告） |

- **有効期限と失効**（shadow の欄 3–8: 最終変更日、最短、最長、警告、非活性、失効日）は
  運び、`password_aging` で復元します。**失効したアカウントは失効したまま**、
  パスワードの期限が切れたアカウントは期限切れのままです。
- **Sinter はアカウントのロックを解除しません。** 別のハッシュでロックされている
  ターゲットのアカウントに `password_locked: false` を求めると拒否します。
- **失効の柵（expiry fence）。** ハッシュ、ロック、有効期限を変えるときは次の順に
  実行します: `chage -E 1`（アカウントを失効させ、どの方法でもログイン不可）、
  `chpasswd -e`、ロックする場合は `usermod -L`、`chage -d -m -M -W -I`、最後に
  `chage -E <記録した値>`。途中の状態でパスワードログインできることはありません。
  失敗するとアカウントは **失効したまま** 残ります。原因を直して **`apply` を
  再実行** すると柵が外れます。`chage -E -1` で手作業で外さないでください。新しい
  ハッシュがロックされないまま残るおそれがあります。
- **拒否するアカウント（既知の制限）。** **root（uid 0 のすべてのアカウント）**、
  **Sinter が接続に使うアカウント**、**`--sudo` の呼び出し元** のパスワード、ロック、
  有効期限は Sinter では復元できません。柵によって Sinter 自身が変更の途中でホストから
  締め出されるためです。plan はこれらを上書きの方法なしに拒否し（接続アカウントを判定
  できない場合も拒否）、何も変更しません。これらのパスワードは、別の管理用アカウントで
  接続して復元するか、コンソールで `chpasswd -e`、`usermod -L`、`chage` を使って設定して
  ください。
- `password_locked` と `password_aging` を適用するのは、`chage` / `usermod -L` の形を
  実測した OS だけで、現時点では **Rocky Linux 10 aarch64** だけです。それ以外ではそのユーザーを
  拒否し、ハッシュも適用しません（ロックや失効を落とした復元はログインできる範囲を
  広げてしまうためです）。
- `/etc/shadow` を直接書き換えることはありません。復元は `user` リソースと OS の
  ツールを通じて行います。

## 成果物の確認

```sh
sinter secrets inspect ./web1-2026-12-06.age                       # 鍵は不要
sinter secrets inspect ./web1-2026-12-06.age --identity ~/.config/sinter/identity
```

`--identity` なし: sidecar、age ヘッダ、暗号文の SHA-256。`--identity` あり: メモリ上で
ストリーミング復号と検証をすべて行ったうえで、エントリ（パス、種類、モード、所有者、
サイズ、クラス）とアカウント（状態、ロック、形式）の表を出します。**ファイルの内容や
ハッシュは出しません**。`--format json` は件数と理由コードを出します。identity の誤り、
破損や途中で切れた成果物は exit 2 です。

## 復元

```sh
sinter secrets restore-recipe ./web1-2026-12-06.age \
  --identity ~/.config/sinter/identity \
  --expect-sha256 <収集時に記録した暗号文の digest> \
  --target-host web1-new \
  --recipient age1<your-recipient> \
  --allow-private-keys \
  --output-dir ./restore-web1
sinter plan  --inventory hosts.yaml ./restore-web1/restore.yaml --sudo
sinter apply --inventory hosts.yaml ./restore-web1/restore.yaml --sudo
sinter audit --inventory hosts.yaml ./restore-web1/restore.yaml --sudo
sinter apply --inventory hosts.yaml ./restore-web1/restore.yaml --sudo   # 再適用: 変更なし
```

`restore-recipe` は **オフライン** で動き、ホストに接続せず、何かを展開することも
ありません。ストリーミングで復号して成果物全体を検証し、運んだファイルとハッシュを
すべて明示した `--recipient` 宛てに再暗号化して `secrets/*.age` に置き、新しい
`--output-dir`（存在してはならない。モード 0700/0600）にレシピ候補 `restore.yaml` と
`restore-report.json` を書きます。成果物を最後まで読んで検証するまでは何も公開しません。

- レシピ候補の `targets` は `--target-host` で、`directory`、`file`
  （`content: { secret: … }`、`sensitive: true`）、`link`、`group`、`user` の
  リソースを使います。ヘッダのコメントの先頭には partial の表示（ある場合）と
  **NEW PRIVILEGED PATHS**（`/root`、`/etc/sudoers*`、`authorized_keys*`、`/etc/ssh`、
  `/etc/pam.d`、`/etc/systemd`、cron、`/etc/profile.d`、`/etc/ld.so.*` の下のパスと
  uid 0 のユーザー）が並びます。まずここを確認してください。
  *v1.19.0 から*、名前が `root` でない uid 0 のアカウントを通常のユーザーとして出力する
  ことはありません。`ACCOUNTS NOT RESTORED` の下、stderr、レポート
  （`uid0_alias_not_restored`）に示します。また、どのレシピでも `plan` と `apply` は、
  こうした特権のある場所の下の変更と、特権グループへのユーザーの追加ごとに警告を出します。
  警告はパスではなく場所（例: `/etc/sudoers.d`）を示します。
- **既存のデータを守ります。** ファイル、ディレクトリ、リンクはすべて
  `on_conflict: refuse` で出力します。ターゲットに異なる対象が既にあると、`plan` は
  競合を報告し、`apply` はそれを変更しません。`--allow-overwrite` を付けると
  `on_conflict: replace` を出力し、置き換わりうるものをレポートに列挙します。削除は
  せず、ディレクトリ全体の置き換えも、再帰的な `chmod` / `chown` もしません。
- **写像。** `--map-path SRC=DST`（パス成分単位）、`--map-owner`、`--map-group`、
  `--owner-by-id`（名前の代わりに数値 ID）、`--select PATH`（指定した収集元パス以下の
  エントリだけ）、`--users existing-only`（`user`/`group` リソースを出さない）。
- **既定で拒否するもの:** setuid/setgid ビット（`--allow-setid` で出力）、file
  capabilities（復元しない）、写像の後にルートの外へ出るパス（`..`、絶対パスでの逸脱）、
  重複、種類の衝突、`/proc`、`/sys`、`/dev`、`/run`、禁止された shadow のパス。
  細工や破損のある成果物は全体を拒否します（exit 2）。
- `--secret-purpose deploy` は、`restore` の成果物を別の新しいサーバー向けに狭めます。
  ホスト鍵とユーザーのパスワードのエントリは落として一覧に出します。`deploy` の
  成果物を `restore` に広げることはできません。
- `--selinux-relabel` は、復元するすべての file と directory に
  `selinux_relabel: true` を付け、復元したルートごとに、それらのパスだけを指定する
  `restorecon -v -- <パス>` の command リソースを 1 つ追加します（再帰しないので、
  ルート配下の管理対象外のファイルのラベルは変更しません）。`apply` は各パスが
  ポリシー既定の SELinux タイプになったことを確かめ、`audit` も比較を続けます
  （[復元用のフィールド](/ja/reference/recipe-format/#復元用のフィールドv1180-から)を参照）。
- `restore-recipe` の終了コード: 0 書いた。2 使い方の誤り、不正または一致しない成果物、
  pin がない、許可が拒否された。5 操作の失敗。どちらのエラーでも何も公開しません。

### 真正性と取り違え

age は recipient の秘密鍵を持たない者に対する機密性と完全性を与えますが、
**送信者の真正性は与えません**。recipient の公開鍵を知っていれば、誰でも有効な成果物を
作れます。そのため `restore-recipe` は pin（`--expect-sha256` または
`--expect-artifact-id`）を必須にしています。

- 収集時に別の場所に記録した **暗号文の digest** を **`--expect-sha256 HEX`** に渡すと、
  偽造や差し替えに対する防御になります。
- **`--expect-artifact-id HEX`** は自分の成果物どうしの取り違えを防ぐだけです。ID は平文の
  sidecar にあるため、偽造者はコピーできます。この pin だけを使うと、Sinter は
  "artifact authenticity is not checked (mix-up check only)" と表示します。成果物の横の
  sidecar から取った digest も同じです。

Sinter が表示・記録する digest は **暗号文**（`.age` ファイル）の digest です。秘密の
平文の digest を公開することはなく、平文に対する完全性の検査は暗号化の内側にとどまります。

### 復元の出力に含まれるもの

出力ディレクトリには暗号文（`secrets/*.age`）と **平文のメタデータ**（パス、所有者、
モード、ユーザー名、uid、ロックと有効期限の値）が入りますが、秘密の内容やハッシュは
入りません。非公開にしてください。SIGKILL（やクラッシュ）で止まった `restore-recipe` は
`.sinter-restore-staging-…` ディレクトリを、止まった収集は `.sinter-tmp-…` ファイルを
残すことがあります。どちらも暗号文とそのようなメタデータだけで、Sinter は自動では
削除しません。自分で削除してください。

### バックアップ

復元レシピには `backup` がありません。バックアップの保管先はターゲット上の平文なので、
Sinter は既知の秘密と重なるバックアップを拒否します。復元した秘密のファイル（そのパス自体、またはその上の
ディレクトリ）を含む `backup.paths` を自分で追加すると、`validate` が警告し、`plan` と
`apply` は**レシピを拒否します**（終了コード 2）。拒否はターゲット上で何かが起きる前に
行われ、保管先は作られず、何もコピーされず、秘密は読まれず、何も変更されません。1 回目の
apply でも 2 回目以降でも、ファイルがすでに存在するかどうかに関係なく同じです。上書き
オプションはなく、そのファイルを黙ってバックアップから外すこともしません。そのパスを
`backup.paths` から外すか、秘密を含まない狭いパスを列挙してください。
[既知の秘密と重なるバックアップは拒否します](/ja/reference/recipe-format/#backup)参照。
検査の対象は既知の秘密だけで、秘密の検出機能ではなく、バックアップは暗号化されません。
拒否を避けるために広いディレクトリを宣言しないでください。バックアップを宣言する前に、
参照先の限界を確認してください。

## 属性

| 属性 | 収集 | 復元 | 備考 |
|---|---|---|---|
| 名前、ディレクトリ構造、種類（ファイル、ディレクトリ、シンボリックリンク） | する | する | `file`、`directory`、`link` |
| 所有者とグループ（名前と数値 ID） | する | する | 既定は名前。写像オプションあり。ターゲットにない名前は plan で失敗 |
| モード（sticky を含む） | する | する | setuid/setgid は既定で拒否 |
| シンボリックリンクの参照先（相対、絶対、dangling、循環、ルート外） | する | する | テキストのまま保持し、たどらない。絶対パスとルート外は印を付ける |
| 更新時刻 | する | **しない** | 保持しないと報告 |
| ハードリンク | する（グループ） | **しない** | 独立したコピーとして復元。報告。各リンクのパスはグループの内容で分類します（`/etc/ssh` の下にリンクされた鍵は、そのパスではホストの同一性）。どのリンクがデータを持つかは走査の順序で決まり、厳しいパスが先に来て許可がなければグループ全体を、そうでなければそのリンクだけを除外します |
| POSIX ACL | する | **しない** | 報告 |
| 拡張属性 | する | **しない** | 報告 |
| SELinux ラベル | する | **しない** | ポリシーの既定・継承。任意で `--selinux-relabel`。報告 |
| file capabilities | する（有無） | **決してしない** | capabilities なしで復元し、印を付ける |

復元しなかった属性はエントリごとに `restore-report.json` に列挙し、保持したとは報告
しません。デバイスファイル、FIFO、ソケット、`/proc`、`/sys`、`/dev`、`/run` の下は
収集しません。走査は 1 つのファイルシステムの中にとどまります。

## 原子性と部分的な失敗

- ターゲットでは、ファイルごとに原子的に公開します。
- **複数ファイルにまたがるトランザクションはありません**。`apply` が途中で失敗すると、
  それより前のリソースは適用されたまま残ります。apply の結果はすべてのリソースの結果を
  示し、部分的な復元を完了と報告することはありません。原因を直して `apply` を再実行
  してください。既に同じ状態のものは変更されません。
- 収集時、読み取り中に変わったファイルは捨てて一覧に出します（`changed_during_read`、
  exit 4 (b)）。

## 上限

| 上限 | 値 |
|---|---|
| 1 ファイル | 16 MiB（これを超えるファイルは収集できない。明示した場合は読む前に拒否、ディレクトリ内の場合は上限超過として除外） |
| 成果物あたりの平文 | 256 MiB |
| エントリ（ファイル、ディレクトリ、リンク） | 10 000 |
| 成果物ごとのメタデータ（名前、属性、除外、アカウント） | 64 MiB |
| ルートより下の深さ | 16（それより深いツリーはそのルートを拒否） |
| ルート / 除外 / ユーザー | 128 / 128 / 64 |
| パス / パス成分 | 4096 / 255 バイト |
| recipient | 1–16 |
| 1 回の読み取り | 120 秒 |
| 収集全体 | 4 時間で中止（何も公開しない） |
| 出力先の空き容量 | 予定バイト数 + 1 % + 64 MiB。読む前に検査 |

上限を上げるオプションはありません。ルートごとに複数の成果物に分けると合計の上限には
対応できますが、16 MiB を超える 1 つのファイルには役立ちません。

## 対応プラットフォーム

対応するターゲットは [対応プラットフォーム](/ja/compatibility/platforms/) のとおりで、
コントローラは macOS も使えます。この機能について実機で実測したのは、v1.18.0 の
開発ラインでの **Rocky Linux 10（aarch64、ネイティブ仮想化）** だけです。暗号化収集
（`--secrets preview|encrypt`）と、`password_locked` / `password_aging` の期限フェンスは、
どのコマンドを実行するよりも前に、ターゲットの OS ID、メジャーバージョン、アーキテクチャを
実測済みの一覧と照合し、それ以外では拒否します（`… has not been measured for this
feature`）。OS やアーキテクチャを判定できない場合も同じく拒否します。したがって
Rocky Linux 9、AlmaLinux 9 / 10、Ubuntu 24.04 / 26.04（`coreutils` と `sudo` が Rust
実装）、x86_64 の Rocky Linux 10、RHEL は、実測するまで拒否します。Red Hat 系での
ユーザーがインストールした RPM パッケージの一覧は **未確認** で、収集しません
（`unsupported profile packages`）。

## 鍵の検出とその限界

収集時と `restore-recipe` 時に、同じ規則でファイルを判定します（収集元のパス、写像後の
ターゲットのパス、内容のそれぞれ）。

- **名前で判定:** `.ssh` や `.gnupg` の下（公開ファイル名を除く）、`id_*`、`*.key`、
  `*.pem`、`*.p8`、`*.pk8`、`*.der`、`*.p12`、`*.pfx`、`*.pkcs12`、`*.jks`、`*.jceks`、
  `*.ks`、`*.keystore`、`*.bks`、`*.bcfks`、`*.uber`、`*.pvk`、`*.ppk`、`*.keytab`、
  ベース名 `keystore`、`key3.db`、`key4.db`、`secring.gpg`、`secring.skr`。
- **内容で判定:** あらゆる種類の armour 形式の秘密鍵（`-----BEGIN … PRIVATE KEY-----`、
  OpenSSH、PGP、ssh.com の `---- BEGIN SSH2 ENCRYPTED PRIVATE KEY ----`。大文字小文字、
  END 行の有無、CRLF を問わない）、PuTTY の鍵ファイル、age と age-plugin の identity、
  WireGuard の `PrivateKey =`、Kerberos keytab、Java の JKS / JCEKS、Microsoft PVK、
  SSH 1 の鍵ファイル、NSS の `key4.db` / `key3.db`、DER の PKCS#1 / PKCS#8 / SEC1 鍵と
  暗号化 PKCS#8（PBES1、PBES2、PKCS#12 PBE。後ろにバイトが付いていても検出）、
  PKCS#12 / PFX（DER または BER）、それらを UTF-16 のテキストにしたもの、base64 で
  包んだ鍵（kubeconfig の `client-key-data`、Kubernetes の Secret、プロパティ、折り返し
  やインデントのあるブロック）。
- **検出しないもの**（名前の規則に当たらなければ通常のファイルとして収集）: 別の名前の
  Bouncy Castle BKS / BCFKS / UBER ストアや PKCS#11 トークンのファイル、独自形式や
  未知の鍵ストア、multi-prime RSA の鍵や長さを最小でない形で符号化した DER の鍵、
  16 進表記や UTF-32 の鍵、別のバイナリデータの後ろにある鍵、証明書と鍵を 1 つの
  base64 にまとめたもの、`.gnupg` の外にある OpenPGP バイナリの秘密鍵、圧縮・アーカイブした鍵、
  base64 の中の base64、URL-safe base64、同じ区間で 8 語を超える語または 512 文字を
  超える別の文字の後から始まる base64 の鍵（例: 句読点のない長いコメント行の後）、
  先頭の項目が削除された（穴の）Kerberos keytab と版 1 の keytab、構造を持たない生の
  鍵バイト。任意の内容が鍵を
  含まないことは証明できません。この限界があるため、すべての暗号化収集で recipient の
  allow-list を必須にしています。必要なファイルを名前で指定し、収集したくないツリーには
  `--exclude-secret` を使ってください。

## 関連項目

- [CLI リファレンス: discover](/ja/reference/cli/#discoverv1150-から) と
  [secrets](/ja/reference/cli/#secrets)
- [暗号化シークレット](/ja/reference/secrets/)
- [`on_conflict`、`password_locked`、`password_aging`](/ja/reference/recipe-format/#復元用のフィールドv1180-から)
