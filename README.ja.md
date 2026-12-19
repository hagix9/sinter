# Sinter

[English](README.md) | **日本語**

**ドキュメント:** <https://sinter.fulltrust.co.jp/ja/> ([English](https://sinter.fulltrust.co.jp/))

**Small enough to understand, strong enough to trust.**

[![リリース](https://img.shields.io/github/v/release/hagix9/sinter?label=release)](https://github.com/hagix9/sinter/releases/latest) [![CI](https://github.com/hagix9/sinter/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/hagix9/sinter/actions/workflows/ci.yml) [![ライセンス: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue)](#ライセンス)

[![GitHub Codespaces で開く](https://github.com/codespaces/badge.svg)](https://codespaces.new/hagix9/sinter?quickstart=1)

ブラウザ上の使い捨て Ubuntu コンテナで Sinter v1.20.0 を試せます。ローカルへの
インストール、SSH、サーバーは不要です。[スタートガイド](examples/start/README.ja.md)を参照してください。

Sinterは、Itamaeに着想を得た軽量なエージェントレス構成管理ツールです。
単一のRustバイナリからOSの構成を記述・適用し、管理対象ホストには
SinterエージェントやSinterランタイム、Ruby、Pythonを必要としません。

<p align="center">
  <img src="assets/demo/sinter-demo.svg" alt="Sinter ターミナルデモ: plan → apply → audit" width="720">
</p>

## Sinterの特徴

- **エージェントレス・単一バイナリ**
  管理対象ホストにSinterのエージェントやランタイムを導入する必要はなく、
  RubyやPythonのランタイムも必要ありません。

- **`plan` は観測のみ**
  `sinter plan` は対象の状態を観測するだけで、stagingデータのアップロード、
  権限・所有者の変更、パッケージの追加・削除、サービス変更、
  commandリソースの実行を行いません。

- **`apply` は変更直前に再観測**
  以前のplan結果を現在状態として信用しません。stateful resourceは、
  Sinterが変更の要否を判断する直前に再び観測されます。

- **判断できない状態では安全側に停止**
  危険な親ディレクトリ、想定外のsymlink、未登録・変更済みSSHホスト鍵、
  検証失敗、indeterminateな状態を成功扱いして処理を継続しません。

- **変更結果を正直に表現**
  必要に応じてexecution / change / verification / dispositionを分離し、
  changed、failed、indeterminate、possible、verified、blockedなどの状態を
  単純な成功・失敗の1ビットに潰しません。

- **厳格なSSHホスト識別**
  指定された`known_hosts`を信頼の基準とし、未知ホストの自動登録や
  insecureなフォールバックを行いません。非標準SSHポートでは
  明示的な`[host]:port` identityを要求します。

- **冪等性を前提に設計**
  stateful resourceがすでに望ましい状態なら、同じrecipeを再度applyしても
  そのリソースに対する変更は0件になります。

## クイック例

```yaml
version: 1

resources:
  - id: tree
    type: package
    with:
      name: tree
      state: present
```

```sh
sinter validate recipe.yaml
sinter plan --host server.example.com recipe.yaml
sinter apply --host server.example.com --sudo recipe.yaml
sinter audit --host server.example.com --sudo recipe.yaml
```

このリポジトリは、[`GOALS.md`](GOALS.md)と[`DESIGN.md`](DESIGN.md)で定義された Sinter を実装しています。
これら2ファイルが正式な仕様です。Ubuntu（`apt`）と RHEL 系（Rocky Linux、RHEL、
AlmaLinux — `dnf`）のターゲットを管理します。roles、プラグインのコード、orchestration、
embedded scriptingは依然として実装対象に含めません。
[Resource Plugins](docs-site/src/content/docs/ja/reference/resource-plugins.md) は
データだけです。複数ホストは、意図的に
小さくフェイルクローズなinventory（ホスト、フラットなグループ、レシピごとの
明示的な `targets`）で扱います（[複数ホスト](#複数ホストバンドルバックアップ)参照）。

## インストール

Sinter **v1.20.0** は現在のリリースです。対応するすべての Linux x86_64 プラットフォーム
ライン（Ubuntu 24.04 / 26.04 LTS、Rocky Linux 9 / 10、RHEL 9 / 10、AlmaLinux 9 / 10）向けに、
1つの `sinter-v1.20.0-linux-x86_64.tar.gz` アーティファクトとして公開しています。

```sh
curl -fsSL https://sinter.fulltrust.co.jp/install.sh | sh
$HOME/.local/bin/sinter --version
```

受入検証したpoint release（v1.20.0 リリース成果物、full の受入）は Ubuntu 24.04.5、
Ubuntu 26.04.1、Rocky Linux 9.9、Rocky Linux 10.3、RHEL 9.9、RHEL 10.3、AlmaLinux 9.9、
AlmaLinux 10.3（すべて x86_64）です。リリース受入は全 8 ターゲットで各 112 チェックを
実行し、合計 896 チェック、通過 877、対象外 19、失敗 0、スキップ 0、未実行 0 でした。
対象外は合格として数えず、各対象外チェックは理由と証明行とともに受入 manifest に
記録されています。RHEL は RHEL 9.9 と RHEL 10.3 の x86_64 をこのリリースで受入検証
しましたが、他の RHEL 9/10 マイナーリリースを個別に検証したものではありません。
他の各point releaseを個別に受入検証したという意味ではありません。
[サポートプラットフォーム](#サポートプラットフォーム)を参照してください。

インストーラは公式GitHubの最新安定版を選び、展開前にSHA256SUMSを検証し、
sudoを使わず `$HOME/.local/bin` に配置します。必要なら自分でPATHへ追加して
ください。シェル設定は変更しません。実行前の内容確認と手動ダウンロードは
[インストール](https://sinter.fulltrust.co.jp/ja/getting-started/installation/)を参照してください。

## v1.20.0 の新機能

完全な一覧は [`CHANGELOG.md`](CHANGELOG.md) を参照してください。

- **レシピを短く書けます:** `mode` に、ループのアイテムと変数の式
  （`"{{ item.mode ?? '0644' }}"`）を書けます。`depends_on` にはループ全体を指定できます。
  共通の値は 1 回だけ書き、違うところだけを例外として書けます（YAML と TOML の両方）。
- **誤りを早く見つけます:** アイテムや変数が与える値を、レシピの読み込み時に検査します。綴りを
  間違えた `state`、足りないキー、誤った `mode` は、ホストに接続する前に終了コード 2 で拒否し、
  最大 20 件をまとめて表示します。
- **x86_64 での暗号化収集:** `discover --secrets` と `password_locked` / `password_aging` の
  期限フェンスが、Rocky Linux 9 / 10、AlmaLinux 9 / 10、Ubuntu 24.04 / 26.04 で使えます
  （2026-12-19 に実測）。
- **公式レシピ:** 多数のディレクトリとサービスの一括指定、chrony の時刻源の追加、rsyslog の
  drop-in、logrotate の規則。
- **nginx plugin 0.1.1** が Rocky Linux 10 x86_64 に対応しました。0.1.0 は変更していません。

### 既知の制限

- **プラットフォーム:** リリース成果物は Linux x86_64 だけです。aarch64 はリリースして
  おらず、このバージョンでは試験していません。Hyper-V 上の試験も実施していません。
- **公式レシピ `journald-storage.yaml`:** AlmaLinux 9 / 10 と RHEL 9 / 10 では、`apply` の直後に
  ジャーナルが**永続化されませんでした**（この試験は 4 つの OS すべてで不合格。`apply`、2 回目の
  適用、`audit` は合格）。永続化されるまでの間に障害が起きると、ログが失われる可能性があります。
  最初の `apply` の後に `sudo journalctl --flush` を実行し、`/var/log/journal/*/system.journal` が
  あることを確かめてください。`audit` の合格だけでは確認になりません。flush による回復を実測したのは
  AlmaLinux 10 だけです。Rocky Linux と Ubuntu でも同じことが起き得ます。詳細: [レシピ概要](https://sinter.fulltrust.co.jp/ja/recipes/overview/#既知の制限-journald-storageyaml)。
- **暗号化収集**（`discover --secrets`）と `password_locked` / `password_aging` の期限フェンスは、
  x86_64 では Rocky Linux 9 / 10、AlmaLinux 9 / 10、Ubuntu 24.04 / 26.04 で使えます。未測定の
  **RHEL 9 / 10 では拒否します**。Ubuntu 26.04 では `--sudo` を使う収集を拒否します。
- **Red Hat 系のパッケージの照会:** `package-config` と `discover` のパッケージ一覧は、どの
  プラットフォームでも拒否のままです。
- **nginx plugin 0.1.1** を x86_64 で実測したのは Rocky Linux 10 だけで、ほかの x86_64 の OS では
  拒否します。
- **新しい記述方法と公式レシピ**をリリース成果物で実測したのは RHEL と AlmaLinux の 9 / 10 です。
  Ubuntu と Rocky Linux は開発版でだけ実測しました。
- **Secure MCP Tunnel 経由の ChatGPT 接続**は、正式な受入試験を完了しておらず（HOLD / NOT-RUN で
  あり、PASS ではありません）、端から端までの動作は未確認です。隔離した、所有者 1 人の環境での
  プレビューとして扱ってください。
- **第三者の plugin** は、信頼した公開者に依存します。有効な署名が示すのは公開者だけで、安全性では
  ありません。`observe` は OS サンドボックスではありません。NFSv4、MDM 管理、Windows の ACL は
  未検証です。
- **完全性:** リリースのファイルに電子署名はありません。`SHA256SUMS` は、信頼できる場所から得た
  checksum と照合したときに、ファイルが壊れたり変わったりしていないことを示します。作成者が誰かを
  単独で証明するものではありません。再現可能なビルドは確認していません。
- **未実施・未検証:** このリリース候補での macOS 統合試験の全体、Windows コントローラのビルド、
  macOS の `F_FULLFSYNC` 耐久性、`sinter serve` の大文字の `User=`/`Group=` 経路。

## ビルド

```sh
cargo build --release
# binary: target/release/sinter
```

## 基本ワークフロー

```sh
sinter validate recipe.yaml
sinter plan --host host.example recipe.yaml
sinter apply --host host.example recipe.yaml
sinter audit --host host.example recipe.yaml
```

- `validate` は対象ホストへ接続せず、recipeの構造と意味を検証します。
- `plan` は観測のみを行い、`apply` が何を変更するかの非権威的な
  previewを生成します。ファイル書き込み、stagingデータのアップロード、
  権限・所有者変更、パッケージやサービスの変更、commandリソースの
  実行は行いません。
- `apply` はstateful resourceを変更するか判断する直前に再観測します。
- `audit` も読み取り専用ですが、問いが異なります：ターゲットが現在
  レシピと一致しているかを報告します。リソースごとに `PASS`/`DRIFT`/
  `NOT_AUDITABLE`/`NOT_APPLICABLE`/`ERROR` を報告し — `command`
  リソースは常に `NOT_AUDITABLE` で実行されません — drift 時は
  終了コード 7、観測エラー時は 6 で終了します。

`--host`を省略した場合はローカルホストが対象になります。
SSHおよびpasswordless `sudo -n`は`--host … --sudo`で利用できます。
v1.1.0 以降、`ssh <host>` で接続できる環境なら、`--host <host>` も同じ `~/.ssh/config`
の設定（HostName、User、Port、IdentityFile、ssh-agent）を使います。
ホスト鍵は従来どおり `known_hosts` に登録済みである必要があります。

v1.1.0 以降、`validate` はレシピだけを検証します。`--host`、`--inventory`、SSH関連の
オプションはすべてのコマンドで受け付け、`validate` では無視するため、同じ
コマンドラインを全フェーズで使えます。（v1.7.0 以降、`validate --vars-file <file>` が、
その変数ファイルの値を使ってレシピを検査します。`plan` がホストへ接続する前に行う検査と
同じで、接続はしません。）状態語の色付けはターミナル出力時のみです（パイプ、
`NO_COLOR`、`--format json` では色なし）。

*v1.3.0 以降で利用できます。*

`plan`、`apply`、`audit` の実行中、対話的なターミナルでは stderr に一時的な進捗行が
表示され、実行が終わると消えます。`SINTER_PROGRESS=plain` を設定すると、代わりに
ログや CI 向けの `progress:` 行が stderr に残ります。`--format json` の場合、暗号化
シークレットを参照するレシピの場合、およびデフォルトで stderr がターミナルでない
場合は、進捗は出ません。詳細:
[進捗表示](https://sinter.fulltrust.co.jp/ja/reference/cli/#進捗表示)。
設計記録（英語）: [ADR 0001](docs/adr/0001-progress-output.md)。

### 複数ホスト、バンドル、バックアップ

Sinter v1.1.0 以降で利用できます。既存の単一ホスト用レシピと `--host` の
コマンドラインはそのまま使えます。

```yaml
# hosts.yaml — 存在するホスト
hosts:
  web01: { address: 10.0.0.11, user: ubuntu }
  db01:  { address: 10.0.0.21, user: rocky }
groups:
  web: { hosts: [web01] }
```

```yaml
# nginx.yaml — このレシピを実行してよいホストと、変更前に退避するパス
version: 1
targets:
  groups: [web]
backup:
  paths: [/etc/nginx/nginx.conf]
resources:
  - id: nginx
    type: package
    with:
      name: nginx
      state: present
```

```sh
sinter plan  nginx.yaml --inventory hosts.yaml   # ホストごとに MATCH/SKIP を表示
sinter apply nginx.yaml --inventory hosts.yaml
```

- inventoryにあるだけのホストは実行対象になりません。`--inventory` 使用時に
  `targets` のないレシピはエラーで、どのレシピにも選ばれないホストには接続
  しません。
- `--limit web01`（`web01,web02`、`group:web`、`'web-*'` も可）は、選択されたホストの
  うち名指ししたものだけで実行し、残りのホストには接続しません。
- v1.10.0 から：カレントディレクトリの `sinter.yaml` または `--config` のプロジェクトファイルで、
  `recipe_paths`、`inventory`、`vars_files`、`backup.directory`、`default_target` を設定できます。レシピがどこにあっても
  `sinter apply moge.yaml web01` で実行できます。`--vars-file` は繰り返し指定でき、レシピの `backup.directory` でターゲット上の保存先を指定できます。
  `--skip-recipe` と `--skip-resource` で除外できますが、必ず表示し（`PARTIAL_APPLY`）、依存関係を壊す除外は拒否します。root で実行するときは、
  他のアカウントのディレクトリにある通常ファイル（`/var/lib/pgsql/data/postgresql.conf` など）をそのアカウントとして読んでバックアップします。
  稼働中のデータディレクトリは対象外で、ファイルのコピーはデータベースのバックアップではありません。
- v1.10.0 から: `sinter apply nginx.yaml web01`（`@web`、
  `web01,@db` も可）はホストを直接指定し、カレントディレクトリかレシピのディレクトリに
  ある `hosts.yaml`、`hosts.yml`、`hosts.toml` を見つけます。`targets` のないレシピは、
  指定したホストだけで実行します。この引数がなければ何も検出せず、対象は `--host` か
  ローカルホストのままです。検出したファイルやそのディレクトリにグループや他者の書き込み
  権限があると（`umask 002` で作った場合など）拒否します。`--inventory` を指定すれば
  使えます。clone したリポジトリの `hosts.yaml` はこの検査では止まらないので、表示された
  パスを確認して先に `plan` を実行し、CI や重要な環境では `--inventory` を指定してください。
- バンドル（`version: 1` + `recipes: [common.yaml, nginx.yaml]`）は複数の
  レシピを実行し、各レシピはそれぞれ自身の `targets` で解決されます。
- v1.11.0 から: レシピ、バンドル、インベントリを名前で指定できます。

  ```sh
  sinter plan nginx.yaml web01           # 単一レシピ: 必ず拡張子付きで書きます
  sinter plan security/ssh.yaml web01    # 名前だけで決まらないときは、パスの一部も書きます
  sinter plan 02_moge web01              # バンドル: ディレクトリの名前で書きます
  ```

  単一レシピは拡張子（`.yaml`、`.yml`、`.toml`）付きで指定します。`nginx` が
  `nginx.yaml` を指すことはありません。バンドルはディレクトリの名前で指定できます。そのディレクトリには
  `bundle.yaml`、`bundle.yml`、`bundle.toml` のどれか 1 つを置きます。`02_moge.yaml` はその別名には
  なりません（バンドルファイルをパスで指定することはできます）。プロジェクトファイルがなければ、
  カレントディレクトリにあるバンドルディレクトリだけを探します。`recipe_paths` があれば、そのディレクトリの下も
  探します（最大 6 階層、20,000 エントリーまで）。`security/ssh.yaml` や `common/02_moge` はパスの末尾と照合します。
  2 つ以上見つかったときは両方を表示してエラーにし、どちらかを選ぶことはしません。使うファイルは、実行の前に
  表示します。存在するパスを書いた場合は、これまでどおりそのまま使います。
- v1.11.0 から: セレクタがあるとき、インベントリは `--inventory`、次にプロジェクトファイルの
  `inventory`、次にカレントディレクトリかレシピのディレクトリで見つかったファイルです。対象の名前は
  `hosts.yaml`、`hosts.yml`、`hosts.toml`、`inventory.yaml`、`inventory.yml`、`inventory.toml` の 6 つで、
  見つかるのは 1 つでなければなりません。`inventory.yaml` を使うために `sinter.yaml` は必要ありません。
  これらの場所に 2 つ以上あるとき（`hosts.yaml` と `inventory.yaml` が並んでいる場合や、Ansible の
  `inventory.yml` がある場合も）はエラーになります。使うファイルを `--inventory` か `sinter.yaml` で指定してください。
- v1.19.0 から: `sinter apply site.yaml @all` でインベントリのすべてのホストを選べます。全台を選ぶのは
  `@all` と書いたときだけで、selector の省略、`all`、`@ALL` では全台になりません。インベントリに `all` という
  グループがあると `@all` は拒否します。プロジェクトファイルの `defaults` に `user`、`port`、`no_ssh_config`、
  `format`、`verbose`、`strict_vars` の既定値を書けます。コマンドラインのオプションが優先し、`user` と `port` は
  インベントリのホスト自身の値も `defaults` より優先します。`--sudo`、承認、鍵、ホストの選択は既定値にできません。
- v1.12.0 から: プロジェクトファイルの `recipe_vars` で、各レシピにそれぞれの変数ファイルを
  与えられます。レシピは自分向けの値だけを受け取り、ほかのレシピの変数について警告されることもなくなります。

  ```yaml
  # sinter.yaml
  version: 1
  recipe_paths: [./recipes]
  recipe_vars:
    10_firewall: [vars/firewall.yaml]
    20_web: [vars/common.yaml, vars/web.yaml]   # 順にマージ
  ```

  キーは拡張子を除いたレシピのファイル名です。記載のないレシピは既定値のままです。`vars_files` や
  `--vars-file` との併用は拒否します。`recipe_vars` がなければ何も変わりません。
- v1.12.0 から: `sinter plugin list`、`verify`、`install`、`remove` で、この Sinter が持つ公式の
  Resource Plugins（firewalld 0.1.0 と 0.2.0、v1.15.0 からは 0.3.0 も）をプラグインルートで管理できます。何もダウンロードしません。
  インストールは、名前を指定しない限り mutate 操作を許可しません（`--allow-mutate`、`--allow-mutate-for`）。
  observe だけの trust エントリでは、`plan` と `apply` はターゲットに接続する前に拒否され、`audit` は使えます。
  [Resource Plugins](docs-site/src/content/docs/ja/reference/resource-plugins.md) を参照してください。
- v1.19.0 から: `sinter plugin publisher`、`describe`、`install`、`update`、`permit`、
  `unpermit`、`remove`、`list`、`verify` は、別のストア（`third-party.toml`）で
  ローカルの署名付き第三者パッケージも管理します。`--unsigned` は開発用ストアに入れ、
  `--dev-plugins` を付けたときだけ読み込みます。有効な署名は公開するファイルを示すだけで
  安全であることは示さず、`observe` は OS サンドボックスではありません。
  [Resource Plugins](docs-site/src/content/docs/ja/reference/resource-plugins.md) を参照してください。
- v1.18.0 から: 型つきのレシピ変数と environment、`in`・`??`・`is null` と決まった関数を使える式、
  追加の facts、`when` で使える読み取り専用の probe、前のリソースの結果による条件
  （`resources.<id>.*`、`allow_skipped`）、すべての種類のリソースの register
  （`observed` / `result`。command の register の既定の上限は 64 KiB）、テンプレート構文 2（`{% if %}`、`{% for %}`、
  `{% raw %}`）、適用内容に結びついた承認、公式の nginx 0.1.0 と apache 0.2.0 plugin
  （plugin ファイル形式 2、手作業で設定。`sinter plugin install` は形式 1 だけ）。通常の CLI はすべてに
  対応します。承認つきの実行、MCP、tunnel は一部（probe、リソースの結果、register、テンプレート、plugin、変動する facts）を、
  ホスト上で何かを変更する前に拒否します。
  [v1.18.0 の機能を使える場所](docs-site/src/content/docs/ja/reference/recipe-format.md#v1180-の機能を使える場所)を参照してください。
  v1.18.0 に含まれないもの: PostgreSQL クラスタの resource、Samba・Squid・MariaDB・Caddy の plugin、
  AWS と KVM の provider。
- `apply` は（理由を問わず）終了コードが 0 でない最初の実行で止まり残りを
  `not_run` とし、`plan`/`audit` は選択された全ホストを
  回ります。一部が失敗して終了コード 0 になることはありません。
- `backup.paths` は、`apply` が何かを変更する前に選択された各ホスト上で
  コピーされます（`~/.sinter/backups/<run-id>/`、`--sudo` 時は
  `/var/lib/sinter/backups/<run-id>/`）。バックアップが失敗すると apply は
  止まります。バックアップはロールバックではありません。

詳細: [CLIリファレンス](https://sinter.fulltrust.co.jp/ja/reference/cli/)。

### CLI終了コード

| Code | 意味 |
|------|------|
| 0 | 正常終了。planで差分が存在しても0。auditではDRIFTもERRORもなし（`NOT_AUDITABLE`/`NOT_APPLICABLE`のリソースが存在してもよい） |
| 2 | validation/schema error |
| 3 | target connection/capability/security error |
| 4 | planを安全に完了できなかった |
| 5 | apply failed |
| 6 | apply became indeterminate。auditでは1件以上のERRORが記録された（ERRORはDRIFTより優先） |
| 7 | auditがDRIFTを検出（ERRORなし） |
| 8 | strict auditでNOT_AUDITABLEあり（DRIFT・ERRORなし） |

## Recipeモデル

YAMLとTOMLは共通のsemantic IRに対するfrontendです。
同等のrecipeはどちらの形式でも、typed value、resource identity、順序、
desired state、ChangeSet、実行動作が同等になります。

トップレベルのフィールドは`version`、`vars`、`include`、`resources`、
`handlers`、（v1.1.0 から）`targets`と`backup`、`env`です。

resource typeは`file`、`directory`、`template`、`link`、
`command`、`package`、`service`です。
handlerは遅延実行されるserviceの`restart` / `reload`アクションです。
v1.2.0以降、ローカルアカウント用の`group`と`user`の2種類があります。
宣言順と`depends_on`による順序、ローカルデータベースのみ、番号の振り直しなし、補助グループは
追加のみ、`absent`は`-r` / `-f`なし、という契約です。v1.5.1 では
`postgresql_role` が加わります。`systemd_timer` は systemd タイマーのユニットと有効化を
管理します（v1.15.0 から）。v1.16.0 では `file_merge`、`dnf_repository`、`dnf_module`、`crypto_policy`、
`sysctl`、`hostname`、`tuned`、`timezone`、`locale`、`kernel_module` が加わり、bundle を入れ子にできます。
v1.17.0 から、`package` は `timeout_seconds`（パッケージのコマンドの時間の上限、1〜3600 秒、
既定 300）を受け付け、1つの RPM パッケージの複数の版が入っていても `state: present` を
満たします。SSH 越しの読み取り専用の `plan` と `audit` は最初の観測をバッチ化します
（`SINTER_OBSERVATION_BATCH=0` で無効）。リソースリファレンスを参照してください。

また、v1.2.0以降は`sinter secrets encrypt | decrypt | list`があり、
標準のage形式でシークレットファイルを暗号化します（受信者、または端末からのみ入力する
パスフレーズ。identityは既定でリポジトリ外）。`sinter secrets keygen -o FILE`
（v1.16.0 から）でageのidentity自体も作れるため、別途`age-keygen`は不要です。`file`リソースは
`content: { secret: <path> }`でそのシークレットから内容を取れ、`user`は
`password_hash: { secret: <path> }`でパスワードハッシュを取れます
（`validate`は復号せず、`plan` / `apply` / `audit`が復号します。ハッシュには`--sudo`が必要です）。
`sinter secrets list --recipe FILE`は、指定したrecipeのどのリソースが各シークレットを使うか、
また指定したrecipeのどれからも参照されていない一覧上のシークレットを示します。
`sinter secrets`リファレンスを参照してください。

移行と復旧（v1.18.0 から）: `sinter discover --secrets encrypt` は、既存
サーバーから指定したファイル、ディレクトリ、ローカルユーザーのパスワードハッシュを、
コントローラ上で 1 つの age 暗号化成果物に収集します（管理対象ホストに age は不要で、鍵も
渡さず、平文の一時ファイルも作りません）。`sinter secrets inspect` と
`sinter secrets restore-recipe` はそれをオフラインで読み、`plan`・`apply`・`audit` 用の
復元レシピ候補（既定は `on_conflict: refuse`）を書きます。既定では秘密情報を収集せず、
SSH 秘密鍵には `--allow-private-keys`、SSH ホスト鍵にはさらに `--allow-host-keys` が必要で、
ホスト鍵は同じサーバーの復旧専用です。`/etc/shadow` をファイルとして収集することは
ありません。ローカル CLI 専用で、MCP、WebMCP、`sinter serve`、トンネルからは使えません。
バックアップや時点スナップショットではありません。実機で実測したのは、Rocky Linux 10（aarch64）と、
v1.20.0 からは x86_64 の Rocky Linux 9 / 10、AlmaLinux 9 / 10、Ubuntu 24.04 / 26.04 です。
暗号化収集と `password_locked` / `password_aging` の期限フェンスは、実測していない OS と
アーキテクチャをすべて拒否します。v1.19.0 までの x86_64 のバイナリでは、どのプラットフォームでも
拒否されます（`inspect` と `restore-recipe` はオフラインで動きます）。`examples/migration/` とガイド「移行と復旧」を参照してください。

v1.19.0 から: `sinter snapshot verify|explain|render` で、`discover --snapshot` のファイルを、ホストに接続
せずに検査・要約し、レシピ候補にできます。`discover` には opt-in のプロファイル `unit-config`（unit
ファイルと管理者の drop-in）と `package-config`（Debian と Ubuntu。パッケージから変更された conffile）、
`--inventory-candidate` が加わりました。Red Hat 系ではパッケージの一覧を収集せず、`package-config` も
unsupported です。手順はチュートリアル「既存サーバーを Sinter の管理下へ移す」を参照してください。

最小構成のrecipe例:

```yaml
version: 1
vars:
  greeting:
    value: hello
    sensitive: false
resources:
  - id: motd
    type: template
    with:
      path: /etc/motd
      source: templates/motd
      mode: "0644"
    notify:
      - restart_motd
handlers:
  - id: restart_motd
    service: motd
    action: restart
```

## セキュリティと安全性

- planは観測のみを行い、対象状態を変更できません。
- applyはすべての変更判断の直前に状態を再観測します。plan結果を
  現在状態として再利用しません。
- stateful resourceは冪等です。2回目のapplyでは不要な変更を行いません。
- SSHは指定された`known_hosts`にすでに存在するホストのみ受け入れます。
  未知または変更された鍵は接続失敗となり、insecureなフォールバックや
  自動登録は行いません。
- リモートコマンドは意図しないshell展開を避け、argvを正確に保持します。
  NUL byteは拒否されます。
- `--sudo`指定時は、target側のすべての操作をrootとして実行するよう、
  non-interactiveな`sudo -n -u root`でsudoに要求します。sudoはrootで実行するか、
  拒否します。Sinterはsudo経由で実行したコマンドのeffective UIDを測定しません。
  指定しない場合はtarget userとして実行します。権限エラー後に勝手にsudoで
  再試行しません。
- command resourceは固定のbaseline environment
  (`PATH`, `LANG`, `LC_ALL`, `HOME`)を使用します。
  controller、SSH session、sudo、login shellの環境変数を継承しません。
  予約済みの変数名をrecipeから上書きすることはできません。
- filesystem mutationでは親pathのtrust boundaryを検証し、想定外の
  symlinkを拒否します。省略された既存metadataを保持し、
  未対応のsecurity metadataを勝手に破棄せず、内容はatomicに
  publishします（rename、または `/tmp` のようなstickyな共有ディレクトリ内での
  privateなstagingファイルのhard linkによる）。stickyでroot所有の共有
  ディレクトリは信頼され、rootとして実行する場合は非特権アカウント自身の
  ディレクトリ配下のpathはそのアカウントとして管理されます（`setpriv`）。
- timeout after dispatch、応答消失、signal不確実性などのindeterminateな
  mutationは自動再試行しません。
- fail-fastにより、最初のfailedまたはindeterminate resourceで後続実行を
  停止し、残りのresourceはblockedとして報告します。
- sensitive valueは通常出力、verbose、diff、registered result、
  diagnostics、structured outputに表示しません。sensitive contentでは
  hashやsizeも非表示にします。
- failed、indeterminate、verification failure、possible-changeを
  実際の結果に沿って報告します。

## サポートプラットフォーム

managed target:

| Platform | Architecture | Package backend | Status |
|----------|--------------|-----------------|--------|
| Ubuntu 24.04 LTS | amd64 | apt | Supported, acceptance-tested |
| Ubuntu 26.04 LTS | amd64 | apt | Supported, acceptance-tested |
| Rocky Linux 9 | x86_64 | dnf | Supported, acceptance-tested |
| Rocky Linux 10 | x86_64 | dnf | Supported, acceptance-tested |
| RHEL 9 | x86_64 | dnf | Supported, acceptance-tested（v1.20.0 で RHEL 9.9 x86_64） |
| RHEL 10 | x86_64 | dnf | Supported, acceptance-tested（v1.20.0 で RHEL 10.3 x86_64） |
| AlmaLinux 9 | x86_64 | dnf | Supported, acceptance-tested |
| AlmaLinux 10 | x86_64 | dnf | Supported, acceptance-tested |
| Oracle Linux | x86_64 | dnf | Expected compatible — not acceptance-tested |

package recipeはplatform-neutralです。同じ`type: package` / `state:
present` resourceを、Ubuntuでは`apt`、RHEL系では`dnf`が処理します。
backendは検出した`/etc/os-release`のidentityから選択されます。

Oracle LinuxはRHEL系platformとして認識され、SinterのDNF backendを
使用します。対応するRHEL系実装と互換性があると見込まれますが、現在
Sinterの実ホスト受入マトリクスには含まれていません。

### パッケージ削除（`state: absent`）

v1.8.0 から、apt / dnf ターゲットの
`state: absent` は `apt-get remove` / `dnf remove` を使わず、`dpkg --remove` または
`rpm -e` で**指定したパッケージだけ**を削除します。ほかの導入済みパッケージが依存して
いれば何も削除せず、依存元を示して失敗します。引き込まれた依存パッケージは残ります。
削除後にパッケージ DB を読み戻し、ほかのパッケージが消えた場合や新しい依存問題が出た場合は
失敗とします（dnf のロックを使わない writer との競合は、その commit がこの読取りより前の
場合に限り検出されます）。削除は `dnf history` / `/var/log/apt/history.log` に記録されません。ロックは
apt では厳密（dpkg のロック）、dnf ターゲットでは dnf・dnf-automatic・yum を排他しますが、
PackageKit・`microdnf`・手で実行した `rpm` は**排他しません**。依存による拒否、ロックの競合、
失敗の場合まで実機で確認済み: Ubuntu 24.04、Rocky Linux 9.8 / 10.2。v1.20.0 のリリース受入では
全 8 ターゲット（Ubuntu 24.04/26.04、Rocky Linux 9/10、RHEL 9/10、AlmaLinux 9/10）で
1 パッケージの削除を実施し、ネイティブのパッケージツールで確認しました。**未検証**:
Oracle Linux、Rocky Linux 8。dnf ターゲットでは、小さな VM で 1 回の削除に数秒から数分かかります。
詳細・失敗の種類・dpkg の `deinstall ok installed` の注意は
[package リファレンス](docs-site/src/content/docs/ja/reference/resources/package.md)
を参照してください。

## 検証と受入

v1.0.0 以降の各リリースは、公開前にリリース成果物そのものを受入検証し、その受入証跡
（manifest、raw log、チェックサム）をリリースと一緒に公開します。v1.17.0 からは、
変更の影響に応じて範囲を決めます（[リリース手順](RELEASE.md)）。full の受入（すべての
対応ターゲットですべてのチェック）か、full が必要な条件に当たらない場合は、AlmaLinux と
RHEL を互換プロファイルで行う代表受入です。

Sinter v1.20.0 のリリースは、Linux x86_64 検証ゲートを通過した後、リリース成果物そのもの
（`sinter-v1.20.0-linux-x86_64.tar.gz`）を **full の受入**で受入検証しました。
全 8 対応ターゲットで各 112 チェックを実行し、各ターゲットは新しいローカルの x86_64 KVM
仮想マシン（エミュレーションではなく、ハードウェアによる native の仮想化）で検証しました。
成果物と実行ファイルの SHA-256 は全ターゲットで再確認しました。合計は **896 チェック、
通過 877、対象外 19、失敗 0、スキップ 0、未実行 0** です。**対象外（not applicable）は
合格として数えません。** 各対象外チェックは、固定された適用可否表の理由と証明行とともに
受入 manifest に記録されています。

| ターゲット | 通過 / 総チェック | 対象外 | 判定 |
|------------|-------------------|--------|------|
| Ubuntu 24.04.5 LTS x86_64 | 106 / 112 | 6 | PASS |
| Ubuntu 26.04.1 LTS x86_64 | 106 / 112 | 6 | PASS |
| Rocky Linux 9.9 x86_64 | 111 / 112 | 1 | PASS |
| Rocky Linux 10.3 x86_64 | 111 / 112 | 1 | PASS |
| RHEL 9.9 x86_64 | 111 / 112 | 1 | PASS |
| RHEL 10.3 x86_64 | 110 / 112 | 2 | PASS |
| AlmaLinux 9.9 x86_64 | 111 / 112 | 1 | PASS |
| AlmaLinux 10.3 x86_64 | 111 / 112 | 1 | PASS |

19 件の対象外は、記録された適用可否表の項目です（EL9 は `kernel-core` が単一版、EL10 は
DNF module stream なし、Ubuntu は NetworkManager 未導入と DNF ホストでないための
PostgreSQL チェック）。RHEL の結果は RHEL 9.9 と RHEL 10.3 の x86_64 に限られ、
他の RHEL 9/10 マイナーリリースは個別に検証していません。

各ターゲットで tarball と展開したバイナリがバイト単位で同一（SHA-256）であることを確認し、
112 チェックのリリース受入シナリオを実行しました。v1.16.0 のシナリオ（成果物同一性、
プラットフォーム検出、SSHコマンド実行、`package` のinstall/removeとネイティブ検証・
冪等性、パッケージの進捗出力、`file`、`service`、`command` のguard、変更前失敗、
機密の秘匿、strict と default の audit policy を含む `audit`、plugin コマンド、
`recipe_vars`、`systemd_timer`、接続リスクによる拒否と承認つきのapply、使い捨ての対象への
firewalld 0.3.0、非活性の `nm_connection` プロファイル、`sinter discover`、v1.16.0 の
リソースと bundle のチェック）に、v1.17.0 のチェック（`2025-03-26` と `2026-07-28` の
プロトコルと組み込みの Skills による stdio 上の `sinter mcp`、`package` の
`timeout_seconds` の値（検証のみ）、複数版の `kernel-core`、`plan` と `audit` の SSH 観測の
バッチ化）を加えたものです。ターゲットごとの結果と対象外のチェックとその理由は
[v1.20.0 の受入証跡](https://github.com/hagix9/sinter/releases/tag/v1.20.0)と
[manifest](release/evidence/v1.20.0/acceptance-manifest.json)にあります。

リリース受入では、実際の ChatGPT との接続や公式の Secure MCP Tunnel クライアント、
Tunnel Apply（`sinter runner`、署名つきの承認、FIDO2 のハードウェアキー）、名前付きの
複数トンネルのプロファイル、Skills の取り込み、300 秒を超えて動くパッケージのコマンド、
aarch64 の実機（リリース成果物は x86_64 のみ）は確認していません。
リリース受入は、宣言した loopback の管理経路で、使い捨ての対象（zone、ダミーの interface、
source のネットワーク）にだけ firewalld 0.3.0 を適用します。firewalld 0.2.0 plugin は
install、verify、remove を行いますが、その規則は適用しません。また、`nm_connection` の
活性化・非活性化と NetworkManager のチェックポイント、`sinter serve`（v1.14.0 で追加）と、
v1.11.0 で追加された機能（ディレクトリ名による bundle、`recipe_paths` 以下の recipe 検索、
`inventory.*` の名前）と v1.10.0 で追加された機能（selector、inventory の自動検出、
project file、複数の variables file、backup store、partial run）は実行していません
（[v1.20.0 のリリースノート](https://github.com/hagix9/sinter/releases/tag/v1.20.0)参照）。
v1.20.0 の制限は [v1.20.0 の新機能](#v1200-の新機能)と
[サポートプラットフォーム](#サポートプラットフォーム)に記載しています。

履歴: v1.19.0 は同じ 8 ターゲットでの full の受入検証を同じ件数で通過しています（896 チェックの
うち 877 が通過、失敗 0、対象外 19。[v1.19.0 の受入証跡](https://github.com/hagix9/sinter/releases/tag/v1.19.0)と[manifest](release/evidence/v1.19.0/acceptance-manifest.json)）。
v1.18.1 は同じ 112 チェックのシナリオを 6 ターゲットで実行しました（672 チェックの
うち 656 が通過、失敗 0、対象外 16）。RHEL 9 と RHEL 10 は実行していません（そのリリースに
限った Owner の例外）。Secure MCP Tunnel 経由の ChatGPT 接続は正式な受入試験を完了して
おらず、端から端までの動作は未確認でした。v1.18.0 と v1.17.1（Tunnel Apply のセキュリティ
修正リリース）も同じ件数で通過しています。v1.18.0 の受入証跡には既知の制限があります。
Linux x86_64 検証ゲートは、製品の入力（ソース、依存関係、Rust のテスト）が同一の以前の
リリース候補コミットで実行したため、公開した manifest はゲートのコミットについてリリースの
checker で不合格になります（限定的な Owner の例外として記録）。
Sinter v1.18.0 も同じ6ターゲットでの full の受入検証（672チェックのうち656が通過、失敗0、対象外16。[v1.18.0 の受入証跡](https://github.com/hagix9/sinter/releases/tag/v1.18.0)と[manifest](release/evidence/v1.18.0/acceptance-manifest.json)）を通過しています。
Sinter v1.17.0 も同じ6ターゲットでの full の受入検証（672チェックのうち656が通過、失敗0、対象外16。[v1.17.0 の受入証跡](https://github.com/hagix9/sinter/releases/tag/v1.17.0)と[manifest](release/evidence/v1.17.0/acceptance-manifest.json)）を通過しています。
Sinter v1.16.0 も以前の同じ8台での受入検証（840チェックのうち827が通過、失敗0、対象外13。[v1.16.0 の受入証跡](https://github.com/hagix9/sinter/releases/tag/v1.16.0)と[manifest](release/evidence/v1.16.0/acceptance-manifest.json)）を通過しています。
Sinter v1.15.0 も以前の同じ8台での受入検証（608チェックのうち606が通過、失敗0、対象外2。[v1.15.0 の受入証跡](https://github.com/hagix9/sinter/releases/tag/v1.15.0)と[manifest](release/evidence/v1.15.0/acceptance-manifest.json)）を通過しています。
Sinter v1.14.1 も以前の同じ8台での受入検証（480チェック、失敗0。[v1.14.1 の受入証跡](https://github.com/hagix9/sinter/releases/tag/v1.14.1)と[manifest](release/evidence/v1.14.1/acceptance-manifest.json)）を通過しています。
Sinter v1.14.0 も以前の同じ8台での受入検証（480チェック、失敗0。[v1.14.0 の受入証跡](https://github.com/hagix9/sinter/releases/tag/v1.14.0)と[manifest](release/evidence/v1.14.0/acceptance-manifest.json)）を通過しています。
Sinter v1.13.0 も以前の同じ8台での受入検証（480チェック、失敗0。[v1.13.0 の受入証跡](https://github.com/hagix9/sinter/releases/tag/v1.13.0)と[manifest](release/evidence/v1.13.0/acceptance-manifest.json)）を通過しています。
Sinter v1.12.0 も以前の同じ8台での受入検証（480チェック、失敗0。[v1.12.0 の受入証跡](https://github.com/hagix9/sinter/releases/tag/v1.12.0)と[manifest](release/evidence/v1.12.0/acceptance-manifest.json)）を通過しています。
Sinter v1.11.0 も以前の同じ8台での受入検証（312チェック、失敗0。[v1.11.0 の受入証跡](https://github.com/hagix9/sinter/releases/tag/v1.11.0)と[manifest](release/evidence/v1.11.0/acceptance-manifest.json)）を通過しています。
Sinter v1.10.0 も以前の同じ8台での受入検証（312チェック、失敗0。[v1.10.0 の受入証跡](https://github.com/hagix9/sinter/releases/tag/v1.10.0)と[manifest](release/evidence/v1.10.0/acceptance-manifest.json)）を通過しています。
Sinter v1.9.0 も以前の同じ8台での受入検証（312チェック、失敗0。[v1.9.0 の受入証跡](https://github.com/hagix9/sinter/releases/tag/v1.9.0)と[manifest](release/evidence/v1.9.0/acceptance-manifest.json)）を通過しています。
Sinter v1.8.0 も以前の同じ8台での受入検証（264チェック、失敗0。[v1.8.0 の受入証跡](https://github.com/hagix9/sinter/releases/tag/v1.8.0)）を通過しています。
Sinter v1.7.0 も以前の同じ8台での受入検証（264チェック、失敗0。[v1.7.0 の受入証跡](https://github.com/hagix9/sinter/releases/tag/v1.7.0)）を通過しています。
Sinter v1.5.2 も以前の同じ8台での受入検証（264チェック、失敗0。[v1.5.2 の受入証跡](https://github.com/hagix9/sinter/releases/tag/v1.5.2)）を通過しています。
Sinter v1.5.1 も以前の同じ8台での受入検証（264チェック、失敗0。[v1.5.1 の受入証跡](https://github.com/hagix9/sinter/releases/tag/v1.5.1)）を通過しています。
Sinter v1.5.0 も以前の同じ8台での受入検証（264チェック、失敗0。[v1.5.0 の受入証跡](https://github.com/hagix9/sinter/releases/tag/v1.5.0)）を通過しています。
Sinter v1.4.0 も以前の同じ8台での受入検証（264チェック、失敗0。[v1.4.0 の受入証跡](https://github.com/hagix9/sinter/releases/tag/v1.4.0)）を通過しています。
Sinter v1.2.0 も以前の同じ8台での受入検証（1240チェック、失敗0。[v1.2.0 の受入証跡](https://github.com/hagix9/sinter/releases/tag/v1.2.0)）を通過しています。
Sinter v1.1.3、v1.1.2、v1.1.1、v1.1.0、v1.0.0 も以前の同じ8台での受入検証（408/408）を、v0.5.1 と v0.4.1 も
それぞれ以前の8台での受入検証（344/344）を通過しています。その記録と以前のVM検証・リリース証跡は履歴として保持します。

すべてのmanaged targetには、systemd、OpenSSH server、`/bin/sh`、
`attr` package（`/usr/bin/getfattr`。書き込み前に拡張属性とPOSIX ACLを
確認するために使用。各ターゲットで `test -x /usr/bin/getfattr` を確認し、
不在なら apt または dnf で `attr` をインストールしてください）、および権限昇格が必要な場合の
passwordless `sudo -n`が必要です。controllerのreference environmentは
macOS、Ubuntu 24.04 LTS、Ubuntu 26.04 LTS、Rocky Linux 9、
Rocky Linux 10、RHEL 9、RHEL 10、AlmaLinux 9、AlmaLinux 10、
およびバイナリをbuildできるその他のx86_64 Linux環境です。

## テスト

テストスイートは`src/`内のunit testと、`tests/`内の
integration / acceptance testに分かれています。

| Suite | 対象 |
|-------|------|
| lib unit tests | value model, frontends, expressions/Unknown, paths, argv quoting, package states |
| `frontends` | YAML/TOML equivalence and IR fixtures, schema rejection, includes |
| `engine` | file/directory/link/template, plan safety, idempotency, fail-fast, static identifiers |
| `commands` | guards, registers, changed_when, environment baseline, exit codes |
| `handlers` | delayed handlers, dedup, fail-fast, verification gating |
| `package_service` | apt install/remove/idempotency, systemd state/enabled combinations |
| `file_safety` | trust boundary, symlink rejection, metadata preservation, atomic publication, failure injection |
| `truthfulness` | result-dimension matrix, ordering, dependency blocks |
| `cli` | exit codes, JSON output, sensitive-output redaction |
| `ssh` | real SSH integration (known_hosts, sudo, argv exactness, timeouts, signals) |

reference targetでフルスイートを実行します。

```sh
cargo test
```

SSH integration testは、使い捨てのUbuntu targetを指す環境変数で有効化します。

```sh
export SINTER_TEST_SSH_HOST=127.0.0.1
export SINTER_TEST_SSH_PORT=22
export SINTER_TEST_SSH_USER=ubuntu
export SINTER_TEST_SSH_KNOWN_HOSTS=/path/to/known_hosts
export SINTER_TEST_SSH_IDENTITY=/path/to/test_key
cargo test --test ssh
```

外部観測とinstrumented command logの両方を使い、planがmutationを
行わないこと、および冪等な2回目のapplyでmutation operationが
発行されないことを検証します。

## リポジトリ構成

```text
src/
  value.rs         common semantic value model
  yaml.rs          YAML frontend (rejects aliases/anchors/merge/dupes/non-finite)
  toml_front.rs    TOML frontend (rejects datetimes/non-finite)
  document.rs      schema validation of parsed documents
  ir.rs            intermediate representation constants
  model.rs         include expansion, loops, static identifiers, graph validation
  expressions.rs   expression language, interpolation, Unknown semantics
  facts.rs         target fact model
  executor.rs      local/SSH execution, known_hosts, sudo, exact argv
  targetfs.rs      target filesystem trust checks and atomic publication
  resources.rs     resource implementations
  engine.rs        plan/apply engine, ordering, dependencies, handlers, fail-fast
  audit.rs         read-only audit engine (per-resource compliance/drift)
  result.rs        result dimensions (execution/change/verification/disposition)
  diff.rs          truthful, sanitized diff rendering
  output.rs        human and JSON rendering with sensitive redaction
  error.rs         error kinds and exit codes
  progress.rs      internal progress events (stage, count, item kind and id only)
  progress_session.rs  progress mode decision, session worker, bounded teardown
  progress_tty.rs  transient terminal progress line (stderr)
  progress_plain.rs  opt-in persistent progress lines (SINTER_PROGRESS=plain)
  mcp.rs           read-only MCP stdio adapter
  targets.rs       administrator-owned named SSH target profiles for MCP
  main.rs          CLI
tests/             acceptance and integration test suites
```

## MCPインターフェイス

**ステータス:** v0.5.0でリリース。

`sinter mcp` は、stdio上で動作する最小限のstrictly **読み取り専用**な
MCP（Model Context Protocol）エンドポイントを提供します
（newline-delimited JSON-RPC 2.0）。authoritative coreの薄い
アダプタであり、validation、platform、planningの規則を再実装しません。

ツール（すべて読み取り専用。apply/execute/installツールは意図的に
存在しません）:

| ツール | 目的 |
|--------|------|
| `sinter_get_version` | crateバージョンとread-only capabilityの表明。 |
| `sinter_classify_platform` | `/etc/os-release`の内容からターゲットを分類（family、package backend）。実際のplatform modelを使用。 |
| `sinter_validate_manifest` | 実際の`load_model`パーサでrecipeテキストを検証。構造化されたdiagnosticsを返す。 |
| `sinter_inspect_manifest` | recipeの構造的サマリ: resource identity、type、依存関係、sensitive flag。値は返しません。 |
| `sinter_plan` | **supplied-facts**なターゲットスナップショット（`ubuntu2404`、`ubuntu2604`、`rocky9`、`rocky10`）に対してrecipeをplan。in-processのscripted targetを使用 — 実際のplanningコードを使いますが、SSHも実ホストも使わず、`Mode::Plan`のみ。 |
| `sinter_list_targets` | 管理者が設定したSSHターゲットプロファイルのopaqueな名前を一覧（名前のみ — 接続情報は返しません）。 |
| `sinter_plan_host` | **named** SSHターゲットプロファイルに対してrecipeをplan。productionの`Mode::Plan`パスによる実ホストの読み取り専用観測。 |
| `sinter_audit_host` | named SSHターゲットがrecipeを満たすかを、productionの`run_audit`パスで監査。読み取り専用。 |

利用できないもの: apply、任意コマンド実行、あらゆるmutation。
リモートアクセスは管理者が設定したnamed targetを**通じてのみ**可能です
（後述）。

v1.17.0 から、`sinter mcp` は1つのプロセスで `2025-03-26` と `2026-07-28` の両方の
プロトコルリビジョンに応答し、`--skills` で Skills（Beta。何の権限も与えない参考情報）を
提供できます。既定では無効の operate プロファイルを有効にすると、その tool は管理者が
公開した recipe の apply を*要求*することだけができます。Owner が MCP の外で `ssh-keygen`
の署名によって承認し、別の `sinter runner` が署名された内容だけを適用します。
`sinter serve --name` で名前付きの複数の tunnel プロファイルを動かせます。ドキュメント
サイトのガイド「sinter mcp の使い方」「MCP で Skills を使う」「Tunnel Apply」「複数の tunnel（名前付きプロファイル）」を
参照してください。いずれも実際の ChatGPT との接続や公式の tunnel クライアントでは
確認していません。

MCP manifestはinline contentのみ受け付けます: `include:`と`source:`は
パース済み構造上で、すべてのmanifest消費ツールでロード前に拒否されるため、
manifestがcontrollerローカルのファイルシステム読み取り権限を与えることは
ありません。この制限はMCP固有です — 通常のCLI recipeは引き続き完全な
`include:`/`source:`をサポートします。

クライアント設定例（stdioサーバ）:

```json
{ "mcpServers": { "sinter": { "command": "sinter", "args": ["mcp"] } } }
```

### Named target（`--targets-file`）

`sinter mcp --targets-file targets.toml` は、起動時に読み込まれ
immutableなnamed SSHプロファイルのレジストリを通じて、実ホストの
読み取り専用観測を有効にします。MCPクライアントはターゲットを
**opaqueな名前でのみ**参照でき、host、port、user、known_hosts、
identity file、sudo、その他の接続パラメータを指定できません。
これらは管理者が所有するプロファイルポリシー専用です。

```toml
[targets.web01]
host = "web01.example.com"
port = 22                    # optional, default 22
user = "deploy"
known_hosts = "/secure/path/known_hosts"
identity_files = ["/secure/path/id_ed25519"]  # optional
sudo = false                 # optional: profile-owned privilege policy

[targets.db01]
host = "10.0.0.20"
user = "ops"
known_hosts = "/secure/path/known_hosts"
sudo = true
```

- プロファイル名: `[A-Za-z0-9_-]`、英数字で開始、最大64文字。
- ファイルは起動時に一度だけパースされます。ファイルがない、読めない、
  malformed、構造的に不正な場合、`sinter mcp`はエラーで中断します。
  暗黙のデフォルトパスも環境変数による探索もありません。
- `--targets-file`なしの場合、host toolは登録されますがfail closedです:
  `sinter_list_targets`は空リストを返し、plan/audit呼び出しは
  `unknown target`を報告します。
- host toolはproductionのPlan/Auditパスを再利用します: read-onlyな
  `TargetFs`上の`Mode::Plan`（mutation permitは取得不能）、command
  resourceは実行されず、`run_audit`はpermitを生成し得るengineを
  さらに拒否します。
- `sinter_list_targets`は名前のみを返します。underlying diagnosticは
  sanitizeされ、プロファイル内部情報（host、user、key path）がMCP出力に
  届きません。
- `identity_files`を省略または空にした場合、既存のSinter SSH認証動作に
  従い、デフォルトのidentity解決を使うことがあります。認証を無効化する
  ものではありません。
- host plan出力はfileやtemplateのbodyを返しません: content diffは
  manifestの`sensitive`フラグに関係なくMCP境界で常にredactされます。

これはドキュメントサイトのWebMCP（ブラウザ側、ドキュメント検索のみ）と
は無関係です。Core MCPはSinter自身の操作を公開します。

## ChatGPT Plugin（一時停止中）

> **一時停止中。** 公開 ChatGPT Plugin / remote MCP の公開経路は、Sinter 本体の
> 体験に注力するため現在一時停止しており、利用申請の受付も保留しています。
> Sinter CLI、`sinter mcp`、WebMCP には影響しません。以下は構築済みの構成の
> 説明です。

Sinter ChatGPT Plugin を使うと、ChatGPT から **ご自身の** Sinter 環境にある
read-only の `sinter mcp` tool を呼び出せます:

```text
ChatGPT → Sinter Plugin → 公開 Gateway (https://gateway.fulltrust.co.jp/mcp)
        → あなたのアカウントの controller → あなたの sinter-bridge → ローカルの `sinter mcp`
```

- 公開 Gateway（`gateway/` crate）は ChatGPT を OAuth で認証し、MCP リクエストを
  中継します。あなたの Sinter ホストではなく、あなたのサーバーへ接続することも
  ありません。
- `sinter-bridge` はあなたのマシンで動作し（外向き HTTPS のみ）、各リクエストを
  ローカルの `sinter mcp` 子プロセスへ渡します。すべての tool は read-only で、
  `readOnlyHint: true`、`destructiveHint: false`、`openWorldHint: false` の
  annotation が付いています。
- Sinter for ChatGPT は現在招待制です。利用を希望する場合は
  [Fulltrust お問い合わせフォーム](https://fulltrust.co.jp/contact/index.html) から、お問い合わせ内容に
  「Sinter利用希望」と記載してご連絡ください（サーバー情報・認証情報・トークンは
  記載しないでください）。Gateway 運用者がサインインアカウントを用意し、bridge 用の
  1 回限りの registration token を発行します。

セットアップ、トラブルシューティング、セキュリティ / プライバシーの詳細:
[ChatGPT Plugin ガイド](https://sinter.fulltrust.co.jp/ja/guides/chatgpt-plugin/)

## バグと脆弱性の報告

- バグ: [Issue トラッカー](https://github.com/hagix9/sinter/issues)に
  Issue を作成してください。
- セキュリティ脆弱性の疑い: 公開 Issue にせず、[SECURITY.md](SECURITY.md)
  の手順に従って非公開で報告してください。
- コントリビューション:
  [コントリビューションガイド](https://sinter.fulltrust.co.jp/ja/contributing/)
  を参照してください。

## ライセンス

Sinterは以下のいずれかを選択できるデュアルライセンスです。

- Apache License, Version 2.0 ([`LICENSE-APACHE`](LICENSE-APACHE))
- MIT License ([`LICENSE-MIT`](LICENSE-MIT))

リリースアーカイブには `THIRD-PARTY-LICENSES` と
`THIRD-PARTY-LICENSES-rust-std.html` も含まれます。`sinter` 実行ファイルに
組み込まれた第三者コードのライセンスと著作権表示です（`Cargo.lock` から生成。
[`release/third-party/README.md`](release/third-party/README.md) を参照）。
