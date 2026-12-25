---
title: package
description: ターゲットのパッケージバックエンドでパッケージをインストール・削除する。
---

**目的:** ターゲットのネイティブなパッケージバックエンド — Ubuntu
では `apt`、RHEL 系ターゲットでは `dnf` — を使って、パッケージが
インストール済み（`present`）または削除済み（`absent`）であることを
保証する。

## 書式

```yaml
- id: tree
  type: package
  with:
    name: tree
    state: present
```

操作ごとに環境変数を明示できます。環境変数はこのパッケージ操作（権限
昇格した `apt` / `dnf` の実行を含む）にだけ渡され、ホスト全体の永続的な
設定にはなりません。

```yaml
- id: install-tools
  type: package
  with:
    name: curl
    state: present
    env:
      HTTP_PROXY: "http://proxy.example.com:3128"
      HTTPS_PROXY: "http://proxy.example.com:3128"
      NO_PROXY: "localhost,127.0.0.1,.example.internal"
```

## パラメータ

| パラメータ | 必須 | 型 | デフォルト | 説明 |
|-----------|------|-----|-----------|------|
| `name` | はい | string | — | パッケージ名（検証される）。dnf ターゲットでは DNF のアーキテクチャ指定形式 `NAME.ARCH`（例: `glibc.i686`）も使えます。[アーキテクチャ指定の名前](#アーキテクチャ指定の名前dnf)を参照してください。 |
| `state` | はい | string | — | `present` または `absent`。必須。 |
| `env` | いいえ | string の map | 空 | このパッケージ操作に渡す環境変数。 |
| `creates_accounts` | いいえ | map | 空 | このパッケージのインストールで作られるアカウント: `{ users: [...], groups: [...] }`。[パッケージが作るアカウント](#パッケージが作るアカウント)を参照してください。 |
| `timeout_seconds` | いいえ | integer | `300` | パッケージを変更するコマンドの実行時間の上限（秒、`1`〜`3600`）。[時間の上限](#時間の上限)を参照してください。v1.17.0 から。 |
| `install_weak_deps` | いいえ | boolean | ホストの設定 | DNF ターゲット専用。弱い依存関係（RPM の `Recommends:` / `Supplements:`）を入れる（`true`）か入れない（`false`）か。[弱い依存関係と Recommends](#弱い依存関係と-recommends)を参照してください。v1.22.0 から。 |
| `install_recommends` | いいえ | boolean | ホストの設定 | APT ターゲット専用。パッケージが推奨するパッケージを入れる（`true`）か入れない（`false`）か。[弱い依存関係と Recommends](#弱い依存関係と-recommends)を参照してください。v1.22.0 から。 |

## 期待される動作

- バックエンドはターゲットの `/etc/os-release` の識別情報から自動的に
  選択されます — レシピはプラットフォーム中立のままです。
- Ubuntu での `present` → `apt`。RHEL 系ターゲット（Rocky Linux、RHEL、
  AlmaLinux、Oracle Linux）→ `dnf`。
- バージョン固定はありません。
- **複数のバージョン・アーキテクチャが入っている場合（dnf）。** `kernel-core` のような
  installonly パッケージは複数のバージョンが同時に入り、multilib のホストでは 1 つの名前が
  2 つのアーキテクチャで入ることがあります。`name` と完全に一致するインストール済みの
  インスタンスをすべて読み、すべて検査します。正しい集合であれば `present` を満たし、古い
  バージョンの削除や更新はしません。2 つ以上入っている間の `absent` は拒否されます
  （plan ではエラー、`apply` では変更なしの失敗）。先に余分なバージョンを削除するか、
  `NAME.ARCH` で 1 つのアーキテクチャを指定してください
  （[アーキテクチャ指定の名前](#アーキテクチャ指定の名前dnf)を参照）。`name-version` は
  選択子ではなく、失敗します。*（v1.17.0 から。以前のリリースではこのホストで `present` が失敗しました。）*
- dnf ターゲットでは、インストールはプライベートキャッシュ
  スナップショット経由で行われます —
  [実行モデル](/ja/concepts/execution-model/)と
  [Rocky ガイド](/ja/guides/rocky-linux/)を参照してください。
- apt ターゲットでは、Sinter は `apt-get update` を実行しません。パッケージ一覧が
  すでにある必要があります。一覧の無い新しいイメージでは導入が失敗します
  （`E: Unable to locate package`。apt の出力は信用しないので、変更の可能性ありと
  報告されます）。先に一覧を更新してください。例えば、`/usr/bin/apt-get update` を
  実行する `command` リソース（`changed_when: "false"`）をパッケージより前に宣言します。
- 壊れたパッケージ状態（設定途中など）は自動修復ではなく失敗と
  なります。

## パッケージが作るアカウント

多くのパッケージは、インストール時にシステムアカウントを作ります
（`postgres`、`apache`、`nginx` など）。パッケージがまだ入っていないホストでは、
`plan` の時点でそのアカウントが存在しないため、そのアカウントが所有する
`file` や `directory` を検査できません。Sinter は、パッケージがどのアカウントを
作るかを推測しません。パッケージ側に書いてください。

```yaml
- id: server
  type: package
  with:
    name: postgresql-server
    state: present
    creates_accounts:
      users: [postgres]
      groups: [postgres]

- id: conf_d
  type: directory
  depends_on: [server]
  with:
    path: /var/lib/pgsql/data/conf.d
    owner: postgres
    group: postgres
    mode: "0700"
```

```toml
[[resources]]
id = "server"
type = "package"
with = { name = "postgresql-server", state = "present", creates_accounts = { users = ["postgres"], groups = ["postgres"] } }
```

- `plan` では、パッケージより後に実行され、これらのアカウントを `owner`、
  `group`、補助グループとして指定するリソースは、失敗ではなく
  **apply で判定**と報告されます。ただし、パッケージがインストール予定で、
  アカウントが実際に存在しない場合に限ります。
- パッケージがすでに入っているのにアカウントがない場合、plan はエラーを
  報告します。何もインストールしなければ、アカウントは作られないためです。
- `apply` の動作は変わりません。パッケージのインストール後にアカウントを
  実際に調べ、存在しなければ失敗します。
- `creates_accounts` は依存関係を追加せず、順序も変えません。名前はリテラルで書きます
  （式は使えません）。キーは `users` と `groups` だけです。
- [バンドル](/ja/reference/cli/)のレシピ間でも同じです。前のレシピのパッケージ
  は、同じホストの後続レシピに効きます。
- 従来の方法も使えます。パッケージが使う属性で、`user`／`group` リソースを
  パッケージの前に宣言します。

## 削除（`state: absent`）— apt / dnf ターゲット

> **v1.8.0 から。** この節は v1.8.0 でリリースされた削除（WP-PKG-CORE-REPAIR）を
> 説明します。v1.7.0 以前は、パッケージマネージャーに削除を任せていた
> （`apt-get remove`、`dnf remove`）ため、逆依存のパッケージまで削除される
> ことがありました。

Sinter は、**指定した導入済みパッケージだけ**を削除します。

| バックエンド | 削除 | 事前の dry-run |
|--------------|------|----------------|
| apt（Ubuntu） | `dpkg --remove NAME` | `dpkg --dry-run --remove NAME` |
| dnf（RHEL 系） | `rpm -e NEVRA`（dnf 自身のプロセスロックを保持して実行） | `rpm -e --test NEVRA` |

- パッケージマネージャーの resolver に削除対象の集合を決めさせることはありません。
  `apt-get remove`、`dnf remove`、autoremove、purge、`--force-depends` /
  `--nodeps` は使いません。
- **ほかの導入済みパッケージが依存していれば何も削除せず**、依存元の名前を示して
  失敗します（sensitive なリソースでは件数だけ）。先に依存元を削除または置き換えて
  ください。
- **そのパッケージが引き込んだ依存パッケージは残ります**（不要になっても削除されません）。
  削除したい場合は、それぞれに `state: absent` のリソースを宣言してください。
- 次の場合も、何も削除する前に拒否します: essential / protected（dpkg）、dnf の保護
  （`dnf` 自身、`/etc/dnf/protected.d`、`dnf.conf` の `protected_packages`）、
  実行中カーネルのイメージを所有するパッケージ、複数インスタンスの導入（別アーキテクチャ・
  別バージョン。別アーキテクチャが設定ファイルだけ残っている、または未導入の場合は数えません）、クリーンな導入状態ではない、DNF 設定やパッケージ DB を読めない・
  解釈できない。
- 削除後にパッケージ DB を読み戻して確認します: 対象が消えていること、**ほかの
  パッケージが消えていないこと**、削除前と比べて新しい依存問題や設定途中のパッケージが
  無いこと。満たさなければ失敗として報告します。Sinter がホストを修復することは
  ありません。計画（何を確認したか）と実績（何が見つかったか）は別々に報告します。
- `with.env` のうち削除コマンドに渡るのは `DEBIAN_FRONTEND`、`DEBIAN_PRIORITY`、
  `NEEDRESTART_MODE`、`NEEDRESTART_SUSPEND` だけです。ほかの名前は捨てられます
  （結果に個数が出ます）。

### 記録されるもの・残るもの

- この方式の削除は、パッケージマネージャー自身の履歴（`dnf history`、
  `/var/log/apt/history.log`）には**記録されません**。apt / dnf のフック（needrestart、
  etckeeper など）も動きません。dpkg は設定ファイルを残します（`apt-get remove` と同じ）。
- **dpkg は、依存の確認と pre-removal スクリプトの実行より前に、削除の要求を DB に
  書きます。** その後 dpkg が拒否したりスクリプトが失敗したりすると、パッケージは導入
  されたまま `deinstall ok installed`（post-removal スクリプトの失敗後は
  `half-installed`）という状態になります。Sinter はこの状態を読みません。リソースは
  「変更の可能性あり・検証は不明」と報告し、この状態を直すまで、そのパッケージを観測する
  後続のリソースは失敗します（例: `dpkg --set-selections` で `<name> install` を指定、
  `dpkg --configure -a`）。通常の逆依存による拒否では、先に DB に書き込まない dry-run が
  拒否するので、この状態は残りません。

### ロックと、ロックが及ばない範囲

| 同時に動くもの | apt ターゲット | dnf ターゲット |
|----------------|----------------|----------------|
| `apt`、`dpkg`、unattended-upgrades | 削除は即座に失敗（dpkg のロック）。何も変更しない | – |
| `dnf`、`dnf-automatic`、`yum` | – | 実行中のトランザクションがあると `rpm` の前に失敗。削除中に始まったものは `rpm` が終わるまで待つ（Sinter が dnf のプロセスロックを保持） |
| ほかの `rpm` トランザクション | – | 待たずに即失敗（端末が無いため） |
| PackageKit、`microdnf`、手で実行した `rpm -U` | – | **排他されません** |

dpkg はロックを保持したまま依存を確認します。rpm は、トランザクションロックを取る直前に
依存を確認するため、dnf のロックを使わないプロセスがその瞬間に導入した依存元を見逃す
ことがあります。その場合、**ほかのプロセスの commit が Sinter のパッケージ DB の読取りより
前に済んでいれば**、削除後の確認が依存破壊を失敗として報告します。commit がそれより後なら、
削除は成功として報告されます。Sinter が元に戻すことはできません。

dnf の `persistdir` が既定値でない場合（`dnf.conf` または `automatic.conf`）は、dnf の
ロックが別の場所にあるため、削除を拒否します。

そのほか、削除せずに拒否・失敗する場合:

- dnf ターゲットで `dnf` が未導入、または `/var/lib/dnf` が無い（ロックのラッパーを実行
  できない）: 変更なしで拒否します。
- `dpkg.cfg` の `ignore-depends=NAME` はコマンドラインから打ち消せません。dpkg は依存元が
  必要としていても削除し、削除後の確認（`apt-get -s check`）だけが依存破壊を報告します。
- 削除対象パッケージのメンテナスクリプトが `dnf` / `yum` を実行すると、`rpm` の実行中に
  Sinter が保持するロックを待ちます。時間の上限（`timeout_seconds`、既定 300 秒）に達すると
  Sinter がコマンド全体を kill し、rpm のトランザクションが中途半端に残ることがあります。
- 削除の実行中に Sinter 自体が kill（SIGTERM / SIGKILL）された場合、`dpkg` / `rpm` は止まらず
  最後まで実行され、パッケージ DB は整合したままですが、結果を報告する者がいません。
  あとで audit を実行してください（切断後に出力を書き続けるスクリプトは未検証です）。
- ほかのプロセスが先にパッケージを削除していた場合、変更なしで失敗として報告します
  （「the package was already gone」。apt / dnf 共通）。
  apt では dpkg 自身の警告（`ignoring request to remove NAME which isn't installed`、および
  設定ファイルだけが残っている旨の警告。名前の後ろに `:arch` が付く形も含む）が、このパッケージを名指しし、
  かつ dpkg が「Removing」行を出していない場合にこの判定を行います。削除後の検査はどの場合も実行されます。
- apt で `dpkg --remove` が失敗したとき「何も変更していない」と報告するのは、dpkg が「Removing」行を出して
  おらず、dpkg 自身の拒否が stderr の行全体として出ている場合だけです（このパッケージの依存問題、他プロセスの
  ロック、権限不足、曖昧な名前、essential パッケージ）。メンテナスクリプトが出力した言葉は根拠にしません。
  dpkg が削除を開始していた場合や、どこまで進んだか出力から分からない場合は、変更あり（または変更の可能性）と
  して報告し、「変更なし」にはしません。パッケージが消えているのに誰が削除したか分からない場合は
  変更の可能性として報告します。削除後の検査はどの場合も実行されます。
- apt で、別アーキテクチャのインスタンスが設定ファイルだけ残っている（または未導入）場合は、それが無い場合と
  同じに扱います。状態はアーキテクチャごとに読み取ります。複数のアーキテクチャが導入済み、または
  それ以外の状態のインスタンスがある場合は、従来どおり拒否します。

### 所要時間

dnf ターゲットでは、削除の前後にインストール済みパッケージの一覧と依存の検証
（`rpm -qa`、`rpm -Va --nofiles`）を行います。これは CPU 負荷が高く、パッケージ数と
ホストの速度に応じて増えます。負荷の低い 2 vCPU の Rocky Linux 9 VM（412 パッケージ）で
1 回あたり約 7 秒、小さな Rocky Linux 10 VM（450 パッケージ）で 1〜2 分です
（rpm 4.19 ではここがかなり遅くなります）。apt ターゲットは約 5 秒です。所要時間はインストール済みパッケージ数に比例して増え、
2 回の依存検証はそれぞれ 300 秒が上限です（削除前なら拒否、削除後なら
`verification: unknown`）。

### 実機での検証範囲

Ubuntu 24.04、Rocky Linux 9.8、Rocky Linux 10.2 では、使い捨てのパッケージを使って
実機で検証しました（削除、依存による拒否、ロック競合、スクリプト失敗、中断）。Ubuntu 26.04、
RHEL 9/10、AlmaLinux 9/10 は同じツールを使うため同様に動作する見込みですが、これらのケースは
**検証していません**。v1.17.0 のリリース受入では、Ubuntu 24.04/26.04、Rocky Linux 9/10、
AlmaLinux 9/10 で 1 つのパッケージ（Ubuntu は `sl`、RHEL 系は `tree`）を削除し、ネイティブの
パッケージツールで確認しました。RHEL 9/10 でこの削除を最後に確認したのは v1.16.0 の
リリース受入です。Rocky Linux 8 と
Oracle Linux は削除が未検証です。Fedora は対象外です。

## 時間の上限

`timeout_seconds`（秒。`1`〜`3600` の YAML の整数。既定値 `300` はこれまでのすべての
リリースの上限と同じです）は、**パッケージを変更する 1 つのコマンド**の実行時間を制限します。
`present` では `apt-get install` / `dnf install`、`absent` では `dpkg --remove`、`rpm -e`（DNF4）
または `dnf remove`（DNF5）です。大きなパッケージや遅いホスト（エミュレーションの VM など）で
インストールが 5 分を超える場合に引き上げてください。

```yaml
- id: kernel
  type: package
  with:
    name: kernel
    state: present
    timeout_seconds: 1800
```

- `0`、負の数、`3600` を超える値、引用符付きの数、小数、真偽値、`null`、式は、レシピの
  読込み時に拒否されます。
- `plan` と `audit`（変更コマンドを実行しません）、パッケージの照会、準備の手順には
  効きません。準備の手順はそれぞれの上限のままです: dnf のスナップショット確認、dry run、
  削除のプレビューは 120 秒、`dnf makecache` とパッケージのダウンロードは 600 秒、削除の
  依存検証はそれぞれ 300 秒です。
- 上限に達すると結果は**不確定（indeterminate）**（`change: possible`、
  `verification: unknown`）になり、実行は止まります。そのホストには以後のコマンドを送らず、
  後続のリソースも実行しません。**ターゲット上ではパッケージのコマンドがまだ動いている可能性が
  あります。** Sinter がそれを再実行することはありません。次回の実行はパッケージを観測し直す
  ので、再実行の前にターゲットを確認してください（`dnf` や `apt` のプロセスが残っていない
  ことなど）。
- この値はレシピの一部なので、Tunnel Apply の承認の対象に含まれます。runner 自体には全体の
  時間制限はありません。署名付きの取消しは、引き続き次のリソースの前で実行を止めます。

## 弱い依存関係と Recommends

*v1.22.0 から。* バックエンドごとに 1 つずつ、2 つのインストールオプションがあります。
どちらもパッケージマネージャに任意の引数を渡す仕組みではありません。

```yaml
- id: minimal-httpd
  type: package
  when: "facts.os.family == 'redhat'"
  with:
    name: httpd
    state: present
    install_weak_deps: false     # DNF: --setopt=install_weak_deps=False

- id: minimal-nginx
  type: package
  when: "facts.os.family == 'debian'"
  with:
    name: nginx
    state: present
    install_recommends: false    # APT: -o APT::Install-Recommends=false
```

| オプション | バックエンド | 渡すもの | 指定しないとき |
|---|---|---|---|
| `install_weak_deps` | DNF（EL 8、9、10） | このインストール 1 回だけに `--setopt=install_weak_deps=True` / `False` | ホストの `dnf.conf` が決める（DNF の既定値は `True`） |
| `install_recommends` | APT（Ubuntu） | このインストール 1 回だけに `-o APT::Install-Recommends=true` / `false` | ホストの APT 設定が決める（APT の既定値は `true`） |

- 値はリテラルの `true` か `false` です。文字列（`"false"`、`"no"`）、数値、`null`、
  式は、フィールド名を示す検証エラー（終了コード 2）になります。
- インストールにだけ効きます。`state: absent` と一緒に書くと検証エラーです（削除では
  依存関係の解決を行いません）。1 つのリソースに両方を書くことも拒否されます。
- **もう一方のバックエンドでは拒否されます。** APT ターゲットの `install_weak_deps` と
  DNF ターゲットの `install_recommends` は、どのリソースも実行する前に plan / apply を
  止めます（終了コード 2）。対象となるパッケージが同じではないため、Sinter は一方を
  もう一方に読み替えません。`when` を持つリソースは、条件を評価した後、そのリソースの
  実行時に検査されます（このときは plan エラー、終了コード 4）。両ファミリ向けのレシピでは、
  上の例のように各オプションを `facts.os.family` の `when` の後ろに置いてください。
- DNF では 1 回のインストールの 3 つのコマンドすべてに同じ値を渡します。トランザクションを
  解決するキャッシュのみのドライラン、ペイロードのダウンロード、キャッシュのみのインストール
  です（[メタデータスナップショット](#メタデータスナップショットdnf)を参照）。APT では
  `apt-get install` 1 回に渡します。そのコマンドだけのオプションで、`dnf.conf` や
  `apt.conf` は書き換えません。
- 何も削除しません。すでに入っている弱い依存関係や推奨パッケージはそのまま残り、
  インストール済みのパッケージは値にかかわらず入れ直しません（`plan` は
  `nothing_to_install` と表示します）。
- `audit` は比較せず、ドリフトとして報告しません（`env` と同じ）。
- `plan` と `apply` は表示します。テキストではリソースの下の行
  （`install_weak_deps: false (recipe)`）、JSON ではリソースの `install_weak_deps` /
  `install_recommends` オブジェクト（`effective`、`source`、`recipe`、`status`）です。

### コマンドラインの `--install-weak-deps`

```sh
sinter plan  site.yaml --install-weak-deps=false
sinter apply site.yaml --install-weak-deps=false
```

- `plan` と `apply` だけで使えます。値は `true` か `false` だけです。`validate`、
  `audit`、`vars explain` は無視せずに拒否します（終了コード 2）。プロジェクト
  ファイルでの既定値はありません。
- 実行中の DNF ターゲットでインストールするすべての組み込み `package` リソースに、
  レシピやバンドルをまたいで適用され、リソース自身の `install_weak_deps` より優先されます
  （テキストの行には `overrides the recipe's true` と表示されます）。
- APT ターゲット（APT には `install_recommends` があり、コマンドラインでは設定しません）と、
  プラグイン型のパッケージには**適用されません**。エラーにはならず、`plan` と `apply` は
  ホストごとに 1 行で適用先を表示します（v1.24.0 からは `-d` のとき。適用されないものは常に）:

  ```text
  --install-weak-deps=false: applies to web-pkg; no effect (nothing to install): tools
  --install-weak-deps=false: not applied: web-pkg (APT target, use install_recommends)
  ```

  JSON 文書には `install_weak_deps` があり、`command_line`、`applied_to`、
  `nothing_to_install`、`not_applied`（`id` と `reason`: `apt_target` または
  `plugin_type`）を含みます。
- 承認はこの値を拘束します。実効値とその出所は各 package リソースの承認内容に含まれ、
  承認リクエストにはコマンドラインの値が記録され、`sinter approve` が表示します。別の値で、
  またはこのオプションなしで `apply --approval` を実行すると、何も変更する前に止まります。
  オプションもフィールドもなければ、コマンド、出力、承認のダイジェストはこれまでの
  リリースと同じです。
- MCP と Tunnel にはこの引数がありません。レシピのフィールドは他の `with` の値と同じように
  届きます。Tunnel のダイジェストに含まれ、ターゲットのポリシーが許可するパッケージでは
  受け付けられます（パッケージ、リポジトリ、プログラムを指定するものではありません）。

## インストールがほかのパッケージに与える変更（副作用）

*（v1.22.0 から。）* 1 つのパッケージをインストールすると、パッケージマネージャーが
ほかのパッケージもインストールしたり、インストール済みのパッケージのバージョンを
変えたり、パッケージを削除したりすることがあります。これは通常の依存関係解決です。
例えば Ubuntu 24.04 で `chrony` をインストールすると、競合する `systemd-timesyncd`
が削除されます。Sinter はこのようなインストールを拒否せず、管理者に代わって判断も
しません。管理者が判断できるよう、確定できることを表示します。

v1.24.0 から、通常のテキスト出力では、削除されるパッケージ、変わるバージョン、予測との
違い、`apply` のあとで `not determined` になった影響だけを表示し、`-d` で次のすべてを
表示します。

リソースの下（および JSON レポートと MCP `sinter_plan` の `package_side_effects`）に
表示する内容:

| | apt（Ubuntu） | dnf（EL） |
|---|---|---|
| `plan` | `sinter plan`: 読み取り専用のシミュレーション `apt-get -s install <name>`（インストールと同じ `install_recommends` の引数）の結果。MCP `sinter_plan`、Tunnel、operate runner はパッケージマネージャーのコマンドを実行しないため `not determined` | `not determined`: plan はメタデータを更新せず、トランザクションも解決しません。変更は apply が表示します |
| `apply`、変更前 | インストールの直前に、インストールの `env` で実行する同じシミュレーション | インストールのために dnf がすでに解決したトランザクション表（`dnf -C install --assumeno`。追加の解決はしません） |
| `apply`、実際 | インストール前後のインストール済みパッケージ一覧（`dpkg-query -W`） | インストール前後のインストール済みパッケージ一覧（`rpm -qa`） |
| `apply`、上の 2 つの比較 | `match`、`partial`、`differs`、`unknown`（下記） | 同じ |

```text
  ~ package p
    package side effects (plan preview, apt-get -s simulation): remove 1, install 0 other, change version 0
      remove systemd-timesyncd 255.4-1ubuntu8
```

```text
  ✓ package p (changed)
    package side effects (predicted by apply right before the change, apt-get -s simulation): remove 1, install 0 other, change version 0
      remove systemd-timesyncd 255.4-1ubuntu8
    package side effects (actual, installed-package list before and after): remove 1, install 0 other, change version 0
      remove systemd-timesyncd 255.4-1ubuntu8 [amd64]
    package side effects: no difference found from the prediction made right before the change, but not everything could be compared
      not compared: remove systemd-timesyncd [amd64]: architecture
```

- 要求したパッケージはほかのパッケージと分けて扱います。`install N other` は依存関係
  だけを数え、`change version` は更新・ダウングレード・再インストールを数えます。
- 確定できないものは理由付きの `not determined` であり、「なし」とは表示しません。
  認識できないシミュレーション結果、読めないパッケージ一覧、完了しなかった
  インストール（タイムアウト、接続断）がこれに当たります。完了しなかった
  インストールの後はターゲットへ何も送らないため、実際の変更は `not determined` の
  ままです。
- 3 つの時点を区別して表示します。plan の事前表示（`plan preview`。JSON では
  `stage: plan`、`preview.moment: plan`）、`apply` 自身が変更の直前に行う予測
  （`predicted by apply right before the change`。`stage: apply`、
  `preview.moment: before_change`）、実際の結果（`actual`。
  `actual.moment: after_change`）です。`apply` が比較するのは後の 2 つだけです。
  `sinter apply --approval` でも同じで、表示する予測は承認した plan の事前表示では
  ありません（承認は plan の事前表示を保存しません）。
- 比較の対象は、要求したパッケージを含むすべてのパッケージの、種類、名前、
  アーキテクチャ、変更前のバージョン、変更後のバージョンです。

  | 結果 | 意味 |
  |---|---|
  | `match` | すべての変更が両方にあり、これらの項目がすべて両方で分かっていて等しい |
  | `partial` | 違いは見つからないが、一部の項目が両方では分かっていない。`not_compared` にパッケージと項目（`arch`、`from`、`to`）を示す |
  | `differs` | パッケージ、バージョン、アーキテクチャのいずれかが違う。`only_in_preview`（予測したが行われなかった）と `only_in_actual`（予測になく行われた）に示す |
  | `unknown` | どちらかが確定していない |

  パッケージマネージャーの出力がインストール済みパッケージ一覧より少ない場合、
  `partial` は通常の結果です。apt は削除するパッケージのアーキテクチャを表示せず、
  dnf の表は更新後のバージョンだけを示します。rpm では epoch 0 と epoch なしは同じ
  バージョンです。それ以外のバージョンを等しいとは扱いません。
- これらの時点の間に、リポジトリやほかのプロセスがインストールの内容を変えることが
  あります。違いは `differs` として表示します。エラーではなく、承認もこれを理由に
  拒否されません。この報告は承認のダイジェストに含まれません。
- 機密（sensitive）リソースでは、パッケージ名は `[redacted]` になり、バージョンと
  アーキテクチャは表示しません。件数、変更の種類、比較の結果は表示します。
- シミュレーションを実行するのは端末の `sinter plan`（と `sinter apply --approval` の
  再 plan）だけです。MCP、Tunnel、operate runner の plan は観測だけを送り、変更は
  apply が表示すると報告します。
- シミュレーション（`-s`）はロックを取らず、何も変更しません。
  `-o Dir::Cache::pkgcache= -o Dir::Cache::srcpkgcache=` を付けて、apt のバイナリ
  キャッシュも書かないようにしています。plan では観測用の環境で実行し、リソースの
  `env` は使いません。apply のシミュレーションは `env` を使います。
- すでにインストール済みのパッケージではこれらのコマンドを実行せず、副作用の項目も
  表示しません。`state: absent` は変わりません（削除の節を参照）。
- `audit` は副作用を報告しません。何も変更せず、パッケージが入っているかだけを
  観測します。
- 実機では未検証: 実際の Ubuntu / EL ホストでのこの報告全体、apt 3 の要約形式
  （Ubuntu 26.04）、空のキャッシュ指定を付けた `apt-get -s` がどの apt の
  バージョンでも何も書かないこと。DNF 5 はパッケージのバックエンドとして
  対応していないため、そのインストール出力については何も主張しません。

## 冪等性

完全に冪等です — すでにインストール済みの `present`、すでに削除済みの
`absent` は変更もパッケージトランザクションも発生させません。拒否された削除はホストを
元のままにします（例外は上記の dpkg の注意を参照）。

## 失敗時の動作

- 非対応プラットフォーム / バックエンドの欠落 → capability エラー。
- 解決できないパッケージ、リポジトリエラー、曖昧な観測 → 失敗または
  indeterminate。偽の変更報告にはなりません。
- 変更前の観測失敗が変更として報告されることはありません。
- 安全と確認できない削除（依存元あり、保護パッケージ、読めない設定、ほかのプロセスが
  保持するロック）は、`change: none` で、理由に `nothing was changed` を含めて失敗します。
  ほかのパッケージも消えた、または新しい依存破壊が残った削除は、
  `verification: failed` の失敗として報告します。

## メタデータスナップショット（dnf）

RHEL 系ターゲットでは、インストールはターゲットの dnf メタデータのプライベートな
スナップショットに対して cache-only で実行されます。スナップショットは有効な
すべてのリポジトリのメタデータキャッシュが完全である必要があります。有効な
リポジトリのメタデータが未キャッシュの場合（新しいイメージや、直前に追加した
リポジトリなど）、Sinter は `dnf makecache` と同じくターゲット自身の dnf
メタデータキャッシュを一度だけ更新し、スナップショットを再作成して検証し直します。
手動での準備は不要です。取得するのは未キャッシュのメタデータだけ
（`metadata_expire=-1`）なので、キャッシュ済みのホストでは余分な通信は発生しません。
またこの手順で取得するのはリポジトリのメタデータのみで、パッケージのペイロードは
ダウンロードしません。メタデータを確立できない場合は、パッケージを変更する前に
fail-closed になります。スナップショットは live cache にダウンロード済みの
パッケージをトランザクションのペイロードと誤認しなくなり、live cache を削除・
コピーすることもありません。
パッケージ同一性の問い合わせ（`rpm -qp`）は信頼されていない署名の警告を無視します。
署名が信頼されるかどうかは引き続き dnf とペイロードのダイジェストで決まります。

## パッケージ名と provides（dnf）

パッケージは**そのパッケージ自身の名前**で宣言してください。dnf は、別の
パッケージが *provides* しているだけの名前も受け付けます（RHEL 系 8 では
`python3` は `python36` が、`python311` は `python3.11` が provides しています）。
しかし Sinter は結果をその名前のまま検証するので、そのような導入は確認できません。
Sinter は導入の前に、dry-run の取引が要求した名前そのものを導入することを
確かめます。dnf が別のパッケージに解決した場合や、導入済みの別のパッケージが
provides しているので「何もすることがない」と dnf が答えた場合は、
**何も変更せずに**失敗し、実際のパッケージ名を案内します。

```text
python3 is not a package name: dnf resolves it through a provides match to
package python36; nothing was changed. Declare the package by its own name
(name: python36) so the result can be verified
```

`plan` は dnf の依存解決を実行しないので、このような名前も「導入する」と
予告します。`apply` はホストを変更せずに拒否します。

## アーキテクチャ指定の名前（dnf）

*（v1.22.0 で修正。v0.4.0 から v1.21.x までは `glibc.i686` のような `NAME.ARCH` の
名前を管理できませんでした。観測が「named a different package」で失敗し、インストールは
拒否されていました。）*

dnf ターゲットでは、`name` に DNF と RPM 自身のアーキテクチャ指定形式 `NAME.ARCH` を
書けます。たとえば x86_64 のホストに 32 ビット（multilib）のライブラリを入れる場合です。

```yaml
- id: glibc-32bit
  type: package
  with:
    name: glibc.i686
    state: present

- id: libstdcxx-32bit
  type: package
  with:
    name: libstdc++.i686
    state: present

- id: no-32bit-zlib
  type: package
  with:
    name: zlib.i686
    state: absent        # zlib.i686 だけを削除し、zlib.x86_64 は残る
```

- リソースは**そのアーキテクチャだけ**を管理します。`glibc.x86_64` が入っていて
  `glibc.i686` が入っていなければ、`glibc.i686` は absent です。`plan` はインストールを、
  `audit` はドリフトを示します。両方入っていれば present で、2 回目の `apply` は何も
  変更しません。
- `zlib.i686` の `state: absent` は i686 のインスタンスだけを削除し、x86_64 の
  パッケージは残ります。削除の検査（NEVRA の完全一致、前後のインストール済み一覧、
  DNF 5 の削除プレビュー）は、同じ名前の別アーキテクチャやほかのパッケージまで消す削除を、
  何も変更する前に拒否します。
- アーキテクチャを付けない名前の動作は変わりません。両アーキテクチャが入っている
  `glibc` は 2 インスタンスの 1 つの集合です（`present` は満たされ、`absent` は拒否）。
- Sinter は**最後の** `.` より後ろを、それが rpm のアーキテクチャ名（`noarch`、
  `i386`〜`i686`、`x86_64`、`x86_64_v2`〜`v4`、`aarch64`、`armv7hl`、`ppc64le`、
  `s390x`、`riscv64`、`loongarch64` など。`src`/`nosrc` は含まない）のときだけ
  アーキテクチャとして扱います。それ以外はパッケージ名全体です。`python3.11` は
  `python3.11` のままです。
- 名前は書いたとおりに `rpm` と `dnf` へ渡され、書いたとおりに承認に結び付けられます。
  `glibc` と `glibc.i686` は別のリソースです。
- **何をインストールできるかはホストのリポジトリ次第**で、Sinter は制限しません。
  そのアーキテクチャのパッケージを持つリポジトリが有効でなければ（たとえば EL 10 には
  i686 パッケージが無い場合があります）、dnf は一致を見つけられず、リソースは変更なしで
  失敗します（`dnf found no package named glibc.i686 …`）。dnf が別のアーキテクチャに
  解決した場合もインストールは拒否されます（`… installs glibc.x86_64 instead of the
  requested architecture`）。
- 副作用の表示では、要求した `NAME.ARCH` が要求したパッケージで、同じ名前の別
  アーキテクチャは別のパッケージとして示されます。
- 引き続き未対応: バージョン固定、`name-version` や NEVRA による選択。
- **apt ターゲット:** 名前は常に書いたとおりに使います。`.` は Debian の名前の一部です。
  Debian の multiarch 形式 `pkg:arch`（例: `libc6:i386`）は未対応で、`:` のため
  レシピの読み込み時に不正なパッケージ名になります。

## dnf が拒否した理由（dnf）

dnf が導入を拒否したとき、理由には dnf が報告した原因が表示されます
（dnf 4.7（EL8）、4.14（EL9）、4.20（EL10）で実測した出力に基づきます）。
どの場合も何も導入されません。

| 原因 | 理由の書き出し |
|------|----------------|
| 有効なリポジトリにその名前のパッケージ（または provides するもの）が無い | `dnf found no package named …` |
| provides でしか一致しない名前 | `… is not a package name: dnf resolves it …` / `no package named … is installed, but dnf reports …` |
| `NAME.ARCH` が別のアーキテクチャに解決された | `the dnf transaction for … installs <name>.<arch> instead of the requested architecture …` |
| 依存が不足している（CRB / PowerTools などのリポジトリが無効なことが多い） | `dnf cannot resolve the dependencies of …: nothing provides <capability>` |
| 署名が無い、またはリポジトリが信頼しない鍵で署名されたパッケージ | `dnf refused a package signature … (GPG check FAILED …)` |
| 有効なリポジトリに到達できない | `dnf could not download the metadata of repository <id> …` |
| その他の理由でパッケージのダウンロードに失敗した | `dnf could not download the packages required for …` |
| 1 回だけの更新の後も、リポジトリのメタデータをローカルのキャッシュから使えない | `dnf repository metadata not locally complete (…)` |

表示されるのは固定の文言と、検証したトークン（パッケージ名、リポジトリ id、
依存の capability）だけです。dnf の生の出力（リポジトリの URL を含むことが
あります）は表示しません。Sinter が認識できない出力はバイト数だけを報告し
（`… bytes of unrecognized dnf error output withheld`）、引き続き fail-closed に
なります。sensitive なリソースでは名前もすべて伏せられます。

## プラットフォームに関する補足

| プラットフォーム | バックエンド |
|------------------|--------------|
| Ubuntu 24.04 / 26.04 LTS | apt |
| Rocky Linux 8（SSH の接続先としてのみ） | dnf |
| Rocky Linux 9 / 10 | dnf |
| RHEL 9 / 10 | dnf |
| AlmaLinux 9 / 10 | dnf |
| Oracle Linux | dnf（互換性見込み — 受入検証は未実施） |

## 関連

[service](/ja/reference/resources/service/) ·
[実行モデル](/ja/concepts/execution-model/)
