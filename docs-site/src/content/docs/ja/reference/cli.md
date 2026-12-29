---
title: CLI リファレンス
description: sinter validate、plan、apply、audit、mcp、serve、secrets、skills、plugin、approve、approvals、discover、snapshot、convert — フラグと終了コード。
---

```text
Usage: sinter <COMMAND>

Commands:
  validate   Validate a recipe or bundle without connecting to a target
  plan       Preview changes against a target without mutating it
  apply      Apply a recipe to a target
  audit      Audit whether a target already satisfies a recipe. Read-only
  mcp        Run a read-only MCP (Model Context Protocol) endpoint on stdio
  serve      Connect read-only MCP to ChatGPT via the official Secure MCP Tunnel client
  secrets    Encrypt, decrypt and list secret files (standard age format)
  skills     Manage the local Skills registry served by `sinter mcp --skills`
  plugin     Show, check, install and remove the Resource Plugins of this controller
  vars       Show where each variable of a run comes from (DESIGN §19.6). Read-only
  approve    Approve an approval request on this terminal (DESIGN §43.4)
  approvals  List approvals of this controller account and their state
  runner     Execute approved tunnel applies (ADR 0005 W2; Linux with systemd)
  runs       Show runs of the operate store, sign cancellations, export the ledger head (ADR 0005 §4.5, §6)
  discover   Read one host's state into a candidate recipe (DESIGN §46), and optionally collect named secrets into an encrypted artifact. Read-only
  snapshot   Check, explain and render a discover snapshot offline (v1.19.0)
  inventory  Show the hosts and groups of an inventory without connecting
  convert    Convert another tool's configuration into a candidate recipe (offline). `ansible` converts an Ansible playbook; nothing is contacted, run or evaluated, and what cannot be converted with the same meaning is listed in a report, never dropped silently
  help       Print this message or the help of the given subcommand(s)
```

`mcp`サブコマンドと`--targets-file`については[Core MCP](/ja/reference/mcp/)を、
`secrets`サブコマンドについては[sinter secrets](/ja/reference/secrets/)を、
`sinter plugin list`、`verify`、`install`、`remove`、`describe`、および v1.19.0 からの第三者向け
`update`、`permit`、`unpermit`、`publisher` コマンドと `--unsigned` / `--dev-plugins` については
[Resource Plugins](/ja/reference/resource-plugins/)を参照してください。`validate`、`plan`、`audit` の `--api` は、
機能 `api` を付けてビルドした Sinter だけにあります。`apply` の `--api` は機能 `api-emulator-write` を付けた場合だけで、相手は同じマシンの AWS Emulator に限ります（[外部 HTTPS API のプラグイン](/ja/guides/api-plugins/#サービスの状態をレシピと比べる)）。
`sinter serve`（v1.14.0 から）は[Secure MCP Tunnel 経由の ChatGPT](/ja/guides/chatgpt-tunnel/)で、名前付きプロファイル（`serve --name`、`serve list|check --all|start|stop|status`、v1.17.0 から）は[複数の tunnel](/ja/guides/multi-tunnel/)で説明します。
`approve` と `approvals`（v1.15.0 から）、`discover`（v1.15.0 から）、`snapshot` と `inventory`（v1.19.0 から）、`convert`（v1.22.0 から）、`skills`（v1.17.0 から）は
このページの下の各節で説明します。`vars`、`runner`、`runs` は [環境とコマンドラインの変数](#環境とコマンドラインの変数) と [Tunnel apply](/ja/guides/tunnel-apply/) で説明します。`help` は上の一覧またはサブコマンドのヘルプを表示します。

`sinter --version` はバージョンを表示します（例: `sinter 1.25.0`）。

## validate

```sh
sinter validate <RECIPE|BUNDLE> [SELECTOR] [--format text|json] [ターゲットオプション]
```

*v1.10.0 から利用できます。* [選択引数](#コマンドラインでホストを選ぶ)を
指定すると、`validate` は `plan` と同じようにインベントリを読み、選択を評価します。
この場合も接続せず、`ssh` も実行しません。

どのターゲットにも接続せずにレシピの構造と意味をチェックします。
成功時は終了コード 0 です。結果はレシピだけで決まります。
[ターゲットオプション](#ターゲットオプション)はすべてのフェーズで同じ
コマンドラインを使えるように受け付けますが、無視されます（ホストへの接続、
インベントリ・鍵・`known_hosts` の読み込み、`ssh` の実行は一切
行いません）。未知のオプションや綴り間違いは従来どおりエラーです。

*v1.7.0 から利用できます。* `--vars-file <PATH>` を付けると、`validate` は、`plan`、
`apply`、`audit` がホストに接続する前に行うのと同じ方法で、そのファイルが
与える値でレシピを検査します（[ホスト変数とグループ変数](#ホスト変数とグループ変数)
を参照）。変数ファイルと、`--inventory` があればインベントリを読み、各レシピの
`targets` をインベントリに当てます。`--host` と `--inventory` は引き続き同時に
指定できません。ホストへの接続も `ssh` の実行もファイルの書き込みもありません。
問題があれば、`plan` と同じ診断で終了コード 2 です。診断にファイルの値は出ません。
インベントリがなければ対象は `localhost`（または `--host`）で、`hosts.<名前>` は
その名前にだけ当たり、`groups` は `plan` と同じく拒否されます。`ssh` や接続が要る
こと、環境に依存すること（`--host` のアドレスを OpenSSH がどう解決するか、2 つの
インベントリのホストが同じアドレスに解決されること、`USER` や `HOME` が未設定で
あること）と、実行中にしか起きないこと（facts と register、テンプレートの描画、
シークレット）は検査しません。成功時の出力に
`ok: variables file <path> checked: N execution(s)` の 1 行が加わり、
`--format json` では `variables` オブジェクト（`file`、`executions`）が加わります。

*v1.7.0 から利用できます。* `--vars-file` と `--inventory` に `--limit` を加えると、検査は
選ばれたホストだけに絞られます（`plan` と同じです。[実行の絞り込み](#実行の絞り込み)
を参照）。除外されたホスト固有の誤った値では `validate` は失敗しません。出力には
JSON の `limit`（項目）と `variables.targeted_executions`、text の
`ok: --limit <items> selects N of M execution(s)` の行が加わります。`--vars-file`
がなくても `--limit` は検査されます。

*v1.7.0 から利用できます。* `validate` は `--vars-file` の有無にかかわらず `--limit` を
検査します。変数ファイルがないときの `validate --inventory <PATH> --limit <ITEMS>`
は、インベントリを読み、各レシピの `targets` をそれに当て、`plan` がホストに接続
する前に行うのと同じ方法で `--limit` を評価します。不正な `--limit`（構文、未知の
ホストやグループ、あいまいな名前、何にも一致しないパターン、どのレシピの
`targets` も選ばない項目）、存在しない・壊れたインベントリ、`targets` のない
レシピ、`--host` と `--inventory` の併用は、`plan` と同じメッセージで終了コード 2
です。ホストが実行するレシピについて、レシピを読み込むときに行う以上の変数の解決
はしません。ホストへの接続も `ssh` の実行もファイルの書き込みもありません。JSON
には `limit`（項目）、`selected_executions`、`targeted_executions` が加わり、text
には `ok: --limit … selects N of M execution(s)` の行が加わります。`--limit` が
なければ、従来どおりインベントリを読まず、他の target オプションを無視します。

## plan

```sh
sinter plan <RECIPE> [target options]
```

観測のみ — 接続して状態を観測し、非公式なプレビューを表示します。
変更は一切行わず、特に `systemctl daemon-reload` を実行することもありません。
apply が行う reload は `manager reloads` に一覧されます。

`--install-weak-deps=<true|false>`（plan と apply、v1.22.0 から）は、実行中の DNF
ターゲットでインストールするすべての組み込み `package` リソースを、弱い依存関係ありまたは
なしでインストールします。レシピの `install_weak_deps` より優先されます。APT ターゲットと
プラグイン型のパッケージには適用されず、plan はホストごとに 1 行で、どのリソースに適用
されるかを表示します。`validate`、`audit`、`vars explain` は拒否します。
[弱い依存関係と Recommends](/ja/reference/resources/package/#弱い依存関係と-recommends)を
参照してください。

## apply

```sh
sinter apply <RECIPE> [target options]
```

状態を再観測し、変更を適用し、結果を検証し、通知されたハンドラを
実行します。変更が systemd マネージャの入力（ユニットファイル、drop-in、
alias リンク、`system.conf`）に触れた場合、またはユニットが
`NeedDaemonReload=yes` を報告した場合、apply はそれを必要とするサービスまたは
ハンドラの前、および成功した apply の最後に、システムマネージャに対して
`systemctl daemon-reload` を実行します。詳細は
[service](/ja/reference/resources/service/#マネージャの自動同期)を参照して
ください。

### apply のホストロック

*v1.25.0 から。* `sinter apply`、`sinter backup restore`、`sinter runner` は、変更の前に
**対象ホスト上のロック**を取り、ハンドラを含む最後のコマンドまで保持します。ロックは対象ホスト
自身にあるので、管理端末、名前、アドレス、インベントリが違っても効きます。MCP や Tunnel から
依頼した apply も、実行するのは runner なので同じです。ロックに当たった実行は、**何も変更する前に**
終了コード 3 で拒否します。`plan`、`audit`、`backup list` はロックを取りません。

**ホストロックは完全な排他ではありません。**

- root の実行どうしは排他します。同じ一般アカウントの実行どうしも排他します。
- root の実行中に一般アカウントが後から始めた実行は、原則として拒否します。
- 一般アカウントの実行中に始まる root の実行は、排他**しません**。
- 異なる一般アカウントの実行どうしは、排他**しません**。
- ロックは v1.25.0 で追加しました。それより前の Sinter は、どちらの向きでも検出できません。
- ほかのツールと手作業は排他しません。

このため、一般アカウントがこのロックで root の構成管理を妨げることはできません。1 台のホストは 1 つのアカウントで
管理するか、異なるアカウントの apply は順番に実行してください。

別々のホストへの apply は互いに影響しないので、同時に実行できます。バンドルでは、レシピごとに
ロックを取り、終わるたびに解放します。その間に別の apply が入ることがあります。

| オプション（`apply`、`backup restore`） | 意味 |
|---|---|
| `--host-lock-wait SECONDS` | 実行中の別の処理が終わるまで待つ秒数（0〜3600）。既定は 0（すぐに拒否） |
| `--allow-no-host-lock` | **ロックを取れない**ホストで、今回だけロックなしで続けます。そのことを出力に表示します。ほかの理由の拒否には効きません |

`--format json` では、エラーに `code` が付きます。

| `error.code` | 終了コード | 意味 | 対処 |
|---|---|---|---|
| `host_lock_busy` | 3 | 別の apply か restore が実行中。メッセージに run とプロセスが出ます | 後でやり直すか、`--host-lock-wait` を使う |
| `host_lock_unfinished` | 3 | 以前の実行が途中で切れ、そのコマンドがまだ動いている可能性がある | 対象を確認する（下記） |
| `host_lock_unavailable` | 3 | ロックを取れない。`flock`（util-linux パッケージ）が無い、sshd が 1 セッションしか許さない（`MaxSessions 1`）など | 原因を直すか、`--allow-no-host-lock` を使う |
| `host_lock_unsafe` | 3 | ロックのディレクトリやファイルが、Sinter が作る状態と違う | 誰が変えたかを調べる |
| `handlers_owed_unknown` | 3 | [後から実行するハンドラ](/ja/concepts/execution-model/#途中で止まった-apply-のハンドラ)の記録を読めない（`apply` だけ） | 記録のあるディレクトリを調べる。`no-machine-id` のときは、ホストで `systemd-machine-id-setup` を実行するか、`--allow-no-host-lock` で記録なしで続ける |
| `host_lock_lost` | 6 | 実行中にロックを失った。それ以降は何も変更していないが、結果は不明 | 対象を確認し、`plan` を取り直す |

- **接続が切れたり `sinter` が強制終了されたりした後も**、対象でコマンドが動き続けることが
  あります。その実行のものが何も残っていないと対象で確かめられるまで、次の apply は
  `host_lock_unfinished` で拒否されます。確かめられるのは、対象が再起動した、その実行のログイン
  セッションが終わった、そのプロセスが終わった、のいずれかの場合です。時間が過ぎただけでは
  解除されません。何も残っていないことを対象で確認したら、メッセージが示す記録ファイルを削除するか、
  対象を再起動してください。Sinter には、これを行うオプションはありません。
- **SSH 経由の実行なら、通常はコマンドが終わると自然に解除されます。** 対象がログインセッションの終了を
  確認できるためです（EL 8 を除く）。**対象の上で直接**、systemd のサービスとして動かした実行には
  ログインセッションがありません。コマンドの実行中に停止または強制終了すると（`systemctl stop` でも）、
  記録は、手で削除するか対象を再起動するまで残ります。すべてのプロセスが強制終了された cron のジョブも
  同じです。無人で実行するときは、SSH 経由の apply にするか、サービスを最後まで動かしてください。
  CI では実測していません。SSH 経由で apply するランナーは SSH と同じ、ランナー自身のマシンへ apply する
  場合はサービスと同じ動きになる見込みです。
- **ネットワークが切断の通知なしに途切れたときは**、対象がすぐには気付きません。対象の sshd が接続を
  あきらめるまでロックは残り（`host_lock_busy`）、長くかかることがあります。対象の `sshd_config` で
  `ClientAliveInterval` を設定すると早まります。手で終わらせるには、メッセージが示すプロセスを確認し、
  そのログインセッションを終了します（`loginctl terminate-session`）。
- **残っているロックファイルは、ロック中という意味ではありません。** `/run/sinter-apply/apply.lock`
  （root）と `~/.sinter-apply` のファイル（一般アカウント）は、実行後も残ります。実行中には
  削除しないでください。
- **終了コード 6 の apply を、自動で再実行しないでください。** 対象の状態を見て、`plan` を
  取り直してから判断します。ロックで拒否された apply の承認は使用済みになるので、取り直して
  ください。

- **ロックに頼る前に、そのホストへ apply するすべてのマシンを更新してください。** v1.24.0 までの
  Sinter は、ロックを取らず、見もしません。それまでは、1 台のホストへの apply を順番に 1 つずつ実行するか、
  ホストごとの待ち行列で直列にします。
- **コマンドが別のサービスに任せた処理**（systemd のジョブなど）も対象外です。

### --accept-risk（*v1.22.0 から*）

```sh
sinter plan  <RECIPE> --accept-risk <RULE> [--accept-risk <RULE>]… [target options]
sinter apply <RECIPE> --accept-risk <RULE> [--accept-risk <RULE>]… [target options]
```

この実行で管理者許可（`package-trust`、`crypto-policy-weaker`、`writable-parent`）を
有効にします。効くのは、`accept_risk:` で同じ規則を宣言したリソースだけです。フラグの
ない宣言や、宣言のないフラグは何も変えません（plan と apply は注記を付けます）。使った
許可はすべて出力に示します（テキスト: `allowance <rule> on <id> (host <h>): …`、JSON:
空でないときだけある `"allowances"` と `"allowance_notes"`）。フラグは繰り返し指定でき、
`plan` と `apply` だけが受け付けます（`audit` を含むほかのコマンドでは使い方の誤りです）。
プロジェクトの既定値や環境変数にはならず、MCP、トンネル、`sinter serve` が渡すことも
ありません。`apply --approval` では、承認済みプランを作ったときと同じフラグでなければ
なりません（違えば `approved_plan_mismatch`）。
[accept_risk](/ja/reference/recipe-format/#accept_riskv1220-から) を参照してください。

### --require-target-tools（*v1.22.0 から*）

```sh
sinter apply <RECIPE> --require-target-tools [target options]
```

無人実行のためのオプションです。この実行に必要なプログラム
（`/usr/bin/getfattr`、`attr` パッケージ）がターゲットになく、それより前の
`package` リソースが確実にインストールするとは言えないとき、バックアップと最初の
変更の前に終了コード 3 で停止します。メッセージはプログラム、パッケージ、
リソース、対処を示します:

```text
--require-target-tools: SSH target 192.0.2.10 (hostname web1) has no /usr/bin/getfattr …
```

指定しない場合、apply はプログラムを必要とする最初のリソースより前までを実行し、
そこで停止します。複数のホストやバンドルでは、先にすべてのホストを確認し、
1 つでも確認に失敗するか接続できなければ、どのホストも変更しません。パッケージを
インストールするレシピは、同じホストの後のレシピに対して有効です。条件を実行前に
判定できないリソースや、導入済みなのにプログラムがないパッケージは、確実な
インストールとはみなしません。プログラムがあれば、このオプションは何もしません。

`apply` だけのオプションで（`plan` と `audit` では使い方の誤り）、MCP、トンネル、
`sinter serve`、ランナーが受け付けることはありません。
[プラットフォーム](/ja/compatibility/platforms/#attr-パッケージはターゲットの要件です)を
参照してください。

**`--approval` を付けた実行が停止すると、その承認は使用済みになります。** 何も変更
していなくても、プログラムをインストールした後でも、同じ承認はもう使えません。

- *理由。* 承認は 1 回の実行のためのものです。1 つの承認で 2 回実行できないように、
  Sinter はターゲットに接続する前に、その実行のすべての承認を使用済みにします。
  プログラムがあるかどうかは、接続するまでわかりません。
- *表示。* ターゲットが 1 台なら、承認のためにやり直す読み取り専用の plan が、ふつう
  先に不足を見つけます。終了コードは 4 で、`the target has no /usr/bin/getfattr` と
  表示します。複数のホストやバンドルでは、このオプションが終了コード 3 で停止します。
  このとき、プログラムがあるホストの分も含めて、その実行の**すべての**承認が
  使用済みです。`sinter approvals list` では `used (interrupted: state unknown)` と
  出ます。結果を記録する前に実行が終わったためで、この停止では上のメッセージの
  とおり、何も変更していません。
- *対処。* ターゲットにパッケージをインストールします（たとえば専用のレシピで）。次に
  `--approval-request` で plan を作り直し、承認し、新しい id で apply します。
- *避け方。* 承認する plan を作る前に、パッケージをインストールしておきます。plan の
  時点でプログラムがなければ、plan は失敗するか、リソースを `unknown` とします。
  そのため、ここで停止するのは、多くの場合、plan の後にターゲットが変わったときです。

## audit

```sh
sinter audit <RECIPE> [target options] [--format text|json|junit] [-d|--detail | -dd|--full-detail] [--audit-policy default|strict]
```

ターゲットがすでにレシピを満たしているかを検証します。audit は
完全に読み取り専用です：`plan` と同じ観測経路を使い、変更は一切
行わず、`command` リソースを実行せず、ハンドラも実行せず、`daemon-reload` も
実行しません。既存の観測に加えて実行する読み取り専用の `systemctl show` は、
ちょうど次の 2 つの形だけです:
`--property=LoadState,ActiveState,UnitFileState,NeedDaemonReload -- <unit>` と
`--property=UnitPath`。

レシピが唯一の desired-state の権威です — audit はレシピが記述する
状態を検査し、別途のポリシーベースラインには依存しません。
`/etc/ssh/sshd_config` を管理するレシピは `file`/`template`
リソースを通じて監査され、sshd の稼働状態は `service` リソースで
監査されます。SSH 固有の監査ロジックはありません。

audit は systemd マネージャの同期状態も、独立したドリフト次元
`manager_reload` として報告します（[audit の出力を読む](#audit-の出力を読む)を
参照）。

問題が「他のアカウントが書き込める直接の親」（スティッキービットのない `0777` など）だけで
あるパスは、リソースが許可
[`writable-parent`](/ja/reference/recipe-format/#writable-parent) を宣言し、実行がそれを
有効にしない限り `plan` と `apply` は拒否しますが、audit はリンクをたどらずに観測します:
その `lstat` と、ハードリンクが 1 つで 256 KiB 以下の通常ファイルならその内容を、
一致しなければならない 2 回の `lstat` の間に `dd iflag=nofollow,nonblock` で読み、
ダイジェストで比較します（内容は表示しません）。結果は注記
"parent … is writable by other accounts: observed without following links …" 付きの
compliant または drift です。そこにあるシンボリックリンクやハードリンクが複数のファイル、
他のアカウントのファイル、それより大きいファイル、読み取りの失敗、さらに上の書き込み
可能なディレクトリは、引き続きエラーです。

### audit で分かることと、分からないこと

`plan` は「`apply` で何をするか」、`audit` は「ホストがレシピのとおりか」を確認します。どちらも何も変更
しません。audit は、Sinter で構築していない既存のサーバーにも、それだけで使えます。いまの audit が確認
するのは、宣言した構成と、稼働状態の一部です。確認していない範囲を、テキスト出力の最後に表示します。

| 確認したいこと | 確認する場所 |
|----------------|--------------|
| パッケージの導入、ファイルの内容 | `package`、`file`、`template`：audit |
| サービスの起動と自動起動 | `service` の `state` と `enabled`：audit |
| 新しい設定の妥当性 | `file`、`template`、`file_merge`、`ini_file` の `validate`：**apply だけ**。配置する前に検査します |
| サービスが今のファイルを読み込んでいるか | `nginx.site` と `apache.vhost` は `runtime` の行で確認します。ほかは、通知先のサービスが最後に起動または再読み込みした時刻よりファイルが新しいときに、`NOT_CONFIRMED` と報告します（*v1.23.0 から*） |
| ポートが開いているか、正しいプロセスか。プロセス、マウント、インターフェースがあるか | [`checks`](/ja/reference/recipe-format/#checksv1230-から) の `port`、`process`、`mount`、`interface`（*v1.23.0 から*）。標準ポートを前提にすることはありません |
| 名前解決できるか、応答するか | [`checks`](/ja/reference/recipe-format/#checksv1230-から) の `dns`、`tcp`、`http`（*v1.23.0 から*）。変更の直後は、変更後に動く `command` ハンドラ、またはホスト間で動かす自分のプログラム：[複数のホストへ段階的に適用する](/ja/guides/staged-apply/#レシピの中で正常性を確認する) |

独自のポートで動く Web サーバーと、変更後の確認の例です。

```yaml
version: 1
resources:
  - { id: httpd_package, type: package, with: { name: httpd, state: present } }
  - id: vhost
    type: file
    depends_on: [httpd_package]
    with:
      path: /etc/httpd/conf.d/app.conf
      content: "Listen 8088\n<VirtualHost *:8088>\n  DocumentRoot /var/www/html\n</VirtualHost>\n"
      owner: root
      group: root
      mode: "0644"
      validate: { program: /usr/sbin/httpd, args: ["-t", "-c", "Include {{ staged }}"], timeout_seconds: 60 }
    notify: [reload_httpd, check_http]
  - { id: httpd_service, type: service, depends_on: [vhost], with: { name: httpd, state: running, enabled: true } }
handlers:
  - { id: reload_httpd, service: httpd, action: reload }
  - id: check_http
    type: command
    with:
      program: /usr/bin/curl
      args: ["-fsS", "--max-time", "3", "--retry", "5", "--retry-delay", "1", "--retry-connrefused", "-o", "/dev/null", "http://127.0.0.1:8088/"]
      timeout_seconds: 60
```

ハンドラは、ファイルが変わったときだけ、宣言した順に動きます。audit ではどちらも動きません。SELinux が
enforcing の場合、標準以外のポートは先に許可が必要です。

## 接続リスクの承認（approve、approvals）

変更によっては、Sinter が使う SSH 接続を切ることがあります（firewalld の zone、source、interface、reload、NetworkManager のプロファイル）。こうした型のリソースは接続の前に分類されます。**R** は常に承認が必要、**C** は管理経路に当たる場合だけ承認が必要、**N** は不要です。接続の後、Sinter は自分の接続を運ぶ interface と firewalld の zone を調べます。判定できなければ、承認の有無にかかわらず変更を拒否します。v1.15.0 から、この制御は firewalld 0.3.0 と `nm_connection` に強制されます。firewalld 0.2.0 は v1.15.0 では強制しません（v1.14.1 と同じ動作。SSH 接続を切りうる変更には firewalld 0.3.0 を使ってください。0.2.0 の変更が安全という意味ではありません）。これらの型を使わない実行は変わりません。通常の実行は変わりません。

- `sinter plan <recipe> --approval-request <dir>` は、ホストごとに `<dir>/<host>.request.json` を書きます。
- `sinter approve <request> [--expires <分>]` は、端末に要求を表示し、`y` を求めます。管理接続を切る可能性のある要求と、リスクを受け入れる要求では、4 文字のコードを求めます。要求 1 つにつき承認を 1 つ書き（既定 30 分、最大 24 時間）、その id を表示します。端末が無ければ拒否します。承認の方法は、無人実行も含めて[変更できます](#承認の方法)。v1.23.0 までの既定は `strict` でした。
  *v1.19.0 から*、`strict` で入力する値を、digest の全体の後に独立した行で示します。

  ```text
  content digest: 0123456789abcdef…(64 hex digits)
  confirmation value: 0123456789abcdef (the first 16 hex digits of the content digest shown in full above)
  type the confirmation value (the first 16 hex digits of the content digest) to approve:
  ```

  値を表示しても承認したことにはなりません。入力は従来どおり必要で、照合、承認の記録、JSON の出力は変わりません。[Tunnel apply](/ja/guides/tunnel-apply/) の `sinter approve --sign`、`--cosign`、`--show` も、表示の後に同じ `confirmation value:` の行を出します。
- `sinter apply <recipe> --approval <id>`（ホストごとに 1 つ）は、どのホストにも接続する前に承認を検査して使用済みにし、読み取り専用で plan をやり直し、承認した内容と違えば何も変えずに止まります。
- *v1.18.0 から*、すべての承認は、plan のオプションに関係なく、環境とホストのすべての変数（レシピの既定値、bundle の `vars`、環境ファイルと変数ファイル、`--var`。使われない変数も含む。鍵付きの digest だけ）と、読んだ変数ファイルを拘束します。違う値・層・ファイル（コメントだけの編集も）・環境での `apply --approval` は、接続の前に exit 2 `approval_vars_mismatch` になり、承認は使われずに残ります。メッセージは違った sensitive でない変数の名前だけを示し、値は示しません。レシピの既定値と同じ値の `--var` も由来が違うので、plan と承認のやり直しが必要です。古い Sinter の承認と要求は拒否します。
- *v1.18.0（AB1）から*、承認は資源ごとに、適用する内容（評価後の値と型、パスや名前、template の描画結果、`source` と秘密のバイト、読んだ facts）と変更の有無も拘束します。`apply --approval` は各資源の変更の直前に照合し、違えば値を示さずに exit 5 `approved_plan_mismatch: <id>: <分類>` で止まります（その資源には何も変更しません）。承認時に不明だった資源は実行せず、変更なしで承認された資源は変更せず、承認されていない handler は動きません。標準エラーと承認の ledger の `approved_plan_mismatch` は変更済み（`changed`）と未実行（`not_run`）を分けて示し、未実行を成功とは示しません（JSON では拒否された資源が失敗、後の資源が未実行として出ます）。
- どの承認でも実行できない資源は、依頼を書く前、`sinter approve`、承認の読み込みの時点で拒否します（`approval_unusable`。承認し直しても通りません）。plan は `command` を実行しないので、実行される `command` や `registers.*` を読む資源は `--approval` で適用できません（v1.18.0 からは、`registers.*` を読む資源は接続の前に `refused_until_approved_plan_binding` で拒否します）。`creates` / `removes` の guard がすでに成り立つ（何もしない）`command` と、`when` が false の `command` は受け付けます。それ以外の command は承認を使わないレシピで実行してください（[command](/ja/reference/resources/command/#承認と-tunnel) を参照）。
- *拒否が求めること（v1.18.0）。* 拒否のメッセージは、新しい plan と承認で足りるのか、レシピの変更が必要なのかを示します。`not_in_plan`、`disposition_differs`、`content_differs`、`inputs_changed_since_plan`、`no_change_approved`、`handler_not_approved` は、承認の後にターゲットかレシピが変わったことを示します。plan と承認をやり直してください。`unknown_at_approval` と `approval_unusable` は、承認し直しても通らないことを示します。レシピの変更が必要です。`undeterminable` は、承認の時点では資源が何を適用するか決まっていたのに今は決まらないことを示します。多くの場合、承認の後にホストで値が読めなくなっています（どの値かは reason に出ます）。それを直してから plan と承認をやり直してください。承認経路が束縛できない値を読む資源の場合に限り、レシピの変更が必要です。`plan_failed` は、まず plan が失敗した理由を直し、それから新しい plan と承認を作ります。`approval_vars_mismatch` は、使う値で新しい plan と承認を作ります。
- `sinter approvals list` は、各承認が未使用・使用済み・期限切れのどれかを表示します。結果の記録が無い使用済みの承認は中断として、古い形式の承認は `unsupported (older format)` として表示します。
- `--management-path loopback`（`--host` と一緒に）、またはインベントリのホストの `management_path: loopback` は、ループバック interface による直接のローカル接続であることを宣言します。宣言が無ければ、ループバックの接続は不明として扱います。

承認は `$XDG_STATE_HOME/sinter`（無ければ `~/.local/state/sinter`）に、コントローラのアカウント専用で置かれます。間違い、古い確認、再使用は防ぎますが、同じアカウントで動くプロセスは防げません。接続が切れた後の回復は保証しません。

### 承認の方法

*v1.23.0 から。プロジェクトファイルでの指定、既定の `confirm`、無人実行できる `auto` は v1.24.0 から。*
入力の手間を選べます。プロジェクトごとの設定は[プロジェクトファイル](#プロジェクトファイル)に、自分の設定は、
承認するマシンにある自分の設定ファイルに書きます。

```text
# sinter.yaml   （プロジェクトファイル）
version: 1
approval:
  mode: confirm        # strict、short、confirm、auto のどれか
```

```toml
# ~/.config/sinter/config.toml   （$XDG_CONFIG_HOME/sinter/config.toml）
[approval]
mode = "short"
```

| 方式 | 操作 |
|------|------|
| `strict` | 内容の digest の先頭 16 桁を入力します。v1.23.0 までの既定です。 |
| `short` | 4 文字のコードを入力します。コードだけを独立した行に表示します。大文字と小文字は区別しません。 |
| `confirm` | `y` と答えます。それ以外は、Enter だけでも「いいえ」です。管理接続を切る可能性のある要求（クラス R、C）と、リスクを受け入れる要求では、4 文字のコードを入力します。v1.24.0 からの**既定**です。 |
| `auto` | 操作は不要です。危険な要求でも何も尋ねません。CI、タイマーなどの無人実行に使います。 |

次の順に調べ、最初に見つかった指定を使います。

1. `sinter approve` または `sinter apply` の `--mode MODE`：この実行 1 回だけの指定です。
2. プロジェクトファイルの `approval.mode`：カレントディレクトリの `sinter.yaml`、または `--config` で
   指定したファイルです。`--no-config` で無視します。
3. 自分の設定ファイル：指定のないプロジェクトで使う既定値です。
4. `confirm`。

使う方式と、それを決めたものを、操作の前に 1 行で表示します。

```text
approval: auto (./sinter.yaml)
```

`apply` は、`auto` のときと、`--mode` かプロジェクトファイルで指定したときに、ホストに接続する前に 1 回だけ
表示します。`sinter approve --show-mode` は、要求なしでこの行を表示し、何も承認しません。`apply` の JSON では
`approval` フィールド（`mode`、`source`、`file`、使った承認の `approvals`）に入ります。承認の記録と台帳にも残ります。

**無人実行。** `auto` では、次の 1 つのコマンドで足ります。

```sh
sinter apply site.yaml --host web01 --mode auto
```

承認が必要な変更があると、`apply` が plan、要求の作成、承認、承認の使用、適用までを行います。検査は、3 つの
コマンドを別々に実行したときと同じです。入力を待つことはありません。ほかの方式では、承認が必要なのに
`--approval` がなければ `apply` は止まり、端末がなければ `sinter approve` はすぐに止まります。

`short` では、`sinter approve` の画面の最後は次のようになります。

```text
content digest: 0123456789abcdef…（16 進 64 桁）

    approval code:  K7RD

type the 4 characters of the approval code to approve:
```

- **どの方式でも変わらないこと。** 承認は完全な digest を持ち、ホスト、plan、変数、ファイルに結び付きます。
  期限があり、1 回だけ使え、`apply` が照合し直し、台帳に記録します。`auto` が自動にするのは承認だけです。
  権限の検査、入力の検証、対象の制限、バックアップ、完全性の検査、`--accept-risk`、すべての拒否は同じです。
- **ほかからは変更できません。** レシピ、バンドル、include したファイル、変数ファイル、インベントリ、ターゲット、
  プラグイン、MCP クライアントは方式を決められません。2 つのファイルはどちらも、本人が所有し（プロジェクト
  ファイルは root の所有でも可）、他人が書き込めない通常ファイルで、シンボリックリンクは使えません。置き場所の
  ディレクトリも同じ条件です。`--config` で指定したファイルにもこの条件を適用します。条件を満たさないときや、
  未知のキーや方式があるときは止まります。別の方式に切り替わることはありません。壊れたプロジェクトファイルが
  あると `--mode` を付けても止まります。自分の設定ファイルは、それが方式を決めるときだけ読みます。
- **影響しないもの：** Tunnel の承認（`--sign`、`--cosign`）と runner、`--accept-risk`、`sinter plugin install`
  などの確認。承認が要らない通常の `apply` は、これまでどおり何も尋ねません。

**他人が作ったプロジェクト。** clone したリポジトリの `sinter.yaml` に `approval.mode: auto` があると、そのディレクトリでの `sinter apply` は、
レシピのすべての変更を承認なしで行います。ホストへの接続を切る可能性のある変更も同じです。clone の後はすべての
ファイルが自分の所有になるため、誰がこの設定を書いたかを Sinter は判別できません。自分の設定ファイルの指定も、
これより優先されません。先に `sinter.yaml` を読んでください（`sinter approve --show-mode` でも確認できます）。
承認を求めるようにするには `--mode confirm` を、プロジェクトファイル全体を無視するには `--no-config` を使います。

## discover（v1.15.0 から）

`sinter discover (--host H | <selector>) --output <file.yaml> [--include-path <abs path>]… [--profile packages,units,accounts,files[,unit-config,package-config]] [--snapshot <file.json>] [--inventory-candidate <file.yaml>] [--sudo] [接続オプション]`

1 台のホストの状態を読み取り、**候補**のレシピを作ります。plan も apply も
実行しません。接続は読み取り専用（変更はできない）で、候補はどこにも適用
されません。内容を確認してから、自分で `validate`、`plan`、`audit` を実行してください。

- ホストはちょうど 1 台: `--host H`、または 1 台のインベントリホストを指す
  selector。ホストなし、複数、未知の名前はどれも exit 2（接続前）。
- `--output` は必須。レシピと `<file>.discover.json`（provenance）を、mode 0600 の
  新しいファイルとして書きます。どちらかのパスに既存のファイルや symlink がある
  場合、またはディレクトリが symlink、自分の所有でない、group か others が書き込み
  可能な場合は exit 2。上書きはしません。
- プロファイル（既定はすべて）:
  - `packages`: Debian 系で手動インストールされたパッケージ（`apt-mark showmanual`）。
    Red Hat 系では、cache-only の user-installed な `dnf` 問い合わせをまだ測定して
    いないため unsupported として報告します。`dnf` は実行せず、全パッケージ一覧で
    代用することもありません。
  - `units`: enabled な service と timer のユニットファイル
    （`systemctl list-unit-files … --state=enabled`）を、`enabled: true` の `service`
    リソースにします。preset 列があれば vendor preset と同じものは除き、なければ
    すべて取り込んで警告を出します。テンプレート、alias、masked は unsupported。
  - `accounts`: `/etc/login.defs` の `UID_MIN`〜`UID_MAX` / `GID_MIN`〜`GID_MAX`
    の範囲にあるローカルユーザーとグループ（`getent -s files`）。4 つの値がすべて
    読めなければ unsupported。`/etc/shadow` は読まず、GECOS（comment）とパスワード
    欄は書きません。
  - `files`: `--include-path` のパスだけ（再帰はしない）。64 KiB 以下の UTF-8
    テキストの通常ファイルは内容つきの `file`、symlink（`link`）とディレクトリ
    （`directory`）はメタデータだけ。
- 秘密情報は fail closed: ファイルの内容を取り込むのは、ヒューリスティックで
  秘密でないと積極的に判定できた場合だけ。常に除外するもの: shadow/gshadow、
  SSH 鍵、`*.key`、`*.p12`、公開証明書・公開鍵だけを含むもの以外の `*.pem`（v1.21.1
  から。それより前はすべての `*.pem`）、others が読めないファイル、秘密鍵ブロック、
  資格情報の代入（`password = …`、`token: …` など）、長い高エントロピートークン、
  crypt ハッシュ、パスワードを含む URL、テンプレート構文（`{{`）、制御文字と Unicode の書式文字、不正な UTF-8、読み取り中にサイズ・mode・所有者・inode・時刻が変わった
  ファイル（`dd iflag=nofollow` で読む）。除外したものはパスと理由だけを記録し、
  内容・断片・digest はどこにも書きません。判定は誤りうるので、使う前に必ず確認してください。
- 生成する id: `pkg-`、`svc-`、`group-`、`user-`、`file-`、`link-`、`dir-`。衝突すれば
  `-2`、`-3`… を付けます。文字列はすべて double-quoted。先頭のコメントにホストの
  ラベル（インベントリ名、`--host` のときは `cli-host`、インベントリ名がアドレスなら `inventory-host`。アドレスは書かない）と収集時刻を記録します。
- 生成したテキストをレシピのローダーで読み直し、収集したリソースと完全に一致
  しなければ何も書きません（exit 4）。ファイルを書けなかった場合は exit 5。
- provenance（`sinter-discover-provenance/1`）: Sinter のバージョン、ホストラベル、時刻、
  各 collector（id、固定 argv、終了コード、ファイル内容や個人データを含まない場合だけ
  出力の SHA-256）、各リソース（id、型、collector、source key、観測値の SHA-256。
  ファイル内容には付けない）、unsupported（種類、キー、理由）、warnings。unsupported と
  warnings は stderr にも出します。
- レシピを書いたあとに provenance を書けなかった場合は、その旨をエラーで示し、
  レシピは残します（削除も置き換えもしない）。
- MCP のツールではありません。実機での形式（apt-mark、systemctl、getent、
  login.defs、dd）はまだ測定していません。

### unit とパッケージの設定、インベントリ候補（*v1.19.0 から*）

opt-in のプロファイル 2 つとオプション 1 つです。既定の実行（`--profile` を省略すると `packages,units,accounts,files`）は変わりません。名前を指定したときだけ動きます（例: `--profile packages,units,files,unit-config,package-config`）。

| オプション | 追加されるもの |
|---|---|
| `--profile …,unit-config` | `units` が必要です。`units` プロファイルが取り込んだ service と timer ごとに、`systemctl show --property=FragmentPath,DropInPaths`（読み取り専用）を実行します。`/etc/systemd/system/` の unit ファイルと、`/etc/systemd/system/<unit>.d/*.conf` の直下の drop-in は、`--include-path` と同じ秘密情報・サイズの検査を通して `file` の候補になります。vendor（`/usr/lib/systemd/system`）、runtime（`/run/systemd`）、その他の場所は記録だけで、取り込みません。handler は生成しません。provenance に `handler_candidate`（「systemctl daemon-reload, then restart the unit」）を示すので、必要なら自分で追加します。`EnvironmentFile=` はたどりません（unit ごとに `unconfirmed` の記録と警告を 1 つ出します）。 |
| `--profile …,package-config` | `packages` か `files` が必要です。**Debian と Ubuntu だけ**です。手動インストールのパッケージごとに conffile（`dpkg-query -W` の `${Conffiles}`）を、`--include-path` ごとに所有パッケージ（`dpkg-query -S`）を読みます。Sinter はファイルとパッケージに記録された digest をメモリ上で比べ、**パッケージから変更された** conffile（`package_modified`）だけを取り込みます。判定できないものは「変更なし」ではなく `unconfirmed` です。秘密情報らしい名前のファイルと、others が読めないファイルは読みもしません。Rocky Linux、RHEL、AlmaLinux ではこのプロファイルを unsupported と報告し、`rpm` や `dpkg` のコマンドは実行しません。 |
| `--inventory-candidate <file>` | 確認用に、1 台分のインベントリ YAML を書きます（モード 0600、存在してはならない）。ホストのラベルと、指定したもの（`--host` かインベントリのアドレス、`--port`、`--user`）だけを書きます。`~/.ssh/config` の内容、`identity_files`、`known_hosts`、秘密情報は書きません。OS の facts はコメントで書きます。書く前に読み直して検査し、`--inventory` で指定するまで、どのコマンドも使いません。`--secrets preview` とは併用できません。 |

関連付けのプロファイルを使うと、provenance と snapshot の最上位に `associations` キーが 1 つ増えます（種類、所有者、パス、役割、状態、候補にしたか、しなかった理由。ファイルの内容や digest は入りません）。Red Hat 系でユーザーがインストールした RPM の一覧は、引き続き収集しません（`unsupported profile packages`）。実機ではまだ測定していません: Debian 12/13 と Ubuntu 24.04/26.04 での `dpkg-query` の応答、vendor・link・masked の unit での `systemctl show` の応答。

### 暗号化収集（*v1.18.0 から*）

*v1.18.0 で公開。v1.19.0 までの linux-x86_64 版は、暗号化収集と失効の柵をどの対応 OS でも拒否します。v1.20.0 からは実測した OS で使えます（[対応プラットフォーム](/ja/guides/migration/#対応プラットフォーム) を参照）。* `--secrets encrypt` を付けると、discover は指定した
ファイル、ディレクトリ、パスワードハッシュも、移行と復旧のための 1 つの age 暗号化成果物に
収集します。手順、安全上の規則、復元側は [移行と復旧](/ja/guides/migration/) にあります。

```sh
sinter discover (--host H | <selector>) --secrets encrypt|preview \
  --secret-purpose restore|deploy \
  [--include-secret <abs path>]… [--exclude-secret <glob>]… \
  [--include-password-hash <user>]… [--allow-private-keys] [--allow-host-keys] \
  (--recipient <age1…>… | --recipients-file <file>) \
  --secrets-output <file.age> [--output <file.yaml>] \
  [--snapshot <file.json>] [--procedure <file.txt>] [--sudo] [接続オプション]
```

| オプション | 意味 |
|---|---|
| `--secrets exclude\|preview\|encrypt` | `exclude`（既定）: 秘密情報を収集せず、上記のとおりに動きます。`preview`: ホストに接続し、内容を読まずに選ばれるものを、エントリごとに `preview: <kind> <size> <class> <decision> <path>` の 1 行で一覧にします（クラスはパスで判定。decision は `collect` か除外の理由）。記録の検査と確認は行わず、`--secrets-output`、`--snapshot`、`--procedure` とは併用できません。`encrypt`: 成果物に収集します。下の他のオプションは `preview` か `encrypt` がなければエラーです。 |
| `--include-secret <abs path>` | ファイルまたはディレクトリ（再帰的に走査、深さ 16 まで）。繰り返し指定可、最大 128。UTF-8、空白と非 ASCII 可、glob は不可。 |
| `--exclude-secret <glob>` | ルートからの相対（1 つの成分の中の `*`、`?`、`[…]`、成分全体としての `**`）。繰り返し指定可、最大 128。除外が優先。 |
| `--include-password-hash <user>` | パスワードハッシュと有効期限の欄を収集するローカルユーザー（`getent -s files shadow` の 1 レコード）。繰り返し指定可、最大 64。 |
| `--allow-private-keys` | 秘密鍵（SSH のユーザー鍵とその他の秘密鍵ファイル）を許可します。ないと、明示した鍵は実行を拒否し、ディレクトリ内の鍵は除外します。root でのログインか `--sudo` が必要です（sshd のホスト鍵の集合を `sshd -T` で読み、読めなければ実行を拒否します）。*v1.19.0 から*、設定したホスト鍵が、稼働中の sshd が提示する鍵と完全に一致することも必要です（ターゲット上の `ssh-keygen -y` と、`sshd -T` が示す待ち受けへの `ssh-keyscan`）。一致しなければ、何も読む前に拒否します（HostKey を変えたら sshd を reload してください）。keyscan がまったく応答しなかった場合は、30 秒待ち、何も変わっていないことを確かめてから、もう 1 回だけ問い合わせます。 |
| `--allow-host-keys` | SSH ホスト秘密鍵を許可します。`--allow-private-keys`、`--secret-purpose restore`、インベントリのホスト名（`--host` は不可）も必要です。同じサーバーの移行・復旧専用。 |
| `--secret-purpose restore\|deploy` | `preview` と `encrypt` で必須。`restore`: 同じサーバー（移行・復旧）。`deploy`: 別の新しいサーバー。その成果物から復元時にホスト鍵やユーザーのパスワードのエントリが出ることはありません。 |
| `--recipient <age1…>`、`--recipients-file <file>` | 明示した age recipient だけ（1–16。`recipients.txt` は探しません）。すべての暗号化収集で、すべての recipient が root 所有の `/etc/sinter/discover-recipients`（macOS は `/private/etc/sinter/discover-recipients`）に載っている必要があります。ファイルがなければ接続前に拒否します。 |
| `--secrets-output <file.age>` | 成果物（存在してはならない。モード 0600）と sidecar `<file.age>.meta.json`。`encrypt` で必須。 |
| `--output <file.yaml>` | 上記の平文のレシピ候補。`--secrets-output` か `preview` の場合は省略可。 |
| `--snapshot <file>` | 1 つの `sinter-discover-snapshot/1` JSON ファイル（モード 0600、存在してはならない）。 |
| `--procedure <file>` | 固定のテンプレートから作る移行・復旧の手順書（英語と日本語。モード 0600、存在してはならない）。 |

- `encrypt` は必ず `/dev/tty` で確認します（`yes` と各 recipient の末尾 8 文字を入力）。
  `--yes` はありません。端末がなければ exit 2 です。
- 終了コード: 0 収集した。2 使い方の誤りまたは選択の拒否（接続前）。3 接続、ホスト鍵、
  またはターゲットの記録機能を検出・判定不能。4 (a) 指定したルートやユーザーがホストに
  ない、または禁止されている（何も公開しない）、(b) 収集中に一部のエントリが失敗した
  （成果物は `partial` として公開し、stderr の先頭に `PARTIAL ARTIFACT: <n> entries failed`）。
  5 操作の失敗（何も公開しない）。
- 成果物の暗号文の SHA-256 を表示します。`restore-recipe --expect-sha256` のために、
  成果物のディレクトリとは別の場所に記録してください。
- MCP のツールではなく、`sinter serve`、トンネル、Tunnel apply からも使えません。

## snapshot（v1.19.0 から）

```sh
sinter snapshot verify  <FILE>
sinter snapshot explain <FILE> [--format text|json]
sinter snapshot render  <FILE> --output <PATH>
sinter snapshot diff    <OLD> <NEW> [--format text|json] [-q] [--cross-host]
```

`sinter discover --snapshot <FILE>` が書いた snapshot（スキーマ `sinter-discover-snapshot/1`）を、**どのホストにも接続せずに** 扱います。4 つとも成果物を復号せず、何も適用せず、MCP のツールでもありません。discover の snapshot は、`sinter skills` の Skills の snapshot とは別物です。

どのコマンドも、最初にファイルを厳格に検査します。自分が所有する通常ファイルで、group と others が書き込めず、リンクは 1 つ、64 MiB 以下、シンボリックリンクでないこと（最後の成分）。厳格な JSON（重複キーや後続のデータは不可）。スキーマを最初に検査します（別のスキーマの snapshot は拒否します。書いた版の Sinter を使うか、新しく書き直してください）。discover の外に出た snapshot は信頼できない入力なので、すべてのリソースを discover と同じ規則で検査し直します（名前、パス、モード、リンク先、テンプレート構文、秘密情報らしい名前、ファイル内容への秘密情報の判定）。モードは `chmod 600 FILE` で直します。

| コマンド | 内容 | 終了コード |
|---|---|---|
| `verify FILE` | 上の検査のあと、**snapshot と同じディレクトリにある** 暗号化成果物を検査します（age ヘッダ（復号はしない）、暗号文の SHA-256、sidecar）。別の場所に置いた成果物は `NOT CHECKED` と表示し、`restore-recipe --expect-sha256` に使う値を示します。何も書きません。 | 0 正しい、2 不正または拒否、5 読み取りの失敗 |
| `explain FILE [--format text\|json]` | 要約を表示します。スキーマ、書いた Sinter の版、SHA-256、ホストのラベル（アドレスは出さない）、収集時刻、OS の facts、パッケージ、unit、グループ、ユーザー、ファイル（モード、所有者、内容のサイズだけ。内容は出さない）、ディレクトリ、リンク、取り込まなかったものと理由（件数つき）、警告、成果物の id、次の手順。秘密情報らしい文字列は `<withheld: secret-like text>` と表示します。JSON のスキーマは `sinter-discover-snapshot-explain/1`。出力は英語だけです。 | 0 表示した、2 不正、5 読み取りの失敗 |
| `render FILE --output PATH` | `discover --output` と同じ生成処理でレシピ候補を書きます。先頭に、適用していない候補であること、snapshot の SHA-256、成果物ごとのコメント行（`sinter secrets restore-recipe --expect-sha256` で復元する）を書きます。書く前に読み直して検査し、新しいファイル（モード 0600）として書きます。上書きはしません。`.age` ファイルはコピーしません。 | 0 書いた、2 snapshot が不正または出力先を拒否、4 読み直しに失敗（何も書かない）、5 書き込みの失敗 |
| `diff OLD NEW [--format text\|json] [-q] [--cross-host]` | 2 つの snapshot を比べます（どちらも上の検査を受けます。何も書きません）。比べるもの: パッケージと unit（あるかないか）、グループ（gid）、ユーザー（uid、group、home、shell）、ファイル（種類、モード、所有者、グループ、内容が違うかどうか。内容は出さない）、ディレクトリ（種類、モード、所有者、グループ）、リンク（リンク先）。件数だけでなく 1 件ずつ照合するもの: 暗号化成果物（id と暗号文の SHA-256。復号はしない）、取り込まなかったもの（種類、キー、理由）、警告（文字列）、設定の関連付け（記録されたすべての項目）。照合できなかったものは「比べられなかった」として理由とともに表示します。パッケージの版、unit の preset と実行状態、ファイルの §5.2 の状態は snapshot に記録されないので、毎回「比較の範囲外」として表示し、結果の判定には使いません。結果は `same`、`different`（比べた項目に違いがある）、`not_determined`（比べた項目に違いはないが、比べられなかったものがある）のどれかです。別のホスト、OS の版、アーキテクチャの snapshot は `--cross-host` を付けたときだけ比べます。`-q` は何も表示しません。JSON のスキーマは `sinter-discover-diff/1` で、`result` と `determined` を含みます。出力は英語だけです。 | 0 same、7 different または not_determined（`-q` と JSON でも同じ）、2 不正または拒否、5 読み取りの失敗 |

snapshot には署名がありません。SHA-256 で破損や差し替えを検出できるのは、その値を別の場所に記録しておいた場合だけです。複数の snapshot の一括処理、`--output-dir`、`diff` での成果物の復号、日本語の `explain` と `diff` はありません。

## inventory（v1.19.0 から）

```sh
sinter inventory list [SELECTOR]... [--inventory <PATH>] [--env <NAME>]
                      [--config <PATH> | --no-config] [--format text|json]
```

インベントリのホストとグループ、またはセレクタが選ぶホストだけを、接続せずに表示します。`ssh` も `ssh -G` も実行せず、variables ファイルも読まず、JSON 出力では `contacted: false` とします。読むインベントリは、セレクタが使うものと同じです。プロジェクトファイルに `environments` がある場合は `--env NAME` でその環境に結び付いたインベントリを、`--inventory PATH` を指定するとそのファイルだけを（フォールバックなしで）読みます。それ以外はプロジェクトファイルの `inventory`、またはカレントディレクトリで検出した単一のインベントリファイル（`hosts.yaml`、`hosts.yml`、`hosts.toml`、`inventory.yaml`、`inventory.yml`、`inventory.toml`）を使います。セレクタは `plan` と同じ文法と検査に従います。`@all` は書いたときだけ全ホストを選び、未定義のホストやグループは終了コード 2 です。text 出力は、選択された各ホストの名前、設定されていればアドレス・ポート・ユーザー、グループ、宣言されていれば `management_path loopback` の印を表示し、続けてすべてのグループとそのメンバーを表示します。JSON のスキーマは `sinter-inventory-list/1` で、`inventory`、`inventory_source`（`--inventory`、`project file`、`auto-detected`）、`selector`、`hosts`（`name`、`address`、`port`、`user`、`groups`、`management_path`）、`groups`、`contacted` を含みます。`known_hosts` や `identity_files` のパス、変数の値は表示しません。終了コードは 0 が表示成功、2 がインベントリなし・不正、未定義のセレクタ、環境エラー、未知の形式です。

## convert（v1.22.0 から）

```sh
sinter convert ansible <PLAYBOOK> --output <RECIPE> [--report <REPORT>]
                       [--firewalld-plugin [--plugin-root <DIR>]]
```

Ansible の playbook の最初の play にあるタスクとハンドラーをレシピ候補に変換し、変換
しなかったものも含む全項目を JSON のレポート（既定は `<RECIPE>.convert.json`）に載せます。オフラインで動き、ホストへの
接続も、Ansible や Jinja2 の実行もしません。どちらも新しいファイルとして書き、既存の
ファイルは上書きしません。終了コードは、0 がすべて変換、2 が入力か出力先の拒否（何も
書かない）、4 が両方のファイルを書いたが一部だけ変換した項目か変換しなかった項目がある、
5 がファイルを書けなかった、または生成したレシピを読み込めなかった、です。
`--firewalld-plugin`（v1.25.0 から）を付けると、`firewalld` モジュールのタスクを
プラグイン `firewalld` 0.3.0 のリソースに変換します。プラグインが入っていなければ終了
コード 2 です。別のプラグインルートは `--plugin-root` で指定します。
[Ansible の playbook を変換する](/ja/guides/convert-ansible/)を参照してください。

## secrets

```sh
sinter secrets encrypt [--passphrase | -r, --recipient <RECIPIENT>...] [-o, --output <OUT>] [-f, --force] <FILE | ->
sinter secrets decrypt [-i, --identity <PATH>] <FILE>
sinter secrets list    [--format text|json] [--recipe <FILE>...] [<PATH>...]
sinter secrets keygen  -o, --output <OUT> [--passphrase]
sinter secrets keygen  -y <IDENTITY | ->
sinter secrets inspect <ARTIFACT.age> [--identity <PATH>] [--format text|json]
sinter secrets restore-recipe <ARTIFACT.age> --identity <PATH> --target-host <LABEL> --output-dir <DIR>
               (--recipient <age1…>… | --recipients-file <FILE>)
               (--expect-sha256 <HEX> | --expect-artifact-id <HEX>)
               [--secret-purpose restore|deploy] [--allow-private-keys] [--allow-host-keys]
               [--confirm-source-host-key <SHA256:…>] [--rebuilt-host-recovery <SHA256:…>]
               [--allow-overwrite] [--allow-setid]
               [--map-path <SRC=DST>]… [--map-owner <SRC=DST>]… [--map-group <SRC=DST>]…
               [--owner-by-id] [--users existing-only] [--select <PATH>]… [--selinux-relabel]
```

これらのフラグがインターフェースのすべてで、ほかの別名はありません。`secrets` は
下の[ターゲットオプション](#ターゲットオプション)を受け付けず、その `--identity` は
**age** の identity です（`decrypt` のみ）。`keygen` は age の identity ファイルを
作り（`-o` 必須。標準出力には書かず、既存ファイルは置き換えない）、`keygen -y` は
その受信者を表示します。動作、identity の探索、`list` の出力契約、
終了コードは [sinter secrets](/ja/reference/secrets/) に記載しています。

`inspect` と `restore-recipe`（*v1.18.0 から*）は、[暗号化収集](#暗号化収集v1180-から)
で書いた成果物を読みます。どちらもオフラインで、ホストには接続しません。`inspect` は
`--identity` なしでは sidecar、age ヘッダ、暗号文の SHA-256 を表示し、ありではメモリ上で
復号・検証してエントリとアカウントの表を表示します（内容とハッシュは出しません）。
`restore-recipe` は新しいディレクトリにレシピ候補 `restore.yaml`、`restore-report.json`、
再暗号化した `secrets/*.age` を書きます。pin（`--expect-sha256` または
`--expect-artifact-id`）が 1 つ必須で、ホスト鍵のエントリには `--confirm-source-host-key`
が必要です。`--rebuilt-host-recovery` は、同じホストの machine id 検査の代わりに、ホスト鍵の
エントリを再構築したマシンの新しいホスト鍵に固定します（`plan` に WARNING を出し、`deploy`
では使えません）。root 所有の recipient の allow-list にすべての `--recipient` が載っている
必要があり、復号の前に検査します。終了コード: 0 書いた。2 使い方の誤り、不正または一致しない成果物、pin が
ない、許可が拒否された。5 操作の失敗。エラーのときは何も公開しません。
[移行と復旧](/ja/guides/migration/#復元) を参照してください。

上記のコマンドとの関係が 2 点あります。

- `plan`、`apply`、`audit` の `--identity` は **SSH** 秘密鍵であり、シークレットには
  使われません。シークレットは `SINTER_IDENTITY`、既定の identity ファイル、
  リポジトリの `identity.age` を使います。
- `password_hash` を持つ `user` リソースには root が必要です。root でログインするか、
  `--sudo` を使ってください（`/etc/shadow` は root だけが読めるため）。`postgresql_role`
  （v1.5.1 から）も同じで、`psql` を `setpriv` でクラスタの所有者と
  して実行します。

## skills（v1.17.0 から）

```sh
sinter skills [--registry <DIR>] list
sinter skills [--registry <DIR>] show <NAMESPACE>
sinter skills [--registry <DIR>] add <NAMESPACE> --dir <DIR> [--scripts withhold|publish-as-text]
sinter skills [--registry <DIR>] add <NAMESPACE> --git <HTTPS-URL> --rev <COMMIT-SHA> [--path <SUBDIR>] [--scripts ...]
sinter skills [--registry <DIR>] enable|disable <NAMESPACE>
sinter skills [--registry <DIR>] scope <NAMESPACE> none|local|tunnel
sinter skills [--registry <DIR>] verify
sinter skills [--registry <DIR>] check-update <NAMESPACE> --rev <COMMIT-SHA>
sinter skills [--registry <DIR>] update <NAMESPACE> --rev <COMMIT-SHA>
sinter skills [--registry <DIR>] remove <NAMESPACE>
sinter skills [--registry <DIR>] gc
```

`sinter mcp --skills` が提供する Skills のローカル registry を管理します
（[Core MCP](/ja/reference/mcp/) を参照）。registry の場所は
`$SINTER_SKILLS_REGISTRY`、なければ `$XDG_DATA_HOME/sinter/skills`、
なければ `~/.local/share/sinter/skills` です。

- `add --dir` はローカルのディレクトリを不変の snapshot にコピーします。
  `add --git` は、ちょうど 1 つの commit（40 文字の SHA。branch 名や tag 名は
  拒否）を `https://` で quarantine に取得します。git の設定は隔離し、
  working tree、hook、submodule、credential helper は使わず、時間とサイズの
  上限を設けます。`--path` を指定した場合、リポジトリ直下の LICENSE/NOTICE は
  `_source/…` として保持します。
- すべてのファイルを検査します: symbolic link・hard link・特殊ファイルの
  拒否、`..` や非 ASCII のパスの拒否、サイズと件数の上限、制御文字や不可視
  文字のない UTF-8 テキスト（既知の画像形式を除く）、credential に似た
  文字列の拒否、`SKILL.md` の frontmatter の検証。license ファイルがなく、
  すべての skill が `license` を宣言してもいない取得元は、
  `--license-exception <理由> --license-expires <YYYY-MM-DD>` がない限り
  拒否します。
- 同梱の script（`scripts/`、`hooks/`、実行可能ファイル）は決して実行
  しません。既定では MCP に出さず、`--scripts publish-as-text` を指定すると
  テキストとして提供します。
- 新しい namespace は**無効**、scope **none** で始まります。`enable` は
  先に snapshot を検証し直します。`check-update` は候補の commit を取得して
  ファイルの差分を表示するだけで、何も変えません。`update` は差分を表示し、
  端末で `yes` の入力が必要です。前の snapshot は残します。自動では何も
  更新されません。
- 提供のたびに snapshot の manifest と照合してハッシュを計算し直し、
  不一致なら fail closed です。管理操作はハッシュ連鎖の
  `skills-ledger.jsonl` に追記されます。

Skills は参照情報です。取り込み・有効化・公開のどれも、権限を与えず、
何も承認しません。終了コードは成功で 0、入力を拒否したときは 2 です。

## ターゲットオプション

`validate`、`plan`、`apply`、`audit` が受け付けます（`validate` は無視します。
ただし `--vars-file`・`--limit`・`--plugin-root` と、それらに伴う `--inventory`・`--host` は別です）。

| フラグ | デフォルト | 説明 |
|--------|-----------|------|
| `-H`, `--host <HOST>` | localhost | SSH ホスト、または `~/.ssh/config` の `Host` 別名。省略でローカル実行。 |
| `--inventory <PATH>`（別名 `--hosts`） | — | ホストとグループの定義。各レシピは自身の `targets` が選んだホストでだけ実行されます。[複数ホスト](#複数ホスト)参照。`--host` とは併用不可。 |
| `--limit <ITEMS>` | — | `--inventory` と併用: これらのホストだけで実行します（ホスト名、グループ名、`host:<name>`、`group:<name>`、パターンのカンマ区切り）。[実行の絞り込み](#実行の絞り込み)参照。 |
| `--vars-file <PATH>` | — | 変数ファイル（YAML または TOML）。レシピが宣言した変数に、実行全体・インベントリのグループ・ホストごとの値を与えます。[ホスト変数とグループ変数](#ホスト変数とグループ変数)参照。 |
| `--env <NAME>` | — | *v1.18.0+。* `environments` のあるプロジェクトファイルの環境（その場合は必須）。[環境](#環境とコマンドラインの変数)参照。 |
| `--var NAME=VALUE` | — | *v1.18.0+。* 1 つの変数の値（宣言どおりの型の YAML リテラル）。繰り返し可、最大 64 個。秘密には使いません。 |
| `--expect-vars-digest <HEX>` | — | *v1.18.0+。* 実行の解決済みの変数の digest がこれでなければ、接続の前に止めます。 |
| `-p`, `--port <PORT>` | インベントリ、ssh_config の `Port`、なければ `22` | SSH ポート。 |
| `-u`, `--user <USER>` | インベントリ、ssh_config の `User`、なければ `$USER` | SSH ユーザ。 |
| `--known-hosts <PATH>` | インベントリ、ssh_config の `UserKnownHostsFile`、なければ `~/.ssh/known_hosts` | ホスト鍵データベース（厳格）。 |
| `-i`, `--identity <PATH>` | インベントリ、ssh_config の `IdentityFile`、なければ `~/.ssh/id_ed25519`、`id_ecdsa`、`id_rsa` | SSH 秘密鍵ファイル。複数回指定可能。引き継いだ一覧を置き換えます。[シークレット](/ja/reference/secrets/)には使われません。 |
| `--no-ssh-config` | off | OpenSSH クライアント設定を参照しない。 |
| `--plugin-root <DIR>` | `$XDG_CONFIG_HOME/sinter/plugins`、なければ `~/.config/sinter/plugins` | コントローラー上の Resource Plugin ルート。レシピがプラグインを有効にしたときだけ読む（v1.9.0 から）。[Resource Plugins](/ja/reference/resource-plugins/) を参照。 |
| `--sudo` | off | ターゲット側操作を `sudo -n -u root` 経由で実行。ターゲットのユーザーがすでに root なら sudo を使わずに実行します。`password_hash` を持つ `user` リソースには root が必要です（root のログインか `--sudo`）。 |
| `-d`、`--detail`、`-dd`、`--full-detail` | off | [`plan` と `apply` が表示する量](#plan-と-apply-が表示する量)（v1.24.0 から）と [`audit`](#表示する量) が表示する量。 |
| `--verbose` | off | `plan` と `apply` では `-dd` と同じ。 |
| `--format` | `text` | `text` または `json`。`audit` では [`junit`](#ci-で-audit-の結果を使うjunit-xml) も使えます。 |

短縮形の `-H`、`-p`、`-u`、`-i` は v1.10.0 から利用できます。長いオプションは
そのまま使えます。`--inventory`、`--limit`、`--sudo`、`--format` に短縮形はありません。

### OpenSSH の設定

*Sinter v1.1.0 以降で利用できます。*

`ssh <host>` で接続できる環境なら、`sinter plan recipe.yaml --host <host>`
も同じ接続情報を使います。Sinter はインストール済みの OpenSSH クライアントに
設定を評価させ（`ssh -G <host>`。接続はしません）、`HostName`、`User`、`Port`、
`IdentityFile`、`IdentitiesOnly`、`IdentityAgent`、`HostKeyAlias`、最初の
`UserKnownHostsFile` を引き継ぎます。SSH 接続そのものは従来どおり Sinter
内蔵のトランスポートで行います。

- 優先順位（項目ごと）: CLI の明示オプション > インベントリのホストの値 >
  OpenSSH の設定 > 組み込みのデフォルト。
- ホスト鍵ポリシーは引き継ぎません。`StrictHostKeyChecking` や
  `UpdateHostKeys` などで [SSH アイデンティティのルール](#ssh-アイデンティティのルール)
  を緩めることはできません。
- `ProxyJump` / `ProxyCommand` は未対応です。これらを使うホストは直接接続
  せず、終了コード 3 で失敗します。
- 鍵: Ed25519、ECDSA、RSA（OpenSSH 形式・PEM 形式）の鍵ファイルが使えます。
  パスフレーズ付きの鍵は `ssh-agent` 経由でのみ使えます（先に `ssh-add`
  してください）。Sinter はパスフレーズを尋ねません。agent の鍵が先に試され、
  設定された鍵ファイルに一致するものが優先されます。`IdentitiesOnly yes`
  ではそれらだけを使います。
- Inventory ではホストごとに鍵を指定できます（`identity_files`）。`--identity`
  を指定すると、すべてのホストでそれに置き換わります。SSH のパスワード認証と
  keyboard-interactive 認証には対応していません。
- `--no-ssh-config` でこれらをすべて無効にできます。`ssh` クライアントが
  ない環境では組み込みのデフォルトを使います。

## 複数ホスト

*Sinter v1.1.0 以降で利用できます。*

3 つの要素をそれぞれ明示します。

1. **インベントリ**: どのホストが存在するか（とそのグループ）
2. 各**レシピ**の `targets`: そのうちどのホストで実行してよいか
3. コマンドライン: その両方を指定

インベントリに書かれているだけのホストが実行対象になることはありません。

```yaml
# hosts.yaml
hosts:
  web01:
    address: 10.0.0.11     # 省略時はホスト名（~/.ssh/config の別名でも可）
    user: ubuntu           # 省略可: port, user, known_hosts, identity_files
  web02:
    address: 10.0.0.12
  db01:
    address: 10.0.0.21
    user: rocky
groups:
  web:
    hosts: [web01, web02]
  db:
    hosts: [db01]
```

```yaml
# nginx.yaml
version: 1
targets:
  groups: [web]            # hosts: [db01] を併記すると和集合
resources:
  - id: nginx
    type: package
    with:
      name: nginx
      state: present
```

```sh
sinter plan  nginx.yaml --inventory hosts.yaml
sinter apply nginx.yaml --hosts hosts.yaml
```

`audit` と、`-d` を付けた `plan`・`apply`（v1.23.0 までは常に）は、最初にターゲット解決の結果を表示します。

```text
== target resolution ==
recipe nginx (nginx.yaml)
  db01   SKIP   no matching target
  web01  MATCH  group:web
  web02  MATCH  group:web
  selected 2, excluded 1
executions: 2 (1 recipe(s), 3 host(s))
```

フェイルクローズの規則（いずれも接続前に終了コード 2）:

- `--inventory` 使用時に `targets` のないレシピ（v1.10.0 からの
  [選択引数](#コマンドラインでホストを選ぶ)だけが例外）
- インベントリにないホスト名・グループ名を指す `targets`
- 1 台も選ばない `targets`
- 同じアドレスとポートに解決される 2 つの選択ホスト
- 不正なインベントリ（未知のフィールド、未定義ホストや重複を含むグループ、
  ホストが空、構文エラー）
- `--host` と `--inventory` の併用

どのレシピにも選ばれないホストは、解決も接続もされません。`targets` は
インベントリ使用時だけ意味を持ちます。`--host`（または指定なし＝localhost）
は従来どおりの単一ターゲット動作で、`targets` を無視します。

ネストしたグループ、暗黙の "all" グループ、動的インベントリ、並列実行は
ありません。`targets` はホストとグループを正確な名前で指定し、パターンは
`--limit` にだけあります。ホスト変数・グループ変数は別のファイルで与えます
（v1.6.0 から利用できます）。
[ホスト変数とグループ変数](#ホスト変数とグループ変数)を参照してください。

### コマンドラインでホストを選ぶ

*v1.10.0 から利用できます。*

省略可能な 2 番目の引数で、インベントリのホストとグループを指定します。

```sh
sinter plan  nginx.yaml web01
sinter apply nginx.yaml @web
sinter apply nginx.yaml web01,web02
sinter apply nginx.yaml web01 web02
sinter apply nginx.yaml group:web
sinter apply nginx.yaml web01 group:db
sinter audit nginx.yaml @web,@db
```

| 項目 | 選択するもの |
|------|---------|
| `web01`、`host:web01` | ホスト `web01`。グループにはなりません |
| `@web`、`group:web` | グループ `web` のホスト。ホストにはなりません |
| `web01 @db`、`web01,@db` | その両方。同じホストは 1 回だけ実行します |
| `@all` | インベントリのすべてのホスト（*v1.19.0 から*） |

ホストとグループの両方にある名前は、接頭辞がなければ exit 2 です。パターン、除外、暗黙の「全台」はありません。パターンは
[`--limit`](#実行の絞り込み) を使います。

**すべてのホスト: `@all`。** *v1.19.0 から。* インベントリのすべてのホストを選ぶのは、ちょうど `@all` と書いた項目だけです。selector を省略しても全台にはなりません。

```sh
sinter plan  site.yaml @all
sinter apply site.yaml @all
```

| 書き方 | 意味 |
|--------|------|
| `@all` | インベントリのすべてのホスト |
| `all`、`host:all` | `all` という名前のホスト（無ければ exit 2。`all` のときはメッセージが `@all` を案内します） |
| `group:all` | `all` という名前のグループ |
| `@ALL`、`@All` | その名前のグループ（名前は大文字小文字を区別します） |
| `@all*`、`@*`、`*` | 拒否（パターンはありません） |
| selector なし、空、`,` | 従来どおり。selector でホストは選ばれません |

`@all` も下のほかの規則に従います。`targets` があればその範囲に絞り込み、広げません。バンドル内の `targets` なしのレシピは従来どおり exit 2、`--host` や `--limit` との併用も exit 2 です。インベントリに `all` という名前のグループがあると、`@all` は曖昧なので拒否します（exit 2）。そのグループは `group:all` と書くか、名前を変えると `@all` が使えます。プロジェクトファイルの `default_target` には `@all` を書けません。全台を選ぶのは、それを明示したコマンドラインだけです。`discover`（1 台だけ）と `--limit` は `@all` を受け付けません。

**selector を複数の引数で書く。** 最初の引数は常にレシピで、2 番目以降の引数はすべて selector です（`sinter plan site.yaml @web @db web01`）。レシピファイルに見える項目（`other.yaml`）がインベントリのホストでなければ、「only the first argument is a recipe, every further argument is a selector」という案内付きで拒否します。複数のレシピは [バンドル](#バンドル) にまとめて実行します。定義済みの名前に近い未定義の名前には `did you mean web01?` と案内します。

動作はレシピによって変わります。

| レシピ | 結果 |
|--------|------|
| `targets` あり | `--limit` と同じく絞り込みます。`targets` の外の名前は exit 2 で、広げることはありません。 |
| `targets` なしの単一レシピ | 指定したホストだけで実行します。 |
| バンドル内の `targets` なしのレシピ | インベントリを使うときと同じく exit 2 です。 |

未定義の名前、`@` のないグループ名、`@` の付いたホスト名、対象 0 件、`--host` や
`--limit` との併用は、`ssh -G` と接続の前に exit 2 になります。`targets` のないレシピでは、
`--inventory` だけや `--limit` でホストが選ばれることはありません。

**インベントリの見つけ方。** `--inventory <PATH>` が最優先で、ほかへフォールバックしません。
次はプロジェクトファイルの `inventory` です。どちらもなければ、カレントディレクトリとレシピのディレクトリで
`hosts.yaml`、`hosts.yml`、`hosts.toml` と、v1.11.0 からは `inventory.yaml`、`inventory.yml`、
`inventory.toml` を探します。見つかるのは 1 つでなければなりません。`hosts.yaml` と `inventory.yaml` が並んでいるなど
2 つ以上あれば、両方を表示して exit 2 になります。`--inventory` かプロジェクトファイルの `inventory` で指定してください。親ディレクトリとホームディレクトリは探しません。選択引数がなければ
何も検出しないので、`hosts.yaml` が隣にあっても `sinter apply nginx.yaml` はローカル実行の
ままです。

```text
project/
├── hosts.yaml
└── recipes/
    ├── nginx.yaml
    └── security.yaml
```

```sh
cd project
sinter plan  recipes/nginx.yaml web01
sinter apply recipes/nginx.yaml @web
```

使ったパスは、常に最初に `inventory: /path/to/project/hosts.yaml (auto-detected)` と表示します
（`--format json` では stderr）。

検出したファイルは利用者が指定したものではないので、次の場合は exit 2 で拒否します。
信頼できるファイルには `--inventory` を使ってください。

- 候補が複数ある（Sinter は選びません）
- シンボリックリンク、またはシンボリックリンクを通るレシピのディレクトリ
- ファイルかそのディレクトリの所有者が別のユーザー（root を除く）、またはグループや他者が
  書き込める
- いずれかのホストに `known_hosts` がある
- いずれかのホストの `identity_files` が相対パス（`~/...` と絶対パスは使えます）
- ファイルが不正、通常ファイルではない、または 1 MiB を超える

これらの検査では、自分が clone したリポジトリの `hosts.yaml` は止まりません。所有者が
自分だからです。そのファイルは `address` を任意のホストに向けられますが、到達できるのは
自分の `known_hosts` で信頼済みのホストだけです。表示されたパスを確認し、先に `plan` を
実行し、自動化では `--inventory` を指定してください。

SSH の鍵の扱いは [SSH アイデンティティのルール](#ssh-アイデンティティのルール) のとおりです。普段の鍵を使うときは、
インベントリに `identity_files` を書かないでください。

### 実行の絞り込み

*v1.7.0 から利用できます。*

`--limit <ITEMS>` は、レシピの `targets` が選んだホストの一部だけで実行します。
`--inventory` が必要で、`--host` やローカル実行では終了コード 2 です。ホストを
増やすことはありません。ホストが実行されるのは、レシピの `targets` が選び、
**かつ** `--limit` が指すときだけです。

```sh
sinter plan  nginx.yaml --inventory hosts.yaml --limit web01
sinter apply nginx.yaml --inventory hosts.yaml --limit web01,web02
sinter apply nginx.yaml --inventory hosts.yaml --limit group:web
sinter audit nginx.yaml --inventory hosts.yaml --limit 'web*'
```

`<ITEMS>` はカンマ区切りです（256 項目まで、各 64 文字まで、空白なし）。項目は
次のいずれかです。

| 項目 | 選ぶもの |
|------|---------|
| `web01` | ホスト `web01`、またはグループ `web01` のホスト |
| `host:web01` | ホスト `web01` だけ |
| `group:web` | グループ `web` のホストだけ |
| `web*`、`web0?` | 名前が一致するホスト。`*` は任意の文字列、`?` は 1 文字。パターンはグループには一致しません。`host:web*` も同じです。 |

ホストとグループの両方にある名前を修飾なしで書くとあいまいなのでエラーです
（`host:` か `group:` を付けます）。除外（`!`）はなく、オプションは 1 回だけ指定
できます。パターンはシェルに展開されないよう引用符で囲んでください。

対象の選択は最初に、OpenSSH 設定の読み込み（`ssh -G`。`Match exec` でローカル
コマンドが動き得ます）、接続、ホスト固有の変数の解決のいずれよりも前に行います。
除外されたホストには接続せず、SSH 設定も評価せず、ファイルも変更しません。
次はいずれも、何にも接触せず終了コード 2 です。

- 空の指定や空の項目、ホスト名の規則にない文字、区切りの重複
- インベントリのホストでもグループでもない名前、どのホストにも一致しないパターン
- どのレシピも選ばないホストだけを指す項目（何も実行されないため）
- ホストとグループの両方にある名前を `host:`/`group:` なしで書いたもの

バンドルでは、各レシピは自分が対象とするホストのうち選ばれたものだけで実行
します。`--limit` によってホストがなくなったレシピは**スキップ**します。変数ファイルや
ホストの値は適用せず、実行用のモデルも作らず、実行も計画せず、そのホストに
`ssh -G` も走りません。
したがって、プレースホルダの既定値や、変数ファイルが与えない値があっても、実行する
ホストは止まりません。変数の値に依存しない検査は引き続き課します。文書としての
読み込みと検査（構文、スキーマ、include、変数の宣言、インベントリに対する
`targets`、バンドル内の位置）に加え、レシピが実行されるときと同じ構造の検査
（未知のリソースの種類やフィールド、id の重複、`depends_on`・`notify` の参照と
循環、シークレット参照、宣言されていない変数、リソースのその他の静的検査）を行い、
そのレシピが宣言する sensitive な変数を設定する禁止も有効です。行わないのは、
変数の値が決めることだけです。レシピが宣言する変数を参照するフィールドで、レシピの
既定値では静的検査が失敗するもの（プレースホルダから組み立てたパスなど）と、そのような
変数が関わるパスや名前の所有の衝突です。これらは、ホストがそのレシピを実行するときに、
レシピの実際の値で検査します。同じリソースのほかの検査と、ほかのリソースの検査は、
どのフィールドに関するものでも行います（空の `owner`、`content` と `source` の併用、
シークレット参照、リテラルのパスや名前どうしの所有の衝突）。変数の値が何であっても
失敗するフィールドも検出します（同じパスの中の宣言されていない 2 つ目の変数、fact、
sensitive な値、別の型の変数）。text 出力ではレシピの下に
`SKIP   recipe not run: --limit leaves no host for it` が出て、resolution はバンドル
の順序を保ち、JSON では `resolution` のそのレシピに `excluded_by: "limit"` が付き
ます。`validate` は text で `skip`、JSON で `excluded_by` と null の件数として示し
ます。`--limit` がなければ、すべてのレシピをこれまでどおり検査します。

「値を適用しない」ことには、次の 2 つが伴います。すべてのレシピに見える層（共通の `vars`、
選択ホストの層）の値の**型**は、スキップするレシピの宣言に対しても `--limit` なしと同じ
ように検査します（整数の変数に文字列を与えれば exit 2）。また、変数を参照するフィール
ドの検査は、どんな値でも成り立つことだけを判定します。値に依存する失敗は、ホストがその
レシピを実行するときに検査します。判定には、各変数を宣言された型の中立な値にします
（フィールドが名指す真偽値は全組み合わせ、最大 8 個）。したがって、短絡を比較で決める
式（`vars.x == 'a' || vars.s`。`||` のオペランドは真偽値でなければなりません）は、`x` の
値によっては有効でも拒否されることがあります。これは、レシピ自身の既定値ですでに失敗する場合
に限ります。既定値で freeze できるレシピは拒否されません。拒否によって値が漏れることもありませ
ん。freeze できる既定値を与えるか、識別子（パス、名前、`source`）をそのような式で組み立てな
いでください。

`--vars-file` では、構造に関すること（構文、スキーマ、`groups`・`hosts` のキーが
存在すること、共通の `vars`、どの層でも sensitive な変数を設定しないこと。除外
されたホストでも同じで、この禁止は「除外されたホストの変数エラーでは止まらない」より優先します）はこれまでどおりファイルとインベントリ全体で検査します。
ホストに関すること（そのホスト自身の値、所属グループの値、そのホストに関わる
グループの衝突）は、実行するホストについてだけ検査します。除外されたホストだけが
受け取る誤った値では停止しません。除外されたホストの層にある変数名の綴り間違いも
報告されません（その値が使われたり表示されたりすることはありません）。`--limit`
がなければ、すべての層を従来どおり検査します。

設計上、`--limit` が扱わないもの:

- 2 つのホストが同じアドレスとポートに解決されないことの検査は、実行するホスト
  同士でだけ行います。
- `--limit` を付けた `audit` が終了コード 0 でも、除外したホストについては何も
  言っていません（インベントリ全体が clean という意味ではありません）。
- `excluded_by` の値は今は `"limit"` だけです。新しいフィールドと同様、知らない値は
  無視してください。

text 出力には `limit:` の行が加わり、除外されたホストが示されます。

```text
== target resolution ==
limit: web01
recipe nginx (nginx.yaml)
  db01   SKIP   no matching target
  web01  MATCH  group:web
  web02  SKIP   excluded by --limit (matched: group:web)
  selected 1, excluded 2 (1 by --limit)
executions: 1 (1 recipe(s), 3 host(s))
```

### バンドル

バンドルは複数のレシピを 1 回の実行にまとめます。

```yaml
# web-stack.yaml
version: 1
name: web-stack            # 省略時はファイル名
recipes:                   # このファイルからの相対パス
  - common.yaml
  - nginx.yaml
  - app.yaml
```

```sh
sinter validate web-stack.yaml
sinter apply web-stack.yaml --inventory hosts.yaml
```

各レシピは**それぞれ自身の** `targets` で解決されます。`common` が
`groups: [linux]`、`nginx` が `groups: [web]` なら対象ホストは別々で、
「全レシピを全ホストへ」にはなりません。`targets` のないレシピが 1 つでも
あると、何も実行せずにバンドル全体がエラーになります。列挙したレシピは
すべて存在し検証に通る必要があり、同じレシピは 1 度だけです。インベントリなしでは、各レシピを順に 1 つの `--host`
（または localhost）で実行します。

### 入れ子のバンドル

`recipes` の項目には、別のバンドルも書けます。バンドルを読み込むとき（ホストを解決する前）に、
入れ子のバンドルは書かれた位置で展開され（深さ優先、宣言順）、1 つの順序付きレシピ一覧になります。
実行はその一覧に対して、平らなバンドルとまったく同じように進みます。ホストごとの plan の流れは
サブバンドルをまたいで続き、`--limit`、部分実行、バックアップ、`recipe_vars` も同じです。

```yaml
# site/bundle.yaml
version: 1
name: site
recipes:
  - os                                  # バンドルディレクトリ: site/os/bundle.yaml
  - ../postgresql-pgdg17/bundle.yaml    # バンドルファイル（このファイルからの相対パス）
  - 90_backup.yaml                      # このバンドル自身のレシピ
```

同じバンドルを TOML（`bundle.toml`）で書くと次のとおりです。

```toml
version = 1
name = "site"
recipes = ["os", "../postgresql-pgdg17/bundle.yaml", "90_backup.yaml"]
```

```text
$ sinter validate examples/bundles/site/bundle.yaml
ok: bundle site: 10 recipe(s) from 2 nested bundle(s)
  ok  os/10_sysctl: 1 resource(s), 0 handler(s), 0 var(s); targets: none
  ok  os/20_motd: 1 resource(s), 0 handler(s), 0 var(s); targets: none
  ok  postgresql-pgdg17/01_repository: 3 resource(s), 0 handler(s), 0 var(s); targets: none
  ...
  ok  90_backup: 1 resource(s), 0 handler(s), 0 var(s); targets: none
```

- **パス。** 各項目は、それを書いたバンドルファイルからの相対パスです（絶対パスも使えます）。
  ディレクトリは拡張子のない名前（`os`、`sub/os`）でだけ書け、コマンドラインと同じく
  `bundle.yaml`・`bundle.yml`・`bundle.toml` のいずれか 1 つだけを含む必要があります。
  `./os` や `../os` は拒否します。その場合はバンドルファイルを書いてください。
- **ラベル。** トップのバンドルのレシピは、これまでどおりのラベル（拡張子を除いたファイル名）です。
  入れ子のバンドルのレシピは `<バンドル>/<ファイル名>` で、`<バンドル>` はその入れ子のバンドルの
  `name`（既定はファイル名から拡張子を除いたもの、バンドルディレクトリならディレクトリ名）です。
  さらに深い階層は `/` でつなぎます（`os/net/10_hosts`）。トップのバンドルの名前はラベルに入りません。
  ラベルはテキスト出力と、JSON の `recipe` に出ます。
- **レシピの指定**（`--skip-recipe`、`--skip-resource recipe/id`、`recipe_vars` のキー）：
  完全なラベルは常に使えます。拡張子を除いたファイル名だけ（`03_package`）は、実行するレシピの
  うち 1 つだけがその名前を持つ間は使えます。複数あるときは拒否し、完全なラベルを一覧で示します。
  `--skip-recipe <バンドルのラベル>`（`--skip-recipe os`）は、その入れ子のバンドルのレシピを
  すべて除外します。`--skip-resource os/net/10_hosts/h1` は最後の `/` で区切ります
  （リソース ID は `/` を含みません）。
- **実行前に拒否するもの（exit 2）：** 循環（メッセージは `site.yaml -> os/bundle.yaml -> site.yaml`
  のように経路を示します。シンボリックリンクや別の書き方でも隠せません）、展開全体で同じレシピや
  同じ入れ子のバンドルに 2 回たどり着くこと（両方の経路を示し、黙って重複を除くことはしません）、
  トップより下に 8 階層を超える入れ子、合計 256 を超えるレシピ、1 つのバンドルで 64 を超える項目。
- 入れ子のバンドルも、ほかのバンドルと同じく `targets` と `vars` を持ちません。インベントリを
  使うときは、各レシピがそれぞれ自身の `targets` で解決されます。

### 実行と失敗

- 実行単位は（レシピ, ホスト）の組です。レシピはバンドル順、各レシピ内の
  ホストは名前順で、1 つずつ実行します。
- `plan` と `audit` は読み取り専用で、すべての実行を試みます。
- `plan` は、バンドルをホストごとの 1 つの流れとして扱います。前のレシピが
  あるホストで変更を予定している内容を、同じホストの後続レシピを計画する
  ときに考慮します。前のレシピが作る親ディレクトリ、前のレシピの
  `user`／`group` リソースやパッケージの
  [`creates_accounts`](/ja/reference/resources/package/) が作るアカウント、前のレシピが
  パッケージのインストールを予定しているときに見つからない service ユニットは、
  plan の失敗ではなく **apply で判定**と報告されます（前のリソースとその
  レシピ名も表示されます）。このため、まだ何も適用していないホストでも、
  バンドル全体を plan できます。これが効くのは、前のリソースが変更予定で、
  かつ対象が実際に存在しない場合だけです。ホスト間では何も引き継がず、
  `apply` は実際のホストですべてを検査し直します。
- まだ適用していないバンドルの `audit` は drift（終了コード 7）を報告します。
  ファイル、ディレクトリ、アカウント、ユニット、パッケージが存在しないことは
  望む状態との差分であり、各リソースは個別に検査されます。観測できないもの
  （権限不足、失敗または不完全な検索、接続の切断）だけがエラー（終了コード 6）
  になります。
- `apply` はフェイルファストです。理由を問わず（2 検証、3 接続、4 plan、
  5 バックアップまたは apply の失敗、6 不確定）終了コードが 0 でない実行が
  出た時点で止まります。その実行は自身の結果またはエラーを保持し、以降の
  実行（同じレシピの後続ホスト、後続レシピのすべて）は `not_run`（理由に
  失敗した実行名）となり、接続もバックアップもリソース実行も行いません。
  それまでに完了した実行の結果はそのまま残り、ロールバックはしません。
- 終了コードは実行された実行のうち最も重いもの（6、5、4、3、2、7、8、0 の順。8はstrict auditのみ。
  `not_run` は含めない）。一部が失敗して終了コード 0 になることはありません。
  要約行は `exit 0`、`non-zero`、`not run` の件数を示します。
- テキスト出力では各実行の通常のレポートの前に
  `== <レシピ> @ <ホスト> (<user>@<address>:<port>) ==` を、最後に
  `== executions ==` の要約を出力します。v1.24.0 からの `plan` と `apply` は、失敗した実行と
  実行しなかったものだけを並べ、`-d` ですべてを並べます。
- 先に 1 台を変更し、サービスを確認してから残りに進む方法は、
  [複数のホストに段階的に適用する](/ja/guides/staged-apply/)を参照してください。

### ホスト変数とグループ変数

*v1.6.0 から利用できます。*

`--vars-file <PATH>` は、レシピが `vars` で宣言した変数に別の値を与えます。
値は、実行全体、インベントリのグループに属するホスト、または 1 台のホストを
単位に指定できます。レシピ自体は変わらず、ファイルは宣言済みの変数の `value`
だけを置き換えます。`plan`、`apply`、`audit` で使えます。

```yaml
# vars.yaml
version: 1
vars:              # この実行のすべてのホスト
  log_level: info
groups:            # インベントリのグループに属するホスト
  web:
    listen_port: 8080
hosts:             # 1 台のホスト。vars と groups より優先
  web02:
    site_name: shop
    listen_port: 8081
```

```yaml
# site.yaml
version: 1
targets:
  groups: [web]
vars:
  site_name:   { value: example }
  listen_port: { value: 80 }
  log_level:   { value: warn }
resources:
  - id: site-conf
    type: file
    with:
      path: /etc/myapp/site.conf
      mode: "0644"
      content: |
        name={{ vars.site_name }}
        port={{ vars.listen_port }}
        log={{ vars.log_level }}
```

```sh
sinter plan  site.yaml --inventory hosts.yaml --vars-file vars.yaml
sinter apply site.yaml --inventory hosts.yaml --vars-file vars.yaml
```

上の `hosts.yaml` を使うと、`web01` は `name=example`、`port=8080`、
`log=info`、`web02` は `name=shop`、`port=8081`、`log=info` になります。
同じ内容を TOML で書くと次のとおりです。

```toml
# vars.toml
version = 1

[vars]
log_level = "info"

[groups.web]
listen_port = 8080

[hosts.web02]
site_name = "shop"
listen_port = 8081
```

**ファイル形式**

- YAML（`.yaml`、`.yml`）または TOML（`.toml`）。UTF-8 で 1 MiB 以下。
- `version: 1` は必須です。ほかに使えるトップレベルのキーは `vars`、`groups`、
  `hosts` だけで、いずれも省略できます。`vars` は変数名から値へのマップです。
  `groups` と `hosts` は、グループ名・ホスト名ごとに、同じ形（変数名→値）の
  マップを持ちます。使わない層は省略するか `{}` と書きます。YAML でキーだけを
  書く（`vars:`）とエラーです。
- 値はリテラルです（文字列、数値、真偽値、リスト、マップ）。変数の値に `null`
  は使えません（リストやマップの要素は検査しません）。値の中の `{{ ... }}` は
  式ではなくただの文字列です。
- 変数名に使えるのは ASCII 英字・数字・`_` で、128 文字以下です。名前に
  それ以外の文字（`-` など）を含むレシピの変数は、このファイルでは設定できません。
- グループ名・ホスト名はインベントリと同じ規則に従います。ASCII 英字・数字・
  `.`・`_`・`-` を使い、先頭は英字か数字、64 文字以下です。

**複数のファイル**

*v1.10.0 から利用できます。* `--vars-file` は繰り返し指定でき、[プロジェクトファイル](#プロジェクトファイル)
の `vars_files` にも書けます。プロジェクトのものが先で、次にコマンドラインのものを順に読み、後のファイルが優先です。
`recipe_vars`（v1.12.0 から）を使うと、代わりに各レシピがそれぞれのファイルを持ちます。[プロジェクトファイル](#プロジェクトファイル)を参照してください。
各層（`vars`、`groups.<g>`、`hosts.<h>`）を変数名ごとにマージしてから下の優先順位を適用するので、前のファイルの
ホストの値は、後のファイルの共通の値より優先します。変数の値は丸ごと置き換えます。map や list を前の値とマージすることはありません。

**優先順位**

ホストごと・変数ごとに、レシピの `value` < `vars` < `groups` < `hosts` です。

- ホストは、インベントリで自分が属するすべてのグループの値を受け取ります。
  どの `targets` で選ばれたかには関係しません。
- 選ばれたホストが属する 2 つのグループが同じ変数に異なる値を与えると、実行は
  止まります。例えば `web02` が別の `log_level` を持つグループ `eu` にも属して
  いた場合は次のようになります:
  `hosts.web02: variable log_level is given different values by groups eu, web; set it in hosts.web02 to decide`。
  `hosts.<ホスト>` にその変数を書けば解決します。同じ値を与えるグループ同士は
  衝突しません。

**ファイルで設定できるもの**

- *v1.10.0 から*、どのレシピも宣言していない変数は警告です（共有ファイルにはそうした名前があるためです）。
  `--strict-vars` または `strict_vars: true` でエラーになります（v1.9.0 まではこの動作でした）。プロジェクトの `recipe_paths` にある他のレシピが宣言している変数は、
  何も表示せず受け付けます（読むのは名前だけです）。宣言された変数の誤記としか考えられない名前（`app_port` に対する `app_prot`
  のような隣り合う文字の入れ替え、または大文字小文字だけの違い）はエラーで、該当しそうな変数名を示します。1〜2 文字違いの名前は
  `did you mean` 付きの警告です。`db_port` と `db_host` のように、正当な変数もその程度しか違わないためです。必ず設定すべき変数は
  `required: true` にしてください。`required: true` と宣言された変数は、変数ファイルで値を与えないと接続前に停止します。
- v1.9.0 までの動作：ファイルに書く変数は、その実行のいずれかのレシピ（バンドルならその中の
  いずれかのレシピ。include も含む）が宣言している必要があります。バンドルでは、
  値はその変数を宣言しているレシピにだけ適用されます。
- 値の型は、宣言された値の型と一致する必要があります。文字列、整数、浮動小数点数、
  真偽値、リスト、マップはそれぞれ別の型です（`8080` と `"8080"`、`1` と `1.0`
  は別）。検査するのは外側の型だけで、リストやマップの要素は検査しません。
- `sensitive: true` と宣言された変数は、このファイルでは設定できません（エラー）。
  ファイルは平文です。秘密情報は書かず、[シークレット](/ja/reference/secrets/)を
  使ってください。
- `--inventory` を使う場合、`groups` のグループと `hosts` のホストはすべて
  インベントリに存在する必要があります。この実行で選ばれないホストも同じです。

**1 台のホストまたはローカル実行**

- `groups` には `--inventory` が必要です。`--host` を使う場合やホストを指定しない
  場合（ローカル実行）、空でない `groups` 層を含むファイルは拒否されます。1 台だけの
  インベントリを使えば、そのホストにグループを与えられます。
- `hosts.<名前>` が適用されるのは、`<名前>` が `--host` の値と完全に一致する
  場合、またはローカル実行で `localhost` の場合です。それ以外の `hosts` の
  エントリは検査されますが、適用されません。

**接続前の検査**

どのホストに接続するより前に、選ばれたすべてのホストについて検査します。
対象は、ファイル自体、レシピに対する値、そして各ホストの値を使った各レシピです。
問題があれば `plan`、`apply`、`audit`（と `validate --vars-file`）は終了コード 2 で終わり、標準エラーに
問題を列挙して、最後に
`variables: the static checks failed (problems listed above); no host was contacted`
と出力します。`ssh -G` は実行されず、どこにも接続しません。`--format json`
の場合、標準出力は空です。

- 問題は段階ごとに報告されます。読めないファイルや形式に合わないファイルが
  最初に報告され、レシピに対する値の検査、続いて各ホストの値を使った各レシピの
  検査は、前の段階を通過してから行われます。後の 2 段階は最大 50 件まで列挙し、
  残りは件数で示します。
- メッセージにファイルの値は表示されません。構文エラーは、パーサーが位置を
  返す場合に行と列だけを示します
  （`YAML syntax error at line 2, column 20; the content is not shown`）。一部の
  YAML のエラー（重複キー、アンカー・エイリアス・マージキー、サポートしないタグ、
  範囲外の数値、複数ドキュメント）と、TOML の日時・非有限数は位置を示しません。
  既定の `!!` で書いた YAML の core tag は、その種類の値に付けた場合だけ使えます
  （単一の値に `!!str`・`!!int`・`!!float`・`!!bool`・`!!null`、リストに `!!seq`、
  マップに `!!map`。変数の値そのものに `null` が使えないことは変わりません）。
  それ以外のタグ、別の種類の値に付けた core tag、タグに合わない値はエラーです。
- ファイルの値が原因でレシピの検査が失敗した場合、メッセージはフィールド
  （または検査）、変数、その層を示し、値は示しません:
  `recipe <recipe> @ <hosts>: <id>: <type> static check failed: field <field>; it depends on variables from the variables file: <variable> (<layer>); the value is withheld`。
- 変数名・グループ名・ホスト名は表示されます。名前を書く位置に値を書かないで
  ください。
- レシピは、各実行が受け取る値で検査されます。それ単独では検査に通らない既定値
  （仮置きのパスなど）も、すべての実行で上書きされていれば受け入れられます。
  `--vars-file` なしの `validate` は、レシピ自身の値で検査するので、引き続きそれを報告します。実行中に
  しか起きない失敗（facts と register、テンプレートの描画、シークレット、接続）
  はこの検査の対象外で、従来どおり実行ごとに起きます。

**検査を通過した後**

- 値は通常の（sensitive でない）値として扱われます。レシピに書いた値と同様に、
  plan の差分、結果、エラーメッセージに表示されます。どの層の値が使われたかは
  出力に示されません。
- 対象のファイルがまだ存在しない `file` リソースについて、`plan` はサイズ
  （上の `web01` なら `current: absent`、`desired: 32 bytes`）だけを示し、内容は
  示しません。そのため、ホストが受け取る値はそこでは確認できません。既存の
  テキストファイル（UTF-8、256 KiB 以下、sensitive でないもの）の変更は、
  行単位の差分で示されます。

**その他のコマンド**

- `validate --vars-file` は、不正な `--host` の値（空白、`user@host`）を `plan` と同じ
  ように exit 2 で拒否します。
- `--vars-file` なしの `validate` はターゲットオプションをすべて無視し、レシピを
  自身の値で検査します。`--vars-file` ありでは、ここと同じ検査を行い、ホストには
  接続しません（[validate](#validate) を参照）。
- `--vars-file` は 1 回だけ指定できます。`sinter mcp` に変数ファイルはありません。
- `version: 1` だけのファイルは、値も結果も変えません。変わるのはレシピの一部の
  静的エラーの報告のしかただけです（`recipe <recipe> @ <host>:` の前置き、最後の
  `variables: ...` の行、バンドルではその順序）。

### 環境とコマンドラインの変数

*v1.18.0 から。* プロジェクトファイルに環境を書けます。環境ごとに 1 つの変数
ファイルを持ち、inventory に結び付けます:

```text
# sinter.yaml
version: 1
recipe_paths: [./recipes]
environments:
  dir: ./environments          # 既定値
  names: [dev, prod]
  common: common               # 省略可。environments/common.yaml をすべての環境の土台にする
  bind:
    dev:  { inventory: ./inventories/dev.yaml }
    prod: { inventory: ./inventories/prod.yaml }
```

```sh
sinter plan  site --env prod
sinter apply site @web --env prod --var app_port=8081
sinter vars explain site --env prod [--format json]
```

- `environments` があるとき、plan、apply、audit、validate、`vars explain` には
  `--env` が必須です（`environment_required`、exit 2）。既定の環境は無く、どの
  環境にもフォールバックしません。読むのは指定した環境のファイルと共通のファイル
  だけです。一覧に無い名前は `environment_unknown`、`environments` の無い
  プロジェクト（または `--no-config`）での `--env` は `environment_not_configured`
  です。
- すべての名前に `bind.<name>.inventory` が必要です（`environment_unbound`）。
  環境はその inventory を選びます。別の `--inventory` は
  `environment_inventory_mismatch`、`--host` は `environment_host_refused` です。
  `environments` と最上位の `inventory` は同時に書けません。
- 優先順位（低い順）: レシピの既定値、バンドルの `vars`、環境の共通ファイル、
  環境のファイル、`vars_files`（またはそのレシピの `recipe_vars`）、
  `--vars-file`、`--var`。ファイルの中では
  [ホスト変数とグループ変数](#ホスト変数とグループ変数)の層の規則が働きます。
  値は丸ごと置き換えます。
- 環境ファイルが与えた値を後のファイルが上書きすると、層に関わらず exit 2
  `environment_value_shadowed` です（値は表示しません）。ホストごとの値は環境
  ファイル自身の `hosts` に書きます。`--var` は上書きできます。
- `--var NAME=VALUE`: 宣言どおりの型の YAML リテラル 1 つ（`--var port=8080` は
  整数、`--var 'name="8080"'` は文字列。null と空の値は拒否）。宣言されていない
  名前（`strict_vars` に関わらず）、sensitive な変数、同じ名前の繰り返しは exit 2
  です。最大 64 個、1 つ 64 KiB まで。診断に値は出ません。コマンドラインは
  シェルの履歴に残るので、秘密は渡さないでください。
- バンドルは `vars:` に、そのレシピが宣言した変数の既定値を書けます（宣言されて
  いない名前、違う型、sensitive な変数は exit 2）。
- `vars.environment` は `--env` の名前です。名前 `environment` は予約されて
  います。レシピが宣言すると `reserved_variable_name`、ファイルや `--var` で
  与えると `environment_reserved` です。`--env` が無いときは absent です:
  `defined(vars.environment)` は false、`vars.environment ?? "none"` は既定値に
  なり、守らずに使うとエラーです（`absent_unguarded`）。接続の前に確定する
  フィールド（`path` など）では、ホストに接続する前に止まります。実行中に評価
  されるフィールド（`content` など）では、その資源を評価する時点で止まります
  （ホストへの接続の後です）。
- `sinter vars explain` は、plan がホストに接続する前に行う検査を行い、レシピと
  ホストごとに、各変数の値（sensitive なら `<redacted>`）、型、層、ファイルと
  その SHA-256、上書きした層を示します。どこにも接続しません。
- `--env`、`--var`、`--expect-vars-digest` のどれかを使うと、plan、apply、audit、
  validate は `vars: environment <e>, <n> variable(s), digest sha256:<hex>` を表示し、
  JSON に `variables`（層とファイル。値は含めない）を足します。
  `apply --expect-vars-digest <hex>` は、解決結果が違えば接続の前に
  `vars_digest_mismatch` で止まります。すべてのローカル承認は（これらの
  オプションの有無に関係なく）環境と解決済みのすべての値を拘束します。違う値・違う環境での
  `apply --approval` は、接続の前に exit 2 `approval_vars_mismatch` になり、承認は
  使われずに残ります。

## プロジェクトファイル

*v1.10.0 から利用できます。* 毎回コマンドラインに書く内容をまとめるファイルです。レシピが
どこにあっても、プロジェクトのディレクトリから `sinter apply moge.yaml web01` と実行できます。

```text
# sinter.yaml
version: 1
recipe_paths:              # レシピ名だけを指定したときに探すディレクトリ
  - /opt/sinter/recipes
  - ./recipes
inventory: ./hosts.yaml
vars_files:                # 先頭ほど優先度が低い
  - ./vars/common.yaml
  - ./vars/production.yaml
backup:
  directory: /var/backups/sinter   # 各ターゲット上のパス
  timestamp: false         # 任意：ホストごとの保存（v1.23.0）
default_target: "@web"     # 任意
allow_implicit_apply: false
strict_vars: false
approval:
  mode: confirm            # 任意：承認の方法（v1.24.0）
```

`version` 以外は任意です。相対パスはこのファイルの場所が基準で、`~` と環境変数は展開しません。

- **読む場所。** `--config PATH`、またはカレントディレクトリの `sinter.yaml`、`.yml`、`.toml` です。
  親ディレクトリ、レシピのディレクトリ、ホームディレクトリは探しません。`--no-config` で無視します。`mcp` と
  `secrets` は読みません。ファイルがなければ何も変わりません。サブディレクトリから実行すると、上のプロジェクトファイルは読まず、
  そのことを note で示します。カレントディレクトリの `sinter.yaml` という名前のレシピはプロジェクトファイルとして読まれて拒否されるので、
  改名するか `--no-config` を使ってください。
- **`approval.mode`。** *v1.24.0 から。* `strict`、`short`、`confirm`、`auto` のどれかで、このディレクトリでの
  `apply` と `approve` の[承認の方法](#承認の方法)を決めます。自分の設定ファイルより優先され、`--mode` はこれより
  優先されます。`auto` では誰にも尋ねないので、他人のリポジトリでは先にプロジェクトファイルを読んでください。
  v1.23.0 までの Sinter は、このフィールドのあるファイルを拒否します。
- **拒否するもの。** カレントディレクトリで見つけたファイルには、自動検出のインベントリと同じ規則を適用します。
  候補は 1 つだけ、シンボリックリンクは不可、ファイルとディレクトリの所有者は自分か root で、グループと他者が書き込めないこと。
  プロジェクトファイルが指定するファイル（検索で見つけたレシピ、`inventory`、`vars_files`）も同じです。
  プロジェクトファイルが指定するインベントリでは、自動検出のインベントリと同じく、`known_hosts` と相対パスの `identity_files` を指定できません。
  これらは `--known-hosts` か `--inventory` で指定してください。不正なプロジェクトファイルは
  exit 2 で、「プロジェクトなし」にはなりません。
- **どのレシピか。** 単一レシピは拡張子付きで指定します（`nginx.yaml`）。拡張子を補うことはありません。存在するパスはそのまま使います。
  名前だけなら `recipe_paths` とカレントディレクトリを探し、別のファイルが 2 つ見つかれば exit 2 で、`./name` かフルパスで指定します。
  v1.11.0 からは、それで見つからないとき、バンドルをディレクトリの名前で指定できます（`sinter plan 02_moge web01`。
  ディレクトリには `bundle.yaml`、`bundle.yml`、`bundle.toml` のどれか 1 つを置きます。`02_moge.yaml` はその別名になりません）。
  カレントディレクトリのバンドルディレクトリは、プロジェクトファイルがなくても使えます。また `recipe_paths` の下を最大 6 階層、
  20,000 エントリーまで探し、`security/ssh.yaml` や `common/02_moge` はパスの末尾と照合します。見つかったものはすべて候補で、
  2 つ以上なら全部を表示して exit 2、なければ exit 2 です。上限を超える構成や読めないディレクトリがあると、探索はそこで止まります。
  別のレシピを試すことはありません。使うファイルを先に表示し（`recipe: ...`）、JSON では `resolved.recipe` に `match` と `query` が
  加わります。バンドルの `recipes` はバンドルからの相対パスのままです。
- **どのインベントリか。** `--inventory`、次にプロジェクトの `inventory`、セレクタがあれば次に自動検出です。名前で見つけたレシピ
  （`recipe_paths` で見つけたものやバンドルディレクトリ）のディレクトリは探しません。
- **どのホストか**（強い順）。`--host`、セレクタ、`--inventory` またはプロジェクトの `inventory` とレシピの `targets`（と `--limit`）、
  `default_target`、ローカル（プロジェクトがインベントリもデフォルトターゲットも指定しないときだけ）。`--host` を指定すると、そのコマンドでは
  プロジェクトのホスト指定を使いません。**どの失敗でもローカルにはフォールバックしません。** そのディレクトリでローカルに実行するには
  `--no-config` を使います。
- **ホストを指定しない `apply`。** `--host`、セレクタ、`--limit`、`--inventory` のいずれもなく、プロジェクトの `inventory` か `default_target` で
  ホストに届く `apply` は、ファイルに `allow_implicit_apply: true` がなければ拒否します（exit 2）。`plan`、`audit`、`validate` は続行します。確認プロンプトは追加していません。
- **レシピごとの変数ファイル。** *v1.12.0 から。* `recipe_vars` は、実行する各レシピにそれぞれの変数ファイルを
  与えます。レシピは自分向けに書かれた値だけを受け取り、ほかのレシピの変数について警告されることもありません。

  ```text
  # sinter.yaml
  version: 1
  recipe_paths: [./recipes]
  recipe_vars:
    05_ssh:
      - vars/ssh_key.yaml
    20_web:
      - vars/common.yaml     # 順にマージし、後のファイルが優先
      - vars/web.yaml
  ```

  キーはレシピのラベル（拡張子を除いたファイル名。`--skip-recipe` と同じ規則）で、単独で指定したレシピにも
  バンドルのメンバーにも使えます。各レシピは自分のラベルのファイルだけを、書かれた順にマージして受け取り、
  下の層の優先順位は変わりません。同じ名前の変数を宣言していても、あるレシピのファイルがほかのレシピに
  届くことはありません。記載のないレシピは既定値で動き、実行するどのレシピにも当たらないキーは無視して、
  そのファイルは読みません。検査（上の規則）と読み込みの対象は、実行するレシピのファイルだけです。
  同じファイルの `vars_files` と、`--vars-file` との併用は拒否します（exit 2）。実行する 2 つのレシピが、
  キーに書かれた同じラベルを持つ場合も拒否します。[入れ子のバンドル](#入れ子のバンドル)のレシピは完全なラベル
  （`postgresql-pgdg17/03_package`）か、実行の中で一意な間はファイル名で指定します。複数のレシピが持つファイル名、
  入れ子のバンドルのラベル、1 つのレシピを指す 2 つのキーは拒否します。各レシピのファイルは最初に表示します
  （`vars: recipe 20_web: ...`、`vars: none for recipe 30_c (not listed in recipe_vars)`）。

有効な設定は最初に表示します（`config:`、`recipe:`、`inventory:`、`vars:`、`backup store:`）。v1.24.0 から、`plan` と `apply` のテキスト出力では `-d` を付けたときに表示し、付けないときは、Sinter が自分で選んだもの（見つけたインベントリやレシピ、`default_target`）だけを表示します。`--format json` では stderr に出し、
ドキュメントの `resolved` に入ります。

### オプションの既定値

*v1.19.0 から。* `defaults`（TOML では `[defaults]` テーブル）に、毎回書くオプションの一部を既定値として書けます。

```text
# sinter.yaml
version: 1
inventory: ./hosts.yaml
defaults:
  user: deploy          # SSH のログイン名
  port: 2222            # 1-65535
  no_ssh_config: true
  format: json          # text か json
  verbose: true
  strict_vars: true     # 最上位の strict_vars と同じ（どちらか一方だけ）
```

- **使えるのはこの 6 つのキーだけです。** `validate`、`plan`、`apply`、`audit`、`vars explain` のうち、そのオプションがあるコマンドに効きます。権限を与えるもの、承認するもの、鍵やホスト鍵を指定するもの、ホスト・環境・レシピを選ぶもの、検査を緩めるものは既定値にできません。`sudo`、`yes`、`approval`、`identity`、`known_hosts`、`host`、`limit`、`selector`、`env`、`var`、`vars_file` などは、代わりに使うものを示して拒否します（`inventory` は最上位のフィールド、`selector` は `default_target` を使います）。それ以外のキー、型や値の誤り、最上位と `defaults` の両方の `strict_vars` は、何かを読む前、接続する前に exit 2 です。
- **優先順位**（強い順）: コマンドラインのオプション（`-u`、`-p`、`--no-ssh-config`、`--format`（`--format text` も）、`--verbose`、`--strict-vars`）、`user` と `port` ではインベントリのホスト自身の `user` / `port`、`defaults`、OpenSSH のクライアント設定（`ssh -G`。`no_ssh_config` なら使わない）、組み込みの既定値。プロジェクト全体の既定値が、インベントリに書いたホストごとの値を上書きすることはありません。
- boolean の既定値はオプションを有効にすることしかできません。`--no-verbose` のようなオプションはありません。組み込みの値で実行するには `--no-config` を使います（既定値を含め、プロジェクトファイル全体を無視します）。
- 実行で使った既定値は、ほかの設定と一緒に最初に表示します（v1.24.0 からの `plan` と `apply` では `-d` のとき。`defaults: user=deploy, port=2222 (defaults of the project file; …)`）。`--format json` では stderr に出し、既定値が効いているときだけ `resolved.defaults`（値は文字列）に入ります。

## 部分実行

*v1.10.0 から利用できます。* `--skip-recipe NAME` と `--skip-resource ID` は繰り返し指定でき、`validate`、`plan`、`apply`、
`audit` で同じ意味です。除外したものは観測も変更もせず、合格としても報告しません。`ID` はリソース ID、ループの基底 ID か 1 つのインスタンス
（`id[2]`）、バンドルでは `recipe/id` です。[入れ子のバンドル](#入れ子のバンドル)では `NAME` は完全なラベル
（`os/20_motd`）、1 つのレシピだけが持つファイル名、または入れ子のバンドルのラベル（その下のレシピをすべて除外）です。

```text
$ sinter plan bundle.yaml --skip-recipe ssh-hardening --skip-resource nginx/extra
Included:
  nginx/config
  nginx/service
Excluded:
  ssh-hardening/*  SKIPPED_BY_USER
  nginx/extra      SKIPPED_BY_USER
Blocked dependencies:
  none
```

次の場合は `ssh -G` や接続の前に exit 2 です。何にも一致しない名前。2 つのレシピが同じラベルを持つ場合や、複数のレシピにある ID を
`recipe/` なしで指定した場合。ハンドラの ID（ハンドラは、含まれるリソースが通知したときだけ動きます）。含まれるリソースの `depends_on` が除外対象を
指す場合（自動では除外しません）。実行するものが残らない場合。`--audit-policy strict`（レシピ全体に責任を持つため）。除外したレシピも検証はします。
除外したレシピのバックアップは取得しません。

宣言したバックアップは、実行する対象に合わせて選ばれます。除外のないレシピは、これまでどおり
宣言したバックアップをすべて取得します。除外したリソースがあるレシピでは、実行するリソースの
どれにも必要がないと分かるバックアップだけを取得しません。

- `resources: [id, ...]` を付けたバックアップ（[レシピ形式](/ja/reference/recipe-format/)を参照）は、
  そのリソースのどれかを実行するときだけ取得します。
- それ以外のバックアップを取得しないのは、実行するリソースがすべて、ハンドラへ通知せず
  `validate` も持たない `file`、`template`、`directory`、`link`、`file_merge` で、そのパスが
  バックアップのパスと同じでも、その中でも、その上位でもない場合だけです。パッケージ、コマンド、
  サービス、Plugin の型、`validate` を持つリソース、ハンドラへ通知するリソースは任意のパスを
  変更しうるため、これらを実行するときはバックアップをすべて残します。

取得しないバックアップについては、コピーも、保存先の作成も、事前検査も行いません。除外した
リソースだけに必要なパスの問題（親ディレクトリがない、権限がない）で、残りの実行が止まることは
ありません。`plan` と `apply` は同じバックアップを選びます。取得しないバックアップは、出力に
`[skipped]`（JSON では `status: "skipped"`、`reason: "SKIPPED_BY_USER"`）と表示されます。
必要なバックアップが失敗した場合は、これまでどおり、リソースを実行する前に apply が止まります。

終了コードは変わらないので、除外は必ず表示します。上の一覧が最初に出て、最後に `PARTIAL_APPLY`、`PARTIAL_PLAN`、`PARTIAL_AUDIT` の行が出ます。
JSON では `skips` に `partial: true` と、除外した各リソースとその理由が入ります。

## apply 前のバックアップ

*Sinter v1.1.0 以降で利用できます。*

レシピで、`apply` が何かを変更する前にターゲット上でコピーしておくパスを
宣言できます。

```yaml
version: 1
backup:
  paths:
    - /etc/ssh/sshd_config
    - /etc/nginx
resources:
  - id: nginx
    type: package
    with:
      name: nginx
      state: present
```

- *v1.18.0 から。* 既知の秘密と重なるバックアップのパスは、`plan` と `apply` が
  ターゲットに接続する前に拒否します（終了コード 2、`backup_covers_secret`）。
  *v1.24.0 から*、秘密のファイル 1 つであれば、代わりに
  [暗号化して保存](#暗号化バックアップ)できます。それ以外のコピーは平文です。この検査は
  秘密の検出機能ではないので、宣言するパスにほかの秘密が含まれないことを確認してください
  （[`backup`](/ja/reference/recipe-format/#backup) の限界を参照）。
- `validate` は宣言だけを検査します。`plan` はパスを一覧表示するだけで
  （`BACKUP  <path> [planned]`。v1.24.0 からは `-d` のとき）何もコピーしません。`audit` はバックアップを
  扱いません。
- `apply` は最初のリソースを実行する前に全パスをコピーします。保存先は
  `--sudo` 時 `/var/lib/sinter/backups/<ホスト>/latest/<元のパス>`、それ以外は
  ターゲットユーザの `~/.sinter/backups/` の下です（v1.23.0 までの既定は
  `<run-id>/<元のパス>`）。`timestamp: true` では実行ごとのディレクトリになり、
  `<run-id>`（`<UTC 時刻>-<乱数>`）は 1 回の実行の全ホストで共通で
  （バンドルではレシピごとに `-<NN>-<レシピ名>` が付きます）、各ホストの
  バックアップはそのホスト上に置かれます。選択されたホストだけが対象です。
- ファイル、ディレクトリ（再帰）、シンボリックリンク（リンクのまま）を、
  モード・ACL・所有者・タイムスタンプを保ってコピーします。その他の拡張属性と
  SELinux ラベルはベストエフォートです。存在しないパスは `absent` として
  記録します。*v1.14.1 から*、親ディレクトリやさらに上のディレクトリがまだ
  存在しないパスも `absent` として記録するので、同じレシピの `directory`
  リソースでそのディレクトリを作れます。v1.14.0 までは、このようなパスがあると
  どのリソースも実行される前に `apply` が止まりました（exit 5）。存在しない
  ディレクトリを受け入れるのは、その上のディレクトリがすべて通常の検査に通る
  場合だけです。読めない親、シンボリックリンク、他人が書き込めるディレクトリが
  あれば、これまでどおりバックアップは止まります。
- *v1.10.0 から利用できます。* パスの `directory`、レシピの `backup.directory`、プロジェクトファイルの `backup.directory` の順に決まる
  別の保存先を指定できます。**各ターゲット上**のパスで、レシピからは指定できません。作るのはそのディレクトリだけで（モード 0700）、
  親は存在している必要があります。既定の保存先と同じ検査をします。シンボリックリンク不可、他のアカウントが所有するか他者が書き込める
  ディレクトリ不可、`/tmp` の直下不可、宣言したパスとの重複不可です。`plan` でも同じ理由で拒否します。
- *v1.10.0 から利用できます。* root で実行するとき、**他のアカウントのディレクトリにある通常ファイル**
  （所有者 `postgres`、モード 0600、ディレクトリのモード 0700 の `/var/lib/pgsql/data/postgresql.conf` など）は、そのアカウントとして読み、
  root が非公開の実行ディレクトリに書き込みます。所有者、グループ、モード、時刻、ACL を保ちます。そこにあるディレクトリ、シンボリックリンク、
  他の所有者のファイル、ハードリンクが複数あるファイル、setuid/setgid のファイル、1 GiB を超えるファイル、読み取り中に変わるファイル、
  `/tmp` の直下にあるもの、他のアカウントが所有するディレクトリの宣言（v1.9.0 までは `cp -a` で受け付けていました）は拒否します。宣言パスの重なりは、どのレシピでもどのフェーズでも拒否します。その他の拡張属性と SELinux ラベルはコピーしません。
  **これはデータベースのバックアップではありません。** 稼働中の PostgreSQL のデータディレクトリには PostgreSQL 自身のツールを使ってください。
- バックアップが 1 つでも失敗すると、リソースを 1 つも実行せずに apply を
  中止します（終了コード 5）。エラーには途中まで書かれた実行ディレクトリが
  示され、そのまま残ります。
- バックアップの内容は出力に現れません。Sinter が自動で復元することはなく、
  ローテーションも削除もしません。バックアップはロールバックではありません。
  自分でファイルを戻すときは [`sinter backup restore`](#バックアップの一覧と復元) を使います。

### ホストごとの保存と、同じ状態を 1 つだけ残す保存

`backup.timestamp`（v1.23.0 から）で保存先の並べ方を選びます。どの場合も、コピーは管理対象ホストに
残ります。コントローラには集めません。

| `timestamp` | ホスト `web01` の `/etc/ssh/sshd_config` のコピー |
|---|---|
| 書かない、または `false` | `<保存先>/web01/latest/etc/ssh/sshd_config`：同じ状態は 1 つだけ（**v1.24.0 からの既定**） |
| `true` | `<保存先>/web01/<run-id>/etc/ssh/sshd_config`：ホスト名の下に、実行ごとの日時付きディレクトリ |

```yaml
backup:
  directory: /data/backups/sinter
  paths:
    - /etc/ssh/sshd_config
```

**v1.24.0 で変わりました。** `timestamp` を書かない場合、v1.23.0 までは実行ごとにディレクトリ（`<保存先>/<run-id>/…`）を作りました。
v1.24.0 からは、`<保存先>/<ホスト>/latest/` の下に同じ状態を 1 つだけ残します。実行ごとに分けるには
`timestamp: true`（`<保存先>/<ホスト>/<run-id>/…`）と書いてください。v1.23.0 の `timestamp: false` が
作ったコピー（`<保存先>/<ホスト>/<パス>`、`latest` なし）もそのまま残り、v1.24.0 の最初の実行が
`latest/` に新しいコピーを作ります。既存のバックアップを移動・変更・削除することはなく、
`sinter backup list` と `restore` はすべての形式を扱えます。コピーをパスで探すスクリプトは、
書き換えが必要です。

既定の動作（`timestamp: false` も同じ）は次のとおりです。

- 元の名前のコピーは、**常に最新**です。ファイルが変わっていれば、それまで最新だったコピーに日時（UTC、
  置き換えた時刻）を付けて残します。

  ```text
  /data/backups/sinter/web01/latest/etc/ssh/sshd_config                    最新
  /data/backups/sinter/web01/latest/etc/ssh/sshd_config.20261224-190000Z   過去のもの
  ```

- 変わっていなければ、`apply` を何度実行してもコピーは増えません。
- 比べるのは、種類、内容、サイズ、モード、所有者、グループ、ACL などの拡張属性、ファイルの更新時刻、
  リンク先、ディレクトリの構成です。アクセス時刻と、ディレクトリ自体の更新時刻は含めません。比較は
  管理対象ホストの中で行います。
- 同じと確認できないときは、両方を残してその旨を表示します。
- 過去のコピーを削除・上書きすることはありません。1 秒以内に重なったものには `-2`、`-3` が付きます。
- 完全に保存できたコピーだけを最新とします。保存に失敗したときや、実行が強制終了したときは、最後の
  正常なコピーがそのまま残り、`apply` は最初の変更の前に止まります。元のファイルが無くなっても、
  コピーは残ります。
- 同時に 2 つ実行すると、互いに待ちます。先に取ったコピーが、後のコピーを置き換えることはありません。

ホスト名には、インベントリの名前、無ければ `--host` の値、または `localhost` を使います。ファイル名と
して使えない文字（英数字、`.`、`_`、`-` 以外）を含む名前は、短い digest を付けた安全な名前にします。
ディレクトリは、どのマシンのものかを `.sinter-host` に記録します。同じ名前の別のマシンは、混ぜずに拒否
します。`machine-id` が同じ複製は区別できません。このディレクトリの `.sinter-` で始まる名前は、Sinter
が使います。

コピーの名前がほかのコピーと重なるパスは拒否します。たとえば、`/etc/app` をディレクトリとして保存した後に
`/etc/app/x` を宣言した場合です（別のレシピで宣言した場合も同じ）。そのパスに別の `directory` を指定するか、
`timestamp: true` を使ってください。**既存のバックアップを、
移動・変更・削除することはありません。** `timestamp` を変えたときも同じです。

`plan` は、何も作らずに保存先を表示します。最後のサマリーに結果が出ます。

| 表示 | 意味 |
|------|------|
| `BACKED UP` | 最初のコピーを保存しました（実行ごとの保存では、毎回）。 |
| `UPDATED` | 新しいコピーを保存しました。前のものには日時が付き、`Previous backup` に表示します。 |
| `UNCHANGED` | 最新のコピーと同じなので、追加していません。 |
| `ABSENT` | パスが存在しません。 |
| `FAILED` / `SKIPPED` | 保存していません。メッセージを確認してください。 |

Sinter は過去のコピーを削除しません。容量を空けるときは、中身を確かめて、不要なものを自分で削除して
ください。

### 暗号化バックアップ

*v1.24.0 から。* age の公開鍵を指定すると、秘密のファイルもバックアップできます。書き込まれるのは、
暗号化したコピーだけです。

```yaml
backup:
  recipients:
    - age1...                       # 公開鍵だけ（sinter secrets keygen）
  paths:
    - /etc/ssh/sshd_config          # 通常のコピー
    - /etc/pki/tls/private/web.key  # 暗号化：web.key.age
    - path: /etc/app/settings.ini
      encrypt: true                 # 指定したので暗号化
```

- `recipients` はプロジェクトファイルにも書けます。レシピに書いたものを優先します。
- 暗号化するのは、この実行が秘密として書くファイルそのもの、名前（`.pem` は内容）から秘密とわかる
  ファイル、`encrypt: true` を付けたパスです。`plan` とサマリーに `(encrypted)` と表示します。
- `recipients` が無ければ、そのパスは拒否します。代わりに平文でコピーすることはありません。
- `recipients` があっても拒否するもの：秘密を含むディレクトリ（そのファイル自体を指定してください）、
  リンクなど通常ファイルでないもの、他のアカウントのディレクトリにあるファイル、
  16 MiB を超えるファイル。同じホストの別のレシピが書く秘密には `encrypt: true` が必要です。
- コントローラが接続を通してファイルを読み、メモリ上で暗号化し、暗号化したコピーだけを送り返します。
  バックアップに秘密鍵は不要で、ホストに送ることもありません。**秘密鍵は、別の安全な場所に保管して
  ください。秘密鍵が無いとコピーを読めません。**
- コピーには、元のファイルの所有者、モード、時刻、ACL などの属性が付きます。`age -d` だけで内容を
  取り出せます。
- 変わっていないことは、内容を使わずに判断します（inode、変更時刻、サイズ、公開鍵が同じ）。そのため、
  同じ内容を書き直すとコピーが 1 つ増えます。管理者が時計を戻すと、変更を隠せます。
- いま暗号化するファイルに、以前の平文のコピーがあれば、その場所を知らせます。削除はしません。残すか
  どうかは自分で決めてください。

#### 暗号化が必要なファイル

重要なファイルが、すべて秘密というわけではありません。暗号化が必要なのは、内容を読まれては困る
ファイルです。

| ファイル | バックアップ |
|---|---|
| `/etc/sudoers`、`/etc/sudoers.d/*`、`sshd_config`、`/etc/passwd`、`/etc/group`、`/etc/pam.d/*`、`/etc/fstab`、`/etc/crypttab`、nftables と firewalld のファイル | 通常のコピー。`sensitive` も `recipients` も不要 |
| `/etc/security`、`/etc/security/opasswd` | `opasswd` が無いか空なら平文。中身があればファイルを指定し、`recipients` が必要 |
| `/etc/shadow`、`/etc/gshadow`、SSH と TLS の秘密鍵、リソースが `sensitive` として書くファイル | 暗号化。`recipients` が必要。ファイルそのものを指定する |

ディレクトリは暗号化せずにコピーします。そのため `/etc` と `/etc/ssh` は常に拒否し、`/etc/security` は
`opasswd` に中身がある場合に拒否します。`/etc/sudoers.d` を拒否するのは、その中のファイルをリソースが
秘密として書く場合だけです。

#### バックアップの制限

- 秘密かどうかは、パス、リソースの宣言、`.pem` と `.pub` では内容で判断します。普通の名前のファイルに
  書かれたパスワードは見つけられません。そのファイルに `encrypt: true` を指定してください。
- ディレクトリ全体を暗号化することはできません。中の秘密のファイルを 1 つずつ指定してください。
- 暗号化したコピーは、内容ではなく元のファイルの状態で比べます。同じ内容を書き直すと、コピーが 1 つ
  増えます。
- 同じ保存先を同時に使う実行は、最大 120 秒、順番を待ちます。それを超えるとバックアップは失敗し、何も
  変更しません。

### バックアップの一覧と復元

*v1.24.0 から。*

```bash
sinter backup list web01 --sudo                     # このホストのすべてのコピー
sinter backup list web01 --sudo --path /etc/ssh/sshd_config
sinter backup restore /etc/ssh/sshd_config web01 --sudo
sinter backup restore /etc/ssh/sshd_config web01 --sudo \
  --from /var/lib/sinter/backups/web01/latest/etc/ssh/sshd_config.20261224-190000Z
```

ホストは、インベントリの名前、`--host H`、またはこのマシンを指す `--local` で指定します。接続の
オプションは `plan` と同じです。保存先は、プロジェクトファイルの指定、無ければ既定の場所です。レシピで
保存先を指定している場合は `--store` を付けてください。`list` は読み取りだけで、内容は表示しません。

`restore` は、**ファイルまたはシンボリックリンクを 1 つ**、所有者、モード、時刻、ACL などの属性とともに
戻します。SELinux のラベルはコピーのものを使わず、既にあるファイルはラベルを保ち、ないファイルは
ポリシーのタイプになります（*v1.25.0 から*）。`--from` が無ければ、`latest/` の下の最新のコピーを
使います。`--from` には、以前のバージョンの形式も含めて、ホスト上のどのコピーでも指定できます。
ディレクトリは復元しません。その場合は、手で行う `cp -a` のコマンドを表示します。

- 使うコピー、今のファイル、今のファイルの保存先を表示してから確認します。確認の方法は承認モードに
  従います（`--mode`、無ければ設定したモード、どちらも無ければ `confirm`）。`confirm` は `[y/N]` を
  尋ね、接続やログインを切るおそれのあるファイル（sshd、ファイアウォール、ネットワーク、sudo、PAM、
  アカウント）では 4 文字のコードを求めます。`auto` は何も尋ねません。端末が無くても動くのは `auto`
  だけで、ほかのモードはすぐに止まります。
- 先に今のファイルをバックアップするので、同じコマンドをもう一度実行すると元に戻せます。`--no-backup`
  を付けると保存しないため、今のファイルは失われます。確認を断ると何も変更せず、終了コードは 2 です。
- ディレクトリのコピーから 1 つだけ戻すには、`--from` でそのファイルを指定します
  （`.../latest/etc/nginx/nginx.conf`）。コピーが別の保存先にある場合は、`--store` でその保存先を
  指定してください。
- 暗号化したコピーには identity ファイルが必要です（`--age-identity`、無ければ `SINTER_IDENTITY`、
  次に既定の identity）。コントローラのメモリ上で復号します。このとき今のファイルも暗号化して保存するので、
  `--recipient` かプロジェクトファイルの `recipients` が必要です。
- 新しいファイルを横に用意して確かめてから、1 回の操作で置き換えます。その前に失敗した場合、今の
  ファイルは変わりません。
- sudoers のファイルは `visudo -cf`、sshd_config のファイルは `sshd -t` で、置き換える前に、設定全体と
  合わせて検査します。接続に使うアカウントが `sudo` を使えなくなる sudoers は、すぐに元へ戻します。
  検査するプログラムが無い場合や、たどれない `include` がある場合は、復元を拒否します。`-d` で実行した
  検査を、`-dd` でそのコマンドと結果を表示します。ほかのファイルには検査がありません。アカウントの
  ファイル（`passwd`、`shadow`、`group`、`gshadow`）は、互いに合う組で復元してください。Sinter が復元
  するのは 1 回に 1 ファイルで、組として合うかどうかは検査しません。
- sudoers の検査を行うのは `/etc/sudoers` と `/etc/sudoers.d/*` を復元するときです。それ以外の場所にあって
  sudoers から `include` されるファイルは、この検査では読みますが、そのファイル自体の復元は、ほかの
  ファイルと同じく検査なしです。置き換えてから最後の
  検査が終わるまでの一瞬に停電や強制終了が起きると、新しいファイルが残ります。`visudo` の検査には合格
  していますが、接続に使うアカウントの権限は確かめていません。`sudo` が使えなくなったときは
  [下の手順](#復元の後で-sudo-が使えないとき)で戻してください。
- v1.25.0 から、回答の後、最初の変更の前に[対象ホストのロック](#apply-のホストロック)を
  取ります。`--host-lock-wait` と `--allow-no-host-lock` を使えます。
- **サービスの再読み込みや再起動は行いません。** 自分で行ってください。レシピも直してください。直さないと、
  次の `apply` がレシピの内容を書きます。
- 端末が無い場合は `sinter backup restore PATH HOST --mode auto` を使います。`--format json` を付けると、
  結果を JSON（`sinter-backup-restore/1`、`sinter-backup-list/1`）で出力します。

MCP と Tunnel からは使えません。

#### 復元の後で sudo が使えないとき

sudoers を復元する間は、別の root のセッションを開いたままにしてください。無い場合は、マシンのコンソールか
レスキューモードで、root として次を実行します。

```bash
ls -d /etc/.sinter-stage.* /etc/sudoers.d/.sinter-stage.*   # 中断した復元だけが残すもの
ls /var/lib/sinter/backups/HOST/latest/etc/                 # 別の保存先なら、その場所
cp -a /var/lib/sinter/backups/HOST/latest/etc/sudoers /etc/sudoers
visudo -c
```

中断した復元は、置き換える前のファイルを `.sinter-stage.*` の中に `previous` として残します。
`--no-backup` を使っていなければ、同じファイルがバックアップの最新のコピーにもあります。`visudo -c` が
設定を受け入れ、`sudo` が使えるようになったら、`.sinter-stage.*` のディレクトリを削除してください。

## ターミナルの色

*Sinter v1.1.0 以降で利用できます。*

テキスト出力の状態語（`ok`/`PASS`/`success` は緑、
`CHANGED`/`WILL CHANGE`/`POSSIBLE`/`DRIFT`/`blocked` は黄、
`FAILED`/`ERROR`/`INDET` とエラーメッセージは赤、`BACKUP` はシアン。
v1.22.0 までの `CHANGED` は緑）は、出力先がターミナルのときだけ色付けされます。パイプ、
リダイレクト、CI ログでは色なしです。`NO_COLOR`（空でない値）と
`TERM=dumb` で色を無効にできます。`--format json` の出力に色コードが
含まれることはありません。

## 進捗表示

*v1.3.0 以降で利用できます。*

`plan`、`apply`、`audit` の実行中、Sinter は現在どこまで進んでいるかを表示できます。
進捗は **stderr** にだけ書かれます。stdout、レポート、JSON ドキュメント、終了コードには
一切影響せず、ベストエフォートです（進捗を書き込めない場合は、進捗なしで実行が続きます）。
`validate`、`secrets`、`mcp` は進捗を表示しません。

| 状況 | 進捗 |
|------|------|
| テキスト出力、stderr がターミナル、`TERM` が `dumb` ではない | **一時行**（自動） |
| テキスト出力、stderr がターミナルではない（パイプ、リダイレクト、CI ログ） | なし |
| テキスト出力、`TERM=dumb` | なし |
| `SINTER_PROGRESS=plain`、テキスト出力 | どの stderr でも**プレーン行** |
| `--format json` | 常になし |
| レシピが暗号化シークレットを参照している | 常になし |

優先順位（強い順）:

1. `--format json` と、シークレットを参照するレシピでは、ほかの設定にかかわらず進捗は
   出ません。
2. `SINTER_PROGRESS=plain` は、ターミナル上でも、`TERM=dumb` でも、プレーン行を選びます。
   ターミナルでは一時行に追加されるのではなく、一時行の代わりになります。
3. それ以外は、ターミナルでは一時行、ほかの出力先では何も出ません。

`SINTER_PROGRESS` を設定しない実行は、進捗が存在する前と同じ出力になります。ただし
対話的なターミナルでは、コマンドの実行中に一時行が表示され、終了時に消えます。

### SINTER_PROGRESS

プレーン行を有効にする方法は `SINTER_PROGRESS=plain` だけです。コマンドラインフラグも
設定項目もありません。効果があるのは値が正確に `plain` のときだけです。それ以外の値
（`Plain`、`PLAIN`、`1`、`auto`、`off`、空文字列、末尾に空白のある `plain `）は、警告なしに
無視され、変数が未設定の場合と同じになります。進捗を無効にする値はありません。一時行を
隠すには、その実行だけ `TERM=dumb` を設定するか、stderr をリダイレクトしてください。

### 一時行（ターミナル）

stderr 上の 1 行で、その場で上書きされ、実行が終わると消えます。そのため、あとに残る出力
（stdout のレポート、`sinter:` のエラー行）は、進捗がない場合とまったく同じです。

```text
resolve 0/3
connect
backup 1/2
apply 17/42 package:nginx 8s
handlers 0/1 handler:reload-nginx
```

- 先頭の語はステージです。`resolve`（ホストの OpenSSH クライアント設定を Sinter が問い合わせて
  いる間。localhost と `--no-ssh-config` では表示されません）、`connect`、`backup`、
  リソースの処理ではコマンド名そのもの（`plan`、`apply`、`audit`）、そして `handlers` です。
- `17/42` は、存在する項目のうち完了した項目の数です。割合ではなく件数で、残り時間の見積もりも
  ありません。総数が分からないステージ（`connect`）には件数が出ません。
- `package:nginx` は、処理中の項目のリソースタイプとレシピの `id` です。
- 時間（`8s`、`2m05s`、`1h02m`）は、数秒間何も変化しなかったときだけ表示されます。これは
  Sinter が最後に新しい項目またはステージへ進んでからの経過時間です。実行の**合計時間では
  なく**、項目が変わるたびに 0 から数え直されます。
- 失敗で終わったステージはそう表示されます（`apply 5/5 failed`、`indeterminate`）。件数だけで
  成功とみなすことはありません。
- 行はターミナルの幅に収まるよう切り詰められ、まず項目が短くされます。幅が分からない場合は
  60 桁と仮定します。ステージ名と件数だけでも収まらない場合は、`failed` や `indeterminate`
  の語を切る前に件数を落とすため、狭いターミナルでも結果が読めます。

この行が示すのは Sinter がどれだけ待っているかだけで、ターゲットが生きていると主張する
ことはありません。

### プレーン行（`SINTER_PROGRESS=plain`）

プレーン進捗はログ向けです。CI ジョブ、リダイレクトされた stderr、自動化、その他、進捗を
あとから確認できる形で残したい場所で使います。一時行と違い、プレーン行は消えずに残ります。
行を消す操作、カーソル制御、色は一切使わず、stdout ではなく stderr に ASCII だけで書かれます。
どの行も `progress: ` で始まります（エラーを示す `sinter:` では始まりません）。

```text
progress: run: apply started
progress: connect: start
progress: connect: done (1s)
progress: apply: start 0/42
progress: apply: 5/42 (7s)
progress: apply: 5/42 on package:nginx, 30s since last progress
progress: apply: 5/42 on package:nginx, 1m30s since last progress
progress: apply: 9/42 (1m52s)
progress: apply: done 42/42 (3m41s)
progress: run: apply completed (3m43s)
```

- `run:` 行は 1 つの実行の開始と終了を示します。インベントリやバンドルの実行では、実行ごとに
  1 組が出力されます（ターゲット解決に処理がある場合はそのための 1 組も）。順序は実行される
  順です。進捗行にはホスト名もアドレスも含まれません。インベントリやバンドルの実行で、
  実行を特定できるのは Sinter の従来の永続的な出力です。標準出力の
  `== web @ web02 (...) ==` という見出しは、その実行の進捗行より前に出力されます。実行が
  レポートを出さずにエラーで終わった場合（たとえば接続に失敗した場合）の標準エラー出力の
  `sinter: [web @ web02] <メッセージ>` という形式のエラー行は、進捗行のあとに出力されます。
  レポートを出して終わった実行は、失敗を含んでいてもレポートに示され、この行は出力されません。
  それ以外のエラー（実行が始まる前にコマンドが止まる場合を含む）と、インベントリなしで 1 つの
  レシピを実行した場合のすべてのエラーは、この見出しも接頭辞もなく、従来どおり
  `sinter: <メッセージ>` です。
- `start`、`done`、`failed`、`indeterminate` はステージの状態を示します。成功しなかった
  ステージは `failed` または `indeterminate` で終わり（例: `progress: apply: failed 6/42 (12s)`）、
  `run:` 行も同じことを示します（`run: apply failed`）。Sinter の通常のエラーメッセージと
  レポートは変わらず、理由が書かれるのはそこだけです。
- `5/42 (7s)` は件数のマイルストーンで、完了した項目の数と、ステージ開始からの時間です。
  最後の `run:` 行では、実行開始からの時間です。
- 行数は、ステージの構成と Sinter が待った時間で決まり、レシピのリソース数には依存しません。
  ステージごとに、開始行、終了行、そして最大 10 個の件数マイルストーン（項目のおよそ 10 分の 1
  ごとに 1 行）が出ます。
- 項目の id はレポートと同じ形で表示されますが、印字可能な ASCII 以外の文字は `?` になり、
  64 文字を超える id は切り詰められて `...` で終わります。

#### ハートビート行

ステージが静かなとき、Sinter はまだ待っていることをログに残すためにハートビート行を書きます。
どの行も書かれないまま 30 秒たつと、最初のハートビートが書かれます。ハートビートのたびに
待ち時間は倍になり（60 秒、120 秒、240 秒）、最大 300 秒で頭打ちになります。したがって
ステージが動作中であれば、ハートビートは少なくとも 5 分ごとに出ます。開始行、マイルストーン行、
終了行が書かれると待ち時間は 30 秒に戻ります。マイルストーンに達しない新しい項目では
戻りません。

`30s since last progress` は、ステージが最後に開始した、または新しい項目へ進んだときからの
時間です。最後の行からの時間でも、実行の合計時間でもないため、マイルストーンの間でステージが
進んでいる最中でも、ハートビートが短い時間（たとえば `5s`）を報告することがあります。一時行と
同様に、経過時間を述べるだけで、ターゲットが生きている、または止まっているとは主張しません。

非常に長い停滞が続くと、コマンドが終了するかタイムアウトするまで、5 分ごとに 1 行ずつ
ハートビート行が増えます。これは意図的な仕様です。ログが 5 分を超えて無音になることはなく、
その代わり出力は待ち時間に応じて増えます（リソース数には応じません）。これらの間隔が個々の
CI システムのアイドル出力制限にどれだけ適合するかは、確認されていません。

#### 中断またはクラッシュした実行

Sinter が中断された（Ctrl-C、`SIGTERM`）か、内部エラーで停止した場合、プレーン行はそこで
終わります。最後の `run: ... completed` や `run: ... failed` 行がないことがあります。Sinter は
知り得ない結果をでっち上げません。最後の行がないログは、実行が正常に終了しなかったことを
意味し、成功や失敗を意味するものではありません。権威があるのは、従来どおり終了ステータスです。
これらのコマンドに Sinter はシグナルハンドラを設定しません。ターミナルでは、中断された実行が
最後の一時行を画面に残すことがあります。

### パッケージの進捗（APT / DNF）

*v1.8.0 から利用できます。*

`apply` が `package` リソースを実行している間、進捗行はパッケージマネージャの動作も表示できます。
局面、パッケージ名、そしてマネージャが印字した場合は実測の件数またはパーセントです。
`plan` と `audit` はパッケージマネージャを実行しないため、この詳細は表示しません。詳細は同じ
stderr の行（またはプレーン行）の一部で、同じ規則に従います。ベストエフォートであり、stdout、
レポート、終了コードには決して影響しません。

Sinter は疑似端末（PTY）を割り当てないため、パッケージマネージャが stdout を端末以外に
出力するときの内容だけを認識します。次の表はその範囲をまとめたものです。

| バックエンド | 表示できるもの | 表示しないもの |
|---|---|---|
| APT（status レコードあり） | ダウンロード全体のパーセント（`download 42%`）、トランザクション全体の操作パーセント（`install 42%` / `remove 42%`）、パッケージ名、ペイロードファイル数 | パッケージ単位のパーセント、件数から算出したパーセント |
| APT（status レコードなし） | 通常の出力の局面語（`downloading`、`installing`、`configuring`、`triggering`） | パーセントと件数、remove の局面 |
| DNF 4 | ダウンロードメーターの完了行（`downloading`、`file n/m`、`B`/`B/s` の値）、トランザクションのアクション（`installing`、`removing`、`verifying`、`triggering`）、install/remove 行の `action n/m` | トランザクションのパーセント（非端末出力には存在しません）、`kB`/`MiB` をバイト数へ換算した値 |

DNF 5（`/usr/bin/dnf` が dnf5 の構成。Fedora など）は対応するパッケージバックエンドではなく、
パッケージの詳細表示は保証しません。実際の dnf5 ホストでは download バーを認識できず、
パッケージ名が dnf5 の印字どおり短縮されて表示されることがありました。

```text
apply 17/42 package:nginx download 42% file 2/3 12s
apply 20/42 package:nginx install 64% nginx-1.24.0 15s
apply 21/42 package:nginx installing nginx-1.24.0 action 1/3 8s
apply 18/42 package:nginx downloading file 2/3 9s 512 B 648 B/s
```

プレーン行では、同じ詳細が独立した `progress:` 行になります。

```text
progress: apply: 20/42 on package:nginx, install 64% (nginx-1.24.0, 15s)
```

- **`install N%` / `remove N%`** は APT のトランザクション全体の操作パーセントです。
  トランザクションに含まれる全パッケージに対する dpkg 作業の割合であり、隣に表示された
  パッケージ単体のパーセントではありません。unpack・configure・trigger の間ずっと表示される
  ため、この語は方向（install / remove）を表し、細かい段階を表すものではありません。
- **`action n/m`** は DNF 4 のトランザクションにおける「アクション」の位置であり、異なる
  パッケージの件数ではありません。upgrade は install アクションと cleanup アクションの
  2 つからなるため、1 パッケージの upgrade は 2 アクションです。DNF の `Verifying` は
  トランザクション項目をなぞるバナー（DNF はペイロードを検証しません）であり、
  `Running scriptlet` はパッケージ導入前の `%pre` のこともあるため、どちらも件数を
  持ちません。
- **`file n/m`** はパッケージのペイロードファイル数であり、パッケージ数ではありません。
- **バイト数と速度** は、マネージャが印字した値だけを使います。Sinter は 10 進単位
  （`B`、`kB`、`MB`、`GB`。999 超は小数 1 桁）で表示します。DNF のバイト数・速度は
  正確な `B` の値のときだけ表示し、`kB`/`MiB` の丸め表示は換算しません。APT は 10 進の
  SI 単位を印字するため、Sinter は印字されたサイズをバイト数に変換します。したがって
  APT のバイト値は、APT が印字したサイズ（例: `80.1 MB`）以上の精度を持ちません。
- パッケージ名は、マネージャが妥当な名前を印字したときだけ表示します。不明な名前や
  不自然な名前は省略し、決して創作しません。
- `sensitive` が指定された `package` リソース、または `env` の値がシークレットの
  リソースは、パッケージの詳細を一切表示しません。ステージ行は変わりません。
- DNF はキャッシュからインストールします。Sinter のプリフェッチ
  （`dnf install --downloadonly`）が DNF のダウンロードを行う場所なので、DNF の
  `downloading` 詳細はその段階のものです。DNF 4 はペイロードがキャッシュ済みでも
  `Downloading Packages:` の見出しを印字し（その場合は `[SKIPPED] … Already downloaded`
  と列挙します）、何もダウンロードしないときにも `downloading` が出ることがあります。
  これは段階の名前であり、転送が行われていることを示すものではありません。`file n/m` と
  バイト値は、ダウンロードされたファイルについて DNF が印字した完了行からだけ表示します。
- **削除ではパッケージの詳細を表示しません。** apt と DNF 4 のターゲットで `state: absent`
  のリソースは `dpkg --remove` / `rpm -e` でパッケージを削除し
  （[package](/ja/reference/resources/package/) を参照）、Sinter はこれらのコマンドを観測
  しません。削除の実行中はステージ行だけが表示され、パッケージマネージャ由来の局面、
  パッケージ名、件数、パーセントは表示されません。`remove N%` と `removing` は、install の
  トランザクション自体がパッケージを削除する場合（例: install が依存パッケージを upgrade
  するときに DNF 4 が旧版を cleanup する場合）にだけ現れます。結果、JSON ドキュメント、
  終了コードはどちらの場合も同じです。
- プレーン行では、詳細は局面が変わったとき、ダウンロードの 10% ごと、ダウンロード完了時に
  だけ独立した行になります。1 リソースあたり最大 24 行、1 ステージあたり最大 200 行なので、
  ログの量は抑えられます。

SSH 接続でも同じ規則です。Sinter はターゲットに PTY を割り当てないため、マネージャは
パイプの場合と同じ動作をし、観測するのは install の mutation と prefetch だけです。apt と
DNF 4 の削除を含むほかのリモートコマンドは詳細を出しません。接続が切れたりコマンドが
キャンセルされたりすると進捗は止まり、結果は通常どおり failed または indeterminate に
分類されます。パッケージの詳細が結果を変えることはありません。

パッケージの詳細は安定したテキスト契約ではありません。語や項目はマイナーリリースで
変わることがあります。stdout には出力されず、`--format json` にも現れません。

### JSON とシークレットでは進捗なし

- **`--format json`** は、`SINTER_PROGRESS` の値や stderr がターミナルかどうかにかかわらず、
  どのストリームにも進捗を出しません。stdout は JSON ドキュメントだけで、stderr にはこれまで
  と同じもの（`sinter:` のエラー行）だけが出ます。[JSON 出力の契約](#json-出力の契約)を
  参照してください。
- **暗号化シークレットを参照するレシピ**（`content: { secret: <path> }` または
  `password_hash: { secret: <path> }`）は、`SINTER_PROGRESS=plain` を指定しても進捗を
  出しません。そのような実行ではパスフレーズのプロンプトやシークレット関連のメッセージが
  現れることがあるため、それらと決して混ざらないよう進捗を止めています。バンドルでは、
  シークレットを参照するレシピの実行と、その呼び出しのターゲット解決が対象になります。

### 進捗に含まれるものと含まれないもの

進捗は、ステージ、件数、項目のリソースタイプとレシピの `id`、コマンド名、固定の局面語と
結果語、そして `package` リソースではパッケージ名とパッケージマネージャが印字した数値だけから
作られます。ホスト名、アドレス、ユーザー名、鍵のパス、コマンドラインとその出力、ファイルの
内容、diff、シークレットの参照、エラーメッセージは決して含まれません。進捗にホストやレシピの
ラベルを表示することは、現在の動作には含まれていません。

進捗テキストは、ほかの stderr テキストと同じく参考情報です。解析しないでください。文言や
出力される行の集合は、マイナーリリースで変わることがあります。自動化には `--format json` と
[終了コード](#終了コード)を使ってください。

### 制限

- 一時行では、直前の再描画からおよそ 0.1 秒以内に起きた失敗は、行が失敗語を表示する前に実行が
  終わることがあります。`sinter:` のエラー行、レポート、終了コードには影響しません。
- 各進捗スコープの終了時に、Sinter は進捗の書き込み処理を最大で約 0.5 秒待ちます。スコープとは、
  実行される各実行（インベントリやバンドルの実行では実行ごとに 1 つで、実行されなかった実行には
  ありません）、インベントリの実行または `--host` 付きのバンドルの実行でのターゲット解決、
  そしてインベントリなしで 1 つのレシピを実行する場合の、解決と実行をあわせた 1 つのスコープです
  （レポートはそのスコープが終わった後に出力されます）。進捗が表示されない
  場合は何も待ちません。ターミナルが出力を受け付けなくなっていた場合は、それ以上待たずに
  実行を続け、その出力と終了コードは変わりません。この待ち時間はスコープごとに別々に適用される
  ため、複数のスコープがある場合、ターミナルが止まったままだとスコープの数だけこの時間を待つ
  ことがあります。これは実行全体の上限ではなく、ターミナルへのほかの書き込みを制限するもの
  でもありません。この稀なケースや、Sinter が内部エラーで停止した場合には、すでに始まっていた
  進捗の書き込みがあとから現れ、その間に出力された文字列の途中に混ざることがあります。
  進捗の書き込みは、Sinter のほかの stderr 出力とは同期されていません。
- 経過時間は秒単位で、1 秒未満のステージは `0s` と表示されます。

## plan / apply の出力を読む

`plan` は `== Sinter PLAN == <host>` で、`apply` は `== Sinter APPLY == <host>` で始まります。
インベントリやバンドルを使うときは `== <recipe> @ <host> (<user>@<address>:<port>) ==` です。
続いて各リソースを 1 行ずつ、必要なときは理由も付けて表示します:

```text
== Sinter APPLY == web01

ok    nginx [package]
CHANGED  motd [template]
FAILED  site [file] cannot inspect the parent paths of /srv/www/index.html: …
blocked  reload_check [command]
```

### plan と apply が表示する量

*v1.24.0 から。*

| 段階 | 長い形 | 短い形 | 表示する内容 |
|---|---|---|---|
| 通常 | なし | なし | ホスト、リソースごとの 1 行、失敗や不確かな変更の理由の全文、`needs root`、ターゲットに残ったファイル、警告、使ったリスク許可、インストールで削除または置き換えられるパッケージ、ターゲットにないプログラム、実行したハンドラと実行しなかったハンドラ、部分実行で除いたもの、バックアップの件数、サマリー |
| 簡潔な詳細 | `--detail` | `-d` | 加えて、すべてのリソースの理由、差分（変更前と変更後）、ターゲットの facts、インストールのオプション、パッケージへの影響のすべて、バックアップの保存先、有効な設定、ターゲット解決の表 |
| 完全な詳細 | `--full-detail` | `-dd` | 加えて、`known/…`、すべての注記、変更のなかったバックアップ、`summary:` 行と `status:` 行。v1.23.0 が表示していたものすべて |

```text
CHANGED  motd [template]          # 通常

CHANGED  motd [template]          # -d
    + managed by sinter
    - (previous content)

CHANGED  motd [template] known/normal          # -dd
    + managed by sinter
    - (previous content)
```

- 段階で変わるのはテキストだけです。Sinter が観測、判断、実行する内容、終了コード、JSON 出力は同じで、
  機密の値はどの段階でも伏せます。
- 省いたものがあるときは、最後に `details: -d, -dd` と表示します。適用する前に、`sinter plan -d` で差分を
  確認してください。
- `--verbose` は `-dd` と同じです。複数を指定したときは詳しいほうになり、コマンドラインの `-d` は
  プロジェクトファイルの `verbose: true` より優先します。
- スクリプトでは `--format json` を使ってください。以前のバージョンのテキストを読むスクリプトには `-dd` が必要です。

リソースのステータスの意味:

| ステータス | 意味 |
|-----------|------|
| `ok` | リソースはすでに目的の状態に一致 — 変更は行われませんでした。 |
| `CHANGED` | リソースを変更しました（`apply`）。 |
| `WILL CHANGE` | `apply` で変更する予定です（`plan`。v1.22.0 までの plan は `CHANGED` と表示）。 |
| `POSSIBLE` | `plan`：変更する可能性があります。`apply` の前には分かりません（`plan` が実行しない `command` など）。`apply`：変更した可能性がありますが、確認できませんでした。 |
| `FAILED` | リソースが失敗 — 残りのリソースは blocked になります（fail-fast）。 |
| `INDET` | 変更の結果が不明（ディスパッチ後のタイムアウトなど）。自動リトライはされません。 |
| `skip` | リソースの `when` 条件が false と評価されました。 |
| `guard` | `creates`/`removes` ガードがすでに満た済み — コマンドは実行されませんでした。 |
| `blocked` | 前のリソースの失敗/indeterminate や依存関係未解決のため、実行されませんでした。 |
| `?` | 結果が不明（`apply`。v1.22.0 までは `plan` でも使い、いまは `POSSIBLE`）。 |

`-dd` で表示する `known/` の接頭辞は、リソースの現在状態が完全に観測された（`known`）か、
部分的に不明（`unknown`）かを示します。ハンドラは実行された場合に限り
末尾の `handlers:` に列挙され、キューに入ったが実行されなかったハンドラは
`pending handlers` に表示されます。`plan` では `apply` が実行する予定のもの、
途中で止まった `apply` では実行しなかったものです。v1.25.0 からは、**次の `apply` が実行するか
どうか**もこの行に表示します（[仕組み](/ja/concepts/execution-model/#途中で止まった-apply-のハンドラ)）。
実行されないものは、その操作（例：`systemctl reload nginx`）を手で行ってください。以前の run から残っている
ものは `handlers owed since an earlier change:` に並びます。

ファイルの内容と一緒にモード、所有者、グループも変わるときは、`plan` の行にも
`also changes: mode 0600 -> 0644` のように表示します。

### 最後のサマリー

*v1.23.0 から。* `plan`、`apply`、`audit` の最後に、ホスト別の集計、変更した（変更する予定、
変更の可能性、差異、失敗）リソースの一覧、全体の結果を表示します。

```text
== Sinter APPLY SUMMARY ==
HOST     OK  CHANGED  FAILED  RESULT
web01    15        3       0  SUCCESS
web02    18        0       0  SUCCESS

CHANGED RESOURCES (3)
web01
  file: /etc/nginx/nginx.conf
  package: nginx
  service: nginx

RESULT: SUCCESS
Hosts: 2 / OK: 33 / Changed: 3 / Failed: 0
```

- `plan` は `WILL CHANGE` と `RESULT: PLANNED (nothing was changed)`、`audit` は `DRIFT` または
  `NO DRIFT` と表示します。どちらも何も変更しません。
- `POSSIBLE`、`UNVERIFIED`、`SKIPPED`、`NOT RUN` は、該当があるときだけ専用の列に出ます。`OK` や
  `CHANGED` には数えません。
- 失敗したときは、変更済みのもの、失敗したもの、到達しなかったホスト（`NOT RUN`。数の代わりに `-`）を
  表示します。
- バックアップを宣言したレシピでは、先に件数を `Backup result:` に表示します。`BACKUP SUMMARY` の全体は、
  `-dd` のときと、バックアップが失敗したときに表示します（v1.23.0 までは常に）。
- sensitive なリソースは id だけを表示します。
- 色は言葉を補うだけなので、色が無くても情報は同じです。JSON 出力と MCP サーバーは、サマリーによって
  変わりません。

`daemon-reload` が計画された、実行された、または実行されなかった場合、出力には
`manager reloads (systemd daemon-reload):` セクションも含まれます。reload ごとに
1 エントリで、トリガー（`pending_input`、`observed_stale`、`package_discovery`）、
原因となったリソース、その reload が先行する消費側（service リソースまたは
ハンドラ）、結果が示されます。reload はマネージャの操作であり、restart では
ありません。`plan` では、まだ適用されていない systemd 入力に依存する
サービス（または現在 `NeedDaemonReload=yes` を報告しているサービス）は `POSSIBLE` と
なり、reason は「deferred/unknown until manager synchronization at apply…」で
始まります。これは「変更なし」でも失敗でもありません。

短い答え:

- **何か変更されましたか？** `CHANGED` の行を探してください。収束した実行では
  `ok`（と `skip`/`guard`）だけが表示されます。
- **plan は観測だけですか？** `plan` は同じステータスを出力しますが、変更は
  行いません。未適用の変更は plan 出力では `WILL CHANGE` として表示されますが、
  ターゲットには手が加えられません。
- **スキップやブロックはありましたか？** `skip` は自分の `when` によるもの、
  `blocked` は前の問題によって妨げられたものです。
- **結果は不明ですか？** `?`、`POSSIBLE`、`INDET` — 再適用の前にターゲットを
  調べてください。

`--format json` は同じ情報を構造化して出力します。`plan` では、通知された
ハンドラは常に pending として報告されます。plan がハンドラを実行することは
ありません。マネージャの reload はトップレベルの `manager_reloads` 配列に
出力されます。

## audit の出力を読む

`audit` は `== Sinter AUDIT ==` で始まります。各リソースは決定的な
依存関係／実行順（依存先のリソースが先に報告される）で 1 行の
ステータスを出力し、該当する場合は drift の詳細や理由を出力します:

```text
DRIFT  motd [file]
    content: observed=[redacted] desired=[redacted]
```

コンテンツ関連の drift 詳細は保守的に redacted されます：audit は
コンテンツが「異なる」ことだけを報告し、内容やハッシュは出力しません。

| ステータス | 意味 |
|-----------|------|
| `PASS` | 観測された状態が目的の状態を満たしています。 |
| `DRIFT` | 観測により、目的の状態を満たしていないことが確定しました。 |
| `NOT_AUDITABLE` | audit が決して行わない操作を伴わないと検証できないリソース — `command` リソースは常に `NOT_AUDITABLE` で、実行されません。 |
| `NOT_APPLICABLE` | リソースの `when` 条件が false と評価されました。 |
| `ERROR` | 必要な観測を完了できませんでした。drift としては報告されません。 |

実行の末尾には `summary:` 行（total、compliant、drifted、
not_auditable、not_applicable、errors）と `status:` 行
（`no_drift`、`drift`、`unhealthy`、`indeterminate`）が出力されます。

稼働状態の結果は、リソースの後に別の行で表示します（*v1.23.0 から*）。drift には数えず、`checks:` の行に
件数を出します。通常の表示では、正常だった check は件数だけを出し、正常でなかった check は、期待した内容と
観測した内容を表示します。

| ステータス | 意味 |
|-----------|------|
| `PASS` | 宣言した [check](/ja/reference/recipe-format/#checksv1230-から) が、期待どおりの状態を確認しました。 |
| `UNHEALTHY` | 期待と違う状態を確認しました。終了コードは drift と同じ 7 です。drift がなければ `status: unhealthy` になります。 |
| `NOT_CONFIRMED` | 確認できませんでした（権限がない、プログラムがない、応答が失敗したか不完全かもしれない）。終了コードは 0、`--audit-policy strict` では 8 です。`owed_handler` は常に 8 です（*v1.25.0 から*）。 |
| `ERROR` | 接続が切れたなどの理由で、観測そのものができませんでした。終了コードは 6 です。 |

`NOT_CONFIRMED <サービス> [loaded_config]` は、宣言なしで表示します。`file`、`template`、`file_merge`、
`ini_file` が `service` ハンドラに通知していて、サービスは稼働中で、ファイルのほうが、サービスの最後の起動
（`restart`）または最後の状態変化（`reload`）より新しい場合です。ほかの手段でファイルが変わったときや、
ファイルの変更とハンドラの間で apply が止まったときに、この状態になります。サービスを再起動または
再読み込みするか、別の方法で済んでいることを確認してください。audit が再起動や再読み込みをすることは
なく、この結果だけを理由に apply がそれを行うこともありません。
時刻は証明ではないので、次の限界があります。

- **反映済みでも表示する場合**：プロセスに直接知らせた（`kill -HUP`）、プログラムが自分でファイルの変化を
  見ている、ファイルを同じ内容で書き直した、時刻だけを変えた。
- **未反映でも表示しない場合**：変わったファイルが上の 4 種類でない、またはレシピにない（include 先など）、
  `notify` がない、ハンドラが command である、両方が同じ 1 秒の中で起きた、プログラムが再読み込みを拒否
  または無視した。

`NOT_CONFIRMED <ハンドラ> [owed_handler]`（*v1.25.0 から*）は、時刻による判定ではありません。apply が
リソースを変更したという[記録](/ja/concepts/execution-model/#途中で止まった-apply-のハンドラ)があり、その後に
ハンドラを実行した記録がない場合です。次の `apply` が実行します。名前が `handlers` のものは、このレシピに
ないハンドラか、記録を読めないことを示します。これがある audit は、終了コード 0 になりません。drift、
`UNHEALTHY`、エラーがなければ、`--audit-policy strict` なしでも 8 で、JUnit では失敗です（一般アカウントで、
ホストに machine id がなく記録が存在し得ないときだけは 0 のままです）。`--sudo` を付けない audit には、root の apply の記録は
見えません。

`loaded_config` が表示されたら、サービスの状態（`systemctl status`、ログ）を見て、設定を検査し、安全なときに再読み込みか
再起動をしてください。`nginx.site` と `apache.vhost` では、読み込まれている内容まで audit が確認します。

#### `selinux_type`

`NOT_CONFIRMED <パス> [selinux_type]`（*v1.25.0 から*）は、SELinux のあるホストで、リソースの `PASS` と並べて
表示します。管理するファイル、ディレクトリ、リンクの SELinux タイプが、ポリシーがそのパスに定めたものと違い、
レシピにその宣言がない場合です。次の 3 つは別の問いです。

- **宣言どおりか。** リソースの結果です。タイプについては何も言いません。`selinux_relabel: true` を付けた
  ときだけ比べ、違いは drift になり、この項目は出ません。
- **ポリシーのタイプか。** この項目です。意図したものかもしれないので drift ではなく、終了コードは 0 のままです
  （`--audit-policy strict` では 8）。意図したものなら `selinux_fcontext` で宣言してください。ポリシーがその
  タイプを定めるようになります。そうでなければ、そのパスに `restorecon` を実行してください。Sinter は
  どちらも自動では行いません。
- **サービスは応答するか。** `http` などの宣言した[チェック](/ja/reference/recipe-format/#checksv1230-から)だけが
  示します。サービスが拒否される原因は、タイプのほか、モード、ポート、サービス自身の設定のこともあります。

比べられなかったタイプは、省かずに `not known` と表示します。すべてのファイルに 1 つのラベルしかない
マウント（NFS、`context=` のマウント）は対象外です。

### 表示する量

| 段階 | 長い形 | 短い形 | 表示する内容 |
|---|---|---|---|
| 通常 | なし | なし | リソースを 1 行ずつ。drift と、正常でない check は、期待した内容と観測した内容も。最後に件数 |
| 簡潔な詳細 | `--detail` | `-d` | 正常な check も含むすべての結果を、観測した内容とともに 1 行ずつ |
| 完全な詳細 | `--full-detail` | `-dd` | すべての結果の、期待した内容、観測した内容、根拠 |

確認する対象、判定、終了コードは、どの段階でも同じです。表示のために観測を増やすこともありません。複数を
指定したときは、詳しいほうになります。`-dd` より多く書いても `-dd` と同じです。JSON と JUnit XML に段階はありません。
`audit` の `--verbose` は別の機能で、段階を変えません（*v1.23.0 から*）。

```text
PASS           package nginx           installed 1.28.0-1.el10.x86_64
PASS           service nginx           active, enabled
DRIFT          file    /etc/nginx.conf mode=0644 (expected 0600)
PASS           port    8443/tcp        listening (nginx)
UNHEALTHY      http    https://app.example.com:8443/health  HTTP 503 (expected HTTP 200)
```

```text
PASS           port    8443/tcp
               Check    : web_port
               Expected : listening, by nginx
               Observed : listening (nginx)
               Address  : 0.0.0.0:8443
               PID      : 1428
```

終了コード `0` は「drift も観測エラーも検出されなかった」ことを
意味します — すべてのリソースが検証されたことを意味するわけでは
**ありません**。`NOT_AUDITABLE` は出力と summary に表示され続けるため、
未検証のリソースが暗黙に PASS になることはありません。

`--format json` では、audit は `{"mode", "status", "summary",
"resources"}` を出力します。リソースごとの `status` は `compliant`、
`drift`、`not_auditable`、`not_applicable`、`error` のいずれかです。
安定した構造の全体は [JSON 出力の契約](#json-出力の契約) を参照してください。

マネージャの同期は、独立したドリフト次元 `manager_reload` です（観測値
"daemon-reload pending (NeedDaemonReload=yes)"、期待値 "manager
synchronized"）。active/enabled の状態が一致していても `service` リソースに
表示され、また単一のユニットを指す管理対象のユニットファイルや drop-in にも
表示されます。content/mode/owner や state/enabled のドリフトとは独立しており、
audit は reload を行わないため、保留中の reload が修復済みと扱われることは
ありません。`NeedDaemonReload=no` は限定的な観測です（systemd は内容の
ハッシュではなく mtime とパスを比較します）。読み込まれている定義がディスク上の
バイト列と等しいことの証明にはなりません。単一のユニットに対応付けられない
管理対象の入力（テンプレート、型全体またはプレフィックスの drop-in、
`system.conf`）には、「manager consistency not verified…」という注記が付きます。
`NeedDaemonReload` や `UnitPath` を観測できない場合、そのリソースは `ERROR`
（集約結果は `indeterminate`）となり、`no_drift` になることはありません。
`link` リソースには audit でマネージャの観点はありません。

sensitive リソースは生の値を一切出力しません：drift の詳細は
`redacted` と表示され、シークレットは text、JSON、reason、stderr の
いずれにも現れません。

## 終了コード

| コード | 意味 |
|--------|------|
| 0 | 実行が完了（plan の差分があっても 0 で終了。audit は drift もエラーもなし） |
| 2 | バリデーション/スキーマエラー |
| 3 | ターゲット接続/capability/セキュリティエラー |
| 4 | plan を安全に完了できなかった（v1.18.0 からは、あるリソースの `when` が失敗した plan も含む。そのリソースは `failed` になり、ほかは plan を続ける） |
| 5 | apply が失敗。v1.25.0 からは、レシピのハンドラが[未実行のまま残った](/ja/concepts/execution-model/#途中で止まった-apply-のハンドラ) apply も含む |
| 6 | indeterminate — apply が indeterminate、または audit で 1 件以上の `ERROR` が記録された（エラーは drift より優先） |
| 7 | audit が drift、または `UNHEALTHY` の check を検出（観測エラーなし） |
| 8 | strict auditで監査不能があり、drift・観測エラーはない。v1.25.0 からは、ポリシーに関係なく、未実行のまま残ったハンドラがある（`owed_handler`） |

### CI で audit の結果を使う（JUnit XML）

`sinter audit --format junit` は、結果を JUnit XML で出力します。Jenkins や GitLab CI などが、テスト結果として
読み込める形式です（*v1.23.0 から*）。使えるのは `audit` だけで、プロジェクトファイルで既定にすることはできません。

```sh
sinter audit site.yaml --inventory hosts.yaml --format junit > audit-results.xml
```

テストスイート 1 つが、1 台のホストでの 1 つのレシピです。テストケース 1 つが、1 つのリソースまたは check です。

| 結果 | JUnit | `--audit-policy strict` のとき |
|---|---|---|
| `PASS` | 成功 | 成功 |
| `DRIFT`、`UNHEALTHY` | `failure` | `failure` |
| `ERROR`、audit できなかったホスト | `error` | `error` |
| `NOT_AUDITABLE`、`NOT_CONFIRMED` | `skipped` | `failure` |
| `NOT_APPLICABLE` | `skipped` | `skipped` |

- 観測、判定、[終了コード](#終了コード)は、ほかの形式と同じです。`--format json` に出ない情報は、XML にも
  出ません。sensitive リソースの値は `[redacted]` のままです。`--detail` と `--full-detail` を付けても、内容は
  変わりません。
- 標準出力に出るのは XML 文書だけです。メッセージは標準エラーに出ます。レシピの誤りや、接続できないホストで
  audit が終わったときも、`error` を含む文書を出力します。コマンドラインのオプションの誤りでは出力しません。
  そのときファイルは空で、Jenkins は `[empty]` という名前の失敗したテスト 1 件として数えます。
- テストケースのクラス名は `<ホスト>.<レシピ>`、名前は `<型> <id>` または `check <型> <名前>` です。CI 側で、
  同じレシピと同じホストなら、同じ項目の結果を続けて追えます。レシピ名の中のドットは `_` になります。`loaded_config`、`owed_handler`、`selinux_type` の項目は、知らせる
  ことがあるときだけ現れます。
- 処理時間は出力しません。Sinter は項目ごとの時間を測っていないためです。
- `--skip-recipe` と `--skip-resource` で除いたものは、結果に入りません。スイートのプロパティ
  `sinter.excluded` に、除いたことを記録します。

Jenkins Pipeline の例です。`post { always { … } }` に書くと、Sinter が 0 以外で終わったときも結果を集めます。
`site.yaml` は `targets` でホストを指定します。指定がなければ、`@web` のような[セレクタ](#コマンドラインでホストを選ぶ)を付けます。

```groovy
pipeline {
  agent any
  stages {
    stage('Audit') {
      steps {
        sh 'sinter audit site.yaml --inventory hosts.yaml --audit-policy strict --format junit > audit-results.xml'
      }
      post {
        always { junit 'audit-results.xml' }
      }
    }
  }
}
```

この例では、ビルドの結果を決めるものが 2 つあります。Sinter の終了コードが 0 以外なら、`sh` が失敗し、ビルドも
失敗します。`junit` は、失敗したテストがあるとビルドを unstable にしますが、終了コードは見ません。drift では
unstable にとどめ、それ以外の異常だけ失敗にするときは、終了コードを自分で受け取ります。次の部分を、
`post` を使わずに、`sh` の行の代わりに `steps { … }` の中へ書きます。

```groovy
script {
  int code = sh(returnStatus: true,
    script: 'sinter audit site.yaml --inventory hosts.yaml --format junit > audit-results.xml')
  junit 'audit-results.xml'
  if (!(code in [0, 7, 8])) { error "sinter audit: exit ${code}" }
}
```

GitLab CI の例です。

```yaml
audit:
  script:
    - sinter audit site.yaml --inventory hosts.yaml --format junit > audit-results.xml
  artifacts:
    when: always
    reports:
      junit: audit-results.xml
```

## JSON 出力の契約

`--format json` は `validate`、`plan`、`apply`、`audit` で使えます。
v1.0.0 以降、この節に記載した内容は 1.x 系全体を通じて安定したインターフェースです。
`sinter mcp` は対象外で、[Core MCP](/ja/reference/mcp/) リファレンスに従います。

### 出力形式とエラー

- 出力は stdout 上の 1 つの JSON オブジェクトと、それに続く改行です。JSON
  モードでは、stdout にそれ以外は書き込みません。
- ドキュメントは、コマンドがレポートを生成した場合にだけ出力します。
  - `validate`: 成功時（終了コード 0）
  - `plan` / `apply`: 実行が完了した場合（終了コード 0、4、5、6）
  - `audit`: audit が完了した場合（終了コード 0、6、7）
- レポートを生成する前に失敗した場合、stdout は空になり、stderr に
  `sinter: …` の 1 行を書き込みます。例は、スキーマエラー（終了コード 2）や、
  接続・capability・セキュリティのエラー（終了コード 3）です。機械可読な
  エラー分類は [終了コード](#終了コード) で、stderr の文言は契約に含みません。

### validate

| フィールド | 型 | 値 |
|------------|----|----|
| `command` | string | `"validate"` |
| `status` | string | `"ok"` |
| `resources` | integer | recipe 内のリソース数 |
| `handlers` | integer | handler 数 |
| `vars` | integer | var 数 |
| `warnings` | array of strings | 空でないときだけ出力します（v1.5.1 から）。`template.vars` の中の `{{ … }}` のような、エラーではない指摘です。`static_checks_deferred:` で始まる警告（v1.20.0 から）は、レシピが大きく、接続前にすべての値を検査しきれなかったことを示します。残りは `plan` と `apply` が各ホストで検査します。bundle の文書では、各レシピの項目がそれぞれ `warnings` を持ちます。`--vars-file` ありでは、検査したすべての実行を対象に、同じものは 1 回だけ、レシピごとに最大 50 件です。 |
| `warnings_omitted` | integer | `--vars-file` ありで、あるレシピの警告が 50 件を超えたときだけ出力します。値は `warnings` に載せきれなかった件数です（v1.7.0 以降）。bundle の文書ではレシピの項目ごとです。 |
| `variables` | object | `--vars-file` ありのときだけ出力します（v1.7.0 以降）。`file`（string。指定されたとおりのパス）と `executions`（integer。検査した (recipe, host) の実行の数。`--limit` があれば残った分）、`--limit` があれば `targeted_executions`（`--limit` 前の数）。 |
| `limit` | 文字列の配列 | `--limit` ありのときだけ出力します（v1.7.0 以降）: 指定された項目。 |
| `selected_executions`、`targeted_executions` | integer | `--limit` ありで `--vars-file` なしのときだけ出力します（v1.7.0 以降）: `--limit` が残した (recipe, host) の実行の数と、レシピの `targets` が選んだ数。 |
| `excluded_by` | string | バンドルの文書で、`--limit` によって実行するホストがなくなったレシピの項目に付きます（v1.7.0 以降）: `"limit"`。そのレシピの `resources`・`handlers`・`vars` は `null` で、合計には数えません。 |

### plan と apply

| フィールド | 型 | 値 |
|------------|----|----|
| `mode` | string | `"plan"` または `"apply"` |
| `status` | string | `success`（終了コード 0）、`plan_error`（4）、`apply_failed`（5）、`indeterminate`（6） |
| `facts` | object | `hostname`、`os_name`、`os_family`、`os_version`、`arch` — ターゲット上で検出した値（string） |
| `resources` | array | リソースごとに 1 つのリソースオブジェクト（実行順） |
| `handlers` | array | 実行された handler のオブジェクト（`plan` では常に空） |
| `handlers_pending` | array of strings | 通知されたが実行されなかった handler の ID。`plan` では通知されたすべての handler がここに入る |
| `manager_reloads` | array | マネージャ reload オブジェクト（下記）。常に存在し、空配列 `[]` の場合もある。追加的なフィールド |
| `handlers_owed` | object | v1.25.0 から。伝えることがあるときだけ：`state`（`known`、対象の記録を読めない `unknown`、ホストのロックなしで実行した `not_recorded`）、`reason`（string または null）、`entries`。各要素は `resource` と `handler`（このレシピになければ null。複数のリソースをまとめた記録では、`resource` は null）、`run`、`result`（`due`、`made_up_for`、`not_needed`、`kept`）、`reason`。MCP の `plan` は記録を見ないので、このフィールドはない |
| `install_weak_deps` | object | v1.22.0 から。`--install-weak-deps` を指定したときだけ（追加のフィールド）。`command_line`（boolean）と、このホストのリソース ID の一覧 `applied_to`（適用した）、`nothing_to_install`（インストールするものがない）、`not_applied`（`id` と `reason`: `apt_target` または `plugin_type` のオブジェクト） |

リソースオブジェクト（`plan` と `apply`）:

| フィールド | 型 | 値 |
|------------|----|----|
| `id` | string | recipe 内のリソース ID |
| `type` | string | リソース種別（例: `file`、`package`） |
| `loop_index` | integer または null | ループ展開されたリソースの反復インデックス。それ以外は `null` |
| `origin` | string | リソースの宣言元。フィールドは安定だが、文字列の内容は参考情報 |
| `execution` | string | `not_run`、`succeeded`、`failed`、`indeterminate` |
| `change` | string | `none`、`changed`、`possible` |
| `verification` | string | `not_applicable`、`not_performed`、`verified`、`failed`、`unknown` |
| `disposition` | string | `normal`、`skipped_by_condition`、`guard_satisfied`、`blocked_by_dependency`、`blocked_by_fail_fast` |
| `unknown` | boolean | 現在の状態を完全には観測できなかった場合に `true`（text 出力の `?`） |
| `sensitive` | boolean | sensitive リソースなら `true` |
| `reason` | string または null | 人が読むための説明。sensitive リソースでは `"<redacted>"` |
| `diff` | object または null | `null`、または `type` が `"redacted"`、`"summary"`（`current`、`desired` を含む）、`"text"`（`removed`、`added` を含む）のオブジェクト |
| `notes` | array of strings | 人が読むための注記。sensitive リソースでは各要素が `"<redacted>"` |
| `groups_absent_observation` | array | v1.19.0 から。`groups_absent` の削除が検証済みで終わらなかった `user` にだけ付く（追加のフィールド）。グループごとのオブジェクトで、`group`（string。sensitive リソースでは `"<redacted>"`）、`command`（`gpasswd -d` の結果: `succeeded`、`failed`、`indeterminate`、`not_run`）、`observed`（その後に読み取り専用で再観測した所属: `not_member`、`member`、`unknown`）。`unknown` を削除とは扱わない |
| `install_weak_deps`、`install_recommends` | object | v1.22.0 から。レシピの値がある `package` リソース、`install_weak_deps` については `--install-weak-deps` を指定したときにも付く（追加のフィールド）。`effective`（boolean、適用しないときは `null`）、`source`（`recipe` または `command_line`）、`recipe`（レシピに値があるときのその値）、`status`（`applies`、`nothing_to_install`、`not_applied_apt_target`、`not_applied_plugin_type`） |
| `condition` | object | v1.18.0 から。`when` を評価したリソースにだけ付く（追加のフィールド）。`result`（`true`、`false`、`unknown`、`error`）、`reason`（string または null。`apply_time_value` や `fact_unavailable` などの Unknown の理由コードか、エラーの分類。値は含まない）、`inputs`（条件が読む名前。リソースか読む値が sensitive なら `"<redacted>"`）。audit の JSON には付かない |

リソースは `id` と `loop_index` の組で識別します。

handler オブジェクトのフィールド:
- `id`（string）
- `service`（string。`service` ハンドラのユニット。ユニットを持たない他の種別では `""`）
- `action`（string。`restart`/`reload`。`ca_trust` では `refresh`、`command` と `plugin` では `run`）
- `type`（string。追加フィールド。`"service"`、`"ca_trust"`、`"command"`、v1.15.0 からは `"plugin"`）
- `state`（string: `NotRun`、`Succeeded`、`Failed`、`Indeterminate`。大文字・小文字も表記どおり）
- `reason`（string または null）
- `provenance`（string。実行された `plugin` ハンドラのみ。プラグイン、カタログ、操作とその SHA-256。他の種別にはこのキーはありません）

マネージャ reload オブジェクト（`plan` と `apply`）:

| フィールド | 型 | 値 |
|------------|----|----|
| `phase` | string | `resource`、`handler`、`final`、`planned`（`plan` は `planned` を報告） |
| `trigger` | string | `pending_input`、`observed_stale`、`package_discovery` |
| `causes` | array of strings | reload が必要になった原因のリソース ID |
| `consumer` | string または null | その reload が先行する service リソースまたは handler の ID。最後の reload では `null` |
| `execution` | string | `not_run`、`succeeded`、`failed`、`indeterminate` |
| `change` | string | `none`、`changed`、`possible` |
| `verification` | string | `not_applicable`、`not_performed`、`verified`、`failed`、`unknown` |
| `unknown` | boolean | 結果が不明な場合に `true`（`plan` では常に `true`） |
| `sensitive` | boolean | 原因または消費側が sensitive なら `true` |
| `reason` | string または null | 人が読むための説明。sensitive の場合は `"<redacted>"`。sensitive リソースについては、ユニット名、パス、stderr は出力されない |

`plan` のエントリは `phase` が `planned`、`execution` が `not_run`、
`unknown` が `true` です。上記の既存の値の集合は拡張されません。
`daemon-reload` が失敗した場合、実行全体は `apply_failed`、タイムアウトまたは
応答喪失の場合は `indeterminate` となり、終了コードは既存のものと同じです。

### audit

| フィールド | 型 | 値 |
|------------|----|----|
| `mode` | string | `"audit"` |
| `status` | string | `no_drift`（既定は0、strictでは8もあり得る。`owed_handler` の check があるときは、ポリシーに関係なく8、*v1.25.0 から*）、`drift`（7）、`unhealthy`（7、*v1.23.0 から*、`checks` があるときだけ）、`indeterminate`（6） |
| `summary` | object | 整数の `total`、`compliant`、`drifted`、`not_auditable`、`not_applicable`、`errors` |
| `resources` | array | リソースごとに 1 つのオブジェクト（依存関係/実行順） |
| `checks` | array | *v1.23.0 から*、1 件以上あるときだけ：`name`、`type`、`declared`（boolean。`loaded_config`、`owed_handler`、`selinux_type` では `false`）、`status`（`pass`、`unhealthy`、`not_confirmed`、`error`）、`subject`、`expected`、`observed`、`reason`（string または null） |
| `check_summary` | object | `checks` と一緒に出力：整数の `total`、`pass`、`unhealthy`、`not_confirmed`、`errors` |

リソースオブジェクト（`audit`）のフィールド:
- `id`（string）
- `type`（string）
- `loop_index`（integer または null）
- `origin`（string。内容は参考情報）
- `status`（string: `compliant`、`drift`、`not_auditable`、`not_applicable`、`error`）
- `sensitive`（boolean）
- `reason`（string または null）
- `details`（オブジェクトの配列。各オブジェクトは string の `dimension`、`observed`、`desired` を持つ。`dimension` は `manager_reload` になることがある。`observed` と `desired` は人が読むための値で、sensitive リソースでは `"[redacted]"`）

### backup（plan と apply）

*Sinter v1.1.0 以降で利用できます。*

レシピが `backup` を宣言しているときだけ出力されます。

| フィールド | 型 | 値 |
|-----------|----|----|
| `backup.run_id` | 文字列または null | 実行 ID（`apply`）。`plan` では `null`。 |
| `backup.directory` | 文字列または null | ターゲット上の実行ディレクトリ（`apply`）。`plan` では `null`。 |
| `backup.entries` | 配列 | 宣言順に 1 パス 1 オブジェクト: `path`（文字列）、`status`（`planned`、`backed_up`、`absent`。`timestamp: true` 以外では `updated` と `unchanged` も）、`kind`（`file`、`directory`、`symlink`、または null）、`destination`（文字列または null）。v1.23.0 から、値があるときだけ `previous`（それまで最新だったコピーの、日時付きの名前）と `note`。v1.24.0 から、暗号化したコピーには `encrypted: true`。 |

### インベントリとバンドル

*Sinter v1.1.0 以降で利用できます。*

`--inventory` 使用時、またはバンドルでは、`plan`・`apply`・`audit` は
すべての実行を試みた後に実行全体で 1 つのドキュメントを出力します。

| フィールド | 型 | 値 |
|-----------|----|----|
| `mode` | 文字列 | `"plan"`、`"apply"`、`"audit"` |
| `exit_code` | 整数 | 実行全体の終了コード。 |
| `bundle` | オブジェクトまたは null | バンドルの `name`、`path` と `recipes`（実行順のレシピごとに `recipe`（ラベル）、`path`（バンドルのディレクトリの下ならそこからの相対パス、そうでなければ完全なパス）、`bundle`（取り出し元の入れ子のバンドルのラベル、または `null`））。 |
| `inventory` | 文字列または null | インベントリのパス。 |
| `resolution` | 配列または null | インベントリ使用時、レシピごとに `recipe`、`path`、`bundle`（`bundle.recipes` と同じ）、`hosts`（インベントリの全ホスト: `name`、`selected`（真偽値）、`reasons`（例 `"group:web"`）。`--limit` が除外したホストにだけ `excluded_by`（`"limit"`）が付き、その `selected` は false、`reasons` は残ります。`--limit` によってホストがなくなりスキップしたレシピの項目自体にも `excluded_by: "limit"` が付きます）。 |
| `limit` | 配列 | `--limit` があるときだけ: 指定された項目（重複を除く）。 |
| `executions` | 配列 | （レシピ, ホスト）ごとに 1 オブジェクト、実行順。 |

実行オブジェクト: `recipe`（文字列）、`target`（`name` と `host`、`port`、
`user`。localhost では null）、`exit_code`（整数。未実行なら null）、
`status`（ドキュメントの `status`、または `error`、`not_run`）、`backup`
（下記）、そして `result`（単一ターゲット時に出力されるドキュメント）、
`error`（`kind`: `schema`、`connect`、`plan`、`apply`、`indeterminate`、
`message`）、`reason`（未実行の理由）のいずれか。

実行の `backup`: レシピが backup を宣言していない場合と `audit` では `null`。
それ以外は `status` — `planned`（plan）、`completed`（apply で全パスを
コピー）、`failed`（バックアップ段階で失敗。リソースは未実行）、
`not_started`（バックアップ前に失敗。例: 接続）、`not_run`（実行されず）—
と、`run_id`、`directory`（文字列または null）、`entries`（`path`、
`status`: `planned`・`backed_up`・`absent`・`failed`・`not_run`、`kind`、
`destination`）を持つオブジェクトです。その実行だけから作られるため
レシピ・ホスト・バックアップが混ざることはなく、ファイル内容は含みません。
完了した実行では `result.backup` と同じ内容を繰り返します。実行前に見つかった問題（インベントリ、
targets、解決、重複ホスト）ではドキュメントを出力せず、
[出力形式とエラー](#出力形式とエラー)のとおり終了します。

バンドルに対する `validate` は、ドキュメントに `bundle`（文字列）と
`recipes`（レシピごとの `recipe`、`path`、`bundle`、`resources`、`handlers`、`vars`、
`targets`）を追加し、`resources`・`handlers`・`vars` は合計値になります。入れ子のバンドルでは
`nested_bundles`（`bundle`（ラベル）と `path`）も加わります。

[選択引数](#コマンドラインでホストを選ぶ)（v1.10.0 から）は常にこの
集約文書を出力します。`limit` の代わりに `selector`（項目）を出力し、`inventory_source`
（`detected` か `explicit`）、各 `resolution` の `targets_declared`、`excluded_by: "selector"`
が加わります。`validate` の文書には `selector`、`inventory`、`inventory_source`、
`selected_executions`、`targeted_executions` が加わります。

### プロジェクトファイルと部分実行

*v1.10.0 から利用できます。* 有効なときだけ現れるので、他のドキュメントは変わりません。

- `resolved`：`config`（`path`、`source`：`explicit` か `detected`）、`recipe`（`path`、`via`：`given` か
  `recipe_paths`）、`inventory`（`path`、`source`：`explicit` か `project`）、`default_target`、`vars_files`、
  `backup_directory`。v1.12.0 からは、プロジェクトファイルに `recipe_vars` があるときだけ `recipe_vars`（実行する
  レシピごとに `recipe` とその `files`。記載のないレシピは空）。
- `skips`：`partial: true`、`requested`（`recipes`、`resources`）、`included`、`excluded`（`recipe`、`resource`（レシピ全体は
  null）、`reason`：`SKIPPED_BY_USER`）、`blocked`。
- `vars_warnings`：どのレシピも宣言していない変数。`inventory_source` は `project` にもなります。
- `validate`：ファイルが複数のとき、`variables.file` の代わりに `variables.files` が入ります。

### 互換性のルール

- **1.x で安定なもの:**
  - 上に記載したすべてのフィールドの名前・型・null 可否
  - 記載した値とその意味
  - status と終了コードの対応
  - 出力形式とエラーのルール
  - リソースの識別方法と並び順
- **追加的な変更**は 1.x のマイナーリリースで行うことがあります。
  - 任意のオブジェクトへの新しいフィールドの追加（例: `manager_reloads`）や、
    audit の `dimension` の新しい値（例: `manager_reload`）
  - 新しいコマンドの JSON 出力

  利用側は、知らないフィールドを無視してください。
- **破壊的変更**は、新しいメジャーバージョンでのみ行います。
  - 記載したフィールドの削除や名前変更
  - 記載したフィールドの型や null 可否の変更
  - 記載した値の削除や意味の変更
  - 記載した値の集合への値の追加（`status`、`execution`、`change`、
    `verification`、`disposition`、audit の `status`、handler の `state`、
    `diff.type` の各集合は閉じているため、利用側は網羅的に判定できます）
  - status に対応する終了コードの変更
- **保証しないもの:**
  - オブジェクトのキーの順序、空白、インデント
  - 記載していないフィールド
  - 人が読むためのテキストの文言（`reason`、`notes`、diff の本文、audit
    `details` の値、`origin`、`facts` の値の書式）
  - stderr のメッセージ、text 出力
- **マスキングは契約の一部です。** sensitive な値は JSON 出力に決して現れず、
  上記の目印に置き換えられます。

## SSH アイデンティティのルール

- 選択された `known_hosts` ファイルが権威です。未知または変更された
  ホスト鍵は失敗します。自動登録や安全でないフォールバックは
  ありません。
- ポート 22 はポートなしの `host` エントリを使います。それ以外の
  ポートには `[host]:port` が必要です。
- ハッシュ化された（`|1|…`）`known_hosts` エントリに対応し、同じ厳密な
  アイデンティティで照合します。
- `@revoked` 行に載っている鍵は拒否します。
- ホストについて known_hosts に記録済みの鍵種別のホスト鍵アルゴリズムを
  優先して交渉するため、Ed25519 鍵だけ（または RSA 鍵だけ）で登録された
  ホストも受け入れます。
- OpenSSH の `HostKeyAlias` がある場合は、ホスト名の代わりにその別名を
  アイデンティティに使います。

### CI向けstrict audit policy

`--audit-policy strict` を指定しない場合、auditの既存動作は変わりません。strictでは、DRIFTや観測ERRORがなくても `not_auditable` が1件以上あれば終了コード8になります。`NOT_CONFIRMED` の check も、ここでは監査不能に数えます（*v1.23.0 から*）。ERRORの6、DRIFTの7が優先され、`not_applicable` だけでは失敗しません。監査不能の結果はそのまま残り、command resourceやhandlerを実行したりcompliantに変換したりしません。対象を限定したwaiverは未対応です。

接続先を設定済みのCIでの例:

```sh
sinter audit recipe.yaml --audit-policy strict --format json > audit.json
```

strict時のaudit JSONには `audit_policy`（`mode`、`not_auditable_total`、`effective_exit_code`）が追加され、元のresource statusとsummaryは変わりません。bundle・inventoryでは実行ごとの結果に付き、外側の `exit_code` は全体の集計です。既定JSONとMCP auditは変更しません。`no_drift` でも終了コード8なら、完全に監査された合格ではありません。
