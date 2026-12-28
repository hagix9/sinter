# plan の読み方

## plan とは

- 接続し（またはローカルマシンを使い）、各リソースを観測して、apply が何をするかの
  **権威のないプレビュー**を表示します。
- ファイルの書き込み、所有者や権限の変更、パッケージのインストールや削除、
  サービスの変更、`systemctl daemon-reload`、`command` リソースの実行、ハンドラの
  実行は一切行いません。
- plan は承認ではなく、再生されることもありません。apply は判断のたびに改めて
  観測するため、ホストが変わっていれば結果は異なり得ます。

plan を得る方法:

| 方法 | ターゲット | 補足 |
|---|---|---|
| `sinter plan RECIPE [target options]`（人間、CLI） | ローカルマシン、`--host`、インベントリ | レシピの全機能。 |
| `sinter_plan_host`（MCP） | `sinter_list_targets` の名前 | 実際の読み取り専用観測。インラインレシピのみ。内容の差分は伏せられる。 |
| `sinter_plan`（MCP） | スナップショット `ubuntu2404`、`ubuntu2604`、`rocky9`、`rocky10` | 用意された facts に対する**シミュレーション**。SSH も実ホストも使わない。必ずその旨を伝える。 |

実際に実行された plan だけを示します。予想した plan を出力であるかのように書いては
いけません。

## テキスト出力

v1.24.0 から、通常の出力は短く、ホスト、リソースごとの 1 行、失敗、警告、件数だけです。plan を
確認するときは `sinter plan -dd` を使います。差分、facts、パスには少なくとも `-d` が必要です。
以下は `-dd` の出力の説明です。それより前のバージョンの plan には `-d` と `-dd` がなく、オプションなしで
この内容を表示します。

`== Sinter PLAN ==` と `target facts:` 行（ホスト名、OS、ファミリ、バージョン、
アーキテクチャ）で始まります。各リソースは `WILL CHANGE  motd [file] known/normal`（v1.23.0 から。以前は `CHANGED`）
のような 1 行と、差分または理由を表示します。

| ステータス | plan での意味 |
|---|---|
| `ok` | 既にあるべき状態。 |
| `WILL CHANGE` | 変更される予定（v1.23.0 から。以前は `CHANGED`）。エラーではない。 |
| `POSSIBLE` | 変更の可能性がある。apply の前には分からない（v1.23.0 から。以前は多くが `?`）。 |
| `FAILED` | plan できない。後続のリソースは blocked。 |
| `INDET` | 結果不明（主に apply のステータス）。 |
| `skip` | `when` が偽。 |
| `guard` | `creates` / `removes` ガードが既に満たされている。 |
| `blocked` | 先行する失敗や満たされない依存関係のため評価されない。 |
| `?` | 不明: 例えばすべての `command` リソース（plan は実行しない）、register を読む `when`、manager reload 待ちのサービス。 |

- ディスポジションの前の `known/` / `unknown/` は、現在の状態を完全に観測できたか
  を示します。
- `pending handlers` には通知されたハンドラがすべて並びます。plan はハンドラを
  実行しません。v1.25.0 からは、変更するリソースがなくても、以前の apply から残っている
  ハンドラが並びます。
- `manager reloads (systemd daemon-reload):` は apply が行う reload の一覧です。
  未適用のユニット変更に依存するサービスは `POSSIBLE`（v1.23.0 から。以前は `?`、"deferred/unknown until manager
  synchronization at apply"）と表示されます。「変更なし」でも失敗でもありません。
- `needs root:` の注記（v1.5.2 から既定で表示）は、root ログインも `--sudo` も
  使っていない場合に root でしかできない変更を示します。実行する人が権限を加え
  ない限り、apply はそれらで失敗します。
- `BACKUP <path> [planned]` 行は宣言されたバックアップの一覧です。何もコピー
  されません。
- バンドルでは（v1.16.0+）、"decided at apply" が、同じホストで不足している親・
  アカウント・ユニットを作る予定の前のレシピを示します。
- インベントリを使うと最初に `== target resolution ==` が表示されます。どの
  ホストが選ばれたかを読んでください。

## JSON（`--format json`）

stdout に 1 つのオブジェクト: `mode: "plan"`、`status`（`success` 終了コード 0、
`plan_error` 終了コード 4）、`facts`、`resources`、`handlers`（plan では常に空）、
`handlers_pending`、`manager_reloads`、宣言があれば `backup`。

リソースオブジェクトのフィールド:

| フィールド | 値 |
|---|---|
| `id`、`loop_index` | 2 つでリソースを識別する。 |
| `execution` | `not_run`、`succeeded`、`failed`、`indeterminate` |
| `change` | `none`、`changed`、`possible` |
| `verification` | `not_applicable`、`not_performed`、`verified`、`failed`、`unknown` |
| `disposition` | `normal`、`skipped_by_condition`、`guard_satisfied`、`blocked_by_dependency`、`blocked_by_fail_fast` |
| `unknown` | 状態を完全に観測できなかったとき `true`（`?`） |
| `sensitive`、`reason`、`diff`、`notes`、`origin`、`type` | sensitive なリソースでは `reason` / `notes` は `"<redacted>"` |
| `condition`（v1.18.0+） | `when` を評価したときだけ: `result`（`true`、`false`、`unknown`、`error`）、`reason`（Unknown の理由コードかエラーの分類。値は含まない）、`inputs`（読んだ名前、または `"<redacted>"`） |

値の集合は閉じています。未知の追加フィールドは無視します。

## unknown、possible、indeterminate

- **plan 側の unknown**（`POSSIBLE`、`unknown: true`）: そのリソースのプレビューが不完全
  です。何も変更されていません。plan を示すときはそのようなリソースをすべて挙げて
  ください。効果は apply 後にしか分かりません。
- **possible な変更**（`change: possible`）: 変更が起きた・起き得るが確認できません。
- **indeterminate**（`INDET`、終了コード 6）: apply 側の状態です。
  `sinter-troubleshooting` を参照。

## 接続リスクの注記（v1.15.0+）

SSH 接続を切る可能性のあるリソース（firewalld 0.3.0、`nm_connection`）は、R
（常に承認が必要）、C（管理経路上なら承認が必要）、N に分類されます。接続後、C / R
の各リソースは `clear`、`affects`、`unknown` と判定されます。`unknown` は常に拒否
され、ローカルターゲットでは C / R のリソースはすべて拒否されます。
`plan --approval-request DIR` は承認フロー用のリクエストをホストごとに 1 つ書き
出します（`sinter-safe-apply` 参照）。

## plan の終了コード

| コード | 意味 |
|---|---|
| 0 | plan 完了。差分（`WILL CHANGE`）があっても 0。 |
| 2 | 接続前の検証・使用法のエラー。 |
| 3 | 接続・能力・セキュリティのエラー。 |
| 4 | plan を安全に完了できなかった（`plan_error`）。v1.18.0 からは、plan で失敗した `when` はそのリソースだけを `FAILED`（`condition.result` が `error`）にし、依存先は blocked、ほかは plan を続けます。 |

## apply する人への plan の示し方

1. plan がどのターゲットとオプションを使ったか、実ホストかスナップショットの
   シミュレーションかを伝えます。
2. 変更される内容を挙げます。次のものはリソース id 付きで明示します: 削除
   （`state: absent`）、`command` リソース（`program`、`args`、ガードを示し、plan
   では実行していないと説明）、停止・無効化されるサービス、再起動や reload を行う
   ハンドラ、既存ファイルの内容の置き換え、owner / group / mode の変更、接続リスク
   リソース、root が必要なもの。
3. unknown と possible（`POSSIBLE`） の結果をすべて挙げます。
4. plan はプレビューであり、適用するかどうかはコントローラ上で CLI を使うその人
   自身の判断であると伝えます。apply を行わず、拒否を回避する方法も提案しません。
