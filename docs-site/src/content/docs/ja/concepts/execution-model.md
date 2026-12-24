---
title: 実行モデル
description: plan と apply と audit — 観測、検証、fail-fast、indeterminate 状態。
---

Sinter は観測と変更を分離し、結果の各次元を区別して扱います。

## validate

`sinter validate` はレシピを読み込み、include と loop を展開し、
スキーマと意味をチェックします。ターゲットには一切接続しません。

## plan — 観測のみ

`sinter plan` はターゲットに接続して各リソースの現在の状態を観測し、
apply が何を行うかを報告します。以下は一切行いません:

- ファイルの書き込みやステージングデータのアップロード
- パーミッションや所有者の変更
- パッケージのインストールや削除
- サービスの変更
- `systemctl daemon-reload` の実行
- command リソースの実行

plan はプレビューであり、承認の根拠となる成果物ではありません。
権威ある情報として再生されることはありません。

plan 内の先行リソースが systemd マネージャの入力（ユニットファイル、drop-in、
alias リンク、`system.conf`）を変更する場合、またはマネージャがすでに
`NeedDaemonReload=yes` を報告している場合、後続の `service` リソースは
「変更なし」でも失敗でもなく、unknown（`POSSIBLE`、v1.22.0 までは `?`。apply 時のマネージャ同期まで
保留）として報告されます。apply が行う reload は `manager_reloads` に別途
一覧されます。

## apply — 観測、変更、検証

`sinter apply` は変更の判断の直前に、すべてのステートフルなリソースを
再観測します。変更後は結果を検証します。確認できない変更は
**indeterminate** として報告され、自動でリトライされることは
ありません（ディスパッチ後のタイムアウト、応答の喪失、シグナルの
不確実性）。

**マネージャの同期。** 変更されたリソースが systemd マネージャの入力に触れた
場合、またはユニットが `NeedDaemonReload=yes` を報告した場合、`apply` は消費側の
境界で `systemctl daemon-reload` を実行します。すなわち、`service` リソースが
判断する前、通知された各ハンドラの前、そして成功した apply の最後です。
reload の後にユニットを再観測し、その新しい状態だけが次の動作を決めます。
reload は何も再起動しません。
[service](/ja/reference/resources/service/#マネージャの自動同期)を参照して
ください。

**ハンドラフェーズ。** 通常のリソース処理が成功した後、ハンドラは宣言順に
実行されます。各ハンドラの前には、保留中であればマネージャの reload、続いて
新しい観測、`restart`/`reload` アクション、検証が行われます。途中で停止した
実行は新たな reload を開始せず、その場合レポートにはマネージャが未同期で
あることが記載されます。

:::caution[既知の制限: 失敗した apply では保留中の通知が失われる]
ハンドラは、apply が途中で止まらなかったとき（失敗や indeterminate になった
リソースが無いとき）にだけ実行されます。ハンドラに通知するファイルをあるリソースが変更した後で apply が失敗すると、ハンドラは実行されず、
次の apply はファイルが正しいので誰にも通知しません。失敗した apply の後は、
関係するサービスを手で restart または reload してください。

**手動での復旧。** 実行されなかったハンドラはすべてレポートに載ります。テキスト出力では
`pending handlers` の下に、JSON 出力では `handlers_pending` に ID が並びます
（実行して失敗したハンドラは `handlers` に `state` が `Failed` または
`Indeterminate` で載ります）。それぞれについて、レシピでそのハンドラを探し、
自分で同じ操作を実行してください。たとえばハンドラの `service` と `action` に
従って `systemctl restart app.service` または `systemctl reload app.service` を
実行します。`ca_trust` ハンドラなら、root で `update-ca-certificates`（Debian、
Ubuntu）または `update-ca-trust extract`（RHEL、Rocky Linux、AlmaLinux）を実行します。
`command` ハンドラなら、その `program` を `args` で自分で実行します。Sinter は次の apply でもそれを実行しません。通知元のリソースは既に
正しい状態だからです。これはすべてのハンドラ種別に当てはまります。
:::

## audit — 読み取り専用の検証

`sinter audit` は `plan` とは異なる問いに答えます。plan は「apply が
何を変更するか？」を問い、audit は「ターゲットはすでにレシピと一致
しているか？」を問います。同じ読み取り専用の観測経路を使い、変更は
一切行わず、各リソースを `PASS`、`DRIFT`、`NOT_AUDITABLE`、
`NOT_APPLICABLE`、`ERROR` として決定的な依存関係／実行順で報告します。

- command リソースは常に `NOT_AUDITABLE` です — audit が実行することは
  ありません。
- audit は `daemon-reload` を実行しません。マネージャが `NeedDaemonReload=yes`
  を報告する service には、望ましい状態どおり active かつ enabled であっても、
  独立した `manager_reload` ドリフトが表示されます。`NeedDaemonReload=no` は
  限定的な観測であり、読み込まれている定義がディスク上のファイルと等しい
  ことの証明ではありません。
- 終了コードは判定を表します: drift も観測エラーもなければ `0`、
  drift か `UNHEALTHY` の check があれば `7`、観測エラーがあれば `6`（エラーは drift より
  優先）。終了コード 0 の audit にも `NOT_AUDITABLE` や
  `NOT_APPLICABLE` のリソースが含まれ得るため、全リソースが検証
  されたと想定せず summary を確認してください。

## 結果の次元

Sinter は実行、変更、検証、処置を個別に報告するため、`changed`、
`failed`、`indeterminate`、`possible`、`verified`、`blocked` といった
状態が boolean に押しつぶされることはありません。

- 変更に成功した後に後続で失敗した場合でも、変更は誠実に報告されます。
- 検証の失敗が成功として報告されることはありません。

## Fail-fast

最初に失敗または indeterminate になったリソースで実行は停止します。
残りのリソースは `blocked` として報告されます。

## ターゲット側の実行

- `--host` を省略するとローカルターゲット、指定すると SSH を使用。
- v1.1.0 以降、`--inventory` でレシピを複数ホストに実行できます。対象は
  そのレシピ自身の `targets` が選んだホストだけで、インベントリにあることは
  実行の許可になりません。`targets` のないレシピはエラーです。
  [複数ホスト](/ja/reference/cli/#複数ホスト)参照。
- リモートコマンドは正確な argv で実行されます。意図しないシェル評価は
  なく、NUL バイトは拒否されます。
- `--sudo` はすべてのターゲット側操作を非対話の `sudo -n` で root と
  して実行します。Sinter がパーミッション失敗を sudo でリトライする
  ことはありません。
- command リソースには固定のベースライン環境（`PATH`、`LANG`、
  `LC_ALL`、`HOME`）が与えられます。コントローラや SSH セッションの
  環境変数は継承されません。
- ファイルシステムの変更は親パスの信頼境界を強制し、予期しない
  シンボリックリンクを拒否し、アトミックに公開します（共有ディレクトリ外は
  rename、`/tmp` のようなスティッキーな共有ディレクトリ内はプライベートな
  ステージングファイルのハードリンク）。root として実行する場合、非特権
  アカウント自身のディレクトリ配下のパスはそのアカウントとして管理されます
  （`setpriv`）。
- コマンドごとに捕捉される stdout/stderr には上限があります
  （各 1 MiB）。

## パッケージバックエンドの分離（dnf）

RHEL 系ターゲットでは、パッケージのインストールは DNF メタデータ
キャッシュのプライベートスナップショット経由で行われます: キャッシュ
のみのメタデータ検証と決定論的なトランザクション解決によって正確な
パッケージ identity が凍結され、解決済みの RPM ペイロードはネイティブの
`dnf`/librepo 転送経由でダウンロードされます — リポジトリ認証は
dnf/librepo が担います — そして各ペイロードの RPM identity が凍結された
トランザクション集合に対して検証された後、最後にキャッシュのみの
`dnf` によるインストール（`-C --setopt=cachedir=...`）が実行されます。
ペイロードの完全性または identity を証明できない場合、変更の前に
フェイルクローズします。プライベートスナップショットは 0700
パーミッションで作成され、失敗時を含めて処理後に削除されます。
