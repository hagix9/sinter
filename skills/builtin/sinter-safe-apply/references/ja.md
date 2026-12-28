# 安全な apply

## 境界

- **この Skill は権限を与えず、何も承認せず、どのツールも有効化できません。**
  読んだことが変更の許可になることはありません。
- 既定の Sinter の MCP ツールは 8 つの読み取り専用ツールです:
  `sinter_get_version`、`sinter_classify_platform`、`sinter_validate_manifest`、
  `sinter_inspect_manifest`、`sinter_plan`、`sinter_list_targets`、
  `sinter_plan_host`、`sinter_audit_host`。
  opt-in の `operate` プロファイル（`sinter serve` では `[operate] enabled =
  true`、`sinter mcp` では `--profile operate`。v1.17.0+）を
  有効にすると、ツールが 11 個加わります。そのうち 3 個
  （`sinter_request_apply`、`sinter_withdraw_request`、`sinter_request_cancel`）
  は記録を作りますが、Owner の署名なしにホストを変えるものはありません。
- **MCP 経由の apply ツールはなく**、`sinter serve` も追加しません。opt-in の
  Tunnel apply（`operate` プロファイル、Linux の runner、v1.17.0+）でも、
  クライアントにできるのは管理者が公開したレシピの apply を
  `sinter_request_apply` で**依頼**することだけです。Owner がローカルで再生成
  した依頼に署名し、`sinter runner` が適用するまで何も変わりません（下の
  「Tunnel apply」を参照）。
- 変更を適用するのは**コントローラ上の人間が CLI で行う場合だけ**です:
  `sinter apply`、そして接続リスクのある変更には下記のローカル承認フロー。

## AI クライアントが決してしてはいけないこと

- レシピの代わりに、または plan や audit の報告を「直す」ために、ホスト上で
  シェルコマンドを実行する・実行を勧める。
- 存在しないリソースタイプ、拒否、承認要件を回避するために `command` リソースを
  追加する。
- `plan` の省略、拒否されたリソースを `--skip-resource` で外すこと、本人が決めて
  いない `--sudo` を提案する。
- `sinter approve` を実行する、あるいは承認ダイジェストの入力を AI が代行できる
  ものとして説明する。承認は人間が端末で行う行為です。
- Sinter が plan・apply するはずの変更を、他の MCP サーバのツール（シェル、SSH、
  クラウド API、ファイル書き込み）で行う。
- `known_hosts` を編集する、ホスト鍵検査を無効にする、Sinter の拒否を回避する。
- シークレットを求める・扱う（`sinter-security` 参照）。
- 本人が観測した apply 結果を報告しない限り、適用済みだと主張する。

## apply の前に示すチェックリスト

1. 正確なターゲット: 明示的な `--host`、本人が指定したセレクタやインベントリ、
   または意図したローカル実行。`--host` なしの `apply` は `sinter` を実行している
   マシンを変更します。「本番」のようなラベルはターゲットではありません。
2. 同じターゲットとオプション（同じ `--host`、`--user`、`--port`、`--sudo`、
   `--known-hosts`、`--identity`、インベントリ、セレクタ、`--limit`、変数ファイル、
   除外）での実際の plan。レシピやオプションを変えたら plan をやり直します。
3. 注意が必要な効果をリソース id 付きで: 削除、`command` リソース（program、args、
   ガード）、停止・無効化されるサービス、ハンドラ、内容の置き換え、owner / group /
   mode の変更、接続リスクリソース、特権が必要な変更、バックアップとその保存先。
4. plan のすべての unknown（`?`）と possible の結果。
5. `--sudo` が必要か。Sinter は自ら権限昇格せず、権限エラーを sudo で再試行する
   こともありません。

その後の判断とコマンドは本人のものです。

## 接続リスクの承認（v1.15.0+）

Sinter が使う SSH 接続を切る可能性のある変更は制御されます:

| クラス | 意味 | 例 |
|---|---|---|
| R | 常に承認が必要 | firewalld 0.3.0 の interface と source の変更、zone の削除 |
| C | 管理経路上なら承認が必要 | firewalld 0.3.0 の service / port / protocol の削除と `reload`、すべての `nm_connection` の変更 |
| N | 承認不要 | その他のリソース、firewalld 0.1.0 |

firewalld 0.2.0 は強制されません（注記のみ）。接続を切り得る変更には 0.3.0 を
使います。これは 0.2.0 の変更が安全だという意味ではありません。

接続後、Sinter は管理経路（`SSH_CONNECTION`、インタフェース、ルート、firewalld
の zone）を特定し、C / R の各リソースを `clear`、`affects`、`unknown` と判定
します。`unknown` は承認の有無にかかわらず常に拒否されます。ローカルターゲット
では C / R のリソースはすべて拒否されます。

フロー（すべてコントローラ上で人間が行う）:

```sh
sinter plan site.yaml --host web01 --approval-request ./req   # ./req/<host>.request.json を書き出す
sinter approve ./req/web01.request.json                       # 端末で実行。リクエストを表示し、
                                                              # y かコードを求め、承認 id を
                                                              # 表示する
sinter apply site.yaml --host web01 --approval <ID>           # ホストごとに承認 1 つ
sinter approvals list                                         # 未使用、使用済み、期限切れ、中断
```

- 承認の方法は、本人が選べます。`strict`（16 桁。古い版の既定）、`short`（4 文字のコード）、`confirm`（`y`。
  危険な要求ではコード。既定（v1.24.0+））、`auto`（質問なし。（v1.24.0+）では危険な要求でも尋ねず、端末も
  不要で、`sinter apply` が自分で承認する）があります。`--mode`（v1.23.0+）、プロジェクトファイルの
  `approval.mode`（v1.24.0+）、自分の `~/.config/sinter/config.toml` の順に調べ、最初の指定を使います。
  選ぶのは本人です。AI がこれらのファイルの設定を変えたり、承認を通すために簡単な方式を勧めたりしては
  いけません。
- 他人が作ったプロジェクトを適用する前に、`sinter.yaml` に `approval.mode: auto` があれば伝えます。
  `--mode confirm` か `--no-config` で、承認を求めるようになります。
- `auto` 以外では、`sinter approve` は端末がなければ拒否します。端末があることは人間が承認した
  証明ではなく、誤操作に対する防護です。
- 承認は一度だけ使え、plan のダイジェストに結び付き、既定で 30 分有効です
  （`--expires <minutes>`、最大 24 時間）。
- `apply --approval` はホストに接続する前に承認を検査・消費し、読み取り専用で
  再 plan し、承認された内容と異なれば変更前に停止します。
- `--management-path loopback`（またはインベントリの
  `management_path: loopback`）はループバックでの直接接続を宣言します。宣言が
  なければループバックは unknown です。
- 承認は `$XDG_STATE_HOME/sinter`（なければ `~/.local/state/sinter`）に保存され
  ます。誤操作・古いレビュー・再生からは守りますが、同じアカウントで動くプロセス
  からは守りません。
- 正確な逆操作がある場合、承認された管理経路上の変更はまず runtime に適用し、
  新しい SSH 接続を開いてから permanent の変更を行います。`nm_connection` は
  ロールバック付きの NetworkManager チェックポイントを使います。**接続が切れた後
  の復旧は決して保証されません。**

## 対象ホストのロック（v1.25.0+）

apply と `backup restore` は、ターゲット上のロックを取ります。
**ホストロックは完全な排他ではありません。**

- root の実行どうしは排他します。同じ一般アカウントの実行どうしも排他します。
- root の実行中に一般アカウントが後から始めた実行は、原則として拒否します。
- 一般アカウントの実行中に始まる root の実行は、排他**しません**。
- 異なる一般アカウントの実行どうしは、排他**しません**。
- ロックは v1.25.0 で追加しました。それより前の Sinter は、どちらの向きでも検出できません。
- ほかのツールと手作業は排他しません。

「2 つの apply が重なることはない」と伝えてはいけません。拒否されたときは、変更する前に
終了コード 3 で終わります。理由は JSON の `error.code` で分かります。

- `host_lock_busy`：別の実行が動いています。後でやり直すか、本人が `--host-lock-wait <秒>` を付けます。
- `host_lock_unfinished`：以前の実行が途中で切れ、そのコマンドがまだ動いている可能性があります。
  まず人間がホストを確認します。先へ進むために記録を消してはいけません。
- `host_lock_unavailable`：このホストではロックを取れません。`--allow-no-host-lock` は、その実行に限り
  保護なしで進めます。決めるのは本人です。
- `host_lock_unsafe`：ロックが Sinter の作った状態ではありません。本人に伝えます。

`host_lock_lost`（終了コード 6）は、結果が不明です。ホストを確認してから plan をやり直します。
途中で止まった apply が実行しなかったハンドラは、plan に表示され、次の apply が実行します。`command`
ハンドラは、接続が切れた後に 2 回以上動くことがあります。ハンドラを残した apply は終了コード 5、
見つけた audit は 8 です。どちらも成功と報告しないでください。

## `command` を含むレシピと承認（v1.18.0+）

plan は `command` を実行しないので、実行される command が何をするかは
どの plan でも不明で、承認はそれを束縛できません。

- ローカルの承認は、実行される `command` を拒否します（依頼を書く前、
  `sinter approve`、承認の読み込みの時点で `approval_unusable`）。`registers.*` を
  読む資源（どの生成元の種類でも、v1.18.0+）は、tunnel を含む承認のすべての経路で、
  接続の前に拒否されます（`refused_until_approved_plan_binding`。`sinter approve` は
  `unbound:registers.<name>` の印を拒否）。`creates` / `removes` の guard がすでに成り立つ
  （何もしない）`command` と、`when` が false の `command` は受け付けます。
- tunnel はすべての `command` 資源を拒否します。
- `resources.<id>.*` か `registers.*` を読む資源と、`allow_skipped` を書いた `depends_on` の要素
  （v1.18.0+）は、承認のすべての経路で、接続の前に
  `refused_until_approved_plan_binding` で拒否されます。`plan --approval-request` は
  依頼を書かず、`sinter approve` は依頼の中の `unbound:` の印を拒否し、
  `apply --approval` は承認を未使用のまま残し、tunnel の依頼ツール・承認者・co-sign・
  runner も拒否します。`when` のエラーを含む plan（exit 4）も承認されません
  （`plan_failed`）。このようなレシピは承認なしの `sinter apply` で適用します。

接続リスクのある資源（承認が必要）と command が混ざったレシピには、
分割を提案します。承認する資源を持ち、実行される `command` を持たない
レシピを `plan --approval-request` / `sinter approve` / `apply --approval`
で適用し、command（とその `register` を読む資源）を持つ別のレシピを、
人が承認なしの `sinter apply` で、順序を明示して適用します。guard や
`when` を使うと、command のレシピはすることが無いときに何もしません。
これは人が決めるレシピの変更です。拒否を避けるために command を承認する
レシピや tunnel に移してはいけません。また、分割で command が承認された
かのように説明してはいけません。

次の手順を提案するときは、二種類の拒否を区別します。

- **新しい plan と承認**: 承認の後にターゲットかレシピが変わった場合
  （`approval_vars_mismatch`、`not_in_plan`・`disposition_differs`・
  `content_differs`・`inputs_changed_since_plan`・`no_change_approved`・
  `handler_not_approved` の `approved_plan_mismatch`、
  `snapshot_host_changed`、tunnel の `mismatch`）。
- **レシピの変更**（承認し直しても通らない）: `approval_unusable`、
  `unknown_at_approval`、tunnel が拒否するすべての type。`plan_failed` は、
  まず原因を直してから新しい plan と承認を作ります。
- `undeterminable`: 承認の時点では資源が何を適用するか決まっていたのに、
  今は決まらないことを示します。多くの場合、承認の後にホストで値が読めなく
  なっています（どの値かは reason に出ます）。人がそれを直してから、新しい
  plan と承認を作ります。承認経路が束縛できない値を読む資源に限り、レシピの
  変更が必要です。

## Tunnel apply: 実行前に拒否されるもの（v1.17.1+）

トンネル経由の依頼は、依頼の時点、Owner が承認を準備する時点、runner の時点の
3 か所で、どこにも接続する前に拒否されます。署名済みの承認があっても拒否は
解除されません。トンネル経由で拒否されるもの:

- `command` resource と、`file` / `template` / `file_merge` の `validate`（対象
  ホストでプログラムを実行するため）
- `package`、`dnf_module`、レシピの `env`（root のパッケージマネージャに届くため）
- `file`、`template`、`directory` の setuid / setgid のモード
- `user` の特権グループと許可されていないログインシェル、危険な一部の `sysctl`
  キー、`dnf_repository`
- プラグインから展開された resource（Core が設定した origin を持つため。v1.18.0+）

常に拒否されるパスがあります（例: `/etc/sudoers*`、`/etc/ssh/`、`.ssh`
ディレクトリ、`/etc/passwd`、`/etc/shadow`）。高リスクのパス（例:
`/etc/systemd/`、PAM、cron、`/root` の下のファイルと、それらのディレクトリ
そのもの）は class high で、高リスク用の署名の規則が必要です。変数で組み立てた
パスは変数を適用した後の値で判定され、確認画面にその値が表示されます
（`applies to: path = …`）。`link` の target、`user` の home、すべての `state` は
`{{ … }}` を使わずに書く必要があり、`user` の home はパスの allow-list に含まれる
必要があります。拒否されるものも、コントローラ
上で人が判断して `sinter apply` すれば使えます。`validate`、`env`、setuid / setgid のモード、
特権グループとシェル、危険な `sysctl` キー（例: `kernel.modprobe`）、
`dnf_repository` の拒否は v1.17.1 で追加
されました。それより前のトンネルは拒否しないので、公開するレシピから除いて
ください。上の一覧はすべてではありません。基準は operate policy です。

トンネル経由で使う公開済みの変数ファイルには `groups:` 層を書かず、`hosts:` の
キーは operate policy の対象だけ、名前はレシピが宣言したものだけ（宣言どおりの
型）にします。そうでなければ、どのホストにも接続する前に依頼が `vars_refused`
（問題ごとに理由コード付き）で拒否されます。この検査は v1.18.0 で追加されました。
それより前のトンネルは `groups:` 層と宣言されていない名前を通知なしに無視します。
依頼に含まれない policy の対象の `hosts:` の項目は無視されます。グループ変数に
頼ったトンネル経由の apply を見かけたら、値を `vars:` か `hosts.<対象>` に移すよう
提案してください。

トンネル経由の環境（v1.18.0+）: 対象の環境は operate policy が決めます
（`[targets.<t>] environment = "prod"`、任意で `[operate] environment_common`）。
そのような対象への依頼は同じ `environment` を渡す必要があります（無ければ
`environment_required_by_target`、違えば `environment_mismatch`）。環境の無い
対象は、環境を指定した依頼をすべて拒否します。環境ファイル（レシピルートの
`environment-<name>.yaml`）は policy から決まり、依頼する側は選べません。承認では
環境ファイルとホストごとの解決済みの変数の digest が表示され、拘束されます。
コントローラーでは、すべての承認（v1.18.0+、plan のオプションに関係なく）が、環境と
解決済みのすべての変数（レシピの既定値、bundle の `vars`、環境ファイルと変数ファイル、
`--var`。使われない変数も含む）と、値を読んだファイルを、鍵付きの digest だけで
拘束します。違う環境・値・層、または変更された変数ファイル（コメントだけの変更も）での
`apply --approval` は、接続の前に拒否され（`approval_vars_mismatch`）、承認は未使用の
まま残ります。メッセージは違った sensitive でない変数の名前だけを示し、値は示しません。
sensitive な変数は名前を出さずに報告します。変数を変えたら、plan と承認をやり直して
ください。古い Sinter の承認（`sinter-approval/1`）は拒否されます。v1.18.0 から（AB1）、
承認は資源ごとに、適用する内容（評価後の値と型、パスや名前、template の描画結果、
`source` と秘密のバイト、読んだ facts）と変更の有無も拘束します。`apply --approval` は
各資源の変更の直前に照合し、違えば `approved_plan_mismatch: <id>: <分類>`（値は出さない）で
止まります。承認時に不明だった資源は実行せず、変更なしで承認された資源は変更せず、
承認されていない handler は動きません。標準エラーと承認の ledger は変更済みの資源と
未実行の資源を分けて示し、未実行を成功とは示しません（JSON では拒否された資源が失敗、
後の資源が未実行として出ます）。どの承認でも実行できない資源は依頼を書く前に拒否します
（`approval_unusable`。承認し直しても通りません）。plan は `command` を実行しないので、
実行される `command` や `registers.*` を読む資源は `--approval` で適用できません（`registers.*` は
v1.18.0 から接続の前に `refused_until_approved_plan_binding` で拒否）。
`creates` / `removes` の guard がすでに成り立つ（何もしない）`command` と、`when` が false の `command` は受け付けます。
それ以外は承認を使わない別のレシピで実行してください。レシピの既定値と同じ値の `--var` も由来が違うので、plan と
承認をやり直してください。
SR1 から、`apply --approval` は再計画の facts とコントローラーのファイルを使い
（再計画と変更の間で読み直しません）、対象が再起動した場合やホスト名が異なる場合
（`snapshot_host_changed`）、boot id を読めない場合（`snapshot_host_unproven`）は
変更の前に止まります。そのとき承認は使用済みになるので、plan と承認をやり直して
ください。シンボリックリンク、16 MiB を超えるもの、読み取り中に変わった template や
`source` は接続の前に拒否されます（`refused_controller_file`）。
v1.18.0 で追加された facts（`facts.cpu.count`、`facts.kernel.release` など）は
`--approval` で使えます。ただし資源のどこであっても `facts.uptime_seconds` と
`facts.swap.free_bytes` は拒否されます（`refused_volatile_fact`）。AB1 から、トンネルも
同じ規則でこれらを受け付けます（依頼 `/3`、承認 `/4`。古い依頼と承認は拒否）。AB1 より前に
作った承認は拒否されます。

## apply 結果の読み方

apply は `== Sinter APPLY ==` で始まり、plan と同じステータスを、実際に起きた
こととして表示します。

| 終了コード | 意味 | 提案する次の手順 |
|---|---|---|
| 0 | 完了 | 同じターゲットで `sinter audit`（または `sinter_audit_host`）。 |
| 5 | apply 失敗。後続のリソースは blocked | 理由を読み、レシピや原因を直し、validate と plan をやり直す。何もロールバックされない。 |
| 6 | 不確定: 結果不明、再試行されない | 「消す」ために再 apply しない。まず plan か audit で観測し、それから判断する。 |
| 2 / 3 / 4 | plan の前または途中で拒否 | その実行では何も変更されていない。 |

- `POSSIBLE` または `change: possible`: 再度 apply する前にホストの状態を確認します。
- apply が失敗すると、実行されなかったハンドラへの通知は失われます。
- バンドルでは apply は fail-fast で、後続の実行は `not_run` です。
- バックアップはコピーであり、ロールバックではありません（`sinter-backup-restore` 参照）。
