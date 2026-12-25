# バンドル、インベントリ、部分実行

これらは CLI の機能です。MCP ツールが受け取るのは
インラインのレシピ 1 つと名前付きターゲットだけで、バンドル・インベントリ・
変数ファイルは扱えません。

## バンドルファイル

```yaml
# web-stack.yaml
version: 1
name: web-stack          # 任意。既定はファイル名
recipes:                 # このファイルからの相対パス
  - common.yaml
  - nginx.yaml
```

- 列挙したレシピはすべて存在し、検証に通る必要があります。同じレシピは一度しか
  列挙できません。
- バンドルには `targets` も `vars` もありません。インベントリを使う場合、各
  レシピは**それ自身の** `targets` で解決されます。`targets` のないレシピが
  あると、何かが実行される前にバンドル全体が失敗します。インベントリがなければ、
  すべてのレシピが 1 つの `--host`（またはローカルマシン）上で順に実行されます。
- バンドルディレクトリ（v1.11.0+）には `bundle.yaml`、`bundle.yml`、
  `bundle.toml` のどれかがちょうど 1 つ入っています: `sinter plan 02_site web01`。

## 入れ子のバンドル（v1.16.0+）

- `recipes` の要素には別のバンドルファイル、または拡張子なしで指定した
  バンドルディレクトリ（`os`、`sub/os`。`./os` は不可）を書けます。
- 読み込み時、ホスト解決より前に深さ優先で展開され、順序付きのレシピ一覧になります。
- ラベル: トップレベルのレシピはファイル名の stem のまま、入れ子のレシピは
  `<bundle>/<stem>`（`os/net/10_hosts`）。ラベルは出力と JSON の `recipe` に
  現れます。
- 実行前に終了コード 2 で拒否されるもの: 循環、同じレシピやバンドルへの二重到達、
  8 階層を超える入れ子、合計 256 を超えるレシピ、1 つのバンドルで 64 を超える要素。

## インベントリと targets

```yaml
# hosts.yaml
hosts:
  web01: { address: 192.0.2.11, user: ubuntu }
  db01:  { address: 192.0.2.21 }
groups:
  web: { hosts: [web01] }
```

- インベントリはどのホストが存在するかを、レシピの `targets` はどこで実行して
  よいかを示し、コマンドラインが両方を指定します。インベントリに載っているだけで
  ターゲットになることはありません。
- ホストのフィールド: `address`、`port`、`user`、`known_hosts`、
  `identity_files`、`management_path`（v1.15.0+）。変数、入れ子のグループ、
  暗黙の「all」グループ、動的インベントリ、並列実行はありません。
- `--inventory` と `--host` は同時に使えません。

## ホストの選び方

- **セレクタ**（v1.10.0+）: 2 番目の引数で `web01`、`web01 web02`、`@web`、
  `group:web`、`host:web01`。`targets` を絞るだけで、広げることはありません。
  `--inventory` がなければ、カレントまたはレシピのディレクトリから `hosts.*` か
  `inventory.*` がちょうど 1 つ検出されます（v1.11.0+）。
- **`--limit`**（v1.7.0+、`--inventory` と併用）: ホスト名、グループ、パターン
  （`'web-*'`）。外されたホストには `ssh -G` も接続も変更も行われません。
- 未知の名前、曖昧な名前、空の選択、`--host` や `--limit` と組み合わせた
  セレクタは、接続前に終了コード 2 になります。
- plan・apply・audit は最初に `== target resolution ==` を表示します（plan と apply は、v1.24.0 から `-d` のとき）。必ず読んでください。

## 変数ファイル

- `--vars-file`（複数指定は v1.10.0+）: `version: 1` と `vars`、`groups.<g>`、
  `hosts.<h>`。優先順位: レシピの値 < `vars` < `groups` < `hosts`。層と変数
  ごとに後のファイルが勝ちます。
- すべての変数は実行対象のレシピで宣言され、型を保つ必要があります。`sensitive`
  な変数はこの方法では設定できません。
- ファイルは平文で、値は通常の出力に現れます。シークレットを置く場所ではありません。
- `validate --vars-file`（v1.7.0+）はホストに接続せずに値を検査します。

## 環境、`--var`、バンドルの変数（v1.18.0+）

- プロジェクトファイルに `environments: { names: [dev, prod], common: common,
  bind: { dev: { inventory: ... }, prod: { inventory: ... } } }` を書けます。
  すべての名前に `bind.<env>.inventory` が必要です。環境ファイル
  （`environments/<name>.yaml`）は変数ファイルと同じ形式です。
- `environments` があるとき、plan、apply、audit、validate には `--env <name>` が
  必須です。既定の環境は無く、prod などへのフォールバックもしません。環境は
  結び付けた inventory を選び、別の `--inventory` や `--host` は exit 2 です。
  `environments` の無いプロジェクトは今までどおりです。
- 優先順位: レシピの既定値 < バンドルの `vars` < 環境の共通 < 環境 <
  `vars_files` / `recipe_vars` < `--vars-file` < `--var`。後のファイルが環境の値を
  上書きすると、層に関わらず exit 2（`environment_value_shadowed`）です。ホスト
  ごとの値は環境ファイル自身の `hosts` に書きます。
- `--var NAME=VALUE` は宣言どおりの型の YAML リテラル 1 つです（`--var
  port=8080`、`--var 'name="8080"'`）。宣言されていない名前、sensitive な変数、
  同じ名前の繰り返しは拒否されます。最大 64 個、1 つ 64 KiB。秘密は渡しません。
- バンドルの `vars:` は、そのレシピが宣言した名前の既定値を与えます。
- `vars.environment` は `--env` の名前です。名前 `environment` は予約されて
  います。`--env` が無いときは absent なので `vars.environment ?? "none"` と
  書きます。
- `sinter vars explain <recipe|bundle> --env <e>` は、ホストに接続せずに各変数の
  値・層・ファイル（SHA-256）を示します。plan は `vars: environment <e>, N
  variable(s), digest sha256:...` を表示し、`apply --expect-vars-digest <hex>` は
  違う解決結果を接続の前に拒否します。`apply --approval` は、承認と違う値・ファイル・
  環境を拒否します（`approval_vars_mismatch`）。`--env` や `--var` の有無に関係なく、
  v1.18.0 以降のすべての承認が変数を拘束します。

## プロジェクトファイル（v1.10.0+）

カレントディレクトリの `sinter.yaml`（または `.yml`、`.toml`）か `--config`:
`recipe_paths`、`inventory`、`vars_files`、`backup.directory`、
`default_target`、`allow_implicit_apply`、`strict_vars`、（v1.18.0+）`environments`、（v1.12.0+）
`recipe_vars`、そして（v1.24.0+）`approval.mode`（承認の方法。本人が選ぶもので、AI は設定しません）。

- 親ディレクトリは探索されません。`--no-config` で無視できます。
- 参照されるファイルは自分か root の所有で、グループやその他が書き込めない必要
  があります。参照されるインベントリは `known_hosts` や相対パスの
  `identity_files` を設定できません。
- どんな失敗でもローカルターゲットにフォールバックすることはありません。
- ホストを指定しない `apply` が、プロジェクトの `inventory` や `default_target`
  経由でホストに到達する場合は、`allow_implicit_apply: true` がない限り拒否されます。
- `recipe_vars: { 20_web: [vars/common.yaml, vars/web.yaml] }` は各レシピ
  （ラベル単位）に専用の変数ファイルを与えます。`vars_files` や `--vars-file` とは
  併用できません。

クローンしたリポジトリのプロジェクトファイルや `hosts.yaml` は、自分の
`known_hosts` が信頼する任意のホストを `address` に指定できます。最初に表示される
解決済みパスを読み、`plan` を実行し、重要なシステムでは `--inventory` を明示して
ください。

## 実行モデル

- 実行単位は（レシピ、ホスト）の組です。レシピはバンドル順、ホストは名前順で、
  1 つずつ実行されます。
- `plan` と `audit` はすべての実行を試みます。
- **バンドルのホスト単位 plan（v1.16.0+）**: 前のレシピがあるホストで変更を予定
  している内容は、同じホスト上の後のレシピの plan で考慮されます。前のレシピが
  作る予定の親ディレクトリ、アカウント（`user` / `group` やパッケージの
  `creates_accounts`）、サービスユニットは、plan の失敗ではなく
  **decided at apply** と報告されます。ホスト間、`apply`、`audit` には何も
  引き継がれません。
- まだ適用していないバンドルの `audit` はエラーではなくドリフト（終了コード 7）を
  報告します。
- `apply` は fail-fast です。0 以外で終わった最初の実行で全体が止まり、以降の実行は
  `not_run` となり接続もされません。それ以前の実行は結果を保ち、何もロールバック
  されません。
- 呼び出し全体の終了コード: 実行されたもののうち最も重いもので、順序は
  6、5、4、3、2、7、8、0。一部が失敗して 0 になることはありません。

## 部分実行（v1.10.0+）

`--skip-recipe NAME` と `--skip-resource ID`（繰り返し可）を `validate`、`plan`、
`apply`、`audit` で使えます。`ID` はリソース id、ループの基本 id、1 つの
インスタンス（`id[2]`）、または `recipe/id`。入れ子のバンドルではフルラベルを
使います。

- 除外したものは観測も変更もされず、合格とも報告されません。出力には
  `SKIPPED_BY_USER` が並び、最後に `PARTIAL_PLAN`、`PARTIAL_APPLY`、
  `PARTIAL_AUDIT` のいずれかが付きます。JSON には `partial: true` の `skips` が
  入ります。
- 接続前に終了コード 2 になるもの: 何にも一致しない名前、曖昧な名前、ハンドラ id、
  除外したリソースに依存する残りのリソース、実行するものが残らない場合、
  `--audit-policy strict`。
- 宣言したバックアップは実行内容に従います（v1.16.0+）: `resources: [...]` 付きの
  バックアップはそのどれかが実行されるときだけ取得され、それ以外は実行される
  ものがそのパスに触れ得ない場合にだけ省かれます。省かれたバックアップは
  `skipped` と報告されます。

部分実行は実行する人の判断です。拒否されたリソースや承認要件を回避するために除外を
使ってはいけません。
