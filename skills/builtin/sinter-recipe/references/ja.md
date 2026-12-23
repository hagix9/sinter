# Sinter のレシピ

各リソースタイプのフィールド一覧は
`sinter-resource-reference`、複数レシピとインベントリは `sinter-bundle` を
参照してください。

## 骨格

```yaml
version: 1                       # 必須。値はこれのみ

vars:                            # 任意
  port: { value: 8080 }
  token: { value: "placeholder", sensitive: true }

include: [common.yaml]           # 任意。このファイルからの相対パス

resources:
  - id: motd
    type: file
    with:
      path: /etc/motd
      content: "managed by sinter\n"
      mode: "0644"

handlers: []                     # 任意
```

使えるトップレベルフィールド: `version`、`vars`、`include`、`resources`、
`handlers`、`targets`、`backup`、`env`、`plugins`（v1.9.0+）、`probes`（v1.18.0+）。
それ以外はスキーマエラー（終了コード 2）です。`targets`、`env`、`plugins`、`probes` は
実行するレシピにだけ書け、include されるファイルには書けません。トップレベルの
`allow_writable_parents`（v1.16.0 で追加）は v1.22.0 で削除され、リソース単位の
`accept_risk: [writable-parent]` に置き換わりました。古いキーは新しい形を示す読み込み
エラーになります。

## 変数

- `value` はリテラルです。変数が他の変数を参照することはありません。
- `sensitive: true` は値とそこから派生したものをすべての出力で伏せます。
  レシピを暗号化する**わけではありません**: 書いた値は平文のままです。代わりに
  暗号化シークレットを使います（`sinter-security` 参照）。
- `required: true`（v1.10.0+）: 値は変数ファイルが与えなければなりません。
  型は `value` が決めます。`sensitive: true` とは併用できません。
- 変数ファイル（`--vars-file`、v1.6.0+）は、宣言済みで sensitive でない変数を
  実行全体・グループ・ホスト単位で上書きできます（`sinter-bundle` 参照）。
- テンプレートが使う未宣言の変数は `validate` が拒否します（v1.16.0+）。

## リソースの共通フィールド

| フィールド | 必須 | 補足 |
|---|---|---|
| `id` | はい | リソースとハンドラを通じて一意。 |
| `type` | はい | 組み込みタイプ、または有効化したプラグインの `<plugin>.<name>`。 |
| `with` | はい | タイプ固有。未知のフィールドはスキーマエラー。 |
| `when` | いいえ | 真偽式（文字列）。偽ならスキップ。 |
| `loop` | いいえ | リスト。要素ごとに 1 インスタンス、`{{ item }}`。id は `id[0]`、`id[1]`…。 |
| `depends_on` | いいえ | 先に完了すべき id。ループのインスタンスは `id[N]` で指定。`{ id: x, allow_skipped: true }` の要素も書ける（v1.18.0+）。 |
| `notify` | いいえ | このリソースが変更されたとき apply の最後に一度実行するハンドラ id。 |
| `sensitive` | いいえ | このリソースの値を伏せる。 |

リソースは宣言順に、`depends_on` に従って実行されます。最初に失敗または
不確定になったリソースで実行は止まり（fail-fast）、残りは `blocked` です。

## 条件、register、依存関係

| 状況 | 結果 |
|---|---|
| `when` が偽 | `skipped_by_condition`。依存関係より先に評価される。 |
| 依存先が自身の `when` でスキップされた | 依存するリソースは **blocked**（ただし自身の `when` が先に偽なら skip、要素に `allow_skipped: true` があれば実行。v1.18.0+）。 |
| `creates` / `removes` でスキップされた `command` | 依存側には満たされたものとして扱われ、register は `executed: false`。 |
| スキップされた生成元の register を `when` が読む | v1.18.0+: エラーにならない。register はあり、`skipped: true` でフィールドは null（null の比較はエラー）。読む側は生成元への依存で blocked（`allow_skipped: true` なら実行）。以前: エラー（`undefined register`）。 |
| plan の場合 | コマンドは実行されないため、register を読む `when` は unknown。 |

- `registers.<x>` を読むリソースは `x` を `depends_on` に列挙する必要があります
  （`validate` が強制）。`x` がリリース固有なら、その条件を先頭に繰り返します:
  `when: "facts.os.version_major < 10 && registers.x.exit_code == 1"`。
- リリース固有の手順が済んでいればよいだけのリソースは、依存させずにその後に
  宣言します。

すべての種類の register（v1.18.0+）:

- `with.register` は組み込みの 22 種類すべてに書けます（プラグインの種類と handler は不可）。
  フィールド: `status`、`changed`、`skipped`、`reason`（null かコード）と、種類ごとの
  `observed.<f>`（直前）/ `result.<f>`（直後）: `file` / `template` は `kind`、`sha256`、
  `directory` は `kind`、`link` は `kind`、`target`、`package` は `installed`、`service` は
  `active_state`。`command` は今のフィールドを持ちます。未知のフィールドは読み込みの
  エラー（exit 2）で、`command` も同じです。
- plan は `observed.*`（前の変更の予定で変わりうるときは Unknown）、`changed` の予測、skip を
  知っています。`result.*`、実行されるリソースの `status`、コマンドの出力は Unknown です。
  audit が知っているのは `observed.*` だけです。plan と audit が register のためにコマンドを
  実行することはありません。
- 飛ばされた生成元は `skipped: true` で、`observed` / `result` は null です。null になりうる
  フィールドを比べる前に `registers.<n>.skipped` を確かめます。
- `register_limit_bytes`（command）: 1024..1048576、既定 65536（以前は 1 MiB の取り込みの
  上限）。長い出力は null で incomplete です。
- tunnel を含む承認のすべての経路で拒否されます（`refused_until_approved_plan_binding`、
  接続の前）。

リソースの結果（v1.18.0+）:

- `resources.<id>.status`（`succeeded`、`failed`、`indeterminate`、`skipped`、
  `guard_satisfied`、`blocked`）、`resources.<id>.changed`（boolean）、
  `resources.<id>.skipped_reason`（`"when_false"` か null）。ほかのフィールドは
  ありません。id は `depends_on` に直接書く必要があります。ループの要素と
  プラグインが展開したリソースは指定できません。`when`、`with` の値、テンプレートの
  本文で使え、`changed_when` では拒否されます。
- 飛ばされたかどうかは `resources.<id>.status == "skipped"` で確かめ、
  `skipped_reason == "when_false"` とは書きません（飛ばされなかったときは null で、
  null と文字列の比較はエラー）。理由が必要なら `(resources.<id>.skipped_reason ?? "")`。
- plan では skip・blocked・guard は分かり、`changed` は予測です。実行される
  リソースの `status` は Unknown（`apply_time_value`）なので、それに依る条件は
  plan で unknown（`?`）です。audit ではそのリソースは `not_auditable` です。
- `allow_skipped: true` が受け入れるのは、その依存先の `when` による skip だけです。
  失敗、indeterminate、blocked、unknown は今までどおり止めます。
- `when` の中で、型が分かっていて比較できないもの（`resources.a.changed == "yes"`）、
  boolean でない被演算子や条件は読み込みのエラー（exit 2）です。plan で失敗した
  `when` はそのリソースだけを `failed` にします（依存先は blocked、ほかは plan を続け、
  exit 4）。
- 承認のすべての経路で拒否されます（`refused_until_approved_plan_binding`、接続の前）:
  `plan --approval-request`、`sinter approve`、`apply --approval`、tunnel。承認なしの
  `plan` / `apply` を使います。

## 式と埋め込み

- 文字列中の `{{ expression }}`。フィールド全体が 1 つのトークンなら型付きの値を
  保ちます（整数は整数のまま）。
- 入力: `vars.<name>`、`facts.hostname`、`facts.os.name`、`facts.os.family`、
  `facts.os.version`、`facts.os.version_major`（v1.5.1+、整数）、`facts.arch`、
  `registers.<name>.<field>`、`item`、`result.<field>`（`changed_when` 内）、
  `template.<name>`（テンプレート）。
- v1.18.0 で追加された facts: `facts.os.id`、`facts.os.id_like`（リスト）、
  `facts.kernel.release`、`facts.kernel.version`、`facts.cpu.count`、
  `facts.memory.total_bytes`、`facts.swap.total_bytes`、`facts.swap.free_bytes`、
  `facts.virtualization.type`、`facts.virtualization.container`、
  `facts.boot.firmware`、`facts.uptime_seconds`、`facts.boot.id`。対象が返さない
  ものは unknown（`fact_unavailable`）で、false にはなりません（結果がそれに依存する
  限り式は unknown のまま）。plan は unknown を示し、apply は変更の前にその資源を
  失敗させ、audit はその資源をエラーにします（`when`、`with`、テンプレート本文の
  いずれでも）。`--approval` はこれらを受け付けます（apply が再計画の facts を
  引き継ぐため）。ただし `facts.uptime_seconds` と `facts.swap.free_bytes` は承認が
  拘束できないので拒否します（`refused_volatile_fact`）。v1.18.0 から（AB1）、トンネルも
  同じ規則です。
- probe（v1.18.0+）: `probes:` で宣言した probe の `probes.<名前>.<フィールド>`
  （下記）。取れないものは unknown（`probe_unavailable`）で、`absent` にはなりません。
  影響しうる変更の後は、`refresh: on_use` でなければ `probe_stale`（apply の後に
  分かる）です。
- 演算子: `==` `!=` `<` `<=` `>` `>=` `&&` `||` `!` と括弧。`&&` / `||` は
  短絡評価。v1.18.0+ では `in` / `not in`、`??`、`is null` / `is not null` と、決まった
  関数（`defined`、`length`、`lower`、`upper`、`trim`、`starts_with`、`ends_with`、
  `version_compare`、`keys`、`values`、`items`）も使えます。裸の識別子はありません。
- `when` と `changed_when` は真偽値を返す文字列でなければなりません。truthiness
  はありません。unknown な値との比較は unknown であり、推測しません。

## テンプレート

- `template` はコントローラ側の `source` ファイルを描画します。既定の
  `syntax: 1` で描画されるのは `{{ expression }}` だけです。Jinja のタグ
  （`{% ... %}`、`{# ... #}`）は検証エラーです。そのようなファイルをそのまま
  配置するには `file` の `source` を使います。
- `syntax: 2`（v1.18.0+）では `{% if %}` / `{% elif %}` / `{% else %}`、
  `loop.*` つきの `{% for x in list %}`（と `for k, v in items(map)`）、`{# #}`、
  `{% raw %}`、`-` による空白の制御、フィルタ `default`、`join`、`length`、
  `lower`、`upper`、`trim`、`indent`、`sort`、`items`、`keys`、`values`、
  `quote`、`string` も使えます。条件は真偽値、`{{ }}` の出力はスカラーで
  なければなりません。include/import/macro/set、ファイル・環境変数・
  プログラムへのアクセスはありません。本文は 1 MiB まで、入れ子 16 段、
  ループの反復 100,000 回、出力 4 MiB まで。添字はリテラルだけです
  （`vars.m["a"]` は可、`vars.m[vars.k]` は不可）。代わりに `items(vars.m)` を
  ループします。
- `with.vars` の値は `template.<name>` になります。`syntax: 1` では書いたとおりに
  渡され、中の `{{ ... }}` は評価されません（`validate` が警告）。テンプレート
  本文で `vars.*` / `facts.*` を使ってください。`syntax: 2` では、ほかの
  `with` の値と同じく評価されます。
- `with.vars` が定義していない `{{ template.<name> }}` は `validate` で失敗します
  （v1.16.0+）。

## ハンドラ

| `type` | フィールド | 動作 |
|---|---|---|
| `service`（既定） | `service`（systemd ユニット）、`action`（`restart` または `reload`） | ユニットの再起動または reload。 |
| `ca_trust`（v1.8.0+） | なし | OS 固定のツールでシステムの CA ストアを更新。root が必要。 |
| `command`（v1.8.0+） | `with: { program, args, timeout_seconds }` | 1 つのプログラム。絶対パス、静的な引数、シェルなし、1〜3600 秒。 |
| `plugin`（v1.15.0+） | `plugin`、`op` | 有効化したプラグインのハンドラ操作 1 つ（firewalld 0.3.0 の `reload`）。信頼ファイルで許可されている必要がある。 |

ハンドラは、途中で止まらなかった apply の最後に、宣言順に一度だけ、通知した
リソースが変更された場合にのみ実行されます。plan と audit は実行しません。
apply が失敗すると、実行されなかったハンドラへの通知は失われます。管理対象の
ユニット入力が変わると Sinter 自身が `systemctl daemon-reload` を実行します。
reload は再起動ではありません。

## `command` リソース

`command` は `program` を正確な `args` で実行します（シェルなし）。plan と
audit は実行しません（plan では `?`、audit では `NOT_AUDITABLE`）。apply の
たびに、ガード・偽の `when`・先行する失敗で止まらない限り再実行されます。

- `creates` / `removes` は実行前に確認される実行ガードです。
- `changed_when` はガード**ではありません**。成功した実行を changed とするか
  どうかを分類するだけです。`changed_when: "false"` でも毎回実行されます。
- 型付きのリソースがあればそれを優先します（`file_merge`、`sysctl`、
  `dnf_repository` など）。Sinter がサポートしない動作を得るために `command`
  リソースを提案してはいけません。サポートされていないと伝えます。`command`
  リソースはレシピの所有者が明示的に判断するものであり、その効果は人間が apply
  した後にしか分かりません。

## その他のトップレベルフィールド

- `env`: `package` と `command` リソースだけに渡す既定の環境変数（主にプロキシ）。
  `PATH`、`LANG`、`LC_ALL`、`HOME` は予約済み。
- `targets: { hosts: [...], groups: [...] }`: このレシピを実行してよい
  インベントリのホスト。`--inventory` では必須。`--host` やローカル実行では無視。
- `backup`: apply 前にターゲット上でコピーするパス（`sinter-backup-restore` 参照）。
- `plugins: [{ id, version }]`: Resource Plugins を有効化
  （`sinter-plugin-development` 参照）。
- リソースの `accept_risk: [rule, ...]`（v1.22.0+、`with` と並べて書く）: 閉じた
  規則についての管理者許可。`package-trust`（DNF・RPM・APT の設定でパッケージの
  署名検証や通信の検証を無効にする。`file`、`template`、`file_merge`、`ini_file`、
  `dnf_repository`）、`crypto-policy-weaker`（`crypto_policy`。`allow_weaker` の
  置き換え）、`writable-parent`（他のアカウントが書き込めるディレクトリを直接の親と
  するファイル全体の配置・削除、root の場合のみ。トップレベルの
  `allow_writable_parents` の置き換え）。リテラルの一覧だけで、ループの各アイテムに
  コピーされ、ハンドラには書けません。実行が `sinter plan|apply --accept-risk <rule>`
  も渡したときだけ効きます。plan は使うたびに示し、承認に結び付き、MCP とトンネルは
  拒否します。拒否を消すために付けないでください。その危険を引き受けるという
  レシピ所有者の明示の判断です。
- `probes:`（v1.18.0+）: 読むだけの閉じた観測。最大 64 個。`path` / `file` /
  `directory` / `symlink`（`path`。フィールド `kind`、`uid`、`gid`、`mode`、`size`、
  `mtime`、`empty`、`target`。`read: { max_bytes }` で `content`、`digest: true` で
  `sha256`。どちらも sensitive で `when` でだけ読める）、`package` / `service`
  （`name`）、`mount` / `free_space`（`path`）、`postgresql_data_dir`（`path`、
  `major_version`、`owner` / `group`。`state` は `absent` / `empty` / `initialized` /
  `version_mismatch` / `not_empty_unrecognized` / `bad_ownership` / `symlink` /
  `running`、ほかに `initialized`、`pg_version`。initdb は
  `probes.pg.state == "absent" || probes.pg.state == "empty"` で守り、`creates:` も
  残す）。probe はコマンドを実行しません。
  コマンド・シェル・argv の型はありません。リンクはたどりません。**普通の `plan` /
  `apply` / `audit` だけで使えます**: `plan --approval-request`、`apply --approval`、
  トンネルは probe のあるレシピを拒否します（`refused_until_approved_plan_binding`）。
  MCP のホストツールは target の `probe_paths` の中（既定は空で何も許さない。
  `package` / `service` の probe は常に拒否）、`when` の中だけで、`read` /
  `digest` なしで受け付け、probe の値を返しません。

## 厳格さ

- YAML のアンカー・エイリアス・マージキー・重複キー・非有限の浮動小数点数は
  拒否されます。TOML の日時も拒否されます。
- 重複した id、リソース id と同じハンドラ id、同じパスを管理する 2 つの状態
  リソースは拒否されます。
- `mode` は引用符付きの 4 桁 8 進数文字列（`"0644"`）です。
- パスは絶対パスです。親ディレクトリは既に存在し、信頼境界の検査に通る必要が
  あります（例外は `directory` の `parents: true`、v1.16.0+）。
- `package` にバージョン固定はありません。実際のパッケージ名を使います（dnf は
  provides のみの名前をインストール前に拒否し、実際のパッケージ名を示します）。

## 作成時のチェックリスト

1. 最小限から始め、求められたものだけを加えます。
2. 型付きリソースを使い、各フィールドを `sinter-resource-reference` で確認します。
3. 本物のシークレットをレシピに書きません。タイプが受け付けるなら
   `{ secret: <path> }` を使い、そうでなければ制限として伝えます。
4. パッケージが作るアカウントは宣言します（`creates_accounts`、v1.16.0+、または
   パッケージより前の `group` / `user`）。plan がそれに依存するものを保留できます。
5. 編集のたびに検証します（`sinter validate` または `sinter_validate_manifest`）。
   検証手段がなかった場合は、未検証であると伝えます。
