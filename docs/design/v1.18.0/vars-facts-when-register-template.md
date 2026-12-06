# v1.18.0 設計: 変数（環境別構成）、facts、個別状態取得、when、register、template

状態: **DESIGN（設計のみ）。実装なし、未承認。** 2026-12-04。改訂 R1（同日）: 独立
レビュー（CONDITIONAL GO。HIGH 1、MEDIUM 13、LOW 14、NOT VERIFIED 5）の指摘に対応した。
対応の一覧は末尾の §21。R1 の主な変更: Tunnel の apply の前提の訂正と、承認した plan を
資源ごとに拘束する新しい工程 AB1（§11.6）、Z-1 の単独の是正 Z0（§5.9、§17）、環境ファイルの
優先順位と環境・対象の対応の必須化（§5.4、§5.5）、ローカル承認の拘束（§5.8）、probes の
読み取りの範囲（§10.6）、PG1 を v1.18.0 に残す分割案（§17.4）、Owner の判断事項の追加（§18）。
改訂 R2（同日）: 再レビュー（CONDITIONAL GO。MEDIUM 1、LOW 8）の指摘に対応した。承認の経路で
plan のし直しのスナップショットを apply に引き継ぐ新しい工程 SR1（§11.8）と、それまでの拒否・
volatile な値の扱い・既知の残留（§11.7）を足した。対応の一覧は §21.2。
基準: branch `work/v1.18.0`、HEAD `2d5b173`。この文書は製品コードを変えない。
Owner の判断（2026-12-04）: §18 の判断事項に Owner の判断が出た（§18.1）。範囲は案 B+。
承認された工程は Z0、E0（と plugin の P2）だけで、V1 以降の実装は別の承認が要る。

関連: DESIGN.md §4.4、§6、§7、§8、§9、§10.4、§10.5、§11、§12〜§15、
§19.2〜§19.5、§26.4、§31、§40.5、§43.4、§49.5。ADR 0003、ADR 0005、ADR 0008。
`docs/design/v1.18.0/plugin-platform.md`（§9、§15.2）、
`docs/design/v1.18.0/provider-execution-model.md`（§4、§7）、
`docs/design/v1.18.0/discover-enroll-and-secrets.md`（§11、FR-061 との境界）。
将来機能台帳（project root の `SINTER_FUTURE_FEATURE_REGISTER.md`）: FR-002、FR-003、FR-034、
FR-037、FR-061。

Owner の要望の項目番号（C-018、C-019、C-025〜C-028）は、project root の競合調査台帳
（`SINTER_COMPETITIVE_RESEARCH_REGISTER.md` §5）に機能キーと照合の記録がある（R1 で確認。
初版では見落としていた）。この設計の各機能との対応は §2.16 に示す。各 C 項目が Owner の
Day1 / Day2 のどの事例から出たかは、その台帳でも未確認とされている（§20.3）。

読み方: §1 確認の区分、§2 既存の実装（ファイルと行番号）、§3 不足の一覧、§4 共通の
式と値の基盤、§5〜§15 機能ごとの設計、§16 Tunnel Apply と承認 digest のまとめ、
§17 工数・順序・分割案、§18 Owner の判断事項、§19 テストの横断方針、§20 確認の区分の
一覧と出典、§21 独立レビューへの対応表。

---

## 1. 確認の区分

| 区分 | 意味 |
|---|---|
| 確認済み | `2d5b173` のソースまたは DESIGN.md の本文を、この設計の作業で直接読んで確かめた |
| 推測 | ソースから導いたが、テストや実行で確かめていない |
| 未確認 | 出典を見つけられない、または実機・外部の挙動で、この作業では確かめられない |

報告書（`audit-artifacts/`、`project-records/` など）にだけ書かれている事柄は、確認済みに
数えていない。

---

## 2. 既存の実装（確認済み。`2d5b173`）

### 2.1 式の評価器（`src/expressions.rs`）

| 事柄 | 場所 | できること / できないこと |
|---|---|---|
| 値の表現 | `EvalVal`（5〜36 行） | `val: Option<Value>`（`None` が Unknown）と `sensitive` だけを持つ。Unknown の**理由**や「いつ分かるか」は持たない |
| 構文木 | `Expr`（91〜107 行） | `Or`、`And`、`Not`、`Cmp`、`Var`、`Fact`、`Register`、`Item`、`ResultField`、`TemplateVar`、リテラル。**メンバー参照、添字、`in`、関数、フィルタは無い** |
| 演算子 | `parse_or`〜`parse_cmp`（363〜405 行） | `== != < <= > >= && || !` と括弧。比較は連鎖しない（`a < b < c` は trailing tokens） |
| 名前の解決 | `resolve_ref`（429〜472 行） | `vars.<name>` はちょうど 2 要素、`registers.<name>.<field>` は 3 要素、`result.<f>`、`template.<n>` は 2 要素、`item` は単独。`facts.*` は任意の深さで `Facts::lookup` に渡す。**`vars.m.key`、`item.name`、`template.vhosts.0` のような構造の中への参照はできない**。裸の名前は拒否 |
| 字句 | `lex_ident`（306 行〜） | 識別子に `.` を含めて 1 トークンにする。添字の `[ ]` は字句に無い |
| 評価 | `eval_expr`（514〜632 行） | 未定義の変数は `undefined variable` エラー（548 行）。名前空間がその文脈で使えなければエラー |
| 比較 | `compare`（690〜728 行） | 同じ型どうし、整数と浮動小数点の数値比較、文字列の辞書順。リストとマップの順序比較はエラー。暗黙の型変換は無い |
| 三値論理 | `eval_and` / `eval_or`（740〜850 行） | DESIGN §7.7 の表どおりに Unknown を扱い、左から短絡評価する |
| 埋め込み | `eval_interpolated`（859〜898 行） | 文字列全体が 1 つの `{{ }}` なら型を保つ。埋め込みはスカラーだけ。Unknown が 1 つでもあれば結果全体が Unknown |
| 真偽の要求 | `eval_boolean`（1019〜1030 行） | `when` / `changed_when` は bool か Unknown でなければエラー（真偽値への暗黙変換なし） |
| register 参照の収集 | `collect_register_refs`（1033〜1061 行） | 直接の `depends_on` を要求する検査に使う |
| Jinja タグの拒否 | `unsupported_template_tag`（1105〜1155 行） | `{% %}` と `{# #}` を**検出して拒否するだけ**。解釈はしない |
| 上限 | — | 式の長さ、入れ子の深さ、評価の手数の上限は**無い**。`parse_not`（383 行）と括弧は再帰で、深さを数えない（§2.17 Z-2） |

テストは `#[test]` が 16 件（`src/expressions.rs` 内）。

### 2.2 レシピの変数（`src/document.rs`、`src/model.rs`）

- 宣言は `vars: { name: { value, sensitive, required } }`（DESIGN §4.4、§40.5）。`value` は
  必須で、型は既定値から決まる。`null` は拒否（`src/document.rs` 157〜162 行）。
- `required: true` の変数は、変数ファイルから値が来なければ exit 2
  （`src/model.rs` 2147〜2157 行）。`required` と `sensitive` の併用は拒否。
- 上書きは `Prepared::freeze_with`（`src/model.rs` 362〜396 行）: 宣言されていること、
  sensitive でないこと、**型名が既定値と同じこと**（整数と浮動小数点も別の型）を検査する。
  暗黙の型変換は無い。
- 変数の値はリテラルだけで、他の変数を展開しない（DESIGN §7.3）。

### 2.3 変数ファイル、project file、`recipe_vars`（`src/varsfile.rs`、`src/main.rs`）

- 形式: `version: 1`、`vars`（共通）、`groups.<g>`、`hosts.<h>`（`src/varsfile.rs` 1〜37 行）。
  1 MiB 以下、UTF-8、YAML / TOML。値は `null` 不可（383 行）、`{{ }}` は展開しない文字列。
- 優先順位（低→高）: レシピの既定値、`vars`、`groups`、`hosts`（DESIGN §19.5）。
  ホストが属する 2 つのグループが同じ変数に違う値を与えると、`hosts` が決めない限りエラー
  （グループの順序は何も決めない）。
- 複数ファイル: `merge_vars_files`（58〜77 行）。層ごとに後のファイルが勝つ。
  **リストとマップは丸ごと置き換え**、結合しない（DESIGN §40.5）。どの層のどの変数が
  どのファイルから来たかは `origins` に持つが、**メッセージ用だけ**（51〜52 行）。
- `overrides_for`（440〜481 行）がホストごとの値を作り、`VarOverrides` に層の名前を付ける
  （`src/model.rs` 279〜311 行。「診断用だけ」）。
- project file の `vars_files`、`--vars-file`（複数可）、`recipe_vars`（レシピごとの
  ファイル）、`strict_vars`、未知の名前の 4 段の判定（DESIGN §40.5、`src/main.rs`
  880〜1066 行付近）。
- 診断に値を出さない（DESIGN §19.5、`src/varsfile.rs` 16〜20 行）。
- **無いもの**: 環境（dev / stg / prod）の概念と `--env`、CLI からの変数の指定
  （`src/main.rs` に `--var` は無い）、bundle の変数（DESIGN §19.5「A bundle has no
  variables of its own」）、変数の解決結果と由来を表示するコマンド、型のスキーマ
  （列挙、範囲、形式、マップの項目）、秘密の変数（変数ファイルは sensitive を上書き不可）。

### 2.4 inventory（`src/inventory.rs`）

- hosts と groups だけ。入れ子のグループ、inventory の中の変数、動的 inventory、暗黙の
  `all` は無い（`src/inventory.rs` 33〜38 行、DESIGN §19.2）。
- 変数は変数ファイルから名前で参照する設計で、inventory は変数を持たない。

### 2.5 bundle（`src/bundle.rs`）

- 入れ子の bundle の展開、ラベル、上限（DESIGN §19.3）。bundle 自身は変数を持たない。
  `recipe_vars` のキーにラベルを使う（`src/bundle.rs` 560 行付近）。

### 2.6 facts（`src/facts.rs`、`src/engine.rs`）

- 構造体 `Facts`（`src/facts.rs` 6〜16 行）: `hostname`、`os_name`、`os_family`、
  `os_version`、`arch`、`os_id`。
- 式から読めるのは `Facts::lookup`（19〜44 行）の `hostname`、`os.name`、`os.family`、
  `os.version`、`os.version_major`、`arch` だけ。`os_id` は持っているが**式からは読めない**
  （13〜15 行のコメント「not (yet) a recipe fact」）。
- 収集は `gather_target_info`（`src/engine.rs` 1684〜1693 行）: `/bin/hostname`、
  `/bin/cat /etc/os-release`、`/usr/bin/uname -m` の 3 つの固定 argv。失敗は接続エラー
  （exit 3）で、個別の fact を「取得できない」とする仕組みは無い。
- 実行ごとに 1 回集め、変わらない（DESIGN §11）。取得時刻や取得元は記録しない。
- facts は識別子（パス、パッケージ名など）とレシピの構造に使えない（DESIGN §11、§36）。

### 2.7 when（`src/engine.rs`）

- 評価は依存の判定より先（803〜857 行）。結果は `Some(true)` / `Some(false)` / `None`
  （Unknown）/ エラー（`eval_condition`、1197〜1249 行）。
- false → `skipped_by_condition`。Unknown → plan では unknown（変更しない）、apply では
  「when evaluated to Unknown in apply; refusing to mutate」で失敗し fail-fast。
- **plan で when の評価がエラーになると、plan 全体が止まる**（812〜814 行の
  `return Err(SinterError::plan(...))`）。apply では失敗の結果を記録して止まる。
- when: false の資源に依存する資源は `blocked_by_dependency`（DESIGN §14）。
- sensitive な変数を参照する when は、資源全体の診断を伏せる（`src/model.rs` 3460〜3466 行）。
- 依存先の資源の**状態**（成功、変更、スキップ）を読む名前空間は無い。
- audit も `Engine::eval_condition` を使う（`src/audit.rs` 358〜359 行）。

### 2.8 changed_when（`src/resources.rs`）

- command だけ。`result.executed / exit_code / stdout / stderr / *_complete` を読む
  （DESIGN §10.4、`src/resources.rs` 3260〜3330 行付近）。Unknown / エラーは
  「実行は失敗、変更は possible」。

### 2.9 register

- **command だけ**（`COMMAND_FIELDS`、`src/model.rs` 4486〜4497 行）。
- 名前は全体で一意、ループの中では禁止、利用側は生成側を直接 `depends_on` に書く
  （`src/model.rs` 1216〜1320 行、DESIGN §10.5）。
- 値は `command_register_map`（`src/engine.rs` 1812〜1871 行）: `executed`、`exit_code`、
  `stdout`、`stderr`、`stdout_complete`、`stderr_complete`、`changed`、`execution`。
- plan では command を実行しないので register は Unknown（`src/resources.rs` 3086〜3090 行）。
  audit も Unknown（`src/audit.rs` 291〜296 行）。
- 取り込みの上限は `MAX_CAPTURE` = 1 MiB（`src/executor.rs` 9 行）。超えたり UTF-8 で
  なかったりすると `*_complete = false` で、その出力を式で使うとエラー
  （`src/expressions.rs` 590〜610、634〜668 行）。切り詰めた値を黙って使うことは無い。
- 入力のどれかが sensitive なら register 全体が sensitive（`register_eval`、
  `src/resources.rs` 8590〜8596 行、DESIGN §31.3）。
- register の値を出力に表示する箇所は `src/output.rs` に無い（grep で確認。表示経路の網羅は
  推測）。

### 2.10 ループ

- `loop` は**リテラルのリストだけ**（`src/document.rs` 667〜671 行、DESIGN §6）。
  `loop: "{{ vars.vhosts }}"` のように変数から作ることはできない。facts と register は
  ループの数と順序を変えられない。

### 2.11 template（`src/resources.rs`、`src/model.rs`）

- 描画は controller で行う（`run_template`、`src/resources.rs` 2881〜2990 行）。
  `{{ 式 }}` の埋め込みだけ（`eval_interpolated`）。テンプレート局所の値は
  `template.<name>`（resource の `with.vars`、リテラル）。
- `{% %}` と `{# #}` は読み込み時（`src/model.rs` 3492 行）と描画時
  （`src/resources.rs` 2935 行）の 2 回、検出して拒否する（DESIGN §26.4）。
  閉じが無い開きは平文として出力する（Elixir、Perl、`${#var}` との互換）。
- 本文の未宣言の変数は読み込み時に exit 2（DESIGN §49.5、FR-034 は実装済み・未公開）。
- **本文の大きさの上限が無い**: 読み込み時（`src/model.rs` 3476 行）も描画時
  （`src/resources.rs` 2912 行）も `std::fs::read_to_string` で読む（§2.17 Z-3）。
- マップやリストを埋め込むとエラー（スカラーだけ）。if、for、フィルタ、既定値、
  コメント、空白の制御は無い。

### 2.12 secret（age）

- `src/secrets.rs`（age 0.13.0 の固定版、`Cargo.toml` 26〜30 行）、
  `src/secret_source.rs`（参照の形、閉じ込め、復号の入口）。
- 参照できる場所は `content: { secret: <相対パス> }`（file）、`password_hash`（user、
  `src/accounts.rs` 133 行）、PostgreSQL ロールのパスワード（`src/pgrole.rs` 246 行）、
  plugin の `secret` 種別のフィールド（`src/plugin/fields.rs` 242 行。P1 では受け口なし）。
- **変数とテンプレートでは使えない**（FR-061: PROPOSED）。

### 2.13 Tunnel Apply と承認 digest（`src/operate/`）

- 依頼（`Request`、`src/operate/request.rs` 50〜61 行）は、レシピの本文と**変数ファイル
  1 つ**の本文をそれぞれ SHA-256 付きで持つ。
- 承認の本文（`src/operate/approve.rs` 270〜300 行）: `recipe_set`
  （名前と `normalized_sha256`）、`vars_digest`（変数ファイルの SHA-256）、ホストごとの
  `model_digest`、資源ごとの `change_digest`、`policy_digest` など。キーの集合は固定
  （`body_shape`、340〜365 行）。
- `model_digest`（`src/operate/plan.rs` 69〜98 行）は資源の `with` を**展開前の文字列の
  まま**含み（43〜63 行の `desired`）、変数の値そのものは含まない。変数の値は
  `vars_digest`（ファイルの本文）と、plan の結果（`observed` の diff）を通して承認に
  結び付く。
- 承認者と runner はレシピと変数の本文から model を作り直して比べる
  （`load_for_host`、`src/operate/plan.rs` 236〜268 行）。
- **apply 中の照合（R1 で訂正。H-1、L-1）**: Tunnel の runner は、まず `Mode::Plan` の
  Engine をホストごとに作り、読み取りだけの plan をし直して、承認した plan とホスト全体の
  canonical JSON で丸ごと比べる（`src/operate/runner.rs` 821〜864 行）。資源ごとの
  `change_digest` の比較（853 行付近）は、不一致を報告する一覧を作るためだけに使う。
  その後、`Mode::Apply` の**別の** Engine と別の `options` を作って `engine.run()` する
  （937〜951 行）。承認した plan は apply の Engine に渡されない（`src/engine.rs` に
  approval への参照は無い）。DESIGN §43.4 の手順 4 の「資源の番で change digest を計算し
  直す」は C / R の資源だけが対象で、Tunnel では C / R の型は拒否されている
  （`src/operate/policy.rs` 493〜509 行）。したがって今の拘束は、**plan のし直しの時点の
  ホスト全体の一致**であり、そこから apply の各資源の変更までの間に状態が変われば、
  照合されないまま実行されうる。今の型では窓は短いが、この設計の値（§11.3 の取り直し、
  `registers.*`、`resources.<id>`）は apply の途中で変わるので、§11.6 の AB1 で塞ぐ。
- ローカル承認（`sinter approve` と `apply --approval`、DESIGN §43.4）は、DESIGN の本文では
  「同じ接続で plan を計算し、承認と比べる」もので、資源ごとの照合はやはり C / R の資源
  だけである（DESIGN の本文で確認。ローカル承認の apply のコードの構造は、この作業では
  追っていない: 推測）。content digest（`src/risk/engine.rs` 1231〜1248 行）は `with` を
  展開前の文字列として持ち、変数の値は diff を通してだけ拘束される。
- Tunnel では `command`、`source`（template を含む controller のファイル読み取り）、
  `include`、secret の参照、plugin、sensitive な資源が拒否される（`src/mcp.rs` 410〜478 行、
  `src/operate/policy.rs` 494 行）。したがって**register（command だけ）と template は
  現在 Tunnel では使えない**。

### 2.14 plugin 展開の式（`src/plugin/expand.rs`、plugin-platform §15.2）

- P1 の暫定制約 2: 展開する型の plugin 資源の値はリテラルだけで、`{{ }}` は
  `schema_refused`。§9 の `{{ outputs.<recipe>.<id>.<field> }}` と衝突しており、
  展開の時点と承認 digest の再設計を伴う Owner 判断として残っている。
- **この設計はこの制約を緩めない**（§14.10、§18 の判断事項に含めない）。

### 2.15 provider の outputs（`provider-execution-model.md` §4）

- `Value = Known(v) | Unknown { reason, known_after: <node id> }`。Unknown を具体的な値と
  して読むアクセサは無い。known-at の区分 `plan` / `apply` / `observe`。出力は秘密を
  含まない。change digest は参照式と生成ノードの id を含み、まだ無い値を含まない。

### 2.16 DESIGN と台帳の照合

| 出典 | 内容 | この設計との関係 |
|---|---|---|
| DESIGN §4.4 | 「There is no override precedence in v0.1」 | §19.5 と §40.5 で層が入った。§5 はその層を延長する |
| DESIGN §7.2、§7.3 | 演算子と名前空間の閉じた一覧 | §4 で拡張する。v0.1 の文言の改訂が要る |
| DESIGN §11 | facts は 5 つで、実行中は不変 | §8、§11 で拡張。不変の原則はスナップショットとして残す |
| DESIGN §26.4 | template は `{{ }}` だけ | §14 で opt-in の制御構文を足す |
| FR-034 | template 本文の未定義変数 | 実装済み（未公開）。§14 はこの検査を制御構文にも広げる |
| FR-061 | secret を template と vars で | PROPOSED。§7 が設計する |
| FR-002 | Command Audit 段階 2: Core が定める固定形の Probe（`observe_postgresql` と同じ形の検査） | F3 の probes は FR-002 の「Core が定める固定形の観測」を、`when` / `with` で使う形で**一部**満たす。FR-002 の目的（command の効果を audit で検査する、FR-001 の段階 2）は満たさない。F3 の probe の型を FR-002 が再利用できるよう、型の enum を共有の場所に置く。FR-002 の状態は変えない（台帳の更新は別の作業） |
| FR-003 | apply の直後に期待状態を検証する | この設計の範囲外。R1 の `result.*`（変更の後の検証の結果）は、資源自身の検証の結果を見せるだけで、FR-003 の新しい検証の意味を足さない |
| FR-037 | plan で実行してよい読み取り専用の command | **採らない**。任意の command を probe や facts にしない（Owner の要件）。F3 は閉じた型だけ |
| discover 設計 §11、§15 | FR-061 には触れないと明記 | §7 は discover の全体暗号化とは別の経路 |

競合調査台帳 §5 の C 項目との対応（台帳の照合は確認済み。対応はこの設計の判断）:

| C 項目 | 機能キー（台帳） | この設計 |
|---|---|---|
| C-018 | `template.engine` | T1（§14） |
| C-019 | `vars.environment_layers` | Z0、V1、V2、V3（§5〜§7） |
| C-025 | `facts.extend` | F1、F2（§8、§9） |
| C-026 | `expr.when` | E0、W1（§4、§12） |
| C-027 | `facts.refresh` | F4、AB1（§11） |
| C-028 | `state.explicit_fetch` | F3、R1（§10、§13）。台帳が関係に挙げる FR-037 は採らない |
| C-013 | `time.chrony.verify_sync`（chrony の同期の確認） | v1.18.0 では入れない。F3 の型の将来の候補（`chrony_sync`: `chronyc -n tracking` の固定 argv の解析）として記録する。FR-002 / FR-003 との関係が深いので、その設計と一緒に決める |

### 2.17 調査で見つけた事柄（設計の前提として報告する）

| ID | 内容 | 区分 | 重さ |
|---|---|---|---|
| Z-1 | Tunnel の model 作成は `vf.overrides_for(&declared, host, &[])`（`src/operate/plan.rs` 262 行）で、**変数ファイルの `groups` 層を黙って無視**し、宣言されていない名前も黙って捨てる（`src/varsfile.rs` 446〜481 行）。CLI の静的ゲートの検査（層ごとの型、宣言されていない名前、すべての層での sensitive の上書きの禁止、グループの衝突。DESIGN §19.5）は Tunnel では行われない。使われる値（`vars` と `hosts.<target>`）は `freeze_with` で検査される。依頼の作成、承認者、runner は同じ本文から同じ関数で model を作るので値は決定的で、承認の迂回ではない。実害は、安全上の設定を `groups` に書いても黙って適用されず、plan が「変更なし」に見えて承認者が誤解しうること、誤記の黙殺、`groups` の sensitive・型の誤りが拒否されないこと（完全性と監査可能性） | コードは確認済み。影響の評価は独立レビュー §3 と一致 | **MEDIUM**（R1 で改めた）。§5.9 の Z0 で、V1 と切り離して先に fail-closed にする |
| Z-2 | 式の構文解析に深さの上限が無い（`parse_not`、`src/expressions.rs` 383〜390 行と括弧の再帰）。到達経路には、レシピと公開済みのレシピのほかに、**MCP の読み取り専用のツールが AI から受け取る最大 4 MiB の manifest**がある（`src/mcp.rs` 52、204 行。読み込み時に `when` を構文解析する、`src/model.rs` 2305〜2318 行）。`!` を大量に並べた `when` で `sinter mcp` のプロセスがスタックを使い切って異常終了するおそれがある（可用性。読み取りだけ）。深い `Box<Expr>` の木の drop の再帰も同じ | 推測（実行していない） | **LOW〜MEDIUM**（R1 で改めた。プロンプトインジェクションを受けた AI から到達しうる）。§4.6 の深さの上限を、E0 の他の作業に依らず最初に入れる（§17.2） |
| Z-3 | template 本文の読み込みに大きさの上限が無い | 確認済み | LOW。§14 で上限を入れる |

---

## 3. 不足の一覧（既存でできることは除いた）

| # | 不足 | 既存で代替できるか | 対応 |
|---|---|---|---|
| G-1 | 環境（dev / stg / prod）の層と `--env` | 部分的に可: project の `vars_files` を環境ごとに切り替えれば近いことはできるが、環境名がどこにも記録されず、未指定を検出できない | §5 |
| G-2 | bundle の変数 | 不可（DESIGN §19.3） | §5 |
| G-3 | CLI からの明示的な変数の指定 | 不可 | §5 |
| G-4 | 変数の由来の表示 | 不可（`origins` はメッセージ用だけ） | §5 |
| G-5 | 型のスキーマ（列挙、範囲、形式、リストの要素型、マップの項目）、`type` だけの宣言 | 型名の一致だけ可 | §6 |
| G-6 | 値が無いことを表す任意の変数と、安全な既定値 | 不可（null 不可、未定義はエラー） | §4、§6 |
| G-7 | マップの中、リストの要素、`item` の項目への参照 | 不可 | §4 |
| G-8 | `in`（リストの要素、マップのキー）、既定値の演算子 | 不可 | §4 |
| G-9 | age で暗号化した変数 | 不可（FR-061） | §7 |
| G-10 | facts の拡充（os.id、kernel、CPU、メモリ、swap、仮想化、コンテナ、起動方式、uptime） | 不可 | §8 |
| G-11 | 追加の facts（ネットワーク、ストレージ、SELinux / AppArmor、Secure Boot、再起動の要否） | 不可 | §9 |
| G-12 | 個別の状態の取得（ファイル、ディレクトリが空か、symlink、パッケージの版、サービス、マウント、空き容量、DB の初期化状態） | 部分的に可: command の `creates` / `removes` は「パスがあるか」だけを、実行の直前に、symlink を辿らずに調べる（DESIGN §10.6） | §10 |
| G-13 | facts の取得時刻・取得元の記録、個別の取得失敗、変更後の無効化、再取得 | 不可 | §11 |
| G-14 | when の結果の 4 区分（true / false / unknown / error）の記録と理由 | 部分的に可: 三値は既にある。理由と、plan でのエラーの扱いが無い | §12 |
| G-15 | 依存先の資源の状態を when で読む | 不可 | §12 |
| G-16 | command 以外の register（構造化された結果、観測だけの結果） | 不可 | §13 |
| G-17 | register の取り込みの上限を利用者が狭める | 不可（1 MiB 固定） | §13 |
| G-18 | template の if / for / コメント / 空白の制御 / フィルタ / 既定値 / マップの参照 | 不可（明示的に拒否） | §14 |
| G-19 | PostgreSQL の initdb の安全な状態の区別と TOCTOU 対策 | 部分的に可: `creates: .../PG_VERSION` の guard（`examples/bundles/postgresql-pgdg17/04_initdb.yaml`）。空でない未初期化のディレクトリ、版の不一致、所有者の異常、symlink を区別しない | §15 |
| G-20 | 承認に「環境」と「変数の解決結果」を明示的に結び付ける | 部分的に可: 変数ファイル 1 つの SHA-256 | §16 |

重複を避けるために**作らない**もの: 既にある三値論理と短絡評価、型名の一致の検査、
未知の変数名の 4 段の判定、`required`、層ごとのファイルの合成（§5 はこれに乗る）、
`creates` / `removes` の guard、`MAX_CAPTURE` と `*_complete` の規則、sensitive の伝播、
FR-034 の検査、`unsupported_template_tag` による既定の拒否（opt-in しない template では
そのまま残す）。

---

## 4. 共通の基盤 E0: 値と式

各機能は E0 の上に乗る。E0 だけで完結する開発項目とし、ほかの機能の前に入れる。

### 4.1 値の表現

`EvalVal` を次のように広げる（内部表現。`val: Option<Value>` の意味は保つ）。

```text
EvalVal = Known { value, sensitive, provenance? }
        | Unknown { reason, known_after?, sensitive }
        | Absent  { what }            # 任意の変数・マップに無いキー・範囲外の添字（null とは別）
reason  = register_not_run | apply_time_value | fact_unavailable{fact, cause}
        | probe_unavailable{probe, cause} | probe_stale{probe} | output_unknown{node}
```

- **Unknown は具体的な値として読めない**（provider-execution-model §4.2 と同じ規則）。
  Unknown を含む比較は Unknown、`&&` / `||` は DESIGN §7.7 の表のまま。
- **Absent は null ではない**。Absent を比較・埋め込み・演算に使うとエラー
  （`absent_value`、無いキー・範囲外の添字では `missing_key` / `index_out_of_range`）。
  読めるのは `defined(x)`、`x ?? y` だけ（§4.3）。Absent は評価器の内部だけにあり、
  公開の `EvalVal`（`val: None` = Unknown）には出ない（E0 の実装。DESIGN §7.9）。
- `provenance` は変数の由来（§5.7）と facts の取得元（§11.2）を運ぶ。表示用で、比較の
  結果には影響しない。
- `known_after` は provider の outputs（`<node>.<output>`）と register（`<resource id>`）の
  両方で使う同じ型。

### 4.2 参照の構文

```text
ref     := root ( "." ident | "[" index "]" )*
root    := vars.<name> | facts.<path> | probes.<name> | registers.<name>
         | resources.<id> | item | result | template.<name> | <loop variable>
index   := 整数リテラル | 文字列リテラル
```

- `vars.vhosts[0].server_name`、`vars.limits["nofile"]`、`item.name`、
  `template.backends[1].addr` を読めるようにする。
- 字句は `[ ]` を独立のトークンにし、`.` は `]` の直後（空白なし）に続く `.name` の
  ときだけ独立のトークンにする。それ以外の `.` は今のとおり識別子に含める（E0 の実装。
  受け付ける参照の集合は上の文法と同じで、`vars . x` のような空白入りの形は今のとおり
  拒否する。`(式).x` と `length(x)[0]` は書けない。添字は参照の後だけ）。今の
  `facts.os.family` などはそのまま解釈できる。
- 存在しないキー・範囲外の添字は **Absent** で、`defined()` と `??` 以外で読むと
  **エラー**（`missing_key` / `index_out_of_range`）。黙って null にしない。安全に読むには
  `in`、`defined()` か `??` を使う。Absent は参照の連鎖の残りでも Absent のまま。
- 型の違う参照（スカラーに `.x`、マップに `[0]`）はエラー（`type_error`）。
- `outputs.<recipe>.<id>.<field>` は**予約語**として字句に入れるが、E0 では
  「not available in this version」のエラーにする。provider と plugin の設計
  （plugin-platform §15.2 の 2）が決まってから有効にする。

### 4.3 演算子と関数（閉じた一覧）

| 構文 | 意味 | 型の規則 |
|---|---|---|
| `x in list` | 要素の等値（`compare` の Eq と同じ規則） | 右がリストでなければエラー |
| `"k" in map` | キーの存在 | 左が文字列、右がマップ |
| `"s" in str` | 部分文字列 | 両方が文字列 |
| `x not in y` | `!(x in y)` | 同上 |
| `x ?? y` | `x` が Absent か null なら `y`。それ以外は `x`。`x` が Unknown なら Unknown、エラーならエラー | `y` の型は問わない（結果の型は利用側が検査する） |
| `defined(x)` | Absent でなければ true。Unknown なら Unknown | 引数は参照だけ |
| `length(x)` | リスト・マップの要素数、文字列の Unicode スカラー数 | ほかはエラー |
| `x is null` / `x is not null` | null の判定（Absent はエラー） | — |
| `lower(s)`、`upper(s)`、`trim(s)` | 文字列 | 文字列以外はエラー |
| `starts_with(s, p)`、`ends_with(s, p)` | 文字列 | 同上 |
| `version_compare(a, op, b)` | 数字を `.` で区切った版の比較（RPM / dpkg の版の完全な規則ではない） | 形式外は `invalid_version` エラー |
| `keys(m)`、`values(m)`、`items(m)` | キーの辞書順で決定的 | マップだけ |

- 算術（`+ - * /`）は入れない。文字列の連結は埋め込みで足りる。必要なら Owner 判断
  （§18 OD-E2）。
- **真偽値への暗黙変換は入れない**（DESIGN §7.5 を保つ）。`when: vars.list` は
  エラー。`when: length(vars.list) > 0` と書く。
- **型の暗黙変換は入れない**。`"8080" == 8080` はエラー（今と同じ）。
- 利用者定義の関数は入れない。

### 4.4 名前空間の可用性（文脈ごと）

| 名前空間 | 静的（識別子・構造） | 変数の既定値 | when | with の値 | changed_when | template 本文 |
|---|---|---|---|---|---|---|
| `vars` | 可（今と同じ） | 不可（変数は他の変数を展開しない） | 可 | 可 | 可 | 可 |
| `facts`、`probes` | **不可**（DESIGN §11 を保つ） | 不可 | 可 | 可（識別子以外） | 可 | 可 |
| `registers`、`resources` | 不可 | 不可 | 可（直接依存） | 可（直接依存） | 可 | 可（直接依存） |
| `item` | ループの中 | 不可 | 可 | 可 | 可 | 可 |
| `result` | 不可 | 不可 | 不可 | 不可 | 可 | 不可 |
| `template`、ループ変数 | 不可 | 不可 | 不可 | 不可 | 不可 | 可 |

### 4.5 評価結果の 4 区分

`when`、`changed_when`、テンプレートの `if` の評価結果を次の 4 つに分け、結果の記録
（JSON の `condition`）に残す。

| 区分 | 例 | plan | apply |
|---|---|---|---|
| `true` | — | 続ける | 続ける |
| `false` | — | `skipped_by_condition` | `skipped_by_condition` |
| `unknown` | register が未実行、fact が取得できない、probe が古い | unknown（変更しない）と理由 | **変更の前に失敗**（fail-fast） |
| `error` | 型の誤り、存在しないキー、Absent の比較、上限超過 | §12.4 | 失敗（fail-fast） |

取得できなかったことは `unknown`（理由 `fact_unavailable` など）で、**false にしない**。

### 4.6 上限

| 対象 | 上限 | 超えたとき |
|---|---|---|
| 式の文字列 | 4 KiB | `expression_too_long`（読み込み時、exit 2） |
| 構文の入れ子の深さ（括弧、`!`、参照の連鎖） | 32 | `expression_too_deep`（読み込み時） |
| 1 回の評価の手数（ノード訪問） | 10,000 | `evaluation_limit`（実行時の error） |
| 1 回の読み込み・1 ホストの 1 回の実行（plan / apply / audit）全体の評価の仕事量（手数 + 比較・走査・構築・複製する値のノード数 + 文字列 8 バイトごとに 1） | 20,000,000 | `evaluation_limit`（読み込み時なら exit 2、実行時の error）。E0 の独立監査 M-1 で追加。参照は値を複製しない（借用） |
| `in` の右辺の要素数 | 値の上限（§6.3）に従う | — |

深さの上限は、構文解析の**再帰に入る前**に数える（再帰の深さの引数を持つ）。字句の段階でも、
開き括弧と `!` の連続を数えて 32 を超えたら止める。上限で木の深さが 32 以下に保たれるので、
`Box<Expr>` の drop の再帰も有界になる。この上限（Z-2 の是正）は E0 の最初の作業とし、
MCP の manifest の経路（§2.17 Z-2）を含む回帰テストを付ける: 100 万個の `!`、100 万組の
括弧、深さ 32 と 33。

### 4.7 秘密の扱い

- 今の伝播（DESIGN §31.3）を保つ: 参照した値のどれかが sensitive なら結果も sensitive。
  `in`、`??`、`length` の結果も同じ。
- `ExprError::category`（`src/expressions.rs` 43〜73 行）に新しいエラーの区分を足し、
  sensitive なときは区分だけを出す。キーの名前も、sensitive な値の構造から取ったもの
  なら伏せる。

### 4.8 互換性

- 今の式はすべて同じ意味で受け付ける（字句の変更は `vars.x` / `facts.os.family` /
  `registers.r.f` を同じ木にする）。DESIGN §7.3 の `registers.<name>.<field>` は
  `registers.<name>.<field>` のまま有効で、`registers.<name>["field"]` も同じ意味になる。
- `in`、`not`、`is`、`defined` などは新しい予約語になる。今の構文では裸の名前が拒否
  されるので、既存のレシピで衝突するものは無い（推測。shipped examples での確認を
  テストに含める）。

### 4.9 テスト計画

- 正例: 参照の各形、`in` の 3 種、`??` の Absent / null / Unknown / error、関数の各型。
- 負例: 範囲外の添字、無いキー、スカラーへの `.x`、Absent の比較、真偽値への暗黙変換、
  型の暗黙変換、`outputs.*`（予約）、裸の名前、上限の超過（深さ 33、長さ 4097、手数）。
- 境界: 深さ 32 ちょうど、空のリスト / マップ、Unicode のキー、`-0`、浮動小数点の比較。
- 互換: shipped examples と既存のテスト（`src/expressions.rs` の 16 件、`src/model.rs`）が
  無変更で通ること。プロパティテスト: 旧パーサーで受け付けた式は新パーサーで同じ値に
  なる（ランダム生成の式で比較）。
- 秘密: sensitive な値に対する各エラーのメッセージに値・キーが出ないこと。

### 4.10 工数と依存

4〜6 人日。依存なし。完了条件: §4.9 が通り、DESIGN §7 の改訂文が書かれていること。

---

## 5. V1 変数の層、環境別構成、CLI の指定、由来

### 5.1 既存の実装

§2.2〜§2.5。層（既定値、`vars`、`groups`、`hosts`）、複数ファイルの合成、
`recipe_vars`、`strict_vars`、未知の名前の判定は既にある。

### 5.2 不足

G-1〜G-4、Z-1。

### 5.3 構文（案）

project file（`sinter.yaml`）に `environments` を足す。

```yaml
version: 1
recipe_paths: [./recipes]
environments:
  dir: ./environments          # 既定値 ./environments
  names: [dev, stg, prod]      # 閉じた一覧。これ以外の --env はエラー
  common: common               # 省略可。environments/common.yml を全環境の土台にする
  bind:                        # 省略可。環境ごとの inventory を固定する
    dev:  { inventory: ./inventories/dev.yaml }
    stg:  { inventory: ./inventories/stg.yaml }
    prod: { inventory: ./inventories/prod.yaml }
```

環境ファイル `environments/{common,dev,stg,prod}.yml` は**今の変数ファイルの形式
（`version: 1`、`vars`、`groups`、`hosts`）そのまま**にする。新しい形式は作らない。

bundle に変数を足す（既定値だけ。宣言はレシピ側）。

```yaml
version: 1
name: web-stack
vars:                    # bundle の既定値。メンバーのレシピが宣言している変数だけ
  app_port: 8080
recipes: [common.yaml, nginx.yaml]
```

CLI:

```text
sinter plan  site --env stg
sinter apply site --env stg --var app_port=8081 --var 'vhosts=[{name: a}]'
sinter vars explain site --env stg [--host web01] [--format json]
```

### 5.4 優先順位（低 → 高）と合成の規則

| 順 | 層 | 由来の表示（`layer`） |
|---|---|---|
| 1 | レシピの既定値（`vars.<n>.value`） | `recipe <file>` |
| 2 | 入れ子の bundle の `vars`（内側 → 外側の順に上書き。一番上の bundle が最も強い） | `bundle <label>` |
| 3 | 変数ファイルの各層（下の表の順でファイルを並べ、今の規則で層ごとに合成） | `<file>: vars` / `groups.<g>` / `hosts.<h>` |
| 4 | `--var`（CLI） | `command line` |

3 のファイルの並び（低 → 高）: `environments/<common>`、`environments/<env>`、project の
`vars_files`（または `recipe_vars` のそのレシピのファイル）、`--vars-file`。層の規則
（`vars` < `groups` < `hosts`、層ごとに後のファイルが勝つ）は変えない。

**環境ファイルと他のファイルの衝突（R1 で追加。M-3）**: 上の並びのままでは、project の
`vars_files` の共通の層の `db_host: dev-db` が、`environments/prod.yml` の共通の層の
`db_host: prod-db` に prod でも黙って勝つ。環境別の構成で最も避けたい取り違えなので、
次の規則を推奨の案とする（§18 OD-V8）。

- **(b) 推奨**: 同じ変数名を、環境ファイル（共通か環境）と、それより後のファイル
  （`vars_files`、`recipe_vars`、`--vars-file`）の**同じ層**（`vars`、同じ `groups.<g>`、
  同じ `hosts.<h>`）に書いたら、exit 2（`environment_value_shadowed`）。暗黙の勝ち負けを
  作らない。違う層どうし（環境ファイルの `vars` と `vars_files` の `hosts.<h>`）は、今の層の
  規則で決まり、`vars explain` と plan の text に「環境ファイルの値を負かした層」を出す。
  環境ファイルの共通（`common`）と環境（`<env>`）の間は、今の規則どおり後者が勝つ
  （これは意図した上書き）。
  **(b) の残留（R2 で明記。RN-L6）**: (b) は同じ層だけを対象にするので、環境ファイルの
  `vars` の `db_host: prod-db` が、project の `vars_files` の `groups.<g>` や `hosts.<h>` の値に
  負ける形は、表示はされるがエラーにならない。同じ種類の取り違えなので、OD-V8 に選択肢
  (b+) を足した: 「違う層でも、環境ファイルの値を後のファイルが負かすときは exit 2」。(b+) では、
  ホストごとの意図した上書きは環境ファイル自身の `hosts.<h>` に書く。どちらを選ぶかは Owner の
  判断。(b) を選んだ場合、この形は既知の残留として残る。
- (a) 環境ファイルを一覧の最上位に置く: `--vars-file` の一時的な上書きが環境に負ける。
- (c) 今の並びのまま、負かした層を必ず表示する: 表示を見落とすと取り違えが残る。

規則（今の規則を保ち、明文化する）:

- 値は**丸ごと置き換え**。リストもマップも結合しない（`merge` という演算子は作らない）。
- **型は宣言と完全に一致**（整数と浮動小数点も別）。暗黙の変換をしない。
- 2 つのグループが違う値を与える衝突は、今と同じくエラー（`hosts` が決めれば可）。
- bundle の `vars` のキーは、メンバーのどれかのレシピが宣言していなければエラー
  （bundle は宣言を作らない）。型はそのレシピの宣言と一致。sensitive は上書き不可。
- `recipe_vars` と環境の併用: 環境ファイルは**すべてのレシピ**に適用される土台なので、
  `recipe_vars` と併用できる（`recipe_vars` のファイルは環境ファイルより強い）。
  これは今の「`recipe_vars` と `vars_files` は併用不可」とは別の規則なので、Owner 判断
  （§18 OD-V3）。推奨は「併用可、環境ファイルは全レシピ共通の土台」。

### 5.5 `--env` の規則（fail-closed）

- project file に `environments` があるとき、`plan`、`apply`、`audit`、
  `validate --vars-file`（と、environments のある project の `validate` の変数の検査）は
  **`--env` が必須**。無ければ exit 2（`environment_required`）。**既定の環境は
  作らない**。prod にも dev にもフォールバックしない。
- **環境と対象の対応は必須（R1 で変更。M-4）**: `environments` があるとき、`names` の
  すべての環境に `bind.<env>.inventory`（または `bind.<env>.inventories` の一覧）が無ければ、
  project file の読み込みで exit 2（`environment_unbound`）。これで `--env prod --inventory
  dev.yaml` のような取り違えを接続の前に止める（下の規則）。`bind` を任意にする案は
  §18 OD-V4 の選択肢として残す。
- `names` に無い名前は exit 2。ファイルが無い、読めない、§40.1 のファイル規則に反する
  ものも exit 2。
- `environments` が無い project で `--env` を指定すると exit 2（黙って無視しない）。
- `bind.<env>.inventory` があるとき、`--env` がその inventory を選ぶ。`--inventory`
  を同時に指定して別のファイルを指すと exit 2。`--host` は `bind` がある環境では
  exit 2（inventory に無いホストに、環境の値を当てない）。selector の名前も、その
  inventory のホストでなければならない。
- 環境の名前は plan / apply / audit の出力（text の `environment:` 行、JSON の
  `resolved.environment`）と run record に必ず記録する。

### 5.6 CLI の `--var`

- 形式: `--var NAME=VALUE`。`VALUE` は YAML の flow 形式の 1 つのリテラルとして、変数
  ファイルと同じ専用パーサー（値を診断に出さないもの、`src/varsfile.rs` 16〜20 行）で読む。
- 型は宣言と完全に一致しなければエラー。`--var port=8080` は整数、`--var
  'name="8080"'` は文字列。**文字列への暗黙変換をしない**。エラーは「変数 port は
  string で、integer が与えられた」と型だけを示し、値を出さない。
- sensitive な変数、秘密の変数（§7）は `--var` で与えられない（シェルの履歴に残る）。
- 宣言されていない名前は、`strict_vars` に関わらず exit 2（CLI で書いた名前は誤りの
  可能性が高い）。
- 最大 64 個、1 つ 64 KiB。同じ名前の繰り返しは exit 2。
- Tunnel の依頼には `--var` に当たるものを入れない（§5.9）。

### 5.7 由来（provenance）

- `sinter vars explain <recipe|bundle> --env <e> [--host <h>|--inventory ...]`: 接続しない。
  静的ゲート（DESIGN §19.5）と同じコードで、実行ごとに各変数の次を示す。
  - 最終の値（sensitive・秘密なら `<redacted>`）、型
  - 決めた層とファイル（パスとファイルの SHA-256）
  - 上書きされた層の連鎖（値は出さず、層とファイルだけ）
  - `--var` で与えた変数の印
- plan / apply / audit の JSON に `variables` を足す（実行ごと）: `environment`、
  `resolved_vars_digest`（§5.8）、各変数の `name`、`type`、`layer`、`file`、`file_sha256`。
  **値は含めない**（非 sensitive の値は今も diff に出るが、ここで新たに一覧にしない。
  値を見たいときは `vars explain`）。text は `vars: environment stg, 23 variable(s),
  digest sha256:…` の 1 行。
- 既存の `VarOverrides` の「layer は診断用だけ」は保つ。由来は表示のための別の構造に
  持ち、sensitive の判定に使わない。

### 5.8 解決結果の digest

実行（レシピ, ホスト）ごとに:

```text
resolved_vars_digest = SHA-256( canonical JSON {
  environment, recipe_label,
  vars: [ { name, type, layer, file_sha256?, value | value_hmac } ... 名前順 ] } )
```

- 非 sensitive の値はそのまま、sensitive・秘密の値は CLI ではコントローラの鍵の
  HMAC（DESIGN §43.4 の HMAC と同じ扱い）。Tunnel では sensitive な資源が拒否されるので、
  sensitive な変数が使われるレシピは Tunnel に乗らない（§16）。
- `apply --expect-vars-digest <hex>`: 一致しなければ接続前に exit 2。plan で見た解決結果と、
  apply の解決結果が同じであることを CLI でも確かめられる。承認の無い CLI の apply では任意
  （`--var` を使う apply で必須にするかは §18 OD-V10）。
- **ローカル承認の経路（R1 で追加。M-5）**: ローカル承認（DESIGN §43.4、`sinter approve` と
  `apply --approval`）の content digest（`src/risk/engine.rs` 1231〜1248 行）に、
  `environment` と実行ごとの `resolved_vars_digest` を入れる。`--approval` を指定した apply は、
  接続の前に、今の `--env`・ファイル・`--var` から作り直した `resolved_vars_digest` と環境名を
  承認と照合し、違えば exit 2（`approval_vars_mismatch`）。照合は必須で、省略できない。
  これで、承認の後に `--env` や `--var` を変えて、diff に出ない値（変更なしになる資源の値など）
  を差し替えることを止める。ローカル承認の content digest は HMAC（鍵つき）なので、sensitive な
  変数の HMAC を入れてよい。
- **LOW-3 段階 1（2026-12-05、OD-L3-1〜8）**: V1 の実装は上の照合を V1 オプション（`--env`・`--var`・
  `--expect-vars-digest`）を使った実行だけに入れていた（AUDIT-V1 L-3）。段階 1 で、**すべての**ローカル承認が
  変数を拘束するようにした: 環境、全変数（使われない変数・sensitive を含む）の型・由来（`layer`、`file_sha256`）・
  値（入れ子にも型の札を付ける `src/canonical.rs` の正規形）、参照したすべての変数ファイル・環境ファイルの
  SHA-256。変数が無い実行も空集合を拘束する。digest はすべて controller の鍵の HMAC。依頼・記録の schema は
  `sinter-approval-request/2`・`sinter-approval/2`（拘束が必須、`/1` は明示の拒否）。仕様と、評価後の内容の拘束
  （段階 2、AB1 / SR1 の必須要件）は `low3-approval-binding.md`。段階 1 だけで G-1〜G-3（LOW-3 調査）が
  すべて解消したとは扱わない。

### 5.9 Tunnel Apply と承認 digest

- 依頼に `environment`（名前）と、適用するファイル（環境の共通、環境、変数ファイル）を、
  それぞれ本文と SHA-256 付きで入れる。今の `vars` 1 つは、ファイル 1 つの場合として
  読み替える（スキーマ版を上げる）。**ファイルの順序は依頼する側が決めない（R1。L-11）**:
  承認者と runner は、環境名と policy の公開済みのファイルの規則（固定の名前
  `environments/<common>`、`environments/<env>`、続いて依頼の変数ファイル）から順序を
  導き、依頼に書かれた一覧はそれと一致することの照合だけに使う。並べ替えた依頼は拒否する。
- 承認の本文に `environment` と、ホストごとの `resolved_vars_digest` を足す。
  `vars_digest` は「ファイルの一覧の digest」に意味を変える。承認者と runner は本文から
  解決結果を作り直し、両方の digest を比べる。違えば拒否。
- 承認の後に環境や変数を差し替えられない: 依頼・承認の digest に環境名とファイルの
  本文が入り、runner は公開済みのファイルとの一致（`read_published`、
  `src/operate/approve.rs` 143〜158 行）を環境ファイルにも広げる。
- **Z-1 の是正（Z0。R1 で規則を訂正。M-1）**: 初版の「`hosts` の名前が依頼の targets に
  無いものを拒否（CLI の `--host` と同じ）」は CLI の規則と一致していなかった。CLI では、
  `--host` のときは他の `hosts` の項目を**無視**し、`--inventory` のときは `hosts` のキーを
  inventory **全体**と照合する（DESIGN §19.5 Modes）。Tunnel の対象の一覧は policy の
  targets なので、`--inventory` の規則に合わせて次のようにする。
  - `groups` 層が空でない変数ファイル: **拒否**（Tunnel にはグループの所属が無い。CLI の
    `--host` の規則と同じ）。
  - `hosts` のキー: policy の targets の名前でなければ**拒否**（未知の名前。CLI の
    `--inventory` で inventory に無い名前を拒否するのと同じ）。依頼の対象に含まれない、
    policy の targets のホストの項目は**無視**する（1 つの公開済みの変数ファイルを、対象の
    一部への依頼で使える）。
  - 宣言されていない名前: **拒否**（Tunnel には `strict_vars` の選択が無く、未知の名前の
    4 段の判定のうち警告にとどまるものも、承認者が見落とすので拒否にする）。
  - 層ごとの型と、すべての層の sensitive の上書きの禁止: CLI の静的ゲートと同じ関数で検査する。
  これらは V1 の設計判断（環境、ファイルの一覧、スキーマ版）に依らない純粋な拒否なので、
  **Z0 として V1 と切り離し、v1.18.0 の最初に単独で入れる**ことを推奨する（約 0.5 人日、
  §17、§18 OD-Z1）。Z0 と同時に、今の挙動の注意書きを Skills と docs-site の
  `tunnel-apply` の guide に入れる（Z0 がリリースされるまでの利用者向け）。
  グループの所属を Tunnel に持ち込むなら、policy の target にグループを書く別の設計が
  要る（この設計では入れない）。
- `bind.<env>.inventory` に当たるもの: Tunnel の targets は policy が決める。**`environments`
  を使うレシピを Tunnel で依頼するとき、policy の target に `environment` が書かれていることを
  必須にする（R1。M-4）**。書かれていない target、依頼の `environment` と違う target への
  依頼は拒否する（依頼する側の AI が環境名を自由に選べないようにする。§18 OD-V4）。
  **逆の場合（R2 で追加。RN-L2）**: policy の target に `environment` が書かれていて、依頼が
  `environment` を持たない（普通の変数ファイルだけを使う）場合も**拒否**する
  （`environment_required_by_target`、fail-closed）。`environment` を持つ target には、同じ
  `environment` の依頼だけを許す。環境を使わない運用に戻すには、運用者が policy の target から
  `environment` を消す。

### 5.10 秘密の扱い

- 変数ファイルと環境ファイルは平文で、秘密の置き場ではない（今の DESIGN §19.5 を保つ）。
  秘密は §7 の参照だけ。
- 由来の表示、JSON、エラーは値を出さない。`--var` の値は、エラーでも run record でも
  出さない（非 sensitive でも、記録は名前と型と「command line」だけ）。

### 5.11 互換性

- `environments` の無い project、bundle の `vars` の無い bundle、`--var` の無い実行は、
  出力も含めて今と同じ。
- DESIGN §19.5「A bundle has no variables of its own, and there is no command-line var」
  を改訂する。

### 5.12 テスト計画

- 正例: 4 環境 × 層の組み合わせ（既定値、bundle、common、env、vars_files、
  `--vars-file`、`--var`）で、勝つ層が表のとおりであること。入れ子の bundle の上書き。
  リスト・マップの丸ごとの置き換え。
- 負例: `--env` なし（environments あり）、未知の環境、environments なしで `--env`、
  `bind` と矛盾する `--inventory` / `--host`、bundle の未宣言の変数・型違い・sensitive、
  `--var` の型違い（`8080` を string へ）・未宣言・重複・sensitive・上限超過、
  環境ファイルの §40.1 違反。prod へのフォールバックが無いこと（環境ファイル prod が
  存在しても、`--env` 未指定で読まれないこと）。
- 境界: `--var` 64 個と 65 個、64 KiB と 64 KiB+1、空のリスト。
- digest: 値・層・ファイル・環境名のどれを変えても `resolved_vars_digest` が変わる。
  `--expect-vars-digest` の不一致で接続しないこと（fake executor の記録が空）。
- Tunnel（`src/operate/tests.rs`）: 環境名の差し替え、ファイルの一覧の差し替え・並べ替え、
  公開済みファイルとの不一致、Z0 の拒否（`groups` 層、policy に無い `hosts` のキー、
  宣言されていない名前、層の型、sensitive）と、依頼の対象外の `hosts` の項目が無視される
  こと、policy の target の `environment` が無い・違う場合の拒否。
- 環境の優先順位（OD-V8 の (b)）: 環境ファイルと `vars_files` / `recipe_vars` /
  `--vars-file` の同じ層に同じ名前 → exit 2。違う層なら層の規則で決まり、負かした層が
  表示される。`bind` の無い環境 → exit 2。`--env prod` と prod の inventory 以外 → exit 2。
- ローカル承認: 承認の後に `--env`、ファイル、`--var` のどれかを変えた `apply --approval` が
  接続の前に exit 2 になること（diff に出ない値の変更を含む）。
- 既存の安全性（M-13）: 環境ファイルと bundle の `vars` と `--var` から来た値を、P0 の
  リテラルの要求のあるフィールド（S-1 の `mode`、S-3 の `groups` / `shell`、S-4 の sysctl の
  名前、A-1 の `env`）に `{{ vars.x }}` で入れたレシピが、Tunnel で今と同じく拒否されること。
- 秘密: 診断・JSON・run record に `--var` の値が出ないこと（canary の値で検査）。

### 5.13 工数と依存

6.5〜8.5 人日（環境 2〜3、環境の衝突の規則と `bind` の必須 0.5、bundle の vars 1、
`--var` 1、由来と `vars explain` 1〜2、digest と Tunnel 1〜1.5、ローカル承認の拘束 0.5）。
Z-1 の是正は Z0（0.5 人日）として切り離した。依存: Z0（先に入れる）。E0 は不要（値の解決は
静的）。§6 と並行できる。承認のスキーマ（Tunnel とローカル承認）を変えるので、P0 と同じ水準の
独立監査を取る（§17.1）。

### 5.14 Z0（Z-1 の単独の是正）

- 内容: §5.9 の Z0 の規則（`groups` 層、policy に無い `hosts` のキー、宣言されていない名前の
  拒否と、層の型・sensitive の検査）、Skills と `tunnel-apply` の guide の注意書き。
- テスト: §5.12 の Z0 の行。
- 工数 0.5 人日。依存なし。独立監査は P0 の追補として軽い確認でよい（拒否を足すだけ）。
- 完了条件: §5.12 の Z0 の行が通り、DESIGN §43.4（Tunnel の変数）に規則が書かれ、Skills
  （EN / JA）と docs-site の `tunnel-apply` の guide に Z0 の前の挙動と新しい規則が書かれて
  いること。
- 時期は Owner の判断（§18 OD-Z1。推奨は v1.18.0 の最初に単独で）。

---

## 6. V2 型のスキーマと必須の検証

### 6.1 既存 / 不足

既存: 型は既定値から推論し、型名の一致を検査（§2.2）。`required`。不足: G-5、G-6。

### 6.2 構文

```yaml
vars:
  app_port:
    type: int
    min: 1
    max: 65535
    value: 8080
  log_level:
    type: string
    enum: [debug, info, warn]
    value: info
  db_host:
    type: string
    format: fqdn            # name | fqdn | ipv4 | ipv6 | ip | cidr | abs_path | port | duration
    required: true          # type があれば value を省略できる
  vhosts:
    type: list
    items:
      type: map
      fields:
        server_name: { type: string, format: fqdn }
        root:        { type: string, format: abs_path }
        tls:         { type: bool, optional: true }
    max_items: 64
    value: []
  extra_opts:
    type: map
    values: { type: string }   # 値の型が揃ったマップ（キーは任意）
    optional: true             # 値が無い（Absent）ことを許す。null ではない
```

### 6.3 意味

- `type` が無ければ今と同じく既定値から推論する（互換）。`type` と `value` の両方が
  あれば、`value` がスキーマに合わなければ exit 2。
- `required: true` は、`type` があれば `value` を省略できる（今は `value` が型を与える
  ために必須）。
- `optional: true` は「どの層も値を与えなければ Absent」。`required` と排他。式では
  `defined()` か `??` を通さずに読むとエラー（§4.1）。読み込み時に、`??` / `defined` /
  `in` で守られていない参照を見つけたら exit 2（静的に判定できる範囲。判定できない
  ものは実行時のエラー）。
- `format` は閉じた一覧で、Sinter の中のパーサーで判定する。**正規表現の依存は
  足さない**（`regex` crate を入れない）。
- マップの `fields` は閉じた集合（未知のキーはエラー）、`values` は開いたキーの集合。
  両方は書けない。
- 上限: 値の入れ子の深さ 8、リストの要素 1,024、マップのキー 1,024、文字列 64 KiB、
  1 つの変数の正規化した大きさ 256 KiB（`max_items` などで狭められる）。
- 検査は静的ゲート（接続の前）で、層の合成の**後**の最終値に対して行う。途中の層の
  値は型の一致だけ（今と同じ）を検査する。

### 6.4 エラーの分類

`schema_type_mismatch`、`schema_enum`、`schema_range`、`schema_format`、
`schema_unknown_field`、`schema_missing_field`、`schema_limit`、`required_missing`、
`absent_unguarded`。すべて exit 2、接続の前。メッセージは変数名、フィールドの
パス（`vhosts[2].root`）、期待する型・制約の種類だけで、**値を出さない**。

### 6.5 Tunnel、秘密、互換

- スキーマはレシピの本文に入るので、今の `recipe_set` の SHA-256 で承認に結び付く。
- sensitive な変数にもスキーマを書ける。エラーは区分だけ。
- `type` を書かない既存のレシピは今と同じ。

### 6.6 テスト計画

正例（各型、`format` の各種、`fields` / `values`、`optional` の `??`）、負例（各エラーの
分類、`required` と `optional` の併用、`fields` と `values` の併用、`format` の境界値:
ポート 0 と 65536、`fqdn` の 253 文字と 254 文字、IPv6 の省略形）、上限の境界。
値がメッセージに出ないこと（canary）。

### 6.7 工数と依存

2〜3 人日。依存: E0（Absent と `??`）。完了条件: §6.6 と DESIGN §4.4 の改訂。

### 6.8 V2 実装（Phase A、2026-12-05）の設計判断と LOW-3 との統合点

状態: **Phase A + Phase B 実装（branch `work/v1.18.0-v2`、ローカル commit のみ）。** Phase A で正規化・承認 digest に
依存しない部分を実装し、Phase B で LOW-3 段階 1（独立監査 GO、`work/v1.18.0-low3` 2ee5b73）を merge して、その
`src/canonical.rs` の API に統合点 I-1〜I-5 をつないだ（`src/canonical.rs` は無変更、二つ目の正規化なし）。
独立監査: AUDIT-V2 で GO（`audit-artifacts/v1.18.0-impl/independent-audit/AUDIT-V2.md`）。`work/v1.18.0` に merge 済み
（802f3a5）。（2026-12-05 訂正: 以前の「独立監査は未実施」は古い記載だった。Owner 指示 2026-12-05 #3 §4。）
DESIGN §4.4.1 に規則を書いた。

§6 が決めていない点は fail-closed の側を選び、次の判断として **Owner レビューの対象**とする。

| ID | 判断 | 理由 |
|---|---|---|
| V2-D1 | 型は `string` `int` `float` `bool` `list` `map` の閉じた集合。別名（`integer` `boolean` など）は拒否 | §6.2 の例の語。`float` は既定値からの推論に既にある型なので含めた |
| V2-D2 | 制約は `type` が必要。`type` の無い宣言は今と同じ推論（§6.5 の互換）で、制約を書けば exit 2 | 暗黙の型で制約を解釈しない |
| V2-D3 | 制約の適用先: string = `enum` `format`、int = `min` `max` `enum`、list = `items` `max_items`、map = `fields` / `values`（排他）、float・bool = なし。他の組は exit 2。`max_items` は 1〜1024 | §6.2 に書かれた組だけ。float の範囲・列挙は等値・丸めの扱いが要るので入れない |
| V2-D4 | `items` / `fields` / `values` の中では `type` と制約だけ。`fields` の項目だけ `optional` を書ける。`value` `required` `sensitive` は入れ子に書けない。項目名は `[A-Za-z0-9_.-]` 1〜128 文字 | 入れ子の既定値・秘密は §6 に無い |
| V2-D5 | 最上位の `optional: true` は `type` が必要、`required` `value` `sensitive` と排他 | 既定値があれば Absent にならない。sensitive は層から値を受けられない（DESIGN §19.6）ので常に Absent になる |
| V2-D6 | `type` があり `value` が無い宣言は `required` か `optional` が必要（どちらも無ければ exit 2） | 値の無い通常の変数を作らない |
| V2-D7 | 上限（深さ 8、リスト 1024、マップ 1024、文字列 64 KiB）は `type` のある変数だけに適用。`type` の無い変数は今のまま | §6.5「`type` を書かない既存のレシピは今と同じ」 |
| V2-D8 | 1 変数の正規化した大きさ 256 KiB（262144 byte）は、LOW-3 の `canonical::canonical_value` の長さで測る（Phase B）。型付き変数の値だけ、他の上限をすべて通った後に検査。超えれば `schema_limit`、切り詰めない。レシピ既定値の読み込み時と最終値の freeze で同じ `varschema::validate` を通る | 二つ目の正規化を作らない（Owner 指示 §6） |
| V2-D9 | `format` の定義: `name` = inventory の名前の規則、`fqdn` = 253 文字以下・末尾の点なし・2 ラベル以上・各 1〜63 の英数字とハイフン（先頭・末尾はハイフン不可）・最後のラベルは数字だけ不可、`ipv4` / `ipv6` / `ip` = 標準の表記（省略形可、zone 不可）、`cidr` = アドレス/接頭長、**ホスト部が 0 のものだけ**、`abs_path` = DESIGN §4.10 の管理パスの規則、`port` = 文字列の 1〜65535（符号・先頭の 0 なし）、`duration` = `d` `h` `m` `s` の部分を各 1 回・この順（例 `1h30m`） | §6.2 は名前だけ。最も狭い解釈を選んだ（特に `cidr` のホスト部と `fqdn` の 1 ラベル拒否） |
| V2-D10 | メッセージは区分・変数名・パス・期待する型や制約の種類だけ。パスのキーは `fields` の名前（スキーマ由来）だけを出し、`values` のキーは `[<key>]`、未知のキーは名前を出さない。sensitive は区分と変数名だけ | 値から取ったキーも値の一部として扱う（§4.7） |
| V2-D11 | 最初の違反だけを報告する。変数は名前順、値は深さ優先・リストの添字順・マップのキーのバイト順 | 決定性 |
| V2-D12 | `absent_unguarded` の静的判定: 参照が `defined(...)` の中、`??` の最後以外のオペランド（参照そのもの）、`&&` で前に `defined(<同じ変数>)`、`||` で前に `!defined(<同じ変数>)` がある場合だけ守られている。それ以外は、その実行で値が与えられていても読み込み時に exit 2。対象は `when`、`changed_when`、補間、template 本文 | 判定を実行ごとの値に依らせない。短絡評価で読まれない形だけを許す |
| V2-D13 | Absent の参照の連鎖は Absent のまま（`vars.opt.k ?? d` は `d`）。E0 の評価器の `path` を直した（以前は根が Absent だとエラー） | §4.2 の「Absent は参照の連鎖の残りでも Absent のまま」 |
| V2-D14 | Absent の optional 変数は model の `vars`・由来・`vars explain`・表示 / Tunnel 用の resolved-vars digest（`/1`、OD-L3-3 で不変）に出さない。値を与えれば `/1` に項目が増えるので有無は区別される。**ローカル承認の拘束（`sinter-approval-vars/2`）には明示的な項目として入れる**（Phase B、I-1） | 統合点 I-1 |
| V2-D15 | 途中の層は型の一致だけ（今と同じ）、スキーマ全体は層の合成後の最終値に対して凍結（freeze）の中で検査する。CLI・Tunnel の依頼・承認者・runner は同じ freeze を通る | §6.3 |
| V2-D16 | （Phase B で改訂）型付き変数のスキーマを**ローカル承認の拘束に値と一緒に入れる**（fail-closed の側。同じ値でもスキーマが違えば別の承認）。型の無い変数の項目は LOW-3 段階 1 と同一（`schema` キーなし）。Tunnel は形式を変えず `recipe_set` の SHA-256 で拘束（OD-L3-3、§6.5） | 統合点 I-4 |

LOW-3 段階 1 との統合点（Phase B で解決。すべて `src/canonical.rs` の API を使い、偽の正規化・独自の符号化はない）:

- **I-1 Absent の拘束（解決）**: `varsresolve::approval_binding` は `Model::absent_vars` の各変数を
  `{name, absent: true, type, sensitive: false, schema}` の項目として集合に入れる（`value`・`layer`・`file_sha256` を
  持たないので、どの値の項目とも異なる。null は変数の値にならない）。`variables` の数と `named`（名前と鍵付き digest）
  にも入る。省略した拘束とは digest が異なる（テスト）。Absent のまま承認し、後で `--var` などで値を与えると
  接続前に `approval_vars_mismatch: … variables differ: sub`、承認は未使用のまま。
- **I-2 型付きの既定値と `--var` の同値（解決、テスト）**: レシピ既定値と、実際の `--var` の解析
  （`parse_cli_vars`）で与えた同じ値（int、float、string `"8080"`、list、map）は、`canonical_value` が同一、スキーマも
  同一。由来（layer）を揃えると拘束全体が同一になる。layer は OD-L3-4 で別に拘束するので、既定値を同じ値の `--var` で
  置き換えると不一致（変数名を表示）になる。これは LOW-3 の既定の動作で、V2 は変えていない。
- **I-3 256 KiB の上限（解決）**: `varschema::MAX_CANONICAL_BYTES`（V2-D8）。`validate` の最後に
  `canonical::canonical_value` の長さで測る。境界（ちょうど 262144 byte は可、+1 は `schema_limit`）をテスト。
- **I-4 スキーマの拘束（解決）**: 型付き変数の項目に `schema`（`Schema::binding_json`: 全キーを常に持つ構造の記述。
  値は符号化しない。canonical 化は `keyed_digest` の writer が行う）を入れる（V2-D16）。Absent の変数のスキーマも入る。
  `Model::var_schemas` が freeze で型付き変数のスキーマを持つ。Tunnel の形式（request `/2`、approval `/3`、
  `resolved_vars_digest` `/1`、MCP）は不変（OD-L3-3）。拘束の schema 文字列は `sinter-approval-vars/2` のまま
  （型の無い変数だけのレシピの拘束は LOW-3 段階 1 と同一。型付き・optional の変数は LOW-3 単独の版では読み込めない
  ので、既存の承認と食い違う組み合わせはない）。
- **I-5 入れ子の型（ローカル承認では解決、Tunnel は範囲外）**: ローカル承認の拘束は LOW-3 の `typed_json` を使うので
  `[1.5]` と `["1.5"]`（マップの中でも）は別の承認になる（LOW-3 のテストと V2 の model レベルのテスト）。Tunnel・表示用の
  `resolved_vars_digest`（`/1`）の衝突は残る（L3S1-L2。Tunnel は本文も拘束するので実害なし。AB1 の Tunnel `/4` で再評価）。

AUDIT-V1 の LOW（V2 の開始条件、将来機能台帳 §29）: L-4 は DESIGN §19.6 に「鍵なしの digest は値の保護ではない」を
足した。L-5 は `--var` の値をすべての recipe の合成済みファイルで共有する（`Arc`）ようにした。環境ファイルの合成の
recipe ごとの複写は残る（各 1 MiB 以下 × recipe_vars のファイル数。V2 は合成の構造を変えないので、再評価点は
recipe_vars と環境の合成を作り直す時）。

---

## 7. V3 age で暗号化した秘密の変数（FR-061）

### 7.1 既存 / 不足

既存: `content` / `password_hash` / PostgreSQL ロールのパスワードで age の参照
（§2.12）。復号は plan / apply / audit の `SecretSource`。不足: G-9。

### 7.2 構文

```yaml
vars:
  db_password:
    type: string
    secret: true                         # 秘密の変数。sensitive を含む
    value: { secret: secrets/db_password.age }   # レシピの既定の参照
```

環境ファイルは、`secret: true` の変数に**参照だけ**を与えられる。参照の閉じ込めの基点は
**その環境ファイルがあるディレクトリ**（既定は `environments/`）で、今の
`resolve_reference`（`src/secret_source.rs` 95〜101 行: 絶対パス、`.`、`..`、展開、基点より
下の symlink を禁止）をそのまま使う。閉じ込めは緩めない（R1 で例を訂正。M-8）。

```yaml
# environments/prod.yml  →  environments/secrets/prod/db_password.age を指す
vars:
  db_password: { secret: secrets/prod/db_password.age }
```

### 7.3 意味

- `secret: true` の変数の値は `{ secret: <相対パス> }` だけ。平文は exit 2。参照は
  宣言しているファイル（レシピか環境ファイル）のディレクトリからの相対で、今の閉じ込めの
  規則（`src/secret_source.rs` の `resolve_reference`）をそのまま使う。
- 今の「変数ファイルは sensitive を上書きできない」は、**平文の上書きを禁じる規則**
  として保ち、秘密の参照（暗号文へのポインタ）だけを例外にする。この例外は Owner 判断
  （§18 OD-V5）。
- 復号は、その変数を参照する資源を評価するときに初めて行う（遅延）。plan、apply、
  audit で同じ。復号できなければ、その資源は plan で unknown（理由
  `secret_unavailable`）ではなく**エラー**（鍵が無いことを値が無いことにしない）。
- 値は UTF-8 の文字列に限る（`type: string`）。UTF-8 でなければエラー（区分だけ）。
  大きさは `MAX_SECRET_BYTES` に従う。
- 使える場所: `with` の値（識別子とパスを除く。DESIGN §31.3 の「パスは sensitive から
  作れない」を保つ）、template 本文、command の `env`（command 全体が sensitive になる）。
  使えない場所: 識別子、パス、`when`（秘密で分岐すると、結果の skip / 実行から値の
  情報が漏れる。§18 OD-V6）、ループ、変数の既定値、`--var`。
- 結果は sensitive の伝播（DESIGN §31.3）に従い、diff は redacted。

### 7.4 Tunnel、承認

- Tunnel は秘密の参照と sensitive な資源を拒否する（§2.13）。この設計でも変えない。
  秘密の変数を宣言しているだけで参照しないレシピも、Tunnel では拒否する（宣言の検出で
  十分で、参照の解析に頼らない）。
- CLI の `resolved_vars_digest` には、参照のパスと暗号文の SHA-256 を入れる（平文の
  digest は作らない）。

### 7.5 秘密の扱い

- 平文は `Secret`（zeroize）に持ち、`EvalVal` に入れるときも sensitive の印を付ける。
  エラー、ログ、JSON、run record、`vars explain` には参照のパスと「secret」だけを出す。
- テンプレートの描画結果は sensitive になり、diff は redacted（今の file と同じ）。

### 7.6 テスト計画

正例（レシピの既定の参照、環境ファイルの参照、template と content での利用）、負例
（平文、閉じ込めの外、`..`、symlink、鍵なし、UTF-8 でない、識別子・パス・when・ループ・
`--var` での利用、Tunnel での宣言だけのレシピ）、canary の平文が stdout / stderr /
JSON / run record / エラーに出ないこと。

### 7.7 工数と依存

5〜7 人日、**独立監査を別に取る**（秘密の新しい経路のため）。依存: V1、V2、E0。

---

## 8. F1 基本の facts の拡充

### 8.1 既存 / 不足

§2.6。不足: G-10。

### 8.2 基本の facts（常に集める、軽いもの）

| fact | 型 | 取得元（レシピの値を含まない固定の argv、ファイルの読み取り、または observation batching の固定のスクリプト） |
|---|---|---|
| `os.id`、`os.id_like`（リスト）、`os.name`、`os.family`、`os.version`、`os.version_major` | 文字列 / リスト / 整数 | `/etc/os-release`（今の読み取りと同じ 1 回） |
| `kernel.release`、`kernel.version` | 文字列 | `/proc/sys/kernel/osrelease`、`/proc/sys/kernel/version` |
| `arch`、`hostname` | 文字列 | 今と同じ |
| `cpu.count` | 整数 | `/usr/bin/nproc --all`、または `/proc/cpuinfo` の processor 行 |
| `memory.total_bytes`、`swap.total_bytes`、`swap.free_bytes` | 整数 | `/proc/meminfo` |
| `virtualization.type`（`none`、`kvm`、`vmware`、`microsoft` など）、`virtualization.container`（`none`、`docker`、`podman`、`lxc` など） | 文字列 | `/usr/bin/systemd-detect-virt --vm`、`--container`（終了コードと出力を厳密に解析） |
| `boot.firmware`（`uefi` / `bios`） | 文字列 | `/sys/firmware/efi` の有無（symlink を辿らない検査） |
| `uptime_seconds`、`boot.id` | 整数 / 文字列 | `/proc/uptime`、`/proc/sys/kernel/random/boot_id` |

- 収集は既存の observation batching（`src/obsbatch.rs`、DESIGN §69）で 1 回にまとめる。
  batching は定数の `/bin/sh` のスクリプトを使う（`src/obsbatch.rs` 6、44、138 行付近）が、
  レシピの値はシェルの構文にならず位置引数としてだけ渡る。任意のシェルを実行する仕組みでは
  ない（R1 で表現を訂正。L-4）。項目は閉じた enum（`FactQuery`。`DiscoverQuery`、
  `src/targetfs.rs` 42〜50 行と同じ作り）で、facts の収集の項目にはレシピの値が入らない。
- 1 つの読み取りは 64 KiB まで（超えれば取得できない扱い）。
- 今の必須の facts（`hostname`、`os.*`、`arch`）の取得に失敗したら、今と同じく接続の
  エラー（exit 3）。**新しい facts の取得の失敗は接続を止めない**: その fact だけが
  `Unavailable { cause }` になり、参照した式は Unknown（理由 `fact_unavailable`）。
  plan では unknown、apply では変更の前に失敗（§4.5）。
- `systemd-detect-virt` が無い（コンテナや最小構成）: `virtualization.*` は Unavailable。
  `none` と推測しない。

### 8.3 Tunnel、承認、秘密

- facts は承認の本文に直接は入れない。facts で値や skip が変わると、資源の `observed`
  （disposition、diff）が変わり、`change_digest` が変わる（今の仕組み）。加えて §11.5 の
  「参照した facts の digest」を記録に入れ、拒否の理由を明確にする。
- facts は秘密ではないが、`hostname` などは識別情報なので、MCP の出力では今の扱いに
  合わせる（新しい facts も同じ）。

### 8.4 互換性

- 今の 5 つ（と `os.version_major`）は同じ値。`os.id` は今の `os_id` を公開するだけ。
- 新しい facts を集めるコマンドが増えるので、fake host（`src/fake_host.rs` など）と
  plan の実行記録のテストを更新する。読み取りだけであることは、既存の「observation
  capabilities may not internally call mutation capabilities」（DESIGN §12）の検査で示す。

### 8.5 テスト計画

正例（Rocky 9 / 10、Ubuntu、Debian の os-release と /proc の fixture）、負例（各ファイルが
無い、読めない、壊れた形式、64 KiB 超、`systemd-detect-virt` が無い・未知の出力・
異常な終了コード）、取得できない fact を when で使うと plan は unknown、apply は変更の前に
失敗、`false` にならないこと。実機の確認（各 OS ラベル、仮想化の種類）は受入で別に行う
（§17.5）。

### 8.6 工数と依存

5〜7 人日。依存: E0（Unknown の理由）、F4 の取得元の記録（同時に作る）。

---

## 9. F2 追加の facts（opt-in の収集）

### 9.1 構文

```yaml
facts:
  gather: [network, storage, security, reboot]   # 閉じた一覧。既定は []
```

### 9.2 内容

| 群 | facts | 取得元 |
|---|---|---|
| `network` | `network.interfaces[]`（`name`、`mac`、`mtu`、`state`、`addresses[]`（`family`、`address`、`prefix`））、`network.default_route.v4/v6`（`gateway`、`interface`） | `/usr/sbin/ip -j addr show`、`ip -j route show default`（JSON を serde_json で厳密に解析。`-j` が無い版は Unavailable） |
| `storage` | `storage.mounts[]`（`target`、`source`、`fstype`、`options`）、`storage.filesystems[]`（`target`、`size_bytes`、`avail_bytes`） | `/proc/self/mountinfo`、`/usr/bin/df --output=target,size,avail -B1 -x tmpfs -x devtmpfs` |
| `security` | `selinux.mode`（`enforcing` / `permissive` / `disabled` / `absent`）、`apparmor.enabled`（bool / absent）、`secure_boot`（`enabled` / `disabled` / `unknown`） | `/sys/fs/selinux/enforce` と `/sys/fs/selinux` の有無、`/sys/module/apparmor/parameters/enabled`、efivars の `SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c`（固定のパス、5 バイト目） |
| `reboot` | `reboot.required`（bool / Unavailable）、`reboot.reason` | Debian 系: `/var/run/reboot-required` の有無。EL 系: 起動中のカーネルとインストール済みの最新のカーネルの比較（`rpm -q --last kernel-core` の固定 argv。dnf のプラグインには頼らない） |

- 上限: インターフェース 256、アドレス 1,024、マウント 1,024。超えたら群ごと Unavailable。
- `reboot.required` の EL の判定は「カーネルの版の違い」だけで、ライブラリの更新による
  再起動の要否は含めない（文書に限界として書く）。

### 9.3 Tunnel、秘密、互換、テスト、工数

- `facts.gather` はレシピの本文に入り、承認に結び付く。IP や MAC は MCP の出力に出る値に
  なるので、MCP の facts の出力からは追加の facts を除く（§18 OD-F3、推奨は除外）。
- 互換: `gather` が無ければ何も変わらない。
- テスト: 各取得元の fixture、`-j` の無い `ip`、SELinux の無いカーネル、efivars の無い
  BIOS 機、Debian / EL の再起動の判定の正負。
- 工数 3〜4 人日。依存: F1。

---

## 10. F3 個別の状態の取得（probes）

状態（2026-12-06）: **F3 実装（`work/v1.18.0-f3pg1a` の監査済み commit `00d306a1` を `work/v1.18.0` へ統合。ローカルのみ）。
独立監査 AUDIT-F3PG1A は CONDITIONAL GO で、M-1・L-1・L-2・L-3 を是正し、再確認 RECHECK-F3PG1A は GO。**
L-1 の是正: lstat の後の観測（`find` / `dd` / `readlink` / `stat`）も、walk が決めた身元（account の tree の中では
`setpriv`）で行う。データディレクトリが tree の外にあるときの子の lstat は root のまま（RECHECK R-I2、後退ではない）。
承認の経路は Owner 指示 2026-12-06 #2 §4.3 の案 B: probe を宣言したレシピは、承認の経路のすべて
（`plan --approval-request`、`apply --approval`、Tunnel の依頼・承認者・co-sign・runner、engine）で
接続の前に `refused_until_approved_plan_binding` で拒否する（承認の形式は変えない）。MCP は OD-F2 (a)。
MCP の範囲（監査 M-1 の是正）: `probe_paths` が空（既定）なら型を問わずすべての probe を拒否する。
`package` / `service` はパスを持たず `probe_paths` で範囲を決められないので、`probe_paths` があっても MCP では
拒否する（§10.6 は名前の範囲を定めていない。許すには名前の許可リストなどの Owner 判断が要る）。
時間の上限（監査 L-2）: 120 秒は各 probe の開始前に確かめる上限で、`refresh: on_use` の取り直しにも
1 回の実行で合計 120 秒の上限（回数 256 とあわせて、各取り直しの開始前に確かめる）を設けた。
設計からの縮小: `package` は `installed` と `instances` だけ（versions / arch なし）、`service` は
`sub_state` なし、path の probe は `uid` / `gid` だけ（owner / group の名前なし）。実装の記述は DESIGN §11
（Probes）。

### 10.1 既存 / 不足

既存: command の `creates` / `removes`（パスの有無だけ）。資源の内部の観測関数
（`src/targetfs.rs` の `observed_stat` 1026 行、`package_query_sensitive` 1464 行、
`systemctl_show` 1500 行、`inspect` 1929 行、`read_file` 2049 行）は読み取りだけで、
plan で使われている（R1 で名前と行の対応を訂正。L-2）。不足: G-12。

### 10.2 既存の resource の observe と register を再利用できるか

| 案 | 評価 |
|---|---|
| 資源を宣言して `register` で観測結果を受け取る | **不採用**: 資源は apply で変更する。観測だけの資源（`state: observe`）を各型に足すのは、型ごとの意味の追加になり、承認の分類（low / high）も型ごとに要る |
| 内部の観測関数を、閉じた probe の型から呼ぶ | **採用**: 読み取りだけであることは今の観測関数の性質。fake の実装、batching、sensitive の扱い、symlink を辿らない検査をそのまま使える |
| plugin の observe の op を probe に使う | 将来の拡張点として残す（plugin の observe は catalog の固定テンプレートで、任意のシェルではない）。v1.18.0 の P2 以降の plugin の設計が決まってから |

### 10.3 構文

Owner の例は `facts: { pgdata: {...} }`。基本の facts と名前空間が混ざるので、レシピの
キーを `probes:`、参照を `probes.<name>.<field>` にすることを推奨する（§18 OD-F1）。

```yaml
probes:
  pgdata:
    type: directory
    path: /var/lib/pgsql/17/data
  pgver:
    type: file
    path: /var/lib/pgsql/17/data/PG_VERSION
    read: { max_bytes: 16 }      # 中身を読む（上限つき）。既定は読まない
  nginx_pkg:
    type: package
    name: nginx
  chronyd:
    type: service
    name: chronyd
  data_mount:
    type: mount
    path: /srv/data
  var_free:
    type: free_space
    path: /var
  pg_cluster:
    type: postgresql_data_dir      # §15 と同じ分類（この型は PG1a に属する。§15.1）
    path: /var/lib/pgsql/17/data
    major_version: 17
```

`postgresql_data_dir` の型は、汎用の probe の枠（F3）の上に、PG1 の分類のコードを載せたもの
で、工程は PG1a（§15.1、§17.1）に数える。F3 だけを入れて PG1a を入れない構成は取らない
（§17.4）。

### 10.4 型と結果のフィールド（閉じた集合）

| 型 | 結果のフィールド |
|---|---|
| `path` / `file` / `directory` / `symlink` | `kind`（`absent` / `file` / `directory` / `symlink` / `other`）、`owner`、`group`、`uid`、`gid`、`mode`、`size`、`mtime`、`empty`（directory だけ。項目を 1 つ数えた時点で false）、`target`（symlink だけ。辿らない）、`content`（`read` があるときだけ、`max_bytes` ≤ 64 KiB、UTF-8 でなければ Unavailable、常に sensitive 扱い）、`sha256`（`digest: true` のときだけ。**常に sensitive 扱い**で、表示・JSON・MCP の出力に出さず、式の比較にだけ使える。値の候補が少ない秘密は digest から逆算できるため。§10.6）。`file` などの型名は「期待する種類」で、違えば `kind` に実際を返す（エラーにしない） |
| `package` | `installed`、`versions[]`（複数のインスタンス、DESIGN §27.2）、`arch[]` |
| `service` | `exists`、`load_state`、`active_state`、`sub_state`、`enabled`（`unit_file_state`） |
| `mount` | `is_mountpoint`、`source`、`fstype`、`options[]` |
| `free_space` | `avail_bytes`、`size_bytes`、`fstype` |
| `postgresql_data_dir` | §15.3 の `state` と各フィールド |

- **任意のシェル、任意の command、任意のプログラムの出力を probe にする型は作らない**。
  型の一覧は Core の閉じた enum で、plugin の追加は将来の別設計。
- パスは静的（`vars` は可、facts / registers は不可。DESIGN §4.9 と同じ）。
- 1 つのレシピの probe は 64 個まで。
- symlink はどの型でも辿らない（今の guard と同じ規則）。信頼できない親ディレクトリの
  下のパスは今の §23 の規則で「観測できない」にする。
- probe の取得の失敗（権限、タイムアウト、解析不能）は `Unavailable { cause }`。参照した
  式は Unknown（`probe_unavailable`）。

### 10.5 取得の時点

- 既定: 実行の開始時（phase G、facts と同時）にスナップショットを取る。
- `refresh: on_use`: 参照する資源の評価の直前に取り直す（apply だけ。plan ではスナップ
  ショットを使い、それが §11.3 で無効になっていれば unknown「known after apply」）。
- 詳細は §11。

### 10.6 Tunnel、秘密、互換（R1 で強化。M-7）

- **観測する身元**（R2 で訂正。RN-L1）: probe は、その実行の対象の身元（CLI では接続の
  ユーザー、`--sudo` なら root。DESIGN §21）で観測する。Tunnel では 2 つの身元がある。
  - 承認者が承認する plan は、依頼の作成時に**読み取りの身元**で作られる（`SshRead`、
    `src/operate/tools.rs` 52〜75 行。targets file の read profile、`TargetPolicy` の
    `read_ssh_user`、`src/operate/policy.rs` 150〜170 行）。
  - runner の plan のし直しと apply は、**書き込みの身元**（`TargetPolicy` の `write_ssh_user`）で
    観測する。
  - root だけが読めるパスは、依頼の時点で Unavailable → Unknown になり、「unknown の plan は
    承認できない」（`src/operate/approve.rs` 225〜229 行）で fail-closed に止まる。依頼の時点
    （読み取りの身元）と runner（書き込みの身元）で probe の値が違えば、plan のし直しのホスト
    全体の比較で mismatch になり、実行しない。この 2 つを §10.7 の試験に入れる。
  - MCP の読み取り専用の plan は MCP の profile の身元。身元は結果の `provenance.identity` に
    記録する。
- **MCP と Tunnel での読み取りの範囲**: probe の `path` は、policy の target の `paths`
  （publish を許すパスの範囲）か、新しい `probe_paths`（読み取りだけを許すパスの範囲）の
  中でなければ拒否する。`/etc/ssh/**`、`/.ssh/` など policy が常に拒否するパス
  （`src/operate/policy.rs` 592〜603 行）は、probe でも常に拒否する。
- `read`（中身）と `digest`（sha256）は、MCP と Tunnel では**拒否**する。CLI では許し、
  どちらも常に sensitive として扱う。
- probe の値は MCP の出力（plan / audit の JSON）に含めない。when の結果と skip は出力に
  出るので、root だけが読めるファイルの有無が skip から推測できる。これは `probe_paths` の
  範囲の制限で抑える（範囲の外は拒否）。残る推測の余地は、範囲を決める Owner の判断に含める。
- **マニフェストの境界**: 新しいトップレベルのキー `probes:` と `facts:`（`gather`）は、
  `check_operate_manifest` と MCP の manifest の検査（`src/mcp.rs` 410〜478 行）で、
  **許可リスト**として明示的に扱う。キーの中の型・フィールドも許可リストで検査し、
  知らない型・フィールド・`read`・`digest`・範囲外のパスは拒否する。
- `facts.gather` の追加の facts は、MCP の出力から除く（§9.3、OD-F3）。
- 互換: `probes` の無いレシピは変わらない。

### 10.7 テスト計画

各型の正例と、`absent` / symlink / 権限なし / 信頼できない親 / タイムアウト /
`max_bytes` の境界、64 個と 65 個、実行記録に変更系のコマンドが無いこと
（fake executor の記録）、plan と apply で同じスナップショットの値になること、
`refresh: on_use` で apply だけ取り直すこと。
MCP / Tunnel: `probe_paths` の外のパス、常に拒否するパス、`read`、`digest`、知らない型・
フィールドの拒否。probe の値が MCP の JSON に出ないこと。`sha256` と `content` が CLI の
出力・JSON・run record に出ないこと（canary）。観測の身元が記録されること。
身元の違い（R2。RN-L1）: 読み取りの身元で Unavailable のパスを参照する依頼が承認できないこと、
読み取りの身元と書き込みの身元で値が違う probe が runner の plan のし直しで mismatch になり
実行されないこと。
既存の安全性（M-13）: `mode: "{{ probes.x.mode }}"`、`groups: ["{{ probes.x.group }}"]`、
sysctl の名前、`env` の値に probe を使ったレシピが、Tunnel で今と同じく拒否されること。

### 10.8 工数と依存

6.5〜8.5 人日（MCP / Tunnel の範囲の制限と許可リストの 0.5 を含む。`postgresql_data_dir` の
型は PG1a に数える）。依存: E0、F4（取得元・時刻・無効化）。

---

## 11. F4 facts と probes の鮮度

### 11.1 既存 / 不足

既存: facts は実行中不変（DESIGN §11）。apply は plan を再利用しない（DESIGN §13）。
不足: G-13。

### 11.2 記録

各 fact / probe の値に次を持たせる（`EvalVal` の `provenance`）。

- `source`: 取得元（`/proc/meminfo`、`systemd-detect-virt --vm`、`probe pgdata (stat)`）
- `collected_at`: UTC の時刻と、実行の開始からの単調時計のオフセット
- `generation`: 0（スナップショット）、1 以上（取り直し）
- `status`: `ok` / `unavailable(cause)` / `stale(by <resource id>)`

plan / apply / audit の JSON に `facts` の節を足す（名前、`source`、`collected_at`、
`status`。値は非 sensitive のものだけ）。

### 11.3 変更による無効化

- probe は観測の対象（パス、パッケージ名、unit 名）を宣言から静的に知っている。資源が
  `change = changed / possible` で終わったとき、対象が重なる probe を `stale` にする。
  重なりの規則: 同じパス、祖先か子孫のパス、同じパッケージ名、`.service` を補った
  同じ unit 名。
- 基本の facts は、表で決めた資源の型だけが無効にする（例: `hostname` 型 →
  `facts.hostname`、`package` 型でカーネル（`kernel`、`kernel-core`、`linux-image-*`）→
  `reboot.*`）。それ以外の基本の facts はスナップショットのまま。
- `stale` の値を読むと Unknown（`probe_stale`）。`refresh: on_use` があれば apply では
  取り直してから読む（generation が増える）。plan では、前の資源の変更が予測されて
  いれば「known after apply」で unknown。

### 11.4 取得の失敗

| 場面 | 扱い |
|---|---|
| 必須の基本の facts（今の 5 つ） | 接続のエラー（exit 3）。今と同じ |
| ほかの facts、probe | その値だけ Unavailable。参照した式は Unknown。plan は unknown、apply は変更の前に失敗 |
| 取り直しの失敗 | 同上（前の値に戻さない） |

### 11.5 plan と apply の間の変化（承認していない処理を実行しない）

- CLI: apply は facts と probes を取り直す（今と同じ）。plan の値は使わない。資源ごとの
  変更の直前の観測（DESIGN §13）は残る。
- Tunnel / 承認: 資源の記録に `inputs_digest` を足す。その資源の `when` と `with` が参照
  した facts / probes / 変数の値（非 sensitive）の canonical JSON の SHA-256。
- **初版の前提の訂正（R1。H-1）**: 初版は「apply の資源の番で作り直して比べる（DESIGN §43.4
  の手順 4 と同じ場所）」「skip だった資源は `change_digest` の不一致で止まる。今の仕組みで
  確認済み」と書いたが、これは**plan のし直しの時点**までしか成り立たない。今の runner は、
  plan のし直し（別の Engine）でホスト全体を承認と比べたあと、承認した plan を渡さない別の
  Engine で apply する（§2.13）。したがって、plan のし直しの後に状態が変わり、apply の Engine
  の評価で skip だった資源の `when` が true になれば、その資源は照合されずに実行されうる。
  `observed` に disposition が入る（`src/operate/plan.rs` 101〜121 行）のは事実だが、比べるのは
  plan のし直しの結果だけである。
- apply の Engine は facts と probes のスナップショットも取り直す（R2 で追加。RN-M1）。承認の
  経路では、§11.8 の **SR1** で plan のし直しのスナップショットを apply に引き継ぎ、`when` と
  `with` の値を plan のし直しと同じにする。
- この窓を塞ぐのが §11.6 の **AB1（承認した plan の拘束）**。AB1 ができて独立監査を通るまでは、
  §11.7 の暫定の拒否を Tunnel とローカル承認の両方の経路に入れる。
- `inputs_digest` は AB1 の照合の材料として、承認時の plan の値で作り、AB1 で資源ごとに
  apply の値と比べる。違えば、その資源の変更の前に `inputs_changed_since_plan` で止める。

### 11.6 AB1: 承認した plan の拘束（R1 で追加。H-1）

目的: 承認した plan を apply の Engine に渡し、**資源ごとに、変更の直前に**照合する。対象は
Tunnel Apply（runner）とローカル承認（`apply --approval`）の両方の経路。

- 入力: 承認した plan の資源ごとの `{id, disposition, change, unknown, change_digest,
  inputs_digest}`。runner は承認の本文から、ローカル承認は承認の記録から取り出し、
  `Engine::with_approved_plan(...)` のような入口で apply の Engine に渡す。渡さない限り、
  承認の経路の apply は始まらない（型で強制する: 承認の経路の Engine の生成には承認した plan が
  必須）。
- 照合の場所: 各資源の評価で、when の評価の後、観測の後、**変更の直前**（`mutation_permit` を
  取る前）。
- 規則（どれも、その資源の変更の前に止め、fail-fast で以降を止める）:

  | 承認時 | apply 時 | 扱い |
  |---|---|---|
  | `skipped_by_condition` | when が true | `approved_plan_mismatch: was skipped`。実行しない |
  | change `none` | 変更が要る | `approved_plan_mismatch: no change was approved` |
  | change `changed` | 変更が要らない | 変更しない（今の冪等の結果と同じ）。結果に「承認時と違い変更不要」を記録 |
  | change `changed` | 変更が要り、`change_digest` が違う | `approved_plan_mismatch: change differs` |
  | change `possible` | 変更が要り、`change_digest` が一致 | `changed` と同じに扱い、実行する（`possible` は承認者が「変わりうる」として承認した変更で、digest がその変更を拘束する。R2 で追加。RN-L4） |
  | change `possible` | 変更が要り、`change_digest` が違う | `approved_plan_mismatch: change differs` |
  | change `possible` | 変更が要らない | 変更しない。結果に記録 |
  | `unknown` が true（ローカル承認の経路。Tunnel では承認者が拒否するので来ない） | — | 実行しない（`approved_plan_mismatch: unknown at approval`）。ローカル承認でも、承認時に unknown だった資源の変更は AB1 の後も許さない。値が決まった後で計画と承認をし直す（R2 で追加。RN-L4） |
  | 任意 | `inputs_digest` が違う | `inputs_changed_since_plan` |
  | 承認に無い資源 | — | 実行しない（今もホスト全体の比較で拒否される。AB1 でも拒否） |

- `change_digest` を apply の観測から計算し直す関数は、承認のときの `host_plan`
  （`src/operate/plan.rs` 146〜170 行付近）と同じ関数を使い、二重の実装をしない。
- handler: 承認時に予定されていた handler（`handlers_pending`）以外は実行しない。
- 今のホスト全体の plan のし直しの比較（`src/operate/runner.rs` 821〜864 行）は残す
  （早い段階で何もしないうちに止まる利点がある）。AB1 はその後の窓を塞ぐ。
- テスト（回帰）: fake target で、plan のし直しの後・apply の前に、probe の対象・facts の
  ファイル・パッケージの状態を変える故障注入を行い、(1) skip だった資源が実行されない、
  (2) 変更なしだった資源が変更されない、(3) `inputs_digest` の不一致で変更の前に止まる、
  (4) 承認と同じ状態なら今と同じ結果、をそれぞれ Tunnel とローカル承認で確かめる。
  承認した plan を渡さずに承認の経路の Engine を作れないこと（コンパイル時の型と単体テスト）。
- 工数: **3〜4 人日**。依存: F4 の `inputs_digest`、R1 / W1 の結果の構造（照合の対象の
  disposition と change）。独立監査: 承認の拘束を変えるので、P0 と同じ水準で別に取る。
- 完了条件: テストが通り、DESIGN §43.4 と ADR 0005 の該当の記述が改訂され、独立監査が GO。

### 11.7 AB1 ができるまでの暫定の拒否（R1 で追加。H-1）

AB1 が実装され独立監査を通るまで、Tunnel Apply の依頼・承認者の検証・runner の claim と、
ローカル承認（`sinter approve` と `apply --approval`）で、次のどれかを含むレシピを**拒否**する
（`refused_until_approved_plan_binding`）。

- `refresh: on_use` の probe、apply で取り直す probe（§11.3 の無効化で stale になりうる probe を
  参照するもの。静的に判定できないものは参照があるだけで拒否）
- `registers.*` の参照（command 以外の register を含む）。**どの式の場所でも**拒否する: `when`、
  `with`、template 本文、`changed_when`、そのほか式を書ける場所のすべて（R2 で拡大。RN-L5）。
  `changed_when` は変更の有無の報告だけに効くので安全上の影響は小さいが、規則を単純にする
- `resources.<id>` の参照（同じく、どの式の場所でも）
- `depends_on` の `allow_skipped`（§12.2）

CLI の承認なしの apply は拒否しない（承認が無いので「承認していない処理」が存在しない。
変更の直前の観測は今のまま行う）。MCP の読み取り専用の plan / audit も拒否しない（変更しない）。
**スナップショットの扱い（R2 で訂正。再レビュー RN-M1）**: R1 は「F1 の基本の facts と
`refresh` の無いスナップショットの probes は apply の途中で値が変わらないので、暫定の拒否の
対象にしない」と書いたが、これはコードと合っていなかった。runner は plan のし直し
（`src/operate/runner.rs` 821〜830 行、`Mode::Plan` の Engine）と apply（937〜951 行、
`Mode::Apply` の**別の** Engine）でそれぞれ `engine.run()` し、facts は Engine の実行ごとに
集める（`gather_target_info`、`src/engine.rs` 1684〜1693 行）。§10.5 の probe のスナップ
ショットも実行の開始時に取るので、apply の Engine は取り直す。plan のし直しの比較を通った後、
apply の Engine がスナップショットを取るまでに probe の対象や facts が変われば、承認時に skip
だった資源の `when` が true になる、`with` の値が承認と違う、といったことが照合されずに起こりうる。

R2 の対応（再レビューの案 (a) を採る）:

1. **SR1（§11.8）**: 承認の経路では、plan のし直しで取った facts と probes のスナップショットを
   apply の Engine に渡して再利用し、apply の Engine は取り直さない。これで `when` と `with` が
   見る値は、承認と比べた plan のし直しの値と同じになる。
2. **SR1 が入るまでの暫定の拒否**: SR1 が同じリリースに入らない場合、承認の経路（上の 4 か所）
   では、`probes.*` の参照と §8.2 で足す facts（今の 5 つの facts と `os.version_major` 以外）の
   参照を、どの式の場所でも拒否する（`refused_until_snapshot_reuse`）。今の 5 つの facts は
   今と同じ扱い（下の残留を参照）。
3. **絶えず変わる値（volatile）**: `uptime_seconds`、`swap.free_bytes`、probe の
   `free_space.avail_bytes` と `size_bytes`、`mtime`、`size` を、型の定義で volatile と印を付ける。
   承認の経路では、volatile な値の参照を `with`、template 本文、`changed_when` で**常に拒否**する
   （承認と plan のし直しが常に食い違い、承認の役に立たないため）。`when` では SR1 の後だけ許す
   （SR1 があれば plan のし直しと apply の間では同じ値。承認と plan のし直しの間で結果が変われば、
   ホスト全体の比較で fail-closed に止まる）。CLI の承認なしの apply と MCP の読み取りでは
   拒否しない。

**SR1 の実装での扱い（2026-12-05、未リリース。詳細は §11.11）**: ローカルの承認の経路では 2 の
`refused_until_snapshot_reuse` を外した（F1 で増えた facts を受け付ける）。Tunnel（request tool、
approver、co-sign、runner）は AB1 の `/4` で `inputs_digest` を拘束するまで 2 を続ける。3 の `when` は
設計（SR1 の後は許す）から外れて、ローカルの経路でも拒否のままにした（`inputs_digest` が値を拘束する
ので、承認と再 plan が常に食い違う。Owner の判断事項）。`refused_until_approved_plan_binding` は AB1 の
監査まで残す（今は引き金が無い）。

**AB1 の実装での扱い（2026-12-05、未リリース。詳細は §11.12）**: Tunnel（request tool、approver、co-sign、
runner）でも 2 の `refused_until_snapshot_reuse` を外した。理由: runner の再 plan が SR1 で host と boot を
証明し、apply はそのスナップショットだけを使う。依頼 `/3` が資源ごとの `inputs_digest` と `applied_digest` を
change digest の中で拘束し、承認者はそれを含む依頼に署名し、runner は各資源の変更の直前に照合する。これで
2 の拒否が防いでいた窓（承認と apply の間の facts の変化）は照合で止まる。volatile な facts は Tunnel でも
`refused_volatile_fact`、facts でない名前は `refused_unknown_fact`（ローカルと同じ規則）。
`refused_until_approved_plan_binding`（1 の probes・register・`resources.<id>`・`allow_skipped`）は**残す**:
理由は、これらは W1 / R1 / F3 が入れる機能で、AB1 はその実行時の値（apply の途中で変わる register など）を
照合する仕組みを持たないため（AB1 は W1 / R1 を実装しない）。今も引き金は無い（それらの構文がまだ無い）。
`registers.*` の参照は今のコードにあり、AB1 の後は `approval_unusable`（§11.12）で依頼の前に拒否される
（AUDIT-AB1-STAGE2 AB1-M1。「引き金なし」は probes・`resources.<id>`・`allow_skipped` についてだけ正しい）。
2 の解除はこの branch の中だけで、AB1 の独立監査が GO になるまで main には入らない（OD-AB1 の「監査の前に
緩めない」は merge の条件で守る）。

**既知の残留（OD-AB1 の判断材料）**: SR1 の後も、AB1 が入るまでは次の窓が残る。

- 各資源の自身の観測（今の資源の observe）は、apply の資源の番で行い直す。plan のし直しから
  その資源の変更までの間に対象が変われば、承認と照合されずに変更されうる。これは今の普通の
  資源と同じ種類の窓である（§2.13）。
- SR1 が入るまでの今の 5 つの facts（`hostname`、`os.*`、`arch`）の取り直し: 値はほぼ変わらない
  （再起動や OS の更新でだけ変わる）。今のリリースにもある窓で、新しい窓ではない。
- AB1 を実装しない（OD-AB1 で「暫定の拒否を続ける」を選ぶ）場合も、SR1 と上の拒否で、facts と
  probes による条件分岐の窓は塞がる。残るのは上の 1 つ目（資源自身の観測の窓）だけになる。

### 11.8 SR1: 承認の経路でのスナップショットの引き継ぎ（R2 で追加。RN-M1）

- 対象: Tunnel Apply の runner と、ローカル承認の `apply --approval`。CLI の承認なしの apply と
  MCP は今のまま（Engine の実行ごとに取る）。
- 内容: runner は plan のし直しの `Mode::Plan` の Engine から、ホストごとのスナップショット
  （facts のすべて、`refresh` の無い probes の結果、取得の時刻と取得元、§11.2 の記録）を
  取り出し、`Mode::Apply` の Engine に `Engine::with_snapshot(...)` のような入口で渡す。apply の
  Engine は phase G の取得を行わない。承認の経路の apply の Engine の生成には、スナップショットを
  必須にする（AB1 の承認した plan と同じく型で強制する）。
- 同じホストであることの確認: apply の Engine は接続の直後に `boot.id`（§8.2）と `hostname` だけを
  読み、スナップショットと違えば変更の前に止める（`snapshot_host_changed`）。再起動を挟んだ
  スナップショットを使わない。
- §11.3 の無効化は今の設計のまま、引き継いだスナップショットに対して働く（apply の途中の変更で
  無効になった値は stale）。`refresh: on_use` は AB1 まで拒否のまま（§11.7）。
- ~~ローカル承認の apply が 1 つの Engine の実行で plan と apply を行っているなら、SR1 の作業は
  確認と試験だけになる（推測）。~~ **訂正（LOW-3、2026-12-05、実ファイル確認済み）**: ローカル承認の
  apply も、再 plan（`Mode::Plan` の Engine）と apply（別の Engine）を別々に実行する（`src/main.rs` の
  `execute`）。ローカル承認にも SR1 の実装が要る。template の本文と `file` の `source` も Engine ごとに
  読み直される。詳細と必須要件は `low3-approval-binding.md` §3。
- テスト: plan のし直しの後・apply の前に、facts の元のファイルと probe の対象を変える故障注入で、
  apply の `when` と `with` が plan のし直しの値を使うこと、apply の Engine が phase G の取得を
  しないこと（fake executor の実行記録）、`boot.id` の違いで変更の前に止まること、スナップ
  ショットを渡さずに承認の経路の Engine を作れないこと、volatile な値の拒否（§11.7 の 3）。
- 工数: **0.5〜1 人日**（推測。再レビューの見込みと同じ）。依存: F1（スナップショットの構造）、
  F4（§11.2 の記録）。
- 位置づけ: Z0 とは一緒にしない（Z0 は依存の無い単独の拒否で、v1.18.0 の最初に入れる）。
  **F1 + F4 と同じ工程で、§11.7 の暫定の拒否と一緒に入れ、AB1 より前に置く**。F3（probes）と
  §8.2 の新しい facts を承認の経路で使えるのは SR1 の後とする。AB1 は SR1 に依存する（AB1 の
  `inputs_digest` の照合は、plan のし直しと同じスナップショットを前提にする）。
- 独立監査: 承認の経路の値の出どころを変えるので、F4 と一緒に P0 と同じ水準で取る。
- **実装（2026-12-05、未リリース）**: §11.11。`Engine::with_snapshot` ではなく、専用の生成子
  `Engine::new_approval_replan`（再 plan）と `Engine::new_approved_apply`（スナップショットを値で取る
  apply）にした。probes は F3 が無いので空。

### 11.9 テスト計画、工数、依存（F4）

- テスト: 無効化の重なりの規則の各種（祖先、子孫、symlink の名前、`.service` の補完）、
  stale を読んだときの plan / apply、`refresh: on_use` の generation、`inputs_digest` の
  計算（参照した値のどれを変えても変わる）、取得の失敗が false にならないこと、§11.7 の
  暫定の拒否（Tunnel の 3 か所とローカル承認）の各項目。変更の前に止まることの確認は
  AB1（§11.6）のテストで行う。
- 工数 3〜4 人日（AB1 は別の工程）。依存: F1 と同時に枠を作る（取得元と時刻の記録は F1 の
  中で使う。§17.1 の依存は「F1 と同時」で、循環ではない）、E0。

### 11.10 F1 + F4 の実装で決めたこと（2026-12-05、未リリース。独立監査 AUDIT-F1F4 の是正を反映）

- **SR1 のスナップショットの構造（S2-5）**: `facts::FactSnapshot`。接続時の取得（generation 0）の
  `Facts` の複製で、実行中の無効化（`stale`）を含まない。各 fact の §11.2 の記録（`FactRecord`:
  `source`、`collected_at`、`generation`、`status`）を持つ。`host_identity()` が `(boot.id, hostname)`
  を返す（`boot.id` が取れていなければ `None` で、同じホストの証明にならない）。`probe_count()` は
  F3 が無いので常に 0（probes を足す場所は `FactSnapshot` と `ResourceInputs` の `probes`）。
  `RunReport.fact_snapshot` と `Engine.fact_snapshot` に入る。`Engine::with_snapshot` と
  `snapshot_host_changed` の照合は SR1 で作る（この工程では作らない）。
- **取得は参照された facts だけ**: 実行が問い合わせるのは、資源が参照した facts（`FactRefs`: `when`、
  `with` の値と補間、`changed_when`、template の本文）のクエリだけ（`facts::queries_for`）。参照の
  無いレシピは追加のコマンドを 1 つも実行しない（既存のコマンド数の固定試験がそのまま通る）。
  **SR1 への引き継ぎ（AUDIT-F1F4 D-2）**: 承認の経路の再 plan では、参照の有無にかかわらず
  `FactQuery::BootId` を常に取得し、取れなければ（`host_identity()` が `None`）fail-closed で
  止める（§11.8 の同じホストの確認のため。取れないことを同じホストとみなさない）。
- **inputs_digest の本体**: `sinter-resource-inputs/1`。参照した各 fact の名前と状態（`ok` の値は
  `src/canonical.rs` の typed 形式、`unavailable` は原因、`stale` は資源 id）と、空の `probes`。
  時刻と取得元は入れない（同じ状態は別の実行でも同じ digest）。変数は段階 1 の `vars` の拘束が
  別に持つので入れない。鍵は controller の `approval.key`（`canonical::keyed_digest`）。資源ごとに、
  評価の時点（それより前の資源による無効化の後）の値で作る。
- **承認の形式**: ローカルの依頼 / 記録の schema の名前は `/2` のまま（v1.18.0 は未リリース。`/3` は
  Tunnel の `sinter-approval/3` と紛らわしい。L3S1-L1）。`content.inputs_schema` と、資源ごとの
  `fact_refs` と `inputs_digest`、記録の `inputs_schema` と `changes[*].inputs_digest` を必須にし、
  無いもの・不正なものは明示の拒否（自動の互換は無い）。Tunnel の依頼 `/2`、承認 `/3` は変えない
  （Tunnel の `inputs_digest` は AB1 の `/4` で入れる）。
- **§11.7 の暫定の拒否の実装**: `refused_until_snapshot_reuse`（F1 で増えた facts と、facts でない
  名前を、どこで参照しても）と `refused_volatile_fact`（`uptime_seconds`、`swap.free_bytes` を
  `with`、template の本文、`changed_when` に入れたとき。恒久）。v0.1 の 6 つの facts は通す。
  Tunnel の request tool・approver・co-sign・runner（`operate::policy::refusals`）、ローカルの
  `plan --approval-request` と `apply --approval`（`main.rs` の `risk_gate`、接続の前）、
  `sinter approve`（依頼の `fact_refs` の検査）。`refused_until_approved_plan_binding` は、この工程では
  引き金が無い（probes・`resources.*` は予約名のまま、`allow_skipped` も `refresh` も無い）。
- **記録の時刻**: plan / apply / audit の JSON と MCP の `fact_records` には `collected_at` を
  出さない（記録とスナップショットには持つ）。同じ状態の文書が同じバイトになる既存の契約
  （batching の有無、audit の policy の各モード、MCP の 2 つの世代）を守るため。§11.2 からの
  逸脱で、Owner の判断事項として報告する。
- **新しい理由コード**: `fact_stale`（設計は probes の `probe_stale` だけを名付けていた）。
  audit では unavailable / stale な fact を `when`、`with` の値、template の本文のどこで参照しても
  資源を Error とし、理由（`fact_unavailable` / `fact_stale`、fact の名前と原因）を運ぶ（compliant、
  drift、not_auditable、not applicable にしない。対象のファイルが無い場合も同じ）。`with` と本文は
  凍結時の `FactRefs.bound` で観測の前に判定する（AUDIT-F1F4 M-1）。register の Unknown は従来どおり
  not_auditable。三値論理: 結果が unavailable な fact に依存する限り式は Unknown のまま
  （`x || true`、`x && false` のように依存しない式は通常どおり決まる。AUDIT-F1F4 L-1）。
- **firmware の判定（AUDIT-F1F4 L-2）**: `/usr/bin/stat -c %F|%a|%u|%g|%s|%d|%i|%y|%z --
  /sys/firmware/efi`（lstat。symlink を辿らない。§8.2）。既存の観測の許可リストにある stat の形と
  `targetfs::interpret_stat` の不在の契約（`classify_absence`: 0 以外の終了（127 を除く）で、stdout が空、stderr が切り詰めのない改行 1 つで終わる 1 行だけ、program の欄が `stat` か `/usr/bin/stat`、主語が `cannot statx '<path>'` か旧形式の `cannot stat '<path>'`、本文が `No such file or directory`（ENOENT）か `Not a directory`（ENOTDIR）。uutils の ` (os error 2)` / ` (os error 20)` の付いた形も同じ。いずれも「その path にディレクトリが無い」ことを表す）を再利用する（RECHECK-F1F4 LOW-R2 で記述を実装に合わせた）。
  directory は `uefi`、不在は `bios`、symlink とそれ以外の種類・答えは Unavailable。
- **SR1 / AB1 への引き継ぎ（AUDIT-F1F4 L-4）**: `FactRefs` は凍結時に template の本文から計算し、
  本文は描画時に読み直す。本文が凍結と描画の間に変わると参照の集合と描画がずれうるので、SR1 / AB1
  の S2-4 で本文の固定（凍結時の内容の再利用か digest の照合）を扱う。また `os.id` / `os.id_like` は
  `/etc/os-release` の 1 回の読み取りで必ず値を持つため、参照の検出の外でも記録に値が出る例外である。
- **MCP の `fact_records`（AUDIT-F1F4 L-3。記録のみ）**: MCP の plan の `fact_records` は参照された
  `boot.id` と `kernel.version` の値を示しうる。値を MCP で伏せるか、Owner が受け入れるかは Owner の
  判断事項として残す（この工程では変えない）。
  - **状態（2026-12-06、R0）**: Owner 判断 OD-2 案 A を実装した。実ホストの MCP 出力
    （`sinter_plan_host`、Tunnel の `sinter_get_run`）で `boot.id` の `value` を出さず、`status` と
    `"value_withheld": true` を残す（`mcp::withhold_fact_values`）。CLI、内部の Facts、SR1、
    `inputs_digest`、承認の記録は変えない。digest で代替しない。`kernel.version` と
    `uptime_seconds` は現状維持。参照されない facts の整理は F2 で行う。

### 11.11 SR1 の実装で決めたこと（2026-12-05、未リリース。LOW-3 段階 2 工程 2）

`low3-approval-binding.md` §3 の S2-4、S2-5、S2-6、S2-11 と S2-10 の一部（`ContentSpec.sensitive`）。
AB1（資源ごとの照合、Tunnel の承認の形式の変更、controller ファイルの digest の拘束）は含まない。

- **スナップショット（S2-5）**: `approval_snapshot::ApprovalSnapshot`（`Clone` でない。Debug は件数だけ）。
  再 plan の `FactSnapshot`（generation 0）と、モデルが読んだ controller ファイル（資源 id ごとの
  `Arc<ControllerFile>`）。probes の場所は F3 まで空。controller のメモリだけで、書き出し・ログ・
  digest をしない。
- **再 plan（S2-6、D-2）**: `Engine::new_approval_replan`（Plan のみ）。接続の前にモデルの controller
  ファイルをすべて読み、承認の経路で使えないもの（`refused_controller_file`）を接続の前に拒否する。
  `FactQuery::BootId` を参照の有無にかかわらず取り、取れなければ `snapshot_host_unproven` で止める。
  報告（`RunReport.approval_snapshot`）がスナップショットを持つ。
- **apply（S2-5、S2-6）**: `Engine::new_approved_apply(model, opts, progress, snapshot)`（Apply のみ。
  スナップショットを値で取る）。接続の前に、モデルが再 plan と同じ controller ファイル（メモリ上の同じ
  バイト。`Arc::ptr_eq`）を読むことを確かめ（`snapshot_mismatch`）、接続の直後に `hostname` と
  `boot.id` だけを読む（`/bin/hostname` と BootId の固定の argv）。boot.id が違えば・読めなければ・
  hostname が違えば変更の前に止める（`snapshot_host_changed` / `snapshot_host_unproven`）。facts は
  スナップショットのものを使い、取り直さない（拡張の facts も取らない）。§11.3 の無効化はそのまま働く。
  型の強制: 承認（`RiskContext.approval`）か固定のホスト鍵（`expect_host_key`、runner）を持つ Apply の
  Engine は、`new_approved_apply` 以外で作ると実行の最初に `snapshot_required` で止まる。
- **経路**: ローカル（`main.rs` の `execute`）は再 plan の報告からスナップショットを取り出して apply に
  渡す。照合の失敗では承認は使用済みのまま、ledger に `mismatch` を書く。runner は preflight の再 plan
  の報告をホストごとに集めて `apply_hosts` に渡す。再 plan の失敗は run の `mismatch`、apply の照合の
  失敗はそのホストの `failed`（後のホストは開始しない）。
- **controller ファイル（S2-4、S2-11）**: `src/ctlfile.rs`。読み込み（`Prepared` / `LoadState`）ごとの
  `Registry` が（解決したパス、書かれた綴り）ごとに 1 回だけ読み、凍結した各モデルとその複製が同じ
  `Arc` を共有する。読み方: 最後の要素を `O_NOFOLLOW`（`ELOOP` なら辿って読み、symlink だったと
  記録する）、通常ファイルだけ、上限 + 1 バイトまで読む（超えれば拒否。切り詰めない）、読む前後の
  fstat（dev、ino、size、mtime、ctime）と長さ、読んだ後に名前が同じ inode を指すこと（lstat）を
  確かめる。上限は 1 ファイル 16 MiB、1 回の読み込みの合計 64 MiB（同じ inode は 1 回と数える）。
  中身は `Zeroizing`。template は凍結時に読む（検査、参照する facts、描画が同じバイトを使う。L-4 を
  解消）。`source` は実行が最初に必要としたときに読む（Tunnel と MCP の凍結に読み取りを足さない）。
- **承認の経路以外の挙動（互換）**: symlink は従来どおり辿る（承認の経路だけ拒否）。template の上限
  超過・UTF-8 でない・読み取り中の変更は、どの経路でも読み込みのエラー（以前は描画時のエラー、または
  読み直した本文で描画）。`source` の上限超過・読み取り中の変更は、その資源を必要とした実行のエラー
  （以前は 16 MiB 以上も全体を読んだ。互換の変更）。不在・読めない `source` は従来どおり実行時の
  エラー。凍結の後に template を変えても実行には届かない（以前は描画時に読み直した。
  `tests/template_syntax.rs` の試験を改めた）。
- **S2-10（SR1 の分）**: `source` から読んだ内容の `ContentSpec.sensitive` を資源の `sensitive` と
  `derived_sensitive`（と `source` の綴りの sensitive）から決める（以前は常に false で、ほかの欄から
  sensitive になった資源の差分が出ていた）。`source` を sensitive な変数から作ることは従来どおり
  読み込みで拒否。digest の拘束は AB1。
- **§11.7 の扱い**: ローカルの経路で `refused_until_snapshot_reuse` を外し、F1 の facts を受け付ける。
  volatile な facts は `when` を含む資源のどこでも拒否（`refused_volatile_fact`。§11.7 の 3 からの
  逸脱）、facts でない名前は `refused_unknown_fact`。Tunnel は AB1 の `/4` まで今のまま。
  `refused_until_approved_plan_binding` は AB1 の監査まで残す。
- **残る窓（AB1 へ）**: controller ファイルの中身は再 plan の差分（plan の diff）でだけ承認と照合される
  （digest の拘束は AB1）。暗号化した秘密のファイル（`content: {secret}`）は Engine ごとに読む（SR1 の
  範囲外）。各資源の自身の観測の窓（§11.7 の既知の残留の 1 つ目）は残る。bundle は recipe ごとに
  `Registry` を持つ（同じファイルを 2 つの recipe が読めば 2 回読む）。

### 11.12 AB1 の実装で決めたこと（2026-12-05、未リリース。LOW-3 段階 2 工程 3）

`low3-approval-binding.md` §3 の S2-1〜S2-3、S2-7〜S2-10 と、SR1 の監査の LOW-1、LOW-2、LOW-4、
RECHECK-F1F4 の LOW-R1、LOW-R2、Owner 指示 §4（D7）、§5。W1 / R1 / F3 は含まない。

- **拘束（S2-1、S2-2、S2-10）**: `src/approved_plan.rs`。資源ごとの `applied_digest` は
  `Engine::applied_body` が作る 1 つの型付きの正規の本体（`src/canonical.rs`）の digest。中身は id と型、評価後の
  `with`（値ごとに型）、凍結された識別子（`frozen_part`: path、package・service・account の名前、program、
  creates、removes、`controller_source`、`secret` の参照）、書かれたままの `with`、`when` の式の文字列、依存と通知、
  sensitive、loop の位置と値、register 名、plugin origin、参照する facts の名前、template の本文と描画結果、
  `source` のバイト、秘密のバイト（それぞれ本体の中の SHA-256。本体全体を鍵付きで digest する）。
  **本体には入らず別の仕組みで拘束されるもの**（AUDIT-AB1-STAGE2 AB1-L3 で訂正）: host と target（content の
  `host`・`target`、SR1 の boot.id）、environment と変数（ローカル `sinter-approval-vars/2`、Tunnel
  `resolved_vars_digest`）、facts（`inputs_digest`。`check_dispatch` が別に比べる）、条件の結果（dispatch に至った
  ことと disposition の比較）。ローカルは controller の鍵の HMAC
  （`Binding::Keyed`）、Tunnel は鍵なし SHA-256（`Binding::Unkeyed`。sensitive と controller の入力は
  Tunnel が拒否するので、鍵なしの本体にそれらは入らない。入りうる場合は digest を作らず undeterminable）。
  256 KiB を超える本文・非 UTF-8・sensitive も本文の digest で拘束する（diff の表示の規則は変えない）。
  `model_digest` も `frozen_part` を使う。
- **形式（S2-3）**: ローカルの content と記録に `plan_schema`（`sinter-approved-plan/1`）、`plan`（資源ごとの
  id、disposition、execution、change、unknown、`applied_digest`、`inputs_digest`）、`handlers_pending`。
  schema の文字列は `/2` のまま（v1.18.0 は未リリース）。plan の無い記録は旧形式として拒否。
- **照合（S2-8、S2-9）**: ホスト全体の content digest の比較は早期の停止として残す。apply の Engine は
  各資源の `when` の評価と観測の後、変更の直前に `ApprovedPlan::check_dispatch` で記録の entry と比べ、
  通れば `Gate` を `TargetFs` に置く。変更なしで承認された資源は `mutation_permit` が拒否する
  （`no_change_approved`）。handler は承認に載っているか、通知元が `possible` で承認されたときだけ動く
  （`handler_not_approved`）。分類: `not_in_plan`、`disposition_differs`、`unknown_at_approval`、
  `plan_failed`、`undeterminable`、`content_differs`、`inputs_changed_since_plan`、`no_change_approved`、
  `handler_not_approved`。表示 `approved_plan_mismatch: <id>: <分類>: <理由>; nothing was changed for this
  resource, re-plan and approve again`（値・sensitive な資源のパス・digest を出さない）。
- **途中の不一致**: 要約 `approved_plan_mismatch` に `changed`、`unchanged`、`not_run`、
  `handlers_pending` を分けて出す。未実行を成功と見せない。ローカルは ledger の `mismatch` の entry と標準エラーに
  出す（標準出力の plan / apply の JSON には要約は無く、資源ごとの結果で拒否された資源が `failed`、後の資源が
  `blocked_by_fail_fast` などとして出る。AB1-L3 で記述を訂正）。runner はホストの report、ホストの `failed`、
  ledger の `mismatch`。
- **どの承認でも実行できない資源（AUDIT-AB1-STAGE2 AB1-M1）**: plan で dispatch されて結果が unknown、plan が
  失敗、または applied digest が決まらない資源を、1 つの関数 `approved_plan::unusable` で、ローカルの依頼を書く前
  （接続の後、何も書かない）、`sinter approve`、ローカルの記録の読み込み（使用済みにする前）、Tunnel の承認者
  （署名の前）の 4 か所で `approval_unusable` として拒否する。表示は「承認し直しても通らない」と言う。互換: plan は
  `command` を実行しないので、実行される `command` はどの plan でも unknown で、それを含む recipe はローカルの承認の経路では
  使えない（Tunnel は AB1 より前から `command` と unknown の plan を拒否しているので変化なし。`creates` / `removes` の guard が依頼の時点で成り立つ、または `when` が false のものは受け付ける）。
  `registers.*` を読む資源も同じ。§11.7 の `refused_until_approved_plan_binding` の「引き金なし」は `registers.*`
  については不正確だった: その参照は今のコードにあり、AB1 の後は `approval_unusable` で依頼の前に拒否される。
  `command` を argv の拘束で承認できるようにする設計は Owner 判断（未実装）。
- **Tunnel**: 依頼 `sinter-operate-request/3`、承認本文 `sinter-approval/4`。`observed` に
  `applied_digest` と `inputs_digest`（change digest が覆う）。`resolved_vars_digest` は型付きの
  `sinter-resolved-vars/2`（`varsresolve::tunnel_vars_digest`。L3S1-L2 を解消）。表示用の `/1` は不変。
  承認者は実行される資源の applied digest が null、または entry が不正な依頼を署名の前に拒否。runner は
  検証した依頼のホストの plan から `ApprovedPlan::from_host_plan` を作り、再 plan と apply を同じ鍵なしの
  拘束で行う。旧形式（依頼 `/1`、`/2`、承認 `/2`、`/3`）は「older Sinter」と明示して拒否。H-1（適用する
  パスでの検査）は不変。MCP の読み取り専用の経路に新しい副作用は無い。
- **秘密（SR1 LOW-2）**: `resource_secret` が 1 回の実行で 1 度だけ開き、`controller_secrets` に持つ。
  再 plan はそれを `ApprovalSnapshot::from_replan` に渡し、apply（Reused）はスナップショットからだけ読む
  （無ければ `snapshot_mismatch`）。
- **LOW-1**: 証明だけのために足した `boot.id` は `Facts.unlisted` に入れ、`fact_records` に出さない。
- **LOW-4**: (b) 1 ファイルの読み取りのバッファは size + 1 で 1 度だけ確保し、伸ばさない（伸ばすと消去
  されない複製が残る）。(a) プロセス全体で生きている controller ファイルのバイトの合計を 256 MiB に制限
  （`ProcessExceeded`、`refused_controller_file`。解放で戻る）。
- **D7**: YAML の入れ子は 128 段まで（`yaml::MAX_DEPTH` = `canonical::MAX_DEPTH`。型付き・型なしの
  変数、recipe、変数ファイル、inventory の YAML すべて。イベント列で数える）。recipe ファイルは 16 MiB
  まで（`document::MAX_RECIPE_BYTES`）。`--var` 64 KiB、変数ファイル 1 MiB は従来どおり。互換: 129 段
  以上・16 MiB 超の recipe は読み込みで拒否（実用の recipe には無い深さ・大きさ）。inventory の YAML の
  大きさの上限は無いまま（記録した残り）。
- **§5**: `--var` が recipe の既定と同じ値でも由来が違うので `approval_vars_mismatch` のまま。表示は値を
  出さず、新しい plan と承認が要ることを言う。

---

## 12. W1 when の拡張

### 12.1 既存 / 不足

§2.7。三値論理、Unknown の扱い（plan で unknown、apply で失敗）は既にある。
不足: G-14、G-15、比較・`in`・null・未定義（E0 で入る）。

### 12.2 設計

- 構文は E0 の式そのもの。when 専用の構文は作らない。
- 新しい名前空間 `resources.<id>`: 直接 `depends_on` に書いた資源の結果を読む
  （register と同じ規則）。フィールド: `status`（`succeeded` / `failed` /
  `indeterminate` / `skipped` / `guard_satisfied` / `unknown`）、`changed`（bool /
  Unknown）、`skipped_reason`。plan では、予測できるものだけ Known
  （変更の要否は plan で分かる型が多い）、実行の結果に依るものは Unknown。
- 依存先の skip を後続が読むには、今の「when: false の依存先は後続を
  `blocked_by_dependency` にする」（DESIGN §14）が障害になる。依存の形を 1 つ足す:

  ```yaml
  depends_on:
    - setup_swap                       # 今と同じ（skip は後続を止める）
    - { id: setup_swap, allow_skipped: true }   # skip を満たしたものとみなす
  ```

  `allow_skipped` は `skipped_by_condition` だけを満たしたものとみなす。failed、
  indeterminate、blocked は今と同じく満たさない（§18 OD-W1）。

### 12.3 4 区分の記録

結果の JSON に `condition: { result: true|false|unknown|error, reason?, inputs: [参照した
名前] }` を足す。text は `skipped (when: false)`、`unknown (when: fact virtualization.type
unavailable)` のように理由を出す。sensitive なら名前も伏せる。

### 12.4 エラーの扱い

- 構文と、静的に分かる型の誤り（`vars.port == "x"` で port が int など）は読み込み時に
  exit 2（今は実行時。前倒しは互換の変更なので §12.6）。
- 実行時のエラー（無いキー、Absent の比較、上限）: apply は今と同じく失敗して止まる。
  plan は**今は plan 全体を止める**（`src/engine.rs` 812〜814 行）。これを「その資源を
  error で記録し、後続を `blocked_by_dependency`（依存していれば）、plan の終了コード 4」
  に変える案と、今のままにする案がある（§18 OD-W2。推奨: 変える。理由: 1 つの式の誤りで
  他の資源の plan が見えなくなり、Tunnel の承認者が全体を判断できない。fail-closed は
  終了コード 4 と apply の拒否で保つ）。
- **OD-W2 を採るときの Tunnel の拒否（R1 で追加。M-6）**: 今は plan のエラーで
  `engine.run()` が `Err` になり、依頼そのものが作られない（`src/operate/tools.rs` 530〜540 行
  付近）。承認者は `observed.unknown != false` の資源だけを拒否する
  （`src/operate/approve.rs` 225〜229 行）。OD-W2 で error の記録を含む plan が `Ok` で返るように
  なると、拒否の条件を足さない限り、error の資源を含む依頼が承認できてしまう。そこで、
  `condition.result = error` の資源、または実行が failed の記録を 1 つでも含む plan は、
  (1) `sinter_request_apply`（依頼を作らない）、(2) 承認者の検証、(3) runner の
  `plan_refusals`（`src/operate/runner.rs` 843 行付近）、(4) ローカル承認の `sinter approve`
  のすべてで拒否する。**OD-W2 の変更と、この 4 か所の拒否は同じ変更で入れる**（片方だけを
  入れない）。OD-W2 を採らない場合は、今のまま plan 全体が止まり、依頼は作られない。

### 12.5 スキップと失敗の後続への影響（まとめ）

| 依存先の結果 | 後続（普通の `depends_on`） | 後続（`allow_skipped`） | handler |
|---|---|---|---|
| succeeded / guard_satisfied | 実行 | 実行 | 変更があれば通知 |
| skipped_by_condition | blocked_by_dependency | 実行 | 通知しない |
| unknown（plan） | unknown | unknown | — |
| failed / indeterminate | blocked（apply は fail-fast で以降すべて止まる） | 同左 | handler の段に進まない（DESIGN §13） |
| blocked_by_dependency | blocked | blocked | — |

### 12.6 互換性

- 既存の when はすべて同じ結果。plan のエラーの扱い（§12.4）と、型の誤りの読み込み時の
  検出は、**今は plan まで進むレシピが validate で落ちる**変更になる。DESIGN §47 と同様の
  変更記録を書く。型の誤りの読み込み時の検出を入れるかは Owner の判断事項にする
  （§18 OD-W3）。入れない場合は今と同じく実行時のエラー。

### 12.7 使い方の例（確かめる例）

```yaml
- id: swapfile
  type: command
  when: facts.memory.total_bytes < 2147483648 && facts.swap.total_bytes == 0
  ...
- id: selinux_bool
  type: command        # 例。実際は専用の型があればそれを使う
  when: facts.selinux.mode == "enforcing"
- id: qemu_ga
  type: package
  with: { name: qemu-guest-agent, state: present }
  when: facts.virtualization.type == "kvm"
- id: epel
  type: package
  with: { name: epel-release, state: present }
  when: facts.os.id in ["rocky", "almalinux", "rhel"] && facts.os.version_major >= 9
- id: app_conf
  type: template
  with:
    path: /etc/app.conf
    source: app.conf.j2
    vars:
      workers: "{{ vars.workers_by_env[vars.environment] }}"
```

最後の例の `vars.environment` は、V1 で作る読み取り専用の組み込み変数
（`--env` の名前。宣言不要、上書き不可）。facts ではなく変数にするのは、接続の前に
決まる静的な値だから（§18 OD-V2）。細則（R1 で追加。L-5）:

- 利用者のレシピ（include を含む）が `environment` という変数を宣言していたら、
  `environments` の有無に関わらず読み込み時に exit 2（`reserved_variable_name`）。
  公開済みの例と docs-site に衝突は無い（独立レビューの grep で確認）。変数ファイル・
  環境ファイル・bundle の `vars`・`--var` で `environment` を与えても exit 2。
- `environments` の無い project（または project file なし）では、`vars.environment` は
  Absent。`defined(vars.environment)` か `??` で守らずに読むと、§6.3 の規則で読み込み時に
  exit 2（`absent_unguarded`）。
- 既存のレシピで `environment` を宣言しているものは読み込めなくなる（互換の変更）。
  その名前を予約するかは §18 OD-V9。

`facts.selinux.mode` は F2 の `security` を `gather` したときだけ読める。読まないで参照
すると読み込み時に exit 2（`fact_not_gathered`）。

### 12.8 テスト計画、工数、依存

- テスト: 上の 5 例を fake host（メモリ、SELinux、仮想化、OS、環境）で正負とも、
  facts が取れないときに skip ではなく unknown / 失敗になること、`resources.<id>` の
  直接依存の要求、`allow_skipped` の表のすべての行、plan のエラーの扱い（OD-W2 の
  決定どおり）、OD-W2 を採るときの 4 か所の拒否（error を含む plan の依頼・承認・claim・
  ローカル承認）、`environment` の予約と Absent。
- 既存の安全性（M-13）: `resources.<id>` と `vars.environment` を P0 のリテラルの要求の
  あるフィールドに使ったレシピが Tunnel で拒否されること。`resources.<id>` と
  `allow_skipped` を含むレシピが、AB1 の前は §11.7 で拒否されること。
- 工数 3.5〜4.5 人日（M-6 の 4 か所の拒否 0.5 を含む）。依存: E0、F1（例のため）、F3 / F4
  （probe の Unknown の理由）。

### 12.9 実装の状況（v1.18.0 W1、branch work/v1.18.0-w1）

状態（2026-12-06）: 実装とテストを完了（ローカルの commit のみ。未リリース、実機は未確認、独立監査は未実施）。
OD-W1〜W3 は推奨どおり、承認の経路は Owner 指示 2026-12-06 #4 §3.5（F3 の案 B と同じ拒否。承認の形式は
変えない）。DESIGN §9.1。実装の報告は
`<PROJECT_ROOT>/audit-artifacts/v1.18.0-impl/w1/IMPLEMENTATION-REPORT.md`。この節の記述との差と補足:

- `status` の値に `blocked`（依存先が blocked_by_dependency / fail-fast）を足した。when は依存の判定の前に
  評価するので、blocked の依存先を読む式が値を持つ必要がある。§12.2 の `unknown` は文字列ではなく
  三値の Unknown（理由 `apply_time_value`）にした（Unknown を値として比較できないようにするため）。
- plan では、実行される資源の `status` を Unknown にした（成功するかは apply が実行して初めて分かる）。
  `changed` は plan の予測（例: 内容の違う file は true）、skip・blocked・guard_satisfied は plan で決まる。
  plan が unknown の資源（plan で実行しない command など）は全フィールドが Unknown。
- `skipped_reason` は skip なら `"when_false"`、それ以外は null。null は文字列と比較できない（E0）ので、
  `is null` か `?? ""` で読む。
- `resources.<id>` は `changed_when` では拒否（register と同じ）。ループの実体（`x[0]`）と plugin が展開する
  資源の id は読めない（直接 `depends_on` の規則のため）。
- §12.3 の text の理由は既存の表示（`condition evaluated to false`、`condition is Unknown in plan (...)`）の
  まま変えていない。condition の記録は plan / apply の JSON と MCP の plan に出し、audit の JSON と Tunnel の
  host plan には入れない（承認の形式を変えないため。§16 の W1 行の「observed に条件の結果」は実施しない）。
- OD-W2 は when の実行時エラーだけに適用した。E0 の実行全体の予算（20,000,000）を使い切ったときは、
  一つの式の誤りではないので、今までどおり plan 全体を止める。plan のその他のエラー（資源の plan 自体の
  失敗の扱い）は変えていない。
- OD-W3 の型の検査は when に限った（両辺の型が静的に分かる比較の不一致、`&&` / `||` / `!` の
  非 boolean の被演算子、非 boolean の条件）。変更記録は DESIGN §9.1 の末尾。
- 承認の経路: `facts::binding_refusals`（`approval_path_refusals` の先頭でも呼ぶ）が、`resources.<id>` を
  どこかで読む資源と `allow_skipped` を `refused_until_approved_plan_binding` で拒否する。ローカルの
  `plan --approval-request` / `apply --approval`、Tunnel の依頼・承認者・co-sign・runner、engine の 2 か所の
  ガード（承認の経路の run では `resources` を scope に入れない）。F3 と違い `sinter approve` でも拒否する:
  依頼の既存の `fact_refs` に印（`unbound:resources.<id>`、`unbound:allow_skipped.<id>`）を入れ、
  依頼の検査（書き込みと `sinter approve`）がこれを拒否する（古い Sinter は未知の fact として拒否）。
  error を含む plan は、ローカルの依頼と `sinter approve` と Tunnel の承認者で `approved_plan::unusable`
  （plan_failed）、Tunnel の依頼と runner で `policy::plan_refusals` により拒否する（§12.4 M-6）。
- ローカル `sinter approve` の拒否の範囲（監査 W1 L-1）: `sinter approve` が見るのは依頼の本文
  （keyed digest と `fact_refs`）だけで、レシピは見ない。したがって approve の拒否は依頼の書き手が
  入れた `unbound:` の印による。レシピから独立した検出ではない。印の無い依頼（controller 鍵で手作りした
  もの。旧版は `resources.*` と `allow_skipped` を書けないので作れない）は approve を通りうるが、
  次の後段で止まる:
  1. ローカルの `apply --approval` の静的検査（`approval_path_check`）が接続の前に拒否し、承認は unused のまま。
  2. engine のガード（`Engine::new_approval_replan` の接続の前と、承認の文脈の run）が拒否する。
  3. 再 plan の content には印が入るので、印の無い承認の `content_digest` と一致しない。
  4. Tunnel の承認者・co-sign・runner は依頼の中のレシピを読み直して `policy::refusals` を呼び、
     独立に検出する。
  依頼を書く前の `plan --approval-request` も同じ静的検査で拒否する。レシピの独立な検査を approve に
  入れるには依頼の形式の変更が要り、Owner §3.5 により行わない。R1 で同じ方式を使うときも同じ記述を付ける。

---

## 13. R1 register の拡張

### 13.1 既存 / 不足

§2.9。不足: G-16、G-17。

### 13.2 結果の構造

すべての資源の型で `register: <name>` を書けるようにする（ループの中は今と同じく禁止）。

```text
registers.<name> = {
  status:   succeeded | failed | indeterminate | skipped | guard_satisfied | unknown,
  changed:  bool | null,
  skipped:  bool,
  reason:   string | null,            # 構造化した理由のコード（自由文でない）
  observed: { 型ごとの閉じたフィールド },   # 変更の前の観測（読み取りだけの結果）
  result:   { 型ごとの閉じたフィールド },   # 変更の後の検証の結果
  # command だけ（今と同じ）:
  executed, exit_code, stdout, stderr, stdout_complete, stderr_complete, execution
}
```

- 型ごとのフィールドの例: `file` / `template` → `observed.kind`、`observed.sha256`、
  `result.sha256`。`package` → `observed.versions[]`、`result.versions[]`。`service` →
  `observed.active_state`、`result.active_state`。plugin の型は、型の定義が出力の
  フィールドを宣言したときだけ（P2 以降の設計。v1.18.0 では Core の型だけ）。
- command の今のフィールドは同じ名前・同じ意味で残す（互換）。

### 13.3 plan の時点と apply の時点

| フィールド | plan | apply |
|---|---|---|
| `observed.*` | Known（plan も観測する）。ただし前の資源の変更で古くなるものは Unknown（§11.3 と同じ規則） | Known |
| `changed` | 予測が確定する型は Known（例: file の内容が同じ → false）、それ以外は Unknown | Known |
| `result.*`、`status` | Unknown（`known_after: <id>`） | Known |
| command の出力 | Unknown（今と同じ） | Known |

audit では `observed.*` だけが Known で、ほかは Unknown（今の audit の register と同じ
方針、`src/audit.rs` 291〜296 行）。

plan の時点で決まらない値が承認の範囲を超えないことを実際に守っているのは、今の
「unknown の plan は承認できない」規則である（`src/operate/approve.rs` 225〜229 行。
`observed.unknown != false` の資源を含む依頼は拒否）。register や `resources.<id>` を参照して
plan で unknown になる資源を含む依頼は、この規則で承認できない。この設計はこの規則を保ち、
弱めない（R1 で明記。L-10）。

### 13.4 取り込みの上限

- command に `register_limit_bytes`（1 KiB〜1 MiB、既定 64 KiB）を足す。超えたら今と同じ
  く `*_complete = false` で、式で使うとエラー。今の 1 MiB（`MAX_CAPTURE`）を上限とし、
  既定を狭める（§18 OD-R1。互換のために既定を 1 MiB のままにする案もある）。
- `observed` / `result` の文字列は 4 KiB、リストは 1,024 まで。超えたらそのフィールドは
  Unavailable（切り詰めない）。

### 13.5 秘密

- 今の規則を保つ: 入力のどれかが sensitive なら register 全体が sensitive。sensitive な
  資源の register は sensitive。
- register の値は出力に表示しない（今と同じ）。JSON の結果にも入れない。参照した側の
  diff が sensitive の伝播で伏せられる。
- command の標準出力が秘密を含みうる場合（入力に sensitive な値が無くても、プログラムが
  秘密を出力するとき）は、資源に `sensitive: true` を書く必要がある。Sinter はプログラムの
  出力の中身を解析しない（DESIGN §31.3）。これを使い方の文書と Skills に書く（L-10）。

### 13.6 outputs と bindings との関係

| | register | outputs（provider / plugin §9） | bindings（provider §6） |
|---|---|---|---|
| 範囲 | 1 つのレシピの中、1 回の実行 | レシピ・ノードをまたぐ | provider のノード → ホストの段 |
| 型 | 資源の型ごとの閉じたフィールド | 型が宣言した出力（known-at 付き） | 制約の集合 |
| 秘密 | sensitive の伝播（秘密を含みうる） | 秘密を含まない（公開部分だけ） | 秘密を含まない |
| 承認 | 参照式が資源の `desired` に入る（展開前の文字列）。値は `observed` と `inputs_digest` を通す | 参照式と生成ノードの id が change digest に入る | 制約の集合が承認の本文に入る |
| 値の表現 | E0 の `Known | Unknown{reason, known_after}` | 同じ | — |

- 共通にするのは**値の表現**（E0）と「Unknown を具体値として読めない」規則だけ。名前空間は
  分ける（`registers.*` と `outputs.*`）。
- `{{ outputs.* }}` は E0 で予約語にし、有効にするのは provider と plugin の設計が
  決めてから。plugin の定義の中での展開（§15.2 の 2）は**この設計で緩めない**。
- register を outputs として他のレシピに渡すことはしない（register は秘密を含みうるため）。

### 13.7 Tunnel

- Tunnel では command が拒否されるので、command の register は使えないまま。
- **R1 で訂正（H-1）**: 初版は「他の型の register は Tunnel でも使える」と書いたが、register の
  値は apply の途中で決まり、今の runner は apply の各資源を承認と照合しない（§2.13）。
  そのため、**AB1（§11.6）が実装され独立監査を通るまで、`registers.*` と `resources.<id>` を
  参照するレシピは Tunnel とローカル承認で拒否する**（§11.7）。AB1 の後に許すかどうかは
  §18 OD-R2（推奨: AB1 の後に許す。`inputs_digest` に参照した `observed.*` を入れ、AB1 で
  資源ごとに比べる）。
  **注（2026-12-06）: OD-R2 は Owner 指示 2026-12-06 #4 で取り消された**（§18 の表の後の注）。AB1 の後も
  `registers.*` と `resources.<id>` は承認の経路で拒否する。`resources.<id>` の拒否は W1 で実装済み（§12.9）。
- 承認の範囲は、上の「unknown の plan は承認できない」規則でも守られる。

### 13.8 テスト計画、工数、依存

- テスト: 各 Core の型の `observed` / `result` のフィールド、plan / apply / audit の
  Known と Unknown の表、command の今のフィールドが同じこと（既存テストが無変更で通る）、
  `register_limit_bytes` の境界（64 KiB ちょうどと +1）、sensitive の伝播、ループの中の
  禁止、直接依存の要求、unknown になる register の参照を含む依頼が承認できないこと
  （今の規則の回帰）、AB1 の前の §11.7 の拒否。
- 既存の安全性（M-13）: `mode: "{{ registers.r.observed.mode }}"`、
  `groups: ["{{ registers… }}"]`、sysctl の名前、`env` の値に register を使ったレシピが
  Tunnel で今と同じく拒否されること（AB1 の後も）。
- 工数 4〜5 人日。依存: E0、W1（`resources.<id>` と結果の構造を共有）。

### 13.9 実装の状況（v1.18.0 R1、branch work/v1.18.0-r1）

状態（2026-12-06）: 実装とテストを完了（ローカルの commit のみ。未リリース、実機は未確認、独立監査は未実施）。
OD-R1 は推奨どおり（既定 64 KiB）。OD-R2 は Owner 指示 2026-12-06 #4 で取り消し、承認の経路では
`registers.*` を拒否する（AB1 の後も）。承認の形式と Tunnel の権限は変えていない。DESIGN §10.5.1。
実装の報告は `<PROJECT_ROOT>/audit-artifacts/v1.18.0-impl/r1/IMPLEMENTATION-REPORT.md`。この節までの記述との差と補足:

- `with.register` は Core の全 22 型で書ける（command 以外は検証の時に `with` から取り出す）。plugin の型と
  handler では今までどおり未知のフィールドとして拒否する。
- フィールドの名前はロードの時に型ごとに検査する（`unknown_field: registers.N.F: ...`）。command の
  register にもこの検査が新しく掛かる（互換の変化。存在しないフィールドを読む式は、今までは評価の時点のエラー
  `unknown command result field` だった。監査 R1 L-2 で訂正）。
- 自分の `when` で skip された生成元の register は、既知の値（`status == "skipped"`、command なら
  `executed == false` など）で読める（互換の変化。今までは skip された command の register は作られず、
  読むと `undefined register` のエラーで、apply ではその資源が失敗した。今は普通の `depends_on` を持つ側は
  blocked、`allow_skipped` を持つ側は実行される。監査 R1 L-1）。
- `observed` / `result` のフィールド: file・template は `kind`・`sha256`、directory は `kind`、link は
  `kind`・`target`、package は `installed`（§13.2 の版の一覧は入れていない。版の取得は既存の観測 API に
  無いため）、service は `active_state`。その他の型は共通のフィールドだけ。観測は既存の読み取り専用の
  API だけを使い、文字列 4 KiB、リスト 1024 要素で打ち切る。取得の失敗は Unknown
  （`register_field_unavailable`）。読まれない register の生成元は観測しない。
- plan: `observed` は既知（ただし、前の資源の変更・unknown・失敗で古くなりうるときは Unknown。パスを
  持たない型ではより厳しく、前のいずれかの変更で Unknown）。実行される資源の `status` と `result.*` は
  Unknown（`apply_time_value`）、command のフィールドは Unknown（`register_not_run`）。audit は
  `observed` だけを既知にする。plan と audit はコマンドを実行しない（テストで確認）。
- `status` の値は W1 の表（`blocked` を含む）に合わせた。
- `register_limit_bytes`（command だけ、1024〜1048576、既定 65536、`register` が必要）。既定は 1 MiB から
  64 KiB に狭まる（互換の変化。CHANGELOG）。既存の 1 MiB の取り込みの上限は上げていない。
- template の本文の Unknown は plan 全体を止めず、資源を unknown にする（apply では今までどおり失敗）。
- 承認の経路: `facts::binding_refusals` が `registers.*` を読む資源を拒否し、依頼の `fact_refs` に
  `unbound:registers.<name>` の印を入れる。拒否の場所は W1 と同じ（ローカルの `plan --approval-request` /
  `apply --approval` / `sinter approve`、Tunnel の依頼・承認者・co-sign・runner、engine の 2 か所の
  ガード。承認の経路の run では scope に register を入れない）。読まれない register の生成元は拒否しない。
- ローカル `sinter approve` の拒否の範囲: §12.9 の W1 の記述と同じ。approve はレシピを見ず、
  `unbound:registers.*` の印で拒否する。印の無い手作りの依頼は、`apply --approval` の静的検査、engine の
  ガード、再 plan の `content_digest` の不一致、Tunnel の承認者・co-sign・runner の `policy::refusals` で止まる。

---

## 14. T1 template の制御構文

### 14.1 既存 / 不足

§2.11。`{{ }}` だけで、`{% %}` / `{# #}` は拒否。不足: G-18、Z-3。

### 14.2 有効にする方法（opt-in）

```yaml
- id: nginx_vhosts
  type: template
  with:
    path: /etc/nginx/conf.d/vhosts.conf
    source: vhosts.conf.tmpl
    syntax: 2              # 既定は 1（今の意味）
    vars:
      vhosts: "{{ vars.vhosts }}"
```

- `syntax: 1`（既定）: 今と完全に同じ。`{% %}` は拒否、閉じの無い開きは平文。
- `syntax: 2`: 下の構文を解釈する。今は拒否しているタグに意味を与えるので、既存の
  テンプレートが黙って意味を変えることは無い（今それを含むテンプレートは読み込めない）。
  ただし閉じの無い `{%` は syntax 2 ではエラーになる（平文にしない）。
- `with.vars` の値に `{{ }}` を書けるようにする（今は R-3 の警告どおり平文。
  `src/model.rs` 3654 行付近）。syntax 2 のときだけ、`with` の他の値と同じく評価する
  （§18 OD-T2）。

### 14.3 構文（syntax 2）

| 構文 | 意味 |
|---|---|
| `{{ 式 }}`、`{{ 式 \| filter(args) }}` | 埋め込み。式は E0 |
| `{% if 式 %} … {% elif 式 %} … {% else %} … {% endif %}` | 条件は bool か Unknown（真偽値への暗黙変換なし） |
| `{% for x in 式 %} … {% else %} … {% endfor %}` | リスト（または `items(map)` のペア）。`for k, v in items(m)` 可。`loop.index`、`loop.index0`、`loop.first`、`loop.last`、`loop.length` |
| `{# … #}` | コメント |
| `{%- … -%}`、`{{- … -}}` | 空白の制御（隣の空白・改行を 1 つ側だけ取り除く） |
| `{% raw %} … {% endraw %}` | 中を平文にする（`{{` を書くため） |

フィルタ（閉じた一覧）: `default(x)`（E0 の `??` と同じ）、`join(sep)`、`length`、
`lower`、`upper`、`trim`、`indent(n, first=false)`、`sort`（スカラーのリストだけ、
決定的）、`items`、`keys`、`values`、`quote`（二重引用符で囲み `\` と `"` を
エスケープ）、`string`（**明示的な**スカラー → 文字列。暗黙の変換は無い）。
HTML のエスケープなど形式ごとのエスケープは入れない（設定ファイルの形式ごとに意味が
違うため）。

ループ変数: `for` が束縛した名前だけを裸の名前で読める（`{{ v.server_name }}`）。
名前空間の名前（`vars`、`facts` など）と同じ名前、外側のループ変数と同じ名前は
エラー（覆い隠しの禁止）。今の「裸の名前は不可」は、ループ変数以外では保つ
（§18 OD-T3）。

**入れないもの**: `include`、`import`、`extends`、`block`、`macro`、`call`、`set`、
`with`、`filter` ブロック、利用者定義のフィルタ・関数、`loop.cycle`、再帰ループ。

### 14.4 include と macro の評価

| | 価値 | 危険 | 判断 |
|---|---|---|---|
| include | 共通の断片の再利用（Apache の共通の段落など） | controller のファイルの読み取りが増える（今の `source` の閉じ込めと §40.1 の規則を断片にも要る）、承認の digest の対象が増える、MCP / Tunnel の `source` の拒否と同じく拒否が要る、循環 | **v1.18.0 では入れない**。必要なら、レシピのディレクトリに閉じ、深さ 4、合計 1 MiB、循環の拒否、本文の SHA-256 を `desired` に入れる設計を別に作る |
| macro | 繰り返しの段落の関数化 | 再帰と呼び出しの深さ、評価の手数の見積りが難しくなる。for と vars の構造で多くは代替できる | **入れない**（§18 OD-T1） |

### 14.5 上限

| 対象 | 上限 | 超えたとき |
|---|---|---|
| テンプレートの本文 | 1 MiB（読み込み時と描画時の両方で、開いた記述子から上限 +1 バイトまで読む） | `template_too_large`（読み込み時 exit 2） |
| ブロックの入れ子 | 16 | `template_too_deep`（読み込み時） |
| ループの反復の合計（入れ子を含む 1 回の描画） | 100,000 | `template_iteration_limit` |
| 評価の手数（ノード訪問、式を含む） | 1,000,000 | `template_fuel_exhausted` |
| 出力 | 4 MiB（`indent` と `join` の結果も、作る前に長さを数えて同じ上限で検査する。最終出力が小さくても中間の結果が超えればエラー。AUDIT-T1 L-2、RECHECK-T1 INFO-R1） | `template_output_limit` |
| 経過時間 | 2 秒（手数の上限の後ろの安全網。決定性のために、通常は手数で止まる） | `template_timeout` |

上限の値は §18 OD-T4 で確認する。すべて描画時のエラーで、何も公開しない（今の
file の置き換えの契約、DESIGN §25）。

経過時間の上限の非決定性（R1 で明記。L-8）: 経過時間は controller の速さと負荷に依るので、
同じ入力が plan では通り、apply で `template_timeout` になることがありうる。そこで、
手数の上限（1,000,000）を、標準的な controller で 2 秒より十分短く終わる値に決め（実装時に
測って記録する）、経過時間は暴走に対する安全網としてだけ残す。経過時間で止まったときは
決定的でないことをエラーの文に書き（`template_timeout (non-deterministic safety limit)`）、
何も公開しない（fail-closed）。plan で通り apply で止まる場合も、変更は行われない。

### 14.6 意味の規則

- 未定義の名前: 読み込み時に、本文のすべての `vars.*` / `template.*` / ループ変数を
  検査する（FR-034 の検査を制御構文の中、短絡されうる枝の中、ループの中にも広げる）。
- Unknown: `if` の条件が Unknown、または埋め込みが Unknown なら、描画の結果全体が
  Unknown。plan では資源が unknown、apply では失敗（今の「template rendering produced
  Unknown」、`src/resources.rs` 2950 行付近）。
- sensitive: 描画の途中で 1 つでも sensitive な値を読めば、結果全体が sensitive（今と同じ）。
  `if` の条件が sensitive でも同じ（分岐の結果から値が推測できるため）。
- 出力は決定的: マップの反復はキーの辞書順、浮動小数点は今の canonical な書式。

### 14.7 実装方式の比較

| 観点 | A: 既存の式評価器を拡張する自前実装 | B: MiniJinja（Rust） | C: その他（Tera、Handlebars など） |
|---|---|---|---|
| 依存 | 増えない | 1 crate（と既定の機能の依存）。今の直接の依存は 11 crate（serde、serde_json、toml、saphyr-parser、ssh2、clap、sha2、libc、tempfile、age、zeroize。`Cargo.toml` 16〜31 行。R1 で訂正、L-3）で、age は固定版の方針 | B 以上に多い（Tera は正規表現などを引く。推測） |
| 意味の一致 | E0 の式・Unknown・sensitive の伝播・裸の名前の規則・暗黙変換の禁止をそのまま使える | Jinja の真偽値の暗黙変換（`{% if list %}`）と Undefined の意味を、Sinter の規則に合わせる層が要る。Unknown と sensitive を値に載せる仕組みが無く、ラッパーの値型が要る（推測） | B と同じ課題 |
| 上限 | §14.5 を自分で入れる | `fuel` 機能で手数を数えられる。`multi_template` を外すと include / import / extends を、`macros` を外すと macro を外せる（出典 S-1） | 機能ごとに異なる |
| 監査 | 新しいパーサーとインタープリタ（約 1,500〜2,500 行の推測）を監査する | 外部 crate の版の固定、更新の追跡（OSV）、ライセンス（Apache-2.0。出典 S-1 の記載で未確認）、機能の切り分けの検査 | 同左 |
| 互換 | Jinja の部分集合で、未対応の構文は明確なエラー | Jinja に近いが、Sinter の制限を足すと「動くはずの Jinja が動かない」場所の説明が要る | — |
| 工数（推測） | 8〜11 人日 | 5〜7 人日 + 意味の合わせ 2〜3 人日 + 依存の審査 1 人日 | 未見積り |

**推奨: A（自前実装）**。理由: (1) Unknown と sensitive の伝播、暗黙変換の禁止という
Sinter の中心の規則を、外部の値型に載せ替える層の方が危険で、監査の対象も結局増える。
(2) 依存を増やさない方針。(3) 必要な構文が小さい（include / macro なし）。
B を選ぶ場合の条件: 機能を `fuel` のほか最小にし、`multi_template` と `macros` を外し、
版を固定し、Sinter の値型の変換層と、真偽値の暗黙変換を拒否する検査（構文木の検査）を
付ける（§18 OD-T5）。

### 14.8 Tunnel と承認

- template は `source`（controller のファイル）を使うので、Tunnel では今と同じく拒否される。
  この設計で Tunnel に template を開く案は入れない。
- CLI では、テンプレートの本文の SHA-256 を `desired` に入れる（今は `controller_source`
  のパスだけで、本文は diff を通して承認に結び付く）。Tunnel に template を開くときの
  前提になるが、v1.18.0 の Tunnel の挙動は変えない。
- **プラグイン定義の中の式展開は別の信頼境界**であり、plugin-platform §15.2 の暫定制約 2
  （展開する型では `{{ }}` を拒否）を、この template の機能を理由に緩めない。syntax 2 の
  エンジンを plugin の定義・描画（P3 以降の Nginx のレンダラーなど）から呼べないように、
  入口の関数を template 資源の描画だけに限る（型で区別し、テストで示す）。

### 14.9 確かめる例（受入の fixture）

| 例 | 使う構文 |
|---|---|
| Nginx の複数の vhost | `for v in template.vhosts`、`if v.tls is not null`（または `"tls" in v`）、`join(" ")` |
| Apache の OS 別の設定 | `if facts.os.family == "debian"` / `elif facts.os.family == "redhat"`、`indent` |
| chrony のサーバーの一覧 | `for s in vars.ntp_servers`、`{%- -%}` で空行を出さない |
| Samba の複数の共有 | `for name, share in items(vars.shares)`、`default("no")` |
| HAProxy の backend | 入れ子の `for`（backend × server）、`loop.index` |
| stg と prod の差分 | `vars.environment`、`vars.workers_by_env[vars.environment]` |

各例について、golden の出力と、2 回描画して同じバイト列であること、`syntax: 1` との
違い（syntax 1 では拒否されること）を確かめる。

### 14.10 テスト計画

- 正例: §14.9 の 6 例、各フィルタ、空白の制御の組み合わせ、`raw`、空のリストの
  `for … else`。
- 負例: include / import / macro / set / extends / 利用者定義のフィルタ、閉じの無い
  タグ、`endif` の欠落、ループ変数の覆い隠し、真偽値の暗黙変換（`{% if vars.list %}`）、
  暗黙の型変換、Unknown の条件、上限の各種（本文 1 MiB+1、深さ 17、反復 100,001、
  手数、出力 4 MiB+1、経過時間）。
- 境界: 上限ちょうど、Unicode、CRLF の本文、末尾の改行の有無。
- 秘密: sensitive な値を `if` の条件・ループの対象・埋め込みに使ったときの diff の redacted、
  エラーに本文の断片が出ないこと（canary）。
- 信頼境界: plugin の展開・描画の入口から syntax 2 を呼べないこと（コンパイル時の型と
  テスト）、plugin の展開する型で `{{ }}` が今と同じく `schema_refused` になること。
- ファズ: 構文解析器に対するファズ（停止すること、パニックしないこと、上限で止まること）。

### 14.11 工数と依存

8〜11 人日（A の場合）。依存: E0。V1（`vars.environment`）、F1（OS 別の例）は例のため。

### 14.12 実装の状況（v1.18.0 T1、branch work/v1.18.0-t1）

状態（2026-12-06）: 独立監査 AUDIT-T1 は GO（LOW 2）。L-1（フィルタの作業用キーとループ変数の衝突）と
L-2（`indent` / `join` の出力上限の事前検査）を是正し、再確認 RECHECK-T1 は GO。監査済み commit
`cb5bb3f1` を `work/v1.18.0` へ統合（ローカルのみ）。

OD-T1..T5 は推奨どおり採用（A の自前実装、include / macro なし、§14.5 の上限、
syntax 2 での `with.vars` の評価、覆い隠しの無い裸のループ変数）。実装は
`src/resources/template2.rs`、DESIGN §26.4.1。この節の記述との差:

- §14.9 の「stg と prod の差分」の `vars.workers_by_env[vars.environment]` は、E0 の
  添字がリテラルだけなので書けない。`for env, n in items(vars.workers_by_env)` と
  `if env == vars.environment` で同じ出力を作る（テストはこの形）。動的な添字には
  式の中核の変更が要り、T1 の範囲外（main session の判断）。
- §14.2 の「閉じの無い `{%` は syntax 2 ではエラー」は `{#`、`{{` にも同じく適用。
- 承認の形式は変えていない。`syntax` と評価後の `vars` は評価後の `with` として、
  描画結果は `rendered_sha256` として、すでに applied_body（low3-approval-binding）に
  入る。
- syntax 1 の fail-closed の訂正: 埋め込み一つだけの本文がリスト / マップのとき、空の
  ファイルではなくエラーにする（syntax 2 と同じ）。
- 手数の測定（L-8）と ファズの記録は
  `<PROJECT_ROOT>/audit-artifacts/v1.18.0-impl/t1/IMPLEMENTATION-REPORT.md`。

---

## 15. PG1 PostgreSQL の initdb（専用の資源と汎用の when）

状態（2026-12-06）: **PG1a 実装（F3 の次の commit。監査済み `00d306a1` を `work/v1.18.0` へ統合。ローカルのみ）。独立監査は
CONDITIONAL GO で、M-2 を是正し（単一のレシピの probe に `refresh: on_use`）、再確認 RECHECK-F3PG1A は GO。
PG1b は未着手。** probe の型 `postgresql_data_dir` と §15.3 の分類、例 `04_initdb.yaml`（と単一のレシピ
`examples/recipes/postgresql-pgdg17.yaml`）の差し替え。実装の注意: 式に list のリテラルが無いため、§15.5 の
`state in ["absent", "empty"]` は `state == "absent" || state == "empty"` と書いた。§15.3 の優先順位は、
`absent` を `bad_ownership` の前に置いて調べる（無いディレクトリには所有者も `postmaster.pid` も無いので
結果は同じ）。所有者・mode が期待と違うディレクトリの中身は観測しない。実装の記述は DESIGN §11
（PostgreSQL data directory）。

### 15.1 方針

利用者が when を書かなくても安全になる**専用の資源** `postgresql_cluster` を優先し、
同じ分類を probe の型 `postgresql_data_dir`（§10.4）としても出して、汎用の when でも
使えるようにする。専用の資源は plugin（format 2）ではなく Core の型にする。理由:
状態の分類、変更の直前の再確認、`initdb` 自身の検査との組み合わせは、P1 の展開
（`package` / `service` の部品だけ、§15.2 の 1）では表せない。

工程を 2 つに分ける（R1。M-10）:

- **PG1a**（1.5〜2 人日）: 状態の分類のコード（§15.3）、probe の型 `postgresql_data_dir`
  （§10.4、§15.5）、公開している例 `examples/bundles/postgresql-pgdg17/04_initdb.yaml` の
  差し替え（PG1b が入るまでは `probes` と `when` の形と注意書き。PG1b の後は
  `postgresql_cluster` に差し替える）。F3 の上に乗る。
- **PG1b**（4〜5.5 人日）: 専用の資源 `postgresql_cluster`（§15.2、§15.4 の再確認、
  `runuser` の固定 argv、§15.6 の拒否）。PG1a の上に乗る。

今の公開済みの例は `creates: …/PG_VERSION` だけで判断している。これは Owner が避けたい
「PG_VERSION が無いことだけで判断する」形そのもので、空でない未初期化のディレクトリ、版の
不一致、所有者の異常、symlink を区別しない。したがって、少なくとも PG1a は v1.18.0 に入れる。

### 15.2 構文（案）

```yaml
- id: pg_cluster
  type: postgresql_cluster
  with:
    data_dir: /var/lib/pgsql/17/data
    major_version: 17
    setup: pgdg_setup        # 閉じた一覧: pgdg_setup（/usr/pgsql-<v>/bin/postgresql-<v>-setup initdb）
                             #   | initdb（/usr/pgsql-<v>/bin/initdb -D <data_dir>） | debian（pg_createcluster）
    owner: postgres
    group: postgres
  depends_on: [pg_package]
```

実行するユーザー（R1 で追加。L-7）: initdb は root での実行を拒否する（PostgreSQL の挙動。
実機の確認は §17.5）。

- `setup: initdb`: `owner` のユーザーで、固定の argv
  `/usr/sbin/runuser -u <owner> -- /usr/pgsql-<v>/bin/initdb -D <data_dir>` を実行する。
  `<owner>` と `<data_dir>` は静的な値（facts / registers 不可）で、§20 の argv の規則で渡す。
  接続が root でない（`--sudo` なし）ときは、接続のユーザーが `owner` と同じ場合だけ
  `runuser` なしで実行し、違えば `pg_setup_identity` で拒否する。
- `setup: pgdg_setup`: PGDG のスクリプトは root で起動し、中で postgres に切り替える
  （スクリプトの挙動。実機の確認が要る）。root（`--sudo`）でなければ拒否。
- `setup: debian`: `pg_createcluster` は root で起動する。root でなければ拒否。

### 15.3 状態の分類

| `state` | 判定（すべて symlink を辿らない観測） | plan | apply |
|---|---|---|---|
| `absent` | `data_dir` が無い（親は信頼できる） | 作成と initdb を予定 | 作成 → 直前の再確認 → initdb |
| `empty` | ディレクトリ、項目 0、所有者と mode が期待どおり | initdb を予定 | 直前の再確認 → initdb |
| `initialized` | `PG_VERSION` が通常ファイルで中身が `major_version`、`global/pg_control` が通常ファイル、所有者が期待どおり | 変更なし | 変更なし |
| `version_mismatch` | `PG_VERSION` はあるが版が違う | **拒否**（`pg_version_mismatch`） | 拒否。何もしない |
| `not_empty_unrecognized` | 空でないが初期化済みと確認できない（`PG_VERSION` が無い、通常ファイルでない、`pg_control` が無いなど） | **拒否**（`pg_data_dir_not_empty`） | 拒否 |
| `bad_ownership` | 所有者・グループ・mode（0700 か 0750 以外）が期待と違う | **拒否**（`pg_data_dir_ownership`） | 拒否（直さない。データを持つディレクトリの権限を黙って変えない） |
| `symlink` | `data_dir` 自身が symlink | **拒否**（`pg_data_dir_symlink`） | 拒否 |
| `running` | `postmaster.pid` がある | 初期化済みなら変更なし、それ以外は拒否 | 同左 |
| `unobservable` | 権限なし、タイムアウト、信頼できない親 | unknown | 変更の前に失敗 |

拒否は資源の失敗（exit 5 相当）で、データには触れない。

判定の優先順位（R1 で追加。L-7）: 上から順に調べ、最初に当てはまったものに決める。
`unobservable`（どこかの観測ができない）→ `symlink` → 種類の異常（`data_dir` がディレクトリ
でない: `not_empty_unrecognized` に含める）→ `bad_ownership` → `running`（`postmaster.pid`
がある）→ `absent` → `empty` → `version_mismatch` → `initialized` → `not_empty_unrecognized`。
所有者の異常を版の判定より先にするのは、権限の誤ったディレクトリの中身を信用しないため。

専用のマウントポイントの注意（L-7）: データディレクトリがファイルシステムの最上位のとき、
`lost+found` があると `not_empty_unrecognized` になり、拒否される。データディレクトリは
マウントポイントの下のサブディレクトリにするよう文書に書く（`lost+found` を例外にはしない。
例外の名前を増やすと、未初期化のディレクトリを空とみなす余地が生まれるため）。

Owner の挙げた 8 つの状態との対応（L-7、NV-2）:

| Owner の状態 | §15.3 の `state` |
|---|---|
| ディレクトリがない | `absent` |
| 空のディレクトリ | `empty` |
| 初期化済み | `initialized`（`running` は初期化済みでサーバーが動いている場合の細分） |
| 空ではないが初期化済みと確認できない | `not_empty_unrecognized` |
| 版が合わない | `version_mismatch` |
| 所有者や権限がおかしい | `bad_ownership` |
| symlink | `symlink` |
| 状態を取得できない | `unobservable` |

`running` は Owner の 8 つに無い 9 番目の行で、初期化済みでない（または判定できない）ディレクトリで
サーバーのような何かが動いている異常と、初期化済みで動いている正常を分けるために置く。

### 15.4 TOCTOU 対策

1. plan と apply の最初の観測（上の分類）。
2. apply で、作成の直後と initdb の直前に、もう一度観測する: 同じ `(dev, inode)`、
   項目 0、所有者・mode が同じこと。違えば `pg_data_dir_changed` で止まる。
3. initdb は `-D <data_dir>` を明示し（`pgdg_setup` は環境変数を固定の baseline に限る）、
   initdb 自身の「空でないディレクトリを拒否する」検査に二重に頼る（initdb の挙動は
   未確認。実機で確かめる、§17.5）。
4. 実行後に `PG_VERSION` と `pg_control` を観測し、`initialized` でなければ失敗
   （change は possible）。
5. 2 回目の apply は `initialized` で変更なし（冪等）。

残る窓（R1 で明記。L-7）: 2 の観測し直しと 3 の initdb の実行は別のコマンドなので、その間に
別のプロセスがファイルを置く窓は残る。この窓は 3 の initdb 自身の「空でないディレクトリを
拒否する」検査で塞ぐ前提であり、**その挙動を実機（各 setup の種類、対象の PostgreSQL の版）で
確かめることを PG1b の前提条件にする**（§17.5）。確かめられなければ、PG1b は窓を塞げないと
文書に書き、Owner の判断を仰ぐ（§18 OD-P3）。

### 15.5 汎用の when の場合

```yaml
probes:
  pg: { type: postgresql_data_dir, path: /var/lib/pgsql/17/data, major_version: 17 }
resources:
  - id: pg_initdb
    type: command
    when: probes.pg.state in ["absent", "empty"]
    with:
      program: /usr/pgsql-17/bin/postgresql-17-setup
      args: ["initdb"]
      creates: /var/lib/pgsql/17/data/PG_VERSION
```

- 汎用の when は、変更の直前の再確認（§15.4 の 2）を持たない。`creates` の guard と
  initdb 自身の検査が残りの防御で、**専用の資源より弱い**ことを文書に書く。
- 落とし穴: `state` を Known の文字列 `unobservable` として返すと、上の `in` の比較は
  false になり、資源は黙って skip される（取得できないことを false として扱うことになる）。
  これを避けるため、probe の型 `postgresql_data_dir` は、観測できないときに `state` を
  文字列にせず Unknown（`probe_unavailable`）にする。これで when は unknown になり、
  plan は unknown、apply は変更の前に失敗する。§15.3 の表の `unobservable` は専用の資源の
  分類で、probe の値としては現れない。
- 拒否すべき状態（`version_mismatch` など）では when が false になり、資源は skip される。
  汎用の when では「データを壊さない」は満たすが、「異常を失敗として知らせる」は
  利用者が別に `when` を書かなければ満たさない。専用の資源を推奨する理由の 1 つ。

### 15.6 Tunnel、秘密、互換

- 専用の資源は initdb を実行する（command 相当）ので、Tunnel では high に分類する案と、
  拒否する案がある（§18 OD-P1。推奨: v1.18.0 では Tunnel で拒否）。今は `BUILTIN` に無い型は
  拒否される（`src/operate/policy.rs` 511〜534 行）ので、何もしなくても拒否されるが、将来
  `BUILTIN` に足したときに開かないよう、**`ALWAYS_REFUSED`（同 493〜509 行）に明示的に入れる**
  （R1。L-14）。MCP の manifest の境界（`MCP_REFUSED_TYPES`、`src/mcp.rs` 348 行〜）にも入れる。
- probe の型 `postgresql_data_dir`（PG1a）は読み取りだけなので、§10.6 の範囲の制限
  （`probe_paths`）の中で MCP / Tunnel でも使える。
- 秘密: 初期のスーパーユーザーのパスワードは扱わない（`--auth` は local の peer の既定）。
  パスワードを要する場合は `pgrole` の既存の秘密の経路を使う。
- 互換: 新しい型の追加。公開している例 `examples/bundles/postgresql-pgdg17/04_initdb.yaml` は、
  PG1a で `probes` と `when` の形に差し替え（「汎用の when は専用の資源より弱い」注意書きつき）、
  PG1b で `postgresql_cluster` に差し替える（R1 で変更。M-10。初版の「変えない」を改めた）。
  例の差し替えは、`tests/example_recipes.rs` などの例のテストと docs-site の参照を同じ変更で
  更新する。

### 15.7 テスト計画、工数、依存

- テスト: §15.3 のすべての行を fake target（`src/fakesys.rs` の FakeFs と FakePostgres を
  拡張）で、§15.4 の再確認の不一致（観測と initdb の間にファイルを置く故障注入）、
  2 回目の apply の冪等、汎用の when の版で `unobservable` が false にならないこと。
  判定の優先順位（複数の条件が同時に当てはまる組み合わせ: symlink かつ所有者の異常、
  所有者の異常かつ `PG_VERSION` あり、`lost+found` だけのディレクトリ）、実行のユーザー
  （root で `setup: initdb` → `runuser` の argv、root でない接続で owner と違う → 拒否）、
  `ALWAYS_REFUSED` と MCP の拒否、差し替えた例のテスト。
  実機（EL9 / EL10 の PGDG 17、Debian の `pg_createcluster`）は受入で別に行う。initdb の
  「空でないディレクトリの拒否」と root の拒否の確認は PG1b の前提条件（§15.4）。
- 工数 5.5〜7.5 人日（PG1a 1.5〜2、PG1b 4〜5.5）。依存: PG1a は F3、F4、E0。PG1b は PG1a。

---

## 16. Tunnel Apply と承認 digest（まとめ。R1 で改訂）

| 機能 | 承認の本文・記録への追加 | apply での確認 |
|---|---|---|
| Z0 | なし（拒否を足すだけ） | 依頼・承認者・runner で同じ拒否 |
| V1 環境と変数 | Tunnel: `environment`、ホストごとの `resolved_vars_digest`、ファイル（本文と SHA-256。順序は環境名から導く）。ローカル承認: content digest に `environment` と `resolved_vars_digest` | Tunnel: 承認者と runner が作り直して一致を確認、公開済みファイルとの一致、policy の target の `environment` との一致。ローカル承認: `apply --approval` で接続の前に照合（必須） |
| V2 スキーマ | なし（レシピの本文に含まれる） | — |
| V3 秘密の変数 | なし（Tunnel では拒否） | — |
| F1 / F2 facts | 資源の記録の `inputs_digest` | 今は plan のし直しのホスト全体の比較だけ。SR1 の後は plan のし直しのスナップショットを apply で再利用（§11.8）。SR1 までは新しい facts を承認の経路で拒否、volatile な値は `with` などで常に拒否（§11.7）。AB1 の後は資源ごと |
| F3 / F4 probes | 同上。`probes` の宣言はレシピの本文 | 同上（SR1 までは `probes.*` を承認の経路で拒否）。`read`・`digest`・範囲外のパスは MCP / Tunnel で拒否（§10.6）。`refresh: on_use` は AB1 まで拒否（§11.7） |
| W1 when | 記録の `observed` に条件の結果（**実装では入れていない**。承認の形式を変えないため。§12.9） | 同上。`resources.<id>` と `allow_skipped` は承認の経路で拒否（**AB1 の後も拒否**。Owner 指示 2026-12-06 #4 §3.5、§12.9）。OD-W2 を採ったので error を含む plan を 4 か所で拒否（§12.4、実装済み） |
| R1 register | `inputs_digest` に参照した `observed.*`（**実装では入れていない**。承認の経路では使えないため） | `registers.*` は承認の経路で拒否（**AB1 の後も拒否**。OD-R2 は Owner 指示 2026-12-06 #4 で取り消し。§13.7、§13.9、実装済み） |
| SR1 | なし（runner の中の受け渡し） | plan のし直しのスナップショットを apply の Engine に渡し、`boot.id` と `hostname` で同じホストを確認（§11.8） |
| AB1 | 承認した plan の資源ごとの記録を apply の Engine に渡す | 資源ごとに変更の直前で照合（§11.6） |
| T1 template | なし（Tunnel では拒否のまま） | — |
| PG1 | なし（`postgresql_cluster` は `ALWAYS_REFUSED`。`postgresql_data_dir` の probe は §10.6 の範囲で可） | — |

- 承認の本文のキーの集合が変わる（`body_shape`）ので、承認のスキーマ版を上げる。
  古い版の承認は新しい runner で拒否し、新しい版の承認は古い runner で拒否される
  （今の `sinter_version` の一致の規則で、版をまたぐ承認はもともと拒否される。
  `src/operate/request.rs` 91〜93 行）。
- MCP（読み取りだけの plan / audit）も同じ規則で、環境名の必須（§5.5）と、probes の範囲・
  `read`・`digest` の拒否（§10.6）を適用する。
- **plan の時点で決まらない値**は、今の「unknown の plan は承認できない」規則
  （`src/operate/approve.rs` 225〜229 行）で承認の外に置かれる。この規則を保つ。
  AB1 の後はこの規則を `approved_plan::unusable` にまとめ、ローカルの依頼・`sinter approve`・記録の読み込みと
  共用する（AUDIT-AB1-STAGE2 AB1-M1）。
- **鍵なしの digest（AB1、AUDIT-AB1-STAGE2 AB1-L4）**: Tunnel の `applied_digest` と `inputs_digest` は鍵なしの
  SHA-256 で、入るのは sensitive でない値と facts だけ（policy が sensitive・controller ファイル・秘密を拒否し、
  それらには鍵なしの applied digest を作らない）。依頼の読み手は依頼に平文である recipe から本体の残りを作れるので、
  低エントロピーの facts の値（`cpu.count`、`memory.total_bytes`、`kernel.release`、`virtualization.type` など）は
  候補を試して `inputs_digest` から戻せる。facts は秘密ではない（plan の出力と `fact_records` に出る）。`boot.id` は
  128 bit の乱数で戻せない。鍵付きにするには承認者と runner が共有する鍵が要るので、Tunnel の形式の次の変更の時に
  再評価する。
- **既存の Tunnel の安全性を弱めない（R1 で明記。M-13）**: P0 の F-1（`validate.program` の
  Tunnel での拒否）、A-1（package、dnf_module、レシピの `env:` が root のパッケージマネージャに
  届く経路の拒否）、S-1（setuid / setgid のモード）、S-2（高リスクのパス）、S-3（特権グループと
  ログインシェル）、S-4（危険な sysctl）、S-5（dnf_repository）の拒否と、重要なフィールドに
  リテラルを要求する規則（`src/operate/policy.rs` 778〜786 行の `literal_mode`、909〜916 行の
  `literal_str`、925〜999 行）は、**この設計で入る値の出どころのどれにも同じく適用する**:
  `facts.*`（追加の facts を含む）、`probes.*`、`registers.*`、`resources.<id>`、
  `vars.environment`、bundle の `vars`、環境ファイルの値、`--var`（Tunnel には無いが、
  ローカル承認の経路を含む）。
  - リテラルの判定（`has_interpolation`、`src/expressions.rs` 1157〜1171 行）は `{{` の有無で
    決まり、E0 の新しい構文（`[ ]`、`??`、`in`、関数）でも変わらない。E0 で字句を変えても、
    `has_interpolation` と policy のリテラルの判定は変えない（変える場合は P0 と同じ水準の
    独立監査を取る）。
  - 新しい名前空間の値は Known になるまでリテラルではない（展開を含む値）ので、今の規則で
    fail-closed に拒否される。この性質を各機能のテスト（§5.12、§10.7、§12.8、§13.8）で、
    名前空間ごとに S-1（`mode`）、S-3（`groups` / `shell`）、S-4（sysctl の名前）、A-1（`env`）、
    F-1（`validate.program`）について確かめる。

---

## 17. 工数、依存、順序、分割案（R1 で改訂）

### 17.1 機能ごとの工数（人日、実装とテスト。レビューと実機の受入は除く）

| ID | 機能 | 工数 | 依存 | 独立監査の水準 |
|---|---|---|---|---|
| Z0 | Z-1 の単独の是正（§5.14） | 0.5 | — | P0 の追補（軽い確認） |
| E0 | 共通の式と値の基盤（深さの上限 = Z-2 の是正を最初に） | 4〜6 | — | 工程ごと |
| V1 | 変数の層・環境・環境の衝突・`bind` の必須・`--var`・bundle の vars・由来・digest・Tunnel とローカル承認の拘束 | 6.5〜8.5 | Z0 | **P0 と同じ水準**（承認のスキーマを変える） |
| V2 | 型のスキーマ | 2〜3 | E0 | 工程ごと |
| V3 | 秘密の変数（FR-061） | 5〜7 | V1、V2、E0 | **別に要る**（秘密の新しい経路） |
| F1 | 基本の facts | 5〜7 | E0、F4 と同時 | 工程ごと |
| F2 | 追加の facts | 3〜4 | F1 | 工程ごと |
| F3 | probes（MCP / Tunnel の範囲の制限を含む） | 6.5〜8.5 | E0、F4 | 工程ごと |
| F4 | 鮮度（`inputs_digest`、§11.7 の暫定の拒否を含む） | 3〜4 | F1 と同時 | **P0 と同じ水準**（承認の記録を変える） |
| SR1 | 承認の経路でのスナップショットの引き継ぎ（§11.8）**R2 で新規** | 0.5〜1 | F1、F4 | **P0 と同じ水準**（F4 と一緒に） |
| AB1 | 承認した plan の拘束（§11.6）**R1 で新規** | 3〜4 | F4、SR1、W1、R1 | **P0 と同じ水準**（承認の拘束を変える） |
| W1 | when（M-6 の 4 か所の拒否を含む） | 3.5〜4.5 | E0、F1、F3、F4 | 工程ごと |
| R1 | register | 4〜5 | E0、W1 | 工程ごと |
| T1 | template（自前実装） | 8〜11 | E0 | 工程ごと（ファズの結果を含む） |
| PG1a | `postgresql_data_dir` の分類と probe、公開している例の差し替え | 1.5〜2 | F3、F4 | 工程ごと |
| PG1b | 専用の資源 `postgresql_cluster` | 4〜5.5 | PG1a、実機の前提条件（§15.4） | 工程ごと |
| — | DESIGN の改訂、Skills（EN / JA）、docs-site、例 | 3〜4 | 各機能 | — |
| 合計 | | **63〜85.5** | | |

- 「工程ごと」は、plugin の P1 と同じく、工程の完了時に独立レビューを 1 回取る水準。
  「P0 と同じ水準」は、承認・拘束・Tunnel の境界を変えるので、独立監査と、指摘の是正の後の
  再確認（RECHECK）まで取る水準（R1 で定義。L-9）。§18 OD-A1。
- 初版の 57〜78 人日からの増分（R2 で書き方を整えた。RN-L7）:

  | 版 | 増えた項目 | 増分 |
  |---|---|---|
  | R1 | AB1 の新設 | +3〜4 |
  | R1 | Z0 + V1（初版の V1 は 6〜8。R1 は Z0 0.5 + V1 6.5〜8.5 = 7〜9。ローカル承認の拘束、環境の衝突、`bind` の必須の分） | +1 |
  | R1 | F3 の範囲の制限 | +0.5 |
  | R1 | W1 の 4 か所の拒否 | +0.5 |
  | R1 | PG1 の実行ユーザーと例の差し替え（PG1a + PG1b = 5.5〜7.5、初版の PG1 は 5〜7） | +0.5 |
  | R1 の小計 | | +5.5〜6.5（62.5〜84.5） |
  | R2 | SR1 の新設 | +0.5〜1 |
  | 合計 | | **+6〜7.5（63〜85.5）** |
- F1 と F4 の依存（L-9）: F4 の取得元・時刻の記録の枠は F1 の中で使うので、同時に作る。
  循環ではなく、1 つの作業単位の中の順序である。

### 17.2 推奨の順序

1. **Z0**（単独、v1.18.0 の最初。V1 の判断を待たない）
2. **E0**（最初に深さの上限 = Z-2 の是正。続いて残り）
3. **V1** と **V2**（V1 は E0 と並行可）
4. **F1 + F4 + SR1 → F3 → PG1a**（SR1 と §11.7 の暫定の拒否は F1 + F4 と同じ工程。F3 と新しい facts を承認の経路で使えるのは SR1 の後）
5. **W1 → R1 → AB1**（AB1 が独立監査を通るまで、§11.7 の暫定の拒否を残す）
6. **T1**（E0 の後ならいつでも。V1 / F1 の後だと例が揃う）
7. **PG1b**（PG1a と実機の前提条件の後）
8. 後の版: **P6、V3、F2**（§17.4）

各段は独立の開発項目で、§4〜§15 の完了条件とテスト項目で閉じる。F3、W1、R1 が AB1 より
先にリリースされる場合でも、§11.7 の拒否が同じリリースに入っていれば、承認の経路の安全性は
保たれる（CLI の承認なしの apply では使える）。

### 17.3 v1.18.0 の既存計画への影響

既存の計画: plugin-platform §11 の合計 45〜62 人日は P0〜P8（P9 を除く）で、実装済みの
P0（2〜3）と P1（6〜8）を含む。残りの P2〜P8 は **37〜51 人日**（P6 の 8〜11 を含む）。
この設計の 63〜85.5 人日を足すと、残りの作業は **100〜136.5 人日**になる（依頼文の
「P2〜P8、45〜62 人日」をそのまま使うと 108〜147.5 人日）。

競合と共有:
- P2（公開の pipeline）と T1 は、どちらも「controller で作った内容を file の置き換えの
  契約で公開する」部分を使うが、作る物は別（P2 は staged tree と validator、T1 は描画）。
  衝突は小さい。
- P3 以降の Nginx などのレンダラーは plugin の閉じたテンプレートで、T1 のエンジンを使わない
  （§14.8 の信頼境界）。重複の実装に見えるが、境界を分ける意図的な重複である。
- §15.2 の 2（`{{ outputs }}`）は E0 の予約語だけで、決定は provider の設計と一緒に行う。
- E0 の字句の変更は、plugin の `{field}` の置換（`src/plugin/expand.rs`）とは別の構文で、
  影響しない（推測。P2 の作業者と確認が要る）。
- AB1 は Tunnel の runner と承認の構造を変える。plugin の §8.4（承認への plugin の構成要素、
  設計済み・未有効）と同じ場所を触るので、AB1 と §8.4 の有効化は同じ担当か、順序を決めて行う。

### 17.4 分割案

| 案 | v1.18.0 | 後の版 | v1.18.0 の合計 | 理由 |
|---|---|---|---|---|
| A: すべて v1.18.0 | P2〜P8 + 全工程 | — | 100〜136.5 | 一度に揃うが、期間と監査の量が最も大きい。秘密の新しい経路（V3、P6）が 2 つ同時に監査に入る |
| **B（推奨。R1 で改訂）**: 秘密の 2 経路と opt-in の F2 だけを次の小版へ | P2〜P5、P7、P8 + Z0、E0、V1、V2、F1、F4、SR1、F3、PG1a、W1、R1、AB1、T1、PG1b、文書 | v1.18.x: P6（8〜11、独立監査）、V3（5〜7、独立監査）、F2（3〜4）。計 16〜22 | **84〜114.5**（plugin 29〜40 + この設計 55〜74.5） | 秘密の新しい経路 2 つ（P6 と V3）を 1 回の秘密の監査にまとめる。F2 は opt-in で、基本の facts だけで when の主な例（メモリ、仮想化、OS）が書ける（SELinux の例だけは F2 が要ることを Owner への提示で明示する）。PG1 は Owner が initdb の安全性を明示的に求め、公開している例が避けたい形そのものなので v1.18.0 に残す（初版の「後の版」を改めた。M-10）。PG1b の実機の確認は P3 の EL10 aarch64 の実機の測定と同じ窓で行える |
| B-min: 受入の窓が取れない場合 | B から PG1b を除く（PG1a は残す） | B の後の版 + PG1b（4〜5.5）。計 20〜27.5 | 80〜109 | PG1b の前提条件（initdb の実機の挙動、§15.4）を v1.18.0 の受入の窓で確かめられないと分かった場合だけ。その場合も PG1a（分類の probe と例の差し替え）で「PG_VERSION だけで判断する」例は v1.18.0 で無くなる |
| C: 式の基盤を先に、plugin を後に | Z0、E0、V1、V2、F1、F4、SR1、F3、PG1a、W1、R1、AB1、T1、PG1b、文書 + P2 | v1.18.x: P3〜P8（P6 を含む）、V3、F2。計 36〜51 | 64〜85.5 | Owner の優先が変数・facts・when・template であれば合理的。plugin の計画（ADR 0008）の順序を変えるので Owner 判断 |

- 状態（2026-12-06）: F3 と PG1a は同じ branch（`work/v1.18.0-f3pg1a`）で、F3、PG1a の順に別の commit として
  実装した（「F3 だけを入れて PG1a を入れない構成」は取っていない）。PG1b は未着手。
- 案 B でも、v1.18.0 の作業は残りの plugin の作業（P6 を除く 29〜40 人日）の約 2.9 倍（84 / 29 ≈ 2.90、114.5 / 40 ≈ 2.86）に
  なる。期間とリスクの判断材料として、Owner への提示で強調する（独立レビュー §5）。
- 「理由なく将来の版へ移さない」に従い、後に回す項目にはそれぞれ理由を付けた。後に回す項目も
  設計はこの文書で完了しており、v1.18.x の作業はこの設計から始められる。

### 17.5 実機の確認（受入。工数の外）

- F1 / F2: 各 OS ラベルでの値（native aarch64 の Rocky 10 VM、x86_64 は既存の Windows
  の Hyper-V か emulation。emulation の結果は native と分けて記録する）。仮想化の種類は
  KVM と Hyper-V の 2 種類を最低限。
- PG1b の前提条件: PGDG 17 の `postgresql-17-setup initdb` と、`runuser` 経由の `initdb -D`
  の、空でないディレクトリに対する挙動と root での実行の拒否（§15.4、§15.2）。Debian の
  `pg_createcluster` も同じ。P3 の実機の測定と同じ窓で行う。
- T1: 実機は不要（controller の描画）。golden の出力を実際の nginx / apachectl / testparm /
  haproxy の検査に通すのは任意（plugin の P3〜P5 の受入と一緒に行える）。

---

## 18. Owner の判断が必要な事項（推奨つき。R1 で追加・改訂）

| ID | 判断事項 | 選択肢 | 推奨 |
|---|---|---|---|
| OD-S1 | v1.18.0 の範囲 | §17.4 の A / B / B-min / C | **B**（PG1 を v1.18.0 に残す） |
| OD-Z1 | Z-1 の是正の時期（R1 で改訂） | Z0 として V1 と切り離し、v1.18.0 の最初に単独で直す（約 0.5 人日） / V1 と一緒に | **Z0 として先に単独で**（独立レビューの推奨。拒否を足すだけで V1 の判断に依らない）。Skills と docs-site の `tunnel-apply` の guide に今の挙動の注意書きを Z0 と同時に入れる |
| OD-AB1 | 承認した plan の拘束（AB1）を v1.18.0 で実装するか（R1 で追加。R2 で判断材料を追加） | v1.18.0 で実装 / 実装せず §11.7 の暫定の拒否を続ける | **v1.18.0 で実装**。それまでは §11.7 の拒否を同じリリースに入れる。判断材料（R2。RN-M1）: SR1 があれば facts と probes による条件分岐の窓は AB1 なしでも塞がり、残るのは各資源の自身の観測の窓（今の普通の資源と同じ種類）だけ。SR1 が無ければ新しい facts と probes を承認の経路で拒否する（§11.7） |
| OD-A1 | 承認のスキーマ・拘束を変える工程（V1、F4、AB1）の独立監査の水準（R1 で追加。M-12-8） | P0 と同じ水準（監査 + 再確認） / 工程ごとのレビュー | **P0 と同じ水準** |
| OD-E1 | 字句の変更（`.` と `[ ]` を独立のトークンに） | 変える / 今のまま（構造の参照を入れない） | 変える（G-7 の前提。`has_interpolation` と policy のリテラルの判定は変えない） |
| OD-E2 | 算術演算子 | 入れない / `+ - * /` を整数だけ | 入れない |
| OD-V1 | `--env` の必須 | environments があれば常に必須 / project に `default_environment` を許す | 常に必須（既定の環境を作らない） |
| OD-V2 | 環境名の参照 | 組み込みの変数 `vars.environment` / facts / 参照させない | `vars.environment`（静的・上書き不可） |
| OD-V3 | `recipe_vars` と環境ファイルの併用 | 併用可（環境は全レシピの土台） / 併用不可 | 併用可（OD-V8 の衝突の規則とあわせて） |
| OD-V4 | 環境と対象の対応の必須化（R1 で改訂。M-4、M-12-2） | CLI: `bind.<env>.inventory` を必須 / 任意。Tunnel: policy の target の `environment` を必須 / 任意 | **両方とも必須**（`environments` を使うとき） |
| OD-V5 | 秘密の参照に限り、変数ファイル・環境ファイルが sensitive な変数に値を与えることを許す | 許す / 許さない（秘密はレシピの既定値だけ） | 許す（平文の上書きの禁止と閉じ込めの規則は保つ） |
| OD-V6 | 秘密の変数を when で使う | 禁止 / 許す | 禁止 |
| OD-V7 | `--var` の値の形式 | YAML flow の 1 リテラル（型は厳密） / `NAME:TYPE=VALUE` | YAML flow |
| OD-V8 | 環境ファイルの優先順位（R1 で追加。M-3、M-12-1。R2 で (b+) を追加。RN-L6） | (a) 環境ファイルを最上位 / (b) 環境ファイルと後のファイルの同じ層に同じ名前なら exit 2 / (b+) 層に関わらず、環境ファイルの値を後のファイルが負かせば exit 2 / (c) 今の並びで負かした層を表示 | **(b)**（違う層で負ける形は表示つきの既知の残留。§5.4）。取り違えを例外なく止めたいなら (b+) |
| OD-V9 | 組み込みの変数名 `environment` の予約（R1 で追加。L-5、M-12-5） | 予約する（宣言・上書きは exit 2、environments が無ければ Absent） / 別の名前（`sinter_environment` など） | 予約する（衝突は公開済みの例と docs-site に無い） |
| OD-V10 | CLI の `--var` を導入するか、`--expect-vars-digest` を必須にするか（R1 で追加。M-12-4） | 導入する / しない。導入するなら `--expect-vars-digest` を `--var` のある apply で必須 / 任意 | **導入する**。承認なしの apply では任意、承認の経路（`--approval`）では解決結果の照合を必須（§5.8）。DESIGN §19.5 の「there is no command-line var」を改訂する |
| OD-V11 | bundle の変数を導入するか（R1 で追加。M-12-3） | 導入する（既定値だけ、宣言はレシピ） / しない | **導入する**。DESIGN §19.5 の「A bundle has no variables of its own」を改訂する |
| OD-F1 | 個別の状態の取得のキーと名前空間 | `probes:` / `probes.<n>` ・ `facts:` / `facts.<n>` | `probes` |
| OD-F2 | MCP / Tunnel での probes（R1 で改訂。M-7） | (a) `probe_paths` の範囲の中で許可、`read` と `digest` は拒否、値は MCP の出力に出さない / (b) 全部拒否 / (c) `read` だけ拒否（初版の推奨） | **(a)**。範囲（`probe_paths`）の既定は空（何も許さない）で、運用者が target ごとに書く |
| OD-F3 | MCP の出力に追加の facts（IP、MAC など）を出す | 出さない / 出す | 出さない |
| OD-F4 | 承認の経路での volatile な値（`uptime_seconds`、`swap.free_bytes`、`free_space` の値、`mtime`、`size`）（R2 で追加。RN-M1） | (a) `with`・template・`changed_when` で常に拒否、`when` は SR1 の後だけ許す / (b) すべての式の場所で拒否 / (c) 注意書きだけ | **(a)**（§11.7 の 3） |
| OD-SR1 | SR1 を v1.18.0 で実装するか（R2 で追加。RN-M1） | 実装する（F1 + F4 と同じ工程） / 実装せず、承認の経路で新しい facts と probes を拒否し続ける | **実装する**（0.5〜1 人日） |
| OD-W1 | 依存先の skip を満たしたとみなす `allow_skipped` | 入れる / 入れない | 入れる（承認の経路では AB1 まで拒否） |
| OD-W2 | plan での when の実行時エラー（R1 で条件を追加。M-6） | 資源を error で記録し plan は続けて exit 4（error を含む plan は依頼・承認者・runner・ローカル承認の 4 か所で拒否） / 今のまま plan 全体を止める | 続けて exit 4（4 か所の拒否を同じ変更で入れることが条件） |
| OD-W3 | 型の誤りを読み込みの時点で検出する（互換の変更。R1 で追加。M-12-6） | 入れる（今は plan まで進むレシピが validate で落ちる） / 入れない（今と同じく実行時） | 入れる（DESIGN §47 と同様の変更記録を付ける） |
| OD-R1 | register の取り込みの既定 | 64 KiB に狭める / 1 MiB のまま | 64 KiB（明示で 1 MiB まで） |
| OD-R2 | Tunnel で command 以外の register と `resources.<id>` を許すか（R1 で追加。M-12-7、H-1） | AB1 の後に許す / Tunnel では常に拒否 | **AB1 が独立監査を通った後に許す**。それまでは拒否（§11.7） |
| OD-T1 | include と macro | 入れない / include だけ別の設計で / 両方 | 入れない |
| OD-T2 | syntax 2 で `with.vars` の `{{ }}` を評価する | する / しない | する |
| OD-T3 | ループ変数の裸の名前 | 許す（覆い隠し禁止） / `loop_vars.x` のような名前空間 | 許す |
| OD-T4 | template の上限（§14.5 の値） | 表の値 / 別の値 | 表の値（手数の上限は実装時の測定で 2 秒より十分短く決める） |
| OD-T5 | 実装方式 | A 自前 / B MiniJinja | A |
| OD-P1 | `postgresql_cluster` の Tunnel での扱い | 拒否（`ALWAYS_REFUSED` に明示） / high で許可 | v1.18.0 では拒否 |
| OD-P2 | 専用の資源を Core の型にする | Core / 将来の plugin | Core |
| OD-P3 | initdb の「空でないディレクトリの拒否」を実機で確かめられない場合の PG1b（R1 で追加。L-7） | 残る窓を文書に書いて PG1b を出す / PG1b を出さず PG1a だけにする（案 B-min） | PG1a だけにする（確かめられない防御を前提にしない） |

**OD-R2 の取り消し（Owner 指示 2026-12-06 #4）**: 上の表の OD-R2（「AB1 が独立監査を通った後に
Tunnel で command 以外の register と `resources.<id>` を許す」）と §18.1 の OD-R2 の判断は**取り消された**。
AB1 の後も、承認と apply の間で安全に拘束できると証明できない W1 / R1 の動的な値（`resources.<id>.*`、
`allow_skipped`、`registers.*`）は、依頼・承認者・Tunnel の runner・ローカル承認の apply の 4 か所で拒否する
（`sinter approve` の側でも拒否する）。承認の形式の変更、自動の緩和、Tunnel の権限の拡大はしない。
W1 の実装は §12.9、R1 の実装は §13.9。

plugin-platform §15.2 の暫定制約 2（展開する型の `{{ }}` の拒否）は、**この設計の判断事項に
含めない**。この要望を理由に緩めないため。

独立レビューの M-12 が挙げた漏れ 8 項目と、この表の対応: 1 → OD-V8、2 → OD-V4、3 → OD-V11、
4 → OD-V10、5 → OD-V9、6 → OD-W3、7 → OD-R2、8 → OD-A1。

### 18.1 Owner の判断の記録（2026-12-04、Owner 指示「v1.17.1 セキュリティ修正版準備・v1.18.0 追加開発計画確定・次工程開始指示」§1、§4、§5）

原則として上の表の推奨を採る。推奨と違うもの、Owner が明示した方針を太字にした。

| ID | Owner の判断 |
|---|---|
| OD-S1 | **案 B+**: 案 B を基本とする。P2〜P5、P7、P8（Nginx、Apache、Samba、Squid）と、Z0、E0、V1、V2、F1、F3、F4、W1、R1、T1、SR1、AB1、PG1a、PG1b を v1.18.0 の優先範囲とする。**MariaDB（P6）は v1.18.0 の候補に残し、延期を確定しない**（共通の基盤の進み具合と、実装・監査の工数を見て再評価する）。V3（秘密の変数）、F2（追加の facts）、discover の強化、age による秘密の暗号化収集は、次の機能追加版以降の優先候補 |
| OD-Z1 | Z0 として先に単独で直す（推奨どおり）。承認の経路では安全側に倒し、明示的なエラーを返す。端末の CLI の仕様と混同しない |
| OD-AB1、OD-SR1 | **SR1 と AB1 は v1.18.0 の必須の工程**。§11.7 の暫定の拒否を保ち、必要な実装と独立監査が終わる前に緩めない。依頼・承認者・runner・ローカル承認の 4 か所で拒否の漏れが無いことを確かめる。plan のし直しと apply の間の状態の変化、ホストの再起動、対象ホストの取り違え、資源ごとの実行内容の変化を検証する。**スナップショットを固定しても対象の状態は固定されない**。破壊的な操作や初期化は、実行の直前の状態の確認と安全な拒否を別に行う |
| OD-A1 | P0 と同じ水準（推奨どおり）。秘密、変数の解決、承認、式の評価、実行の制御に関わる変更はすべてこの水準 |
| OD-E1、OD-E2 | 字句を変える。算術演算子は入れない（推奨どおり） |
| OD-V1、OD-V2、OD-V3、OD-V4 | `environments` を使うときは `--env` を必須にし、**prod などへの暗黙のフォールバックを禁止**する。環境と inventory・target の対応を必須にする。**環境別の構成を使わない既存のレシピに、不要な環境の指定を強制しない**。`vars.environment`、`recipe_vars` との併用は推奨どおり |
| OD-V8 | **(b+)**（推奨の (b) より厳格）: 層に関わらず、環境ファイルの値が後のファイルに意図せず上書きされるなら拒否する。変数の値だけでなく、解決元・優先順位・競合の理由を確認できるようにする |
| OD-V5、OD-V6 | 推奨どおり（V3 の実装の時に適用する。V3 は次の機能追加版の候補） |
| OD-V7、OD-V9、OD-V10、OD-V11 | 推奨どおり。`--var` と bundle の変数を導入する。秘密をコマンドライン引数や平文のログに出さない |
| OD-F1、OD-F2、OD-F3、OD-F4 | 推奨どおり。facts と probes を分ける。**任意のシェルの実行を facts の収集に混ぜない**。不明・取得失敗・権限不足・存在しないを区別する。MCP / Tunnel では probes の `read` と `digest` を拒否し、`probe_paths` の既定は空。IP、MAC などを MCP の出力に無条件に含めない。取得の時点・取得元・鮮度を管理する |
| OD-W1、OD-W2、OD-W3 | 推奨どおり。三値論理を保ち、true / false / unknown / error を区別する。型の誤りはできる範囲で validate の時点で検出する。承認の経路での動的な値は SR1・AB1 の完了条件に従う |
| OD-R1、OD-R2 | 推奨どおり（既定 64 KiB、Tunnel では AB1 の独立監査の後に許す）。**注（2026-12-06）: OD-R2 は Owner 指示 2026-12-06 #4 で取り消し**、承認の経路では AB1 の後も拒否する。OD-R1 と取り消しは R1 で実装済み（§13.9） |
| OD-T1〜OD-T5 | 推奨どおり。既存の式の評価器を広げる自前の Rust 実装。if、elif、else、for、コメント、既定値、安全なフィルタ。include と macro は入れない。任意のコード、コマンド、ファイルの参照、ネットワークを許さない。入力・出力の大きさ、ループの回数、構文の深さ、評価の手数に上限を置く。既存のテンプレートとの互換を確かめる |
| OD-P1、OD-P2、OD-P3 | 推奨どおり。専用の資源は Core。v1.18.0 では Tunnel Apply からの利用を拒否する。正常な初期化済みの DB、存在しない、空、異常なデータディレクトリ、版の不一致、権限不足を区別し、既存の DB の破壊・再初期化・意図しない上書きを禁止する。**実機で安全性を確かめられなかった場合は PG1b を公開の対象から外し、次の版へ繰り越す** |
| plugin-platform §15.2 の暫定制約 2 | **保つ**（plugin の定義の中の `{{ }}` の拒否）。この要望を理由に緩めない |

承認の範囲（2026-12-04）: Z0、P2、E0 の実装・回帰試験・独立監査とローカルの commit。V1、V2、
F1 以降、P3 以降の製品の実装は、この判断だけでは始めない。版ごとの計画と延期した項目の引き継ぎは、
project root の `SINTER_VERSION_DEVELOPMENT_PLAN.md`（Git の管理外の正本）にある。

---

## 19. テストの横断方針

- すべての機能で、正例・負例・境界・秘密（canary が出力・JSON・run record・エラーに
  出ないこと）・plan と apply と audit の一致・Tunnel の境界（`src/operate/tests.rs`）を
  揃える。
- 変更系のコマンドが plan / audit で走らないことは、fake executor の実行記録で示す
  （既存の方針、DESIGN §12）。
- 新しい領域（`src/expressions.rs` の拡張、template のエンジン、probes、facts の収集）は
  `release/acceptance-impact.toml` に登録する（V117-L20 と同じ扱い）。
- **承認の経路の負例（R1 で追加。H-1、M-6、M-13）**: Tunnel Apply の依頼・承認者の検証・
  runner の claim・ローカル承認の 4 か所で、同じ入力が同じ理由で拒否されることを、1 つの
  表駆動のテストで確かめる。対象: §11.7 の暫定の拒否（`refresh: on_use`、`registers.*`、
  `resources.<id>`、`allow_skipped`）、OD-W2 を採る場合の error を含む plan、Z0 の拒否、
  §10.6 の probes の範囲・`read`・`digest`。あわせて、新しい名前空間ごとに S-1、S-3、S-4、
  A-1、F-1 のリテラルの要求が保たれることを確かめる（§16）。
- **SR1 の負例（R2。RN-M1）**: plan のし直しの後・apply の前に facts の元と probe の対象を変えても、
  承認の経路の apply が plan のし直しの値で評価すること、`boot.id` の違いで止まること、SR1 が
  無い構成で `probes.*` と新しい facts が 4 か所で拒否されること、volatile な値が `with` などで
  拒否されること（§11.7、§11.8）。
- **AB1 の負例**: plan のし直しの後、apply の資源の番の直前で観測の結果を変える fake executor
  を使い、変更が実行されず `approved_plan_mismatch` で止まること、その資源より前の変更の記録と
  後の資源の未実行が run record に残ることを確かめる（§11.6）。
- mutation testing は既定では行わない（AGENTS.md の方針）。行うなら、次の 5 つ以下の
  具体的な欠陥の仮説に限る: (1) Unknown を false として扱う、(2) Absent を null として扱う、
  (3) AB1 の資源ごとの照合（`inputs_digest` と記録の比較）を飛ばす、(4) 環境の未指定で
  既定の環境を読む、(5) §11.7 の暫定の拒否を 4 か所のうち 1 か所（runner）で外す。
  template の手数の上限は、通常の境界のテスト（上限ちょうどと 1 つ超え）で足りるので
  候補から外した。

---

## 20. 確認の区分の一覧と出典

### 20.1 確認済み（この作業でソース・本文を読んだもの）

§2 の表のすべての行（ファイルと行番号つき）。DESIGN.md §4.4、§6、§7、§9〜§11、§14、
§15、§19.2〜§19.5、§26.4、§31、§40.5、§49.5。plugin-platform §9、§11、§15。
provider-execution-model §4、§6、§7、§10。将来機能台帳の FR-034、FR-061。
Tunnel の承認の本文のキーと、`vars_digest` が変数ファイル 1 つの SHA-256 であること。
Tunnel で command、`source`、`include`、secret、plugin が拒否されること。Z-1 のコード上の
挙動、Z-3。
R1 で追加して確かめたもの: Tunnel の runner が `Mode::Plan` と `Mode::Apply` で別々の
`options` と Engine を作り、承認した plan を apply の Engine に渡さないこと
（`src/operate/runner.rs` 821〜864 行、937〜951 行。H-1）、「unknown の plan は承認できない」
規則（`src/operate/approve.rs` 225〜229 行）、plan のエラーで依頼が作られないこと
（`src/operate/tools.rs` 525〜542 行）、policy のリテラルの要求（`src/operate/policy.rs`
778〜786 行、909〜916 行、925〜999 行）と `BUILTIN` / `ALWAYS_REFUSED`（511〜534 行）、
`src/targetfs.rs` の観測関数の行番号、`Cargo.toml` の依存 11 crate、`resolve_reference` の
閉じ込めの規則（`src/secret_source.rs` 98 行付近）。将来機能台帳の FR-002、FR-003、FR-037。
競合調査台帳 §5 の C-013、C-018、C-019、C-025〜C-028 の機能キー（§2.16）。
R2 で追加して確かめたもの: facts を Engine の実行ごとに集めること（`gather_target_info`、
`src/engine.rs` 1684〜1693 行）、依頼の作成時の読み取りの接続（`SshRead`、`src/operate/tools.rs`
58 行付近）、`TargetPolicy` の欄（`read_ssh_user`、`write_ssh_user`、`accept_read_root` など。
`src/operate/policy.rs` 150〜172 行。`ssh_user` と `sudo` という欄は無い）、commit `d5159a5` の
変更ファイル。

### 20.2 推測

- Z-2（構文解析の深さでスタックを使い切る）。
- Z-1 の承認者への影響。
- E0 の新しい予約語が既存のレシピと衝突しないこと。
- register の値が出力に一切表示されないこと（`src/output.rs` の grep だけ）。
- 自前実装の行数、MiniJinja の意味の合わせに要る作業、Tera の依存。
- E0 の字句の変更が plugin の `{field}` の置換に影響しないこと。
- 工数のすべて（R1 で足した AB1 の 3〜4 人日、Z0 の 0.5 人日を含む）。
- ローカル承認の apply のコードの構造（DESIGN §43.4 の本文だけで判断した。§2.13）。
- AB1 の照合の場所（`mutation_permit` の前）に、今の Engine の構造のまま入口を作れること。
- SR1 の工数（0.5〜1 人日）と、ローカル承認の apply が 1 つの Engine の実行で plan と apply を
  行うかどうか（§11.8）。
- 台帳の R1 で L-12 と L-13 が反映されたこと（再レビューの報告による。台帳はこの改訂では読んでいない）。

### 20.3 未確認

- initdb が空でないディレクトリを拒否する挙動、root での実行を拒否する挙動、`runuser` 経由の
  固定の argv での実行（実機の確認が要る。§15.4、§17.5）。
- Owner の言う initdb の「8 つの状態」の一覧そのもの（§15.3 の対応表は推定。独立レビューの
  NV-2）。
- MCP の manifest の経路で深い式によりスタックを使い切ること（Z-2。実行していない。NV-1）。
- 各 C 項目が Owner の Day1 / Day2 のどの事例から出たか（競合調査台帳でも未確認）。
- `ip -j` の対応版、`systemd-detect-virt` の出力の網羅、efivars の SecureBoot の値の読み方の
  各ディストリビューションでの挙動、EL の再起動の要否の判定の妥当性。
- MiniJinja のライセンスと既定の機能の依存の木（S-1 のページの記載だけで、crate を取得して
  いない）。

### 20.4 外部の出典

- S-1: MiniJinja の API 文書（docs.rs、`minijinja` 3.1.0、2026-12-04 に参照）。
  記載: `fuel` 機能（`Environment::set_fuel`）で手数を制限できる、`multi_template` を外すと
  `include` / `import` / `from` / `extends` / `block` が無くなる、`macros` を外すと `macro` が
  無くなる、`serde` は既定で無効、`UndefinedBehavior` で未定義の扱いを設定できる。
  URL: https://docs.rs/minijinja/latest/minijinja/

---

## 21. 独立レビュー（2026-12-04）への対応表

対象のレビュー: `audit-artifacts/v1.18.0-impl/independent-audit/REVIEW-ADDITIONAL-REQUIREMENTS.md`
（CONDITIONAL GO。HIGH 1、MEDIUM 13、LOW 14、NOT VERIFIED 5）。

### 21.1 初回のレビューの指摘（R1 で対応。R2 で状態を更新）

R1 と R2 で設計書の編集者が変えたのはこの設計書だけである。ただし、L-12 と L-13 は台帳の R1
（別の作業）で、M-2 の注意書きは commit `d5159a5`（docs-site の `tunnel-apply` の guide の EN / JA と、
`sinter-safe-apply` の Skill の EN / JA）で、それぞれ反映された（R2 で更新。再レビュー RN-L3。
`d5159a5` の変更ファイルは `git show --stat` で確認、台帳の R1 は再レビュー §2 と §6 による）。

| 指摘 | 対応 | 場所 |
|---|---|---|
| H-1 | 対応。§2.13 と §11.5 の前提を訂正した（apply は承認した plan と資源ごとに照合しない）。承認した plan を資源ごとに拘束する工程 AB1（3〜4 人日、P0 と同じ水準の独立監査）を新設した。AB1 が監査を通るまで、`refresh: on_use`、`registers.*`、`resources.<id>`、`allow_skipped` を Tunnel とローカル承認で拒否する。日程と工数を改めた | §2.13、§11.5、§11.6、§11.7、§13.7、§16、§17、§18 OD-AB1・OD-R2、§19 |
| M-1 | 対応。Z0 の規則を CLI の `--inventory` の意味に合わせた（policy の targets に無い `hosts` のキーは拒否、依頼の対象外のホストの項目は無視） | §5.9 |
| M-2 | 対応。Z-1 を MEDIUM に改め、Z0（約 0.5 人日）として V1 から切り離した。時期は Owner の判断（推奨: v1.18.0 の最初に単独で）。今の挙動（`groups` 層の無視）の注意書きは commit `d5159a5` で Skills と docs-site の `tunnel-apply` の guide に入った（R2 で更新）。Z0 の完了条件は、Z0 の後の新しい規則への書き換え | §2.17、§5.9、§5.14、§17.1、§17.2、§18 OD-Z1 |
| M-3 | 対応。環境ファイルと後のファイル・`recipe_vars` の同じ層で同じ名前なら exit 2 とする案 (b) を推奨とし、Owner の判断事項にした | §5.4、§18 OD-V8 |
| M-4 | 対応。`environments` を使うとき、CLI の `bind.<env>.inventory` と Tunnel の policy の target の `environment` を必須にする（推奨） | §5.3、§5.5、§5.9、§18 OD-V4 |
| M-5 | 対応。ローカル承認の content digest に `environment` と `resolved_vars_digest` を入れ、`apply --approval` で照合を必須にする。DESIGN.md 3366 行の「frozen model already contains the variable values」とコードの不一致は、レビューのとおり既存の記述の問題で、この設計の対象外（DESIGN の改訂は V1 の文書作業で行う） | §2.13、§5.8、§16 |
| M-6 | 対応。OD-W2 を採るなら、error を含む plan を依頼・承認者・runner・ローカル承認の 4 か所で拒否することを条件にし、テストを足した | §12.4、§12.8、§18 OD-W2、§19 |
| M-7 | 対応。観測の身元、`probe_paths` の範囲、`read` と `digest` の MCP / Tunnel での拒否、probe の値を MCP の出力に出さないこと、`check_operate_manifest` の許可リストを決めた。OD-F2 の選択肢を改めた | §10.6、§18 OD-F2 |
| M-8 | 対応。秘密の参照の閉じ込めの基点を環境ファイルのディレクトリとし、例を `secrets/prod/...` に直した。閉じ込めは緩めない | §7.2、§7.3 |
| M-9 | 対応。FR-002（一部を満たす）、FR-003（範囲外）、FR-037（採らない）と、C-013、C-018、C-019、C-025〜C-028 の対応を足した。C 項目の出典を未確認から外した | 冒頭、§2.16、§20 |
| M-10 | 対応。PG1 を PG1a（分類の probe と例の差し替え）と PG1b（専用の資源）に分け、案 B で両方を v1.18.0 に残した。PG1b だけを後に回す案 B-min は、受入の窓で initdb の挙動を確かめられない場合に限る | §15、§17.4、§18 OD-S1・OD-P3 |
| M-11 | 対応。Z-2 の重さを LOW〜MEDIUM に改め、到達経路に MCP の manifest を書いた。深さの上限を E0 の最初の作業にし、drop の再帰の有界性と回帰テストを書いた | §2.17、§4.6、§17.2 |
| M-12 | 対応。漏れの 8 項目を判断事項に足した（1 → OD-V8、2 → OD-V4、3 → OD-V11、4 → OD-V10、5 → OD-V9、6 → OD-W3、7 → OD-R2、8 → OD-A1） | §18 |
| M-13 | 対応。P0 の F-1、A-1、S-1〜S-5 とリテラルの要求を、新しい値の出どころのすべてに同じく適用すると明記した。`has_interpolation` を E0 で変えないこと、名前空間ごとの回帰テストを足した | §5.12、§10.7、§12.8、§13.8、§16、§19 |
| L-1 | 対応。「同じ接続で」はローカル承認の記述であることを明記し、Tunnel は別々の Engine と `options` を作ると訂正した | §2.13 |
| L-2 | 対応。観測関数と行番号を実際の順に直した | §10.1 |
| L-3 | 対応。依存を 11 crate に直した | §14.7 |
| L-4 | 対応。表現を「レシピの値を含まない固定の argv、または固定のスクリプト（observation batching）」に改めた | §8.2 |
| L-5 | 対応。`environment` を予約し、宣言・上書きは exit 2、`environments` の無い project では Absent とした（判断事項） | §12.7、§18 OD-V9 |
| L-6 | 対応。`validate --vars-file` に直した | §5.5 |
| L-7 | 対応。initdb の実行ユーザー（`runuser` の固定 argv）、状態の判定の優先順位、`lost+found`、§15.4 の残る窓と initdb 自身の検査を前提にすること、Owner の 8 つの状態との対応表（推定）を書いた。実機で確かめられない場合の扱いを判断事項にした | §15.2〜§15.4、§15.7、§17.5、§18 OD-P3 |
| L-8 | 対応。経過時間の上限は手数の上限の後ろの安全網で、手数の上限を 2 秒より十分短く決めて非決定性を避けると書いた | §14.5 |
| L-9 | 対応。F1 と F4 は 1 つの作業単位の中の順序と書いた。独立監査の水準を定義し、V1、F4、AB1 を P0 と同じ水準にした | §17.1、§18 OD-A1 |
| L-10 | 対応。「unknown の plan は承認できない」規則（`src/operate/approve.rs` 225〜229 行）を引用して保つと明記した。command の標準出力が秘密を含むときは `sensitive: true` を書くことを使い方の文書に書くとした | §13.3、§13.5、§13.7、§16 |
| L-11 | 対応。Tunnel のファイルの一覧は環境名から固定の規則で導き、依頼の値は照合だけに使う | §5.9 |
| L-12 | **解消（台帳の R1 で反映）**。対象は競合調査台帳 §5.2 で、この設計書の変更は無い（R2 で更新。RN-L3） | 競合調査台帳 |
| L-13 | **解消（台帳の R1 で反映）**。対象は 2 つの台帳の冒頭の役割分担で、この設計書は対応の表（§2.16）で両方の台帳を参照するだけで、優先度を持たない（R2 で更新。RN-L3） | 両方の台帳 |
| L-14 | 対応。`postgresql_cluster` を `ALWAYS_REFUSED` に明示的に入れると書いた | §15.6、§18 OD-P1 |
| NV-1 | 未確認のまま記録した（実行していない） | §2.17 Z-2、§20.3 |
| NV-2 | 未確認のまま記録した。§15.3 の対応表は推定 | §15.3、§20.3 |
| NV-3 | 未確認のまま（設計書の区分のとおり） | §20.3 |
| NV-4 | 推測のまま。R1 の増分を §17.1 に示した | §17.1、§20.2 |
| NV-5 | 対象は競合調査台帳で、この設計書は第三者の出典を使っていない | — |

R1 の工数: この設計の合計は 57〜78 人日から 62.5〜84.5 人日になった（AB1 の新設などで
+5.5〜6.5）。R2 の後の値は §21.2 の末尾。

### 21.2 再レビュー（R1 の確認）の指摘（R2 で対応）

対象: `audit-artifacts/v1.18.0-impl/independent-audit/RECHECK-ADDITIONAL-REQUIREMENTS.md`
（CONDITIONAL GO。新しい指摘は MEDIUM 1、LOW 8。初回の指摘はすべて解消または台帳で反映と確認）。

| 指摘 | 対応 | 場所 |
|---|---|---|
| RN-M1 | 対応（案 (a) を採った）。§11.7 の「スナップショットは apply の途中で変わらない」を訂正した。承認の経路で plan のし直しのスナップショットを apply の Engine に引き継ぐ工程 SR1（0.5〜1 人日、F1 + F4 と同じ工程、AB1 より前、Z0 とは別）を新設し、工程表と合計に入れた。SR1 が入るまでは、承認の経路で `probes.*` と新しい facts を拒否する。volatile な値（`uptime_seconds`、`swap.free_bytes`、`free_space` の値、`mtime`、`size`）は承認の経路の `with`・template・`changed_when` で常に拒否し、`when` は SR1 の後だけ許す。残る窓（各資源の自身の観測、SR1 までの今の 5 つの facts の取り直し）を既知の残留として明記し、OD-AB1 の判断材料に加えた。OD-F4 と OD-SR1 を足した | §11.7、§11.8、§16、§17.1、§17.2、§17.4、§18 OD-AB1・OD-F4・OD-SR1 |
| RN-L1 | 対応。依頼の作成時の読み取りの身元（`SshRead`、`read_ssh_user`）と、runner の書き込みの身元（`write_ssh_user`）を分けて書いた。存在しない欄名 `ssh_user` と `sudo` を直した。身元の違いによる Unknown と mismatch の試験を足した | §10.6、§10.7 |
| RN-L2 | 対応。`environment` を持つ target に `environment` の無い依頼が来たら拒否する（`environment_required_by_target`、fail-closed） | §5.9 |
| RN-L3 | 対応。§21.1 を今の状態に合わせた（L-12 と L-13 は台帳の R1 で反映、M-2 の注意書きは `d5159a5` で反映） | §21.1 |
| RN-L4 | 対応。AB1 の照合の表に、change が `possible` の行（`changed` と同じく、`change_digest` が一致すれば実行）と、承認時に `unknown` だった行（ローカル承認。実行しない）を足した | §11.6 |
| RN-L5 | 対応。`registers.*` と `resources.<id>` の暫定の拒否を、`changed_when` を含むすべての式の場所に広げた | §11.7 |
| RN-L6 | 対応。(b) で違う層で負ける形を既知の残留として明記し、OD-V8 に選択肢 (b+)（層に関わらず exit 2）を足した | §5.4、§18 OD-V8 |
| RN-L7 | 対応。§17.1 の増分の内訳を表にし、Z0 + V1 を +1 として書き直した | §17.1 |
| RN-L8 | **この設計書では対応しない**。対象は将来機能台帳 §21.6 の Z-1 の表現で、この設計書の外のため（この改訂で編集してよいのは設計書だけ）。この設計書の §5.9 の記述（`--host` と `--inventory` の違い）は再レビューで妥当とされている。台帳の担当が直すことを推奨する | 将来機能台帳 |

R2 の工数: この設計の合計は **63〜85.5 人日**（R1 から SR1 の +0.5〜1。初版から +6〜7.5）。
残りの作業の合計は 100〜136.5 人日（依頼文の 45〜62 を使うと 108〜147.5）。推奨の案 B では
v1.18.0 が **84〜114.5 人日**（plugin 29〜40 + この設計 55〜74.5）、後の版（v1.18.x）が P6、V3、F2 の
**16〜22 人日**。B-min は 80〜109（後の版 20〜27.5）、C は 64〜85.5（後の版 36〜51）（§17.4）。
