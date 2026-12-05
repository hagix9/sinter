# v1.18.0 LOW-3: ローカル承認の変数の拘束（段階 1 の仕様）と、AB1 / SR1 への引き継ぎ（段階 2 の設計）

- 起点: LOW-3 調査（`SINTER_V1180_LOW3_APPROVAL_BINDING_STUDY_2026-12-05.md`、案 C 採用）、
  Owner 指示 2026-12-05 #2 §2〜§4（OD-L3-1〜8）。
- 段階 1（この文書の §2）: V1 の追補として実装済み（branch `work/v1.18.0-low3`）。
- 段階 2（この文書の §3）: **設計と依存の整理だけ**。実装の開始は既存の AB1 / SR1 の工程条件に従う。
- **段階 1 だけで G-1〜G-3 がすべて解消したとは扱わない。** 段階 1 が閉じるのは G-1 の「変数の値・型・由来の
  拘束が V1 オプションに依存する」部分と G-4（入れ子の型）、G-7（スキーマ版）である。G-2（評価後の内容・凍結された
  識別子が content digest に入らない）と G-3（controller のファイルの読み直し）は段階 2 の必須要件として残る。
- 行番号は branch `work/v1.18.0-low3` の段階 1 の commit のもの。

---

## 1. 判断の反映（OD-L3-1〜8）

| ID | Owner 判断 | 段階 1 での反映 | 段階 2 での扱い |
|---|---|---|---|
| OD-L3-1 | (c) 全変数の値と評価後の適用内容の両方 | 全変数（使われない変数、sensitive を含む）の値・型・由来を拘束（§2.2） | 評価後の適用内容の拘束（§3 の S2-1〜S2-4）を AB1 に入れる |
| OD-L3-2 | (b) AB1 までの暫定の既知の制限として明記、v1.18.0 公開前に解消必須 | DESIGN §43.4、CHANGELOG、Skills（EN / JA）に既知の制限を明記。拒否は足さない | S2-4、S2-10 で解消（公開前の必須条件） |
| OD-L3-3 | (a) 段階 1 はローカル承認だけ | Tunnel の request `/2`、approval `/3`、署名、`resolved_vars_digest`（`/1`）、MCP は不変 | Tunnel の形式の変更は AB1 の `/4` でまとめる |
| OD-L3-4 | (a) `file_sha256` と `layer` を維持 | 各変数の `layer`・`file_sha256` と、参照した全ファイルの SHA-256 の並びを拘束。コメントだけの編集でも拒否（文書に明記） | 変えない |
| OD-L3-5 | (b) 安全に特定できる場合だけ名前を表示 | §2.5 | 変えない |
| OD-L3-6 | (a) V1 の追補 | branch `work/v1.18.0-low3`（統合 HEAD `2080418` から） | — |
| OD-L3-7 | (a) v1.17.x へ backport しない | backport なし | — |
| OD-L3-8 | (a) 旧形式を明示的に拒否 | §2.4。互換の分岐なし | — |

---

## 2. 段階 1 の仕様（実装済み）

### 2.1 正規化（`src/canonical.rs`、V2 と共有する唯一の実装）

承認の digest に値を入れる処理は、すべてこの module を通す。**V2 は自分の正規化・型の canonicaliser を書かず、
この API を使う**（common brief、Owner 指示 §6）。

| API | 契約 |
|---|---|
| `pub const SCHEMA: &str = "sinter-typed-value/1"` | この正規形の版 |
| `pub const MAX_DEPTH: usize = 128` | 入れ子（リスト・マップ）の上限。超えたら `TooDeep`（切り詰めない） |
| `pub struct TooDeep` | 値を含まないエラー（`Display` は固定文） |
| `pub fn typed_json(v: &Value) -> Result<serde_json::Value, TooDeep>` | 全節点に型の札: `{"null":null}`、`{"bool":b}`、`{"int":i64}`、`{"float":"<float_text>"}`、`{"str":s}`、`{"list":[..]}`、`{"map":{k:..}}` |
| `pub fn float_text(f: f64) -> String` | Rust の最短往復の 10 進表記（`1.5`、1.0 は `1`、`-0`、`NaN`、`inf`、`-inf`）。環境に依らない |
| `pub fn canonical_json(v: &serde_json::Value) -> String` | キーを UTF-8 のバイト順、空白なし、serde_json の文字列のエスケープ。承認の既存の writer（`risk::approval::canonical`）と同一 |
| `pub fn canonical_value(v: &Value) -> Result<String, TooDeep>` | `canonical_json(typed_json(v))` |
| `pub fn keyed_digest(key: &[u8], domain: &str, body: &serde_json::Value) -> String` | HMAC-SHA256（小文字 hex）over `canonical_json({"domain":domain,"body":body})`。用途ごとに domain を分ける。**鍵なしの digest の関数はこの module に置かない** |

性質: `"1"`、`1`、`1.0`、`true`、`null`、`""`、`[]`、`{}`、`[1]`、`["1"]`、`[1.5]`、`["1.5"]` は入れ子でも衝突しない。
Unicode の正規化はしない（NFC と NFD は別の digest。不一致の側に倒れる）。リストの順序は意味を持つ。
従来の `varsresolve::value_json`（表示用 `sinter-resolved-vars/1`）と Tunnel の `operate::plan` の value JSON は
OD-L3-3 のとおり変えていない（G-4 の残りは Tunnel の本文の拘束で実害なし。§4 の LOW）。

### 2.2 拘束の内容（`src/varsresolve.rs` `approval_binding`、schema `sinter-approval-vars/2`）

ローカル承認の依頼の `content.vars` と記録の `vars` に、ホストの実行ごとに次を入れる。**V1 オプションの有無に
関係なく常に入れ、省略しない**（変数が無ければ `variables: 0` の空集合を拘束）。

```text
{ schema: "sinter-approval-vars/2",
  environment: <--env の名前> | null,
  variables: <変数の数>,
  digest:           HMAC(set:       {environment, host, vars: [各変数の entry], files: [{environment, sha256}...]}),
  named: [ {name, digest: HMAC(variable: entry)} ... sensitive でない変数だけ、名前順 ],
  sensitive_digest: HMAC(sensitive: [sensitive な変数の entry ...]),
  files_digest:     HMAC(files: [{environment, sha256} ...]) }
entry = {name, type, sensitive, layer, file_sha256, value: typed_json(value)}
```

v1.18.0 V2（設計 §6.8 I-1、I-4、branch `work/v1.18.0-v2` で統合）: 型付き変数の entry には `schema`
（`varschema::Schema::binding_json`）が加わり、値の無い optional 変数（Absent）は
`{name, absent: true, type, sensitive: false, schema}` の entry として集合・`named`・`variables` に入る（省略しない）。
型の無い変数の entry は上のとおりで変わらない。

- 変数の集合は `Model::vars`（宣言されたすべての変数。使われない変数も含む）。値の出どころは、レシピの既定値、
  bundle の `vars`、環境ファイル（common と env）、project の `vars_files`、`recipe_vars`、`--vars-file`、`--var`、
  組み込みの `environment`。どれも `VarDef.value` と `VarDef.source`（layer、file_sha256）に入る。
- 参照したファイル: `Model::var_files`（新設。`varsfile::freeze_pairs` で、その実行の値を解決した `VarsFile::files`、
  低い優先度から順に、読んだバイトの SHA-256 と環境ファイルの印）。値を与えていないファイル（すべて上書きされた、
  宣言されていない名前だけの、空の）も拘束される。ファイルのパス（名前の書き方）は拘束しない（バイトだけ）。
- 鍵は controller の `approval.key`（32 byte、0600）。digest はすべて鍵付きで、domain を分ける。依頼・記録・ledger・
  メッセージに値も鍵なしの digest も入らない。

### 2.3 照合の順序（`src/main.rs`）

- plan: `execute` が plan の後に `content["vars"] = approval_vars(..)?` を入れて依頼を書く（`main.rs:5118`）。
  `Store::write_request` は有効な拘束の無い content を書かない（`approval.rs` `write_request`）。
- approve: 依頼の schema（`/1` は明示の拒否）→ MAC → content digest → host → **拘束の形の検査**
  （`check_approval_binding`）→ 確認の表示（環境、変数の数と鍵付き digest）→ 記録へ写す。
- apply（接続前）: `risk_gate`（`main.rs:5636`）が記録を `load`（schema と拘束の形を検査）し、静的ゲートの後、
  `approval_vars` で作り直した拘束と記録の `vars` を比べる。違えば `approval_vars_mismatch`（exit 2）。この比較は
  `use_for_run`（`main.rs:5732`、承認の消費）より前で、ssh も engine も動いていない（テストで接続 0 回と
  未消費を確認）。
- apply（接続後・変更前）: 再 plan の content にも同じ拘束を入れ（`main.rs:5030`）、承認の content digest と比べる。
- MAC、署名、排他（`by-request`）、期限、1 回の使用（`used/`）、ledger の仕組みは変えていない。

### 2.4 スキーマと旧形式（OD-L3-8）

- 依頼 `sinter-approval-request/2`、記録 `sinter-approval/2`。どちらも拘束が必須。
- `sinter-approval-request/1` の依頼: `approve` が「older Sinter (sinter-approval-request/1, without the binding of the
  variables) … make a new plan」で拒否。`sinter-approval/1` の記録: `load`（したがって apply と `use_for_run`）が
  「older Sinter (sinter-approval/1, …) and cannot be used」で拒否し、消費しない。`sinter approvals list` は
  `unsupported (older format)` と表示する。
- `/2` で拘束が無い・形が違う（キーの過不足、schema、digest の形、環境名、名前の形・順序・重複、`named` が
  `variables` より多い）ものは、依頼でも記録でも明示の文言で拒否する。V1 の形（`resolved_vars_digest`）も拒否。
- 名前の注意（LOW、§4）: 記録の `sinter-approval/2` は、v1.17.x の Tunnel の承認本文の schema 文字列と同じ文字列
  である。保管場所（ローカルの 0600 の store と Tunnel の approvals ディレクトリ）と認証（HMAC と sshsig）が別で、
  互いに拒否する（テスト `operate::tests::hmac_style_record_v2_is_refused`）。

### 2.5 不一致の表示（OD-L3-5）

`binding_mismatch` は次だけを示す。値も digest も出さない。

- 環境の違い（環境名は project file の閉じた一覧で、秘密ではない）。
- sensitive でない変数のうち、entry が違う・片側だけにある名前（最大 20、超えた数は「and N more」）。
- sensitive な変数は**名前を出さず**「a sensitive variable differs (not named)」。sensitive な変数の名前は記録にも
  一覧しない（`sensitive_digest` 1 つにまとめる）。承認時の一覧にあった名前でも、今の実行のレシピが sensitive と
  宣言している変数は名前を出さない（sensitive の違いとして報告する）。
- 参照したファイルの違い（内容・集合・順序）。
- 上のどれでも区別できなければ「the variables differ as a whole」。

`named` の個別の digest は鍵付き（256 bit の鍵）なので、承認ファイルだけを読んだ者は低エントロピーの値も推測できない。
sensitive な値には個別の digest を作らない。sensitive でない値は設計上秘密ではない（平文の変数ファイル・diff に出る）。

**鍵なしで依頼・記録（`/2`）から分かること（独立監査 LOW-1、既知の LOW L3S1-L5）**。依頼ファイル（0600）や記録を
controller の鍵なしで読んだ者に分かるのは次の 3 つだけである。

- sensitive でない変数の名前の一覧（`named` の `name`。レシピに平文で書かれている名前。sensitive な変数の名前は含まない）。
- sensitive な変数の数（`variables` から `named` の件数を引いた数）。
- 同じ controller の 2 つの承認の間で、どの sensitive でない変数の値（型・由来を含む）が同じか違うか（変数ごとの
  鍵付き digest の一致・不一致）。sensitive な変数は `sensitive_digest` 1 つにまとめるので、どれが違うかは分からない。

値そのもの（低エントロピーの値を含む）は、controller の鍵（`approval.key`、256 bit）が無いと digest から導けない・
推測できない。鍵は依頼や記録に含まれない。

### 2.6 利用者から見える変化（互換）

- `environments` の無い project でも、承認の後に変数ファイル（コメントだけでも）、bundle の `vars`、レシピの既定値を
  変えると、`apply --approval` は `approval_vars_mismatch` になる。plan と承認をやり直す。
- v1.18.0 の開発中に作った `/1` の承認は使えない（版をまたぐ承認はもともと content digest の `sinter_version` で
  不一致になるので、リリース済みの版に実害はない）。

---

## 3. 段階 2（AB1 / SR1）への引き継ぎ: 必須要件と依存

すべて **AB1（設計 §11.6）または SR1（§11.8）の必須要件**であり、v1.18.0 の正式公開前に満たす（OD-L3-2）。
単純なハッシュの追加だけで「承認した内容 = 適用する内容」とは判断しない。

### 3.1 確認したコードの事実（実ファイル確認済み、段階 1 の commit の行番号）

| 事実 | 位置 |
|---|---|
| ローカル承認の apply は、再 plan と apply が**別の Engine**（別の接続）。再 plan: `Engine::new(model.clone(), opts)` の Plan モード、apply: `Engine::new_with_progress(model, opts, progress)` | `src/main.rs:5007-5050`（再 plan）、`:5073`（apply） |
| content digest の `model_digest` は資源の `with` を `format!("{:?}")` した**評価前の文字列**。凍結された `path` などを含まない | `src/risk/engine.rs:1223-1249`（`"with"` は `:1238`） |
| `file` の `source`: load では `require_optional_static_string` と `validate_file_common` の静的文字列の検査だけで、**読まない・存在も確かめない** | `src/model.rs:1605`、`:4320-4325` |
| `file` の `source` の実際の読み込み: `run_file`（`:381`）→ `self.eval_with(res, item)`（`:389`、評価後の値）→ `resolve_content`（`:680`）→ `ev_str(vals, "source")`（`:695`、評価後のパス）→ 相対なら `model::resolve_source_pub`（`:706`、`src/model.rs:4138`、`Path::exists` だけ）→ **`std::fs::read(&resolved)`（`:714`）**。大きさの上限なし、symlink を辿る、Engine の実行ごとに読み直す | `src/resources.rs:381-433`、`:680-735` |
| 同じ `resolve_content` を audit も呼ぶ | `src/audit.rs:797` |
| `source` 由来の本文の `ContentSpec.sensitive` は `false`（エラー文の伏せ字だけ `sens \|\| res.sensitive \|\| res.derived_sensitive`）。diff の伏せ字は `file_present` に渡す `effective_content_sensitive`（`res.sensitive`・validate）と `changed_result_sensitive` 側の `derived_sensitive` に依る。段階 2 で sensitive の伝播を再確認する（未確認） | `src/resources.rs:702`、`:728`、`:414-415` |
| template の本文: `controller_source`（load 時に `resolve_source` で解決、`src/model.rs:2833`）を、load で検査のために読み（`:3777`、`:3904`）、apply の `run_template` で読み直す（`src/resources.rs:2912`）。audit も読む（`src/audit.rs:909`） | 同左 |
| Tunnel は `source` を持つ資源を拒否、MCP も拒否 | `src/operate/policy.rs:1331`、`src/mcp.rs:453` |
| facts は Engine の実行ごとに集める | `src/engine.rs:1751`（`gather_target_info`） |

設計 §11.8 の推測「ローカル承認の apply が 1 つの Engine で plan と apply を行っているなら SR1 は確認だけ」は
**成り立たない**（上の 1 行目）。ローカル承認にも SR1 の実装が要る（G-8）。

### 3.2 必須要件（Owner 指示 §4.3 の各項目）

| ID | 要件（Owner §4.3） | 必須の内容 | 所属 | 依存 |
|---|---|---|---|---|
| S2-1 | 評価後の資源内容と承認の拘束 | 承認の content の資源ごとに、鍵付きの `applied_digest`（評価後の `with`、`eval_with` の結果を §2.1 の正規化で）を入れ、apply の Engine の各資源の変更の直前（`mutation_permit` の前）に作り直して照合。違えば `approved_plan_mismatch: content differs`。digest を計算する関数は承認時と apply 時で同じものを使う | AB1 | §2.1 の canonical、AB1 の `with_approved_plan`、SR1（S2-5） |
| S2-2 | 凍結された path、名前、program、creates、removes 等の拘束 | `FrozenResource` の凍結済みの識別子（`path`、`package_name`、`service_name`、`account_name`、`program`、`creates`、`removes` ほか `src/model.rs` の凍結フィールドのすべて）を `model_digest` と S2-1 の digest に入れる。DESIGN §43.7 の記述を実装に合わせる（段階 1 で記述は訂正済み） | AB1 | S2-1 |
| S2-3 | disposition、change、unknown、handlers_pending の拘束 | ローカルの content に資源ごとの `disposition`（`when` による skip と変更なしの区別）と、ホストの `handlers_pending` を入れ（G-5）、§11.6 の表どおりに照合。承認時 `unknown` の資源は apply で実行しない | AB1 | W1 / R1 の結果の構造 |
| S2-4 | template 本文と file source の安全なスナップショット | controller のファイル（template の本文、`file` の `source`）は**承認の経路の 1 回の実行で一度だけ**、上限付き・`O_NOFOLLOW` 相当で読み、その本文（またはその鍵付き digest と本文）を承認の content と apply に使う。§3.1 の `std::fs::read`（`resources.rs:714`）と `read_to_string`（`:2912`）を承認の経路で直接呼ばない構造にする | AB1 + SR1 | S2-5、S2-11 |
| S2-5 | 再 plan と apply で異なる内容を読み込まない構造 | 再 plan の Engine が作ったスナップショット（facts、probes、S2-4 の controller のファイル）を apply の Engine に型で必須として渡し、apply の Engine は取り直さない（`Engine::with_snapshot`）。ローカル承認（`main.rs:5007-5073`）と runner の両方 | SR1 | F1、F4 |
| S2-6 | ローカル承認経路への SR1 の適用 | §3.1 のとおりローカル承認も 2 つの Engine。SR1 を runner と同じ規則で `execute` の承認の経路に入れ、`boot.id` と `hostname` の照合（`snapshot_host_changed`）も同じにする | SR1 | S2-5 |
| S2-7 | facts、probes、register 等による評価の変化への対応 | 段階 1 の拘束は入力（変数）だけ。facts / probes / register の値は S2-1 の評価後の digest と §11.5 の `inputs_digest` で資源ごとに照合する。§11.7 の暫定の拒否（`refused_until_approved_plan_binding`、`refused_until_snapshot_reuse`）をローカル承認にも適用したまま AB1 まで保つ | AB1 + SR1 | F4 の `inputs_digest`、§11.7 |
| S2-8 | 各資源の変更直前の AB1 照合 | 照合の位置は各資源の when の評価・観測の後、変更の直前。ホスト全体の比較（`main.rs` の再 plan の content digest、runner の `host_plan` 比較）は早期の停止として残す | AB1 | S2-1〜S2-3 |
| S2-9 | unknown や未対応の動的評価に対する fail-closed | 承認時に値が決まらない資源（`command` の引数が register に依存、unknown の結果、未対応の式）は承認しても apply で実行しない（`approved_plan_mismatch: unknown at approval`）。判定できないものは拒否 | AB1 | S2-3 |
| S2-10 | 大容量入力、非 UTF-8 入力、sensitive 入力の安全な拘束 | 256 KiB を超える本文・非 UTF-8・sensitive な本文も、diff（長さだけ、`Redacted`）に頼らず、本文の鍵付き digest で拘束する（`src/diff.rs` の表示の規則は変えない）。sensitive な値の digest は必ず鍵付き。§3.1 の `source` 由来の本文の sensitive の伝播を確認し、必要なら直す | AB1 | S2-4、§2.1 |
| S2-11 | スナップショットの容量上限と秘密情報の保護 | スナップショット（S2-4、S2-5）に 1 ファイル・合計の上限を設け、超えたら承認の経路で拒否（切り詰めない）。メモリ上だけに持ち、ディスクに書くなら 0600 の private な場所で、承認・ledger・ログ・エラーに本文も鍵なしの digest も出さない。`Zeroizing` を使う | SR1 | — |

### 3.3 順序と監査

1. F1 + F4（スナップショットの構造、`inputs_digest`）→ 2. SR1（S2-5、S2-6、S2-11、S2-4 の読み込みの一元化）→
3. AB1（S2-1〜S2-3、S2-7〜S2-10）。各段で P0 と同じ水準の独立監査。Tunnel の承認本文の変更は AB1 の `/4` で
まとめる（OD-L3-3）。段階 1 の拘束（変数）は AB1 の後も残す（使われない変数・skip の資源の中の値も拘束する）。

テスト（段階 2）: template の本文と `source` を再 plan と apply の間で変える故障注入（sensitive・256 KiB 超・非
UTF-8 を含む）で変更の前に止まること、`disposition` の違い（skip → 実行）で止まること、凍結された `path` の違い、
facts / probe の変化、スナップショットを渡さずに承認の経路の Engine を作れないこと、上限超過の拒否。

### 3.4 SR1 の実装状況（2026-12-05、未リリース。LOW-3 段階 2 工程 2）

詳細は設計 `vars-facts-when-register-template.md` §11.11。独立監査 AUDIT-SR1 で GO（2026-12-05 訂正: 以前の「独立監査は未実施」は古い記載だった）。

| ID | SR1 で入れたもの | AB1 に残すもの |
|---|---|---|
| S2-4 | `src/ctlfile.rs` の読み込みごとの `Registry`。template の本文と `file` の `source` を 1 回だけ、上限付き・最後の要素を `O_NOFOLLOW`・通常ファイルだけ・読み取り中の変更を拒否して読む。`resources.rs` / `audit.rs` / `model.rs` の `std::fs::read` / `read_to_string` は無くなった。承認の経路は接続の前にすべて読み、symlink・上限超過・変更を `refused_controller_file` で拒否 | 本文の鍵付き digest を承認の content に入れ、apply で照合すること |
| S2-5 | `ApprovalSnapshot`（facts と controller ファイル。probes は F3 まで空）を `Engine::new_approval_replan` の報告から `Engine::new_approved_apply` に値で渡す。apply は facts を取り直さず、controller ファイルを読み直さない（`Arc::ptr_eq` で同じバイトを確認、`snapshot_mismatch`）。承認・固定ホスト鍵を持つ Apply を他の生成子で作ると `snapshot_required`。ローカルと runner の両方 | — |
| S2-6 | ローカルの `execute` に runner と同じ規則で入れた。再 plan は boot.id を常に読み、読めなければ `snapshot_host_unproven`。apply は `hostname` と `boot.id` だけ読み、違えば `snapshot_host_changed`（ローカルは ledger に `mismatch`、runner はそのホストの `failed`） | — |
| S2-7 | ローカルの経路で `refused_until_snapshot_reuse` を外した（F1 の facts を受け付ける。volatile は `when` を含めて拒否、facts でない名前は `refused_unknown_fact`）。Tunnel は続ける。`refused_until_approved_plan_binding` は残す | `inputs_digest` の照合、Tunnel `/4` |
| S2-10 | `source` 由来の本文の `ContentSpec.sensitive` を資源の `sensitive` / `derived_sensitive` から決める（以前は常に false）。sensitive な変数からの `source` は従来どおり読み込みで拒否 | 本文の鍵付き digest の拘束（256 KiB 超・非 UTF-8・sensitive） |
| S2-11 | 1 ファイル 16 MiB、1 回の読み込みの合計 64 MiB（同じ inode は 1 回）。超過は拒否（切り詰めない）。メモリだけ（`Zeroizing`）、ディスクに書かない。承認・ledger・ログ・エラーに本文も鍵なしの digest も出さない（sensitive な資源のエラーはパスも出さない） | — |

§3.3 のテストのうち「template の本文と `source` を再 plan と apply の間で変える」は、SR1 では apply が再 plan の
バイトをそのまま使うこと（変更は届かない）で確かめた。承認と再 plan の間の変更を本文の digest で止めるのは AB1。

### 3.5 AB1 の実装状況（2026-12-05、未リリース。LOW-3 段階 2 工程 3）

詳細は設計 `vars-facts-when-register-template.md` §11.12。独立監査は別に行う（本工程は自己レビューのみ）。

| ID | 満たした工程 | AB1 で入れたもの |
|---|---|---|
| S2-1 | AB1 | 資源ごとの鍵付き `applied_digest`（`Engine::applied_body`、型付きの canonical）を content と記録に入れ、変更の直前に `ApprovedPlan::check_dispatch` で照合（`content_differs`） |
| S2-2 | AB1 | `frozen_part` が凍結された識別子をすべて型付きで `model_digest` と `applied_digest` に入れる |
| S2-3 | AB1 | `plan_schema`、資源ごとの disposition / execution / change / unknown、`handlers_pending`。承認時 unknown は実行しない、変更なしの承認は `mutation_permit` が拒否、承認されない handler は動かない |
| S2-4 | SR1 + AB1 | SR1 の一度だけの読み込みに加え、template の本文・描画結果・`source` のバイトの鍵付き digest を `applied_digest` に入れた |
| S2-5 | SR1 | —（秘密のバイトもスナップショットに入れた: SR1 LOW-2） |
| S2-6 | SR1 | — |
| S2-7 | F1/F4 + SR1 + AB1 | `inputs_digest` を変更の直前に照合（`inputs_changed_since_plan`）。Tunnel `/4` で拘束し、Tunnel の `refused_until_snapshot_reuse` を外した。`refused_until_approved_plan_binding` は W1 / R1 のために残す |
| S2-8 | AB1 | 照合は各資源の `when` の評価・観測の後、変更の直前。ホスト全体の比較は早期の停止として残す |
| S2-9 | AB1 | `unknown_at_approval`、`undeterminable`、`plan_failed` で拒否 |
| S2-10 | SR1 + AB1 | 256 KiB 超・非 UTF-8・sensitive も本文の鍵付き digest で拘束（Tunnel は sensitive を拒否するので鍵なし） |
| S2-11 | SR1 + AB1 | SR1 の上限に加え、バッファを伸ばさない（LOW-4 b）、プロセス全体 256 MiB（LOW-4 a） |

---

## 4. 段階 1 の残り（LOW）と再評価点

| ID | 内容 | 再評価点 |
|---|---|---|
| L3S1-L1 | ローカル記録の schema 文字列 `sinter-approval/2` が v1.17.x の Tunnel の承認本文の schema 文字列と同じ（保管場所・認証が別で、相互に拒否。Owner 指示どおり `/2`。独立監査 LOW-2: 相互受理の経路は見つからない。v1.17.x の runner 側はコードの推論のみ） | AB1 で Tunnel を `/4` にした。ローカル記録 `sinter-approval/2` と Tunnel の `/4` は文字列でも重ならなくなり、v1.17.x の Tunnel 本文 `/2` との同名だけが残る（保管場所・認証が別で相互に拒否）。ローカル側の系列名の変更は Owner 判断（推奨: v1.18.0 では変えない） |
| L3S1-L2 | Tunnel・表示用の `resolved_vars_digest`（`/1`）は入れ子の型の札が無いまま（G-4 の残り。Tunnel は本文も拘束するので実害なし。OD-L3-3） | **解消（AB1）**: Tunnel は型付きの `sinter-resolved-vars/2`。表示用の `/1` は互換のため不変（表示だけで照合に使わない） |
| L3S1-L3 | 由来の拘束により、値を変えない編集（コメント）でも不一致（G-6、OD-L3-4 で採用） | v1.19.0 以降の利用者の負担の評価 |
| L3S1-L4 | bundle の同じホストの複数 recipe を 1 つの承認で扱えない既知の制限は変わらない（DESIGN §43.7 Limits） | 変更なし |
| L3S1-L5 | 依頼・記録（`/2`）は鍵なしでも sensitive でない変数名の一覧、sensitive な変数の数、承認の間での変数ごとの値の同一性（鍵付き digest の一致）を示す（§2.5。値は鍵なしでは導けない。独立監査 LOW-1） | AB1 では変えない（不一致の表示に名前が要る）。持ち続けるかは Owner 判断（推奨: 持ち続ける。依頼・記録は 0600 で、値は鍵なしでは導けない） |
