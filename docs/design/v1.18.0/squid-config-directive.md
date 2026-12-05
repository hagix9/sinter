# v1.18.0 詳細設計: `config.directive`（P7a、Core の汎用基盤）と Squid 公式プラグイン（P7b、データのみ）

- 状態: **設計のみ（系列 D、2026-12-06）。実装は未承認**（Owner 指示 2026-12-06 #2 §2 OD-5、§6.2）。
  独立設計レビューの GO の後も、実装の開始には別の Owner 承認が要る。
- 基準: `work/v1.18.0` `29a3606e`。上位の設計: ADR 0008、`plugin-platform.md` §6（公開 pipeline・OD-P4 の共通復旧・
  §6.9 の検出）、§7.6（Squid の素案）、`apache-p4r1.md`（OD-A1 の一度だけの start、OD-A4 の実行時検査）、
  `plugin-threat-model.md`、`low3-approval-binding.md` と `src/approved_plan.rs`（AB1）。
- 関連: Samba の詳細設計 `samba-plugin.md`（共通の Core 拡張 C-1〜C-6 を共有する。§3）。
- 実機の事前調査（M0）: §12 と証跡 `audit-artifacts/v1.18.0-impl/plugindesign/m0/`。表の各値に
  **実測**（x86_64 の実機ゲスト、パッケージ既定の状態）/ **文書**（配布物・製品文書・コードからの知識。未測定）/
  **NOT VERIFIED** を付ける。未測定の挙動を確定事項として書かない。
- 用語: 「実効設定」= main file と、そこから include で読まれるすべてのファイルを、Squid が読む順に展開した行の列。

---

## 1. 設計条件と責務の分離（Owner §6.2）

| 条件 | この設計での扱い |
|---|---|
| P7a = 製品に依存しない Core の汎用基盤 | §3 の C-1〜C-9。Rust のコード・型名・試験 fixture に製品名を入れない。製品非依存の試験は架空の製品 `acmeproxy` の fixture で行う（§10.1） |
| P7b = データのみで追加する Squid 公式プラグイン | `plugins/first-party/` のプラグイン・カタログ・プロファイル・directive schema（registry データ）、fixture、文書だけ。**P7b の commit で `git diff --stat -- src/` は空** |
| 必要な安全機能を削らない | §4〜§9 の安全要件はすべて維持し、実現に必要な汎用機能を P7a に入れる。P7a で安全に実現できない項目は **制限または延期の選択肢**（§11）として示し、条件は撤回しない |
| Squid 専用の処理を Core に隠さない | P7a の各機能はデータ（directive の分類、ACL 型の意味、述語の引数、ログの目印）で製品を選ぶ。「Squid」「http_access」等の製品の語を Core のコードの分岐に使わない。レビュー用の機械的な確認: P7a のモジュールに製品名の文字列が無いことを試験で確かめる（§10.1 T-N1） |
| `cache_dir` の初期化、`squid -z` | 初期版の対象外。schema で `cache_dir` を「管理しない・実効設定に新たに現れたら拒否」に分類（§4.3） |

既存の前例との違い: Nginx / Apache の renderer（`src/plugin/nginx.rs`、`apache.rs`）、probe の log 方言
（`probe.rs` の `ChildGeneration`）、OD-A1 の start 条件（`run.rs` の `:emerg]` の文字列）、OD-A4
（`apache_runtime.rs`）は製品名を持つ Core のコードである（実ファイル確認済み、`29a3606e`）。P7a はこの形を
取らない。ただし既存の Nginx / Apache のコードは変えない（P7a は追加だけ。既存の監査済みコードの改変は
P7a の範囲外。汎用化した部品へ既存製品を移すかは将来の判断、§13 OD-Q8）。

## 2. 初期版の範囲

| 項目 | 初期版（P7b、squid 0.1.0 案） | 対象外（将来） |
|---|---|---|
| 型 | `squid.install`（package + unit、expand）、`squid.proxy`（受け口・ACL・順序付きアクセス規則） | 認証（`auth_param`、exec-class）、SSL bump、親 proxy、ICAP/eCAP、`cache_dir` |
| 管理方式 | OD-P7 による（§5、§13）。推奨: M4（`exclusive: true` の全体管理）を既定、M2（include）は実効設定の全体評価が通る場合だけ | M3（行単位の編集） |
| OS | §12 の表。登録は実測があるもの | Debian（対象外）、測定していない組み合わせ |
| 運用 | 変更時だけ reload（`squid -k reconfigure` 相当）、正の反映確認、失敗時の復元、OD-A1 型の一度だけの start または `needs_start` | restart を伴う変更の自動化 |

## 3. P7a の汎用機能（Core、製品非依存）

Samba（P5）と共有する機能に「共有」と書く。番号は `samba-plugin.md` §3 と同じ。

| # | 機能（capability 名案） | 内容 | 製品の知識の置き場所 |
|---|---|---|---|
| C-1 | `publish.main@1`（共有） | main file 自体を候補にする公開の型（M3/M4）。staged tree の main を候補のバイトにし、管理ディレクトリの mirror を要しない形。OD-P4 の復元（`RestorePlan`）と §6.9 の検出をそのまま使う。M2 は既存の `publish@1`（管理ディレクトリ + include 1 本）を使う | プロファイルの `paths`（`main_conf`、`conf_root`） |
| C-2 | `include.directive@1` | 行型の include 方言（Family `Directive`: 1 行 1 directive、`#` 注釈、include 名・相対の基準・glob の可否・入れ子の上限はデータ）。include を **辿って読む**（held-descriptor reader、`conf_root` と live-read root の中だけ、深さ ≤ 4、循環は拒否）点が既存の Block/Line（辿らない）と違う。実効設定の行の列（ファイル・行番号つき）を作る | dialect データ（`include` の directive 名、glob、相対の基準 = 実測値） |
| C-3 | `config.directive@1` | 1 行 1 directive の方言の renderer / reader。トークン化（空白区切り、二重引用の扱いはデータで「拒否」または「単一トークン」）、行継続 `\`・条件分岐・マクロ（`if`/`else`/`endif`、`${...}`）は **実効設定のどこにあっても拒否**（静的に評価できない）。directive schema（registry データ）で各 directive を分類: `managed`（Sinter が書く）、`evaluated`（管理外でも意味を評価する）、`opaque`（保持するだけ）、`refused`（実効設定に現れたら拒否）。schema に無い directive は `unknown` = 拒否 | directive schema（directive 名、引数の型、分類） |
| C-4 | `rules.ordered@1` | 順序付き規則の評価器。「規則 directive」（`action` + 名前つき条件の AND、`!` は否定）と「条件定義 directive」（名前・型・値。同名の定義は追記、型の不一致は拒否）を **実効設定全体で** 解決し、述語（§6）を適用する。条件の型の意味（`source_cidr`、`dest_port`、`method`、`dest_domain`、`any`、`unknown`）はデータで directive の型名に割り当てる | 規則・条件定義の directive 名、条件の型の割り当て、述語の選択と引数 |
| C-5 | `listener@1` | 受け口 directive の解析（`port` / `addr:port` / `[v6]:port`、loopback 判定、選択肢は閉じた集合）、port の事前確認（使用中: `ss`、SELinux の port 型の一覧: プロファイルの `selinux_ports`。Apache の OD-A3 の汎用版） | 受け口 directive 名、許す選択肢、`selinux_ports` |
| C-6 | `runtime.unit@1`（共有） | OD-A4 の汎用版: `systemctl show` の固定 argv で unit の `FragmentPath`・drop-in・`ExecStart`/`ExecReload`・`Environment`・`EnvironmentFiles`、`systemctl show-environment`、環境ファイルの静的文法（`sysconfig` 形式）を、プロファイルのデータ（期待値と「監視する変数名」の一覧）と照合。`apache_runtime.rs` の汎用部分と同じ規則を新しい製品非依存のモジュールに置く（既存の Apache のコードは変えない） | プロファイルの `service`（期待値、`watched_env` = 例 `SQUID_CONF`, `SQUID_OPTS`） |
| C-7 | `probe.log_marker@1`（共有候補） | PID が変わらない reload の正の確認。§8 | プロファイルの目印（固定の文字列）と process 名 |
| C-8 | `restart.safe_start@1`（共有） | OD-A1 の汎用版: 条件 1〜7（`apache-p4r1.md` §4）を、「失敗の目印」をデータ（C-7 の fatal 目印）にして製品非依存にする。`run.rs` の `:emerg]` の分岐は Apache 用に残し、汎用版は新しい関数 | 目印、start 操作名（カタログ） |
| C-9 | `selinux.port_precheck@1` | C-5 の一部。プロファイルの `selinux_ports`（ポリシーの既定のポート型の一覧、実測）に無い新しい port を plan / apply で拒否。boolean・port label は変えない | `selinux_ports` |

汎用であることの根拠: 各機能の分岐は registry データの値で決まり、Core に製品名の分岐を置かない。
第三者のプラグイン（OD-P3、後の工程）は述語を **追加** できるだけで、第一者の述語の削除・緩和は検証で拒否する
（`plugin-platform.md` §7.6 の規則を維持）。

## 4. `config.directive` の型と directive の閉じた集合

### 4.1 行の文法（データ + Core のトークナイザ）

- 1 行 1 directive。先頭の空白は許す。`#` で始まる行（空白の後を含む）は注釈。空白の後の行末の `# ...` は、
  パッケージ既定の `acl localnet src 10.0.0.0/8  # RFC 1918 ...` の形で `squid -k parse` rc 0 と起動に通る
  （**実測**: Ubuntu 24.04 Squid 6.14、26.04 Squid 7.7、EL9 の既定ファイルでも同じ形 = Squid 5.5。§12.1）。acl 以外の directive での扱いは文書
  （NOT VERIFIED）。Core は「空白 + `#` 以降は注釈」として読むが、`managed` / `evaluated` の行で `#` が引数の
  途中（空白の直後でない位置）に現れるものは拒否し、Sinter が書く行には行末の注釈を付けない。
- 行継続（行末 `\`）、`if`/`else`/`endif`、`${...}` マクロ、二重引用の file 引数（`"/path"` で値をファイルから
  読む形）は、実効設定のどこにあっても拒否（`schema_refused` / `path_refused`、場所はファイル名と行番号だけ）。
- NUL、CR、制御文字（TAB 以外）、非 UTF-8、上限（1 ファイル 1 MiB、合計 2 MiB、行 4 KiB）超えは拒否。上限は Ubuntu の既定
  `squid.conf`（約 350 KB、9380〜9397 行 = 実測）を読めるように決める（256 KiB では既定のファイルを拒否してしまう）。
  TAB は既定の acl 行の区切りに使われている（実測）。

### 4.2 directive schema（registry データの形の案）

```toml
format = 2
kind = "directive_schema"
id = "squid"
dialect = { include = "include", glob = true, max_depth = 4, comment = "#", quote = "refuse" }
rules = { rule = "http_access", define = "acl", actions = ["allow", "deny"] }
# 条件定義 directive の「型名 → Core の条件の意味」
condition_types = { src = "source_cidr", port = "dest_port", method = "method", dstdomain = "dest_domain" }
condition_builtin = { all = "any", localhost = "source_loopback", to_localhost = "dest_loopback", manager = "unknown" }
listener = { directive = "http_port", options = [] }      # 初期版は選択肢なし（intercept 等は拒否）

[directive]
http_port = "managed"
acl = "managed"
http_access = "managed"
visible_hostname = "managed"
include = "evaluated"
follow_x_forwarded_for = "refused"
https_port = "refused"
icp_port = "evaluated"           # 0 以外は拒否（述語 listener_extra_zero）
htcp_port = "evaluated"
snmp_port = "evaluated"
cache_dir = "refused"            # 初期版: 新しく現れたら拒否（既定ファイルは注釈のみ = 実測で確認、§12）
coredump_dir = "opaque"
refresh_pattern = "opaque"
# exec-class / file-class（どこにあっても拒否）
auth_param = "refused"
external_acl_type = "refused"
url_rewrite_program = "refused"
store_id_program = "refused"
sslcrtd_program = "refused"
logfile_daemon = "refused"
cache_effective_user = "refused"
pid_filename = "refused"
cache_log = "refused"
access_log = "refused"           # 初期版は既定の場所だけ（現れたら拒否。§13 OD-Q6）
```

- 分類が `opaque` の directive は保持するだけで意味を評価しない。アクセス制御に関わる directive は
  `opaque` にしない（レビューの観点。データの検証で `rules`・`listener` に名を挙げた directive が `opaque` なら拒否）。
- schema に無い directive（綴りの誤り、未測定の版の新 directive）は `unknown` として拒否。対象の版の全 directive 名の
  一覧（`squid -v` の版ごと）を registry データに入れ、`opaque` の候補はそこから選ぶ（測定前は NOT VERIFIED）。

### 4.3 初期版で Sinter が書く directive

| directive | フィールド | 制約 |
|---|---|---|
| `http_port` | `listen`: `[{ address?, port }]`（≤ 4） | address は IPv4/IPv6 リテラルのみ（名前不可）。選択肢（`intercept`、`tproxy`、`accel`、`ssl-bump`、`name=` 等）なし |
| `acl` | `acls`: `[{ name, type, values }]`（≤ 32） | name は `[a-z][a-z0-9_]{0,30}`、Sinter が `sinter_` を前置。type ∈ {`src`（CIDR、名前不可）、`dstdomain`（DNS 名、先頭 `.` 可）、`port`（1..65535 と範囲）、`method`（`CONNECT` 等の閉じた列挙）} |
| `http_access` | `rules`: `[{ action, acls }]`（≤ 64） | action ∈ {allow, deny}、acls は Sinter の acl 名と組み込み名（`all`、`localhost`）。`!` 否定可。末尾の `deny all` は Core が必ず付ける |
| `visible_hostname` | `visible_hostname`（任意） | DNS 名 |

`cache_mem` 等の追加は将来（需要と測定の後）。

## 5. 管理方式と管理外 directive の保持（OD-P7 と関連）

| 方式 | 何を Sinter が持つか | 管理外の行 | 実効設定の評価 |
|---|---|---|---|
| M4（`exclusive: true`） | `squid.conf` 全体 | **残らない**。plan に全差分と消える管理外の行（行番号、内容は §31 の伏せ字規則で表示）を出す。`exclusive: true` が無ければ拒否 | Sinter が描いたファイル + include（M4 の描画は include を書かない。既存の include はファイルごと消える） |
| M2（include 1 本） | 管理ディレクトリの `sinter-<name>.conf` と、main file の include 1 行（既存の `file_merge` 相当、または既存の include を使う） | バイト単位で保持 | **main file を含む実効設定全体**に述語（§6）を適用。管理外の行が述語に反すれば、Sinter の変更が無くても公開を拒否 |

Ubuntu の既定 `squid.conf` には `include /etc/squid/conf.d/*.conf` がある、EL の既定には無い（**実測**: §12）。
M2 の可否は include の **位置**（Sinter の規則が既定の `deny` 群の後、最終の `deny all` の前に入ること）を
実効設定の評価で毎回確かめる（§6 P-7）。

管理外の行の保持の規則（M2）: Sinter は main file の管理外の行を書き換えない。include 行が無い main file に
include を足す場合は既存の `file_merge`（`line`）と同じ規則で 1 行だけ、位置は「最初の `http_access` の直前」
などの曖昧な指定をしない（位置を決められないため、初期版は **include が既にある配置だけ M2 を許す**。§13 OD-Q2）。

## 6. 順序付き ACL と開放 proxy の防止（必須、無効にできない）

### 6.1 実効の規則列

C-2 で実効設定の行の列を作り、C-4 で次を作る。

1. 条件定義（`acl NAME TYPE VALUES...`）: 同名の定義は出現順に値を追記、型が違えば拒否（Squid 自身も拒否する見込み、
   NOT VERIFIED）。組み込み名（`all` 等）はデータの意味を使う。Sinter の acl 名（`sinter_*`）を管理外の行が
   定義・追記していたら拒否（**値の水増しによる迂回の防止**）。`src` の値は CIDR に加えて範囲形式（`a-b`）を評価する
   （EL の既定 `acl localnet src 0.0.0.1-0.255.255.255` = 実測）。範囲は CIDR の集合に分解して P-3 を判定し、分解できない形
   （名前、`a-b/mask` の曖昧な形）は `unknown` = 拒否。Sinter が書く `src` は CIDR だけ。
2. 規則（`http_access ACTION [!]NAME...`）: 出現順の列。各規則の条件を意味（`source_cidr` の集合、`any`、
   `unknown` ほか）に解決。未定義の名前は拒否。

### 6.2 述語（Core の閉じた集合、データが選ぶ）

| # | 述語 | 実効の規則列に対する判定 | Squid のデータでの選択 |
|---|---|---|---|
| P-1 | `must_end_with(deny, any)` | 最後の規則が `deny all`（条件が `any` 1 つ） | 選択 |
| P-2 | `forbid_allow_any` | `allow` で、条件に制限する `source_cidr` が無い（`all` だけ、否定の source だけ、条件無し） → 拒否。**管理外の行も対象** | 選択 |
| P-3 | `allow_requires(source_cidr, not_any)` | すべての `allow` に、否定でない `source_cidr` 条件があり、その CIDR 集合が `0.0.0.0/0`・`::/0` を含まない（各 CIDR の最短 prefix の下限はデータ: 初期案 IPv4 /8、IPv6 /16。§13 OD-Q4） | 選択 |
| P-4 | `deny_before_first_allow(method=CONNECT, !dest_port ⊆ ssl_ports)` | 最初の `allow` より前に、`deny CONNECT !<port acl>` があり、その port acl の値がデータの `ssl_ports`（初期 443 + 利用者の `connect_ports`）の部分集合 | 選択 |
| P-5 | `deny_before_first_allow(!dest_port ⊆ safe_ports)` | 最初の `allow` より前に `deny !<port acl>`（Safe_ports）があり、値がデータの `safe_ports` の部分集合 | 選択 |
| P-6 | `listener_requires(non_loopback → P-3)` | 非 loopback の受け口が 1 つでもあれば P-3 を必須（P-3 を選ばない製品でも） | 選択 |
| P-7 | `managed_rules_reachable` | Sinter の規則より前に、条件 `any` の規則（`deny all` / `allow all`）が無い（到達できない規則の拒否） | 選択 |
| P-8 | `unknown_condition_in_allow → refuse_unless_source_restricted` | `allow` に `unknown` の条件（例: 認証、時間）があっても、P-3 の source 制限が無ければ拒否（未知の条件を制限と数えない） | 選択 |
| P-9 | `listener_extra_zero` | 受け口以外のネットワーク入口（`icp_port` 等、データで列挙）が 0 以外なら拒否 | 選択 |

- 述語は **生成した規則だけでなく実効設定の全体**に適用する（finding D の指摘への対応）。管理外の行が原因の
  拒否は「管理外の行（ファイル:行）が述語 P-n に反する」と示し、行の内容は伏せる。
- M4 では Core が描画時に P-1・P-4・P-5 を満たす規則を必ず書く（`deny !Safe_ports`、`deny CONNECT !SSL_ports`
  を先頭、`deny all` を末尾）。利用者の規則はその間に入る。
- 第三者のデータは述語を足せるだけ（第一者の述語の削除・引数の緩和は拒否）。

### 6.3 接続元 ACL、CONNECT、非 loopback の受け口

- 接続元は CIDR のリテラルだけ（名前は DNS を引くので不可）。`localhost` は loopback の意味。
- `follow_x_forwarded_for` は schema で `refused`（ヘッダから接続元を偽装できるため。値に関係なく拒否）。
- CONNECT は `ssl_ports` へだけ（P-4）。`connect_ports` で足せる port は 1..65535 の個別値、25 などの
  データの禁止一覧は拒否（§13 OD-Q4 に含める）。
- 受け口が非 loopback（`port` だけ = 全アドレス、または loopback 以外のアドレス）のときは P-6。さらに新しい port は
  C-5/C-9 の事前確認（使用中、SELinux の port 型）。ファイアウォールは範囲外（firewalld プラグインは別）。

## 7. `squid -k parse` の検証契約と validator の副作用

- カタログ: `class = "validator"`、`program = "/usr/sbin/squid"`、`argv = ["-k", "parse", "-f", "{staged_root_conf}"]`、
  `exit = { "0" = "ok" }`、timeout 30 s。apply だけ、mutation permit の下、staged tree に対して実行（既存の validator の
  class の規則。plan / audit / MCP では実行しない）。
- staged tree: M4 は C-1（main = 候補）、M2 は既存の tree（管理ディレクトリの include を tree に書き換え）。
  実効設定の include は C-2 で解決済みで、live-read root の外は拒否。
- 実測（Ubuntu 24.04 Squid 6.14 / 26.04 Squid 7.7 / EL9 Squid 5.5 / EL10 Squid 6.10、x86_64。§12.1）:

  | 入力 | rc | 出力（stderr の要旨） |
  |---|---|---|
  | 既定ファイルの複製 | 0 | `Processing: include ...` |
  | `-f` なし（live） | 0 | — |
  | `http_access allow all` を先頭に | **0** | （意味の検査はしない） |
  | 同じ `http_port` 2 回 / bind できないアドレス / `cache_dir` 追加 | **0** | （bind・ディレクトリは確かめない） |
  | 未知の directive | 1 | `ERROR: unrecognized directive near ...`、`FATAL: configuration failure` |
  | 不正な acl（`src 999.1.1.1`） | 1 | `FATAL: Bungled <file> line N: ...` |
  | 定義されていない acl を参照 | 1 | `ERROR: ACL not found`、`FATAL: Bungled ...` |
  | 相対の include（cwd `/`） | 1 | `FATAL: Unable to find configuration file: rel.conf`（設定ファイルの場所では解決しない） |
  | 一致しない glob の include | 1 | `FATAL: Unable to find configuration file: .../*.conf` |

  副作用: parse の前後で `cache.log` の大きさは変わらず、marker より新しいファイルは staged の候補（測定用に自分で置いた
  もの）以外に無かった（`/var/spool/squid`、`/var/log/squid`、`/run`、`/etc/squid`、`/tmp`）。動作中の Squid に対する
  parse も同じ（PID・ログに変化なし）。相対 include の基準が cwd かどうかは、staged ディレクトリを cwd にする試行が
  権限で失敗したため NOT VERIFIED（設計は相対 include を拒否するので結論に影響しない）。
- 設計上の扱い:
  - parse の非 0 = `validation_failed`、何も公開しない。0 でも Sinter の静的検査（§4〜§6）を先に通っていなければ
    公開しない（parse は意味の検査をしない: 実測で `http_access allow all` を受け付ける）。
  - parse が `cache.log` などに書く、ファイルを作る等の副作用は §12 の実測を正とし、副作用がある場合も
    validator は apply だけで動くので plan / audit の副作用禁止は保たれる。staged tree の外にファイルを作る挙動が
    測られたら、その場所を leftover の検査対象に加える。

## 8. reload / reconfigure の反映確認（PID が変わらない場合の正の確認）

### 8.1 問題

`systemctl reload squid`（unit の `ExecReload=/bin/kill -HUP $MAINPID`）は master と kid（`(squid-1)`）の PID、
`InvocationID` を変えず、cache manager の `info` の `Start Time` も変わらない（**実測**: 4 版、6 OS）。既存の
`worker_generation` / `child_generation`（新しい子の世代で判定）は使えない。一方、`cache.log` には reconfigure のたびに
`Processing Configuration File: /etc/squid/squid.conf (depth 0)` と受け口ごとの
`Accepting HTTP Socket connections at ... local=[::]:3128 ...` が既定のログ量で出る（**実測**、4 版）。
`Reconfiguring Squid Cache (version ...)...` は EL10（6.10）が正常な reconfigure で出したが、5.5・6.14・7.7 の正常な
reconfigure の新しいバイトには無かった（**実測**）→ 版に依存する文言は目印にしない。

### 8.2 `probe.log_marker@1`（C-7、汎用）

before（handler の前、読み取りだけ）:
- master の PID（pidfile、held-descriptor reader。`ps -o comm=` が プロファイルの `process` と一致）、systemd の
  `MainPID`・`InvocationID`（C-6 の読み取り）、子の PID の集合、ログ（プロファイルの `log`）の大きさと
  identity（device/inode）。

after（deadline まで 1 s ごと、上限はプロファイル ≤ 60 s）:
1. master の PID と `InvocationID` が同じで生存、unit が `active/running`。違えば `reload_failed`
   （停止・再起動された）。
2. ログの新しいバイト（記録した offset から末尾まで、`tail -c +<n>`、64 KiB 上限、identity の前後確認。既存の
   §6.7 規則 4 と同じ）に、プロファイルの **reload 目印**（固定の文字列。例: 実測した reconfigure の開始の行）が
   あり、その後に **ready 目印**（例: 受け口の受付再開の行）が、受け口の数だけある。
3. reload 目印の後に **fatal 目印**（例: `FATAL:`）が無い。あれば poll を続けて 1 を見直し、master が消えれば
   `reload_failed`、残れば `reload_not_effective`。
4. 目印がそろわないまま deadline → `reload_not_effective`。ログが読めない・回転・切り詰め → `reload_unknown`
   （成功にしない）。
5. 実効設定に `debug_options`（ログの量を変える）が現れたら、この probe は判定できないので schema で
   `refused`（目印が出なくなる）。`cache_log` も `refused`（ログの場所の一致を保証するため）。

目印はプロファイルのデータ（固定の部分文字列、≤ 64 バイト、印字可能 ASCII、正規表現なし）で、Core は製品名を持たない。
目印の文言・ロケール・版による違いは測定してから登録する（未測定の OS は登録しない）。

Squid の初期の目印（Squid 5.5 / 6.10 / 6.14 / 7.7 の 4 版で実測、§12.1）:

| 目印 | 文字列 | 備考 |
|---|---|---|
| reload | `Processing Configuration File: ` + 実効の main のパス + ` (depth 0)` | Core が main のパスを連結（データは前後の固定部分だけ） |
| ready（受け口ごと） | `Accepting HTTP Socket connections at ` と、同じ行の `local=` + 受け口の表記 | 受け口の表記は実効の `http_port` から C-5 が作る。port だけの `http_port 3128` は `local=[::]:3128`（4 版で実測）。アドレス指定（`127.0.0.1:3128`、`[::1]:3128`）の表記は NOT VERIFIED = 登録前に測る。全受け口がそろって成功 |
| fatal | `FATAL:`、`Terminated abnormally` | どちらかが reload 目印の後にあれば失敗 |
| 部分反映 | `commBind Cannot bind socket` | bind の失敗。Squid は停止せず残りの受け口で動き続けた（実測）→ ready の不足として `reload_not_effective` |

注: kid のログは `kid1| ` の接頭辞付き。目印は部分文字列なので接頭辞に依存しない。

### 8.3 published-but-not-loaded の検出（OD-C9 相当）

PID が変わらないので「master の開始時刻 vs ファイルの mtime」は使えない。初期案:
- apply の中: 上の probe で判定（`reload_not_effective` は失敗、OD-P4 の復元へ）。
- 後の plan / audit: 確実な読み取りの手段が無い（cache manager の `config` は hidden で loopback からも HTTP 404、
  `menu` と `info` は public で読めたが設定の内容も reconfigure の時刻も示さない。**実測** Ubuntu 24.04 / 26.04）。
  → **後の plan / audit での「未反映」検出は NOT VERIFIED の限界として扱い、次の選択肢を Owner 判断に出す**（§11 R-2、
  §13 OD-Q5）。推奨: (a) ログの目印による「最後の reconfigure の時刻」とファイル mtime の比較（ログ回転で不明 →
  `unknown` = 未反映扱い）。

### 8.4 reconfigure の失敗とサービスの停止

- 実測（Squid 5.5 / 6.10 / 6.14 / 7.7、§12.1）:
  - parse を通らない設定（未知の directive、不正な acl）を parse なしで公開して reconfigure → **Squid は停止する**
    （`FATAL: reconfiguration failure` / `FATAL: Bungled ...`、`Terminated abnormally`、`Removing PID file`）。unit は
    `failed`、`Result=exit-code`、`MainPID=0`。旧設定で動き続けることはない。→ 公開前の parse が必須の安全網。
  - 新しい受け口のポートが使用中 → Squid は動き続け（PID・`InvocationID` 同じ、`active`）、
    `ERROR: commBind Cannot bind socket ... (98) Address already in use` を出し、**元の受け口だけで受け付けた**（部分反映）。
    unit の状態だけでは失敗を検出できない → §8.2 の ready 目印の数で検出。
  - どちらの後も `systemctl restart`（正しい設定に戻した後）で回復した。
- 設計: master が消えた・unit が `failed` → `reload_failed`、
  OD-P4 の復元 → 復元後に C-8 の条件（OD-A1 の 7 条件、fatal 目印をデータ化）を満たせば start を一度だけ、満たさなければ
  `needs_start`。start 操作（カタログの `start`）は trust file で許可された場合だけ（任意）。
- 新しい受け口は C-5/C-9 の事前確認で大半を防ぐ。競合（確認の後に port が埋まる）は WA-10 と同じ扱い。

## 9. SELinux、AB1、副作用の禁止

- SELinux: 新しい port は `selinux_ports`（squid の port 型、実測値）に無ければ plan / apply で拒否（policy より厳しい場合が
  ある = Rocky 9.9 で 8019 の bind が拒否されなかった実測。§13 OD-Q11）。設定ファイルの
  ラベルは既存の公開後のラベル検査（§6.5）。boolean・port label・fcontext は変えない、無効化しない。AppArmor（Ubuntu）は
  実測で squid の profile は無い（§12.1）。
- AB1: `squid.proxy` は config 型の資源として `applied_digest`（評価後の `with`、型、凍結識別子、plugin origin）で
  拘束される（`src/approved_plan.rs`）。承認の形式は変えない。M2 の管理外の行・M4 の消える行は「観測状態」で、AB1 は
  拘束しない。apply は自分の観測で実効設定を再評価し（述語を毎回適用）、公開直前に再確認する（§6.3 手順 6）。
  観測状態の拘束を足すことは承認形式の変更になるため、この設計では行わない（§13 OD-Q7、`samba-plugin.md` OD-S6 と同じ）。
  Tunnel / MCP はプラグイン資源を拒否したまま（変更なし）。
- plan / audit / MCP: 読み取りだけ（held-descriptor reader、`systemctl show`、`ps`、`ss`、ラベルの読み取り）。validator
  （`squid -k parse`）、handler、probe の reload、cache manager への接続、start はしない。MCP はプラグインの
  manifest を拒否（既存）。

## 10. 試験計画

### 10.1 FakeTarget・単体（実機不要）

| ID | 内容 |
|---|---|
| T-N1 | P7a のモジュールに製品名（`squid` ほか）が無い（ソースの文字列検査）。架空の製品 `acmeproxy` のデータで P7a の全機能が動く |
| T-N2 | P7b の commit で `src/` の差分ゼロ（commit 単位の検査を報告書に記録） |
| T-T1 | トークナイザ: 行継続・`if`・`${}`・二重引用の file・`#` を含む引数・制御文字・非 UTF-8・上限超え → 拒否。fuzz 往復（管理外のバイトの保持、M2） |
| T-I1 | include: glob、入れ子、循環、深さ超え、root の外、相対（拒否）、一致しない glob（Squid は FATAL = 実測。実効評価でも拒否し、M2 で Sinter のファイルを消すと glob が 0 件になる配置は `state: absent` の plan で拒否） |
| T-R1 | 述語 P-1〜P-9 の陽性・陰性（管理外の `allow all` が include より前・後、`deny all` の後の Sinter の規則、否定だけの allow、`0.0.0.0/0`、`::/0`、短い prefix、`sinter_*` の追記、未定義の名前、型の不一致） |
| T-L1 | 受け口: loopback / 全アドレス / IPv6、選択肢の拒否、port の事前確認（使用中・`selinux_ports` 外） |
| T-P1 | `log_marker`: 目印あり → 成功、目印なし → `reload_not_effective`、fatal + master 消失 → `reload_failed`、回転・切り詰め → `reload_unknown`、PID 再利用（comm 不一致） |
| T-S1 | C-8: OD-A1 の 7 条件の各分岐（データの fatal 目印で） |
| T-B1 | 副作用: plan / audit / MCP で validator・handler・start・probe の reload が呼ばれない（呼び出し 0 回の記録） |
| T-A1 | AB1: `with` の変更で `approved_plan_mismatch`、Tunnel / MCP の拒否（既存の試験を維持） |

### 10.2 実機（登録前の測定と受入）

各 OS ラベルで: パッケージ導入、M4 の公開と effect、冪等、parse の拒否、述語の拒否（管理外の `allow all` を含む M2）、
reconfigure の正の確認、bind 失敗（使用中・port 型外）→ `reload_failed` → 復元 → start 一度 / `needs_start`、
外部の停止 → `needs_start`、OD-A4 相当の拒否（drop-in、`SQUID_OPTS`）、SELinux enforcing / AppArmor を変えないこと。

### 10.3 WA-01〜WA-10 と WA-08 の 12 シナリオ

| 項目 | 対応 | 試験 |
|---|---|---|
| WA-01 | §7 parse（staged tree）+ 静的検査 | FT + 実機 |
| WA-02 | C-2 の実効設定、staged tree | FT + 実機 |
| WA-03 | 既存 pipeline（C-1 / `publish@1`） | 既存 FT + 実機 |
| WA-04 | 変更時だけ reload | 既存 FT |
| WA-05 | §8 `log_marker` | FT + **実機必須** |
| WA-06/07 | OD-P4 の復元、結果は failed のまま | 既存 FT + 実機 |
| WA-08 | §8.3（後の plan / audit は OD-Q5 の判断待ち） | FT + 実機 |
| WA-09 | §9 | FT |
| WA-10 | bind 失敗 → C-8 / `needs_start` | **実機必須** |

WA-08 の 12 シナリオ: 1 正常（実機）/ 2 parse 失敗（FT + 実機）/ 3 reload 失敗（実機: bind 失敗）/ 4 成功を返すが未反映
（FT: 目印なし。実機での再現手段は NOT VERIFIED）/ 5 復旧成功（実機）/ 6 復旧失敗・不明（FT）/ 7 第三者の変更（FT + 実機）/
8 失敗後の再 apply（FT + 実機、§8.3 の判断による）/ 9 失敗後の audit（同）/ 10 異常終了（FT + 実機）/ 11 冪等（実機）/
12 plan・audit の副作用（FT + 実機）。

## 11. 汎用基盤で安全に実現できない項目の選択肢（条件は撤回しない）

| ID | 項目 | 選択肢 | 推奨 |
|---|---|---|---|
| R-1 | `log_marker` の目印が既定のログ量で出ない OS / 版 | (a) その OS を登録しない（`os_unsupported`）、(b) `debug_options` を Sinter が管理して最低限のログ量を保証（M4 のみ）、(c) P7b を延期 | (a)。測定で出ることを確認した OS だけ登録 |
| R-2 | 後の plan / audit での未反映の検出 | (a) ログの目印の時刻と mtime の比較（回転で `unknown` = 未反映扱い）、(b) cache manager の読み取り（loopback の HTTP、新しい probe プログラム = Owner 判断。`config` は hidden で 404 = 実測、`info` は時刻を示さない）、(c) 検出なし = 既知の制限として WA-08 #8/#9 を NOT VERIFIED のまま登録しない | (a)。(a) が測定で成り立たなければ (c) にして P7b の登録を止める |
| R-3 | M2 で include が無い main file | (a) M4 だけ、(b) include の位置を決める汎用規則（「最初の規則 directive の直前」等）を C-3 に追加 | (a)（初期版） |
| R-4 | 管理外の行が `unknown` の条件で守られた allow（認証つきなど） | (a) 拒否のまま（安全側、利用者には M4 を案内）、(b) 条件型をデータで増やす（将来） | (a) |

## 12. OS とアーキテクチャ（Owner §6.3）

> M0 の実測（x86_64 native、共有 Windows ホストの Hyper-V の使い捨てゲスト、パッケージ既定。2026-12-06）。
> aarch64 は測定していない（長期の Lima VM にはパッケージを入れない方針、新しい VM は作らない）→ 全行 NOT VERIFIED。
> RHEL 9 / 10 は購読が無く未測定（NOT VERIFIED。EL のパッケージ名・パスは Rocky/Alma と同じ見込み = 文書）。

### 12.1 Squid の OS 別の値（M0、x86_64）

凡例: **実** = 実測、**文** = 文書・推定（未測定）、**NV** = NOT VERIFIED。EL9 = Rocky 9.9 と Alma 9.9、EL10 = Rocky 10.3 と
Alma 10.3（各 2 つで実測）。

| 項目 | EL9 | EL10 | Ubuntu 24.04 | Ubuntu 26.04 | RHEL 9 / 10 |
|---|---|---|---|---|---|
| パッケージ | `squid`（実） | `squid`（実） | `squid`、`squid-common`、`squid-langpack`（実） | 同（実） | 文 |
| 版 | 5.5（実） | 6.10（実） | 6.14（実） | 7.7（実） | NV |
| サービス名 | `squid.service`（実） | 同（実） | 同（実） | 同（実） | 文 |
| 設定 | `/etc/squid/squid.conf` 0640 root:squid、注釈を除き約 30 行（実） | 同（実） | 0644、9397 行（実） | 0644、9380 行（実） | 文 |
| include の構造 | **include なし**（実） | **include なし**（実） | `include /etc/squid/conf.d/*.conf` が既定の `deny` 群と `allow localhost` の後、`deny all` の直前（1621 / 1628 行）。`conf.d/debian.conf` に `logfile_rotate 0`（実） | 同（1639 / 1646 行）（実） | 文 |
| 既定の `allow localnet` | **有効**（`localnet` = RFC1918 ほか + `fc00::/7`、`fe80::/10`、範囲形式 `0.0.0.1-0.255.255.255`）（実） | 注釈（無効）（実） | 注釈（実） | 注釈（実） | NV |
| 既定の受け口 | `http_port 3128`（全アドレス）（実） | 同（実） | 同（実） | 同（実） | 文 |
| validator | `/usr/sbin/squid -k parse -f <file>`。rc は §7 の全ケースで 4 版とも同じ。未知の directive の文言は 5.5 が `unrecognized: '...'`、6.x / 7.x が `ERROR: unrecognized directive`（実） | 同（実） | 同（実） | 同（実） | NV |
| parse の副作用 | `cache.log` 不変、新しいファイルなし（実） | 同（実） | 同（実） | 同（実） | NV |
| PID ファイル | `/run/squid.pid`（unit `PIDFile`、configure `--with-pidfile`）（実） | 同（実） | 同（実） | 同（実） | 文 |
| ログ | `/var/log/squid/cache.log`、`access.log`（実） | 同（実） | 同（実） | 同（実） | 文 |
| unit | `ExecStart=/usr/sbin/squid --foreground $SQUID_OPTS -f ${SQUID_CONF}`、`EnvironmentFile=/etc/sysconfig/squid`（必須、`SQUID_OPTS=""`、`SQUID_CONF="/etc/squid/squid.conf"`）、`ExecStartPre=/usr/libexec/squid/cache_swap.sh`（`cache_dir` があれば `squid -z`）、`ExecReload=/usr/bin/kill -HUP $MAINPID`（実） | 同（実） | `ExecStartPre=/usr/sbin/squid --foreground -z`、`ExecStart=/usr/sbin/squid --foreground -sYC`、`Group=proxy`、環境ファイルなし、`ExecReload=/bin/kill -HUP $MAINPID`（実） | 同（実） | 文 |
| SELinux / AppArmor | enforcing、`/etc/squid` = `squid_conf_t`、`/var/log/squid` = `squid_log_t`、`/var/spool/squid` = `squid_cache_t`。`squid_connect_any` on。**8019 の http_port が bind でき AVC denied 0 件**（実、理由の policy 規則は NV） | 同（実） | AppArmor に squid の profile なし（実） | 同（実） | NV |
| 導入直後の状態 | inactive・disabled（実） | 同（実） | active・enabled、`*:3128`（実） | 同（実） | 文 |
| reconfigure（`systemctl reload`） | master・kid の PID、`InvocationID` 不変。`Processing Configuration File: /etc/squid/squid.conf (depth 0)` と `Accepting HTTP Socket connections at ... local=[::]:3128` が出る（実） | 同。加えて `Reconfiguring Squid Cache (version 6.10)...`（実） | 同。正常時の新しいバイトに `Reconfiguring` の行は無かった（実） | 同（実） | NV |
| bind 失敗の reconfigure | 動作を続け、`commBind Cannot bind socket`（`ERROR:` の接頭辞なし）、元の受け口だけ（実） | 同（`ERROR:` あり）（実） | 同（`ERROR:` あり）（実） | 同（実） | NV |
| parse を通らない設定の reconfigure | 停止（`FATAL: Bungled ...`、`Terminated abnormally`、PID ファイル削除、unit `failed`、`Result=exit-code`）（実） | 同（実） | 同（実） | 同（`FATAL: reconfiguration failure`）（実） | NV |
| cache manager（loopback） | `menu`・`info` は HTTP 200、`config` は 404（hidden）（実） | 同（実） | 同（実） | 同（実） | NV |
| aarch64 | NV（パッケージはある見込み = 文） | NV | NV | NV | NV |

### 12.2 設計への反映

- C-6（runtime unit）: EL は `SQUID_CONF` が `/etc/squid/squid.conf` で `SQUID_OPTS` が空であることを要求（環境ファイルは必須 =
  欠けると起動しない）。Ubuntu は `ExecStart` の argv の完全一致（`-sYC`、`-f` なし = 既定の場所）。
- `cache_dir` を実効設定で拒否することで、EL の `cache_swap.sh` と Ubuntu の `ExecStartPre ... -z` が新しいキャッシュを
  初期化する経路を通らない（Owner §6.2 の対象外の条件と一致）。
- EL は include が無いので M4 だけ（OD-P7 (a)）。EL9 の既定は `allow localnet` が有効で、M4 は既定の行を残さない（plan に
  消える行として表示）。
- 目印（§8.2）は 4 版で共通の文字列だけを使う（`Reconfiguring` の行は版で違うので使わない）。
- 登録の案（OD-P10）: 実測した 6 つの x86_64 だけ。aarch64・RHEL は測定まで `os_unsupported`（証跡 `m0/run1-first-attempt/`、
  `m0/run2-el/`）。

## 13. 未決定事項（Owner 判断）

設計者は条件を撤回しない。各項目に選択肢と推奨を示す。

| ID | 論点 | 選択肢 | 推奨 |
|---|---|---|---|
| **OD-P7** | 管理方式 | (a) M4（`exclusive: true`）を既定、M2 は include が既にあり実効設定の評価が毎回通る場合だけ、(b) M4 だけ、(c) M2 だけ | **(a)**。EL の既定に include が無い（§12）ため EL は実質 M4。Ubuntu は conf.d の include が既定の `deny` 群の後・`deny all` の前にある（実測）ので M2 が成り立つ |
| **OD-P10** | 登録する OS / arch | (a) 実測した OS × x86_64 だけ、(b) 文書の情報で aarch64・RHEL も登録 | **(a)**。aarch64・RHEL 9/10 は測定まで登録しない（`os_unsupported`）。測定は別の Owner 承認（ローカル aarch64 VM か購読） |
| OD-Q1 | P7a の Core 拡張 C-1〜C-9 を新しい capability として承認するか | (a) 全部、(b) C-7（log_marker）と C-9 を外して P7b を延期、(c) P7a を C-1〜C-6 に絞り、P7b を probe なし（`reload_unknown` 固定）で出す | **(a)**。(c) は正の反映確認（OD-P5）を満たさないので不可。中立性の試験 T-N1 を必須 |
| OD-Q2 | M2 で include が無い main file | (a) M4 だけ（初期版）、(b) include の挿入位置の汎用規則を C-3 に追加 | **(a)**（§11 R-3） |
| OD-Q3 | 正の反映確認の方式 | (a) `probe.log_marker@1`（ログの目印、§8.2）、(b) cache manager の HTTP 照会（新しい probe プログラム、loopback の接続 = 副作用の評価が必要）、(c) 受け口の再 bind の観測（`ss`、新しい受け口だけ確認可能） | **(a)**。目印は 2 版で実測。(c) を (a) の補助に加える（新しい受け口の追加時） |
| OD-Q4 | 接続元 CIDR の最短 prefix の下限・CONNECT の追加 port の禁止一覧 | (a) IPv4 /8・IPv6 /16、禁止一覧 25・465・587・22・23 ほか、(a') (a) に加えて、データの閉じた一覧の私用範囲（`fc00::/7`、`fe80::/10`）を下限の例外として許す、(b) より厳しい（/16、/32）、(c) 下限なし（`0.0.0.0/0` と `::/0` だけ拒否） | **(a')**。パッケージ既定の `localnet` は `fc00::/7`・`fe80::/10` を含み（実測、Rocky 9 / Ubuntu）、(a) だけでは M2 で既定の `allow localnet` を有効にした配置を拒否する |
| OD-Q5 | 後の plan / audit での「公開したが読み込まれていない」の検出（§8.3、R-2） | (a) ログの目印の時刻とファイル mtime の比較、(b) cache manager、(c) 検出なし = 既知の制限として登録を止める | **(a)**。ログ回転・切り詰めでは `unknown` = 未反映として扱う。(a) の成立は登録前の実機試験で確認（未測定 = NOT VERIFIED） |
| OD-Q6 | `access_log` の扱い | (a) 実効設定に現れたら拒否（既定の場所だけ）、(b) `opaque` で保持、(c) `managed`（場所を Sinter が書く） | **(a)**（ログの場所は監査の前提。既定ファイルの `access_log` は注釈のみ = 実測、Ubuntu） |
| OD-Q7 | AB1 で観測状態（M2 の管理外の行、M4 の消える行）を拘束するか | (a) 拘束しない（承認形式は変えない、apply で再評価・再確認）、(b) 編集元の SHA-256 を applied body に入れる（**承認形式の変更 = Owner 決定事項**） | **(a)**。(b) を選ぶ場合は AB1 の設計変更として別工程（`samba-plugin.md` OD-S6 と同じ判断） |
| OD-Q8 | 既存の Nginx / Apache の製品名つき Core コードを汎用部品へ移すか | (a) 移さない（P7a は追加だけ）、(b) v1.19.0 以降に移行計画 | **(a)**。移行は別の設計・監査 |
| OD-Q9（新） | M2 で conf.d の glob が 0 件になる場合（Squid は一致しない glob を FATAL にする = 実測） | (a) `state: absent` で Sinter のファイルを消した結果 glob が 0 件になる配置は plan で拒否、(b) 空の Sinter 所有ファイルを残す | **(a)**（Ubuntu の既定は `debian.conf` があり通常は起きない） |
| OD-Q11（新） | SELinux の port の事前確認（C-9）の基準 | (a) データの閉じた一覧（`squid_port_t` の既定の port、実測）に無い port を拒否、(b) OS ごとの実測に合わせ、policy が bind を許す範囲（非予約 port）を許す、(c) 事前確認なし | **(a)**（初期版）。Rocky 9.9 enforcing では `squid_port_t` に無いはずの 8019 を Squid が bind でき AVC denied も 0 件だった（実測。理由 = policy の規則は未確認）ので、(a) は policy より厳しい。安全側の制限として記録 |
| OD-Q10（新） | reconfigure が部分反映（bind 失敗）になった場合 | (a) `reload_not_effective` → OD-P4 の復元 + reload、(b) restart で再試行 | **(a)**。restart の自動化は初期版の範囲外 |

## 14. 工数と依存

| 項目 | 内容 | 工数の目安（人日） |
|---|---|---|
| P7a C-1 `publish.main@1` | Samba と共有。先に P5 か P7a のどちらかで実装 | 1.5〜2（共有分） |
| P7a C-2/C-3 | include を辿る reader、トークナイザ、directive schema の検証 | 3〜4 |
| P7a C-4 | 規則の評価器と述語 P-1〜P-9（陽性・陰性の試験が多い） | 3〜4 |
| P7a C-5/C-9 | 受け口・port・SELinux port 型の事前確認 | 1〜1.5 |
| P7a C-6/C-8 | runtime unit・safe start の汎用版（Samba と共有） | 1.5〜2（共有分） |
| P7a C-7 | log_marker probe | 1.5〜2 |
| P7a 中立性の試験（`acmeproxy`）、FakeTarget | — | 1.5〜2 |
| P7b データ（プラグイン、カタログ、プロファイル、schema、fixture、文書） | `src/` 差分ゼロ | 2〜3 |
| 実機（登録前の測定、WA-01〜10、WA-08 の 12 シナリオ、OS ごと） | 共有 Windows ホストの使い捨てゲスト（x86_64） | 2〜3 |
| 独立監査と修正 | — | 2〜3 |
| **合計** | 既存計画（P7a 2〜3 人日）より大きい。共有部品を P5 と分けて数えると P7a+P7b でおよそ **20〜28 人日** | — |

依存:
- 順序: OD-P7・OD-P10・OD-Q1 の決定 → P7a（C-1・C-6・C-8 は P5 と共有なので、先に着手する側で実装）→ P7b。
- P7a は AB1（`approved_plan.rs`）・OD-P4 共通復旧・§6.9 の検出（既存、変更なし）に依存。承認形式は変えない（OD-Q7）。
- P7b の受入は実機（x86_64）の測定が前提。aarch64 と RHEL は別の Owner 承認まで NOT VERIFIED。
- firewalld との連携（受け口の port を開ける）は範囲外（利用者が firewalld プラグインを別に書く）。
