# v1.18.0 詳細設計: `config.directive`（P7a、Core の汎用基盤）と Squid 公式プラグイン（P7b、データのみ）

**v1.18.0 には含まれない（Owner 指示 2026-12-06 #4 §2）:** この設計は実装されておらず、v1.18.0 のリリースに含まれない。設計は後の minor リリースのために保存する。

- 状態: **設計のみ（系列 D、2026-12-06）。実装は未承認**（Owner 指示 2026-12-06 #2 §2 OD-5、§6.2）。
  独立設計レビューの GO の後も、実装の開始には別の Owner 承認が要る。
- 基準: `work/v1.18.0` `29a3606e`。上位の設計: ADR 0008、`plugin-platform.md` §6（公開 pipeline・OD-P4 の共通復旧・
  §6.9 の検出）、§7.6（Squid の素案）、`apache-p4r1.md`（OD-A1 の一度だけの start、OD-A4 の実行時検査）、
  `plugin-threat-model.md`、`low3-approval-binding.md` と `src/approved_plan.rs`（AB1）。
- 関連: Samba の詳細設計 `samba-plugin.md`（共通の Core 拡張 C-1〜C-6 を共有する。§3）。
- 改訂: **R2（2026-12-06）** 対象を絞った再確認 `RECHECK-SQUID-P7.md`（CONDITIONAL GO、新規 MEDIUM 4 / LOW 6 / INFO 3）を反映:
  `to_linklocal` の代替を廃止し組み込みに無い版は登録しない（N-M1）、和集合の上限を全 allow に（N-M2）、P-10 の基準点の再定義
  （N-M3）、OD-Q12 にパッケージ導入時の `-z`（N-M4）ほか。対応表は `DESIGN-REPORT.md` §11。
- 改訂: **R1（2026-12-06）** 独立設計レビュー `REVIEW-SQUID-P7.md`（CONDITIONAL GO、HIGH 4 / MEDIUM 9 / LOW 8 / INFO 5）を
  反映。指摘と変更箇所の対応は証跡の `DESIGN-REPORT.md` §10。新しい実機測定はしていない（測定が要る点は §10.2 の
  登録前の実機項目 / NOT VERIFIED に記録）。
- 実機の事前調査（M0）: §12 と証跡 `audit-artifacts/v1.18.0-impl/plugindesign/m0/`。表の各値に
  **実測**（x86_64 の実機ゲスト、パッケージ既定の状態）/ **文書**（配布物・製品文書・コードからの知識。未測定）/
  **NOT VERIFIED** を付ける。未測定の挙動を確定事項として書かない。
- 用語: 「実効設定」= main file と、そこから include で読まれるすべてのファイルを、Squid が読む順に展開した行の列。

---

## 1. 設計条件と責務の分離（Owner §6.2）

| 条件 | この設計での扱い |
|---|---|
| P7a = 製品に依存しない Core の汎用基盤 | §3 の C-1〜C-9（R1 で各機能の範囲を拡張）。Rust のコード・型名・試験 fixture に製品名を入れない。製品非依存の試験は **構文の異なる 2 つの架空の製品**（`acmeproxy` = Squid に近い方言、`zetagate` = 注釈文字・受け口の表記・条件分岐のキーワード・値の文法が違う方言）の fixture で行う（§10.1 T-N1、T-N3。R1、M-7） |
| P7b = データのみで追加する Squid 公式プラグイン | `plugins/first-party/` のプラグイン・カタログ・プロファイル・directive schema（registry データ）、fixture、文書だけ。**P7b の commit で `git diff --stat -- src/` は空** |
| 必要な安全機能を削らない | §4〜§9 の安全要件はすべて維持し、実現に必要な汎用機能を P7a に入れる。P7a で安全に実現できない項目は **制限または延期の選択肢**（§11）として示し、条件は撤回しない |
| Squid 専用の処理を Core に隠さない | P7a の各機能はデータ（directive の分類、ACL 型の意味、述語の引数、ログの目印）で製品を選ぶ。「Squid」「http_access」等の製品の語を Core のコードの分岐に使わない。レビュー用の機械的な確認: P7a のモジュールに製品名の文字列が無いことを試験で確かめる（§10.1 T-N1） |
| `cache_dir` の初期化、`squid -z` | 初期版の対象外。schema で `cache_dir` を「管理しない・実効設定に新たに現れたら拒否」に分類（§4.3）。Ubuntu の vendor unit は start のたびに `ExecStartPre=/usr/sbin/squid --foreground -z` を実行する（実測）ので、Sinter が Ubuntu で start（`squid.install` の `service` 部品、C-8）すると `-z` が伴う。Sinter はこの `-z` を自分で呼ばないが、関係を §8.4 と OD-Q12 で Owner に示す（R1、M-6） |

既存の前例との違い: Nginx / Apache の renderer（`src/plugin/nginx.rs`、`apache.rs`）、probe の log 方言
（`probe.rs` の `ChildGeneration`）、OD-A1 の start 条件（`run.rs` の `:emerg]` の文字列）、OD-A4
（`apache_runtime.rs`）は製品名を持つ Core のコードである（実ファイル確認済み、`29a3606e`）。P7a はこの形を
取らない。ただし既存の Nginx / Apache のコードは変えない（P7a は追加だけ。既存の監査済みコードの改変は
P7a の範囲外。汎用化した部品へ既存製品を移すかは将来の判断、§13 OD-Q8）。

## 2. 初期版の範囲

| 項目 | 初期版（P7b、squid 0.1.0 案） | 対象外（将来） |
|---|---|---|
| 型 | `squid.install`（package + unit、expand）、`squid.proxy`（受け口・ACL・順序付きアクセス規則） | 認証（`auth_param`、exec-class）、SSL bump、親 proxy、ICAP/eCAP、`cache_dir` |
| 管理方式 | OD-P7 による（§5、§13）。推奨: M4（`exclusive: true` の全体管理）を既定、M1（include）は実効設定の全体評価が通る場合だけ | M3（行単位の編集） |
| OS | §12 の表。登録は実測があるもの | Debian（対象外）、測定していない組み合わせ |
| 運用 | 変更時だけ reload（`squid -k reconfigure` 相当）、正の反映確認、失敗時の復元、OD-A1 型の一度だけの start または `needs_start` | restart を伴う変更の自動化 |

## 3. P7a の汎用機能（Core、製品非依存）

Samba（P5）と共有する機能に「共有」と書く。番号は `samba-plugin.md` §3 と同じ。

| # | 機能（capability 名案） | 内容 | 製品の知識の置き場所 |
|---|---|---|---|
| C-1 | `publish.main@1`（共有） | main file 自体を候補にする公開の型（M3/M4）。staged tree の main を候補のバイトにし、管理ディレクトリの mirror を要しない形。OD-P4 の復元（`RestorePlan`）と §6.9 の検出をそのまま使う。M1 は既存の `publish@1`（管理ディレクトリ + include 1 本）を使う | プロファイルの `paths`（`main_conf`、`conf_root`） |
| C-2 | `include.directive@1` | 行型の include 方言（Family `Directive`: 1 行 1 directive、注釈文字・include 名・相対の基準・glob の可否・入れ子の上限はデータ）。include を **辿って読む**（held-descriptor reader、`conf_root` と live-read root の中だけ、深さ ≤ 4、循環は拒否）点が既存の Block/Line（辿らない）と違う。実効設定の行の列（ファイル・行番号つき）を作る。**glob の展開順（R1、M-1）**: バイト順で展開し、glob に一致する全ファイル名がデータの「照合順とバイト順が一致する」閉じた文字集合（初期案 `[a-z0-9][a-z0-9._-]*`）に収まらなければ拒否。製品の実際の展開順がバイト順と一致することは登録前に測る（NOT VERIFIED） | dialect データ（`include` の directive 名、glob、ファイル名の文字集合、相対の基準 = 実測値） |
| C-3 | `config.directive@1` | 1 行 1 directive の方言の renderer / reader。トークン化（空白区切り、二重引用の扱いはデータで「拒否」または「単一トークン」）、行継続・条件分岐・マクロは **実効設定のどこにあっても拒否**（静的に評価できない）。**拒否するキーワード（`if`/`else`/`endif`）、マクロの開始記号（`${`）、継続文字はデータ**（R1、M-7: Core は語を持たない）。M4 で「OS 既定として保つ directive」をプロファイルで宣言できる汎用欄 `m4_keep`（R1、M-3、§5）。directive schema（registry データ）で各 directive を分類: `managed`（Sinter が書く）、`evaluated`（管理外でも意味を評価する）、`opaque`（保持するだけ）、`refused`（実効設定に現れたら拒否）。schema に無い directive は `unknown` = 拒否 | directive schema（directive 名、引数の型、分類） |
| C-4 | `rules.ordered@1` | 順序付き規則の評価器。「規則 directive」（`action` + 名前つき条件の AND、`!` は否定）と「条件定義 directive」（名前・型・値。同名の定義は追記、型の不一致は拒否）を **実効設定全体で** 解決し、述語（§6）を適用する。条件の型の意味（`source_cidr`、`source_loopback`、`dest_port`、`method`、`dest_domain`、`dest_loopback`、`dest_linklocal`、`any`、`unknown`）はデータで directive の型名に割り当てる。R1 で追加: **組み込み名の再定義・追記の拒否**（H-1）、**IPv4 を埋め込む IPv6 範囲の正規化と和集合の大きさの上限**（H-2、H-3）、**宛先 loopback / link-local の述語と M4 の必須先頭規則**（H-4）、値の文法（`cidr`、`range`）はデータ（M-7）、plan / audit でも毎回評価して違反を drift として報告（M-8）。§6 | 規則・条件定義の directive 名、条件の型の割り当て、組み込み名、述語の選択と引数、値の文法、特殊範囲の一覧、上限 |
| C-5 | `listener@1` | 受け口 directive の解析（`port` / `addr:port` / `[v6]:port`、loopback 判定、選択肢は閉じた集合）、port の事前確認（使用中: `ss`、許す port の閉じた一覧: プロファイルの `allowed_ports`。Apache の OD-A3 の汎用版）。R1 で追加: **受け口の重複・重なり（同じ port の全アドレスと特定アドレス等）を静的に拒否**（L-5）、loopback 判定が曖昧な形（`[::ffff:127.0.0.1]` 等）は拒否、ready 目印用の **受け口表記のテンプレート**（`{addr}`、`{port}`、全アドレスの表記）はデータ（M-7）、受け口類の directive（`http_port`、`https_port`、`ftp_port`、`icp_port`、`htcp_port`、`snmp_port` 等）の一覧はデータで、`opaque` への分類を拒否（L-6） | 受け口 directive 名の一覧、許す選択肢、`allowed_ports`、表記のテンプレート |
| C-6 | `runtime.unit@1`（共有） | OD-A4 の汎用版: `systemctl show` の固定 argv で unit の `FragmentPath`・drop-in・`ExecStart`/`ExecReload`・`Environment`・`EnvironmentFiles`、`systemctl show-environment`、環境ファイルの静的文法（`sysconfig` 形式）を、プロファイルのデータ（期待値と「監視する変数名」の一覧）と照合。`apache_runtime.rs` の汎用部分と同じ規則を新しい製品非依存のモジュールに置く（既存の Apache のコードは変えない） | プロファイルの `service`（期待値、`watched_env` = 例 `SQUID_CONF`, `SQUID_OPTS`） |
| C-7 | `probe.log_marker@1`（共有候補） | PID が変わらない reload の正の確認。§8。R1（M-4）: 目印はログ行の接頭辞（データ: 時刻の形 + 任意の `kidN| ` 等）の直後から始まる位置でだけ一致とし、可変部（受け口の表記）の後は空白または行末を要求（正規表現なし） | プロファイルの目印（固定の文字列）、行の接頭辞の形、process 名 |
| C-8 | `restart.safe_start@1`（共有） | OD-A1 の汎用版: 条件 1〜7（`apache-p4r1.md` §4）を、「失敗の目印」をデータ（C-7 の fatal 目印）にして製品非依存にする。`run.rs` の `:emerg]` の分岐は Apache 用に残し、汎用版は新しい関数 | 目印、start 操作名（カタログ） |
| C-9 | `listener.port_policy@1`（R1 で `selinux.port_precheck@1` から改名） | C-5 の一部。プロファイルの `allowed_ports`（**Sinter 自身の port 方針**の閉じた一覧。SELinux の既定の port 型を参考にするが、その写しではない。SELinux の無い OS（Ubuntu）にも同じ一覧を適用）に無い新しい port を plan / apply で拒否。boolean・port label は変えない。R1（M-9）: 初版の「`selinux_ports`（実測値）」は誤り = SELinux の port 型の一覧は M0 で取得していない（NOT VERIFIED、§10.2 の登録前項目） | `allowed_ports` |

汎用であることの根拠: 各機能の分岐は registry データの値で決まり、Core に製品名の分岐を置かない。P-4 / P-5（`method=CONNECT`、
宛先 port）は製品名を持たないが「HTTP forward proxy の領域」の述語で、第三者の proxy 製品も同じ述語を選べる（R1、L-2）。
P7b の `src/` 差分ゼロは、R1 で P7a に入れた部品（M4 の必須先頭規則と宛先の述語 H-4、目印の位置 M-4、表記のテンプレート M-7、
`m4_keep` M-3、組み込み名の保護 H-1、範囲の正規化と上限 H-2）を前提に成立する（独立レビュー I-1）。
規則言語の構造（否定の記号 `!`、`define NAME TYPE VALUES...` の引数の位置、action の語の集合をデータの `actions` から取ること）は
Core の汎用の規則言語の前提として固定する（R2、N-L4。`zetagate` もこの構造の上で注釈・キーワード・表記・値の文法を変える。
構造自体が違う製品は P7a の対象外で、将来の別 capability）。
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
# 組み込み名（R1: 管理外の行がこの名前を acl で定義・追記したら拒否 = H-1。版ごとに測定してデータに入れる = M-2）
condition_builtin = { all = "any", localhost = "source_loopback", to_localhost = "dest_loopback",
                      to_linklocal = "dest_linklocal", manager = "unknown", CONNECT = "method:CONNECT" }
                      # R2（N-L1）: 既定ファイルは `acl CONNECT` を定義せずに使う（M0 = 実）。完全な一覧は版ごとに NV-4
# 値の文法（R1、M-7。Core は文法の名前だけを知る）
value_grammar = { src = ["cidr", "range"], port = ["port", "port_range"] }
acl_options = []                  # `-i`、`-n`、`--` 等は拒否（R1、L-4）
acl_types_refused = ["dst", "dstdom_regex", "srcdomain", "external", "proxy_auth", "ident"]  # 名前解決・外部照会（R1、L-4）
                                  # 上記と condition_types 以外の型（`time`、`arp` 等）は `unknown` 条件（P-8）
listener = { directive = "http_port", options = [], any_addr = "[::]", template = "local={addr}:{port}" }
listener_directives = ["http_port", "https_port", "ftp_port", "icp_port", "htcp_port", "snmp_port"]  # R1、L-6
reject_keywords = ["if", "else", "endif"]   # R1、M-7
macro_open = "${"
log_line_prefix = { time = "YYYY/MM/DD HH:MM:SS", worker = "kidN| " }   # R1、M-4
m4_head = ["deny !{safe_ports}", "deny CONNECT !{ssl_ports}", "deny manager", "deny to_localhost", "deny to_linklocal"]  # R1、H-4
# R2（N-L2）: `{safe_ports}`・`{ssl_ports}` は Core が `sinter_safe_ports`・`sinter_ssl_ports` の acl として、データの
# `safe_ports`・`ssl_ports`（+ 利用者の `connect_ports`）の値から描く。`m4_keep` は OS ごとに違うのでプロファイルに置く（N-L6）

[directive]
http_port = "managed"
acl = "managed"
http_access = "managed"
visible_hostname = "managed"
include = "evaluated"
follow_x_forwarded_for = "refused"
https_port = "refused"
ftp_port = "refused"
debug_options = "refused"        # §8.2 の 5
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
  `opaque` にしない（データの検証で `rules`・`listener`・`listener_directives` に名を挙げた directive が `opaque` なら拒否。
  R1、L-6）。
- schema に無い directive（綴りの誤り、未測定の版の新 directive）は `unknown` として拒否。対象の版の全 directive 名の
  一覧（`squid -v` の版ごと）を registry データに入れ、`opaque` の候補はそこから選ぶ（測定前は NOT VERIFIED）。

### 4.3 初期版で Sinter が書く directive

| directive | フィールド | 制約 |
|---|---|---|
| `http_port` | `listen`: `[{ address?, port }]`（≤ 4） | address は IPv4/IPv6 リテラルのみ（名前不可）。選択肢（`intercept`、`tproxy`、`accel`、`ssl-bump`、`name=` 等）なし |
| `acl` | `acls`: `[{ name, type, values }]`（≤ 32） | name は `[a-z][a-z0-9_]{0,30}`、Sinter が `sinter_` を前置。type ∈ {`src`（CIDR、名前不可）、`dstdomain`（DNS 名、先頭 `.` 可）、`port`（1..65535 と範囲）、`method`（`CONNECT` 等の閉じた列挙）} |
| `http_access` | `rules`: `[{ action, acls }]`（≤ 64） | action ∈ {allow, deny}、acls は Sinter の acl 名と組み込み名（`all`、`localhost`）。`!` 否定可。先頭の必須規則（`m4_head`、§6.2）と末尾の `deny all` は Core が必ず付ける |
| `visible_hostname` | `visible_hostname`（任意） | DNS 名 |

`cache_mem` 等の追加は将来（需要と測定の後）。

## 5. 管理方式と管理外 directive の保持（OD-P7 と関連）

| 方式 | 何を Sinter が持つか | 管理外の行 | 実効設定の評価 |
|---|---|---|---|
| M4（`exclusive: true`） | `squid.conf` 全体 | **残らない**。plan に全差分と消える管理外の行を **実効設定単位**（main file と include 先のファイル:行。内容は §31 の伏せ字規則で表示）で出す（R1、M-3）。apply の結果にも実際に消した行を同じ形で必ず列挙する（承認後に増えた管理外の行が表示なしで消えないように。R1、L-7）。プロファイルの `m4_keep`（OS 既定として保つ directive、例 Ubuntu の `logfile_rotate 0`）は M4 の描画に残す（R1、M-3、OD-Q13）。`exclusive: true` が無ければ拒否 | Sinter が描いたファイル（M4 の描画は include を書かない。既存の include 行は消え、その先の directive も実効設定から消える） |
| M1（include 1 本） | 管理ディレクトリの `sinter-<name>.conf` と、main file の include 1 行（既存の `file_merge` 相当、または既存の include を使う） | バイト単位で保持 | **main file を含む実効設定全体**に述語（§6）を適用。管理外の行が述語に反すれば、Sinter の変更が無くても公開を拒否 |

Ubuntu の既定 `squid.conf` には `include /etc/squid/conf.d/*.conf` がある、EL の既定には無い（**実測**: §12）。
M1 の可否は include の **位置**（Sinter の規則が既定の `deny` 群の後、最終の `deny all` の前に入ること）を
実効設定の評価で毎回確かめる（§6 P-7）。R1（M-2）: Ubuntu で M1 が成り立つことは、M0 で取得した 6 つの既定ファイルに
P-1〜P-11 を当てた期待結果の表（§10.1 T-D1）で示してから登録する。既定ファイルの `allow localhost manager`・
`allow localhost` は `source_loopback`（制限する source = loopback 集合）として P-2 / P-3 を満たし、`deny to_linklocal` は
組み込み名 `to_linklocal`（Squid 6 以降、版ごとの組み込み名の一覧は登録前に測る）で解決する。表で成り立たなければ初期版は
OD-P7 (b) M4 だけにする。

用語（R1、独立レビュー L-1）: 既存の include（Ubuntu の `conf.d/*.conf`）が読む管理ディレクトリに Sinter 所有のファイルを
置く形は `plugin-platform.md` §6.2 の **M1**（初版はこれを M2 と書いていた）。**M2** は main file に include を 1 行足す形で、
初期版では使わない。既存の `publish@1` の `managed_dir` は管理外のファイル（`debian.conf`）を mirror するので、同居する配置は
既存の仕組みで扱える（`src/plugin/publish.rs`、実ファイル確認済み）。

管理外の行の保持の規則（M1）: Sinter は main file と管理ディレクトリの管理外のファイルを書き換えない。include 行が無い
main file に include を足す（M2）場合の位置は「最初の `http_access` の直前」などの曖昧な指定をしない（位置を決められない
ため、初期版は **include が既にある配置だけ M1 を許し、M2 は使わない**。§13 OD-Q2）。

## 6. 順序付き ACL と開放 proxy の防止（必須、無効にできない）

### 6.1 実効の規則列

C-2 で実効設定の行の列を作り、C-4 で次を作る。

1. 条件定義（`acl NAME TYPE VALUES...`）: 同名の定義は出現順に値を追記、型が違えば拒否（Squid 自身も拒否する見込み、
   NOT VERIFIED）。組み込み名はデータの意味を使う。**管理外の行が組み込み名（`condition_builtin` の全キー: `all`、
   `localhost`、`to_localhost`、`to_linklocal`、`manager`、`CONNECT`。版ごとの完全な一覧は NV-4）を `acl` で定義・追記していたら拒否**（`schema_refused`。
   R1、H-1: 例 `acl localhost src 0.0.0.0/0` で既定の `allow localhost` を全開放にする迂回）。Squid が組み込み名への追記を
   実際に受け付けるかは登録前に測る（NV）が、結果に関わらず拒否（fail closed）。Sinter の acl 名（`sinter_*`）を管理外の行が
   定義・追記していたら拒否（**値の水増しによる迂回の防止**）。
2. 値の文法（R1、M-7、データ）: `src` は `cidr` と `range`（`a-b`。EL の既定 `acl localnet src 0.0.0.1-0.255.255.255` = 実測）。
   範囲は CIDR の集合に分解して判定し、分解できない形（名前、`a-b/mask` の曖昧な形）は拒否。Sinter が書く `src` は CIDR だけ。
   acl のオプション（`-i`、`-n`、`--`）は拒否。名前解決・外部照会を伴う型（`dst`、`srcdomain`、`external`、`proxy_auth` 等。
   データの `acl_types_refused`）は定義で拒否、それ以外のデータに無い型（`time`、`arp` 等）は `unknown` 条件（P-8）（R1、L-4）。
3. **IPv4 を埋め込む IPv6 範囲（R1、H-2）**: `::ffff:0:0/96`（v4-mapped）、`::/96`（v4-compatible）、`64:ff9b::/96`（NAT64）、
   `2002::/16`（6to4）ほか、データの閉じた一覧の範囲は、IPv4 に正規化して IPv4 の規則で判定する。正規化の **前に** `::1`
   （loopback）と `::`（未指定）を除き、loopback の判定と P-3 の私用一覧を優先する（R2、N-L3: `::1` は `::/96` に含まれる）。
   一覧の範囲の中で、埋め込みの境界（96 ビット等）以上の長さの prefix（例 `::ffff:10.0.0.0/104`）は正しく正規化する。
   境界より短い prefix で一覧の範囲とそろわない値・一覧の範囲をまたぐ値は拒否。Squid が v4-mapped の値で IPv4 クライアントに一致するかは
   登録前に測る（NV）が、結果に関わらずこの規則で判定する。
4. 規則（`http_access ACTION [!]NAME...`）: 出現順の列。各規則の条件を意味（`source_cidr` の集合、`source_loopback`、`any`、
   `unknown` ほか）に解決。未定義の名前は拒否。`source_loopback`（組み込み `localhost`）は **制限する source（loopback 集合
   `127.0.0.0/8`、`::1`）** として数える（R1、M-2）。
5. **source 集合の大きさの上限（R1、H-2。R2、N-M2 で全 allow に拡張）**: **実効設定のすべての `allow`** の否定でない source 条件の
   値を 1 つの和集合にし（allow ごとの上限も残す）、データの閉じた私用・特殊範囲
   （下の P-3）を除いた **公開アドレス空間の部分の大きさ** を数える。上限（初期案: IPv4 は /16 相当 = 65536 アドレス以下、IPv6 は
   /32 相当以下。データ、第三者は厳しくするだけ）を超えれば拒否。/8 を 255 個並べる、公開 /16 を多数の allow に分ける等の
   分割による迂回を防ぐ。値の個数は
   条件定義 1 つにつき ≤ 256、実効設定の全 acl 値で ≤ 4096（超えれば拒否。評価の計算量の上限を兼ねる）。

### 6.2 述語（Core の閉じた集合、データが選ぶ）

| # | 述語 | 実効の規則列に対する判定 | Squid のデータでの選択 |
|---|---|---|---|
| P-1 | `must_end_with(deny, any)` | 最後の規則が `deny all`（条件が `any` 1 つ） | 選択 |
| P-2 | `forbid_allow_any` | `allow` で、条件に制限する source（`source_cidr` または `source_loopback`）が無い（`all` だけ、否定の source だけ、条件無し） → 拒否。**管理外の行も対象** | 選択 |
| P-3 | `allow_requires(source_cidr, not_any)` | すべての `allow` に、否定でない制限する source 条件（`source_cidr`、または loopback 集合として数える `source_loopback`）があり、その集合が `0.0.0.0/0`・`::/0` を含まない。**R1（H-3、OD-Q4 (a'') 推奨）**: 私用・特殊の閉じた一覧（RFC1918、`100.64.0.0/10`、`169.254.0.0/16`、`127.0.0.0/8`、`0.0.0.0/8`（範囲形式を含む）、`fc00::/7`、`fe80::/10`、`::1`）に収まる値はその範囲の大きさまで許し、それ以外の **公開範囲は IPv4 ≥ /16、IPv6 ≥ /32** の prefix だけ許す（値はデータ）。§6.1 の 3（埋め込み範囲の正規化）と 5（和集合の上限）を先に適用 | 選択 |
| P-4 | `deny_before_first_allow(method=CONNECT, !dest_port ⊆ ssl_ports)` | 最初の `allow` より前に、`deny CONNECT !<port acl>` があり、その port acl の値がデータの `ssl_ports`（初期 443 + 利用者の `connect_ports`）の部分集合 | 選択 |
| P-5 | `deny_before_first_allow(!dest_port ⊆ safe_ports)` | 最初の `allow` より前に `deny !<port acl>`（Safe_ports）があり、値がデータの `safe_ports` の部分集合 | 選択 |
| P-6 | `listener_requires(non_loopback → P-3)` | 非 loopback の受け口が 1 つでもあれば P-3 を必須（P-3 を選ばない製品でも） | 選択 |
| P-7 | `managed_rules_reachable` | Sinter の規則より前に、条件 `any` の規則（`deny all` / `allow all`）が無い（到達できない規則の拒否） | 選択 |
| P-8 | `unknown_condition_in_allow → refuse_unless_source_restricted` | `allow` に `unknown` の条件（例: 認証、時間）があっても、P-3 の source 制限が無ければ拒否（未知の条件を制限と数えない） | 選択 |
| P-9 | `listener_extra_zero` | 受け口以外のネットワーク入口（`icp_port` 等、データで列挙）が 0 以外なら拒否 | 選択 |
| P-10（R1、H-4） | `deny_before_first_allow(dest_loopback)`、`deny_before_first_allow(dest_linklocal)` | **基準点（R2、N-M3）= source が loopback 集合に収まらない最初の `allow`**（`source_loopback` だけを source に持つ `allow localhost manager`・`allow localhost` は基準点にならない）。その基準点より前に、否定なしの `deny` で条件が宛先 loopback（組み込み `to_localhost`）だけの規則と、宛先 link-local（`to_linklocal`）だけの規則がある。loopback のクライアントは proxy を通さずに自ホストの loopback サービスへ届くので、loopback の allow を先に置いても新しい到達経路は増えない。cache manager は P-11 が loopback に限る。Ubuntu 24.04 / 26.04・EL10 の既定の順序（`allow localhost manager` → `deny manager` → `deny to_localhost` → `deny to_linklocal`、M0 = 実）はこの定義で P-10 を満たす見込みで、T-D1 の表で確かめる（R1 の「最初の allow」では既定ファイルが拒否される = 再確認の指摘どおり）。既定ファイルの `deny to_localhost`（Ubuntu・EL10 は有効、EL9 は注釈 = M0 の既定ファイルで確認、§10.1 T-D1 で表にする）を M4 / M1 で弱めない。proxy 経由で自ホストの loopback サービスや link-local のメタデータ端点に届く経路を閉じる | 選択 |
| P-11（R1、H-4） | `allow_condition_requires(manager → source_loopback)` | cache manager の組み込み名 `manager` を条件に持つ `allow` は、条件に `source_loopback` を含む場合だけ許す（既定の `allow localhost manager`）。それ以外の `allow ... manager` は拒否 | 選択 |

- 述語は **生成した規則だけでなく実効設定の全体**に適用する（finding D の指摘への対応）。管理外の行が原因の
  拒否は「管理外の行（ファイル:行）が述語 P-n に反する」と示し、行の内容は伏せる。
- M4 では Core が描画時にデータの `m4_head`（Squid: `deny !sinter_safe_ports`、`deny CONNECT !sinter_ssl_ports`、`deny manager`、
  `deny to_localhost`、`deny to_linklocal`）を先頭、`deny all` を末尾に必ず書き、P-1・P-4・P-5・P-10・P-11 を満たす。利用者の
  規則はその間に入る（R1、H-4: 初版は `deny to_localhost`・`deny manager` を落とし、既定より弱かった）。`m4_head` の各行は
  述語で検証される（データが規則を減らしても描画後の評価で拒否される）。**R2（N-M1）**: R1 の
  「`to_linklocal` が無い版は Sinter が `dst` の acl を描く」代替は廃止する（データ・述語で表現されず、型ごとの由来による
  例外は Core に製品専用の分岐を招く）。`to_linklocal` が組み込み名に無い版、または一覧が測れない版は **M4 でも登録しない**
  （NV-4、OD-Q14）。EL9（Squid 5.5）の既定ファイルは `to_linklocal` を使っていない（M0 = 実）ので、EL9 の登録は NV-4 の結果に
  依存する（OD-P10）。
- M4 の `m4_head` は `deny manager` を含み `allow localhost manager` を含まないので、M4 では loopback からの cache manager も
  拒否される（既定より厳しい。利用者の規則は `m4_head` の後なので戻せない）。plan と文書にこの機能差を表示する（R2、N-L2）。
- 第三者のデータは述語を足せるだけ（第一者の述語の削除・引数の緩和は拒否）。

### 6.3 接続元 ACL、CONNECT、非 loopback の受け口

- 接続元は CIDR のリテラルだけ（名前は DNS を引くので不可）。`localhost` は loopback の意味。
- `follow_x_forwarded_for` は schema で `refused`（ヘッダから接続元を偽装できるため。値に関係なく拒否）。
- CONNECT は `ssl_ports` へだけ（P-4）。`connect_ports` で足せる port は 1..65535 の個別値、25 などの
  データの禁止一覧は拒否（§13 OD-Q4 に含める）。
- 受け口が非 loopback（`port` だけ = 全アドレス、または loopback 以外のアドレス）のときは P-6。さらに新しい port は
  C-5/C-9 の事前確認（使用中、`allowed_ports`）。ファイアウォールは範囲外（firewalld プラグインは別）。
- R1（L-5）: 受け口の重複・重なり（同じ port の全アドレスと特定アドレス、同じ `addr:port` の 2 回）は、管理外の受け口も含めて
  C-5 で静的に拒否する（parse は rc 0 で通すが bind は必ず失敗する決定的な失敗）。ready 目印の数は **実効設定の全受け口**
  （管理外を含む）で数える。

### 6.4 plan / audit での実効評価と drift（R1、M-8）

- plan と audit は、C-2/C-4 の実効評価（読み取りだけ、held-descriptor reader）を **毎回** 行い、述語の違反を drift
  （分類 `policy`、管理外の行はファイル:行だけ、内容は伏せる）として報告する。違反がある間は compliant にしない
  （後から第三者が `conf.d/00-open.conf` に `http_access allow all` を置いて reload した場合を検出する）。
- `state: absent` の plan でも違反を表示する。absent の apply は、Sinter のファイルを消した後の実効設定にも述語を適用し、
  違反が残る（Sinter の deny が消えて開放になる）配置は拒否する（OD-Q9 の glob 0 件と同じ扱い）。
- validator・handler・probe・cache manager への接続は plan / audit で行わない（§9 のまま）。試験は §10.1 T-AU1。
- glob の展開順（§3 C-2）の規則も plan / audit に同じく適用し、規則外のファイル名が現れたら drift（`unknown`）として報告。

## 7. `squid -k parse` の検証契約と validator の副作用

- カタログ: `class = "validator"`、`program = "/usr/sbin/squid"`、`argv = ["-k", "parse", "-f", "{staged_root_conf}"]`、
  `exit = { "0" = "ok" }`、timeout 30 s。apply だけ、mutation permit の下、staged tree に対して実行（既存の validator の
  class の規則。plan / audit / MCP では実行しない）。
- staged tree: M4 は C-1（main = 候補）、M1 は既存の tree（管理ディレクトリの include を tree に書き換え）。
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

  副作用: parse の前後で `cache.log` は EL で作られず（parse 前から無い）、Ubuntu で大きさが変わらず、marker より新しい
  ファイルは staged の候補（測定用に自分で置いたもの）と Alma の `system.journal` 以外に無かった（`/var/spool/squid`、`/var/log/squid`、`/run`、`/etc/squid`、`/tmp`）。動作中の Squid に対する
  parse も同じ（PID・ログに変化なし）。相対 include の基準が cwd かどうかは、staged ディレクトリを cwd にする試行が
  権限で失敗したため NOT VERIFIED（設計は相対 include を拒否するので結論に影響しない）。
- 設計上の扱い:
  - **順序（R1、L-3）**: Sinter の静的検査（§4〜§6: トークナイザ、schema、述語）を **parse より前** に行い、拒否された入力では
    validator を走らせない。管理外の `acl x dst <名前>` 等は parse の時点で名前解決が試みられる（M0 の reconfigure の
    `aclIpParseIpData ... Name or service not known` = 実測）ので、名前解決を伴う型は静的検査で先に拒否する（§6.1 の 2）。
  - parse の非 0 = `validation_failed`、何も公開しない。parse の rc 0 は意味の検査を意味しない（実測で
    `http_access allow all` を受け付ける。静的述語が主、parse は構文だけ = 独立レビュー I-4）。
  - parse の副作用（R1、L-8）: EL では parse の時点で `cache.log` が存在せず、parse の後も **作られなかった**。Ubuntu では
    大きさが変わらなかった。marker より新しいファイルは、Alma 9 / 10 の `system.journal`（parse とは無関係と考えられる。
    NV）以外に無かった（実測）。副作用がある場合も validator は apply だけで動くので plan / audit の副作用禁止は保たれる。
    staged tree の外にファイルを作る挙動が測られたら、その場所を leftover の検査対象に加える。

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
   （停止・再起動された）。unit は `Type=notify` なので reconfigure 中に副状態 `reloading` が出うる（R1、I-2）。`reloading` は
   失敗にせず deadline まで poll を続ける（`STATUS=` の補助利用は将来の候補、未測定）。
2. ログの新しいバイト（記録した offset から末尾まで、`tail -c +<n>`、64 KiB 上限、identity の前後確認。既存の
   §6.7 規則 4 と同じ）に、プロファイルの **reload 目印**（固定の文字列。例: 実測した reconfigure の開始の行）が
   あり、その後に **ready 目印**（例: 受け口の受付再開の行）が、実効設定の受け口ごとに 1 つずつある。
   **一致の規則（R1、M-4）**: 目印は、行頭からデータの行の接頭辞（`log_line_prefix`: 時刻の形 `YYYY/MM/DD HH:MM:SS` と
   空白、任意の `kidN| `）を読み飛ばした **直後の位置から** 始まる場合だけ一致とする（行の途中に現れた目印は数えない =
   クライアント由来の文字列による偽装の防止）。受け口の表記など可変部の後は、空白または行末であることを要求する
   （`local=[::]:3128` は `local=[::]:31280` の行に一致しない）。正規表現は使わない（固定文字列の比較と位置の検査だけ）。
   成功した reconfigure でも受け口は一度閉じて開き直される（M0 の `Closing HTTP(S) port` の行 = 実測。R1、I-3）。既存の接続と
   短時間の受付停止への影響は NV（§10.2 NV-7）。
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
| ready（受け口ごと） | `Accepting HTTP Socket connections at ` と、同じ行の `local=` + 受け口の表記 | 受け口の表記はデータの `listener.template` から C-5 が作る。port だけの `http_port 3128` は `local=[::]:3128`（4 版で実測）。アドレス指定（`127.0.0.1:3128`、`[::1]:3128`）の表記は NOT VERIFIED（NV-2）= 測定まで `address` 指定を登録しない（R1）。全受け口がそろって成功。陰性: `3128` と `31280`、行途中の目印（T-P1） |
| fatal | `FATAL:`、`Terminated abnormally` | どちらかが reload 目印の後にあれば失敗 |
| 部分反映 | `commBind Cannot bind socket` | bind の失敗。Squid は停止せず残りの受け口で動き続けた（実測）→ ready の不足として `reload_not_effective` |

注: kid のログは `kid1| ` の接頭辞付き。接頭辞はデータの `log_line_prefix` で読み飛ばす（R1、M-4。初版の「部分文字列なので
接頭辞に依存しない」は撤回）。

### 8.3 published-but-not-loaded の検出（OD-C9 相当）

PID が変わらないので「master の開始時刻 vs ファイルの mtime」は使えない。初期案:
- apply の中: 上の probe で判定（`reload_not_effective` は失敗、OD-P4 の復元へ）。
- 後の plan / audit: 確実な読み取りの手段が無い（cache manager の `config` は hidden で loopback からも HTTP 404、
  `menu` と `info` は public で読めたが設定の内容も reconfigure の時刻も示さない。**実測** Ubuntu 24.04 / 26.04）。
  → **後の plan / audit での「未反映」検出は NOT VERIFIED の限界として扱い、次の選択肢を Owner 判断に出す**（§11 R-2、
  §13 OD-Q5）。推奨: (a) ログの目印による「最後の reconfigure の時刻」とファイル mtime の比較（ログ回転で不明 →
  `unknown` = 未反映扱い）。R1（OD-Q5 の評価）: `cache.log` の時刻はタイムゾーン無しの秒単位なので、対象ホストの
  タイムゾーン（`timedatectl show` の読み取り）で解釈し、目印の時刻と mtime が **同じ秒** の場合は順序を決められないので
  `unknown`（未反映扱い）。タイムゾーンが読めない・apply の間に変わった場合も `unknown`。ログ回転との関係は NV-1。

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
- R1（M-5）: M0 の bind 失敗は既存の 3128 を残して 3129 を **追加** した形だけ。唯一の受け口を移す（3128 → 使用中の port）
  場合に受け口 0 で動き続けるか停止するかは NOT VERIFIED（NV-3、WA-10 の実機必須項目）。どちらでも ready 不足 →
  `reload_not_effective`、master 消失 → `reload_failed` → C-8 で扱えるが、登録前に測る。
- **R1（M-6）Ubuntu の start と `squid -z`**: Ubuntu の vendor unit は start のたびに `ExecStartPre=/usr/sbin/squid --foreground -z`
  を実行する（実測）。Owner §6.2 は `squid -z` 等の追加操作を対象外とする。Sinter は `-z` を自分では呼ばないが、Sinter が
  start（`squid.install` の `service` 部品の start、C-8 の一度だけの start）すると vendor unit が `-z` を伴う。`cache_dir` を
  実効設定で拒否するので新しいキャッシュの初期化は起きない見込みだが、`cache_dir` 無しの `-z` の副作用（`/var/spool/squid` の
  前後差分）は測定していない（NV-6）。→ OD-Q12 で Owner に示す。推奨: 測定で無害と確認するまで Ubuntu では C-8 の自動 start を
  無効にして `needs_start` だけを返し、`squid.install` の start も行わない。
- **R2（N-M4）パッケージ導入時の `-z`**: 導入直後の Ubuntu は active・enabled（M0 = 実）で、vendor unit の start は
  `ExecStartPre ... -z` を伴うので、Sinter の `squid.install` の package 部品が導入した時点で `-z` が走っていると読める
  （M0 の導入後の状態からの推定。パッケージの postinst は読んでいない = NV-6）。上の推奨（Sinter は start しない）でも、
  導入を起点とする `-z` の経路が残る。→ OD-Q12 に (d)（Ubuntu では package 導入を対象外にし、導入済みのホストだけを扱う）と
  (e)（導入時の `-z` をパッケージ既定の挙動として受け入れる）を加えた。NV-6 に「導入の前後の `/var/spool/squid` の差分」を加える。

## 9. SELinux、AB1、副作用の禁止

- port の方針（R1、M-9）: 新しい port はプロファイルの `allowed_ports`（**Sinter 自身の port 方針**の閉じた一覧。SELinux の
  既定の port 型を参考にするが写しではない。Ubuntu にも同じ一覧を適用）に無ければ plan / apply で拒否（§13 OD-Q11）。
  SELinux の port 型の一覧・squid の domain・permissive の有無・auditd の稼働は **M0 で取得していない**（NV-5）。Rocky 9.9 で
  8019 の bind に AVC denied が 0 件だったことは、policy が許す・domain が permissive・auditd が止まっている、のどれでも
  起きうるので、SELinux を意図しない port の防御層として当てにしない。設定ファイルの
  ラベルは既存の公開後のラベル検査（§6.5）。boolean・port label・fcontext は変えない、無効化しない。AppArmor（Ubuntu）は
  実測で squid の profile は無い（§12.1）。
- AB1: `squid.proxy` は config 型の資源として `applied_digest`（評価後の `with`、型、凍結識別子、plugin origin）で
  拘束される（`src/approved_plan.rs`）。承認の形式は変えない。M1 の管理外の行・M4 の消える行は「観測状態」で、AB1 は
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
| T-N1 | P7a のモジュールに製品名（`squid` ほか）と製品の語（`http_access`、`if`、`${`、`local=` 等）が無い（ソースの文字列検査）。架空の製品 `acmeproxy` のデータで P7a の全機能が動く |
| T-N3（R1、M-7） | 構文の異なる第二の架空製品 `zetagate`（注釈文字 `;`、条件分岐のキーワード `when`/`end`、マクロ `%{`、受け口の表記 `bind {addr} port {port}`、値の文法 `cidr` だけ、ログの接頭辞の形が違う）のデータで、C-2〜C-9 の全機能（述語・目印・テンプレート・`m4_head`・`m4_keep`）が同じ Core で動く。Squid 固有の語が Core に残っていれば失敗する |
| T-N2 | P7b の commit で `src/` の差分ゼロ（commit 単位の検査を報告書に記録） |
| T-T1 | トークナイザ: 行継続・`if`・`${}`・二重引用の file・`#` を含む引数・制御文字・非 UTF-8・上限超え → 拒否。fuzz 往復（管理外のバイトの保持、M1） |
| T-I1 | include: glob、入れ子、循環、深さ超え、root の外、相対（拒否）、一致しない glob（Squid は FATAL = 実測。実効評価でも拒否し、M1 で Sinter のファイルを消すと glob が 0 件になる配置は `state: absent` の plan で拒否）。R1（M-1）: glob の展開はバイト順、許す文字集合の外のファイル名（大文字、`~`、非 ASCII 等）は拒否 |
| T-R1 | 述語 P-1〜P-11 の陽性・陰性（管理外の `allow all` が include より前・後、`deny all` の後の Sinter の規則、否定だけの allow、`0.0.0.0/0`、`::/0`、短い prefix、`sinter_*` の追記、未定義の名前、型の不一致）。R1 の陰性: 組み込み名の再定義・追記（`acl localhost src 0.0.0.0/0`、`acl to_localhost dst ...`、`acl manager ...`。H-1）、v4-mapped・v4-compatible・NAT64・6to4 の範囲（`::ffff:0:0/96` ほか）と範囲をまたぐ値（H-2）、/8 を多数並べた分割和集合・個数上限超え（H-2）、公開 IPv4 /15・IPv6 /31（H-3）、**複数の allow に分けた公開 /16 の合計が上限を超える（R2、N-M2）**、`::1`・`::` が `::/96` の正規化で IPv4 にならない・`::ffff:10.0.0.0/104` は正しく正規化（R2、N-L3）、`acl CONNECT ...` の再定義（R2、N-L1）、`deny to_localhost` の欠落・`allow` の後への移動（H-4）、`allow ... manager` で loopback 以外（H-4）、acl のオプション・拒否する型（`dst <名前>`）（L-4） |
| T-D1（R1、M-2） | M0 で取得した 6 つの既定 `squid.conf`（EL9 ×2、EL10 ×2、Ubuntu 24.04、26.04。証跡 `m0/`）に P-1〜P-11 を当てた **期待結果の表**（R2、N-M3: Ubuntu・EL10 は P-10 の新しい基準点で通る見込み、EL9 は `deny to_localhost` が注釈なので M1 では P-10 で拒否 = EL9 は M4 だけ。表で確定する）（OS × 述語 → 通る / 拒否 / 理由）を fixture にして固定。Ubuntu の M1 成立（OD-P7）と EL9 の `allow localnet` 有効の扱いをこの表で示す |
| T-AU1（R1、M-8） | audit / plan: 公開後に管理外のファイルへ `http_access allow all` を置く → drift（`policy`）で compliant にならない。`state: absent` の plan でも違反を表示。validator・handler・probe の呼び出しは 0 回 |
| T-L1 | 受け口: loopback / 全アドレス / IPv6、選択肢の拒否、port の事前確認（使用中・`allowed_ports` 外）。R1（L-5）: 管理外を含む重複・重なり（全アドレスと特定アドレスの同じ port）、曖昧な loopback 表記（`[::ffff:127.0.0.1]`）の拒否 |
| T-P1 | `log_marker`: 目印あり → 成功、目印なし → `reload_not_effective`、fatal + master 消失 → `reload_failed`、回転・切り詰め → `reload_unknown`、PID 再利用（comm 不一致）。R1（M-4）の陰性: `3128` が失敗し `31280` が成功（`local=[::]:31280` の行を 3128 と数えない）、行の途中に現れた目印、接頭辞の形が違う行。`reloading` の副状態を経た成功（I-2）。同じ秒・TZ 不明の OD-Q5 (a) → `unknown` |
| T-S1 | C-8: OD-A1 の 7 条件の各分岐（データの fatal 目印で） |
| T-B1 | 副作用: plan / audit / MCP で validator・handler・start・probe の reload が呼ばれない（呼び出し 0 回の記録） |
| T-A1 | AB1: `with` の変更で `approved_plan_mismatch`、Tunnel / MCP の拒否（既存の試験を維持） |

### 10.2 実機（登録前の測定と受入）

各 OS ラベルで: パッケージ導入、M4 の公開と effect、冪等、parse の拒否、述語の拒否（管理外の `allow all` を含む M1）、
reconfigure の正の確認、bind 失敗（使用中。`allowed_ports` の外は plan で拒否されるので実機の対象外 = R2、N-L5）→ `reload_failed` → 復元 → start 一度 / `needs_start`、
外部の停止 → `needs_start`、OD-A4 相当の拒否（drop-in、`SQUID_OPTS`）、SELinux enforcing / AppArmor を変えないこと。

**登録前の実機項目（R1。NOT VERIFIED、この改訂では測定していない。結果に関わらず設計の拒否規則は変えない）**:

| ID | 内容 | 測るまでの扱い |
|---|---|---|
| NV-1 | ログ回転（EL の logrotate の `-k rotate`、Ubuntu の `logfile_rotate 0` + logrotate）と目印・OD-Q5 (a) の成立 | 回転時は `reload_unknown`。(a) が成り立たなければ OD-Q5 (c) で登録を止める |
| NV-2 | アドレス指定の受け口（`127.0.0.1:3128`、`[::1]:3128`）の ready 表記 | 測定まで `address` 指定を登録しない（port だけ） |
| NV-3 | 受け口の移動 + 使用中（M-5） | WA-10 の実機必須に追加 |
| NV-4 | Squid が組み込み名への追記・v4-mapped の値をどう扱うか、版ごとの組み込み名の完全な一覧（`to_linklocal`・`CONNECT` の有無を含む）（H-1、H-2、M-2、R2 N-M1・N-L1） | 測定に関わらず §6.1 の拒否。組み込み名の一覧が測れない版、`to_linklocal` が無い版は登録しない（OD-Q14） |
| NV-5 | SELinux の port 型（`semanage port -l`）、squid の domain（`ps -eZ`）、`semanage permissive -l`、auditd の稼働（M-9） | `allowed_ports` は Sinter の方針として適用（OD-Q11 (a)） |
| NV-6 | Ubuntu の `ExecStartPre ... -z` の副作用（`cache_dir` 無し、`/var/spool/squid` の前後差分。**R2、N-M4: パッケージ導入の前後の差分と postinst が unit を start するかを含む**）、glob の照合順と Squid の展開順（M-1）、aarch64、RHEL 9 / 10、`ExecMainCode`（I-5） | OD-Q12 (b): Ubuntu は `needs_start` のみ。glob は文字集合の外を拒否。aarch64・RHEL は `os_unsupported` |
| NV-7 | reconfigure で受け口を開き直す間の既存接続と受付停止の時間（I-3） | 既知の制限として利用者に表示 |
| NV-8（R2、N-I2） | クライアント由来の文字列が改行を含んで `cache.log` に新しい行として出る経路の有無（行頭固定の目印の偽装） | 行の接頭辞（時刻の形）を要求するので偽装には時刻の形も要る。経路は登録前に調べる |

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
| WA-10 | bind 失敗 → C-8 / `needs_start`（受け口の移動 = NV-3 を含む。Ubuntu は OD-Q12） | **実機必須** |

WA-08 の 12 シナリオ: 1 正常（実機）/ 2 parse 失敗（FT + 実機）/ 3 reload 失敗（実機: bind 失敗）/ 4 成功を返すが未反映
（FT: 目印なし。実機での再現手段は NOT VERIFIED）/ 5 復旧成功（実機）/ 6 復旧失敗・不明（FT）/ 7 第三者の変更（FT + 実機）/
8 失敗後の再 apply（FT + 実機、§8.3 の判断による）/ 9 失敗後の audit（同）/ 10 異常終了（FT + 実機）/ 11 冪等（実機）/
12 plan・audit の副作用（FT + 実機）。

## 11. 汎用基盤で安全に実現できない項目の選択肢（条件は撤回しない）

| ID | 項目 | 選択肢 | 推奨 |
|---|---|---|---|
| R-1 | `log_marker` の目印が既定のログ量で出ない OS / 版 | (a) その OS を登録しない（`os_unsupported`）、(b) `debug_options` を Sinter が管理して最低限のログ量を保証（M4 のみ）、(c) P7b を延期 | (a)。測定で出ることを確認した OS だけ登録 |
| R-2 | 後の plan / audit での未反映の検出 | (a) ログの目印の時刻と mtime の比較（回転で `unknown` = 未反映扱い）、(b) cache manager の読み取り（loopback の HTTP、新しい probe プログラム = Owner 判断。`config` は hidden で 404 = 実測、`info` は時刻を示さない）、(c) 検出なし = 既知の制限として WA-08 #8/#9 を NOT VERIFIED のまま登録しない | (a)。(a) が測定で成り立たなければ (c) にして P7b の登録を止める |
| R-3 | include が無い main file（M2 = include 行を足す形が要る） | (a) M4 だけ、(b) include の位置を決める汎用規則（「最初の規則 directive の直前」等）を C-3 に追加 | (a)（初期版） |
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
| 既定の `deny to_localhost`・`allow localhost manager`・`deny manager` | 既定ファイルの値は §10.1 T-D1 の表で固定する（M0 の既定ファイル = 実。版ごとの組み込み名の一覧は NV-4） | 同 | 同 | 同 | NV |
| validator | `/usr/sbin/squid -k parse -f <file>`。rc は §7 の全ケースで 4 版とも同じ。未知の directive の文言は 5.5 が `unrecognized: '...'`、6.x / 7.x が `ERROR: unrecognized directive`（実） | 同（実） | 同（実） | 同（実） | NV |
| parse の副作用 | `cache.log` は作られなかった（parse 前から無い）。新しいファイルは journal 以外なし（Alma の `system.journal` が marker より新しい。parse と無関係と考えられる = NV）（実） | 同（実） | `cache.log` の大きさ不変、新しいファイルなし（実） | 同（実） | NV |
| PID ファイル | `/run/squid.pid`（unit `PIDFile`、configure `--with-pidfile`）（実） | 同（実） | 同（実） | 同（実） | 文 |
| ログ | `/var/log/squid/cache.log`、`access.log`（実） | 同（実） | 同（実） | 同（実） | 文 |
| unit | `ExecStart=/usr/sbin/squid --foreground $SQUID_OPTS -f ${SQUID_CONF}`、`EnvironmentFile=/etc/sysconfig/squid`（必須、`SQUID_OPTS=""`、`SQUID_CONF="/etc/squid/squid.conf"`）、`ExecStartPre=/usr/libexec/squid/cache_swap.sh`（`cache_dir` があれば `squid -z`）、`ExecReload=/usr/bin/kill -HUP $MAINPID`（実） | 同（実） | `ExecStartPre=/usr/sbin/squid --foreground -z`、`ExecStart=/usr/sbin/squid --foreground -sYC`、`Group=proxy`、環境ファイルなし、`ExecReload=/bin/kill -HUP $MAINPID`（実） | 同（実） | 文 |
| SELinux / AppArmor | enforcing、`/etc/squid` = `squid_conf_t`、`/var/log/squid` = `squid_log_t`、`/var/spool/squid` = `squid_cache_t`。`squid_connect_any` on。**8019 の http_port が bind でき AVC denied 0 件**（実）。port 型の一覧・squid の domain・permissive・auditd の稼働は取得していない（NV-5。R1、M-9） | 同（実） | AppArmor に squid の profile なし（実） | 同（実） | NV |
| 導入直後の状態 | inactive・disabled（実） | 同（実） | active・enabled、`*:3128`（実） | 同（実） | 文 |
| reconfigure（`systemctl reload`） | master・kid の PID、`InvocationID` 不変。`Processing Configuration File: /etc/squid/squid.conf (depth 0)` と `Accepting HTTP Socket connections at ... local=[::]:3128` が出る（実） | 同。加えて `Reconfiguring Squid Cache (version 6.10)...`（実） | 同。正常時の新しいバイトに `Reconfiguring` の行は無かった（実） | 同（実） | NV |
| bind 失敗の reconfigure | 動作を続け、`commBind Cannot bind socket`（`ERROR:` の接頭辞なし）、元の受け口だけ（実） | 同（`ERROR:` あり）（実） | 同（`ERROR:` あり）（実） | 同（実） | NV |
| parse を通らない設定の reconfigure | 停止（`FATAL: Bungled ...`、`Terminated abnormally`、PID ファイル削除、unit `failed`、`Result=exit-code`）（実） | 同（実） | 同（実） | 同（`FATAL: reconfiguration failure`）（実） | NV |
| cache manager（loopback） | `menu`・`info` は HTTP 200、`config` は 404（hidden）（実） | 同（実） | 同（実） | 同（実） | NV |
| aarch64 | NV（パッケージはある見込み = 文） | NV | NV | NV | NV |

### 12.2 設計への反映

- C-6（runtime unit）: EL は `SQUID_CONF` が `/etc/squid/squid.conf` で `SQUID_OPTS` が空であることを要求（環境ファイルは必須 =
  欠けると起動しない）。Ubuntu は `ExecStart` の argv の完全一致（`-sYC`、`-f` なし = 既定の場所）。
- `cache_dir` を実効設定で拒否することで、EL の `cache_swap.sh`（`cache_dir` があるときだけ `-z`）が新しいキャッシュを
  初期化する経路を通らない。Ubuntu の `ExecStartPre ... -z` は `cache_dir` に関係なく start のたびに走るので、Owner §6.2 の
  対象外の条件との関係は §8.4 と OD-Q12 で扱う（R1、M-6。初版の「一致」は不正確だった）。
- EL は include が無いので M4 だけ（OD-P7 (a)）。EL9 の既定は `allow localnet` が有効で、M4 は既定の行を残さない（plan に
  消える行として表示）。
- 目印（§8.2）は 4 版で共通の文字列だけを使う（`Reconfiguring` の行は版で違うので使わない）。
- 登録の案（OD-P10）: 実測した 6 つの x86_64 だけ。aarch64・RHEL は測定まで `os_unsupported`（証跡 `m0/run1-first-attempt/`、
  `m0/run2-el/`）。

## 13. 未決定事項（Owner 判断）

設計者は条件を撤回しない。各項目に選択肢と推奨を示す。

| ID | 論点 | 選択肢 | 推奨 |
|---|---|---|---|
| **OD-P7** | 管理方式 | (a) M4（`exclusive: true`）を既定、M1 は include が既にあり実効設定の評価が毎回通る場合だけ、(b) M4 だけ、(c) M1 だけ | **(a)**。EL の既定に include が無い（§12）ため EL は実質 M4。Ubuntu は conf.d の include が既定の `deny` 群の後・`deny all` の前にある（実測）。R1（M-2）: Ubuntu の M1 は、6 つの既定ファイルに P-1〜P-11 を当てた期待結果の表（§10.1 T-D1）と glob 順の規則（M-1）で成立を示してから登録する。示せなければ初期版は **(b) M4 だけ** |
| **OD-P10** | 登録する OS / arch | (a) 実測した OS × x86_64 だけ、(b) 文書の情報で aarch64・RHEL も登録 | **(a)**。aarch64・RHEL 9/10 は測定まで登録しない（`os_unsupported`）。測定は別の Owner 承認（ローカル aarch64 VM か購読）。R2（N-M1）: EL9（Squid 5.5）は `to_linklocal` が組み込みにあることを NV-4 で確かめるまで登録しない（OD-Q14） |
| OD-Q1 | P7a の Core 拡張 C-1〜C-9 を新しい capability として承認するか | (a) 全部、(b) C-7（log_marker）と C-9 を外して P7b を延期、(c) P7a を C-1〜C-6 に絞り、P7b を probe なし（`reload_unknown` 固定）で出す | **(a)**。(c) は正の反映確認（OD-P5）を満たさないので不可。中立性の試験 T-N1 を必須 |
| OD-Q2 | include が無い main file（M2 = include 行を足す形が要る） | (a) M4 だけ（初期版）、(b) include の挿入位置の汎用規則を C-3 に追加 | **(a)**（§11 R-3） |
| OD-Q3 | 正の反映確認の方式 | (a) `probe.log_marker@1`（ログの目印、§8.2）、(b) cache manager の HTTP 照会（新しい probe プログラム、loopback の接続 = 副作用の評価が必要）、(c) 受け口の再 bind の観測（`ss`、新しい受け口だけ確認可能） | **(a)**。目印は 4 版で実測。一致の位置と境界の規則（§8.2、M-4）を条件にする。(c) を (a) の補助に加える（新しい受け口の追加時） |
| **OD-Q4**（R1 で推奨を変更） | 接続元の範囲の下限・CONNECT の追加 port の禁止一覧（禁止一覧 25・465・587・22・23 ほかは全案共通） | (a) IPv4 /8・IPv6 /16、(a') (a) + 私用範囲（`fc00::/7`、`fe80::/10`）を下限の例外、**(a'')** 私用・特殊の閉じた一覧（RFC1918、`100.64.0.0/10`、`169.254.0.0/16`、loopback、`0.0.0.0/8`、`fc00::/7`、`fe80::/10`）はその範囲の大きさまで許し、**公開範囲は IPv4 ≥ /16、IPv6 ≥ /32**。IPv4 埋め込み範囲は正規化し、allow ごとの和集合の公開部分にも同じ大きさの上限（§6.1 の 3・5）、(b) 一律 /16・/32（私用範囲の例外なし = 既定の `localnet` を拒否）、(c) 下限なし | **(a'')**（R1、H-2・H-3）。(a') との差: (a') は公開 IPv4 /8（約 1600 万アドレス）と IPv6 /16（RIR の割当て単位をまたぐ）を許し、/8 を並べた和集合や v4-mapped で実質全開放にできた。(a'') は既定の `localnet` を通しつつ、公開範囲を組織の割当て規模に限る。より広い公開範囲の明示 opt-in は将来の別判断 |
| OD-Q5 | 後の plan / audit での「公開したが読み込まれていない」の検出（§8.3、R-2） | (a) ログの目印の時刻とファイル mtime の比較、(b) cache manager、(c) 検出なし = 既知の制限として登録を止める | **(a)**。ログ回転・切り詰め、同じ秒、タイムゾーン不明・変更では `unknown` = 未反映として扱う（R1）。(a) の成立は登録前の実機試験で確認（NV-1） |
| OD-Q6 | `access_log` の扱い | (a) 実効設定に現れたら拒否（既定の場所だけ）、(b) `opaque` で保持、(c) `managed`（場所を Sinter が書く） | **(a)**（ログの場所は監査の前提。既定ファイルの `access_log` は注釈のみ = 実測、Ubuntu） |
| OD-Q7 | AB1 で観測状態（M1 の管理外の行、M4 の消える行）を拘束するか | (a) 拘束しない（承認形式は変えない、apply で再評価・再確認。apply の結果に実際に消した行を列挙 = R1、L-7）、(b) 編集元の SHA-256 を applied body に入れる（**承認形式の変更 = Owner 決定事項**） | **(a)**。(b) を選ぶ場合は AB1 の設計変更として別工程（`samba-plugin.md` OD-S6 と同じ判断） |
| OD-Q8 | 既存の Nginx / Apache の製品名つき Core コードを汎用部品へ移すか | (a) 移さない（P7a は追加だけ）、(b) v1.19.0 以降に移行計画 | **(a)**。移行は別の設計・監査 |
| OD-Q9（新） | M1 で conf.d の glob が 0 件になる場合（Squid は一致しない glob を FATAL にする = 実測） | (a) `state: absent` で Sinter のファイルを消した結果 glob が 0 件になる配置は plan で拒否、(b) 空の Sinter 所有ファイルを残す | **(a)**（Ubuntu の既定は `debian.conf` があり通常は起きない） |
| OD-Q10（新） | reconfigure が部分反映（bind 失敗）になった場合 | (a) `reload_not_effective` → OD-P4 の復元 + reload、(b) restart で再試行 | **(a)**。restart の自動化は初期版の範囲外。復元後の reload も同じ probe で確認する（既存 §6.9） |
| OD-Q11（新） | 新しい port の事前確認（C-9 `listener.port_policy@1`）の基準 | (a) プロファイルの `allowed_ports`（Sinter 自身の port 方針の閉じた一覧。SELinux の既定の port 型を参考にする）に無い port を拒否し、Ubuntu にも同じ一覧を適用、(b) OS ごとに policy が bind を許す範囲（非予約 port）を許す、(c) 事前確認なし | **(a)**（初期版）。R1（M-9）: SELinux の port 型の一覧は M0 で取得していない（NV-5）。Rocky 9.9 で 8019 の bind に AVC denied 0 件だった理由（policy の許可・permissive・auditd 停止）は未確認なので、SELinux を防御層として当てにせず、Sinter の方針として (a) を置く |
| **OD-Q12**（R1、M-6） | Ubuntu の start（`squid.install` の start、C-8 の一度だけの start）が vendor unit の `ExecStartPre=squid --foreground -z` を伴うこと（Owner §6.2 は `squid -z` を対象外とする） | (a) `cache_dir` 無しの `-z` の副作用を測って無害と確認した後に start を許し、利用者に `-z` が伴うことを表示、(b) 測定まで Ubuntu では Sinter は start しない（C-8 は `needs_start` だけ、`squid.install` の start も行わない）、(c) Ubuntu を登録しない、**(d)（R2、N-M4）** (b) に加え、Ubuntu では `squid.install` の package 導入も対象外（導入済みのホストだけを扱い、未導入なら拒否 + 案内。導入は postinst の起動で vendor unit の `-z` を伴うと推定 = NV-6）、**(e)（R2）** 導入時の `-z` だけはパッケージ既定の挙動として Owner が受け入れ、Sinter 自身の start は (b) | **(d)**（測定まで。R2 で (b) から変更: (b) だけでは導入を起点とする `-z` が残る）。測定（NV-6: 導入・start の前後差分、postinst）で無害と確認できたら (a) または (e) へ移す判断を Owner に求める。条件（`-z` は対象外）は撤回しない |
| **OD-Q13**（R1、M-3） | M4 で消える OS 既定の directive（Ubuntu `conf.d/debian.conf` の `logfile_rotate 0` = logrotate との分担） | (a) プロファイルの `m4_keep` で M4 の描画に残す（汎用欄、§5）、(b) Ubuntu の M4 を登録しない（Ubuntu は M1 だけ）、(c) 消える行として表示するだけ（ログ回転が二重になりうる） | **(a)**。`m4_keep` の値は測定済みの既定ファイルから取り、述語の対象外の directive（`opaque`）に限る |
| **OD-Q14**（R2、N-M1） | `to_linklocal` が組み込み名に無い版 | (a) その版は M4 でも登録しない、(b) 汎用のデータ欄（例 `condition_types_managed_only = { dst = "dest_cidr" }`）と、宛先 CIDR 集合がデータの link-local 集合と一致する deny を `dest_linklocal` と同等に数える P-10 の規則を P7a に足す（Sinter が IP リテラルだけで描く。名前解決が起きないことは NV） | **(a)**（安全側、Core の分岐を増やさない）。EL9 が該当すれば EL9 は登録しない（OD-P10） |

## 14. 工数と依存

| 項目 | 内容 | 工数の目安（人日） |
|---|---|---|
| P7a C-1 `publish.main@1` | Samba と共有。先に P5 か P7a のどちらかで実装 | 1.5〜2（共有分） |
| P7a C-2/C-3 | include を辿る reader（glob 順の規則）、トークナイザ（拒否キーワードのデータ化）、directive schema の検証、`m4_keep` | 3.5〜4.5 |
| P7a C-4 | 規則の評価器と述語 P-1〜P-11、組み込み名の保護、埋め込み範囲の正規化、和集合の上限、`m4_head`（陽性・陰性の試験が多い） | 4.5〜6 |
| P7a §6.4 | plan / audit の実効評価と drift | 0.5〜1 |
| P7a C-5/C-9 | 受け口・重なりの拒否・表記テンプレート・`allowed_ports` の事前確認 | 1.5〜2 |
| P7a C-6/C-8 | runtime unit・safe start の汎用版（Samba と共有） | 1.5〜2（共有分） |
| P7a C-7 | log_marker probe（行の接頭辞と境界の規則、`reloading`、OD-Q5 の TZ / 同じ秒） | 2〜2.5 |
| P7a 中立性の試験（`acmeproxy`、`zetagate`）、FakeTarget、T-D1 の既定ファイル表 | — | 2.5〜3 |
| P7b データ（プラグイン、カタログ、プロファイル、schema、fixture、文書） | `src/` 差分ゼロ | 2〜3 |
| 実機（登録前の測定 NV-1〜NV-7、WA-01〜10、WA-08 の 12 シナリオ、OS ごと） | 共有 Windows ホストの使い捨てゲスト（x86_64）。Apache P4/P4-R1 の実績から | 3〜5 |
| 独立監査と修正 | — | 2〜3 |
| **合計** | 既存計画（P7a 2〜3 人日 + P7b 1〜2 人日）より大きい。R1 で独立レビューの提案どおり **24〜34 人日**（C-1・C-6・C-8 の共有分を含む。共有分を Samba 側で数えればおよそ 21〜30 人日） | — |

依存:
- 順序: OD-P7・OD-P10・OD-Q1 の決定 → P7a（C-1・C-6・C-8 は P5 と共有なので、先に着手する側で実装）→ P7b。
- P7a は AB1（`approved_plan.rs`）・OD-P4 共通復旧・§6.9 の検出（既存、変更なし）に依存。承認形式は変えない（OD-Q7）。
- P7b の受入は実機（x86_64）の測定が前提。aarch64 と RHEL は別の Owner 承認まで NOT VERIFIED。
- firewalld との連携（受け口の port を開ける）は範囲外（利用者が firewalld プラグインを別に書く）。
