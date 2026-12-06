# v1.18.0 詳細設計: Samba 公式プラグイン（P5）

**v1.18.0 には含まれない（Owner 指示 2026-12-06 #4 §2）:** この設計は実装されておらず、v1.18.0 のリリースに含まれない。設計は後の minor リリースのために保存する。

- 状態: **設計のみ（系列 D、2026-12-06）。実装は未承認**（Owner 指示 2026-12-06 #2 §2 OD-5、§6.1）。独立設計
  レビューが GO でも、プラグイン本体・Core の拡張・registry の実装は別の Owner 承認まで始めない。
- 基準: `work/v1.18.0` `29a3606e`。上位の設計: ADR 0008、`plugin-platform.md` §6（公開 pipeline、§6.3 手順 11 /
  §6.9 の OD-P4 共通復旧と検出）、§7.4（Samba の素案）、`apache-p4r1.md`（OD-A1、OD-A4）、`plugin-threat-model.md`、
  `low3-approval-binding.md` と `src/approved_plan.rs`（AB1）。共通の Core 拡張は `squid-config-directive.md` §3 と
  番号を共有する（C-1、C-6、C-7、C-8）。
- 改訂: **R2（2026-12-06）** 対象を絞った再確認 `RECHECK-SAMBA-P5.md`（CONDITIONAL GO、新規 MEDIUM 2 / LOW 4 / INFO 2）を反映:
  逐次公開の合流に連鎖の連続性（N-1）、キーの 3 分類と `write list` の常時明示（N-2）ほか。対応表は `DESIGN-REPORT.md` §11。
- 改訂: **R1（2026-12-06）** 独立設計レビュー `REVIEW-SAMBA-P5.md`（CONDITIONAL GO、HIGH 3 / MEDIUM 7 / LOW 11 / INFO 4）を
  反映。指摘と変更箇所の対応は証跡の `DESIGN-REPORT.md` §10。新しい実機測定はしていない（測定が要る点は §21.2 の
  登録前の実機項目 / NOT VERIFIED に記録）。
- 実機の事前調査（M0）: §20 と証跡 `audit-artifacts/v1.18.0-impl/plugindesign/m0/`。各事実に **実測**（x86_64 の実機
  ゲスト、パッケージ既定）/ **文書**（未測定の知識）/ **NOT VERIFIED** を付ける。

---

## 1. 初期版の方針と範囲（Owner §6.1）

| 項目 | 初期版 | 初期版に含めない |
|---|---|---|
| パッケージ導入 | `samba.install`（package + unit の expand。既存の `expand@2`） | AD DC（`samba-ad-dc`）、winbind、ドメイン参加 |
| サービス管理 | smbd の unit（EL `smb`、Ubuntu `smbd`）の running / enabled。nmbd は既定のまま（管理しない。§13） | nmbd・winbind の管理 |
| 共有設定 | `samba.share`: `smb.conf` の 1 つの `[name]` section（M3、Sinter 所有の印つき） | include ファイルごとの共有（M1+M2）、`[homes]`、`[printers]`、`[print$]` |
| アクセス制御 | `read_only`、`valid_users`、`write_list`、`guest_ok`、`hosts_allow`、`create_mask`、`directory_mask` の閉じた型 | `force user`/`force group`、`admin users`、ACL・VFS（`vfs objects`）、`inherit *` |
| 全体設定 | `samba.global`: `[global]` の閉じたキー集合（§7.3） | 自由なキー |
| 管理外設定の保護 | 印の無い section・キーは変更しない。実効設定の評価で迂回を拒否（§8〜§10） | — |
| 設定検証 | `testparm -s` を staged の候補に対して apply で（§11）、加えて `testparm -s -v` 1 回の全パラメータの実効値を許可リストで判定（§9.2、§11.3、OD-S12） | — |
| 反映確認 | §14 | — |
| 冪等性 | 候補のバイトが同じなら何もしない（既存 §6.3 手順 2） | — |
| 安全な復旧 | OD-P4 の共通復旧（`smb.conf` 全体の pre-image、§17） | DB 状態（passdb、registry）の復旧 |
| **ユーザー・パスワード・passdb** | **含めない**（`smbpasswd`、`pdbedit`、`net` を使わない。秘密の経路も使わない） | `samba.user`（将来、V3 の秘密の経路と同時に設計） |

基本の約束（Owner §6.1）:

1. **共有設定の削除 ≠ データの削除。** `samba.share` の `state: absent` は Sinter 所有の section だけを `smb.conf` から
   消す。共有ディレクトリとその中のデータには一切触れない（削除・移動・権限変更をしない）。plan と結果の文に
   「共有ディレクトリ `<path>` は削除しない」と明記する。
2. **再帰的な chmod / chown を自動実行しない。** プラグインは共有ディレクトリのメタデータを変えない。ディレクトリを
   作る場合は利用者が built-in の `directory` 資源（非再帰、そのディレクトリ自身だけ）を別に書く（§15、OD-S2）。
3. **SELinux を無効にしない、boolean を変えない、既存ディレクトリのラベルを一括で変えない。** 前提が欠ければ
   読み取りだけで確認して拒否し、運用者が実行すべきコマンドを案内する（§16）。

## 2. 現状の基盤と不足（実ファイル確認済み、`29a3606e`）

| 必要なもの | 既存 | 不足 → この設計での手当て |
|---|---|---|
| 公開 pipeline（stage → validator → 再確認 → 公開 → ラベル検査 → handler → probe → OD-P4 復旧） | `src/plugin/publish.rs`、`config_run.rs`、`run.rs` | M1（管理ディレクトリの Sinter 所有ファイル）前提。main file 自体の編集（M3）が無い → **C-1 `publish.main@1`**（Squid の M4 と共有） |
| INI の編集 | `src/inifile.rs`（`dnf_repository` 専用、1 section、閉じた規則） | Samba 方言（大文字小文字、同義語、`;`、継続行、include）と複数 section の所有 → **C-10 `config.ini@1`**（§6） |
| include の走査 | `src/plugin/include.rs`（Block / Line の 2 方言、辿らない） | INI の `include =`（section の中でも有効、glob なし）→ **C-11 `include.ini@1`**（辿って読む。§8） |
| validator | class `validator`、`{staged_root_conf}` 1 つ、slot なし | 実効値の判定（`testparm -s -v {staged_root_conf}` 1 回の出力を Core が許可リストで判定。validator の契約は変えない）→ **C-12 `validator.effective_dump@1`**（§11.3、R1 で照会型から変更） |
| 同じ main file を管理する複数資源 | `publish_order` は 1 資源の中の同じパスを拒否、`RestorePlan::merge` は同じパスを 2 資源が公開すると `restore_impossible`（`src/plugin/publish.rs`） | **C-15 `publish.shared_main@1`**（§6.3）: 資源ごとの逐次公開と、同じパスの復元計画の合流 |
| plan の時点で無いもの（同じ run で作る共有ディレクトリ、導入前の `smb.conf`） | plan で拒否するしかない | **C-16 `precheck.deferred@1`**（§15）: `depends_on` の資源が作るものは plan で「apply で確認」と表示し、dispatch で同じ規則で確認 |
| 実行時の検査（OD-A4） | `src/plugin/apache_runtime.rs`（Apache 名だが規則は汎用） | `$SMBDOPTIONS` と環境ファイル → **C-6 `runtime.unit@1`**（共有） |
| probe | `worker_generation`、`child_generation`（子の世代で判定） | smbd の reload は PID も子も変えない（実測）→ §14 **C-13 `probe.smb_share_list@1`** + 状態の確認 |
| 一度だけの start（OD-A1） | `run.rs` `safe_start`（Apache のログ書式 `:emerg]` を含む） | → **C-8 `restart.safe_start@1`**（共有、失敗の目印をデータ化） |
| ラベルの事前確認 | 公開後のラベル検査（§6.5）、`matchpathcon` | 共有ディレクトリの型の事前確認 → **C-14 `selinux.path_precheck@1`**（§16） |

Samba は Squid と違い「`src/` 差分ゼロ」の条件は無いが、ADR 0008 Decision 2（Core は方言ファミリーと汎用機能で増え、
製品の知識は registry データ）に合わせ、Samba 固有の値（キー名、同義語、方言、パス、unit）はデータに置く。
renderer の実装方式は OD-S1（§22）。

## 3. Core 拡張の一覧（P5）

| # | capability | 内容 | 共有 |
|---|---|---|---|
| C-1 | `publish.main@1` | main file を候補にする公開（M3/M4）。staged tree の main = 候補、include は live の場所で読む（mirror なし）。既存の再確認・pre-image・順序・ラベル検査・`RestorePlan` をそのまま使う | Squid M4 |
| C-6 | `runtime.unit@1` | unit の静的検査（fragment、drop-in 無し、`ExecStart`/`ExecReload` の argv、`Environment`、`EnvironmentFiles`、manager environment、環境ファイルの静的文法、監視する変数の値が空か許可一覧） | Squid |
| C-8 | `restart.safe_start@1` | OD-A1 の 7 条件の汎用版 | Squid |
| C-10 | `config.ini@1` | INI 方言の reader / 編集器（§6）。方言データ（注釈文字、大文字小文字、同義語表、継続行の可否、include の名前） | MariaDB（将来、M1） |
| C-11 | `include.ini@1` | INI の include の解決（辿る、root の中、深さ ≤ 4、循環拒否、マクロ・相対・glob の拒否） | — |
| C-12 | `validator.effective_dump@1` | validator の出力の解析型: 既存の validator の契約（slot なし、`{staged_root_conf}` 1 つ）のまま `testparm -s -v` を **1 回**実行し、stdout（上限 4 MiB）の `[section]` と `key = value` を Core が解析して、データの許可リスト（§9.2）で判定する。apply だけ、mutation permit の下、staged の候補に対して。出力の形は登録前に測る（NOT VERIFIED） | — |
| C-15 | `publish.shared_main@1` | 同じ型ファミリーの M3 資源が 1 つの main file を共有する公開（§6.3）。所有の主張は既存の `dnf_repository` の `Owners`（1 ファイルに複数の資源、他の種類の path 所有者とは衝突）と同じ形。各資源が自分の dispatch で live を再観測し、自分の塊だけを変えた候補を公開。`RestorePlan::merge` に「同じ shared-main ファミリーの同じパスは、run の最初の pre-image を復元先、最後の公開後の状態を再確認の基準にする」規則を追加。合流の条件として各公開の pre-image が直前の公開の post-image と一致すること（連鎖の連続性）を要求し、切れていれば `restore_impossible`（R2、N-1） | — |
| C-16 | `precheck.deferred@1` | 同じ run の `depends_on` の資源が作る / 導入するもの（共有ディレクトリ、`smb.conf`、`smbclient`）は plan で「apply で確認」と表示し、dispatch の直前に plan と同じ規則（存在、symlink、mode、ラベル、probe の前提）で確認、満たさなければその資源を拒否 | Squid（任意） |
| C-13 | `probe.smb_share_list@1` | §14。新しい接続で読まれることの確認（既存の接続は対象外） | — |
| C-14 | `selinux.path_precheck@1` | 指定したパスの実ラベルの型が許可集合に入るか（`getfattr` / 既存の xattr の読み取り）、ポリシーの既定（`matchpathcon`）も記録、boolean は `getsebool` の固定 argv で読むだけ | — |

## 4. `smb.conf` の構造（文書 + 実測）

表の「実測」は M0 の 6 OS（samba 4.19.5 / 4.23.6 / 4.24.5）で同じ結果だったもの（§20.1）。

| 性質 | 内容 | 根拠 |
|---|---|---|
| section | `[name]`。`[global]` は全体、他は共有。`[homes]`、`[printers]` は特殊 | 文書 |
| 共有名 | 大文字小文字を区別しない | 文書（NOT VERIFIED） |
| 同名の section | **後の section が前の section に合流**し、同じキーは後の値が勝つ（`[dup]` 2 回 → comment = second、path = /tmp） | **実測**（samba 4.19.5 / 4.23.6 / 4.24.5 の 6 OS で同じ） |
| 同じ section の同じキー | 後の値が勝つ（`path` 2 回 → 後者） | **実測** |
| 同義語・反対の同義語 | `writable = no` が前の `Read Only = no` を打ち消した（testparm の出力で read only の既定値に戻った） | **実測**（反対の同義語。表はデータ: `read only` ↔ `writable`/`writeable`/`write ok`（反転）、`guest ok` ↔ `public`、`browseable` ↔ `browsable`、`create mask` ↔ `create mode`、`directory mask` ↔ `directory mode`、`hosts allow` ↔ `allow hosts` ほか。残りは文書、登録前に testparm で照合） |
| キーの大文字小文字・空白 | `Read Only` を `read only` として扱った | **実測** |
| 継続行 | 行末 `\` で次の行と連結（`comment = a \` + 次行 → `a b`） | **実測** |
| 注釈 | `#`、`;` で始まる行 | 文書 + 既定ファイル（実測） |
| `[global]` の共有用キー | `[global]` に書いた共有のパラメータは全共有の既定値になる | 文書（NOT VERIFIED。§9 の対策は実効値の判定 C-12 で測らずに済む形にする） |
| `include =` | その位置にファイルを差し込む（section の中でも）。相対パスは設定ファイルの場所では解決されない（cwd `/` で 0 件）。存在しない include、`%m` マクロの include は testparm で **rc 0**（無視） | **実測**（相対の基準が cwd かどうかは、cwd を staged ディレクトリにした試行が権限で失敗し未確定 = NOT VERIFIED） |
| `config backend = registry` | testparm は「changing to config backend registry」と出し **rc 0** | **実測** |
| `root preexec`、`guest ok = yes` | testparm は受け付ける（rc 0） | **実測**（安全の判断は Sinter の役目） |
| 未知のキー | 「Unknown parameter encountered … Ignoring」で **rc 0** | **実測** |
| `[broken`（閉じない見出し） | **rc 1**（Error loading services） | **実測** |
| 真偽値の誤り（`read only = maybe`） | **rc 1** | **実測** |
| 存在しない共有パス | rc 0（testparm はパスを確かめない） | **実測** |
| `server min protocol = NT1` | rc 0 | **実測** |

## 5. 既存設定の保持

- `smb.conf` の Sinter 所有でない行は **バイト単位で保持**する（注釈・空行・順序・行末・大文字小文字を含む）。
- Sinter が書くのは (a) 印つきの共有 section の塊（§6.2）、(b) `[global]` の印つきキーの塊（§7.3）だけ。
- ファイルの規則: UTF-8、LF、NUL・CR・他の制御文字（TAB 以外）なし、上限 256 KiB（include 先も各 256 KiB、合計 1 MiB）。
  違反は拒否（`observe_failed`）。拒否の文は行番号だけを示し、内容を引用しない（`passwd chat` などがあるため）。

## 6. M3 `config.ini@1` の責務

### 6.1 読み取り（plan / apply / audit）

1. main file と include 先を C-11 で読み、行を分類: 空行、注釈、section 見出し、`key = value`、継続行。
2. 方言データで正規化した「キー名（小文字・空白 1 つ・同義語を代表名に。反対の同義語は値を反転）」を作る（比較専用。
   書き戻しには元のバイトを使う）。
3. Sinter 所有の塊（§6.2）を探す。塊の外の行は管理外として扱い、変更しない。
4. 分類できない行が Sinter 所有の塊の中にあれば拒否。塊の外の行は Samba の文法に照らして読むが、分類できない行が
   安全の評価（§9）に必要な情報を隠しうる場合（継続行で始まる見出しの曖昧さ等）は拒否。

### 6.2 共有 section の所有の印

```text
# BEGIN SINTER MANAGED SECTION samba.share docs (do not edit; managed by Sinter)
[docs]
   path = /srv/samba/docs
   comment = Documents
   read only = yes
   guest ok = no
   guest only = no
   browseable = yes
   wide links = no
   ...（§9.2 の固定キー）
# END SINTER MANAGED SECTION samba.share docs
```

- 塊 = BEGIN 行から END 行まで。中身は renderer の出力だけ（利用者が中に書いた行は次の apply で上書き。plan で差分に出る。
  M1 の Sinter 所有ファイルと同じ扱い）。
- **END の後、次の section 見出しまでに key 行があれば拒否**（その行は Sinter の共有に属し、制約を迂回できる。§10）。
  注釈・空行は許す。
- 同じ共有名（大文字小文字を区別しない）の section が塊の外にもあれば拒否（合流して値が変わる。実測 §4）。include 先も含む。
- 印の無い同名の section しか無い場合（既存の手書きの共有）は **拒否**（管理外共有の保護）。取り込み（adopt）は初期版に無い
  （OD-S3）。
- 予約名（`global`、`homes`、`printers`、`print$`、`ipc$`）は `samba.share` の名前に使えない。
- 新しい塊の位置: ファイル末尾（最後の section の後）。既存の塊は位置を保ったまま中身を置き換える。
- `state: absent`: 塊（BEGIN〜END）だけを消す。前後の空行は 1 つまで一緒に消す（決定的な規則、試験で固定）。

### 6.3 section 単位の安全な変更

R1 で方式を決めた（独立レビュー H-3。OD-S16 で Owner に確認、推奨は (a)）。

**(a) 資源ごとの逐次公開（推奨、C-15）**

1. 所有の主張（plan / apply）: `samba.share` と `samba.global` は 1 つの `smb.conf` を共有してよい（同じ shared-main
   ファミリー）。`file`・`template`・`link`・`directory` など他の種類の path 所有者と同じパスは衝突（既存の
   `dnf_repository` の `Owners` と同じ規則。1 ファイルに複数の repository を許し、他の所有者とは衝突）。共有名の重複は
   資源の間でも拒否。
2. 各資源は **自分の dispatch の中で**（AB1 の `check_dispatch` の後、Gate の permit の下で）live の `smb.conf` を
   再観測し、**自分の塊だけ**を変えた候補を作る。前の資源がこの run で公開した塊は、その時点の live の一部として
   保持される。静的評価（§6〜§10）は候補の実効設定全体に対して毎回行う。
3. 公開は C-1 の pipeline（同じディレクトリで stage → staged の候補を validator と実効値の判定（§9.2） → 公開直前に live の
   (dev, ino, size, mtime, ctime) を再確認 → `rename` → 検証 → ラベル検査）。
4. 結果の帰属: 各資源の `changed` / `failed` は自分の公開だけ。資源 B が拒否されても、既に公開した資源 A は取り消さない
   （資源ごとの意味。plan の文に「同じファイルの他の共有は個別に適用される」と書く）。`depends_on` と順序は通常の資源と
   同じ。
5. handler（reload）は notify された run の最後に 1 回（既存の規則）。probe は run で変わった全共有を確かめる（§14）。
6. 復元（OD-P4、§17）: 同じパスを複数の資源が公開した run では、`RestorePlan::merge` を C-15 の規則で合流する
   — **復元先は run の最初の公開の pre-image**（run の前の状態）、**再確認の基準は最後の公開後の状態**。live が
   最後の公開後の状態のままのときだけ、run の前の状態へ 1 単位で戻す（部分的な復元はしない）。
   **合流の条件（R2、再確認 N-1）**: 同じパスについて、各公開の pre-image（バイト、identity、所有者、mode、ラベル）が
   **直前の公開の post-image と一致する**こと（連鎖の連続性）。一致しない = 2 つの公開の間に第三者が変更した場合は、
   合流した計画を `restore_impossible`（何も書かない、部分的な復元もしない）にし、どの公開の間で連鎖が切れたかを結果に
   示す。これで「第三者の変更は上書きしない」（`publish.rs` の restore、plugin-platform §6）を逐次公開でも保つ。現行の
   「published by two resources」= `restore_impossible` は shared-main ファミリーにだけこの規則で置き換え、他の場合は
   現行のまま。
7. AB1 は資源ごとのまま（S2-8 を満たす）。ある資源の公開が他の資源の承認より前に出ることはない。

**(b) まとめ公開（代替）**: 最後のメンバーの dispatch で、全メンバーの AB1 照合を済ませた後に 1 回公開する。Gate の permit を
「承認が変更なしとした資源の実行中は拒否」から「まとめのメンバーの最後で許す」に変える必要があり、AB1 の Gate の意味の
変更に近い。途中のメンバーの結果表示も新しい規則が要る。→ 推奨しない。

## 7. 型とフィールド（registry データの案）

### 7.1 `samba.install`

`package`（`{os.packages.samba}`）+ `service`（`{os.units.smbd}`、running、`enabled`）。Ubuntu では導入した時点で smbd /
nmbd が起動し全インターフェースで 139/445 を待ち受ける（**実測**）。既定の `smb.conf` に `[printers]`（browseable no）と
`[print$]` があり、`map to guest = bad user`、`usershare allow guests = yes`（**実測**、Ubuntu）。plan はこれを
`samba.install` の注意として表示する（パッケージの postinst は Sinter が止められない）。
EL では導入しても smb / nmb は inactive・disabled のまま（**実測**）で、`service` 部品が起動・有効化する。EL の既定には
`[homes]`（`read only = No`、`valid users = %S, %D%w%S`）があり、管理外の共有として保持・報告する（**実測**）。

### 7.2 `samba.share`

| フィールド | 型 | 既定 | 制約 |
|---|---|---|---|
| `name` | name | — | `[a-z0-9][a-z0-9_-]{0,31}`、予約名不可 |
| `path` | path_under(`share_root`) | — | 文字 `[A-Za-z0-9._/-]` のみ（`%` マクロ、`#`、`;`、空白、`\` 不可）、root より厳密に下 |
| `comment` | text(≤ 64、印字可能 ASCII、`%`・`\`・`#`・`;` 不可) | 空 | — |
| `read_only` | bool | true | **false は `valid_users`（空でない）が必須**（R1、H-1）。`write_list` だけでは不可（Samba の `write list` は `read only = no` のとき書き込みを制限しない = 文書、未測定 NV。登録前に 1 回測る §21.2） |
| `valid_users` | list<unix_name>（≤ 32） | 空（描画しない、§9.2） | `[a-z_][a-z0-9_-]{0,31}`、`@group` 可。`root`、`nobody`、実効の `guest account`（§9.2 の判定で読む）は不可 |
| `write_list` | list<unix_name> | 空（**空でも `write list =` を常に明示**して `[global]` の値を打ち消す。R2、N-2） | 同上。**`read_only: true` のときだけ**（読み取り専用の共有に書ける利用者を足す意味だけで使う）。`read_only: false` と併用は拒否 |
| `guest_ok` | bool | false | true は `read_only = true` かつ `write_list` が空が必須（R1、H-1。`allow_guest_write` は初期版に無い、OD-S4） |
| `browseable` | bool | true | — |
| `hosts_allow` | list<cidr>（≤ 16） | 空（描画しない、§9.2） | CIDR のみ（名前不可）。指定時は `hosts deny = 0.0.0.0/0 ::/0` を併記（IPv6 CIDR と `::/0` の受理は登録前に測る、NV） |
| `create_mask` | octal | 指定なし（**上限つきの継承**、§9.2 の規則 2b: `[global]` の値が上限以内なら継承、超えれば「継承値 AND 上限」を描画。R2、N-2） | 上限 0775（other の書き込みビット不可） |
| `directory_mask` | octal | 指定なし（同上） | 上限 0775 |
| `state` | enum present/absent | present | absent はデータを消さない（§1） |

### 7.3 `samba.global`（閉じたキー集合）

| キー | 型 | reload / restart（§13） | 制約 |
|---|---|---|---|
| `workgroup` | netbios 名 | reload（nmbd 側は NOT VERIFIED） | `[A-Z0-9_-]{1,15}` |
| `server string` | text | reload | `%` 不可 |
| `server min protocol` | enum `SMB2_02`/`SMB2_10`/`SMB3_00`/`SMB3_02`/`SMB3_11` | reload（新しい接続から。NOT VERIFIED） | SMB1（`NT1`、`LANMAN*`、`CORE*`）不可。testparm は NT1 を受け付ける（実測）ため Sinter が拒否 |
| `map to guest` | enum `never`/`bad user` | reload（新しい session から。NOT VERIFIED） | `bad password`、`bad uid` 不可 |
| `restrict anonymous` | enum 0/1 | reload | **2 は初期版で不可**（R1、M-3: 2 は匿名の列挙を止め、§14 の probe が必ず失敗 → 復元され、永続的に適用できない。認証つき probe（V3 の秘密の経路）と同時に将来） |
| `usershare max shares` | 0 のみ | reload | 利用者共有（別の設定経路）を止める場合だけ。§9.3 |

`interfaces`、`bind interfaces only`、`smb ports` は **初期版から外す**: `interfaces = lo` + `bind interfaces only = yes` は
reload では待ち受けが変わらず、restart で初めて 127.0.0.1 / ::1 だけになった（**実測**）。restart は全接続を切るため、
扱いは OD-S5。

`[global]` のキーの印: 既存のキー行（管理外の塊の外に 1 回だけある）を置き換えるのではなく、`[global]` の最初の section の末尾に
`# BEGIN SINTER MANAGED KEYS samba.global` 〜 `# END ...` の塊を置き、その中にキーを書く。**同じキー（同義語を含む）が
実効設定の他の場所（塊の外、他の `[global]`、include 先）にあれば拒否**（どちらが勝つかで迂回が起きるため。後勝ちは実測）。
既存の管理外のキーを Sinter に移す操作（コメントアウト、削除）はしない。運用者に「この行を消す」と案内する（OD-S3 と同様）。

## 8. include の解決と管理外設定

- `include = <path>` を **実効設定のどこにあっても** 走査する（`[global]`、共有 section の中、include 先の中）。
- 許す形: 絶対パス、`conf_root`（`/etc/samba`）の下、`%` を含まない、glob を含まない、存在する通常ファイル（最終の symlink 不可、
  信頼できる親ディレクトリ）。読み方は held-descriptor reader。深さ ≤ 4、循環は拒否。
- 拒否: 相対パス（基準が設定ファイルの場所でないことを実測。cwd 依存の可能性 = NOT VERIFIED）、`%m` などのマクロ（testparm は
  rc 0 で通すが、接続ごとに違うファイルを読む = 静的に評価できない。実測）、`conf_root` の外、存在しない include
  （testparm は rc 0 で無視する = 実測。後でファイルが置かれると共有が変わる）。
- **例外の要否（OD-S13）**: EL の既定の `smb.conf` は `[global]` に `include = /etc/samba/usershares.conf` を持つが、
  導入直後にそのファイルは **存在しない**（**実測**、Rocky 9.9 / 10.3、Alma 9.9 / samba 4.24.5。§20.1）。「存在しない include は拒否」を
  そのまま適用すると EL の既定のホストはすべて拒否になる。推奨: プロファイルのデータに「存在しなくてよい include」の
  閉じた一覧（EL: `/etc/samba/usershares.conf`）を置き、存在しない間は空として評価、存在すれば通常の include として読み、
  評価する（毎回の plan / apply / audit で）。一覧に無い存在しない include は拒否のまま。
- **include が Sinter 所有の塊の中・直後（END の後、次の見出しの前）にあれば拒否**（Sinter の共有にキーを差し込める）。
- include 先は Sinter が書かない（M3 は `smb.conf` だけ）。include 先の内容は実効設定の評価（§9、§10）に入れる。
- validator は include 先を live の場所で読む（smbd と同じファイル）。validator の後・reload の前に include 先が変わる窓は
  残る（Nginx の live-read include root と同じ残余リスク）。

## 9. 別の設定経路、重複と優先順位

### 9.1 別の設定経路（実効設定に現れたら拒否）

| 経路 | 規則 | 根拠 |
|---|---|---|
| `config backend = registry` | 拒否 | testparm は rc 0 で registry に切り替える（実測）。registry の中身は Sinter が読めない |
| `registry shares = yes` | 拒否 | 文書 |
| `include = registry` | 拒否 | 文書 |
| `config file = <path>` | 拒否（設定ファイルを別のファイルに切り替える） | 文書 |
| unit の `$SMBDOPTIONS`（EL `/etc/sysconfig/samba`、Ubuntu `/etc/default/samba`） | C-6 で値が空であることを要求（`-s`/`--configfile` で別の設定を読ませられる）。環境ファイルは静的文法、systemd の manager environment も確認 | unit の `ExecStart=… $SMBDOPTIONS`、`EnvironmentFile=-/etc/default/samba`（Ubuntu **実測**）。EL は `EnvironmentFile=-/etc/sysconfig/samba`、`SMBDOPTIONS=""`（**実測**、§20.1） |
| systemd の drop-in | 拒否（C-6） | OD-A4 と同じ |
| `add share command`、`change share command`、`delete share command` | 拒否（R1、M-2）。権限のあるリモート利用者が RPC で共有を作成・変更でき、通常は `smb.conf` を書き換えるスクリプトを呼ぶ = Sinter の外の書き込み経路 | 文書 |
| `*script`、`*command` の全般（`[global]` の `add user script` 等を含む） | Sinter の共有に効くものは §9.2 の許可リストで拒否。`[global]` だけに効く管理用のもの（例 `panic action`、Ubuntu 既定 = 実測）は報告だけ（Sinter の共有の安全に影響しない）。
ただし認証・利用者の写像を変えるもの（`username map script`、`username map`、`add machine script` 等。写像で root や
`valid users` の利用者に至りうる）は「Sinter の共有に効く」側に置き、`username map script` は拒否、`username map`（ファイル）は
高リスクの表示（ファイルの中身は読まない）とする（R2、N-L3）。どちらに当たるかの一覧はデータ（`plugin-platform.md` §7.4 の `*script`/`*command` 拒否を Sinter の共有について維持） | 文書 + 既定ファイル |
| `net conf` / `net usershare` で作られた共有 | §9.3 | — |

### 9.2 `[global]` の既定値・重複による迂回への対策（R1 で改訂: 方向つきの固定キーと許可リスト）

管理外の `[global]` に共有用のパラメータがあると、Sinter の共有で同じキーを明示しない限りその値が効く（文書）。これは
**緩める方向**（`guest ok = yes`、`read only = no`、`force user = root`、`wide links = yes`、`root preexec`）にも、
**制限する方向**（運用者が全体に書いた `valid users = @smbusers`、`invalid users = root bin`、`follow symlinks = no`、
`create mask = 0600`、`hosts allow = 10.0.0.0/8`）にも働く。R1 の規則（独立レビュー H-2）:

1. **許可方向の固定キー（renderer が常に明示する）**: `read only`、`guest ok`、`guest only = no`、`browseable`、
   `wide links = no`、`force create mode = 0`、`force directory mode = 0`、**`write list`**（R2、N-2: 書ける利用者を **足す**
   キーなので許可方向。利用者の `write_list` を、指定が無ければ空の `write list =` を常に描き、`[global]` の
   `write list = @staff` 等で読み取り専用の共有に書き込みが足されるのを防ぐ）。これらは Sinter の値が安全側の上限なので、
   明示して `[global]` の緩い値を打ち消す。
2. **制限方向のキー（利用者が指定したときだけ描画、指定が無ければ `[global]` を継承）**: `valid users`、`read list`、
   `hosts allow` / `hosts deny`、`follow symlinks`。
   **2b. 上限つきのキー（R2、N-2: 継承値が Sinter の上限以内のときだけ継承）**: `create mask`、`directory mask`（上限 0775 =
   other の書き込みなし）、`invalid users`（下限 `root` を必ず含む）。利用者が指定しなければ、`[global]` の値が上限以内なら
   描画せず継承し、超えれば mask は「継承値 AND 0775」、`invalid users` は「`[global]` の値 + `root`」を描画する（どちらも
   `[global]` より緩くならず、Sinter の上限も満たす）。`[global]` の値が判定できない形なら拒否。R1 で `invalid users = root` の
   常時描画をやめたのは `[global]` の値を上書きして緩めるためで、R2 の「`[global]` の値 + `root`」で両方を満たす（N-L3）。
   規則 2 と 2b のキーで、
   利用者が指定した値が **実効の `[global]` の値より緩い** 場合（例: `[global]` の `create mask = 0600` に対し 0644、
   `[global]` の `hosts allow` に無い CIDR、`[global]` の `invalid users` の利用者を含む `valid_users`、`follow symlinks = no`
   に対する yes）は plan で明示し **拒否**（OD-S14 で Owner に確認。代替は高リスクの印つきで許す）。緩いかどうかの判定は
   キーごとの閉じた規則（mask はビットの包含、CIDR は集合の包含、利用者は集合の差）。判定できない形（`%` マクロ、名前の
   `hosts allow`、`+group` 等）は拒否。
3. **許可リストによる実効値の判定（C-12、apply の validator の段。OD-S12 (c)、R1 で照会型から変更）**: staged の候補に
   対して `testparm -s -v {staged_root_conf}` を **1 回**実行し、出力の全パラメータを解析する。Sinter の各共有について、
   共有レベルの **全パラメータ** を許可リスト（データ: キーごとに「renderer の値」「`[global]` の継承値（規則 2、2b の
   上限内に限る）」「既定値のまま」「**閉じた許容値の集合**（R2、N-L1: 印刷系など Sinter の共有の安全に無関係なキーで、
   各 OS の既定の `[global]` が既定値以外にするもの。例 EL の `cups options` は共有レベルかどうかを含め P-2 で測る）」の
   どれを期待するか）で判定し、**一覧に無いキーが既定値以外なら `validation_failed`**（何も公開しない）。
   これで `dfree command`、`get/set quota command`、`print command`・`printable`、`msdfs root`/`msdfs proxy`、`magic output`、
   `available`、`veto files`、`vfs objects`、`force user`、`root preexec` などが `[global]` や include から入っても検出される
   （拒否リストの穴をふさぐ、独立レビュー M-2）。既定値の表は版ごとに `testparm -s -v` の空の設定の出力から作る
   （登録前の測定、§21.2）。Samba 自身の解釈で、同義語・重複・合流・`[global]` の既定値・include の差し込みの結果を
   確かめる。plan では実行しない（validator は apply だけ）。plan は §9.4 の静的な評価だけを示し「実効値は apply で確認」と書く。
   - `testparm -s -v` の出力形（既定値の表示、`-v` で全パラメータが出るか、共有の並び）は登録前に測る（**NOT VERIFIED**）。
   - 判定の回数は 1 run の候補ごとに 1 回（照会型の 1 共有あたり 20 回超、最大 640 回の実行は不要になった）。

### 9.3 利用者共有（usershares）

Ubuntu の既定は `usershare allow guests = yes`（実測）。利用者共有は `net usershare` で `smb.conf` を通らずに作られる別経路。
初期版: plan / audit で `usershare path` の中のエントリの数と名前を読み取りで報告し、`samba.global` で `usershare max shares = 0` を
選べるようにする。R1（独立レビュー M-4）: (1) **利用者共有の名前が Sinter の共有名と衝突したら拒否**（大文字小文字を区別しない）。
(2) 実効の `usershare allow guests = yes` は plan で高リスクの印つきで表示。利用者共有が存在すること自体で拒否するかは OD-S7
（推奨: 報告だけ。Sinter の共有の安全には影響しない）。

### 9.4 静的な評価（plan / apply / audit、実行なし）

Sinter が自分で次を判定する（C-10/C-11 の読み取り結果に対して）: §6.2 の塊の規則、§8 の include の規則、§9.1 の経路、
`[global]` の危険な値（`map to guest = bad password|bad uid`、`server min protocol` が SMB1、`guest ok = yes` +
`read only = no` が `[global]` にある 等）は報告し、Sinter の共有に効く場合（固定キーで打ち消せないキー）は拒否。

## 10. 管理外共有の保護、匿名公開・書き込みの防止

- 管理外共有: 印の無い section は読み取るだけ。名前の衝突は拒否（§6.2）。plan / audit は管理外の共有のうち `guest ok = yes`
  のものを数で報告する（変更も拒否もしない）。
- 匿名公開の防止（Sinter の共有）: `guest_ok` 既定 false、true は読み取り専用だけ。`guest only` は常に no。`map to guest` は
  `never`/`bad user` のみ。Ubuntu の既定（`map to guest = bad user`）で `guest ok = yes` の共有は匿名で読めた（**実測**、
  loopback のみ、ガード付きゲスト）。plan は `guest_ok: true` を高リスクの印で表示する。
- 匿名読み取りの唯一の防壁は `guest_ok` の既定 false: EL（`map to guest` の既定 = never）でも `guest ok = yes` の共有は
  `-N` の匿名接続でファイルが見えた（**実測**、Rocky 9.9、`samba_share_t` にした後。`map to guest` は null session のゲスト
  利用を止めない）（独立レビュー I-2）。
- 書き込みの防止（R1、H-1）: `read_only` 既定 true。`read_only: false` は `valid_users`（空でない）が必須で、書けるのは
  `valid_users` の利用者だけ。`write_list` は `read_only: true` のときだけ（書ける利用者を足す）。`guest_ok: true` は
  `read_only: true` かつ `write_list` 空。`valid_users`/`write_list` に `nobody` と実効の `guest account` を入れられない。
  `create_mask`/`directory_mask` に other の書き込みビット不可、`force user`・`force group`・`admin users` は §9.2 の
  許可リスト（既定値のまま）で拒否。
- 導入が生む公開（R1、M-4）: plan は `samba.install` を次の高リスクの印つきで列挙する: Ubuntu では「導入と同時に smbd / nmbd が
  全インターフェースの 139 / 445 で待ち受け（実測）、既定の `map to guest = bad user`・`usershare allow guests = yes`（実測）」。
  EL では「`service` 部品の起動・有効化により、管理外の共有 `[homes]`（`read only = No`、実測）・`[printers]`・`[print$]` が
  有効になる」（§9.4 の静的評価の結果を使う）。推奨構成として、firewalld の資源（別プラグイン）を `samba.install` より前に
  置く例を文書に載せる。
- 保証の時点（R1、L-11）: Samba は新しい接続で設定を読む（実測は共有の追加が reload なしで新しい接続の一覧に出たこと。
  接続ごとに読み直すという一般化は文書。R2、N-I2）。Sinter の評価が保証するのは apply の公開の時点の実効設定
  だけで、後から include 先や管理外の行が変わると、次の plan / audit まで分からない（その時点の新しい接続に直ちに効く）。
  `plugin-threat-model.md` への TP の追加（include を辿る評価、管理外設定による保証の弱化、保証の時点）は、この設計の範囲
  （新しい 2 文書と plugin-platform の状態行だけ）の外なので、main session への提案として DESIGN-REPORT に記録した。
- 制約の迂回の防止: §6.2（塊の後の key 行、同名 section）、§8（include の差し込み）、§9（別経路・既定値・許可リストの判定）。

## 11. `testparm` の検証契約

### 11.1 構文の検証

- カタログ: `class = "validator"`、`program = "/usr/bin/testparm"`（パスは OS ごと、§20）、
  `argv = ["-s", "{staged_root_conf}"]`、`exit = { "0" = "ok" }`、timeout 30 s、`env -i`。
- 実測（6 OS、samba 4.19.5 / 4.23.6 / 4.24.5 で同じ）: 正しい設定 rc 0、閉じない見出し rc 1、真偽値の誤り rc 1、未知のキー rc 0（警告）、存在しない include
  rc 0、`%m` include rc 0、`config backend = registry` rc 0、存在しない共有パス rc 0。**testparm の rc 0 は「smbd が読める」
  ことしか意味しない**ので、Sinter の静的検査（§6〜§10）と許可リストの判定（§9.2）を必ず併用する。未知のキーは Sinter 所有の塊の中では
  renderer が書かないので起きない。管理外の未知のキーは Samba と同じく無視（報告する）。
- 副作用（R1 で測定どおりの言い方に訂正、L-2）: 既定の設定に対する 1 回目の `testparm -s` の後は、`/var/lib/samba`、
  `/var/cache/samba`、`/run/samba`、`/run`、`/var/log/samba`、`/etc/samba`、`/tmp` で marker より mtime が新しいファイルは
  無かった（**実測**、6 OS）。全ケースの後の検査は `/etc/samba` を含まない範囲で行い、Ubuntu では mtime が新しいファイルは
  無かった（`registry.tdb` が導入時に既にあった可能性は否定できない）。**EL の 4 つでは全ケースの後に
  `/var/lib/samba/registry.tdb` が新しく作られていた**（**実測**。1 回目の後には無かったので、続くケースのどれか。
  `config backend = registry` のケースと推定 = NOT VERIFIED。登録前に 1 ケースずつ測る、§21.2）。設計: registry の経路は
  validator より前の静的検査（§9.1）で拒否するので validator は registry を開く設定では動かない。validator・probe の前後で
  `/var/lib/samba` に新しいファイルが出た場合は **結果に記録するだけで、後の apply を止めない**（Samba の状態 DB。
  `plugin-platform.md` §6.8 の leftover = Sinter 自身の一時物とは区別する。消さない）（M-7）。
- staged の場所: C-1 の staged tree（`/etc/samba/.sinter-vtree.*/smb.conf`）。`.sinter-*` は include の対象にならない
  （include は絶対パスのリテラルだけで glob が無い）。

### 11.2 構文検証と実際の反映の違い

testparm は設定を読めるかを見るだけで、パスの存在・権限・SELinux のラベル・待ち受けの変化・既存の接続の状態は見ない
（実測: 存在しない共有パスで rc 0）。実際の反映は §14 の probe と §15・§16 の事前確認で補う。

### 11.3 実効値の判定（C-12）

§9.2 の 3（R1: `testparm -s -v` 1 回 + 許可リスト）。validator（product のコードを root で実行する）なので、apply、mutation
permit、staged の候補に限る。validator の argv の契約（slot なし、`{staged_root_conf}` 1 つ）は変えない。新しいのは Core が
出力を解析する部分だけ（C-12）。

## 12. smbd のプロセスモデル（実測 + 文書）

- 親 smbd（pidfile の PID = `MainPID`）+ `smbd-notifyd`、`smbd-cleanupd`（子）+ クライアントごとの fork
  （**実測**、6 OS。EL の pidfile は `/run/smbd.pid`、Ubuntu は `/run/samba/smbd.pid`）。nmbd は別の unit。
- `systemctl reload`（EL `smb`、Ubuntu `smbd`。`ExecReload=/bin/kill -HUP $MAINPID`）: 親・子の PID は変わらない、`InvocationID` も同じ、既定の
  ログ量では `log.smbd` に何も書かれない（**実測**）。
- **設定ファイルの変更は reload なしで新しい接続に効く**: 共有を足しただけ（reload なし）で、直後の `smbclient -L` に出た
  （**実測**）。つまり Samba では **公開 = 新しい接続への反映** であり、公開前の検証（§11）が最も重要な安全網になる。
- 読めない設定（`[broken` をファイルの **末尾に追記**）を公開して reload しても smbd は動き続け、共有一覧は変わらなかった
  （**実測**）。ただしこの実験は共有の集合を変えていないので、「新しい設定を丸ごと採らなかった」のか「エラーの行までを
  部分的に読んだ」のかを **判別できない**（R1、独立レビュー M-1）。→ NOT VERIFIED。登録前に「エラーの行より前で共有を
  1 つ削除し 1 つ追加した壊れた設定」で測る（§21.2）。
- 既存のクライアント接続（子プロセス）への影響: reload で接続は切れない（文書）。各子は設定の変更を検知して読み直す（文書、
  時機は NOT VERIFIED）。共有の削除・制限の強化（`guest_ok` true→false、`valid_users` の縮小、`read_only` false→true）が
  接続中のクライアントにいつ効くかは NOT VERIFIED（登録前に、接続を保持した `smbclient` で変更 → reload → 再アクセスを
  測る、§21.2）。restart は全接続を切る。

## 13. reload と restart の分類

| 変更 | 分類 | 根拠 |
|---|---|---|
| 共有の追加・変更・削除 | reload（実際には公開の時点で新しい接続に効く） | 実測（追加） |
| `server string`、`workgroup`、`map to guest`、`server min protocol`、`restrict anonymous` | reload | 文書（NOT VERIFIED） |
| `interfaces`、`bind interfaces only` | **restart**（reload では待ち受けが変わらない） | **実測** |
| `smb ports` | restart | 文書 |

初期版は restart 類のキーを扱わない（§7.3）。handler は reload 1 つ。restart を含める場合は OD-S5。

## 14. 正の反映確認（OD-P5）

### 14.1 測った事実

- PID・子・`InvocationID` は reload で変わらない。既定のログには reload の記録が出ない（実測）。→ 既存の
  `worker_generation` / `child_generation` も、Squid 用の `log_marker` も使えない。
- loopback の匿名の共有一覧（`smbclient -L //127.0.0.1 -N -g`）は、読める新しい設定の共有を即座に示した（実測）。
  読めない設定のときに一覧が変わらなかったのは事実だが、上の理由で判別力が無い（NOT VERIFIED、§12）。
- reload なしでも新しい接続に効く（実測）ため、probe の成功が示すのは「**新しい接続のプロセスが現在のファイルを読める**」
  ことで、reload そのものの効果ではない。既存の接続への効果は確かめない。

### 14.2 `probe.smb_share_list@1`（C-13、Core）

基準（R1、L-9）: handler の直前（apache-p4r1 の S0 と同じ時点）に unit の `ActiveState`、`MainPID`（名前 `smbd`）、
`InvocationID` を読む。handler の時点で unit が `active/running` でなければ reload せず、資源の公開は済んでいるので結果は
`needs_start`（start は C-8 の条件、§17）。

handler（reload）の後、deadline（≤ 30 s）まで:

1. unit が `active/running`、`MainPID` = 基準と同じ、`InvocationID` が基準と同じ（C-6 の読み取り）。違えば
   `reload_failed`。
2. Core 固定の argv `/usr/bin/smbclient -L //127.0.0.1 -N -g`（`env -i`、出力は 64 KiB 上限、`Disk|名前|コメント` の行だけを
   厳密に解析。EL の smbclient は `Anonymous login successful` を出す = 実測。`Disk|`・`IPC|`・`Printer|` 以外の行は無視）で、
   この run で **追加・変更した browseable な Sinter の共有がすべて現れ、削除した共有が現れず、Sinter の共有のコメントが
   候補の値と一致する**（R1: コメントの変更は一覧で正に確かめられるので比較に入れる）。満たせば成功。現れない →
   `reload_not_effective`。接続できない・匿名の列挙が拒否された・解析できない → `reload_unknown`（成功にしない）。
   結果の文は「新しい接続で読まれることを確認（既存の接続は未確認）」に統一し、`state: absent` と制限の強化の結果には
   「接続中のクライアントには直ちに効かない可能性がある」と注記する（R1、M-1）。
3. browseable でない共有、パラメータだけの変更（`read only` 等、コメント以外）は 2 で確かめられない。**これを成功に
   するのは承認済みの OD-P5（「正の効果 probe があるときだけ成功」）の例外にあたるので、OD-S8 として Owner の判断に出す**
   （R1、M-1）。選択肢: (a) 例外を認め、一覧の取得の成功と、一覧の Disk の共有の集合が候補の browseable な共有の集合
   （管理外を含む）**と、読み取り済みの利用者共有（usershares、§9.3。R2、N-L2）の和**と一致することを条件に成功とし、結果に別の注記コード `effect_partially_confirmed`（パラメータの効果は
   公開前の §9.2 の判定に頼り、接続では確認していない）を付ける。(b) 例外を認めず `reload_unknown`（失敗 → OD-P4 の復元）。
   この場合、パラメータだけの変更は Samba では常に失敗になり、実質的に適用できない。(c) 認証つきの probe（実際に接続して
   `read only` 等を確かめる。V3 の秘密の経路が要る）まで、パラメータだけの変更を初期版から外す。推奨は (a)。
   注: 一致の条件が「公開したが読み込まれていない」を検出できるかは §12 の理由で NOT VERIFIED。
4. 前提（R1 で一覧を拡充、M-3）: `smbclient` の存在（EL `samba-client`、Ubuntu `smbclient`。§20）、実効設定の静的判定で
   (i) loopback で smbd が待ち受けること（管理外の `interfaces` / `bind interfaces only`、`smb ports` が 445 を含むこと）、
   (ii) 全体の `hosts allow` / `hosts deny` が 127.0.0.1 を除かないこと、(iii) `restrict anonymous` が 2 でないこと
   （Sinter は 2 を書かない、§7.3）、(iv) client 側のキー（`client min protocol`、`client max protocol` 等。smbclient も
   `smb.conf` を読む）が server 側の範囲と重なること、(v) `disable netbios` は 445 の列挙に影響しない（文書、NV）。
   plan は **静的判定だけ**を行い（smbd に接続しない、OD-S9）、満たさなければ公開しない（`path_refused: probe prerequisites`、
   案内つき。OD-S11）。
5. 「公開したが読み込まれていない」の検出（OD-C9、後の plan / audit）: 読み取りだけで smbd に問い合わせることになる（一覧は
   ネットワークの接続で、副作用は `log.smbd` 等への記録程度、NOT VERIFIED）。plan / audit で実行してよいかは OD-S9。推奨:
   後の plan / audit では実行せず、ファイルの比較だけを行い「Samba は新しい接続で設定を読み直す」性質（実測）に基づき
   注記を出す。apply の probe は上記のとおり。

## 15. 共有パスの権限・symlink・危険なパス

- `path` は `path_under(share_root)`（プロファイルの値。初期案 `/srv/samba`。OD-S2 で他の root を許すか決める）。root 自体は不可。
- plan / apply の読み取りの事前確認（変更しない）: パスが存在するディレクトリ、全成分が symlink でない（fd walk、既存の
  trusted-parent の規則）、所有者・mode を記録。other の書き込みビットがあり sticky が無い書き込み共有は拒否。存在しない
  パスは拒否（smbd は共有を一覧に出すが接続で失敗する。testparm は rc 0 = 実測）。
- 初回の run（R1、M-5、C-16）: 同じ run で `depends_on` の資源（built-in `directory`、`samba.install`）が作る / 導入するもの
  （共有ディレクトリ、`smb.conf`、`smbclient`）は、plan で拒否せず「apply で確認」と表示し、`samba.share` の dispatch の直前に
  plan と同じ規則（存在、symlink、mode、ラベル、probe の前提）で確かめる。満たさなければその資源を拒否（何も公開しない）。
  `depends_on` に無い資源が作るものは plan で拒否のまま。EL では新しいディレクトリの型が `var_t`（実測）なので、
  `samba_share_t` の準備（運用者の `semanage` + `restorecon`、§16）を挟む **2 段階の手順**（1: `directory` を作る run →
  運用者がラベルを準備 → 2: `samba.share` の run）を正式の手順として文書に書き、拒否文に案内を入れる。OD-S17 で Owner に確認。
- `wide links = no` を固定。`follow symlinks` は制限方向のキー（§9.2 の 2）として、利用者が指定しなければ描画せず
  `[global]` を継承する（Samba の既定は yes で、`wide links = no` なので共有内の symlink は共有の外へ出られない = 文書）。
- 拒否するパス: `share_root` の外（`/`、`/etc`、`/root`、`/home` 直下、`/var/lib/samba/private`、`/proc`、`/sys`、`/dev`、
  `/boot`、`/run`、`/usr`）は path_under で構造的に除外。
- 再帰的な chmod / chown、ディレクトリの作成・削除はプラグインが行わない（§1）。

## 16. SELinux ラベル（EL）、AppArmor（Ubuntu）

- **実測（Rocky 9.9、enforcing）**: `/srv` の下に作ったディレクトリの型は `var_t`。その共有を匿名で一覧すると接続は成功し、
  ディレクトリの中のファイルが **何も表示されなかった**（エラーも出ない。`ausearch -m avc` の denied は 0 件 = dontaudit で
  記録されない可能性、NOT VERIFIED）。同じディレクトリを `samba_share_t`（測定用に自分のディレクトリだけ `chcon`）にすると
  ファイルが見えた。boolean の既定（`samba_export_all_ro/rw`、`smbd_anon_write`、`samba_enable_home_dirs` ほか）はすべて off。
  → ラベルの誤りは「静かに空の共有」になり、probe（一覧）でも検出できないため、事前確認が必須。
- EL（enforcing）: 共有ディレクトリの実ラベルの型が許可集合（初期案: `samba_share_t`。読み取り専用の共有は `public_content_t`、
  `public_content_rw_t` も候補 = OD-S10）に無ければ plan / apply で拒否（C-14）。`matchpathcon` の既定の型も読み、実ラベルと
  違えば「再ラベル（restorecon）で失われる」注記。boolean（`samba_export_all_ro` 等）は `getsebool` の固定 argv で読むだけで、
  許可集合を広げる条件として使うかは OD-S10。**Sinter は `chcon`、`semanage`、`restorecon`、`setsebool` を実行しない。**
- 案内文（R1、M-6。既存データの一括の再ラベルを前提にしない）:
  - **新規の空ディレクトリ**: 運用者が `semanage fcontext -a -t samba_share_t '<path>(/.*)?'` と `restorecon -v <path>`
    （ディレクトリ自身だけ）を実行する例を示す。
  - **既存のデータがあるディレクトリ**: 再ラベルのコマンドは示さず、「ディレクトリの中の既存のファイルすべてのラベルが
    変わり、同じデータを使う他の confined なサービス（Web サーバ等）が読めなくなる可能性がある。`public_content_t` /
    `public_content_rw_t` や boolean の選択肢を確認すること」と注意し、運用者の判断に任せる。既存データ向けの許可集合は
    OD-S10 (b) として Owner に示す。
  - 制限: Sinter は共有ディレクトリ **自身** のラベルだけを読み、中のファイルは調べない（一括走査をしない）。中に別の型の
    ファイル（`mv` で持ち込んだ `user_home_t` 等）があると「エラーなしで見えない」（実測の現象）が残る。結果と文書に明記。
- 設定ファイル（`/etc/samba/smb.conf`）のラベルは既存の公開後の検査（§6.5、置き換えでは pre-image の完全なラベル）。
- 測定: EL の 4 つで同じ結果（§20.1）。
- Ubuntu: AppArmor は有効、`aa-status` に smbd の profile は無かった（**実測**、Ubuntu 24.04 / 26.04。`/etc/apparmor.d/samba` ディレクトリは
  ある）。26.04 の unit の `ExecStartPre=update-apparmor-samba-profile` は start のときだけ動き、reload では動かない（unit の
  定義 = 実測。helper の挙動は NV）。R1（L-6）: plan / apply で smbd の profile の状態を読み取りで確かめ、**enforce で
  読み込まれていれば fail closed**（新しい共有パスが profile で拒否されうるため。拒否 + 案内）。complain / 無しは報告だけ。
  enforce でも許すか（profile の内容を解析する等）は OD-S15。

## 17. 設定変更失敗時の復元（OD-P4）

- 復元の単位: その run で handler（reload）を notify した公開すべて（`smb.conf` 1 ファイル。include 先は Sinter が書かない）。
  `RestorePlan`（pre-image = 公開前の `smb.conf` のバイトと完全なメタデータ・ラベル、コントローラのメモリだけ）。
- 復元の条件と流れ: §6.3 手順 11 のとおり（live が Sinter の公開した状態のままか再確認、前の設定を staged で検証、公開、検証、
  もう一度 reload + probe）。結果は常に `failed` のまま、理由に `restored` 等。
- Samba 固有の注意: 公開の時点で新しい接続には新しい設定が効く（§12）。したがって「reload の失敗」より前に影響は出ている。
  復元も公開の時点で効く。plan / 結果の文はこれを明記する。
- 同じ `smb.conf` を複数の資源が公開した run の復元（R1、H-3）: §6.3 (a) の 6。C-15 の合流規則で run の最初の pre-image へ
  1 単位で戻す（live が最後の公開後の状態で、各公開の pre-image が直前の公開の post-image と一致するときだけ。R2、N-1）。
- smbd が停止した場合（reload で停止する事象は M0 では起きなかった = 測定範囲では NOT OBSERVED）: C-8 の条件で一度だけ start、
  満たさなければ `needs_start`（start 操作はカタログ、trust file で任意）。Samba の C-8 の判定（R1、L-5）: Samba は既定の
  ログ量で失敗の行を書かない（実測）ので、ログの fatal 目印は使わない。条件は `Type=notify` の unit が start の後に
  `active/running` になり、`MainPID` の名前が `smbd`、`Result=success` であること（ログの条件は「目印なし」とし、
  ログからは成功と判断しない）。満たさなければ `needs_start`。
- データ（共有ディレクトリ、passdb、registry、ロック DB）は復元しない（対象外）。共有名ごとの共有 ACL（`share_info.tdb`）も
  対象外: `state: absent` の後も残り、同じ名前で作り直すと引き継がれる（制限方向のみ。文書、未測定）（I-3）。

## 18. AB1 との整合

- `samba.share` / `samba.global` は config 型の資源として `applied_digest`（評価後の `with`、型、凍結識別子、plugin origin）で
  拘束される（`src/approved_plan.rs` `frozen_part`、`Engine::applied_body`）。承認の形式は変えない。
- M3 の候補は live の `smb.conf`（管理外の部分）に依存する。管理外の部分は「観測状態」で AB1 は拘束しない。承認の後に管理外の
  部分が変わった場合、apply は自分の観測で候補を作り直し、静的検査・testparm・許可リストの判定 を再び通す（承認の時の diff と違う
  バイトが公開されうる）。観測状態の拘束（例: 編集元の SHA-256 を applied body に入れる）は承認の形式の変更になるため、
  この設計では行わず OD-S6 として Owner に出す。
- 既存の緩和（R1、I-1）: 承認つき apply は資源の dispatch の前に host 全体の read-only の再 plan と content digest の比較を
  行う（`src/main.rs` の承認つき apply の流れ）。M3 の diff がこの digest に入るなら、承認と apply の間の管理外部分の変更は
  早期に止まり、残るのは再 plan と資源の dispatch の間の窓だけになる。入るかどうかは実装時に確かめる（NV）。
- Tunnel / MCP はプラグイン資源を拒否したまま。プラグインの承認の component（plugin-platform §8.4）は有効にしない。

## 19. plan / audit / MCP の副作用の禁止

- plan / audit がすること（R1 で全部を列挙、L-6）: held-descriptor reader での `smb.conf`・include 先・環境ファイルの読み取り、
  `systemctl show`、`systemctl show-environment`、`ps`、共有パスの `stat`・ラベルの読み取り（`getfattr` 相当の xattr 読み取り）、
  `matchpathcon`、`getsebool`、`aa-status`（AppArmor の profile の状態）、利用者共有のディレクトリの一覧。
- plan の diff（R1、L-7）: M3 の unified diff は Sinter の塊の行だけを内容つきで示し、管理外の文脈行は行番号だけにする
  （`passwd chat`、`username map script` などを出さない。拒否文の「内容を引用しない」規則と揃える）。
- plan / audit がしないこと: `testparm`（validator・許可リストの判定）、`smbcontrol`（メッセージを送る）、`smbclient`（接続。OD-S9）、reload、
  restart、start、復元、`net`、`pdbedit`。
- MCP: プラグインの manifest を拒否（既存）。

## 20. OS とアーキテクチャ（Owner §6.3）

> M0: 共有 Windows ホストの Hyper-V の使い捨てゲスト（x86_64 native、ベースイメージから実行ごとに再作成、パッケージ既定、
> 2026-12-06）。aarch64 は測定していない（長期の Lima VM にパッケージを入れない方針、新しい VM は作らない）→ aarch64 の列は
> すべて NOT VERIFIED。パッケージ（samba、samba-client、smbclient）は各ディストリビューションの x86_64 と aarch64 の両方に
> ある見込み（文書）。RHEL 9 / 10 は購読が無く未測定（NOT VERIFIED。EL の値は Rocky/Alma と同じ見込み = 文書）。

### 20.1 Samba の OS 別の値（M0、x86_64）

凡例: **実** = 実測（M0、2026-12-06 の各ベースイメージ + その日のパッケージ）、**文** = 文書・推定（未測定）、**NV** = NOT VERIFIED。
EL9 = Rocky 9.9 と Alma 9.9（両方で同じ値を実測）、EL10 = Rocky 10.3 と Alma 10.3（同）。

| 項目 | EL9 | EL10 | Ubuntu 24.04 | Ubuntu 26.04 | RHEL 9 / 10 |
|---|---|---|---|---|---|
| パッケージ（サーバ / testparm / smbclient） | `samba` / `samba-common-tools` / `samba-client`（実） | 同（実） | `samba` / `samba-common-bin` / `smbclient`（実） | 同（実） | EL と同じ見込み（文） |
| 版 | 4.24.5（実） | 4.24.5（実） | 4.19.5（実） | 4.23.6（実） | NV |
| サービス名（unit） | `smb.service`、`nmb.service`（実） | 同（実） | `smbd.service`（Alias `smb.service`）、`nmbd.service`（実） | 同（実） | 文 |
| 設定 | `/etc/samba/smb.conf` 45 行、`[global]` + `[homes]` + `[printers]` + `[print$]`（実） | 同（実） | 242 行、`[global]` + `[printers]` + `[print$]`（実） | 247 行、同 + `disable netbios = Yes`（実） | 文 |
| include の構造 | `[global]` に `include = /etc/samba/usershares.conf`（**ファイルは存在しない**）（実） | 同（実） | include なし（実） | include なし（実） | 文 |
| validator | `/usr/bin/testparm`（実）。rc は §4 の全ケースで 4 版とも同じ（実） | 同（実） | 同（実） | 同（実） | NV |
| testparm の副作用 | 1 回目の後はなし、全ケースの後に `/var/lib/samba/registry.tdb` が作られた（実、ケースの特定は NV） | 同（実） | mtime が新しいファイルなし（`/etc/samba` を除く範囲、実） | 同（実） | NV |
| PID ファイル | `/run/smbd.pid`（実） | 同（実） | `/run/samba/smbd.pid`（実） | 同（実） | 文 |
| ログ | `/var/log/samba/log.smbd`（実） | 同（実） | 同（実） | 同（実） | 文 |
| 環境ファイル | `EnvironmentFile=-/etc/sysconfig/samba`、`SMBDOPTIONS=""`（実） | 同（実） | `-/etc/default/samba`（ファイルなし）、unit に `Environment` なし = 変数は未定義（実。R1 で訂正） | `-/etc/default/samba`（ファイルなし）、unit に `Environment=SMBDOPTIONS=`（実） | 文 |
| unit | `Type=notify`、`ExecReload=/bin/kill -HUP $MAINPID`、`Restart=no`、drop-in なし（実） | 同（実） | 同 + `ExecCondition`（is-configured）（実） | 同 + `ExecStartPre=/usr/share/samba/update-apparmor-samba-profile`（実） | 文 |
| SELinux / AppArmor | enforcing。`/etc/samba` = `samba_etc_t`、新しい `/srv/x` = `var_t`、boolean の既定はすべて off、`var_t` の共有は匿名で中身が見えない（エラーなし）、`samba_share_t` で見える（実） | 同（実） | AppArmor 有効、smbd の profile は読み込まれていない（実） | 同（実）。unit が起動前に profile 更新の helper を実行（実、挙動は NV） | NV |
| 導入直後の状態 | smb / nmb とも inactive・disabled（実） | 同（実） | smbd・nmbd が active・enabled、0.0.0.0 / [::] の 139・445 で待ち受け（実） | smbd active・enabled、nmbd inactive・enabled（実） | 文（EL と同じ見込み） |
| reload | PID・子・`InvocationID` 不変、既定のログに記録なし、新しい共有が一覧に出る（実） | 同（実） | 同（実） | 同（実） | NV |
| reload なしの反映 | 設定ファイルの変更が直後の新しい接続に効く（実） | 同（実） | 同（実） | 同（実） | NV |
| 読めない設定 + reload | 動作を続け、前の一覧のまま（実。判別力なし = §12、P-3） | 同（実） | 同（実） | 同（実） | NV |
| `interfaces` の変更 | reload では待ち受け不変、restart で 127.0.0.1 / ::1 だけ（実） | 同（実） | 同（実） | 同（実） | NV |
| aarch64 | NV（パッケージはある見込み = 文） | NV | NV | NV | NV |

### 20.2 登録の案（OD-P10）

実測した 6 つ（Rocky 9 / 10、Alma 9 / 10、Ubuntu 24.04 / 26.04）の x86_64 だけを登録し、aarch64・RHEL は測定まで
`os_unsupported`。EL の値は 4 つの EL（Rocky / Alma の 9 と 10）で同じだった（証跡 `m0/run2-el/`）。

## 21. 試験計画

### 21.1 単体・FakeTarget（実機不要）

| ID | 内容 |
|---|---|
| S-U1 | `config.ini@1` の読み取り: 注釈 `#`/`;`、継続行、キーの大文字小文字・空白、同義語・反対の同義語の正規化、上限・制御文字・非 UTF-8 の拒否。fuzz の往復（管理外のバイトが 1 バイトも変わらない） |
| S-U2 | 所有の塊: 追加・置換・削除、END の後の key 行の拒否、同名（大文字小文字違い・include 先）の拒否、印の無い同名の拒否、予約名、壊れた印（BEGIN だけ・入れ子・名前の不一致）の拒否 |
| S-U3 | include: 絶対・相対（拒否）・`%` マクロ（拒否）・存在しない（拒否）・root の外・symlink・循環・深さ超え、塊の中・直後の include の拒否 |
| S-U4 | 別経路: `config backend = registry`、`registry shares`、`include = registry`、`config file`、`$SMBDOPTIONS` が空でない・環境ファイルの不正な文法・drop-in → 拒否 |
| S-U5 | フィールドの検証: 名前・パス（`share_root` の外、`%`、空白）、`read_only: false` で `valid_users` 空（`write_list` だけを含む）→ 拒否、`read_only: false` + `write_list` → 拒否、`guest_ok: true` + `write_list` → 拒否、`valid_users`/`write_list` に `nobody`・実効の `guest account` → 拒否、mask の上限、`root` の利用者、SMB1、`restrict anonymous = 2` → 拒否 |
| S-U6 | 許可リストの判定（C-12）: 期待値と違う（`[global]` の `force user`、include で差し込まれた `guest ok`、`dfree command`、`msdfs proxy`、`vfs objects`）→ `validation_failed`、公開なし。**`[global]` の厳しい値（`valid users`、`invalid users`、`hosts allow`、`follow symlinks = no`、`create mask = 0600`）を Sinter が緩めない**: 利用者が指定しなければ描画しない、緩い指定は拒否（H-2）。**`[global]` の緩い値を
継承しない**（R2、N-2）: `[global]` の `write list = @staff` は空の `write list =` で打ち消す、`create mask = 0777` /
`directory mask = 0777` は 0775 を描画、`invalid users` は `[global]` の値 + `root`。閉じた許容値の集合のキー（N-L1）は通る。`testparm -s -v` の出力が解析できない・上限超え → `validation_failed` |
| S-U11 | C-15: 同じ `smb.conf` に 2 つの共有と `samba.global` を逐次公開、2 つ目の資源の拒否で 1 つ目は残る、AB1 の `check_dispatch` は資源ごと、同じパスの復元が run の最初の pre-image に 1 単位で戻る、最後の公開後に第三者が変えていれば復元しない、**資源 A と B の公開の間に第三者が管理外の部分を変えた → 連鎖が切れて `restore_impossible`、何も書かない**（R2、N-1）、他の path 所有者（`file`）との衝突 |
| S-U12 | C-16: 同じ run の `directory` → `samba.share` で plan が「apply で確認」、dispatch でディレクトリが無い / symlink / 型違い → 拒否。`depends_on` が無ければ plan で拒否 |
| S-U13 | 継続行（L-8）: 注釈の行末 `\`、BEGIN の直前の行末 `\`、見出しの直前の行末 `\` → 曖昧なので拒否（Samba の扱いは登録前に測る） |
| S-U14 | 利用者共有の名前の衝突 → 拒否、`usershare allow guests = yes` → 高リスク表示、AppArmor の smbd profile が enforce → 拒否、plan の diff に管理外の行の内容が出ない |
| S-U7 | probe（C-13）: 一覧に現れる → 成功、現れない → `reload_not_effective`、利用者共有が一覧にある場合も期待集合に含めて一致（R2、N-L2）、接続不可・解析不可 → `reload_unknown`、PID / `InvocationID` の変化 → `reload_failed` |
| S-U8 | 復旧: OD-P4 の各分岐（`restored`、`restore_failed`、`restore_not_attempted`）、第三者の変更があれば復元しない、同じパスの複数資源（S-U11） |
| S-U9 | plan / audit で validator・許可リストの判定・`smbclient`・`smbcontrol`・reload を実行しない（FakeTarget のコマンド記録で 0 回） |
| S-U10 | `state: absent` で共有ディレクトリへの操作が 0 回（FakeTarget の記録）、結果の文に「データは削除しない」 |

### 21.2 実機（登録前の測定と受入）

共有 Windows ホストの使い捨てゲスト（x86_64 native、各 run でディスクを作り直す、外部へ待ち受けを出さないガード付き）。
登録する OS ごとに: 導入、`samba.share` の追加・変更・削除、匿名の読み取りの可否（loopback）、SELinux の拒否（EL）、probe、
復旧（壊した設定を公開した場合の振る舞い）を記録する。aarch64 は別の承認まで NOT VERIFIED。

**登録前の実機項目（R1 で追加。いずれも現在 NOT VERIFIED、登録の条件）**:

| # | 項目 | 関連 |
|---|---|---|
| P-1 | `read only = no` + `write list` の実効（`valid users` 外の認証利用者が書けるか） | H-1 |
| P-2 | `testparm -s -v` の出力形（全パラメータが出るか、既定値の表示、共有の並び、上限）と、空の設定の既定値の表（版ごと） | M-2、C-12 |
| P-3 | エラーの行より前で共有を 1 つ削除し 1 つ追加した壊れた設定の reload の振る舞い（丸ごと不採用か部分読み込みか） | M-1 |
| P-4 | 既存の接続（`smbclient` の接続を保持）での共有削除・`valid users` の縮小・`read only` の変更 → reload → 再アクセス | M-1 |
| P-5 | `registry.tdb` を作るケースの特定（1 ケースずつ） | M-7 |
| P-6 | apply の probe の `smbclient` の副作用（gencache 等の TDB） | M-7 |
| P-7 | IPv6 CIDR の `hosts allow`、`hosts deny = 0.0.0.0/0 ::/0` の受理 | M-7 |
| P-8 | 注釈の行末 `\` などの継続行の扱い | L-8 |
| P-9 | AppArmor の smbd profile が enforce の場合の新しい共有パス（Ubuntu） | L-6 |

### 21.3 WA-01〜WA-10 との対応

| WA | Samba での試験 |
|---|---|
| WA-01 導入と既定 | `samba.install` 後の unit 状態・待ち受け・既定の共有、高リスク表示（実機）。初回の run（`directory` → `samba.share`、C-16）（FT + 実機） |
| WA-02 冪等 | 同じ入力の 2 回目で公開・reload が 0 回、初回の run の後の 2 回目（FT + 実機） |
| WA-03 管理外の保持 | 既定ファイルの全バイト保持、印の無い共有・キーの保持（FT + 実機） |
| WA-04 検証の失敗 | testparm rc 1 の候補（閉じない見出しは renderer が作らないので FT で注入）、許可リストの判定の不一致 → 公開なし（FT + 実機） |
| WA-05 反映の確認 | probe の成功（新しい接続で読まれることの確認。既存の接続は対象外、§14）、`reload_not_effective`（FT）（実機では読めない設定は検証で止まるため FT） |
| WA-06 復旧 | OD-P4 の分岐（FT）、実機は 1 ケース（第三者が壊した場合の `restore_not_attempted` ではなく、probe の失敗を注入した復元） |
| WA-07 SELinux | 型の違う共有ディレクトリの拒否、Sinter がラベル・boolean を変えない（実機 EL） |
| WA-08 失敗の 12 シナリオ | §21.4 |
| WA-09 plan / audit の副作用なし | コマンドの記録 + ファイルの mtime（FT + 実機） |
| WA-10 競合 | 公開直前の live の変更（再確認で拒否）、validator の後の include 先の変更（残余リスクとして記録）（FT） |

### 21.4 WA-08 の 12 シナリオ

1 構文の誤り（FT。renderer が作らない形を注入）/ 2 意味の拒否（許可リストの判定の不一致、FT + 実機）/ 3 reload の失敗（unit 停止の注入、FT）/
4 公開したが読み込まれていない（一覧に現れない、FT。実機では Samba が新しい接続で読み直すため再現手段は NOT VERIFIED）/
5 復旧成功（FT + 実機 1 件）/ 6 復旧失敗・不明（FT）/ 7 第三者の変更（FT + 実機）/ 8 失敗後の再 apply（FT + 実機）/
9 失敗後の audit（FT）/ 10 異常終了（コントローラの中断、FT）/ 11 冪等（実機）/ 12 plan・audit の副作用（FT + 実機）。

## 22. 未決定事項（Owner 判断）

設計者は条件を撤回しない。各項目に選択肢と推奨を示す。

| ID | 論点 | 選択肢 | 推奨 |
|---|---|---|---|
| **OD-S18**（R2 で ID を分離。R1 までの「OD-P7（Samba）」） | 管理方式（Samba。`plugin-platform.md` §13 の OD-P7 は Squid の M4 についての問いなので、Samba は別の ID にする。R2、N-L4） | (a) M3（`smb.conf` の印つき section）、(b) M1+M2（Sinter 所有の 1 ファイルに全共有を書き、`smb.conf` に include 1 行）、(c) M4（全体管理） | **(a)**。(b) は 1 ファイルにまとめても複数資源の集約（§6.3）と実効評価（§9）の量は同じで、include の位置（最後の section の中に入ると、その section の続きとして読まれる）の規則が増える（R1、L-4 で理由を訂正）。(c) は既定の `[global]` を失う |
| **OD-P10** | 登録する OS / arch | (a) 実測した OS × x86_64 だけ、(b) 文書の情報で aarch64・RHEL も登録 | **(a)** |
| OD-S1 | renderer の実装 | (a) データ駆動の `config.ini@1`（方言・同義語・固定キーをデータ）、(b) Samba 専用の Rust renderer（Nginx / Apache と同じ形） | **(a)**（ADR 0008 Decision 2。MariaDB の M1 でも使える） |
| OD-S2 | 共有ディレクトリの root と作成 | (a) `share_root` = `/srv/samba` 固定、作成は利用者が built-in `directory` で、(b) root をプロファイルで複数、(c) プラグインが作成 | **(a)**。(c) は「再帰的な権限変更をしない」と境界が曖昧になる |
| OD-S3 | 既存の手書きの共有・キーの取り込み（adopt） | (a) しない（拒否 + 案内）、(b) 明示の `adopt: true` で印を付ける | **(a)**（初期版） |
| OD-S4 | ゲストの書き込み | (a) 不可、(b) `allow_guest_write: true` の明示 + 高リスクの印 | **(a)** |
| OD-S5 | restart 類のキー（`interfaces`、`bind interfaces only`、`smb ports`） | (a) 初期版から外す、(b) restart の handler を追加（全接続が切れる。plan で明示） | **(a)**（reload で変わらないことを実測） |
| OD-S6 | AB1 で観測状態（管理外の部分）を拘束するか | (a) 拘束しない（承認形式は変えない）、(b) 編集元の SHA-256 を拘束（**承認形式の変更 = Owner 決定事項**） | **(a)**（`squid-config-directive.md` OD-Q7 と同じ） |
| OD-S7 | 利用者共有（usershares）がある場合 | (a) 報告だけ（R1: 名前の衝突は拒否、`usershare allow guests = yes` は高リスク表示）、(b) 拒否、(c) `usershare max shares = 0` を既定で書く | **(a)**（`samba.global` で 0 を選べる） |
| **OD-S8** | **OD-P5 の例外**: 一覧で確かめられない変更（browseable でない共有、コメント以外のパラメータだけの変更）を成功にしてよいか（R1、M-1） | (a) 例外を認め、一覧の取得と共有の集合の一致を条件に成功、注記コード `effect_partially_confirmed`、(b) 例外を認めない（`reload_unknown` → 復元。パラメータだけの変更は実質適用できない）、(c) 認証つき probe まで、パラメータだけの変更を初期版から外す | **(a)**（§14.2 の 3）。Owner が OD-P5 の例外を認めない場合は (c) |
| OD-S9 | 後の plan / audit で smbd に問い合わせるか | (a) しない（ファイルの比較と注記だけ）、(b) loopback の一覧を読む（接続の副作用の評価が必要） | **(a)** |
| OD-S10 | SELinux の許可する型・boolean | (a) `samba_share_t` だけ、(b) 既存データの共有向けに `public_content_t` / `public_content_rw_t` も（他のサービスと共有するデータを再ラベルせずに済む。R1、M-6）、(c) `samba_export_all_ro/rw` が on なら任意の型 | **(a)** を初期値。既存データを共有する運用が要るなら (b) を追加（`public_content_rw_t` の書き込みには boolean `smbd_anon_write` 等の関係があり、登録前に測る） |
| OD-S11 | probe の前提（loopback の待ち受け、全体の `hosts allow`/`hosts deny`、`smb ports`、client 側のキー、匿名の列挙、`smbclient`） | (a) plan で前提を静的に確認し、満たさなければ公開しない、(b) 認証つきの列挙（秘密の経路が要る = V3 と同時） | **(a)**（plan は静的判定だけ、§14.2 の 4） |
| OD-S12 | 実効値の判定の方式 | (a) 照会型 validator（`--section-name --parameter-name`、閉じた typed slot、新しい class）、(b) 判定なし = 静的評価だけで拒否、**(c)（R1 で追加）** `testparm -s -v {staged_root_conf}` を 1 回実行し、全パラメータを許可リストで判定（validator の契約は変えない） | **(c)**（M-2）。拒否リストの穴をふさぎ、実行は 1 回、validator の契約の変更なし。出力形は登録前に測る（P-2） |
| OD-S13 | EL の既定の存在しない include（`/etc/samba/usershares.conf`） | (a) プロファイルの閉じた一覧にあるものだけ「存在しない間は空」として評価、(b) 拒否（運用者が行を消す）、(c) `conf_root` の下の存在しない include はすべて空として評価 | **(a)**。(c) は後から置かれたファイルで共有が変わる経路を広げる |
| OD-S14（R1 新） | 利用者が指定した制限方向の値が実効の `[global]` より緩い場合（H-2） | (a) 拒否（運用者が `[global]` を変えるか、指定をやめる）、(b) 高リスクの印つきで許す | **(a)**（管理外設定の保護、Owner §6.1） |
| OD-S15（R1 新） | Ubuntu で AppArmor の smbd profile が enforce の場合（L-6） | (a) 拒否 + 案内、(b) profile の内容を解析して共有パスが許されていれば許す（新しい Core 機能） | **(a)**（既定では profile は読み込まれていない = 実測なので影響は小さい） |
| OD-S16（R1 新） | 同じ `smb.conf` を管理する複数資源の公開方式（H-3） | (a) 資源ごとの逐次公開 + `RestorePlan::merge` の拡張（C-15）、(b) まとめ公開（最後のメンバーの dispatch で 1 回。Gate の意味の変更に近い） | **(a)**（AB1 の単位を変えない、既存の `dnf_repository` の前例と同じ形） |
| OD-S17（R1 新） | 同じ run で作るもの（共有ディレクトリ等）の事前確認（M-5） | (a) `depends_on` の資源が作るものは plan で「apply で確認」、dispatch で確認（C-16）+ EL の 2 段階の手順を文書化、(b) 常に 2 段階（plan で拒否のまま、手順の文書化だけ） | **(a)**（(b) でも安全だが初回の run が収束しない） |

## 23. 工数と依存

| 項目 | 工数の目安（人日） |
|---|---|
| C-1 `publish.main@1`（Squid と共有） | 1.5〜2 |
| C-10 `config.ini@1`（方言データ、塊の編集、fuzz） | 3〜4 |
| C-11 include の解決 | 1〜1.5 |
| C-12 `testparm -s -v` の出力の解析と許可リスト（R1） | 1.5〜2 |
| C-15 shared-main の逐次公開と `RestorePlan::merge` の拡張（R1、H-3） | 1.5〜2 |
| C-16 同じ run の事前確認の遅延（R1、M-5） | 1〜1.5 |
| 方向つきの固定キーと緩和の判定（R1、H-2）、書き込み規則（H-1）、AppArmor・利用者共有の検査 | 1〜1.5 |
| C-6 / C-8（Squid と共有） | 1.5〜2 |
| C-13 probe、C-14 SELinux の事前確認 | 2〜2.5 |
| プラグインのデータ（型、カタログ、プロファイル、trust、fixture、文書） | 2〜3 |
| FakeTarget の試験（§21.1、WA-08） | 2〜3 |
| 実機（OS ごとの測定と受入、§21.2 の登録前の項目 P-1〜P-9 を含む） | 3〜4 |
| 独立監査と修正（複数回の往復、過去の P3 / P4 の実績） | 3〜4 |
| **合計** | **およそ 25〜33 人日**（R1 で見直し。初版 19〜26。既存計画の 5〜7 人日は表 1 枚の段階の見積り。共有部品 C-1・C-6・C-8 の 3〜4 人日を Squid 側で数えれば 22〜29。aarch64 の測定は別項目 = 承認後） |

依存: OD-S18・OD-P10・OD-S1・OD-S8・OD-S12・OD-S16 の決定 → C-1・C-6・C-8（Squid と共有、先に着手する側）→ C-10〜C-16 → データ → 登録前の実機項目（§21.2）→ 受入。
AB1・OD-P4・§6.9 の検出は既存のまま（承認形式は変えない）。ユーザー・passdb（V3 の秘密の経路）には依存しない。
