# v1.18.0 詳細設計: Samba 公式プラグイン（P5）

- 状態: **設計のみ（系列 D、2026-12-06）。実装は未承認**（Owner 指示 2026-12-06 #2 §2 OD-5、§6.1）。独立設計
  レビューが GO でも、プラグイン本体・Core の拡張・registry の実装は別の Owner 承認まで始めない。
- 基準: `work/v1.18.0` `29a3606e`。上位の設計: ADR 0008、`plugin-platform.md` §6（公開 pipeline、§6.3 手順 11 /
  §6.9 の OD-P4 共通復旧と検出）、§7.4（Samba の素案）、`apache-p4r1.md`（OD-A1、OD-A4）、`plugin-threat-model.md`、
  `low3-approval-binding.md` と `src/approved_plan.rs`（AB1）。共通の Core 拡張は `squid-config-directive.md` §3 と
  番号を共有する（C-1、C-6、C-7、C-8）。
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
| 設定検証 | `testparm -s` を staged の候補に対して apply で（§11）、加えて共有ごとの実効値の照会（§11.3） | — |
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
| validator | class `validator`、`{staged_root_conf}` 1 つ、slot なし | 実効値の照会（`testparm --section-name --parameter-name`）→ **C-12 `validator.query@1`**（§11.3） |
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
| C-12 | `validator.query@1` | validator の class の照会型: 閉じた typed slot（`{ini_section}`、`{ini_param}`、値はデータの閉じた一覧と Core が生成した section 名だけ）で product 自身の実効値を読む。apply だけ、mutation permit の下、staged の候補に対して | — |
| C-13 | `probe.smb_share_list@1` | §14 | — |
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
| `[global]` の共有用キー | `[global]` に書いた共有のパラメータは全共有の既定値になる | 文書（NOT VERIFIED。§9 の対策は実効値の照会 C-12 で測らずに済む形にする） |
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

- 1 回の apply で `smb.conf` の候補を 1 つ作る（同じファイルの複数の資源 = 複数の共有と `samba.global` は 1 つの候補に
  まとめる。既存の「同じパスを 2 つの資源が管理しない」規則の例外として、**同じ型ファミリーの M3 資源だけ**を
  Core が 1 つの公開にまとめる。まとめた候補の公開・復旧は 1 単位で、どれか 1 つの資源が拒否されれば全体を公開しない）。
- 公開は C-1 の pipeline（同じディレクトリで stage → staged の候補を validator → 公開直前に live の (dev, ino, size, mtime,
  ctime) を再確認 → `rename` → 検証 → ラベル検査）。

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
| `read_only` | bool | true | false は `valid_users` か `write_list` が必須（全員への書き込み不可） |
| `valid_users` | list<unix_name>（≤ 32） | 空 | `[a-z_][a-z0-9_-]{0,31}`、`@group` 可。`root` 不可 |
| `write_list` | list<unix_name> | 空 | 同上 |
| `guest_ok` | bool | false | true は `read_only = true` が必須（`allow_guest_write` は初期版に無い、OD-S4） |
| `browseable` | bool | true | — |
| `hosts_allow` | list<cidr>（≤ 16） | 空 | CIDR のみ（名前不可）。指定時は `hosts deny = 0.0.0.0/0 ::/0` を併記 |
| `create_mask` | octal | 0644 | 上限 0775（other の書き込みビット不可） |
| `directory_mask` | octal | 0755 | 上限 0775 |
| `state` | enum present/absent | present | absent はデータを消さない（§1） |

### 7.3 `samba.global`（閉じたキー集合）

| キー | 型 | reload / restart（§13） | 制約 |
|---|---|---|---|
| `workgroup` | netbios 名 | reload（nmbd 側は NOT VERIFIED） | `[A-Z0-9_-]{1,15}` |
| `server string` | text | reload | `%` 不可 |
| `server min protocol` | enum `SMB2_02`/`SMB2_10`/`SMB3_00`/`SMB3_02`/`SMB3_11` | reload（新しい接続から。NOT VERIFIED） | SMB1（`NT1`、`LANMAN*`、`CORE*`）不可。testparm は NT1 を受け付ける（実測）ため Sinter が拒否 |
| `map to guest` | enum `never`/`bad user` | reload（新しい session から。NOT VERIFIED） | `bad password`、`bad uid` 不可 |
| `restrict anonymous` | enum 0/1/2 | reload | §14 の probe との関係に注意（2 は匿名の列挙を止める） |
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
| `net conf` / `net usershare` で作られた共有 | §9.3 | — |

### 9.2 `[global]` の既定値・重複による迂回への対策（固定キー）

管理外の `[global]` に共有用のパラメータ（`guest ok = yes`、`read only = no`、`force user = root`、`wide links = yes`、
`root preexec` など）があると、Sinter の共有で同じキーを明示しない限りその値が効く（文書）。対策は 2 段:

1. **固定キー（renderer が常に明示する）**: `read only`、`guest ok`、`guest only = no`、`browseable`、`wide links = no`、
   `follow symlinks = yes`、`hosts allow` / `hosts deny`（指定時）、`valid users`、`write list`、`invalid users = root`、
   `create mask`、`directory mask`、`force create mode = 0`、`force directory mode = 0`。`force user`・`force group`・
   `admin users`・`vfs objects`・`root preexec` 等の「空の値で既定を打ち消せるか」は NOT VERIFIED のため、固定キーにせず
   次の 2 で検査する。
2. **実効値の照会（C-12、apply の validator の段）**: staged の候補に対して、Sinter の各共有の閉じたパラメータ一覧
   （上の固定キー + `force user`、`force group`、`admin users`、`vfs objects`、`root preexec`、`root postexec`、`preexec`、
   `postexec`、`magic script`、`guest account`、`inherit owner`、`acl allow execute always`、`path`）を
   `testparm -s --section-name=<共有> --parameter-name=<p> <staged>` で 1 つずつ読み、期待値（renderer の値、または
   「既定値 / 空」）と比べる。違えば `validation_failed`（何も公開しない）。Samba 自身の解釈で、同義語・重複・合流・
   `[global]` の既定値・include の差し込みの結果を確かめる。plan では実行しない（validator は apply だけ）。plan は §9.4 の
   静的な評価だけを示し「実効値は apply で確認」と書く。
   - 照会の argv・出力の形・既定値の表示は登録前に測る（**NOT VERIFIED**: M0 では `--parameter-name` の全体設定 1 件だけ試した）。

### 9.3 利用者共有（usershares）

Ubuntu の既定は `usershare allow guests = yes`（実測）。利用者共有は `net usershare` で `smb.conf` を通らずに作られる別経路。
初期版: plan / audit で `usershare path` の中のエントリの数を読み取りで報告し、`samba.global` で `usershare max shares = 0` を
選べるようにする。利用者共有が存在するときに拒否するかは OD-S7（推奨: 報告だけ。Sinter の共有の安全には影響しない）。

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
- 書き込みの防止: `read_only` 既定 true。書き込みは利用者の限定（`valid_users`/`write_list`）が必須、`guest_ok` との併用不可、
  `create_mask`/`directory_mask` に other の書き込みビット不可、`force user = root` は固定の照会で拒否。
- 制約の迂回の防止: §6.2（塊の後の key 行、同名 section）、§8（include の差し込み）、§9（別経路・既定値・照会）。

## 11. `testparm` の検証契約

### 11.1 構文の検証

- カタログ: `class = "validator"`、`program = "/usr/bin/testparm"`（パスは OS ごと、§20）、
  `argv = ["-s", "{staged_root_conf}"]`、`exit = { "0" = "ok" }`、timeout 30 s、`env -i`。
- 実測（6 OS、samba 4.19.5 / 4.23.6 / 4.24.5 で同じ）: 正しい設定 rc 0、閉じない見出し rc 1、真偽値の誤り rc 1、未知のキー rc 0（警告）、存在しない include
  rc 0、`%m` include rc 0、`config backend = registry` rc 0、存在しない共有パス rc 0。**testparm の rc 0 は「smbd が読める」
  ことしか意味しない**ので、Sinter の静的検査（§6〜§10）と照会（§9.2）を必ず併用する。未知のキーは Sinter 所有の塊の中では
  renderer が書かないので起きない。管理外の未知のキーは Samba と同じく無視（報告する）。
- 副作用: 1 回目と全ケースの後に、`/var/lib/samba`、`/var/cache/samba`、`/run/samba`、`/run`、`/var/log/samba`、`/etc/samba`、
  `/tmp` で marker より新しいファイルは無かった（**実測**、Ubuntu 24.04 / 26.04）。**EL の 4 つ（Rocky / Alma 9・10）では全ケースの後に
  `/var/lib/samba/registry.tdb` が新しく作られていた**（**実測**。どのケースが作ったかは個別に測っていない。
  `config backend = registry` のケースと推定 = NOT VERIFIED）。設計: registry の経路は validator より前の静的検査（§9.1）で
  拒否するので validator は registry を開く設定では動かない。加えて、validator の前後で `/var/lib/samba` の新しいファイルを
  leftover の検査対象に加え、作られた場合は結果に記録する（消さない。Samba の状態 DB のため）。
- staged の場所: C-1 の staged tree（`/etc/samba/.sinter-vtree.*/smb.conf`）。`.sinter-*` は include の対象にならない
  （include は絶対パスのリテラルだけで glob が無い）。

### 11.2 構文検証と実際の反映の違い

testparm は設定を読めるかを見るだけで、パスの存在・権限・SELinux のラベル・待ち受けの変化・既存の接続の状態は見ない
（実測: 存在しない共有パスで rc 0）。実際の反映は §14 の probe と §15・§16 の事前確認で補う。

### 11.3 実効値の照会（C-12）

§9.2 の 2。照会も validator（product のコードを root で実行する）なので、apply、mutation permit、staged の候補に限る。

## 12. smbd のプロセスモデル（実測 + 文書）

- 親 smbd（pidfile の PID = `MainPID`）+ `smbd-notifyd`、`smbd-cleanupd`（子）+ クライアントごとの fork
  （**実測**、6 OS。EL の pidfile は `/run/smbd.pid`、Ubuntu は `/run/samba/smbd.pid`）。nmbd は別の unit。
- `systemctl reload`（EL `smb`、Ubuntu `smbd`。`ExecReload=/bin/kill -HUP $MAINPID`）: 親・子の PID は変わらない、`InvocationID` も同じ、既定の
  ログ量では `log.smbd` に何も書かれない（**実測**）。
- **設定ファイルの変更は reload なしで新しい接続に効く**: 共有を足しただけ（reload なし）で、直後の `smbclient -L` に出た
  （**実測**）。つまり Samba では **公開 = 新しい接続への反映** であり、公開前の検証（§11）が最も重要な安全網になる。
- 読めない設定（`[broken`）を公開して reload しても smbd は動き続け、共有一覧は前の内容のままだった（**実測**: 読み込みに
  失敗した設定を採らず、直前の設定を使い続けると解釈。内部の判断は NOT VERIFIED）。
- 既存のクライアント接続（子プロセス）への影響: reload で接続は切れない（文書）。各子は設定の変更を検知して読み直す（文書、
  時機は NOT VERIFIED）。共有を消しても接続中の tree connect がいつ切れるかは NOT VERIFIED。restart は全接続を切る。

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
- loopback の匿名の共有一覧（`smbclient -L //127.0.0.1 -N -g`）は、読める新しい設定の共有を即座に示し、読めない設定のときは
  前の一覧のままだった（実測）。

### 14.2 `probe.smb_share_list@1`（C-13、Core）

handler（reload）の後、deadline（≤ 30 s）まで:

1. unit が `active/running`、`MainPID` = 前と同じ（名前 `smbd`）、`InvocationID` が同じ（C-6 の読み取り）。違えば
   `reload_failed`。
2. Core 固定の argv `/usr/bin/smbclient -L //127.0.0.1 -N -g`（`env -i`、出力は 64 KiB 上限、`Disk|名前|コメント` の行だけを
   厳密に解析、コメントは比較に使わない。EL の smbclient は `Anonymous login successful` を出す = 実測。`Disk|`・`IPC|`・
   `Printer|` 以外の行は無視）で、この run で **追加・変更した browseable な Sinter の共有がすべて現れ、
   削除した共有が現れない**。満たせば成功。現れない → `reload_not_effective`。接続できない・匿名の列挙が拒否された・
   解析できない → `reload_unknown`（成功にしない）。
3. browseable でない共有、パラメータだけの変更（`read only` 等）は 2 で確かめられない。OD-S8 の推奨: その場合は
   「一覧の取得に成功し、一覧の Disk の共有の集合が候補の browseable な共有の集合（管理外を含む）と一致する」ことを
   読み込みの確認とし、パラメータの効果は apply の照会（§9.2、公開前）で確かめた値に頼る。結果には「パラメータの効果は
   接続では確認していない」と注記する。読めない設定を smbd が採らなかった場合は前の一覧が残り、集合が一致しなくなる
   （実測 §12）ので、共有の集合が変わる変更ではこの条件で「公開したが読み込まれていない」を検出できる。**共有の集合が
   変わらない変更（パラメータだけ、browseable でない共有だけ）では一致は読み込みの証拠にならない**ため、結果は
   「部分確認」の注記つきの成功になる（残余リスクとして記録）。OD-S8 で (b) を選べば、その場合は `reload_unknown`。
4. 前提: `smbclient` の存在（EL `samba-client`、Ubuntu `smbclient`。§20）、loopback で smbd が待ち受けること
   （`interfaces` を管理外で絞っていれば不可）、匿名の列挙（`restrict anonymous = 2` で不可）。前提を満たさないホストでは
   plan / apply で拒否（`os_unsupported` ではなく `path_refused: probe prerequisites`）するか、`reload_unknown` で失敗にする。
   推奨: plan で前提を確かめ、満たさなければ公開しない（fail closed、案内つき）。
5. 「公開したが読み込まれていない」の検出（OD-C9、後の plan / audit）: 読み取りだけで smbd に問い合わせることになる（一覧は
   ネットワークの接続で、副作用は `log.smbd` 等への記録程度、NOT VERIFIED）。plan / audit で実行してよいかは OD-S9。推奨:
   後の plan / audit では実行せず、ファイルの比較だけを行い「Samba は新しい接続で設定を読み直す」性質（実測）に基づき
   注記を出す。apply の probe は上記のとおり。

## 15. 共有パスの権限・symlink・危険なパス

- `path` は `path_under(share_root)`（プロファイルの値。初期案 `/srv/samba`。OD-S2 で他の root を許すか決める）。root 自体は不可。
- plan / apply の読み取りの事前確認（変更しない）: パスが存在するディレクトリ、全成分が symlink でない（fd walk、既存の
  trusted-parent の規則）、所有者・mode を記録。other の書き込みビットがあり sticky が無い書き込み共有は拒否。存在しない
  パスは拒否（smbd は共有を一覧に出すが接続で失敗する。testparm は rc 0 = 実測）。
- `wide links = no` を固定、`follow symlinks = yes`（共有内の symlink は共有の外へ出られない。Samba の既定と同じ。文書）。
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
  案内文: 運用者が `semanage fcontext -a -t samba_share_t '<path>(/.*)?'` と `restorecon -R <path>` を実行する。
- 設定ファイル（`/etc/samba/smb.conf`）のラベルは既存の公開後の検査（§6.5、置き換えでは pre-image の完全なラベル）。
- 測定: EL の 4 つで同じ結果（§20.1）。
- Ubuntu: AppArmor は有効、`aa-status` に smbd の profile は無かった（**実測**、Ubuntu 24.04 / 26.04。`/etc/apparmor.d/samba` ディレクトリは
  ある）。共有パスの制約は無い前提だが、profile が入った場合の挙動は NOT VERIFIED（plan で profile の有無を読み取りで報告）。

## 17. 設定変更失敗時の復元（OD-P4）

- 復元の単位: その run で handler（reload）を notify した公開すべて（`smb.conf` 1 ファイル。include 先は Sinter が書かない）。
  `RestorePlan`（pre-image = 公開前の `smb.conf` のバイトと完全なメタデータ・ラベル、コントローラのメモリだけ）。
- 復元の条件と流れ: §6.3 手順 11 のとおり（live が Sinter の公開した状態のままか再確認、前の設定を staged で検証、公開、検証、
  もう一度 reload + probe）。結果は常に `failed` のまま、理由に `restored` 等。
- Samba 固有の注意: 公開の時点で新しい接続には新しい設定が効く（§12）。したがって「reload の失敗」より前に影響は出ている。
  復元も公開の時点で効く。plan / 結果の文はこれを明記する。
- smbd が停止した場合（reload で停止する事象は M0 では起きなかった = 測定範囲では NOT OBSERVED）: C-8 の条件で一度だけ start、
  満たさなければ `needs_start`（start 操作はカタログ、trust file で任意）。
- データ（共有ディレクトリ、passdb、registry、ロック DB）は復元しない（対象外）。

## 18. AB1 との整合

- `samba.share` / `samba.global` は config 型の資源として `applied_digest`（評価後の `with`、型、凍結識別子、plugin origin）で
  拘束される（`src/approved_plan.rs` `frozen_part`、`Engine::applied_body`）。承認の形式は変えない。
- M3 の候補は live の `smb.conf`（管理外の部分）に依存する。管理外の部分は「観測状態」で AB1 は拘束しない。承認の後に管理外の
  部分が変わった場合、apply は自分の観測で候補を作り直し、静的検査・照会・testparm を再び通す（承認の時の diff と違う
  バイトが公開されうる）。観測状態の拘束（例: 編集元の SHA-256 を applied body に入れる）は承認の形式の変更になるため、
  この設計では行わず OD-S6 として Owner に出す。
- Tunnel / MCP はプラグイン資源を拒否したまま。プラグインの承認の component（plugin-platform §8.4）は有効にしない。

## 19. plan / audit / MCP の副作用の禁止

- plan / audit がすること: held-descriptor reader での `smb.conf`・include 先・環境ファイルの読み取り、`systemctl show`、`ps`、
  共有パスの `stat`・ラベルの読み取り、`getsebool`（読み取り）、利用者共有のディレクトリの一覧。
- plan / audit がしないこと: `testparm`（validator・照会）、`smbcontrol`（メッセージを送る）、`smbclient`（接続。OD-S9）、reload、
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
| testparm の副作用 | `/var/lib/samba/registry.tdb` が作られた（実、ケースの特定は NV） | 同（実） | なし（実） | なし（実） | NV |
| PID ファイル | `/run/smbd.pid`（実） | 同（実） | `/run/samba/smbd.pid`（実） | 同（実） | 文 |
| ログ | `/var/log/samba/log.smbd`（実） | 同（実） | 同（実） | 同（実） | 文 |
| 環境ファイル | `EnvironmentFile=-/etc/sysconfig/samba`、`SMBDOPTIONS=""`（実） | 同（実） | `-/etc/default/samba`（ファイルなし）、unit に `Environment=SMBDOPTIONS=`（実） | 同（実） | 文 |
| unit | `Type=notify`、`ExecReload=/bin/kill -HUP $MAINPID`、`Restart=no`、drop-in なし（実） | 同（実） | 同 + `ExecCondition`（is-configured）（実） | 同 + `ExecStartPre=/usr/share/samba/update-apparmor-samba-profile`（実） | 文 |
| SELinux / AppArmor | enforcing。`/etc/samba` = `samba_etc_t`、新しい `/srv/x` = `var_t`、boolean の既定はすべて off、`var_t` の共有は匿名で中身が見えない（エラーなし）、`samba_share_t` で見える（実） | 同（実） | AppArmor 有効、smbd の profile は読み込まれていない（実） | 同（実）。unit が起動前に profile 更新の helper を実行（実、挙動は NV） | NV |
| 導入直後の状態 | smb / nmb とも inactive・disabled（実） | 同（実） | smbd・nmbd が active・enabled、0.0.0.0 / [::] の 139・445 で待ち受け（実） | smbd active・enabled、nmbd inactive・enabled（実） | 文（EL と同じ見込み） |
| reload | PID・子・`InvocationID` 不変、既定のログに記録なし、新しい共有が一覧に出る（実） | 同（実） | 同（実） | 同（実） | NV |
| reload なしの反映 | 設定ファイルの変更が直後の新しい接続に効く（実） | 同（実） | 同（実） | 同（実） | NV |
| 読めない設定 + reload | 動作を続け、前の一覧のまま（実） | 同（実） | 同（実） | 同（実） | NV |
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
| S-U5 | フィールドの検証: 名前・パス（`share_root` の外、`%`、空白）、`read_only: false` で利用者の限定なし、`guest_ok` + 書き込み、mask の上限、`root` の利用者、SMB1 |
| S-U6 | 実効値の照会（C-12）の判定: 期待値と違う（`[global]` の `force user`、include で差し込まれた `guest ok`）→ `validation_failed`、公開なし。slot に Core が生成しない値を入れられない |
| S-U7 | probe（C-13）: 一覧に現れる → 成功、現れない → `reload_not_effective`、接続不可・解析不可 → `reload_unknown`、PID / `InvocationID` の変化 → `reload_failed` |
| S-U8 | 復旧: OD-P4 の各分岐（`restored`、`restore_failed`、`restore_not_attempted`）、第三者の変更があれば復元しない |
| S-U9 | plan / audit で validator・照会・`smbclient`・`smbcontrol`・reload を実行しない（FakeTarget のコマンド記録で 0 回） |
| S-U10 | `state: absent` で共有ディレクトリへの操作が 0 回（FakeTarget の記録）、結果の文に「データは削除しない」 |

### 21.2 実機（登録前の測定と受入）

共有 Windows ホストの使い捨てゲスト（x86_64 native、各 run でディスクを作り直す、外部へ待ち受けを出さないガード付き）。
登録する OS ごとに: 導入、`samba.share` の追加・変更・削除、匿名の読み取りの可否（loopback）、SELinux の拒否（EL）、
照会の argv と出力の形、probe、復旧（壊した設定を公開した場合の振る舞い）を記録する。aarch64 は別の承認まで NOT VERIFIED。

### 21.3 WA-01〜WA-10 との対応

| WA | Samba での試験 |
|---|---|
| WA-01 導入と既定 | `samba.install` 後の unit 状態・待ち受け・既定の共有（実機） |
| WA-02 冪等 | 同じ入力の 2 回目で公開・reload が 0 回（FT + 実機） |
| WA-03 管理外の保持 | 既定ファイルの全バイト保持、印の無い共有・キーの保持（FT + 実機） |
| WA-04 検証の失敗 | testparm rc 1 の候補（閉じない見出しは renderer が作らないので FT で注入）、照会の不一致 → 公開なし（FT + 実機） |
| WA-05 反映の確認 | probe の成功、`reload_not_effective`（FT）（実機では読めない設定は検証で止まるため FT） |
| WA-06 復旧 | OD-P4 の分岐（FT）、実機は 1 ケース（第三者が壊した場合の `restore_not_attempted` ではなく、probe の失敗を注入した復元） |
| WA-07 SELinux | 型の違う共有ディレクトリの拒否、Sinter がラベル・boolean を変えない（実機 EL） |
| WA-08 失敗の 12 シナリオ | §21.4 |
| WA-09 plan / audit の副作用なし | コマンドの記録 + ファイルの mtime（FT + 実機） |
| WA-10 競合 | 公開直前の live の変更（再確認で拒否）、validator の後の include 先の変更（残余リスクとして記録）（FT） |

### 21.4 WA-08 の 12 シナリオ

1 構文の誤り（FT。renderer が作らない形を注入）/ 2 意味の拒否（照会の不一致、FT + 実機）/ 3 reload の失敗（unit 停止の注入、FT）/
4 公開したが読み込まれていない（一覧に現れない、FT。実機では Samba が新しい接続で読み直すため再現手段は NOT VERIFIED）/
5 復旧成功（FT + 実機 1 件）/ 6 復旧失敗・不明（FT）/ 7 第三者の変更（FT + 実機）/ 8 失敗後の再 apply（FT + 実機）/
9 失敗後の audit（FT）/ 10 異常終了（コントローラの中断、FT）/ 11 冪等（実機）/ 12 plan・audit の副作用（FT + 実機）。

## 22. 未決定事項（Owner 判断）

設計者は条件を撤回しない。各項目に選択肢と推奨を示す。

| ID | 論点 | 選択肢 | 推奨 |
|---|---|---|---|
| **OD-P7** | 管理方式（Samba） | (a) M3（`smb.conf` の印つき section）、(b) M1+M2（`/etc/samba/sinter.d/*.conf` を `include =` で読ませる）、(c) M4（全体管理） | **(a)**。(b) は Samba の include に glob が無く共有ごとに include 行が要り、`[global]` の後勝ちの評価も同じ量必要。(c) は既定の `[global]` を失う |
| **OD-P10** | 登録する OS / arch | (a) 実測した OS × x86_64 だけ、(b) 文書の情報で aarch64・RHEL も登録 | **(a)** |
| OD-S1 | renderer の実装 | (a) データ駆動の `config.ini@1`（方言・同義語・固定キーをデータ）、(b) Samba 専用の Rust renderer（Nginx / Apache と同じ形） | **(a)**（ADR 0008 Decision 2。MariaDB の M1 でも使える） |
| OD-S2 | 共有ディレクトリの root と作成 | (a) `share_root` = `/srv/samba` 固定、作成は利用者が built-in `directory` で、(b) root をプロファイルで複数、(c) プラグインが作成 | **(a)**。(c) は「再帰的な権限変更をしない」と境界が曖昧になる |
| OD-S3 | 既存の手書きの共有・キーの取り込み（adopt） | (a) しない（拒否 + 案内）、(b) 明示の `adopt: true` で印を付ける | **(a)**（初期版） |
| OD-S4 | ゲストの書き込み | (a) 不可、(b) `allow_guest_write: true` の明示 + 高リスクの印 | **(a)** |
| OD-S5 | restart 類のキー（`interfaces`、`bind interfaces only`、`smb ports`） | (a) 初期版から外す、(b) restart の handler を追加（全接続が切れる。plan で明示） | **(a)**（reload で変わらないことを実測） |
| OD-S6 | AB1 で観測状態（管理外の部分）を拘束するか | (a) 拘束しない（承認形式は変えない）、(b) 編集元の SHA-256 を拘束（**承認形式の変更 = Owner 決定事項**） | **(a)**（`squid-config-directive.md` OD-Q7 と同じ） |
| OD-S7 | 利用者共有（usershares）がある場合 | (a) 報告だけ、(b) 拒否、(c) `usershare max shares = 0` を既定で書く | **(a)**（`samba.global` で 0 を選べる） |
| OD-S8 | 一覧で確かめられない変更（browseable でない共有、パラメータだけの変更）の probe | (a) 照会 + 一覧の一致を条件に成功（注記つき）、(b) `reload_unknown`（失敗） | **(a)**（§14.2 の 3） |
| OD-S9 | 後の plan / audit で smbd に問い合わせるか | (a) しない（ファイルの比較と注記だけ）、(b) loopback の一覧を読む（接続の副作用の評価が必要） | **(a)** |
| OD-S10 | SELinux の許可する型・boolean | (a) `samba_share_t` だけ、(b) 読み取り専用に `public_content_t` / `public_content_rw_t` も、(c) `samba_export_all_ro/rw` が on なら任意の型 | **(a)**（最小。(b)(c) は EL の実測後に追加を判断） |
| OD-S11（新） | probe の前提（loopback の待ち受け、匿名の列挙、`smbclient`） | (a) plan で前提を確認し、満たさなければ公開しない、(b) 認証つきの列挙（秘密の経路が要る = V3 と同時） | **(a)** |
| OD-S12（新） | 照会（C-12、validator の照会型）を Core の新しい class として承認するか | (a) 承認（閉じた typed slot）、(b) 照会なし = 固定キーで打ち消せないキー（`force user` 等）が `[global]` にあれば静的評価だけで拒否 | **(a)**。(b) は Samba の解釈（同義語・合流）を Sinter が再実装することになり誤りやすい。(b) でも安全側には倒せる（拒否が増える） |
| OD-S13（新） | EL の既定の存在しない include（`/etc/samba/usershares.conf`） | (a) プロファイルの閉じた一覧にあるものだけ「存在しない間は空」として評価、(b) 拒否（運用者が行を消す）、(c) `conf_root` の下の存在しない include はすべて空として評価 | **(a)**。(c) は後から置かれたファイルで共有が変わる経路を広げる |

## 23. 工数と依存

| 項目 | 工数の目安（人日） |
|---|---|
| C-1 `publish.main@1`（Squid と共有） | 1.5〜2 |
| C-10 `config.ini@1`（方言データ、塊の編集、fuzz） | 3〜4 |
| C-11 include の解決 | 1〜1.5 |
| C-12 照会型 validator | 1.5〜2 |
| C-6 / C-8（Squid と共有） | 1.5〜2 |
| C-13 probe、C-14 SELinux の事前確認 | 2〜2.5 |
| プラグインのデータ（型、カタログ、プロファイル、trust、fixture、文書） | 2〜3 |
| FakeTarget の試験（§21.1、WA-08） | 2〜3 |
| 実機（OS ごとの測定と受入） | 2〜3 |
| 独立監査と修正 | 2〜3 |
| **合計** | **およそ 19〜26 人日**（既存計画の 5〜7 人日より大きい。共有部品を Squid 側で数えれば 16〜22） |

依存: OD-P7・OD-P10・OD-S1・OD-S12 の決定 → C-1・C-6・C-8（Squid と共有、先に着手する側）→ C-10〜C-14 → データ → 実機。
AB1・OD-P4・§6.9 の検出は既存のまま（承認形式は変えない）。ユーザー・passdb（V3 の秘密の経路）には依存しない。
