# v1.19.0 構想記録 H: Sinter Cloud / Runner / Web・WASM / Wisp・Relay

> **構想記録。実装・外部サービス契約・クラウドリソース作成・課金は行わない。採用未決定。**

- 状態: **CONCEPT — 設計前の構想記録。採用未決定、未承認、未監査。** 2026-12-15 作成（r1）。
- 本書は製品コード、CLI、出力、exit code、recipe 形式、承認方式、既存 ADR の決定を一切変更しない。
  本書の記述を根拠に実装・契約・リソース作成・課金・公開を始めてはならない。採用には Owner の判断と、
  段階ごとの設計・独立監査が別途必要である（§9）。
- 本書の事実（「確認済み」）は、作業ツリーのソースと公開文書を読んで確かめたものに限る。ビルド、
  実測、PoC は一切行っていない。WASM へのビルド可否、外部ライブラリの挙動、性能、費用は
  すべて **未検証（仮定）** であり、§12 に区別して列挙する。
- 用語: 本書の「Runner」は H-2 の現地実行コンポーネント（仮称 **Site Runner**）を指す。既存の
  `sinter runner`（ADR 0005、承認済み実行。`src/operate/runner.rs`）とは別物であり、名前の衝突は
  §4.1 と §11 Q-1 で扱う。

目次: 1 目的と範囲 · 2 現状コードの事実 · 3 H-1 Sinter Cloud · 4 H-2 Runner · 5 H-3 Web/WASM ·
6 H-4 Wisp/Relay · 7 H-5 実行モードと事業 · 8 H-6 独立性 · 9 ロードマップ · 10 脅威モデル要約 ·
11 Owner への未決事項 · 12 検証状態 · 13 非目標 · 14 参照

## 1. 目的と範囲

Sinter は agentless な構成管理 CLI である（`Cargo.toml` の `description`）。本書は、その CLI を核に
次の将来像を検討するための材料を一か所にまとめる。

- **H-1 Sinter Cloud**: Terraform Cloud に近い、Web UI 付きの構成管理サービス（SaaS と self-hosted）。
- **H-2 Runner**: 管理対象のある現地で動き、外向き接続だけで指示を受けて結果を返す実行コンポーネント。
- **H-3 Web/WASM**: ブラウザ内での Recipe 編集・検証・plan/audit、将来は apply。
- **H-4 Wisp/Relay**: ブラウザから SSH するための TCP 多重化中継と、その安全性。
- **H-5 実行モードと事業**: 3 つの実行場所の使い分けと、価格を下げる要因。
- **H-6 独立性とロードマップ**: AI・特定事業者に依存しないことと、段階案。

設計方針（構想段階の前提。採用時に再確認する）:

1. CLI 単体・オフラインで今と同じに動くことを最優先する。Cloud/Runner/WASM は CLI の外側に足すもので、
   CLI の挙動を変える前提にしない。
2. 既存 CLI とコードを共有する。plan/apply/audit の意味論（engine, model, 変更記録, 承認ダイジェスト）を
   二重実装しない。
3. SSH 秘密鍵と secrets は、管理者が置いた場所（現地の Runner か、利用者のブラウザ）から出さない。
   Cloud と Relay は SSH 秘密鍵も SSH 平文も持たない設計を目標にする。
4. 権限はトンネルやネットワーク経路からは生まれない（ADR 0005 §2 の原則を引き継ぐ）。
5. OSS と self-hosting の独立性を保つ。SaaS 専用機能で CLI 利用者を囲い込まない。

## 2. 現状コードの事実（2026-12-15、本ブランチの作業ツリーで確認）

以下は `work/v1.19.0-h-cloud` の作業ツリーのファイルを読んで確認した事実である（ビルドはしていない）。

### 2.1 クレート構成と依存

- ルートの `Cargo.toml`: 単一パッケージ `sinter`（`src/main.rs` の bin と `src/lib.rs` の lib）。
  通常依存は `serde`, `serde_json`, `toml`, `saphyr-parser`, `ssh2`, `libssh2-sys`, `clap`, `sha2`,
  `libc`, `tempfile`, `age`（`=0.13.0`, default features なし, `armor` と `legacy`）, `zeroize`。
  **非同期ランタイム（tokio 等）、HTTP クライアント、TLS ライブラリはルートクレートに無い。**
- `[patch.crates-io]` で `libssh2-sys` を `vendor/libssh2-sys` に差し替えている。理由は
  終了状態の取り違え（報告されない exit、矛盾する二重報告、読めない signal を成功扱いしない）を
  防ぐ Sinter パッチ（`vendor/libssh2-sys/SINTER-PATCH.md`）。`vendor/libssh2-sys/Cargo.toml` によれば
  unix では `openssl-sys` と `libz-sys` に依存し、`build.rs` は同梱の libssh2 C ソースを OpenSSL
  バックエンドでビルドする（`LIBSSH2_OPENSSL`）。`Cargo.lock` では `openssl-sys 0.9.117`,
  `libz-sys 1.1.33`, `ssh2 0.9.6`, `scrypt 0.12.0`, `getrandom 0.4.3` 等が解決されている。
- `gateway/` は別クレート `sinter-gateway`（`publish = false`）。`tokio`, `axum`, `rusqlite`
  （bundled）, `reqwest`（rustls）, `jsonwebtoken`（`aws_lc_rs`）, `tracing` を使う。バイナリは
  `sinter-gateway` と `sinter-bridge`（`gateway/Cargo.toml`）。

### 2.2 SSH の実装

- SSH は **libssh2（`ssh2` クレート）によるプロセス内実装**であり、OpenSSH の `ssh` をサブプロセスで
  起動して接続するのではない。`src/executor.rs` の `SshExecutor::connect` が
  `std::net::TcpStream` を張り（`connect_tcp_bounded`、DNS 解決もここ）、`ssh2::Session` に渡し、
  アルゴリズム方針の適用 → handshake → known_hosts による host key 検証（`verify_host_key`,
  `load_known_hosts`）→ ssh-agent または鍵ファイルでの公開鍵認証（パスフレーズは扱わない）を行う。
  開始前に patched libssh2 であることを要求する（`require_patched_libssh2`）。
- 実行経路は `enum Executor { Local, Ssh, Fake }`（`src/executor.rs`）。`Fake` はテスト専用の
  スクリプト化された対象で、CLI からは構築されない。
- OpenSSH は **設定の評価だけ**に使う: `src/sshconfig.rs` が `ssh -G <host>` を実行して
  `HostName`/`User`/`Port`/`IdentityFile` 等を継承する。`ProxyJump`/`ProxyCommand` は fail closed で拒否、
  `StrictHostKeyChecking` 等は継承しない（Sinter の方針が優先）。
- 承認済み実行（ADR 0005）の `src/operate/runner.rs` は到達手段を `trait Connector`
  （`options`, `check_pin`）で抽象化しており、本番は `SshConnector`。

### 2.3 外部コマンド

`Command::new` の呼び出し先（テストを除く。`src/` を grep）:

| 呼び出し先 | 場所 | 用途 |
|---|---|---|
| `/bin/sh` | `src/executor.rs` | `LocalExecutor`（ローカル対象） |
| `/usr/bin/getent` | `src/executor.rs` | ローカルの HOME 解決 |
| `ssh` | `src/sshconfig.rs` | `ssh -G`（設定評価のみ、接続しない） |
| `/usr/bin/ssh-keygen` | `src/operate/sshsig.rs`（パスは `src/operate/mod.rs` の `SSH_KEYGEN`） | 承認・取消の SSHSIG 署名/検証（`-Y sign`/`-Y verify`） |
| `/usr/bin/ssh` | `src/operate/sshsig.rs`（`openssh_version`） | `ssh -V` で OpenSSH の版を確認（接続しない） |
| `/usr/bin/git` | `src/skills/git.rs` | Skills の固定 commit 取得（隔離設定） |
| `systemctl` | `src/serve_profiles.rs` | tunnel プロファイルの systemd 操作 |
| OpenAI `tunnel-client` | `src/serve.rs`, `src/serve_setup.rs` | `sinter serve` の起動対象 |
| `/usr/bin/chown` 等 | `src/operate/init.rs` | `sinter runner init` |

加えて、管理対象側では engine が組み立てたコマンドを SSH の exec チャネル（またはローカルの
`/bin/sh`）で実行する。`src/fsstage.sh`, `src/fsbackup.sh`, `src/fsvtree.sh` のような対象側
シェル断片がある。つまり **対象側の契約は「POSIX シェルと OS の標準ツール」**であり、ブラウザや
Cloud 側でこれを置き換える必要はない（対象は常に本物のホスト）。

### 2.4 ファイルシステム・OS 依存・スレッド

- `std::fs` を使う主なモジュール: `engine.rs`, `model.rs`（`canonicalize` 等）, `inventory.rs`,
  `targets.rs`, `document.rs`, `varsfile.rs`, `facts.rs`, `audit.rs`, `bundle.rs`, `project.rs`,
  `secrets.rs`, `mcp.rs`, `risk/engine.rs`。`std::os::unix`/`libc` を使うファイルは約 30
  （`operate/fsx.rs` の descriptor ベース操作、`securefile.rs`, `secrets.rs`, `serve.rs` 等）。
- `std::thread` を使う非テストコード: `executor.rs`（出力読み取り）, `progress*.rs`,
  `package_progress.rs`, `collect.rs`, `mcp.rs`, `serve*.rs`, `sshconfig.rs`, `skills/git.rs`,
  `operate/runner.rs` 等。`expressions.rs` はテスト内のみ。
- I/O・プロセス・ネットワーク・unix 依存の **いずれも grep に現れない** ファイルの例（純計算に近い候補）:
  `varschema.rs`, `varsresolve.rs`, `canonical.rs`, `diff.rs`, `ir.rs`, `yaml.rs`, `toml_front.rs`,
  `value.rs`, `result.rs`, `output.rs`, `platform.rs`, `plugin/mod.rs`, 各リソースの宣言側
  （`sysctl.rs`, `timer.rs`, `locale.rs`, `hostname.rs`, `dnf_repository.rs` 等）, `approval_snapshot.rs`。
  ただし grep は「直接の使用が無い」ことしか示さず、依存先経由で I/O に触れるかは未確認。

### 2.5 暗号

- secrets: `age`（標準 age 形式、passphrase KDF は scrypt。`Cargo.toml` のコメントと
  `[profile.dev.package.scrypt]`）, `zeroize`。
- ダイジェスト: `sha2`。承認ダイジェスト v2 は鍵なし SHA-256（`src/operate/mod.rs`）。
- 承認署名: OpenSSH SSHSIG を Sinter が厳密に解析し、暗号検証は `ssh-keygen -Y verify` に委ねる
  （`src/operate/sshsig.rs`。RSA と CA は拒否、Ed25519/ECDSA/`sk-*`）。
- SSH の暗号は libssh2 + OpenSSL（§2.1）。
- gateway: `jsonwebtoken`（aws-lc-rs）, `reqwest`（rustls）。

### 2.6 既存の MCP・tunnel・gateway・承認済み実行

| 機能 | 場所 | 要点 |
|---|---|---|
| `sinter mcp` | `src/mcp.rs`, `src/mcp_modern.rs` | stdio の MCP サーバ。読み取り系ツール |
| `sinter serve` | `src/serve.rs`, `src/serve_profiles.rs`, `src/serve_setup.rs`, ADR 0002, ADR 0007 | OpenAI の `tunnel-client` を起動するだけの前景ランチャ。listener も HTTP クライアントも持たない |
| tunnel apply（W1/W2） | `src/operate/`（`request`, `approve`, `runner`, `ledger`, `hostlock`, `sshsig`）, ADR 0005 | tunnel 側は request を書くだけ。承認は SSHSIG、`sinter runner` が署名検証・単回使用 claim・全ホスト read-only 再 plan・一致時のみ apply。中断した run は `indeterminate` とし再実行しない |
| Gateway / bridge | `gateway/`, `gateway/docs/PRODUCTION_DEPLOYMENT.md`, `gateway/docs/PUBLIC_CHATGPT_PLUGIN_FREEZE.md` | 公開 MCP Gateway と、利用者側で外向き HTTPS long-poll する `sinter-bridge`。2026-09-27 から **FROZEN**（中止ではなく一時停止） |

H-2 の Runner にとって特に重要な既存資産:

- `sinter-bridge`（`gateway/src/bridge.rs`）は **外向き HTTPS のみ**、long-poll で仕事を受け、
  固定 argv の子プロセスに渡し、結果を返す。資格情報を argv・子の環境・stdio・ログに出さない、
  redirect 無効、平文 HTTP は loopback かつ明示時のみ、という規則を持つ。ただし **メモリのみで永続キュー無し・
  再起動後の再送無し** で、MCP フレームの中継に限られる。
- ADR 0005 の `sinter runner` は「権限は経路から来ない」「claim を接触より先に永続化」「中断は
  `indeterminate` で再実行しない」「host lock（ADR 0007）」を既に実装している。Site Runner の
  二重実行・再接続設計はこれを土台にできる。

## 3. H-1 Sinter Cloud（構成管理サービス）

### 3.1 位置付け

Terraform Cloud が Terraform CLI の実行・状態・承認・履歴を Web 側で管理するのに近い形で、
Sinter CLI の recipe・inventory・plan/apply/audit・承認・履歴を Web で扱うサービスを想定する。
Sinter は state file を持たない（ADR 0006 の方針）ため、Cloud の中心は「状態」ではなく
**plan・承認・実行記録・audit 結果・drift の履歴**である。

### 3.2 機能候補

| 機能 | 構想 | CLI との関係 |
|---|---|---|
| Web UI | recipe/bundle/inventory の閲覧・編集、plan 差分表示、承認、run 履歴、drift 一覧 | 表示形式は既存 JSON 出力（`sinter-*/N` スキーマ）を正とする |
| Recipe / Git | Git リポジトリを recipe の正本とし、固定 commit SHA で run を作る | Skills の「固定 SHA を隔離取得」（`src/skills/git.rs`）の考え方を流用 |
| Inventory | 管理対象の一覧。サイト（Runner）ごとに所属 | 既存 inventory/targets 形式をそのまま保存 |
| plan / apply / audit | 実行は原則 Runner（§4）かブラウザ（§5）。Cloud は指示と記録 | 同じ engine の出力を記録するだけ。意味論は CLI と同一 |
| 承認 | plan の変更記録ダイジェストに署名した承認だけが apply を許す | ADR 0005 の承認本文・ダイジェスト v2・SSHSIG を再利用する案（§3.4） |
| 定期実行 | audit/plan の定期実行（drift 検出） | Runner 側のスケジュールで実行し、Cloud は結果を受けるだけでもよい |
| drift | audit・plan の結果から「宣言と実機の差」を時系列で表示 | 既存 audit の結果分類をそのまま使う |
| 履歴・監査証跡 | 誰が何を要求・承認・実行し、結果がどうだったか | 既存のハッシュ連鎖 ledger（`src/operate/ledger.rs`）の形式を参考 |
| 複数サイト | サイト = Runner の集合 + inventory | 一つのテナントが複数サイトを持つ |
| RBAC | 閲覧者・要求者・承認者・管理者・監査者 | ADR 0005 の accounts 分離、ADR 0007 のプロファイル別権限を参考 |
| マルチテナント | テナント間でデータ・Runner・鍵を完全分離 | §10 の脅威 T-07 |
| API | UI と同じ機能を API で | CLI から Cloud を使うのは任意（CLI 単体動作は不変） |
| SaaS / self-hosted | 同一コードで両方を出す | self-hosted は単一テナント・単一バイナリを最小形とする案 |

### 3.3 コード共有の方針（案）

- ルートクレートを「純計算のコア」と「I/O を持つ CLI」に分ける（§9 Step 1–2）。Cloud・Runner・WASM は
  コアを共有し、plan/apply/audit の判定ロジックを別言語や別実装で持たない。
- Cloud のサーバ側は `gateway/` の構成（axum, SQLite, OAuth リソースサーバ、rate limit、所有権バインド、
  期限・重複・取消の状態機械）を参考にできる。ただし gateway は FROZEN であり、ChatGPT/OAuth 前提の
  部分は Cloud に持ち込まない（§8）。流用するかは §11 Q-6。
- Cloud が SSH 秘密鍵を保持する「cloud 側実行」は、原則として **管理対象が公開されている場合の任意機能**
  に限る案とする（§7）。既定は Runner 実行。

### 3.4 承認の扱い（案）

- 承認の対象は「Cloud 上の表示」ではなく、**Runner が実行前に再計算できるダイジェスト**であるべき。
  ADR 0005 の方式（承認本文の SHA-256 に承認者が SSHSIG で署名し、runner が `allowed_signers` で検証、
  全ホストを read-only で再 plan して一致した時だけ apply）を Site Runner にそのまま持ち込めば、
  Cloud が侵害されても **署名鍵を持たない Cloud には apply を作れない**。
- ブラウザで署名する場合、SSHSIG の生成をブラウザ内でどう行うか（WebAuthn の `sk-*` 鍵、
  ローカルの ssh-agent 連携、別端末の CLI で署名）は未決（§11 Q-4）。

## 4. H-2 Runner（現地実行コンポーネント）

### 4.1 名前

既存 `sinter runner` と衝突するため、本書では **Site Runner** と呼ぶ。実装上は既存 `sinter runner`
（承認済み snapshot を実行する）を内部で使い、その前段に「Cloud と外向きに通信して snapshot と結果を
やり取りする部分」を足す形が自然である（案）。

### 4.2 要件

| 要件 | 構想 |
|---|---|
| 外向き接続のみ | Runner は Cloud（または Relay）へ HTTPS/WebSocket で外向きに接続する。受信ポートを開けない。`sinter-bridge` の long-poll と同じ向き |
| 管理対象を公開しない | 管理対象の SSH は現地 LAN 内で Runner から張る。Cloud から対象へ経路を作らない |
| 秘密は現地に留める | SSH 秘密鍵、`age` の identity、secrets の平文は Runner ホストから出さない。Cloud に送るのは公開結果（redact 済み）だけ（既存 runner の「public result と full result の分離」を踏襲） |
| 指示を受け結果を返す | 指示 = 署名済み承認 snapshot または read-only ジョブ（audit/plan）。結果 = redact 済み公開結果 + ダイジェスト |
| ブラウザを閉じても継続 | Runner は利用者のブラウザと独立に動く常駐（systemd 等）。ブラウザは要求・承認・閲覧のみ |

### 4.3 切断・再接続・二重実行

- **ジョブ ID と単回使用 claim**: 既存 runner の順序（`used/<digest>` の排他作成と fsync → ledger
  `claimed` → run ディレクトリ → 接触）をそのまま使う。Cloud から同じ snapshot が再送されても、
  Runner 側の claim が二重実行を止める。Cloud 側の「配送済み」フラグには頼らない。
- **再接続**: Runner は再接続時に、未報告の run の最終状態を Cloud へ再送する（結果の再送は冪等）。
  `sinter-bridge` は永続キューを持たないため、この部分は新規設計が要る。
- **中断**: 実行中に Runner が落ちた run は、既存どおり起動時の sweep で `indeterminate` にし、
  **自動再実行しない**。Cloud は `indeterminate` を人に見せ、再 plan からやり直させる。
- **ネットワーク断と apply**: Cloud との接続が切れても、claim 済みの apply は現地で完了まで進め、
  結果をローカルに永続化してから後で報告する（案）。「Cloud 断で即中止」とするかは §11 Q-3。

### 4.4 認証・認可

- Runner の登録: 短命・単回使用の登録トークン（gateway の registration token と同じ形）で
  Runner 固有の資格情報を発行する。資格情報は Runner ホストのファイル権限で保護する。
- Runner → Cloud: 相互認証（mTLS または署名付きトークン）。Runner はテナント ID・サイト ID に束縛。
- Cloud → Runner の指示: **Cloud の認証だけでは apply を許さない**。apply は承認者の署名（§3.4）が
  Runner 側の `allowed_signers` で検証できた時だけ。read-only ジョブ（audit/plan）の許可範囲は
  Runner 側の policy（ADR 0005 の `policy.toml` 相当）で現地管理者が決める。
- 侵害想定: Cloud が完全に侵害されても、攻撃者ができるのは「現地 policy が許す read-only ジョブ」と
  「既存の有効な署名済み承認の再送（claim で止まる）」までに抑える、を目標にする。

### 4.5 分散実行

- 1 サイトに複数 Runner を置く場合、対象ホストごとの排他は既存の host lock（ADR 0007,
  `src/operate/hostlock.rs`）が同一ホスト上の store 間でしか効かない点に注意。複数 Runner ホスト間の
  排他は Cloud 側の割り当て（あるホストは一つの Runner にだけ割り当てる）で行う案。Cloud が排他の
  唯一の根拠になるため、侵害時の二重 apply を Runner 側でどう防ぐかは未決（§11 Q-3）。
- 大量ホストの audit は Runner 間で分割可能。apply は承認単位で一つの Runner に固定する案。

### 4.6 既存 CLI の再利用

- Runner は `sinter` バイナリそのもの（サブコマンド追加）か、`sinter` を固定 argv で起動する薄い
  別バイナリ（`sinter-bridge` 型）のどちらか。後者は CLI 本体に通信コードを入れずに済み、
  「CLI 単体・オフライン」の性質を保ちやすい（案）。§11 Q-2。

## 5. H-3 Web/WASM

### 5.1 狙い

- インストール不要のデモ（ブラウザだけで recipe を書いて検証し、架空の対象で plan を見る）。
- ブラウザ内での recipe 編集、構文検証（`validate`/`explain`）、変数スキーマ検査、plan/audit の表示。
- 将来はブラウザから apply（§6 の Relay 経由 SSH）。ただし「ブラウザを閉じたら止まる」ため、
  継続が必要な作業は Runner へ回す（§7）。
- **WASM で完全な Linux を動かすことは前提にしない。** 必要なのは Sinter のコア（Rust）を
  `wasm32` にビルドすることであり、対象ホストは常に本物の Linux である。

### 5.2 依存の WASM 実現性分類

判定は「`wasm32-unknown-unknown` のブラウザ実行で使えるか」の **見込み**であり、ビルドは未実施（全行 未検証）。

| 分類 | 依存・機能（根拠ファイル） | 見込み | 対応案 |
|---|---|---|---|
| 純 Rust の解析・直列化 | `serde`, `serde_json`, `toml`, `saphyr-parser`, `sha2`, `zeroize` | 可能性高い | そのままコアに入れる |
| 純計算モジュール | `varschema.rs`, `varsresolve.rs`, `canonical.rs`, `diff.rs`, `ir.rs`, `yaml.rs`, `value.rs`, 各リソース宣言側（§2.4） | 可能性高い | コアへ切り出す（間接 I/O の有無は要調査） |
| CLI 引数 | `clap` | 不要 | コアから外す |
| ファイルシステム | `std::fs`（`engine.rs`, `model.rs`, `inventory.rs`, `document.rs`, `bundle.rs`, `project.rs` 等）, `tempfile` | ブラウザでは不可 | 「ファイル読み込み」をトレイト化し、ブラウザでは仮想 FS（メモリ・OPFS 等）から渡す |
| unix 固有 | `libc`, `std::os::unix`（`operate/fsx.rs`, `securefile.rs`, `secrets.rs` 等の権限・descriptor 操作） | 不可 | CLI/Runner 側に残す。ブラウザでは該当機能を提供しない |
| プロセス起動 | `std::process`（§2.3 の全外部コマンド） | 不可 | ブラウザ版では `ssh -G`、`ssh-keygen`、`git`、`systemctl`、`tunnel-client` を使う機能を持たない。代替は個別に設計 |
| OpenSSH 設定 | `ssh -G`（`sshconfig.rs`） | 不可 | ブラウザでは接続パラメータを明示入力のみ |
| SSH | `ssh2` + `libssh2-sys`（C）+ `openssl-sys` + `libz-sys`, `std::net::TcpStream` | 不可（C/OpenSSL とソケット） | 純 Rust の SSH 実装 + 任意のバイト列トランスポート（Wisp 等）が必要。候補の `russh` は wasm32 対応を確認できていない（§12）。Sinter パッチの終了状態意味論（A-D1）を新実装でも満たす必要がある |
| スレッド | `std::thread`（`executor.rs` 他、§2.4） | 既定では不可 | 実行モデルをイベント駆動/async へ。コアは同期の純計算に限定する案 |
| 乱数 | `getrandom`（`age` 等の間接依存） | 条件付き | ブラウザ向けバックエンドの明示設定が要る（未確認） |
| secrets | `age`（armor, legacy）, scrypt | 条件付き | 計算は可能と見込むが、scrypt はブラウザで重い。ブラウザに identity を置くかは §11 Q-5 |
| 承認署名 | `ssh-keygen -Y`（`operate/sshsig.rs`） | 不可 | SSHSIG の生成・検証を純 Rust で実装するか、署名は CLI/Runner に限定（§3.4） |
| 非同期・HTTP | ルートクレートには無い。gateway の `tokio`/`axum`/`reqwest`/`rusqlite` | サーバ側専用 | ブラウザには持ち込まない |

結論（見込み）: validate・explain・変数検査・plan 結果の表示・audit 結果の表示は、I/O の分離さえできれば
ブラウザで成立しうる。**plan 自体（対象の観測）と apply は、SSH をブラウザで動かすか Runner に任せるかの
どちらかが必要**で、前者は §6 の Relay と純 Rust SSH の両方が揃うまで成立しない。

### 5.3 デモ

- 既存の `Executor::Fake`（テスト専用、`fake_host.rs`, `fake_el.rs`, `fakepkg.rs` 等）は「engine から上は
  本番コード」のまま架空の対象を動かす。これを WASM のデモ対象に使えれば、SSH なしで plan の体験を
  出せる（案）。ただし Fake は CLI から構築しない契約であり、デモ用に公開するなら別の明示的な
  入口と表示（「架空の対象」）が必要。

## 6. H-4 Wisp/Relay

### 6.1 参照記事の要約（自分の言葉で）

参照: Zenn の Wisp 解説記事（2026-12-14 公開、URL は §14）。

- ブラウザは HTTP や WebSocket は使えるが、任意の TCP/UDP ソケットは開けない。記事の筆者は
  ブラウザ内で Discord Bot を動かしたい動機からこの制約に当たり、Wisp を見つけた。
- Wisp は、1 本の WebSocket の上に複数の TCP/UDP 接続をストリーム ID で多重化する軽量な中継
  プロトコルである。CONNECT の応答を待たずにデータを送れるので遅延が小さい。中継は運ぶバイト列を
  解釈しない。
- ブラウザ内で TLS を張れば（記事では Rust 製の WASM TLS ライブラリ epoxy-tls を例示）、
  中継サーバは暗号文しか見ない。一方で、接続先のホスト名・ポート（CONNECT の内容や TLS の SNI）は
  中継に見える。
- 一般的な CORS プロキシは TLS を終端するので Bot トークンが見えてしまうが、Wisp + ブラウザ内 TLS
  ならそれを避けられる、という比較をしている。
- Linux カーネルを WebAssembly にした unkernel が、ブラウザ内カーネルの TCP/IP の出口として
  Wisp を使う例も紹介している。
- 記事はセキュリティ（open proxy、宛先制限、認証）についてはほとんど触れていない。

### 6.2 Wisp プロトコル仕様の確認事項（v2 `protocol.md`）

確認済み（§14 の URL を読んだ）:

- パケット = 種別 `uint8` + ストリーム ID `uint32`（クライアントがランダムに選ぶ、little-endian）+ ペイロード。
  ID 0 はハンドシェイク用。
- 種別: `CONNECT`(0x01: ストリーム種別 TCP 0x01 / UDP 0x02、宛先ポート、宛先ホスト名) / `DATA`(0x02) /
  `CONTINUE`(0x03: バッファ残数) / `CLOSE`(0x04: 理由コード) / `INFO`(0x05: 版と拡張、v2)。
- 定義されたストリーム種別は TCP と UDP のみ。端末（terminal）種別は無い。
- フロー制御は TCP ストリームのみ（`CONTINUE`）。UDP は制御なし。
- CLOSE 理由に「予約アドレス・不正ポート」(0x41)、「中継が意図的に遮断」(0x48)、
  「中継が抑制」(0x49)、認証失敗 (0xc0–0xc2) がある。**ただし何を遮断すべきかの基準は仕様に無い。**
- v2 拡張: UDP、パスワード認証、公開鍵認証（Ed25519 のみ、チャレンジ署名）、MOTD、
  ストリーム開通確認。v2 は `Sec-WebSocket-Protocol` がある時のみ。v1 は認証なし。
- DNS 解決は仕様に明記が無いが、ホスト名を受けて中継が接続するため **中継側で解決**すると読める。
- 中継から逆向きに接続する機能（listen・reverse）は **仕様に無い**。中継は CONNECT を受けて外向きに
  接続するだけ。
- 仕様にセキュリティ考慮の節は無く、トランスポート暗号（WSS）やパスワードの保護にも触れていない。
- リポジトリのライセンスは CC-BY-4.0。実装（wisp-js、epoxy-tls/epoxy-server、wisp-server-python、
  wisp-mux 等）は個別ライセンス。

本書で **Wisp に期待しないもの**（仕様に無い、または不十分）: 逆接続、テナント分離、宛先ポリシーの
基準、認可（誰がどの宛先に行けるか）、ログの秘匿、端末。これらはすべて Sinter 側の設計である。

### 6.3 Sinter での使い方（案）

```text
ブラウザ（Sinter コア WASM + 純 Rust SSH + 鍵はブラウザ内）
   │ WSS（Wisp v2 / または独自フレーミング）
   ▼
Relay（Sinter 管理。宛先ポリシー・認証・テナント分離・制限）
   │ ここから先の到達手段は 2 案
   ├─ 案 A: Relay が直接 TCP 接続 → 公開されている管理対象の sshd
   └─ 案 B: Relay ⇄ Site Runner（Runner が外向きに Relay へ接続済み）→ Runner が LAN 内の sshd へ TCP
```

- **Relay は SSH 秘密鍵も SSH 平文も持たない**: SSH のハンドシェイク・認証・暗号化はブラウザ内で終わり、
  Relay は SSH の暗号文バイト列を運ぶだけ。これは記事のブラウザ内 TLS と同じ構造である。
- **host key 検証はブラウザ内で必須**: Relay は中間者になれる位置にいるため、known_hosts 相当の
  固定（既存の `verify_host_key` と同じ「事前登録済み鍵のみ」方針）をブラウザ側で行わない限り、
  「Relay が SSH 平文を見ない」は成立しない。初回接続時の鍵登録（TOFU）は既存方針どおり認めない。
- **案 B の意味**: Wisp には逆接続が無いので、管理対象を公開せずにブラウザから届かせるには、
  Runner が外向きに Relay へ接続して「Runner 経由で LAN 内の指定宛先へ TCP を張る」機能が要る。
  この時 Runner は **SSH の暗号文を中継するだけ**で、ブラウザの SSH 鍵を見ない。Runner 自身の
  鍵による実行（§4）とは別経路になる。
- **複数接続**: Wisp の多重化で 1 本の WebSocket に複数 SSH 接続を載せられる。ホストごとの並列 plan に使える。
- **端末**: Wisp に端末種別は無い。ブラウザ内 SSH の shell チャネル + ブラウザ端末 UI で実現する案だが、
  Sinter は対話 shell を提供してこなかった（非目標 §13 との関係は §11 Q-8）。
- Wisp を採用するか、同じ考え方の独自フレーミングにするかは未決（§6.6, §11 Q-7）。

### 6.4 調査項目と構想上の対策

| 項目 | 問題 | 構想上の対策（未実装・未検証） |
|---|---|---|
| 宛先制限 | 任意宛先への中継は open proxy | テナントごとの **宛先 allow-list**（登録済み inventory のホスト:ポートのみ、既定は 22 のみ）。ホスト名でなく登録時に確定した宛先 ID で CONNECT させる |
| SSRF | 中継から内部サービス（管理 API、DB）へ到達 | 案 A ではプライベート・ループバック・リンクローカル・メタデータ宛を既定拒否。案 B では Runner 側 policy で許可宛先を限定 |
| DNS rebinding | 許可したホスト名が解決時に内部 IP を返す | 解決は Relay（案 A）または Runner（案 B）で一度だけ行い、解決後の IP に対して再判定し、その IP に接続する（ホスト名で二度解決しない） |
| クラウドメタデータ | 169.254.169.254 等のリンクローカル宛 | IP 範囲で恒久拒否（allow-list に入れても拒否） |
| open proxy | 認証なし・宛先自由の中継は悪用される | 認証必須、宛先 allow-list 必須、匿名利用なし |
| 認証・認可 | Wisp v2 のパスワード/Ed25519 認証は「接続の認証」のみ | WSS 確立時に Cloud のセッション（短命トークン）で認証し、テナント・ユーザー・宛先の認可を Relay で判定。Wisp の認証拡張だけには頼らない |
| テナント分離 | 共有 Relay で他テナントの宛先・Runner に届く | 宛先 ID とトンネル（案 B の Runner 接続）をテナントに束縛。テナント横断のルーティングを構造的に作らない |
| レート・帯域 | 帯域浪費・踏み台 | テナント・ユーザー単位の同時ストリーム数、帯域、接続レート、総量の上限。Wisp の 0x49 で通知 |
| host key 検証 | Relay が中間者 | ブラウザ内で事前登録鍵のみ受理（§6.3）。鍵はユーザー/テナントの inventory に紐づけて配布し、Relay が差し替えられないよう署名付きで保存する案 |
| 切断 | WebSocket 断で SSH が落ちる | ブラウザ実行は「落ちたら止まる」前提。apply 途中の断は結果不明（`indeterminate` 相当）として扱い、継続が必要な作業は Runner へ（§7） |
| ログの秘匿 | 中継ログに宛先・量・時刻 | 暗号文は記録しない。メタデータ（宛先 ID、時刻、量）のみ、保存期間を限定。SNI/ホスト名は宛先 ID 化して露出を減らす |
| 悪用 | スキャン・攻撃の踏み台 | allow-list・上限・監査ログ・通報窓口・アカウント停止 |
| ライセンス | 実装ごとに異なる | 仕様 CC-BY-4.0、wisp-js は LGPL-3.0（README の記載）。epoxy-tls はページ上でライセンスを確認できず（未確認）。採用前に各実装の LICENSE を確認 |

### 6.5 代替技術

| 技術 | 概要 | 評価（見込み） |
|---|---|---|
| WebTransport | HTTP/3（QUIC）上の双方向ストリームとデータグラム。MDN では Baseline 2026 | 任意ホストへの生ソケットではなく、WebTransport サーバへの接続。Wisp の WebSocket の代わりに Relay との通信路として使える可能性。古いブラウザ非対応 |
| SSH over WebSocket ゲートウェイ（サーバ側で SSH を終端する Web 端末型） | ゲートウェイが SSH クライアントになる | **ゲートウェイが SSH 平文と鍵を扱う**ため、本書の目標（Relay は平文を見ない）に反する。self-hosted の Runner 内で終端するなら許容しうる |
| TCP over WebSocket の単純ブリッジ（1 接続 1 WebSocket 型） | 多重化なし | 宛先制限・認証は同じく自前。多重化が要らなければ単純 |
| 独自フレーミング | Wisp と同様の多重化を Sinter 専用に定義 | 宛先 ID・テナント・認可をプロトコルに入れられる。相互運用性は失う |
| Direct Sockets 系のブラウザ API | 一部ブラウザの限定的な生ソケット API | 一般の Web ページでは使えない見込み（未確認）。前提にしない |
| Runner 実行のみ（ブラウザ SSH を作らない） | ブラウザは UI のみ | 最も単純で安全。H-3 の apply をブラウザでやらない判断と同じ |

### 6.6 確認済みと仮定の区別（H-4）

- 確認済み: §6.1 の記事内容、§6.2 の仕様内容、wisp-js README のライセンス表記と
  サーバオプション名（`allow_private_ips`, `allow_loopback_ips`（既定 false）、hostname/port の
  allow/deny list、`stream_limit_per_host`, `stream_limit_total`、DNS 設定）、MDN の WebTransport 記述。
- 仮定・未検証: 純 Rust SSH のブラウザ動作、Relay の性能と費用、epoxy-tls のライセンス、
  wisp-js のオプションが実際に SSRF/rebinding を防げるか、ブラウザ内 SSH の鍵保護、
  Wisp と WebTransport のどちらが適するか。

## 7. H-5 実行モードと事業

### 7.1 3 つの実行モード

| モード | 実行場所 | SSH 鍵の場所 | 向いている作業 | 制約 |
|---|---|---|---|---|
| M1 Cloud 側 | Cloud のワーカー | Cloud（テナント鍵） | 公開された対象の定期 audit 等 | 鍵を Cloud に預ける。到達性が必要。既定にしない案 |
| M2 Site Runner | 現地 | 現地 | apply、定期実行、drift、大量ホスト | Runner の設置・運用が要る |
| M3 ブラウザ | 利用者のブラウザ | ブラウザ内 | デモ、検証、単発の plan/audit、小規模 apply | ブラウザを閉じると止まる。Relay が要る |

規則（案）: **ブラウザを閉じた後も続く必要がある作業（定期実行、長い apply、承認待ち後の実行）は
M2 に回す。** M3 の apply は「完了までブラウザを開いている」ことを利用者に明示し、途中断は
結果不明として記録する。

### 7.2 価格を下げる要因（仮説）

- セルフサービス: 登録・Runner 設置・inventory 取り込みを利用者自身で完了できる（個別対応を減らす）。
- ブラウザ計算: validate・plan 表示・差分計算をブラウザで行い、サーバ計算を減らす。
- 分散実行: 重い観測は Runner（利用者の資源）で行う。
- 軽い制御面: Cloud は記録・承認・配送だけで、SSH も計算も持たない。
- 安い Relay: 暗号文を運ぶだけの中継は状態が小さい。ただし帯域費用と悪用対策の運用費は残る。
- 個別対応の削減: 既存 CLI と同じ recipe・出力で、Cloud 専用の作り込みを減らす。

**費用対効果は未測定**であり、上記は仮説である。採用判断の前に、制御面・Relay の単位費用と、
悪用対策・サポートの運用費を測る必要がある（§9 Step 9 と §11 Q-9）。

### 7.3 OSS と self-hosting の独立性

- CLI、Runner、self-hosted Cloud を OSS として出し、SaaS はその運用版とする案。
- SaaS が止まっても CLI と Runner の現地実行（M2 の手動版）は動き続けること。
- SaaS 専用の recipe 形式・暗号形式・承認形式を作らない。

## 8. H-6 独立性

- **OpenAI/ChatGPT/WebCodex に依存しない。** Cloud・Runner・WASM・Relay のどれも、`sinter serve`
  （OpenAI `tunnel-client` の起動）や Gateway の ChatGPT 経路を使わない・前提にしない。
- **AI は任意。** AI 連携は既存の `sinter mcp`（stdio）を利用者が自分で使う形に留め、Cloud の
  中核機能（plan/apply/audit/承認/履歴）は AI なしで完結させる。
- **CLI 単体・オフラインは引き続き動く。** Cloud・Runner のコードは CLI のオフライン動作の経路に入れない。
- **ChatGPT の正式 CT（受入テスト）が HOLD のままでも、本構想の前提にはならない。** CT の結果を
  待たずに本構想の各段階を進められ、逆に本構想は CT の判断材料にもしない。
- **既存の OpenAI tunnel と分離する。** 設定ファイル、アカウント、store、鍵、プロセスを共有しない。
  ADR 0005 の承認・runner の仕組みは「コード」として再利用しうるが、tunnel のアカウント
  （`sinter-mcp`）や tunnel 用 store を Cloud/Runner に流用しない。
- gateway（FROZEN）のコードを参考にする場合も、FROZEN を解除する意味は持たない（§11 Q-6）。

## 9. ロードマップ（候補順。採用未決定）

各段階は独立に採否を決められるようにする。どの段階も、前の段階の結果が NO-GO なら止める。

| # | 段階 | 目的 | 終了条件（案） | 主なリスク |
|---|---|---|---|---|
| 1 | 依存整理 | I/O・プロセス・SSH・unix 依存を境界トレイトの裏に集め、純計算部分を明確化 | 既存テスト全通過、CLI の出力・exit code・JSON が byte 単位で不変、純計算部分の一覧と境界トレイトの設計記録 | 大規模リファクタによる回帰。既存の監査・受入証跡が無効になる範囲の判断 |
| 2 | WASM 分離 | 純計算コアを別クレート化し `wasm32` でビルド | コアが `wasm32-unknown-unknown` でビルドでき、validate/explain/変数検査がブラウザで CLI と同じ結果（同じ入力で同じ JSON）を返す | 間接依存（getrandom 等）。コアと CLI の結果差 |
| 3 | SSH/Wisp PoC | 純 Rust SSH をブラウザで動かし、隔離環境の Relay 経由で接続 | 専用の隔離 VM 内だけで、事前登録 host key の検証・公開鍵認証・exec と終了状態の取得が成立。Relay が暗号文しか持たないことをパケット採取で確認。宛先制限・SSRF・rebinding の否定テスト | 終了状態意味論（A-D1）の再現、ブラウザ内の鍵保護、PoC 環境の外へ中継が漏れること |
| 4 | read-only audit | ブラウザまたは Runner からの audit/plan（変更なし） | 実機（native）の 1 OS で、CLI の audit と同一結果。変更系コマンドが送られないことの検査 | read-only の保証（observe/mutate 契約 DESIGN §38）を経路が崩すこと |
| 5 | Runner | 外向き接続のみの Site Runner、署名済み承認の実行 | 切断・再接続・二重配送・Runner 再起動の各シナリオで二重 apply が起きない。秘密が Runner 外へ出ないことの検査 | 既存 `sinter runner` との責務境界、永続キュー、Cloud 侵害時の被害範囲 |
| 6 | Cloud | 単一テナントの self-hosted 制御面（記録・承認・配送・履歴） | Cloud なしでも CLI・Runner が動くこと、Cloud が署名なしに apply を作れないことの検査 | 状態機械の複雑さ、認証基盤の選定 |
| 7 | ブラウザ plan/apply | M3 の apply | 途中断の扱い（結果不明の記録）、承認署名の取得方法の確定、隔離環境での E2E | ブラウザの鍵保護、利用者の誤操作 |
| 8 | テナント/SaaS | マルチテナント、RBAC、課金前提の運用 | テナント分離の否定テスト、Relay の上限・悪用対策、運用手順 | 分離不備、悪用、運用費 |
| 9 | 独立監査・受入 | 全体の独立監査と受入 | BLOCKER 0、未検証項目の明示、費用対効果の測定結果 | 監査範囲の広さ、測定費用 |

段階 3 以降で実機・VM・クラウドを使う場合は、既存の環境・費用・承認規則に従い、別途承認を得る。
本書はいずれの段階の開始も承認しない。

## 10. 脅威モデル要約

| ID | 脅威 | 対象 | 主な対策（構想） | 残る懸念 |
|---|---|---|---|---|
| T-01 | Cloud 侵害による不正 apply | M2 | apply は承認者署名を Runner が検証した時のみ。Cloud は署名鍵を持たない | read-only ジョブの乱用、過去の承認の再送（claim で阻止） |
| T-02 | Cloud 侵害による秘密漏えい | 全体 | SSH 鍵・secrets を Cloud に置かない（M1 を除く）。公開結果は redact 済み | M1 を選んだテナント。redact 漏れ |
| T-03 | Relay による SSH 中間者 | M3 | ブラウザ内 host key 固定、TOFU 不可 | 鍵配布経路の改ざん |
| T-04 | Relay の open proxy 化・SSRF | M3 | 認証必須、宛先 ID allow-list、プライベート/メタデータ拒否、解決後 IP で判定 | 実装の不備、IPv6・特殊アドレスの抜け |
| T-05 | DNS rebinding | M3 | 一度だけ解決し IP で判定・接続 | キャッシュ・複数 A レコードの扱い |
| T-06 | 二重実行 | M2/M3 | Runner 側の単回使用 claim、中断は `indeterminate` で再実行しない、ホスト割り当ての一意性 | 複数 Runner ホスト間の排他が Cloud 依存 |
| T-07 | テナント越境 | Cloud/Relay | 宛先・Runner・データのテナント束縛、横断ルーティングを作らない | 設計・実装の不備 |
| T-08 | Runner の乗っ取り | M2 | 外向きのみ、受信ポートなし、資格情報のファイル権限、短命登録トークン | Runner ホスト自体の侵害（現地の責任範囲） |
| T-09 | ブラウザ内の鍵・secrets 漏えい | M3 | 鍵をブラウザに置くのは任意、置く場合も非抽出鍵（WebCrypto/WebAuthn）を検討 | XSS、拡張機能、共有端末 |
| T-10 | ログからの情報漏えい | Cloud/Relay | 暗号文を記録しない、メタデータ最小化、保存期間 | 宛先 ID と時刻からの推測 |
| T-11 | 悪用（踏み台・帯域浪費） | Relay | 上限、監査ログ、停止手順 | 運用負荷 |
| T-12 | 供給網（WASM・JS 依存） | M3 | 依存の固定・審査、配布物のハッシュ固定 | ブラウザ配布は更新が速く検証が難しい |
| T-13 | AI 経路からの権限昇格 | 全体 | Cloud/Runner は AI 経路と分離（§8）。AI は既存 read-only MCP のみ | 利用者が自ら AI を接続した場合の誤操作 |

## 11. Owner への未決事項

- **Q-1** 名前: H-2 を「Site Runner」等の別名にするか、既存 `sinter runner` を拡張する形にするか。
- **Q-2** Runner の形: `sinter` のサブコマンドか、`sinter-bridge` 型の別バイナリか（CLI 本体に通信コードを入れるか）。
- **Q-3** Cloud 断・複数 Runner: Cloud との接続断時に claim 済み apply を続行するか中止するか。複数 Runner ホスト間の排他を Cloud 割り当てだけに頼ってよいか。
- **Q-4** 承認署名: ブラウザでの承認署名を認めるか（WebAuthn の `sk-*`、CLI での署名に限定、等）。
- **Q-5** ブラウザに SSH 鍵・`age` identity を置くことを認めるか。認めるなら保存方式の要件。
- **Q-6** gateway（FROZEN）のコードを Cloud の土台として参照・流用してよいか（FROZEN 解除は意味しない）。
- **Q-7** Relay の方式: Wisp v2 を採用するか、独自フレーミングか、WebTransport か、ブラウザ SSH を作らない（Runner のみ）か。
- **Q-8** ブラウザ端末（対話 shell）を提供範囲に入れるか（従来 Sinter は対話 shell を提供していない）。
- **Q-9** 事業: SaaS を出すか self-hosted のみか、費用対効果の測定をいつ・どの予算で行うか。
- **Q-10** M1（Cloud 側実行・鍵を Cloud に預ける）を機能として持つか。
- **Q-11** ロードマップの順序（§9）と、最初に設計に着手する段階（推奨は Step 1 の設計記録のみ）。
- **Q-12** ライセンス: Wisp 実装（LGPL-3.0 等）を取り込む可能性がある場合の方針（Sinter は MIT OR Apache-2.0）。

## 12. 検証状態

### 12.1 確認済み（直接読んだ）

- 本リポジトリのソース: `Cargo.toml`, `Cargo.lock`, `vendor/libssh2-sys/Cargo.toml`,
  `vendor/libssh2-sys/build.rs`, `src/executor.rs`, `src/sshconfig.rs`, `src/serve.rs`,
  `src/operate/mod.rs`, `src/operate/runner.rs`, `src/operate/sshsig.rs`, `src/skills/git.rs`,
  `src/main.rs`（サブコマンド一覧）, `gateway/Cargo.toml`, `gateway/src/lib.rs`, `gateway/src/bridge.rs`,
  `gateway/docs/PRODUCTION_DEPLOYMENT.md`, `gateway/docs/PUBLIC_CHATGPT_PLUGIN_FREEZE.md`,
  ADR 0002/0005/0007 の冒頭。§2.3/§2.4 の一覧は `src/` の grep による（間接依存は含まない）。
- Zenn 記事（2026-12-14）: §6.1。
- Wisp プロトコル README（CC-BY-4.0、実装一覧）と v2 `protocol.md`: §6.2。
- wisp-js README（LGPL-3.0 の記載、サーバオプション名）: §6.4, §6.6。
- MDN WebTransport API: §6.5（HTTP/3 上、任意ホストへの生ソケットではない、データグラムと複数ストリーム、Baseline 2026）。

### 12.2 未検証・仮定

- 依存の WASM ビルド可否（§5.2 の全行）。ビルドは一度も行っていない。
- `russh` 等の純 Rust SSH の wasm32 対応（検索では確認できず。最近の版は暗号バックエンドに aws-lc-rs か ring を要するとの記載のみ）。
- epoxy-tls のライセンス（リポジトリのページ上で確認できず）。
- Wisp 実装の宛先制限が SSRF・rebinding を実際に防ぐか。
- Relay・制御面の性能と費用、事業上の効果（§7.2 は仮説）。
- Direct Sockets 系 API の可用性（§6.5、未確認）。
- 本書の対策はすべて構想であり、一つも実装・試験されていない。

## 13. 非目標

- 本書に基づく実装、外部サービスの契約、クラウドリソースの作成、課金、公開。
- WASM 上で完全な Linux（カーネル・ユーザランド）を動かして管理対象やコントローラにすること。
- Wisp に逆接続・認証基盤・テナント分離を期待すること。
- Cloud・Relay が SSH 秘密鍵や SSH 平文を扱う設計（M1 を Owner が明示的に選ぶ場合を除く）。
- OpenAI/ChatGPT/WebCodex への依存、AI を必須にすること、ChatGPT CT の結果を前提にすること。
- 既存の OpenAI tunnel（`sinter serve`、tunnel 用 account/store）との統合・共用。
- gateway の FROZEN 解除。
- CLI の既存挙動（recipe 形式、出力、exit code、承認形式、observe/mutate 契約）の変更。
- 任意コードを実行するプラグイン・WASM プラグイン（GOALS.md の非目標を維持）。
- state file の導入（Sinter は state file を持たない方針を維持）。

## 14. 参照

- Zenn の Wisp 解説記事（2026-12-14）: https://zenn.dev/suzukey/articles/wisp-unkernel-browser-networking
- Wisp プロトコル: https://github.com/MercuryWorkshop/wisp-protocol
- Wisp v2 仕様: https://github.com/MercuryWorkshop/wisp-protocol/blob/v2/protocol.md
- Wisp v1 仕様（参照のみ、未読）: https://github.com/MercuryWorkshop/wisp-protocol/blob/v1/protocol.md
- wisp-js: https://github.com/MercuryWorkshop/wisp-js
- epoxy-tls: https://github.com/MercuryWorkshop/epoxy-tls
- unkernel（記事からの参照、未読）: https://github.com/pithings/unkernel
- MDN WebTransport API: https://developer.mozilla.org/en-US/docs/Web/API/WebTransport_API
- russh（検索結果のみ）: https://github.com/Eugeny/russh
- リポジトリ内: ADR 0002, 0005, 0006, 0007; `docs/design/v1.18.0/provider-execution-model.md`;
  `gateway/docs/PRODUCTION_DEPLOYMENT.md`; `gateway/docs/PUBLIC_CHATGPT_PLUGIN_FREEZE.md`; DESIGN §38（observe/mutate 契約）。
