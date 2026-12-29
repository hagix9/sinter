---
title: 対応プラットフォーム
description: プラットフォーム、アーキテクチャ、パッケージバックエンドのサポートマトリクス。
---

## 管理対象

| プラットフォーム | アーキテクチャ | パッケージバックエンド | ステータス |
|------------------|----------------|------------------------|-----------|
| Ubuntu 24.04 LTS | amd64 | apt | サポート、受入検証済み |
| Ubuntu 26.04 LTS | amd64 | apt | サポート、受入検証済み |
| Rocky Linux 9 | x86_64 | dnf | サポート、受入検証済み |
| Rocky Linux 10 | x86_64 | dnf | サポート、受入検証済み |
| RHEL 9 | x86_64 | dnf | サポート。直近のリリース受入は v1.22.0（RHEL 9.9 x86_64） |
| RHEL 10 | x86_64 | dnf | サポート。直近のリリース受入は v1.22.0（RHEL 10.3 x86_64） |
| AlmaLinux 9 | x86_64 | dnf | サポート。直近のリリース受入は v1.22.0（AlmaLinux 9.9 x86_64） |
| AlmaLinux 10 | x86_64 | dnf | サポート。直近のリリース受入は v1.22.0（AlmaLinux 10.3 x86_64） |
| Oracle Linux | x86_64 | dnf | 互換性見込み — 受入検証は未実施 |
| Rocky Linux / RHEL / AlmaLinux 8 | x86_64 | dnf | SSH の接続先としてのみ（v1.5.1 から）。v1.5.1 の検証で Rocky Linux 8.10 を確認（8台の受入マトリクス外）。v1.21.1 から、暗号化収集と期限フェンスを Rocky Linux 8.10 と AlmaLinux 8.10 で実測（RHEL 8 は未測定）。v1.25.0 では、リリース成果物が Rocky Linux 8.10 と AlmaLinux 8.10 で SSH 経由の別枠の 16 チェックに合格。**RHEL 8 は未検証** |

RHEL 9.9 と RHEL 10.3 の x86_64 は v1.22.0 の full 受入に合格しました。
他の RHEL 9/10 のマイナーリリースを個別に検証したものではありません。

Oracle LinuxはRHEL系platformとして認識され、SinterのDNF backendを
使用します。対応するRHEL系実装と互換性があると見込まれますが、現在
Sinterの実ホスト受入マトリクスには含まれていません。

**パッケージ削除（`state: absent`、v1.8.0 から）**の検証には 2 つの段階があります。v1.22.0 の
リリース受入では、8 ターゲットすべて — Ubuntu 24.04/26.04、Rocky Linux 9/10、RHEL 9/10、
AlmaLinux 9/10 — で 1 つのパッケージ（Ubuntu は `sl`、RHEL 系は `tree`）を削除し、
ネイティブのパッケージツールで確認しました（v1.23.0、v1.24.0、v1.25.0 では Ubuntu と Rocky Linux で再度確認）。より広いケース（依存による拒否、ロック競合、
スクリプト失敗、中断）を実機で試したのは Ubuntu 24.04、Rocky Linux 9.8、Rocky Linux 10.2
だけです。Ubuntu 26.04、RHEL、AlmaLinux は同じツールを使いますが、これらのケースは
未検証です。Oracle Linux と Rocky Linux 8 は削除が未検証です。
[package リファレンス](/ja/reference/resources/package/)を参照してください。

RHEL系ターゲットでは、標準的に構成されたDNFリポジトリが機能している
必要があります。リポジトリの転送と認証はネイティブのdnf/librepo
スタックに委任されます — プロバイダがエンタイトルメントを供給する
クラウドイメージを含む — ため、Sinter固有のリポジトリ設定は不要です。

## 統一 Linux x86_64 配布

Sinter v1.25.0 では、対応するすべてのx86_64向けバージョンラインに
`sinter-v<VERSION>-linux-x86_64.tar.gz` を1つ配布します。
実行ファイルは共通ですが、実行時の検出により Ubuntu は APT、RHEL系は
DNF を使います。任意の Linux や他のアーキテクチャへの対応を意味しません。

v1.0.0 以降の各リリースは、公開前にリリース成果物そのものを受入検証し、受入manifest、
raw log、チェックサムをリリースアセットとして公開します（[受入証跡](https://github.com/hagix9/sinter/blob/main/release/ACCEPTANCE_EVIDENCE.md)参照）。
v1.17.0 からは、変更の影響に応じて範囲を決めます。full の受入（すべての対応ターゲットで
すべてのチェック）か、full が必要な条件に当たらない場合は、AlmaLinux と RHEL を互換
プロファイルで行う代表受入です。v1.23.0 からの full の受入は、Rocky Linux 9/10 と
Ubuntu 24.04/26.04 ですべてのチェックを行います。AlmaLinux 9/10 と RHEL 9/10 の対応は続け、変更、不具合、
互換性の懸念で必要になった場合に加えます。加えないリリースでは NOT-RUN と記録します。チェックの削除や
緩和はありません。

Sinter v1.25.0 は Linux x86_64 検証ゲートを通過した後、リリース成果物そのもの
（`sinter-v1.25.0-linux-x86_64.tar.gz`）を **full の受入**で受入検証しました。
Rocky Linux 9/10 と Ubuntu 24.04/26.04 で 158 チェックずつを実行しました（各ターゲットは新しいローカルの x86_64 仮想マシン。Hyper-V。ハードウェアによる native の仮想化であり、エミュレーションではありません）。成果物と
実行ファイルの SHA-256 は全ターゲットで再確認しました。
合計は **632 チェック、通過 571、対象外 61、失敗 0、スキップ 0** です。
AlmaLinux 9/10 と RHEL 9/10 は未実行（NOT-RUN）です。
**対象外（not applicable）は合格として数えません。** 各対象外チェックは、固定された
適用可否表の理由と証明行とともに受入 manifest に記録されています。158 のチェックはどれも、
少なくとも 1 つのターゲットで合格しています。

| ターゲット | v1.25.0 のリリース受入 | 対象外（記録された理由） |
|------------|------------------------|--------------------------|
| Ubuntu 24.04.5 LTS x86_64 | 158 中 136 通過 | 22（DNF のホストだけ: 16、NetworkManager 未導入: 3、EL 10 の crypto-policy の場合だけ: 1、Red Hat 系だけ: 1、SELinux 未導入: 1） |
| Ubuntu 26.04.1 LTS x86_64 | 158 中 136 通過 | 22（DNF のホストだけ: 16、NetworkManager 未導入: 3、EL 10 の crypto-policy の場合だけ: 1、Red Hat 系だけ: 1、SELinux 未導入: 1） |
| Rocky Linux 9.9 x86_64 | 158 中 150 通過 | 8（APT のホストだけ: 5、`kernel-core` が単一版: 1、EL 10 の crypto-policy の場合だけ: 1、SELinux のないホストだけ: 1） |
| Rocky Linux 10.3 x86_64 | 158 中 149 通過 | 9（APT のホストだけ: 5、ほかを変えずに導入できる i686 パッケージなし: 2、DNF module stream なし: 1、SELinux のないホストだけ: 1） |
| RHEL 9.9 x86_64 | 未実行（NOT-RUN、対応は維持） | — |
| RHEL 10.3 x86_64 | 未実行（NOT-RUN、対応は維持） | — |
| AlmaLinux 9.9 x86_64 | 未実行（NOT-RUN、対応は維持） | — |
| AlmaLinux 10.3 x86_64 | 未実行（NOT-RUN、対応は維持） | — |

NOT-RUN の 4 行は合格ではなく、Rocky Linux の結果は RHEL や AlmaLinux の結果ではありません。RHEL 9 と RHEL 10 の直近の
実行は v1.22.0 で（v1.19.0 以降の各リリースと同じく）、RHEL 9.9 と RHEL 10.3 の x86_64 で行いました。
これは full 受入におけるこの 2 ターゲットの結果を確認するものであり、他の RHEL 9/10 の
マイナーリリースを個別に検証したものではありません。以前の v1.17.0、v1.17.1、v1.18.0、
v1.18.1 はローカルの仮想マシンで 6 ターゲットに実行し、RHEL 9 と RHEL 10 は書面の
Owner の例外（v1.17.0 から v1.18.0 は期限 2027-01-31、v1.18.1 はそのリリース成果物に
限定）のもとで未実行でした。v1.16.0 は RHEL を含む 8 台のクラウドの x86_64 ホストで
実行しました。

各ターゲットでは 158 チェックのシナリオを実行しました。これは v1.16.0 のシナリオ
（成果物同一性、プラットフォーム検出、SSH コマンド実行、`package` の install/remove と
ネイティブ検証・冪等性、パッケージの進捗出力、`file`・`service`・`command` の guard、
変更前失敗、機密の秘匿、strict と default の audit policy を含む `audit`、plugin コマンド、
`recipe_vars`、`systemd_timer`、接続リスクによる拒否と承認つきの apply、使い捨ての対象への
firewalld 0.3.0、非活性の `nm_connection` プロファイル、`sinter discover`、v1.16.0 の
リソースと bundle のチェック）に、v1.17.0 のチェック（`2025-03-26` と `2026-07-28` の
プロトコルと組み込みの Skills による stdio 上の `sinter mcp`、`package` の
`timeout_seconds` の値（検証のみ）、複数版の `kernel-core`、`plan` と `audit` の SSH 観測の
バッチ化）と、v1.22.0 のチェック（アーキテクチャつきの名前の DNF パッケージ、plan とレポートの
パッケージの副作用、不足する `attr` を同じ実行で入れる場合、`install_weak_deps` と
`install_recommends`、`package-trust`・`writable-parent`・`crypto-policy-weaker` の規則と限定した許可、
`selinux_boolean`、`service` の mask、`user` と `nm_connection` の新しいフィールド、
`sinter convert ansible` が作ったレシピ）と、v1.23.0 のチェック（使い捨ての unit での `checks:` の稼働確認
（宣言どおり、宣言と違う、確認できない）、audit の 2 段階の詳細と JUnit XML、サービスが新しいファイルを
読み込んでいないことの検出、同じ状態を 1 つだけ残すバックアップ）を加えたものです。ターゲットごとの結果、対象外のチェックとその理由、リリース
manifest は [v1.25.0 の受入証跡](https://github.com/hagix9/sinter/releases/tag/v1.25.0)と
[manifest](https://github.com/hagix9/sinter/blob/main/release/evidence/v1.25.0/acceptance-manifest.json)
にあります。

ホストのロック、実行されなかった handler の実行、ダウンロードとアーカイブの展開、アカウントの期限、バックアップ、
復元、承認モードは、同じ成果物を使い、同じ 4 ターゲットで別に確認しました。SELinux のルールは Rocky Linux 9 と 10 で
確認しました。これらの確認は、上の 632 チェックには含みません。

### v1.21.0 の SSH の性能

v1.21.0 は、小さな SSH のパケットを待たずに送ります（`TCP_NODELAY`）。開発中に記録した通信の
時刻では、リモートのコマンドの間に約 40 ms の待ちが現れ、その並びは Nagle アルゴリズムとターゲットの
遅延 ACK の相互作用と整合していました。`TCP_NODELAY` を設定すると、測定環境でこの待ちと実行時間が
減りました。原因はこの測定からの推定で、すべてのコマンドや環境で証明したものではありません。
Sinter が送るコマンドの内容、数、順序は変わっていません。

**リリース成果物での実測（x86_64）:** 対応する 8 ターゲットのそれぞれで、同じ新しいローカルの
KVM 仮想マシンを使い、v1.21.0 と v1.20.0 を比べました。レシピは 3 種類（変更なし、4 件の変更、
`sudo` を使う変更なし）、ネットワークは 2 条件（遅延の追加なし、ターゲットで往復 20 ms の遅延を追加）
で、各版 5 回ずつ交互に実行し、時間を測った実行は合計 480 回です。すべての実行が期待どおりの結果で
終わりました。処理時間の中央値は、48 条件すべてで短くなり、いずれも 30 % 以上短縮しました。

| ターゲット（x86_64） | 遅延の追加なし | 往復 20 ms の遅延を追加 |
|----------------------|----------------|--------------------------|
| RHEL、Rocky Linux、AlmaLinux の 9 / 10（6 ターゲット） | 約 55〜67 % 短縮 | 約 41〜47 % 短縮 |
| Ubuntu 24.04 / 26.04（2 ターゲット） | 約 75〜90 % 短縮 | 約 46〜56 % 短縮 |

これは管理された試験環境での結果で、すべての環境での性能を保証するものではありません。効果は
ネットワーク、ターゲット、レシピ、リモートのコマンドの数によって変わります。
[CHANGELOG](https://github.com/hagix9/sinter/blob/main/CHANGELOG.md) の数値（80〜96 %、48〜57 % 短縮）は、
それより前に開発中に、Enterprise Linux 9 と Ubuntu 24.04 の aarch64 の仮想マシンで測ったもので、
リリース成果物の値ではありません。

**v1.25.0 の既知の制限:**

- **プラットフォーム:** リリース成果物は Linux x86_64 だけです。aarch64 はリリースしておらず、
  リリース成果物では試験していません。
- **試験環境:** 4 ターゲットの受入は、すべてネイティブ x86_64 の Hyper-V 仮想マシンで
  実施しました。
  Windows のコントローラでの Sinter の build や動作を確かめたものではありません。
- **EL 8** は SSH の接続先としてだけ対応します。RHEL 8 は未検証です。
- **プラグインの形式 2**（外部 HTTPS API）は、検査・署名・導入・削除ができますが、この版では
  **実行できません**。リリース成果物は、外部の API に接続しません。実行できる最初の版までに、形式が変わることがあります。
- **`package-trust`** が判定するのは、Sinter が書く内容です。システム全体のパッケージを保証するものでは
  ありません。設定ファイルの削除、コマンド、Sinter の外での変更は判定しません。
- **パッケージ:** DNF 5、パッケージ名でのバージョン指定（`NAME-VERSION`）、APT の別アーキテクチャには
  対応していません。
- **複数のホスト**には 1 台ずつ適用します。並列、バッチ、カナリアの組み込みの機能はありません。
  [複数のホストに段階的に適用する](/ja/guides/staged-apply/)を参照してください。
- **1 台のホストへの 2 つの apply:** v1.25.0 から、root どうしと、同じ一般アカウントどうしの実行を、
  対象ホストのロックで排他します。完全な排他ではありません。一般アカウントの実行中に始まる root の
  実行、異なる一般アカウントの実行どうし、v1.24.0 までのバージョン、ほかのツール、手作業は防げません。
  [apply のホストロック](/ja/reference/cli/#apply-のホストロック)を
  参照してください。
- **実行されなかった handler** を次の `apply` が実行するのは、v1.25.0 からです。プラグインの handler、ホストの
  ロックなしの実行、Tunnel は対象外です。ほかの手段でファイルが変わったときは、`audit` が、ファイルが
  サービスより新しいことを「確認不能」として示しますが、`apply` はサービスを再起動しません。
  [途中で止まった apply のハンドラ](/ja/concepts/execution-model/#途中で止まった-apply-のハンドラ)を参照してください。
- **バックアップ:** 普通の名前のファイルに入れた機密情報は、自動では見分けられません。`encrypt: true` を
  書いてください。ディレクトリ全体の暗号化はできません。暗号化したコピーは元ファイルの状態で比べるため、
  同じ内容を書き直すとコピーが 1 つ増えます。同じ保存先を使う実行は、最大 120 秒、互いに待ちます。
  時間を過ぎるとバックアップは失敗し、何も変更しません。
- **復元**は 1 ファイルずつです。アカウントのファイルは、内容の合う組で戻してください。組の整合は検査しません。
  [バックアップの制限](/ja/reference/cli/#バックアップの制限)を参照してください。
- **sudoers:** 置き換えてから最後の確認までの間にホストが停止すると、自分のアクセスを確認しないまま新しい
  ファイルが残ります。[復元の後で sudo が使えないとき](/ja/reference/cli/#復元の後で-sudo-が使えないとき)を
  参照してください。
  Ubuntu 26.04 で検査するのは sudo-rs で、従来の sudo が受け付ける内容の一部を拒否します。
  [Ubuntu 26.04 の sudoers](/ja/reference/resources/file/#ubuntu-2604-の-sudoerssudo-rs)を参照してください。
- **リポジトリの `approval.mode: auto`** は、そこで Sinter を実行するすべての人に適用されます。モードと設定元は
  開始前に表示します。他の人のリポジトリでは、実行する前にプロジェクトファイルを読んでください。
- **`checks:`** は、コマンドラインの `sinter audit` だけで使えます。示すのはその時点で観測した状態で、
  監視ではありません。確認を書いていない部分については、何も示しません。
- **JUnit XML** は形式と内容を検査しました。実際の Jenkins での読み込みは未検証です。
- **公式レシピ `journald-storage.yaml`** は、通常の CLI 専用です。MCP とトンネルは拒否し、
  `sinter approve` では承認できません。完了後に `/var/log/journal` を手で削除すると、次の起動まで
  `audit` では検出しません。v1.19.0 または v1.20.0 のレシピを適用したホストには、v1.21.0 のレシピを
  適用してください。詳細: [レシピ概要](/ja/recipes/overview/#既知の制限-journald-storageyaml)。
- **公式レシピ `chrony-source.yaml`** には v1.21.0 が必要です（`validate` つきの `file_merge`）。
- **`file_merge` の `validate`:** 検査コマンドの出力は表示しません。リソースが管理しない行を
  引用することがあるためです。トンネル経由では、`file` と同じく `validate` を拒否します。
- **速度:** SSH 経由の処理は、測定したすべての条件で v1.24.0 より長くかかりました。Rocky Linux 9 で約 2〜14 %、
  Ubuntu 26.04 で約 4〜27 % です（1 ファイルと 10 ファイル。ほかの OS は測定していません）。
  [Ubuntu](/ja/guides/ubuntu/#ubuntu-2604-の小さな変更の速度)を参照してください。
- **ディスク:** 書き込みの失敗を確実に検出できるのは、ホストで GNU 版の `sync` が正常に動く場合だけです（Ubuntu 26.04 では
  `gnusync`。サポート対象の OS には標準で入っています）。ない場合は失敗を見逃し、保存できていないデータを保存済みと
  報告する可能性があります。書けたと答えた後で内容を失うディスクは、検出できません。
  [途中で止まった apply のハンドラ](/ja/concepts/execution-model/#途中で止まった-apply-のハンドラ)を参照してください。
- **最後の管理者:** 拒否するのは、アカウントの期限（`expires`、`expire_date`）だけです。ロック、シェルの変更、
  アカウント・所属・グループの削除は止めません。
- **SELinux:** v1.24.0 までは、新しいファイルやディレクトリは親ディレクトリの SELinux タイプのままで、
  サービスが拒否されることがあります（`/srv/www` の下で nginx が 403 を返しました）。v1.25.0 からは、
  ポリシーが定めたタイプになります。コンテナ用などの別のタイプが必要なら、`selinux_fcontext` で宣言して
  ください。permissive モードのホストでは試験していません。
- **タイムアウトのメッセージ:** リモートのコマンドがタイムアウトに達したときのエラーは、
  `remote command timed out after <N>s after dispatch` です。v1.20.0 と v1.21.0 では、同じタイムアウトで
  `SSH operation deadline exceeded` と出ることもありました。どの版も制限時間内に終了コード 6（結果不明）で
  終わります。文言には依存しないでください。
- **暗号化収集**（`discover --secrets`）と `password_locked` / `password_aging` の期限フェンスは、
  x86_64 では Rocky Linux 9 / 10、AlmaLinux 9 / 10、Ubuntu 24.04 / 26.04 で使えます。v1.21.1 からは
  SSH の接続先として Rocky Linux 8 と AlmaLinux 8 でも使えます（8.10 で実測）。v1.22.0 からは、
  期限フェンスと、パスワードハッシュなしのロック・有効期限の設定を x86_64 の RHEL 9 / 10 でも
  使えます（9.9 と 10.3 で実測）。**暗号化収集は RHEL 8 / 9 / 10 で、期限フェンスは RHEL 8 で
  拒否します**（未測定）。Ubuntu 26.04 では `--sudo` を使う収集を拒否します。
- **Red Hat 系のパッケージの照会:** `package-config` と `discover` のパッケージ一覧は、どの
  プラットフォームでも拒否のままです。
- **nginx plugin 0.1.1** を x86_64 で実測したのは Rocky Linux 10 だけで、ほかの x86_64 の OS では
  拒否します。
- **ほかの公式レシピ**（`many-directories-and-services`、`rsyslog-dropin`、`logrotate-app`）は
  v1.20.0 で実測したもので（RHEL と AlmaLinux の 9 / 10 はリリース成果物、Ubuntu と Rocky Linux は
  開発版）、その後の版では実測し直していません。
- **証明書と公開鍵:** v1.21.1 から、`*.pem`・`*.der` のファイルが公開情報（証明書、チェーン、CRL、
  公開鍵）か秘密かを内容で判定します。証明書の信頼・期限・署名は検査しません。
- **Secure MCP Tunnel 経由の ChatGPT 接続**は、隔離した、所有者 1 人の環境でのプレビューです。2026-12-29 に、
  Rocky Linux 9 上の v1.25.0 のリリース成果物と `tunnel-client` v0.0.23 で、ChatGPT Plus から読み取り専用のツール
  `sinter_get_version` を 1 種類だけ呼び出し、再起動後も呼び出せました。v1.25.0 では、ChatGPT からの `plan`・`audit`・`apply`、
  長時間の接続、自動の再接続、ほかのプラン、接続元のネットワークを制限した Tunnel は試験していません。
- **Tunnel apply のホストロック:** 2 つのストアの runner が 1 台のホストを同時に変更することを
  防ぐロックは、固定したホスト鍵に対するものです。1 台のマシンを 2 つの名前（ホスト名と
  IP アドレスなど）で書き、**かつ**それぞれに異なるホスト鍵を固定すると、同じホストと
  見なされず、同時に変更されることがあります。1 台には 1 つの名前を使うか、すべての名前に
  同じ鍵を固定してください。ターミナルでの `sinter apply` はこのロックを取りません。v1.25.0 からは、runner もターミナルの
  apply も、[対象ホスト自身の別のロック](/ja/reference/cli/#apply-のホストロック)を取ります。詳細:
  [Tunnel apply](/ja/guides/tunnel-apply/#runner-の起動と停止)。
- **第三者の plugin** は、信頼した公開者に依存します。有効な署名が示すのは公開者だけで、安全性では
  ありません。`observe` は OS サンドボックスではありません。NFSv4、MDM 管理、Windows の ACL は
  未検証です。
- **完全性:** リリースのファイルに電子署名はありません。`SHA256SUMS` は、信頼できる場所から得た
  checksum と照合したときに、ファイルが壊れたり変わったりしていないことを示します。作成者が誰かを
  単独で証明するものではありません。再現可能なビルドは確認していません。
- **未実施・未検証:** Windows コントローラのビルド、macOS の `F_FULLFSYNC` 耐久性、
  `sinter serve` の大文字の `User=`/`Group=` 経路。

リリース受入では、実際の ChatGPT との接続や公式の Secure MCP Tunnel クライアント、
Tunnel Apply（`sinter runner`、署名つきの承認、FIDO2 のハードウェアキー）、名前付きの
複数トンネルのプロファイル、Skills の取り込み、300 秒を超えて動くパッケージのコマンド、
aarch64 の実機（リリース成果物は x86_64 のみ）は確認していません。また、firewalld 0.3.0 を
適用するのは、宣言した loopback の管理経路で、使い捨ての対象（zone、ダミーの interface、
source のネットワーク）にだけです。firewalld 0.2.0 plugin は install、verify、remove を
行いますが、その規則は適用しません。`nm_connection` の活性化・非活性化と NetworkManager の
チェックポイント、`sinter serve`（v1.14.0 で追加）と、v1.11.0 で追加された機能
（ディレクトリ名による bundle、`recipe_paths` 以下の recipe 検索、`inventory.*` の名前）、
v1.10.0 で追加された機能（selector、inventory の自動検出、project file、複数の variables
file、backup store、partial run）は実行していません
（[v1.25.0 のリリースノート](https://github.com/hagix9/sinter/releases/tag/v1.25.0)参照）。

Sinter v1.24.0 は Rocky Linux 9/10 と Ubuntu 24.04/26.04 での full の受入検証（各 158 チェック）を通過しています
（632 チェックのうち 571 が通過、失敗 0、対象外 61。[v1.24.0 の受入証跡](https://github.com/hagix9/sinter/releases/tag/v1.24.0)と[manifest](https://github.com/hagix9/sinter/blob/main/release/evidence/v1.24.0/acceptance-manifest.json)）。
Sinter v1.23.0 は Rocky Linux 9/10 と Ubuntu 24.04/26.04 での full の受入検証（各 158 チェック）を通過しています
（632 チェックのうち 571 が通過、失敗 0、対象外 61。[v1.23.0 の受入証跡](https://github.com/hagix9/sinter/releases/tag/v1.23.0)と[manifest](https://github.com/hagix9/sinter/blob/main/release/evidence/v1.23.0/acceptance-manifest.json)）。
Sinter v1.22.0 は 8 ターゲットでの full の受入検証（各 154 チェック）を通過しています（1,232 チェックの
うち 1,136 が通過、失敗 0、対象外 96。[v1.22.0 の受入証跡](https://github.com/hagix9/sinter/releases/tag/v1.22.0)と[manifest](https://github.com/hagix9/sinter/blob/main/release/evidence/v1.22.0/acceptance-manifest.json)）。
Sinter v1.21.1 は 8 ターゲットでの full の受入検証（各 112 チェック）を通過しています（896 チェックの
うち 877 が通過、失敗 0、対象外 19。[v1.21.1 の受入証跡](https://github.com/hagix9/sinter/releases/tag/v1.21.1)と[manifest](https://github.com/hagix9/sinter/blob/main/release/evidence/v1.21.1/acceptance-manifest.json)）。
Sinter v1.21.0 は同じ 8 ターゲットでの full の受入検証を同じ件数で通過しています（896 チェックの
うち 877 が通過、失敗 0、対象外 19。[v1.21.0 の受入証跡](https://github.com/hagix9/sinter/releases/tag/v1.21.0)と[manifest](https://github.com/hagix9/sinter/blob/main/release/evidence/v1.21.0/acceptance-manifest.json)）。
Sinter v1.20.0 は同じ 8 ターゲットでの full の受入検証を同じ件数で通過しています（896 チェックの
うち 877 が通過、失敗 0、対象外 19。[v1.20.0 の受入証跡](https://github.com/hagix9/sinter/releases/tag/v1.20.0)と[manifest](https://github.com/hagix9/sinter/blob/main/release/evidence/v1.20.0/acceptance-manifest.json)）。
Sinter v1.19.0 は同じ 8 ターゲットでの full の受入検証を同じ件数で通過しています（896 チェックの
うち 877 が通過、失敗 0、対象外 19。[v1.19.0 の受入証跡](https://github.com/hagix9/sinter/releases/tag/v1.19.0)と[manifest](https://github.com/hagix9/sinter/blob/main/release/evidence/v1.19.0/acceptance-manifest.json)）。
Sinter v1.18.1 は同じ 112 チェックのシナリオを 6 ターゲットで実行しました（672 チェックの
うち 656 が通過、失敗 0、対象外 16）。RHEL 9 と RHEL 10 は実行していません（そのリリースに
限った Owner の例外）。Secure MCP Tunnel 経由の ChatGPT 接続は正式な受入試験を完了して
おらず、端から端までの動作は未確認でした。v1.18.0 の受入証跡にも既知の制限があります。
Linux x86_64 検証ゲートは、製品の入力（ソース、依存関係、Rust のテスト）が同一の以前の
リリース候補コミットで実行したため、公開した manifest はゲートのコミットについてリリースの
checker で不合格になります（限定的な Owner の例外として記録）。
[v1.18.1 の受入証跡](https://github.com/hagix9/sinter/releases/tag/v1.18.1)と
[manifest](https://github.com/hagix9/sinter/blob/main/release/evidence/v1.18.1/acceptance-manifest.json)。
Sinter v1.17.1（Tunnel Apply のセキュリティ修正リリース）も同じ件数で通過しています。
Sinter v1.18.0 も同じ6ターゲットでの full の受入検証（672チェックのうち656が通過、失敗0、対象外16。[v1.18.0 の受入証跡](https://github.com/hagix9/sinter/releases/tag/v1.18.0)と[manifest](https://github.com/hagix9/sinter/blob/main/release/evidence/v1.18.0/acceptance-manifest.json)）を通過しています。
Sinter v1.17.0 も同じ6ターゲットでの full の受入検証（672チェックのうち656が通過、失敗0、対象外16。[v1.17.0 の受入証跡](https://github.com/hagix9/sinter/releases/tag/v1.17.0)と[manifest](https://github.com/hagix9/sinter/blob/main/release/evidence/v1.17.0/acceptance-manifest.json)）を通過しています。
Sinter v1.16.0 も以前の同じ8台での受入検証（840チェックのうち827が通過、失敗0、対象外13。[v1.16.0 の受入証跡](https://github.com/hagix9/sinter/releases/tag/v1.16.0)と[manifest](https://github.com/hagix9/sinter/blob/main/release/evidence/v1.16.0/acceptance-manifest.json)）を通過しています。
Sinter v1.15.0 も以前の同じ8台での受入検証（608チェックのうち606が通過、失敗0、対象外2。[v1.15.0 の受入証跡](https://github.com/hagix9/sinter/releases/tag/v1.15.0)と[manifest](https://github.com/hagix9/sinter/blob/main/release/evidence/v1.15.0/acceptance-manifest.json)）を通過しています。
Sinter v1.14.1 も以前の同じ8台での受入検証（480チェック、失敗0。[v1.14.1 の受入証跡](https://github.com/hagix9/sinter/releases/tag/v1.14.1)と[manifest](https://github.com/hagix9/sinter/blob/main/release/evidence/v1.14.1/acceptance-manifest.json)）を通過しています。
Sinter v1.14.0 も以前の同じ8台での受入検証（480チェック、失敗0。[v1.14.0 の受入証跡](https://github.com/hagix9/sinter/releases/tag/v1.14.0)と[manifest](https://github.com/hagix9/sinter/blob/main/release/evidence/v1.14.0/acceptance-manifest.json)）を通過しています。
Sinter v1.13.0 も以前の同じ8台での受入検証（480チェック、失敗0。[v1.13.0 の受入証跡](https://github.com/hagix9/sinter/releases/tag/v1.13.0)と[manifest](https://github.com/hagix9/sinter/blob/main/release/evidence/v1.13.0/acceptance-manifest.json)）を通過しています。
Sinter v1.12.0 も以前の同じ8台での受入検証（480チェック、失敗0。[v1.12.0 の受入証跡](https://github.com/hagix9/sinter/releases/tag/v1.12.0)と[manifest](https://github.com/hagix9/sinter/blob/main/release/evidence/v1.12.0/acceptance-manifest.json)）を通過しています。
Sinter v1.11.0 も以前の同じ8台での受入検証（312チェック、失敗0。[v1.11.0 の受入証跡](https://github.com/hagix9/sinter/releases/tag/v1.11.0)と[manifest](https://github.com/hagix9/sinter/blob/main/release/evidence/v1.11.0/acceptance-manifest.json)）を通過しています。
Sinter v1.10.0 も以前の同じ8台での受入検証（312チェック、失敗0。[v1.10.0 の受入証跡](https://github.com/hagix9/sinter/releases/tag/v1.10.0)と[manifest](https://github.com/hagix9/sinter/blob/main/release/evidence/v1.10.0/acceptance-manifest.json)）を通過しています。
Sinter v1.9.0 も以前の同じ8台での受入検証（312チェック、失敗0。[v1.9.0 の受入証跡](https://github.com/hagix9/sinter/releases/tag/v1.9.0)と[manifest](https://github.com/hagix9/sinter/blob/main/release/evidence/v1.9.0/acceptance-manifest.json)）を通過しています。
Sinter v1.8.0 も以前の同じ8台での受入検証（264チェック、失敗0。[v1.8.0 の受入証跡](https://github.com/hagix9/sinter/releases/tag/v1.8.0)）を通過しています。
Sinter v1.7.0 も以前の同じ8台での受入検証（264チェック、失敗0。[v1.7.0 の受入証跡](https://github.com/hagix9/sinter/releases/tag/v1.7.0)）を通過しています。
Sinter v1.5.2 も以前の同じ8台での受入検証（264チェック、失敗0。[v1.5.2 の受入証跡](https://github.com/hagix9/sinter/releases/tag/v1.5.2)）を通過しています。
Sinter v1.5.1 も以前の同じ8台での受入検証（264チェック、失敗0。[v1.5.1 の受入証跡](https://github.com/hagix9/sinter/releases/tag/v1.5.1)）を通過しています。
Sinter v1.5.0 も以前の同じ8台での受入検証（264チェック、失敗0。[v1.5.0 の受入証跡](https://github.com/hagix9/sinter/releases/tag/v1.5.0)）を通過しています。
Sinter v1.4.0 も以前の同じ8台での受入検証（264チェック、失敗0。[v1.4.0 の受入証跡](https://github.com/hagix9/sinter/releases/tag/v1.4.0)）を通過しています。
Sinter v1.2.0 も以前の同じ8台での受入検証（1240チェック、失敗0。[v1.2.0 の受入証跡](https://github.com/hagix9/sinter/releases/tag/v1.2.0)）を通過しています。
Sinter v1.1.3、v1.1.2、v1.1.1、v1.1.0、v1.0.0 も以前の同じ8台での受入検証
（408/408）を、v0.5.1 と v0.4.1 もそれぞれ以前の8台での受入検証（344/344）を通過しており、その記録は履歴として
保持します。他の各point releaseや将来のリリースを
個別に検証したという意味ではありません。
過去の v0.2.1 は従来のディストリビューション別アセットのままです。
現在のダウンロードは[インストール](https://sinter.fulltrust.co.jp/ja/getting-started/installation/)
を参照してください。

すべての管理対象に必要なもの:

- systemd
- OpenSSH サーバ（厳格な `known_hosts` 検証）
- `/bin/sh`
- `attr` パッケージ（`/usr/bin/getfattr`）— 詳細は下記
- 権限昇格が必要な場合はパスワードなしの `sudo -n`

### `attr` パッケージはターゲットの要件です

Sinter はパスを書き込む・読み取る（または信頼すべき親ディレクトリを確認する）
前に、そのパスの拡張属性と POSIX ACL を列挙し、安全だと証明できない
セキュリティメタデータを持つパスは上書きせずに拒否します。この列挙は
`/usr/bin/getfattr`（`attr` パッケージが提供）を使用します。
`/usr/bin/getfacl`（`acl` パッケージ）は任意です。不在なら Sinter は
`getfattr` で ACL を読み取ります。

最小構成やクラウドのイメージには `attr` が入っていないことがよくあります
（v1.22.0 の検証では Rocky Linux 8 と Ubuntu のクラウドイメージに
ありませんでした）。各ターゲットで `test -x /usr/bin/getfattr` を確認して
ください。Sinter は実行の接続時に確認し、自分の判断でインストールする
ことはありません。レシピでインストールすることはできます（後述）。

これを必要とするリソースタイプは `file`・`template`・`directory`・`link`・
`file_merge`・`ini_file`・`dnf_repository`・`dnf_module`・`systemd_timer`・
`kernel_module`・`sysctl`・`tuned`・`locale`・`timezone`・`selinux_boolean`・
`selinux_fcontext`・`selinux_port`・`crypto_policy` とプラグインの設定ファイル型で、ほかに `backup.paths` と
`sinter collect` も必要とします。そのほかのタイプ（`package`・`service`・
`user`・`group`・`command`・`hostname`・`nm_connection`・`postgresql_role`）は
必要としません。

不在で、かつその実行に必要とするリソースがある場合、`sinter plan` と
`sinter apply` は最初のリソースに進む前に、ターゲットごとに 1 つの注記を
標準エラーに出力し、実行レポートの先頭でも繰り返します（JSON では
`target_notices`）。`sinter audit` も注記を出力し、該当するリソースを
エラーとして示します。終了コードは変わりません。SSH ターゲットでは、コントローラではなく管理対象ホストに
インストールするよう示します:

```text
sinter: note: SSH target 192.0.2.10 (hostname web1) has no /usr/bin/getfattr (package 'attr'):
Sinter cannot inspect access metadata (POSIX ACLs, SELinux labels, other extended attributes)
there, so it refuses what needs it before that changes anything: 2 resource(s): app-conf,
app-dir. Resources that do not need it run normally. Install the package on the managed host,
not on the controller that runs sinter: apt install attr, or put a package resource that installs
it (name: attr, state: present) before them in the recipe. Sinter never installs it on its own
```

必要とする各リソースはこれまでどおり、何かを変更する前にフェイルクローズし、
不足しているプログラムを示すエラーを返します:

```text
app-conf: the target has no /usr/bin/getfattr, so the access metadata (POSIX ACLs, SELinux
labels, other extended attributes) of parent path / cannot be inspected and Sinter refuses to
read or change the path; this is a missing program on the target, not an unsafe path (install
the 'attr' package on the managed host: apt install attr; Sinter never installs it)
```

plan は最初のそのようなリソースで停止します（終了コード 4）。apply はほかの
失敗と同じく最初のそのようなリソースで停止し、それより前のリソースは適用され、
後のリソースは実行されません。

ターゲットごとに 1 回インストールしてください。この拒否は仕様であり、
バイパスされることはありません:

```sh
sudo apt install attr          # Debian / Ubuntu
sudo dnf install attr          # RHEL 系（Rocky など）
```

### レシピで `attr` をインストールする

必要とするリソースより前に、`attr` をインストールする `package` リソース
（`state: present`。RHEL 系では `attr.x86_64` なども可）を置くと、1 回の実行で
済みます:

```yaml
version: 1
resources:
  - id: tools
    type: package
    with: { name: attr, state: present }
  - id: app-conf
    type: file
    with: { path: /etc/app.conf, content: "a = 1\n" }
```

この場合、plan は後のリソースを拒否しません。確認できていないため、成功する
変更としてではなく `unknown` として報告します:

```text
parent path check deferred to apply: the target has no /usr/bin/getfattr now, and package
resource tools is to install the 'attr' package earlier in this run; apply looks for
/usr/bin/getfattr again after it, then checks the path in full (parent directories, ACLs,
extended attributes, SELinux labels) and refuses it if the program is still missing or the path
is not safe; nothing at the path was observed
```

apply は、そのリソースが成功したあとにプログラムをもう一度確認し、後の
リソースに対して通常の確認をすべて行います。プログラムがまだない場合や、
親ディレクトリ・ACL・ラベルが安全でない場合は、そのリソースを拒否します。
インストールに失敗すると、ほかの失敗と同じく実行は停止します。

- 判断は実行順（`depends_on` を含む）によります。必要とするリソースより後の
  `package` リソースや、条件が偽とわかっているものは役に立ちません。条件を
  実行前に判定できないときは、plan は "may install" と示します。パッケージを
  インストールする `command` は認識せず、plan はその後のリソースを拒否します。
- パッケージは導入済みなのにプログラムがない場合、そのリソースは何も変更せず、
  plan は後のリソースを拒否します。ホストでパッケージを再インストールして
  ください。
- `backup.paths` は最初のリソースより前にコピーされるため、これを宣言する
  レシピでは実行前にパッケージが必要です。
- [承認済みプラン](/ja/reference/cli/#接続リスクの承認approveapprovals)には `unknown` のリソースを含められません。
  先に専用のレシピでパッケージをインストールし、残りを plan して承認して
  ください。
- 無人実行では
  [`sinter apply --require-target-tools`](/ja/reference/cli/#require-target-toolsv1220-から)
  を使うと、プログラムがなく、レシピが間に合うように確実にインストールする
  とは言えないとき、最初の変更の前に停止します。`--approval` を付けた実行では、
  停止した時点で承認は使用済みです。

イメージの既定値を仮定せず、必要なツールが不在の場合だけ `attr` を
インストールしてください。

## コントローラ

コントローラ（`sinter` を実行する側）は macOS、Ubuntu 24.04 LTS、
Ubuntu 26.04 LTS、Rocky Linux 9、Rocky Linux 10、RHEL 9、RHEL 10、
AlmaLinux 9、AlmaLinux 10、その他バイナリがビルドできる x86_64 Linux
環境でサポートされます。Linux 版のリリースバイナリは glibc 2.34 以降
（`GLIBC_2.34`）が必要なので、EL8（glibc 2.28）では動きません。Sinter は対応する
コントローラで実行し、EL8 のホストは SSH で管理してください。Sinter のリリースバイナリは単一の Linux x86_64
アーティファクトです。公開済み v0.2.1 は
ディストリビューション別アセットを維持します
（[インストール](/ja/getting-started/installation/)を参照）。

## v1.2.0 公開前のシークレット機能の実機受入検証

暗号化シークレット機能（`sinter secrets`、`file.content: { secret: … }`、
`user.password_hash`）は v1.2.0 に含まれますが、リリース前の
**2026-10-04** に、ソースコミット
`bce63a5fe8a6ab8e8756f7e117b6c707ea124b91` からのリリース前ビルドで、
リリース受入と同じ 8 ターゲット上で実機受入検証を行いました。

| ターゲット | OS | sudo | 結果 |
|---|---|---|---|
| Ubuntu 24.04 LTS | 24.04.5 | sudo 1.9.15p5 | 合格 |
| Ubuntu 26.04 LTS | 26.04.1 | **sudo-rs 0.2.13** | 合格 |
| Rocky Linux 9 | 9.8 | sudo 1.9.17p2 | 合格 |
| Rocky Linux 10 | 10.2 | sudo 1.9.17p2 | 合格 |
| RHEL 9 | 9.8 | sudo 1.9.17p2 | 合格 |
| RHEL 10 | 10.2 | sudo 1.9.17p2 | 合格 |
| AlmaLinux 9 | 9.8 | sudo 1.9.17p2 | 合格 |
| AlmaLinux 10 | 10.2 | sudo 1.9.17p2 | 合格 |

すべて x86_64 です。**8 ターゲット中 8 ターゲットで合格**しました。

この検証で用いたバイナリは 1 つだけで、Rocky Linux 9.8 x86_64 上で追加
フラグなしの `cargo build --locked --release` によりビルドされ、SHA-256 は
`fe1a200e896b287c98543b6450298bc469ab3aff6bb427dbe77be91eb8b4488b`、必要とする
GLIBC の最大バージョンは `GLIBC_2.34` です。使用前に 8 ターゲットすべてで
バイナリが同一であることを確認しました。**これは公開済みのリリース
アーティファクトではありません**: `sinter-v1.2.0-linux-x86_64.tar.gz` ではありません。
上でリンクした v1.2.0 の受入証跡はリリースアーティファクトを対象としており、ここで述べた
シークレットの受入検証は再実行しておらず、`user.password_hash` もリリースアーティファクトでは
再実行していません。

受入検証した内容:

- **ファイルシークレット** — バイト単位の公開（NUL・CRLF を含むランダム
  バイナリ、末尾改行なし）、宣言した owner/group/mode、`validate` / `plan` /
  `apply` / `audit`、冪等性、外部からの変更の drift と復元、identity が無い /
  誤っている場合のフェイルクローズ。
- **`password_hash`** — 変更 1 回につき実際の `sudo -n /usr/sbin/chpasswd -e`
  が 1 回、ハッシュは標準入力のみ、保存されたフィールドとの照合および
  ターゲット上での `crypt` による機能確認、`sudo` 配下の
  `getent -s files shadow`、`/etc/shadow` の mode・owner 不変、`--sudo` なしの
  失敗、最終変更日の記録。
- **`$y$` の挙動** — Ubuntu 24.04、Ubuntu 26.04、Rocky Linux 10、RHEL 10、
  AlmaLinux 10 では受理・保存。Rocky Linux 9、RHEL 9、AlmaLinux 9 では
  **拒否**されます。拒否メッセージは
  `yescrypt ($y$) hashes are not supported on this platform (RHEL-family 9); use a $6$ hash`
  であり、`chpasswd` は呼ばれず、保存されたフィールドは変化しません。
- **ロック済みアカウントの保護** — *異なる*ハッシュでロックされたアカウントは
  コマンドが 1 つも実行されない段階で拒否され（`chpasswd` 0 回、保存
  フィールド不変、ロックは維持、`audit` は `DRIFT` を報告）、同じハッシュでは
  何も起こりません。
- **sudo-rs** — Ubuntu 26.04 のネイティブ sudo は sudo-rs 0.2.13 です
  （`/usr/bin/sudo` → `/usr/lib/cargo/bin/sudo`）。ハッシュとファイルペイ
  ロードを標準入力で渡す動作は、ローカルパイプと pty なしの SSH チャネルの
  両方で成功しました。どのターゲットにも何もインストール・置換していません。
- **SSH** — ホスト鍵を厳格に検証しつつ、各ターゲット自身の sshd に対して
  Sinter を SSH 経由で実行。16 MiB のシークレットは Ubuntu 26.04 で
  **4.2 秒**、Rocky Linux 9 で **4.4 秒**（Sinter の最大 RSS はそれぞれ
  93,580 kB、92,692 kB）で、300 秒の標準入力期限に十分余裕があります。残り
  6 ターゲットでも、同じホスト鍵検証付き SSH スモークを小さいペイロードで
  実行しました。
- **漏洩なし** — 8 ターゲットすべてで、Sinter の出力、sudo ログ、システムの
  認証ログ、証跡ファイル、ファイル名、プロセス一覧にシークレットは 1 件も
  検出されませんでした。
- **後片付け** — すべてのターゲットが基準状態（アカウントデータベース、
  subuid/subgid、パッケージ、有効ユニット、`authorized_keys`）と、元の
  `TERMINATED` の電源状態に戻りました。

この記録の限界（省略せず明記します）:

- SSH はターゲット自身の sshd への loopback 経由です。Sinter の SSH トランス
  ポート、ターゲットの sshd、ホスト鍵検証、リモート実行経路は立証しますが、
  外部ネットワーク経路の性能は測定していません。
- プロセス引数のサンプリングはベストエフォートです。より強い証拠は sudo
  ログと、Sinter が標準入力のみで秘密情報を渡す設計です。
- シークレットとして配置した鍵は Ed25519 のみで、他の鍵形式は検証して
  いません。
- FIPS モード、exFAT・ネットワークボリューム、NSS のみで提供されるアカウント、
  パスワードのマーカー `*` / 空 / `!*`、`user` / `group` の作成・削除の各
  次元は検証していません。これらはスクリプト化されたテストのみでカバーされて
  います。

## 明示的に非対応のもの

- その他のディストリビューション。`/etc/os-release` の `ID_LIKE` が対応する系統
  （`debian`、`ubuntu`、`rhel`、`fedora`、`centos`）を示すものは、その系統の
  バックエンドで動かしますがサポート対象外です。それ以外は、バックエンドを推測する
  代わりに capability エラーでフェイルクローズします。バックエンドは版ではなく系統で選びます（Debian /
  Ubuntu → apt、Red Hat 系 → dnf）。対応する系統の別の版も同じバックエンドで
  動かしますが、上の表に無い版はサポート対象外です。
- aarch64 のアーティファクトは検証されていません — ビルドが存在しても
  サポートを意味しません。

## スコープ

Sinter のスコープには動的インベントリ、ロール、コードを実行するプラグイン、
オーケストレーション、組み込みスクリプトは含まれません。[Resource Plugins](/ja/reference/resource-plugins/)
（v1.9.0 から）はデータのみで、公式 catalog に限られます。リリース履歴は
[CHANGELOG](https://github.com/hagix9/sinter/blob/main/CHANGELOG.md)を
参照してください。
