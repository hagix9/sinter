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
| RHEL 9 | x86_64 | dnf | サポート。v1.16.0 まで受入検証済み、v1.17.0、v1.17.1、v1.18.0、v1.18.1 では**未実行** |
| RHEL 10 | x86_64 | dnf | サポート。v1.16.0 まで受入検証済み、v1.17.0、v1.17.1、v1.18.0、v1.18.1 では**未実行** |
| AlmaLinux 9 | x86_64 | dnf | サポート、受入検証済み |
| AlmaLinux 10 | x86_64 | dnf | サポート、受入検証済み |
| Oracle Linux | x86_64 | dnf | 互換性見込み — 受入検証は未実施 |
| Rocky Linux / RHEL / AlmaLinux 8 | x86_64 | dnf | SSH の接続先としてのみ（v1.5.1 から）。v1.5.1 の検証で Rocky Linux 8.10 を確認（8台の受入マトリクス外） |

Oracle LinuxはRHEL系platformとして認識され、SinterのDNF backendを
使用します。対応するRHEL系実装と互換性があると見込まれますが、現在
Sinterの実ホスト受入マトリクスには含まれていません。

**パッケージ削除（`state: absent`、v1.8.0 から）**の検証には 2 つの段階があります。v1.18.0 の
リリース受入では、Ubuntu 24.04/26.04、Rocky Linux 9/10、AlmaLinux 9/10 で 1 つのパッケージ
（Ubuntu は `sl`、RHEL 系は `tree`）を削除し、ネイティブのパッケージツールで確認しました。
RHEL 9/10 でこの削除を最後に確認したのは v1.16.0 のリリース受入です。より広いケース（依存による拒否、ロック競合、
スクリプト失敗、中断）を実機で試したのは Ubuntu 24.04、Rocky Linux 9.8、Rocky Linux 10.2 だけです。
Ubuntu 26.04、RHEL、AlmaLinux は同じツールを使いますが、これらのケースは未検証です。
Oracle Linux と Rocky Linux 8 は削除が未検証です。
[package リファレンス](/ja/reference/resources/package/)を参照してください。

RHEL系ターゲットでは、標準的に構成されたDNFリポジトリが機能している
必要があります。リポジトリの転送と認証はネイティブのdnf/librepo
スタックに委任されます — プロバイダがエンタイトルメントを供給する
クラウドイメージを含む — ため、Sinter固有のリポジトリ設定は不要です。

## 統一 Linux x86_64 配布

Sinter v1.18.1では、対応するすべてのx86_64向けバージョンラインに
`sinter-v<VERSION>-linux-x86_64.tar.gz` を1つ配布します。
実行ファイルは共通ですが、実行時の検出により Ubuntu は APT、RHEL系は
DNF を使います。任意の Linux や他のアーキテクチャへの対応を意味しません。

v1.0.0 以降の各リリースは、公開前にリリース成果物そのものを受入検証し、受入manifest、
raw log、チェックサムをリリースアセットとして公開します（[受入証跡](https://github.com/hagix9/sinter/blob/main/release/ACCEPTANCE_EVIDENCE.md)参照）。
v1.17.0 からは、変更の影響に応じて範囲を決めます。full の受入（すべての対応ターゲットで
すべてのチェック）か、full が必要な条件に当たらない場合は、AlmaLinux と RHEL を互換
プロファイルで行う代表受入です。

現行リリースの Sinter v1.18.1 は、Linux x86_64 検証ゲートを通過した後、リリース成果物そのもの
（`sinter-v1.18.1-linux-x86_64.tar.gz`）を **full の受入**で受入検証しました。ターゲットごとに
新しいローカルの x86_64 仮想マシン（エミュレーションではなく、ハードウェアによる native の
仮想化）を使いました。

| ターゲット | v1.18.1 のリリース受入 |
|------------|------------------------|
| Ubuntu 24.04 x86_64 | すべてのチェック |
| Ubuntu 26.04 x86_64 | すべてのチェック |
| Rocky Linux 9.9 x86_64 | すべてのチェック |
| Rocky Linux 10.3 x86_64 | すべてのチェック |
| AlmaLinux 9.9 x86_64 | すべてのチェック |
| AlmaLinux 10.3 x86_64 | すべてのチェック |
| RHEL 9 x86_64 | **未実行**（v1.18.1 に限った Owner の例外） |
| RHEL 10 x86_64 | **未実行**（v1.18.1 に限った Owner の例外） |

v1.16.0 は同じ full の受入を、RHEL を含む8台のクラウドの x86_64 ホストで行いました。
v1.17.0、v1.17.1、v1.18.0、v1.18.1 は6ターゲットで、ローカルの仮想マシンで行いました。**RHEL 9 と RHEL 10 は
実行していません。** 受入のために承認された Red Hat の購読経路がなく、各リリースは
両ターゲットを名指しした書面の Owner の例外（v1.17.0 から v1.18.0 は期限 2027-01-31、v1.18.1 はそのリリース成果物に限定）のもとで公開します。
Rocky Linux と AlmaLinux の結果は RHEL の結果ではありません。**v1.18.1 での RHEL 固有の
動作と互換性は未確認です。**

各ターゲットで tarball と展開した実行ファイルがバイト単位で同一（SHA-256）であることを確認し、
リリースの受入シナリオを実行しました。v1.16.0 のシナリオ（成果物同一性、プラットフォーム検出、
SSHコマンド実行、`package` のinstall/removeとネイティブ検証・冪等性、パッケージの進捗出力、
`file`、`service`、`command` のguard、変更前失敗、機密の秘匿、strict と default の audit policy を
含む `audit`、plugin コマンド、`recipe_vars`、`systemd_timer`、接続リスクによる拒否と承認つきの
apply、使い捨ての対象への firewalld 0.3.0、非活性の `nm_connection` プロファイル、
`sinter discover`、v1.16.0 のリソースと bundle のチェック）に、v1.17.0 のチェック
（`2025-03-26` と `2026-07-28` のプロトコルと組み込みの Skills による stdio 上の `sinter mcp`、
`package` の `timeout_seconds` の値（検証のみ）、複数版の `kernel-core`、`plan` と `audit` の
SSH 観測のバッチ化）を加えたものです。ターゲットごとの結果と、対象外のチェックとその理由は
[v1.18.1 の受入証跡](https://github.com/hagix9/sinter/releases/tag/v1.18.1)と[manifest](https://github.com/hagix9/sinter/blob/main/release/evidence/v1.18.1/acceptance-manifest.json)にあります。
v1.18.1 は同じ6ターゲットで同じシナリオを実行しました（672チェックのうち656が通過、失敗0、対象外16）。v1.18.0 と v1.17.1（Tunnel Apply のセキュリティ修正リリース）も同じ件数で通過しています。v1.18.1 のリリースには既知の制限があります。RHEL 9 と RHEL 10 は実行していません（このリリースに限った Owner の例外）。Secure MCP Tunnel 経由の ChatGPT 接続は正式な受入試験を完了しておらず、端から端までの動作は未確認です。隔離した、所有者1人の環境でのプレビューとして扱ってください。v1.18.0 の受入証跡にも既知の制限があります。Linux x86_64 検証ゲートは、製品の入力（ソース、依存関係、Rust のテスト）が同一の以前のリリース候補コミットで実行したため、公開した manifest はゲートのコミットについてリリースの checker で不合格になります（限定的な Owner の例外として記録）。
この結果は、上記のpoint releaseでのこのシナリオについてのものです。ほかのpoint releaseやすべての環境での動作を保証するものではありません。リリース受入では、実際の ChatGPT との接続や公式の Secure MCP Tunnel クライアント、Tunnel Apply（`sinter runner`、署名つきの承認、FIDO2 のハードウェアキー）、名前付きの複数トンネルのプロファイル、Skills の取り込み、300 秒を超えて動くパッケージのコマンド、aarch64 の実機（リリース成果物は x86_64 のみ）は確認していません。また、このシナリオが [Resource Plugin](/ja/reference/resource-plugins/) のリソースを適用するのは、宣言した loopback の管理経路で、使い捨ての対象（zone、ダミーの interface、source のネットワーク）への firewalld 0.3.0 だけです（firewalld 0.2.0 plugin の install、verify、remove は行いますが、その規則は適用しません）。`nm_connection` の活性化・非活性化と NetworkManager のチェックポイント、v1.11.0 で追加された機能（ディレクトリ名による bundle、`recipe_paths` 以下の recipe 検索、`inventory.*` の名前）、v1.10.0 で追加された機能（selector、inventory の自動検出、project file、複数の variables file、backup store、partial run）も実行しません。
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

Sinter はパスを書き込む（または信頼すべき親ディレクトリを確認する）
前に、そのパスの拡張属性と POSIX ACL を列挙し、安全だと証明できない
セキュリティメタデータを持つパスは上書きせずに拒否します。この列挙は
`/usr/bin/getfattr`（`attr` パッケージが提供）を使用します。

各ターゲットで `test -x /usr/bin/getfattr` を確認してください。
このツールが不在のターゲットでは、`file`・`template`・`directory`・`link` の
各リソースはすべてフェイルクローズし、不足しているプログラムとその
インストール方法を示すエラーを返します:

```text
cannot inspect access metadata of parent path /; refusing unsafe path;
the target has no /usr/bin/getfattr, so access metadata cannot be inspected
(install the 'attr' package: apt install attr on Debian/Ubuntu,
dnf install attr on RHEL family)
```

ターゲルトごとに 1 回インストールしてください。この拒否は仕様であり、
バイパスされることはありません:

```sh
sudo apt install attr          # Debian / Ubuntu
sudo dnf install attr          # RHEL 系（Rocky など）
```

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

## 未リリースのシークレット機能の実機受入検証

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
