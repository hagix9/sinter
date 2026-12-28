# 公式レシピ（RHEL 系は v1.5.1 から、プラットフォームに依存しないものは v1.19.0 から）

Rocky Linux / RHEL 8、9、10 向けの完成したレシピです。各ファイルの冒頭のコメントに、
何をするのかと、その理由を書いています。リリースごとの手順は
`facts.os.version_major` で選びます。EL8 は SSH の**接続先**としてだけ扱います
（Sinter は EL9 / EL10 か Ubuntu で実行します）。ファイル系のリソースには、ターゲットに
`attr` パッケージが必要です。

| ファイル | 内容 |
|----------|------|
| `python-el8.yaml` | EL8 の Python 3.6、3.11（+ pip）、3.12 を実際のパッケージ名で導入 |
| `postgresql-os.yaml` | OS の PostgreSQL 16、検証付きの設定、SCRAM の `pg_hba.conf`、ロール |
| `postgresql-pgdg17.yaml` | 固定した鍵とリポジトリのファイルで、PGDG の PostgreSQL 17。`initdb` は `postgresql_data_dir` の probe で判定（v1.18.0+。承認なしの plan、apply、audit だけで使え、承認付きの経路では拒否） |
| `epel-crb.yaml` | EPEL と CRB / PowerTools、それぞれのパッケージ |
| `signed-repo.yaml` | 任意の署名付き RPM リポジトリ（先に鍵と URL を置き換える） |
| `apache-htpasswd.yaml` | シークレットの htpasswd による Basic 認証付きの httpd |

プラットフォームに依存しないレシピ（v1.19.0。Ubuntu 24.04 / 26.04 と RHEL 系 9 / 10、
既存のリソースタイプだけを使用）:

| ファイル | 内容 |
|----------|------|
| `kernel-module-deny.yaml` | カーネルモジュール 1 つの読み込みを厳格に防ぐ。`/etc/modprobe.d` のファイルに `install <module> /bin/false` と `blacklist <module>` を書く。`kernel_module` の `state: blacklisted` は `blacklist` の行だけを書くので、明示的な `modprobe`、依存による読み込み、読み込み済みのモジュールは止められない。どちらでもできないこと（アンロード、`insmod`、initramfs）はファイル冒頭のコメントに記載 |
| `systemd-timer.yaml` | 定期ジョブ。`file` で書く oneshot の `.service` と、有効化して開始する `systemd_timer`（毎日の `OnCalendar`、`Persistent`、ランダムな遅延） |
| `journald-storage.yaml` | 再起動後も残るジャーナルとディスク使用量の上限。`/etc/systemd/journald.conf.d` の drop-in（`directory` + `file`）と、`/var/log/journal` の作成、`systemd-journald` の restart、flush、確認を行う手順で、適用の直後からジャーナルをディスクに置く（v1.21.0+）。途中で失敗したら、もう一度適用すると手順を最初からやり直す。完了するまで `audit` は drift を報告する。CLI 専用（command と probes を使うため）。`audit` は合成後の値と使用量は見ない |

v1.20.0 からのプラットフォーム共通レシピ（既存のリソース型だけを使用。実機では未確認で、
残る確認事項は各ファイルに書いてあります）:

| ファイル | 設定するもの |
|----------|--------------|
| `many-directories-and-services.yaml`、`many-directories-and-services.toml` | 多数のディレクトリ、ユニットファイル、サービスを、それぞれ 1 つの一覧から作る。共通の値は 1 度だけ書き、例外だけを個別に指定する。2 つのファイルは同じレシピ |
| `chrony-source.yaml` | 時刻の参照先を 1 つ追加する。Debian 系は `/etc/chrony/sources.d` のファイル、Red Hat 系は `/etc/chrony.conf` の目印付きブロック（公開前に `chronyd -p` で検査、v1.21.0+）。既存の参照先は残る |
| `rsyslog-dropin.yaml` | 1 つの facility のメッセージを専用のログに書く。`/etc/rsyslog.d` のファイルと再起動ハンドラ |
| `logrotate-app.yaml` | そのログを回転させる `/etc/logrotate.d` の規則 |

v1.25.0 からのレシピ（この版で加わった機能を使います。機能は実機で確認済みですが、
このファイル自体は `sinter validate` だけで確認しています）:

| ファイル | 設定するもの |
|----------|--------------|
| `contractor-account.yaml` | 期限付きのアカウント（`user` の `expires`） |
| `selinux-web-content.yaml` | SELinux が enforcing のまま、Web サーバーが使うディレクトリとポート（`selinux_fcontext`、`selinux_port`。Red Hat 系 9 / 10） |
| `app-from-archive.yaml` | tar アーカイブからのアプリケーション。SHA-256 で確認するダウンロードと展開（先に URL とダイジェストを置き換える） |

シークレットは同梱していません。apply の前に作ってください。

- `secrets/app-verifier.age` — PostgreSQL のロール `app` の SCRAM-SHA-256 の
  verifier（生成のための 1 行のコマンドは `postgresql_role` のリファレンスに
  あります）を `sinter secrets encrypt` で暗号化したもの。
- `secrets/htpasswd.age` — htpasswd のファイル（`htpasswd -niB <user>`）を同じ方法で
  暗号化したもの。

```sh
sinter validate examples/recipes/postgresql-os.yaml
sinter apply examples/recipes/postgresql-os.yaml --host <host> --sudo
sinter apply examples/recipes/postgresql-os.yaml --host <host> --sudo   # 変更なし
sinter audit examples/recipes/postgresql-os.yaml --host <host> --sudo
```
