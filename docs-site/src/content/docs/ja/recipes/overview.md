---
title: レシピ概要
description: Sinter v1.25.0 がサポートする機能で構成されたレシピ例。
---

以下の例はすべて v1.25.0 に実装されたリソースタイプとフィールドのみを
使います。
リソースタイプはプラットフォーム中立で、Sinter はターゲットに応じて `apt` か `dnf` を
選びます。ただし、パッケージ名やサービス名は Ubuntu と RHEL 系で同じとは限りません
（例: `apache2` / `httpd`）。そのようなリソースは、プラットフォーム条件付きの例のように、
`facts.os.family` の `when` で選んでください。

## パッケージ + サービスのベースライン

```yaml
version: 1

resources:
  - id: nginx
    type: package
    with:
      name: nginx
      state: present

  - id: nginx_service
    type: service
    with:
      name: nginx
      state: running
      enabled: true
    depends_on: [nginx]
```

## ハンドラ付きの管理対象設定ファイル

```yaml
version: 1

resources:
  - id: app_conf
    type: file
    with:
      path: /etc/myapp/config.ini
      content: |
        [server]
        listen = 8080
      mode: "0640"
      owner: root
      group: root
    notify: [restart_app]

  - id: app_service
    type: service
    with:
      name: myapp
      state: running
      enabled: true

handlers:
  - id: restart_app
    service: myapp
    action: restart
```

ハンドラは apply の最後に `myapp` を 1 回だけ再起動します。ファイルが
実際に変更された場合に限られます。

## ハンドラ付きの systemd ユニットファイル

```yaml
version: 1

resources:
  - id: app_unit
    type: file
    with:
      path: /etc/systemd/system/myapp.service
      content: |
        [Unit]
        Description=My app

        [Service]
        ExecStart=/opt/myapp/bin/myapp

        [Install]
        WantedBy=multi-user.target
      mode: "0644"
      owner: root
      group: root
    notify: [restart_app]

  - id: app_service
    type: service
    with:
      name: myapp.service
      state: running
      enabled: true
    depends_on: [app_unit]

handlers:
  - id: restart_app
    service: myapp.service
    action: restart
```

`systemctl daemon-reload` は Sinter が実行するため、そのための `command`
リソースは不要です。ユニットファイルが変更されたので、`service` リソースが
判断する前にマネージャが reload されます。ハンドラが実行される前にもマネージャの
状態は確認されますが、新しい変更またはマネージャの古い状態がある場合にだけ再度
reload されます。同期済みの同じ変更では 2 回目の reload は行われません。
`depends_on` でユニットファイルをサービスより前に置いています。Sinter は
リソースの順序を並べ替えないためです。reload はユニット定義を読み直すだけで、
変更したユニットファイルを稼働中のプロセスに反映するのは `restart` ハンドラ
です。何も変更がなければ、2 回目の apply では reload も restart も行われません。
[service](/ja/reference/resources/service/#マネージャの自動同期)を参照して
ください。

## ガード付きのワンショットコマンド

```yaml
version: 1

resources:
  - id: mark_provisioned
    type: command
    with:
      program: /usr/bin/touch
      args: ["/var/lib/myapp/provisioned"]
      creates: /var/lib/myapp/provisioned
```

`creates` がコマンドを冪等にします。マーカーが存在しない場合だけ実行
されます。

## プラットフォーム条件付きリソース

```yaml
version: 1

resources:
  - id: debian_only
    type: package
    when: "facts.os.family == 'debian'"
    with:
      name: unattended-upgrades
      state: present
```

## register されたコマンド結果

```yaml
version: 1

resources:
  - id: probe
    type: command
    with:
      program: /usr/bin/test
      args: ["-f", "/etc/myapp/ready"]
      success_codes: [0, 1]
      changed_when: "false"
      register: probe_result

  - id: follow_up
    type: file
    depends_on: [probe]   # register を読めるのは直接依存するリソースだけ
    when: "registers.probe_result.exit_code == 0"
    with:
      path: /etc/myapp/confirmed
      content: "ready\n"
```

完全なスキーマは[レシピフォーマット リファレンス](/ja/reference/recipe-format/)と
[リソースリファレンス](/ja/reference/resources/)を参照してください。

## 多数のディレクトリとサービスを 1 つのリストで指定する

v1.20.0 からは、共通の値を 1 回だけ書き、各アイテムには違うところだけを書けます。
`depends_on` にはループ全体を指定できます。YAML の例:

```yaml
version: 1

resources:
  - id: app_dirs
    type: directory
    with:
      path: "{{ item.path }}"
      owner: root
      group: "{{ item.group ?? 'root' }}"
      mode: "{{ item.mode ?? '0755' }}"
    loop:
      - { path: /srv/exampleapp }
      - { path: /srv/exampleapp/shared, mode: "0775" }
      - { path: /srv/exampleapp/private, mode: "0750" }

  - id: app_services
    type: service
    depends_on: [app_dirs]
    with:
      name: "{{ item.name }}"
      state: "{{ item.state ?? 'running' }}"
      enabled: "{{ item.enabled ?? true }}"
    loop:
      - { name: exampleapp-web }
      - { name: exampleapp-report, state: stopped, enabled: false }
```

同じレシピの TOML:

```toml
version = 1

[[resources]]
id = "app_dirs"
type = "directory"
loop = [
  { path = "/srv/exampleapp" },
  { path = "/srv/exampleapp/shared", mode = "0775" },
  { path = "/srv/exampleapp/private", mode = "0750" },
]
[resources.with]
path = "{{ item.path }}"
owner = "root"
group = "{{ item.group ?? 'root' }}"
mode = "{{ item.mode ?? '0755' }}"

[[resources]]
id = "app_services"
type = "service"
depends_on = ["app_dirs"]
loop = [
  { name = "exampleapp-web" },
  { name = "exampleapp-report", state = "stopped", enabled = false },
]
[resources.with]
name = "{{ item.name }}"
state = "{{ item.state ?? 'running' }}"
enabled = "{{ item.enabled ?? true }}"
```

誤った値（綴りを間違えた `state`、4 桁の 8 進数でない `mode`、足りないキー）は、接続する前の
レシピの読み込みで拒否します。[共通の値と例外](/ja/concepts/resources/#共通の値と例外)を参照してください。

## 公式レシピ

既存のリソースタイプだけを使う完成したレシピが
[`examples/recipes/`](https://github.com/hagix9/sinter/tree/main/examples/recipes) にあります。使う前に内容を読み、
値を自分の環境に合わせて変えてください。

| ファイル | 内容 | バージョン |
|----------|------|------------|
| `many-directories-and-services.yaml` / `.toml` | 多数のディレクトリ、unit ファイル、サービスを、共通の値と例外を使ってリストで指定 | v1.20.0 |
| `chrony-source.yaml` | chrony の時刻源の追加（公開前に検査） | v1.21.0 |
| `rsyslog-dropin.yaml` | drop-in による rsyslog の規則。`rsyslogd -N1` で検査 | v1.20.0 |
| `logrotate-app.yaml` | アプリケーションのログ 1 つの logrotate の規則 | v1.20.0 |
| `journald-storage.yaml` | 容量の上限を付けた永続ジャーナル — **v1.21.0 で修正、下を参照** | v1.19.0 |
| `kernel-module-deny.yaml` | カーネルモジュールの読み込み拒否 | v1.19.0 |
| `app-from-archive.yaml` | SHA-256 で確認して取得・展開する tar アーカイブのアプリケーション | v1.25.0 |
| `contractor-account.yaml` | 期限付きのアカウント | v1.25.0 |
| `selinux-web-content.yaml` | SELinux が enforcing のまま Web サーバーが使うディレクトリとポート | v1.25.0 |
| `systemd-timer.yaml` | サービスとタイマーによる定期ジョブ | v1.19.0 |

**実測した範囲、v1.20.0（x86_64）:** RHEL 9 / 10 と AlmaLinux 9 / 10 は v1.20.0 のリリース成果物、
Ubuntu 24.04 / 26.04 と Rocky Linux 9 / 10 は v1.20.0 の開発版です（リリース成果物では実測して
いません）。各レシピの適用、2 回目の適用で変更がないこと、`audit`、設定の効果を確かめました。
次の 1 項目を除いて、すべて合格しました。

**実測した範囲、v1.21.0:** `chrony-source.yaml`（`validate` を追加）と `journald-storage.yaml` は、
その後に変わりました。v1.20.0 の結果は、v1.21.0 の形には当てはまりません。v1.21.0 の形は、
**v1.21.0 のリリース成果物で、対応する 8 ターゲットすべて**（x86_64、ターゲットごとに新しいローカルの
KVM 仮想マシン）で実測しました。各レシピの適用、2 回目の適用で変更がないこと、`audit`、設定の効果を
確かめました。`chrony-source.yaml` では、誤った設定、検査プログラムがない・応答しない・失敗する場合、
レシピが管理しない行の誤りを、公開前に拒否し、既存のファイルと動作中のサービスが変わらないことを
確かめました。ほかの公式レシピは、v1.21.0 では実測し直していません。

### 既知の制限: `journald-storage.yaml`

**v1.21.0 から修正済みです。** v1.19.0 と v1.20.0 のレシピでは、`apply` の直後にジャーナルが
永続化されないことがありました。v1.20.0 の受入では、`/var/log/journal` の下にジャーナルの
ファイルがあることを確かめる試験が、AlmaLinux 9 / 10 と RHEL 9 / 10 で**不合格**でした。
`apply`、2 回目の適用、`audit` は合格しています。

- **原因:** `systemd-journald` が `/var/log/journal` に書き始めるのは、flush の要求を受けた後
  だけです。この要求は、通常は起動時に 1 回だけ届きます。そのとき `/var/log/journal` が無いと
  flush は何もせず、その後 `Storage=persistent` で `systemd-journald` を再起動しても、書き込み先は
  `/run/log/journal` のままです。`/run` の内容は、再起動や異常終了で失われます。決めているのは
  このディレクトリの有無で、ディストリビューションではありません。ディレクトリが無ければ、以前の
  レシピは Rocky Linux 9 / 10 と Ubuntu 24.04 でも同じように失敗しました。
- **修正:** v1.21.0 のレシピは、ディレクトリを作り、ディストリビューションが定める所有者、mode、
  ACL、ラベルを `systemd-tmpfiles` で設定し、`systemd-journald` を再起動し、`journalctl --flush` を
  実行してから、再起動した journald の開始メッセージを `/var/log/journal` から読めることを
  確かめます（以前のメッセージは根拠にしません）。`apply` より前のログも、
  OS を再起動せずに、直後からディスクにあります。
- **途中の手順が失敗したとき:** `apply` は失敗で終わります（終了コード 5。timeout や接続断では 6）。
  原因を取り除いて、同じレシピをもう一度適用してください。最初の手順からやり直し、ログは消さず、
  同じ状態になります。レシピは、最後の手順の後にだけ
  `/etc/systemd/journald.conf.d/60-sinter-storage.applied` を書きます。それまでは、`plan` が残りの
  手順を示し、`audit` が drift（終了コード 7）を報告します。完了済みのホストでは、`apply` は何も変えず、
  journald も再起動しません。
- **以前のレシピを適用したホスト:** 新しいレシピを適用してください。残りの手順が実行されます。
  新しいレシピを使わない場合は `sudo journalctl --flush` を実行します。`Storage=persistent` が
  配置済みなら、OS の再起動でも永続化されます。
- **CLI 専用:** 手順はコマンドで、ホストの状態は
  [probes](/ja/reference/recipe-format/#probesv1180-から) で読みます。MCP と MCP トンネルはこのレシピを
  拒否し、`sinter approve` でも承認できません。これは意図した制限です。
- **`audit` が見るもの:** drop-in、`.applied` ファイル、前回の起動後に journald が flush したかどうかです。
  `/var/log/journal` の中は見ません。このディレクトリを手で消した場合、次の起動までは報告しません。
  次のコマンドで `system.journal` が 1 つ以上表示されれば、永続化されています
  （`journalctl --disk-usage` は `/run` のジャーナルも数えます）。

```sh
sudo sh -c 'ls -l /var/log/journal/*/system.journal'
```

各手順（ディレクトリの作成、属性の設定、再起動、flush、timeout、接続断）をわざと失敗させ、
同じレシピをもう一度適用して確かめました。`/var/log/journal` がある場合と無い場合の両方について、
`apply` の直後と OS の再起動後も確かめています。v1.21.0 のリリース成果物で対応する 8 ターゲットすべて（x86_64）、それより前に開発版で
aarch64 の仮想マシン（AlmaLinux 9、Rocky Linux 9 / 10、Ubuntu 24.04）で実施しました。

## RHEL 系のレシピ（v1.5.1）

Rocky Linux / RHEL 8、9、10 向けの完成したレシピは、リポジトリの
[`examples/recipes/`](https://github.com/hagix9/sinter/tree/main/examples/recipes) にあります。各ファイルの冒頭に説明があります。リリースごとの
分岐には `facts.os.version_major` を使い、v1.5.1 の検証で Rocky Linux 8.10、9.8、
10.2 で実測しました。

| ファイル | 内容 |
|----------|------|
| `python-el8.yaml` | EL8 の Python 3.6、3.11（+ pip）、3.12 を実際のパッケージ名で導入 |
| `postgresql-os.yaml` | OS の PostgreSQL 16（EL8 / EL9 は stream `postgresql:16`）、検証付きの `postgresql.conf` / drop-in（`--config-file={{ staged }}`）、SCRAM の `pg_hba.conf`、`postgresql_role` |
| `postgresql-pgdg17.yaml` | PGDG の PostgreSQL 17。指紋を照合して固定した鍵と、リポジトリのファイル（`gpgcheck` / `repo_gpgcheck` を有効） |
| `epel-crb.yaml` | EPEL と CRB / PowerTools、それぞれのパッケージ。2 回目の apply は変更なし |
| `signed-repo.yaml` | 任意の署名付き RPM リポジトリ（鍵のファイル、リポジトリのファイル、パッケージ） |
| `apache-htpasswd.yaml` | Basic 認証付きの httpd。パッケージが作る `apache` アカウントを先に宣言し、htpasswd はシークレット、設定ファイルは `httpd -t` で検証 |

## Ansible から移る人のためのレシピ

*v1.25.0 で追加。* [`examples/from-ansible/`](https://github.com/hagix9/sinter/tree/main/examples/from-ansible)
には、`sinter convert ansible` では変換できない目的のためのレシピがあります。アーカイブからの
Tomcat の導入や、鍵付きのベンダーのリポジトリなどです。
[自分で書く](/ja/guides/convert-ansible/#自分で書く)を参照してください。

## OpenStack 2026.1 All-in-One

[`examples/openstack/`](https://github.com/hagix9/sinter/tree/main/examples/openstack) は、1 台の Rocky Linux 10.2 に
OpenStack 2026.1 を構築します（検証・デモ用の構成で、本番向けの安全強化はしていません）。
[OpenStack のチュートリアル](/ja/tutorials/openstack-aio/overview/)で、2026-10-17 の実機受入のコマンドを使って
手順ごとに説明しています。リポジトリのファイルは `gpgcheck=0`（RPM が無署名のため）で `accept_risk: [package-trust]` を宣言しているので、
`sinter plan` と `sinter apply` には `--accept-risk package-trust` を付けます（Sinter v1.22.0 以降。その Sinter での実機実行はまだです）。

:::note[公式レシピコレクション]
キュレーションされたレシピコレクション（例えば `linux-baseline`
セット）は将来のプロダクト改善であり、まだ存在しません。このページは
v1.25.0 が実装しているものだけを記述しています。
:::
