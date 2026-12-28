---
title: リソースリファレンス
description: v1.24.0 に実装されているすべての組み込み Sinter リソースタイプ。
---

Sinter v1.24.0 は 26 の組み込みリソースタイプを実装しています（`selinux_fcontext` と `selinux_port` は v1.25.0 で追加、`selinux_boolean` は v1.22.0 で追加、`postgresql_role` は v1.5.1 で追加、`systemd_timer` と `nm_connection` は v1.15.0 で追加、`file_merge`、`dnf_repository`、`dnf_module`、`crypto_policy`、`sysctl`、`hostname`、`tuned`、`timezone`、`locale`、`kernel_module` は v1.16.0 で追加、`ini_file` と `dnf_repository` のオプションは v1.19.0 で追加）。[Resource Plugins](/ja/reference/resource-plugins/) で追加することもできます。以下の
パラメータはサポートされる完全なセットであり、未知の `with`
フィールドはスキーマエラーです。

| タイプ | 用途 | 主要パラメータ |
|--------|------|----------------|
| [file](/ja/reference/resources/file/) | 通常ファイルの内容とメタデータ | `path`、`state`、`content`/`source`/`url`、`owner`、`group`、`mode` |
| [directory](/ja/reference/resources/directory/) | ディレクトリの存在とメタデータ | `path`、`state`、`owner`、`group`、`mode`、`archive` |
| [link](/ja/reference/resources/link/) | シンボリックリンク | `path`、`target`、`state` |
| [template](/ja/reference/resources/template/) | コントローラ側テンプレートのレンダリング | `path`、`source`、`vars`、`mode` |
| [command](/ja/reference/resources/command/) | 正確な argv によるプログラム実行 | `program`、`args`、`creates`/`removes`、`changed_when`、`register` |
| [package](/ja/reference/resources/package/) | パッケージのインストール/削除（apt/dnf） | `name`、`state` |
| [service](/ja/reference/resources/service/) | systemd の状態と有効化 | `name`、`state`、`enabled` |
| [systemd_timer](/ja/reference/resources/systemd_timer/) | systemd タイマーのユニットと有効化 | `name`、`on_calendar`、`on_boot_sec`、`state`、`enabled` |
| [nm_connection](/ja/reference/resources/nm_connection/) | NetworkManager の Ethernet プロファイル(v1.15.0 から) | `name`、`ifname`、`autoconnect`、`ipv4`、`ipv6`、`state`、`active` |
| [group](/ja/reference/resources/group/) | ローカル Linux グループ | `name`、`state`、`gid`、`system` |
| [user](/ja/reference/resources/user/) | ローカル Linux ユーザー（`groups_absent` は v1.19.0 から、名前は ASCII 大文字可） | `name`、`state`、`uid`、`group`、`groups`、`groups_absent`、`shell`、`home`、`create_home`、`system`、`password_hash` |
| [file_merge](/ja/reference/resources/file_merge/) | 既存テキストファイルの一部（行、目印付きブロック、`key = value`）（v1.16.0 から） | `path`、`merge`、`line` / `marker`+`content` / `key`+`value`、`state`、`create` |
| [ini_file](/ja/reference/resources/ini_file/) | INI 形式ファイル 1 つの名前付きセクションの宣言キー（管理外のバイトを保持）（v1.19.0 から） | `path`、`settings`（`section`、`key`、`value` または `state: absent`）、`create`、`create_sections`、`owner`、`group`、`mode` |
| [dnf_repository](/ja/reference/resources/dnf_repository/) | `/etc/yum.repos.d` のリポジトリ 1 セクション（v1.16.0 から） | `name`、`file`、`enabled`、`baseurl`、`gpgcheck`、`gpgkey`、`state`。v1.19.0 から: `priority`、`cost`、`excludepkgs`、`includepkgs`、`module_hotfixes`、`skip_if_unavailable`、`metadata_expire`、`countme`、`timeout`、`retries`、`proxy` |
| [dnf_module](/ja/reference/resources/dnf_module/) | DNF 4 のモジュールストリームの状態（v1.16.0 から） | `name`、`stream`、`state` |
| [crypto_policy](/ja/reference/resources/crypto_policy/) | システム全体の暗号ポリシー（RHEL 系）（v1.16.0 から） | `policy` |
| [sysctl](/ja/reference/resources/sysctl/) | カーネルパラメータ 1 つ: 実行中の値と永続設定（v1.16.0 から） | `name`、`value`、`state`、`runtime`、`persist` |
| [hostname](/ja/reference/resources/hostname/) | 静的ホスト名（v1.16.0 から） | `name` |
| [tuned](/ja/reference/resources/tuned/) | 選択中の TuneD プロファイル（v1.16.0 から） | `profile` / `recommended` / `state: off`、`verify` |
| [timezone](/ja/reference/resources/timezone/) | システムのタイムゾーン（v1.16.0 から） | `name` |
| [selinux_boolean](/ja/reference/resources/selinux_boolean/) | SELinux の boolean 1 つ: 実行時の値と永続の値（v1.22.0 で追加） | `name`、`value`、`persist` |
| [selinux_fcontext](/ja/reference/resources/selinux_fcontext/) | SELinux のファイルコンテキストのローカルな規則 1 つと、既存のファイルのラベル（v1.25.0 で追加） | `target`、`setype`、`file_type`、`relabel`、`state` |
| [selinux_port](/ja/reference/resources/selinux_port/) | ポート 1 つ（または範囲）の SELinux タイプ（v1.25.0 で追加） | `port`、`protocol`、`setype`、`state` |
| [locale](/ja/reference/resources/locale/) | システムの既定ロケール（v1.16.0 から） | `lang`、`lc` |
| [kernel_module](/ja/reference/resources/kernel_module/) | 今と起動時に読み込むカーネルモジュール、または blacklist（v1.16.0 から） | `name`、`state`、`runtime`、`persist` |
| [postgresql_role](/ja/reference/resources/postgresql_role/) | ローカルの PostgreSQL サーバーのロール（v1.5.1 から） | `name`、`state`、`login`、`superuser`、…、`connection_limit`、`password_verifier` |

## 共通の規約

- `path` 系パラメータは絶対パスです。親パスはあらかじめ存在し、
  信頼境界チェック（予期しないシンボリックリンクがないこと。`/tmp` や
  `/var/tmp` のようなスティッキーで root 所有の共有ディレクトリは許容され、
  root として実行する場合は非特権アカウント自身のディレクトリ配下のパスも
  許容されます）を通過する必要があります（[file § 信頼境界](/ja/reference/resources/file/#信頼境界)参照）。
- `mode` は引用符付きの 4 桁 8 進数文字列（`"0644"`）です。v1.20.0 からは、
  ループの `item` と変数の式（`mode: "{{ item.mode ?? '0644' }}"`）でも書けます。
  式の値は同じ形の文字列か、「指定しない」を表す null でなければなりません。
  値はレシピの読み込み時に決まり、検査されます。facts、コマンドの結果、sensitive な
  変数は使えません。トンネル経由ではリテラルだけを受け付けます。
- `state` はファイルシステム系リソースでは `present` がデフォルト
  です。`package` では明示的に必須です。
- 内容の公開はアトミック（rename）です。省略された既存のメタデータは
  保持されます。
- すべてのタイプは冪等です。収束済みのリソースは再適用しても
  何も変更しません。


提供していないもの: カーネルの起動引数とブートローダー（GRUB）の設定。
誤った変更でホストが起動しなくなるおそれがあり、対応するすべてのシステムで
再起動を含む試験をしてからでないと提供できないためです。設計は記録して
あります（DESIGN §58）。それまでは、ディストリビューションのツールを手で
使ってください。
