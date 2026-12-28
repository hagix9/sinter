# リソースリファレンス

## 原則

このリファレンスに載っているタイプとフィールドだけを使います。未知の `with`
フィールドはスキーマエラー（終了コード 2）です。ユーザが求めるタイプが存在しない
場合（例: コンテナ、汎用ファイアウォール、GRUB やカーネルコマンドライン、AWS の
リソース）は、Sinter が提供していないと伝えます。構文を創作したり、`command`
リソースで代用したりしてはいけません。

## 同梱ファイル

- [resources.json](resources.json): ドキュメントサイトの `resources.json` から
  `"version"` フィールドを除いたコピー（組み込みのコピーはリリースを名乗りません。
  提供しているバイナリは `sinter --version` と MCP の `serverInfo.version` で分かります）。
- [resources.ja.json](resources.ja.json): その日本語テキスト（概要とパラメータの
  説明のみ）。

`resources.json` の形:

```text
{ "resourceTypes": [
    { "type", "summary", "docPath",
      "parameters": [ { "name", "required", "type", "default", "description" } ],
      "platforms": ["ubuntu", "rocky", "rhel", "almalinux"],
      "example": "<YAML テキスト>" } ] }
```

- `required: true` はそのフィールドが必須であることを示します。`default: null`
  は既定値がないことを示します（説明に別の記載がない限り、省略した属性は管理
  されません）。
- `type` は説明用の文字列（`string (absolute path)`、`integer 1..86400`、
  `{ secret: <path> }`）であり、スキーマ言語ではありません。
- `example` は `resources:` から始まる YAML 断片です。
- `resources.ja.json` は `{ "locale": "ja", "resourceTypes": { "<type>":
  { "summary", "parameters": { "<name>": "<説明>" } } } }` です。フィールド名・
  型・既定値は `resources.json` から取ります。

**収録範囲。** JSON には組み込みの 26 タイプがすべて載っています。主なフィールドと
MCP での扱いは下の表に、詳細は各タイプのリファレンスページ
（ドキュメントサイトの `reference/resources/<type>`）にあります。

## すべての組み込みタイプ

対象システム: 「全」= Ubuntu 24.04 / 26.04 と Rocky Linux、RHEL、AlmaLinux 9 / 10。
MCP: `sinter_validate_manifest` / `sinter_plan` / `sinter_plan_host` /
`sinter_audit_host` がそのタイプを受け付けるか（拒否されるタイプは CLI が必要）。

| タイプ | 導入 | 用途 | 主なフィールド | 対象システム | MCP |
|---|---|---|---|---|---|
| `file` | v1.0.0 | 通常ファイルの内容とメタデータ | `path`、`state`、`content` / `source` / `url` + `sha256`（ダウンロード、v1.25.0+）、`owner`、`group`、`mode`、`validate`、`on_conflict`、`selinux_relabel`（v1.18.0+） | 全 | 可（`source`、`url`、シークレットは不可） |
| `directory` | v1.0.0 | ディレクトリとメタデータ | `path`、`state`、`owner`、`group`、`mode`、`parents`（v1.16.0+）、`archive` + `sha256`（展開、v1.25.0+）、`on_conflict`、`selinux_relabel`（v1.18.0+） | 全 | 可（`archive` を除く） |
| `link` | v1.0.0 | シンボリックリンク | `path`、`target`、`state`、`on_conflict`（v1.18.0+） | 全 | 可 |
| `template` | v1.0.0 | コントローラ側テンプレートの描画 | `path`、`source`、`vars`、`owner`、`group`、`mode`、`validate` | 全 | 実質不可（`source` が拒否される） |
| `command` | v1.0.0 | 正確な argv でのプログラム実行 | `program`、`args`、`cwd`、`env`、`timeout_seconds`、`success_codes`、`creates` / `removes`、`changed_when`、`register` | 全 | 可（実行はされない） |
| `package` | v1.0.0 | インストール / 削除（apt、dnf） | `name`、`state`（必須）、`env`、`creates_accounts`（v1.16.0+） | 全 | 可 |
| `service` | v1.0.0 | systemd の実行状態と有効化 | `name`、`state`、`enabled` | 全 | 可 |
| `group` | v1.2.0 | ローカルグループ | `name`、`state`、`gid`、`system` | 全 | 可 |
| `user` | v1.2.0 | ローカルユーザ | `name`、`state`、`uid`、`group`、`groups`、`groups_absent`、`shell`、`home`、`create_home`、`system`、`password_hash`、`password_locked` / `password_aging`（v1.18.0+）、`expires`（v1.25.0+。`YYYY-MM-DD` UTC、`never`、`expired`） | 全 | 可（シークレットは不可） |
| `postgresql_role` | v1.5.1 | ローカル PostgreSQL サーバのロール | `name`、`state`、ロール属性、`connection_limit`、`password_verifier`、`os_user`、`psql`、`port`、`database` | RHEL 系 | 可（シークレットは不可） |
| `systemd_timer` | v1.15.0 | タイマーユニットファイル、有効化、実行状態 | `name`、`unit`、`on_calendar`、`on_boot_sec`、`persistent`、`state`、`enabled` | 全 | 不可 |
| `nm_connection` | v1.15.0 | NetworkManager の Ethernet プロファイル | `name`、`ifname`、`autoconnect`、`ipv4`、`ipv6`、`state`、`active` | NetworkManager のホスト | 可（v1.17.0 以降、読み取りのみ） |
| `file_merge` | v1.16.0 | 既存テキストファイルの一部 | `path`、`merge`（`line` / `block` / `key_value`）、`line` / `marker` + `content` / `key` + `value`、`state`、`create`、`validate`（v1.21.0+） | 全 | 不可 |
| `ini_file` | v1.19.0 | INI 形式のファイル 1 つの名前付きセクションの宣言したキー | `path`、`settings`（`section`、`key`、`value` / `state: absent`）、`create`、`create_sections` | 全 | 不可 |
| `dnf_repository` | v1.16.0 | `/etc/yum.repos.d` の `[id]` セクション 1 つ | `name`、`file`、`enabled`、`baseurl`、`gpgcheck`、`gpgkey`、`state`。`excludepkgs`、`includepkgs`、`priority`、`cost`、`proxy` などのオプション（v1.19.0 以降） | DNF 4: RHEL 系 9 / 10 | 可（v1.17.0 以降、読み取りのみ） |
| `dnf_module` | v1.16.0 | DNF 4 モジュールストリームの状態 | `name`、`stream`、`state`（`enabled`、`disabled`、`reset`） | DNF 4: RHEL 系 9 | 可（v1.17.0 以降、読み取りのみ） |
| `crypto_policy` | v1.16.0 | システム全体の暗号ポリシー | `policy` | RHEL 系 9 / 10 | 不可 |
| `sysctl` | v1.16.0 | カーネルパラメータ 1 つ（実行時値とファイル） | `name`、`value`、`state`、`runtime`、`persist` | 全 | 可（v1.17.0 以降、読み取りのみ） |
| `hostname` | v1.16.0 | 静的ホスト名 | `name` | 全 | 不可 |
| `timezone` | v1.16.0 | システムのタイムゾーン | `name` | 全 | 可（v1.17.0 以降、読み取りのみ） |
| `selinux_boolean` | v1.22.0 | SELinux のブール値 1 つ（実行中の値と永続の値） | `name`、`value`、`persist` | SELinux が有効な RHEL 系 9 / 10 | 不可 |
| `selinux_fcontext` | v1.25.0 | SELinux のファイルコンテキストのローカルな規則 1 つ。`relabel` では既存のファイルのラベルも | `target`、`setype`、`file_type`、`relabel`、`state` | SELinux が有効な RHEL 系 9 / 10 | 不可 |
| `selinux_port` | v1.25.0 | ポート 1 つ（または範囲）の SELinux タイプ | `port`、`protocol`、`setype`、`state` | SELinux が有効な RHEL 系 9 / 10 | 不可 |
| `locale` | v1.16.0 | システムの既定ロケール | `lang`、`lc` | 全 | 可（v1.17.0 以降、読み取りのみ） |
| `kernel_module` | v1.16.0 | 今すぐ・起動時に読み込むモジュール、またはブラックリスト | `name`、`state`、`runtime`、`persist` | 全 | 不可 |
| `tuned` | v1.16.0 | 選択する TuneD プロファイル | `profile` / `recommended` / `state: off`、`verify` | RHEL 系 9 / 10、`tuned` 導入済みの Ubuntu | 不可 |

「v1.0.0 から」は最初の安定版から存在することを示します。新しいタイプの中には、
スクリプト化されたターゲットでのみテストされたもの、実ホストで一部しか測定されて
いないものがあります。未検証の点は各リファレンスページに記載されています。動作を
約束せず、その制限を伝えてください。

レシピがこれらのタイプを使うときに伝えるべき安全上の動作:

- `nm_connection` の変更は接続リスククラス C です（`sinter-safe-apply` 参照）。
- `dnf_repository` が `gpgcheck=0` を書くことと、`gpgcheck=1` が明示されていない
  リポジトリを有効にすることは、許可 `package-trust`（v1.22.0+: リソースの
  `accept_risk: [package-trust]` と実行の `--accept-risk package-trust`）がある
  ときだけです。それ以外は拒否します。
- DNF・RPM・APT の信頼の設定を書くもの（`file`、`template`、`file_merge`、
  `ini_file`）も、plan と apply で同じ内容の規則 `package-trust` が検査します
  （v1.22.0+）。そこでの通常の編集には何も要りません。
- `crypto_policy` は、許可 `crypto-policy-weaker`（v1.22.0+。以前は `allow_weaker`）
  が効いていない限り暗黙の弱体化を拒否します。
- `locale` はインストールされていないロケールを拒否し、`kernel_module` は
  モジュールをアンロードせず、`timezone` は時計や NTP に触れず、`tuned` は TuneD
  のインストールやサービス起動を行いません。`selinux_boolean` は SELinux を有効にせず、
  SELinux のないホストでは失敗します。永続の値は、このホストでの変更分だけと比べます
  （ポリシーの既定値は読みません）。
- `selinux_fcontext` と `selinux_port`（v1.25.0+）はローカルの規則だけを管理します。
  ポリシー自体が別のタイプに割り当てた target やポートは拒否し、SELinux のない
  ホストでは失敗し、SELinux のモードは変えません。ディレクトリ、`relabel: true` の
  `selinux_fcontext`、ファイルの順に宣言します。
  ローカルのファイルの規則は、ワイルドカードを含むポリシーの規則より、具体的な
  ものを含めて優先されます。そのため、`.ssh` ディレクトリや `/etc/ssh` などに届く
  もの、ログインできるアカウントのホーム、OS のツリー全体、ポリシーに別のタイプの
  規則があるものを含む target は拒否します。無効にする方法はありません。専用の
  ディレクトリか 1 つのファイルを提案してください。
- `package` の `state: absent` は指定したパッケージだけを削除し、他のパッケージが
  依存していれば失敗します（v1.8.0+）。
- `user` の `state: absent` は `-r` や `-f` なしで `userdel` を実行します。

提供されないもの: カーネルコマンドライン引数とブートローダ（GRUB）の設定。

## プラグインのタイプ

レシピの `plugins:` で有効化します。ファーストパーティのプラグインだけです
（`sinter-plugin-development` 参照）。MCP と tunnel では受け付けられません。

| プラグイン | タイプ |
|---|---|
| `firewalld` 0.1.0 | `firewalld.service`（present のみ） |
| `firewalld` 0.2.0 | `firewalld.service`、`firewalld.port`、`firewalld.port_range`、`firewalld.protocol` |
| `firewalld` 0.3.0（v1.15.0+） | 0.2.0 のタイプ、`firewalld.interface`、`firewalld.source`、`firewalld.zone`、ハンドラ操作 `reload` |
| `nginx` 0.1.0（v1.18.0+、ファイル形式 2。プラグイン全体が Rocky Linux 10 aarch64 だけに対応し、ほかのシステムは `os_unsupported`） | `nginx.install`、`nginx.site`、ハンドラ操作 `reload` |
| `nginx` 0.1.1（v1.20.0+） | 0.1.0 と同じ。Rocky Linux 10 x86_64 にも対応 |
| `apache` 0.2.0（v1.18.0+、ファイル形式 2） | `apache.install`、`apache.vhost`、ハンドラ操作 `reload` |

## 共通の約束事

- パスは絶対パスです。親は存在し、信頼境界の検査に通る必要があります。
- `mode` は引用符付きの 4 桁 8 進数文字列です。
- ファイルシステム系タイプの `state` の既定は `present` です。`package` は必須です。
- 既存ファイルの owner・group・mode を省略すると、変更されません。
- すべてのタイプは冪等です。収束済みのリソースは再 apply で何も変更しません。
