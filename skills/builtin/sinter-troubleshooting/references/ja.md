# トラブルシューティング

## 基本原則

- 終了コードが権威です。stderr の文言は安定したインタフェースではありません。
- 観測した内容から診断します。観測と推測を分けます。
- ホスト上のシェルコマンド、`command` リソース、検査の無効化、plan の省略を解決策
  として提案してはいけません。修正したレシピ、修正した呼び出し方、またはホスト
  所有者が意図して行う手順を提案します。
- `--verbose`（plan と apply では、v1.24.0 から `-dd` と同じ）でリソースごとの詳細が、`--format json` で構造化された結果が得られます。

## 終了コード

| コード | 意味 | 典型的な原因 |
|---|---|---|
| 0 | 成功 | audit: ドリフトもエラーもない（監査不能は残り得る） |
| 2 | 検証・スキーマ・使用法 | 未知のフィールド、不正な値、拒否されるオプションの組み合わせ、安全でないプロジェクトやプラグインのファイル |
| 3 | 接続・能力・セキュリティ | ホスト鍵、認証、`ProxyJump`、未サポートのプラットフォーム |
| 4 | plan 不完全 | plan を作るのが安全でない |
| 5 | apply 失敗 | リソース、バックアップ、`daemon-reload` の失敗 |
| 6 | 不確定 / audit の ERROR | 送信後のタイムアウト、応答の喪失。audit の観測失敗 |
| 7 | audit のドリフト | |
| 8 | strict audit: 監査不能なリソース | |

## SSH

- **`unknown host key` / `host key changed`**: Sinter は鍵を自動登録しません。
  ホスト所有者が正しい鍵を選択中の `known_hosts`（既定 `~/.ssh/known_hosts`）に
  追加するか、`--known-hosts` を渡します。検査の無効化を提案してはいけません。
  既定以外のポートには `[host]:port` のエントリが必要です。
- **`ProxyJump` / `ProxyCommand`**: 未サポート（終了コード 3）。直接到達できる
  アドレスを使うか、`--no-ssh-config` を使います。
- **`SSH authentication failed`**: 受け入れられる鍵がありません。鍵は ssh-agent、
  `--identity`、OpenSSH の `IdentityFile`、既定の鍵ファイルから使われます。
  パスフレーズ付きの鍵は ssh-agent 経由でのみ使えます。パスワード認証と
  keyboard-interactive 認証は未サポートです。Sinter は鍵を配布しません。
- MCP のホスト系ツール: 使えるのは `sinter_list_targets` の名前だけです。
  `unknown target` は管理者のターゲットファイルにその名前がない（またはファイルが
  指定されていない）ことを意味します。接続情報を引数で渡すことはできません。

## 権限

- `--sudo` はすべてのターゲットコマンドを `sudo -n -u root` で実行します。
  ターゲットユーザにはパスワード不要の sudo が必要です。エラーは原因（未導入、
  パスワード要求、拒否、特定不能）を示します。Sinter は sudo で再試行しません。
- plan の `needs root:` は注記です。本人が root で接続するか `--sudo` を加えない
  限り、apply はそれらの変更で失敗します。
- `cannot inspect PATH: permission denied`（v1.5.2+）: 親ディレクトリをターゲット
  ユーザが検索できません。
- `user.password_hash`、`postgresql_role`、`ca_trust` ハンドラ、firewalld の操作、
  v1.16.0 で追加された多くのタイプは root が必要です。

## プラットフォーム

- `package resources require a supported target platform`: `/etc/os-release` が
  サポート対象のプラットフォームではありません（`sinter-overview` 参照）。
  Oracle Linux は RHEL 系として認識されますが受け入れテスト対象外です。
- `dnf_repository` と `dnf_module` は DNF 4 のみで、DNF 5 のホストは拒否されます。
- `crypto_policy` は RHEL 系のみ、`tuned` には `tuned-adm` が必要です。

## リソースの失敗

- **親パス / シンボリックリンクの拒否**: 予期しないシンボリックリンク、グループや
  その他が書き込めるスティッキーでない親、第三者のアカウントが所有する親は、変更前
  に拒否されます。ディレクトリ構成を直すか、（root で、ファイル全体についてのみ）
  レシピ所有者が `accept_risk: [writable-parent]` と `--accept-risk writable-parent`
  （v1.22.0+。以前は `allow_writable_parents`）を判断します。
- **パッケージの信頼による拒否**（v1.22.0+、"(rule package-trust)"）: DNF・RPM・APT の
  設定でパッケージの署名検証や通信の検証を無効にする変更です。検査は有効のままにし、
  `accept_risk: [package-trust]` と `--accept-risk package-trust` はレシピ所有者だけが
  判断します。片方が足りないという拒否（"declares … but this run does not enable it"、
  "enables … but this resource does not declare it"）には、回避ではなくもう片方が
  必要です。
- **`directory` の親がない**: `parents: true`（v1.16.0+）か、先行する
  `directory` リソースを加えます。`file`、`template`、`link` は親を作りません。
- **`service unit ... was not found`**: 先にパッケージを入れるか、ユニット名を
  直します。
- **plan での `unknown group` / `unknown user`**: アカウントはパッケージが作り
  ます。`package` の `creates_accounts`（v1.16.0+）で宣言するか、パッケージより
  前に `group` / `user` リソースとして宣言します。
- **`daemon-reload` の失敗（終了コード 5）**: それ以前の変更は残ります。理由
  （レート制限、壊れたユニットファイル）を読み、直して、再度 apply します。
  タイムアウトした reload は不確定です。
- **`NeedDaemonReload` が `yes` のまま**: Sinter 以外の何かがユニットを変え続けて
  います。apply はループせずに失敗します。
- **テンプレートの検証エラー**: `syntax: 1` での Jinja のタグ、未宣言の
  `vars.*`、未定義の `template.*`（v1.16.0+）。`syntax: 2`（v1.18.0+）では
  `template_*` のコード（`template_syntax`、`template_unsupported`、
  `template_type_error`、`template_loop_variable`、`template_too_large`、
  `template_too_deep` など）と行・列も表示されます。

## 不明な状態

- **plan の `?`**: 完全には観測されていません（コマンド、register に依存する
  `when`、保留中の manager reload）。失敗ではありません。
- **`POSSIBLE` / `change: possible`**: 変更が起きた可能性があります。再度 apply
  する前に観測します。
- **apply の `INDET` / 終了コード 6**: 結果は不明で、自動的に再試行されません。
  次の手順: 同じターゲットを plan か audit し、それから判断します。「消す」ために
  再 apply してはいけません。待機に失敗したローカルコマンドも同様に報告され
  （v1.5.2+）、まだ実行中の可能性があります。

## dnf

- インストールは `/var/tmp/sinter-dnf.*` の専用スナップショットに対してキャッシュ
  のみで実行され、欠けているメタデータは一度だけ更新されます。不確定なインストール
  の後はスナップショットが意図的に残されます: ホスト所有者が `dnf` が動いていない
  ことを確認してそのディレクトリを削除し、再度 apply します。
- 拒否の理由には原因が示され、何もインストールされていません:

| 理由 | 対処 |
|---|---|
| provides match to package X | `name: X` を宣言 |
| request already satisfied by installed package X | `name: X` を宣言 |
| no package named ... | 名前と、リポジトリが有効かを確認 |
| nothing provides ... | 依存を提供するリポジトリを有効化 |
| GPG check FAILED | 鍵を直す。`gpgcheck` を決して無効にしない |
| could not download the metadata of repository | そのリポジトリを直すか、意図して無効化 |

- `package` の `state: absent` は、他のパッケージが依存しているとそれらを示して
  失敗します（v1.8.0+）。

## プラグインと MCP の拒否

- プラグインの問題（安全でないプラグインルート、固定されていない・変更された
  ファイル、証明されていない observe 操作、ファーストパーティでないカタログ）は、
  何かが実行される前に終了コード 2 になります。
- `allowed_mutate` にない mutate 操作は `plan` と `apply` を拒否します（終了コード
  2）が、`audit` は動作します。
- MCP は `include:`、`source:`、`{ secret: ... }`、`plugins`、
  `accept_risk`（と削除された `allow_writable_parents`）、および `sinter-overview` に挙げたタイプを含む
  マニフェストを拒否します。それらのレシピには CLI を使います。
- 接続リスクによる拒否（`unknown` の判定、ローカルターゲット、承認の欠如や不一致）:
  `sinter-safe-apply` を参照。回避してはいけません。

## シークレット

- stderr の `secret unavailable: <reference>: <cause>`: identity が見つからない、
  またはパスフレーズ付きのシークレットに端末が必要です。plan は何かが変わる前に
  これを報告します。`sinter-security` を参照。

## 報告すべき内容

コマンドまたはツール呼び出し、ターゲット名、終了コード、ステータス行、関連する
JSON フィールド、そして解釈であることを明示した自分の解釈。シークレット、秘密鍵、
sensitive な出力全体を貼り付けてはいけません。
