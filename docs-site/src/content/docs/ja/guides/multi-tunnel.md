---
title: 複数の tunnel（名前付きプロファイル）
description: 1 台の controller で複数の OpenAI Secure MCP Tunnel を動かし、tunnel ごとにターゲット、ツール、Skills、operate ストア、鍵、OS アカウントを分ける。
---

v1.17.0 から、1 台の controller で複数の tunnel を並べて動かせます。tunnel
ごとに**名前付きプロファイル**を作ります。プロファイルは root 所有のファイル
`/etc/sinter/tunnels/<name>.toml` で、その tunnel が届くホスト、MCP ツール、
Skills、operate ストア、使う鍵、動作する Linux アカウントを決めます。systemd
は各プロファイルを `sinter-tunnel@<name>.service` として動かします。

自分用に tunnel を 1 本だけ使っているなら、**何も変わりません**。`sinter serve`、
`sinter serve --config`、`serve init`、`serve check`、`serve rotate-key` は
既存の `serve.toml` のまま動きます（[ChatGPT tunnel ガイド](/ja/guides/chatgpt-tunnel/)）。
プロファイルは不要です。

:::caution[実際の ChatGPT tunnel では検証していません]
複数プロファイルの動作は、Linux 上で代替（fixture）の tunnel client を使って
検証しました。公式の `tunnel-client` を実際の tunnel に接続した検証はしていま
せん。公式 client を同時に複数動かすことは、OpenAI の文書では間接的にしか
書かれておらず（独立したインスタンスには別々の tunnel ID を使う）、試験して
いません。
:::

## 用語

| 用語 | 意味 |
|---|---|
| tunnel | OpenAI Secure MCP Tunnel。tunnel ID 1 つと Restricted キー 1 つ |
| プロファイル | 1 本の tunnel の Sinter 側のローカル設定 |
| サービスユーザー | プロファイルが動作する Linux アカウント |
| 承認者 | operate ストアの `allowed_signers` に SSH 鍵がある人 |
| ChatGPT 利用者 | ChatGPT でその tunnel のアプリを使う人 |

Sinter は ChatGPT 利用者を区別できません。tunnel を通して利用者の身元は届きま
せん。**1 本の tunnel を使える人は全員、その tunnel の権限を持ちます。** 権限を
分ける必要がある人には別の tunnel、つまり別のプロファイルが必要です。誰が
tunnel を使えるかは OpenAI Platform と ChatGPT ワークスペースで決まり、Sinter
は決めません。

## プロファイルファイル

```toml
# /etc/sinter/tunnels/staging.toml  （root:root 0644。鍵は含まない）
[profile]
enabled = true                      # 既定は false。新しいプロファイルは起動しない
description = "Staging, operators"
service_user = "sinter-tun-staging" # これ以外のアカウントでは sinter serve が拒否

[tunnel]
id = "tunnel_..."                   # この tunnel 専用。共有しない
api_key_file = "/etc/sinter/tunnels/keys/staging/runtime-key"  # 所有者 sinter-tun-staging、0600
client = "/opt/tunnel-client/tunnel-client"

[mcp]
targets_file = "/etc/sinter/targets-staging.toml"  # この tunnel が指定できるホストはこれだけ
tools = ["sinter_get_version", "sinter_validate_manifest", "sinter_list_targets",
         "sinter_plan_host", "sinter_audit_host"]  # 省略時はすべてのツール
skills = "tunnel"
skills_namespaces = ["team-ops"]    # 組み込み Skills に加えて。[] は組み込みのみ

[operate]                           # 任意: このプロファイルの tunnel apply
enabled = true
store = "/var/lib/sinter-apply-staging"
```

各部分が強制すること:

- **ホスト**: MCP ツールが受け取るのは、このプロファイルのターゲットファイルに
  あるターゲット*名*だけです。ツール引数でホスト、アドレス、ユーザー、別の
  プロファイルを指定することはできません。それ以外は未知のターゲットか、想定
  外のパラメーターとして拒否されます。
- **ツール**: `tools` はツール一覧と*すべての呼び出し*の両方で、両方の MCP
  プロトコル版について強制されます。一覧にないツールは、存在しないツールと
  まったく同じ応答になります。
- **Skills**: 指定したレジストリ名前空間（と組み込み Skills）だけを配信します。
  スナップショットはプロファイル間で共有され、コピーされません。スクリプトは
  決して実行しません。
- **operate**: ストアの `policy.toml` に `profile = "staging"` が必要です（後述）。
  あるストアの依頼、run、キャンセルは、別のストアのツールからは見えません。
- **鍵**: プロファイルごとに 1 つの鍵ファイル。所有者はサービスユーザー、
  モード 0600。引数、環境変数、出力には決して出ません。

プロファイル間の継承はありません。各ファイルはそれだけで完結します。

## プロファイルの作成

controller で root として:

```sh
# 1. プロファイルが動作するアカウント（プロファイルごとに 1 回）
useradd --system --create-home --home-dir /var/lib/sinter-tun-staging \
  --shell /usr/sbin/nologin sinter-tun-staging

# 2. プロファイルと鍵（tunnel ID と Restricted キーを尋ねます。キーは表示
#    されません）。無効（DISABLED）の状態で書き込みます。
sinter serve init --name staging --systemd --service-user sinter-tun-staging \
  --client /opt/tunnel-client/tunnel-client \
  --targets-file /etc/sinter/targets-staging.toml
```

root で実行した `init` はプロファイルの鍵ディレクトリを自分で作成し、既に
存在するディレクトリは拒否します（残っている場合は先に削除してください）。
何も起動・有効化・インストールしません。

`init` は drop-in（`User=`/`Group=`）と、値を埋めた `sinter-tunnel@.service`
テンプレートを表示します。それらをインストールし、プロファイルを確認してから
有効にします:

```sh
install -m 0644 sinter-tunnel@.service /etc/systemd/system/
install -d /etc/systemd/system/sinter-tunnel@staging.service.d
install -m 0644 user.conf /etc/systemd/system/sinter-tunnel@staging.service.d/
systemctl daemon-reload
# /etc/sinter/tunnels/staging.toml を編集: [profile] enabled = true
sinter serve check --all
sinter serve start --name staging
```

`init` は何もインストール、有効化、起動しません。起動時の自動開始は別の判断
です: `systemctl enable sinter-tunnel@staging`。

## 個人: tunnel 1 本

これまでどおり `serve.toml` と `sinter serve` を使ってください。あとで
プロファイルへ移るときは、ファイルを手で `/etc/sinter/tunnels/<name>.toml` に
コピーし、`[profile]` テーブルを追加し、鍵ファイルをサービスユーザーの所有に
して、テンプレートをインストールします。Sinter が古いファイルやユニットを
移行、書き換え、削除することはありません。

## 小規模チーム: 管理者、オペレーター、監査担当

同じ権限を持つ人のグループごとに tunnel を 1 本用意します:

| プロファイル | 利用者 | ターゲット | ツール | operate |
|---|---|---|---|---|
| `ops` | オペレーター | `targets-ops.toml` | 読み取り専用ツールすべて + operate の依頼ツール | ストア `sinter-apply-ops`。管理者が承認 |
| `audit` | 監査担当 | `targets-audit.toml`（読み取りアカウントのみ） | `sinter_list_targets`、`sinter_audit_host`、`sinter_get_version` | なし |

- 管理者が**承認者**です。管理者の FIDO2 鍵を `ops` ストアの `allowed_signers`
  に登録します。ChatGPT を通して承認する人はいません。
- プロファイルごとにサービスユーザー、鍵、ターゲットファイル、tunnel を分けます。
  監査担当の tunnel には operate ツールも書き込み経路もありません。
- ChatGPT では、各グループに自分の tunnel のアプリだけを使わせます。

## 複数の環境: 本番、ステージング、開発

Tunnel apply そのものは [Tunnel Apply](/ja/guides/tunnel-apply/) で説明します。

| | 本番 | ステージング | 開発 |
|---|---|---|---|
| プロファイル / tunnel | `prod` | `staging` | `dev` |
| サービスユーザー | `sinter-tun-prod` | `sinter-tun-staging` | `sinter-tun-dev` |
| 読み取り用 SSH 鍵 | 環境ごとの鍵をターゲットファイルに | 環境ごと | 環境ごと |
| operate ストア | `/var/lib/sinter-apply-prod` | `/var/lib/sinter-apply-staging` | `/var/lib/sinter-apply-dev` |
| 書き込み鍵（runner） | `id_ed25519-prod` | `id_ed25519-staging` | `id_ed25519-dev` |
| 承認ポリシー | `require_sk = ["all"]`、`require_verify_required = ["all"]`、`two_person = true` | `require_sk = ["all"]` | `require_sk = ["all"]` |
| 承認者 | 本番の責任者 | チームリーダー | 開発者 |

各ストアは `sinter runner init --profile <name>` で用意します（root。手順を
表示し、`--apply` で実行）:

```sh
sinter runner init --profile prod --approver alice \
  --mcp-user sinter-tun-prod --runview-group sinter-runview-prod
```

これで `/var/lib/sinter-apply-prod` が作られ、ポリシーに `profile = "prod"`、
このストア専用の書き込み鍵、テンプレートユニット `sinter-runner@.service` が
用意されます。プロファイルの runner はすべて `sinter-runner` アカウントと
ホストロック用ディレクトリ `/var/lib/sinter-apply-hostlocks` を共有します。
ストアの MCP アカウントはプロファイルのサービスユーザーにします。runner は
`systemctl start sinter-runner@prod` で起動します。

**複数のストアにある 1 台のホスト。** 各 run は承認を claim する前に、対象
ホストを**固定したホスト鍵**でロックします。ホストが使用中なら承認は待機し、
claim されず、期限が切れるまで次のポーリングで再試行されます。2 つ目の run は
1 つ目のあとでホストを再 plan するので、その間の変更を検出して run を拒否します
（`mismatch`）。共有ホストに届く 2 つのストア（ターゲット名が違っても）が直列化
されるのは、**次の条件をすべて満たす場合だけ**です:

- すべての runner が同じ `host_lock_dir` を使う（`sinter serve check --all` と
  runner 起動時に確認）。
- runner の `known_hosts` に、各ターゲット名の鍵が固定した 1 つだけある（claim
  の前に毎回確認。満たさなければ承認を拒否）。
- そのホストのすべての名前で**同じ鍵種**を固定する（どこでもホストの
  ssh-ed25519 鍵を使う）。Sinter には 2 つの名前が同じホストだと分かりません。
  ある名前で ed25519、別の名前で ecdsa を固定すると、別々のロックになります。

このロックは runner どうしのものです。v1.25.0 からは、runner も手動の `sinter apply` も、
[対象ホスト自身のロック](/ja/reference/cli/#apply-のホストロック)も取ります。こちらは
名前や固定した鍵に左右されませんが、完全な排他でもありません。runner は 1 つのアカウントを共有する
ので、そのアカウントはすべてのストアの書き込み鍵を読めます。

**承認はそのストアに結び付いています。** 承認にはストアの runner と、ポリシー
（プロファイル名を含む）の SHA-256 が入っています。別のストアにコピーしても
拒否されます。承認のあとでストアのポリシー、プロファイル、ターゲットを変える
と run は拒否されます。承認し直してください。

## 運用

| 作業 | 方法 |
|---|---|
| プロファイルの一覧 | `sinter serve list`（鍵は出ません。tunnel ID は短縮表示） |
| すべてを確認 | `sinter serve check --all`（root）。tunnel ID の重複、鍵ファイルや鍵を所有するアカウント、サービスユーザー、ストア、runner ID、MCP アカウント、run-view グループの共有、ホストロック用ディレクトリの不一致、1 つのホスト名への異なる鍵の固定を拒否します。壊れたプロファイルが 1 つあっても他は隠れません。root では、client が root 所有で group/other から書き込めない（パスを含む）場合だけ `tunnel-client doctor` を実行し、それ以外は `doctor NOT RUN` と表示します。 |
| 1 つを開始 / 停止 | `sinter serve start --name prod` / `sinter serve stop --name prod` |
| 有効なものをすべて開始 | `sinter serve start --all`（チェックに通る有効なプロファイルだけ） |
| すべて停止 | `sinter serve stop --all` |
| 状態 | `sinter serve status [--name prod]` は systemd のプロセス状態を表示します。「接続済み」とは決して表示しません。Sinter には tunnel の接続状態が見えません。 |
| 鍵の更新 | サービスユーザーで `sudo -u sinter-tun-prod sinter serve rotate-key --name prod` を実行し、プロファイルを再起動してから、古い鍵を OpenAI Platform で無効化します。 |
| プロファイルの追加 | 新しいアカウント、`serve init --name`、drop-in、有効化、`check --all`、開始。 |
| プロファイルの無効化 | `[profile] enabled = false` にしてから `serve stop --name`。無効なプロファイルは起動を拒否します。 |
| tunnel の取り消し | プロファイルを停止し、OpenAI Platform で Restricted キーを削除し（ファイルを消しても無効化されません）、そこで tunnel を削除または切り離します。 |
| 担当者の参加 | ChatGPT で該当する tunnel のアプリを使えるようにします。承認者なら、そのストアの `allowed_signers` に鍵を、ポリシーにプリンシパルを追加します。 |
| 担当者の異動 | 旧 tunnel のアプリの利用を外し、新しいものを付与します。`allowed_signers` の行も移します。 |
| 担当者の退職 | ChatGPT の利用を外し、`allowed_signers` の行を削除します（その人による保留中の承認は拒否されます）。その人が読めた鍵は更新します。 |
| 復旧 | 落ちた client は systemd が再起動します（300 秒に最大 5 回）。起動制限に達したら原因を直し、`systemctl reset-failed sinter-tunnel@prod` のあと開始します。runner を再起動しても何も再実行されません。 |
| 依頼と run の監査 | `sinter runs list --store /var/lib/sinter-apply-prod`、`sinter runs show <id>`、各ストアの runner 台帳 `ledger/runner.jsonl`、`journalctl -u sinter-tunnel@prod -u sinter-runner@prod`。 |

**tunnel を止めても tunnel apply は止まりません。** 承認済みまたは実行中の
apply は、tunnel を停止・無効化しても続きます。止めるには、キャンセルに署名
します: `sinter runs cancel <run-id> --sign --key ~/.ssh/id_ed25519_sk --store <store>`。

## 終了コード

`serve --name`、`check`、`start`: `0` 正常、`2` 拒否（不正、無効、アカウント
違い、プロファイル間の問題）、`3` client のチェックまたは `systemctl` の失敗
（`serve` では client が自分で終了）。終了コード `2` のあと、systemd は
プロファイルを再起動しません。
