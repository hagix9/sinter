---
title: 既存サーバーを Sinter の管理下へ移す
description: 稼働中のサーバーの状態を sinter discover で読み取り、snapshot の検査・要約・レシピ化、内容の確認、plan、apply、audit の順に Sinter の管理下へ移すチュートリアル。自動では何も適用しません。
---

すでに手作業で設定して動いているサーバーを、Sinter のレシピで管理できる状態に
移す手順です。流れは次のとおりです。

1. `sinter discover` でサーバーの状態を **読み取るだけ** で、レシピの候補と snapshot を作る
2. `sinter snapshot verify|explain|render` で、ホストに接続せずに snapshot を検査・要約し、
   必要ならレシピの候補を作り直す
3. 候補を **人が確認して** 管理するものだけに絞る
4. `validate` と `plan` で、そのサーバーに対して何も変わらないことを確かめる
5. `apply` で管理を始め、以後は `audit` で差分を見張る

:::caution[自動では何も適用しません]
discover は読み取り専用の接続で動き、plan も apply も実行しません。できあがるのは
**候補** のレシピで、確認して自分で `plan`・`apply` を実行するまで、どのサーバーも変わり
ません。候補は判定を誤ることがあります。必ず中身を読んでから使ってください。
:::

## このチュートリアルの範囲と制限

- 対象は 1 台ずつです。`discover` は 1 回に 1 台のホストだけを読みます。
- 取り込むのは、手動でインストールしたパッケージ（Debian と Ubuntu だけ）、enabled な
  service と timer、ローカルのユーザーとグループ、`--include-path` で指定したファイルです。
- **Red Hat 系（Rocky Linux、RHEL、AlmaLinux）では、パッケージの一覧を収集しません。**
  ユーザーがインストールした RPM を判定する方法を実機でまだ測定していないためで、
  `packages` プロファイルは unsupported と表示されます。パッケージは自分でレシピに
  書いてください。パッケージと設定ファイルの関連付け（`package-config`）も、RPM では
  まだ有効にしていません。
- **秘密情報は取り込みません。** 秘密情報らしい内容のファイル、秘密鍵、`/etc/shadow` などは
  除外され、パスと理由だけが表示されます。これらは別の方法で移してください。
- 秘密情報を暗号化して収集する機能（`discover --secrets encrypt`、v1.18.0 の MIG-E）は、
  **v1.19.0 までの linux-x86_64 版では、どの対応 OS でも拒否されます**。v1.20.0 からは
  実機で測定した OS（Rocky Linux 9 / 10、AlmaLinux 9 / 10、Ubuntu 24.04 / 26.04。v1.21.1 からは SSH の接続先として Rocky Linux 8 と AlmaLinux 8 も）で使えます。このチュートリアルでは使いません。詳しくは
  [移行と復旧](/ja/guides/migration/) を参照してください。
- `--profile unit-config` と `package-config`、`--inventory-candidate`、
  `sinter snapshot` は v1.19.0 からの機能です。`dpkg-query` と `systemctl show` の応答は、
  実機ではまだ測定していません。

## 準備

この例では、コントローラ（`sinter` を実行する手元のマシン）から、既存のサーバー
`legacy01.example.com`（アドレス `192.0.2.10`）に、ユーザー `ops` で SSH 接続します。

- コントローラに `sinter` をインストールします（[インストール](/ja/getting-started/installation/)）。
- `ssh ops@192.0.2.10` で鍵認証のログインができ、サーバーのホスト鍵が
  `~/.ssh/known_hosts` に登録されていること。Sinter は known_hosts を厳格に検査し、
  未登録のホストには接続しません。
- root だけが読めるファイルを読むために、サーバーで `ops` がパスワードなしの
  `sudo` を使えること（`--sudo`）。
- 作業用のディレクトリを、自分だけが書き込める状態で作ります。

```sh
mkdir -p ~/sinter-legacy01/recipes
chmod 700 ~/sinter-legacy01
cd ~/sinter-legacy01
```

## 1. サーバーを読み取る（discover）

管理したい設定ファイルを `--include-path` で 1 つずつ指定します（ディレクトリを
再帰的にたどることはしません）。

```sh
sinter discover --host 192.0.2.10 -u ops --sudo \
  --profile packages,units,accounts,files,unit-config \
  --include-path /etc/chrony.conf \
  --include-path /etc/logrotate.conf \
  --output legacy01-candidate.yaml \
  --snapshot legacy01.snapshot.json \
  --inventory-candidate legacy01.inventory.yaml
```

| オプション | 意味 |
|---|---|
| `--host 192.0.2.10 -u ops` | 接続先と SSH ユーザー。まだインベントリがないので `--host` を使います。 |
| `--sudo` | root だけが読めるファイルを読むため。読み取り以外のことはしません。 |
| `--profile …,unit-config` | 既定の 4 つに加えて、取り込んだ service の unit ファイルと、管理者が置いた drop-in（`/etc/systemd/system/` の下）を候補にします。Debian と Ubuntu なら `package-config` も付けると、パッケージから変更された conffile だけを候補にします。 |
| `--include-path` | 取り込むファイル（絶対パス、繰り返し指定可）。 |
| `--output` | レシピの候補。同時に `legacy01-candidate.yaml.discover.json`（provenance）も書きます。 |
| `--snapshot` | 読み取った状態を 1 つの JSON ファイルに残します。後で接続せずに検査・要約・レシピ化できます。 |
| `--inventory-candidate` | このホストのインベントリの候補。 |

どの出力ファイルも新しいファイルとしてモード 0600 で書かれ、既存のファイルを上書きする
ことはありません。同じ名前のファイルがあれば、何もせずに終了します（exit 2）。

取り込まなかったもの（unsupported）と警告は、`sinter: discover: unsupported <種類> <キー>: <理由>`
の形で stderr に出ます。たとえば Red Hat 系ではパッケージの一覧が、秘密情報らしいファイルは
`credential assignment` などの理由付きで表示されます。表示されるのはパスと理由だけで、内容は
表示されません。

## 2. snapshot を検査して要約する（接続しない）

`sinter snapshot` は、どのホストにも接続しません。snapshot をほかのマシンに移して
確認するときも同じように使えます。

```sh
sinter snapshot verify legacy01.snapshot.json
sinter snapshot explain legacy01.snapshot.json
```

- `verify` は、ファイルの所有者とモード、JSON の形式、スキーマ、すべてのリソースを
  discover と同じ規則で検査し直します。問題があれば exit 2 で、何が悪いかと直し方を示し
  ます（モードは `chmod 600 legacy01.snapshot.json` で直します）。
- `explain` は、ホストのラベル、OS、パッケージ、unit、ユーザーとグループ、ファイル
  （モード、所有者、サイズだけ。内容は表示しない）、取り込まなかったものとその理由、
  警告を一覧にします。出力は英語です。`--format json` で JSON にもできます。

snapshot には署名がありません。改ざんや取り違えを検出したいときは、`verify` が表示する
SHA-256 を別の場所に記録しておいてください。

snapshot から、レシピの候補を作り直すこともできます。内容は `discover --output` と
同じで、先頭のコメントに snapshot の SHA-256 が入ります。

```sh
sinter snapshot render legacy01.snapshot.json --output recipes/legacy01-base.yaml
```

`--output` のファイルが既にあれば拒否します（上書きしません）。この手順では、以降
`recipes/legacy01-base.yaml` を使います。

## 3. 候補を確認する（人の作業）

ここがいちばん大事な手順です。候補のレシピは「今のサーバーの状態」を書き写したもので、
そのまま全部を管理する必要はありません。

- 先頭のコメントを読みます。候補であること、適用していないこと、取り込まなかった
  ものの数が書かれています。
- 管理したくないリソース（一時的に入れたパッケージ、使っていないユーザーなど）を
  削除します。
- ユーザーとグループの `uid`・`gid`・ホームディレクトリは、ほかのサーバーと揃える
  必要があるかを確認します。
- `unit-config` で取り込んだ unit ファイルと drop-in には handler が付いていません。
  変更したら service を再起動したい場合は、自分で `notify` と handler を追加します。
- 取り込まなかったファイル（秘密情報らしいもの、大きすぎるもの、読めなかったもの）は、
  必要なら `file` リソースを手で書くか、別の方法で管理します。
- Red Hat 系では、必要なパッケージを `package` リソースとして書き足します。

次に、インベントリの候補を確認して、インベントリとして使います。候補にはホスト名と
指定したアドレス・ユーザーだけが入っています。名前（ここでは `legacy01`）が
意図どおりか確認してください。

```sh
cat legacy01.inventory.yaml
cp legacy01.inventory.yaml hosts.yaml
chmod 600 hosts.yaml
```

以降のコマンドは、カレントディレクトリの `hosts.yaml` を自動で見つけ、ホストを名前
（`legacy01`）で指定できます。

## 4. 何も変わらないことを確かめる（validate、plan）

```sh
sinter validate recipes/legacy01-base.yaml legacy01
sinter plan recipes/legacy01-base.yaml legacy01 --sudo
```

- `validate` はどこにも接続せずに、レシピとインベントリを検査します。
- `plan` はサーバーに読み取り専用で接続し、何が変わるかを表示します。読み取った
  サーバー自身に対しては、確認で削除や修正をしていなければ **変更なし** になるのが
  正常です。

変更が表示された場合は、`apply` の前に理由を調べてください。読み取った後にサーバーが
変わった、候補を編集したときに値を変えた、といった原因が考えられます。

## 5. 管理を始める（apply）と見張る（audit）

```sh
sinter apply recipes/legacy01-base.yaml legacy01 --sudo
sinter audit recipes/legacy01-base.yaml legacy01 --sudo
```

- `plan` が変更なしなら、`apply` も何も変えません。これでこのサーバーのその部分が、
  レシピで管理された状態になります。
- `audit` は読み取り専用で、レシピとサーバーの差分（drift）を報告します。定期的に
  実行すると、手作業の変更に気づけます。

設定を変えるときは、サーバーを直接編集するのではなく、レシピを編集して
`plan` → `apply` の順に実行します。

## 6. 毎回のオプションを減らす（任意）

プロジェクトファイル `sinter.yaml` を置くと、インベントリと接続のオプションを毎回
書かずに済みます（v1.19.0 から `defaults` が使えます）。

```text
# sinter.yaml
version: 1
inventory: ./hosts.yaml
recipe_paths:
  - ./recipes
defaults:
  user: ops
```

```sh
chmod 600 sinter.yaml
sinter plan legacy01-base.yaml legacy01 --sudo
```

- `defaults` に書けるのは `user`、`port`、`no_ssh_config`、`format`、`verbose`、
  `strict_vars` だけです。`--sudo` は既定値にできません。毎回コマンドラインで指定します。
- インベントリのホストに `user` を書いてあれば、そちらが `defaults` より優先されます。
- サーバーが増えたら、`@all` と書くとインベントリのすべてのホストを選べます
  （`sinter plan legacy01-base.yaml @all --sudo`）。selector を省略しても全台にはなりません。
- `discover` はプロジェクトファイルを読みません。`discover` では `-u` などを指定します。

## うまくいかないとき

| 症状 | 確認すること |
|---|---|
| discover が exit 2 で何も書かない | 出力ファイルが既にないか。作業ディレクトリが自分の所有で、group と others が書き込めないか。 |
| 接続で失敗する（exit 3） | `ssh ops@192.0.2.10` でログインできるか。ホスト鍵が `~/.ssh/known_hosts` にあるか。 |
| `snapshot verify` が所有者やモードで拒否する | `chmod 600` で group と others の権限を外す。別のユーザーが書いたファイルはコピーして自分の所有にする。 |
| `snapshot render` が拒否する | `--output` のファイルが既にある、またはディレクトリが group か others から書き込める。 |
| 設定ファイルが取り込まれない | stderr の unsupported の理由を見る。秘密情報らしい内容、64 KiB を超える、others が読めない、などのファイルは取り込みません。 |
| plan で変更が出る | 候補の編集内容と、読み取った後のサーバーの変更を確認する。理由が分かるまで apply しない。 |

## 関連項目

- [CLI リファレンス: discover](/ja/reference/cli/#discoverv1150-から)、
  [snapshot](/ja/reference/cli/#snapshotv1190-から)、
  [プロジェクトファイル](/ja/reference/cli/#プロジェクトファイル)
- [移行と復旧（暗号化収集と復元）](/ja/guides/migration/)
- [最初のレシピ](/ja/getting-started/first-recipe/)
