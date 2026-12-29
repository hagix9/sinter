---
title: Ubuntu
description: Ubuntu 24.04 / 26.04 LTS amd64 管理対象ガイド — apt バックエンド。
---

Ubuntu 24.04 LTS amd64 は Sinter 最初のリファレンスターゲットであり、
Ubuntu 26.04 LTS amd64 も同じ `apt` バックエンドでサポートされます。
リポジトリでは両version lineを対象とし、どちらも受入検証済みです。

## 統一 Linux x86_64 配布

Sinter v1.25.0 では、対応するすべてのx86_64向けバージョンラインに
`sinter-v<VERSION>-linux-x86_64.tar.gz` を1つ配布します。
実行ファイルは共通ですが、実行時の検出により Ubuntu は APT、RHEL系は
DNF を使います。任意の Linux や他のアーキテクチャへの対応を意味しません。

Sinter v1.25.0 のリリース成果物は、Rocky Linux 9/10 と Ubuntu 24.04/26.04 の 4 ターゲット（すべて x86_64。各ターゲットは新しいローカルの x86_64 仮想マシン。Hyper-V。ハードウェアによる native の仮想化であり、エミュレーションではありません）で
**full の受入**（各ターゲット 158 チェック）に合格しました。Ubuntu 24.04.5 LTS は通過 136・対象外 22、
Ubuntu 26.04.1 LTS は通過 136・対象外 22です。対象外の多くは DNF のホスト、NetworkManager、TuneD、SELinux が
必要なチェックで、理由と証明行とともに受入 manifest に記録され、合格としては数えません。4 ターゲット
合計は 632 チェック、通過 571、対象外 61、失敗 0、スキップ 0、未実行 0 です。[対応プラットフォーム](/ja/compatibility/platforms/)を参照してください。
他の各point releaseや将来のリリースを個別に検証したという意味ではありません。
過去の v0.2.1 は従来のディストリビューション別アセットのままです。
現在のダウンロードは[インストール](https://sinter.fulltrust.co.jp/ja/getting-started/installation/)
を参照してください。


## 要件

| 要件 | 補足 |
|------|------|
| Ubuntu 24.04 または 26.04 LTS | amd64 |
| OpenSSH サーバ | 厳格な `known_hosts` 検証。自動登録なし |
| systemd | `service` リソースとハンドラに必要 |
| `/bin/sh` | ターゲット側シェル |
| `attr` パッケージ | `/usr/bin/getfattr`。ターゲットで確認し、不在なら `sudo apt install attr` を実行 |
| `sudo -n` | `--sudo` 使用時はパスワードなし sudo |

## パッケージ管理

Ubuntu では `type: package` は **apt** を使います。パッケージ名は有効な
Debian パッケージ名である必要があります。`state` は `present` または
`absent` です。

```yaml
version: 1

resources:
  - id: nginx
    type: package
    with:
      name: nginx
      state: present
```

## Ubuntu 26.04 の小さな変更の速度

v1.25.0 から、handler の記録とバックアップは、ディスクが書き込みを確認するまで待ちます。Ubuntu 26.04 の標準の
`sync` は書き込みの失敗を報告しないため、一緒に入っている GNU 版の `gnusync`（パッケージ `gnu-coreutils`）を使います。
削除しないでください。ない場合は、[書き込みの失敗を見逃すことがあります](/ja/concepts/execution-model/#途中で止まった-apply-のハンドラ)。

SSH 経由の処理は、v1.24.0 より約 4〜27 % 長くかかりました（1 ファイルと 10 ファイル、handler あり・なし。1 台の仮想マシンが
controller と管理対象を兼ねる環境）。handler のある 1 ファイルの置き換えでは、0.62 秒が 0.78 秒になりました。値は、マシン、
ディスク、レシピによって変わります。

## プラットフォーム検出

Sinter はターゲットの `/etc/os-release` を読み、`ID=ubuntu` など
Debian 系システムに対して `apt` バックエンドを選択します。レシピ側で
バックエンドを切り替える仕組みはありません。レシピはプラットフォーム
中立のままです。

## 実行例

```sh
sinter plan --host web01 --sudo recipe.yaml
sinter apply --host web01 --sudo recipe.yaml
```

`known_hosts` にホスト鍵がない場合（またはデフォルト以外のポートで
`[host]:port` エントリがない場合）、接続はフェイルクローズします。

## テストに関する補足

リポジトリの SSH 統合テストスイートは、`SINTER_TEST_SSH_*` 環境変数を
使って使い捨ての Ubuntu ホストを対象にします。
[コントリビューション](/ja/contributing/)を参照してください。
