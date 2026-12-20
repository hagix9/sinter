---
title: Ubuntu
description: Ubuntu 24.04 / 26.04 LTS amd64 管理対象ガイド — apt バックエンド。
---

Ubuntu 24.04 LTS amd64 は Sinter 最初のリファレンスターゲットであり、
Ubuntu 26.04 LTS amd64 も同じ `apt` バックエンドでサポートされます。
リポジトリでは両version lineを対象とし、どちらも受入検証済みです。

## 統一 Linux x86_64 配布

Sinter v1.21.0 では、対応するすべてのx86_64向けバージョンラインに
`sinter-v<VERSION>-linux-x86_64.tar.gz` を1つ配布します。
実行ファイルは共通ですが、実行時の検出により Ubuntu は APT、RHEL系は
DNF を使います。任意の Linux や他のアーキテクチャへの対応を意味しません。

Sinter v1.21.0 のリリース成果物は、全 8 対応ターゲット（すべて x86_64、各ターゲットは
新しいローカルの x86_64 KVM 仮想マシン。ハードウェアによる native の仮想化であり、
エミュレーションではありません）で **full の受入**（各ターゲット 112 チェック）に合格しました。
Ubuntu 24.04.5 LTS と Ubuntu 26.04.1 LTS はそれぞれ 112 中 106 チェックが通過し、
6 チェック（NetworkManager 未導入、および DNF ホストでないための PostgreSQL 4 件と
kernel-core 複数版）が対象外でした。対象外は理由と証明行とともに受入 manifest に記録され、
合格としては数えません。失敗 0、スキップ 0、未実行 0 で、8 ターゲット合計は
896 チェック、通過 877、対象外 19 です。v1.21.0 では RHEL 9.9 と RHEL 10.3 の
x86_64 も実行しました。[対応プラットフォーム](/ja/compatibility/platforms/)を参照してください。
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
