---
title: AlmaLinux
description: AlmaLinux 9 / 10 x86_64 管理対象ガイド — dnf バックエンド。
---

AlmaLinux 9 と AlmaLinux 10 の x86_64 は、サポートされる
管理対象です。どちらも **dnf** パッケージバックエンドを使います。

**v1.25.0:** AlmaLinux 9 と AlmaLinux 10 の対応は続いていますが、v1.25.0 のリリース受入では実行していません（NOT-RUN）。
v1.23.0 から、標準のリリース受入は Rocky Linux 9/10 と Ubuntu 24.04/26.04 で行います。変更、不具合、互換性の
懸念で必要になった場合に AlmaLinux を加えます。Rocky Linux の結果は AlmaLinux の結果ではありません。AlmaLinux での直近の
リリース受入は v1.22.0 です。

**受入基準環境:** AlmaLinux 9.9 x86_64 と AlmaLinux 10.3 x86_64 は v1.22.0 の
full リリース受入（各 154 チェック。AlmaLinux 9.9 は通過 146・対象外 8、AlmaLinux 10.3 は通過 145・対象外 9。
失敗・スキップ・未実行 0）に合格しました。対象外は理由と証明行とともに記録され、合格としては数えません。
以前の実機確認では AlmaLinux 9.8 と AlmaLinux 10.2 で、実際の SSH と `sudo -n` 越しに
パッケージのインストール/削除/冪等性、file、service、command リソースを検証しました。
AlmaLinux 9/10 は対応するversion lineであり、他の各マイナーリリースを個別に検証した
意味ではありません。

**v1.17.0〜v1.22.0:** AlmaLinux 9.9 と AlmaLinux 10.3 は、v1.17.0 から v1.22.0 までのすべての
リリースで full のリリース受入（すべてのチェック）を実行しました。
これは AlmaLinux の結果で、RHEL の結果ではありません。
[対応プラットフォーム](/ja/compatibility/platforms/)を参照してください。

## 要件

| 要件 | 補足 |
|------|------|
| AlmaLinux 9 または 10 | x86_64 |
| OpenSSH サーバ | 厳格な `known_hosts` 検証 |
| systemd | `service` リソースに必要 |
| `/bin/sh` | ターゲット側シェル |
| `attr` パッケージ | `/usr/bin/getfattr`。ターゲットで確認し、不在なら dnf で `attr` をインストール |
| `sudo -n` | `--sudo` 使用時はパスワードなし sudo |
| dnf | パッケージバックエンド。構成済みリポジトリが機能している必要あり |

## パッケージ管理

`type: package` のレシピはプラットフォーム中立です。同じレシピが
AlmaLinux 上では dnf で実行されます:

```yaml
version: 1

resources:
  - id: nano
    type: package
    with:
      name: nano
      state: present
```

## dnf インストールの仕組み

dnf のインストールでは、変更を行う `dnf` プロセスがメタデータのために
ネットワークに触れることはありません:

1. DNF メタデータキャッシュのプライベートスナップショットが
   `/var/tmp/sinter-dnf.*` 配下にモード 0700 で作成される。
2. トランザクション解決とメタデータ検証がスナップショットに対して
   **キャッシュのみ**で実行され、解決済みパッケージの正確な identity
   が凍結される。
3. 解決済みの RPM ペイロードがネイティブの `dnf`/librepo 転送経由で
   スナップショットへダウンロードされる — リポジトリ認証は
   dnf/librepo が担う — そして各ペイロードの RPM identity が
   凍結されたトランザクション集合に対して検証される。
4. 最終的な変更が `dnf -C --setopt=cachedir=<snapshot>` で実行される
   — キャッシュのみ。
5. スナップショットは失敗時を含めて処理後に削除される。

ペイロードの完全性またはidentityを証明できない場合、変更の前に
フェイルクローズします。

## プラットフォーム検出

`/etc/os-release` の `ID=almalinux`（RHEL ファミリ）が dnf バックエンドを
選択します。未知または非対応のプラットフォームは capability エラー
です。Sinter がバックエンドを推測することはありません。

## 制限事項

**v1.20.0 までの journald のレシピ**

v1.20.0 までの公式レシピ `journald-storage.yaml` は、AlmaLinux 9 と 10 では `apply` の直後に
ジャーナルを永続化しませんでした。v1.21.0 から修正済みです。新しいレシピを適用するか、
`sudo journalctl --flush` を実行し、結果を確かめてください。
[レシピ概要](/ja/recipes/overview/#既知の制限-journald-storageyaml)を参照してください。
v1.21.0 で修正したレシピは、v1.21.0 のリリース成果物で、ほかの対応ターゲットとともに AlmaLinux 9.9 と 10.3 の x86_64 で
実測しました。`apply` の直後にジャーナルがディスクに書かれます。

- 検証済みは x86_64 のみ。aarch64 のサポートは想定しないでください。
- AlmaLinux 9.9 と 10.3 が v1.22.0 の受入基準環境です。他のマイナーリリースは
  同じインターフェースを共有しますが、個別には検証されていません。
- ハッシュ化された `known_hosts` エントリはサポートされません
  （すべてのターゲットで同じ）。
- ログインシェルがコマンドのときに起動ファイルを読まないようにすると、SSH での実行が速くなることがあります。任意の設定で、Sinter が自動で行うことはありません。[SSH での実行を速くする](/ja/guides/ssh-speed/) を参照してください。
