---
title: selinux_boolean
description: SELinux の boolean を 1 つ、実行時と永続の両方で setsebool により設定する。
---

**目的:** SELinux の boolean 1 つ（たとえば `httpd_can_network_connect`）の値
を、今の値と、既定では再起動後の値の両方で宣言します。

v1.22.0 で追加。

## 書式

```yaml
- id: httpd-network
  type: selinux_boolean
  with:
    name: httpd_can_network_connect
    value: true
```

```toml
[[resources]]
id = "httpd-network"
type = "selinux_boolean"

[resources.with]
name = "httpd_can_network_connect"
value = true
```

## パラメータ

| パラメータ | 必須 | 型 | 既定値 | 説明 |
|-----------|------|----|--------|------|
| `name` | はい | string | — | `getsebool -a` が表示する boolean 名。ASCII の英字で始まり、英数字と `_` が続く。128 バイト以下。 |
| `value` | はい | boolean | — | `true`（on）または `false`（off）。リテラルで書く。 |
| `persist` | いいえ | boolean | `true` | `true`: 実行時の値と永続の値を設定する（`setsebool -P`）。`false`: 実行時の値だけ。リテラルで書く。 |

- `name` には変数を使えますが、facts、register、機密の値は使えません。レシピ
  の読み込み時に解決して検査します。`value` と `persist` はリテラルの `true`
  か `false` で書く必要があり、リソースが何をするかがレシピの記述から分かり
  ます。
- 1 つの boolean に 1 つのリソースです。同じ名前の 2 つ目は検証エラーです。
- boolean の現在の名前を使ってください。`setsebool` が受け付ける古い別名は
  `getsebool -a` に表示されないため、未定義として拒否されます。

## 動作

- **事前確認（読み取りのみ）。** `/usr/sbin/getenforce` が存在し、`Enforcing`
  か `Permissive` を返す必要があります。SELinux の無いホスト（Ubuntu など）と
  SELinux が `Disabled` のホストは、理由を示すエラーです。Sinter はそのような
  ホストを「すでに宣言どおり」とは報告せず、SELinux を有効にもしません。
- **観測（読み取りのみ）。** 実行時の値は `/usr/sbin/getsebool -a` から読みます
  （厳密に解析します。現在の値と異なる pending の値がある場合は未設定と扱いま
  す）。読み込まれたポリシーに無い boolean はエラーです。`persist: true` では、
  `/etc/selinux/config` の `SELINUXTYPE` も読み、`/etc/selinux/semanage.conf`
  の既定以外の `store-root` を拒否し、`/var/lib/selinux/<type>/active/booleans.local`
  のローカルのカスタマイズ（libsemanage が書く `NAME=0|1` の行）を読みます。
- **比較するもの。** `runtime`: 実行時の値。`persistent`（`persist: true` の
  ときだけ）: ポリシーストアにある、その boolean の**ローカルのカスタマイズ**。
  ポリシー自体の既定値は読みません（`semanage boolean -l` が必要で、常に入って
  いるとは限りません）。ローカルのカスタマイズが無い boolean は異なると扱うので、
  ポリシーの既定値がすでに一致していても、最初の apply で `setsebool -P` を
  1 回実行します。その後はローカルのカスタマイズがあるので、変更なしになります。
- **plan** は、変更が必要なとき、現在の値と宣言した値を示し、
  `/usr/sbin/setsebool` が存在することを確かめます。
- **apply** は root で、シェルを使わずに `/usr/sbin/setsebool -P <name> on|off`
  （`persist: false` では `-P` なし）を実行します。`-P` はポリシーを再構築して
  読み込み直すので、1 分以上かかることがあります。タイムアウトは 300 秒（`-P`
  なしでは 60 秒）です。0 以外の終了はエラーです。終了コード 0 だけでは成功と
  しません。両方の値を観測し直し、宣言どおりでなければリソースは失敗します。
  ツールが kill された、タイムアウトした、接続が切れた場合は、boolean が変わった
  か分からないと報告します。
- 2 回目の apply は何も変えず、`setsebool` を実行しません。
- **audit** は `runtime` と、`persist: true` では `persistent` の差分をドリフトと
  して報告します。SELinux の無いホスト、無効な SELinux、未定義の boolean、観測
  の失敗はすべてエラーで、ドリフトにはしません。

## Sinter がしないこと

- SELinux の有効化やモードの変更、ファイルのラベル付け直し、ポリシーモジュール
  の読み込み、ポートやファイルコンテキストの管理はしません（
  [`selinux_port`](/ja/reference/resources/selinux_port/) と
  [`selinux_fcontext`](/ja/reference/resources/selinux_fcontext/) を参照）。
- ローカルのカスタマイズを削除しません（`state: absent` はありません）。
- `persist: false` では永続の値を読まず、変えません。実行時の値は、次の起動や
  ポリシーの読み込み直しでその値に戻ります。

変更は、ほかのリソースと同じように handler に通知します。

## 権限

boolean の変更には root が必要です。root で接続するか `--sudo` を使ってください。
`persist: true` では plan と audit もポリシーストアを読み、通常は root しか読め
ないため、root（または `--sudo`）が必要です。

## 機密リソース

`sensitive: true` では、名前と値を差分、理由、audit の詳細に出しません。

## リモート AI（MCP と tunnel）

MCP のマニフェストと ChatGPT の tunnel では使えません。boolean は SELinux の
制限を弱められ、この type はそれらの経路のための独自のレビューを受けていない
ためです。端末から apply してください。

## 対応 OS

SELinux が enforcing か permissive の Rocky Linux、RHEL、AlmaLinux 9 と 10。
Ubuntu には対応しません（SELinux がありません）。

このリソースは Sinter のスクリプト化したターゲットだけで試験しています。
**実機では未確認:** 各 OS での `getenforce`、`getsebool -a`、`setsebool` の
出力と終了コード、`booleans.local` の形式と権限、値がポリシーの既定値と同じ
ときに `setsebool -P` がローカルのカスタマイズを書くかどうか、
`setsebool -P` にかかる時間。
