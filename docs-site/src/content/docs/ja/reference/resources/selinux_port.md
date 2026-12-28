---
title: selinux_port
description: TCP または UDP のポート 1 つ（または範囲）の SELinux タイプを semanage で宣言する。
---

**目的:** SELinux のポリシーが割り当てていないポートを、制限されたサービスが使え
るようにします。例: ポート 28080 の Web サーバー。

v1.25.0 で追加。

## 書式

```yaml
- id: web-port
  type: selinux_port
  with:
    port: 28080
    protocol: tcp
    setype: http_port_t
```

```toml
[[resources]]
id = "web-port"
type = "selinux_port"

[resources.with]
port = 28080
protocol = "tcp"
setype = "http_port_t"
```

## パラメータ

| パラメータ | 必須 | 型 | 既定値 | 説明 |
|-----------|------|----|--------|------|
| `port` | はい | integer または string | — | 1〜65535 のポート、または `"28100-28110"` のような範囲。 |
| `protocol` | いいえ | string | `tcp` | `tcp` または `udp`。 |
| `setype` | `present` で必須 | string | — | SELinux のポートのタイプ。例: `http_port_t`。`state: absent` では書けません。 |
| `state` | いいえ | string | `present` | `present`、またはローカルの規則を削除する `absent`。 |

- `port` には変数を使えますが、facts、register、機密の値は使えません。
- プロトコルとポート（または範囲）の組につき、リソースは 1 つです。
- 規則は、どのサービスがそのポートを使えるかを示すだけです。ファイアウォールは
  開かず、サービスの設定もしません。

## 比較するものと変えるもの

| ホストの状態 | `present` | `absent` |
|---|---|---|
| このポートちょうどのローカルの規則があり、タイプが同じ | 変更なし | 削除 |
| このポートちょうどのローカルの規則があり、タイプが違う | 変更（plan が両方を示す） | 削除 |
| ローカルの規則はなく、ポリシー自体がこのタイプを割り当てている | 変更なし | 変更なし |
| ローカルの規則はなく、ポリシー自体が別のタイプに割り当てている | **拒否** | 変更なし |
| 重なるが同じではないローカルの範囲がある | **拒否** | **拒否** |
| その他 | 追加 | 変更なし |

ポリシー自体の規則は、変えず、消さず、上から覆いません。`semanage` は何も言わず
に覆います。たとえば 8080 を `http_port_t` にすると、そのポートは
`http_cache_port_t` から外れ、そのタイプしか使えないサービスが使えなくなります。
10000 未満の多くのポートは、このように別の
タイプに属します（例: 8181 は `intermapper_port_t`）。plan で分かります。別のポートを
使ってください。ポリシーの広い既定の範囲（`unreserved_port_t`、
`ephemeral_port_t`、`reserved_port_t`、`hi_reserved_port_t`）は競合として扱い
ません。

SSH 経由では、タイプ `ssh_port_t` のローカルの規則を削除も変更もしません。
`sshd` が次の起動のあと、そのポートで待ち受けられなくなるためです。ホスト上での
実行で行ってください。

タイプの一覧は `semanage port -l` で見られます。

## SELinux の状態

[`selinux_fcontext`](/ja/reference/resources/selinux_fcontext/#selinux-の状態) と
同じです。SELinux がない、無効、状態を読めない、`semanage` がないホストはエラーで、
「変更なし」とは報告しません。permissive では動作し、そのことを示します。Sinter が
モードを変えることはありません。

## plan・apply・audit

- どれも、root しか読めないポリシーストアを読みます。root で接続するか `--sudo`
  を使ってください。ポリシーのポートの読み取り（`semanage port -l -n`）は、ストアの
  ロックファイルを開きますが、規則は変えません。
- `apply` は `semanage port`（ポリシーを読み込み直します。通常は数秒、上限 300 秒）
  を実行し、規則を読み直します。終了コードだけでは成功としません。
- `audit` は `rule` のドリフトを報告します。
- 規則は、それを必要とするサービスより先に宣言してください（`depends_on`）。
- ポリシーにないタイプは、apply のときに `semanage` が拒否します。

## リモート AI（MCP と tunnel）

MCP のマニフェストと ChatGPT の tunnel では使えません。

## 対応 OS

Rocky Linux、RHEL、AlmaLinux 9 と 10。Ubuntu には対応しません（SELinux がありま
せん）。
