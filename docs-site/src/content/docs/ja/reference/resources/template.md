---
title: template
description: コントローラ側のテンプレートファイルをレンダリングして管理対象パスに配置する。
---

**目的:** レシピの隣に置かれたテンプレートファイルをレンダリングし、
結果をターゲットの `path` に公開する。

## 書式

```yaml
- id: app_conf
  type: template
  with:
    path: /etc/myapp/config.ini
    source: templates/config.ini
    mode: "0640"
    vars:
      listen_port: 8080
```

```text title="templates/config.ini"
[server]
listen = {{ template.listen_port }}
hostname = {{ facts.hostname }}
```

## パラメータ

| パラメータ | 必須 | 型 | デフォルト | 説明 |
|-----------|------|-----|-----------|------|
| `path` | はい | string（絶対パス） | — | ターゲット上の配置先。 |
| `source` | はい | string | — | コントローラ側テンプレート。レシピファイルからの相対パスで解決。 |
| `state` | いいえ | string | `present` | `present` または `absent`。 |
| `vars` | いいえ | map | — | テンプレートローカルな値。`template.<name>` として参照可能。値は**書いたとおりに**渡します。値の中の `{{ ... }}` は評価されず、文字列のまま出力されます（v1.5.1 では `validate` が警告します）。テンプレートの本文で `vars.*` や `facts.*` を参照してください。 |
| `owner` | いいえ | string | — | 所有者名。 |
| `group` | いいえ | string | — | グループ名。 |
| `mode` | いいえ | string | — | 引用符付きの 4 桁 8 進数。 |
| `validate` | いいえ | map | — | 公開前に staging ファイルへ実行する検証コマンド（`program`、`args`、`timeout_seconds`）。（`{{ staged }}` で staging ファイルのパスを引数の中に置ける。v1.5.1 から） |

## 期待される動作

- テンプレートはコントローラ上でレンダリングされ、
  [`file`](/ja/reference/resources/file/) と同様にアトミックに
  公開されます。
- テンプレート式は `vars.*`、`facts.*`、`registers.*`、`template.*` を
  読み取れます。`template.*` の名前が他の名前空間をシャドウすることは
  ありません。
- `content` は**サポートされません** — template リソースは常に
  `source` を使います。
- レンダリングされるのは `{{ 式 }}` だけです。`{{` をそのまま書くには `\{{`、
  `{%` をそのまま書くには `{{ "{%" }}` と書きます。Jinja の文タグ
  （`{% ... %}`）とコメントタグ（`{# ... #}`）はサポートされず、黙って
  そのまま書き出されることはなく、エラーになります（下記）。タグとみなすのは、
  対応する閉じ記号（`{%` には `%}`、`{#` には `#}`）が後ろにある開始記号だけです。
  閉じ記号のない開始記号と、`$` の直後の `{#`（シェルの `${#var}`）は通常の
  文字列で、そのまま書き出されます。
- テンプレートの出力が systemd マネージャの入力（ユニットファイル、drop-in、
  alias/mask/`.wants`/`.requires` リンク、`system.conf`）を実際に変更すると、
  それを必要とする次のサービスまたはハンドラの前、および成功した apply の
  最後に、Sinter が `systemctl daemon-reload` を自動的に実行します。
  [service](/ja/reference/resources/service/#マネージャの自動同期)を参照して
  ください。
- `validate` は、公開前にレンダリング結果（staging ファイル）を検証します。
  詳しくは [file](/ja/reference/resources/file/#公開前の検証validate) と同じです。

## 冪等性

完全に冪等です — レンダリング結果に変更がなければ変更もハンドラ通知も
発生しません。

## 失敗時の動作

- `source` ファイルの欠落やテンプレート評価エラーは、validate/apply 時に
  説明的なエラーで失敗します。メッセージから sensitive な値はマスクされます。
- v1.18.0 から、テンプレートはレシピの読み込み時に一度だけ読みます。上限は
  16 MiB（一回の読み込みの controller ファイル全体で 64 MiB）で、切り詰めず、
  読み取り中に変わったものは拒否します。その後のファイルの変更は実行に届きません。
  承認経路（`--approval`）はシンボリックリンクのテンプレートも拒否します。
- レシピが宣言していない `{{ vars.<name> }}`、またはこのリソースの `vars` に
  ない `{{ template.<name> }}` は、ホストに接続する前の validate でエラー
  （終了コード 2）になり、変数名が表示されます。
- Jinja のタグ（`{% if ... %}`、`{% for ... %}`、`{# ... #}`）は validate で
  エラー（終了コード 2）になり、リソース、`source` ファイル、タグの行と列が
  表示されます。そのようなファイルを変更せずに配置するには、
  [`file`](/ja/reference/resources/file/) リソースの `source` を使います。
- `file` と同じファイルシステム安全ルール（信頼境界、シンボリック
  リンクの拒否、アトミックな公開）。

## プラットフォームに関する補足

すべての対応ターゲットに適用されます。テンプレートの公開は
[`file`](/ja/reference/resources/file/#信頼境界) と同じ信頼境界を使います（`/tmp`
のような共有ディレクトリとその排他的なステージング規則、および
[`allow_writable_parents`](/ja/reference/recipe-format/#allow_writable_parents) に
列挙したディレクトリを含む。後者では全体の公開と削除だけで、`validate` は拒否し、plan は
そこにある既存ファイルの大きさだけを示し、内容は表示しません）。

## 関連

[file](/ja/reference/resources/file/) ·
[レシピ — 式](/ja/concepts/recipes/)
