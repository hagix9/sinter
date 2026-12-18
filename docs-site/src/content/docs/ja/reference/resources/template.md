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
| `vars` | いいえ | map | — | テンプレートローカルな値。`template.<name>` として参照可能。`syntax: 1` では値は**書いたとおりに**渡します。値の中の `{{ ... }}` は評価されず、文字列のまま出力されます（v1.5.1 では `validate` が警告します）。テンプレートの本文で `vars.*` や `facts.*` を参照してください。`syntax: 2` では、ほかの `with` の値と同じく評価します。名前を `__` で始めることはできません。 |
| `syntax` | いいえ | integer | `1` | テンプレートの構文。`1`（`{{ 式 }}` だけ）または `2`（制御構文。v1.18.0 から。[テンプレート構文 2](#テンプレート構文-2) を参照）。それ以外の値は validate でエラーになります。 |
| `owner` | いいえ | string | — | 所有者名。 |
| `group` | いいえ | string | — | グループ名。 |
| `mode` | いいえ | string | — | 引用符付きの 4 桁 8 進数。 v1.20.0 からは `item` と変数の式も可（[共通の規則](/ja/reference/resources/#共通の規約)）。 |
| `validate` | いいえ | map | — | 公開前に staging ファイルへ実行する検証コマンド（`program`、`args`、`timeout_seconds`）。（`{{ staged }}` で staging ファイルのパスを引数の中に置ける。v1.5.1 から） |

## 期待される動作

- テンプレートはコントローラ上でレンダリングされ、
  [`file`](/ja/reference/resources/file/) と同様にアトミックに
  公開されます。
- テンプレート式は `vars.*`、`facts.*`、`registers.*`、`template.*` を
  読み取れます。`template.*` の名前が他の名前空間をシャドウすることは
  ありません。
- `{{ 式 }}` の値はスカラーでなければなりません。v1.18.0 から、リストや
  マップの値はどちらの構文でもエラーです（以前の syntax 1 では、そのような
  埋め込み一つだけの本文は空のファイルとして書き出されていました）。
- `content` は**サポートされません** — template リソースは常に
  `source` を使います。
- `syntax: 1`（既定）でレンダリングされるのは `{{ 式 }}` だけです。`{{` をそのまま書くには `\{{`、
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

## テンプレート構文 2

v1.18.0 から、`syntax: 2` で小さく固定された制御構文を使えます。Jinja では
なく Sinter 自身の実装で、すべての式を `when` と同じ評価器で評価します。
`syntax` を書かないテンプレートは v1.17 と同じ動作（syntax 1）です。

```yaml
- id: nginx_conf
  type: template
  with:
    path: /etc/nginx/conf.d/app.conf
    source: templates/app.conf
    syntax: 2
    vars:
      port: "{{ vars.http_port }}"
```

```text title="templates/app.conf"
{# managed by Sinter #}
{% for name in vars.upstreams -%}
server {{ name }}:{{ template.port }};{% if !loop.last %} # {{ loop.index }}/{{ loop.length }}{% endif %}
{% endfor -%}
{% if facts.os.family == "rhel" %}user nginx;{% else %}user www-data;{% endif %}
```

| 構文 | 意味 |
|------|------|
| `{{ 式 }}` / `{{ 式 \| フィルタ }}` | スカラー（文字列、数値、真偽値、`null`）を出力します。リスト、マップ、未定義の値はエラーで、空文字列にはなりません。 |
| `{% if c %}` / `{% elif c %}` / `{% else %}` / `{% endif %}` | `c` は真偽値でなければなりません。 |
| `{% for x in list %}` ... `{% else %}` ... `{% endfor %}` | リストを繰り返します。空のときは `else` の部分を出力します。`{% for k, v in items(map) %}` はキーの順にキーと値の組を繰り返します。 |
| `loop.index`、`loop.index0`、`loop.first`、`loop.last`、`loop.length` | `for` の中で使えます。 |
| `{# コメント #}` | 出力から取り除きます。解析しないので、中の `{{ ... }}` は参照ではありません（検査も評価もしません）。 |
| `{% raw %}` ... `{% endraw %}` | 書いたとおりに写します。`\{{` は文字どおりの `{{` です。解析しないので、中の `{{ ... }}` は文字列で、変数、facts、register、probe への参照ではありません（検査も評価もしません）。 |
| `{%-`、`-%}`、`{{-`、`-}}`、`{#-`、`-#}` | タグの前または後ろの空白（改行を含む）を取り除きます。 |

フィルタ: `default(v)`、`join(sep)`、`length`、`lower`、`upper`、`trim`、
`indent(n)` / `indent(n, first=true)`（n は 64 まで。空行は空のまま）、`sort`、
`items`、`keys`、`values`、`quote`（二重引用符で囲み、`\` と `"` をエスケープ）、
`string`。一つの出力に 8 個まで。型の合わないフィルタはエラーです。ループ変数は
ASCII の単純な名前で、名前空間（`vars`、`facts`、`registers`、`template`、
`loop`）、キーワード、関数名、外側のループ変数を隠す名前は使えません。`__` で
始まる名前は予約されています。

`include`、`import`、`extends`、`macro`、`call`、`set`、`with`、`filter` は
無く、ファイル、環境変数、プログラム、ネットワークへのアクセスも拡張関数も
ありません。これらは行と列を付けて拒否します。

上限: 本文は 1 MiB まで、ブロックの入れ子は 16 段まで、すべてのループを合わせた
反復は 100,000 回まで、レンダリングの評価量は固定の上限まで、出力は 4 MiB まで
です。上限を超えたテンプレートはエラーになり、切り詰めることはありません。安全の
ため 2 秒の実時間の上限もあります。

plan と apply は同じ規則でレンダリングします。plan の時点で未知の値は、
レンダリング結果を空ではなく未知にします。テンプレートのどこか（条件、ループの
元、出力）で sensitive な値を読むと、内容全体が sensitive になり、差分は
マスクされ、エラーにはエラーの種類と位置だけが表示されます。レンダリング結果は
ほかのテンプレートと同じく承認に結び付くので、承認後にソース、変数、ファクトが
変わったものは拒否されます。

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
- `syntax: 1` では、Jinja のタグ（`{% if ... %}`、`{% for ... %}`、`{# ... #}`）は
  validate でエラー（終了コード 2）になり、リソース、`source` ファイル、タグの
  行と列が表示されます。制御構文には `syntax: 2` を使います。そのようなファイルを変更せずに配置するには、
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
