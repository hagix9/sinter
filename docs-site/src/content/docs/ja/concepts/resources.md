---
title: リソース
description: リソースモデル — 共通フィールド、順序、依存関係、通知。
---

リソースは目的の状態の単位です。組み込みタイプは 26 種類
です: `file`、`directory`、`link`、`template`、`command`、`package`、
`service`、v1.15.0 で加わった
[`systemd_timer`](/ja/reference/resources/systemd_timer/) と
[`nm_connection`](/ja/reference/resources/nm_connection/)、ローカル Linux アカウントを扱う
[`group`](/ja/reference/resources/group/) と
[`user`](/ja/reference/resources/user/)、ローカルの PostgreSQL サーバーを扱う
[`postgresql_role`](/ja/reference/resources/postgresql_role/)、v1.16.0 で加わった
[`file_merge`](/ja/reference/resources/file_merge/)、[`dnf_repository`](/ja/reference/resources/dnf_repository/)、[`dnf_module`](/ja/reference/resources/dnf_module/)、[`crypto_policy`](/ja/reference/resources/crypto_policy/)、[`sysctl`](/ja/reference/resources/sysctl/)、[`hostname`](/ja/reference/resources/hostname/)、[`tuned`](/ja/reference/resources/tuned/)、[`timezone`](/ja/reference/resources/timezone/)、[`locale`](/ja/reference/resources/locale/)、[`kernel_module`](/ja/reference/resources/kernel_module/) です。v1.19.0 で [`ini_file`](/ja/reference/resources/ini_file/)（INI 形式のファイルのキーだけを管理し、残りはそのまま残す）、v1.22.0 で [`selinux_boolean`](/ja/reference/resources/selinux_boolean/)、v1.25.0 で [`selinux_fcontext`](/ja/reference/resources/selinux_fcontext/) と [`selinux_port`](/ja/reference/resources/selinux_port/) を追加しました。v1.9.0 からは、
`<plugin>.<name>` というタイプを追加する、データのみの
[Resource Plugins](/ja/reference/resource-plugins/) もレシピで有効にできます。

## 共通フィールド

すべてのリソースが受け付けるフィールド:

| フィールド | 用途 |
|-----------|------|
| `id` | 一意な識別子（必須）。 |
| `type` | リソースタイプ（必須）。 |
| `with` | タイプ固有のパラメータ。 |
| `when` | boolean 式。false の場合、そのリソースと依存先はブロックされる。 |
| `loop` | アイテムごとにリソースを展開する（`{{ item }}`）。 |
| `depends_on` | 先に成功していなければならないリソース id のリスト。 |
| `notify` | リソースが変更されたときに起動されるハンドラ id。 |
| `sensitive` | このリソースの値と派生値をすべての出力でマスクする。 |
| `accept_risk` | v1.22.0 から: いくつかの安全規則についての管理者許可。実行が `--accept-risk` も渡したときだけ効く（[accept_risk](/ja/reference/recipe-format/#accept_riskv1220-から) を参照）。 |

## ループ

`loop` を持つリソースはアイテムごとに 1 回展開され、フィールド内では
`{{ item }}` が使えます:

```yaml
version: 1

resources:
  - id: tool
    type: package
    with:
      name: "{{ item }}"
      state: present
    loop: [jq, curl]
```

各展開にはインスタンス id（`tool[0]`、`tool[1]`、…）が割り当てられます。他の
リソースは、1 つのインスタンスにも（`depends_on: ["tool[0]"]`）、v1.20.0 からは
ループ全体にも（`depends_on: [tool]`）依存できます。後者はすべてのインスタンスへの
依存です。

- `{ id: tool, allow_skipped: true }` はすべてのインスタンスに効きます。同じ
  インスタンスを個別にも書く場合は、同じ指定でなければなりません。
- アイテムが無いループへの依存は満たされたものとして扱い、`validate`（MCP でも同じ）が
  警告で知らせます。
- 自分自身に依存するループと、ループを通る循環は拒否します。アイテムが無くても同じです。
- ループがループに依存すると、インスタンスの組ごとに 1 件の依存になります。ループ id
  から作れる依存は、1 つのレシピで 65,536 件、id の合計 16 MiB までです
  （`loop_dependency_limit`）。個別に書いた id は数えません。

ループ自体の結果はありません。`resources.tool` は読めず、`register` はループ内で
拒否されます。

### 共通の値と例外

アイテムはマップにできます。`??` は、そのキーを持たないアイテムに使う値を与えるので、
共通の値は 1 度だけ書けば済みます。

```yaml
version: 1

resources:
  - id: app_dir
    type: directory
    with:
      path: "{{ item.path }}"
      owner: "{{ item.owner ?? 'root' }}"
      mode: "{{ item.mode ?? '0755' }}"
    loop:
      - { path: /srv/app }
      - { path: /srv/app/private, mode: "0700" }
```

v1.20.0 からは、アイテムと変数が与える値を、接続の前、レシピの読み込み時に検査します。
`state` の書き間違い、4 桁の 8 進数でない `mode`、無いキーは exit 2 で拒否し、最大 20 件を
まとめて表示します。`when` が実行時にしか決まらない場合（facts を読むなど）は、無いキーの
判断を実行時に任せますが、誤った値は拒否します。`when` が常に偽になるリソースの値は
検査しません。

多数のディレクトリとサービスを扱う完全なレシピは
`examples/recipes/many-directories-and-services.yaml` にあり、同じ内容の TOML 版が隣に
あります。

## 順序と依存関係

リソースは `depends_on` の制約のもとで宣言順に実行されます。失敗または
indeterminate になったリソースがあると実行は停止し、残りのリソースは
blocked として報告されます（fail-fast）。

`when: false` は失敗した依存関係とは異なります: そのリソースは
スキップされ、依存先は依存関係ルールのもとでブロックされます。

## 通知

`notify` は、正常に終了した apply の最後に 1 回だけ実行されるハンドラを
指名します。通知元のリソースが実際に変更された場合に限られます。
通知は重複排除されます。複数の変更されたリソースが同じハンドラを
1 回だけ起動することがあります。

## sensitive リソース

パラメータ、内容、結果にシークレットが含まれ得る場合は、リソースに
`sensitive: true` を指定します。Sinter はエラーメッセージを含むすべての
出力チャネルで値をマスクし、内容のハッシュとサイズも隠します。
sensitive 変数から派生した値は自動的に sensitive として扱われます。暗号化された
シークレットを持つリソース（`content: { secret: … }` や `password_hash: { secret: … }`）は、宣言に関わらず常に sensitive です。

## 観測の契約

ステートフルなリソースは apply の中で 2 回観測されます: plan のための
1 回と、変更の直前の 1 回です。観測の失敗は失敗または indeterminate
として報告され、変更として報告されることはありません。
