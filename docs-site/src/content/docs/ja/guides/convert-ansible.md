---
title: Ansible の playbook を変換する
description: sinter convert ansible で、Ansible の playbook のうち Sinter で表せる部分をレシピ候補に変換し、残りを理由付きのレポートで確認する方法。オフラインで動きます。
---

*v1.22.0 の新機能。*

`sinter convert ansible` は、playbook を 1 つ読み、新しいファイルを 2 つ書きます。
**レシピ候補**と**レポート**です。レシピには、Sinter で同じ意味に書けるものだけが
入ります。レポートには、変換しなかったものも含めて、すべてのタスクとハンドラーを
理由付きで載せます。

このコマンドはオフラインで動きます。ホストへの接続、Ansible の実行、Jinja2 の評価は
行いません。ロール、include 先のファイル、インベントリ、変数ファイルも読みません。
何も適用しません。

これは少しずつ移行するための補助で、Ansible の代わりではありません。すべての
playbook を完全に変換することは目標にしていません。正確に対応するものがない部分は
利用者の判断に任せ、`command` リソースで置き換えることはありません。

## 小さな例

```yaml title="site.yml"
- name: Web server
  hosts: web
  become: true
  tasks:
    - name: Install nginx
      ansible.builtin.dnf:
        name: nginx
        state: present

    - name: Add the health page
      ansible.builtin.copy:
        dest: /usr/share/nginx/html/health.html
        content: "ok\n"
        owner: root
        group: root
        mode: "0644"
      notify: Reload nginx

    - name: Allow more connections
      ansible.posix.sysctl:
        name: net.core.somaxconn
        value: "1024"

    - name: Write the main configuration
      ansible.builtin.template:
        src: nginx.conf.j2
        dest: /etc/nginx/nginx.conf

    - name: Start nginx
      ansible.builtin.service:
        name: nginx
        state: started
        enabled: true

  handlers:
    - name: Reload nginx
      ansible.builtin.service:
        name: nginx
        state: reloaded
```

```sh
sinter convert ansible site.yml --output site.sinter.yaml
```

```text
convert ansible: 6 items: 4 converted, 1 partial, 1 unconverted
convert ansible: recipe written to site.sinter.yaml (checked with the recipe loader; not applied)
convert ansible: report written to site.sinter.yaml.convert.json
  partial site.yml:19 task "Allow more connections": sysctl_persistent_file_differs (/etc/sysctl.conf)
  unconverted site.yml:24 task "Write the main configuration": unsupported_module
next: sinter validate site.sinter.yaml; then sinter plan against a test host and review before apply
INCOMPLETE CONVERSION: 2 of 6 items are partial or unconverted; the recipe does not do everything the playbook does (see site.sinter.yaml.convert.json)
```

確認が必要な項目が 2 つあるので、終了コードは 4 です。先頭のコメントを除いたレシピは
次のとおりです。

```yaml title="site.sinter.yaml"
version: 1
resources:
  # [1] site.yml:5 task "Install nginx" (ansible.builtin.dnf) CONVERTED
  - id: "pkg-nginx"
    type: package
    with:
      name: "nginx"
      state: "present"
  # [2] site.yml:10 task "Add the health page" (ansible.builtin.copy) CONVERTED
  - id: "file-usr-share-nginx-html-health-html"
    type: file
    with:
      path: "/usr/share/nginx/html/health.html"
      content: "ok\n"
      owner: "root"
      group: "root"
      mode: "0644"
    notify: ["handler-reload-nginx"]
  # [3] site.yml:19 task "Allow more connections" (ansible.posix.sysctl) PARTIAL: sysctl_persistent_file_differs (/etc/sysctl.conf)
  - id: "sysctl-net-core-somaxconn"
    type: sysctl
    with:
      name: "net.core.somaxconn"
      value: "1024"
  # [4] site.yml:24 task "Write the main configuration" (ansible.builtin.template) UNCONVERTED: unsupported_module
  # [5] site.yml:29 task "Start nginx" (ansible.builtin.service) CONVERTED
  - id: "svc-nginx"
    type: service
    with:
      name: "nginx"
      state: "running"
      enabled: true
handlers:
  # [6] site.yml:36 handler "Reload nginx" (ansible.builtin.service) CONVERTED
  - id: "handler-reload-nginx"
    type: service
    service: "nginx"
    action: reload
```

- `sysctl` のタスクは**一部だけ変換**（`partial`）です。Ansible は `/etc/sysctl.conf` に
  書き、Sinter は `/etc/sysctl.d` の専用ファイルに書きます。Ansible が
  `/etc/sysctl.conf` に残した行が、次の起動時に優先されることがあります。
  [起動時にどのファイルが優先されるか](/ja/reference/resources/sysctl/#起動時にどのファイルが優先されるか)を
  参照してください。
- `template` のタスクは**変換されていません**（`unconverted`）。
  [`template`](/ja/reference/resources/template/) リソースを自分で書いてください。

## 使い方

```sh
sinter convert ansible <PLAYBOOK> --output <RECIPE> [--report <REPORT>]
```

| 引数 | 意味 |
|---|---|
| `<PLAYBOOK>` | playbook。1 MiB 以下のローカルファイルで、YAML 文書は 1 つだけ。YAML のアンカーとエイリアス、シンボリックリンクは拒否します。 |
| `-o`、`--output <RECIPE>` | 必須。新しく作るレシピのファイル。 |
| `--report <REPORT>` | 新しく作るレポート（JSON）のファイル。既定はレシピの名前に `.convert.json` を付けたもの。 |

**既存のファイルは上書きしません。** レシピかレポートがすでにあれば、終了コード 2 で
止まり、何も書きません。変換し直すときは、別の名前を指定するか、古いファイルを
消してください。

どちらのファイルもモード 0600 で作ります。置き場所のディレクトリは、自分が所有し、
グループやほかのユーザーが書き込めないものに限ります。ファイル名に使えるのは空白を
除く印字可能な ASCII 文字で、先頭にドットは使えません。

レシピには、`copy` の `content` など、playbook に書かれた値が入ります。playbook に
平文の秘密情報があれば、レシピにも入ることがあります。`user` の `password` だけは、
どこにも写しません。

### 終了コード

| コード | 意味 | ファイル |
|---|---|---|
| 0 | すべての項目を変換した。 | 両方書いた |
| 2 | コマンドライン、playbook、出力先のどれかを拒否した。 | 何も書かない |
| 4 | 一部だけ変換した項目か、変換しなかった項目がある。 | 両方書いた |
| 5 | ファイルを書けなかった、または生成したレシピを読み込めなかった。 | 何を書いたかをメッセージに示す |

## レポートを読む

タスク、ハンドラー、block、include、ロール、import した playbook は、それぞれ 1 つの
項目になり、次のどれかの状態が付きます。

| 状態 | 意味 | すること |
|---|---|---|
| `converted` | レシピが同じ最終状態を宣言している。 | 注記（`notes`）を読む。 |
| `partial` | リソースは書いたが、タスクの動作の一部が足りない。足りないものは `reasons` にある。 | その違いが問題になるかを判断し、足りないものを補う。 |
| `unconverted` | この項目については何も書いていない。理由は `reasons` にある。 | 自分で書くか、Ansible に残す。 |

端末に表示されるのは `partial` と `unconverted` の項目です。**注記はレポートにしか
ありません。** 注記は、ホストによっては問題になる違いを説明するもので、変換できた
項目にも付きます。終了コードが 0 でも読んでください。[jq](https://jqlang.org/) を
使う例です。

```sh
jq -r '.items[] | "\(.line) \(.status) \(.name): \([.notes[].code] | join(", "))"' site.sinter.yaml.convert.json
```

```text
5 converted Install nginx: package_backend_by_target, package_weak_deps_host_default
10 converted Add the health page: parents_not_created, handler_runs_at_end_of_apply
19 partial Allow more connections:
24 unconverted Write the main configuration:
29 converted Start nginx: systemd_only
36 converted Reload nginx:
```

注記のコードの隣にある `text` が、その説明です（英語）。`play_notes` には、レシピを
実行するときに付けるオプションが書かれています。たとえば、play に `become: true` が
あれば `--sudo` です。

## 次にすること

1. レポートを読み、一部だけ変換された項目を補い、足りない項目を書きます。
2. レシピを検査します。ホストには接続しません。

   ```sh
   sinter validate site.sinter.yaml
   ```

   ```text
   ok: 4 resource(s), 1 handler(s), 0 var(s)
   ```

3. テスト用のホストと比べます。`plan` は何も変更しません。

   ```sh
   sinter plan site.sinter.yaml --host web01.example.com --sudo
   ```

   `hosts` は変換されません。`--host` でホストを指定するか、
   [インベントリ](/ja/reference/cli/#複数ホスト)を使い、レシピに `targets` を書き足します。
4. plan に出た変更をすべて読みます。すでに Ansible で設定したホストで予想外の変更が
   出たら、たいていは確認が必要な違いです。
5. テスト用のホストで `apply` を実行し、続けて `audit` を実行します。

## 変換するモジュール

短い名前（`copy`）も完全な名前（`ansible.builtin.copy`）も使えます。表にある
モジュールでも、Sinter で再現できない引数があるタスクは変換しません。

| Ansible のモジュール | Sinter のリソース | 条件と通常の結果 |
|---|---|---|
| `package`、`apt`、`dnf`、`yum` | `package` | パッケージ名ごとに 1 つのリソース。`latest`、版の指定、パターン、パッケージグループは変換しない。 |
| `@module:stream` を 1 つ指定した `dnf` | `dnf_module` | `partial`。既定のプロファイルをインストールしない。 |
| `copy` | `file` | `content`、または `files/` か playbook と同じ場所にある通常ファイルの `src`。ディレクトリと Ansible Vault のファイルは変換しない。 |
| `file` | `directory`、`link`、`file` | `state` が `directory`、`link`、`touch`、`absent` のもの。`recurse: true` は変換しない。`touch` は、2 つの時刻がどちらも `preserve` でなければ `partial`。 |
| `lineinfile` | `file_merge` | 完全に一致する 1 行、または `^workers\s*=` のように 1 つのキーを指す `regexp`。 |
| `blockinfile` | `file_merge` | Ansible のマーカー行では `partial`。下の説明を参照。 |
| `service`、`systemd`、`systemd_service` | `service` | `started`、`stopped`、`enabled`。systemd のモジュールでは `masked` も。`restarted` と `reloaded` はハンドラーだけ。 |
| `user` | `user` | `create_home: false` でなければ `partial`。`password` があるとき、`append: true` なしで `groups` を指定したときも `partial`。 |
| `group` | `group` | 既存のグループの番号は変えない。 |
| `hostname` | `hostname` | 常に `partial`。静的な名前だけを設定する。 |
| `yum_repository` | `dnf_repository` | `partial`。タスクにないキーを Sinter は残すため。削除は変換する。 |
| `ansible.posix.sysctl` | `sysctl` | 常に `partial`。書くファイルが違う。 |
| `ansible.posix.seboolean` | `selinux_boolean` | `persistent: true` がなければ、Ansible と同じく実行中の値だけを設定する。 |
| `community.general.ini_file` | `ini_file` | オプション 1 つ。セクションがなければ `file_merge` になる。セクション全体の削除は変換しない。 |
| `community.general.timezone` | `timezone` | `name` だけ。 |
| `community.general.modprobe` | `kernel_module` | 読み込みだけで、`params` なし。`persistent` が `present` か `absent` なら `partial`。 |
| `community.general.kernel_blacklist` | `kernel_module` | 常に `partial`。書くファイルが違う。削除は変換しない。 |

ハンドラーは、`service`、`systemd`、`systemd_service` で `state: restarted` か
`state: reloaded` を指定したものを変換します。変換されなかったハンドラーに通知する
タスクは `partial` になります。

## 知っておくべき違い

### 弱い依存関係

Ansible の `dnf` モジュールは、タスクに指定がなければ弱い依存関係もインストール
します。Sinter はホストの `dnf.conf` に任せます。結果が変わるのは、
`install_weak_deps=False` を設定したホストだけです。変換ではフィールドを加えず、
注記 `package_weak_deps_host_default` を書きます。Ansible と同じ動作にするには、
リソースに `install_weak_deps: true` を加えます。
[弱い依存関係と Recommends](/ja/reference/resources/package/#弱い依存関係と-recommends)を
参照してください。

### Ansible がすでに書いたブロック

Sinter は、ブロックを独自の行（`BEGIN` / `END SINTER MANAGED BLOCK`）で囲みます。
Ansible の既定のマーカーで囲まれたブロックは認識せず、2 つ目のブロックを追加します。
最初の `apply` の前に、ファイルから Ansible のブロックを消すか、マーカー行を Sinter の
もの（名前はリソースの `marker` の値）に書き換えてください。このため、この項目は `partial`（`block_marker_differs`）に
なります。Ansible のマーカーのブロックを削除するタスクは変換しません。

### 署名を検査しないリポジトリ

`gpgcheck: false` か `repo_gpgcheck: false` を指定した `yum_repository` のタスクは変換
しません（`package_trust_allowance_required`）。Sinter がこの設定を受け付けるのは、
リソースに `accept_risk: [package-trust]` を宣言し、**かつ** `plan` と `apply` に
`--accept-risk package-trust` を付けたときだけです。これは管理者が決めることなので、
変換が `accept_risk` を書くことはありません。パッケージの署名や TLS の検査を弱める
ほかの設定も同じです。[accept_risk](/ja/reference/recipe-format/#accept_riskv1220-から)を
参照してください。

### 1 つの対象に複数のタスク

レシピでは、1 つの対象を 1 回だけ宣言します。2 つのタスクが同じパッケージ、サービス、
ファイル全体を宣言していると、どちらも変換しません（`duplicate_target`）。同じファイルに
対する 2 つの `ini_file` も同じです。両方の設定を持つ `ini_file` リソースを 1 つ
書いてください。先の `copy` が書くファイルの一部を後から編集するタスクも変換しません
（`sinter_validation_failed`）。最終的な内容を `file` リソースに書いてください。

## 変換しないもの

- ロール、`include_*`、`import_*`、import した playbook。一覧に載せるだけで、読みません。
- 2 つ目以降の play。別の playbook に分けて変換してください。
- 引数に Jinja2（`{{ … }}`）があるタスク。変数は解決しません。
- `when`、`loop`、`with_*`、`until`、`ignore_errors`、`delegate_to`、`changed_when`、
  `environment` などのキーワードがあるタスク。使えるのは `name`、`notify`、`no_log`、
  `tags`、root への `become` と、`register`（`partial` になる）です。
- `block`、`rescue`、`always` と、その中のすべてのタスク。
- `command`、`shell`、`template`、`cron` と、表にないすべてのモジュール。
- `key=value` 形式の引数。先に YAML のマップに書き直してください。
- `serial`、`strategy`、`environment`、`collections`、`root` 以外の `become_user` などの
  キーワードがある play のすべてのタスク。各タスクの動作が変わることがあるためです。

ロールの `tasks/main.yml` のように playbook ではないファイルは、終了コード 2 で
拒否します。

## 限界

- 変換の規則は、Ansible が**文書で説明している**動作に合わせています。Ansible を実際に
  動かした結果とは比べていません。
- `converted` は、レシピが同じ最終状態を宣言しているという意味です。すべてのホストで
  playbook とレシピが同じ動作をするという証明ではありません。必ず plan を確認して
  ください。
- Sinter は、最初に失敗したリソースで止まります。通知されたハンドラーは `apply` の
  最後に 1 回だけ実行します。
- `library/` などに置いた、標準のモジュールと同じ名前の独自モジュールは検出しません。
