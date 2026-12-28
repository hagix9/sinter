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
行いません（[単純な参照](#変数とループ)だけは値を調べます）。ロール、include 先のファイル、インベントリ、変数ファイルも読みません。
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
  # [4] site.yml:24 task "Write the main configuration" (ansible.builtin.template) UNCONVERTED: template_not_converted (the template uses {{ ansible_processor_vcpus }}; write a template resource with recipe variables)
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
- `template` のタスクは**変換されていません**（`unconverted`）。テンプレートがファクトを使うためです。
  [`template`](/ja/reference/resources/template/) リソースを自分で書いてください。

## 使い方

```sh
sinter convert ansible <PLAYBOOK> --output <RECIPE> [--report <REPORT>]
                       [--firewalld-plugin [--plugin-root <DIR>]]
```

| 引数 | 意味 |
|---|---|
| `<PLAYBOOK>` | playbook。1 MiB 以下のローカルファイルで、YAML 文書は 1 つだけ。YAML のアンカーとエイリアス、シンボリックリンクは拒否します。 |
| `-o`、`--output <RECIPE>` | 必須。新しく作るレシピのファイル。 |
| `--report <REPORT>` | 新しく作るレポート（JSON）のファイル。既定はレシピの名前に `.convert.json` を付けたもの。 |
| `--firewalld-plugin` | `firewalld` のタスクをプラグインのリソースに変換する。[ファイアウォールの規則](#ファイアウォールの規則)を参照。 |
| `--plugin-root <DIR>` | `--firewalld-plugin` と一緒に使う。プラグインを入れた場所で、`sinter plan` と同じ。 |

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
10 converted Add the health page: handler_runs_at_end_of_apply
19 partial Allow more connections:
24 unconverted Write the main configuration:
29 converted Start nginx: systemd_only
36 converted Reload nginx:
```

### レポートでは分からないこと

`summary.levels` は、次の 4 つを分けて示します。

| フィールド | 問い |
|---|---|
| `written` | リソースかハンドラーを書いた項目はいくつか（違いを明示したものも含む）。 |
| `same_meaning` | そのうち、同じ最終状態を宣言しているものはいくつか。 |
| `purpose_reached` | そのレシピで、playbook の目的をホスト上で達成できるか。常に `not_checked`。 |
| `confirmed_on_host` | 実際のホストで確かめたか。常に `not_checked`。 |

変換はホストに接続しないので、後の 2 つには答えられません。使っている OS の版に
パッケージがないことも、パスに playbook の想定と違うものがあることもあります。
テスト用のホストで `sinter plan` と `sinter apply` を実行して確かめてください。

### 注記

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
| `package`、`apt`、`dnf`、`yum` | `package` | パッケージ名ごとに 1 つのリソース。`latest`、版の指定、パターン、パッケージグループは変換しない。削除は `partial`。[パッケージの削除](#パッケージの削除)を参照。 |
| `@module:stream` を 1 つ指定した `dnf` | `dnf_module` | `partial`。既定のプロファイルをインストールしない。 |
| `copy` | `file` | `content`、または `files/` か playbook と同じ場所にある通常ファイルの `src`。ディレクトリと Ansible Vault のファイルは変換しない。 |
| `file` | `directory`、`link`、`file` | `state` が `directory`、`link`、`touch`、`absent` のもの。`recurse: true` は変換しない。`touch` は、2 つの時刻がどちらも `preserve` でなければ `partial`。`absent` も `partial`。[ファイルの削除](#ファイルの削除)を参照。 |
| `lineinfile` | `file_merge` | 完全に一致する 1 行、または `^workers\s*=` のように 1 つのキーを指す `regexp`。`^workers=` は `partial`。Sinter は `=` の前に空白がある行も同じキーとして扱うため。 |
| `blockinfile` | `file_merge` | Ansible のマーカー行では `partial`。下の説明を参照。 |
| `service`、`systemd`、`systemd_service` | `service` | `started`、`stopped`、`enabled`。systemd のモジュールでは `masked` も。`restarted` と `reloaded` はハンドラーだけ。 |
| `user` | `user` | `create_home: false` でなければ `partial`。`expires` と `password_expire_*` も使える。[アカウントの期限](#アカウントの期限)を参照。`password` があるとき、`append: true` なしで `groups` を指定したときも `partial`。 |
| `group` | `group` | 既存のグループの番号は変えない。 |
| `hostname` | `hostname` | 常に `partial`。静的な名前だけを設定する。 |
| `yum_repository` | `dnf_repository` | `partial`。タスクにないキーを Sinter は残すため。削除は変換する。 |
| `ansible.posix.sysctl` | `sysctl` | 常に `partial`。書くファイルが違う。 |
| `template` | `file` | Jinja2 が要らないテンプレートだけ。[テンプレート](#テンプレート)を参照。 |
| `ansible.posix.authorized_key` | `directory` と `file_merge` | 公開鍵の追加だけ。[SSH 鍵](#ssh-鍵)を参照。 |
| `ansible.posix.seboolean` | `selinux_boolean` | `persistent: true` がなければ、Ansible と同じく実行中の値だけを設定する。 |
| `community.general.sefcontext` | `selinux_fcontext` | 規則の追加は常に `partial`。[SELinux の規則](#selinux-の規則)を参照。 |
| `community.general.seport` | `selinux_port` | 常に `partial`。[SELinux の規則](#selinux-の規則)を参照。 |
| `get_url` | `file` | `https` で、タスクに SHA-256 が書かれているときだけ。[ダウンロードとアーカイブ](#ダウンロードとアーカイブ)を参照。 |
| `community.general.ini_file` | `ini_file` | オプション 1 つ。セクションがなければ `file_merge` になる。セクション全体の削除は変換しない。 |
| `community.general.timezone` | `timezone` | `name` だけ。 |
| `community.general.modprobe` | `kernel_module` | 読み込みだけで、`params` なし。`persistent` が `present` か `absent` なら `partial`。 |
| `community.general.sudoers` | `file` | `/etc/sudoers.d/` のファイル。`visudo` で検査する。 |
| `ansible.posix.firewalld` | `firewalld.*` | `--firewalld-plugin` を付けたときだけ。[ファイアウォールの規則](#ファイアウォールの規則)を参照。 |
| `community.general.kernel_blacklist` | `kernel_module` | 常に `partial`。書くファイルが違う。削除は変換しない。 |

ハンドラーは、`service`、`systemd`、`systemd_service` で `state: restarted` か
`state: reloaded` を指定したものを変換します。変換されなかったハンドラーに通知する
タスクは `partial` になります。v1.25.0 からは、`listen` と、ループの要素を使った
ハンドラー名（`notify: Restart {{ item }}`）も変換できます。

## 変数とループ

*v1.25.0 から。* playbook に書かれたリストのループは、要素ごとに 1 つのリソースに
なります。play の `vars` の変数を単純に参照しているところは、その値に置き換えます。

```yaml title="users.yml"
- hosts: all
  become: true
  vars:
    admins:
      - { name: alice, uid: 2001 }
      - { name: bob, uid: 2002 }
  tasks:
    - name: Admin accounts
      ansible.builtin.user:
        name: "{{ item.name }}"
        uid: "{{ item.uid }}"
        create_home: false
      loop: "{{ admins }}"
```

```yaml title="users.sinter.yaml"
  - id: "user-alice"
    type: user
    with:
      name: "alice"
      uid: 2001
      create_home: false
  - id: "user-bob"
    type: user
    with:
      name: "bob"
      uid: 2002
      create_home: false
```

- ループ: `loop`、`with_items`、`with_list`、`with_dict`、
  `loop: "{{ name | dict2items }}"`。`loop_control` には `loop_var` と `label` を
  指定できます。変換できない要素が 1 つでもあれば、タスク全体を変換せず、理由に
  その要素の番号を示します。同じファイルに対する複数の `ini_file` のオプションは
  1 つのリソースにまとめます。
- 参照: `{{ name }}`、`{{ name.key }}`、`{{ name['key'] }}`。
  `"{{ doc_root }}/index.html"` のような文字列の中でも使えます。フィルターと式は
  評価しません。
- play の変数は、playbook の中に上書きするものが何もないときだけ使います。`roles`、
  `vars_files`、`set_fact`、`include_vars`、読み込むファイルがあるときは使いません。
  `ansible-playbook -e` で渡す値は変換時には分からないので、これに依存する項目には
  注記 `play_vars_resolved` を付けます。
- `db_password` や `api_token` のような名前の変数の値は、レシピに写しません。代わりに
  [secret](/ja/reference/recipe-format/) を使ってください。
- 変数に書くファイルのモードは引用符で囲んでください（`"0644"`）。引用符のない `0644` は
  変換しません。

## 条件、ブロック、短い書き方

次の書き方は v1.25.0 から変換できます。

- `when` は、OS の系統（`RedHat`、`Debian`）、ディストリビューション、そのメジャー
  バージョンを決まった値と比べるだけなら、`when:` になります。比較は `and`、`or`、
  リストでつなげます。大小の比較は `ansible_distribution_major_version | int >= 9` の
  ように書きます。
- タスクをまとめるだけの `block` は、`when`、`tags`、`become` を中のタスクに渡します。
  ブロックが `converted` になるのは、中のタスクがすべて変換できたときだけです。
- `dnf: name=httpd state=present` のような引数は、YAML のマップと同じように読みます。
  自由な文字列、バックスラッシュ、値の途中の引用符があるものは変換しません。
- 記号で書いたモードは、`u=rw,g=r,o=r` のように所有者、グループ、その他のすべてを `=` で
  決めるものだけを変換します。`+` や `-` を使うモードは変換しません。

## 知っておくべき違い

### ファイルの削除

Ansible の `file` の `state: absent` は、そのパスにあるものを何でも削除します。
ディレクトリなら中身ごと、シンボリックリンクならリンクを消します。Sinter が削除するのは
通常ファイル 1 つだけで、それ以外があれば `plan` の時点でエラーにして止まります。この
ため v1.25.0 から、このタスクは `partial`（`removes_regular_file_only`）になります。
パスに何があるかを確かめてください。

- シンボリックリンクなら、`state: absent` の `link` リソースを書きます。
- 空のディレクトリなら、`state: absent` の `directory` リソースを書きます。
- 中身のあるディレクトリは、Sinter では削除しません。playbook の中でそのパスを
  ディレクトリとして使っていれば、タスクを変換しません（`directory_removal_not_supported`）。

### パッケージの削除

Ansible のパッケージマネージャーは、対象に依存しているパッケージも一緒に削除します。
Sinter が削除するのは指定したパッケージだけで、ほかのパッケージが依存していれば
エラーにして止まります。たとえば Rocky Linux 9 の `httpd` は、`mod_http2` が依存している
ので残ります。このため v1.25.0 から、削除は `partial`（`package_dependents_not_removed`）に
なります。依存しているパッケージの名前はエラーに出ます。それぞれを `state: absent` の
`package` リソースにして、前に書いてください。

### 新しいファイルの SELinux ラベル

Ansible は、新しく作るファイルに、ポリシーがそのパスに定めた SELinux のタイプを付けます。
v1.25.0 からは Sinter も同じです。既にあるファイルは、どちらでもラベルを保ちます。SELinux の
*ユーザー*は違うことがあります（`system_u` と `unconfined_u`）。Enterprise Linux のポリシーでは
サービスのアクセスの可否に関係せず、`restorecon` も変更しません。

### SELinux の規則

*v1.25.0 で追加。* `sefcontext` のタスクは
[`selinux_fcontext`](/ja/reference/resources/selinux_fcontext/) に、`seport` のタスクは
ポートまたは範囲ごとに 1 つの [`selinux_port`](/ja/reference/resources/selinux_port/) に
なります。

- **規則だけでは、すでにあるファイルのラベルは変わりません。** Ansible でも Sinter でも
  同じです。playbook では、たいてい次に `restorecon` を実行します。`sefcontext` のすぐ
  次のタスクが、まったく同じツリーへの `restorecon -R` なら、規則の `relabel: true` に
  変換します。`-x` がないときは `partial` です。Sinter は 1 つのファイルシステムの中だけを
  扱うためです。ほかのコマンドは変換しません。
- SELinux のポリシー自体がそのポートに別のタイプを定めていると、Ansible はローカルの
  規則で上書きしますが、Sinter は `plan` で拒否します。たとえば `8080` は
  `http_cache_port_t` のポートです。このため `seport` は常に `partial` です。
- パスのパターンも、同じ理由で `partial` です。別のタイプを定めたポリシーの規則や
  `.ssh` ディレクトリに影響するパターンを、Sinter は拒否します。`/srv/app(/.*)?` の
  ような専用のディレクトリなら、結果は Ansible と同じです。
- ポートの削除も `partial` です。Sinter は、タイプに関係なくローカルの規則を削除します。
- `substitute`、`seuser`、`selevel`、タイプ `<<none>>`、プロトコル `sctp` と `dccp`、
  `reload: false` は変換しません。

### アカウントの期限

*v1.25.0 で追加。* `user` の `expires` は秒数です。どちらのツールも UTC の日付だけを
使うので、`4070952000` は `expires: "2099-01-01"` になります。負の数は
`expires: never` になります。

変換する日より後でない日付は変換しません（`user_expires_past`）。Ansible なら、その
アカウントはすぐに使えなくなります。それが目的なら、`expires: expired` と自分で書いて
ください。

パスワードの有効期間の規則も変換します。`password_expire_min`、`password_expire_max`、
`password_expire_warn`、`password_expire_account_disable` は、`password_aging` の `min_days`、
`max_days`、`warn_days`、`inactive_days` になります。数値は同じです。`-1` はその項目を空にします。
タスクに書かれていない項目は変えません。

`root` に対しては、どちらも変換しません（`user_root_never_expires`）。Sinter は、`root` に期限も
パスワードの有効期間も設定しません。

### ダウンロードとアーカイブ

*v1.25.0 で追加。* `get_url` のタスクは、`https` のアドレスとダイジェストの値が
タスクに書かれていれば、`url` と `sha256` を持つ `file` になります。

```yaml
    - name: Get the settings
      ansible.builtin.get_url:
        url: https://downloads.example.com/app.conf
        dest: /etc/app.conf
        checksum: sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
        mode: "0644"
```

| タスク | 結果 |
|---|---|
| `checksum` がない | 変換しない（`download_checksum_missing`）。SHA-256 を書き足して、もう一度変換する。 |
| 別のアルゴリズム、またはチェックサムファイルのアドレス | 変換しない（`download_checksum_unsupported`）。SHA-256 を一度調べて書く。 |
| `http`、またはクエリ、利用者名、パスワードを含むアドレス | 変換しない（`download_url_refused`）。 |
| `headers`、`url_username`、`url_password`、クライアント証明書 | 変換しない（`download_request_option`）。コントローラーで取得し、`source` を使う。 |
| `validate_certs: false` | 変換しない。Sinter は必ず証明書を検査する。 |
| `dest` がディレクトリ | 変換しない。ファイルの完全なパスを書く。 |

ダウンロードは、管理対象ホストが `curl` で行います。プロキシは使わず、上限は 100 MiB、
300 秒です。上限を変えるには [`file`](/ja/reference/resources/file/) を参照してください。

`unarchive` は**変換しません**。Ansible は、すでにあるディレクトリに展開し、中にある
ものを残し、ダイジェストを検査しません。Sinter は、SHA-256 の分かっている tar アーカイブを
新しいディレクトリに展開します。`archive` と `sha256` を持つ
[`directory`](/ja/reference/resources/directory/) を自分で書いてください。ほかに必要な
ものはレポートに示します。

### ファイアウォールの規則

*v1.25.0 から。* ファイアウォールの規則は、組み込みのリソースではなく、プラグイン
`firewalld` のリソースです。これを使うレシピは、プラグインを入れた環境でしか読み込めない
ので、変換するときに明示して指定します。

```sh
sinter plugin install firewalld@0.3.0
sinter convert ansible site.yml --output site.sinter.yaml --firewalld-plugin
```

プラグインが入っていなければ、終了コード 2 で止まり、何も書きません。`plan` と `apply` には、
プラグインに変更を許可する設定も必要です。実行するコマンドはレポートの `play_notes` に
あります。[リソースプラグイン](/ja/reference/resource-plugins/)を参照してください。

プラグインは、実行中の設定と永続設定の**両方**を必ず変更します。

| タスク | 結果 |
|---|---|
| `permanent: true` と `immediate: true` があり、`zone` もある | `converted` |
| `permanent: true` だけ | `partial`。Sinter は実行中のファイアウォールもすぐに変更する |
| `permanent: true` がない | 変換しない。再起動後も規則が残ってしまうため |
| `zone` がない | `partial`。レシピには `public` と書く。ホストの既定のゾーンを確かめる |
| `rich_rule`、`masquerade`、`port_forward`、`icmp_block`、`target`、`timeout` | 変換しない |

変換するのは、サービス、ポート、ポート範囲（開くときだけ）、プロトコル、送信元、
インターフェース、ゾーンです。`firewalld` サービスが動いている必要があります。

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

### テンプレート

`template` のタスクは、Jinja2 が要らないテンプレートなら `file` リソースになります。

- `{{ }}`、`{% %}`、`{# #}` がなければ、テンプレートのファイルをそのまま `source` にします。
- [単純な参照](#変数とループ)（`{{ http_port }}` など）だけなら、できあがった文を
  `content` に書きます。以後は、レシピの中の値を変更してください。

それ以外のテンプレートは変換せず、使っている変数や文をレポートに示します
（`template_not_converted`）。[`template`](/ja/reference/resources/template/)
リソースを自分で書いてください。秘密の値を含むおそれのある文は、レシピに写しません。

### SSH 鍵

`authorized_key` のタスクは、利用者の `.ssh` ディレクトリと、`authorized_keys` の
鍵ごとの 1 行になります。変換するのは、playbook に書かれた公開鍵だけです。

- 前のタスクが `home` を付けて利用者を作っていないときは、`/home` の下と仮定するので、
  一部変換になります。パスを確かめてください。
- 同じ鍵で、オプションやコメントが違う行は、ファイルに残ります。そのオプションを
  無効にしたいときは、その行を消してください。
- `state: absent` と `exclusive: true` は変換しません。消し残した鍵でログインできて
  しまうためです。手で消すか、ファイル全体を宣言してください。

## 自分で書く

変換できないタスクの多くは、別の書き方で同じ目的を達成できます。
[`examples/from-ansible/`](https://github.com/hagix9/sinter/tree/main/examples/from-ansible) の
レシピがその例です。何が違うのかを各ファイルで説明しています。Rocky Linux 9 か Ubuntu 24.04 の
実際のホストに適用して確かめました。

| playbook での書き方 | レシピ | Sinter での方法 |
|---|---|---|
| `unarchive` や `get_url`、`recurse` 付きの `file`、init スクリプト、`wait_for` | `tomcat.yaml` | バージョンごとの新しいディレクトリ、その外に置く設定とデータ、systemd のユニット、`audit` での確認 |
| `rpm_key`、`yum_repository` | `rpm-vendor-repo.yaml` | SHA-256 を指定した鍵のファイル。このリポジトリだけに有効 |
| `apt_key`、`apt_repository`、`deb822_repository` | `apt-vendor-repo.yaml` | 同じ方法で、`Signed-By` を使う |
| 過去の `expires` や `password_expire_*` がある `user` | `account-rules.yaml` | 日付と `password_aging` |
| `sefcontext`、`restorecon`、`seport` | `web-directory-selinux.yaml` | ディレクトリ、規則、ファイルの順。変更のたびにラベルを直す必要がない |
| パターンを使う `lineinfile`、`replace`、`blockinfile` | `one-setting.yaml` | キー、目印付きのブロック、または `.d` ディレクトリの自分のファイル |
| ホストのループがある `template` | `load-balancer.yaml` | `vars` のリストと、`syntax: 2` のテンプレート |
| `mount` | `data-disk.yaml` | systemd のマウントユニット |

## 変換しないもの

- ロール、`include_*`、`import_*`、import した playbook。一覧に載せるだけで、読みません。
- 2 つ目以降の play。別の playbook に分けて変換してください。
- 引数に Jinja2（`{{ … }}`）があるタスク。ただし
  [リテラル値への単純な参照](#変数とループ)は変換します。facts は解決しません。
- 条件（`when`）。ただし、[OS を比べる条件](#条件ブロック短い書き方)は変換します。
- リテラルのリスト以外のループと、`until`、`ignore_errors`、`delegate_to`、
  `changed_when`、`environment` などのキーワードがあるタスク。使えるのは `name`、`notify`、`no_log`、
  `tags`、root への `become` と、`register`（`partial` になる）です。
- `rescue`、`always`、または `environment` などのキーワードがあるブロックと、その中のすべてのタスク。
- `command` と `shell`（[規則の直後の `restorecon`](#selinux-の規則)を除く）、`unarchive`、`cron`、`--firewalld-plugin` を付けないときの `firewalld`、Jinja2 が要るテンプレートと、表にないすべてのモジュール。
- `serial`、`strategy`、`environment`、`collections`、`root` 以外の `become_user` などの
  キーワードがある play のすべてのタスク。各タスクの動作が変わることがあるためです。

ロールの `tasks/main.yml` のように playbook ではないファイルは、終了コード 2 で
拒否します。

## 限界

- 変換の規則は、Ansible が**文書で説明している**動作に合わせています。Ansible を実際に
  動かした結果と比べたのは、7 つの playbook（Rocky Linux 9 と Ubuntu 24.04、v1.25.0）です。
  すべてのモジュールと引数を比べたわけではありません。
- `converted` は、レシピが同じ最終状態を宣言しているという意味です。すべてのホストで
  playbook とレシピが同じ動作をするという証明ではありません。必ず plan を確認して
  ください。
- Sinter は、最初に失敗したリソースで止まります。通知されたハンドラーは `apply` の
  最後に 1 回だけ実行します。
- `library/` などに置いた、標準のモジュールと同じ名前の独自モジュールは検出しません。
