---
title: Tunnel Apply（Owner 承認による変更）
description: MCP クライアントが apply を依頼し、Owner が MCP の外で SSH 署名により承認し、別の runner が署名された内容だけを適用する。
---

v1.17.0 から、MCP クライアント（ローカル、または tunnel 経由の ChatGPT）は、
あなたが公開したレシピの apply を**依頼**できます。**あなた**が controller で
依頼を確認し、`ssh-keygen -Y sign` で承認に署名するまで、ホストは何も変わり
ません。そのあと別のサービス `sinter runner` が、署名された変更だけを正確に
適用し、それ以外は何もしません。

```text
MCP クライアント ──► sinter mcp --profile operate ──► 依頼（requests/）
                      （アカウント sinter-mcp、読み取り用 SSH 鍵、sudo なし）
Owner           ──► sinter approve --sign （controller の端末、ssh-keygen -Y sign）
                                           ──► 署名済みの承認（approvals/）
systemd         ──► sinter runner          （アカウント sinter-runner、書き込み用 SSH 鍵）
                      署名を検証 → 1 回だけ claim → 読み取り専用で再 plan → 承認どおりの変更だけ適用
```

:::caution[Tunnel apply を使う前に v1.17.1 へ更新する]
Sinter v1.17.0 は、次のフィールドと値を tunnel 経由で拒否しません。あなたが
署名すると、公開レシピからターゲット上で root としてコードを実行させたり、
ローカルのアカウントやカーネルに root への道を残したりできます。v1.17.1 は
これらを拒否します（指摘 F-1 と A-1、再確認 S-1〜S-5）。

- `file` と `template` リソースの `validate` ブロック（F-1。v1.21.0 から `validate`
  を持つ `file_merge` も同じ）：任意のプログラム
  を指定でき、runner がそれを書き込み用の identity（sudo あり）で実行します。
- `package`、`dnf_module`、`command` リソースの空でない `env`、およびそこに
  合流するレシピ全体の `env:`（A-1）：`LD_PRELOAD`、`PYTHONPATH`、
  `APT_CONFIG` などの名前が、runner が root で実行するパッケージマネージャに
  渡ります。
- `file`、`template`、`directory` の `mode` で setuid か setgid のビットがある
  もの（4 桁の先頭が `2` から `7`。例：`"4755"`、`"2775"`、`"3775"`）。
  `content` がなくても既存のファイルを変更します。
- `user` の `group` や `groups` に `root`、`wheel`、`sudo`、`admin`、
  `docker`、`lxd`、`incus`、`libvirt`、`kvm`、`disk`、`shadow`、`adm`、
  `systemd-journal`、`tty`、`input`、`kmem`、`video`、`staff`、`sys` を指定
  するもの、通常と違うログインシェル、`root` という名前の `user`/`group`
- `kernel.core_pattern`、`kernel.modprobe`、`kernel.hotplug`、
  `kernel.poweroff_cmd`、`kernel.usermodehelper.*`、`fs.suid_dumpable`、
  `fs.protected_*`、`kernel.yama.ptrace_scope`、
  `kernel.unprivileged_bpf_disabled`、`fs.binfmt_misc.*`、
  `vm.unprivileged_userfaultfd` など、保護を弱めるカーネルパラメータの
  `sysctl`
- `dnf_repository` の type（`baseurl`、`mirrorlist`、`metalink`、`gpgkey` で
  パッケージマネージャを別のリポジトリと鍵に向けられ、そのパッケージが root で
  スクリプトを実行します）
- `selinux_boolean` の type（v1.22.0 で追加。boolean は SELinux の制限を
  弱められ、承認の経路のためのレビューを受けていません）
- `selinux_fcontext` と `selinux_port` の type（v1.25.0 で追加。同じ理由）
- 変数で組み立てた `path` で、変数を適用した後の値が常に拒否されるパス
  （`.ssh` ディレクトリなど）や、パスの allow-list の外になるもの。v1.17.0 は
  パスを `{{ … }}` を含む書かれたままの文字列で判定していたため、レシピの既定値
  や公開された変数ファイルでそこへ向けることができ、この方法で組み立てた高
  リスクのパスはクラス `low` でした。v1.17.1 は実際に適用される値で判定し、
  `sinter approve` はその値をレシピの記述の横に表示します（`applies to:
  path = …`）。`link` の `target`、`user` の `home`、すべての `state` は
  `{{ … }}` を使わずに書く必要があり、`user` の `home` もパスの allow-list に
  含まれ、常に拒否されるパスでないことが必要です（独立監査 H-1、L-5）。

v1.17.0 はこれらの多くをクラス `low` と表示していました。v1.17.1 では
`sinter_request_apply`、`sinter approve`、runner のいずれも、ホストに接続する
前に、次のような理由でこれらを拒否します。

- `<id>: validate runs a program on the target and is refused through the tunnel like a command resource (ADR 0003 §5.3)`
  （意味：「`validate` はターゲット上でプログラムを実行するため、`command`
  リソースと同じく tunnel 経由では拒否します（ADR 0003 §5.3）」）
- `<id>: env sets environment variables of a program run with the write identity on the target (for example the package manager) and is refused through the tunnel like a command resource (ADR 0003 §5.3)`
  （意味：「`env` は、ターゲット上で書き込み用の identity で実行するプログラム
  （パッケージマネージャなど）の環境変数を設定するため、`command` リソースと
  同じく tunnel 経由では拒否します（ADR 0003 §5.3）」）
- `<id>: a setuid or setgid mode (04000/02000) is refused through the tunnel: …`
  （意味：「setuid や setgid の mode は tunnel 経由では拒否します」）

Sinter のエラーメッセージは英語だけで表示されます。署名済みの承認があっても
拒否は解除されません。空の `env: {}` は受け付けます。v1.17.1 は、他人が書き
込める mode、root が実行・読み込みする設定の追加分、および高リスクのツリーの
最上位のディレクトリそのもの（例：`/etc/systemd`、`/root`、`/etc/pam.d`、
`/usr/local/bin`、`/etc/yum.repos.d`）もクラス high にします。そこへの変更には
高リスク用の署名の規則が必要です。v1.17.0 で署名した承認は更新後に拒否される
ので、依頼し直してください。端末での `sinter apply` の動作は変わりません。

**v1.17.0 のまま `operate` プロファイルを使っている場合**は、更新するまで次を
守ってください。

- `validate` または `env` という語を含むレシピ（およびそのレシピと一緒に使う
  変数ファイル）を公開しない。レシピは YAML でも TOML でもよく、キーは引用符
  で囲むこともできる（`"validate":`、`validate =`、`[resources.with.env]`）
  ため、`validate:` ではなく語そのものを探す：

  ```sh
  grep -rlnwiE 'validate|env' /etc/sinter/recipes
  ```

  （`recipe_roots` のすべてのディレクトリを確認する。一致したものは確認の
  対象で、該当箇所を取り除くか、公開ディレクトリから外す）
- 上に挙げた setuid/setgid の mode、グループ、シェル、`root` アカウント、
  カーネルパラメータ、`dnf_repository` を含むレシピを公開せず、
  `resource_types` に `dnf_repository` を書かない
- `path`、`link` の `target`、`user` の `home`、`state` に `{{` を含むレシピ
  （およびそのレシピと一緒に使う変数ファイル）を公開しない。v1.17.0 はその
  パスを書かれたままでしか判定せず、実際の行き先を判定しない
- `sinter approve --show` で依頼を確認するとき、レシピ本文にこれらが（どの
  書き方でも）含まれているか、変数で組み立てたパスがあれば署名しない
- そのようなレシピは、端末で `sinter apply` を使って適用する
:::

## 保証すること、しないこと

- 権限はあなたの署名からだけ生まれます。署名に使う鍵は、tunnel から到達できる
  どのプロセスも読めません。チャットのメッセージ、tool の確認、MCP の
  elicitation、Skill は、決して承認になりません。
- 署名の対象は、正規化したレシピ、計画したすべての変更、ホスト鍵を固定した
  ターゲット、実行者、ポリシー、有効期限です。runner は適用の直前にすべての
  ホストを再 plan し、何か違えば（ホストが変わっていれば）実行は `mismatch` で
  終わり、何も変更しません。
- 1 つの承認は最大 1 回しか実行されません。切断、再接続、再起動で再実行される
  ことはありません。
- MCP からの取り消しの希望には効果がありません。承認済みの作業を止められるのは
  あなたが署名した取り消しだけです。
- 安全でないレシピを安全にはしません。表示された内容を承認するので、読んで
  ください。

対応: controller が **systemd のある Linux**（OpenSSH 8.2 以降）。Sinter の
fake target と Rocky Linux 10 aarch64 の VM でテストしています。
**検証していないもの**: 実際の Secure MCP Tunnel 経由の ChatGPT（実施したのは
ローカルでの中継相当のテストだけ）、FIDO2 の `sk-*` 鍵の端から端まで（テストに
ハードウェアなし）、ほかのディストリビューション、実ホストでリソースの途中で
runner を強制終了した場合。

## 安全な設定例

controller 1 台、ターゲット `web01`、承認者アカウント `owner`、変更は nginx の
設定に限る例です。まずテスト用 VM で試してください。

1. **アカウント、ストア、unit。** 手順を表示してから実行します。

   ```sh
   sinter runner init --approver owner              # 何も変更しない
   sudo sinter runner init --approver owner --apply  # root、Linux
   ```

   `sinter-runner` と `sinter-mcp` のアカウント、`sinter-runview` グループ、
   runner の書き込み用鍵、権限を設定したストア `/var/lib/sinter-apply`、
   `policy.toml`（operate は**無効**）・`allowed_signers`・`executor.toml` の
   ひな形、unit `sinter-runner.service` を作ります。書き込み用鍵の
   `write_key_sha256` を表示します。

2. **ターゲット上の 2 つのリモートアカウント。** sudo のない読み取り用アカウント
   （例: `sinter-ro`）。その鍵の `authorized_keys` に `restrict` を付け、
   `sudo -n true` が失敗することを確認します。runner の書き込み用鍵には別の
   書き込み用アカウント（例: `sinter-w`）を使い、レシピに必要な sudo 権限を
   与えます。

3. **ポリシー**（`/var/lib/sinter-apply/policy.toml`、root、0644）:

   ```toml
   [operate]
   enabled = true
   runner_user = "sinter-runner"
   mcp_user = "sinter-mcp"
   approver_user = "owner"
   runview_group = "sinter-runview"
   recipe_roots = ["/etc/sinter/recipes"]   # root 所有、他者は書き込み不可

   [approval]
   require_sk = ["all"]                    # FIDO2 の sk-* 鍵（既定）
   require_verify_required = ["high"]      # 高リスクの変更は PIN（既定）

   [targets.web01]
   read_ssh_user = "sinter-ro"
   write_ssh_user = "sinter-w"
   resource_types = ["file", "directory", "package", "service"]
   paths = ["/etc/nginx/conf.d/**"]
   packages = ["nginx"]
   services = ["nginx"]
   principals = ["owner"]
   ```

   このファイルを変えると、それ以前の承認はすべて無効になります。

   `paths` は狭くしてください。パスを許可すると、そこを読んだり実行したり
   する root のプログラムのファイルを、公開レシピが書けるようになります。
   `/etc/**` のような glob は logrotate、udev、polkit などの設定も含みます。
   広すぎる glob や高リスクのパスを含む glob には、runner（起動時）と
   `sinter approve`（署名の前）が警告を出します。高リスクのパスの一覧は
   完全にはなりえないため、許可したパスはどれも、そこを読む root の
   プログラムへの権限を与えるものとして扱ってください。`user`、`group`、
   `sysctl` を許可することは、そのターゲットで root に近い権限を与える
   ことになります。`dnf_repository` は、policy の設定にかかわらず tunnel
   経由では拒否します（リポジトリの URL と鍵を自由に指定できるため）。
   リポジトリの定義は端末で `sinter apply` を使って行ってください。
   高リスクのツリーより上のディレクトリ（`/etc` そのものなど）も許可しない
   でください。ディレクトリの所有者は、その下にあるものを置き換えられます。
   v1.22.0 から、管理者許可を宣言したリソース（`accept_risk:`。
   [accept_risk](/ja/reference/recipe-format/#accept_riskv1220-から) を参照）は、
   policy の設定にかかわらず tunnel 経由では拒否し、tunnel には
   `--accept-risk` を渡す手段がありません。そのような変更は端末で
   `sinter plan|apply --accept-risk …` を使って行ってください。v1.22.0 は
   `/etc/crypto-policies`、`/etc/tuned`、`/etc/distro.repos.d`、`/var/lib/rpm`、
   `/var/lib/dpkg`、`/proc`、`/sys`（その下のすべてを含む）も高リスクに分類し、
   セグメントの中に `/` がある `sysctl` の名前は、`/` を `.` と読んだ場合も
   拒否するカーネルパラメータと照らし合わせます。

4. **署名鍵**を `/var/lib/sinter-apply/allowed_signers`（root、0644）に、
   principal ごとに 1 行で書きます。

   ```text
   owner namespaces="sinter-approval@1,sinter-cancel@1" sk-ssh-ed25519@openssh.com AAAA...
   ```

5. **実行者**（`/var/lib/sinter-apply/executor.toml`、root:sinter-runner、
   0640）: 手順 1 の `runner_id`、書き込み用鍵とその `write_key_sha256`、
   runner の `known_hosts`、ターゲットごとのホスト、ポート、
   `ssh_user = "sinter-w"`、`sudo`、固定する `host_key_sha256`。

6. **`sinter-mcp` 用の読み取り targets file**
   （`/var/lib/sinter-mcp/targets.toml`、0600）: 通常の targets file の形式で、
   `user = "sinter-ro"`、`sudo = false`。

7. **レシピを公開します。** `/etc/sinter/recipes`（root 所有、他者は書き込み
   不可）に置きます。依頼できるのは公開したレシピだけで、MCP から独自のレシピ
   本文を送ることはできません。クライアントは公開したファイルの本文を読めます
   （`sinter_get_recipe`）。シークレットは書かないでください。`sensitive` の
   宣言があるファイルと解析できないファイルは、全体を返しません。

   :::caution
   `sensitive` の印がない平文の秘密を、Sinter は見分けられません。公開した
   レシピや変数ファイルに普通の値として書いたパスワードは、ほかの文字と同じように
   クライアントへ、トンネル経由なら ChatGPT へ返ります。公開する前に、そのような
   値がないかファイルを読んで確かめてください。
   :::

8. **runner を起動します**: `sudo systemctl enable --now sinter-runner`。

9. **クライアント用に operate プロファイルを起動します。**
   - ローカルのクライアント: `sudo -u sinter-mcp sinter mcp --profile operate
     --targets-file /var/lib/sinter-mcp/targets.toml`
   - tunnel 経由: `serve.toml` に `[mcp] targets_file =
     "/var/lib/sinter-mcp/targets.toml"` と `[operate] enabled = true`（既定以外
     なら `store` も）を設定し、`sinter serve` を `sinter-mcp` で動かします。
     `[operate] enabled = true` がなければ tunnel は読み取り専用の tool のまま
     です。

runner、operate プロファイル、承認者 CLI は、起動のたびにストアの構成（所有者、
モード、ACL・リンク・想定外の項目がないこと）を検査し、違いがあれば動きません。

## 依頼 → 承認 → 実行 → 結果

1. **依頼**（MCP クライアント）。`sinter_list_recipes` と
   `sinter_list_inventory` で依頼できるものがわかります。`sinter_request_apply`
   に `recipe`、`targets`、必要なら公開済みの `vars` ファイルを渡すと、ポリシーを
   検査し、読み取り専用で plan し、依頼を保存します。応答に依頼 ID が含まれます。
   状態は `queued (awaiting the Owner's signed approval)` です。

   公開済みの `vars` ファイルは、依頼のすべての対象について、どのホストにも
   接続する前に最初に検査されます（v1.18.0+）。次のどれかがあると、依頼は
   `vars_refused` で拒否され、ファイル名と、問題ごとの層と理由コードが示されます:
   `groups:` 層（`vars_groups_layer`。トンネルにはグループの所属が無いので、
   層を適用できません）、operate policy の対象ではない `hosts:` のキー
   （`vars_unknown_host`）、レシピが宣言していない名前（`vars_undeclared`。
   誤記らしいものも含む）、型の違う値（`vars_type`）、sensitive な変数の上書き
   （`vars_sensitive`）。承認者と runner も同じ検査を繰り返し、同じ結果になります。
   値は、レシピの既定値、`vars:`、対象の `hosts:` の項目の順に決まります。依頼に
   含まれない policy の対象の `hosts:` の項目は無視されます。v1.18.0 より前の
   トンネルは、`groups:` 層と宣言されていない名前を通知なしに捨てていました。
   トンネル経由の apply に必要な値はすべて `vars:` か `hosts:` に書き、署名する
   前に確認画面の差分で、意図した値になっているか確かめてください。読めない
   ファイルは `vars_refused` と `vars_parse` で拒否されます（v1.18.0+）。

   環境（v1.18.0+）。対象の環境は policy が決めます:

   ```toml
   [operate]
   environment_common = "common"      # 省略可
   [targets.web01]
   environment = "prod"
   ```

   レシピルートに `environment-common.yaml` と `environment-prod.yaml`（変数
   ファイルの形式。名前ごとに拡張子は 1 つだけ）を公開します。`web01` への依頼は
   `"environment": "prod"` を渡す必要があります。無ければ
   `environment_required_by_target`、違う名前なら `environment_mismatch` で拒否され、
   `environment` の無い対象は環境を指定した依頼をすべて拒否します
   （`environment_not_configured`）。ファイルは policy から決まり（共通が先）、依頼
   する側は選べません。環境ファイルを `vars` として渡すこともできません。環境
   ファイルは `vars` ファイルと同じ検査を受け、`vars` ファイルが環境の値を上書き
   することはできません（`environment_value_shadowed`）。承認では環境、そのファイル、
   ホストごとの解決済みの変数の digest が表示され、拘束されます。承認者と runner は
   これらを作り直し、違いがあれば接続の前に拒否します。古い Sinter が作った依頼と
   承認は拒否されます。

2. **確認と承認**（あなたが controller の端末で）:

   ```sh
   sinter approve --list                         # 依頼と取り消しの希望
   sinter approve --show <request-id>            # エスケープした全文の確認。何も書かない
   sinter approve --sign <request-id> --key ~/.ssh/id_ed25519_sk [--expires MIN]
   ```

   Sinter はすべてをローカルで導き直し、レシピ、計画したすべての変更、ホスト鍵
   付きのターゲット、有効期限を表示します。承認ダイジェストの先頭 16 桁の 16 進を
   入力すると、`ssh-keygen -Y sign` が鍵へのタッチ（高リスクの変更では PIN も）
   を求めます。`approved: <digest> (run id <先頭 32 桁>)` と表示されます。
   `two_person` のターゲットでは、2 人目の principal が
   `sinter approve --cosign <digest> --key <key>` を実行します。

3. **実行**（runner が自動で）。署名を検証し、どのホストにも接続する前に承認を
   1 回だけ claim し、書き込み用の鍵ですべてのホストを読み取り専用で再 plan し、
   すべての変更が承認どおりのときだけ適用します。

4. **結果**。MCP から: `sinter_get_request`、`sinter_get_run`、
   `sinter_list_runs`。controller で: `sinter runs list`、
   `sinter runs show <run-id>`（root または `sinter-runner` は `--full` で、
   tunnel 側の表示には決して出さない詳細も見られる）。`sinter_get_run` は
   実行を run id で示し、承認 digest は返しません。

| 実行の状態 | 意味 |
|---|---|
| `claimed`、`preflight`、`applying` | 実行中 |
| `succeeded` | 承認した変更をすべて適用した |
| `failed` | 変更が失敗した（結果にどれかが出る） |
| `indeterminate` | 結果が不明（実行中に runner が停止した場合など） |
| `cancelled` | 署名した取り消しにより、変更の前に停止した |
| `cancelled_partial` | 署名した取り消しにより、リソースの間で停止した |
| `mismatch` | plan のあとにホストが変わった。何も変更していない |
| `refused`、`expired` | 承認が有効でなかった（署名、ポリシー、期限）。何も実行していない |
| `claimed_no_run` | claim したが開始しなかった。どのホストにも接続していない |

## 取り消しと取り下げ

- 承認の前なら、クライアントは依頼を取り下げられます（`sinter_withdraw_request`）。
- `sinter_request_cancel` は希望を記録するだけです。`sinter approve --list` に
  表示されます。何も止めません。（まだ）存在しない実行への希望は 100 件まで
  残り、それを超える新しいものは拒否します。
- 承認済みの作業は、署名した取り消しで止めます。

  ```sh
  sinter runs cancel <run-id> --sign --key ~/.ssh/id_ed25519_sk [--skip-handlers]
  ```

  まだ claim されていない: claim されず、どのホストにも接続しない
  （`cancelled`）。preflight の再 plan 中: `cancelled`、何も変更しない。適用中:
  次のリソースの前で止まり、リソースの途中では止まらない。適用済みの変更の
  handler は `--skip-handlers` を付けない限り実行する（`cancelled_partial`）。
  終了済み: 何もしない。`two_person` のターゲットでも、権限のある principal
  1 人の署名で足ります。

## 切断と再接続

実行は MCP のセッション、tunnel、クライアントに依存しません。接続が切れても
runner は続けます。再接続して（または `sinter mcp` を起動し直して）、
`sinter_get_run` または `sinter_list_runs` で状態を読みます。controller では
`sinter runs show` を使います。再接続で何かが再送・再実行されることはありません。

## runner の起動と停止

```sh
sudo systemctl enable --now sinter-runner   # 起動（起動時にも開始）
sudo systemctl stop sinter-runner           # 停止
sudo -u sinter-runner sinter runner --once  # 保留分を 1 回だけ処理（サービス停止中に）
```

1 つのストアで動かせる runner は 1 つだけで、2 つ目は起動を拒否します。実行中に
サービスを止めると、その実行は `indeterminate` になります（ホスト上でリモートの
コマンドが最後まで動く場合があります）。再起動のあと、終わっていない実行は
`indeterminate` と記録され、決して再実行されません。`sinter runs kill` は
ありません。

**複数の tunnel プロファイル。** [名前付き tunnel プロファイル](/ja/guides/multi-tunnel/)
では、プロファイルごとにストア（`/var/lib/sinter-apply-<name>`、`policy.toml` に
`profile = "<name>"`）と runner インスタンス（`sinter-runner@<name>`）を持ちます。
runner は `sinter-runner` アカウントとホストロック用ディレクトリ
`/var/lib/sinter-apply-hostlocks`（`executor.toml` の `host_lock_dir`）を共有
します。runner がこのディレクトリを共有し、ホストのすべての名前で同じ鍵種を固定し、
runner の `known_hosts` にその鍵だけがある場合、2 つのストアから届くホストに両方が
同時に適用することはありません（[複数の tunnel](/ja/guides/multi-tunnel/) を参照）。
2 つ目の承認は、ホストが空くか承認の期限が切れるまで claim されずに待ちます。
`host_lock_dir` を変えたら、ユニットの `ReadWritePaths=` も変えてください。
runner の起動にはこのディレクトリ（所有者 `sinter-runner`、モード 0700。
`sinter runner init` が作成）が必要です。

:::caution[既知の制限: 1 台のマシンを 2 つの名前と異なるホスト鍵で登録した場合]
ロックは、マシンではなく、固定したホスト鍵（`host_key_sha256`）に対するものです。固定した
鍵が同じターゲットは、名前が違っても 1 つのロックを共有します。次の両方に当てはまると、
Sinter には 2 つのターゲットが同じマシンだと分かりません。

- そのマシンを異なる名前で書いている。たとえば、一方はホスト名、もう一方は IP アドレスや
  別名。
- それぞれに、そのマシンの異なるホスト鍵を固定している。たとえば、一方は ed25519 鍵、
  もう一方は RSA 鍵や ECDSA 鍵。

この場合は別々のロックになり、2 つのストアの runner が、そのマシンを同時に変更することが
あります。1 つのストアの runner は承認を 1 つずつ順に処理するので、ストアが 1 つなら、この
問題は起きません。runner も `sinter serve check --all` も、この状態を報告しません。異なる鍵を
拒否するのは、ホスト名とポートが同じ場合だけです。

避けるには:

- 各マシンを、すべての `executor.toml` で同じ `host` で書きます。
- 複数の名前が必要なら、すべてに同じホスト鍵を固定し（どこでも ed25519 鍵を使う）、runner の
  `known_hosts` にもその鍵だけを入れます。

確認するには、すべてのストアで固定している内容を一覧し、同じマシンかもしれない 2 つの名前の
鍵を比べます。両方に同じ鍵が表示されれば、同じマシンです（またはホスト鍵ごと複製した
マシンです）。`ssh-keyscan` は応答した相手を証明しません。出力はこの比較だけに使い、
`known_hosts` には入れないでください。

```sh
sudo sh -c 'grep -HE "^ *(\[targets\.|host *=|port *=|host_key_sha256 *=)" /var/lib/sinter-apply*/executor.toml'
ssh-keyscan -t ed25519 web01.example.com 192.0.2.10
```

v1.25.0 からは、runner も `sinter apply` も
[マシン自身のロック](/ja/reference/cli/#apply-のホストロック)を取るので、両方が root で動くなら、この場合も防げます。
後から始めた方は `host_lock_busy` で拒否され、その承認は使用済みになります。完全な排他では
ありません。防げないものはリンク先を見てください。
:::

## 実行が indeterminate になったら

1. 同じ変更をむやみに依頼し直さないでください。
2. 詳細を読みます: `sudo sinter runs show <run-id> --full`。
3. ホストを確認します: レシピで `sinter audit` または `sinter plan`（MCP からは
   `sinter_audit_host` / `sinter_plan_host`）。
4. バックアップを確認します: `sinter_list_backups` は実行が記録したバックアップの
   メタデータ（パスと実行 ID。内容は返さない）を一覧します。復元は手作業で、
   自動の復元はありません。
5. ホストの状態を把握したら、依頼し直します。新しい plan と新しい承認が必要です。

## 依頼や実行が拒否されたら: 承認のやり直しか、レシピの変更か

拒否は、次の二つのどちらが必要かを示します（v1.18.0）。

- **新しい plan と承認**: 承認の後にホストかレシピが変わった場合（`mismatch`、
  および下に挙げるもの以外の資源ごとの `approved_plan_mismatch` の分類）。
  依頼し直してください。
- **レシピの変更**: どの承認でも資源を実行できない場合。plan が不明な資源
  （`unknown_at_approval`、`approval_unusable`）と、tunnel が拒否するすべての
  type（`command`、`include`、`source`、下の一覧）です。同じレシピを依頼し直しても、承認し
  直しても通りません。それらの資源は tunnel で依頼するレシピから外し、
  ローカルで適用する別のレシピ（`sinter apply`。必要で可能ならローカルの
  承認を使う）に入れてください。plan の失敗（`plan_failed`）は、まず原因を
  直してから依頼し直します。
- **`undeterminable`**: 承認の時点では資源が何を適用するか決まっていたのに、
  実行の時点では決まらなかったことを示します。多くの場合、承認の後にホストで
  値が読めなくなっています（どの値かは reason に出ます）。それを直してから、
  新しい plan と承認で依頼し直してください。この経路が束縛できない値を読む
  資源の場合に限り、レシピの変更が必要です。

## tunnel 経由で対応していないもの

tunnel 経由で拒否するもの: `command` リソースと handler、`include`、`source`
（したがって `syntax` にかかわらずすべての `template`）、秘密の参照と機微なリソース、
`postgresql_role`、Resource Plugin の type、プラグインから展開したリソース、
`plugin` handler、接続リスクのあるリソース（`nm_connection`）、`sinter mcp` が
提供しない type（`systemd_timer`、`file_merge`、`crypto_policy`、`hostname`、
`kernel_module`、`tuned`）、plan が不明または失敗したもの。v1.17.1 からは、
`validate` を宣言した `file` と `template` のリソース、空でない `env`
（レシピ全体の `env:` を含む）を持つリソース、`dnf_repository`、setuid/setgid
の mode、特権グループとシェル、`root` アカウント、このページ冒頭の注意に
挙げたカーネルパラメータも拒否します。v1.18.0 からは、`probes:` を宣言した
レシピ（`refused_until_approved_plan_binding`）と、`uptime_seconds` か
`swap.free_bytes` をどこかで（`when` も含めて）読むリソース（`refused_volatile_fact`）、
`resources.<id>.*` か `registers.*`（どの生成元の種類でも。AB1 の後も変わらない）を読むリソースと、
`allow_skipped` を書いた `depends_on` の要素
（`refused_until_approved_plan_binding`。依頼ツール、承認者、co-sign、runner で、接続の前）、
plan に `when` のエラーがある依頼（plan の後、依頼を保存する前）も拒否します。
v1.22.0 からは、unit が対象の `services` にない `service` handler も拒否します
（`service` リソースと同じく完全一致）。
この一覧はすべてではありません。基準は operate policy です。通常の CLI、ローカルの
承認、MCP、tunnel の機能ごとの違いは [レシピの形式](/ja/reference/recipe-format/#v1180-の機能を使える場所) の
「v1.18.0 の機能を使える場所」にまとめています。

v1.21.1 からは、機微なリソースを拒否したときに、原因を属性のパスで示します。たとえば
`(caused by: content is a secret reference, env.DB_PASSWORD reads a sensitive variable)` です。
値、秘密の参照、sensitive な変数の名前は表示しません。通常と違う文字を含むキーは、引用符で囲み
エスケープして表示します。拒否そのものと終了コードは変わらず、依頼ツール、承認者、runner は
同じ文言を返します。

実装していないもの: 別のマシンでの承認（`sinter approve --export`、`--review`、
`--import`）、1 つの依頼での複数レシピ（bundle はレシピごとに依頼）、
`--continue-from`、`sinter runs kill`、署名付きの ledger チェックポイント。理由と
提案している対応版は設計に記録しています（ADR 0005 §12.2）。

## 監査記録

runner はハッシュチェーンの ledger を記録します（改ざんの検出はできますが、
改ざんの防止ではありません）。その先頭を定期的にホストの外へ書き出してください。

```sh
sinter runs ledger-head
```

runner の ledger と MCP が読めるすべての表示は鍵の指紋を記録し、承認者の名前は
記録しません。名前が出るのはあなた自身の承認者 ledger だけです。
