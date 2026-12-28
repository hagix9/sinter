---
title: 複数のホストに段階的に適用する
description: 先に 1 台へ適用し、サービスが本当に動いていることを確認してから、残りのホストへ 1 台ずつ進める方法。Sinter 自身がすること、残りを補う短いスクリプト、確認に失敗したときの復旧を説明します。
---

同じサービスを複数のホストで提供している場合は、段階的に変更するほうが安全です。
1 台を変更し、そこでサービスが動くことを確認してから、残りを変更します。このガイドでは、
Sinter の既存のオプションと短いシェルスクリプトでこれを行います。

:::caution[1 台ずつ実行するだけでは足りません]
Sinter はホストを 1 台ずつ変更しますが、それだけではサービス全体の停止を
**防げません**。

- systemd のユニットは、アプリケーションが応答する前や、エラーしか返さない状態でも
  `active` になります。`restart` ハンドラが確認するのはユニットが `active` であることで、
  アプリケーションが動くことではありません。そのため、1 台目がまだ起動中のうちに、
  次のホストが再起動されることがあります。
- サービスの状態を確認するものがなければ、同じ誤った変更が 1 台ずつ順に、
  すべてのホストへ届きます。
- Sinter は、ロードバランサー、クラスターのクォーラム、そのホストに依存するサービスの
  ことを知りません。ホストをサービスから外すことや、何台まで欠けてよいかの判断は、
  利用者が行います。

段階に意味を持たせるのは、ホストとホストの間で行う正常性の確認です。
:::

## 複数のホストに対する `apply` の動作

```yaml title="hosts.yaml"
hosts:
  web01:
    address: 10.0.0.11
    user: deploy
  web02:
    address: 10.0.0.12
    user: deploy
  web03:
    address: 10.0.0.13
    user: deploy
groups:
  web:
    hosts: [web01, web02, web03]
```

- **1 台ずつ。** `sinter apply app.yaml --inventory hosts.yaml @web` は、1 台を
  ハンドラまで終えてから、次のホストを始めます。
- **名前順。** ホストは名前の順に実行します。名前は 1 文字ずつ比べます（`web10` は `web2`
  より先です）。インベントリ、`targets`、コマンドラインでの順序は影響しません。
  `web03 web01` と書いても `web01` が先です。
- **最初の失敗で止まる。** あるホストの終了コードが 0 以外なら、そこで終わります。
  以降のホストには接続せず、`not_run` と報告します（例外は `--require-target-tools` で、
  最初の変更の前にすべてのホストを調べます）。
- **元には戻さない。** 失敗より前に終わったホストには変更が残ります。失敗したホストには、
  変更の一部が残っていることがあります。

```text
== executions ==
app  web01  apply_failed  exit=5  deploy@10.0.0.11:22
app  web02  not_run  exit=-  deploy@10.0.0.12:22
app  web03  not_run  exit=-  deploy@10.0.0.13:22
executions: 3 total, 0 exit 0, 1 non-zero, 2 not run
```

`plan` と `audit` は何も変更せず、失敗したホストがあってもすべてのホストを調べます。
並列実行、バッチ、組み込みのカナリアのオプションは、このバージョンでは利用できません。

## レシピの中で正常性を確認する

ハンドラは、すべてのリソースの後に、宣言した順で実行されます。そのため、再起動の後に
宣言した `command` ハンドラで、アプリケーション自身に問い合わせることができます。

```yaml title="app.yaml"
version: 1
targets:
  groups: [web]
resources:
  - id: conf
    type: file
    with:
      path: /etc/myapp/app.conf
      content: "workers = 4\n"
      owner: root
      group: root
      mode: "0644"
    notify: [restart_app, check_app]
handlers:
  - id: restart_app
    service: myapp.service
    action: restart
  - id: check_app          # declared after the restart, so it runs after it
    type: command
    with:
      program: /usr/bin/curl
      args: ["-fsS", "--max-time", "3", "--retry", "10", "--retry-delay", "1", "--retry-connrefused", "-o", "/dev/null", "http://127.0.0.1:8080/health"]
      timeout_seconds: 60
```

`curl` はターゲットで動くので、ターゲットにインストールされている必要があります。接続を
拒否されている間や、503 のような一時的なエラーの間は再試行し、それでも正常にならなければ
ハンドラが失敗します。このとき `apply` は終了コード 5 で終わり、以降のホストは `not_run` に
なります。

- 確認が実行されるのは、再起動が通知されたとき、つまりファイルが変わったときだけです。
  [失敗したハンドラは再実行されない](#失敗したハンドラは再実行されないv1250-より前)を参照してください。
- `command` **リソース**では代わりになりません。リソースはハンドラより先に動くので、古い
  プロセスを確認することになります。
- `sinter audit` は状態をレシピと比べるだけで、コマンドもハンドラも実行しません。終了コード 0
  は、サービスが正常だという意味ではありません。

## 外から正常性を確認する

ホスト上での確認では、ネットワーク、ファイアウォール、クライアントが使う名前の問題は
分かりません。ホスト名を受け取る小さなプログラムで補います。サービスに合わせて変更して
ください。

```sh title="check-health.sh"
#!/bin/sh
# check-health.sh HOST: exit 0 when the service on HOST answers.
exec curl -fsS --max-time 3 --retry 10 --retry-delay 1 --retry-connrefused \
    -o /dev/null "http://$1:8080/health"
```

サービスが起動するまで待ち、サービスが動いているときだけ 0 で終わるようにします。使用中の
バージョンや設定も返すエンドポイントなら、さらに確実です。単純な `ok` は、再起動されて
いないプロセスでも返せるからです。

## 先に 1 台、次に残り

手で行う場合:

```sh
sinter plan app.yaml --inventory hosts.yaml --sudo @web      # 内容を読む
sinter apply app.yaml --inventory hosts.yaml --sudo web02    # 最初の 1 台
./check-health.sh web02
sinter apply app.yaml --inventory hosts.yaml --sudo web01    # web02 が正常な場合だけ
./check-health.sh web01
sinter apply app.yaml --inventory hosts.yaml --sudo web03
./check-health.sh web03
```

最初の 1 台には、止まっても許容できるホストを選びます。1 つのコマンドで 1 台だけを
指定するので、順序も自分で決められます。

残りを `sinter apply app.yaml --inventory hosts.yaml --sudo @web` でまとめると短くなります。
ただし、ホストとホストの間で外から確認するものがないので、安全性はレシピの中の確認だけに
依存します。

### スクリプトにする

```sh title="canary.sh"
#!/bin/sh
# canary.sh "HOST [HOST]..." RECIPE [SINTER OPTION]...
#
# Plans all hosts, then applies to one host at a time, in the order given.
# After each host, the program $HEALTH is run with the host name; it must
# exit 0 before the next host is changed. The first problem stops the script.
#
# Exit: 0   every host applied and healthy
#       1   a host was applied but is not healthy
#       64  wrong usage, nothing was run
#       else the exit code of the sinter command that failed
set -u
set -f
SINTER=${SINTER:-sinter}
HEALTH=${HEALTH:-}

usage() {
    echo "canary.sh: $1" >&2
    echo 'usage: HEALTH=PROGRAM canary.sh "HOST [HOST]..." RECIPE [SINTER OPTION]...' >&2
    exit 64
}

[ "$#" -ge 2 ] || usage "a host list and a recipe are needed"
[ -n "$HEALTH" ] || usage "set HEALTH to the health check program"
health_path=$(command -v "$HEALTH") && [ -x "$health_path" ] || usage "cannot run $HEALTH"

hosts=$1
shift
selectors=
for host in $hosts; do
    case $host in
        *[!A-Za-z0-9._-]*) usage "not a single host name: $host" ;;
    esac
    selectors="$selectors host:$host"
done
[ -n "$selectors" ] || usage "the host list is empty"
for arg in "$@"; do
    case $arg in
        @* | host:* | group:*) usage "name hosts only in the first argument, not: $arg" ;;
    esac
done

# $selectors is split into words on purpose.
"$SINTER" plan "$@" $selectors
rc=$?
if [ "$rc" -ne 0 ]; then
    echo "canary.sh: stopped: plan exited $rc; no host was changed" >&2
    exit "$rc"
fi

for host in $hosts; do
    "$SINTER" apply "$@" "host:$host"
    rc=$?
    if [ "$rc" -ne 0 ]; then
        echo "canary.sh: stopped: apply on $host exited $rc; later hosts were not started" >&2
        exit "$rc"
    fi
    "$HEALTH" "$host"
    rc=$?
    if [ "$rc" -ne 0 ]; then
        echo "canary.sh: stopped: $host was applied but is not healthy (check exited $rc); later hosts were not started" >&2
        exit 1
    fi
    echo "canary.sh: $host applied and healthy"
done
```

```sh
HEALTH=./check-health.sh sh canary.sh "web02 web01 web03" app.yaml --inventory hosts.yaml --sudo
```

- 最初の引数は、希望する順に並べたホストの一覧です。その後の引数は、`--vars-file vars.yaml`
  なども含めて、すべて `plan` と `apply` の両方に渡します。両方が受け付けるオプションだけを
  使ってください。
- グループは拒否します。`@web` では、間に確認をはさまずにグループ全体を変更してしまうためです。
- スクリプトは、plan を読むために止まりません。先に自分で `sinter plan` を実行してください。
- 接続できないホストがあると、どのホストも変更しないうちに plan で止まります。そのホストを
  除いて進めるには、一覧から外します。
- スクリプトは、最初の 1 台を変更する前に、ほかのホストの状態を調べません。正常なホストが
  十分にあることを確かめてください。

スクリプトの確認とハンドラは、組み合わせると効果的です。ハンドラは実行を早く止め、
スクリプトはハンドラが動かない実行でも毎回確認します。

## 止まったとき

1. **ほかのホストには触れません。** それまでの状態で動き続けています。
2. **失敗したホストのレポートを読みます。** `FAILED` が、何に失敗したかを示します。`pending
   handlers`（JSON では `handlers_pending`）は、通知されたのに実行されなかったハンドラの一覧
   です。終了コード 6 は結果が不明という意味なので、先にホストを調べます。
3. **ホストを直すか、元に戻します。**
   - *先へ進める。* レシピまたは値を直し、このホストだけに適用します。
   - *元に戻す。* バージョン管理から以前のレシピを取り出し、このホストだけに適用します。
     Sinter が以前の内容を書き、ファイルが変わるので、再起動と確認ももう一度動きます。
     別のファイルやパッケージなど、新しいレシピだけが追加したものは、自分で取り除くまで
     残ります。
   - *バックアップから戻す。* レシピで [`backup`](/ja/reference/cli/#apply-前のバックアップ) を
     宣言していれば、実行前のファイルがホストにあります。`--sudo` での既定の場所は
     `/var/lib/sinter/backups/<ホスト>/latest/` です。
     [`sinter backup restore`](/ja/reference/cli/#バックアップの一覧と復元) でファイルを戻し、
     サービスは自分で再起動します。変更を行った apply の後にもう一度 apply していると、最新のコピーは
     変更後のファイルです。`--from` でそれより前のコピーを選んでください。レシピも直さないと、次の apply が同じ内容をまた書きます。
4. **保留中のハンドラを手で実行します。** たとえば `sudo systemctl restart myapp.service` です。
   v1.25.0 からは、リソースが宣言どおりであれば、次の apply も実行します。
   [途中で止まった apply のハンドラ](/ja/concepts/execution-model/#途中で止まった-apply-のハンドラ)を参照してください。
5. **このホストの正常性を確認します。** 正常なら、スクリプトを全ホストの一覧でもう一度
   実行します。すでに正しいホストは「変更なし」になり、確認だけがもう一度行われます。

Sinter に自動ロールバックはありません。元に戻すのは、常に、利用者が始める apply か
コピーです。

## 3 つの落とし穴

### 失敗したハンドラは再実行されない（v1.25.0 より前）

v1.25.0 からは、失敗したハンドラや実行されなかったハンドラを次の apply がもう一度実行し、まだ失敗する
ならそこで止まります。それより前のバージョン、`--allow-no-host-lock`、プラグインのハンドラでは、次の
落とし穴が残ります。

`web01` で正常性の確認に失敗し、直さずに、同じ apply を全ホストに対してもう一度実行したと
します。`web01` のファイルはすでに正しいので、何も変わらず、ハンドラも通知されず、`web01` は
成功として扱われます。**実行は `web02` へ進み**、同じ誤った変更を届けてしまいます。

ファイルを変更した後で別のリソースが失敗し、再起動が一度も行われなかった場合も同じです。
古いプロセスが動き続け、正常性の確認に通ることさえあります。

もう一度実行する前に、最初のホストを直し、保留中のハンドラを実行し、正常性を確認して
ください。`canary.sh` は apply のたびに外から確認するので、1 つ目の場合は `web01` で止まります。
2 つ目の場合に気付けるのは、使用中のバージョンや設定まで見る確認だけです。

### バンドルはレシピごとに進む

[バンドル](/ja/reference/cli/#バンドル)では、Sinter は 1 つ目のレシピを全ホストで実行してから、
2 つ目のレシピを全ホストで実行します。2 つ目のレシピに確認を書いても、それが動くのは、
1 つ目のレシピが全ホストを変更した後です。

代わりに、`canary.sh` のように、バンドルをホストごとに 1 回ずつ実行します。こうすると、
1 台がバンドル全体を終えてから、次のホストに進みます。バンドルのすべてのレシピに `targets` が
必要です。

```sh
HEALTH=./check-health.sh sh canary.sh "web02 web01 web03" site.yaml --inventory hosts.yaml --sudo
```

### 承認はまとめて使用済みになる

変更によっては承認が必要です
（[接続リスクの承認](/ja/reference/cli/#接続リスクの承認approveapprovals)を参照）。
`apply --approval` は、最初のホストに接続する前に、選んだ全ホストの承認を使用済みにします。
最初のホストで失敗すると、ほかのホストの承認も失われ、plan と承認のやり直しが必要です。

1 回の実行を 1 台、1 つの承認にします。承認の有効期間は、指定しなければ 30 分なので、
各ホストの順番が来てから承認してください。

```sh
sinter plan network.yaml --inventory hosts.yaml --sudo web02 --approval-request requests
sinter approve requests/web02.request.json
sinter apply network.yaml --inventory hosts.yaml --sudo web02 --approval <ID>
./check-health.sh web02
```

`canary.sh` は承認を扱いません。

## そのほかの注意

- v1.25.0 から、`sinter apply` は対象ホストのロックを取ります。そのホストで root の、または
  同じアカウントの別の apply が動いている間は、スクリプトはそこで終了コード 3 で止まり、何も変更しません。
  完全な排他ではありません。防げないものは
  [apply のホストロック](/ja/reference/cli/#apply-のホストロック)を
  参照してください。
- [Tunnel apply](/ja/guides/tunnel-apply/) は `command` のリソースとハンドラを拒否するので、
  この正常性の確認をレシピに入れることはできません。最初の 1 台だけを依頼し、外から確認して
  から、残りを依頼してください。

[実行と失敗](/ja/reference/cli/#実行と失敗)と
[コマンドラインでホストを選ぶ](/ja/reference/cli/#コマンドラインでホストを選ぶ)も参照してください。
