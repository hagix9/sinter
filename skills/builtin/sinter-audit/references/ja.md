# audit

## audit とは

- 「ターゲットは今このレシピを満たしているか」に答えます。あるべき状態の権威は
  レシピだけで、別のポリシーベースラインはありません。
- 厳密に読み取り専用です: plan と同じ観測経路を使い、変更せず、`command` リソース
  やハンドラを実行せず、`daemon-reload` も実行しません。観測に加えて、読み取り
  専用の `systemctl show` を 2 形式だけ実行します。
- audit は何も修復しません。ドリフトを直すのは人間です: レシピかホストのあるべき
  状態を変え、validate・plan・apply を行います。

audit の方法: `sinter audit RECIPE [target options]`（CLI）または
`sinter_audit_host`（MCP。`sinter_list_targets` の名前、インラインレシピのみ）。
plan は「何が変わるか」、audit は「適合しているか」に答えます。

## ステータス

リソースは依存関係の順（依存先が先）に並びます。

| テキスト | JSON | 意味 |
|---|---|---|
| `PASS` | `compliant` | 観測した状態がレシピを満たす。 |
| `DRIFT` | `drift` | 観測によりレシピを満たしていないことが分かった。 |
| `NOT_AUDITABLE` | `not_auditable` | 操作しなければ検証できない。すべての `command` リソース。実行はされない。 |
| `NOT_APPLICABLE` | `not_applicable` | リソースの `when` が偽。 |
| `ERROR` | `error` | 必要な観測に失敗した。ドリフトとして数えない。 |

レシピには、稼働状態の確認を `checks:` で宣言できます（`port`、`process`、`mount`、
`interface`、`dns`、`tcp`、`http`。v1.23.0+、CLI のみ）。結果はリソースとは別で、
`PASS`（通常は件数だけ）、`UNHEALTHY`（終了コード 7。ドリフトではない）、`NOT_CONFIRMED`（確認できな
かった。正常と報告しない）、`ERROR`（終了コード 6）です。`NOT_CONFIRMED <サービス> [loaded_config]` は宣言なし
で出ます。管理対象のファイルが、通知先サービスの最後の起動や再読み込みより新しく、
古い設定で動いている可能性があります。そのことを伝え、再起動の判断は本人に任せます。
`NOT_CONFIRMED <ハンドラ> [owed_handler]`（v1.25.0+）は、以前の apply がリソースを変更し、その
ハンドラがまだ動いていないことを示します。このとき audit は、ポリシーに関係なく終了コード 8 です。
`NOT_CONFIRMED <パス> [selinux_type]`（v1.25.0+。終了コード 0、strict では 8）は、管理するパスの SELinux
タイプがポリシーと違うことを示します。ドリフトではありませんが、問題なしとは報告しません。サービスが
拒否される可能性があり、それが分かるのは宣言した `http` などのチェックだけです。意図したものなら
`selinux_fcontext` で宣言します。
`--detail`（`-d`）と `--full-detail`（`-dd`）は、同じ結果を詳しく表示します。Jenkins などの CI 向けには、
`--format junit` が JUnit XML で出力します（v1.23.0+）。

最後に `summary:`（total、compliant、drifted、not_auditable、not_applicable、
errors）と `status:`（`no_drift`、`drift`、`indeterminate`）が表示されます。

## 終了コード

| コード | ステータス | 意味 |
|---|---|---|
| 0 | `no_drift` | ドリフトも観測エラーもない。「すべて検証済み」では**ない**。 |
| 6 | `indeterminate` | `ERROR` が 1 つ以上（エラーはドリフトより優先）。 |
| 7 | `drift`、`unhealthy` | ドリフトか `UNHEALTHY` があり、観測エラーはない。 |
| 8 | `no_drift` | `--audit-policy strict` のとき: 監査不能なリソースが 1 つ以上（v1.8.0+）。ポリシーに関係なく: `owed_handler` がある（v1.25.0+）。 |

終了コード 0 を報告するときは、必ず `NOT_AUDITABLE` のリソースにも触れます。
それらは検証されていません。audit の終了コード 6 は観測に失敗したことを意味し、
変更の成否が疑わしいという意味ではありません。

## CI 向けの strict ポリシー（v1.8.0+）

`sinter audit recipe.yaml --audit-policy strict --format json` は、ドリフトも
エラーもないが監査不能なリソースがある場合に 8 で終了します。エラー（6）と
ドリフト（7）が優先し、`not_applicable` だけでは失敗しません。JSON には
`audit_policy`（`mode`、`not_auditable_total`、`effective_exit_code`）が加わり
ます。免除の仕組みはありません。`--audit-policy` は `audit` 専用で、部分実行とは
併用できません。MCP の audit は常に既定のポリシーです。

## ドリフトの詳細

- 各ドリフト行は `dimension`、`observed`、`desired` を示します。例: `content`、
  `mode`、`owner`、`state`、`enabled`。
- 内容のドリフトは伏せられます: audit は内容が異なる*こと*を伝え、内容やハッシュ
  は示しません。sensitive なリソースは `[redacted]` と表示されます。
- `manager_reload` は独立した dimension です: "daemon-reload pending
  (NeedDaemonReload=yes)"。audit は reload しません。`NeedDaemonReload=no` は
  読み込まれたユニットがディスク上のファイルと同じことの証明ではありません。
- 宣言した `owner` / `group` が存在しないアカウントを指す既存のファイルや
  ディレクトリは、エラーではなくその dimension のドリフトです（v1.16.0+）。
- 他のアカウントが書き込める直接の親ディレクトリだけが問題のパスは、リンクを
  たどらずに観測され、注記付きで compliant または drift と報告されます
  （v1.16.0+）。そこにあるリンク、複数リンクのファイル、他アカウントのファイル、
  256 KiB を超えるファイル、読み取り失敗は引き続きエラーです。
- `sysctl` は `boot` dimension を報告します（v1.16.0+）: 起動時のファイルが
  そのキーに与える値です。
- 鍵が利用できないシークレット由来のファイルは `ERROR` であり、compliant には
  なりません。ターゲットにファイルがなければ、シークレットを開かずに `DRIFT` です。

## バンドルとインベントリ

- audit は（レシピ、ホスト）のすべての実行を試みます。
- まだ適用していないバンドルはドリフト（終了コード 7）を報告します: 存在しない
  ファイル、アカウント、ユニット、パッケージは差分です。観測できないものだけが
  エラーです。
- 呼び出し全体の終了コードは実行の中で最も重いもの（6、5、4、3、2、7、8、0）です。

## JSON（`--format json`）

`{"mode": "audit", "status", "summary", "resources"}`。各リソースは `id`、
`type`、`loop_index`、`origin`、`status`、`sensitive`、`reason`、`details`
（`dimension`、`observed`、`desired`）を持ちます。未知の追加フィールドは無視します。

## audit の報告

- 実際のステータス、summary、終了コードを引用します。観測した内容と自分の解釈を
  分けます。
- ドリフトしたリソースとその dimension、そしてすべての `NOT_AUDITABLE` と
  `ERROR` のリソースを挙げます。
- ドリフトについては選択肢（レシピを更新する、またはレシピを plan・apply する）を
  説明し、判断は本人に任せます。audit を通すためにホスト上のシェルコマンドを提案
  してはいけません。
- apply の後の終了コード 6 や 7 は調査が必要であり、自動的な再 apply の理由には
  なりません。
