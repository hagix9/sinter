---
title: MCP で Skills を使う
description: Sinter の組み込み Skills と、審査した外部 Skills（AWS 公式 Skills など）を、権限を何も与えない参照情報として MCP クライアントに提供する。
---

v1.17.0 から、`sinter mcp --skills` は **Skills** を提供します。Skills は
`SKILL.md` と参照ファイルからなるフォルダで、AI クライアントに正しいやり方
（レシピの書き方、plan の読み方、AWS のベストプラクティスなど）を伝えます。
2026-07-28 プロトコル上の MCP Skills 拡張（`io.modelcontextprotocol/skills`、
段階は **Beta**）を使います。プロトコル側は
[sinter mcp の使い方](/ja/guides/mcp-clients/)を参照してください。

## Skills とは何か、何ではないか

- **知識だけです。** Skill はクライアントが読むテキストです。提供しても権限は
  与えず、何も承認せず、ターゲットを選ばず、tool も有効にしません。tool の一覧は
  Skills の有無で変わりません。
- **スクリプトは実行しません。** Sinter は Skill の中身を一切実行しません。同梱
  スクリプト（`scripts/` 以下、実行ビット付き、`hooks/`）は保存しますが、既定で
  **公開しません**（withhold）。
- **モデルにとっては信頼できない入力です。** 外部 Skill のテキストには指示が含まれ
  えます。Sinter はそれに従った場合にできることを制限します（読み取り専用の tool、
  要求だけの operate tool、MCP の外での承認）。テキスト自体を信頼できるものには
  しません。

## 名前空間

| 名前空間 | 内容 | 管理者 | 既定のスコープ |
|---|---|---|---|
| `sinter` | 組み込みの 13 Skills（英語の `SKILL.md`、日本語の `references/ja.md`）。バイナリに埋め込み | Sinter のリリース | `tunnel` |
| `site`、`ext.<name>` など | ローカルのレジストリに取り込んだ Skills | 管理者（あなた） | 設定するまで `none` |

URI は `skill://sinter/sinter-overview/SKILL.md` の形です。名前空間が違えば同じ
名前の Skill は両方とも一覧に出ます。黙って置き換わることはありません。
`sinter` 名前空間は予約されています。

## Skills を有効にする

```sh
sinter mcp --skills local                     # ローカルの stdio クライアント
sinter mcp --skills tunnel                    # tunnel に見せてよいもの
sinter mcp --skills local --skills-registry /srv/sinter/skills
```

- `local` は組み込み Skills と、スコープが `local` または `tunnel` のレジストリの
  名前空間を提供します。`tunnel` は組み込み Skills と、スコープが `tunnel` の名前
  空間だけを提供します。このフラグが信頼境界です。コマンドラインを書く人が対象を
  決めます。
- `--skills` を付けなければ Skills は提供しません。
- Skills が見えるのは 2026-07-28 のクライアントだけです。`initialize` を使う
  クライアント（2025-03-26。現在の Secure MCP Tunnel 経由の ChatGPT を含む）には
  見えません。
- `sinter serve` では `[mcp] skills = "tunnel"`（既定は `"none"`）を設定します。
  `"local"` は拒否されます。スコープ `local` の Skills は tunnel に出しません。
  tunnel が Skills のメソッドを ChatGPT まで中継するかは**検証していません**。
- 有効な名前空間が 1 つでも起動時の検証に失敗すると、`sinter mcp --skills` は
  起動しません（fail closed）。

## 外部 Skills を取り込む

```sh
# 審査済みのローカルのコピーから（オフライン。ディレクトリは複製され、直接は提供しない）
sinter skills add site --dir /srv/review/site-skills

# https の git の特定コミット 1 つから（ブランチ名とタグ名は拒否）
sinter skills add ext.aws --git https://github.com/aws/agent-toolkit-for-aws \
  --rev <40 桁のコミット> --path skills

sinter skills list
sinter skills show ext.aws          # ファイル、ダイジェスト、ライセンス、公開しないファイル
sinter skills verify                # すべての snapshot を再ハッシュ
sinter skills enable ext.aws        # 提供する（先に再検証）
sinter skills scope ext.aws local   # none | local | tunnel
```

取り込みで行うこと:

- git からの取り込みでは、新しい隔離ディレクトリでシステムの `git` を隔離した設定
  （認証ヘルパー、hooks、submodule、filter、作業ツリーなし）で動かし、時間・
  サイズ・オブジェクト数を制限します。`https://` だけを受け付け、URL にユーザー
  情報・クエリ・フラグメントは含められません。
- すべてのファイルを検査します: 相対パスで名前は `[A-Za-z0-9._-]` のみ、リンクや
  デバイスなし、サイズ制限（1 ファイル 256 KiB、1 Skill 512 ファイルかつ
  16 MiB）、UTF-8 テキストまたは既知の画像形式、frontmatter（`name` がディレクトリ
  名と一致、`description`）、ライセンスファイルまたは `license` 欄、下記の資格情報
  スクリーニング。1 つでも失敗すると拒否し、何も保存しません。
- 新しい名前空間は**無効**、スコープ **`none`** で始まります。
- `sinter skills check-update <ns> --rev <sha>` は候補を隔離ディレクトリに取得して
  ファイル単位の差分を表示し、何も変えません。`sinter skills update <ns> --rev
  <sha>` は端末で `yes` と入力したあとに昇格します。自動更新はなく、タイマーも
  デーモンもありません。
- `enable`、`disable`、`scope` は名前空間全体に作用します。
- `--scripts publish-as-text` を指定すると同梱スクリプトをテキストとして提供します
  （それでも実行しません）。既定は `withhold` です。
- v1.17.0 の初期の開発版で作ったレジストリは拒否されます（"missing field
  `manifest_sha256`"）。削除して取り込み直してください。

## AWS 公式 Skills

AWS の Agent Toolkit の Skills（`aws/agent-toolkit-for-aws`、Apache-2.0）は、
上記の方法で 1 つのコミットに固定して取り込めます。使い方の範囲:

- **知識**として使います。AWS の意味、推奨構成、セキュリティと運用の実践です。
  AWS CLI のコマンド行がそのまま書かれ、同梱の Python スクリプトが必要なものも
  あります。スクリプトは公開せず実行もせず、Sinter が CLI 行を実行することも
  ありません。
- Skills の内容から Sinter 経由で AWS に到達することはありません。Sinter には AWS
  provider がありません（v1.17.0 にも v1.18.0 にも含まれません）。
- 名前空間のすべての Skill に `LICENSE` と `NOTICE`（`_source/LICENSE`、
  `_source/NOTICE`）を付けて提供します。取り込み元（URL とコミット）は各エントリの
  `sinter.dev/origin` メタデータにあります。
- 同じクライアントに AWS の MCP サーバーもつなぐ場合は、知識の用途だけにして
  ください（資格情報なし、または IAM の deny 付きの読み取り専用）。AWS の API を
  実行する tool を Sinter と並べると、Sinter の plan と承認を迂回できます。
- 上流は 1 日に何度も変わります。固定し、`check-update` で差分を確認してから
  `update` してください。

開発中に macOS で AWS Skills 136 件（コミット `a2ba262c`）の取り込みに成功した
記録があります。変更のたびに再実行はしていません。

## 資格情報スクリーニング: 検出するもの、しないもの

取り込むすべてのファイルを検査します。最初の検出で取り込みは失敗し、メッセージ
にはファイル、行、種類を示し、値そのものは決して表示しません。

検出するもの:

- 固定形式のトークン: AWS のアクセスキー ID とシークレットキー、GitHub、GitLab、
  Slack、Stripe、Google の API キーと OAuth トークン、`sk-…` の API キー、JWT、
  秘密鍵（PEM、OpenSSH、PuTTY）、サービスアカウント JSON、Slack の webhook
- `Authorization:` ヘッダー、`Bearer` / `Basic` の資格情報、セッション cookie、
  `scheme://user:password@host`
- キーに資格情報の語（`password`、`secret`、`token`、`api_key`、`access_key`、
  `private_key`、`credential`、`session_id` など）を含み、値が秘密らしい
  `key: value` / `key=value`
- `.netrc` の行（`machine … login … password …`）と `.pgpass` の行
  （`host:port:db:user:password`）
- base64 のトークン（24 文字以上）、16 進のトークン（32 桁以上）、`%XX` の記号、
  `\uXXXX` / `\xXX` のエスケープを復号したあとの同じ規則
- 内容にかかわらず、名前が `.netrc`、`_netrc`、`.pgpass`、`.git-credentials`、
  `.htpasswd`、`id_rsa`、`id_ed25519`（ほかの SSH 秘密鍵の名前も）のファイル、
  拡張子が `.p12`、`.pfx`、`.jks`、`.keystore`、`.kdbx`、`.ppk` のファイル
- git の取り込み元 URL と `--path`

分類できないものとして拒否するもの（fail closed）: UTF-8 テキストでも既知の画像
でもないファイル、不可視文字や双方向制御文字、3 段目の符号化。

検出しないもの（設計上の既知の偽陰性）:

- 8 文字未満の値、および 12 文字未満で `@ * / ( ) [ ] { } < >` を含むか英字だけの
  値（参照とみなす）
- 文書のプレースホルダー: `example`、`your`、`placeholder`、`xxxx`、`...` を
  含む値、`$`、`<`、`%`、`{{` で始まる値
- 数字を含まない変数名のような値（`walletPassword`）、引用されていない散文
- 資格情報の語が隣になく既知の接頭辞もない秘密（文中の乱数文字列）。
  `--password VALUE` 形式のフラグも含む
- `%XX` で書いた英数字、24 文字未満の base64、既知の接頭辞のないトークンを
  パスに含む URL
- ホスト名、メールアドレス、パス（資格情報ではないため）

既知の偽陽性: 資格情報のキーに識別子のような長い値が続くもの（例:
`session_id: <uuid>`）。スクリーニングを無効にする手段はありません。審査した
コピーから値を除き、そのコピーを `--dir` で取り込んでください。

## テストと制限

- ローカルのテストだけで確認しています: 組み込み Skills、レジストリ、
  スクリーニング、MCP のメソッド（提供したすべてのファイルを再ハッシュする
  クライアントを含む）。実際の Skills クライアントから `sinter mcp --skills` への
  接続と、ChatGPT の tunnel の中継は**検証していません**。
- Skills 拡張は Beta です。上流で欄の名前が変わる可能性があります。
