---
title: ドキュメント WebMCP
description: このサイトが WebMCP 経由で公開する読み取り専用ドキュメント検索ツール。
---

このドキュメントサイトは、[WebMCP](https://webmcp.org/)（Web ページが
ホストするツールを AI エージェントや対応ブラウザから呼び出せるブラウザ API）
を通じて、少数の**読み取り専用ドキュメント検索ツール**をオプションで公開
しています。これらのツールは**ドキュメント参照専用**です。Sinter を実行
したり、ターゲットに接続したり、何かを変更したりすることは一切ありません。
すべてのツールは WebMCP の annotation `readOnlyHint: true` 付きで登録されます。

## 利用可能条件

ツールが登録されるのは、閲覧環境が WebMCP（`document.modelContext` /
`navigator.modelContext` API）に対応している場合だけです。非対応の
ブラウザやクライアントでは何も登録されず、サイトは通常のドキュメント
サイトとして動作します。対応が必要な操作はありません。エージェント対応
クライアントは、サイトを閲覧すると自動的にツールを検出します。

## ツール一覧

| ツール | 目的 |
|--------|------|
| `sinter_search_docs` | ドキュメントインデックスのフリーテキスト検索。ページのタイトル、URL、要約を返します。 |
| `sinter_list_resources` | ドキュメント化されているすべてのレシピリソースタイプを 1 行の要約とドキュメント URL 付きで一覧表示します。最新リリースにはなく `main` にだけある型は、要約に「未リリース」と表示されます（英語データでは `UNRELEASED`）。 |
| `sinter_get_resource` | 1 つの組み込みリソースタイプの完全なパラメータリファレンス。`sinter_list_resources` が一覧表示する 22 タイプ（[リソースリファレンス](/ja/reference/resources/)のタイプ。Resource Plugin のタイプは含まない）のいずれか。 |
| `sinter_get_compatibility` | 対応プラットフォームマトリクス、受入基準環境、管理対象の要件。 |
| `sinter_get_installation` | プラットフォーム（`linux-x86_64`、`source`。旧Ubuntu/Rocky識別子は別名として維持）ごとのインストール手順。 |

同じ機械可読データは `/webmcp/en.json` と
`/webmcp/ja.json` でも JSON として直接提供されています。

## ロケール

すべてのツールは省略可能な `locale` 入力（`en` または `ja`）を受け付けます。
省略した場合は、現在閲覧中のページからロケールを検出します
（`/ja/...` → `ja`、それ以外は `en`）。不正なロケールは、サポート
されるロケール一覧とともにクリーンに失敗し、ローカライズされたデータが
利用できない場合は、エラーではなく英語のデータにフォールバックします。

## スコープ

これは**ドキュメントサイトの機能**です。Sinter 本体の読み取り専用 MCP
サーバ（`sinter mcp`）は、別の明示的にドキュメント化された機能です。
[Core MCP](/ja/reference/mcp/)を参照してください。

**WebMCP では扱わないもの:** ツールはこのドキュメントを読むだけです。`sinter discover` の
実行、秘密情報の収集・復号・復元、暗号化収集の成果物の読み取りはできません。暗号化収集と
復元（`sinter discover --secrets`、`sinter secrets inspect` と `restore-recipe`。
v1.18.0 から、未公開）は、管理者がコントローラ上で実行するローカル CLI のコマンドで、
ドキュメント WebMCP、Core MCP、`sinter serve`、トンネルからは使えません
（[移行と復旧](/ja/guides/migration/) を参照）。
