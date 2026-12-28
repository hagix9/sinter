# 変換できない playbook のためのレシピ

`sinter convert ansible` は、まったく同じことをするリソースがないタスクを変換しません。
それでも、別の書き方で playbook の目的を達成できることがよくあります。ここにあるのは、
その書き方を示すレシピです。どのタスクのためのものか、何が違うのかを、各ファイルの
冒頭のコメント（英語）で説明しています。

| ファイル | 目的 | 対象 |
|----------|------|------|
| `tomcat.yaml` | tar アーカイブのプログラムを、専用のアカウント、設定、データを持つサービスにする | Red Hat 系 9 / 10、Ubuntu 24.04 / 26.04 |
| `rpm-vendor-repo.yaml` | ベンダーの RPM リポジトリとその鍵 | Red Hat 系 9 / 10 |
| `apt-vendor-repo.yaml` | ベンダーの APT リポジトリとその鍵 | Ubuntu 24.04 / 26.04 |
| `account-rules.yaml` | 決まった日に終わるアカウントと、パスワードの有効期間 | 両方 |
| `web-directory-selinux.yaml` | SELinux が enforcing の環境での、独自の Web ディレクトリとポート | Red Hat 系 9 / 10 |
| `one-setting.yaml` | ほかのプログラムも書くファイルの、1 つの設定 | 両方 |
| `load-balancer.yaml` | Web サーバーのリストに振り分ける haproxy | 両方 |
| `data-disk.yaml` | 起動のたびにマウントするファイルシステム | 両方 |

どのレシピも、v1.25.0 の開発版で、Rocky Linux 9 と Ubuntu 24.04 の両方または片方に適用しました。
2 回目の apply は何も変えず、`audit` は壊した箇所を見つけ、次の apply がそれを直しました。
それ以外の OS では試していません。

`REPLACE` と書いた行は、自分のアドレス、ダイジェスト、名前に置き換えてください。最初の
`apply` の前に `sinter plan` の結果を確認してください。
