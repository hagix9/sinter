# Sample third-party plugin: `example_marker` (local acceptance only)

A small third-party Resource Plugin for Sinter v1.19.0 and the scripts that
build, sign and exercise it. It is a test fixture: it is not published, not
a first-party plugin, and not a template for real work. Its only resource
type keeps one empty marker file present:

| Operation | Class | Program and arguments |
|---|---|---|
| `marker_present` | observe | `/usr/bin/stat -- /var/tmp/sinter-example-marker/ready` (exit 0 present, 1 absent) |
| `create_marker` | mutate | `/usr/bin/touch -- /var/tmp/sinter-example-marker/ready` |

It changes no network, firewall or management connection setting, so the
connection-risk classification does not apply to it.

| File | Purpose |
|---|---|
| `example_marker/catalogs/…catalog.toml`, `example_marker/plugins/…plugin.toml` | The catalog and plugin (format 1) |
| `example_marker/sinter-plugin.toml.in` | The manifest template (`build-package.sh` fills in the version, publisher and digests) |
| `build-package.sh` | Build a ustar `.tar.gz` package, signed with `ssh-keygen -Y sign -n sinter-plugin@v1` when `--key` is given |
| `e2e-local-acceptance.sh` | The local end-to-end acceptance run (below) |

## Build and sign a package

```sh
ssh-keygen -t ed25519 -f ~/keys/publisher          # your publisher key (keep it private)
examples/third-party-plugin/build-package.sh --out example_marker-0.1.0.tar.gz \
  --key ~/keys/publisher [--marker-dir /var/tmp/my-marker] [--version 0.1.0]
sinter plugin describe example_marker-0.1.0.tar.gz  # review it before installing
```

## Local acceptance

```sh
examples/third-party-plugin/e2e-local-acceptance.sh [--work-base DIR] [--log FILE] /path/to/sinter
```

The script makes a new directory below `--work-base` (default `/tmp`) and
keeps everything there: `HOME`, the plugin root, the packages, the recipes and
the marker files. It creates two temporary Ed25519 keys in a 0700 directory,
never prints them, and removes them when it ends. It runs describe, publisher
add, the refused cases (corrupt or changed archive, unregistered key,
unsigned package, missing or wrong `--catalog-sha256`, a download source),
install, permit, plan, apply and audit on the local target, update to 0.2.0
(the changed operation's permission is not carried), a refused downgrade,
revoke, remove, and the separate development store. Every step prints
`PASS`, `FAIL` or `SKIP`; the exit status is 0 when nothing failed.

Sinter's local target needs Linux: on macOS the plan, apply and audit steps
are `SKIP`. Run it on a disposable Linux host or VM for those steps.

---

# 第三者 plugin のサンプル `example_marker`（ローカル受入専用）

Sinter v1.19.0 の第三者 Resource Plugin の小さなサンプルと、それを作成・署名・
実行するスクリプトです。試験用であり、公開せず、first-party plugin でも実務の
雛形でもありません。資源型は 1 つで、空の目印ファイルを存在させるだけです
（観測は `/usr/bin/stat`、変更は `/usr/bin/touch`）。ネットワーク・firewall・
管理接続は変えないので、接続リスク分類の対象になりません。

- `build-package.sh`：ustar 形式の `.tar.gz` を作ります。`--key` を与えると
  `ssh-keygen -Y sign -n sinter-plugin@v1` で署名します。
- `e2e-local-acceptance.sh`：`--work-base`（既定 `/tmp`）の下に新しいディレクトリ
  を作り、HOME、plugin root、パッケージ、レシピ、目印ファイルをすべてそこに置いて
  受入手順を実行します。試験鍵は 0700 のディレクトリで作り、表示せず、終了時に
  削除します。各段の結果は `PASS`／`FAIL`／`SKIP` で、失敗がなければ終了コード 0。
- Sinter のローカル対象は Linux が前提のため、macOS では plan／apply／audit の段が
  `SKIP` になります。これらは使い捨ての Linux ホストか VM で実行してください。
