# Design sample: a third-party plugin package (data only)

**Design sample for ADR 0011 (Proposed). Not a Sinter plugin, not reviewed,
not measured on any host, not embedded in Sinter and never installed.**
設計サンプルです。Sinter の plugin ではなく、実機測定も、埋め込みも、導入もされません。

| File | Purpose |
|---|---|
| `sinter-plugin.toml` | Proposed package manifest (no Sinter release reads it) |
| `catalogs/example_sebool-0.1.0.catalog.toml` | Format-1 catalog: `selinuxenabled`, `getsebool`, `setsebool -P` (exit codes and output lines are illustrative) |
| `plugins/example_sebool-0.1.0.plugin.toml` | Format-1 plugin: type `example_sebool.boolean` (`boolean`, `value: on/off`) |

A package would also carry `sinter-plugin.toml.sig` (SSH signature,
namespace `sinter-plugin@v1`); the sample has none (no key is published
here).

Today (v1.19.0) Sinter refuses this catalog even when its digest is pinned
in `trust.toml`, because it is not a reviewed first-party catalog
(DESIGN §38.4). `src/plugin/third_party_tests.rs` pins that refusal, checks
that the files otherwise meet every Core verification rule, and checks that
the manifest's digests and permissions match the two files.

A recipe would enable it explicitly (illustration only):

```text
version: 1
plugins:
  - { id: example_sebool, version: 0.1.0 }
resources:
  - id: httpd_network
    type: example_sebool.boolean
    with: { boolean: httpd_can_network_connect, value: on }
```
