# v1.22.0: what the release should contain, and what can follow later

Status: **scope decided by the Owner**, 2026-12-23 (v1.22.0 Phase 3-B, on the recommendation of Phase 3-A). The formal
candidate is not fixed by this.

Decided: plugin format 2, Stage 1, is included as "checked, signed, installed and prepared for distribution; it cannot
run"; the AWS and Cloudflare plugins are not a condition of this release and go on in their own repositories; the shared
mechanism of Stage 2 and later is a candidate for v1.23.0 (`../v1.23.0/plugin-stage2-plan.md`).

## 1. 要約（日本語）

- v1.22.0 は、AWS・Cloudflare プラグインの完成を**待たずに**出せる。
- 形式 2（外部 API プラグイン）は「作者が書いて、検査・署名・配布の確認までできる。実行はできない」機能として収録する（Owner 決定）。画面・文書とも、サービスを管理できるとは書かない。
- 実際に送信する段階 2 以降と、2 つのプラグインの公開は、後のリリースに分ける。

## 2. In v1.22.0

| Item | State | Before publication |
|---|---|---|
| `install_weak_deps` / `install_recommends`, package-trust rules, `accept_risk`, `service.masked`, `user.comment`, `selinux_boolean`, NetworkManager additions | implemented, checked on real hosts in development runs. The rule `writable-parent` of `accept_risk` had no real-host run before Phase 3-B (`v1-acceptance-plan.md` §4.7) | V1 |
| DNF multiarch, package side-effect report, `attr` handling | same | V1 |
| Ansible recipe converter (`sinter convert ansible`) | implemented; a new command of this release. Representative recipes were applied on real hosts and compared with the results Ansible documents, not with a run of Ansible | V1 (`v122-ansible-equivalence`) |
| PEM certificates and public keys, `basic-toml` removal | in v1.21.1 already, kept | regression only |
| EL 8 as an SSH target | Rocky 8 and AlmaLinux 8 checked in development, 16 of 16 each | own V1 group; RHEL 8 is stated as not verified |
| Third-party plugins, format 1: author guide, starter, scripts | implemented; the whole flow run on real Linux in Phase 3-A | V1 supplement (`v1-acceptance-plan.md` §8.3); the matrix kit does not contain it |
| Plugin format 2, Stage 1 | implemented; cannot run by design | the texts must keep saying so; no V1 host check is needed, the controller checks are in the test suites |

Including format 2 in this release has one practical effect: authors can check a package with a published Sinter instead of
a development build. It adds no network code, no dependency and no permission.

**Compatibility promise to state:** format 2 may change until the first release that can run it. A capability version
(`@1`) changes when a package would have to change.

## 3. Later releases

| Item | Why not now | Needs |
|---|---|---|
| Stage 2 (HTTPS, bearer, plan/apply/audit against APIs) | new trust boundary | design audit, OD-X2, X4, X9 |
| Stage 3 (SigV4, STS, observed values, maps) | builds on Stage 2 | OD-X6 |
| Real AWS and Cloudflare | cost and accounts | OD-X8 |
| `aws_api`, `cloudflare_api` as published plugins | cannot run before Stage 2 or 3; no ownership check for AWS resources yet | Stages 2-3; own release decision per repository |
| MCP: current protocol version, external connection | Owner actions E0, E1; formal CT is HOLD / NOT-RUN and the v1.21.x exception is not inherited | decision before publication of v1.22.0 on how the state is described |
| NEVRA pins, APT multiarch, DNF 5, host-lock aliases | out of scope of this release | register |

## 4. Remaining steps to a release

1. Independent audit of Phase 3-B.
2. Owner decisions before publication: icon placements of the new pages; how MCP and the formal CT are described.
3. Version 1.22.0, frozen kit, formal build, V1 on the 8 targets and the EL 8 group (`v1-acceptance-plan.md` §8).
4. Publication history P1, P2 (`publication-history-plan.md`), final audit, publication.

## 5. Correction record

- 2026-12-23 (audit finding M-01 of Phase 3-A): §2 said "SELinux boolean and port". Only `selinux_boolean` is
  implemented. `selinux_port` was deferred in Phase 2-B (`phase2b-scope-and-acceptance.md` §1.1, V1220-P2A-14b) and has no
  code, no test and no real-host result. It stays a candidate for a later release; until then a `command` resource with
  an exact `changed_when`.
- 2026-12-23 (Phase 3-B): the rows on `accept_risk`, the converter and format 1 claimed more than the saved evidence
  showed; corrected above.
