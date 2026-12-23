# v1.22.0 publication history plan (P2D-F03)

- Status: **decided policy, procedure tried in a disposable clone; no push or publication made.** The Owner decided
  (Phase 2-D-R1, 2026-12-23) that the intermediate development commits that contain internal names are not
  published and that a clean history is created for publication. This document fixes how. Every push, tag and
  Release keeps its own approval.
- Rules: the published history is never rewritten; no force push; the development branch `work/v1.22.0` and its
  track branches are kept, unpushed, as evidence.

## 1. Why the development branch cannot be pushed

`origin/main..work/v1.22.0` contains commits whose patches or trees name internal hosts (added in one commit,
removed in a later one). The final tree does not, except for four files that are already public with the same
content on `main` and are not touched here. `git push` sends every commit, so the later removal does not help.

## 2. The published chain

All commits are made on a new local branch `publish/v1.22.0` that starts at the public `main`:

| Commit | Tree | Purpose |
|---|---|---|
| `P1` | exactly the tree of the audited development HEAD (`P1^{tree}` = `HEAD_dev^{tree}`), parent = public `main` | the whole development as one commit |
| `P2` = `SOURCE_CANDIDATE` | `P1` with only the tutorial pin changed from the development commit to `P1` | the OpenStack tutorial needs a public commit with the same `examples/openstack` and the matching sources; a commit cannot contain its own id, so this is a second commit |
| `RC_COMMIT` | `P2` + release metadata (RELEASE.md step 2) | unchanged rule |
| `D` | `RC_COMMIT` + docs allow-list (step 12b) | unchanged rule |

- `main` then moves by a normal fast-forward; the tag points at `RC_COMMIT`.
- The equality of the two trees ties every test and audit result recorded for the development HEAD to `P1`. The
  gate, build and acceptance run on the RC as always; nothing is inherited for them.
- The commit messages of `P1` and `P2` are written for readers of the public history: what changed, no internal
  record names, hosts, paths or run ids.
- Development commit ids that appear in `docs/design/v1.22.0/` do not resolve in the public repository. They are
  references to the private record. Only the tutorial's commit must resolve.
- If the development branch changes after `P1` was made, `P1` is made again before anything is pushed. After a push,
  corrections are new commits.

```sh
git fetch origin                                   # the public main must still be the expected base
git branch publish/v1.22.0 origin/main
P1=$(git commit-tree "work/v1.22.0^{tree}" -p origin/main -F <message-file>)
test "$(git rev-parse "$P1^{tree}")" = "$(git rev-parse 'work/v1.22.0^{tree}')"
git update-ref refs/heads/publish/v1.22.0 "$P1"
# P2, in its own worktree of publish/v1.22.0: replace the pinned id with $P1 and the `git log` sample line with
# `git log -1 --format='%H %s' $P1` (overview, prepare; en and ja), then
TUTORIAL_REQUIRE_PIN=1 node scripts/check-tutorial-commands.mjs      # from docs-site/
```

## 3. What is checked before the first push

RELEASE.md "Publication privacy scan" over `origin/main..publish/v1.22.0`, then again for the RC, for `D` and for
the release assets:

1. every commit: patch against each parent, message, author and committer (no identity that is not already public);
2. every blob that is new or changed against the public base, in every commit's tree (not only the last one);
3. internal names, addresses and local paths from the operator's pattern file (outside the repository);
   private-range addresses in general, each explained as a documentation example; key and token shapes;
4. the site build, the release notes, the evidence bundle and every archive, unpacked;
5. images: `release/public-images/check-public-images.py` on the history, the `D` tree, the site and the archives, with
   the Owner's approval ledger. A text scan never clears an image;
6. commit ids in public-facing text (docs site, READMEs, CHANGELOG, examples, skills): each resolves in the published
   history, or the text says that it was never published (the tutorial's `0558b7b`, already public wording);
7. which refs are pushed: only `publish/v1.22.0` (or `main` later) by explicit refspec. Never `--all`, `--mirror` or
   `--tags`; `git push --dry-run --porcelain` is recorded and shows exactly one ref.

A hit stops the publication.

## 4. Trial

The trial builds `P1` and `P2` with plumbing commands in a disposable clone, scans both the clean and the
development history with the same script (the development history is the positive control: the scan must find
the known hits), and runs the tutorial check on `P2`. Its results are in the Phase 2-D-R1 record.
