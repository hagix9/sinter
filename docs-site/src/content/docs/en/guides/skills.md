---
title: Skills over MCP
description: Serve Sinter's built-in Skills and reviewed external Skills (for example AWS's official Skills) to MCP clients as reference information that grants nothing.
---

Since v1.17.0, `sinter mcp --skills` serves **Skills**: folders with a
`SKILL.md` and reference files that tell an AI client how to do something
correctly (how to write a recipe, how to read a plan, AWS best practices).
They use the MCP Skills extension (`io.modelcontextprotocol/skills`, stage
**Beta**) on the 2026-07-28 protocol; see
[Using sinter mcp](/en/guides/mcp-clients/) for the protocol side.

## What Skills are, and what they are not

- **Knowledge only.** A Skill is text that a client may read. Serving one
  grants no permission, approves nothing, selects no target and enables no
  tool. The tool list stays the same with or without Skills.
- **Scripts never run.** Sinter never executes anything from a Skill.
  Bundled scripts (files under `scripts/`, executables, `hooks/`) are stored
  but **withheld** from publication by default.
- **Untrusted for the model.** External Skill text can contain instructions;
  Sinter limits what following them can do (read-only tools, request-only
  operate tools, approvals outside MCP), it does not make the text
  trustworthy.

## Namespaces

| Namespace | Content | Who controls it | Default scope |
|---|---|---|---|
| `sinter` | 13 built-in Skills (English `SKILL.md`, Japanese `references/ja.md`), embedded in the binary | the Sinter release | `tunnel` |
| `site`, `ext.<name>`, … | Skills you import into the local registry | you (the administrator) | `none` until you set it |

URIs look like `skill://sinter/sinter-overview/SKILL.md`. Equal names in
different namespaces are both listed; nothing is silently replaced. The
`sinter` namespace is reserved.

## Enabling Skills

```sh
sinter mcp --skills local                     # a local stdio client
sinter mcp --skills tunnel                    # what a tunnel may see
sinter mcp --skills local --skills-registry /srv/sinter/skills
```

- `local` serves the built-in Skills and registry namespaces with scope
  `local` or `tunnel`. `tunnel` serves the built-in Skills and namespaces
  with scope `tunnel` only. The flag is the trust boundary: whoever writes
  the command line chooses the audience.
- Without `--skills` no Skills are served.
- Only 2026-07-28 clients see Skills. A client that uses `initialize`
  (2025-03-26, which includes ChatGPT through the Secure MCP Tunnel today)
  never sees them.
- With `sinter serve`, set `[mcp] skills = "tunnel"` (or `"none"`, the
  default). `"local"` is refused there: local-scope Skills are never served
  through the tunnel. Whether the tunnel relays the Skills methods to
  ChatGPT has **not** been verified.
- If one enabled namespace fails verification at start-up, `sinter mcp
  --skills` does not start at all (fail closed).

## Importing external Skills

```sh
# from a reviewed local copy (offline; the directory is copied, never served live)
sinter skills add site --dir /srv/review/site-skills

# from one exact git commit over https (branch and tag names are refused)
sinter skills add ext.aws --git https://github.com/aws/agent-toolkit-for-aws \
  --rev <40-hex commit> --path skills

sinter skills list
sinter skills show ext.aws          # files, digests, license, withheld files
sinter skills verify                # re-hash every snapshot
sinter skills enable ext.aws        # serve it (re-verified first)
sinter skills scope ext.aws local   # none | local | tunnel
```

What an import does:

- A git import runs the system `git` in a fresh quarantine directory with an
  isolated configuration (no credential helpers, hooks, submodules, filters
  or working tree), with time, size and object limits; only `https://` is
  accepted and the URL must carry no user information, query or fragment.
- Every file is checked: relative paths with `[A-Za-z0-9._-]` names only,
  no links or devices, size limits (256 KiB per file, 512 files and 16 MiB
  per Skill), UTF-8 text or a known image format, frontmatter (`name` equal
  to the directory, `description`), a license file or `license` field, and
  the credential screen below. Anything that fails is refused; nothing is
  stored.
- A new namespace starts **disabled** with scope **`none`**.
- `sinter skills check-update <ns> --rev <sha>` fetches a candidate into
  quarantine and prints the file-level diff without changing anything;
  `sinter skills update <ns> --rev <sha>` promotes it after you type `yes`
  on a terminal. Nothing updates by itself; there is no timer or daemon.
- `enable`, `disable` and `scope` act on a whole namespace.
- `--scripts publish-as-text` serves bundled scripts as text (still never
  executed); the default is `withhold`.
- A registry made by an early v1.17.0 development build is refused ("missing
  field `manifest_sha256`"): remove it and import again.

## AWS official Skills

AWS's Agent Toolkit Skills (`aws/agent-toolkit-for-aws`, Apache-2.0) can be
imported as above, pinned to one commit. Scope of use:

- They are **knowledge**: AWS semantics, recommended architectures, security
  and operations practice. They contain literal AWS CLI lines and some need
  bundled Python scripts; those scripts are withheld and never run, and no
  CLI line is executed by Sinter.
- Nothing in them can reach AWS through Sinter. Sinter has no AWS provider
  (it is not part of v1.17.0 or v1.18.0).
- `LICENSE` and `NOTICE` are served with every Skill of the namespace
  (`_source/LICENSE`, `_source/NOTICE`); the origin (URL and commit) is in
  each entry's `sinter.dev/origin` metadata.
- If you also connect an AWS MCP server to the same client, use it only for
  knowledge (no credentials, or read-only with an IAM deny): an AWS
  API-executing tool next to Sinter bypasses Sinter's plan and approval.
- Upstream changes several times a day. Pin, review the diff with
  `check-update`, then `update`.

A recorded import of 136 AWS Skills (commit `a2ba262c`) succeeded on macOS
during development; it is not re-run for every change.

## Credential screening: what it catches and what it does not

Every imported file is screened; the import fails on the first finding and
the message names the file, the line and the class, never the value.

Detected:

- fixed-format tokens: AWS access key ids and secret keys, GitHub, GitLab,
  Slack, Stripe, Google API keys and OAuth tokens, `sk-…` API keys, JWTs,
  private keys (PEM, OpenSSH, PuTTY), service-account JSON, Slack webhooks;
- `Authorization:` headers, `Bearer`/`Basic` credentials, session cookies,
  `scheme://user:password@host`;
- `key: value` / `key=value` where the key contains a credential word
  (`password`, `secret`, `token`, `api_key`, `access_key`, `private_key`,
  `credential`, `session_id`, …) and the value looks like a secret;
- `.netrc` lines (`machine … login … password …`) and `.pgpass` lines
  (`host:port:db:user:password`);
- the same rules again after decoding base64 tokens (24+ characters), hex
  tokens (32+ digits), `%XX` punctuation and `\uXXXX` / `\xXX` escapes;
- files named `.netrc`, `_netrc`, `.pgpass`, `.git-credentials`,
  `.htpasswd`, `id_rsa`, `id_ed25519` (and the other SSH private key names)
  or ending in `.p12`, `.pfx`, `.jks`, `.keystore`, `.kdbx`, `.ppk`, whatever
  their content;
- the git source URL and `--path`.

Refused as unclassifiable (fail closed): files that are neither UTF-8 text
nor a known image, invisible or bidirectional control characters, and a
third level of encoding.

Not detected (known false negatives, by design):

- values shorter than 8 characters, and values shorter than 12 that contain
  `@ * / ( ) [ ] { } < >` or consist of letters only (taken as references);
- documentation placeholders: values containing `example`, `your`,
  `placeholder`, `xxxx` or `...`, or starting with `$`, `<`, `%` or `{{`;
- variable-like names without digits (`walletPassword`) and unquoted prose;
- a secret with no credential word next to it and no known prefix (a random
  string in a sentence), including `--password VALUE` style flags;
- letters or digits hidden as `%XX`, base64 shorter than 24 characters, URLs
  with a token in a path segment that has no known prefix;
- host names, e-mail addresses and paths (not credentials).

Known false positives: a credential key with a long identifier-like value
(for example `session_id: <uuid>`). There is no override for the screen:
remove the value from a reviewed copy and import that copy with `--dir`.

## Tests and limits

- Verified by local tests only: the built-in Skills, the registry, the
  screen and the MCP methods (including a client that re-hashes every
  served file). Real Skills clients against `sinter mcp --skills` and the
  ChatGPT tunnel relay are **not verified**.
- The Skills extension is Beta: field names may still change upstream.
