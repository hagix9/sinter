# v1.18.0 design candidate P4b: first-party Caddy plugin

Status: **DESIGN ONLY, 2026-12-05.** Research, design, effort estimate and
test plan for work item **P4b** (`SINTER_VERSION_DEVELOPMENT_PLAN.md` §2.2:
new candidate, Owner approval covers research/design/estimate only). No
product code, no Caddy VM, no package install and no contact with a public
ACME CA were made for this document. Not independently reviewed yet (the
review is commissioned separately). Base: `work/v1.18.0` at
`acd0e478c7358e2145ff891dd61a456064347d2f` (P1 + P2 + E0 integrated).

Builds on `plugin-platform.md` (P2 common base: §6.3 pipeline, §6.4 staged
tree and include scanner, §6.5 labels, §6.7 operations and probes, §6.8
leftovers, §2.1 reason codes, §3.2 validator class), the threat model
`plugin-threat-model.md`, ADR 0008, `vars-facts-when-register-template.md`
(V1 environments, V3 secret variables) and `discover-enroll-and-secrets.md`
(§11 secret classes). Work numbers P3 (Nginx), P4 (Apache), P5 (Samba), P6
(MariaDB), P7 (Squid), P8 (integration) are unchanged; Caddy uses the
already reserved number **P4b**.

Reading order: §1 sources and verified facts, §2 what Caddy does that
matters for Sinter, §3 initial scope, §4 approach (generate vs manage
existing), §5 resource schema, §6 plugin vs Core, §7 recipe examples
(EN/JA), §8 admin API safety, §9 ACME safety, §10 secrets, §11 publication
and effect confirmation on the P2 base, §12 OS/arch support, §13 acceptance
test plan, §14 effort, §15 Nginx/Apache/Caddy comparison, §16 P2 changes
and findings, §17 recommendation and Owner decisions, §18 NOT VERIFIED.

Marking: **[S]** confirmed from upstream source code at the tag/commit
named in §1; **[D]** stated by official documentation (not checked in
code); **[P]** confirmed from package metadata or packaging files;
**[I]** inference (not verified); **NOT VERIFIED** = needs a real-host
measurement before registration.

---

## 1. Sources (accessed 2026-12-05)

| # | Source | What was taken | Version / commit |
|---|---|---|---|
| S1 | `https://github.com/caddyserver/caddy` release list (GitHub API) | latest release v2.11.9, published 2026-11-05; release notes (security fixes, breaking changes) | tag `v2.11.9` → commit `0d98caea58f794f88e709b1bef2880996a471bca` |
| S2 | Caddy source at S1's commit: `caddy.go` (`Load`, `changeConfig`, `unsyncedDecodeAndRun`, `run`, `provisionContext`, `Validate`), `admin.go`, `storage.go`, `logging.go`, `cmd/commandfuncs.go` (`cmdValidateConfig`, `cmdReload`, `cmdAdaptConfig`), `cmd/main.go`/`cmd/*.go` (`AdminAPIRequest`, `DetermineAdminAPIAddress`), `notify/notify_linux.go`, `caddyconfig/caddyfile/parse.go` (`doImport`), `modules/caddypki/{ca,pki}.go`, `modules/caddytls/tls.go`, `modules/logging/filewriter.go`, `modules/caddyhttp/reverseproxy/{reverseproxy,healthchecks}.go`, `go.mod` | behaviour of validate/adapt/reload/admin/storage | same commit |
| S3 | certmagic `certificates.go`, `ocsp.go` | OCSP stapling during certificate caching | `v0.25.6` (from S2 `go.mod`) |
| S4 | `https://github.com/caddyserver/caddy/blob/<S1>/.github/SECURITY.md` | supported versions: `2.latest` only | S1 commit |
| S5 | `https://caddyserver.com/docs/install` | official packages: Debian/Ubuntu via Cloudsmith, Fedora/RHEL/CentOS via COPR `@caddy/caddy`; official packages contain standard modules only | page as of access date |
| S6 | `https://caddyserver.com/docs/automatic-https` | activation rules, local vs public names, background issuance, issuers/fallback/staging, retries and backoff, trust-store install | page |
| S7 | `https://caddyserver.com/docs/caddyfile/options` | `admin`, `persist_config`, `storage`, `auto_https`, `local_certs`, `skip_install_trust`, `acme_ca`, `acme_ca_root`, `ocsp_stapling`, `grace_period` | page |
| S8 | `https://caddyserver.com/docs/command-line` | `adapt` (warns that adapt alone misses e.g. missing cert files), `validate` (provisions without starting), `reload` (same as `POST /load`; active config keeps running if provisioning fails), `list-modules`, `upgrade`/`add-package` (replace the binary) | page |
| S9 | `https://caddyserver.com/docs/conventions` | data directory resolution, "not a cache" warning, config directory holds last active config | page |
| S10 | `https://github.com/caddyserver/dist` (`init/caddy.service`, `init/caddy-api.service`, `config/Caddyfile`, `scripts/postinstall.sh`, `init/caddy.sysusers`, `rpm/caddy.spec`) | upstream units, default Caddyfile (no import line), Debian postinst (creates `caddy` user with home `/var/lib/caddy`, `/var/log/caddy`, enables and **starts** `caddy.service`), COPR spec scriptlets | master `d20cc1c2ee56e5434142d6fbbfb9b45751841030` |
| S11 | Fedora dist-git `https://src.fedoraproject.org/rpms/caddy` branches `epel10`, `epel9` (`caddy.service`, `caddy.sysusers`, `Caddyfile`, `caddy.spec`) | EPEL unit (with `ExecStartPre=caddy validate`), `import Caddyfile.d/*.caddyfile`, SELinux scriptlets, patches | EPEL10 spec 2.10.2, EPEL9 spec 2.6.4-2 |
| S12 | `https://mdapi.fedoraproject.org/{epel9,epel10,rawhide}/pkg/caddy` and `https://dl.fedoraproject.org/pub/epel/{9,10}/Everything/{x86_64,aarch64}/Packages/c/` | published EPEL builds | `caddy-2.6.4-2.el9` (x86_64, aarch64), `caddy-2.10.2-9.el10_3` (x86_64, aarch64) |
| S13 | COPR API `https://copr.fedorainfracloud.org/api_3/...` project `@caddy/caddy` | chroots (epel-8/9/10, fedora, opensuse; x86_64 + aarch64), build source = S10 `rpm/caddy.spec`, build 11364230 `2.11.9-1` (2026-11-19) for epel-9/10 x86_64/aarch64 | — |
| S14 | Launchpad API (Ubuntu primary archive) | `caddy` in **universe**: noble `2.6.2-6ubuntu0.24.04.3` (Updates/Security), resolute (26.04) `2.6.2-14`; binaries for amd64 and arm64; `pebble` in universe: noble `2.4.0+ds1-2ubuntu0.24.04.3`, resolute `2.6.0+ds1-1build1` | — |
| S15 | Cloudsmith repository `https://dl.cloudsmith.io/public/caddy/stable/` (`debian.deb.txt`, `gpg.key`, `dists/any-version/main/binary-{amd64,arm64}/Packages`) | suite `any-version`, `signed-by` keyring; newest `caddy` 2.11.9 for amd64 and arm64 | key primary fingerprint `65760C51EDEA2017CEA2CA15155B6D79CA56EA34` (computed locally from the downloaded key; to be cross-checked by the Owner through a second channel) |
| S16 | COPR project key `https://download.copr.fedorainfracloud.org/results/@caddy/caddy/pubkey.gpg` | RPM signing key of the COPR project | primary fingerprint `4A76F92FF6D40440F8FC4F36C52191B1D605147E` (same caveat) |
| S17 | Debian packaging `https://salsa.debian.org/go-team/packages/caddy` (`debian/caddy.install`, `debian/rules`) | Debian/Ubuntu package installs the upstream S10 units, Caddyfile and postinst | `debian/sid` |
| S18 | `https://github.com/letsencrypt/pebble` | local ACME test server; latest release v2.10.3 (2026-11-11) | — |

The fetched files and their SHA-256 are kept outside the repository with the
design report (`audit-artifacts/v1.18.0-impl/caddy/`, controller-local).
Nothing was executed from them.

## 2. What Caddy does that matters for Sinter

### 2.1 Configuration model

- Native configuration is JSON; the **Caddyfile** is converted to JSON by
  the `caddyfile` adapter. `caddy run --config F` and `caddy reload --config
  F` adapt the file in the CLI process and load the JSON [S2, S8].
- `import <pattern>` and snippets `(name)`: a relative pattern resolves
  against **the directory of the file that contains the `import` token**
  (not the working directory) [S2 `doImport`]. At most one `*` and one `?`,
  and no `[...]` class [S2]. When the last path segment of the pattern
  starts with `*`, names starting with `.` are skipped [S2]; otherwise dot
  names are matched (Go `filepath.Glob`). A missing non-glob file is an
  error; a glob without matches is a warning [S2]. Snippet names are global
  across all imported files; a redeclaration is an error [S2]. `import`
  arguments (`{args[N]}`) and import blocks exist [S2].
- `{$VAR}` is substituted from the **adapting process's environment at
  adapt time**; `{env.VAR}` is a runtime placeholder [D, S7/S8; I for the
  exact tokenizer rule].
- The global options block (`{ ... }`) must be the first block of the main
  Caddyfile [D]; it holds `admin`, `storage`, `auto_https`, `acme_ca`,
  `local_certs`, `email`, `persist_config` and others [S7].

### 2.2 `caddy adapt`, `caddy validate` and side effects (checked in code)

| Command | What it does [S2] | Side effects found in code |
|---|---|---|
| `caddy adapt --config F --adapter caddyfile` (no `--validate`) | reads F and the imported files, adapts, prints JSON to stdout, warnings to stderr | none found in `cmdAdaptConfig` beyond reading files [S]; the `caddyfile` adapter internals (`httpcaddyfile`) were **not fully reviewed** [I: read-only] |
| `caddy validate` (= `adapt` + `caddy.Validate` = `run(cfg, start=false)` = `provisionContext` without starting apps, without the admin server) | provisions every module | **(a)** opens every configured log writer: `os.MkdirAll` of the log directory, `OpenFile(O_CREATE)`, and `Chmod` of an existing log file to the configured mode [S2 `filewriter.go`]; **(b)** the PKI app (used by `tls internal`, local names, `local_certs`) generates and **stores a new root and intermediate CA key** in storage when none exists [S2 `caddypki/ca.go` `loadOrGenRoot`/`genRoot`]; **(c)** manually loaded certificates (`tls cert key`) are cached with **OCSP stapling: a network request to the certificate's OCSP responder and a write of the staple to storage** unless stapling is disabled [S2 `tls.go` → S3 `stapleOCSP`]; **(d)** `reverse_proxy` with active health checks starts a goroutine that **immediately sends requests to the upstreams** until the validation context is cancelled [S2 `reverseproxy.go`, `healthchecks.go`]; **(e)** storage = `$XDG_DATA_HOME/caddy`, else `$HOME/.local/share/caddy`, else **`./caddy` relative to the working directory** [S2 `storage.go`] — so a root validator with Sinter's baseline environment writes under root's home or the working directory, not the daemon's storage |
| ACME issuance | — | **not** in validate: issuance starts in the TLS app's `Start` (`t.Manage`) and on-demand at handshakes [S2 `tls.go`]; `Validate` never calls `Start` [S2] |

Conclusion: **`caddy validate` is not a side-effect-free check**: it can
write files outside any staged tree, create CA private keys, and contact
the network. This differs from `nginx -t` (P3) and is the main reason for
the validator choice in §11.3.

### 2.3 Reload and the admin API

- `caddy reload --config F [--force] [--address A]` adapts F and sends
  `POST /load` to the admin endpoint; the address is `--address`, else the
  `admin` listen of **the new config file**, else `DefaultAdminListen`
  (`localhost:2019`, overridable by the `CADDY_ADMIN` environment variable)
  [S2 `cmdReload`, `DetermineAdminAPIAddress`, `admin.go`].
- `AdminAPIRequest` returns an error for HTTP status ≥ 400, so the CLI exit
  status reflects a failed load [S2].
- `/load` is **transactional**: the new config is provisioned and all apps
  started; if any step fails, the new context is cancelled, the old config
  keeps running and the raw-config state is restored [S2 `changeConfig`,
  `unsyncedDecodeAndRun`, `run`]; documentation says the active config keeps
  running [S8]. An unchanged config is a no-op unless `--force`
  (`Cache-Control: must-revalidate`) [S2].
- After a successful load the daemon **writes the loaded JSON to
  `autosave.json`** in its config directory (`$XDG_CONFIG_HOME/caddy`, else
  `$HOME/.config/caddy`) unless `persist_config off` [S2]. `caddy run
  --resume` starts from that file instead of the Caddyfile [S2, S10].
- systemd notification: `RELOADING=1`, then on error `STATUS=<error>`, then
  `READY=1` [S2 `notify`, `Load`]. `STATUS` is not cleared on a later
  success [I from code: no `STATUS=` on success], so `StatusText` alone is
  not a reliable probe.
- Admin endpoint security [S2 `admin.go`]: default TCP `localhost:2019`
  with **no authentication**; Host header checked for non-wildcard TCP
  listeners; Origin checked when `enforce_origin` is set or the request
  carries `Origin`/`Sec-Fetch-Mode`; for unix sockets Host/Origin are not
  enforced (file permissions apply); `admin off` disables it, so reloads
  become impossible without a restart [S7]. A local unprivileged process can
  therefore replace the configuration of a default-configured Caddy
  [I from code; well-known upstream position].

### 2.4 Automatic HTTPS and ACME [S6, S7]

- Activated for every site with a qualifying host name unless the address
  is `http://`, the site only listens on the HTTP port, certificates are
  loaded manually for that name, or `auto_https off|disable_certs` is set.
- Public names → public ACME (default Let's Encrypt, ZeroSSL fallback;
  Caddy switches to the Let's Encrypt staging endpoint during retries);
  `localhost`, `*.localhost`, `.local`, `.internal`, `.home.arpa`, IP
  addresses → Caddy's local CA.
- Issuance runs **in the background** after the config starts; sites may
  serve before certificates exist; on-demand TLS obtains certificates at the
  first handshake. Retries: once, then other challenges, then other issuers,
  then exponential backoff up to one day for up to 30 days; internal limit
  10 attempts per account per 10 s; a config change aborts in-flight tasks.
- The local CA root is installed into system trust stores on first use
  unless `skip_install_trust` / `install_trust: false` (this runs in the PKI
  app's `Start` [S2]).
- HTTP→HTTPS redirects are added automatically when automatic HTTPS is
  active (`auto_https disable_redirects` turns them off globally).
- Storage holds certificates, private keys, ACME account data, OCSP
  staples, the local CA (`pki/authorities/local`) and ECH configs; it "is
  not a cache" and must stay persistent [S6, S9].

### 2.5 Packaging facts [P]

| Package | Unit `ExecStart` / `ExecReload` | Default Caddyfile | Notes |
|---|---|---|---|
| Upstream `dist` (Cloudsmith deb, COPR rpm; the Debian/Ubuntu archive 2.6.2 package installs the `dist` files of its own source version [S17], whose exact contents were not checked [I]) | `caddy run --environ --config /etc/caddy/Caddyfile` / `caddy reload --config /etc/caddy/Caddyfile --force`; `User=caddy`, `Type=notify`, `ProtectSystem=full`, `PrivateTmp=true`, `AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE` | `:80 { root * /usr/share/caddy; file_server }`, **no import line** | `caddy-api.service` = `caddy run --environ --resume` (no config file). Debian postinst creates user `caddy` (home `/var/lib/caddy`), `/var/log/caddy`, and **enables and starts** `caddy.service` on install |
| EPEL 10 (2.10.2) | adds `ExecStartPre=/usr/bin/caddy validate --config /etc/caddy/Caddyfile`; `ExecReload` **without `--force`**; `ProtectHome=true` | `http:// { ... }` + **`import Caddyfile.d/*.caddyfile`**; `/etc/caddy/Caddyfile.d` exists (0755) | sysusers: `caddy` home `/var/lib/caddy` (0750 caddy:caddy); 9 distribution patches incl. "disable commands that can alter the binary" and admin `Sec-Fetch-Mode` rejection |
| EPEL 9 (2.6.4) | as EPEL 10 but `CAP_NET_BIND_SERVICE` only, `LimitNPROC=512` | same import layout | old (2023 upstream line) |
| SELinux scriptlets (EPEL and COPR `%post`) | — | — | `semanage fcontext`: `/usr/bin/caddy` → `httpd_exec_t`, `/usr/share/caddy` → `httpd_sys_content_t`, `/etc/caddy(/.*)?` → `httpd_config_t`, `/var/lib/caddy(/.*)?` → `httpd_var_lib_t`, COPR also `/var/log/caddy(/.*)?` → `httpd_log_t`; `semanage port` adds `http_port_t` for **udp 80, udp 443 and tcp 2019**; **`setsebool -P httpd_can_network_connect on`** (and `off` on removal) — a host-wide boolean that also affects Apache/Nginx; all scriptlets are skipped silently when `semanage`/`getsebool` are not installed |

Consequences: the packaged daemon runs as `caddy` with storage
`/var/lib/caddy/.local/share/caddy` and autosave
`/var/lib/caddy/.config/caddy/autosave.json` [I from S2 + S10/S11: HOME of
the `caddy` user, no `XDG_*` in the units]; on EL with the scriptlets
applied it runs in the `httpd_t` domain [I]; without `semanage` it runs
unconfined [I].

## 3. Initial feature set (Owner §6.3)

| Feature | Initial (P4b) | How (reuse first) | Future |
|---|---|---|---|
| Package | yes | expansion part `package caddy` (P1) — repository setup stays the recipe's job: `dnf_repository` (EL, `gpgcheck=1` enforced) or `file` resources for an apt keyring + deb822 source (Ubuntu) | a typed apt repository resource (not Caddy-specific) |
| Service | yes | expansion part `service caddy` (enabled, started) | `caddy-api.service` (API mode) — refused |
| Caddyfile management | yes, **Sinter-owned site files only** (M1) + one `import` line when the layout lacks it (M2) | P2 pipeline; M2 via built-in `file_merge merge: line` | editing existing site blocks (needs a Caddyfile block editor) |
| Sites / virtual hosts | yes: `caddy.site`, one file per site, 1–16 addresses | Core renderer `render.caddyfile@1` | — |
| Static files | yes: `root` (`path_under web_root`) + `file_server` (no `browse` by default) | renderer | `browse` with high-risk lint; `templates` |
| Reverse proxy | yes: `http://<name or IP>:<port>` upstreams, ≤ 8, optional path routes | renderer | HTTPS upstreams, load-balancing policies, active health checks (they cause network traffic at validate, §2.2 (d)) |
| HTTP→HTTPS redirect | yes: Caddy's automatic redirect for HTTPS sites; explicit `redirect` routes (typed target, 301/302/307/308) | renderer | per-site disable (Caddy only offers a global option) |
| Automatic HTTPS | yes, **only with an explicit `tls.mode`** (no implicit public ACME), single explicit issuer | renderer + §9 rules | DNS challenge modules (non-standard; separate candidate) |
| Existing certificate / key | yes: `tls.mode: files`, paths under the TLS root; key content from age through a built-in `file` (sensitive) | built-in `file` + renderer | certificate folder loader |
| import / snippet | not rendered by Sinter; **observed** in unmanaged files by the include scanner (§11.2) | Core Caddyfile tokenizer | Sinter-owned snippet files |
| Access log | yes: `log` to the default writer (stderr → journal) | renderer | file writer under the log root (needs a precheck: validate/daemon create and chmod files, §2.2 (a)) |
| Validation | yes: `caddy adapt` on the staged tree (§11.3), plus Core prechecks | P2 validator class + new profile template | sandboxed `caddy validate` (§11.3 option V-B) |
| Safe reload | yes: `systemctl reload caddy` (fixed unit), only when a file definitely changed | P2 handler (§18 dedup unchanged) | — |
| Effect confirmation | yes: new probe kind `caddy_load` (§11.5) | P2 probe framework + new kind | TLS issuance status as an audit facet (§9.5) |
| Recovery | report-only by default; pre-image restore **only with OD-P4** (recommended precondition, §16.2) | P2 §6.3 step 11 | — |
| plan / apply / audit | yes: unified diff of Sinter-owned files, validator/handler/probe ids, "validated at apply"; audit compares bytes and metadata; no Caddy command runs in plan or audit | P2 | — |
| Idempotency | yes: equal bytes and metadata → nothing runs (§6.3 step 2) | P2 | — |
| discover | **no** (future, §10.5) | — | discover D3 data |

## 4. Approach: (a) structured config → Caddyfile vs (b) managing existing Caddyfiles

| Criterion | (a) Sinter renders its own site files from typed fields (M1 + M2) | (b) Sinter manages an existing Caddyfile as a whole (M4, opaque content from the recipe) |
|---|---|---|
| Parser needed | none for the content Sinter writes (Core renders); a **tokenizer** for the include scanner only (no semantic parser) | none for writing, but every safety rule (admin, storage, `acme_ca`, exec-like modules, roots) would need a full Caddyfile→JSON understanding or a run of `caddy adapt` with JSON inspection |
| Content boundary (foundation R2 H-1, platform §6.1) | kept: closed directive set, typed values | broken: free text is a general config channel; equivalent to a `file` resource |
| Existing configuration | untouched (only one `import` line may be appended to the main file, byte-for-byte preservation by `file_merge`) | replaced; unmanaged lines removed unless the recipe copies them; needs `exclusive: true` and full diff (OD-P7 pattern) |
| Admin/global options | structurally out of reach (site files cannot contain global options; Core never renders them) | reachable; a typo can move the admin endpoint (§8.2) or the storage |
| Reuse | Nginx/Apache M1 pattern, P2 tree validation | `file` + `validate` already does this today on the CLI (F-1 rules apply) |
| Recommendation | **adopt** | not in P4b; users who need it keep using `file`/`template` with the existing `validate` on the CLI |

## 5. Resource names and schema (consistent with `nginx.site` / `apache.vhost`)

Plugin id `caddy`, version `0.1.0`, format 2,
`requires_core = ["publish@1", "render.caddyfile@1", "probe.caddy_load@1",
"expand@2", "describe@1", "fields@1", "os_profile@1"]`.

Type **`caddy.site`** (M1: `{os.paths.site_dir}/sinter-<name>.caddyfile`,
for example `/etc/caddy/Caddyfile.d/sinter-docs.caddyfile`):

| Field | Kind | Notes |
|---|---|---|
| `name` | `name` (≤ 64) | file stem |
| `addresses` | `list<caddy.address>` 1–16 | `{host, port?, scheme?}`: `host` = DNS name (leftmost single `*` allowed), IPv4/IPv6 literal, or empty (all hosts); `scheme` ∈ `http`, `https`; `port` = `port_single`. Duplicate addresses across Sinter files refused by Core; across unmanaged files caught by the validator ("ambiguous site definition") |
| `tls` | struct, **required when any address qualifies for automatic HTTPS** (§9.1) | `mode` ∈ `acme`, `internal`, `files`, `none`; `acme: {ca, email?}` with `ca` ∈ `letsencrypt`, `letsencrypt_staging`, `local` (`local` needs `ca_url` = `https://127.0.0.1:<port>/…` or `https://[::1]:<port>/…` or `https://localhost:<port>/…` and `ca_root` path under the TLS root); `files: {cert, key}` = `path_under tls_root`; `none` = HTTP only (every address must then be `http` or carry a non-TLS port) |
| `root` | `path_under web_root`, optional | refused when it equals or contains the TLS root, the Caddy storage root, `/etc`, `/` or the Sinter plugin root (§10.3) |
| `file_server` | `bool`, default false | `browse` not available initially |
| `proxy` | struct, optional | `upstreams: list<"http://<dns|ip>:<port>">` 1–8; `headers_up`/`headers_down` not initially |
| `routes` | `list<caddy.route>` ≤ 16 | `{path, strip_prefix?, action}`: `path` matches `^/[A-Za-z0-9._~/-]*\*?$`; `action` ∈ `files`, `proxy`, `redirect {to, status}`, `respond {status}` (no body text initially) |
| `encode` | `list<enum gzip,zstd>` | — |
| `log` | `bool`, default false | `log` with the default writer only |
| `state` | `enum present,absent`, default `present` | `absent` removes only the Sinter-owned file |

Rendered example (Core output, `caddy fmt` canonical form, so the adapter
prints no "not formatted" warning):

```caddyfile
# Managed by Sinter: caddy.site "docs". Local edits are overwritten.
docs.example.org {
	tls {
		issuer acme {
			dir https://acme-staging-v02.api.letsencrypt.org/directory
		}
	}
	root * /srv/www/docs
	file_server
	encode zstd gzip
	log
}
```

**Refused** in `caddy.site` (cannot be expressed by the schema, and the
renderer has no code for them): global options; `import`; snippets;
`{$VAR}` and `{env.*}` placeholders in any value; `on_demand`; `tls { dns
… }` and any DNS provider; `acme_server` (turns Caddy into a CA);
`php_fastcgi` and `transport fastcgi`; `templates`; `metrics`;
`forward_auth`; `basic_auth`; `file_server browse`; `request_body`
overrides; `exec` and any non-standard module. Expansion parts (via
`expand@2`, §16.1): `package caddy`, `service caddy` (`enabled: true`,
`state: started`), `directory {os.paths.site_dir}` (M2 layouts only),
`file_merge` line `import Caddyfile.d/*.caddyfile` into the main file (M2
layouts only).

No second type in P4b. A separate `caddy.global` type is deliberately not
offered (§8.3: Sinter does not change existing admin/global configuration).

## 6. Plugin-specific vs Core

| Piece | Where | Shared with |
|---|---|---|
| Plugin file (types, fields, docs EN/JA, examples) | `plugins/` data, first-party registry | — |
| OS profiles (paths, unit, package, validator/handler templates, layout kind M1/M2, measured version ranges, live-read include roots) | registry data | Nginx/Apache pattern |
| `render.caddyfile@1` (closed directive set, canonical formatting) | Core | — (product renderer, like `render.nginx`) |
| Caddyfile tokenizer for the include scanner (quotes, backticks, escapes, heredocs, comments, `{$…}`, braces) | Core, `src/plugin/include.rs` as a third dialect beside Block and Line | P2 include scanner |
| Staged tree, staging, publish order, re-check, pre-image, label check, leftovers | Core P2, unchanged | Nginx, Apache, Samba, Squid |
| Validator channel | Core P2, unchanged (exit status only) | all |
| Probe kind `caddy_load` | Core (new `ProbeKind`, new fixed argv shapes) | probe framework of P2 |
| Prechecks: unit shape, `caddy-api` refusal, admin listener, standard-modules-only binary, version range, global-option conflicts | Core, data-driven from the profile | some reusable for Apache (unit shape) |
| TLS key/cert files | built-in `file` (sensitive, age) | all web plugins |
| Repository setup | built-in `dnf_repository` / `file` (recipe) | all plugins |

## 7. Recipe examples (EN / JA)

All examples are **design examples**: the `caddy` plugin does not exist
yet. Lines marked `FUTURE` use syntax that is not implemented on
`work/v1.18.0` today.

### 7.1 Static site / 静的サイト

EN: serves `/srv/www/docs` over HTTP only (no certificate, no ACME).
JA: `/srv/www/docs` を HTTP だけで配信する（証明書も ACME も使わない）。

```yaml
version: 1
plugins:
  - { id: caddy, version: 0.1.0 }
resources:
  - id: docs
    type: caddy.site
    with:
      name: docs
      addresses: [{ host: docs.example.org, scheme: http }]
      tls: { mode: none }
      root: /srv/www/docs
      file_server: true
```

### 7.2 Reverse proxy to an internal application / 内部アプリへのリバースプロキシ

EN: HTTPS with Caddy's local CA (`internal`), proxying to an application on
the same host. No external network use.
JA: Caddy のローカル CA（`internal`）で HTTPS にし、同じホストのアプリへ転送する。外部への通信はない。

```yaml
  - id: app
    type: caddy.site
    with:
      name: app
      addresses: [{ host: app.internal }]
      tls: { mode: internal }
      proxy: { upstreams: ["http://127.0.0.1:8080"] }
      log: true
```

Note: with `internal`, the local CA root is created in storage on first
use and Caddy tries to install it into the system trust store (§2.4); the
plan states both. Skipping trust-store installation is a global option
(`skip_install_trust`), which Sinter does not set (§8.3).

### 7.3 Multiple domains / 複数のドメイン

EN: one site file for two names; a redirect route sends one path to a new
location.
JA: 2 つの名前を 1 つのサイトファイルで扱い、1 つのパスを別の場所へ転送する。

```yaml
  - id: shop
    type: caddy.site
    with:
      name: shop
      addresses: [{ host: shop.example.org }, { host: www.shop.example.org }]
      tls: { mode: acme, acme: { ca: letsencrypt_staging } }
      root: /srv/www/shop
      file_server: true
      routes:
        - { path: "/old/*", action: { redirect: { to: "https://shop.example.org/new/", status: 308 } } }
```

### 7.4 Automatic HTTPS site (public CA) / 自動 HTTPS のサイト（公開 CA）

EN: production issuance from Let's Encrypt. `ca: letsencrypt` must be
written explicitly; the plan lists the names that apply would expose to a
public CA, and the resource is class high. Not used in any Sinter test.
JA: Let's Encrypt の本番で発行する。`ca: letsencrypt` は明示が必須。plan は公開 CA に出す名前を一覧にし、資源は class high になる。Sinter の試験では使わない。

```yaml
  - id: www
    type: caddy.site
    with:
      name: www
      addresses: [{ host: www.example.org }]
      tls: { mode: acme, acme: { ca: letsencrypt, email: hostmaster@example.org } }
      root: /srv/www/www
      file_server: true
```

### 7.5 Existing certificate / 既存の証明書を使うサイト

EN: certificate and key provided by the operator; the key arrives from age
through a sensitive built-in `file`, mode 0640 `root:caddy`; Caddy does
not manage this name. Caddy still fetches an OCSP staple for a certificate
that names an OCSP responder (§9.4).
JA: 証明書と鍵は運用者が用意する。鍵は age から sensitive な `file` で配置する（0640 `root:caddy`）。この名前の証明書は Caddy が管理しない。証明書に OCSP の応答者があれば、Caddy は OCSP の staple を取りに行く（§9.4）。

```yaml
  - id: tls_key
    type: file
    sensitive: true
    with:
      path: /etc/caddy/tls/intra.key
      content: { secret: secrets/intra.key.age }
      owner: root
      group: caddy
      mode: "0640"
  - id: tls_cert
    type: file
    with: { path: /etc/caddy/tls/intra.crt, source: tls/intra.crt, owner: root, group: caddy, mode: "0644" }
  - id: intra
    type: caddy.site
    depends_on: [tls_key, tls_cert]
    with:
      name: intra
      addresses: [{ host: intra.example.org }]
      tls: { mode: files, files: { cert: /etc/caddy/tls/intra.crt, key: /etc/caddy/tls/intra.key } }
      proxy: { upstreams: ["http://127.0.0.1:9000"] }
```

### 7.6 stg / prod with variables / 変数による stg と prod

EN: **FUTURE.** Two blockers today: (1) P1 provisional constraint 2
refuses `{{ }}` in the values of a plugin resource of an expansion type
(`plugin-platform.md` §15.2); (2) the V1 `environments` / `--env` syntax
is being implemented (V1 approved 2026-12-05) and not yet merged.
JA: **FUTURE。** 今は 2 つの理由で書けない。(1) 展開型の plugin 資源の値の `{{ }}` は P1 の暫定制約 2 で拒否される。(2) V1 の `environments` と `--env` は実装中で、まだ統合されていない。

```yaml
# FUTURE (needs V1 merged and P1 constraint 2 lifted by an Owner decision)
# sinter.yaml: environments: { names: [stg, prod], bind: { stg: {...}, prod: {...} } }
# environments/stg.yml:  vars: { site_host: www.stg.example.org, acme_ca: letsencrypt_staging }
# environments/prod.yml: vars: { site_host: www.example.org,     acme_ca: letsencrypt }
  - id: www
    type: caddy.site
    with:
      name: www
      addresses: [{ host: "{{ vars.site_host }}" }]                 # FUTURE
      tls: { mode: acme, acme: { ca: "{{ vars.acme_ca }}" } }       # FUTURE
      root: /srv/www/www
      file_server: true
```

Possible today (EN): one recipe per environment (`www-stg.yaml`,
`www-prod.yaml`) applied to that environment's inventory. 今できる方法
（JA）: 環境ごとにレシピを分け（`www-stg.yaml`、`www-prod.yaml`）、その環境の
inventory に適用する。When V1 lands, OD-V8 (b+) also prevents a prod run
from silently taking a stg value; the `acme_ca` choice must never fall back
to production (V1 §5.5: no default environment).

## 8. Admin API safety (Owner §6.4)

### 8.1 Rules

| # | Rule | Mechanism |
|---|---|---|
| A1 | Sinter **never contacts the admin API itself** (no HTTP client, no URL, no socket path from input) | the only reload path is the handler template `systemctl reload -- caddy.service` (OS profile, fixed unit); `caddy reload` runs inside the unit's `ExecReload` |
| A2 | No arbitrary URL or address for reload | no field, template or probe accepts an admin address; `--address` is never passed |
| A3 | Sinter **does not change existing admin configuration** | site files cannot contain global options (structural); M2 appends one `import` line at the end of the main file and preserves every other byte (`file_merge`); a candidate whose main file differs from the live one in anything but that line is refused by Core |
| A4 | The admin endpoint must not be exposed | precheck before apply: the main file's global options are tokenized; `admin` with a non-loopback TCP address, a wildcard, or `remote` → resource refused (`schema_refused: admin endpoint exposed`); unit `Environment=CADDY_ADMIN=…` read with `systemctl show -p Environment` (captured as **sensitive**, only `CADDY_ADMIN` parsed, everything else discarded) with the same rule; TCP loopback (the package default) → allowed with a warning (any local account can reconfigure Caddy) |
| A5 | The admin listener of the running daemon must be the one the config names | precheck with a Core-fixed read of listening sockets (`ss -H -l -n -p -t -x`, path per OS profile) — the socket for the configured address (default `localhost:2019`) must belong to the unit's `MainPID`; otherwise `reload` could reach a different process or fail → refused (`reload_unknown` risk avoided before any change) |
| A6 | `admin off` | refused in P4b (`os_unsupported: admin endpoint disabled, reload impossible`); a restart-based handler is an Owner decision (OD-C5) because a failed start leaves the service down |
| A7 | API mode | `caddy-api.service` enabled or active, or `caddy.service` whose `ExecStart` contains `--resume` or differs from the profile's allowed shapes → refused (the Caddyfile is not the source of truth there) |
| A8 | Nothing through MCP / Tunnel Apply | existing refusals unchanged (`plugins:` refused by `sinter mcp`; operate policy refuses non-built-in types and origin records; plugin types not in Skills' MCP tool list); no new MCP tool; generated Skill states "CLI only" |

### 8.2 Why A3/A5 matter (from code)

`caddy reload` takes the admin address from the **new** config file
[S2]. If a published file changed `admin`, the reload would be sent to the
new address while the daemon still listens on the old one (failure), or to
an unrelated listener on that address. A3 makes this impossible for
Sinter's own changes; A5 detects an unreloaded manual change.

### 8.3 What Sinter does not do

No edit of `admin`, `storage`, `persist_config`, `auto_https`,
`acme_ca`, `local_certs`, `skip_install_trust`, `email`, `grace_period`;
no `caddy trust`/`untrust`; no `caddy upgrade`/`add-package` (they replace
the binary from the network [S8]; never in any template).

## 9. ACME safety (Owner §6.5)

### 9.1 No issuance from plan, validate or audit

| Step | Runs Caddy? | Can issue? |
|---|---|---|
| plan | no (files read only) | no |
| audit | no | no |
| validator (apply, before publish) | `caddy adapt` only, **never** `--validate` and never `caddy validate` | no: adapt does not provision; even `validate` would not start the TLS app [S2], but it has the other side effects of §2.2 |
| handler (apply, after publish) | `systemctl reload` → `/load` → apps start | **yes, by design**, for `tls.mode: acme` sites only |
| effect probe | HTTP(S) requests to loopback only, never with on-demand configured (§9.3) | no |

Fail-closed rule for unintended public issuance: a site whose address
qualifies for automatic HTTPS (S6 rules, implemented in Core from the
documented list) **must** declare `tls.mode`; otherwise `schema_refused`
before contact. `ca: letsencrypt` (production) is never a default.

### 9.2 Interaction with global options (observed, not changed)

| Global option in the main file | P4b behaviour |
|---|---|
| `auto_https off` or `disable_certs` with a `tls.mode: acme` site | refused (the site would not get the certificate the recipe asks for) |
| `local_certs` with `tls.mode: acme` | refused (NOT VERIFIED which wins; refused until measured) |
| `acme_ca` / `email` | reported in plan; the explicit per-site issuer is rendered (`issuer acme { dir … }`), which is expected to replace the default issuer list for that site, so no ZeroSSL fallback [I; NOT VERIFIED] |
| `on_demand_tls` / `on_demand` anywhere in the tree (token scan) | allowed but noted; TLS probes are not run with SNI names (a handshake could trigger issuance) |

### 9.3 Test environments without public CAs

| Option | Network | What it proves | Cost / approval |
|---|---|---|---|
| `tls internal` (local CA) | none | TLS serving, redirects, storage creation, reload/probe path; not ACME | none beyond the Caddy package |
| Pebble (local ACME server) on loopback, `ca: local` with `ca_url` + `ca_root` | loopback only; HTTP-01 needs the test names resolved to loopback for Pebble (its own resolver option / challenge test server) | the ACME code path (account, order, challenge, issuance, renewal), failure detection | Ubuntu: `pebble` in universe (S14); EL: no package found → binary or container needs its own approval |
| Let's Encrypt staging | public network, real DNS, ports 80/443 reachable | real CA interop | **not approved**; not part of acceptance |
| Network isolation (combined with the above) | hypervisor-level no egress route for the test VM; nftables output counter for `meta skuid caddy` on tcp/80,443 and udp/53,443 | proves "no unintended egress" (counter = 0) | local VMs only |

Recommendation: acceptance uses `tls internal` + network isolation on all
labels; Pebble on Ubuntu labels once the Owner approves the package; LE
staging and production are outside Sinter's tests.

### 9.4 Egress that is not ACME

From code (§2.2): OCSP stapling for manually loaded certificates contacts
the responder named in the certificate (at validate and at load); active
health checks contact upstreams; the local CA's trust-store install is
local. P4b renders no active health checks; for `tls.mode: files` the plan
says "Caddy may contact the OCSP responder named in the certificate"
(disabling stapling is a global option Sinter does not set).

### 9.5 Detecting issuance and renewal failure

- Issuance is asynchronous [S6]: the reload succeeding does not mean a
  certificate exists. Apply reports `tls: pending` for `acme` sites; it is
  never part of the probe's success decision.
- Audit facet `tls_status` (read-only, Core-fixed): reads the **public**
  certificate file for each managed name from the daemon's storage
  (`<storage>/certificates/<issuer-dir>/<name>/<name>.crt`, storage root
  from the profile + unit user's home, refused when the `storage` global
  option is set), parses validity in Core, reports `present`, `missing`,
  `expiring` (< 1/3 of lifetime left, Caddy normally renews earlier) or
  `unknown`. Never reads `.key` or `.json` files. Implementation can be a
  later step (estimate in §14).
- Journal-based detection (`tls.obtain` errors) is FUTURE (log parsing of
  unbounded text is out of scope for P4b).

### 9.6 Rate-limit protection

Sinter never retries a handler (runner never re-executes, TP-23/24); the
handler runs only when a file definitely changed (idempotent re-runs do not
reload); no `--force` is added by Sinter (the upstream unit has it, EPEL
does not); acceptance never uses a public CA. Caddy's own backoff and the
10-per-10 s account limit stay in force [S6]. A config change aborts
in-flight ACME tasks [S6], so repeated applies during a pending issuance
restart attempts: the plan warns when an `acme` site's file changes while
its certificate is not `present`.

### 9.7 Production CA vs tests

Production issuance happens only on a host where the operator applies a
recipe with `ca: letsencrypt`; it is class high (approval-signature rules
if plugins ever pass the tunnel, which they do not in v1.18.0). Tests:
`internal` or `local` only, on isolated VMs; a test recipe containing
`letsencrypt` or `letsencrypt_staging` is refused by the acceptance
harness's own lint.

## 10. Secrets (Owner §6.6)

| Secret | Where it lives | Sinter rule |
|---|---|---|
| TLS private key (`tls.mode: files`) | file under the TLS root | delivered only by a sensitive built-in `file` with `content: {secret: …age}`; plan shows path + "content withheld"; never in argv, provenance, records or MCP; `caddy.site` holds only the path |
| Caddy-managed certificate keys, ACME account keys, local CA keys, OCSP staples | Caddy storage | **never read, diffed, copied, backed up, collected, moved or deleted**; storage is outside every Sinter root; `root` may not cover it; `state: absent` removes only the Sinter-owned site file; no "reinitialise storage" operation exists |
| DNS provider tokens | — | not supported (no DNS modules in standard builds); `{$VAR}`/`{env.*}` refused in Sinter-owned files |
| `caddy adapt` stdout | validator output | may contain secrets from unmanaged files (resolved `{$VAR}`, hashed `basic_auth` credentials) → captured, size-limited, discarded; only exit status and a Core summary are kept (P2 TP-31 rule) |
| `autosave.json` | daemon config directory | treated as sensitive if ever read (FUTURE divergence check, §11.7); never shown, never digested in reports |
| Unit `Environment=` | systemd | captured as sensitive, only `CADDY_ADMIN` parsed (A4) |
| ACME `email` | site file | not a secret; personal data → examples use role addresses at reserved domains |

### 10.1 age integration

Today: `content: {secret: …}` for the key file (existing). V3 secret
variables are a v1.19.0 candidate; a future `caddy.site` field of kind
`secret` is not needed because the key never enters the site file.

### 10.2 Logs, audit, plan diff, provenance

Site files contain no secrets by construction (schema), so their diff is
shown; key files are withheld (§31). The validator's and handler's
stdout/stderr are captured and redacted as in P2.

### 10.3 Exposure through the web server

`root` (and route `files`) refused when it equals or contains the TLS
root, the storage root, `/etc`, `/var/lib/caddy`, `/root`, `/` or the
Sinter plugin root; `browse` not offered. This prevents serving key files.

### 10.4 Never delete or reinitialise certificate storage

No template, part or probe can write below the storage root; the label
check and leftovers rules apply only to Sinter-owned paths; uninstalling
the package is the operator's decision (package removal does not delete
`/var/lib/caddy` [I]).

### 10.5 Future discover (consistent with `discover-enroll-and-secrets.md`)

Proposed classes: Caddy-managed certificate keys and ACME account keys →
`never` (Caddy re-obtains them; collection would move account
credentials); local CA root/intermediate keys → `never` (a trust anchor:
anyone holding it can impersonate every site trusting it); operator keys
for `tls.mode: files` → `tls_private_key`, collectable in S1 only from the
two TLS key directories, `/etc/caddy/tls` depends on OD-DSC-15. Site files
→ ordinary configuration (discover D3 data after P4b).

## 11. Publication and effect confirmation on the P2 base (Owner §6.7)

### 11.1 Layouts

| Layout | Detected by | Sinter owns |
|---|---|---|
| **M1** (EPEL 9/10): main file already has exactly one top-level `import Caddyfile.d/*.caddyfile` | include scanner on the live main file | `Caddyfile.d/sinter-<name>.caddyfile` |
| **M2** (upstream dist: Cloudsmith, COPR, Debian/Ubuntu archive): no such import | same | the site files + `directory /etc/caddy/Caddyfile.d` + one appended `import Caddyfile.d/*.caddyfile` line (`file_merge line`) |
| anything else (two matching imports, import in a site block, glob with a second wildcard, import argument with placeholders) | scanner | refused (`path_refused`) |

Publication order (P2 step 8): site files first, the main-file import line
last, so the daemon never sees an import of a missing directory.

### 11.2 Staged tree and whole-config validation (incl. imports)

- Tree (P2 §6.4): `.sinter-vtree.X` under `/etc/caddy`; copy of the main
  file with the managed import rewritten by Core's Caddyfile dialect to the
  tree's `Caddyfile.d`; the tree's `Caddyfile.d` holds every unmanaged file
  of the live directory that the import glob matches (Caddy's dot rule) plus
  the candidates. Because Caddy resolves relative imports against the
  importing file's directory [S2], the copied main file resolves into the
  tree, as with Nginx's `-c` (measured for Nginx, **NOT VERIFIED** for
  Caddy).
- **Nested imports** inside mirrored unmanaged files: the scanner is
  applied to every mirrored file (P2 scans the main file only — change
  §16.1 C-2); a relative import that leaves the mirrored directories, or an
  absolute import outside a live-read include root of the profile, refuses
  validation (`path_refused`), never "no include".
- `{$VAR}` anywhere in the tree → refused (`schema_refused:
  env_placeholder`), because the validator runs with the baseline
  environment while the daemon adapts with the unit's environment, so the
  validation would test a different config (fail closed; FUTURE: pass the
  observed unit environment).
- Placement (P2 §6.8): `*.caddyfile` with Caddy's dot rule cannot match
  `.sinter-*`; P2's stricter matcher (wildcards match dot names) also
  refuses `?*`-style patterns that Caddy would let match a staging
  directory [S2 rule].

### 11.3 Validator choice

| Option | Command (profile template) | Side effects | Coverage |
|---|---|---|---|
| **V-A (recommended)** | `/usr/bin/caddy adapt --config {staged_root_conf} --adapter caddyfile` | none found [S2; adapter internals I] | syntax, unknown directives, import resolution, snippet collisions, ambiguous sites; **not** module provisioning (missing cert files, bind) [S8] |
| V-B | `unshare --net` + drop to the `caddy` user + `XDG_DATA_HOME`/`XDG_CONFIG_HOME`/`HOME` inside the tree, then `caddy validate` | still opens/creates/chmods configured log files and writes to an explicit `storage`; needs an environment and a privilege drop in a template (new to the A-03 model) | adds provisioning errors |
| V-C | no validator | — | nothing before publish |

V-A + Core prechecks (certificate/key files exist and are readable by the
`caddy` user through the dependency on their `file` resources; port SELinux
labels as P3 Nginx) + the **transactional reload** (§2.3) covers what V-A
misses: a provisioning failure makes `systemctl reload` fail with the old
configuration still running [S2]. The cost is the disk/runtime divergence
of §11.6, which is why OD-P4 is a precondition (§16.2).

### 11.4 Unmanaged configuration protection, symlinks, TOCTOU

Unchanged from P2: held-descriptor reads with final-symlink refusal and
size cap; Sinter writes only Sinter-owned names; hard links: publication
by `rename` gives the live name a new inode and never writes through
another link (P2 behaviour), but P2 does not refuse a target with
`nlink > 1` (only the controller-side plugin root checks `nlink`,
`src/plugin/protect.rs`), so a hard-linked Sinter-owned file would leave
the other link with the old bytes silently — P4b adds an `nlink == 1`
precheck for Sinter-owned names (open item for the review); stat re-check before publish
(`observe_failed` if someone changed a file); traversal impossible (names
are Core-built, `path_under` roots); M2 line edit preserves bytes.

### 11.5 Reload only on change, and the effect probe `caddy_load`

Handler: `systemctl reload -- caddy.service`, deduplicated, only when a
file definitely changed (P2/§18). Probe (new kind, Core-fixed read-only
argv, §6.7 style):

1. **Before** the handler: `systemctl show caddy.service -p MainPID -p
   ActiveState -p SubState -p NRestarts` (strict parse).
2. **Handler exit status** is a decision input for Caddy (unlike Nginx T6):
   non-zero → `reload_failed`, and the result states "the previous
   configuration is still running; the published files are not loaded"
   [S2 transactional `/load`; NOT VERIFIED on a host].
3. **After**: same `systemctl show`; `MainPID` unchanged, `ActiveState=active`,
   `NRestarts` unchanged → otherwise `reload_failed` (restart or crash).
4. **Listen check**: every port the candidate declares is a listening socket
   of `MainPID` (`ss` read, OS-profile path) → otherwise
   `reload_not_effective`.
5. **HTTP check** (when the site declares an HTTP address): `curl` fixed
   argv to `127.0.0.1`/`::1` with `--resolve <host>:<port>:<loopback>`,
   `--noproxy '*'`, no redirects followed, `--max-time 5`, status only;
   expected: the site's first route behaviour (redirect status for HTTPS
   sites, 2xx/3xx/4xx class as declared). A tool missing on the host →
   criterion undecided → `reload_unknown` (P2 rule: undecided never
   becomes success).
6. **TLS check** (`files` mode only): `openssl s_client -connect
   <loopback>:<port> -servername <host>` with stdin closed; Core parses the
   presented leaf certificate and compares its SHA-256 with the managed
   certificate file → mismatch `reload_not_effective`. For `acme`/`internal`
   the TLS check is informational (`tls: pending|present`), never success
   by itself, and skipped when on-demand TLS is configured (§9.2).

### 11.6 Recovery, and recovery never turning failure into success

- Default (today's §36 + P2 §6.3 step 11): report `reload_failed`, restore
  nothing, list the files; **the result must also say that the on-disk
  configuration now differs from the running one and that the next restart
  or boot loads the new files** (on EPEL the unit's `ExecStartPre=caddy
  validate` would then block the start if provisioning fails) — see finding
  F-C1 (§16.3).
- With OD-P4: restore the pre-image bytes and metadata via `fsstage.sh`
  (validated again with V-A), reload, probe again. The result stays
  `failed` with reason `restored`; an unverifiable restore is
  `restore_unknown`. For Caddy the restore reload is expected to be a no-op
  for the running config (it never left the old config) but re-establishes
  disk = runtime; it must still pass the probe.
- Recovery never converts the original failure into success (P2 rule,
  unchanged).

### 11.7 Admin-API transactional state vs disk state

| Divergence | Cause | P4b handling |
|---|---|---|
| runtime old, disk new | Sinter's reload failed | §11.6 (OD-P4 restore, else explicit warning) |
| runtime ≠ disk before apply | someone used the admin API (`POST /config/…`), or edited files without reloading | Caddy's reload replaces the runtime with the disk config, silently dropping API changes. P4b: plan notes "runtime changes made through the API are replaced"; **FUTURE detector**: compare the daemon's `autosave.json` (read as sensitive, held descriptor) with the adapted live config as JSON values; differ → refuse (`runtime_diverged`); `persist_config off` or unreadable → noted as NOT VERIFIED. Needs measurement that both JSON values are equal for an unchanged config |
| restart loads something else | `--resume`/`caddy-api.service` | refused (A7) |

Acceptance includes a restart-consistency test (§13, R-12): after every
successful apply, a test-only `systemctl restart caddy` must serve exactly
the same responses.

## 12. OS / architecture support (Owner §6.8 prerequisite)

Policy: a label is supported only with a package source that exists, is
signed, is enabled without disabling signature checks and without
`curl | bash`, and whose Caddy version is in the profile's **measured**
range. Upstream supports only the latest 2.x [S4]; distribution packages
(EPEL) carry their own backports [S11]. Unavailable = not supported.

| Label | Arch | Source (repository, signing) | Version on 2026-12-05 | P4b status |
|---|---|---|---|---|
| Rocky 9 / Alma 9 | x86_64, aarch64 | EPEL 9 (`epel-release`, EPEL key) | 2.6.4-2.el9 | **not supported** (old upstream line, outside a measured range) |
| Rocky 9 / Alma 9 | x86_64, aarch64 | COPR `@caddy/caddy` epel-9 (`dnf_repository` with `gpgcheck=1`, COPR project key, fingerprint S16) | 2.11.9-1 | candidate, needs OD-C3 (trust in COPR) |
| Rocky 10 / Alma 10 | x86_64, aarch64 | EPEL 10 | 2.10.2-9.el10_3 | **candidate (primary)**; per-minor EPEL 10 availability NOT VERIFIED |
| Rocky 10 / Alma 10 | x86_64, aarch64 | COPR epel-10 | 2.11.9-1 | candidate, OD-C3 |
| Ubuntu 24.04 | amd64, arm64 | universe | 2.6.2-6ubuntu0.24.04.3 | **not supported** (old line; universe = community maintenance) |
| Ubuntu 26.04 | amd64, arm64 | universe | 2.6.2-14 | **not supported** |
| Ubuntu 24.04 / 26.04 | amd64, arm64 | official Cloudsmith repo (`any-version` suite, keyring via `file` resources with pinned bytes, `signed-by`; fingerprint S15) | 2.11.9 | candidate, OD-C3 (and no typed apt repository resource exists) |
| RHEL 9 / 10 | both | as Rocky/Alma | — | NOT-RUN (no subscription), unsupported until measured |

Notes: Debian/Ubuntu installs start the service on `:80` immediately
(postinst) — before Sinter publishes anything; the plan says so. EPEL/COPR
installs change the host-wide SELinux boolean `httpd_can_network_connect`
(on install, off on removal) — an Owner-visible side effect of the
`package` part (OD-C4). Arch: x86_64 and aarch64 results kept apart;
emulated results never reported as native.

## 13. Acceptance test plan (Owner §6.8)

Environment: local VMs only (Rocky/Alma 10 aarch64 native on the local
Linux VM host, x86_64 on the shared Windows Hyper-V host, Ubuntu labels as
available), SELinux **enforcing** on EL, VM network with **no egress** after
package installation from a local, signature-checked source. Nothing here is
approved yet (Caddy package installs and VMs need a separate approval).

| # | Category | Test | Expected |
|---|---|---|---|
| R-1 | install | package part from the profile's source | signature checked; unit, user, layout as the profile says; precheck passes |
| R-2 | config | static site, reverse proxy, multiple domains, `internal`, `files` (examples §7) | rendered bytes equal golden files; validator exit 0; published; probe effective |
| R-3 | validation failure | candidate with a syntax error / duplicate site / snippet clash | `validation_failed`, live bytes, inode and served responses unchanged |
| R-4 | unmanaged protection | unmanaged files in `Caddyfile.d`, nested relative import, import leaving the mirror, `{$VAR}` | mirrored and validated / refused as specified; unmanaged bytes unchanged |
| R-5 | idempotency | second apply | no file written, no handler, no probe |
| R-6 | reload failure | candidate that adapts but fails provisioning (missing key file; port with a label the daemon may not bind) | `systemctl reload` non-zero, old config serving, `reload_failed` with the divergence note; with OD-P4: restored, re-probed, result still failed |
| R-7 | effect probe | listener/HTTP/TLS criteria, tool missing, `MainPID` change | decisions as §11.5; undecided never success |
| R-8 | no unintended ACME egress | all scenarios with nftables counters for uid `caddy` and hypervisor isolation | counters 0 except the explicit Pebble scenario (loopback only); no `tls.obtain` against a non-local directory in the journal |
| R-9 | secret non-exposure | key file via age, `adapt` output with secrets from an unmanaged file, unit environment with a fake token | no secret byte in plan, records, run JSON, logs, provenance, errors (grep for synthetic marker values) |
| R-10 | admin API not exposed | admin default, unix socket, non-loopback, `remote`, `admin off`, `CADDY_ADMIN` in unit, mismatched listener | allowed-with-warning / allowed / refused / refused / refused / applied rule / refused before change |
| R-11 | SELinux enforcing | labels of new and replaced files (full label), `matchpathcon`, daemon domain observed (`httpd_t` or unconfined, reported), port labels | P2 label rules hold; no `setenforce`, no boolean change by Sinter |
| R-12 | restart consistency | after each successful apply, `systemctl restart caddy` (test step) | identical responses; after R-6 without OD-P4 the documented divergence is observed and recorded |
| R-13 | API mode / resume | `caddy-api.service` enabled; `--resume` drop-in | refused before change |
| R-14 | MCP / Tunnel refusal | recipe with `plugins: [caddy]` through every MCP tool and `sinter_request_apply`; origin-record bypass | refused (existing tests extended with the Caddy plugin id) |
| R-15 | leftovers | killed validator leaves a tree | later apply refused (`path_refused: leftover`); Caddy reload by someone else does not read it |
| R-16 | binary | non-standard modules present (`caddy list-modules` reports any non-standard module), version outside range | refused |

Unit/fixture level (macOS + Linux `cargo test`): tokenizer fuzz and
round-trip of unmanaged bytes, renderer golden files, schema negatives
(every refused directive), placement/dot-rule tests, probe decision tables,
expansion boundary tests (origin records), F-1-style tunnel refusals.

## 14. Effort estimate (person-days, implementation + tests; audits and real-host acceptance separate)

| Item | Estimate |
|---|---|
| Caddy-specific: renderer + schema + lints | 2.5–3.5 |
| Caddy-specific: Caddyfile tokenizer dialect for the include scanner (quotes, backticks, heredocs, `{$…}`), fuzz | 1.5–2 |
| Caddy-specific: OS profiles (EL10 EPEL, COPR, Cloudsmith), prechecks (unit shape, API mode, admin listener, modules, version, global-option conflicts) | 2–3 |
| Caddy-specific: probe kind `caddy_load` (systemctl/ss/curl/openssl shapes and parsers) | 2–2.5 |
| Caddy-specific: fixtures, describe examples, Skill EN/JA, docs | 1.5–2 |
| **Subtotal Caddy-specific** | **9.5–13** |
| P2 reused unchanged: staging, tree, publish order, re-check, pre-image, label check, leftovers, validator channel, reason codes, expansion provenance | 0 |
| P2/P3 changes needed (§16.1): C-1 `expand@2` parts `directory` + `file_merge line` (if P3 adds only package/service substitution) | 1.5–2 |
| C-2 scanner over mirrored files (nested imports) — also useful for Apache | 1–1.5 |
| C-3 second probe kind in the framework (generalisation) | 0.5–1 |
| `tls_status` audit facet (optional in P4b) | 1–1.5 |
| OD-P4 restore (P9 item, if approved; shared by all plugins) | 3–4 (already in the plan as P9) |
| **Total P4b without OD-P4** | **13.5–19** |
| Nginx / Apache impact | no change to their types; P2 changes C-2/C-3 need Nginx regression; Apache benefits from C-2 |
| Independent audit | design review (1 round) + implementation audit (1–2 rounds) |
| Real-host acceptance | 2–4 (local VMs, after package-install approval; R-1…R-16 per label) |
| v1.18.0 impact | +13.5–19 on 92–125.5 (≈ +11 % to +21 % depending on where both ranges fall), plus OD-P4 if made a precondition |

## 15. Nginx / Apache / Caddy: common points and differences

| Aspect | Nginx (P3) | Apache (P4) | Caddy (P4b) |
|---|---|---|---|
| Sinter-owned file | `conf.d/sinter-*.conf` (M1) | EL `conf.d` / Debian `sites-available` + link (M1) | `Caddyfile.d/sinter-*.caddyfile`; M1 on EPEL, **M2** (one import line) on upstream packages |
| Dialect | block | block, server-config level | Caddyfile (blocks + import/snippets, heredocs, env placeholders) |
| Relative include base | dir of `-c` file (measured) | `ServerRoot` (to be measured) | dir of the importing file [S2], NOT VERIFIED on host |
| Validator | `nginx -t -q -c` (no side effects found in PoC) | `httpd -t -f` | `caddy adapt` (no provisioning); `caddy validate` has side effects [S2] |
| Reload | signal (`nginx -s reload`) | graceful restart | `POST /load` through the admin API, in-process, **transactional** [S2] |
| Reload exit status trustworthy? | no (PoC T6) | NOT VERIFIED (parent may exit) | yes for provisioning/start errors [S2], NOT VERIFIED on host |
| Effect probe | `worker_generation` | child generation (to measure) | `caddy_load`: PID/state unchanged + listeners + HTTP/TLS checks |
| Failed reload leaves | old config running, disk new | possibly service stopped | old config running, disk new |
| TLS | operator files | operator files | operator files **or automatic ACME / local CA** (new risk class, §9) |
| Control plane | none | none | **admin API** (local, unauthenticated by default) |
| Runtime state outside config files | none | none | `autosave.json`, storage (certs, ACME accounts, local CA) |
| SELinux | `httpd_t`, policy module | `httpd_t`, policy module | `httpd_t` only if package scriptlets ran (`semanage`), else unconfined [I] |
| OS support | distro packages on all labels | distro packages on all labels | distro packages too old on EL9/Ubuntu; external repos needed (OD-C3) |

## 16. P2 changes, and findings

### 16.1 Changes needed (none is a major P2 redesign)

| Id | Change | Why | Alternative |
|---|---|---|---|
| C-1 | `expand@2` with part types `directory` and `file_merge` (line) | M2 layouts (upstream packages) need the import line and directory | support only M1 (EPEL) layouts in P4b → EL10 EPEL only |
| C-2 | include scanner applied to every mirrored file, not only the main file | Caddy site files may import snippets; Apache may include files from included files | refuse any `import` token in unmanaged mirrored files (simpler, more refusals) |
| C-3 | probe framework with a second `ProbeKind` and new fixed argv shapes | Caddy has no worker generation | — (expected per product; Apache needs the same) |
| C-4 (optional) | validator stdout as structured data (JSON) | defence-in-depth comparison of `admin`/`storage` in adapted JSON | not needed: A3 guarantees it structurally |

### 16.2 OD-P4 as a precondition for Caddy

Because V-A defers provisioning errors to the transactional reload, a
failed reload is an expected outcome for Caddy (missing files, bind
errors), and each one leaves disk ≠ runtime. Recommendation: register the
Caddy plugin only together with the OD-P4 restore, or, if OD-P4 is
rejected, accept explicitly that the result carries the divergence warning
and nothing is restored.

### 16.3 Finding F-C1 (platform level, affects Nginx P3 too; reported, not fixed)

**Evidence:** `plugin-platform.md` §6.3 step 11 (default: report failure,
restore nothing) and §6.6 T6 (nginx: reload exit 0, old config kept
serving, new file on disk); a search of `plugin-platform.md`,
`plugin-threat-model.md`, ADR 0008 and `src/plugin/*.rs` at `acd0e478`
found no statement about what happens at the **next restart or boot**
after `reload_failed` / `reload_not_effective` without restore.
**Impact:** the published but unloaded configuration becomes active at the
next restart/boot (or blocks the start); for Nginx T6-type failures the
service would fail to start or bind the wrong ports later, outside any
Sinter run. **Severity (designer's view):** MEDIUM for availability, no
security boundary crossed. **Suggested handling (not done here):** P3
adds the divergence sentence to the `reload_failed`/`reload_not_effective`
reason text and the threat model gets a row (TP-21 extension); the timing
of OD-P4 should be decided before P3's registration.

### 16.4 Observation O-C1 (packaging, not Sinter)

EPEL and COPR `%post` set `httpd_can_network_connect` on for the whole host
and turn it off on removal [S10, S11]; removing Caddy can therefore break
another web server that relied on the boolean. Sinter's `package` part
would trigger it; plan output must state it (OD-C4).

## 17. Recommendation and Owner decisions

**Recommendation: defer the Caddy implementation to v1.19.0 as its first
priority plugin item; keep this design as the agreed basis.** Reasons:

1. Safe failure handling needs OD-P4 (restore), which is still a P9
   candidate; without it every expected Caddy reload failure leaves
   disk ≠ runtime (§16.2, F-C1).
2. On four of the six acceptance labels only external repositories (COPR,
   Cloudsmith) provide a version in a supportable range; that needs Owner
   trust decisions and, for Ubuntu, repository files written by the recipe
   (no typed apt resource exists).
3. New risk classes (admin API, ACME, storage) need their own design review
   and acceptance work (§13: 16 test groups, Pebble/isolation setup), and
   real-host work needs package-install approval that is not granted.
4. v1.18.0 is already 92–125.5 person-days; P4b adds 13.5–19 (about
   +11 % to +21 %) plus OD-P4.

Re-evaluation: at P4 (Apache) completion and when OD-P4 is decided —
whichever comes first; at the latest at v1.19.0 planning. Nginx, Apache and
the vars items are **not** deferred by this recommendation.

Alternative if the Owner wants Caddy in v1.18.0: a narrowed slice
"P4b-min" = EL10 EPEL only (M1, no C-1), `tls.mode` `none`/`internal`/
`files` only (no ACME), probe without the TLS check for `acme`, OD-P4
approved — about 8–11 person-days + audit + EL10 acceptance.

| Id | Decision requested | Recommendation |
|---|---|---|
| OD-C1 | Caddy in v1.18.0, P4b-min in v1.18.0, or v1.19.0 | v1.19.0 first priority (P4b-min only if OD-P4 is approved and P3/P4 are on schedule) |
| OD-C2 | Make OD-P4 (restore) a precondition for registering Caddy | yes |
| OD-C3 | Package sources: EPEL 10 only, or also COPR `@caddy/caddy` (EL9/EL10) and the official Cloudsmith repository (Ubuntu), with the key fingerprints of S15/S16 verified by the Owner through a second channel | EPEL 10 first; COPR/Cloudsmith only after the Owner verifies the keys |
| OD-C4 | Accept that installing Caddy from EPEL/COPR sets `httpd_can_network_connect` host-wide (shown in plan), or refuse the package part when the boolean is off | accept with a plan warning; never change the boolean from Sinter |
| OD-C5 | `admin off` hosts: refuse (P4b) or allow an explicit restart handler | refuse in the first version |
| OD-C6 | Validator V-A (`caddy adapt`) vs V-B (sandboxed `caddy validate`) | V-A |
| OD-C7 | Production ACME: explicit `ca: letsencrypt` sufficient, or require an extra `allow_public_acme: true` | explicit `ca` + class high is enough; tests never use it |
| OD-C8 | Pebble on Ubuntu labels (universe package) for ACME-path acceptance; EL via binary/container | Ubuntu package after approval; EL deferred |
| OD-C9 | F-C1 handling in P3 (reason text + threat-model row) and timing of OD-P4 | decide before P3 registration |
| OD-C10 | Lifting P1 provisional constraint 2 for environment-specific values (§7.6) | decide with the outputs interface (already open) |

## 18. NOT VERIFIED (design time)

- Relative `import` resolution inside a staged tree on a real host; Caddy's
  dot rule vs P2 placement on real layouts.
- `systemctl reload caddy` exit status on `/load` failure (bind EACCES,
  missing key file) and that the old config keeps serving.
- `caddy adapt` freedom from side effects inside the `httpcaddyfile`
  adapter (only the command path was read).
- Explicit per-site `issuer acme { dir … }` disables ZeroSSL fallback and
  wins over global `local_certs`.
- Equality of `autosave.json` and the adapted live config (FUTURE
  divergence detector).
- Daemon SELinux domain, labels under `/etc/caddy`, port labels for
  non-default ports, behaviour without `semanage` at install time.
- EPEL 10 per-minor availability (10.0–10.x); COPR/Cloudsmith key
  fingerprints through an independent channel.
- Debian/Ubuntu postinst starting the service before configuration
  (from the script, not observed).
- `curl`/`openssl`/`ss` paths and presence per OS label.
