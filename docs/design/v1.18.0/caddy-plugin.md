# v1.18.0 design candidate P4b: first-party Caddy plugin

**Not in v1.18.0 (Owner instruction 2026-12-06 #4 §2):** nothing in this design is implemented or part of the v1.18.0 release; the design is kept for a later minor release.

Status: **DESIGN ONLY, 2026-12-05.** Research, design, effort estimate and
test plan for work item **P4b** (`SINTER_VERSION_DEVELOPMENT_PLAN.md` §2.2:
new candidate, Owner approval covers research/design/estimate only). No
product code, no Caddy VM, no package install and no contact with a public
ACME CA were made for this document. Revision **R1 (2026-12-05)** after the
independent design review `REVIEW-CADDY-P4B.md` (CONDITIONAL GO; BLOCKER 0,
HIGH 2, MEDIUM 6, LOW 9): every HIGH and MEDIUM finding is resolved in the
text, each LOW is recorded with a reason and a re-evaluation point; §19 maps
each finding to the change. Revision **R2 (2026-12-05)** after the targeted
recheck `RECHECK-CADDY-P4B.md` (CONDITIONAL GO; BLOCKER 0, new HIGH 1 N-1,
MEDIUM 1 N-2, LOW 5): the load marker is made sound (`--force` required in
`ExecReload`, metadata-only changes excluded) and its boundary cases are
defined; §19.4 maps the R2 findings. Update **R3 (2026-12-05, minimal)**
for the Owner decision of 2026-12-05: OD-P4 (common config restore in the
P2 base) and OD-C9 (per-product "published but not loaded" detection) are
both **approved** and mandatory for P3, P4 and P4b; Caddy reuses the common
restore base built on `work/v1.18.0-p3` (§11.6, §16.2, §17, §19.5). R4 adds
the WA-08 scenario-to-test table (§13). R5 (recheck3 R3-M1) states the
run-wide restore scope required from the common base (§11.6) and adds R-35
(§19.6). Base:
`work/v1.18.0` at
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
and findings, §17 recommendation and Owner decisions, §18 NOT VERIFIED,
§19 review findings → changes (R1).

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
| S19 (R1) | Caddy source at tag `v2.10.2` (the EPEL 10 base): the same files as S2 for the facts of §1.1 | re-check of the safety-relevant facts | tag object `2800fc8b6f56bcfe7200692bb1b94706771338ed` → commit `551f793700fe1550845c824470b623fd1aa03d36`; certmagic `v0.24.0` |
| S20 (R1) | the nine EPEL 10 patches `0001`…`0009` from S11 | which files they touch | EPEL 10 branch, spec 2.10.2 |

### 1.1 Code version vs shipped version (R1, review M-3)

The facts marked [S] were first read at v2.11.9 (S2), but the primary
candidate package is EPEL 10 **2.10.2 + 9 distribution patches** (S11). R1
re-read every fact on which a safety decision depends at v2.10.2 (S19) and
checked which files the EPEL patches touch (S20):

| Fact (where used) | v2.11.9 (S2) | v2.10.2 (S19) | EPEL patches (S20) |
|---|---|---|---|
| `Validate` = `run(cfg, false)` (provision, no start) (§2.2) | yes | yes (`caddy.go` `Validate`) | not touched |
| validate side effects: log writer `MkdirAll`/`O_CREATE`/`Chmod`; PKI `genRoot` → `storage.Store`; unmanaged cert caching with OCSP stapling; active health checks started in `Provision`; storage path `XDG_DATA_HOME` → `HOME` → `./caddy` | yes | yes (`filewriter.go`, `caddypki/ca.go`, `caddytls/tls.go` + certmagic v0.24.0 `CacheUnmanagedTLSCertificate` → `stapleOCSP`, `reverseproxy.go`, `storage.go`) | not touched |
| `/load` transactional, old config restored on failure; `errSameConfig` no-op without `--force` (§2.3) | yes | yes (`caddy.go` "restore old config state", `errSameConfig`) | not touched |
| `autosave.json` written only after a successful load unless `persist_config off` (§11.8) | yes | yes | not touched |
| CLI exit non-zero for HTTP ≥ 400 (§11.5) | yes | yes (`cmd/commandfuncs.go` `StatusCode >= 400`) | not touched |
| reload address = `--address` → new config `admin.listen` → `DefaultAdminListen`; `CADDY_ADMIN` overrides the default (§8) | yes | yes | `admin.go` patched only to reject requests carrying `Sec-Fetch-Mode` (0006) — stricter, no change to addressing |
| import rules: base = directory of the importing file; one `*`/one `?`; dot rule (§2.1, §11.2) | yes | yes (`parse.go`) | not touched |
| auto HTTPS disabled for a server only when **all** its listeners use the HTTP port; loaded certificate for a name skips automation for that name (§5.1) | yes | yes (`autohttps.go` `listenersUseAnyPortOtherThan(app.httpPort())`, `HasCertificateForSubject`) | not touched |
| `upgrade` / `add-package` commands | present | present | **removed** by 0001 (EPEL binary cannot replace itself) |

Not re-read at v2.10.2: the `httpcaddyfile` adapter internals (not in
either source set, review NV-1). **Registration rule:** an OS profile may
list a Caddy version range only after the facts of this table were re-read
for that version (upstream tag + distribution patches) and measured on a
host (§12); a version outside the measured range is refused (R-16).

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
| Upstream `dist` (Cloudsmith deb, COPR rpm; the Debian/Ubuntu archive 2.6.2 package installs the `dist` files of its own source version [S17], whose exact contents were not checked [I]) | `caddy run --environ --config /etc/caddy/Caddyfile` / `caddy reload --config /etc/caddy/Caddyfile --force`; `User=caddy`, `Type=notify`, `ProtectSystem=full`, `PrivateTmp=true`, `AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE` | `:80 { root * /usr/share/caddy; file_server }`, **no import line** | `caddy-api.service` = `caddy run --environ --resume` (no config file). Debian postinst creates user `caddy` (home `/var/lib/caddy`), adds it to group `www-data` when that group exists, creates `/var/log/caddy`, and **enables and starts** `caddy.service` on install |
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
| Package | yes | expansion part `package caddy` (P1) — repository setup stays the recipe's job: `dnf_repository` (EL, `gpgcheck=1` enforced, key pinned by bytes, §12); Ubuntu is not a P4b label (apt metadata is never refreshed, §12) | a typed apt repository resource with metadata refresh (not Caddy-specific) |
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
| Recovery | pre-image restore (OD-P4) **mandatory** for registering Caddy, plus "published but not loaded" detection (§11.6, §11.8, §16.2; R1) | P2 §6.3 step 11 + C-5 | — |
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
| `addresses` | `list<caddy.address>` 1–16 | `{scheme, host, port?}`: `scheme` ∈ `http`, `https` and **required** (always rendered, never implicit); `host` kind = DNS name, wildcard DNS name (leftmost single `*`), IPv4/IPv6 literal, or empty (all hosts); `port` = `port_single`. Which combinations are accepted is the closed matrix of §5.1. Duplicate addresses across Sinter files refused by Core; across unmanaged files caught by the validator ("ambiguous site definition") |
| `tls` | struct, **always required** (R1) | `mode` ∈ `acme`, `internal`, `files`, `none`; `acme: {ca, email?}` with `ca` ∈ `letsencrypt`, `letsencrypt_staging`, `local` (`local` needs `ca_url` = `https://127.0.0.1:<port>/…` or `https://[::1]:<port>/…` or `https://localhost:<port>/…` and `ca_root` path under the TLS root); `files: {cert, key}` = `path_under tls_root`; `none` = plain HTTP on the HTTP port only (§5.1) |
| `root` | `path_under web_root`, optional | `web_root` = `/srv/www` in every Caddy OS profile (R1); the single refused-path list is §10.3 |
| `file_server` | `bool`, default false | `browse` not available initially |
| `proxy` | struct, optional | `upstreams: list<"http://<dns|ip>:<port>">` 1–8; `headers_up`/`headers_down` not initially |
| `routes` | `list<caddy.route>` ≤ 16 | `{path, strip_prefix?, action}`: `path` matches `^/[A-Za-z0-9._~/-]*\*?$`; `action` ∈ `files`, `proxy`, `redirect {to, status}`, `respond {status}` (no body text initially) |
| `encode` | `list<enum gzip,zstd>` | — |
| `log` | `bool`, default false | `log` with the default writer only |
| `state` | `enum present,absent`, default `present` | `absent` removes only the Sinter-owned file; in M2 layouts the appended `import` line and the directory stay (an empty glob is only a warning [S2]; removing them is the operator's decision) |

Site files are written `0644 root:root` (readable by the `caddy` user,
which runs `caddy reload` in `ExecReload`); a precheck refuses a layout
where the `caddy` user could not read the main file, `Caddyfile.d` or a
Sinter-owned file (otherwise validation as root would pass and every reload
fail).

### 5.1 Closed address × TLS-mode matrix (R1, review H-2)

Basis: auto HTTPS is decided **per server** (Caddy groups site blocks by
listener port) and is skipped only when **all** listeners of that server use
the HTTP port (`app.httpPort()`, default 80, changed by the global
`http_port`); a name is skipped from automation only when a loaded
certificate covers it ([S] `autohttps.go`, v2.11.9 and v2.10.2). Anything
not in the table is refused at load (`schema_refused`, exit 2).

| `tls.mode` | `scheme` | Host kinds accepted | Port | Rendered | Refused (with reason) |
|---|---|---|---|---|---|
| `none` | `http` only | DNS name, IP literal, empty | absent or `80/tcp` only | `http://<host>` (`http://` always written) | `https`; any other port (a non-80 port is not "plain HTTP" for Caddy: the server would get auto HTTPS; non-80 HTTP-only waits for the measurement of review NV-1); wildcard (meaningless without TLS, refused for clarity) |
| `acme` | `https` only | DNS name only, not a local name (`localhost`, `*.localhost`, `.local`, `.internal`, `.home.arpa`) | absent or `443/tcp` | `https://<host>` + `tls { issuer acme { dir … } }` | wildcard (no DNS challenge in standard builds; HTTP-01/TLS-ALPN-01 cannot issue it, so Caddy would retry against the CA); IP literal; empty host; local names |
| `internal` | `https` only | DNS name incl. local names | any `port_single` except `80/tcp` | `https://<host>[:port]` + `tls internal` | empty host (possible implicit on-demand issuance, review NV-1); IP literal and wildcard (until measured) |
| `files` | `https` only | DNS name, wildcard, IP literal — **each covered by the certificate** | any `port_single` except `80/tcp` | `https://<host>[:port]` + `tls <cert> <key>` | empty host; any address whose host is not covered by a SAN of the certificate (DNS SAN with the usual single-label wildcard rule, IP SAN for IP literals) |

SAN check for `files` (R1): before validation Core reads the **public**
certificate file through the held-descriptor reader and runs a Core-fixed
read-only `openssl x509 -noout -ext subjectAltName -in <path>` (strict
parse; `openssl` missing or unparseable → refused, never "covered"). An
uncovered name would otherwise stay under automatic management and be sent
to the default public issuers.

Global options of the live main file that change this decision are
refused (§9.2): `http_port`, `https_port`, `auto_https` (any value),
`local_certs`.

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
      addresses: [{ scheme: https, host: app.internal }]
      tls: { mode: internal }
      proxy: { upstreams: ["http://127.0.0.1:8080"] }
      log: true
```

Note: with `internal`, the local CA root is created in storage on first
use and Caddy **attempts** to install it into the system trust store
(§2.4); under the packaged unit (`User=caddy`, `ProtectSystem=full`) the
attempt normally fails for lack of privilege and is only logged [I from
S2 `pki.go`: errors are logged, not fatal]. The unit-shape precheck (A7)
requires `User=caddy`, so a root-run Caddy that could change the host trust
store is refused. The plan states both. Skipping trust-store installation is a global option
(`skip_install_trust`), which Sinter does not set (§8.3).

### 7.3 Multiple domains / 複数のドメイン

EN: one site file for two names; a redirect route sends one path to a new
location. Uses the local CA, so it can be copied into tests (R1, review
L-5; with any ACME CA except `local` the names leave the host).
JA: 2 つの名前を 1 つのサイトファイルで扱い、1 つのパスを別の場所へ転送する。ローカル CA を使うので試験に写してもよい（R1。`local` 以外の ACME CA では名前が外へ出る）。

```yaml
  - id: shop
    type: caddy.site
    with:
      name: shop
      addresses: [{ scheme: https, host: shop.example.org }, { scheme: https, host: www.shop.example.org }]
      tls: { mode: internal }
      root: /srv/www/shop
      file_server: true
      routes:
        - { path: "/old/*", action: { redirect: { to: "https://shop.example.org/new/", status: 308 } } }
```

### 7.4 Automatic HTTPS site (public CA) / 自動 HTTPS のサイト（公開 CA）

EN: production issuance from Let's Encrypt. `ca: letsencrypt` must be
written explicitly; the plan lists the names that apply would expose to a
public CA (also for `letsencrypt_staging`, which is public too), and the
resource is class high. Not used in any Sinter test.
JA: Let's Encrypt の本番で発行する。`ca: letsencrypt` は明示が必須。plan は公開 CA に出す名前を一覧にする（公開の `letsencrypt_staging` も同じ）。資源は class high。Sinter の試験では使わない。

```yaml
  - id: www
    type: caddy.site
    with:
      name: www
      addresses: [{ scheme: https, host: www.example.org }]
      tls: { mode: acme, acme: { ca: letsencrypt, email: hostmaster@example.org } }
      root: /srv/www/www
      file_server: true
```

### 7.5 Existing certificate / 既存の証明書を使うサイト

EN: certificate and key provided by the operator; the key arrives from age
through a sensitive built-in `file`, mode 0640 `root:caddy`; the
certificate's SANs must cover every address (§5.1), so Caddy does not
manage this name. Caddy still fetches an OCSP staple for a certificate
that names an OCSP responder (§9.4).
JA: 証明書と鍵は運用者が用意する。鍵は age から sensitive な `file` で配置する（0640 `root:caddy`）。この名前の証明書は Caddy が管理しない。証明書に OCSP の応答者があれば、Caddy は OCSP の staple を取りに行く（§9.4）。

```yaml
  - id: tls_key
    type: file
    sensitive: true
    with:
      path: /etc/caddy/tls/intra.key
      content: { secret: secrets/intra.key.age }   # key dir outside every web root (§10.3)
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
      addresses: [{ scheme: https, host: intra.example.org }]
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
      addresses: [{ scheme: https, host: "{{ vars.site_host }}" }]  # FUTURE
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
| A4 | The admin endpoint must not be exposed — judged on the **real listeners** (R1, review M-1) | precheck before apply, Core-fixed read of the listening sockets of the unit's `MainPID` (`ss -H -l -n -p -t -x`, path per OS profile): any TCP listener of `MainPID` on the admin port bound to a non-loopback address (not `127.0.0.0/8`, not `::1`; `*`, `0.0.0.0` and `::` count as exposed) → refused (`schema_refused: admin endpoint exposed`). The admin port is taken from the main file's `admin` option, else `CADDY_ADMIN` (A9), else 2019. In addition the configured value itself is checked: `admin` with a non-loopback or wildcard TCP address, or a `remote` block, → refused. TCP loopback (the package default) → allowed with a warning (any local account can reconfigure Caddy). Unix socket: allowed only when the socket's owner is root or `caddy`, its group is root or `caddy`, and it is not writable by others (stat through the held-descriptor walk; Caddy's `path\|mode` permission suffix is evaluated); otherwise refused |
| A5 | The admin listener of the running daemon must be the one the config names | same `ss` read: a listener for the configured address (TCP host:port or unix path) must exist and belong to `MainPID`; none, or one owned by another process → refused before any change (otherwise `reload` could reach a different process or fail) |
| A6 | `admin off` | refused in P4b (`os_unsupported: admin endpoint disabled, reload impossible`); a restart-based handler is an Owner decision (OD-C5) because a failed start leaves the service down |
| A7 | API mode and unit shape | `caddy-api.service` enabled or active, or `caddy.service` whose `ExecStart` contains `--resume` or differs from the profile's allowed shapes, or whose `ExecReload` differs from the profile's shapes, or whose effective `ExecReload` lacks `--force` (R2, recheck N-1: the EPEL 10 unit lacks it; the recipe adds a drop-in, §11.8 R2), or whose `User=` is not `caddy` → refused (the Caddyfile is not the source of truth there, or a root-run Caddy could change the host trust store) |
| A9 | Unit environment (R1, review M-1) | `systemctl show caddy.service -p Environment -p EnvironmentFiles -p PassEnvironment` (captured as **sensitive**; values never logged): `EnvironmentFiles` or `PassEnvironment` non-empty → refused in P4b (their contents are not visible in `Environment` and could set `CADDY_ADMIN`, `HOME`, `XDG_*`); in `Environment`, only `CADDY_ADMIN` is parsed (rule A4), and any `HOME`, `XDG_DATA_HOME` or `XDG_CONFIG_HOME` assignment → refused (they move storage and `autosave.json`, which §9.5 and §11.8 read at the profile's paths); `User=` must be `caddy` (A7) |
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

Fail-closed rule for unintended public issuance (R1, review H-2): every
`caddy.site` declares `tls.mode` and every address declares `scheme`; only
the closed matrix of §5.1 is accepted (plain HTTP only on the HTTP port, no
wildcard/IP/empty host with `acme`, SAN coverage for `files`), and the
global options that change Caddy's decision are refused (§9.2). Any
combination not in the matrix is refused at load. `ca: letsencrypt`
(production) is never a default.

### 9.2 Interaction with global options (observed, not changed)

| Global option in the main file | P4b behaviour |
|---|---|
| `http_port`, `https_port` (any value) | refused (R1): they change which listeners Caddy treats as plain HTTP and therefore the auto-HTTPS decision of §5.1 |
| `auto_https` (any value) | refused (R1; previously only with `acme` sites): every value changes either redirects or certificate automation for Sinter's sites |
| `local_certs` | refused (R1; NOT VERIFIED which wins over a per-site issuer) |
| `persist_config off` | refused (R1): it disables `autosave.json`, the load marker of §11.8 |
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
P4b labels (EL); Pebble only when Ubuntu labels become supportable (§12) or
an EL Pebble build is approved; LE staging and production are outside
Sinter's tests.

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
- The `tls_status` read is done through the held-descriptor walk with
  symlink refusal at every component and a size cap (64 KiB), because the
  storage is writable by the `caddy` user (R1, review L-3).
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
reload); `--force` is **required** in the unit's `ExecReload` (R2, recheck
N-1, §11.8; the upstream unit has it, EPEL 10 needs a recipe drop-in) and
Sinter never adds it by itself. A forced reload re-provisions even when the
adapted JSON is unchanged; with Sinter this happens only for unchanged-JSON
content changes (comment-only edits, an OD-P4 restore). Re-provisioning
takes managed certificates from storage, so names with a valid stored
certificate cause no new order [I from S3 certmagic cache/storage; NOT
VERIFIED on a host, §18]; acceptance never uses a public CA. Caddy's own backoff and the
10-per-10 s account limit stay in force [S6]. A config change aborts
in-flight ACME tasks [S6], so repeated applies during a pending issuance
restart attempts: the plan warns when an `acme` site's file changes while
its certificate is not `present`.

### 9.7 Production CA vs tests

Production issuance happens only on a host where the operator applies a
recipe with `ca: letsencrypt`; it and `letsencrypt_staging` (also a public
network CA that learns the names) are class high with the list of names in
the plan (R1, review L-5) (approval-signature rules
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
| `autosave.json` | daemon config directory | P4b: **stat only** (load marker, §11.8), content never read; if the FUTURE content check (§11.7) is adopted it is read as sensitive, in memory, never shown, never digested in reports |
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

Single refused-path list (R1, review M-6; §5 refers here): `root` and
route `files` must be below `web_root` (`/srv/www` in every Caddy profile,
so the following are excluded structurally) and are additionally refused
when they equal or contain the TLS root (`/etc/caddy/tls`), the `caddy`
user's home and storage (`/var/lib/caddy`), `/etc`, `/root`, `/`, or the
Sinter plugin root. `browse` is not offered.

What this does and does not guarantee: **the `root` that Sinter renders does
not contain the key directory.** It does not prevent serving a key when (1)
a symlink below a web root points to it — Caddy's `file_server` follows
symlinks, and the key must stay readable by `caddy` (0640 `root:caddy`); or
(2) an unmanaged site's `root` covers it — outside Sinter's rules. Guidance
in the generated Skill: keep key directories outside every web root and do
not let untrusted accounts write into web roots. P4b adds an apply-time
lint that walks the rendered `root` (held descriptors, at most 10 000
entries and depth 16; beyond that the lint is "not checked" and says so) and
warns about symlinks whose target resolves outside the root; it is a
point-in-time check only, not a guarantee.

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
| anything else (two matching imports, import in a site block, glob with a second wildcard, import argument with placeholders, **single-site main file without braces** (R1, review M-2: an appended `import` would land inside that site, not at top level)) | scanner | refused (`path_refused`) |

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
  §16.1 C-2), with the Caddy import semantics below (R1, review M-2). Any
  case the scanner cannot classify with certainty is refused
  (`path_refused`), never "no include".
- **Caddy dialect rules of the scanner** (R1, [S] `parse.go` at v2.11.9
  and v2.10.2):
  - (a) *Snippet or file?* Caddy treats `import X` as a snippet when a
    snippet named `X` is already defined at that point (names are global
    across files, order-dependent). The scanner processes files in Caddy's
    order (main file tokens in order, imported files spliced at their import
    position, glob matches in lexical order) and collects snippet
    definitions as it goes; an `import` whose name is a defined snippet is a
    snippet use, every other `import` is a file import. A snippet defined
    after its use, a redefinition, or a definition inside an imported file
    that the scanner cannot place in order → refused.
  - (b) In **every** mirrored file (not only the main file), an `import`
    with arguments or an import block, and an import pattern containing
    `{`, `}` or `$` (placeholders, `{args[N]}`, `{$VAR}`), → refused.
  - (c) An **absolute** import that points into the managed directory or any
    editable root (for example `import /etc/caddy/Caddyfile.d/*.caddyfile`
    from a mirrored file) → refused: it would read the live files, not the
    tree, and duplicate sites. Absolute imports are accepted only into a
    live-read include root of the profile (none listed for Caddy in P4b).
  - (d) A relative import from a mirrored file that resolves outside the
    mirrored files, including a **subdirectory** of `Caddyfile.d` (for
    example `import snippets/*.caddy`), → refused (subdirectories are not
    mirrored in P4b).
  - (e) Main files in single-site form (no braces) → refused (§11.1).
  - (f) Heredocs, backtick strings, escapes and comments follow the
    Caddyfile lexer of the measured version; an unterminated or unknown
    construct → refused.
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
precheck for Sinter-owned names (R1: decided; tested in R-23); stat re-check before publish
(`observe_failed` if someone changed a file); traversal impossible (names
are Core-built, `path_under` roots); M2 line edit preserves bytes.

### 11.5 Reload only on change, and the effect probe `caddy_load`

Handler: `systemctl reload -- caddy.service`, deduplicated, only when a
file definitely changed (P2/§18). Probe (new kind, Core-fixed read-only
argv, §6.7 style):

1. **Before** the handler: `systemctl show caddy.service -p MainPID -p
   ActiveState -p SubState -p NRestarts` (strict parse).
2. **Handler exit status** is a decision input for Caddy (unlike Nginx T6),
   with wording per failure type (R1, review L-1): non-zero exit →
   `reload_failed` with "Caddy refused the new configuration (load error) —
   the previous configuration is still running; the published files are not
   loaded" when the CLI reported an HTTP error from the admin endpoint, and
   "the reload command failed before the configuration reached Caddy (adapt
   or connection error) — the previous configuration is still running"
   otherwise [S2 transactional `/load`; NOT VERIFIED on a host]; a handler
   **timeout** is `reload_unknown` (TP-23: indeterminate, the load may or may
   not have happened).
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
7. **Load marker** (R1, review L-1; revised R2, recheck N-1): Core stats
   the daemon's `autosave.json` (held-descriptor walk, stat only, §11.8)
   in step 1 **and** after the handler, both on the target, so no
   controller/target clock comparison is made. Effective requires: the
   tuple (`mtime` with nanoseconds, `size`, inode) changed between the two
   stats **and** the new `mtime` ≥ the newest `mtime` of the files
   compared in §11.8. Sound because the unit's `ExecReload` must contain
   `--force` (A7, R2): a forced reload skips the "config is unchanged"
   short-cut and always goes through the load that writes `autosave.json`
   [S v2.10.2 `cmd/commandfuncs.go:335-338` sets `Cache-Control:
   must-revalidate`; `admin.go:1025` maps it to `forceReload`;
   `caddy.go:221-223` skips `errSameConfig` only when forced;
   `caddy.go:362-375` writes autosave after a successful run]. Not advanced
   → `reload_not_effective`; marker missing/unreadable/symlink while the
   service is active → `reload_unknown`. Caddy only logs a failed autosave
   write and keeps the new config, so that case is reported as
   `reload_not_effective` (fail closed, recorded in §11.8). This is
   positive evidence that Caddy completed a load after the handler, not
   proof of which configuration it loaded.

### 11.6 Recovery, and recovery never turning failure into success (revised R1, review H-1)

Why the default of P2 is not enough for Caddy: after `reload_failed`
without restore the files on disk are the desired ones, so the **next apply
sees "unchanged"** (P2 §6.3 step 2), no handler and no probe run, and
**audit reports a match** (byte comparison), while Caddy still runs the old
configuration. This is DESIGN §18's documented limit ("a handler is not
retried and is not recorded across runs … the next apply finds the resource
already correct and notifies nobody", DESIGN L1220; persisted handler
notifications were rejected, FR-038). For Caddy it is an **expected** path,
because V-A defers provisioning errors to the reload. Also: every later
reload by anyone (operator, package update `try-restart`/`%systemd_postun_with_restart`,
another Sinter resource) fails while the bad files stay on disk, and a
restart or boot loads them or fails to start (EPEL `ExecStartPre=caddy
validate`).

Resolution (both parts are **mandatory** for registering the Caddy plugin):

1. **OD-P4 restore is a registration condition** (approved by the Owner
   2026-12-05, R3): Caddy **reuses the common restore base of the P2 core**
   (built on `work/v1.18.0-p3`) and defines no restore of its own. On
   `reload_failed` / `reload_not_effective` the base restores the saved
   pre-image bytes and metadata, re-checks the live files just before
   restoring and refuses to overwrite changes made by others, reports
   restore impossible / failed / unknown separately, and keeps the original
   apply `failed`. Caddy adds only its product part: V-A again on the
   restored tree, the forced reload, and the `caddy_load` probe that
   confirms the restore (reason `restored`; an unconfirmable restore is
   `restore_unknown`; the base's other outcomes are reported unchanged). **Confirmable on EPEL
   (R2, recheck N-1):** the restored pre-image usually adapts to the JSON
   that is still running, which without `--force` would be the
   `errSameConfig` no-op that writes no marker, i.e. a permanent
   `restore_unknown`. Because A7 requires `--force` in `ExecReload`, the
   restore reload re-provisions and rewrites `autosave.json`; the restored
   files are written fresh by `fsstage.sh` (`cat > payload` then `mv -T`,
   `src/fsstage.sh:140,162`, so their `mtime` is the restore time), and the
   probe's step 7 sees the marker advance past them → `restored`, and the
   next plan sees `loaded` (tests R-6, R-30). There is no "warning only"
   variant.
   **Requirement on the common base (R5, recheck3 R3-M1).** The Caddy
   handler is deduplicated and runs once per run, and one `/load` reads all
   site files transactionally, so restoring one resource and reloading
   would fail again on another broken file. The restore scope is therefore
   **every publication of the run that contributed to the failed handler
   notification** (all `caddy.site` resources and the M2 import line);
   all of them are restored first (each with the base's re-check and
   third-party refusal), and only then **one** forced reload and **one**
   `caddy_load` probe run. If any publication in the scope cannot be
   restored, no reload is attempted for the partial state and the outcome
   is the base's restore impossible/failed for the whole scope. Caddy does
   not bind to the base until the base meets this requirement (part of the
   §17 condition "after the base's independent audit"); the same holds for
   Nginx P3, whose handler is also deduplicated. Test R-35.
   **Probe-to-outcome mapping (R5, R3-L1):** restore reload exits non-zero
   → `restore_failed`; restore reload exits 0 but the marker tuple does not
   advance, or any probe criterion is undecided → `restore_unknown` (the
   old configuration being served cannot be proven); all criteria met →
   `restored`.
2. **Read-only "published but not loaded" detection** (§11.8) for the cases
   restore cannot cover: `restore_unknown`, a run that stopped between
   publication and the handler (`handlers_pending`), a controller crash, and
   files changed by others. plan and apply treat the state as a pending
   change and run the handler; audit reports drift.

Recovery never converts the original failure into success (P2 rule,
unchanged): a later run that reloads successfully reports its own handler
result; it does not rewrite the earlier run's result.

### 11.7 Admin-API transactional state vs disk state

| Divergence | Cause | P4b handling |
|---|---|---|
| runtime old, disk new | Sinter's reload failed, a run stopped before the handler, or `restore_unknown` | §11.6 (OD-P4 restore, mandatory) + §11.8 detection on every later plan/apply/audit |
| runtime ≠ disk before apply | someone used the admin API (`POST /config/…`), or edited files without reloading | Caddy's reload replaces the runtime with the disk config, silently dropping API changes. P4b: plan notes "runtime changes made through the API are replaced"; **FUTURE detector**: compare the daemon's `autosave.json` (read as sensitive, held descriptor) with the adapted live config as JSON values; differ → refuse (`runtime_diverged`); `persist_config off` or unreadable → noted as NOT VERIFIED. Needs measurement that both JSON values are equal for an unchanged config |
| restart loads something else | `--resume`/`caddy-api.service` | refused (A7) |

Acceptance includes a restart-consistency test (§13, R-12): after every
successful apply, a test-only `systemctl restart caddy` must serve exactly
the same responses.

### 11.8 "Published but not loaded" detection (R1, review H-1)

Basis [S, v2.11.9 and v2.10.2; corrected R2, recheck N-1]: the daemon
writes `autosave.json` (0600) after every successful load that **runs** a
configuration — the initial `caddy run --config` (it calls `caddy.Load`), a
`/load` (reload) whose JSON differs from the running one, any forced load,
and every successful admin API change — and never after a failed one
(`caddy.go:362-375`). An **unforced load of an unchanged JSON is a no-op
that writes nothing** (`caddy.go:221-223` returns `errSameConfig`, which
`Load` and the CLI treat as success, `caddy.go:138`). `persist_config off`
disables the file. Therefore the marker is only sound when every reload is
forced (R2 decision below).

**R2 decision (recheck N-1, option (a) + the metadata part of (c)):**

1. The effective `ExecReload` must contain `--force` (A7 precheck on
   `systemctl show caddy.service -p ExecReload`, strict argv parse). The
   upstream `dist` unit already has it (`dist/caddy.service:27`); the EPEL 10
   unit does not (`pkg/epel10/caddy.service:22`), so the recipe adds a
   drop-in with an ordinary `file` resource, e.g.
   `/etc/systemd/system/caddy.service.d/50-reload-force.conf` with
   `ExecReload=` followed by `ExecReload=/usr/bin/caddy reload --config
   /etc/caddy/Caddyfile --force`; Sinter's manager synchronization
   (DESIGN §28) runs the daemon-reload. The plugin does not write unit files
   (smaller write scope; a plugin-rendered drop-in is FUTURE).
2. The comparison uses the files' **`mtime` only**, not `ctime`.
   Metadata-only changes (owner, mode, SELinux label by Sinter, `chmod`,
   `restorecon`) change `ctime` but not the adapted JSON and need no reload;
   they no longer produce a permanent `published_not_loaded`. Every content
   publication by Sinter writes a new file (`src/fsstage.sh:140`, `cat >
   payload`, then `mv -T` which keeps that `mtime`), so a content change
   always has an `mtime` later than any earlier load.
3. Content changes whose adapted JSON is unchanged (comment-only edits of a
   site file or, in M2, of the main file; whitespace from a new renderer
   version) still cause one reload, which is forced and therefore writes the
   marker → converged after one apply.

Why not option (b) (compare `autosave.json` content with the adapted JSON)
in P4b: plan and audit must not execute Caddy (R-28), so they cannot adapt;
(b) would still need a time-based rule there, and it needs C-4 and reading
a sensitive file. It stays the FUTURE detector of §11.7.

| Item | Rule |
|---|---|
| Marker | `<caddy home>/.config/caddy/autosave.json` at the profile path (`/var/lib/caddy/...`; A9 guarantees that `HOME`/`XDG_CONFIG_HOME` are not overridden). **stat only** (held-descriptor walk, symlink refusal at every component): the content is never read, so no secret is touched |
| Files compared | every Sinter-owned site file that exists on the target and, in M2, the main file (Sinter appended a line) |
| State | `loaded` when the marker's `mtime` ≥ the newest `mtime` of those files (R2: `ctime` not used); `published_not_loaded` otherwise |
| plan | `published_not_loaded` → the resource is shown as changed ("published but not loaded; apply will reload"), handler listed |
| apply | `published_not_loaded` → V-A first (row below), then the handler is notified even though the bytes are equal; the probe runs as usual; idempotency is kept (a loaded host reloads nothing) |
| audit | `published_not_loaded` → drift (`reload_pending`), never compliant |
| Boundary (R2, N-2): no Sinter-owned file on the target | first creation, or all sites `absent`: the state is `not_applicable`, the marker is not consulted; the normal change path applies (create → handler when the service is active) |
| Boundary (R2, N-2): earlier resource in the same run | an earlier resource in the plan may start, restart or reload `caddy.service`, install/upgrade the package, or change managed systemd input of the unit (e.g. the `--force` drop-in): plan reports the load state and the A7 `ExecReload` precheck as `deferred` (DESIGN L2071: unknown/deferred, not unchanged, not failed, not `reload_unknown`); apply evaluates both at this resource's turn, after those resources and the manager synchronization ran. A service started earlier in the run has written the marker during its initial load, so files that predate the start are `loaded` |
| Boundary (R2, N-2): service not active | `ActiveState` ≠ `active` (observed in probe step 1 / plan read): the marker is not consulted (state `service_inactive`); changed files are validated by V-A and published as usual, the reload handler is **not executed** (`systemctl reload` on an inactive unit fails) and is reported `skipped: service_inactive`, the resource result is `changed` with the warning "takes effect at the next start" (EPEL's `ExecStartPre` validates again then); starting the service is the job of a `service` resource. audit: no `reload_pending` (the service state is the service resource's dimension), with a note. Needs a handler precondition in the C-3 generalisation |
| Boundary (R2, N-2): reload caused only by `published_not_loaded` | before notifying the handler, Core runs V-A on a staged mirror of the **live** files (same pipeline as a change, §11.2): failure → `validation_failed` with "configuration on disk (published earlier or edited by others) does not validate", no handler, no restore (nothing was published in this run), the state stays pending and is reported again; success → handler and probe; a reload failure here is `reload_failed` with "pending configuration published earlier" and, as nothing of this run is to restore, no OD-P4 restore |
| Undecidable | `persist_config off` in the main file → refused at load in P4b (§9.2); service active and Sinter files present, but marker missing, unreadable, or a symlink → plan/apply `reload_unknown` before any change, audit indeterminate; never "loaded" (an active daemon with persistence on always has a marker after its initial load) |
| Residual (recorded) | an admin API change made after a failed reload advances the marker and hides the pending state; the content comparison (adapted live config vs `autosave.json`, §11.7 FUTURE, needs C-4) closes it; Sinter refuses no API usage it cannot see. File times can be set by root (`touch`, `cp -p`, `rsync -t`); a content change with a back-dated `mtime` made by others is not detected (Sinter's own publications always have a fresh `mtime`); this detection is evidence against Sinter's own failure modes, not against a hostile root. A failed autosave write (only logged by Caddy) yields a false `reload_not_effective` (fail closed) |

The same idea is available to Nginx P3 without new files (worker start
time vs. file times); OD-C9 is approved (R3), so a per-product detection
is mandatory for P3 and P4 as well.

## 12. OS / architecture support (Owner §6.8 prerequisite)

Policy: a label is supported only with a package source that exists, is
signed, is enabled without disabling signature checks and without
`curl | bash`, and whose Caddy version is in the profile's **measured**
range. Upstream supports only the latest 2.x [S4]; distribution packages
(EPEL) carry their own backports [S11]. Unavailable = not supported.

| Label | Arch | Source (repository, signing) | Version on 2026-12-05 | P4b status |
|---|---|---|---|---|
| Rocky 9 / Alma 9 | x86_64, aarch64 | EPEL 9 (`epel-release`, EPEL key) | 2.6.4-2.el9 | **not supported** (old upstream line, outside a measured range); refused by the version precheck (R-16, R-27) |
| Rocky 9 / Alma 9 | x86_64, aarch64 | COPR `@caddy/caddy` epel-9 (key pinned as below) | 2.11.9-1 | candidate, needs OD-C3 (trust in COPR) |
| Rocky 10 / Alma 10 | x86_64, aarch64 | EPEL 10 (`epel-release` from the distribution's extras repository, signed by the distribution; it installs the EPEL key file locally) | 2.10.2-9.el10_3 | **candidate (primary)**; per-minor EPEL 10 availability NOT VERIFIED |
| Rocky 10 / Alma 10 | x86_64, aarch64 | COPR epel-10 (key pinned as below) | 2.11.9-1 | candidate, OD-C3 |
| Ubuntu 24.04 | amd64, arm64 | universe | 2.6.2-6ubuntu0.24.04.3 | **not supported** (old line; universe = community maintenance); refused by the version precheck |
| Ubuntu 26.04 | amd64, arm64 | universe | 2.6.2-14 | **not supported**; refused by the version precheck |
| Ubuntu 24.04 / 26.04 | amd64, arm64 | official Cloudsmith repo (`any-version` suite) | 2.11.9 | **not supported in P4b** (R1, review M-4): Sinter's `package` never refreshes apt metadata (DESIGN L1901 "apt never refreshes repository metadata"), so a repository added by `file` resources is not seen without a manual `apt-get update` or a `command` resource (command-equivalent, refused through the tunnel). Re-evaluated when a typed apt repository resource with a metadata refresh exists (new candidate, not Caddy-specific); OD-C3 |
| RHEL 9 / 10 | both | as Rocky/Alma | — | NOT-RUN (no subscription), unsupported until measured |

**External repository keys (R1, review M-4).** The trust root is pinned by
bytes, never fetched at install time:

- COPR: the project key's bytes (fingerprint S16, verified by the Owner
  through a second channel) are written by a built-in `file` resource to
  `/etc/pki/rpm-gpg/RPM-GPG-KEY-caddy-copr` (0644 root:root); the
  `dnf_repository` section has `gpgcheck=1` and `gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-caddy-copr`
  (DESIGN §51.2 allows `file:///`); an `https://` `gpgkey` URL is **not**
  used, because dnf would import whatever that URL serves at install time
  without a comparison to the Owner-verified fingerprint. The `file`
  resource's content digest in the plan is the pin.
- Cloudsmith (future, once apt refresh exists): the key bytes (fingerprint
  S15) pinned the same way under `/etc/apt/keyrings/`; the fetched key is
  ASCII-armored, so it is stored either with the `.asc` extension
  (armored keys in `Signed-By` — support per apt version NOT VERIFIED) or as
  dearmored bytes prepared offline and pinned (`.gpg`); the deb822 source
  names it in `Signed-By`.
- No `gpgcheck=0`, no `[trusted=yes]`, no `curl | bash`, no key fetched from
  a URL at install time.

Notes: Debian/Ubuntu installs start the service on `:80` immediately
(postinst) — before Sinter publishes anything; the plan says so. EPEL/COPR
installs change the host-wide SELinux boolean `httpd_can_network_connect`
(on install, off on removal) — an Owner-visible side effect of the
`package` part (OD-C4). Arch: x86_64 and aarch64 results kept apart;
emulated results never reported as native.

## 13. Acceptance test plan (Owner §6.8)

Environment: local VMs only (Rocky/Alma 10 aarch64 native on the local
Linux VM host, x86_64 on the shared Windows Hyper-V host; EL9 labels only after OD-C3;
no Ubuntu label in P4b, §12), SELinux **enforcing** on EL, VM network with **no egress** after
package installation from a local, signature-checked source. Nothing here is
approved yet (Caddy package installs and VMs need a separate approval).

| # | Category | Test | Expected |
|---|---|---|---|
| R-1 | install | package part from the profile's source | signature checked; unit, user, layout as the profile says; precheck passes |
| R-2 | config | static site, reverse proxy, multiple domains, `internal`, `files` (examples §7) | rendered bytes equal golden files; validator exit 0; published; probe effective |
| R-3 | validation failure | candidate with a syntax error / duplicate site / snippet clash | `validation_failed`, live bytes, inode and served responses unchanged |
| R-4 | unmanaged protection | unmanaged files in `Caddyfile.d`, nested relative import, import leaving the mirror, `{$VAR}` | mirrored and validated / refused as specified; unmanaged bytes unchanged |
| R-5 | idempotency | second apply on a host in state `loaded` (§11.8); also after a metadata-only change (R2: `chmod`/`restorecon`/owner change of a Sinter-owned file) | no file written, no handler, no probe; the metadata-only change does not cause `published_not_loaded` |
| R-6 | reload failure | candidate that adapts but fails provisioning (missing key file; port with a label the daemon may not bind) | `systemctl reload` non-zero, old config serving, `reload_failed` with the divergence note; with OD-P4 on the EPEL 10 unit plus the `--force` drop-in (R2): restored, the restore reload advances the marker (step 7), reason `restored` (not `restore_unknown`), result still failed; the next plan shows `loaded` and nothing to do |
| R-7 | effect probe | listener/HTTP/TLS criteria, tool missing, `MainPID` change | decisions as §11.5; undecided never success |
| R-8 | no unintended ACME egress | all scenarios with nftables counters for uid `caddy` and hypervisor isolation | counters 0 except the explicit Pebble scenario (loopback only); no `tls.obtain` against a non-local directory in the journal |
| R-9 | secret non-exposure | key file via age, `adapt` output with secrets from an unmanaged file, unit environment with a fake token | no secret byte in plan, records, run JSON, logs, provenance, errors (grep for synthetic marker values) |
| R-10 | admin API not exposed | admin default, unix socket, non-loopback, `remote`, `admin off`, `CADDY_ADMIN` in unit, mismatched listener | allowed-with-warning / allowed / refused / refused / refused / applied rule / refused before change |
| R-11 | SELinux enforcing | labels of new and replaced files (full label), `matchpathcon`, daemon domain observed (`httpd_t` or unconfined, reported), port labels; booleans recorded before and after the package install and after each Sinter run | P2 label rules hold; no `setenforce`; **Sinter itself changes no boolean**; a change made by the package scriptlet (`httpd_can_network_connect`) is recorded as the package's (R1, review L-6) |
| R-12 | restart consistency | after each successful apply, `systemctl restart caddy` (test step) | identical responses; after R-6 without OD-P4 the documented divergence is observed and recorded |
| R-13 | API mode / resume | `caddy-api.service` enabled; `--resume` drop-in | refused before change |
| R-14 | MCP / Tunnel refusal | recipe with `plugins: [caddy]` through every MCP tool and `sinter_request_apply`; origin-record bypass | refused (existing tests extended with the Caddy plugin id) |
| R-15 | leftovers | killed validator leaves a tree | later apply refused (`path_refused: leftover`); Caddy reload by someone else does not read it |
| R-16 | binary | module list differs from the profile's per-version standard module list (data per measured version, including distribution-patched builds; R1, review L-9), version outside range | refused |
| R-17 (R1, H-1) | cross-run masking | R-6 without OD-P4 restore possible (fault-injected restore failure → `restore_unknown`), then the same recipe: plan, apply, audit; also a run killed between publish and handler | plan shows "published but not loaded"; apply runs the handler (and fails again while the cause persists); audit reports `reload_pending`, never compliant |
| R-18 (R1, H-1; R2, N-2) | load marker and boundaries | `persist_config off`; service active + Sinter files + marker missing; marker a symlink; marker older/newer than the files (by `mtime`); first apply on a host where Caddy never ran (no marker, no Sinter file, service inactive); recipe with `package caddy` + `--force` drop-in + `service caddy started` before the site (plan and apply); service stopped with a pending file; bytes equal + `published_not_loaded` + an unmanaged file that fails V-A | refused / `reload_unknown` / `reload_unknown` / state as §11.8 / `not_applicable`, files published, handler `skipped: service_inactive` / plan `deferred` (no `reload_unknown`), apply succeeds and the probe passes / no reload, `changed` with warning, audit no `reload_pending` / `validation_failed`, no handler, no restore |
| R-19 (R1, H-1) | package update | after a successful apply, a package reinstall/upgrade from the local source triggering the package's restart | service active with the same responses (R-12 rule) |
| R-20 (R1, H-2) | auto-HTTPS matrix | `tls: none` with port 8080; `https` with `none`; wildcard + `acme`; IP + `acme`; empty host + `acme`/`internal`; local name + `acme`; `files` whose SAN misses one address; global `http_port`/`https_port`/`auto_https`/`local_certs` | each refused at load (exit 2), nothing contacted |
| R-21 (R1, M-1) | admin exposure (real listener) | `CADDY_ADMIN=0.0.0.0:2019` via `EnvironmentFile=` drop-in; `Environment=CADDY_ADMIN=…`; `HOME`/`XDG_*` override; `PassEnvironment`; admin listening on `*:2019` while the file says `localhost:2019`; unix socket writable by others / owned by another user | refused / rule A4 / refused / refused / refused / refused |
| R-22 (R1, M-2) | import semantics | snippet name vs file import (defined before / after use); import with arguments or block in a mirrored file; `{args[0]}` / `{$VAR}` in a pattern; absolute import into `Caddyfile.d`; import of a subdirectory; single-site main file | classified / refused as §11.2 (a)–(f) |
| R-23 (R1, M-5) | filesystem attacks | symlink as a Sinter-owned name or as `Caddyfile.d`; hard link (`nlink > 1`) to a Sinter-owned file; `..` in any path value; file changed between observe and publish | refused / refused / refused at load / `observe_failed`, nothing published |
| R-24 (R1, M-5) | M2 edit | M2 layout: append of the import line | every other byte of the main file unchanged (SHA-256 of the file without the appended line equals the pre-image); publication order site files first, import line last (trace of the publish operations) |
| R-25 (R1, M-5) | storage untouched | digest list (names, sizes, SHA-256) of the whole storage and `autosave.json` metadata before and after: apply of each example, `state: absent`, validation failure | storage content unchanged by Sinter (changes only by Caddy's own issuance in the `internal`/Pebble scenarios, recorded separately); nothing deleted |
| R-26 (R1, M-5) | issuance failure, rate-limit warning | Pebble refusing challenges (Ubuntu, after approval) / `internal` with an unwritable storage (fault injection); change the site file while the certificate is not `present` | `tls_status` `missing`, reported, not a probe failure; plan warning of §9.6 shown |
| R-27 (R1, M-5) | unsupported labels | EPEL 9 2.6.4 and Ubuntu universe 2.6.2 installed | refused by the version precheck before any change |
| R-28 (R1, M-5) | no Caddy execution in plan/audit/validate-at-load | command records of plan, audit and `sinter validate` | no `caddy` program in any record (only reads); the validator `caddy adapt` appears only in apply under the permit |
| R-29 (R1, M-6) | web-root symlink lint | symlink below `/srv/www/<site>` to the key file | warning in plan/apply; lint "not checked" above the entry cap |
| R-30 (R2, N-1) | unchanged-JSON reloads on EPEL 10 | with the `--force` drop-in: comment-only change of a site file; M2 comment-only edit of the main file; OD-P4 restore after an induced `reload_failed` (also R-6) | one forced reload each, marker advances, probe effective / `restored`; the next plan/apply/audit shows `loaded`, no handler, no drift (converges) |
| R-31 (R2, N-1) | `--force` precheck | EPEL 10 unit without drop-in; drop-in with `--force`; drop-in created earlier in the same run | refused before any change (`os_unsupported: ExecReload without --force`) / accepted / plan `deferred`, apply accepted after manager synchronization |
| R-32 (R4, WA-08 #4) | reload reports success but is not effective | fake target: handler exit 0 with (i) marker tuple unchanged, (ii) a declared port not a listener of `MainPID`, (iii) `files` leaf digest mismatch; real Caddy (fault injection): `autosave.json` made unwritable for the daemon (`chattr +i`), then a content change | `reload_not_effective` in every case (never success), restore of §11.6 runs, result stays failed; real case: Caddy serves the new config but the marker does not advance → `reload_not_effective` (documented fail-closed residual of §11.8), and the restore outcome is `restore_unknown` (marker cannot advance; R5, R3-L1) |
| R-33 (R4, WA-08 #6, #7) | restore outcomes and third-party conflict through the common restore base | fake target: base outcome restore impossible / failed / unknown; restore-reload probe undecided; a Sinter-owned file changed by a third party between publication and restore | each base outcome reported unchanged and distinct, Caddy adds no outcome; undecided probe → `restore_unknown`; third-party change → restore refused (not overwritten), original result failed, §11.8 keeps reporting the pending state; unmanaged files untouched |
| R-34 (R4, WA-08 #10) | abnormal end inside a multi-file publication | fake target: M2 run killed after the site files are published and before the `import` line is appended; M1 run killed after the first of two site files | no partial file (atomic rename), next plan shows the remaining change or `published_not_loaded`, next apply completes and reloads once; nothing reported as success for the killed run |
| R-35 (R5, R3-M1; WA-08 #5) | multi-site restore | real Caddy: two `caddy.site` resources changed in one run, only one fails provisioning (missing key file) | one handler run fails; both publications are restored (base re-check per file), then one forced reload and one probe: `restored`, original result failed, the other site's previous configuration is served; next plan `loaded`, nothing to do |


**Common acceptance items (R3).** The web-server acceptance items
WA-01…WA-10 (`SINTER_VERSION_DEVELOPMENT_PLAN.md` §2.6) and the 12 WA-08
acceptance scenarios that accompany the Owner decision of 2026-12-05 are
acceptance conditions of P4b, run against the common restore base and the
Caddy detection; they are not duplicated here. Caddy realisation: WA-01
§11.3/R-3; WA-02 §11.2/R-4, R-22; WA-03 R-11, R-23, R-24; WA-04 R-5; WA-05
§11.5/R-7; WA-06 and WA-07 §11.6/R-6, R-17; WA-08 (all 12 scenarios) §11.8
with R-6, R-17, R-18, R-30, R-31 (per scenario below); WA-09 R-28; WA-10
is Apache-specific and not applicable (a failed Caddy `/load` keeps the old
configuration running, R-6), recorded as N/A.

**WA-08 scenarios → tests (R4, plan §2.6.1).** "Real" = needs a real Caddy
on an EL10 VM (a fake target never makes these PASS); "fake" = fake-target
/ unit level is sufficient because the decision is Core logic. Evidence for
each is the run JSON, probe records and command records of that test.

| # | Scenario (plan §2.6.1) | Tests | Real / fake | Gap |
|---|---|---|---|---|
| 1 | normal change and effect | R-2 | real | — |
| 2 | validation failure refuses publication | R-3 (also R-4, R-22 for imports) | real | — |
| 3 | reload failure after publication | R-6 | real | — |
| 4 | reload reports success but not effective | R-7 (probe criteria), **R-32** (new) | R-7 real; R-32 fake + real fault injection | was a gap: no test forced exit 0 without effect |
| 5 | restore to the old config succeeds | R-6, R-30, **R-35** (two sites, one broken; R5) | real | was a gap: multi-resource restore (R3-M1) |
| 6 | restore fails or result unknown | R-17 (`restore_unknown`), **R-33** (new) | R-17 real; R-33 fake | was a gap: impossible / failed / unknown not distinguished |
| 7 | conflict with third-party changes | R-23 (change between observe and publish), R-4 (unmanaged bytes), **R-33** (change before restore) | R-23 fake; R-4 real; R-33 fake | was a gap: restore-time conflict |
| 8 | re-apply after failure | R-17 | real | — |
| 9 | audit after failure | R-17 | real | — |
| 10 | abnormal end during publication or before confirmation | R-17 (killed between publish and handler), R-15 (killed validator), **R-34** (killed inside a multi-file publication) | R-17 real; R-15 real; R-34 fake | was a gap: multi-file partial publication |
| 11 | idempotent re-apply after success | R-5, R-30 (convergence) | real | — |
| 12 | no side effects in plan / audit | R-28 (command records), R-8 (egress counters), R-25 (storage digests) | real | — |

The common restore base's own tests (P3, `work/v1.18.0-p3`) are reused, not
repeated; R-33 checks only that Caddy surfaces the base's outcomes
unchanged. The three new tests are small fake-target tests (R-32 has one
real fault-injection case) and fit inside the existing §14 fixtures and
acceptance ranges.

Unit/fixture level (macOS + Linux `cargo test`): tokenizer fuzz and
round-trip of unmanaged bytes, renderer golden files, schema negatives
(every refused directive and every refused cell of the §5.1 matrix),
placement/dot-rule tests, import-semantics cases of R-22, probe decision
tables (incl. failure wording and the before/after load-marker tuple of
step 7), §11.8 state table incl. the R2 boundary rows and `mtime`-only
comparison, `ExecReload` argv parser (`--force` present/absent, drop-in
reset),
fake-target tests for symlink, `nlink > 1`, traversal and TOCTOU (R-23),
expansion boundary tests (origin records), F-1-style tunnel refusals.

## 14. Effort estimate (person-days, implementation + tests; audits and real-host acceptance separate) — revised R1

| Item | Estimate |
|---|---|
| Caddy-specific: renderer + schema + lints incl. the §5.1 matrix | 3–4 |
| Caddy-specific: Caddyfile tokenizer dialect incl. the snippet/order semantics of §11.2 (a)–(f), fuzz | 2–2.5 |
| Caddy-specific: OS profiles (EL10 EPEL, COPR), prechecks (unit shape, API mode, real admin listeners A4/A5, unit environment A9, modules per version, version range, global options, SAN check, `nlink`, web-root symlink lint) | 3–4 |
| Caddy-specific: probe kind `caddy_load` (systemctl/ss/curl/openssl shapes and parsers, failure wording, load marker) | 2.5–3 |
| Caddy-specific: "published but not loaded" state in plan/apply/audit (§11.8), incl. R2: `ExecReload --force` precheck, deferred/inactive/not-applicable boundaries, V-A before a pending-only reload, handler precondition in C-3 | 2–2.5 |
| Caddy-specific: fixtures, describe examples, Skill EN/JA, docs | 1.5–2 |
| Caddy-specific (R3): binding to the common restore base (V-A on the restored tree, forced reload, probe, mapping of the base's restore outcomes) | 0.5–1 |
| **Subtotal Caddy-specific** | **14.5–19** |
| P2 reused unchanged: staging, tree, publish order, re-check, pre-image, label check, leftovers, validator channel, reason codes, expansion provenance | 0 |
| P2/P3 changes needed (§16.1): C-1 `expand@2` parts `directory` + `file_merge line` | 1.5–2 |
| C-2 scanner over mirrored files (nested imports) — also useful for Apache | 1–1.5 |
| C-3 second probe kind in the framework (generalisation) | 0.5–1 |
| `tls_status` audit facet (optional in P4b) | 1–1.5 |
| **Total P4b** (R3) | **18.5–25** |
| OD-P4 common restore base — approved 2026-12-05, built and counted in P3 (`work/v1.18.0-p3`); not a P4b cost | 0 |
| Nginx / Apache impact | no change to their types; P2 changes C-2/C-3 need Nginx regression; Apache benefits from C-2; OD-C9 (approved) requires their own per-product detection, counted in P3/P4 |
| Independent audit | design reviews done (review, recheck, recheck2, recheck3; R5); remaining: targeted check of R5 §11.6/§13 + implementation audit (1–2 rounds) |
| Real-host acceptance | **4.5–7.5** (R1, review L-7; R2 adds R-30/R-31: EL10 x86_64 + aarch64 primary, EL9 COPR labels only after OD-C3, R-1…R-35 (R-33/R-34 fake target only; the one real case of R-32 and the real R-35 are inside this range, R5), network isolation; Pebble only on Ubuntu, which is not a P4b label, so Pebble is deferred) |
| v1.18.0 impact | +18.5–25 on 92–125.5 (about +15 % to +27 %) (R3; OD-P4 is in P3) |

Not counted: a typed apt repository resource (needed before any Ubuntu
label; a general candidate, not Caddy work).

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
| Failed reload leaves | old config running, disk new | possibly service stopped | old config running, disk new; restored with OD-P4 (mandatory for Caddy), detected later by the load marker (§11.8) |
| TLS | operator files | operator files | operator files **or automatic ACME / local CA** (new risk class, §9) |
| Control plane | none | none | **admin API** (local, unauthenticated by default) |
| Runtime state outside config files | none | none | `autosave.json`, storage (certs, ACME accounts, local CA) |
| SELinux | `httpd_t`, policy module | `httpd_t`, policy module | `httpd_t` only if package scriptlets ran (`semanage`), else unconfined [I] |
| OS support | distro packages on all labels | distro packages on all labels | EL10 EPEL; EL9 only via COPR (OD-C3); Ubuntu not in P4b (old universe package; Cloudsmith needs apt refresh) |

## 16. P2 changes, and findings

### 16.1 Changes needed (none is a major P2 redesign)

| Id | Change | Why | Alternative |
|---|---|---|---|
| C-1 | `expand@2` with part types `directory` and `file_merge` (line) | M2 layouts (upstream packages: COPR) need the import line and directory | support only M1 (EPEL) layouts → EL10 EPEL only |
| C-2 | include scanner applied to every mirrored file with the Caddy semantics of §11.2 | Caddy site files may import snippets/files; Apache may include files from included files | refuse any `import` token in unmanaged mirrored files (simpler, more refusals) |
| C-3 | probe framework with a second `ProbeKind` and new fixed argv shapes | Caddy has no worker generation | — (expected per product; Apache needs the same) |
| C-4 (optional) | validator stdout as structured data (JSON) | defence-in-depth comparison of `admin`/`storage` in adapted JSON; FUTURE content check of §11.7/§11.8 | not needed for P4b: A3 guarantees it structurally; §11.8 uses stat only |
| C-5 (R1) | pipeline step 2 accepts a product predicate "published but not loaded" that turns an otherwise unchanged resource into a pending handler notification (plan/apply) and drift (audit) | H-1 (§11.6, §11.8) | none that keeps "recovery never converts failure into success" across runs |

### 16.2 OD-P4 is a registration condition for Caddy (R1, review H-1; approved R3)

V-A defers provisioning errors to the transactional reload, so a failed
reload is an expected Caddy outcome. Without restore it leaves disk ≠
runtime and the next run would report convergence (§11.6). Therefore the
Caddy plugin is registered **only** with the OD-P4 restore **and** the
§11.8 detection (the earlier "warning only" variant is withdrawn). The
Owner approved OD-P4 and OD-C9 on 2026-12-05 for P3, P4 and P4b; Caddy
reuses the common restore base (§11.6).

### 16.3 Finding F-C1 (platform level, affects Nginx P3 too; reported, not fixed) — revised R1

**Evidence:** `plugin-platform.md` §6.3 step 2 (equal bytes → nothing
runs) and step 11 (default: report failure, restore nothing); §6.6 T6
(nginx: reload exit 0, old configuration kept serving, new file on disk);
`DESIGN.md` L1220 (§18 UNCHANGED LIMIT: handlers are not recorded across
runs; after a failed handler the next apply finds the resource correct and
notifies nobody) and FR-038 (persisted handler notifications rejected,
DESIGN L4339). The plugin documents (`plugin-platform.md`,
`plugin-threat-model.md`, ADR 0008) and `src/plugin/*.rs` at `acd0e478`
say nothing about the state after `reload_failed`/`reload_not_effective`
without restore (the first revision searched only those and missed the
DESIGN §18 limit; corrected).

**Impact:** (1) the next plan/apply reports "unchanged" and audit reports a
match while the daemon runs the old configuration — a failure masked as
convergence by later runs; (2) the next restart, boot or package update
(`%systemd_postun_with_restart`, Debian `try-restart`) loads the new files
or fails to start; (3) for Caddy, every later reload by anyone fails while
the bad files stay on disk, and the failure appears to belong to an
unrelated later change.

**Severity:** HIGH for Caddy (accepted from the review: it breaks the
Owner rule that recovery never turns a failure into success); for the
platform (Nginx P3) the same mechanism applies. **Decided by the Owner on
2026-12-05 (R3):** both OD-P4 (common restore in the P2 base) and OD-C9
(per-product "published but not loaded" detection, e.g. Nginx: newest
worker start time vs. file times) are mandatory for P3, P4 and P4b; plan
and audit stay side-effect free. A threat-model row extending TP-21 is
still to be written with the P3 work.

### 16.4 Observation O-C1 (packaging, not Sinter)

EPEL and COPR `%post` set `httpd_can_network_connect` on for the whole host
and turn it off on removal [S10, S11]; removing Caddy can therefore break
another web server that relied on the boolean. Sinter's `package` part
would trigger it; plan output must state it (OD-C4).

## 17. Recommendation and Owner decisions (revised R1)

**Recommendation: defer the Caddy implementation to v1.19.0 as its first
priority plugin item; keep this design (R1) as the agreed basis.** Reasons:

1. Registration requires OD-P4 (restore) **and** the §11.8 detection
   (review H-1). Both are approved (R3); the common restore base is being
   built in P3 and must pass its own independent audit before Caddy can
   bind to it.
2. Supported sources: EL10 via EPEL (2.10.2 + patches, re-read in §1.1);
   EL9 only via COPR (Owner trust decision, key pinned by bytes); Ubuntu is
   not supportable in P4b because Sinter's apt path never refreshes
   repository metadata and the universe package is too old (review M-4).
3. New risk classes (admin API, ACME, storage) and the closed auto-HTTPS
   matrix need their own acceptance work (§13: R-1…R-35, network isolation),
   and real-host work needs package-install approval that is not granted.
4. v1.18.0 is already 92–125.5 person-days; P4b adds 18.5–25 (about +15 %
   to +27 %; R3, OD-P4 counted in P3).

Re-evaluation (R3): at P4 (Apache) completion or when the P3 common restore
base has passed its independent audit — whichever comes first; at the latest at v1.19.0 planning. Nginx, Apache and
the vars items are **not** deferred by this recommendation.

Alternative if the Owner wants Caddy in v1.18.0: "P4b-min" = EL10 EPEL
only (M1, no C-1), `tls.mode` `none`/`internal`/`files` only (no ACME),
with the common restore base and the §11.8 detection — about 12.5–17
person-days (R3; OD-P4 itself is in P3), plus audit and EL10 acceptance.

| Id | Decision requested | Recommendation |
|---|---|---|
| OD-C1 | Caddy in v1.18.0, P4b-min in v1.18.0, or v1.19.0 | v1.19.0 first priority (P4b-min only if the P3 restore base has passed audit and P3/P4 are on schedule) |
| OD-C2 | OD-P4 (restore) + §11.8 detection as **registration conditions** for Caddy | **DECIDED 2026-12-05 (R3): approved**; Caddy reuses the common restore base |
| OD-C3 | Package sources: EPEL 10 only, or also COPR `@caddy/caddy` (EL9/EL10) with the key bytes pinned (fingerprint S16 verified by the Owner through a second channel); Cloudsmith/Ubuntu deferred until a typed apt repository resource exists | EPEL 10 first; COPR only after the Owner verifies the key |
| OD-C4 | Accept that installing Caddy from EPEL/COPR sets `httpd_can_network_connect` host-wide (shown in plan), or refuse the package part when the boolean is off | accept with a plan warning; never change the boolean from Sinter |
| OD-C5 | `admin off` hosts: refuse (P4b) or allow an explicit restart handler | refuse in the first version |
| OD-C6 | Validator V-A (`caddy adapt`) vs V-B (sandboxed `caddy validate`) | V-A |
| OD-C7 | Public ACME (`letsencrypt`, `letsencrypt_staging`): explicit `ca` + class high + name list sufficient, or require an extra `allow_public_acme: true` | explicit `ca` + class high + name list; tests never use them |
| OD-C8 | Pebble for ACME-path acceptance (Ubuntu universe package; EL via binary/container) | defer with the Ubuntu labels; EL acceptance uses `internal` + isolation |
| OD-C9 | F-C1 for the platform (Nginx P3): OD-P4 for every reload-handled plugin, or per-product detection; threat-model row | **DECIDED 2026-12-05 (R3): both** OD-P4 and per-product detection, mandatory for P3, P4, P4b |
| OD-C10 | Lifting P1 provisional constraint 2 for environment-specific values (§7.6) | decide with the outputs interface (already open) |
| OD-C11 (R1) | Refusals that narrow supported hosts: `persist_config off`, `EnvironmentFiles`/`PassEnvironment` on the unit, `HOME`/`XDG_*` overrides, global `http_port`/`https_port`/`auto_https`/`local_certs`, non-80 plain HTTP | accept for P4b; each can be lifted after measurement |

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
- (R1) `httpcaddyfile` adapter: explicit `http://` on a non-80 port, whether
  `tls cert key` puts names into `skip_certificates`, implicit on-demand for
  host-less `tls internal` sites (review NV-1; P4b refuses these cells).
- (R1, superseded R2) `rename` updating `ctime`: no longer relevant, the
  §11.8 comparison uses `mtime` only; that `mv -T` keeps the payload's
  `mtime` on the target filesystems is to be measured (R-30).
- (R2) That a forced reload of an unchanged JSON on EPEL 10 2.10.2 rewrites
  `autosave.json` (from source only) and starts no new ACME order for names
  with a valid stored certificate (R-30, `internal` mode in acceptance).
- (R1) `/srv/www` default SELinux type on EL (expected
  `httpd_sys_content_t`).
- (R1) Published package versions on 2026-12-05 were read from the indexes
  by the designer (S12–S15) but not re-read by the reviewer (review NV-2).

## 19. Review findings → changes (R1, `REVIEW-CADDY-P4B.md`, sha256 `83c0cd98…`)

### 19.1 HIGH and MEDIUM (all resolved in the text)

| Finding | Resolution | Where |
|---|---|---|
| H-1 cross-run failure masking | **Both**: OD-P4 restore made a registration condition (no "warning only" variant; without OD-P4 Caddy is not registered) **and** a read-only "published but not loaded" detection (stat of `autosave.json` vs. file times; plan/apply notify the handler, audit drift; undecidable → refused/`reload_unknown`). Recommended combination: both, because restore cannot cover `restore_unknown`, runs stopped before the handler, crashes or external edits. F-C1 rewritten (impact incl. next apply/audit, package-update restarts, all later reloads failing; DESIGN L1220 and FR-038 cited; HIGH for Caddy); new tests R-17…R-19 | §11.6, §11.7, §11.8, §16.1 C-5, §16.2, §16.3, §13, §17 OD-C2/OD-C9 |
| H-2 auto-HTTPS conditions | `scheme` required on every address, `tls.mode` always required; closed address × mode matrix per `autohttps.go` (server-level decision, any non-HTTP port enables auto HTTPS): `none` only `http` on port 80, `acme` only plain DNS names (no wildcard, IP, empty, local names), `internal` no empty/IP/wildcard, `files` only with SAN coverage checked by Core; global `http_port`/`https_port`/`auto_https`/`local_certs` refused; test R-20 | §5, §5.1, §9.1, §9.2, §13 |
| M-1 admin exposure detection | exposure judged on the **real** TCP listeners of `MainPID`; `EnvironmentFiles`/`PassEnvironment` refused; `HOME`/`XDG_*` overrides refused; unix socket owner/mode checked; `User=caddy` required; test R-21 | §8.1 A4, A5, A7, A9 |
| M-2 import semantics | scanner rules (a) snippet-vs-file by definition order, (b) no args/blocks/placeholders in any mirrored file, (c) absolute imports into managed/editable roots refused, (d) subdirectory imports refused, (e) single-site main files refused, (f) lexer constructs; test R-22 | §11.1, §11.2, §13 |
| M-3 version gap (v2.11.9 vs EPEL 10 2.10.2 + 9 patches) | safety-relevant facts re-read at v2.10.2 (commit `551f7937…`, certmagic v0.24.0) and the EPEL patches' touched files listed; registration rule: a version range only after re-read + host measurement | §1 S19/S20, §1.1, §12 |
| M-4 apt refresh / COPR key | Ubuntu (Cloudsmith) not supported in P4b because apt metadata is never refreshed (DESIGN L1901); COPR key bytes pinned by a `file` resource and `gpgkey=file:///…`, no URL import; armored vs dearmored key noted; effort and reason 2 updated | §12, §14, §17 |
| M-5 missing acceptance tests | R-17…R-29 added (cross-run, load marker, package update, matrix, admin, imports, symlink/nlink/traversal/TOCTOU, M2 bytes and order, storage digests, issuance failure and rate-limit warning, unsupported labels, no Caddy execution in plan/audit/validate, web-root lint); unit/fixture list extended | §13 |
| M-6 key exposure claim / root list | claim narrowed to "the rendered `root` does not contain the key directory"; residual risks (symlinks followed by `file_server`, unmanaged sites) stated with guidance; bounded apply-time symlink lint (point-in-time); single refused-path list; `web_root` = `/srv/www` | §5, §7.5, §10.3, §13 R-29 |

### 19.2 LOW (recorded; reason and re-evaluation point)

| Finding | Handling in R1 | Reason | Re-evaluation |
|---|---|---|---|
| L-1 probe has no positive load evidence; wording | **fixed**: load-marker criterion (step 7) and failure wording per type, timeout = `reload_unknown`; R2 (recheck N-1): step 7 made sound by the `--force` requirement and before/after stats on the target | cheap, and reuses the §11.8 marker | P4b implementation design |
| L-2 site file owner/mode | **fixed**: `0644 root:root` and a readability precheck for the `caddy` user | prevents "validates as root, reload fails as caddy" | P4b implementation design |
| L-3 `tls_status` reads under a caddy-writable tree | **fixed** in text: held descriptors, symlink refusal at every component, 64 KiB cap | defined now so the facet cannot be implemented without it | when `tls_status` is implemented |
| L-4 trust-store install wording | **fixed**: "attempts; normally fails under `User=caddy`"; `User=caddy` required by A7 | wording + an existing precheck | P4b implementation design |
| L-5 staging also public | **fixed**: `letsencrypt_staging` class high with name list; example §7.3 uses `internal` | tests must not copy a public-CA example | next design revision |
| L-6 boolean change by package vs Sinter | **fixed** in R-11 | clarity of the expected result | acceptance plan freeze |
| L-7 real-host estimate optimistic | **fixed**: 4–7 person-days, effort table re-done | R1 added tests and refusals (R2: 4.5–7.5 with R-30/R-31) | before the Owner's OD-C1 decision |
| L-8 import line on last `absent` | **decided**: the line and directory stay; removal is the operator's decision | removing an edit to an unmanaged file is riskier than an empty glob (warning only) | P4b implementation design |
| L-9 `www-data` group; module list data | **fixed**: §2.5 note; R-16 uses a per-version module list in profile data (measurement item) | packaging fact; basis for the binary check | P4b implementation design (measure per version) |

### 19.3 Review NOT VERIFIED items

NV-1…NV-6 stay open; NV-1 is made safe by the §5.1 refusals, NV-2/NV-3 by
§12 (registration after measurement, Owner key verification), NV-4/NV-5 by
§18, NV-6 is listed as a measurement before V-A is adopted (§18).

### 19.4 Recheck findings → changes (R2, `RECHECK-CADDY-P4B.md`, sha256 `fbf53cc7…`)

| Finding | Resolution | Where |
|---|---|---|
| N-1 (HIGH) unchanged-JSON reload writes no marker; EPEL `ExecReload` without `--force` | Option (a) + metadata part of (c): `--force` required in the effective `ExecReload` (A7 precheck; EPEL via a recipe `file` drop-in, DESIGN §28 daemon-reload); comparison by `mtime` only, so metadata-only changes need no reload; unchanged-JSON content changes and the OD-P4 restore cause one forced reload that writes the marker (source: `cmd/commandfuncs.go:335-338`, `admin.go:1025`, `caddy.go:221-223,362-375`; `fsstage.sh:140,162` fresh `mtime`). Option (b) rejected for P4b because plan/audit cannot adapt (R-28). §11.8 basis corrected; restore confirmable on EPEL (§11.6); step 7 compares before/after stats on the target (also fixes the L-1 part). §9.6 ACME impact of `--force` re-evaluated. Tests R-5, R-6, R-30, R-31 | §8.1 A7, §9.6, §11.5 step 7, §11.6, §11.8, §13, §18 |
| N-2 (MEDIUM) boundary cases | §11.8 rows: no Sinter file → `not_applicable`; earlier resource in the run → plan `deferred` (DESIGN L2071), apply decides at the resource's turn; service inactive → no reload, `skipped: service_inactive`, `changed` with warning; pending-only reload → V-A on the live files first, failure `validation_failed`, no restore. Test R-18 extended | §11.8, §13 R-18 |

| LOW | Handling in R2 | Reason | Re-evaluation |
|---|---|---|---|
| N-L1 §5 example without `https://`, uses `letsencrypt_staging` | recorded, not fixed | R2 edits were limited to the sections named by the coordinator (§11.5–§11.8, §13, §14, §19); example only, the normative §5.1 matrix is right | next design revision (before implementation starts) |
| N-L2 SAN check timing and openssl reading by path | recorded | belongs to the `files` prechecks; decision proposed: controller `source` → at load, else before staging, bytes via stdin from the held descriptor | P4b implementation design |
| N-L3 `ss` IPv4-mapped / bracketed loopback forms | recorded | fail closed (false "exposed"); parser detail with unit tests | P4b implementation design |
| N-L4 `acme` single-label names | recorded | public CAs refuse them; Caddy backoff limits the load; add "≥ 2 labels" to §5.1 | next design revision |
| N-L5 DESIGN apt citation L1901 → L1900 | recorded | citation only, content correct | next design revision |

### 19.5 Owner decision 2026-12-05 → changes (R3, minimal update)

| Decision | Change | Where |
|---|---|---|
| OD-P4 (common restore in the P2 base) approved, mandatory for P3/P4/P4b | Caddy reuses the common restore base (saved pre-image + metadata, re-check before restore, no overwrite of third-party changes, separate impossible/failed/unknown outcomes, original apply stays failed); Caddy keeps only V-A on the restored tree, the forced reload and the probe; "if the Owner rejects OD-P4" removed | header, §11.6, §16.2, §17 OD-C2 |
| OD-C9 (per-product detection) approved, mandatory for P3/P4/P4b | F-C1 marked decided; Nginx/Apache detection counted in P3/P4 | §11.8 last paragraph, §14, §16.3, §17 OD-C9 |
| Common acceptance | WA-01…WA-10 (plan §2.6) and the 12 WA-08 scenarios referenced as P4b acceptance conditions, mapped to R-tests; WA-10 N/A for Caddy. R4: per-scenario table (plan §2.6.1) with real/fake marking; gaps #4, #6, #7, #10 closed by R-32…R-34 | §13 |
| Effort / recommendation | OD-P4 no longer a P4b cost (+0.5–1 binding); total 18.5–25 (about +15 % to +27 %); P4b-min 12.5–17; recommendation unchanged (v1.19.0), reason 1 and re-evaluation point updated | §14, §17 |

### 19.6 Recheck3 findings → changes (R5, `RECHECK3-CADDY-P4B.md`, sha256 `c3cc242f…`)

| Finding | Resolution | Where |
|---|---|---|
| R3-M1 (MEDIUM) per-resource restore vs one deduplicated reload | requirement on the common base: restore scope = every publication of the run that contributed to the failed handler notification, all restored first, then one forced reload and one probe; partial restore → no reload; Caddy binds only when the base meets it; real test R-35 (two sites, one broken); WA-08 #5 row updated | §11.6, §13 |
| R3-L1 (LOW) probe-to-outcome mapping | fixed: non-zero → `restore_failed`; marker not advanced or undecided → `restore_unknown`; all met → `restored`; R-32 real case expects `restore_unknown` | §11.6, §13 R-32 |
| R3-L2 (LOW) §14 audit row wording | fixed | §14 |
| R3-L3 (LOW) R-32 real case in effort | fixed: stated inside the 4.5–7.5 range (with R-35) | §14 |
