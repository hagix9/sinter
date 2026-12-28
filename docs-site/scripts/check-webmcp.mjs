// Fail-closed consistency gate for the website WebMCP data files.
//
// Read-only: validates that the hand-curated machine-readable sources stay
// in sync with the actual Starlight content tree and the crate version.
// Exits non-zero with actionable diagnostics on any inconsistency.
//
// Run: node scripts/check-webmcp.mjs   (from docs-site/)

import { readFileSync, readdirSync, existsSync, statSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const repo = join(root, '..');
const docsDir = join(root, 'src/content/docs');
const dataDir = join(root, 'src/data');
const LOCALES = ['en', 'ja'];

let failures = 0;
function fail(msg) {
  failures++;
  console.error(`FAIL  ${msg}`);
}
function ok(msg) {
  console.log(`ok    ${msg}`);
}

function readJson(rel) {
  const p = join(root, rel);
  try {
    return JSON.parse(readFileSync(p, 'utf8'));
  } catch (e) {
    fail(`${rel}: invalid JSON (${e.message})`);
    return null;
  }
}

// --- content tree -----------------------------------------------------------

// Map a content file to its index path identity.
//   en/index.mdx          -> ''
//   en/guides/ubuntu.md   -> 'guides/ubuntu'
function contentFiles(locale) {
  const base = join(docsDir, locale);
  const out = [];
  const walk = (dir) => {
    for (const e of readdirSync(dir)) {
      const p = join(dir, e);
      if (statSync(p).isDirectory()) {
        walk(p);
      } else if (/\.mdx?$/.test(e)) {
        const rel = p.slice(base.length + 1).replace(/\.mdx?$/, '');
        out.push(rel === 'index' ? '' : rel);
      }
    }
  };
  if (existsSync(base)) walk(base);
  return out;
}

// --- load sources -----------------------------------------------------------

const resources = readJson('src/data/resources.json');
const resourcesJa = readJson('src/data/resources.ja.json');
const indexes = {
  en: readJson('src/data/doc-index.json'),
  ja: readJson('src/data/doc-index.ja.json'),
};

// 6.1 schema basics ----------------------------------------------------------

if (resources) {
  if (typeof resources.version !== 'string') fail('resources.json: missing string "version"');
  if (!Array.isArray(resources.resourceTypes)) fail('resources.json: missing "resourceTypes" array');
  else {
    for (const r of resources.resourceTypes) {
      for (const f of ['type', 'summary', 'docPath']) {
        if (typeof r[f] !== 'string' || !r[f]) fail(`resources.json: resource missing "${f}": ${JSON.stringify(r.type)}`);
      }
      if (!Array.isArray(r.parameters)) fail(`resources.json: ${r.type}: missing "parameters" array`);
      else {
        for (const p of r.parameters) {
          for (const f of ['name', 'type', 'description']) {
            if (typeof p[f] !== 'string' || !p[f]) fail(`resources.json: ${r.type}: parameter missing "${f}": ${JSON.stringify(p.name)}`);
          }
          if (typeof p.required !== 'boolean') fail(`resources.json: ${r.type}.${p.name}: "required" must be boolean`);
          if (!('default' in p)) fail(`resources.json: ${r.type}.${p.name}: missing "default" field`);
        }
      }
    }
    ok(`resources.json: ${resources.resourceTypes?.length ?? 0} resource types validated`);
  }
}

// 6.1b resources.json parameters match the recipe schema ---------------------
// Every resource type's parameter names must equal the `with` fields the
// loader accepts (`*_FIELDS` in src/model.rs, `PGROLE_FIELDS` in
// src/pgrole.rs, `NM_FIELDS` in src/nm.rs and `FIELDS` in the module of each
// v1.16.0 type), so a new field cannot be left out of the WebMCP data again.

{
  const FIELD_CONSTS = {
    file: ['src/model.rs', 'FILE_FIELDS'],
    directory: ['src/model.rs', 'DIR_FIELDS'],
    link: ['src/model.rs', 'LINK_FIELDS'],
    template: ['src/model.rs', 'TEMPLATE_FIELDS'],
    command: ['src/model.rs', 'COMMAND_FIELDS'],
    package: ['src/model.rs', 'PACKAGE_FIELDS'],
    service: ['src/model.rs', 'SERVICE_FIELDS'],
    systemd_timer: ['src/model.rs', 'SYSTEMD_TIMER_FIELDS'],
    group: ['src/model.rs', 'GROUP_FIELDS'],
    user: ['src/model.rs', 'USER_FIELDS'],
    postgresql_role: ['src/pgrole.rs', 'PGROLE_FIELDS'],
    nm_connection: ['src/nm.rs', 'NM_FIELDS'],
    file_merge: ['src/filemerge.rs', 'FIELDS'],
    ini_file: ['src/ini_file.rs', 'FIELDS'],
    dnf_repository: ['src/dnf_repository.rs', 'FIELDS'],
    dnf_module: ['src/dnfmod.rs', 'FIELDS'],
    crypto_policy: ['src/cryptopol.rs', 'FIELDS'],
    sysctl: ['src/sysctl.rs', 'FIELDS'],
    hostname: ['src/hostname.rs', 'FIELDS'],
    tuned: ['src/tuned.rs', 'FIELDS'],
    timezone: ['src/timezone.rs', 'FIELDS'],
    selinux_boolean: ['src/selinux_boolean.rs', 'FIELDS'],
    selinux_fcontext: ['src/selinux_rules.rs', 'FCONTEXT_FIELDS'],
    selinux_port: ['src/selinux_rules.rs', 'PORT_FIELDS'],
    locale: ['src/locale.rs', 'FIELDS'],
    kernel_module: ['src/kmod.rs', 'FIELDS'],
  };
  const fieldsOf = (file, name) => {
    const text = readFileSync(join(root, '..', file), 'utf8');
    const m = text.match(new RegExp(`pub const ${name}: &\\[&str\\] = &\\[([^\\]]*)\\]`));
    if (!m) return null;
    return [...m[1].matchAll(/"([^"]+)"/g)].map((x) => x[1]).sort();
  };
  const types = (resources?.resourceTypes ?? []).map((r) => r.type).sort();
  const expected = Object.keys(FIELD_CONSTS).sort();
  if (JSON.stringify(types) !== JSON.stringify(expected)) {
    fail(`resources.json: resource types ${JSON.stringify(types)} != schema ${JSON.stringify(expected)}`);
  }
  let mismatches = 0;
  for (const r of resources?.resourceTypes ?? []) {
    const spec = FIELD_CONSTS[r.type];
    if (!spec) continue;
    const want = fieldsOf(...spec);
    if (!want) { fail(`schema: cannot read ${spec[1]} from ${spec[0]}`); mismatches++; continue; }
    const have = (r.parameters ?? []).map((p) => p.name).sort();
    if (JSON.stringify(have) !== JSON.stringify(want)) {
      fail(`resources.json: ${r.type} parameters ${JSON.stringify(have)} != ${spec[1]} ${JSON.stringify(want)}`);
      mismatches++;
    }
  }
  if (mismatches === 0) ok(`resources.json: parameters match the recipe schema for ${types.length} resource types`);
}

if (resourcesJa) {
  if (resourcesJa.locale !== 'ja') fail('resources.ja.json: "locale" must be "ja"');
  if (typeof resourcesJa.resourceTypes !== 'object' || resourcesJa.resourceTypes === null || Array.isArray(resourcesJa.resourceTypes)) {
    fail('resources.ja.json: "resourceTypes" must be an overlay map keyed by type');
  }
}

for (const loc of LOCALES) {
  const idx = indexes[loc];
  if (!idx) continue;
  if (!Array.isArray(idx.pages)) {
    fail(`doc-index${loc === 'ja' ? '.ja' : ''}.json: missing "pages" array`);
    continue;
  }
  for (const p of idx.pages) {
    for (const f of ['title', 'path', 'description', 'keywords']) {
      if (typeof p[f] !== 'string') fail(`doc-index.${loc}: page entry missing string "${f}": ${JSON.stringify(p.path)}`);
    }
  }
}

// 6.2/6.3/6.4 index path existence, locale correctness, duplicates -----------

const contentByLocale = {};
for (const loc of LOCALES) {
  contentByLocale[loc] = new Set(contentFiles(loc));
  const idx = indexes[loc];
  if (!idx?.pages) continue;

  const seen = new Set();
  for (const p of idx.pages) {
    if (typeof p.path !== 'string') continue;
    if (seen.has(p.path)) fail(`doc-index.${loc}: duplicate path "${p.path}"`);
    seen.add(p.path);
    // Locale correctness: an index for <loc> must reference <loc> content only.
    if (LOCALES.some((l) => l !== loc && (p.path === l || p.path.startsWith(l + '/')))) {
      fail(`doc-index.${loc}: path "${p.path}" carries a foreign locale prefix`);
    }
    if (!contentByLocale[loc].has(p.path)) {
      fail(`doc-index.${loc}: path "${p.path}" does not resolve to src/content/docs/${loc}/${p.path || 'index'}.(md|mdx)`);
    }
  }

  // Completeness: doc-index is the site's page index (it also drives the
  // legacy redirects), so every content page must be indexed.
  for (const c of contentByLocale[loc]) {
    if (!seen.has(c)) {
      fail(`doc-index.${loc}: content page "${c || '(home)'}" is not indexed`);
    }
  }
  ok(`doc-index.${loc}: ${seen.size} entries, all resolve`);
}

// 6.5 resource docPath existence (canonical English docs) --------------------

if (resources?.resourceTypes) {
  const seenTypes = new Set();
  for (const r of resources.resourceTypes) {
    if (seenTypes.has(r.type)) fail(`resources.json: duplicate resource type "${r.type}"`);
    seenTypes.add(r.type);
    if (typeof r.docPath === 'string' && !contentByLocale.en?.has(r.docPath)) {
      fail(`resources.json: ${r.type}.docPath "${r.docPath}" does not resolve to an English doc page`);
    }
  }
  ok('resources.json: docPaths and type identities validated');
}

// 6.5b the sinter_get_resource input enum in public/webmcp.js is a hand-kept
// list (the tool schema is registered before any data is fetched), so it must
// name exactly the resource types of resources.json.

if (resources?.resourceTypes) {
  const js = readFileSync(join(root, 'public/webmcp.js'), 'utf8');
  const tool = js.indexOf("name: 'sinter_get_resource'");
  const enumMatch = tool === -1 ? null : js.slice(tool).match(/enum:\s*\[([^\]]*)\]/);
  if (!enumMatch) {
    fail('webmcp.js: could not find the sinter_get_resource type enum');
  } else {
    const inJs = [...enumMatch[1].matchAll(/'([^']+)'/g)].map((m) => m[1]).sort();
    const inData = resources.resourceTypes.map((r) => r.type).sort();
    for (const t of inData.filter((t) => !inJs.includes(t))) fail(`webmcp.js: sinter_get_resource enum is missing resource type "${t}"`);
    for (const t of inJs.filter((t) => !inData.includes(t))) fail(`webmcp.js: sinter_get_resource enum names "${t}", which is not in resources.json`);
    if (inJs.join() === inData.join()) ok(`webmcp.js: sinter_get_resource enum matches resources.json (${inJs.length} types)`);
  }
}

// 6.6 release consistency — Cargo.toml [package] version is authoritative ----

const cargo = readFileSync(join(repo, 'Cargo.toml'), 'utf8');
const cargoVersion = cargo.match(/\[package\][^[]*?\bversion\s*=\s*"([^"]+)"/s)?.[1];
if (!cargoVersion) {
  fail('Cargo.toml: could not determine [package] version');
} else {
  if (resources && resources.version !== cargoVersion) {
    fail(`resources.json: version "${resources.version}" != Cargo.toml version "${cargoVersion}"`);
  }
  const builder = readFileSync(join(dataDir, 'build-webmcp.ts'), 'utf8');
  const release = builder.match(/\brelease:\s*'([^']+)'/)?.[1];
  if (release !== `v${cargoVersion}`) {
    fail(`build-webmcp.ts: installation.release "${release}" != "v${cargoVersion}" (Cargo.toml)`);
  }
  for (const m of builder.matchAll(/'(sinter-v[^']*\.tar\.gz)'/g)) {
    if (m[1] !== `sinter-v${cargoVersion}-linux-x86_64.tar.gz`) {
      fail(`build-webmcp.ts: artifact "${m[1]}" != "sinter-v${cargoVersion}-linux-x86_64.tar.gz"`);
    }
  }
  ok(`release consistency: resources.version/build-webmcp.ts match Cargo.toml ${cargoVersion}`);
}

// 6.7 EN/JA structural parity -------------------------------------------------

if (indexes.en?.pages && indexes.ja?.pages) {
  const enPaths = indexes.en.pages.map((p) => p.path).sort();
  const jaPaths = indexes.ja.pages.map((p) => p.path).sort();
  const onlyEn = enPaths.filter((p) => !jaPaths.includes(p));
  const onlyJa = jaPaths.filter((p) => !enPaths.includes(p));
  for (const p of onlyEn) fail(`doc-index parity: "${p}" indexed in en but not ja`);
  for (const p of onlyJa) fail(`doc-index parity: "${p}" indexed in ja but not en`);
  if (!onlyEn.length && !onlyJa.length) ok('doc-index parity: en/ja index identical page sets');
}

if (resources?.resourceTypes && resourcesJa?.resourceTypes) {
  const enTypes = new Map(resources.resourceTypes.map((r) => [r.type, r]));
  for (const [type, ov] of Object.entries(resourcesJa.resourceTypes)) {
    const en = enTypes.get(type);
    if (!en) {
      fail(`resources.ja.json: overlay type "${type}" has no English resource type`);
      continue;
    }
    const enParams = new Set(en.parameters.map((p) => p.name));
    for (const name of Object.keys(ov.parameters ?? {})) {
      if (!enParams.has(name)) fail(`resources.ja.json: overlay parameter "${type}.${name}" has no English parameter`);
    }
  }
  ok('resources.ja.json: overlay keys all backed by English definitions');
}

// 6.8 tool list, type count and badge on the pages people read --------------

{
  const js = readFileSync(join(root, 'public/webmcp.js'), 'utf8');
  const tools = [...js.matchAll(/^\s+name: '(sinter_[a-z_]+)'/gm)].map((m) => m[1]).sort();
  const readOnly = [...js.matchAll(/annotations: \{ readOnlyHint: true \}/g)].length;
  if (!tools.length || readOnly !== tools.length) fail(`webmcp.js: ${tools.length} tools but ${readOnly} readOnlyHint annotations`);
  const count = { en: /any of the (\d+) types/, ja: /が一覧表示する (\d+) タイプ/ };
  for (const loc of LOCALES) {
    const page = readFileSync(join(docsDir, loc, 'reference/webmcp.md'), 'utf8');
    const listed = [...page.matchAll(/^\| `(sinter_[a-z_]+)` \|/gm)].map((m) => m[1]).sort();
    if (listed.join() !== tools.join()) fail(`${loc}/reference/webmcp.md: tools ${listed} != webmcp.js ${tools}`);
    const n = Number(page.match(count[loc])?.[1]);
    if (n !== resources?.resourceTypes?.length) fail(`${loc}/reference/webmcp.md: names ${n} resource types, resources.json has ${resources?.resourceTypes?.length}`);
  }
  const landing = readFileSync(join(root, 'src/components/landing/Landing.astro'), 'utf8');
  if (!/<a class="landing-badge" href=\{doc\('reference\/webmcp'\)\}>WebMCP Ready<\/a>/.test(landing)) fail('Landing.astro: the WebMCP badge does not link to reference/webmcp');
  ok(`reference/webmcp pages: ${tools.length} read-only tools and the type count match`);
}

// 6.9 acceptance wording of the platform data matches the release manifest --
// The manifest is committed with the docs commit of a release. Before that
// (development, release candidate) there is nothing to compare with.

{
  const manifest = join(repo, `release/evidence/v${cargoVersion}/acceptance-manifest.json`);
  if (!existsSync(manifest)) ok(`platforms: no v${cargoVersion} acceptance manifest yet, not compared`);
  else {
    const m = JSON.parse(readFileSync(manifest, 'utf8'));
    const passed = new Set(m.targets.filter((t) => t.checks.failed === 0 && t.checks.passed > 0).map((t) => t.label));
    const builder = readFileSync(join(dataDir, 'build-webmcp.ts'), 'utf8');
    const rows = [...builder.matchAll(/name: '([^']+)',[^}]*?lastAcceptance: '([^']+)'/g)];
    const label = (n) => n.toLowerCase().replace(' linux', '').replace(' lts', '').replace('almalinux', 'alma').replace(/[ .]/g, '');
    if (m.verdict !== 'GO' || rows.length !== 8) fail(`platforms: verdict ${m.verdict}, ${rows.length} rows with lastAcceptance (expected GO, 8)`);
    for (const [, name, last] of rows) {
      const good = passed.has(label(name))
        ? last === `v${cargoVersion}`
        : new RegExp(`^v\\d+\\.\\d+\\.\\d+ \\(NOT-RUN in v${cargoVersion.replaceAll('.', '\\.')}\\)$`).test(last);
      if (!good) fail(`build-webmcp.ts: ${name}: lastAcceptance "${last}" does not match the v${cargoVersion} acceptance manifest`);
      passed.delete(label(name));
    }
    if (passed.size) fail(`build-webmcp.ts: no platform row for accepted target(s) ${[...passed]}`);
    ok(`platforms: lastAcceptance matches the v${cargoVersion} acceptance manifest`);
  }
}

// 6.10 every Japanese parameter description exists; main features are found --

for (const r of resources?.resourceTypes ?? []) {
  const ov = resourcesJa?.resourceTypes?.[r.type];
  if (!ov?.summary) fail(`resources.ja.json: "${r.type}" has no summary`);
  for (const p of r.parameters) if (!ov?.parameters?.[p.name]) fail(`resources.ja.json: "${r.type}.${p.name}" is not translated`);
}
// Every place that names the number of built-in types, or lists them all, agrees with resources.json.
{
  const types = (resources?.resourceTypes ?? []).map((r) => r.type);
  const skill = (n) => join(repo, 'skills/builtin', n);
  const pages = [
    ...['sinter-overview', 'sinter-recipe', 'sinter-resource-reference'].flatMap((n) => [skill(`${n}/SKILL.md`), skill(`${n}/references/ja.md`)]),
    ...LOCALES.map((l) => join(docsDir, l, 'concepts/resources.md')),
  ];
  for (const f of pages) {
    const text = readFileSync(f, 'utf8');
    const named = [...text.matchAll(/(\d+) built-in (?:resource )?types|組み込み(?:リソース)?(?:タイプ)?[はの] ?(\d+) ?(?:種類|タイプ)/g)].map((m) => Number(m[1] ?? m[2]));
    const name = f.slice(repo.length + 1);
    if (!named.length || named.some((n) => n !== types.length)) fail(`${name}: names ${named} built-in types, resources.json has ${types.length}`);
    if (!/sinter-resource-reference|concepts/.test(name)) continue;
    for (const t of types) if (!text.includes(`\`${t}\``)) fail(`${name}: does not list "${t}"`);
  }
}
if (!readFileSync(join(dataDir, 'resources.ja.json')).equals(readFileSync(join(repo, 'skills/builtin/sinter-resource-reference/references/resources.ja.json')))) fail('resources.ja.json differs from the copy in skills/builtin');
// Extend this list with the terms of each new or changed feature.
const SEARCH_TERMS = ['install', 'backup', 'restore', 'encrypted', 'sudoers', 'timestamp', 'approval', 'auto', 'discover', 'ansible', 'audit', 'mcp', 'lock', 'handler'];
for (const loc of LOCALES) {
  for (const q of SEARCH_TERMS) {
    if (!indexes[loc]?.pages?.some((p) => `${p.title} ${p.description} ${p.keywords}`.toLowerCase().includes(q))) fail(`doc-index.${loc}: a search for "${q}" finds nothing`);
  }
}
ok(`search terms: ${SEARCH_TERMS.length} terms checked per locale`);

// --- verdict -----------------------------------------------------------------

if (failures) {
  console.error(`\nwebmcp:check FAILED — ${failures} inconsistency(ies)`);
  process.exit(1);
}
console.log('\nwebmcp:check OK');
