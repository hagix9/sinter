#!/usr/bin/env bash
# Schema-validate every example recipe and every complete recipe in the docs
# (S151-11 / WEB-07) with the built binary — no target, no network, no secret.
#
#   .github/scripts/validate-examples.sh <path/to/sinter> [--self-test]
#
# * examples/**/*.yaml: every recipe and bundle (inventories are skipped:
#   a file with a top-level `hosts:` and no `resources:`/`recipes:`). New
#   files are picked up automatically.
# * docs-site/src/content/docs/**/*.md{,x}: every ```yaml block that is a
#   complete recipe — it starts with `version: 1` or has a top-level
#   `resources:` — is validated as written (so a sample missing `version` or a
#   field fails). Fragments, schema illustrations with `<placeholder>` tokens
#   and bundle examples (top-level `recipes:`, which name files that are not
#   in the docs) are skipped.
# * TOML recipes the same way: examples/**/*.toml with `[[resources]]` (plugin
#   and catalog files have none), and ```toml blocks of the docs that start
#   with `version = 1`. That a pair `x.yaml` / `x.toml` is one recipe is tested
#   by tests/example_recipes.rs.
# * A `{ secret: <path> }` reference gets a placeholder copy of an existing
#   age fixture (tests/fixtures/secrets/go-recipient.age): validate checks
#   the reference and the age header only, never decrypts.
# * The copies live under /tmp (the hosted runner's /home carries a default
#   ACL that the controller-side trust check rightly refuses).
# * A file that another example includes is a fragment: it is validated as part
#   of the recipe that includes it, not on its own. An included file that git
#   ignores (local secrets) is supplied, in the copy only, from a committed
#   synthetic sample beside its directory (`X/file.yaml` <- `X.example/file.yaml`).
# * A file this script itself creates as a `source:` placeholder is not a
#   recipe: it is recorded and never validated on its own (it exists only so
#   that the recipe naming it passes the source check).
# * Recipes with `plugins:` are validated against a temporary plugin root that
#   holds this repository's first-party plugin and catalog files, pinned by
#   sha256 and attesting nothing (see the comment where it is built).
# * The recipe of the third-party plugin guide is validated the way that guide
#   says: the sample plugin of examples/third-party-plugin is packaged, installed
#   unsigned into a development store of its own and loaded with --dev-plugins.
# * The recipe of the API plugin guide is validated the way that guide says: the
#   starter is renamed and packaged with the guide's commands, installed into a
#   development store of its own, and `validate --api example` reads the profile
#   printed on that page (with the digest of the catalog filled in and an age
#   fixture as the token). validate contacts nothing and decrypts nothing. The
#   same recipe with an unknown field must be refused. A Sinter built without
#   the feature `api` must refuse the recipe with the reason the guide gives.
# * One block is left out by name: the recipe of the plugin quickstart uses
#   version 0.2.0 of a plugin that the reader makes on that page. The test
#   tests/plugin_quickstart_docs.rs runs the page as written, including
#   `sinter validate recipe.yml` on that block; the block is left out only
#   while that test names the page and the page has that command.
# --self-test also proves, against synthetic inputs, that an invalid example
# (YAML and TOML), a
# docs recipe without `version`, an example with a missing source, a plugin
# example with an unknown field and one naming a plugin version the root does
# not hold each make this script fail, and that a handler fragment, a
# `<placeholder>` sample and a generated source placeholder do not.
set -euo pipefail
SINTER=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
ROOT=$(git rev-parse --show-toplevel)
PLACEHOLDER="$ROOT/tests/fixtures/secrets/go-recipient.age"
WORK=$(mktemp -d /tmp/sinter-examples.XXXXXX)
trap 'rm -rf "$WORK"' EXIT
cp -R "$ROOT/examples" "$WORK/examples"
mkdir -p "$WORK/docs"

# Complete recipes from the docs (and, in --self-test, from synthetic pages).
extract_docs() {
python3 - "$1" "$WORK/docs" <<'PY'
import os, re, sys
src, dst = sys.argv[1], sys.argv[2]
n = 0
for d, _, files in os.walk(src):
    for f in sorted(files):
        if not f.endswith((".md", ".mdx")):
            continue
        rel = os.path.relpath(os.path.join(d, f), src)
        text = open(os.path.join(d, f), encoding="utf-8").read()
        for i, block in enumerate(re.findall(r"```ya?ml[^\n]*\n(.*?)```", text, re.S)):
            first = next((l for l in block.splitlines() if l.strip() and not l.lstrip().startswith("#")), "")
            top = [l for l in block.splitlines() if l and not l[0].isspace() and not l.startswith("#")]
            is_recipe = first.strip() == "version: 1" or any(l.startswith("resources:") for l in top)
            is_bundle = any(l.startswith("recipes:") for l in top)
            # A schema illustration with <placeholder> tokens is not a sample.
            if not is_recipe or is_bundle or re.search(r"<[a-z_]+>", block):
                continue
            name = rel.replace(os.sep, "__").rsplit(".", 1)[0] + f"__{i}.yaml"
            open(os.path.join(dst, name), "w", encoding="utf-8").write(block)
            n += 1
        for i, block in enumerate(re.findall(r"```toml[^\n]*\n(.*?)```", text, re.S)):
            first = next((l for l in block.splitlines() if l.strip() and not l.lstrip().startswith("#")), "")
            if first.strip() != "version = 1" or "[[resources]]" not in block or re.search(r"<[a-z_]+>", block):
                continue
            name = rel.replace(os.sep, "__").rsplit(".", 1)[0] + f"__t{i}.toml"
            open(os.path.join(dst, name), "w", encoding="utf-8").write(block)
            n += 1
print(f"docs: {n} complete recipe block(s) extracted")
PY
}
extract_docs "$ROOT/docs-site/src/content/docs"
# Guard against a silent no-op (docs moved, fence syntax changed, ...).
MIN_DOCS=36
MIN_EXAMPLES=15
docs_n=$(find "$WORK/docs" -name '*.yaml' -type f | wc -l | tr -d ' ')
ex_n=$(find "$WORK/examples" -name '*.yaml' -type f | wc -l | tr -d ' ')
if [ "$docs_n" -lt "$MIN_DOCS" ] || [ "$ex_n" -lt "$MIN_EXAMPLES" ]; then
  echo "::error::too few recipes found (docs $docs_n < $MIN_DOCS or examples $ex_n < $MIN_EXAMPLES)"; exit 1
fi

# --self-test inputs. Synthetic only; they are added after the floors above, so
# the floors apply to the real docs and examples. The docs page holds, in this
# order: [0] a valid complete recipe whose `source:` names a .yaml file (a
# generated placeholder must not be validated as a recipe), [1] a complete
# recipe without `version` (must fail), [2] a handlers-only fragment and [3] a
# sample with a <placeholder> token (neither is a complete recipe: not
# extracted).
if [ "${2:-}" = --self-test ]; then
  mkdir -p "$WORK/selftest-docs"
  cat > "$WORK/selftest-docs/zz-self-test.md" <<'MD'
```yaml
version: 1
resources:
  - id: st_ok
    type: file
    with:
      path: /etc/zz-self-test.conf
      source: files/zz-self-test-source.yaml
```

```yaml
resources:
  - id: st_no_version
    type: file
    with:
      path: /etc/zz-self-test.conf
      content: x
```

```yaml
handlers:
  - id: st_fragment
    type: ca_trust
```

```yaml
version: 1
resources:
  - id: st_placeholder
    type: file
    with:
      path: /etc/<name>.conf
      content: x
```
MD
  extract_docs "$WORK/selftest-docs"
  [ "$(find "$WORK/docs" -name 'zz-self-test__*.yaml' | wc -l | tr -d ' ')" = 2 ] \
    || { echo "::error::self-test: expected exactly 2 synthetic docs recipes to be extracted"; exit 1; }
  printf 'version: 1\nresources:\n  - id: bad\n    type: file\n    with:\n      path: relative/path\n      no_such_field: 1\n' > "$WORK/examples/zz-self-test-invalid.yaml"
  printf 'version = 1\n[[resources]]\nid = "bad"\ntype = "file"\n[resources.with]\npath = "relative/path"\n' > "$WORK/examples/zz-self-test-invalid.toml"
  printf 'version: 1\nresources:\n  - id: bad_source\n    type: file\n    with:\n      path: /etc/zz-self-test.conf\n      source: ""\n' > "$WORK/examples/zz-self-test-empty-source.yaml"
  # Plugin examples are checked against the first-party plugin root: an unknown
  # field of a plugin type and a plugin version the root does not hold must fail.
  printf 'version: 1\nplugins:\n  - { id: nginx, version: 0.1.0 }\nhandlers:\n  - { id: reload-nginx, type: plugin, plugin: nginx, op: reload }\nresources:\n  - id: st_site\n    type: nginx.site\n    with:\n      name: st\n      listen: [80]\n      server_name: [st.example.org]\n      root: /var/www/st\n      no_such_field: 1\n    notify: [reload-nginx]\n' > "$WORK/examples/zz-self-test-plugin-field.yaml"
  printf 'version: 1\nplugins:\n  - { id: nginx, version: 9.9.9 }\nresources:\n  - id: st_install\n    type: nginx.install\n    with: {}\n' > "$WORK/examples/zz-self-test-plugin-version.yaml"
fi

# Template sources named by docs samples (relative to the recipe) get a
# placeholder; the examples ship their own. A placeholder this loop creates is
# recorded: it is a stand-in file, not a recipe, and is never validated.
PLACEHOLDERS="$WORK/placeholders.txt"
: > "$PLACEHOLDERS"
while IFS= read -r f; do
  dir=$(dirname "$f")
  { grep -oE '^ *source: *[^ #]+' "$f" || true; } | sed -E 's/^ *source: *//' | while IFS= read -r ref; do
    case "$ref" in /*|*..*|*'{{'*) continue ;; esac
    mkdir -p "$dir/$(dirname "$ref")"
    if [ ! -e "$dir/$ref" ]; then
      printf 'placeholder\n' > "$dir/$ref"
      echo "${dir#"$WORK"/}/$ref" >> "$PLACEHOLDERS"
    fi
  done
done < <(find "$WORK/docs" -name '*.yaml' -type f)

# Secret placeholders for every referenced path (relative to the recipe).
while IFS= read -r f; do
  dir=$(dirname "$f")
  { grep -oE 'secret: *[^ },]+' "$f" || true; } | sed -E 's/secret: *//' | while IFS= read -r ref; do
    case "$ref" in /*|*..*) continue ;; esac
    mkdir -p "$dir/$(dirname "$ref")"
    [ -e "$dir/$ref" ] || cp "$PLACEHOLDER" "$dir/$ref"
  done
done < <(find "$WORK" -name '*.yaml' -type f)

# Complete recipes that enable first-party plugins (`plugins:`) are validated
# against a plugin root holding this repository's first-party plugin and catalog
# files, copied byte for byte (validate loads the plugin types from the root; it
# runs no operation and contacts nothing). trust.toml pins each file's sha256
# and attests nothing: no observe or validator operation is attested and no
# mutate operation is allowed (plan and apply are never run here).
# This is not a relaxation: without a plugin root `validate` stops at "cannot
# resolve the plugin root" and checks none of the recipe, so a plugin example
# was never schema-checked. With the root the plugin's field kinds, required
# fields, handler rules and expansion are all checked; only this repository's
# first-party files are offered, an unknown plugin id or version still fails,
# and the --self-test proves that a broken plugin example still fails. Format-2
# plugins (nginx 0.1.0, apache 0.2.0) cannot be installed by `sinter plugin
# install`, so the root is built here the way the plugin guides describe.
PLUGIN_ROOT="$WORK/plugin-root"
mkdir -m 700 "$PLUGIN_ROOT" "$PLUGIN_ROOT/catalogs" "$PLUGIN_ROOT/plugins"
for kind in catalogs plugins; do
  for src in "$ROOT/plugins/first-party/$kind"/*.toml; do
    install -m 600 "$src" "$PLUGIN_ROOT/$kind/$(basename "$src")"
  done
done
python3 - "$PLUGIN_ROOT" > "$PLUGIN_ROOT/trust.toml" <<'PY2'
import hashlib, os, re, sys
root = sys.argv[1]
print("format = 1")
for kind, table, suffix in (("catalogs", "catalog", ".catalog.toml"), ("plugins", "plugin", ".plugin.toml")):
    for f in sorted(os.listdir(os.path.join(root, kind))):
        m = re.fullmatch(r"([a-z0-9_]+)-([0-9][0-9.]*)" + re.escape(suffix), f)
        if not m:
            sys.exit(f"unexpected first-party file name: {kind}/{f}")
        digest = hashlib.sha256(open(os.path.join(root, kind, f), "rb").read()).hexdigest()
        print(f'\n[[{table}]]\nid = "{m.group(1)}"\nversion = "{m.group(2)}"\nsha256 = "{digest}"')
        if table == "catalog":
            print("attested_observe = []\nallowed_mutate = []")
PY2
chmod 600 "$PLUGIN_ROOT/trust.toml"

# The sample third-party plugin, in a development store of its own (never mixed
# with the first-party root; only the guide's recipe is validated against it).
DEV_ROOT="$WORK/dev-root"
SAMPLE="$ROOT/examples/third-party-plugin"
mkdir -m 700 "$DEV_ROOT"
"$SAMPLE/build-package.sh" --out "$WORK/sample.tar.gz" > /dev/null
sample_digest=$(python3 -c 'import hashlib, sys; print(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())' "$SAMPLE/example_marker/catalogs/example_marker-0.1.0.catalog.toml")
if ! out=$("$SINTER" plugin install "$WORK/sample.tar.gz" --unsigned --yes --catalog-sha256 "$sample_digest" --plugin-root "$DEV_ROOT" 2>&1); then
  echo "::error::the sample third-party plugin does not install: $out"; exit 1
fi

# The plugin of the API plugin guide, made with the commands of that page.
API_DIR="$WORK/api-guide"
mkdir -m 700 "$API_DIR" "$API_DIR/root"
cp -R "$ROOT/examples/plugin-starter-api" "$API_DIR/plugin"
cp "$ROOT/examples/plugin-starter/rename.sh" "$ROOT/examples/plugin-starter/package.sh" "$API_DIR/plugin/"
(cd "$API_DIR/plugin" && ./rename.sh example_api my_api 0.1.0 --publisher my-name && ./package.sh my_api .) > /dev/null
api_digest=$(python3 -c 'import hashlib, sys; print(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())' "$API_DIR/plugin/my_api/catalogs/my_api-0.1.0.catalog.toml")
if ! out=$("$SINTER" plugin install "$API_DIR/plugin/my_api-0.1.0.tar.gz" --unsigned --yes --catalog-sha256 "$api_digest" --plugin-root "$API_DIR/root" 2>&1); then
  echo "::error::the plugin of the API plugin guide does not install: $out"; exit 1
fi
# The profile as each language's page prints it.
for lang in en ja; do
  mkdir -p -m 700 "$API_DIR/$lang/sinter/secrets"
  install -m 600 "$PLACEHOLDER" "$API_DIR/$lang/sinter/secrets/example-read.age"
  python3 - "$ROOT/docs-site/src/content/docs/$lang/guides/api-plugins.md" "$api_digest" > "$API_DIR/$lang/sinter/api.toml" <<'PY3'
import re, sys
blocks = [b for b in re.findall(r"```toml[^\n]*\n(.*?)```", open(sys.argv[1], encoding="utf-8").read(), re.S) if b.startswith("[api.example]\n")]
if len(blocks) != 1:
    sys.exit(f"{sys.argv[1]}: expected one profile [api.example], got {len(blocks)}")
text, n = re.subn(r'(?m)^attest_reads = "[^"]*"', f'attest_reads = "{sys.argv[2]}"', blocks[0])
if n != 1:
    sys.exit(f"{sys.argv[1]}: expected one attest_reads line, got {n}")
print(text, end="")
PY3
  chmod 600 "$API_DIR/$lang/sinter/api.toml"
done
# api_guide <lang> <recipe>: as the page says; see the header comment.
api_guide() {
  local out bad
  bad="$API_DIR/$1/unknown-field.yaml"
  sed 's/mode: strict/mode: strict, no_such_field: 1/' "$2" > "$bad"
  if cmp -s "$2" "$bad"; then echo "the recipe of the page no longer has \`mode: strict\`"; return 1; fi
  out=$("$SINTER" validate --plugin-root "$API_DIR/root" --dev-plugins "$2" 2>&1) && { echo "accepted without --api"; return 1; }
  case "$out" in *"this Sinter has no HTTPS operations"*) return 0 ;; esac
  if XDG_CONFIG_HOME="$API_DIR/$1" "$SINTER" validate --plugin-root "$API_DIR/root" --dev-plugins --api example "$bad" > "$bad.out" 2>&1; then
    echo "a recipe with an unknown field was accepted"; return 1
  fi
  grep -q 'no_such_field' "$bad.out" || { echo "refused for another reason: $(cat "$bad.out")"; return 1; }
  XDG_CONFIG_HOME="$API_DIR/$1" "$SINTER" validate --plugin-root "$API_DIR/root" --dev-plugins --api example "$2" 2>&1
}

# Files another example includes are fragments: they are validated as part of
# the recipe that includes them, not on their own. An included file that git
# ignores (local secrets the operator generates) is supplied, in the copy only,
# from the committed synthetic sample beside its directory:
# `<dir>/X/file.yaml` <- `<dir>/X.example/file.yaml`. Without a sample the
# include stays missing and validation fails, as it should.
FRAGMENTS="$WORK/fragments.txt"
python3 - "$WORK" "$ROOT" "$FRAGMENTS" <<'PY'
import os, re, shutil, subprocess, sys
work, root, out = sys.argv[1], sys.argv[2], sys.argv[3]
frags = set()
for d, _, files in os.walk(os.path.join(work, "examples")):
    for f in sorted(files):
        if not f.endswith((".yaml", ".yml")):
            continue
        lines = open(os.path.join(d, f), encoding="utf-8").read().splitlines()
        inc = False
        for line in lines:
            if re.match(r"^include:\s*$", line):
                inc = True
                continue
            if inc and line and not line[0].isspace() and not line.startswith("#"):
                inc = False
            m = re.match(r"^\s+-\s+([^\s#]+)", line) if inc else None
            if not m:
                continue
            ref = m.group(1).strip("'\"")
            if ref.startswith("/") or ".." in ref.split("/"):
                continue
            target = os.path.normpath(os.path.join(d, ref))
            frags.add(os.path.relpath(target, work))
            if os.path.exists(target) or "/" not in ref:
                continue
            original = os.path.join(root, os.path.relpath(target, work))
            ignored = subprocess.run(["git", "-C", root, "check-ignore", "-q", original]).returncode == 0
            head, rest = ref.split("/", 1)
            sample = os.path.join(d, head + ".example", rest)
            if ignored and os.path.isfile(sample):
                os.makedirs(os.path.dirname(target), exist_ok=True)
                shutil.copyfile(sample, target)
                print(f"sample for ignored include: {os.path.relpath(target, work)}")
open(out, "w").write("".join(f + "\n" for f in sorted(frags)))
PY

checked=0; failed=0; skipped_ph=0; failed_list=""
while IFS= read -r f; do
  rel=${f#"$WORK"/}
  if grep -qxF "$rel" "$PLACEHOLDERS"; then
    skipped_ph=$((skipped_ph + 1)); echo "skip (generated source placeholder): $rel"; continue
  fi
  if grep -qE '^hosts:' "$f" && ! grep -qE '^(resources|recipes):' "$f"; then
    echo "skip (inventory): $rel"; continue
  fi
  if grep -qxF "$rel" "$FRAGMENTS"; then
    echo "skip (included by another example): $rel"; continue
  fi
  roots=(--plugin-root "$PLUGIN_ROOT")
  case "$rel" in docs/en__guides__third-party-plugins__0.yaml|docs/ja__guides__third-party-plugins__0.yaml)
    roots=(--plugin-root "$DEV_ROOT" --dev-plugins) ;;
  esac
  case "$rel" in docs/en__guides__plugin-quickstart__0.yaml|docs/ja__guides__plugin-quickstart__0.yaml)
    lang=${rel#docs/}; lang=${lang%%__*}
    if grep -qF '{ id: my_marker, version: 0.2.0 }' "$f" \
       && grep -qF 'page("en", "plugin-quickstart")' "$ROOT/tests/plugin_quickstart_docs.rs" \
       && grep -qx 'sinter validate recipe.yml' "$ROOT/docs-site/src/content/docs/$lang/guides/plugin-quickstart.md"; then
      echo "skip (run as written by tests/plugin_quickstart_docs.rs): $rel"; continue
    fi ;;
  esac
  check=("$SINTER" validate "${roots[@]}" "$f")
  case "$rel" in docs/en__guides__api-plugins__0.yaml) check=(api_guide en "$f") ;;
    docs/ja__guides__api-plugins__0.yaml) check=(api_guide ja "$f") ;;
  esac
  if out=$("${check[@]}" 2>&1); then
    checked=$((checked + 1))
  else
    failed=$((failed + 1)); failed_list="$failed_list$rel"$'\n'; echo "::error::$rel: $out"
  fi
done < <({ find "$WORK/examples" "$WORK/docs" -name '*.yaml' -type f
  find "$WORK/examples" "$WORK/docs" -name '*.toml' -type f -exec grep -l '^\[\[resources\]\]' {} +
} | sort)

echo "validated $checked recipe(s); $failed failed; $skipped_ph generated placeholder(s) not validated"
if [ "${2:-}" = --self-test ]; then
  # Exactly these, no more and no less: a broken extraction or a missing
  # rejection must not hide behind a matching count.
  expected=$'docs/zz-self-test__1.yaml\nexamples/zz-self-test-empty-source.yaml\nexamples/zz-self-test-invalid.toml\nexamples/zz-self-test-invalid.yaml\nexamples/zz-self-test-plugin-field.yaml\nexamples/zz-self-test-plugin-version.yaml'
  if [ "$(printf '%s' "$failed_list" | sort)" = "$expected" ]; then
    echo "self-test: the 6 invalid synthetic recipes were rejected; the valid, fragment and placeholder inputs were not"; exit 0
  fi
  echo "::error::self-test: expected exactly the failures [$(echo "$expected" | tr '\n' ' ')], got [$(printf '%s' "$failed_list" | tr '\n' ' ')]"; exit 1
fi
# The floor counts what was validated, not what was found: a script that
# silently skips (or fails to reach) most of the recipes must not pass.
MIN_VALIDATED=55
if [ "$checked" -lt "$MIN_VALIDATED" ]; then
  echo "::error::too few recipes validated ($checked < $MIN_VALIDATED)"; exit 1
fi
[ "$failed" -eq 0 ]
