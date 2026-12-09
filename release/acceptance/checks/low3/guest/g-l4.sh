#!/usr/bin/env bash
# LOW-3 L4: a controller file or template changed after the approval (over
# 256 KiB, not UTF-8, sensitive). Plan: REMAINING_PLAN:402; DRAFT:213.
# Each body carries a synthetic marker (SNLOW3_BODY_*); after the approval the
# marker changes. Observed: exit code, the refusal's first lines, and how often
# the markers, the SHA-256 of either body and any 64-hex run occur in the
# apply's stdout/stderr (counts only).
. "$(dirname "$0")/lib-low3.sh"
require_setup
casedir l4; sbdir l4
D=$CTL/l4
mk() { # mk <name> <generation>: write controller file <name> with marker generation 1 or 2
  python3 -s -E - "$D/$1" "$2" <<'PY'
import sys
p, g = sys.argv[1], sys.argv[2]
name = p.rsplit("/", 1)[1]
if name == "t.tmpl":
    b = ("port={{ template.port }} SNLOW3_BODY_T%s\n" % g).encode()
elif name == "big.txt":
    line = b"snlow3 synthetic large controller source line ................................\n"
    b = line * (300 * 1024 // len(line) + 1) + ("SNLOW3_BODY_BIG%s\n" % g).encode()
elif name == "blob.bin":
    b = b"\xff\xfe\x00\x01\xc3\x28" + ("SNLOW3_BODY_BIN%s\n" % g).encode()
elif name == "s.tmpl":
    b = ("password={{ vars.pw }} SNLOW3_BODY_S%s\n" % g).encode()
open(p, "wb").write(b)
PY
}
expect L4 "a controller file or template changed after the approval (over 256 KiB, non-UTF-8, sensitive): refused; neither the body nor a digest is shown" "REMAINING_PLAN:402, DRAFT:213"
for sub in template:t.tmpl:l4-template.yaml:t.conf large:big.txt:l4-large.yaml:big.txt \
           nonutf8:blob.bin:l4-nonutf8.yaml:blob.bin sensitive:s.tmpl:l4-sensitive.yaml:s.conf; do
  IFS=: read -r name ctl recipe target <<< "$sub"
  t=L4.$name
  mk "$ctl" 1
  obs "$t" "controller_file_bytes=$(wc -c < "$D/$ctl" | tr -d ' ')"
  plan_approve "$t" "$D/$recipe"
  [ -n "$APP_ID" ] || continue
  sha1=$(sha256sum < "$D/$ctl" | cut -c1-64)
  mk "$ctl" 2
  sha2=$(sha256sum < "$D/$ctl" | cut -c1-64)
  before=$(fexists "$SB/l4/$target")
  apply_with "$t" "$D/$recipe" "$APP_ID"
  obs "$t" "target_before=$before target_after=$(fexists "$SB/l4/$target") state=[$(astate "$APP_ID")]"
  # needles: both markers and both body digests (written to a 0600 work file, never printed)
  case $name in template) m=T;; large) m=BIG;; nonutf8) m=BIN;; sensitive) m=S;; esac
  printf 'SNLOW3_BODY_%s1\nSNLOW3_BODY_%s2\n%s\n%s\n%s\n' "$m" "$m" "$sha1" "$sha2" "$CANARY" > "$WK/.l4needle"
  hx count "$WK/.l4needle" "$WK/$t.apply.json" "$WK/$t.apply.err" | sed "s/^/OBS $t body_or_body_digest_or_canary_count /"
  rm -f -- "$WK/.l4needle"
  hx hex64 "$WK/$t.apply.json" "$WK/$t.apply.err" | sed "s/^/OBS $t hex64_count /"
  ledger "$APP_ID" | sed "s/^/OBS $t ledger /"
done
echo CASE_DONE
