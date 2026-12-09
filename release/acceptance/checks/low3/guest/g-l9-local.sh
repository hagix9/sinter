#!/usr/bin/env bash
# LOW-3 L9, local part: a local approval record made by the frozen v1.17.1
# is refused by the binary under test, with no automatic fallback.
# Plan: REMAINING_PLAN:407; DRAFT:218 (the record is made with the published
# v1.17.1 artifact, the staging copy of the tarball, SHA-256 checked first; no
# new download). The full SHA-256 is the one of
# SINTER_V1171_ACCEPTANCE_REPORT_2026-12-05.md:35 / :121 (DRAFT:218 "f1b0e64e…").
# The old record's schema is sinter-approval/1 (src/risk/approval.rs:39-40,
# refused at :574-578; listed as unsupported at :694-711).
#
#   g-l9-local.sh <guest path of sinter-v1.17.1-linux-x86_64.tar.gz>
# Extracts it to /var/lib/snlow3/v1171 and installs the one `sinter` it holds
# as /var/lib/snlow3/bin/sinter-1.17.1 (also used by the tunnel step).
. "$(dirname "$0")/lib-low3.sh"
require_setup
V1171_TARBALL_SHA256=f1b0e64e81d9491ab6b89deb259b73371b6ec036e7f93311fef7ba48516955af
tb=${1:-}
expect L9 "old formats (v1.17.x local record): refused, no automatic fallback" "REMAINING_PLAN:407, DRAFT:218"
[ -n "$tb" ] && [ -f "$tb" ] || { obs L9.local "not-run: no v1.17.1 tarball given"; echo CASE_DONE; exit 0; }
got=$(sha256sum < "$tb" | cut -c1-64)
if [ "$got" != "$V1171_TARBALL_SHA256" ]; then
  obs L9.local "not-run: the tarball's SHA-256 is not the published v1.17.1 artifact (first 16: ${got:0:16})"
  echo CASE_DONE; exit 0
fi
obs L9.local "tarball_sha256_verified=yes"
rm -rf -- "$SN/v1171"; install -d -m 0700 "$SN/v1171"
tar -xzf "$tb" -C "$SN/v1171" --no-same-owner || { obs L9.local "not-run: the tarball does not extract"; echo CASE_DONE; exit 0; }
mapfile -t found < <(find "$SN/v1171" -type f -name sinter)
[ "${#found[@]}" = 1 ] || { obs L9.local "not-run: expected exactly one sinter in the tarball, found ${#found[@]}"; echo CASE_DONE; exit 0; }
install -m 0755 -o root -g root "${found[0]}" "$SN/bin/sinter-1.17.1"
OLD=$SN/bin/sinter-1.17.1
obs L9.local "old_binary=$("$OLD" --version 2>&1 | head -1) old_binary_sha256=$(sha256sum < "$OLD" | cut -c1-64)"

casedir l9; sbdir l9
R=$CTL/l9/l9.yaml
# the record is made by v1.17.1 against the same approval store
rm -rf -- "${REQ:?}/L9.old"; install -d -m 0700 "$REQ/L9.old"
( cd "$CTL/l9" && XDG_STATE_HOME="$ST" NO_COLOR=1 "$OLD" plan "$R" "${TGT[@]}" --approval-request "$REQ/L9.old" ) \
  > "$WK/L9.old.plan.json" 2> "$WK/L9.old.plan.err"
obs L9.old "v1171_plan_rc=$?"
q=$(find "$REQ/L9.old" -maxdepth 1 -type f -name '*.request.json' | head -1)
if [ -z "$q" ]; then
  errs L9.old "$WK/L9.old.plan.err"
  obs L9.local "not-run: v1.17.1 wrote no request"; echo CASE_DONE; exit 0
fi
XDG_STATE_HOME="$ST" NO_COLOR=1 python3 -s -E "$SD/pty_approve.py" "$OLD" approve "$q" > "$WK/L9.old.approve.out" 2>&1
obs L9.old "v1171_approve_rc=$?"
id=$(tr -d '\r' < "$WK/L9.old.approve.out" | sed -n 's/^approved: \([0-9a-f]\{32\}\)$/\1/p')
[ -n "$id" ] || { obs L9.local "not-run: v1.17.1 made no record"; echo CASE_DONE; exit 0; }
hx record "$ST/sinter/approvals/$id.json" | sed 's/^/OBS L9.old record /'
u0=$(find "$ST/sinter/used" -type f | wc -l | tr -d ' ')
obs L9.local "state_listed_by_new=[$(astate "$id")] f.conf_before=$(fstate "$SB/l9/f.conf")"
apply_with L9.local "$R" "$id"
obs L9.local "f.conf_after=$(fstate "$SB/l9/f.conf") state=[$(astate "$id")] used_markers_before=$u0 used_markers_after=$(find "$ST/sinter/used" -type f | wc -l | tr -d ' ')"
echo CASE_DONE
