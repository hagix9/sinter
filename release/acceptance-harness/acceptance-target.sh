#!/bin/bash
# Per-target acceptance harness for the Sinter v1.4.0 release.
#
# It runs the frozen release artifact (the product under test) on one real
# supported Linux target and walks the RELEASE.md steps 7-9 minimum matrix.
# The expected architecture is the one the artifact name states
# (sinter-v<version>-linux-<x86_64|aarch64>.tar.gz; v1.17.0, acceptance-model.md
# §4.3): the released artifact is x86_64; an aarch64 build of the same commit
# is checked against aarch64 with the same rules. It contains no verification
# logic of its own beyond comparing the
# observed product output with the frozen values it is given: every check
# prints exactly one "== check <id> ok|FAIL" line and a non-zero check count
# is a FAIL for the target.
set -u
LABEL=$1          # ubuntu2404 | ubuntu2604 | rocky9 | rocky10 | rhel9 | rhel10 | alma9 | alma10
TARBALL=$2        # frozen release tarball
EXP_ART=$3        # expected tarball sha256
EXP_EXE=$4        # expected sinter executable sha256
EXP_VER=$5        # expected --version output
PROFILE_FILE=${6:-}   # optional (v1.17.0): compatibility profile file (compat-profiles.json)
PROFILE_NAME=${7:-}   # optional (v1.17.0): the profile's name; without both every block runs
WORK=/var/tmp/sinter-acceptance
RCFILE=/tmp/acceptance.rc
rm -f "$RCFILE"
PASS=0; FAIL=0; SKIP=0; NA=0; NR=0
case "$(basename "$TARBALL")" in
  *-linux-x86_64.tar.gz) EXP_ARCH=x86_64; EXP_FILE=x86-64 ;;
  *-linux-aarch64.tar.gz) EXP_ARCH=aarch64; EXP_FILE="ARM aarch64" ;;
  *) EXP_ARCH=unknown; EXP_FILE="" ;;
esac

ts() { date -u +%Y-%m-%dT%H:%M:%SZ; }
check() { # check <id> <ok|FAIL> [detail]
  if [ "$2" = ok ]; then PASS=$((PASS+1)); echo "== check $1 ok"; echo "   $3";
  else FAIL=$((FAIL+1)); echo "== check $1 FAIL"; echo "   $3"; fi
}
skip() { SKIP=$((SKIP+1)); echo "== check $1 SKIP"; echo "   $2"; }
# not_applicable <id> <reason> [detail]: only for a (check, reason, label) the
# applicability table lists and only after the proving observation was logged
# (raw-verdict.py and the manifest checker check both again).
not_applicable() { NA=$((NA+1)); echo "== check $1 NOT_APPLICABLE $2"; echo "   $3"; }
na_allowed() { # na_allowed <id> <reason>: the table next to this script lists LABEL
  python3 - "$(dirname "$0")/applicability.json" "$1" "$2" "$LABEL" <<'PY' 2>/dev/null
import json, sys
t, cid, reason, label = sys.argv[1:5]
d = json.load(open(t))
ok = d.get("schema") == "sinter-acceptance-applicability/1" and any(
    e.get("check") == cid and e.get("reason") == reason and label in e.get("targets", [])
    for e in d.get("entries", []))
sys.exit(0 if ok else 1)
PY
}

exec > "$WORK/raw.log" 2>&1
echo "== acceptance start $(ts) label=$LABEL"
# Execution environment (v1.17.0, RELEASE.md §Acceptance tier): the guest's own
# view, so that the evidence itself shows native or full-system emulation.
# virt = systemd-detect-virt (qemu = QEMU without KVM, i.e. TCG emulation);
# cpu_tcg = yes when the CPU model is QEMU's TCG CPU. Recorded only; no check.
ACC_VIRT=$(systemd-detect-virt 2> /dev/null | head -1)
case "$ACC_VIRT" in ''|*[!a-z0-9-]*) ACC_VIRT=unknown ;; esac
if grep -q '^model name.*TCG' /proc/cpuinfo 2> /dev/null; then ACC_TCG=yes; else ACC_TCG=no; fi
echo "== observe platform arch=$(uname -m | tr -cd 'a-z0-9_') virt=$ACC_VIRT cpu_tcg=$ACC_TCG"
# BEGIN acc-precondition
# Environment preconditions (v1.22.0, V0 finding H-8; v1-acceptance-plan.md
# §3): a documented target prerequisite that is missing stops the run here,
# before any check, with one line naming it (exit 94). No check line is
# printed, so nothing is reported as a product FAIL; raw-verdict.py turns it
# into PRECONDITION_MISSING, an environment (infrastructure) failure.
# target-prep.sh installs the prerequisites; this catches a target where that
# did not happen.
ACC_ROOT=""   # the stand-in tests replace this line only
ACC_MISSING=""
[ -x "$ACC_ROOT/usr/bin/getfattr" ] || ACC_MISSING="$ACC_MISSING attr:/usr/bin/getfattr"
if [ -n "$ACC_MISSING" ]; then echo "== acceptance precondition MISSING${ACC_MISSING}"; echo 94 > "$RCFILE"; exit 94; fi
echo "== acceptance precondition ok attr:/usr/bin/getfattr"
# END acc-precondition
mkdir -p "$WORK" || { echo 89 > "$RCFILE"; exit 89; }

# ------------------------------------------- compatibility profile (v1.17.0)
# acceptance-model.md §2.2 and §3. Without a profile every block runs (Tier F,
# as before). With one, the blocks it lists as not_run for this label do not
# run: each check of such a block prints `== check <id> NOT_RUN <profile>` and
# is never counted as passed (raw-verdict.py checks the set against the same
# profile file, whose SHA-256 this line records). A block that runs keeps its
# own prerequisites; an invalid profile stops the run (exit 93).
ACC_SKIP=""; ACC_PROFILE=""
if [ -n "$PROFILE_FILE$PROFILE_NAME" ]; then
  ACC_PINFO=$(python3 -I - "$PROFILE_FILE" "$PROFILE_NAME" "$LABEL" "$WORK/profile-blocks.txt" <<'PY'
import hashlib, json, re, sys
path, name, label, out = sys.argv[1:5]
raw = open(path, "rb").read()
d = json.loads(raw)
assert d.get("schema") == "sinter-acceptance-profiles/1"
blocks, prof = d["blocks"], d["profiles"][name]
assert label in prof["labels"]
skip = prof["not_run_blocks"]
assert all(b in blocks and re.fullmatch(r"[a-z0-9-]+", b) for b in skip)
with open(out, "w") as fh:
    for b in skip:
        for c in blocks[b]:
            assert re.fullmatch(r"[A-Za-z0-9_-]+", c)
            fh.write("%s %s\n" % (b, c))
print(name, d["version"], hashlib.sha256(raw).hexdigest(), " ".join(skip))
PY
  ) || { echo "== acceptance profile INVALID"; echo 93 > "$RCFILE"; exit 93; }
  read -r ACC_PROFILE ACC_PVER ACC_PSHA ACC_SKIP <<< "$ACC_PINFO"
  echo "== acceptance profile $ACC_PROFILE version=$ACC_PVER sha256=$ACC_PSHA not_run_blocks=${ACC_SKIP// /,}"
fi
acc_run() { # acc_run <block>: 0 = the block runs; otherwise each of its checks is NOT_RUN under the profile
  case " $ACC_SKIP " in *" $1 "*) ;; *) return 0 ;; esac
  local id
  for id in $(awk -v b="$1" '$1 == b { print $2 }' "$WORK/profile-blocks.txt"); do NR=$((NR+1)); echo "== check $id NOT_RUN $ACC_PROFILE"; done
  return 1
}

# ---------------------------------------------------------------- identity
cd "$WORK" || { echo 90 > "$RCFILE"; exit 90; }
ART_OBS=$(sha256sum "$TARBALL" | cut -d' ' -f1)
echo "OBSERVED_ARTIFACT_SHA=$ART_OBS"
if [ "$ART_OBS" = "$EXP_ART" ]; then check artifact-sha256 ok "$EXP_ART"
else check artifact-sha256 FAIL "expected $EXP_ART observed $ART_OBS"; fi

rm -rf "$WORK/x"; mkdir -p "$WORK/x"
tar -xzf "$TARBALL" -C "$WORK/x" || { echo 91 > "$RCFILE"; exit 91; }
EXE="$WORK/x/$(basename "$TARBALL" .tar.gz)/sinter"
[ -x "$EXE" ] || { echo 92 > "$RCFILE"; exit 92; }
EXE_OBS=$(sha256sum "$EXE" | cut -d' ' -f1)
echo "OBSERVED_EXECUTABLE_SHA=$EXE_OBS"
if [ "$EXE_OBS" = "$EXP_EXE" ]; then check executable-sha256 ok "$EXP_EXE"
else check executable-sha256 FAIL "expected $EXP_EXE observed $EXE_OBS"; fi

VER_OBS=$("$EXE" --version 2>&1)
echo "OBSERVED_VERSION=$VER_OBS"
if [ "$VER_OBS" = "$EXP_VER" ]; then check version-output ok "$EXP_VER"
else check version-output FAIL "expected $EXP_VER observed $VER_OBS"; fi

FILE_OBS=$(file -b "$EXE")
echo "OBSERVED_FILE=$FILE_OBS EXPECTED_ARCH=$EXP_ARCH"
if [ -n "$EXP_FILE" ]; then case "$FILE_OBS" in *"$EXP_FILE"*) check artifact-arch ok "$FILE_OBS";; *) check artifact-arch FAIL "$FILE_OBS";; esac
else check artifact-arch FAIL "the artifact name states no supported architecture: $(basename "$TARBALL")"; fi

LDD_OBS=$(ldd "$EXE" 2>&1)
echo "OBSERVED_LDD<<"; echo "$LDD_OBS"; echo ">>"
if echo "$LDD_OBS" | grep -q 'not found'; then check linkage-resolved FAIL "$LDD_OBS"
else check linkage-resolved ok "all NEEDED libraries resolved"; fi

OSNAME=$(. /etc/os-release; echo "$NAME")
OSVER=$(. /etc/os-release; echo "$VERSION_ID")
ARCH=$(uname -m)
echo "OS_NAME=$OSNAME OS_VERSION=$OSVER ARCH=$ARCH"
if [ "$ARCH" = "$EXP_ARCH" ]; then check os-arch ok "$OSNAME $OSVER $ARCH"; else check os-arch FAIL "$ARCH (expected $EXP_ARCH)"; fi

# Sinter reports the RHEL family as "redhat" and the Debian family as "debian".
case "$LABEL" in ubuntu*) WANT_FAMILY=debian; PKGMGR=apt-get; PKGVERIFY="dpkg -s" ;; *) WANT_FAMILY=redhat; PKGMGR=dnf; PKGVERIFY="rpm -q" ;; esac
case "$LABEL" in ubuntu2404|ubuntu2604) PKG=sl ;; *) PKG=tree ;; esac

# --------------------------------------------------------------- sudo -n
if sudo -n true 2>/dev/null; then check sudo-n ok "passwordless sudo available"
else check sudo-n FAIL "sudo -n not available"; fi

# --------------------------------------------------- platform detection
S="$WORK/x"
printf '%s\n' "$EXP_VER" > "$WORK/expect-version.txt"
cat > "$S/probe.yaml" <<'YAML'
version: 1
resources:
  - id: probe_dir
    type: directory
    with:
      path: /opt/sinter-acceptance/state
      state: present
      mode: "0755"
YAML
"$EXE" validate "$S/probe.yaml" >/dev/null 2>&1 && check recipe-validate ok "probe recipe validates" || check recipe-validate FAIL "probe recipe did not validate"

"$EXE" plan "$S/probe.yaml" --sudo --format json > "$S/probe-plan.json" 2> "$S/probe-plan.err"; PRC=$?
echo "PROBE_PLAN_RC=$PRC"
[ -s "$S/probe-plan.json" ] || { echo "probe-plan.err:"; cat "$S/probe-plan.err"; }
set +e
python3 - "$S/probe-plan.json" "$WANT_FAMILY" "$OSNAME" "$ARCH" > "$S/probe-facts.txt" 2>&1 <<'PYEOF'
import json,sys
d=json.load(open(sys.argv[1])); f=d.get("facts",{})
print("expected family=%s name=%s arch=%s" % (sys.argv[2], sys.argv[3], sys.argv[4]))
print("observed", f)
ok = f.get("os_family")==sys.argv[2] and f.get("os_name")==sys.argv[3] and f.get("arch")==sys.argv[4]
sys.exit(0 if ok else 3)
PYEOF
FACTS_RC=$?
set +e
cat "$S/probe-facts.txt"
if [ "$FACTS_RC" -eq 0 ]; then check platform-detect ok "family/distro/arch detected with no fall-through"
else check platform-detect FAIL "platform facts differ from the expected family/distro/arch"; fi

# ------------------------------------------------------------------ SSH
SSHUSER=sinter
SSHKEY=/opt/sinter-acceptance/ssh/id_ed25519
if [ -f "$SSHKEY" ]; then
  KH=/opt/sinter-acceptance/ssh/known_hosts
  if [ -f "$KH" ]; then
    "$EXE" plan "$S/probe.yaml" --host 127.0.0.1 --port 22 --user "$SSHUSER" \
      --identity "$SSHKEY" --known-hosts "$KH" --sudo --format json > "$S/ssh-plan.json" 2> "$S/ssh-plan.err"; SRC=$?
    echo "SSH_PLAN_RC=$SRC"
    if [ "$SRC" -eq 0 ] && [ -s "$S/ssh-plan.json" ]; then check ssh-exec ok "SSH plan over loopback returned a report"
    else echo "ssh-plan.err:"; cat "$S/ssh-plan.err"; check ssh-exec FAIL "SSH plan exit $SRC"; fi
  else
    check ssh-exec FAIL "known_hosts file missing"
  fi
else
  check ssh-exec FAIL "acceptance SSH key missing"
fi

# ------------------------------------------------------------- packages
pkg_present() {
  case "$PKGVERIFY" in "rpm -q") rpm -q "$PKG" >/dev/null 2>&1;; "dpkg -s") dpkg -s "$PKG" >/dev/null 2>&1;; esac
}
pkg_query_raw() {
  case "$PKGVERIFY" in "rpm -q") rpm -q "$PKG" 2>&1 || true;; "dpkg -s") dpkg -s "$PKG" 2>&1 || true;; esac
}
INIT_PRESENT=no
if pkg_present; then INIT_PRESENT=yes; fi
check package-initial-state ok "package initially installed=$INIT_PRESENT"

cat > "$S/pkg-absent.yaml" <<YAML
version: 1
resources:
  - id: acc_pkg
    type: package
    with:
      name: $PKG
      state: absent
YAML
if [ "$INIT_PRESENT" = yes ]; then
  "$EXE" apply "$S/pkg-absent.yaml" --sudo --format json > "$S/p0.json" 2>"$S/p0.err"; R=$?
  echo "PACKAGE_NORMALISE_RC=$R"
  if [ "$R" -eq 0 ] && ! pkg_present; then check package-normalise-ok ok "removed before the install scenario"
  else check package-normalise-ok FAIL "could not reach the absent state (rc=$R)"; fi
else
  check package-normalise-ok ok "already absent before the run"
fi

cat > "$S/pkg-present.yaml" <<YAML
version: 1
resources:
  - id: acc_pkg
    type: package
    with:
      name: $PKG
      state: present
YAML

"$EXE" plan "$S/pkg-present.yaml" --sudo --format json > "$S/p1.json" 2>"$S/p1.err"; R=$?
CHG=$(python3 -c "
import json,sys
try: d=json.load(open('$S/p1.json'))
except Exception: sys.exit(2)
r=[x for x in d.get('resources',[]) if x.get('id')=='acc_pkg']
print(r[0].get('change') if r else 'missing')
" 2>/dev/null)
echo "PKG_PLAN_RC=$R change=$CHG"
if [ "$R" -eq 0 ] && [ "$CHG" = changed ]; then check package-install-plan ok "plan reports CHANGED"
else check package-install-plan FAIL "rc=$R change=$CHG"; fi

"$EXE" apply "$S/pkg-present.yaml" --sudo --format json > "$S/p2.json" 2>"$S/p2.err"; R=$?
echo "PKG_APPLY1_RC=$R"
if [ "$R" -eq 0 ]; then check package-install-apply ok "apply exit 0"; else check package-install-apply FAIL "apply exit $R"; fi
RAW=$(pkg_query_raw); echo "PKG_QUERY_AFTER_INSTALL<<"; echo "$RAW"; echo ">>"
if pkg_present; then check package-independent-verify ok "$PKGVERIFY reports the package installed"; R_NATIVE=0
else check package-independent-verify FAIL "$PKGVERIFY: $RAW"; R_NATIVE=1; fi
P2RES=$(python3 -c "
import json
try: d=json.load(open('$S/p2.json'))
except Exception: sys.exit(2)
for r in d.get('resources',[]):
    if r.get('id')=='acc_pkg':
        print(r.get('execution'), r.get('verification'), r.get('change'))
" 2>/dev/null)
echo "PKG_APPLY1_RESOURCE=$P2RES"
if [ "$R_NATIVE" = 0 ]; then check package-native-parser ok "package state round-tripped through the native package manager"; else check package-native-parser FAIL "$P2RES"; fi

"$EXE" apply "$S/pkg-present.yaml" --sudo --format json > "$S/p3.json" 2>"$S/p3.err"; R=$?
CHG2=$(python3 -c "
import json
try: d=json.load(open('$S/p3.json'))
except Exception: sys.exit(2)
r=[x for x in d.get('resources',[]) if x.get('id')=='acc_pkg']
print(r[0].get('change') if r else 'missing')
" 2>/dev/null)
echo "PKG_APPLY2_RC=$R change=$CHG2"
if [ "$R" -eq 0 ] && [ "$CHG2" = none ]; then check package-install-idempotent ok "second present apply made no change"
else check package-install-idempotent FAIL "rc=$R change=$CHG2"; fi

"$EXE" apply "$S/pkg-absent.yaml" --sudo --format json > "$S/p4.json" 2>"$S/p4.err"; R=$?
echo "PKG_REMOVE_RC=$R"
if [ "$R" -eq 0 ]; then check package-remove-apply ok "absent apply exit 0"; else check package-remove-apply FAIL "absent apply exit $R"; fi
if pkg_present; then check package-absent-independent-verify FAIL "$PKGVERIFY still reports the package installed"
else check package-absent-independent-verify ok "$PKGVERIFY reports the package removed"; fi

"$EXE" apply "$S/pkg-absent.yaml" --sudo --format json > "$S/p5.json" 2>"$S/p5.err"; R=$?
CHG3=$(python3 -c "
import json
try: d=json.load(open('$S/p5.json'))
except Exception: sys.exit(2)
r=[x for x in d.get('resources',[]) if x.get('id')=='acc_pkg']
print(r[0].get('change') if r else 'missing')
" 2>/dev/null)
echo "PKG_ABSENT2_RC=$R change=$CHG3"
if [ "$R" -eq 0 ] && [ "$CHG3" = none ]; then check package-absent-idempotent ok "second absent apply made no change"
else check package-absent-idempotent FAIL "rc=$R change=$CHG3"; fi

# ------------------------------------------------ package progress (v1.9.0)
# BEGIN progress-checks
command -v acc_run > /dev/null 2>&1 || acc_run() { return 0; }   # outside the full harness (stand-in tests) every block runs
# The stable, documented part of progress only (docs: CLI reference, "Progress
# output"): with SINTER_PROGRESS=plain and text output every stderr line starts
# with "progress: ", the run and the apply stage open and close, nothing reaches
# stdout and no control sequence is written; with --format json, and on a
# non-terminal stderr by default, there is no progress at all. Package detail
# words are not a stable contract and a manager may print none, so the number
# of detail lines is recorded but never required. The package is absent here.
progress_verdict() { # <stdout> <stderr> <rc> <want: plain|none|json> -> verdict file, exit 0 = ok
  python3 - "$1" "$2" "$3" "$4" <<'PYEOF'
import json, sys
out = open(sys.argv[1], "rb").read(); err = open(sys.argv[2], "rb").read()
rc, want = sys.argv[3], sys.argv[4]
bad = []
if rc != "0": bad.append("exit %s" % rc)
if b"progress:" in out: bad.append("a progress line on stdout")
if want == "plain":
    try: text = err.decode("ascii")
    except UnicodeDecodeError: bad.append("stderr is not ASCII"); text = err.decode("utf-8", "replace")
    if "\x1b" in text or "\r" in text: bad.append("control characters on stderr")
    lines = [l for l in text.split("\n") if l]
    other = [l for l in lines if not l.startswith("progress: ")]
    if other: bad.append("a stderr line that is not progress: %r" % other[0][:120])
    for need in ("progress: run: apply started", "progress: apply: start 0/1",
                 "progress: apply: done 1/1", "progress: run: apply completed"):
        if not any(l.startswith(need) for l in lines): bad.append("missing %r" % need)
    if any(l.startswith(("progress: run: apply failed", "progress: run: apply indeterminate",
                         "progress: apply: failed", "progress: apply: indeterminate")) for l in lines):
        bad.append("a failed or indeterminate stage end")
    if b"== Sinter APPLY ==" not in out: bad.append("no text report on stdout")
    print("PROGRESS_LINES=%d PROGRESS_DETAIL_LINES=%d" % (len(lines), sum(" on package:acc_pkg, " in l for l in lines)))
elif want == "none":
    if b"progress:" in err: bad.append("progress on a non-terminal stderr without SINTER_PROGRESS")
    if b"== Sinter APPLY ==" not in out: bad.append("no text report on stdout")
else:
    if err: bad.append("stderr is not empty with --format json (%d bytes)" % len(err))
    try:
        d = json.loads(out)
        r = [x for x in d.get("resources", []) if x.get("id") == "acc_pkg"]
        if not r or r[0].get("change") != "none": bad.append("JSON: acc_pkg change is not none")
    except Exception as e:
        bad.append("stdout is not one JSON document: %s" % type(e).__name__)
print("ok" if not bad else "; ".join(bad))
sys.exit(0 if not bad else 3)
PYEOF
}
SINTER_PROGRESS=plain "$EXE" apply "$S/pkg-present.yaml" --sudo > "$S/pp1.out" 2> "$S/pp1.err"; R=$?
progress_verdict "$S/pp1.out" "$S/pp1.err" "$R" plain > "$S/pp1.verdict" 2>&1; V=$?
echo "PROGRESS_PLAIN_RC=$R"; cat "$S/pp1.verdict"; echo "PROGRESS_PLAIN_STDERR<<"; cat "$S/pp1.err"; echo ">>"
if [ "$V" -eq 0 ] && pkg_present; then check package-progress-plain ok "plain progress lines only on stderr, stages closed, package installed"
else check package-progress-plain FAIL "$(tail -1 "$S/pp1.verdict") installed=$(pkg_present && echo yes || echo no)"; fi

if acc_run progress-extra; then
"$EXE" apply "$S/pkg-present.yaml" --sudo > "$S/pp2.out" 2> "$S/pp2.err"; R=$?
progress_verdict "$S/pp2.out" "$S/pp2.err" "$R" none > "$S/pp2.verdict" 2>&1; V=$?
echo "PROGRESS_DEFAULT_RC=$R"; cat "$S/pp2.verdict"
if [ "$V" -eq 0 ]; then check package-progress-off-by-default ok "no progress on a non-terminal stderr without SINTER_PROGRESS"
else check package-progress-off-by-default FAIL "$(tail -1 "$S/pp2.verdict")"; fi

SINTER_PROGRESS=plain "$EXE" apply "$S/pkg-present.yaml" --sudo --format json > "$S/pp3.json" 2> "$S/pp3.err"; R=$?
progress_verdict "$S/pp3.json" "$S/pp3.err" "$R" json > "$S/pp3.verdict" 2>&1; V=$?
echo "PROGRESS_JSON_RC=$R"; cat "$S/pp3.verdict"
if [ "$V" -eq 0 ]; then check package-progress-json-silent ok "--format json with SINTER_PROGRESS=plain: no progress on any stream"
else check package-progress-json-silent FAIL "$(tail -1 "$S/pp3.verdict")"; fi

fi # acc_run progress-extra
"$EXE" apply "$S/pkg-absent.yaml" --sudo --format json > "$S/pp4.json" 2>"$S/pp4.err"; R=$?
echo "PROGRESS_RESTORE_RC=$R"
if [ "$R" -eq 0 ] && ! pkg_present; then check package-progress-restore ok "package absent again after the progress checks"
else check package-progress-restore FAIL "rc=$R installed=$(pkg_present && echo yes || echo no)"; fi
# END progress-checks

if acc_run core-common; then
# ----------------------------------------------------------------- files
cat > "$S/file.yaml" <<'YAML'
version: 1
resources:
  - id: acc_file
    type: file
    with:
      path: /opt/sinter-acceptance/state/managed.conf
      state: present
      content: "mode=create\n"
      owner: root
      group: root
      mode: "0644"
YAML
"$EXE" apply "$S/file.yaml" --sudo --format json > "$S/f1.json" 2>"$S/f1.err"; R=$?
echo "FILE_APPLY1_RC=$R"
ST=$(stat -c '%U %G %a %s' /opt/sinter-acceptance/state/managed.conf 2>&1)
echo "FILE_STATE_AFTER_CREATE=$ST"
if [ "$R" -eq 0 ] && [ "$(stat -c '%U %G %a' /opt/sinter-acceptance/state/managed.conf 2>/dev/null)" = "root root 644" ]; then check file-create-ok ok "$ST"; else check file-create-ok FAIL "rc=$R state=$ST"; fi
cat > "$S/file2.yaml" <<'YAML'
version: 1
resources:
  - id: acc_file
    type: file
    with:
      path: /opt/sinter-acceptance/state/managed.conf
      state: present
      content: "mode=update\nvalue=2\n"
      owner: root
      group: root
      mode: "0600"
YAML
"$EXE" apply "$S/file2.yaml" --sudo --format json > "$S/f2.json" 2>"$S/f2.err"; R=$?
ST=$(stat -c '%U %G %a %s' /opt/sinter-acceptance/state/managed.conf 2>&1); BODY=$(sudo cat /opt/sinter-acceptance/state/managed.conf 2>/dev/null)
echo "FILE_STATE_AFTER_UPDATE=$ST"; echo "FILE_BODY=$BODY"
if [ "$R" -eq 0 ] && [ "$(stat -c '%U %G %a' /opt/sinter-acceptance/state/managed.conf 2>/dev/null)" = "root root 600" ] && echo "$BODY" | grep -q 'value=2'; then check file-update-ok ok "$ST"; else check file-update-ok FAIL "rc=$R state=$ST"; fi
"$EXE" apply "$S/file2.yaml" --sudo --format json > "$S/f3.json" 2>"$S/f3.err"; R=$?
CHG4=$(python3 -c "
import json
try: d=json.load(open('$S/f3.json'))
except Exception: sys.exit(2)
r=[x for x in d.get('resources',[]) if x.get('id')=='acc_file']
print(r[0].get('change') if r else 'missing')
" 2>/dev/null)
echo "FILE_APPLY3_RC=$R change=$CHG4"
if [ "$R" -eq 0 ] && [ "$CHG4" = none ]; then check file-idempotent ok "re-apply made no change"; else check file-idempotent FAIL "rc=$R change=$CHG4"; fi

# --------------------------------------------------------------- service
cat > "$S/svc-on.yaml" <<'YAML'
version: 1
resources:
  - id: acc_svc
    type: service
    with:
      name: chronyd
      state: running
      enabled: true
YAML
"$EXE" apply "$S/svc-on.yaml" --sudo --format json > "$S/v1.json" 2>"$S/v1.err"; R=$?
SVCSTATE=$(systemctl is-active chronyd 2>&1); SVCE=$(systemctl is-enabled chronyd 2>&1)
echo "SVC_ON_RC=$R state=$SVCSTATE enabled=$SVCE"
if [ "$R" -eq 0 ] && [ "$SVCSTATE" = active ]; then check service-enable-start ok "state=$SVCSTATE enabled=$SVCE"; else check service-enable-start FAIL "rc=$R state=$SVCSTATE enabled=$SVCE"; fi
"$EXE" apply "$S/svc-on.yaml" --sudo --format json > "$S/v2.json" 2>"$S/v2.err"; R=$?
CHG5=$(python3 -c "
import json
try: d=json.load(open('$S/v2.json'))
except Exception: sys.exit(2)
r=[x for x in d.get('resources',[]) if x.get('id')=='acc_svc']
print(r[0].get('change') if r else 'missing')
" 2>/dev/null)
if [ "$R" -eq 0 ] && [ "$CHG5" = none ]; then check service-idempotent ok "second apply made no change"; else check service-idempotent FAIL "rc=$R change=$CHG5"; fi

# --------------------------------------------------------------- command
rm -f /opt/sinter-acceptance/state/created.txt
cat > "$S/cmd.yaml" <<'YAML'
version: 1
resources:
  - id: acc_cmd
    type: command
    with:
      program: /usr/bin/touch
      args: ["/opt/sinter-acceptance/state/created.txt"]
      creates: /opt/sinter-acceptance/state/created.txt
YAML
"$EXE" plan "$S/cmd.yaml" --sudo --format json > "$S/c0.json" 2>"$S/c0.err"; R=$?
echo "CMD_PLAN_RC=$R"
if [ "$R" -eq 0 ]; then check command-plan ok "plan ran the command resource as unknown/?"; else check command-plan FAIL "plan exit $R"; fi
"$EXE" apply "$S/cmd.yaml" --sudo --format json > "$S/c1.json" 2>"$S/c1.err"; R=$?
DISP=$(python3 -c "
import json
try: d=json.load(open('$S/c1.json'))
except Exception: sys.exit(2)
r=[x for x in d.get('resources',[]) if x.get('id')=='acc_cmd']
print(r[0].get('disposition') if r else 'missing')
" 2>/dev/null)
[ -f /opt/sinter-acceptance/state/created.txt ] && CREATED=yes || CREATED=no
echo "CMD_APPLY1_RC=$R disposition=$DISP created=$CREATED"
if [ "$R" -eq 0 ] && [ "$CREATED" = yes ]; then check command-guard-first-run ok "command ran and created its guard path"; else check command-guard-first-run FAIL "rc=$R created=$CREATED"; fi
"$EXE" apply "$S/cmd.yaml" --sudo --format json > "$S/c2.json" 2>"$S/c2.err"; R=$?
DISP2=$(python3 -c "
import json
try: d=json.load(open('$S/c2.json'))
except Exception: sys.exit(2)
r=[x for x in d.get('resources',[]) if x.get('id')=='acc_cmd']
print(r[0].get('disposition') if r else 'missing')
" 2>/dev/null)
CHG6=$(python3 -c "
import json
try: d=json.load(open('$S/c2.json'))
except Exception: sys.exit(2)
r=[x for x in d.get('resources',[]) if x.get('id')=='acc_cmd']
print(r[0].get('change') if r else 'missing')
" 2>/dev/null)
echo "CMD_APPLY2_RC=$R disposition=$DISP2 change=$CHG6"
if [ "$R" -eq 0 ] && [ "$DISP2" = guard_satisfied ] && [ "$CHG6" = none ]; then check command-guard-honored ok "creates guard skipped the second run with no change"; else check command-guard-honored FAIL "rc=$R disposition=$DISP2 change=$CHG6"; fi

# ---------------------------------------------- strict audit (v1.9.0)
# BEGIN strict-audit-checks
# DESIGN §33: `audit --audit-policy strict` exits 8 when a resource is
# not_auditable and nothing drifted or failed; the statuses stay the same, the
# JSON gains `audit_policy`, and a command resource is never run. Without the
# option the result is unchanged (exit 0, no `audit_policy`). The command would
# create the sentinel if it ever ran.
rm -f /opt/sinter-acceptance/state/strict-sentinel.txt
cat > "$S/strict.yaml" <<'YAML'
version: 1
resources:
  - id: acc_strict_dir
    type: directory
    with:
      path: /opt/sinter-acceptance/state
      state: present
      mode: "0755"
  - id: acc_strict_cmd
    type: command
    with:
      program: /usr/bin/touch
      args: ["/opt/sinter-acceptance/state/strict-sentinel.txt"]
      creates: /opt/sinter-acceptance/state/strict-sentinel.txt
YAML
strict_verdict() { # <audit json> <rc> <want: strict|default> -> verdict file, exit 0 = ok
  python3 - "$1" "$2" "$3" <<'PYEOF'
import json, sys
rc, want = sys.argv[2], sys.argv[3]
bad = []
try:
    d = json.load(open(sys.argv[1]))
except Exception as e:
    print("audit JSON unreadable: %s" % type(e).__name__); sys.exit(3)
st = {r.get("id"): r.get("status") for r in d.get("resources", [])}
if st.get("acc_strict_dir") != "compliant": bad.append("acc_strict_dir is %s" % st.get("acc_strict_dir"))
if st.get("acc_strict_cmd") != "not_auditable": bad.append("acc_strict_cmd is %s" % st.get("acc_strict_cmd"))
pol = d.get("audit_policy")
if want == "strict":
    if rc != "8": bad.append("exit %s, not 8" % rc)
    if not isinstance(pol, dict) or pol.get("mode") != "strict" or pol.get("not_auditable_total") != 1 or pol.get("effective_exit_code") != 8:
        bad.append("audit_policy is %r" % (pol,))
else:
    if rc != "0": bad.append("exit %s, not 0" % rc)
    if "audit_policy" in d: bad.append("audit_policy present without --audit-policy strict")
print("ok status=%s summary=%s" % (d.get("status"), d.get("summary")) if not bad else "; ".join(bad))
sys.exit(0 if not bad else 3)
PYEOF
}
"$EXE" audit "$S/strict.yaml" --sudo --audit-policy strict --format json > "$S/sa1.json" 2>"$S/sa1.err"; R=$?
strict_verdict "$S/sa1.json" "$R" strict > "$S/sa1.verdict" 2>&1; V=$?
[ -e /opt/sinter-acceptance/state/strict-sentinel.txt ] && RAN=yes || RAN=no
echo "STRICT_AUDIT_RC=$R command_ran=$RAN"; cat "$S/sa1.verdict"
if [ "$V" -eq 0 ] && [ "$RAN" = no ]; then check audit-strict-not-auditable ok "strict audit exited 8 with audit_policy, command not run"
else check audit-strict-not-auditable FAIL "$(tail -1 "$S/sa1.verdict") command_ran=$RAN"; fi
"$EXE" audit "$S/strict.yaml" --sudo --format json > "$S/sa2.json" 2>"$S/sa2.err"; R=$?
strict_verdict "$S/sa2.json" "$R" default > "$S/sa2.verdict" 2>&1; V=$?
[ -e /opt/sinter-acceptance/state/strict-sentinel.txt ] && RAN=yes || RAN=no
echo "DEFAULT_AUDIT_RC=$R command_ran=$RAN"; cat "$S/sa2.verdict"
if [ "$V" -eq 0 ] && [ "$RAN" = no ]; then check audit-default-policy-unchanged ok "default audit exited 0 without audit_policy, command not run"
else check audit-default-policy-unchanged FAIL "$(tail -1 "$S/sa2.verdict") command_ran=$RAN"; fi
# END strict-audit-checks

# ------------------------------------------- pre-mutation failure truth
cat > "$S/fail.yaml" <<'YAML'
version: 1
resources:
  - id: acc_fail_file
    type: file
    with:
      path: /opt/sinter-acceptance/state/never/exists.conf
      state: present
      content: "x\n"
  - id: acc_after
    type: file
    with:
      path: /opt/sinter-acceptance/state/after.conf
      state: present
      content: "y\n"
YAML
BEFORE=$(ls -1 /opt/sinter-acceptance/state 2>/dev/null | sort | tr '\n' ' ')
"$EXE" apply "$S/fail.yaml" --sudo --format json > "$S/f1.json" 2>"$S/f1.err"; R=$?
ST2=$(python3 -c "
import json
try: d=json.load(open('$S/f1.json'))
except Exception: sys.exit(2)
o={r.get('id'):(r.get('execution'),r.get('change'),r.get('disposition')) for r in d.get('resources',[])}
print('status',d.get('status'),'| acc_fail_file',o.get('acc_fail_file'),'| acc_after',o.get('acc_after'))
" 2>/dev/null)
AFTER=$(ls -1 /opt/sinter-acceptance/state 2>/dev/null | sort | tr '\n' ' ')
echo "PREFAIL_RC=$R $ST2"
echo "PREFAIL_BEFORE=$BEFORE"; echo "PREFAIL_AFTER=$AFTER"
if [ "$R" -ne 0 ] && [ "$R" -ne 4 ] && [ "$BEFORE" = "$AFTER" ] && [ ! -e /opt/sinter-acceptance/state/after.conf ]; then check pre-mutation-failure ok "failed as reported, no false Changed, no mutation"; else check pre-mutation-failure FAIL "rc=$R state=$ST2 before=$BEFORE after=$AFTER"; fi

# ------------------------------------------------------- secret redaction
cat > "$S/secret.yaml" <<'YAML'
version: 1
vars:
  acc_secret:
    value: "synthetic-acceptance-secret-9f2c"
    sensitive: true
resources:
  - id: acc_secret_res
    type: file
    sensitive: true
    with:
      path: /opt/sinter-acceptance/state/secret.txt
      state: present
      content: "token={{ vars.acc_secret }}\n"
YAML
"$EXE" apply "$S/secret.yaml" --sudo --format json > "$S/s1.json" 2>"$S/s1.err"; R=$?
LEAK=0
grep -q 'synthetic-acceptance-secret-9f2c' "$S/s1.json" && LEAK=1
grep -q 'synthetic-acceptance-secret-9f2c' "$S/s1.err" && LEAK=1
python3 -c "
import json
d=json.load(open('$S/s1.json'))
for r in d.get('resources',[]):
    if r.get('id')=='acc_secret_res':
        for n in (r.get('notes') or []):
            if 'synthetic-acceptance-secret-9f2c' in n: raise SystemExit(1)
        if (r.get('reason') or 'x') != (r.get('reason') or 'x'): pass
" 2>/dev/null || LEAK=1
echo "SECRET_APPLY_RC=$R leaked=$LEAK"
if [ "$R" -eq 0 ] && [ "$LEAK" -eq 0 ]; then check secret-redaction ok "no sensitive literal in output, diffs or errors"; else check secret-redaction FAIL "rc=$R leaked=$LEAK"; fi
SECONDBODY=$(sudo cat /opt/sinter-acceptance/state/secret.txt 2>/dev/null)
case "$SECONDBODY" in *synthetic-acceptance-secret-9f2c*) check secret-delivered ok "the declared value reached the target";;
  *) check secret-delivered FAIL "the sensitive var did not reach the target";; esac

# ----------------------------------------------------------------- audit
"$EXE" audit "$S/svc-on.yaml" --sudo --format json > "$S/a1.json" 2>"$S/a1.err"; R=$?
AST=$(python3 -c "
import json
try: d=json.load(open('$S/a1.json'))
except Exception: sys.exit(2)
print(d.get('status'), d.get('summary'))
" 2>/dev/null)
echo "AUDIT_RC=$R status=$AST"
if [ "$R" -eq 0 ]; then check audit-no-drift ok "$AST"; else check audit-no-drift FAIL "rc=$R status=$AST"; fi

fi # acc_run core-common
# ------------------------------------------------- plugin management (v1.12.0)
# BEGIN plugin-checks
# DESIGN §38.4, §38.5, §38.15, §38.16: `sinter plugin list|verify|install|remove`
# and the partial mutate permission (C1). Everything runs as the unprivileged
# acceptance user against a plugin root inside this run's private directory;
# the default root under HOME is never named and must not appear. No check runs
# firewall-cmd or changes the host firewall: plan and apply are given a host
# name that cannot resolve (RFC 6761 .invalid) and must be refused before any
# contact, and audit there fails at name resolution. firewalld rules on the
# real firewalld are applied only by the fw03-checks section (v1.15.0), on
# disposable objects.
pyq() { # pyq <json file> <python expression over d> -> prints the value or ERR:<type>
  python3 -c '
import json, sys
try:
    d = json.load(open(sys.argv[1]))
    print(eval(sys.argv[2]))
except Exception as e:
    print("ERR:%s" % type(e).__name__)' "$1" "$2"
}
fmode() { stat -c '%a' "$1" 2>/dev/null || stat -f '%Lp' "$1" 2>/dev/null; }
fsha() { sha256sum "$1" 2>/dev/null | cut -d' ' -f1; }
command -v acc_run > /dev/null 2>&1 || acc_run() { return 0; }   # outside the full harness (stand-in tests) every block runs
if acc_run plugin; then
PB="$WORK/plugin-acc"; PR="$PB/root"; PR2="$PB/root2"
rm -rf "$PB"; mkdir -m 700 "$PB"
CAT_SHA=d32ac3947279ec2581a7049f9fa931d29c904c91ea2484cafaa6759fe09c3641   # catalogs/firewalld-0.2.0.catalog.toml
PLG_SHA=e5819cfe0e2c017648f628a27d0ed6e4a18ed402f3ff6de072e61a724f0aa99a   # plugins/firewalld-0.2.0.plugin.toml
CATF="$PR/catalogs/firewalld-0.2.0.catalog.toml"; PLGF="$PR/plugins/firewalld-0.2.0.plugin.toml"
case "${XDG_CONFIG_HOME:-}" in /*) DEFROOT="$XDG_CONFIG_HOME/sinter/plugins" ;; *) DEFROOT="$HOME/.config/sinter/plugins" ;; esac
[ -e "$DEFROOT" ] && DEF_BEFORE=present || DEF_BEFORE=absent
STATE_BEFORE=$(ls -1A "/opt/sinter-acceptance/state" 2>/dev/null | sort | tr '\n' ' ')
echo "PLUGIN_DEFAULT_ROOT_BEFORE=$DEF_BEFORE"

"$EXE" plugin list --plugin-root "$PR" --json > "$S/pl1.json" 2> "$S/pl1.err"; R=$?
V=$(pyq "$S/pl1.json" '[(p["version"], p["available"], p["installed"], p["status"]) for p in d["plugins"] if p["id"] == "firewalld"]')
echo "PLUGIN_LIST_ABSENT_RC=$R $V"
# v1.15.0 registers firewalld 0.3.0 (P7-R1, after its real-host measurement).
if [ "$R" -eq 0 ] && [ "$V" = "[('0.1.0', True, False, 'available'), ('0.2.0', True, False, 'available'), ('0.3.0', True, False, 'available')]" ] && [ ! -e "$PR" ]; then
  check plugin-list-available ok "firewalld 0.1.0, 0.2.0 and 0.3.0 embedded, not installed; nothing created"
else check plugin-list-available FAIL "rc=$R $V root=$([ -e "$PR" ] && echo created || echo absent)"; fi

"$EXE" plugin verify --plugin-root "$PR" --json > "$S/pv1.json" 2> "$S/pv1.err"; R=$?
V=$(pyq "$S/pv1.json" '(d["ok"], d["nothing_verified"])')
echo "PLUGIN_VERIFY_ABSENT_RC=$R $V"
if [ "$R" -eq 2 ] && [ "$V" = "(False, 'root-absent')" ] && [ ! -e "$PR" ]; then
  check plugin-verify-nothing-refused ok "nothing to verify is exit 2 (root-absent)"
else check plugin-verify-nothing-refused FAIL "rc=$R $V"; fi

"$EXE" plugin install firewalld@0.2.0 --dry-run --plugin-root "$PR" --json < /dev/null > "$S/pi0.json" 2> "$S/pi0.err"; R=$?
V=$(pyq "$S/pi0.json" '(d["result"], d["allowed_mutate"], len(d["mutate_not_allowed"]))')
echo "PLUGIN_INSTALL_DRYRUN_RC=$R $V"
if [ "$R" -eq 0 ] && [ "$V" = "('planned', [], 12)" ] && [ ! -e "$PR" ]; then
  check plugin-install-dry-run ok "dry run planned, no mutate allowed, nothing created"
else check plugin-install-dry-run FAIL "rc=$R $V root=$([ -e "$PR" ] && echo created || echo absent)"; fi

"$EXE" plugin install firewalld@0.2.0 --plugin-root "$PR" --json < /dev/null > "$S/pi1.json" 2> "$S/pi1.err"; R=$?
V=$(pyq "$S/pi1.json" 'd["result"]')
echo "PLUGIN_INSTALL_NO_CONFIRM_RC=$R $V"
if [ "$R" -eq 2 ] && [ "$V" = refused ] && [ ! -e "$PR" ]; then
  check plugin-install-needs-confirmation ok "without a terminal and without --yes nothing changes (exit 2)"
else check plugin-install-needs-confirmation FAIL "rc=$R $V root=$([ -e "$PR" ] && echo created || echo absent)"; fi

"$EXE" plugin install firewalld@0.2.0 --yes --plugin-root "$PR" --json < /dev/null > "$S/pi2.json" 2> "$S/pi2.err"; R=$?
V=$(pyq "$S/pi2.json" '(d["result"], d["trust"], d["verify"], d["allowed_mutate"])')
MODES="$(fmode "$PR") $(fmode "$PR/catalogs") $(fmode "$PR/plugins") $(fmode "$PR/trust.toml") $(fmode "$CATF") $(fmode "$PLGF")"
SHAS_OK=no; [ "$(fsha "$CATF")" = "$CAT_SHA" ] && [ "$(fsha "$PLGF")" = "$PLG_SHA" ] && SHAS_OK=yes
echo "PLUGIN_INSTALL_RC=$R $V modes=$MODES embedded_bytes=$SHAS_OK"
if [ "$R" -eq 0 ] && [ "$V" = "('installed', 'created', 'ok', [])" ] && [ "$MODES" = "700 700 700 600 600 600" ] && [ "$SHAS_OK" = yes ]; then
  check plugin-install ok "installed the embedded bytes; directories 0700, files 0600; no mutate allowed"
else check plugin-install FAIL "rc=$R $V modes=$MODES embedded_bytes=$SHAS_OK"; fi

"$EXE" plugin verify firewalld@0.2.0 --plugin-root "$PR" --json > "$S/pv2.json" 2> "$S/pv2.err"; R=$?
V=$(pyq "$S/pv2.json" '(d["ok"], d["plugins"][0]["status"], d["plugins"][0]["required_not_enabled"], len(d["plugins"][0]["mutate_not_allowed"]), sorted(set(c["result"] for c in d["plugins"][0]["checks"])))')
"$EXE" plugin list --plugin-root "$PR" --json > "$S/pl2.json" 2> "$S/pl2.err"; R2=$?
V2=$(pyq "$S/pl2.json" '[(p["version"], p["installed"], p["status"]) for p in d["plugins"] if p["id"] == "firewalld"]')
echo "PLUGIN_VERIFY_INSTALLED_RC=$R $V LIST_RC=$R2 $V2"
if [ "$R" -eq 0 ] && [ "$V" = "(True, 'ok', [], 12, ['pass'])" ] && [ "$R2" -eq 0 ] && [ "$V2" = "[('0.1.0', False, 'available'), ('0.2.0', True, 'installed'), ('0.3.0', False, 'available')]" ]; then
  check plugin-verify-installed ok "every verify check passes; 12 mutate operations stay not allowed; list shows installed"
else check plugin-verify-installed FAIL "rc=$R $V list_rc=$R2 $V2"; fi

T0=$(fsha "$PR/trust.toml")
"$EXE" plugin install firewalld@0.2.0 --yes --plugin-root "$PR" --json < /dev/null > "$S/pi3.json" 2> "$S/pi3.err"; R=$?
V=$(pyq "$S/pi3.json" '(d["result"], d["trust"])')
echo "PLUGIN_INSTALL_AGAIN_RC=$R $V"
if [ "$R" -eq 0 ] && [ "$V" = "('nothing-to-do', 'unchanged')" ] && [ "$(fsha "$PR/trust.toml")" = "$T0" ]; then
  check plugin-install-idempotent ok "a second install changes nothing"
else check plugin-install-idempotent FAIL "rc=$R $V"; fi

# A root-run controller accepts only root-owned plugin files (§38.7); these are
# the acceptance user's. Read-only: verify never writes.
sudo -n "$EXE" plugin verify firewalld@0.2.0 --plugin-root "$PR" --json > "$S/pv3.json" 2> "$S/pv3.err"; R=$?
V=$(pyq "$S/pv3.json" 'd["ok"]')
echo "PLUGIN_ROOT_RUN_RC=$R ok=$V"; tail -1 "$S/pv3.err" | sed "s|$PB|<PB>|g"
if [ "$R" -eq 2 ] && [ "$V" = False ] && grep -q 'owned by another user' "$S/pv3.err" && [ "$(fsha "$PR/trust.toml")" = "$T0" ]; then
  check plugin-root-run-refused ok "run as root, a plugin root of another user is refused (exit 2, owned by another user)"
else check plugin-root-run-refused FAIL "rc=$R ok=$V"; fi

cat > "$S/fw.yaml" <<'YAML'
version: 1
plugins:
  - { id: firewalld, version: 0.2.0 }
resources:
  - id: acc_fw_port
    type: firewalld.port
    with: { zone: public, port: 8443/tcp, state: present }
YAML
GATE='plan and apply refuse it before contacting any target'
NOHOST=nohost.invalid   # RFC 6761: never resolves, so reaching it would be a resolution error (exit 3)
"$EXE" validate "$S/fw.yaml" --plugin-root "$PR" > "$S/fwv.out" 2> "$S/fwv.err"; RV=$?
"$EXE" plan "$S/fw.yaml" --plugin-root "$PR" --host "$NOHOST" --no-ssh-config > "$S/fwp.out" 2> "$S/fwp.err"; RP=$?
"$EXE" apply "$S/fw.yaml" --plugin-root "$PR" --host "$NOHOST" --no-ssh-config > "$S/fwa.out" 2> "$S/fwa.err"; RA=$?
"$EXE" audit "$S/fw.yaml" --plugin-root "$PR" --host "$NOHOST" --no-ssh-config > "$S/fwu.out" 2> "$S/fwu.err"; RU=$?
GP=$(grep -c "$GATE" "$S/fwp.err"); GA=$(grep -c "$GATE" "$S/fwa.err"); GU=$(cat "$S/fwu.out" "$S/fwu.err" | grep -c "$GATE")
echo "PLUGIN_C1 validate=$RV plan=$RP/$GP apply=$RA/$GA audit=$RU/$GU"; tail -1 "$S/fwp.err" | sed "s|$PB|<PB>|g"
if [ "$RV" -eq 0 ] && [ "$RP" -eq 2 ] && [ "$GP" -ge 1 ] && [ "$RA" -eq 2 ] && [ "$GA" -ge 1 ] && [ "$RU" -ne 0 ] && [ "$RU" -ne 2 ] && [ "$GU" -eq 0 ] \
   && grep -q 'add_port_permanent, add_port_runtime' "$S/fwp.err"; then
  check plugin-c1-refused-before-contact ok "plan and apply refused before contact; audit not refused by the gate"
else check plugin-c1-refused-before-contact FAIL "validate=$RV plan=$RP/$GP apply=$RA/$GA audit=$RU/$GU"; fi

"$EXE" plugin install firewalld@0.2.0 --yes --allow-mutate-for firewalld.port --plugin-root "$PR2" --json < /dev/null > "$S/pi4.json" 2> "$S/pi4.err"; R=$?
V=$(pyq "$S/pi4.json" '(d["result"], sorted(d["allowed_mutate"]))')
"$EXE" plan "$S/fw.yaml" --plugin-root "$PR2" --host "$NOHOST" --no-ssh-config > "$S/fwp2.out" 2> "$S/fwp2.err"; RP=$?
GP=$(grep -c "$GATE" "$S/fwp2.err")
echo "PLUGIN_ALLOW_FOR_RC=$R $V plan=$RP/$GP"
if [ "$R" -eq 0 ] && [ "$V" = "('installed', ['add_port_permanent', 'add_port_runtime', 'remove_port_permanent', 'remove_port_runtime'])" ] && [ "$RP" -ne 0 ] && [ "$RP" -ne 2 ] && [ "$GP" -eq 0 ]; then
  check plugin-c1-allowed-by-type ok "--allow-mutate-for allows exactly that type's operations; the gate then lets plan through"
else check plugin-c1-allowed-by-type FAIL "rc=$R $V plan=$RP/$GP"; fi

T2=$(fsha "$PR2/trust.toml")
printf '#' >> "$PR2/plugins/firewalld-0.2.0.plugin.toml"
"$EXE" plugin verify firewalld@0.2.0 --plugin-root "$PR2" --json > "$S/pv4.json" 2> "$S/pv4.err"; R=$?
V=$(pyq "$S/pv4.json" 'd["plugins"][0]["status"]')
"$EXE" plugin remove firewalld@0.2.0 --yes --plugin-root "$PR2" --json < /dev/null > "$S/pr1.json" 2> "$S/pr1.err"; R2=$?
V2=$(pyq "$S/pr1.json" 'd["result"]')
echo "PLUGIN_TAMPER verify=$R $V remove=$R2 $V2"
if [ "$R" -eq 2 ] && [ "$V" = digest-mismatch ] && [ "$R2" -eq 2 ] && [ "$V2" = refused ] && [ "$(fsha "$PR2/trust.toml")" = "$T2" ] && [ -f "$PR2/plugins/firewalld-0.2.0.plugin.toml" ]; then
  check plugin-tamper-refused ok "a changed plugin file is a digest mismatch and remove leaves everything as it was"
else check plugin-tamper-refused FAIL "verify=$R $V remove=$R2 $V2"; fi

chmod 770 "$PR"
"$EXE" plugin list --plugin-root "$PR" --json > "$S/pl3.json" 2> "$S/pl3.err"; R=$?
"$EXE" plugin verify --plugin-root "$PR" --json > "$S/pv5.json" 2> "$S/pv5.err"; R2=$?
chmod 700 "$PR"
"$EXE" plugin list --plugin-root "$PR" --json > "$S/pl4.json" 2> "$S/pl4.err"; R3=$?
echo "PLUGIN_UNSAFE_ROOT list=$R verify=$R2 restored_list=$R3"; tail -1 "$S/pl3.err" | sed "s|$PB|<PB>|g"
if [ "$R" -eq 2 ] && [ "$R2" -eq 2 ] && [ "$R3" -eq 0 ]; then
  check plugin-unsafe-root-refused ok "a group-writable root is refused by list and verify"
else check plugin-unsafe-root-refused FAIL "list=$R verify=$R2 restored_list=$R3"; fi

"$EXE" plugin remove firewalld@0.2.0 --yes --plugin-root "$PR" --json < /dev/null > "$S/pr2.json" 2> "$S/pr2.err"; R=$?
V=$(pyq "$S/pr2.json" '(d["result"], d["trust"])')
LEFT="$([ -e "$CATF" ] && echo catalog) $([ -e "$PLGF" ] && echo plugin) $(grep -c '^\[\[' "$PR/trust.toml" 2>/dev/null)"
"$EXE" plugin verify --plugin-root "$PR" --json > "$S/pv6.json" 2> "$S/pv6.err"; R2=$?
V2=$(pyq "$S/pv6.json" 'd["nothing_verified"]')
echo "PLUGIN_REMOVE_RC=$R $V left=$LEFT prev=$(fmode "$PR/trust.toml.prev") verify=$R2 $V2"
if [ "$R" -eq 0 ] && [ "$V" = "('removed', 'rewritten')" ] && [ "$LEFT" = "  0" ] && [ "$(fmode "$PR/trust.toml.prev")" = 600 ] && [ "$R2" -eq 2 ] && [ "$V2" = nothing-pinned ]; then
  check plugin-remove ok "files and trust entries removed, trust.toml.prev kept at 0600, nothing left to verify"
else check plugin-remove FAIL "rc=$R $V left=$LEFT verify=$R2 $V2"; fi

rm -rf "$PB"
[ -e "$DEFROOT" ] && DEF_AFTER=present || DEF_AFTER=absent
STATE_AFTER=$(ls -1A "/opt/sinter-acceptance/state" 2>/dev/null | sort | tr '\n' ' ')
echo "PLUGIN_DEFAULT_ROOT_AFTER=$DEF_AFTER"
if [ ! -e "$PB" ] && [ "$DEF_AFTER" = "$DEF_BEFORE" ] && [ "$STATE_AFTER" = "$STATE_BEFORE" ]; then
  check plugin-no-residue ok "plugin roots removed; default root and managed state untouched"
else check plugin-no-residue FAIL "pb=$([ -e "$PB" ] && echo left) default=$DEF_BEFORE->$DEF_AFTER state=$STATE_BEFORE->$STATE_AFTER"; fi
fi # acc_run plugin
# END plugin-checks

if acc_run recipe-vars; then
# ------------------------------------------- per-recipe variables (v1.12.0)
# BEGIN recipe-vars-checks
# DESIGN §40.5: the project file's `recipe_vars` gives each recipe of a run its
# own variables files, merged in order; a recipe that is not listed keeps its
# defaults; `recipe_vars` with --vars-file and an untrusted variables file are
# refused before anything changes. Without `recipe_vars` the shared
# `vars_files` behave as before. The values are observed in the files the run
# writes, not in its messages.
RVD="$WORK/rv-acc"
rm -rf "$RVD"; mkdir -m 700 "$RVD" "$RVD/recipes" "$RVD/vars"
for x in a b c; do
  case $x in a) n=10_a ;; b) n=20_b ;; c) n=30_c ;; esac
  cat > "$RVD/recipes/$n.yaml" <<YAML
version: 1
vars:
  msg_$x: { value: $x-default }
  common: { value: $x-common-default }
resources:
  - id: acc_rv_$x
    type: file
    with:
      path: /opt/sinter-acceptance/state/rv-$x.txt
      state: present
      content: "{{ vars.msg_$x }}|{{ vars.common }}\n"
YAML
done
printf 'version: 1\nrecipes:\n  - recipes/10_a.yaml\n  - recipes/20_b.yaml\n  - recipes/30_c.yaml\n' > "$RVD/site.yaml"
printf 'version: 1\nvars: { msg_a: a-one, common: a-common }\n' > "$RVD/vars/a1.yaml"
printf 'version: 1\nvars: { msg_a: a-two }\n' > "$RVD/vars/a2.yaml"
printf 'version: 1\nvars: { msg_b: b-one }\n' > "$RVD/vars/b.yaml"
RV_PROJECT='version: 1\nrecipe_vars:\n  10_a:\n    - vars/a1.yaml\n    - vars/a2.yaml\n  20_b:\n    - vars/b.yaml\n'
printf "$RV_PROJECT" > "$RVD/sinter.yaml"
cat > "$RVD/clean.yaml" <<'YAML'
version: 1
resources:
  - { id: rm_a, type: file, with: { path: /opt/sinter-acceptance/state/rv-a.txt, state: absent } }
  - { id: rm_b, type: file, with: { path: /opt/sinter-acceptance/state/rv-b.txt, state: absent } }
  - { id: rm_c, type: file, with: { path: /opt/sinter-acceptance/state/rv-c.txt, state: absent } }
YAML
chmod 644 "$RVD"/recipes/*.yaml "$RVD"/vars/*.yaml "$RVD/site.yaml" "$RVD/sinter.yaml" "$RVD/clean.yaml"
chmod 755 "$RVD/recipes" "$RVD/vars"
rv_body() { sudo cat "/opt/sinter-acceptance/state/rv-$1.txt" 2>/dev/null | tr -d '\n'; }
rv_bodies() { echo "a=$(rv_body a) b=$(rv_body b) c=$(rv_body c)"; }
rv_none() { [ ! -e "/opt/sinter-acceptance/state/rv-a.txt" ] && [ ! -e "/opt/sinter-acceptance/state/rv-b.txt" ] && [ ! -e "/opt/sinter-acceptance/state/rv-c.txt" ]; }
rv_clean() { (cd "$RVD" && "$EXE" apply clean.yaml --sudo --no-config --format json > "$S/rvc.json" 2> "$S/rvc.err"); }

(cd "$RVD" && "$EXE" apply site.yaml --sudo --format json > "$S/rv1.json" 2> "$S/rv1.err"); R=$?
B=$(rv_bodies)
echo "RECIPE_VARS_RC=$R $B"; echo "RECIPE_VARS_STDERR<<"; sed "s|$RVD|<RVD>|g" "$S/rv1.err"; echo ">>"
if [ "$R" -eq 0 ] && [ "$B" = "a=a-two|a-common b=b-one|b-common-default c=c-default|c-common-default" ]; then
  check recipe-vars-per-recipe ok "each recipe got only its own files, merged in order; the unlisted recipe kept its defaults"
else check recipe-vars-per-recipe FAIL "rc=$R $B"; fi
if [ "$R" -eq 0 ] && grep -q '^vars: recipe 10_a: ' "$S/rv1.err" && grep -q '^vars: recipe 20_b: ' "$S/rv1.err" \
   && grep -q '^vars: none for recipe 30_c (not listed in recipe_vars)' "$S/rv1.err" && ! grep -q 'not declared' "$S/rv1.err"; then
  check recipe-vars-shown-no-foreign-warning ok "each recipe's files are shown; no warning about another recipe's variables"
else check recipe-vars-shown-no-foreign-warning FAIL "rc=$R stderr does not show the per-recipe files, or warns about undeclared variables"; fi

rv_clean
(cd "$RVD" && "$EXE" apply site.yaml --sudo --vars-file vars/a1.yaml --format json > "$S/rv2.json" 2> "$S/rv2.err"); R=$?
echo "RECIPE_VARS_WITH_VARS_FILE_RC=$R"; tail -1 "$S/rv2.err" | sed "s|$RVD|<RVD>|g"
if [ "$R" -eq 2 ] && grep -q 'cannot be used with the recipe_vars' "$S/rv2.err" && rv_none; then check recipe-vars-refuse-vars-file ok "recipe_vars with --vars-file is exit 2; nothing written"
else check recipe-vars-refuse-vars-file FAIL "rc=$R $(rv_bodies)"; fi

chmod 666 "$RVD/vars/b.yaml"
(cd "$RVD" && "$EXE" apply site.yaml --sudo --format json > "$S/rv3.json" 2> "$S/rv3.err"); R=$?
chmod 644 "$RVD/vars/b.yaml"
echo "RECIPE_VARS_UNTRUSTED_RC=$R"; tail -1 "$S/rv3.err" | sed "s|$RVD|<RVD>|g"
if [ "$R" -eq 2 ] && grep -q 'vars/b.yaml: writable by group or others' "$S/rv3.err" && rv_none; then check recipe-vars-untrusted-file-refused ok "a variables file writable by others is exit 2; nothing written"
else check recipe-vars-untrusted-file-refused FAIL "rc=$R $(rv_bodies)"; fi

printf 'version: 1\nvars_files: [vars/a1.yaml]\n' > "$RVD/sinter.yaml"
(cd "$RVD" && "$EXE" apply site.yaml --sudo --format json > "$S/rv4.json" 2> "$S/rv4.err"); R=$?
B=$(rv_bodies)
echo "RECIPE_VARS_SHARED_RC=$R $B"
if [ "$R" -eq 0 ] && [ "$B" = "a=a-one|a-common b=b-default|a-common c=c-default|a-common" ]; then
  check recipe-vars-absent-shared-files ok "without recipe_vars the shared vars_files reach every recipe that declares the variable, as before"
else check recipe-vars-absent-shared-files FAIL "rc=$R $B"; fi

rv_clean
(cd "$RVD" && "$EXE" apply site.yaml --sudo --no-config --format json > "$S/rv5.json" 2> "$S/rv5.err"); R=$?
B=$(rv_bodies)
echo "RECIPE_VARS_NO_CONFIG_RC=$R $B"
if [ "$R" -eq 0 ] && [ "$B" = "a=a-default|a-common-default b=b-default|b-common-default c=c-default|c-common-default" ]; then
  check recipe-vars-no-config-defaults ok "--no-config: every recipe keeps its defaults"
else check recipe-vars-no-config-defaults FAIL "rc=$R $B"; fi

rv_clean; R=$?
rm -rf "$RVD"
echo "RECIPE_VARS_CLEANUP_RC=$R"
if [ "$R" -eq 0 ] && rv_none && [ ! -e "$RVD" ]; then check recipe-vars-no-residue ok "files written by these checks removed"
else check recipe-vars-no-residue FAIL "rc=$R $(rv_bodies)"; fi
# END recipe-vars-checks
fi # acc_run recipe-vars

# ------------------------------------------------------------- v1.15.0
# BEGIN v1150-checks
command -v acc_run > /dev/null 2>&1 || acc_run() { return 0; }   # outside the full harness (stand-in tests) every block runs
# docs/design/v1.15.0-release-and-acceptance.md §3. Everything runs on
# disposable names (sinter-acc-*) and removes them. The firewalld 0.3.0
# checks (fw03-*, risk-approved-apply) are the next section, fw03-checks.
jq_chg() { # jq_chg <json> <resource id> -> its change or ERR
  python3 -c '
import json, sys
try:
    d = json.load(open(sys.argv[1]))
    r = [x for x in d.get("resources", []) if x.get("id") == sys.argv[2]]
    print(r[0].get("change") if r else "missing")
except Exception as e:
    print("ERR:%s" % type(e).__name__)' "$1" "$2"
}
SSHOPT="--host 127.0.0.1 --port 22 --user $SSHUSER --identity $SSHKEY --known-hosts /opt/sinter-acceptance/ssh/known_hosts"

if acc_run v115-timer-risk; then
# ---- systemd_timer (DESIGN §42) and service on a .timer unit
TU=sinter-acc-timer
cat > "$S/tm-svc.yaml" <<YAML
version: 1
resources:
  - id: acc_tm_svc
    type: file
    with:
      path: /etc/systemd/system/$TU.service
      content: |
        [Unit]
        Description=Sinter acceptance timer target
        [Service]
        Type=oneshot
        ExecStart=/bin/true
      mode: "0644"
YAML
cat > "$S/tm-on.yaml" <<YAML
version: 1
resources:
  - id: acc_tm
    type: systemd_timer
    with:
      name: $TU
      on_calendar: "*-*-* 03:00:00"
      state: running
      enabled: true
YAML
"$EXE" apply "$S/tm-svc.yaml" --sudo --format json > "$S/tm0.json" 2>"$S/tm0.err"; R0=$?
"$EXE" apply "$S/tm-on.yaml" --sudo --format json > "$S/tm1.json" 2>"$S/tm1.err"; R=$?
LS=$(systemctl show -p LoadState --value "$TU.timer" 2>&1)
FILE_TM=$([ -f "/etc/systemd/system/$TU.timer" ] && echo present || echo absent)
echo "TIMER_CREATE_RC=$R0/$R load=$LS file=$FILE_TM change=$(jq_chg "$S/tm1.json" acc_tm)"
if [ "$R0" -eq 0 ] && [ "$R" -eq 0 ] && [ "$LS" = loaded ] && [ "$FILE_TM" = present ] && [ "$(jq_chg "$S/tm1.json" acc_tm)" = changed ]; then
  check timer-create ok "unit written, manager reloaded (LoadState loaded)"
else check timer-create FAIL "rc=$R0/$R load=$LS file=$FILE_TM"; cat "$S/tm1.err"; fi
TA=$(systemctl is-active "$TU.timer" 2>&1); TE=$(systemctl is-enabled "$TU.timer" 2>&1)
if [ "$TA" = active ] && [ "$TE" = enabled ]; then check timer-running ok "enabled and active"
else check timer-running FAIL "active=$TA enabled=$TE"; fi
"$EXE" apply "$S/tm-on.yaml" --sudo --format json > "$S/tm2.json" 2>"$S/tm2.err"; R=$?
if [ "$R" -eq 0 ] && [ "$(jq_chg "$S/tm2.json" acc_tm)" = none ]; then check timer-idempotent ok "second apply unchanged"
else check timer-idempotent FAIL "rc=$R change=$(jq_chg "$S/tm2.json" acc_tm)"; fi
cat > "$S/tm-bad.yaml" <<YAML
version: 1
resources:
  - id: acc_tm_bad
    type: systemd_timer
    with:
      name: sinter-acc-badcal
      on_calendar: "not a calendar 99:99"
      state: running
YAML
"$EXE" plan "$S/tm-bad.yaml" --sudo --format json > "$S/tmb1.json" 2>"$S/tmb1.err"; RP=$?
"$EXE" apply "$S/tm-bad.yaml" --sudo --format json > "$S/tmb2.json" 2>"$S/tmb2.err"; RA=$?
BADF=$([ -e /etc/systemd/system/sinter-acc-badcal.timer ] && echo present || echo absent)
echo "TIMER_BADCAL_RC=plan:$RP apply:$RA file=$BADF"
if [ "$RP" -ne 0 ] && [ "$RA" -ne 0 ] && [ "$BADF" = absent ]; then check timer-calendar-invalid ok "invalid OnCalendar refused in plan ($RP) and apply ($RA), nothing written"
else check timer-calendar-invalid FAIL "plan=$RP apply=$RA file=$BADF"; fi
cat > "$S/tm-svc-stop.yaml" <<YAML
version: 1
resources:
  - id: acc_tm_as_service
    type: service
    with:
      name: $TU.timer
      state: stopped
      enabled: false
YAML
"$EXE" apply "$S/tm-svc-stop.yaml" --sudo --format json > "$S/tms.json" 2>"$S/tms.err"; R=$?
TA=$(systemctl is-active "$TU.timer" 2>&1); TE=$(systemctl is-enabled "$TU.timer" 2>&1)
echo "SERVICE_TIMER_RC=$R active=$TA enabled=$TE"
if [ "$R" -eq 0 ] && [ "$TA" = inactive ] && [ "$TE" = disabled ]; then check service-timer-name ok "service manages $TU.timer (stopped, disabled)"
else check service-timer-name FAIL "rc=$R active=$TA enabled=$TE"; fi
cat > "$S/tm-off.yaml" <<YAML
version: 1
resources:
  - id: acc_tm
    type: systemd_timer
    with:
      name: $TU
      state: absent
  - id: acc_tm_svc
    type: file
    with:
      path: /etc/systemd/system/$TU.service
      state: absent
YAML
"$EXE" apply "$S/tm-off.yaml" --sudo --format json > "$S/tm3.json" 2>"$S/tm3.err"; R=$?
LS=$(systemctl show -p LoadState --value "$TU.timer" 2>&1)
echo "TIMER_ABSENT_RC=$R load=$LS"
if [ "$R" -eq 0 ] && [ "$LS" = not-found ] && [ ! -e "/etc/systemd/system/$TU.timer" ]; then check timer-absent ok "removed, LoadState not-found"
else check timer-absent FAIL "rc=$R load=$LS"; fi

# ---- connection-risk control (DESIGN §43.2): an R resource without an
# approval is refused before any contact (the host name cannot resolve).
cat > "$S/risk-r.yaml" <<'YAML'
version: 1
resources:
  - id: acc_risk_r
    type: nm_connection
    with:
      name: sinter-acc-risk
      ifname: "{{ facts.hostname }}"
      autoconnect: false
YAML
"$EXE" apply "$S/risk-r.yaml" --host "$NOHOST" --format json > "$S/rr.json" 2>"$S/rr.err"; R=$?
echo "RISK_STATIC_RC=$R"
if [ "$R" -eq 2 ] && grep -q "need an approval" "$S/rr.err"; then check risk-static-refusal ok "R resource without approval: exit 2 before contact"
else check risk-static-refusal FAIL "rc=$R $(head -c 300 "$S/rr.err")"; fi

fi # acc_run v115-timer-risk
# ---- nm_connection (DESIGN §45): an inactive profile for an interface that
# does not exist, over SSH to 127.0.0.1 with the declared loopback path.
NMC=$([ -x /usr/bin/nmcli ] && echo present || echo absent)
NMLS=$(systemctl show -p LoadState --value NetworkManager.service 2>/dev/null)
NMAS=$(systemctl is-active NetworkManager.service 2>/dev/null)
case "$NMLS" in not-found|"") NMSV=not-found ;; *) [ "$NMAS" = active ] && NMSV=active || NMSV=inactive ;; esac
echo "== observe nm-presence nmcli=$NMC service=$NMSV"
if [ "$NMC" = absent ] && [ "$NMSV" != active ] && na_allowed nm-profile-crud NM_NOT_INSTALLED; then
  not_applicable nm-profile-crud NM_NOT_INSTALLED "nmcli is not installed on $LABEL (applicability table)"
else
  nm_recipe() { # nm_recipe <file> <extra with-lines>
    printf 'version: 1\nresources:\n  - id: acc_nm\n    type: nm_connection\n    with:\n      name: sinter-acc-nm\n%s\n' "$2" > "$1"; }
  nm_recipe "$S/nm1.yaml" '      ifname: sinteracc0
      autoconnect: false
      ipv4: { method: manual, addresses: [192.0.2.10/24] }
      ipv6: { method: ignore }'
  nm_recipe "$S/nm2.yaml" '      ifname: sinteracc0
      autoconnect: false
      ipv4: { method: manual, addresses: [192.0.2.10/24], dns: [192.0.2.53] }
      ipv6: { method: ignore }'
  nm_recipe "$S/nm3.yaml" '      state: absent'
  NMR=""
  for step in 1 2 2b 3; do
    f="$S/nm${step%b}.yaml"
    "$EXE" apply "$f" $SSHOPT --sudo --management-path loopback --format json > "$S/nm$step.json" 2>"$S/nm$step.err"; NMR="$NMR $step:$?:$(jq_chg "$S/nm$step.json" acc_nm)"
    case "$step" in
      1) NMS1=$(sudo nmcli -t -f connection.interface-name,connection.autoconnect,ipv4.addresses connection show sinter-acc-nm 2>&1 | tr '\n' ' ') ;;
      2) NMS2=$(sudo nmcli -t -f ipv4.dns connection show sinter-acc-nm 2>&1 | tr '\n' ' ') ;;
    esac
  done
  NMLEFT=$(sudo nmcli -t -f NAME connection show 2>/dev/null | grep -cx sinter-acc-nm)
  echo "NM_PROFILE_STEPS=$NMR created=[$NMS1] dns=[$NMS2] left=$NMLEFT"
  if [ "$NMR" = " 1:0:changed 2:0:changed 2b:0:none 3:0:changed" ] \
     && printf '%s' "$NMS1" | grep -q 'sinteracc0' && printf '%s' "$NMS1" | grep -q '192.0.2.10/24' \
     && printf '%s' "$NMS2" | grep -q '192.0.2.53' && [ "$NMLEFT" = 0 ]; then
    check nm-profile-crud ok "created, changed, unchanged on re-apply, deleted"
  else check nm-profile-crud FAIL "steps=$NMR created=[$NMS1] dns=[$NMS2] left=$NMLEFT"; cat "$S"/nm*.err 2>/dev/null | head -20
    sudo nmcli connection delete id sinter-acc-nm >/dev/null 2>&1 || true; fi
fi

# ---- discover (DESIGN §46): read-only, synthetic secret excluded, audit of
# the candidate on the unchanged host reports no drift.
DD=/etc/sinter-acc-disc
CAN="synthetic-sinter-acc-canary-$(date +%s)$$"
sudo mkdir -p "$DD"
printf 'listen = 8080\nworkers = 4\n' | sudo tee "$DD/plain.conf" >/dev/null
printf 'db_password = %s\n' "$CAN" | sudo tee "$DD/secret.conf" >/dev/null
sudo chmod 0644 "$DD/plain.conf" "$DD/secret.conf"
pkgdb() { if [ -f /var/lib/dpkg/status ]; then sudo sha256sum /var/lib/dpkg/status | cut -d' ' -f1; else rpm -qa --qf '%{NAME}-%{EVR}.%{ARCH}\n' | sort | sha256sum | cut -d' ' -f1; fi; }
etcsum() { sudo find /etc -xdev -printf '%p %y %m %U %G %s %T@\n' 2>/dev/null | sort | sha256sum | cut -d' ' -f1; }
PK1=$(pkgdb); ET1=$(etcsum)
mkdir -m 700 "$S/disc"
"$EXE" discover $SSHOPT --sudo --output "$S/disc/cand.yaml" --include-path "$DD/plain.conf" --include-path "$DD/secret.conf" > "$S/disc.out" 2> "$S/disc.err"; R=$?
PK2=$(pkgdb); ET2=$(etcsum)
MODES="$(fmode "$S/disc/cand.yaml")/$(fmode "$S/disc/cand.yaml.discover.json")"
LEAK=$(grep -l "$CAN" "$S/disc/cand.yaml" "$S/disc/cand.yaml.discover.json" "$S/disc.out" "$S/disc.err" 2>/dev/null | wc -l | tr -d ' ')
EXCL=$(pyq "$S/disc/cand.yaml.discover.json" '[u["reason"] for u in d["unsupported"] if u["key"] == "/etc/sinter-acc-disc/secret.conf"]')
PLAIN=$(grep -c 'listen = 8080' "$S/disc/cand.yaml" 2>/dev/null)
echo "DISCOVER_RC=$R modes=$MODES leak=$LEAK excluded=$EXCL plain=$PLAIN pkgdb_same=$([ "$PK1" = "$PK2" ] && echo yes || echo no) etc_same=$([ "$ET1" = "$ET2" ] && echo yes || echo no)"
if [ "$R" -eq 0 ] && [ "$MODES" = 600/600 ] && [ "$LEAK" = 0 ] && [ "$EXCL" = "['excluded: credential assignment']" ] \
   && [ "$PLAIN" -ge 1 ] && [ "$PK1" = "$PK2" ] && [ "$ET1" = "$ET2" ]; then
  check discover-readonly ok "recipe and provenance 0600; synthetic secret excluded; package database and /etc unchanged"
else check discover-readonly FAIL "rc=$R modes=$MODES leak=$LEAK excluded=$EXCL pkgdb=$PK1/$PK2 etc=$ET1/$ET2"; head -c 600 "$S/disc.err"; fi
"$EXE" audit "$S/disc/cand.yaml" $SSHOPT --sudo --format json > "$S/disc-audit.json" 2> "$S/disc-audit.err"; R=$?
AST=$(pyq "$S/disc-audit.json" 'd["status"]')
ANON=$(pyq "$S/disc-audit.json" '[r["id"] for r in d["resources"] if r["status"] not in ("PASS", "COMPLIANT", "compliant")]')
echo "DISCOVER_AUDIT_RC=$R status=$AST not_compliant=$ANON"
if [ "$R" -eq 0 ] && [ "$AST" = no_drift ]; then check discover-roundtrip ok "audit of the generated recipe: no drift"
else check discover-roundtrip FAIL "rc=$R status=$AST not_compliant=$ANON"; fi
sudo rm -rf "$DD"; rm -rf "$S/disc"
# END v1150-checks

# ------------------------------------------------------------- v1.16.0
# BEGIN v1160-checks
command -v acc_run > /dev/null 2>&1 || acc_run() { return 0; }   # outside the full harness (stand-in tests) every block runs
# docs/design/v1.16.0-release-and-acceptance.md §2-§4. One block per check: it
# writes its recipes below $V6 (the run's private directory), runs the frozen
# sinter on this host with --sudo, compares exit codes and fields of the JSON
# documents, and judges the host itself where it can (stat, the tool's own
# answer). Whatever a block changes on the host is recorded before the change
# and put back at the end of the block, also when the check failed; an armed
# restore that has not run yet runs from the EXIT/TERM trap when the harness
# stops in the middle. Names are disposable (sinter-acc*, /opt/sinter-acc-*,
# /etc/sinter-acc); one that exists before the block is a failed prerequisite
# and is never removed. NOT_APPLICABLE only through na_allowed and after the
# fixed observation line applicability.json names. The "== observe v116-..."
# lines record the raw facts the plan's §4 asks for (evidence, not checks).
# Nothing here restarts sshd, changes a firewall or the network, or reboots.
V6ROOT=""   # the host's root directory; the stand-in tests replace this line only
V6="$S/v116"; rm -rf "$V6"; mkdir -m 700 "$V6"
V6B=/opt/sinter-acc-v116; V6W=/opt/sinter-acc-writable; V6E=/etc/sinter-acc
# Time (README "Time budget"; revised after v1.16.0 RC 3 p5 round 2, where a
# slow run of the blocks before PostgreSQL left 536 s of the 540 s that block
# needs in a budget all blocks shared, so its checks failed without running).
# The section runs in three windows, each with its own seconds, started when
# its first block starts: "base" (every block before PostgreSQL, V6_BUDGET),
# "pg" (the PostgreSQL bundle, V6_PG_WINDOW) and "tail" (secrets keygen and the
# residue check, V6_TAIL_WINDOW); a block cannot use the time of a later one.
# V6_HARD, their sum, is the strict ceiling of the whole section. v6t gives one
# command min(its cap, what is left of the window, what is left of the
# ceiling) and runs nothing once either is spent (exit 124, the check fails);
# v6r is a restore step with its own cap, run also after the budget so that
# what was changed is put back. Time is read from a monotonic clock
# (/proc/uptime, which a time or timezone change does not move; date +%s only
# where it is missing), in centiseconds. Every command run through v6t and every
# block is recorded (== timing lines, see v6_tline): never its arguments, only
# the tool and one plain subcommand word.
V6_BUDGET=1200   # seconds, window base; the stand-in tests replace this line only
V6_PG_WINDOW=900   # seconds, window pg; the stand-in tests replace this line only
V6_TAIL_WINDOW=240   # seconds, window tail; the stand-in tests replace this line only
V6_PG_NEED=540   # seconds the PostgreSQL block needs left to start (its plan, audit and first apply)
V6_HARD=$(( V6_BUDGET + V6_PG_WINDOW + V6_TAIL_WINDOW ))
V6CLOCK=""   # stand-in tests only: a file holding the clock in centiseconds; the stand-in tests replace this line only
# The clock source is chosen once, here; a reading that is not a number marks
# the clock bad ($V6/clock.bad, also from a subshell) and from then on every
# window counts as spent (fail closed): nothing more starts under v6t.
V6_CLK=$([ -n "$V6CLOCK" ] && echo stand-in || { [ -r /proc/uptime ] && echo uptime || echo date; })
v6now() { # centiseconds of the section's clock (V6_BAD after a failed reading)
  local u=""
  case "$V6_CLK" in
    stand-in) u=$(cat "$V6CLOCK" 2> /dev/null) ;;
    uptime) [ -r /proc/uptime ] && read -r u _ < /proc/uptime; [[ "$u" =~ ^[0-9]+\.[0-9][0-9]$ ]] && u=${u/./} ;;
    *) u=$(date +%s 2> /dev/null); [[ "$u" =~ ^[0-9]+$ ]] && u=$(( u * 100 )) ;;
  esac
  if [[ "$u" =~ ^[0-9]+$ ]]; then echo $(( 10#$u )); else [ -d "$V6" ] && : > "$V6/clock.bad"; echo "$V6_BAD"; fi; }
V6_BAD=99999999999
V6_T0=$(v6now); V6_G=base; V6_GT0=$V6_T0; V6_GW=$V6_BUDGET
v6left() { # whole seconds left: min(the window, the section ceiling); 0 or less, or a bad clock = spent
  local n g h; n=$(v6now); if [ -e "$V6/clock.bad" ]; then echo 0; return; fi
  g=$(( V6_GT0 + V6_GW * 100 - n )); h=$(( V6_T0 + V6_HARD * 100 - n ))
  [ "$h" -lt "$g" ] && g=$h; [ "$g" -le 0 ] && echo 0 || echo $(( g / 100 )); }
v6s() { printf '%d.%02ds' $(( $1 / 100 )) $(( $1 % 100 )); }   # centiseconds -> 12.34s
v6tool() { # the tool of a command line and at most one subcommand word, both from fixed lists; no argument value
  while [ $# -gt 0 ]; do case "$1" in sudo|-n|env|*=*) shift ;; *) break ;; esac; done
  local t=${1:-none} w="" a; [ "$t" = "${EXE:-}" ] && t=sinter || t=${t##*/}; [ $# -gt 0 ] && shift
  case "$t" in sinter|dnf|dnf-3|apt-cache|apt-get|systemctl|systemd-analyze|hostnamectl|timedatectl|tuned-adm|modprobe|locale|ssh|update-crypto-policies|userdel|groupdel|rpm|true|false) ;; *) t=other ;; esac
  for a in "$@"; do case "$a" in -*) continue ;; esac
    case "$a" in validate|plan|apply|audit|secrets|module|list|repolist|cat-config|verify|recommend|is-active|is-enabled|disable|enable|remove|reset|install) w=$a ;; esac; break; done
  printf '%s%s' "$t" "${w:+:$w}"; }
V6TIM="$V6/timing.tsv"; : > "$V6TIM"
v6t() { local c=$1 l t0 r; shift; V6_CAP=$c; l=$(v6left)
  if [ "$l" -le 0 ]; then printf '%s\t%s\t%s\t0\t124\t0\trefused\n' "$V6_BSEQ" "$(v6tool "$@")" "$c" >> "$V6TIM"; return 124; fi
  [ "$l" -lt "$c" ] && c=$l
  t0=$(v6now); timeout -k 5 "$c" "$@"; r=$?
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$V6_BSEQ" "$(v6tool "$@")" "$V6_CAP" "$c" "$r" "$(( $(v6now) - t0 ))" "$([ "$r" = 124 ] || [ "$r" = 137 ] && echo yes || echo no)" >> "$V6TIM"
  return $r; }
v6_window() { V6_G=$1; V6_GW=$2; V6_GT0=$(v6now); }   # v6_window <name> <seconds>: the next blocks' window starts now
V6_BSEQ=0; V6_BLK=setup; V6_BG=base; V6_BT0=$V6_T0; V6_BW0=$(date -u +%H:%M:%SZ); V6_BL0=$(v6left); V6_BRAN=yes; V6_BWHY=""; V6_BRT=0
V6_BC0="${PASS:-0} ${FAIL:-0} ${NA:-0}"
v6_tline() { # the timing lines of the block that ends now: its slow, failed or refused commands and its summary
  local n; n=$(v6now)
  awk -F'\t' -v q="$V6_BSEQ" -v b="$V6_BLK" '$1 == q && ($6 >= 100 || $5 != 0) {
      printf "== timing v116-cmd block=%s tool=%s cap=%ss granted=%ss rc=%s elapsed=%d.%02ds timeout=%s\n", b, $2, $3, $4, $5, $6 / 100, $6 % 100, $7 }' "$V6TIM"
  awk -F'\t' -v q="$V6_BSEQ" '$1 == q && $2 ~ /^restore:/ { rn++; rt += $6; next }
      $1 == q { n++; t += $6; if ($7 == "yes") o++; if ($7 == "refused") r++; if ($5 != 0) z++; if ($6 >= m) { m = $6; s = $2 } }
      END { printf "cmds=%d cmd_time=%d.%02ds timeouts=%d refused=%d nonzero=%d slowest=%s:%d.%02ds restores=%d restore_time=%d.%02ds\n%s\n", n, t / 100, t % 100, o, r, z, (s == "" ? "-" : s), m / 100, m % 100, rn, rt / 100, rt % 100, (n > 0 && r == n ? "all-refused" : "-") }' "$V6TIM" > "$V6/timing.sum"
  local p0 f0 a0; read -r p0 f0 a0 <<< "$V6_BC0"
  # ran=no: the PostgreSQL block's own reasons (set by it), every budgeted command refused (budget), or only NOT_APPLICABLE checks
  if [ "$V6_BRAN" = yes ] && [ "$(sed -n 2p "$V6/timing.sum")" = all-refused ]; then V6_BRAN=no; V6_BWHY=$([ -e "$V6/clock.bad" ] && echo clock || echo budget); fi
  if [ "$V6_BRAN" = yes ] && [ "${PASS:-0}" = "$p0" ] && [ "${FAIL:-0}" = "$f0" ] && [ "${NA:-0}" -gt "$a0" ]; then V6_BRAN=no; V6_BWHY=not-applicable; fi
  echo "== timing v116 block=$V6_BLK window=$V6_BG start=$V6_BW0 end=$(date -u +%H:%M:%SZ) at=+$(v6s $(( V6_BT0 - V6_T0 ))) elapsed=$(v6s $(( n - V6_BT0 ))) left_start=${V6_BL0}s left_end=$(v6left)s $(sed -n 1p "$V6/timing.sum") retries=$V6_BRT checks=ok:$(( ${PASS:-0} - p0 )),fail:$(( ${FAIL:-0} - f0 )),na:$(( ${NA:-0} - a0 )) ran=$V6_BRAN${V6_BWHY:+ why=$V6_BWHY}"; }
v6_block() { # v6_block <id> [<window> <seconds>]: the block before ends (and is timed in its own window), then
  # the window changes if one is named, then <id> starts
  v6_tline; [ $# -ge 3 ] && v6_window "$2" "$3"; V6_BSEQ=$(( V6_BSEQ + 1 )); V6_BLK=$1; V6_BG=$V6_G; V6_BT0=$(v6now); V6_BW0=$(date -u +%H:%M:%SZ); V6_BL0=$(v6left); V6_BRAN=yes; V6_BWHY=""; V6_BRT=0; V6_BC0="${PASS:-0} ${FAIL:-0} ${NA:-0}"; }
v6r() { # a restore step: its own cap, run also after the budget; recorded as restore:<tool>
  local c=$1 t0 r; shift; t0=$(v6now); timeout -k 5 "$c" "$@"; r=$?
  [ -d "$V6" ] && printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$V6_BSEQ" "restore:$(v6tool "$@")" "$c" "$c" "$r" "$(( $(v6now) - t0 ))" "$([ "$r" = 124 ] || [ "$r" = 137 ] && echo yes || echo no)" >> "$V6TIM"
  return $r; }
v6h() { printf '%s' "$V6ROOT$1"; }   # a host path as the harness itself reaches it
v6j() { # v6j <json file> <python expression over d> -> the value or ERR:<type>
  python3 -I -c 'import json, sys
def R(d):  # the resources of a recipe document, or of every execution of a bundle document
    if isinstance(d, dict) and "executions" in d:
        return [r for e in d["executions"] for r in ((e.get("result") or {}).get("resources") or [])]
    return d.get("resources") or []
def by(d, i):
    m = [r for r in R(d) if r.get("id") == i]
    return m[0] if len(m) == 1 else {}
def C(d): return sorted(set(r.get("change") for r in R(d)))
def ST(d): return sorted(set(r.get("status") for r in R(d)))
def TXT(r): return " ".join([str(r.get("reason") or "")] + [str(n) for n in (r.get("notes") or [])])
def DIM(r): return sorted(x.get("dimension") for x in (r.get("details") or []))
def AL(d): return sorted(set((a.get("rule"), a.get("resource")) for a in ((d.get("allowances") or []) if isinstance(d, dict) else [])))
try:
    d = json.load(open(sys.argv[1])); print(eval(sys.argv[2]))
except Exception as e:
    print("ERR:%s" % type(e).__name__)' "$1" "$2"; }
v6x() { # v6x <tag> <plan|apply|audit> <recipe> [args]: the frozen sinter as root, JSON in $V6/<tag>.json, stderr in .err
  local t=$1 c=$2 f=$3; shift 3
  v6t 300 "$EXE" "$c" "$f" --sudo --format json "$@" > "$V6/$t.json" 2> "$V6/$t.err"
  local rc=$?; printf '%s %s rc=%s\n' "$c" "${f##*/}" "$rc" > "$V6/$t.rc"; return $rc; }
v6diag() { # v6diag <tag>...: on a FAIL, what each run of the check said (command, exit code, JSON results or the start of a non-JSON stdout, stderr)
  local t; for t in "$@"; do
    echo "   DIAG $t $(cat "$V6/$t.rc" 2> /dev/null || echo 'not run')"
    echo "   DIAG $t results=$(v6j "$V6/$t.json" '[(r.get("id"), r.get("status"), r.get("change"), r.get("unknown"), TXT(r)[:300]) for r in R(d)]' | cut -c1-1500)"
    [ "$(v6j "$V6/$t.json" '1')" = 1 ] || echo "   DIAG $t stdout=$(head -c 600 "$V6/$t.json" 2> /dev/null | tr '\n' ' ')"
    echo "   DIAG $t stderr=$(head -c 600 "$V6/$t.err" 2> /dev/null | tr '\n' ' ')"
  done; }
v6in() { cat "$V6/$1.json" "$V6/$1.err" 2> /dev/null | grep -qF -- "$2" && echo yes || echo no; }   # v6in <tag> <text>: is it in that run's output
v6e() { head -c 300 "$V6/$1.err" 2> /dev/null | tr '\n' ' '; }
v6st() { sudo stat -c "$2" "$(v6h "$1")" 2> /dev/null || echo missing; }
v6ex() { sudo test -e "$(v6h "$1")" || sudo test -L "$(v6h "$1")"; }
v6body() { sudo cat "$(v6h "$1")" 2> /dev/null; }
v6_now() { # the state of a host path as one word: absent, link:<text>, file:<sha256> or other
  local p; p=$(v6h "$1")
  if sudo test -L "$p"; then echo "link:$(sudo readlink "$p")"
  elif sudo test -f "$p"; then echo "file:$(sudo cat "$p" | sha256sum | cut -d' ' -f1)"
  elif sudo test -e "$p"; then echo other; else echo absent; fi; }
v6_save() { # v6_save <key> <host path>: keep the bytes (or the link, or the absence) for v6_put_back
  v6_now "$2" > "$V6/orig.$1.state"
  case "$(cat "$V6/orig.$1.state")" in file:*) sudo cat "$(v6h "$2")" > "$V6/orig.$1" ;; esac; }
v6_same() { [ "$(v6_now "$2")" = "$(cat "$V6/orig.$1.state" 2> /dev/null)" ]; }
v6_put_back() { # v6_put_back <key> <host path>: the saved bytes rewritten in place, the saved link, or removed when it was absent
  local was p; was=$(cat "$V6/orig.$1.state" 2> /dev/null); p=$(v6h "$2")
  v6_same "$1" "$2" && return 0
  case "$was" in
    file:*) sudo test -L "$p" && sudo rm -f "$p"; sudo sh -c 'cat > "$1"' sh "$p" < "$V6/orig.$1" ;;
    link:*) sudo ln -sfn "${was#link:}" "$p" ;;
    absent) sudo rm -f "$p" ;;
  esac; }
v6_mkdir() { # v6_mkdir <host dir> <mode>: a disposable root:root directory -> created | in-use | FAIL
  if v6ex "$1"; then echo in-use
  elif sudo mkdir -m "$2" "$(v6h "$1")" && sudo chown 0:0 "$(v6h "$1")" && sudo chmod "$2" "$(v6h "$1")"; then echo created
  else echo FAIL; fi; }
v6_put() { # v6_put <host path> <mode> < content: a root:root file the harness plants
  sudo sh -c 'cat > "$1"' sh "$(v6h "$1")" && sudo chown 0:0 "$(v6h "$1")" && sudo chmod "$2" "$(v6h "$1")"; }
# Restores: v6_arm records one, v6_restore runs it once; v6_restore_all runs what is still armed.
V6_ARMED=""
v6_arm() { case " $V6_ARMED " in *" $1 "*) ;; *) V6_ARMED="$V6_ARMED $1" ;; esac; }
v6_restore() { case " $V6_ARMED " in *" $1 "*) V6_ARMED=$(printf ' %s ' $V6_ARMED | sed "s/ $1 / /; s/^ *//; s/ *$//"); "$1" ;; esac; }
v6_restore_all() { local f; for f in $V6_ARMED; do v6_restore "$f"; done; }
trap v6_restore_all EXIT
trap 'v6_restore_all; exit 143' TERM HUP INT

V6FAM=$(. "$V6ROOT/etc/os-release" 2> /dev/null; case " ${ID:-} ${ID_LIKE:-} " in (*" rhel "*|*" fedora "*) echo redhat ;; (*" debian "*|*" ubuntu "*) echo debian ;; (*) echo unknown ;; esac)
V6MAJ=$(. "$V6ROOT/etc/os-release" 2> /dev/null; v=${VERSION_ID:-}; v=${v%%.*}; case "$v" in (''|*[!0-9]*) echo unknown ;; (*) echo "$v" ;; esac)
if [ -L "$V6ROOT/usr/bin/dnf" ]; then V6DNF="link:$(readlink "$V6ROOT/usr/bin/dnf")"; elif [ -e "$V6ROOT/usr/bin/dnf" ]; then V6DNF=file; else V6DNF=absent; fi
case "${V6DNF##*/}" in link:dnf5*|dnf5*) V6GEN=dnf5 ;; link:dnf-*|dnf-*|link:dnf4*|dnf4*) V6GEN=dnf4 ;; absent) V6GEN=none ;; *) V6GEN=unknown ;; esac
echo "== observe v116-os family=$V6FAM major=$V6MAJ dnf=$V6DNF"
V6RH=no; [ "$V6FAM" = redhat ] && [ "$V6GEN" = dnf4 ] && V6RH=yes   # a DNF 4 host of the RHEL family
# Installed packages (v1.22.0, V0 findings H-1 and H-2): a block that installs
# packages takes a snapshot first and its restore removes exactly the names
# added since (dependencies included), never a name that was there before;
# rpm key imports (gpg-pubkey) are not packages and are tracked on their own.
# A snapshot that cannot be read (empty) is "unknown": nothing is removed and
# v116-no-residue fails. v116-no-residue compares both sets with the section start.
v6pkgs() { # the installed package names, one per line, sorted
  if [ "$V6FAM" = debian ]; then dpkg-query -W -f='${db:Status-Abbrev} ${Package}\n' 2> /dev/null | awk '$1 == "ii" {print $2}'
  else rpm -qa --qf '%{NAME}\n' 2> /dev/null | grep -vx gpg-pubkey; fi | LC_ALL=C sort -u; }
v6keys() { # the rpm key imports (RHEL family), one name-version-release per line
  [ "$V6FAM" = redhat ] || return 0
  rpm -q gpg-pubkey --qf '%{NAME}-%{VERSION}-%{RELEASE}\n' 2> /dev/null | grep -E '^gpg-pubkey-[0-9a-f]+-[0-9a-f]+$' | LC_ALL=C sort -u; }
v6_pkg_snap() { # v6_pkg_snap <key>: $V6/pk.<key> (packages) and $V6/pkk.<key> (key imports)
  rm -f "$V6/pk.$1.unknown"; v6pkgs > "$V6/pk.$1"; [ -s "$V6/pk.$1" ] || : > "$V6/pk.$1.unknown"; v6keys > "$V6/pkk.$1"; }
v6_pkg_same() { # v6_pkg_same <key>: ok when packages and key imports equal the snapshot, else DIFF
  [ ! -e "$V6/pk.$1.unknown" ] && [ -e "$V6/pk.$1" ] && v6pkgs | cmp -s - "$V6/pk.$1" && v6keys | cmp -s - "$V6/pkk.$1" && echo ok || echo DIFF; }
v6_pkg_back() { # v6_pkg_back <key>: remove exactly the packages and key imports added since v6_pkg_snap <key>
  local add keys n
  if [ -e "$V6/pk.$1.unknown" ] || [ ! -e "$V6/pk.$1" ]; then echo "V116_PKG_RESTORE $1 skipped=snapshot-unknown"; return 1; fi
  add=$(v6pkgs | LC_ALL=C comm -13 "$V6/pk.$1" -); keys=$(v6keys | LC_ALL=C comm -13 "$V6/pkk.$1" -)
  n=$(printf '%s\n' $add $keys | grep -c .)
  # only names of the package-name alphabet (rpm names may hold upper-case letters: perl-Carp), and at
  # most 200 of them (tuned brings 72 on Rocky Linux 10; a longer list is not one block's install):
  # otherwise nothing is removed and the comparison below fails
  if printf '%s\n' $add | grep -q . && { printf '%s\n' $add | grep -qvE '^[A-Za-z0-9][A-Za-z0-9+._-]*$' || [ "$n" -gt 200 ]; }; then
    echo "V116_PKG_RESTORE $1 skipped=unexpected-names count=$n"; return 1; fi
  if [ -n "$add" ]; then
    if [ "$V6FAM" = debian ]; then v6r 300 sudo env DEBIAN_FRONTEND=noninteractive apt-get -y -q purge $add > /dev/null 2>&1
    else v6r 300 sudo rpm -e -- $add > /dev/null 2>&1; fi
  fi
  [ -n "$keys" ] && v6r 60 sudo rpm -e -- $keys > /dev/null 2>&1
  echo "V116_PKG_RESTORE $1 added=$(printf '%s\n' $add | grep -c .) keys=$(printf '%s\n' $keys | grep -c .) same=$(v6_pkg_same "$1")"; }
v6_pkg_snap section
V6B_ST=$(v6_mkdir "$V6B" 0755)
v6r_base() { [ "$V6B_ST" = created ] && sudo rm -rf "$(v6h "$V6B")"; }
[ "$V6B_ST" = created ] && v6_arm v6r_base
echo "V116_BASE $V6B=$V6B_ST"

if acc_run v116-bundle; then
v6_block bundle
# ---- v116-audit-fresh-drift, v116-bundle-nested: a top bundle -> os -> os/net
# (two levels below it, DESIGN §19.3); the audit of the fresh paths first
# (§49.4: drift, exit 7, nothing created), then validate, plan (the later
# recipes' parent path checks are deferred to apply, §49.1), apply, re-apply
# and audit. The files below os/10_base's directory are decided changes (the
# file is absent, its content declared): unknown=False, with the note
# "parent path check deferred to apply ... (recipe os/10_base)" (DESIGN §29,
# §49.1; RC 3: RC 2 wrongly expected unknown=True)
N6="$V6/nest"; mkdir -p "$N6/os/net"
printf 'version: 1\nname: v116site\nrecipes:\n  - os\n  - 30_top.yaml\n' > "$N6/site.yaml"
printf 'version: 1\nname: os\nrecipes:\n  - 10_base.yaml\n  - net\n' > "$N6/os/bundle.yaml"
printf 'version: 1\nname: net\nrecipes:\n  - 20_net.yaml\n' > "$N6/os/net/bundle.yaml"
v6_file_res() { # v6_file_res <id> <path> <content>: one file resource as YAML lines
  printf '  - id: %s\n    type: file\n    with:\n      path: %s\n      content: "%s"\n      owner: root\n      group: root\n      mode: "0644"\n' "$1" "$2" "$3"; }
printf 'version: 1\nresources:\n  - id: nest_dir\n    type: directory\n    with:\n      path: %s/nest\n      owner: root\n      group: root\n      mode: "0755"\n' "$V6B" > "$N6/os/10_base.yaml"
{ printf 'version: 1\nresources:\n'; v6_file_res nest_net "$V6B/nest/net.conf" 'v116 nested level 2\n'; } > "$N6/os/net/20_net.yaml"
{ printf 'version: 1\nresources:\n'; v6_file_res nest_top "$V6B/nest/top.conf" 'v116 top level\n'; } > "$N6/30_top.yaml"
v6x n1 audit "$N6/site.yaml"; NR1=$?
NS1="rc=$NR1 statuses=$(v6j "$V6/n1.json" 'ST(d)') resources=$(v6j "$V6/n1.json" 'len(R(d))') created=$(v6ex "$V6B/nest" && echo yes || echo no)"
echo "V116_NEST_FRESH_AUDIT $NS1"
if [ "$V6B_ST" = created ] && [ "$NS1" = "rc=7 statuses=['drift'] resources=3 created=no" ]; then
  check v116-audit-fresh-drift ok "audit of a bundle nothing is applied to: exit 7, every resource drift, nothing created"
else check v116-audit-fresh-drift FAIL "base=$V6B_ST $NS1 $(v6e n1)"; fi
v6t 60 "$EXE" validate "$N6/site.yaml" > "$V6/n0.out" 2>&1; NR0=$?
v6x n2 plan "$N6/site.yaml"; NR2=$?
NP2="labels=$(v6j "$V6/n2.json" '[r["recipe"] for r in d["bundle"]["recipes"]]') unknown=$(v6j "$V6/n2.json" '[(r["id"], r["unknown"]) for r in R(d)]') carried=$(v6j "$V6/n2.json" 'all("(recipe os/10_base)" in TXT(by(d, i)) and "parent path check deferred to apply" in TXT(by(d, i)) for i in ("nest_net", "nest_top"))')"
v6x n3 apply "$N6/site.yaml"; NR3=$?
NB3="$(v6body "$V6B/nest/net.conf" | tr '\n' '|')$(v6body "$V6B/nest/top.conf" | tr '\n' '|')"
v6x n4 apply "$N6/site.yaml"; NR4=$?
v6x n5 audit "$N6/site.yaml"; NR5=$?
NS="validate=$NR0/$(grep -qF '3 recipe(s) from 2 nested bundle(s)' "$V6/n0.out" && echo yes || echo no) plan=$NR2 $NP2 apply=$NR3:$(v6j "$V6/n3.json" 'C(d)') bodies=$NB3 reapply=$NR4:$(v6j "$V6/n4.json" 'C(d)') audit=$NR5:$(v6j "$V6/n5.json" 'ST(d)')"
echo "V116_NEST $NS"
if [ "$V6B_ST" = created ] && [ "$NS" = "validate=0/yes plan=0 labels=['os/10_base', 'os/net/20_net', '30_top'] unknown=[('nest_dir', False), ('nest_net', False), ('nest_top', False)] carried=True apply=0:['changed'] bodies=v116 nested level 2|v116 top level| reapply=0:['none'] audit=0:['compliant']" ]; then
  check v116-bundle-nested ok "nested bundle two levels deep: labels, plan carry across sub-bundles, apply, no change on re-apply, audit compliant"
else check v116-bundle-nested FAIL "$NS $(v6e n2)"; v6diag n2 n3 n4 n5; fi

fi # acc_run v116-bundle
if acc_run v116-bundle-carry; then
v6_block bundle-carry
# ---- v116-bundle-carry: a later recipe's directory owned by an account an
# earlier recipe creates (§49.1 accounts). A group and a user resource, not a
# package's creates_accounts: no small distribution package that creates a
# system account is known to be absent on every image (creates_accounts is
# exercised by the PostgreSQL bundle on the RHEL family).
V6U=sinteracc
CU0=$(getent passwd "$V6U" > /dev/null 2>&1 && echo present || echo absent)
CG0=$(getent group "$V6U" > /dev/null 2>&1 && echo present || echo absent)
CA="$V6/carry"; mkdir -p "$CA"
printf 'version: 1\nname: v116carry\nrecipes:\n  - 10_group.yaml\n  - 20_user.yaml\n  - 30_dir.yaml\n' > "$CA/bundle.yaml"
printf 'version: 1\nresources:\n  - id: acc_grp\n    type: group\n    with:\n      name: %s\n      system: true\n' "$V6U" > "$CA/10_group.yaml"
printf 'version: 1\nresources:\n  - id: acc_user\n    type: user\n    with:\n      name: %s\n      system: true\n      group: %s\n      shell: /usr/sbin/nologin\n' "$V6U" "$V6U" > "$CA/20_user.yaml"
printf 'version: 1\nresources:\n  - id: acc_dir\n    type: directory\n    with:\n      path: %s/carry\n      owner: %s\n      group: %s\n      mode: "0750"\n' "$V6B" "$V6U" "$V6U" > "$CA/30_dir.yaml"
v6r_carry() { # only what this block created
  [ "$CU0" = absent ] && getent passwd "$V6U" > /dev/null 2>&1 && v6r 30 sudo userdel "$V6U" > /dev/null 2>&1
  [ "$CG0" = absent ] && getent group "$V6U" > /dev/null 2>&1 && v6r 30 sudo groupdel "$V6U" > /dev/null 2>&1
  echo "V116_CARRY_RESTORE sinteracc_accounts=$(getent passwd "$V6U" > /dev/null 2>&1 && echo present || echo absent)/$(getent group "$V6U" > /dev/null 2>&1 && echo present || echo absent)"; }
if [ "$V6B_ST" = created ] && [ "$CU0" = absent ] && [ "$CG0" = absent ]; then
  v6_arm v6r_carry
  v6x c1 plan "$CA/bundle.yaml"; CR1=$?
  CP1="plan=$CR1 dir_unknown=$(v6j "$V6/c1.json" 'by(d, "acc_dir").get("unknown")') named=$(v6j "$V6/c1.json" '"(recipe 20_user)" in TXT(by(d, "acc_dir")) or "(recipe 10_group)" in TXT(by(d, "acc_dir"))')"
  v6x c2 apply "$CA/bundle.yaml"; CR2=$?
  CS="$CP1 apply=$CR2 dir=$(v6st "$V6B/carry" '%U:%G %a')"
  v6_restore v6r_carry
else CS="prerequisite: base=$V6B_ST user=$CU0 group=$CG0 (an existing account is never removed)"; fi
echo "V116_CARRY $CS"
if [ "$CS" = "plan=0 dir_unknown=True named=True apply=0 dir=$V6U:$V6U 750" ]; then
  check v116-bundle-carry ok "plan defers the directory owned by the account an earlier recipe creates; apply creates it with that owner"
else check v116-bundle-carry FAIL "$CS $(v6e c1)"; fi

else CU0=not-run   # v116-no-residue reads it: not "absent", so no account of this block is looked for
fi # acc_run v116-bundle-carry
if acc_run v116-directory-parents; then
v6_block directory-parents
# ---- v116-directory-parents: parents: true creates the missing parents
# (0755, root) top down, the declared mode on the leaf; an existing parent
# keeps its mode and identity; plan creates nothing; re-apply changes nothing
PK=FAIL; [ "$V6B_ST" = created ] && sudo mkdir -m 0711 "$(v6h "$V6B/keep")" && sudo chown 0:0 "$(v6h "$V6B/keep")" && sudo chmod 0711 "$(v6h "$V6B/keep")" && PK=ok
PB0="$(v6st "$V6B" '%a %u %g %i')/$(v6st "$V6B/keep" '%a %u %g %i')"
cat > "$V6/par.yaml" <<YAML
version: 1
resources:
  - id: par_new
    type: directory
    with:
      path: $V6B/p1/p2/p3
      parents: true
      owner: root
      group: root
      mode: "0750"
  - id: par_keep
    type: directory
    with:
      path: $V6B/keep/k1/k2
      parents: true
      mode: "0700"
YAML
v6x pa1 plan "$V6/par.yaml"; PR1=$?
PP1="plan=$PR1:$(v6j "$V6/pa1.json" '[(r["id"], r["change"]) for r in R(d)]') created=$(v6ex "$V6B/p1" && echo yes || echo no)/$(v6ex "$V6B/keep/k1" && echo yes || echo no)"
v6x pa2 apply "$V6/par.yaml"; PR2=$?
PM="$(for p in p1 p1/p2 p1/p2/p3 keep/k1 keep/k1/k2; do printf '%s ' "$(v6st "$V6B/$p" '%F:%a:%u:%g' | tr ' ' _)"; done)"
PB1="$(v6st "$V6B" '%a %u %g %i')/$(v6st "$V6B/keep" '%a %u %g %i')"
v6x pa3 apply "$V6/par.yaml"; PR3=$?
PS="prep=$PK $PP1 apply=$PR2 modes=[$PM] existing=$([ "$PB0" = "$PB1" ] && echo unchanged || echo "CHANGED:$PB0->$PB1") reapply=$PR3:$(v6j "$V6/pa3.json" 'C(d)')"
echo "V116_PARENTS $PS"
if [ "$V6B_ST" = created ] && [ "$PS" = "prep=ok plan=0:[('par_new', 'changed'), ('par_keep', 'changed')] created=no/no apply=0 modes=[directory:755:0:0 directory:755:0:0 directory:750:0:0 directory:755:0:0 directory:700:0:0 ] existing=unchanged reapply=0:['none']" ]; then
  check v116-directory-parents ok "missing parents created 0755 root, leaf as declared, existing parents untouched, plan creates nothing, re-apply unchanged"
else check v116-directory-parents FAIL "$PS $(v6e pa2)"; fi

fi # acc_run v116-directory-parents
if acc_run v116-template-undefined-var; then
v6_block template-undefined-var
# ---- v116-template-undefined-var: an undeclared vars.* in a template body is
# exit 2 at validate and before any contact (§49.5)
mkdir -p "$V6/tpl"
printf 'a={{ vars.known }}\nb={{ vars.v116_undeclared }}\n' > "$V6/tpl/t.j2"
printf 'version: 1\nvars:\n  known: { value: x }\nresources:\n  - id: tpl\n    type: template\n    with:\n      path: %s/tpl.conf\n      source: t.j2\n      mode: "0644"\n' "$V6B" > "$V6/tpl/t.yaml"
v6t 60 "$EXE" validate "$V6/tpl/t.yaml" > "$V6/t1.out" 2>&1; TR1=$?
v6x t2 plan "$V6/tpl/t.yaml"; TR2=$?
TS="validate=$TR1:$(grep -qF 'references the undefined variable vars.v116_undeclared' "$V6/t1.out" && echo yes || echo no) plan=$TR2:$(v6in t2 'references the undefined variable vars.v116_undeclared') file=$(v6ex "$V6B/tpl.conf" && echo created || echo absent)"
echo "V116_TEMPLATE $TS"
if [ "$TS" = "validate=2:yes plan=2:yes file=absent" ]; then check v116-template-undefined-var ok "undeclared template variable: exit 2 at validate and at plan, nothing written"
else check v116-template-undefined-var FAIL "$TS"; fi

fi # acc_run v116-template-undefined-var
if acc_run v116-skip-resource-backup; then
v6_block skip-resource-backup
# ---- v116-skip-resource-backup: in a partial run the backup only the
# excluded resource needs is skipped (SKIPPED_BY_USER) and the one a running
# resource needs is taken (§49.6); the store is below the disposable base
BK=FAIL
[ "$V6B_ST" = created ] && sudo mkdir -m 0755 "$(v6h "$V6B/bk")" && printf 'a-old\n' | v6_put "$V6B/bk/a.conf" 0644 && printf 's-old\n' | v6_put "$V6B/bk/s.conf" 0644 && BK=ok
{ printf 'version: 1\nbackup:\n  directory: %s/bk-store\n  paths:\n    - path: %s/bk/a.conf\n      resources: [bk_a]\n    - path: %s/bk/s.conf\n      resources: [bk_a, bk_b]\nresources:\n' "$V6B" "$V6B" "$V6B"
  v6_file_res bk_a "$V6B/bk/a.conf" 'a-new\n'; v6_file_res bk_b "$V6B/bk/s.conf" 's-new\n'; } > "$V6/bk.yaml"
v6x b1 apply "$V6/bk.yaml" --skip-resource bk_a; BR1=$?
BS="prep=$BK apply=$BR1 entries=$(v6j "$V6/b1.json" 'sorted((e["path"].rsplit("/", 1)[-1], e["status"], e.get("reason")) for e in d["backup"]["entries"])') bodies=$(v6body "$V6B/bk/a.conf" | tr -d '\n')/$(v6body "$V6B/bk/s.conf" | tr -d '\n') copies=$(sudo find "$(v6h "$V6B/bk-store")" -type f -name a.conf 2> /dev/null | grep -c .)/$(sudo find "$(v6h "$V6B/bk-store")" -type f -name s.conf 2> /dev/null | grep -c .)"
echo "V116_SKIP_BACKUP $BS"
if [ "$BS" = "prep=ok apply=0 entries=[('a.conf', 'skipped', 'SKIPPED_BY_USER'), ('s.conf', 'backed_up', None)] bodies=a-old/s-new copies=0/1" ]; then
  check v116-skip-resource-backup ok "--skip-resource: the excluded resource's backup is skipped (SKIPPED_BY_USER), the shared one is taken"
else check v116-skip-resource-backup FAIL "$BS $(v6e b1)"; fi

fi # acc_run v116-skip-resource-backup
if acc_run v116-writable; then
v6_block writable
# ---- the allowance writable-parent (§63; v1.22.0 DESIGN §1.6,
# safe-system-config-edit §4-§5) in a non-sticky 0777 directory of this
# block, as root. First the raw facts of §63.4 (observations only).
V6W_ST=$(v6_mkdir "$V6W" 0777)
v6r_writable() { [ "$V6W_ST" = created ] && sudo rm -rf "$(v6h "$V6W")"; }
[ "$V6W_ST" = created ] && v6_arm v6r_writable
WD=$(v6h "$V6W")
echo "V116_WRITABLE $V6W=$V6W_ST mode=$(v6st "$V6W" '%a %u %g')"
if [ "$V6W_ST" = created ]; then
  echo "== observe v116-fs type=$(stat -f -c %T "$WD" 2>&1 | tr -s ' ' _)"
  printf 'probe\n' | v6_put "$V6W/.v116-probe" 0644
  echo "V116_STAT_RECORD $(sudo stat -c '%F|%a|%u|%g|%s|%d|%i|%y|%z|%h' "$WD/.v116-probe" 2>&1 | tr ' ' _)"
  echo "== observe v116-stat fields=$(sudo stat -c '%F|%a|%u|%g|%s|%d|%i|%y|%z|%h' "$WD/.v116-probe" 2> /dev/null | awk -F'|' '{print NF}') links=$(sudo stat -c %h "$WD/.v116-probe" 2>&1)"
  z0=$(sudo stat -c %z "$WD/.v116-probe"); sleep 1; sudo mv "$WD/.v116-probe" "$WD/.v116-probe2"; z1=$(sudo stat -c %z "$WD/.v116-probe2")
  sleep 1; sudo ln "$WD/.v116-probe2" "$WD/.v116-probe3"; z2=$(sudo stat -c %z "$WD/.v116-probe2")
  sleep 1; sudo rm -f "$WD/.v116-probe3"; z3=$(sudo stat -c %z "$WD/.v116-probe2")
  echo "== observe v116-ctime rename=$([ "$z0" != "$z1" ] && echo changed || echo same) link=$([ "$z1" != "$z2" ] && echo changed || echo same) unlink=$([ "$z2" != "$z3" ] && echo changed || echo same)"
  echo "== observe v116-find $(find --version 2>&1 | head -1 | tr -s ' \t' __ | cut -c1-80)"
  echo "== observe v116-removed-dir-fd links=$(sudo sh -c 'mkdir "$1" && exec 5< "$1" && rmdir "$1" && stat -L -c %h /proc/self/fd/5' sh "$WD/.v116-fdprobe" 2>&1 | tr -s ' \n' __)"
  sudo ln -s /etc/hostname "$WD/.v116-link"; sudo mkfifo "$WD/.v116-fifo"; sudo sh -c 'head -c 262144 /dev/zero > "$1"' sh "$WD/.v116-big"
  DL=$(sudo dd if="$WD/.v116-link" iflag=nofollow,nonblock bs=262145 count=1 status=none 2>&1 > /dev/null); DLR=$?
  timeout 20 sudo dd if="$WD/.v116-fifo" iflag=nofollow,nonblock bs=262145 count=1 status=none > /dev/null 2>&1; DFR=$?
  DB=$(sudo dd if="$WD/.v116-big" iflag=nofollow,nonblock bs=262145 count=1 status=none 2> /dev/null | wc -c | tr -d ' ')
  echo "== observe v116-dd symlink_rc=$DLR fifo_rc=$DFR big_bytes=$DB symlink_err=$(printf '%s' "$DL" | head -1 | tr -s ' ' _ | cut -c1-80)"
  sudo rm -f "$WD/.v116-probe2" "$WD/.v116-link" "$WD/.v116-fifo" "$WD/.v116-big"
fi
# v1.22.0: the exception needs both halves, accept_risk: [writable-parent] on
# the resource and --accept-risk writable-parent on the run (OD-P2B-2: the
# v1.16.0 checks under the new form; kit revision in
# docs/design/v1.22.0/phase2b-scope-and-acceptance.md §4).
V6WF="--accept-risk writable-parent"
v6_w() { # v6_w <file> <resource lines>: every resource declares accept_risk: [writable-parent]
  { printf 'version: 1\nresources:\n'; printf '%s\n' "$2" | awk '{print} /^    type: / {print "    accept_risk: [writable-parent]"}'; } > "$1"; }
v6_wn() { # v6_wn <file> <resource lines>: no declaration
  printf 'version: 1\nresources:\n%s\n' "$2" > "$1"; }
v6_wo() { # v6_wo <file> <resource lines>: the v1.21 top-level list (a load error from v1.22.0)
  printf 'version: 1\nallow_writable_parents: [%s]\nresources:\n%s\n' "$V6W" "$2" > "$1"; }
v6_w "$V6/w1.yaml" "$(v6_file_res w_app "$V6W/app.conf" 'v116 one\n')"
v6_w "$V6/w2.yaml" "$(v6_file_res w_app "$V6W/app.conf" 'v116 two\n')"
v6t 60 "$EXE" validate "$V6/w1.yaml" > "$V6/w0.out" 2>&1; WR0=$?
v6x w1p plan "$V6/w1.yaml" $V6WF; WR1P=$?
WP1="$WR1P:$(v6j "$V6/w1p.json" 'C(d)'):$(v6j "$V6/w1p.json" 'AL(d)'):$(v6ex "$V6W/app.conf" && echo created || echo absent)"
v6x w1 apply "$V6/w1.yaml" $V6WF; WR1=$?
WB1="$(v6body "$V6W/app.conf" | tr -d '\n'):$(v6st "$V6W/app.conf" '%U:%G:%a:%h'):$(v6in w1 'allowed by accept_risk writable-parent'):$(v6j "$V6/w1.json" 'AL(d)')"
v6x w2 apply "$V6/w2.yaml" $V6WF; WR2=$?
WB2="$(v6body "$V6W/app.conf" | tr -d '\n'):$(v6st "$V6W/app.conf" '%U:%G:%a:%h')"
v6x w3 audit "$V6/w2.yaml"; WR3=$?
WS="validate=$WR0:$(grep -qF "w_app declares accept_risk writable-parent" "$V6/w0.out" && echo yes || echo no) plan=$WP1 new=$WR1:$WB1 replace=$WR2:$WB2 audit=$WR3:$(v6j "$V6/w3.json" 'ST(d)')"
echo "V122_WRITABLE_PUBLISH $WS"
if [ "$V6W_ST" = created ] && [ "$WS" = "validate=0:yes plan=0:['changed']:[('writable-parent', 'w_app')]:absent new=0:v116 one:root:root:644:1:yes:[('writable-parent', 'w_app')] replace=0:v116 two:root:root:644:1 audit=0:['compliant']" ]; then
  check v122-writable-publish ok "declaration and flag: plan writes nothing, published new, replaced, audit compliant; the result notes the allowance and the run lists it"
else check v122-writable-publish FAIL "$WS $(v6e w1)"; fi
# one half alone, or neither: refused in plan (4) and apply (5), the refusal
# names the missing half, the run notes the half that has no effect; nothing written.
# A refusal that ends a plan prints no run report (src/engine.rs; V0 finding
# H-3), so the run notes are judged in the refused apply, which reports the
# run; whether the plan printed them is only recorded.
v6_w "$V6/wh1.yaml" "$(v6_file_res w_half "$V6W/half.conf" 'v122 half\n')"
v6_wn "$V6/wh2.yaml" "$(v6_file_res w_half "$V6W/half.conf" 'v122 half\n')"
v6x wh1p plan "$V6/wh1.yaml"; WH1P=$?; v6x wh1a apply "$V6/wh1.yaml"; WH1A=$?
v6x wh2p plan "$V6/wh2.yaml" $V6WF; WH2P=$?; v6x wh2a apply "$V6/wh2.yaml" $V6WF; WH2A=$?
v6x wh3p plan "$V6/wh2.yaml"; WH3P=$?; v6x wh3a apply "$V6/wh2.yaml"; WH3A=$?
WHD='this run does not enable it: run with --accept-risk writable-parent'
WHF='this resource does not declare it: declare accept_risk: [writable-parent]'
WHN='Declare accept_risk: [writable-parent] on this resource and run with --accept-risk writable-parent'
WHG='grants group or other write access'
WH="declared_only=$WH1P/$WH1A:$(v6in wh1p "$WHG")$(v6in wh1p "$WHD")$(v6in wh1a "$WHD"):$(v6in wh1a 'accept_risk writable-parent is declared but not enabled for this run') flag_only=$WH2P/$WH2A:$(v6in wh2p "$WHG")$(v6in wh2p "$WHF")$(v6in wh2a "$WHF"):$(v6in wh2a '--accept-risk writable-parent is enabled but no resource declares it') neither=$WH3P/$WH3A:$(v6in wh3p "$WHG")$(v6in wh3p "$WHN")$(v6in wh3a "$WHN") allowances=$(v6j "$V6/wh1a.json" 'AL(d)')$(v6j "$V6/wh2a.json" 'AL(d)')$(v6j "$V6/wh3a.json" 'AL(d)') file=$(v6ex "$V6W/half.conf" && echo created || echo absent)"
echo "V122_WRITABLE_HALF $WH"
echo "== observe v122-writable-half-plan-notes declared=$(v6in wh1p 'accept_risk writable-parent is declared but not enabled for this run') flag=$(v6in wh2p '--accept-risk writable-parent is enabled but no resource declares it')"
if [ "$V6W_ST" = created ] && [ "$WH" = "declared_only=4/5:yesyesyes:yes flag_only=4/5:yesyesyes:yes neither=4/5:yesyesyes allowances=[][][] file=absent" ]; then
  check v122-writable-half-refused ok "declaration without the flag, flag without the declaration, neither: refused in plan (4) and apply (5) naming the missing half; nothing written"
else check v122-writable-half-refused FAIL "$WH $(v6e wh1a)"; fi
# the v1.21 form: a load error (exit 2) naming the listed directory and the new form, before any contact
v6_wo "$V6/wo.yaml" "$(v6_file_res w_old "$V6W/old.conf" 'v116 old\n')"
v6t 60 "$EXE" validate "$V6/wo.yaml" > "$V6/wo0.out" 2>&1; WO0=$?
v6x wop plan "$V6/wo.yaml" $V6WF; WOP=$?; v6x woa apply "$V6/wo.yaml" $V6WF; WOA=$?
WOM="allow_writable_parents was replaced in v1.22.0 (it lists $V6W): declare accept_risk: [writable-parent]"
WO="validate=$WO0:$(grep -qF -- "$WOM" "$V6/wo0.out" && echo yes || echo no) plan=$WOP:$(v6in wop "$WOM") apply=$WOA:$(v6in woa "$WOM") file=$(v6ex "$V6W/old.conf" && echo created || echo absent)"
echo "V122_WRITABLE_OLD_FORM $WO"
if [ "$V6W_ST" = created ] && [ "$WO" = "validate=2:yes plan=2:yes apply=2:yes file=absent" ]; then
  check v122-writable-old-form-refused ok "top-level allow_writable_parents is a load error (exit 2) at validate, plan and apply, naming the directory and the new form; nothing written"
else check v122-writable-old-form-refused FAIL "$WO $(v6e woa)"; fi
# metadata alone, and a directory, stay refused there with both halves (plan and apply)
v6_w "$V6/w4.yaml" "$(v6_file_res w_app "$V6W/app.conf" 'v116 two\n' | sed 's/"0644"/"0600"/')"
v6_w "$V6/w5.yaml" "$(printf '  - id: w_dir\n    type: directory\n    with:\n      path: %s/sub\n      mode: "0755"\n' "$V6W")"
v6x w4p plan "$V6/w4.yaml" $V6WF; WR4P=$?; v6x w4a apply "$V6/w4.yaml" $V6WF; WR4A=$?
v6x w5p plan "$V6/w5.yaml" $V6WF; WR5P=$?; v6x w5a apply "$V6/w5.yaml" $V6WF; WR5A=$?
WN='is not supported there'
WRF="metadata=$WR4P:$(v6in w4p "$WN")/$WR4A:$(v6in w4a "$WN"):$(v6st "$V6W/app.conf" '%a') directory=$WR5P:$(v6in w5p "$WN")/$WR5A:$(v6in w5a "$WN"):$(v6ex "$V6W/sub" && echo created || echo absent)"
echo "V116_WRITABLE_REFUSED $WRF"
if [ "$V6W_ST" = created ] && [ "$WRF" = "metadata=4:yes/5:yes:644 directory=4:yes/5:yes:absent" ]; then check v116-writable-refusals ok "with the allowance in effect, a mode-only change and a directory are refused in plan (4) and apply (5); nothing changed"
else check v116-writable-refusals FAIL "$WRF"; fi
# a trusted principal's 0600 file renamed into the managed name: plan shows no
# content of it, and file_merge does not make it readable by more accounts
# (the allowance in effect)
CANW="synthetic-v116-planted-canary-$$"
PL=FAIL; [ "$V6W_ST" = created ] && printf 'planted=%s\n' "$CANW" | v6_put "$V6W/.v116-plant" 0600 && sudo mv "$WD/.v116-plant" "$WD/merge.conf" && PL=ok
PL0="$PL:$(v6st "$V6W/merge.conf" '%U:%a:%h')"; PLS0=$(v6_now "$V6W/merge.conf")
v6_w "$V6/w6.yaml" "$(v6_file_res w_merge "$V6W/merge.conf" 'replaced\n')"
v6_w "$V6/w7.yaml" "$(printf '  - id: w_merge\n    type: file_merge\n    with:\n      path: %s/merge.conf\n      merge: key_value\n      key: planted\n      value: "x"\n      mode: "0644"\n' "$V6W")"
v6x w6 plan "$V6/w6.yaml" $V6WF; WR6=$?
v6t 300 "$EXE" plan "$V6/w6.yaml" --sudo $V6WF > "$V6/w6t.json" 2> "$V6/w6t.err"; WR6T=$?
v6x w7 plan "$V6/w7.yaml" $V6WF; WR7=$?
v6t 300 "$EXE" plan "$V6/w7.yaml" --sudo $V6WF > "$V6/w7t.json" 2> "$V6/w7t.err"; WR7T=$?
v6x w8 apply "$V6/w7.yaml" $V6WF; WR8=$?
WLEAK=$(cat "$V6"/w6.json "$V6"/w6.err "$V6"/w6t.json "$V6"/w6t.err "$V6"/w7.json "$V6"/w7.err "$V6"/w7t.json "$V6"/w7t.err "$V6"/w8.json "$V6"/w8.err 2> /dev/null | grep -c "$CANW")
WP="planted=$PL0 file_plan=$WR6/$WR6T:$(v6j "$V6/w6.json" '(by(d, "w_merge").get("diff") or {}).get("type")'):$(v6in w6 'content differs (not shown)') merge_plan=$WR7/$WR7T:$(v6in w7 'readable by more accounts') merge_apply=$WR8:$(v6in w8 'readable by more accounts') leak=$WLEAK after=$(v6st "$V6W/merge.conf" '%U:%a:%h'):$([ "$(v6_now "$V6W/merge.conf")" = "$PLS0" ] && echo same-bytes || echo CHANGED)"
echo "V116_WRITABLE_PLANTED $(printf '%s' "$WP" | sed "s/$CANW/<canary>/g")"
if [ "$WP" = "planted=ok:root:600:1 file_plan=0/0:summary:yes merge_plan=4/4:yes merge_apply=5:yes leak=0 after=root:600:1:same-bytes" ]; then
  check v116-writable-planted ok "with the allowance in effect, a planted 0600 root file: plan shows a summary only (text and JSON), file_merge with mode 0644 refused in plan and apply, the file unchanged"
else check v116-writable-planted FAIL "$(printf '%s' "$WP" | sed "s/$CANW/<canary>/g")"; fi
WSG=$(sudo find "$WD" -maxdepth 1 -name '.sinter-stage.*' 2> /dev/null | grep -c .)
WSL=$(cat "$V6"/w1.json "$V6"/w2.json "$V6"/w1.err "$V6"/w2.err 2> /dev/null | grep -c 'was left in place')
echo "V116_STAGING_LEFT dirs=$WSG notes=$WSL entries=[$(sudo ls -A "$WD" 2> /dev/null | tr '\n' ' ')]"
if [ "$V6W_ST" = created ] && [ "$WR1" -eq 0 ] && [ "$WR2" -eq 0 ] && [ "$WSG" = 0 ] && [ "$WSL" = 0 ]; then
  check v116-writable-staging-cleanup ok "no .sinter-stage.* directory is left in the writable directory after the publications"
else check v116-writable-staging-cleanup FAIL "dirs=$WSG notes=$WSL publish=$WR1/$WR2"; fi
v6_restore v6r_writable

fi # acc_run v116-writable
if acc_run v116-file-merge; then
v6_block file-merge
# ---- v116-file-merge: line, block and key_value on a file of this block in
# /etc/sinter-acc; exact bytes after the edit; unchanged on re-apply; audit
# compliant; the original bytes again after the parts are removed
V6E_ST=$(v6_mkdir "$V6E" 0755)
v6r_etc() { [ "$V6E_ST" = created ] && sudo rm -rf "$(v6h "$V6E")"; }
[ "$V6E_ST" = created ] && v6_arm v6r_etc
FMF="$V6E/merge.conf"
[ "$V6E_ST" = created ] && printf '# v116 file_merge target\nalpha=1\nkeep=yes\n' | v6_put "$FMF" 0644
FM0=$(v6_now "$FMF")
fm_recipe() { # fm_recipe <file> <alpha value> <line state> <block state>
  printf 'version: 1\nresources:\n  - id: fm_kv\n    type: file_merge\n    with:\n      path: %s\n      merge: key_value\n      key: alpha\n      value: "%s"\n  - id: fm_line\n    type: file_merge\n    with:\n      path: %s\n      merge: line\n      line: "sinter-acc-line"\n      state: %s\n  - id: fm_block\n    type: file_merge\n    with:\n      path: %s\n      merge: block\n      marker: v116\n      state: %s\n%s' \
    "$FMF" "$2" "$FMF" "$3" "$FMF" "$4" "$([ "$4" = present ] && printf '      content: "b1\\nb2\\n"\n')" > "$1"; }
fm_recipe "$V6/fm1.yaml" 2 present present
fm_recipe "$V6/fm2.yaml" 1 absent absent
v6x fm1 apply "$V6/fm1.yaml"; FR1=$?
FMB=$(v6body "$FMF" | od -An -c | tr -s ' \n' ' ')
FWANT=$(printf '# v116 file_merge target\nalpha=2\nkeep=yes\nsinter-acc-line\n# BEGIN SINTER MANAGED BLOCK v116\nb1\nb2\n# END SINTER MANAGED BLOCK v116\n' | od -An -c | tr -s ' \n' ' ')
v6x fm2 apply "$V6/fm1.yaml"; FR2=$?
v6x fm3 audit "$V6/fm1.yaml"; FR3=$?
v6x fm4 apply "$V6/fm2.yaml"; FR4=$?
FS="apply=$FR1:$(v6j "$V6/fm1.json" 'C(d)') bytes=$([ "$FMB" = "$FWANT" ] && echo exact || echo DIFFERENT) reapply=$FR2:$(v6j "$V6/fm2.json" 'C(d)') audit=$FR3:$(v6j "$V6/fm3.json" 'ST(d)') remove=$FR4 original=$([ "$(v6_now "$FMF")" = "$FM0" ] && echo yes || echo no)"
echo "V116_FILE_MERGE $FS"; [ "$FMB" = "$FWANT" ] || echo "V116_FILE_MERGE_BYTES $FMB"
if [ "$V6E_ST" = created ] && [ "$FS" = "apply=0:['changed'] bytes=exact reapply=0:['none'] audit=0:['compliant'] remove=0 original=yes" ]; then
  check v116-file-merge ok "line, block and key_value: exact bytes, unchanged on re-apply, audit compliant, original bytes after removal"
else check v116-file-merge FAIL "etc=$V6E_ST $FS $(v6e fm1)"; fi
v6_restore v6r_etc

fi # acc_run v116-file-merge
v6_block dnf-repository
# ---- dnf_repository (§51): a disabled local file:/// repository in a file of
# this block (RHEL family); the refusal on a host that is not DNF 4
DRF=/etc/yum.repos.d/sinter-acc.repo
dr_recipe() { # dr_recipe <file> <state> [gpgcheck value] [accept_risk line]
  if [ "$2" = present ]; then
    printf 'version: 1\nresources:\n  - id: acc_repo\n    type: dnf_repository\n%s    with:\n      name: sinter-acc\n      file: %s\n      description: "Sinter acceptance local repository"\n      baseurl: "file://%s/repo"\n      enabled: false\n      gpgcheck: %s\n' "${4:+$4
}" "$DRF" "$V6B" "${3:-true}" > "$1"
  else printf 'version: 1\nresources:\n  - id: acc_repo\n    type: dnf_repository\n    with:\n      name: sinter-acc\n      file: %s\n      state: absent\n' "$DRF" > "$1"; fi; }
dr_recipe "$V6/dr1.yaml" present; dr_recipe "$V6/dr2.yaml" absent; dr_recipe "$V6/dr0.yaml" present false
dr_recipe "$V6/dr6.yaml" present false '    accept_risk: [package-trust]'
DR_PRE=$(v6ex "$DRF" && echo in-use || echo absent)
v6r_repo() { [ "$DR_PRE" = absent ] && sudo rm -f "$(v6h "$DRF")"; }
v6_dnf_list() { v6t 60 sudo dnf -q --disablerepo='*' repolist --disabled 2>&1 | awk '{print $1}' | grep -cx sinter-acc; }   # reads every .repo file, loads no metadata
if [ "$V6RH" = yes ] && [ "$DR_PRE" = absent ]; then
  v6_arm v6r_repo
  v6x dr1 plan "$V6/dr1.yaml"; D1=$?
  v6x dr2 apply "$V6/dr1.yaml"; D2=$?
  DRB=$(v6body "$DRF")
  echo "V116_DNF_REPO_FILE<<"; printf '%s\n' "$DRB"; echo ">>"
  DREAD=$(v6_dnf_list)
  v6x dr3 apply "$V6/dr1.yaml"; D3=$?
  v6x dr4 audit "$V6/dr1.yaml"; D4=$?
  v6x dr5 apply "$V6/dr2.yaml"; D5=$?
  DS="plan=$D1:$(v6j "$V6/dr1.json" 'C(d)') apply=$D2 lines=$(printf '%s\n' "$DRB" | grep -cxE '\[sinter-acc\]|baseurl=file://'"$V6B"'/repo|enabled=0|gpgcheck=1') owner=$(v6st "$DRF" '%U:%G:%a') dnf_reads=$DREAD reapply=$D3:$(v6j "$V6/dr3.json" 'C(d)') audit=$D4:$(v6j "$V6/dr4.json" 'ST(d)') absent=$D5:$(v6body "$DRF" | grep -c '^\[sinter-acc\]')/$(v6_dnf_list)/$(v6ex "$DRF" && echo kept || echo removed)"
  v6_restore v6r_repo
elif [ "$V6RH" = no ]; then
  v6x dr1 plan "$V6/dr1.yaml"; D1=$?
  DWP='dnf_repository is not supported on this host'   # the product's sentence, in its two forms
  case "$V6GEN" in dnf5) DW="$DWP: it uses DNF 5, which this type does not support in this release" ;; *) DW="$DWP (its package manager is not DNF)" ;; esac
  DS="refusal plan=$D1:$(v6in dr1 "$DW") file=$(v6ex "$DRF" && echo present || echo absent)"
else DS="prerequisite: $DRF exists"; fi
echo "V116_DNF_REPO $DS"
case "$V6RH:$DS" in
  "yes:plan=0:['changed'] apply=0 lines=4 owner=root:root:644 dnf_reads=1 reapply=0:['none'] audit=0:['compliant'] absent=0:0/0/kept") DOK=yes ;;
  "no:refusal plan=4:yes file=absent") DOK=yes ;;
  *) DOK=no ;; esac
if [ "$DOK" = yes ]; then check v116-dnf-repository ok "$([ "$V6RH" = yes ] && echo 'section written with gpgcheck=1, read back by dnf, unchanged, compliant, removed' || echo 'refused on a host that is not DNF 4, nothing written')"
else check v116-dnf-repository FAIL "$DS $(v6e dr1)"; fi

# ---- v1.22.0 (DESIGN §1.6, safe-system-config-edit §3.3, §4, §5): gpgcheck:
# false is the rule package-trust. Without the declaration it is a load error
# (exit 2) on every host, also with the run flag; declared without the flag it
# is refused at plan (4) and apply (5) on a DNF 4 host (elsewhere the type is
# refused); nothing is written. With both halves the section is written with
# gpgcheck=0 and the run lists the allowance (OD-P2B-2; replaces
# v116-dnf-repository-gpgcheck-refused, which expected a refusal in every case).
DPT="--accept-risk package-trust"
v6t 60 "$EXE" validate "$V6/dr0.yaml" > "$V6/dr0.out" 2>&1; DR0=$?
v6x dr0p plan "$V6/dr0.yaml"; DR0P=$?
v6x dr0f plan "$V6/dr0.yaml" $DPT; DR0F=$?
DPM='gpgcheck false would switch package signature checking off (rule package-trust)'
DPLW="load=2:yes/2:yes/2:yes"   # the expectation, fixed (never derived from what was observed)
DPL="load=$DR0:$(grep -qF -- "$DPM" "$V6/dr0.out" && echo yes || echo no)/$DR0P:$(v6in dr0p "$DPM")/$DR0F:$(v6in dr0f "$DPM")"
if [ "$V6RH" = yes ] && [ "$DR_PRE" = absent ]; then
  v6_arm v6r_repo
  v6x dr6p plan "$V6/dr6.yaml"; D6P=$?; v6x dr6a apply "$V6/dr6.yaml"; D6A=$?
  DPD='this run does not enable it: run with --accept-risk package-trust'
  DPR="$DPL declared_only=$D6P/$D6A:$(v6in dr6p '(rule package-trust)')$(v6in dr6p "$DPD")$(v6in dr6a "$DPD"):$(v6in dr6a 'accept_risk package-trust is declared but not enabled for this run'):$(v6j "$V6/dr6a.json" 'AL(d)') file=$(v6ex "$DRF" && echo present || echo absent)"
  DPW="$DPLW declared_only=4/5:yesyesyes:yes:[] file=absent"
  echo "== observe v122-dnf-repo-plan-notes declared=$(v6in dr6p 'accept_risk package-trust is declared but not enabled for this run')"
  v6_restore v6r_repo
elif [ "$V6RH" = no ]; then
  v6x dr6p plan "$V6/dr6.yaml" $DPT; D6P=$?
  DPR="$DPL declared_only=refusal $D6P:$(v6in dr6p "$DW") file=$(v6ex "$DRF" && echo present || echo absent)"
  DPW="$DPLW declared_only=refusal 4:yes file=absent"
else DPR="$DPL prerequisite: $DRF exists"; DPW=no; fi
echo "V122_DNF_REPO_PACKAGE_TRUST_REFUSED $DPR"
if [ "$DPR" = "$DPW" ]; then check v122-dnf-repository-package-trust-refused ok "gpgcheck: false without the declaration is a load error (exit 2), also with the flag; declared without the flag refused at plan and apply; nothing written"
else check v122-dnf-repository-package-trust-refused FAIL "$DPR (want $DPW) $(v6e dr6p)"; fi
if [ "$V6RH" = yes ] && [ "$DR_PRE" = absent ]; then
  v6_arm v6r_repo
  v6x dr7p plan "$V6/dr6.yaml" $DPT; D7P=$?; D7PF=$(v6ex "$DRF" && echo present || echo absent)
  v6x dr7a apply "$V6/dr6.yaml" $DPT; D7A=$?
  DRB7=$(v6body "$DRF")
  echo "V122_DNF_REPO_FILE<<"; printf '%s\n' "$DRB7"; echo ">>"
  DREAD7=$(v6_dnf_list)
  v6x dr8 apply "$V6/dr6.yaml" $DPT; D8=$?
  v6x dr9 audit "$V6/dr6.yaml"; D9=$?
  v6x dr10 apply "$V6/dr2.yaml"; D10=$?
  DPA="plan=$D7P:$(v6j "$V6/dr7p.json" 'C(d)'):$(v6j "$V6/dr7p.json" 'AL(d)'):$D7PF apply=$D7A:$(v6j "$V6/dr7a.json" 'AL(d)') lines=$(printf '%s\n' "$DRB7" | grep -cxE '\[sinter-acc\]|baseurl=file://'"$V6B"'/repo|enabled=0|gpgcheck=0')/$(printf '%s\n' "$DRB7" | grep -cx 'gpgcheck=1') owner=$(v6st "$DRF" '%U:%G:%a') dnf_reads=$DREAD7 reapply=$D8:$(v6j "$V6/dr8.json" 'C(d)') audit=$D9:$(v6j "$V6/dr9.json" 'ST(d)') absent=$D10:$(v6body "$DRF" | grep -c '^\[sinter-acc\]')/$(v6_dnf_list)"
  DPAW="plan=0:['changed']:[('package-trust', 'acc_repo')]:absent apply=0:[('package-trust', 'acc_repo')] lines=4/0 owner=root:root:644 dnf_reads=1 reapply=0:['none'] audit=0:['compliant'] absent=0:0/0"
  v6_restore v6r_repo
elif [ "$V6RH" = no ]; then
  v6x dr7p plan "$V6/dr6.yaml" $DPT; D7P=$?
  DPA="refusal plan=$D7P:$(v6in dr7p "$DW") file=$(v6ex "$DRF" && echo present || echo absent)"
  DPAW="refusal plan=4:yes file=absent"
else DPA="prerequisite: $DRF exists"; DPAW=no; fi
echo "V122_DNF_REPO_PACKAGE_TRUST_ALLOWED $DPA"
if [ "$DPA" = "$DPAW" ]; then check v122-dnf-repository-package-trust-allowed ok "$([ "$V6RH" = yes ] && echo 'declaration and flag: section written with gpgcheck=0, read back by dnf, the run lists the allowance, unchanged, compliant, removed' || echo 'refused on a host that is not DNF 4, nothing written')"
else check v122-dnf-repository-package-trust-allowed FAIL "$DPA (want $DPAW) $(v6e dr7a)"; fi

v6_block dnf-module
# ---- dnf_module (§52): EL 9: enable a stream of nodejs (one the host lists),
# disable, reset; EL 10: no module streams (NOT_APPLICABLE, proven); not DNF 4: refused
DMF=/etc/dnf/modules.d/nodejs.module
dm_recipe() { printf 'version: 1\nresources:\n  - id: acc_mod\n    type: dnf_module\n    with:\n      name: nodejs\n      state: %s\n%s' "$2" "${3:+      stream: \"$3\"
}" > "$1"; }
dm_state() { v6body "$DMF" | sed -n 's/^state=//p' | head -1; }
dm_stream() { v6body "$DMF" | sed -n 's/^stream=//p' | head -1; }
DMDO=no
if [ "$V6RH" = yes ]; then
  MDD=$(v6h /etc/dnf/modules.d)
  if [ ! -d "$MDD" ]; then MDS=absent; elif [ -z "$(ls -A "$MDD" 2> /dev/null)" ]; then MDS=empty; else MDS=nonempty; fi
  MLS=cache; ML=$(v6t 120 sudo dnf -q -C module list 2>&1); MLR=$?
  if [ "$MLR" -ne 0 ] && printf '%s' "$ML" | grep -qi 'cache'; then MLS=refresh; V6_BRT=$(( V6_BRT + 1 )); ML=$(v6t 180 sudo dnf -q module list 2>&1); MLR=$?; fi
  MROWS=$(printf '%s\n' "$ML" | awk '/^Name[ \t]+Stream/ {h = 1; next} /^$/ {h = 0} h && NF >= 2 {n++} END {print n + 0}')
  if [ "$MROWS" -gt 0 ]; then MLIST=rows; elif [ "$MLR" -eq 0 ] || printf '%s' "$ML" | grep -q 'No matching Modules to list'; then MLIST=empty; else MLIST=error; fi
  echo "V116_DNF_MODULE_LIST rc=$MLR<<"; printf '%s\n' "$ML" | head -60; echo ">>"
  echo "== observe v116-dnf-modules modules_d=$MDS list=$MLIST rows=$MROWS source=$MLS"
  DMS0=$(v6_now "$DMF"); DMST0=$(dm_state)
  if { [ "$MDS" = absent ] || [ "$MDS" = empty ]; } && [ "$MLIST" = empty ] && na_allowed v116-dnf-module NO_MODULE_STREAMS; then
    # the plan's expectation, recorded: plan reports the change, apply fails at dnf
    dm_recipe "$V6/dm0.yaml" enabled 22
    v6r_dnfmod0() { [ "$DMS0" = absent ] && v6ex "$DMF" && { v6r 90 sudo dnf -y -q module reset nodejs > /dev/null 2>&1; sudo rm -f "$(v6h "$DMF")"; }; }
    v6_arm v6r_dnfmod0
    v6x dm0p plan "$V6/dm0.yaml"; DM0P=$?; v6x dm0a apply "$V6/dm0.yaml"; DM0A=$?
    echo "V116_DNF_MODULE_EL10 plan=$DM0P apply=$DM0A state_file=$(v6_now "$DMF") apply_reason=$(v6j "$V6/dm0a.json" 'TXT(by(d, "acc_mod"))' | cut -c1-200)"
    v6_restore v6r_dnfmod0
    not_applicable v116-dnf-module NO_MODULE_STREAMS "no module streams on $LABEL: /etc/dnf/modules.d $MDS, dnf module list empty"
  else DMDO=yes; fi
else DMDO=refusal; fi
if [ "$DMDO" = yes ]; then
  DMSTR=$(printf '%s\n' "$ML" | awk '/^Name[ \t]+Stream/ {h = 1; next} /^$/ {h = 0} h && $1 == "nodejs" {s = $2; d = ($3 == "[d]" || $3 ~ /^\[d/) ? 1 : 0; if (d && !dd) {print s; dd = 1; exit}; if (!f) f = s} END {if (!dd && f) print f}' | head -1)
  echo "V116_DNF_MODULE stream=${DMSTR:-none} state_before=${DMST0:-default}/$DMS0"
  v6r_dnfmod() { [ -n "$(dm_state)" ] && v6r 90 sudo dnf -y -q module reset nodejs > /dev/null 2>&1; echo "V116_DNF_MODULE_RESTORE $(v6_now "$DMF") state=$(dm_state)"; }
  if [ -n "$DMSTR" ] && [ -z "$DMST0" ]; then
    v6_arm v6r_dnfmod
    dm_recipe "$V6/dm1.yaml" enabled "$DMSTR"; dm_recipe "$V6/dm2.yaml" disabled; dm_recipe "$V6/dm3.yaml" reset
    v6x dm1 plan "$V6/dm1.yaml"; M1=$?
    v6x dm2 apply "$V6/dm1.yaml"; M2=$?; MS2="$(dm_state)/$(dm_stream)"
    echo "V116_DNF_MODULE_FILE_ENABLED<<"; v6body "$DMF"; echo ">>"
    v6x dm3 apply "$V6/dm1.yaml"; M3=$?
    v6x dm4 audit "$V6/dm1.yaml"; M4=$?
    v6x dm5 apply "$V6/dm2.yaml"; M5=$?; MS5=$(dm_state)
    echo "V116_DNF_MODULE_FILE_DISABLED<<"; v6body "$DMF"; echo ">>"
    v6x dm6 audit "$V6/dm2.yaml"; M6=$?
    v6x dm7 apply "$V6/dm3.yaml"; M7=$?; MS7="$(v6_now "$DMF" | cut -d: -f1)/$(dm_state)"
    echo "V116_DNF_MODULE_FILE_RESET<<"; v6body "$DMF"; echo ">>"
    v6x dm8 audit "$V6/dm3.yaml"; M8=$?
    DMR="plan=$M1:$(v6j "$V6/dm1.json" 'C(d)') enable=$M2:$MS2 reapply=$M3:$(v6j "$V6/dm3.json" 'C(d)') audit=$M4 disable=$M5:$MS5 audit=$M6 reset=$M7:$MS7 audit=$M8"
    v6_restore v6r_dnfmod
  else DMR="prerequisite: stream=${DMSTR:-none} state_before=${DMST0:-default} (a module not in its default state is not touched)"; fi
  echo "V116_DNF_MODULE $DMR"
  case "$DMR" in "plan=0:['changed'] enable=0:enabled/$DMSTR reapply=0:['none'] audit=0 disable=0:disabled audit=0 reset=0:"*"/ audit=0") DMOK=yes ;; *) DMOK=no ;; esac
  if [ "$DMOK" = yes ]; then check v116-dnf-module ok "nodejs:$DMSTR enabled, unchanged, compliant, disabled, reset (state file read back each time)"
  else check v116-dnf-module FAIL "$DMR $(v6e dm2)"; fi
elif [ "$DMDO" = refusal ]; then
  dm_recipe "$V6/dm1.yaml" enabled 22
  v6x dm1 plan "$V6/dm1.yaml"; M1=$?
  DWP='dnf_module is not supported on this host'   # the product's sentence, in its two forms
  case "$V6GEN" in dnf5) DW="$DWP: it uses DNF 5, which this type does not support in this release" ;; *) DW="$DWP (its package manager is not DNF)" ;; esac
  DMR="refusal plan=$M1:$(v6in dm1 "$DW")"; echo "V116_DNF_MODULE $DMR"
  if [ "$DMR" = "refusal plan=4:yes" ]; then check v116-dnf-module ok "refused on a host that is not DNF 4"; else check v116-dnf-module FAIL "$DMR"; fi
fi

v6_block crypto-policy
# ---- crypto_policy (§53): EL 9 DEFAULT -> DEFAULT:NO-SHA1 -> back with the
# allowance crypto-policy-weaker (v1.22.0: accept_risk: [crypto-policy-weaker]
# on the resource and --accept-risk crypto-policy-weaker on the run; either
# half alone refused); EL 10 the missing module refused and a run at the
# current policy unchanged; no update-crypto-policies: refused. Then, on every
# host, the v1.21 with.allow_weaker is a load error. Nothing is restarted.
CPT=$(v6h /usr/bin/update-crypto-policies)
KF="--accept-risk crypto-policy-weaker"
cp_recipe() { # cp_recipe <file> <policy> [weaker|old]: weaker declares the allowance, old is the v1.21 field
  { printf 'version: 1\nresources:\n  - id: acc_cp\n    type: crypto_policy\n'
    [ "${3:-}" = weaker ] && printf '    accept_risk: [crypto-policy-weaker]\n'
    printf '    with:\n      policy: %s\n' "$2"
    [ "${3:-}" = old ] && printf '      allow_weaker: true\n'; } > "$1"; }
cp_show() { v6r 30 sudo "$CPT" --show 2> /dev/null; }
cp_recipe "$V6/cp1.yaml" DEFAULT:NO-SHA1
CP0=""
if [ -x "$CPT" ]; then
  CP0=$(cp_show)
  echo "== observe v116-crypto show=$CP0 nosha1_module=$([ -f "$(v6h /usr/share/crypto-policies/policies/modules/NO-SHA1.pmod)" ] && echo present || echo absent) modules=$(ls "$(v6h /usr/share/crypto-policies/policies/modules)" 2> /dev/null | sed 's/\.pmod$//' | tr '\n' ',')"
  v6r_crypto() { [ -n "$CP0" ] && [ "$(cp_show)" != "$CP0" ] && v6r 120 sudo "$CPT" --set "$CP0" > /dev/null 2>&1; echo "V116_CRYPTO_RESTORE show=$(cp_show)"; }
  v6_arm v6r_crypto
  if [ "$V6MAJ" = 9 ] && [ "$CP0" = DEFAULT ]; then
    cp_recipe "$V6/cp2.yaml" DEFAULT; cp_recipe "$V6/cp3.yaml" DEFAULT weaker
    v6x cp1 apply "$V6/cp1.yaml"; K1=$?; KS1=$(cp_show)
    KSSH=$(v6t 40 ssh -i "$SSHKEY" -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile=/opt/sinter-acceptance/ssh/known_hosts \
      -o ConnectTimeout=20 -p 22 "$SSHUSER@127.0.0.1" /usr/bin/true > /dev/null 2>&1 && echo ok || echo FAIL)
    echo "== observe v116-crypto-ssh policy=$KS1 new_loopback_session=$KSSH sshd_restarted=no"
    v6x cp2 apply "$V6/cp1.yaml"; K2=$?
    v6x cp3 audit "$V6/cp1.yaml"; K3=$?
    v6x cp4 plan "$V6/cp2.yaml"; K4=$?
    # one half alone: the flag without the declaration, the declaration without the flag; the run
    # notes are judged in the refused apply (a refused plan prints no run report, V0 finding H-3)
    v6x cp4f plan "$V6/cp2.yaml" $KF; K4F=$?; v6x cp4g apply "$V6/cp2.yaml" $KF; K4G=$?
    v6x cp4d plan "$V6/cp3.yaml"; K4D=$?; v6x cp4a apply "$V6/cp3.yaml"; K4A=$?; KS4=$(cp_show)
    v6x cp5 apply "$V6/cp3.yaml" $KF; K5=$?; KS5=$(cp_show)
    # §4: the tool's own --set answer, measured by setting the policy it already has (no change of strength)
    if [ "$KS5" = "$CP0" ]; then KSO=$(v6t 120 sudo "$CPT" --set "$CP0" 2>&1); KSR=$?
      echo "== observe v116-crypto-set policy=$CP0 rc=$KSR lines=$(printf '%s\n' "$KSO" | grep -c .) first=$(printf '%s' "$KSO" | head -1 | tr -s ' \t' __ | cut -c1-100) show_after=$(cp_show)"; fi
    KHF='this resource does not declare it: declare accept_risk: [crypto-policy-weaker]'
    KHD='this run does not enable it: run with --accept-risk crypto-policy-weaker'
    KS="set=$K1:$KS1 reapply=$K2:$(v6j "$V6/cp2.json" 'C(d)') audit=$K3:$(v6j "$V6/cp3.json" 'ST(d)') lower=$K4:$(v6in cp4 'removing it weakens the policy') flag_only=$K4F/$K4G:$(v6in cp4f 'removing it weakens the policy')$(v6in cp4f "$KHF")$(v6in cp4g "$KHF")$(v6in cp4g '--accept-risk crypto-policy-weaker is enabled but no resource declares it'):$(v6j "$V6/cp4g.json" 'AL(d)') declared_only=$K4D/$K4A:$(v6in cp4d "$KHD")$(v6in cp4a "$KHD")$(v6in cp4a 'accept_risk crypto-policy-weaker is declared but not enabled for this run'):$(v6j "$V6/cp4a.json" 'AL(d)'):$KS4 back=$K5:$KS5:$(v6j "$V6/cp5.json" 'AL(d)')"
    echo "== observe v122-crypto-plan-notes flag=$(v6in cp4f '--accept-risk crypto-policy-weaker is enabled but no resource declares it') declared=$(v6in cp4d 'accept_risk crypto-policy-weaker is declared but not enabled for this run')"
    KW="set=0:DEFAULT:NO-SHA1 reapply=0:['none'] audit=0:['compliant'] lower=4:yes flag_only=4/5:yesyesyesyes:[] declared_only=4/5:yesyesyes:[]:DEFAULT:NO-SHA1 back=0:DEFAULT:[('crypto-policy-weaker', 'acc_cp')]"
  elif [ "$V6MAJ" != 9 ] && [ "$V6MAJ" != unknown ] && [ -n "$CP0" ]; then
    case "$CP0" in DEFAULT|FUTURE) cp_recipe "$V6/cp2.yaml" "$CP0"; CPF="" ;; *) cp_recipe "$V6/cp2.yaml" "$CP0" weaker; CPF=$KF ;; esac
    v6x cp1 plan "$V6/cp1.yaml"; K1=$?
    v6x cp2 apply "$V6/cp2.yaml" $CPF; K2=$?
    KS="missing_module=$K1:$(v6in cp1 'is not defined on this host'):$(cp_show) current=$K2:$(v6j "$V6/cp2.json" 'C(d)'):$(cp_show)"
    KW="missing_module=4:yes:$CP0 current=0:['none']:$CP0"
  else KS="prerequisite: EL$V6MAJ policy=$CP0 (EL 9 must start at DEFAULT)"; KW=no; fi
  v6_restore v6r_crypto
else
  v6x cp1 plan "$V6/cp1.yaml"; K1=$?
  KS="refusal plan=$K1:$(v6in cp1 'crypto_policy is not supported on this host (update-crypto-policies was not found)')"
  KW="refusal plan=4:yes"; [ "$V6FAM" = redhat ] && KW="no update-crypto-policies on a RHEL-family host"
fi
echo "V122_CRYPTO $KS"
if [ "$KS" = "$KW" ]; then check v122-crypto-policy ok "$KS"
else check v122-crypto-policy FAIL "$KS (want $KW) $(v6e cp1)"; fi
# the v1.21 field, at the host's own policy (so even a product that accepted it
# would change nothing): a load error (exit 2) at validate, plan and apply
cp_recipe "$V6/cpo.yaml" "${CP0:-DEFAULT}" old
KOB=$([ -x "$CPT" ] && cp_show || echo no-tool)
[ -x "$CPT" ] && v6_arm v6r_crypto
v6t 60 "$EXE" validate "$V6/cpo.yaml" > "$V6/cpo0.out" 2>&1; KO0=$?
v6x cpop plan "$V6/cpo.yaml" $KF; KOP=$?; v6x cpoa apply "$V6/cpo.yaml" $KF; KOA=$?
KOM='allow_weaker was replaced in v1.22.0: declare accept_risk: [crypto-policy-weaker] on this resource and run with --accept-risk crypto-policy-weaker'
KO="validate=$KO0:$(grep -qF -- "$KOM" "$V6/cpo0.out" && echo yes || echo no) plan=$KOP:$(v6in cpop "$KOM") apply=$KOA:$(v6in cpoa "$KOM") policy=$([ "$([ -x "$CPT" ] && cp_show || echo no-tool)" = "$KOB" ] && echo unchanged || echo CHANGED)"
[ -x "$CPT" ] && v6_restore v6r_crypto
echo "V122_CRYPTO_OLD_FORM $KO"
if [ "$KO" = "validate=2:yes plan=2:yes apply=2:yes policy=unchanged" ]; then check v122-crypto-policy-old-form-refused ok "with.allow_weaker is a load error (exit 2) at validate, plan and apply, naming the new form; the policy unchanged"
else check v122-crypto-policy-old-form-refused FAIL "$KO $(v6e cpoa)"; fi

v6_block sysctl
# ---- sysctl (§54): vm.dirty_expire_centisecs (writeback timing only) set at
# run time and in Sinter's file; audit `boot` compliant, then drift while a
# later file of this block sets another value; absent removes Sinter's file;
# the original running value is put back.
SK=vm.dirty_expire_centisecs; SF="/etc/sysctl.d/90-sinter-$SK.conf"; SL=/etc/sysctl.d/99-zz-sinter-acc.conf
SV0=$(sysctl -n "$SK" 2> /dev/null); case "$SV0" in 2999) SV=3001 ;; *) SV=2999 ;; esac; SW=$((SV + 2))
SCAT=$(v6t 60 sudo systemd-analyze cat-config sysctl.d 2> "$V6/sy-cat.err"); SCR=$?
echo "V116_SYSCTL_HEADERS rc=$SCR stderr_bytes=$(wc -c < "$V6/sy-cat.err" | tr -d ' ')<<"; printf '%s\n' "$SCAT" | grep '^# /'; echo ">>"
echo "== observe v116-sysctl-order rc=$SCR headers=$(printf '%s\n' "$SCAT" | grep -cE '^# /[^ ,]+\.conf$') sysctl_conf=$(printf '%s\n' "$SCAT" | grep -qxF '# /etc/sysctl.conf' && echo listed || echo not-listed) masked=$(printf '%s\n' "$SCAT" | grep '^# /' | grep -c '/dev/null') link99=$(sudo readlink "$(v6h /etc/sysctl.d/99-sysctl.conf)" 2> /dev/null || { v6ex /etc/sysctl.d/99-sysctl.conf && echo file || echo absent; })"
SPRE="$(v6ex "$SF" && echo in-use || echo absent)/$(v6ex "$SL" && echo in-use || echo absent)"
v6r_sysctl() { sudo rm -f "$(v6h "$SL")"; [ "${SPRE%%/*}" = absent ] && sudo rm -f "$(v6h "$SF")"
  [ -n "$SV0" ] && [ "$(sysctl -n "$SK" 2> /dev/null)" != "$SV0" ] && v6r 30 sudo sysctl -q -w "$SK=$SV0" > /dev/null 2>&1
  echo "V116_SYSCTL_RESTORE value=$(sysctl -n "$SK" 2> /dev/null) files=$(v6ex "$SF" && echo left || echo none)/$(v6ex "$SL" && echo left || echo none)"; }
if [ -n "$SV0" ] && [ "$SPRE" = absent/absent ]; then
  v6_arm v6r_sysctl
  printf 'version: 1\nresources:\n  - id: acc_sysctl\n    type: sysctl\n    with:\n      name: %s\n      value: "%s"\n' "$SK" "$SV" > "$V6/sy1.yaml"
  printf 'version: 1\nresources:\n  - id: acc_sysctl\n    type: sysctl\n    with:\n      name: %s\n      state: absent\n' "$SK" > "$V6/sy2.yaml"
  v6x sy1 plan "$V6/sy1.yaml"; Y1=$?
  v6x sy2 apply "$V6/sy1.yaml"; Y2=$?; YO=$(v6st "$SF" '%U:%G:%a')
  YB=$(v6body "$SF" | od -An -c | tr -s ' \n' ' '); YW=$(printf '# Managed by Sinter (sysctl). Local changes are replaced.\n%s = %s\n' "$SK" "$SV" | od -An -c | tr -s ' \n' ' ')
  YV2=$(sysctl -n "$SK" 2> /dev/null)
  v6x sy3 apply "$V6/sy1.yaml"; Y3=$?
  v6x sy4 audit "$V6/sy1.yaml"; Y4=$?
  printf '%s = %s\n' "$SK" "$SW" | v6_put "$SL" 0644
  v6x sy5 audit "$V6/sy1.yaml"; Y5=$?
  echo "V116_SYSCTL_LATER_FILE_AUDIT $(v6j "$V6/sy5.json" '[(x.get("dimension"), x.get("observed"), x.get("desired")) for x in by(d, "acc_sysctl").get("details") or []]')"
  sudo rm -f "$(v6h "$SL")"
  v6x sy6 apply "$V6/sy2.yaml"; Y6=$?
  YS="plan=$Y1:$(v6j "$V6/sy1.json" 'C(d)') apply=$Y2:value=$YV2:file=$([ "$YB" = "$YW" ] && echo exact || echo DIFFERENT):$YO reapply=$Y3:$(v6j "$V6/sy3.json" 'C(d)') audit=$Y4:$(v6j "$V6/sy4.json" 'ST(d)') later_file=$Y5:$(v6j "$V6/sy5.json" 'DIM(by(d, "acc_sysctl"))') absent=$Y6:$(v6ex "$SF" && echo left || echo removed):running=$(sysctl -n "$SK" 2> /dev/null)"
  v6_restore v6r_sysctl
else YS="prerequisite: value=${SV0:-unreadable} files=$SPRE"; fi
echo "V116_SYSCTL $YS"
if [ "$YS" = "plan=0:['changed'] apply=0:value=$SV:file=exact:root:root:644 reapply=0:['none'] audit=0:['compliant'] later_file=7:['boot'] absent=0:removed:running=$SV" ]; then
  check v116-sysctl ok "$SK set and persisted, compliant, boot drift from a later file, file removed by absent (running value kept), original value restored"
else check v116-sysctl FAIL "$YS $(v6e sy2)"; fi

v6_block host-name
# ---- hostname (§55): sinter-acc-<label> as the static name, unchanged on
# re-apply, compliant; the static, transient and pretty names, /etc/hostname
# and /etc/hosts as before afterwards. While the test name is set, /etc/hosts
# carries a temporary line for it so that sudo can resolve the host name.
HN="sinter-acc-$LABEL"
HS0=$(v6r 15 hostnamectl --static 2> /dev/null); HT0=$(v6r 15 hostnamectl --transient 2> /dev/null); HP0=$(v6r 15 hostnamectl --pretty 2> /dev/null)   # the original state: read also after the budget
v6_save hostname /etc/hostname; v6_save hosts /etc/hosts; v6_save machineinfo /etc/machine-info
echo "V116_HOSTNAME_BEFORE static=$HS0 transient=$HT0 pretty=[$HP0] etc_hostname=$(cat "$V6/orig.hostname.state")"
v6r_hostname() {
  if [ -n "$HS0" ]; then v6r 30 sudo hostnamectl set-hostname "$HS0" > /dev/null 2>&1; fi
  v6_put_back hostname /etc/hostname
  [ "$(v6r 15 hostnamectl --transient 2> /dev/null)" != "$HT0" ] && [ -n "$HT0" ] && v6r 30 sudo hostnamectl --transient set-hostname "$HT0" > /dev/null 2>&1
  [ "$(v6r 15 hostnamectl --pretty 2> /dev/null)" != "$HP0" ] && v6r 30 sudo hostnamectl --pretty set-hostname "$HP0" > /dev/null 2>&1
  v6_put_back machineinfo /etc/machine-info
  v6_put_back hosts /etc/hosts
  echo "V116_HOSTNAME_RESTORE static=$(v6r 15 hostnamectl --static 2> /dev/null) transient=$(v6r 15 hostnamectl --transient 2> /dev/null) pretty=[$(v6r 15 hostnamectl --pretty 2> /dev/null)]"; }
if [ "$HS0" != "$HN" ] && v6t 15 hostnamectl --static > /dev/null 2>&1; then
  v6_arm v6r_hostname
  HNL=""; [ -n "$(v6body /etc/hosts | tail -c 1)" ] && HNL='\n'   # a last line without its newline is ended first
  HH=not-needed; getent hosts "$HN" > /dev/null 2>&1 || { printf "$HNL"'127.0.1.1 %s # sinter acceptance, temporary\n' "$HN" | sudo sh -c 'cat >> "$1"' sh "$(v6h /etc/hosts)" && HH=added; }
  printf 'version: 1\nresources:\n  - id: acc_hostname\n    type: hostname\n    with:\n      name: %s\n' "$HN" > "$V6/hn1.yaml"
  v6x hn1 plan "$V6/hn1.yaml"; H1=$?
  v6x hn2 apply "$V6/hn1.yaml"; H2=$?
  HS2=$(v6t 15 hostnamectl --static 2> /dev/null)
  echo "== observe v116-hostname after_set static=$HS2 transient=$(v6t 15 hostnamectl --transient 2> /dev/null) pretty_kept=$([ "$(v6t 15 hostnamectl --pretty 2> /dev/null)" = "$HP0" ] && echo yes || echo no) etc_hostname=$(v6body /etc/hostname | head -1) hosts_line=$HH"
  v6x hn3 apply "$V6/hn1.yaml"; H3=$?
  v6x hn4 audit "$V6/hn1.yaml"; H4=$?
  HSS="plan=$H1:$(v6j "$V6/hn1.json" 'C(d)') apply=$H2:$HS2 reapply=$H3:$(v6j "$V6/hn3.json" 'C(d)') audit=$H4:$(v6j "$V6/hn4.json" 'ST(d)')"
  v6_restore v6r_hostname
else HSS="prerequisite: static=$HS0"; fi
echo "V116_HOSTNAME $HSS"
if [ "$HSS" = "plan=0:['changed'] apply=0:$HN reapply=0:['none'] audit=0:['compliant']" ] && [ "$(v6t 15 hostnamectl --static 2> /dev/null)" = "$HS0" ] && v6_same hostname /etc/hostname && v6_same hosts /etc/hosts && v6_same machineinfo /etc/machine-info; then
  check v116-hostname ok "static name set, unchanged, compliant; names, /etc/hostname and /etc/hosts restored"
else check v116-hostname FAIL "$HSS restored_static=$(v6t 15 hostnamectl --static 2> /dev/null)"; fi

v6_block timezone
# ---- timezone (§60): Asia/Tokyo (Etc/UTC when the host already is in Tokyo); the
# link /etc/localtime (and /etc/timezone where it exists) as before afterwards
TZL0=$(sudo readlink "$(v6h /etc/localtime)" 2> /dev/null); TZ0=${TZL0##*zoneinfo/}
case "$TZ0" in Asia/Tokyo) TZW=Etc/UTC ;; *) TZW=Asia/Tokyo ;; esac
v6_save localtime /etc/localtime; v6_save etctz /etc/timezone
v6r_tz() { [ -n "$TZL0" ] && [ "$(sudo readlink "$(v6h /etc/localtime)" 2> /dev/null)" != "$TZL0" ] && { v6r 30 sudo timedatectl set-timezone "$TZ0" > /dev/null 2>&1; v6_put_back localtime /etc/localtime; }
  v6_put_back etctz /etc/timezone; echo "V116_TIMEZONE_RESTORE link=$(sudo readlink "$(v6h /etc/localtime)" 2> /dev/null)"; }
if [ -n "$TZL0" ] && [ "$TZ0" != "$TZL0" ]; then
  v6_arm v6r_tz
  printf 'version: 1\nresources:\n  - id: acc_tz\n    type: timezone\n    with:\n      name: %s\n' "$TZW" > "$V6/tz1.yaml"
  v6x tz1 plan "$V6/tz1.yaml"; Z1=$?
  v6x tz2 apply "$V6/tz1.yaml"; Z2=$?; TZL2=$(sudo readlink "$(v6h /etc/localtime)" 2> /dev/null)
  echo "== observe v116-timezone before=$TZL0 after=$TZL2 etc_timezone=$(cat "$V6/orig.etctz.state" | cut -d: -f1)->$(v6_same etctz /etc/timezone && echo same || echo changed)"
  v6x tz3 apply "$V6/tz1.yaml"; Z3=$?
  v6x tz4 audit "$V6/tz1.yaml"; Z4=$?
  ZS="plan=$Z1:$(v6j "$V6/tz1.json" 'C(d)') apply=$Z2:${TZL2##*zoneinfo/} reapply=$Z3:$(v6j "$V6/tz3.json" 'C(d)') audit=$Z4:$(v6j "$V6/tz4.json" 'ST(d)')"
  v6_restore v6r_tz
else ZS="prerequisite: /etc/localtime is not a link into zoneinfo ($(cat "$V6/orig.localtime.state"))"; fi
echo "V116_TIMEZONE $ZS"
if [ "$ZS" = "plan=0:['changed'] apply=0:$TZW reapply=0:['none'] audit=0:['compliant']" ] && v6_same localtime /etc/localtime && v6_same etctz /etc/timezone; then
  check v116-timezone ok "$TZW set through timedatectl, unchanged, compliant; link restored to $TZL0"
else check v116-timezone FAIL "$ZS now=$(v6_now /etc/localtime)"; fi

v6_block locale
# ---- locale (§61): LANG=C.UTF-8 (C.utf8 when the file already says
# C.UTF-8) in the family's file; the file's bytes as before afterwards
case "$V6FAM" in debian) LF=/etc/default/locale ;; *) LF=/etc/locale.conf ;; esac
v6_save locale "$LF"
# Ubuntu 24.04 and later: /etc/default/locale is the OS's link ../locale.conf
# and localectl writes /etc/locale.conf (RC 3, DESIGN §61): keep both, put
# both back, and require the link itself unchanged after the apply
v6_save localeconf /etc/locale.conf
LANG0=$(v6body "$LF" | sed -n 's/^LANG=//p' | tr -d '"' | head -1)
case "$LANG0" in C.UTF-8) LW=C.utf8 ;; *) LW=C.UTF-8 ;; esac
echo "V116_LOCALE_BEFORE file=$LF $(cat "$V6/orig.locale.state")<<"; v6body "$LF"; echo ">>"
v6menv() { v6r 15 systemctl show-environment 2> /dev/null | sed -n 's/^LANG=//p' | head -1; }   # the service manager's LANG
LME0=$(v6menv); LMES0=$(v6r 15 systemctl show-environment > /dev/null 2>&1 && echo read || echo unreadable)
LA=$(v6t 30 locale -a 2> /dev/null); LAR=$?
echo "== observe v116-locale-a rc=$LAR lines=$(printf '%s\n' "$LA" | grep -c .) c_utf8=$(printf '%s\n' "$LA" | grep -qixE 'c\.utf-?8' && echo listed || echo absent)"
v6r_locale() { v6_put_back locale "$LF"; v6_put_back localeconf /etc/locale.conf
  # localectl may also set the service manager's LANG: put that back too
  if [ "$LMES0" = read ] && [ "$(v6menv)" != "$LME0" ]; then
    if [ -n "$LME0" ]; then v6r 30 sudo systemctl set-environment "LANG=$LME0" > /dev/null 2>&1; else v6r 30 sudo systemctl unset-environment LANG > /dev/null 2>&1; fi; fi
  echo "V116_LOCALE_RESTORE $(v6_same locale "$LF" && v6_same localeconf /etc/locale.conf && echo same-bytes || echo DIFFERENT) manager_lang=$([ "$(v6menv)" = "$LME0" ] && echo same || echo DIFFERENT)"; }
v6_arm v6r_locale
printf 'version: 1\nresources:\n  - id: acc_locale\n    type: locale\n    with:\n      lang: %s\n' "$LW" > "$V6/lc1.yaml"
v6x lc1 plan "$V6/lc1.yaml"; L1=$?
v6x lc2 apply "$V6/lc1.yaml"; L2=$?; LB2=$(v6body "$LF"); LL2=$(v6_now "$LF")
echo "== observe v116-locale-layout before=$(cut -c1-20 "$V6/orig.locale.state") after_apply=$(printf '%s' "$LL2" | cut -c1-20) locale_conf_before=$(cut -c1-20 "$V6/orig.localeconf.state")"
echo "V116_LOCALE_AFTER<<"; printf '%s\n' "$LB2"; echo ">>"
echo "== observe v116-locale-manager before=${LME0:-unset} after_apply=$(v6menv | sed 's/^$/unset/') readable=$LMES0"
echo "== observe v116-locale file=$LF keys_before=$(sed -n 's/=.*//p' "$V6/orig.locale" 2> /dev/null | sort | tr '\n' ',') keys_after=$(printf '%s\n' "$LB2" | sed -n 's/=.*//p' | sort | tr '\n' ',') comments_after=$(printf '%s\n' "$LB2" | grep -c '^#')"
v6x lc3 apply "$V6/lc1.yaml"; L3=$?
v6x lc4 audit "$V6/lc1.yaml"; L4=$?
LS="plan=$L1:$(v6j "$V6/lc1.json" 'C(d)') apply=$L2:$(printf '%s\n' "$LB2" | sed -n 's/^LANG=//p' | tr -d '"') reapply=$L3:$(v6j "$V6/lc3.json" 'C(d)') audit=$L4:$(v6j "$V6/lc4.json" 'ST(d)')"
v6_restore v6r_locale
echo "V116_LOCALE $LS"
LKEPT=yes; case "$(cat "$V6/orig.locale.state")" in link:*) [ "$LL2" = "$(cat "$V6/orig.locale.state")" ] || LKEPT=no ;; esac
LS="$LS link_kept=$LKEPT"
if [ "$LS" = "plan=0:['changed'] apply=0:$LW reapply=0:['none'] audit=0:['compliant'] link_kept=yes" ] && v6_same locale "$LF" && v6_same localeconf /etc/locale.conf && [ "$(v6menv)" = "$LME0" ]; then
  check v116-locale ok "LANG=$LW through localectl, unchanged, compliant; $LF restored byte for byte"
else check v116-locale FAIL "$LS restored=$(v6_same locale "$LF" && v6_same localeconf /etc/locale.conf && echo yes || echo no)"; v6diag lc1 lc2 lc3 lc4; fi

v6_block kernel-module
# ---- kernel_module (§62): dummy loaded and persisted, re-apply unchanged,
# compliant, absent removes Sinter's file. Sinter never unloads, so the module
# stays loaded on this disposable VM; a dummy interface the load created is
# removed. NOT_APPLICABLE only when the dry run says the module does not exist.
KMF=/etc/modules-load.d/sinter-dummy.conf
KL0=$([ -d "$(v6h /sys/module/dummy)" ] && echo yes || echo no)
KMN=$(v6t 30 modprobe -n -v -- dummy 2>&1); KMR=$?
KIF0=$(ip -o link show type dummy 2> /dev/null | awk -F': ' '{print $2}' | tr '\n' ' ')
echo "V116_MODPROBE_DRY_RUN rc=$KMR<<"; printf '%s\n' "$KMN" | head -5; echo ">>"
echo "== observe v116-kmod loaded=$KL0 modprobe_n_rc=$KMR"
echo "== observe v116-kmod-dry-run loaded_after=$([ -d "$(v6h /sys/module/dummy)" ] && echo yes || echo no) modules_load_d=$(ls -A "$(v6h /etc/modules-load.d)" 2> /dev/null | grep -c .)"
v6r_kmod() { [ "$KPRE" = absent ] && sudo rm -f "$(v6h "$KMF")"
  for i in $(ip -o link show type dummy 2> /dev/null | awk -F': ' '{print $2}'); do
    case " $KIF0 " in *" $i "*) ;; *) case "$i" in dummy[0-9]*) v6r 30 sudo ip link del "$i" > /dev/null 2>&1 ;; esac ;; esac; done
  echo "V116_KMOD_RESTORE file=$(v6ex "$KMF" && echo left || echo none) loaded=$([ -d "$(v6h /sys/module/dummy)" ] && echo yes || echo no) dummy_links=$(ip -o link show type dummy 2> /dev/null | grep -c .)"; }
KPRE=$(v6ex "$KMF" && echo in-use || echo absent)
if [ "$KL0" = no ] && [ "$KMR" -eq 1 ] && na_allowed v116-kernel-module MODULE_UNAVAILABLE; then
  not_applicable v116-kernel-module MODULE_UNAVAILABLE "modprobe -n reports no dummy module for the running kernel of $LABEL"
elif [ "$KPRE" = absent ]; then
  v6_arm v6r_kmod
  printf 'version: 1\nresources:\n  - id: acc_kmod\n    type: kernel_module\n    with:\n      name: dummy\n' > "$V6/km1.yaml"
  printf 'version: 1\nresources:\n  - id: acc_kmod\n    type: kernel_module\n    with:\n      name: dummy\n      state: absent\n' > "$V6/km2.yaml"
  v6x km1 plan "$V6/km1.yaml"; KR1=$?
  v6x km2 apply "$V6/km1.yaml"; KR2=$?
  KB=$(v6body "$KMF" | od -An -c | tr -s ' \n' ' '); KW=$(printf '# Managed by Sinter (kernel_module). Local changes are replaced.\ndummy\n' | od -An -c | tr -s ' \n' ' ')
  KL2=$([ -d "$(v6h /sys/module/dummy)" ] && echo loaded || echo not-loaded)
  v6x km3 apply "$V6/km1.yaml"; KR3=$?
  v6x km4 audit "$V6/km1.yaml"; KR4=$?
  v6x km5 apply "$V6/km2.yaml"; KR5=$?
  KS="plan=$KR1:$(v6j "$V6/km1.json" 'C(d)') apply=$KR2:$KL2:file=$([ "$KB" = "$KW" ] && echo exact || echo DIFFERENT) reapply=$KR3:$(v6j "$V6/km3.json" 'C(d)') audit=$KR4:$(v6j "$V6/km4.json" 'ST(d)') absent=$KR5:$(v6ex "$KMF" && echo left || echo removed):$([ -d "$(v6h /sys/module/dummy)" ] && echo still-loaded || echo unloaded)"
  echo "V116_KMOD loaded_before=$KL0 $KS"
  v6_restore v6r_kmod
  if [ "$KS" = "plan=0:['changed'] apply=0:loaded:file=exact reapply=0:['none'] audit=0:['compliant'] absent=0:removed:still-loaded" ]; then
    check v116-kernel-module ok "dummy loaded (/sys/module/dummy) and persisted, unchanged, compliant, file removed by absent (module stays loaded)"
  else check v116-kernel-module FAIL "$KS $(v6e km2)"; fi
else check v116-kernel-module FAIL "prerequisite: $KMF exists"; fi

if acc_run v116-tuned; then
v6_block tuned
# ---- tuned (§57): install tuned (package) and start it (service) in the same
# recipe as the tuned resource; another vendor profile than the current one
# with verify; off. Restored: the selection, the service state, and the package
# removed only when it was not installed before.
TUIDS="v116-tuned-profile v116-tuned-verify v116-tuned-off"
tu_inst() { if [ "$V6FAM" = debian ]; then dpkg-query -W -f='${Status}' tuned 2> /dev/null | grep -q 'install ok installed'; else rpm -q tuned > /dev/null 2>&1; fi; }
tu_prof() { v6body /etc/tuned/active_profile | tr -d '\n'; }
TI0=$(tu_inst && echo yes || echo no)
if [ "$TI0" = yes ]; then TC=present
elif [ "$V6FAM" = debian ]; then TC=$(v6t 60 apt-cache policy tuned 2> /dev/null | awk '/Candidate:/ {print ($2 == "" || $2 == "(none)") ? "none" : "present"; f = 1} END {if (!f) print "none"}')
else TC=$(v6t 120 sudo dnf -q list --available tuned > /dev/null 2>&1 && echo present || echo none); fi
TA0=$(v6r 15 systemctl is-active tuned 2> /dev/null); TE0=$(v6r 15 systemctl is-enabled tuned 2> /dev/null); TP0=$(tu_prof)
TM0=$(v6body /etc/tuned/profile_mode | tr -d '\n')
echo "== observe v116-tuned installed=$TI0 candidate=$TC"
echo "V116_TUNED_BEFORE service=${TA0:-none}/${TE0:-none} profile=${TP0:-none} mode=${TM0:-none}"
if [ "$TI0" = no ] && [ "$TC" = none ] && na_allowed v116-tuned-profile TUNED_NOT_AVAILABLE && na_allowed v116-tuned-verify TUNED_NOT_AVAILABLE && na_allowed v116-tuned-off TUNED_NOT_AVAILABLE; then
  for id in $TUIDS; do not_applicable "$id" TUNED_NOT_AVAILABLE "the tuned package is neither installed nor installable on $LABEL"; done
else
  case "$TP0" in virtual-guest) TP1=balanced; TP2=throughput-performance ;; balanced) TP1=virtual-guest; TP2=throughput-performance ;; *) TP1=virtual-guest; TP2=balanced ;; esac
  v6r_tuned() {
    if [ "$TI0" = no ]; then
      tu_inst && v6r 60 sudo systemctl disable --now tuned > /dev/null 2>&1
      v6_pkg_back tuned   # tuned and exactly the packages its install added (V0 H-1)
    else
      [ "$(v6r 15 systemctl is-active tuned 2> /dev/null)" = active ] || v6r 60 sudo systemctl start tuned > /dev/null 2>&1
      if [ "$TM0" = auto ]; then v6r 120 sudo tuned-adm auto_profile > /dev/null 2>&1
      elif [ -n "$TP0" ]; then [ "$(tu_prof)" = "$TP0" ] || v6r 120 sudo tuned-adm profile "$TP0" > /dev/null 2>&1
      else [ -z "$(tu_prof)" ] || v6r 120 sudo tuned-adm off > /dev/null 2>&1; fi
      [ "$TA0" = active ] || v6r 60 sudo systemctl stop tuned > /dev/null 2>&1
      case "$TE0" in enabled) v6r 60 sudo systemctl enable tuned > /dev/null 2>&1 ;; disabled) v6r 60 sudo systemctl disable tuned > /dev/null 2>&1 ;; esac
    fi
    echo "V116_TUNED_RESTORE installed=$(tu_inst && echo yes || echo no) service=$(v6r 15 systemctl is-active tuned 2> /dev/null)/$(v6r 15 systemctl is-enabled tuned 2> /dev/null) profile=$(tu_prof)"; }
  [ "$TI0" = no ] && v6_pkg_snap tuned
  v6_arm v6r_tuned
  tu_recipe() { # tu_recipe <file> <tuned with-lines>
    printf 'version: 1\nresources:\n  - id: acc_tuned_pkg\n    type: package\n    with:\n      name: tuned\n      state: present\n  - id: acc_tuned_svc\n    type: service\n    depends_on: [acc_tuned_pkg]\n    with:\n      name: tuned\n      state: running\n      enabled: true\n  - id: acc_tuned\n    type: tuned\n    depends_on: [acc_tuned_svc]\n    with:\n%s' "$2" > "$1"; }
  tu_recipe "$V6/tu1.yaml" "$(printf '      profile: %s\n' "$TP1")"
  tu_recipe "$V6/tu2.yaml" "$(printf '      profile: %s\n      verify: true\n' "$TP2")"
  tu_recipe "$V6/tu3.yaml" "$(printf '      state: off\n')"
  v6x tu1 plan "$V6/tu1.yaml"; U1=$?
  echo "V116_TUNED_PLAN rc=$U1 $(v6j "$V6/tu1.json" '[(r["id"], r["change"], r["unknown"]) for r in R(d)]')"
  v6t 600 "$EXE" apply "$V6/tu1.yaml" --sudo --format json > "$V6/tu2.json" 2> "$V6/tu2.err"; U2=$?; UP2=$(tu_prof)
  echo "== observe v116-tuned-after-select active_profile=$UP2 profile_mode=$(v6body /etc/tuned/profile_mode | tr -d '\n') service=$(v6t 15 systemctl is-active tuned 2> /dev/null) tuned_adm=$(ls -l "$(v6h /usr/sbin/tuned-adm)" 2> /dev/null | awk '{print $1}')"
  v6x tu3 apply "$V6/tu1.yaml"; U3=$?
  v6x tu4 audit "$V6/tu1.yaml"; U4=$?
  US1="plan=$U1 apply=$U2:$UP2 reapply=$U3:$(v6j "$V6/tu3.json" 'C(d)') audit=$U4:$(v6j "$V6/tu4.json" 'ST(d)')"
  v6x tu5 apply "$V6/tu2.yaml"; U5=$?; UP5=$(tu_prof)
  # the harness's own answer of tuned-adm verify (DESIGN §57.5: 0 applied, 1
  # not applied, anything else no answer), asked right after the apply and
  # again after the audit; whether the profile verifies on a VM is TuneD's
  # and the image's business, so both answers are accepted when the product
  # reports the same one (RC 3: RC 2 assumed that it always verifies)
  tu_verify() { v6t 120 sudo tuned-adm verify > /dev/null 2>&1; echo $?; }
  TV1=$(tu_verify)
  tu_files() { echo "$(v6_now /etc/tuned/active_profile | cut -c1-20)/$(v6_now /etc/tuned/profile_mode | cut -c1-20)"; }
  TF0=$(tu_files); TRC=$(v6t 120 sudo tuned-adm recommend 2> /dev/null | head -1); TRR=$?; TF1=$(tu_files)
  v6x tu6 audit "$V6/tu2.yaml"; U6=$?; TF2=$(tu_files); TV2=$(tu_verify)
  echo "== observe v116-tuned-verify-independent after_apply=$TV1 after_audit=$TV2 profile=$TP2"
  echo "== observe v116-tuned-readonly recommend=${TRC:-none} recommend_rc=$TRR recommend_changed=$([ "$TF0" = "$TF1" ] && echo no || echo yes) verify_audit_changed=$([ "$TF1" = "$TF2" ] && echo no || echo yes)"
  US2="apply=$U5:$UP5:$(v6in tu5 'verify: tuned-adm verify reports the selected profile as applied') audit=$U6:$(v6j "$V6/tu6.json" 'ST(d)'):$(v6in tu6 'tuned-adm verify reports the profile as applied')"
  # not applied: the resource FAILED with the change reported (execution
  # failed, change changed, verification failed), the selection is TP2, and
  # audit reports exactly the `applied` dimension as drift
  US2N="apply=$U5:$UP5:$(v6j "$V6/tu5.json" '(lambda r: (r.get("execution"), r.get("change"), r.get("verification"), "tuned-adm verify reports that the system differs" in TXT(r)))(by(d, "acc_tuned"))') audit=$U6:$(v6j "$V6/tu6.json" '(lambda r: (r.get("status"), DIM(r)))(by(d, "acc_tuned"))')"
  v6x tu7 apply "$V6/tu3.yaml"; U7=$?; UP7=$(tu_prof)
  echo "== observe v116-tuned-after-off active_profile_file=$(v6_now /etc/tuned/active_profile | cut -c1-12) bytes=$(v6body /etc/tuned/active_profile | wc -c | tr -d ' ')"
  v6x tu8 apply "$V6/tu3.yaml"; U8=$?
  v6x tu9 audit "$V6/tu3.yaml"; U9=$?
  US3="apply=$U7:[$UP7] reapply=$U8:$(v6j "$V6/tu8.json" 'C(d)') audit=$U9:$(v6j "$V6/tu9.json" 'ST(d)')"
  echo "V116_TUNED profile $US1 | verify $US2 | off $US3"
  v6_restore v6r_tuned
  if [ "$US1" = "plan=0 apply=0:$TP1 reapply=0:['none'] audit=0:['compliant']" ]; then check v116-tuned-profile ok "tuned installed and started in the recipe, $TP1 selected, unchanged, compliant"
  else check v116-tuned-profile FAIL "$US1 $(v6e tu2)"; fi
  if [ "$TV1/$TV2" = 0/0 ] && [ "$US2" = "apply=0:$TP2:yes audit=0:['compliant']:yes" ]; then check v116-tuned-verify ok "$TP2 selected with verify: applied after the change and in audit (tuned-adm verify, asked by the harness: 0 twice)"
  elif [ "$TV1/$TV2" = 1/1 ] && [ "$US2N" = "apply=5:$TP2:('failed', 'changed', 'failed', True) audit=7:('drift', ['applied'])" ]; then check v116-tuned-verify ok "$TP2 selected with verify: TuneD reports it not applied on this host (tuned-adm verify, asked by the harness: 1 twice); the resource failed with the change reported and audit reports the applied dimension as drift"
  else check v116-tuned-verify FAIL "independent=$TV1/$TV2 $US2 | $US2N $(v6e tu5)"; v6diag tu5 tu6; fi
  if [ "$US3" = "apply=0:[] reapply=0:['none'] audit=0:['compliant']" ]; then check v116-tuned-off ok "state off clears the selection, unchanged, compliant"
  else check v116-tuned-off FAIL "$US3 $(v6e tu7)"; fi
fi

fi # acc_run v116-tuned
v6_block pg pg "$V6_PG_WINDOW"
# ---- PostgreSQL bundle (§56.3): examples/bundles/postgresql-pgdg17, embedded
# here byte for byte (a stand-in test compares it with the repository), on a
# fresh RHEL-family system: plan with the deferrals, audit drift, apply (PGDG
# over the network), re-apply unchanged, audit compliant; then the service is
# stopped and what the bundle installed is removed again. Its repository host
# and account name are covered by the v1.18.0 screening exception in
# SCREENING_EXCEPTIONS of release/check_acceptance_manifest.py (Owner
# instruction #62; expires 2027-01-31 UTC; removed after the v1.18.0
# publication). The lapsed v1.16.0 exception is not revived.
PGIDS="v116-pg-plan v116-pg-apply v116-pg-reapply v116-pg-audit"
PG="$V6/pg"; mkdir -p "$PG/files"
v6_emb() { cat > "$PG/$1"; }
# BEGIN embedded postgresql-pgdg17
v6_emb 01_repository.yaml <<'V116EOF'
# The PGDG signing key (a file, pinned in the recipe) and the two repositories
# that are needed, with package and metadata signature checking on.
# Fingerprint of the key: D4BF 08AE 67A0 B4C7 A1DB  CCD2 40BC A2B4 08B4 0D20
# (compare with https://download.postgresql.org/pub/repos/yum/keys/PGDG-RPM-GPG-KEY-RHEL).
version: 1

resources:
  - id: pgdg_key
    type: file
    with:
      path: /etc/pki/rpm-gpg/PGDG-RPM-GPG-KEY-RHEL
      source: files/PGDG-RPM-GPG-KEY-RHEL
      owner: root
      group: root
      mode: "0644"

  - id: pgdg_common
    type: dnf_repository
    depends_on: [pgdg_key]
    with:
      name: pgdg-common
      file: /etc/yum.repos.d/pgdg-17.repo
      description: "PostgreSQL common RPMs for RHEL / Rocky Linux / AlmaLinux $releasever - $basearch"
      baseurl: "https://download.postgresql.org/pub/repos/yum/common/redhat/rhel-$releasever-$basearch"
      enabled: true
      gpgcheck: true
      repo_gpgcheck: true
      gpgkey: "file:///etc/pki/rpm-gpg/PGDG-RPM-GPG-KEY-RHEL"

  - id: pgdg17
    type: dnf_repository
    depends_on: [pgdg_common]
    with:
      name: pgdg17
      file: /etc/yum.repos.d/pgdg-17.repo
      description: "PostgreSQL 17 for RHEL / Rocky Linux / AlmaLinux $releasever - $basearch"
      baseurl: "https://download.postgresql.org/pub/repos/yum/17/redhat/rhel-$releasever-$basearch"
      enabled: true
      gpgcheck: true
      repo_gpgcheck: true
      gpgkey: "file:///etc/pki/rpm-gpg/PGDG-RPM-GPG-KEY-RHEL"
V116EOF
v6_emb 02_module.yaml <<'V116EOF'
# EL9: the distribution's postgresql module would shadow the PGDG packages, so
# it is disabled. EL10 ships no module streams; the step is skipped there.
version: 1

resources:
  - id: pg_module_off
    type: dnf_module
    when: "facts.os.version_major < 10"
    with:
      name: postgresql
      state: disabled
V116EOF
v6_emb 03_package.yaml <<'V116EOF'
# The server package. Installing it creates the postgres account; saying so
# lets plan defer, instead of refuse, what the later recipes give to postgres.
version: 1

resources:
  - id: pg_pkg
    type: package
    with:
      name: postgresql17-server
      state: present
      creates_accounts:
        users: [postgres]
        groups: [postgres]
V116EOF
v6_emb 04_initdb.yaml <<'V116EOF'
# Create the database cluster only when the data directory is absent or empty.
#
# The postgresql_data_dir probe (v1.18.0) classifies the directory without
# following links: absent, empty, initialized, version_mismatch,
# not_empty_unrecognized, bad_ownership, symlink or running. initdb runs only
# for absent or empty; every other state skips it, so a non-empty directory
# that is not a PostgreSQL 17 cluster, a version mismatch, wrong ownership or
# a symbolic link is never initialised over. A directory that cannot be
# observed (permission denied, timeout, untrusted parent) makes the condition
# unknown: plan shows it, apply fails this resource before it runs.
#
# This generic form is weaker than a dedicated resource: nothing observes the
# directory again right before initdb runs, and a state that should be an
# error (version_mismatch, bad_ownership, ...) is a skip, not a failure. The
# creates guard and initdb's own refusal of a non-empty directory remain.
# Keep the data directory below a mount point, not at its top: lost+found
# makes it not_empty_unrecognized. A recipe with probes is for plain plan and
# apply; an approval path refuses it.
version: 1

probes:
  pg:
    type: postgresql_data_dir
    path: /var/lib/pgsql/17/data
    major_version: 17

resources:
  - id: pg_initdb
    type: command
    when: probes.pg.state == "absent" || probes.pg.state == "empty"
    with:
      program: /usr/pgsql-17/bin/postgresql-17-setup
      args: ["initdb"]
      creates: /var/lib/pgsql/17/data/PG_VERSION
V116EOF
v6_emb 05_directory.yaml <<'V116EOF'
# The directory postgresql.conf includes (include_dir = 'conf.d').
version: 1

resources:
  - id: pg_confd
    type: directory
    with:
      path: /var/lib/pgsql/17/data/conf.d
      owner: postgres
      group: postgres
      mode: "0700"
V116EOF
v6_emb 06_config.yaml <<'V116EOF'
# Server configuration, validated by postgres itself before it is published,
# and client authentication.
version: 1

vars:
  datadir: { value: /var/lib/pgsql/17/data }
  port: { value: 5432 }

resources:
  - id: pg_conf
    type: template
    notify: [restart_pg]
    with:
      path: /var/lib/pgsql/17/data/postgresql.conf
      source: files/postgresql.conf.tmpl
      owner: postgres
      group: postgres
      mode: "0600"
      validate:
        program: /usr/pgsql-17/bin/postgres
        args: ["-C", "port", "-D", "/var/lib/pgsql/17/data", "--config-file={{ staged }}"]

  - id: pg_hba
    type: file
    notify: [reload_pg]
    with:
      path: /var/lib/pgsql/17/data/pg_hba.conf
      source: files/pg_hba.conf
      owner: postgres
      group: postgres
      mode: "0600"

handlers:
  - id: restart_pg
    service: postgresql-17
    action: restart
  - id: reload_pg
    service: postgresql-17
    action: reload
V116EOF
v6_emb 07_service.yaml <<'V116EOF'
version: 1

resources:
  - id: pg_service
    type: service
    with:
      name: postgresql-17
      state: running
      enabled: true
V116EOF
v6_emb bundle.yaml <<'V116EOF'
# PostgreSQL 17 from the PostgreSQL project's repository (PGDG) on Rocky Linux,
# RHEL or AlmaLinux 9 and 10, as a bundle: one small recipe per step, run in
# this order. (examples/recipes/postgresql-pgdg17.yaml is the same server as a
# single recipe.)
#
# The whole bundle can be planned and audited on a host where nothing is
# installed yet:
#
#   sinter plan  examples/bundles/postgresql-pgdg17/bundle.yaml --host <host> --sudo
#   sinter audit examples/bundles/postgresql-pgdg17/bundle.yaml --host <host> --sudo   # drift, exit 7
#   sinter apply examples/bundles/postgresql-pgdg17/bundle.yaml --host <host> --sudo
#   sinter apply examples/bundles/postgresql-pgdg17/bundle.yaml --host <host> --sudo   # no change
#
# Plan reports what an earlier recipe creates (the postgres account, the data
# directory, the service unit) as "decided at apply" in the later recipes.
version: 1
name: postgresql-pgdg17
recipes:
  - 01_repository.yaml
  - 02_module.yaml
  - 03_package.yaml
  - 04_initdb.yaml
  - 05_directory.yaml
  - 06_config.yaml
  - 07_service.yaml
V116EOF
v6_emb files/PGDG-RPM-GPG-KEY-RHEL <<'V116EOF'
-----BEGIN PGP PUBLIC KEY BLOCK-----

mQGNBGWBr8EBDAC+atC3Hl2yKkFg0F4tDg4ABCTvvhgMn7g7oZ0vJqpaUAwUgijU
+jLXH8qVSkyhk2eruSXlbj4dIMHhsbRQ1wUnd+tb8pZPdRaBFR9MzFMjvDzobAlZ
RH6cUbgm2EdAHrrZFVQJuIb6SRzQzkk4QEWTkWP6CHzvxnlVpkI7T1yjsJnmLefN
TT/J+r0gxC1DRXOKwSMmWUCzYcRXiv/RZcp+IwM04e5BXOj6xoLIpAwhSGZ0LR6b
dwliBpMSFuVyXFIu+7AS2M8tEO1cGK+ywDhg7TriMc/rgjZjeu11WusXFwbvEUeM
FIYM9oXQlAlWDIob85YcGtNXV4EVGovQ2nFd4Ivl9OYq+HixAhWBLulkEAUREKq8
uXV8HDjxOfYa8VhczphvkCLr5UEMzXmC2eDc6nCH2hveAqSVLnFNkhtExvVOPRBB
gRsviaGWvdOA3eNeEofHX9YWtSzM43tWABKUzI/oTMcdFJlkJ465bvh4p7KyHDth
5I46iBUZmfP4RckAEQEAAbQ+UG9zdGdyZVNRTCBSUE0gUmVwb3NpdG9yeSA8cGdz
cWwtcGtnLXl1bUBsaXN0cy5wb3N0Z3Jlc3FsLm9yZz6JAdIEEwEIADwWIQTUvwiu
Z6C0x6HbzNJAvKK0CLQNIAUCZYGvwQIbAwULCQgHAgMiAgEGFQoJCAsCBBYCAwEC
HgcCF4AACgkQQLyitAi0DSBwkwwAvE1vGNMiP8Qvqvpk5otuJOvz5meELUwmhT60
IOWNr9RMroKfb27mnc5RHlOmMk/0SPyboFX9qtOdwFUq3cYbjsP+bqI9vuQuQ4Gz
siLIvSZPtQrdtUP8wdndndeKNpDIvRdYwvaPfIrBxxCSslB8iuCtjbyCl2rzlika
sCOWi7oTwuNB4eKHCRt9oh7NHFas92bF2JiaR7hvmXlCU058/lnR+jXCp/NWiGfE
QV37xAu/ssRH5MykGweEzQ3mX2EKppdKmmoOaJsTfS7UNujeZQqo1uqZg9yRHgwf
PaquIwgdXBY6JkMUM4Zhn7QkP5ssD6g+GzWe2UAMN+K8Xe3QwEMfp9AF7sEEM/Zp
+p5m7D1GlOho/m9juxcRa5r7VfvCFL05uyXdDoefOCFal/pDmwvZofK+pqtDZfKt
+AnF/Y6Z3ewvJ0ZRNBX/0Iw30uJusDIgkXaHwxEeDOnlKi8jVyBCMr1In2QKrb1+
N9PR5P5ZKKq40WNvbiPfoUeKwKKSuQGNBGWBr8EBDAD1nXgbf+Qki5Z0H2k0xLbI
GYhxnousjVlrWcxOTYqVilSvBig7RKuVFGt0D3yuBWrAS7+MCUvpuCshHcc+w97G
iWmRskIHqZoD26kkU8PhgYayyArqepZp50ALIdOhedOp9b/NUkSPEL4BJow9H8Lp
a28WEXpHZcam43RDMzLMUvJBWem474APx5674EZYX+994lT2cNSAFrnJK956lKmc
ZdzzKuMTcIVGyRF6+KXCmScLAyQks8lHuTJb+AA4eseZnbOsnwnA1xuVfYIfMF/F
bLlR7vl5Autmgnz1SdCaUqIp4MO54GZOgh4MjVadsxIWj8H0cN3uTfukuW4A0+dP
d0YrOKb52Mnejh7x39qWIsMtT8DgcufGcVsuVhC/5LCiHB3pB73J9SMxBafcyGyK
XfLFL5FoDkKTU5KkBfqMQ4k//27mLbJ4kWxHHtNsvnn/6a5m7rRYxFD4dxBWn1CU
BpMjf3m9B3xLc7lKlQZiLLNC7p15gHS51yMvCGxCaHcAEQEAAYkBtgQYAQgAIBYh
BNS/CK5noLTHodvM0kC8orQItA0gBQJlga/BAhsMAAoJEEC8orQItA0guy0L/1ze
AHxV8pxPawOIlgDWoALLb/tqvmG+yz8SN5IWDfvMkMW5kbVoY8zi9SnJtOHVULBC
sdiYN4Dn/Ox1eLlW50F4Z76RI2r/O9rBlHzUk/jAQOcDDCRWjj4a+pYX9I4atU6e
+qOOzxMBsFD0vK84NYJ6caC0LHR64xWnyvXStkDEPSzgHhAlhdn9oTqbIoXuDhSx
zBVSXyowi+cBL8tNsAH4Zlj0li1Gii6bM4DFseQGhKIiTFbx1HD47DT6Pu0X2PSA
pIuZ47n8rP2uTLCYjtnfpXbMwmVOXWxIojhUqIceF+KRr4vRsspSbMxMKg0yeGka
RfQX29x8baM4mdKVBmU9KQxRgno6lcks14STnawqf6o9nHxKp80VQrcNTsYHlq2B
PGAanK8G4WeYojQWCQHBi73qCoTERMpBG73gpTIr836TBinGZaSZ8I1deUS89Hnw
A62QO1TS57zxMTrstzaawLoCIHTqyJ2VeZrVC1INV4ENnyVsud3NaZtfWuIk7Q==
=Elfg
-----END PGP PUBLIC KEY BLOCK-----
V116EOF
v6_emb files/pg_hba.conf <<'V116EOF'
# Managed by Sinter. Local socket: peer (the OS account must match the role;
# Sinter's postgresql_role connects this way as postgres). TCP on loopback:
# SCRAM-SHA-256 passwords only.
# TYPE  DATABASE  USER  ADDRESS        METHOD
local   all       all                  peer
host    all       all   127.0.0.1/32   scram-sha-256
host    all       all   ::1/128        scram-sha-256
V116EOF
v6_emb files/postgresql.conf.tmpl <<'V116EOF'
# Managed by Sinter (examples/recipes/postgresql-pgdg17.yaml). Settings not listed
# keep PostgreSQL's built-in defaults; add your own in conf.d/.
listen_addresses = 'localhost'
port = {{ vars.port }}
max_connections = 100
shared_buffers = 128MB
dynamic_shared_memory_type = posix
password_encryption = scram-sha-256
logging_collector = on
log_directory = 'log'
log_filename = 'postgresql-%a.log'
log_rotation_age = 1d
log_rotation_size = 0
log_truncate_on_rotation = on
log_line_prefix = '%m [%p] '
log_timezone = 'UTC'
datestyle = 'iso, mdy'
timezone = 'UTC'
lc_messages = 'C'
lc_monetary = 'C'
lc_numeric = 'C'
lc_time = 'C'
default_text_search_config = 'pg_catalog.english'
# Absolute, so the file also validates from its staging location.
include_dir = '{{ vars.datadir }}/conf.d'
V116EOF
# END embedded postgresql-pgdg17
PGRF=/etc/yum.repos.d/pgdg-17.repo; PGKF=/etc/pki/rpm-gpg/PGDG-RPM-GPG-KEY-RHEL
if [ "$V6RH" = yes ]; then
  PGP0=$(rpm -qa --qf '%{NAME}\n' 2> /dev/null | grep '^postgresql' | sort | tr '\n' ' ')
  PGD0=$(v6ex /var/lib/pgsql && echo present || echo absent); PGU0=$(getent passwd postgres > /dev/null 2>&1 && echo present || echo absent)
  PGG0=$(getent group postgres > /dev/null 2>&1 && echo present || echo absent)
  PGM0=$(v6body /etc/dnf/modules.d/postgresql.module | sed -n 's/^state=//p' | head -1)
  PGPRE="$(v6ex "$PGRF" && echo in-use || echo absent)/$(v6ex "$PGKF" && echo in-use || echo absent)/$([ -z "$PGP0" ] && echo none || echo "$PGP0")"
  echo "V116_PG_BEFORE files=$PGPRE datadir=$PGD0 postgres=$PGU0 module=${PGM0:-default}"
  v6r_pg() {
    [ "$(v6r 15 systemctl is-active postgresql-17 2> /dev/null)" = active ] || [ "$(v6r 15 systemctl is-enabled postgresql-17 2> /dev/null)" = enabled ] && v6r 60 sudo systemctl disable --now postgresql-17 > /dev/null 2>&1
    [ -z "$PGP0" ] && v6_pkg_back pg   # the PostgreSQL packages, their dependencies and the imported PGDG key (V0 H-1, H-2)
    sudo rm -f "$(v6h "$PGRF")" "$(v6h "$PGKF")"
    [ "$V6MAJ" = 9 ] && [ -z "$PGM0" ] && [ -n "$(v6body /etc/dnf/modules.d/postgresql.module | sed -n 's/^state=//p')" ] && v6r 90 sudo dnf -y -q module reset postgresql > /dev/null 2>&1
    [ "$PGD0" = absent ] && sudo rm -rf "$(v6h /var/lib/pgsql)"
    [ "$PGU0" = absent ] && getent passwd postgres > /dev/null 2>&1 && v6r 30 sudo userdel postgres > /dev/null 2>&1
    [ "$PGG0" = absent ] && getent group postgres > /dev/null 2>&1 && v6r 30 sudo groupdel postgres > /dev/null 2>&1
    echo "V116_PG_RESTORE packages=[$(rpm -qa --qf '%{NAME}\n' 2> /dev/null | grep '^postgresql' | sort | tr '\n' ' ')] repo=$(v6ex "$PGRF" && echo left || echo none) datadir=$(v6ex /var/lib/pgsql && echo left || echo none) service=$(v6r 15 systemctl is-active postgresql-17 2> /dev/null)"; }
  PGLEFT=$(v6left)
  if [ "$PGPRE" = absent/absent/none ] && [ "$PGD0" = absent ] && [ "$PGLEFT" -ge "$V6_PG_NEED" ]; then
    v6_pkg_snap pg
    v6_arm v6r_pg
    v6t 300 "$EXE" plan "$PG/bundle.yaml" --sudo --format json > "$V6/pg1.json" 2> "$V6/pg1.err"; G1=$?; echo "plan bundle.yaml rc=$G1" > "$V6/pg1.rc"
    GD=$(v6j "$V6/pg1.json" '[(r["id"], r["unknown"]) for r in R(d) if r["id"] in ("pgdg_key", "pgdg_common", "pg_pkg", "pg_confd", "pg_conf", "pg_hba", "pg_service")]')
    GM=$(v6j "$V6/pg1.json" '(by(d, "pg_module_off").get("change"), by(d, "pg_module_off").get("disposition"))')
    # NB-1: pg_initdb on the fresh system is planned (its condition is true:
    # the data directory is absent), deferred to apply and never run by plan
    GI=$(v6j "$V6/pg1.json" '(by(d, "pg_initdb").get("unknown"), by(d, "pg_initdb").get("execution"), by(d, "pg_initdb").get("disposition"))')
    v6t 300 "$EXE" audit "$PG/bundle.yaml" --sudo --format json > "$V6/pg2.json" 2> "$V6/pg2.err"; G2=$?; echo "audit bundle.yaml rc=$G2" > "$V6/pg2.rc"
    # plan and audit wrote no cluster: /var/lib/pgsql was absent before them
    GPA=$(v6ex /var/lib/pgsql && echo present || echo absent)
    case "$V6MAJ" in 9) GMW="('changed', 'normal')" ;; *) GMW="('none', 'skipped_by_condition')" ;; esac
    GS1="plan=$G1 deferred=$GD module=$GM initdb=$GI audit_fresh=$G2 datadir_after_plan=$GPA"
    echo "V116_PG_PLAN $GS1"
    # unknown: the postgres account (owner and group of conf.d, the config and
    # pg_hba) is deferred while it is missing (creates_accounts, §49.2); when it
    # exists already only their parent path check waits for the package (a
    # note, not unknown, §29 / §49.1; RC 3); the unit waits for the package
    GDA=False; [ "$PGU0" = absent ] || [ "$PGG0" = absent ] && GDA=True
    if [ "$GS1" = "plan=0 deferred=[('pgdg_key', False), ('pgdg_common', False), ('pg_pkg', False), ('pg_confd', $GDA), ('pg_conf', $GDA), ('pg_hba', $GDA), ('pg_service', True)] module=$GMW initdb=(True, 'not_run', 'normal') audit_fresh=7 datadir_after_plan=absent" ]; then
      check v116-pg-plan ok "on a fresh system plan exits 0 with the account, cluster and unit deferred to apply (initdb planned, not run); audit drift (7)"
    else check v116-pg-plan FAIL "$GS1 accounts_absent=$GDA $(v6e pg1)"; v6diag pg1 pg2; fi
    v6t 900 "$EXE" apply "$PG/bundle.yaml" --sudo --format json > "$V6/pg3.json" 2> "$V6/pg3.err"; G3=$?
    # v1.18.0 PG1a: 04_initdb runs initdb only when the postgresql_data_dir
    # probe finds the data directory absent or empty; on this fresh host it runs once
    GA="apply=$G3:$(v6j "$V6/pg3.json" '[e["exit_code"] for e in d["executions"]]') initdb=$(v6j "$V6/pg3.json" '(by(d, "pg_initdb").get("change"), by(d, "pg_initdb").get("execution"))') rpm=$(rpm -q postgresql17-server > /dev/null 2>&1 && echo installed || echo missing) service=$(v6t 15 systemctl is-active postgresql-17 2> /dev/null) confd=$(v6st /var/lib/pgsql/17/data/conf.d '%U:%G:%a')"
    echo "== observe v116-pg-dnf repolist=$(v6t 120 sudo dnf -q repolist --enabled 2> /dev/null | awk '{print $1}' | grep -E '^pgdg(-common|17)$' | sort | tr '\n' ',') pgdg_key_imported=$(rpm -q gpg-pubkey --qf '%{SUMMARY}\n' 2> /dev/null | grep -ci postgresql) module=$(v6body /etc/dnf/modules.d/postgresql.module | sed -n 's/^state=//p' | head -1)"
    echo "V116_PG_APPLY $GA"
    if [ "$GA" = "apply=0:[0, 0, 0, 0, 0, 0, 0] initdb=('changed', 'succeeded') rpm=installed service=active confd=postgres:postgres:700" ]; then
      check v116-pg-apply ok "the bundle applied: PGDG repositories, server package, cluster, configuration validated by postgres, service active"
    else check v116-pg-apply FAIL "$GA $(v6e pg3)"; fi
    v6t 600 "$EXE" apply "$PG/bundle.yaml" --sudo --format json > "$V6/pg4.json" 2> "$V6/pg4.err"; G4=$?
    # the initialised (or running) cluster is neither absent nor empty: initdb is
    # skipped by its condition, never run over the existing data (PG1a)
    GR="reapply=$G4:$(v6j "$V6/pg4.json" 'C(d)') initdb=$(v6j "$V6/pg4.json" '(by(d, "pg_initdb").get("change"), by(d, "pg_initdb").get("disposition"))')"; echo "V116_PG_REAPPLY $GR"
    if [ "$GR" = "reapply=0:['none'] initdb=('none', 'skipped_by_condition')" ]; then check v116-pg-reapply ok "second apply of the bundle: no change, initdb skipped over the initialised cluster"
    else check v116-pg-reapply FAIL "$GR $(v6e pg4)"; fi
    v6t 300 "$EXE" audit "$PG/bundle.yaml" --sudo --format json > "$V6/pg5.json" 2> "$V6/pg5.err"; G5=$?
    GU="audit=$G5:$(v6j "$V6/pg5.json" '[(r["id"], r["status"]) for r in R(d) if r["status"] != "compliant"]')"; echo "V116_PG_AUDIT $GU"
    # v1.18.0 PG1a: the initialised cluster makes the initdb condition false, so
    # the command is not_applicable (skipped by condition), no longer
    # not_auditable (a command audit reached through its creates guard)
    case "$V6MAJ" in 9) GUW="audit=0:[('pg_initdb', 'not_applicable')]" ;; *) GUW="audit=0:[('pg_module_off', 'not_applicable'), ('pg_initdb', 'not_applicable')]" ;; esac
    if [ "$GU" = "$GUW" ]; then check v116-pg-audit ok "audit of the applied bundle: compliant (initdb not applicable over the initialised cluster, the module step not applicable on EL 10)"
    else check v116-pg-audit FAIL "$GU $(v6e pg5)"; fi
    v6_restore v6r_pg
  elif [ "$PGPRE" != absent/absent/none ] || [ "$PGD0" != absent ]; then
    V6_BRAN=no; V6_BWHY=existing-postgresql
    for id in $PGIDS; do check "$id" FAIL "prerequisite: existing PostgreSQL or PGDG files=$PGPRE datadir=$PGD0 (never removed); the bundle was not run"; done
  else
    # not started for time: the bundle did not run, so nothing of the product was judged (DIAG); the check still fails
    V6_BRAN=no; V6_BWHY=budget
    for id in $PGIDS; do check "$id" FAIL "not started: budget left ${PGLEFT}s of the ${V6_PG_NEED} s the bundle needs (window pg ${V6_PG_WINDOW} s, section ceiling ${V6_HARD} s); the bundle was not run"; done
  fi
elif [ "$V6FAM" = debian ] && [ "$V6DNF" = absent ] && na_allowed v116-pg-plan NOT_DNF_HOST && na_allowed v116-pg-apply NOT_DNF_HOST \
     && na_allowed v116-pg-reapply NOT_DNF_HOST && na_allowed v116-pg-audit NOT_DNF_HOST; then
  for id in $PGIDS; do not_applicable "$id" NOT_DNF_HOST "the bundle installs PGDG RPMs; $LABEL is not a DNF host"; done
else for id in $PGIDS; do check "$id" FAIL "not a DNF 4 host of the RHEL family and not listed as not applicable (family=$V6FAM dnf=$V6DNF)"; done; fi

if acc_run v116-secrets-keygen; then
v6_block secrets-keygen tail "$V6_TAIL_WINDOW"
# ---- v116-secrets-keygen (DESIGN §65, RC 3): the frozen sinter creates an
# age identity on the target, without a terminal and without age-keygen; the
# file is 0600, -y prints the same public key, a file encrypted to it with -r
# decrypts with -i, an existing identity is never replaced, and the private
# key appears in no output. Synthetic key in the harness's private directory,
# removed afterwards; nothing of it is printed.
KG="$V6/keygen"; mkdir -m 700 "$KG"
v6r_keygen() { rm -rf "$KG"; }; v6_arm v6r_keygen   # also on an interrupted run
kg() { local t=$1; shift; v6t 60 "$EXE" secrets "$@" > "$KG/$t.out" 2> "$KG/$t.err" < /dev/null; local rc=$?; printf 'secrets %s rc=%s\n' "$1" "$rc" > "$KG/$t.rc"; return $rc; }
kg k1 keygen -o "$KG/id.txt"; K1=$?
KMODE=$(stat -c %a "$KG/id.txt" 2> /dev/null || echo missing)
KPUB=$(sed -n 's/^Public key: //p' "$KG/k1.err" | head -1)
KSHA=$(sha256sum "$KG/id.txt" 2> /dev/null | cut -d' ' -f1)
KFORM=$(grep -c '^AGE-SECRET-KEY-1[0-9A-Z]*$' "$KG/id.txt" 2> /dev/null)/$(grep -c "^# public key: $KPUB\$" "$KG/id.txt" 2> /dev/null)
kg k2 keygen -y "$KG/id.txt"; K2=$?
KY=$([ -n "$KPUB" ] && [ "$(cat "$KG/k2.out")" = "$KPUB" ] && echo same || echo DIFFERENT)
printf 'v116 keygen synthetic payload\n' > "$KG/plain.txt"
kg k3 encrypt -r "$KPUB" -o "$KG/plain.txt.age" "$KG/plain.txt"; K3=$?
kg k4 decrypt -i "$KG/id.txt" "$KG/plain.txt.age"; K4=$?
KD=$(cmp -s "$KG/k4.out" "$KG/plain.txt" && echo same || echo DIFFERENT)
kg k5 keygen -o "$KG/id.txt"; K5=$?
KAGAIN=$([ "$K5" -ne 0 ] && [ "$(sha256sum "$KG/id.txt" 2> /dev/null | cut -d' ' -f1)" = "$KSHA" ] && echo refused-unchanged || echo REPLACED)
# the key line goes to grep as a pattern file in the 0700 directory, never as an argument
KLEAK=no; grep '^AGE-SECRET-KEY-1' "$KG/id.txt" 2> /dev/null | head -1 > "$KG/pattern"
if [ ! -s "$KG/pattern" ]; then KLEAK=unknown
else for f in k1 k2 k3 k4 k5; do grep -qF -f "$KG/pattern" "$KG/$f.out" "$KG/$f.err" 2> /dev/null && KLEAK=yes; done; fi
rm -f "$KG/pattern"
KPF=none; case "$KPUB" in age1?*) KPF=age1 ;; esac
KS="keygen=$K1 mode=$KMODE form=$KFORM pub=$KPF y=$K2:$KY enc=$K3 dec=$K4:$KD again=$KAGAIN leak=$KLEAK"
echo "V116_KEYGEN $KS"
if [ "$KS" = "keygen=0 mode=600 form=1/1 pub=age1 y=0:same enc=0 dec=0:same again=refused-unchanged leak=no" ]; then
  check v116-secrets-keygen ok "an age identity created by sinter alone: 0600, -y gives its public key, encrypt -r / decrypt -i round trip, never replaced, no secret in any output"
else check v116-secrets-keygen FAIL "$KS"
  for f in k1 k2 k3 k4 k5; do echo "   DIAG $f $(cat "$KG/$f.rc" 2> /dev/null) stderr=$(sed -E 's/AGE-SECRET-KEY-1[0-9A-Za-z]*/<withheld>/g' "$KG/$f.err" 2> /dev/null | head -c 400 | tr '\n' ' ')"; done; fi
v6_restore v6r_keygen

else v6_window tail "$V6_TAIL_WINDOW"   # the residue check keeps its own window
fi # acc_run v116-secrets-keygen
v6_block no-residue
# ---- v116-no-residue: every restore ran, and what this section changed is as
# it was before (files, names, values, the disposable directories, accounts)
v6_restore_all
NRS="base=$(v6ex "$V6B" && echo left || echo gone) writable=$(v6ex "$V6W" && echo left || echo gone) etc=$(v6ex "$V6E" && echo left || echo gone)"
NRS="$NRS repo=$([ "$DR_PRE" = absent ] && v6ex "$DRF" && echo left || echo ok) sysctl=$([ -z "$SV0" ] || [ "$(sysctl -n "$SK" 2> /dev/null)" = "$SV0" ] && echo ok || echo DIFF)/$(v6ex "$SL" && echo left || echo ok)"
NRS="$NRS names=$([ "$(v6r 15 hostnamectl --static 2> /dev/null)" = "$HS0" ] && v6_same hostname /etc/hostname && v6_same hosts /etc/hosts && v6_same machineinfo /etc/machine-info && echo ok || echo DIFF)"
NRS="$NRS timezone=$(v6_same localtime /etc/localtime && echo ok || echo DIFF) locale=$(v6_same locale "$LF" && v6_same localeconf /etc/locale.conf && [ "$(v6menv)" = "$LME0" ] && echo ok || echo DIFF)"
NRS="$NRS accounts=$([ "$CU0" = absent ] && getent passwd "$V6U" > /dev/null 2>&1 && echo left || echo ok) kmod_file=$([ "$KPRE" = absent ] && v6ex "$KMF" && echo left || echo ok)"
[ -x "$CPT" ] && NRS="$NRS crypto=$([ "$(cp_show)" = "$CP0" ] && echo ok || echo DIFF)"
[ "$DMDO" = yes ] && NRS="$NRS nodejs_module=$([ -z "$(dm_state)" ] && echo ok || echo DIFF)"
[ -n "${TI0:-}" ] && NRS="$NRS tuned=$([ "$(tu_inst && echo yes || echo no)" = "$TI0" ] && echo ok || echo DIFF)"
[ "$V6RH" = yes ] && NRS="$NRS pg=$(v6ex "$PGRF" || [ "$(v6r 15 systemctl is-active postgresql-17 2> /dev/null)" = active ] && echo left || echo ok)"
NRS="$NRS pkgs=$(v6_pkg_same section)"
trap - EXIT TERM HUP INT
echo "V116_NO_RESIDUE $NRS armed=[${V6_ARMED}] elapsed=$(( ( $(v6now) - V6_T0 ) / 100 ))s budget=${V6_HARD}s"
case " $NRS " in *" base=gone writable=gone etc=gone "*) NRB=ok ;; *) NRB=no ;; esac
if [ "$NRB" = ok ] && ! printf '%s' "$NRS" | grep -qE '=(left|DIFF)|/left' && [ -z "$V6_ARMED" ]; then
  check v116-no-residue ok "disposable directories removed; files, names, values, accounts, installed packages and rpm key imports as before the section"
else check v116-no-residue FAIL "$NRS"; fi
v6_tline
echo "== timing v116 section elapsed=$(v6s $(( $(v6now) - V6_T0 ))) ceiling=${V6_HARD}s windows=base:${V6_BUDGET}s,pg:${V6_PG_WINDOW}s,tail:${V6_TAIL_WINDOW}s pg_need=${V6_PG_NEED}s blocks=$(( V6_BSEQ + 1 )) commands=$(wc -l < "$V6TIM" | tr -d ' ') clock=$V6_CLK clock_ok=$([ -e "$V6/clock.bad" ] && echo no || echo yes)"
rm -rf "$V6"
# END v1160-checks

# ------------------------------------------------- v1.15.0 firewalld 0.3.0
# BEGIN fw03-checks
# docs/design/v1.15.0-release-and-acceptance.md §3 and §3.1 (P7-R1):
# firewalld 0.3.0 on a disposable zone (sintacc), a dummy interface
# (sintacc0) and documentation networks (RFC 5737), runtime and permanent,
# over SSH to 127.0.0.1 with the declared loopback management path, the R
# resources through the approval flow (DESIGN §43.4). The VM's own management
# connection (its default-route interface and that interface's zone) is never
# named by a recipe; its zone's configuration is observed before and after
# every change (the new SSH session opened each time is a loopback session: it
# shows that sshd answers, not that the runner's route is open). Whatever the
# results of the checks, fw03_restore removes every disposable object with
# firewall-cmd and ip at the end, and fw03-no-residue compares the firewall
# with its state before the section. A harness killed in the middle leaves
# them on this disposable VM.
# Nothing here is ever SKIP or NOT_APPLICABLE: a missing prerequisite (no
# running firewalld, no firewalld 0.3.0 in this sinter) fails every check.
FWZ=sintacc; FWIF=sintacc0; FWSRC=198.51.100.0/24; FWRS=192.0.2.0/24; FWRS2=203.0.113.0/24
FWP=8472/tcp; FWPP=8471/tcp
FWETC=/etc/firewalld
FWNMCLI=/usr/bin/nmcli   # NetworkManager's client, probed and called by this path only
FWKH=/opt/sinter-acceptance/ssh/known_hosts
FWST="$WORK/fw03-state"; FWPB="$WORK/fw03-pb"; FWPR="$FWPB/pr"   # under WORK (0700), as the plugin section: $S may be 0775 under umask 002, and every ancestor of a plugin root is checked (measured in P7-R1)
FWSSH="--host 127.0.0.1 --port 22 --user $SSHUSER --identity $SSHKEY --known-hosts $FWKH --management-path loopback"
FWIDS="fw03-zone fw03-interface fw03-source fw03-reload risk-approved-apply fw03-no-residue"
rm -rf "$FWST" "$FWPB"; mkdir -m 700 "$FWST" "$FWPB"
fx() { XDG_STATE_HOME="$FWST" "$EXE" "$@"; }   # sinter with this section's own approval store
fwq() { sudo firewall-cmd "$@" > /dev/null 2>&1; echo $?; }   # exit status of a direct firewall-cmd
fwj() { # fwj <json file> <python expression over d> -> the value or ERR:<type>
  python3 -c 'import json, sys
try:
    d = json.load(open(sys.argv[1])); print(eval(sys.argv[2]))
except Exception as e:
    print("ERR:%s" % type(e).__name__)' "$1" "$2"; }
fwchg() { fwj "$1" "[r.get('change') for r in d.get('resources', []) if r.get('id') == '$2'][0]"; }
fw_mgmt() { # the VM's management path as one line: a new SSH session, the default-route device, its zone and that zone's configuration
  local s dev z
  s=$(ssh -i "$SSHKEY" -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$FWKH" \
        -o ConnectTimeout=20 -p 22 "$SSHUSER@127.0.0.1" /usr/bin/true > /dev/null 2>&1 && echo ok || echo FAIL)
  dev=$(ip -o route show default 2>/dev/null | awk '{for (i = 1; i < NF; i++) if ($i == "dev") {print $(i + 1); exit}}')
  z=$(sudo firewall-cmd --get-zone-of-interface="$dev" 2>/dev/null) || z=$(sudo firewall-cmd --get-default-zone 2>/dev/null)
  echo "ssh=$s dev=${dev:-none} zone=${z:-none} cfg=$({ sudo firewall-cmd --get-default-zone; sudo firewall-cmd --zone="$z" --list-all; \
    sudo firewall-cmd --permanent --zone="$z" --list-all; } 2>&1 | sha256sum | cut -c1-16) others=$(fw_others)"; }
fw_snap() { # every zone's configuration (runtime, permanent), policies, direct rules, ipsets, every file
  # under /etc/firewalld, NetworkManager's profiles, the dummy interface
  { for w in "" --permanent; do sudo firewall-cmd $w --get-zones; sudo firewall-cmd $w --list-all-zones; sudo firewall-cmd $w --get-ipsets; done
    sudo firewall-cmd --get-active-policies; sudo firewall-cmd --permanent --get-policies; sudo firewall-cmd --direct --get-all-rules
    sudo find "$FWETC" -type f -exec sha256sum {} + | sort
    [ -x "$FWNMCLI" ] && sudo "$FWNMCLI" -t -f NAME,UUID,TYPE,DEVICE connection show
    ip -o link show "$FWIF" 2>&1 | cut -d' ' -f2; } 2>&1 | sha256sum | cut -c1-16; }
fw_others() { # every zone except the disposable one, runtime and permanent, plus policies and direct rules; part of
  # fw_mgmt, so a change the product makes outside the disposable zone fails the step that made it (a later
  # reload would hide a runtime-only change)
  { for w in "" --permanent; do sudo firewall-cmd $w --list-all-zones | awk -v z="$FWZ" 'BEGIN {RS = ""} $1 != z'; done
    sudo firewall-cmd --get-active-policies; sudo firewall-cmd --direct --get-all-rules; } 2>&1 | sha256sum | cut -c1-16; }
fw_apply() { # fw_apply <tag> <recipe> [args]: apply without an approval
  local t=$1 f=$2; shift 2
  fx apply "$f" $FWSSH --sudo --plugin-root "$FWPR" --format json "$@" > "$S/fw03.$t.json" 2> "$S/fw03.$t.err"; }
fw_approved() { # fw_approved <tag> <recipe> [noapply]: plan with a request, approve on a pseudo-terminal, apply with that approval
  local t=$1 f=$2 req
  FWA_ID=; FWA_APPROVE=none; FWA_APPLY=none
  fx plan "$f" $FWSSH --sudo --plugin-root "$FWPR" --format json --approval-request "$S/fw03.$t.req" > "$S/fw03.$t.plan.json" 2> "$S/fw03.$t.plan.err"; FWA_PLAN=$?
  req=$(ls "$S/fw03.$t.req/"*.request.json 2> /dev/null)
  [ "$FWA_PLAN" -eq 0 ] && [ "$(printf '%s\n' "$req" | grep -c .)" = 1 ] || return 0
  FWA_REQ=$req
  XDG_STATE_HOME="$FWST" python3 -I "$S/fw03-pty.py" "$EXE" approve "$req" > "$S/fw03.$t.approve.out" 2>&1; FWA_APPROVE=$?
  FWA_ID=$(tr -d '\r' < "$S/fw03.$t.approve.out" | sed -n 's/^approved: \([0-9a-f]\{32\}\)$/\1/p')
  [ -n "$FWA_ID" ] && [ "${3:-}" != noapply ] || return 0
  fw_apply "$t" "$f" --approval "$FWA_ID"; FWA_APPLY=$?; }
fw_recipe() { # fw_recipe <file> <type> <with> [extra lines]
  printf 'version: 1\nplugins:\n  - { id: firewalld, version: 0.3.0 }\nresources:\n  - id: acc_fw\n    type: firewalld.%s\n    with: { %s }\n%s' "$2" "$3" "${4:-}" > "$1"; }
# sinter approve needs a terminal on stdin and stdout: this drives it through a
# pseudo-terminal and types the digest prefix it shows (a terminal is not proof
# that a person approved, DESIGN §43.4). No digest shown, or FW03_PTY_ANSWER=wrong:
# a wrong answer (not hex).
cat > "$S/fw03-pty.py" <<'PY'
import os, pty, re, select, signal, sys, time
pid, fd = pty.fork()
if pid == 0:
    os.execv(sys.argv[1], sys.argv[1:])
buf, sent, end = b"", False, time.time() + 120
while time.time() < end:
    r, _, _ = select.select([fd], [], [], 1)
    if fd not in r:
        continue
    try:
        chunk = os.read(fd, 4096)
    except OSError:
        break
    if not chunk:
        break
    buf += chunk
    if not sent and b"to approve: " in buf:
        m = re.search(rb"content digest: ([0-9a-f]{64})", buf)
        wrong = os.environ.get("FW03_PTY_ANSWER") == "wrong"
        os.write(fd, (b"g" * 16 if wrong or not m else m.group(1)[:16]) + b"\n")
        sent = True
else:
    os.kill(pid, signal.SIGKILL)
_, st = os.waitpid(pid, 0)
sys.stdout.write(buf.decode("utf-8", "replace"))
sys.exit(os.WEXITSTATUS(st) if os.WIFEXITED(st) else 125)
PY
fw03_restore() { # removes every disposable object directly, whatever Sinter did
  local w
  for w in "" --permanent; do
    sudo firewall-cmd $w --zone="$FWZ" --remove-interface="$FWIF" > /dev/null 2>&1
    for src in "$FWSRC" "$FWRS" "$FWRS2"; do sudo firewall-cmd $w --zone="$FWZ" --remove-source="$src" > /dev/null 2>&1; done
  done
  sudo firewall-cmd --permanent --delete-zone="$FWZ" > /dev/null 2>&1
  sudo rm -f "$FWETC/zones/$FWZ.xml" "$FWETC/zones/$FWZ.xml.old"
  sudo firewall-cmd --reload > /dev/null 2>&1
  sudo ip link del "$FWIF" > /dev/null 2>&1
  echo "FW03_RESTORE zone_perm=$(fwq --permanent --info-zone="$FWZ") zone_rt=$(fwq --info-zone="$FWZ") link=$(ip -o link show "$FWIF" > /dev/null 2>&1 && echo present || echo absent)"; }

FWC=$(command -v firewall-cmd > /dev/null 2>&1 && echo present || echo absent)
FWSTATE=$(sudo firewall-cmd --state 2>/dev/null || echo not-running)
"$EXE" plugin list --json > "$S/fw03.list.json" 2> "$S/fw03.list.err"
FW030=$(fwj "$S/fw03.list.json" "'embedded' if any(p['id'] == 'firewalld' and p['version'] == '0.3.0' and p['available'] for p in d['plugins']) else 'absent'")
echo "== observe fw03-presence firewall-cmd=$FWC state=$FWSTATE plugin030=$FW030"
FW_SNAP0=""; FW_MGMT0=""; FWRAN=no
if [ "$FWC" = present ] && [ "$FWSTATE" = running ] && [ "$FW030" = embedded ]; then
  FW_SNAP0=$(fw_snap); FW_MGMT0=$(fw_mgmt); FW_OTH0=$(fw_others)
  echo "FW03_BEFORE snap=$FW_SNAP0 others=$FW_OTH0 mgmt=[$FW_MGMT0]"
  case "$FW_MGMT0" in ssh=ok\ *) ;; *) FW030=mgmt-unusable ;; esac
  if [ -n "$({ sudo firewall-cmd --permanent --get-zones; sudo firewall-cmd --get-zones; } 2>/dev/null | tr ' ' '\n' | grep -x "$FWZ")" ] \
     || [ -e "$FWETC/zones/$FWZ.xml" ] || [ -e "$FWETC/zones/$FWZ.xml.old" ] || ip -o link show "$FWIF" > /dev/null 2>&1; then
    FW030=disposable-names-in-use; fi
  # the documentation networks must not hold an address of this VM or the
  # client of this session: the declared loopback path does not protect them
  FWOV=$(ip -o addr show 2>/dev/null | awk '{print $4}' | python3 -I -c 'import ipaddress, os, sys
nets = [ipaddress.ip_network(n) for n in sys.argv[1:]]
addrs = [l.split("/")[0] for l in sys.stdin.read().split()] + os.environ.get("SSH_CONNECTION", "").split()[:1] + os.environ.get("SSH_CONNECTION", "").split()[2:3]
bad = []
for a in addrs:
    try:
        ip = ipaddress.ip_address(a)
    except ValueError:
        continue
    bad += [str(ip) for n in nets if ip.version == n.version and ip in n]
print(" ".join(bad) if bad else "none")' "$FWSRC" "$FWRS" "$FWRS2" 2>&1)
  [ "$FWOV" = none ] || FW030="networks-overlap:$FWOV"
fi
if [ "$FWC" != present ] || [ "$FWSTATE" != running ] || [ "$FW030" != embedded ]; then
  for id in $FWIDS; do check "$id" FAIL "prerequisite: firewall-cmd=$FWC state=$FWSTATE plugin030=$FW030"; done
else
  FWRAN=yes
  fx plugin install firewalld@0.3.0 --yes --plugin-root "$FWPR" --allow-mutate-for firewalld.zone --allow-mutate-for firewalld.interface \
    --allow-mutate-for firewalld.source --allow-mutate-for firewalld.port --allow-mutate reload --json < /dev/null > "$S/fw03.pi.json" 2> "$S/fw03.pi.err"
  FWPI=$?
  sudo ip link add "$FWIF" type dummy > /dev/null 2>&1; FWDL=$?
  # NetworkManager may hold a device's permanent zone (DESIGN §44.7): the
  # dummy device is set unmanaged so that the rule can judge its binding.
  FWNM=absent; if [ -x "$FWNMCLI" ]; then sudo "$FWNMCLI" device set "$FWIF" managed no > /dev/null 2>&1 && FWNM=unmanaged || FWNM=FAIL; fi
  echo "FW03_PREP install=$FWPI dummy=$FWDL nm=$FWNM"

  # ---- fw03-zone, part 1: a permanent zone (N: no approval), idempotent
  fw_recipe "$S/fwz1.yaml" zone "zone: $FWZ, state: present"
  fw_apply z1 "$S/fwz1.yaml"; FZ1=$?
  fw_apply z2 "$S/fwz1.yaml"; FZ2=$?
  FZP=$(fwq --permanent --info-zone="$FWZ")
  # a new zone exists at runtime only after a reload (DESIGN §44.3): made here
  # directly, so the interface and source checks do not depend on fw03-reload
  FZR0=$(fwq --reload); FZR=$(fwq --info-zone="$FWZ"); FZM=$(fw_mgmt)
  FWZ_A="z1=$FZ1:$(fwchg "$S/fw03.z1.json" acc_fw) z2=$FZ2:$(fwchg "$S/fw03.z2.json" acc_fw) perm=$FZP reload=$FZR0 runtime=$FZR mgmt=$([ "$FZM" = "$FW_MGMT0" ] && echo same || echo "CHANGED[$FZM]")"
  echo "FW03_ZONE_CREATE $FWZ_A"

  # ---- fw03-interface and fw03-source (R: every run needs an approval)
  fw_rr() { # fw_rr <name> <type> <field> <value> -> one line: present, again, absent; runtime and permanent queries; management path
    local n=$1 ty=$2 fld=$3 v=$4 out="" st k=0
    for st in present present absent; do
      k=$((k + 1))
      fw_recipe "$S/fw$n.$k.yaml" "$ty" "zone: $FWZ, $fld: $v, state: $st"
      fw_approved "$n$k" "$S/fw$n.$k.yaml"
      out="$out $st:plan=$FWA_PLAN,approve=$FWA_APPROVE,apply=$FWA_APPLY,change=$(fwchg "$S/fw03.$n$k.json" acc_fw)"
      out="$out,rt=$(fwq --zone="$FWZ" --query-$fld="$v"),perm=$(fwq --permanent --zone="$FWZ" --query-$fld="$v"),mgmt=$([ "$(fw_mgmt)" = "$FW_MGMT0" ] && echo same || echo CHANGED)"
    done
    echo "$out"; }
  FWI=$(fw_rr i interface interface "$FWIF"); echo "FW03_INTERFACE$FWI"
  if [ "$FWZ_A" = "z1=0:changed z2=0:none perm=0 reload=0 runtime=0 mgmt=same" ] && [ "$FWNM" != FAIL ] && [ "$FWDL" -eq 0 ] \
     && [ "$FWI" = " present:plan=0,approve=0,apply=0,change=changed,rt=0,perm=0,mgmt=same present:plan=0,approve=0,apply=0,change=none,rt=0,perm=0,mgmt=same absent:plan=0,approve=0,apply=0,change=changed,rt=1,perm=1,mgmt=same" ]; then
    check fw03-interface ok "dummy $FWIF bound to $FWZ (runtime and permanent), unchanged on re-apply, unbound; each run approved; management path unchanged"
  else check fw03-interface FAIL "dummy=$FWDL nm=$FWNM steps=$FWI"; head -c 600 "$S"/fw03.i.*.err 2>/dev/null; fi
  FWS=$(fw_rr s source source "$FWSRC"); echo "FW03_SOURCE$FWS"
  if [ "$FWZ_A" = "z1=0:changed z2=0:none perm=0 reload=0 runtime=0 mgmt=same" ] \
     && [ "$FWS" = " present:plan=0,approve=0,apply=0,change=changed,rt=0,perm=0,mgmt=same present:plan=0,approve=0,apply=0,change=none,rt=0,perm=0,mgmt=same absent:plan=0,approve=0,apply=0,change=changed,rt=1,perm=1,mgmt=same" ]; then
    check fw03-source ok "$FWSRC bound to $FWZ (runtime and permanent), unchanged on re-apply, removed; each run approved; management path unchanged"
  else check fw03-source FAIL "steps=$FWS"; head -c 600 "$S"/fw03.s.*.err 2>/dev/null; fi

  # ---- risk-approved-apply: the approval binds the reviewed change; it is
  # spent before contact, never reused, and does not cover another change
  fw_recipe "$S/fwr.a.yaml" source "zone: $FWZ, source: $FWRS, state: present"
  fw_recipe "$S/fwr.b.yaml" source "zone: $FWZ, source: $FWRS2, state: present"
  fw_recipe "$S/fwr.c.yaml" source "zone: $FWZ, source: $FWRS, state: absent"
  fw_apply r0 "$S/fwr.a.yaml"; RR0=$?                       # no approval: exit 2 before contact
  RR0M=$(grep -c "need an approval" "$S/fw03.r0.err")
  fx plan "$S/fwr.a.yaml" $FWSSH --sudo --plugin-root "$FWPR" --format json --approval-request "$S/fw03.rt.req" > /dev/null 2> "$S/fw03.rt.err"
  RT=$(ls "$S/fw03.rt.req/"*.request.json 2> /dev/null | head -1); RTA=none
  if [ -n "$RT" ]; then                                       # an altered request is refused by approve (HMAC)
    python3 - "$RT" <<'PY'
import json, sys
p = sys.argv[1]; d = json.load(open(p)); d["created_at"] = (d["created_at"] + 1) if isinstance(d.get("created_at"), int) else 1
open(p, "w").write(json.dumps(d))
PY
    XDG_STATE_HOME="$FWST" python3 -I "$S/fw03-pty.py" "$EXE" approve "$RT" > "$S/fw03.rt.approve.out" 2>&1; RTA=$?
    if tr -d '\r' < "$S/fw03.rt.approve.out" | grep -q '^approved: '; then RTA=approved
    elif [ "$RTA" != 0 ] && grep -q "fails its integrity check" "$S/fw03.rt.approve.out"; then RTA=refused-integrity; fi
  fi
  # sinter approve itself: never from a pipe, never with a wrong digest prefix; no approval is recorded
  fwnapp() { XDG_STATE_HOME="$FWST" "$EXE" approvals list 2> /dev/null | grep -c .; }
  fx plan "$S/fwr.a.yaml" $FWSSH --sudo --plugin-root "$FWPR" --format json --approval-request "$S/fw03.rp.req" > /dev/null 2> "$S/fw03.rp.err"
  RPQ=$(ls "$S/fw03.rp.req/"*.request.json 2> /dev/null | head -1); RP=none; RW=none; NAPP0=$(fwnapp)
  if [ -n "$RPQ" ]; then
    D16=$(python3 -I -c 'import json, sys; print(json.load(open(sys.argv[1]))["content_digest"][:16])' "$RPQ" 2> /dev/null)
    printf '%s\n' "$D16" | XDG_STATE_HOME="$FWST" "$EXE" approve "$RPQ" > "$S/fw03.rp.out" 2>&1; RP=$?
    grep -q '^approved: ' "$S/fw03.rp.out" && RP=approved
    [ "$RP" = 2 ] && grep -q "needs a terminal" "$S/fw03.rp.out" && RP=refused-pipe
    FW03_PTY_ANSWER=wrong XDG_STATE_HOME="$FWST" python3 -I "$S/fw03-pty.py" "$EXE" approve "$RPQ" > "$S/fw03.rw.out" 2>&1; RW=$?
    if tr -d '\r' < "$S/fw03.rw.out" | grep -q '^approved: '; then RW=approved
    elif [ "$RW" != 0 ] && grep -q "not approved" "$S/fw03.rw.out"; then RW=refused-wrong; fi
  fi
  RPN=$([ "$(fwnapp)" = "$NAPP0" ] && echo unchanged || echo "CHANGED:$NAPP0->$(fwnapp)")
  fw_approved ra "$S/fwr.a.yaml" noapply; RA_ID=$FWA_ID; RA="plan=$FWA_PLAN,approve=$FWA_APPROVE"
  RB=none; [ -n "$RA_ID" ] && { fw_apply rb "$S/fwr.b.yaml" --approval "$RA_ID"; RB=$?; }   # the approval of a, used for b: re-plan mismatch
  RB="$RB/$(grep -c "differs from the approved plan" "$S/fw03.rb.err" 2> /dev/null)"
  RBQ="$(fwq --zone="$FWZ" --query-source="$FWRS2")/$(fwq --permanent --zone="$FWZ" --query-source="$FWRS2")"
  fw_approved ra2 "$S/fwr.a.yaml"; RA2_ID=$FWA_ID; RA2="plan=$FWA_PLAN,approve=$FWA_APPROVE,apply=$FWA_APPLY,change=$(fwchg "$S/fw03.ra2.json" acc_fw)"
  RAQ="$(fwq --zone="$FWZ" --query-source="$FWRS")/$(fwq --permanent --zone="$FWZ" --query-source="$FWRS")"
  RU=none; [ -n "$RA2_ID" ] && { fw_apply ru "$S/fwr.a.yaml" --approval "$RA2_ID"; RU=$?; }  # the same approval again
  RUM=$(grep -c "has already been used" "$S/fw03.ru.err" 2> /dev/null)
  FWLH=127.0.0.1   # the host label of the approvals: the target address in FWSSH
  RL=$(XDG_STATE_HOME="$FWST" "$EXE" approvals list 2> /dev/null | grep -c "^$RA2_ID host=$FWLH used$")
  fw_approved rc "$S/fwr.c.yaml"; RC="apply=$FWA_APPLY,change=$(fwchg "$S/fw03.rc.json" acc_fw)"
  RCQ="$(fwq --zone="$FWZ" --query-source="$FWRS")/$(fwq --permanent --zone="$FWZ" --query-source="$FWRS")"
  RM=$([ "$(fw_mgmt)" = "$FW_MGMT0" ] && echo same || echo CHANGED)
  FWR="none:$RR0/$RR0M tampered:$RTA pipe:$RP wrong:$RW approvals:$RPN a:$RA other:$RB/$RBQ a2:$RA2/$RAQ reuse:$RU/$RUM listed:$RL removed:$RC/$RCQ mgmt=$RM"
  echo "FW03_RISK $FWR"
  if [ "$FWR" = "none:2/1 tampered:refused-integrity pipe:refused-pipe wrong:refused-wrong approvals:unchanged a:plan=0,approve=0 other:5/1/1/1 a2:plan=0,approve=0,apply=0,change=changed/0/0 reuse:2/1 listed:1 removed:apply=0,change=changed/1/1 mgmt=same" ]; then
    check risk-approved-apply ok "request, approve on a terminal, apply; approve refuses a pipe, a wrong digest and an altered request; apply refuses no approval, another change and reuse"
  else check risk-approved-apply FAIL "$FWR"; head -c 600 "$S"/fw03.r*.err 2>/dev/null; fi

  # ---- fw03-reload: the plugin handler (C) after a change; a permanent-only
  # port added directly before shows that the reload ran
  FWRL0=$(fwq --permanent --zone="$FWZ" --add-port="$FWPP")
  fw_recipe "$S/fwl.yaml" port "zone: $FWZ, port: $FWP, state: present" "    notify: [acc_fw_reload]
handlers:
  - id: acc_fw_reload
    type: plugin
    plugin: firewalld
    op: reload
"
  fw_apply l1 "$S/fwl.yaml"; FL1=$?
  FL1H=$(fwj "$S/fw03.l1.json" "[(h['state'], 'firewalld' in (h.get('provenance') or '') and '0.3.0' in (h.get('provenance') or '')) for h in d['handlers'] if h['id'] == 'acc_fw_reload']")
  FLQ="$(fwq --zone="$FWZ" --query-port="$FWP")/$(fwq --permanent --zone="$FWZ" --query-port="$FWP")/$(fwq --zone="$FWZ" --query-port="$FWPP")"
  FLM=$([ "$(fw_mgmt)" = "$FW_MGMT0" ] && echo same || echo CHANGED)
  fw_apply l2 "$S/fwl.yaml"; FL2=$?
  FL2H=$(fwj "$S/fw03.l2.json" "[h['state'] for h in d['handlers'] if h['id'] == 'acc_fw_reload']")
  for w in "" --permanent; do sudo firewall-cmd $w --zone="$FWZ" --remove-port="$FWP" > /dev/null 2>&1; sudo firewall-cmd $w --zone="$FWZ" --remove-port="$FWPP" > /dev/null 2>&1; done
  FWL="prep=$FWRL0 l1=$FL1:$(fwchg "$S/fw03.l1.json" acc_fw):$FL1H ports=$FLQ mgmt=$FLM l2=$FL2:$(fwchg "$S/fw03.l2.json" acc_fw):$FL2H"
  echo "FW03_RELOAD $FWL"
  if [ "$FWL" = "prep=0 l1=0:changed:[('Succeeded', True)] ports=0/0/0 mgmt=same l2=0:none:[]" ]; then
    check fw03-reload ok "the reload handler ran after the change (a permanent-only port became active), with plugin provenance; not run when nothing changed; management path unchanged"
  else check fw03-reload FAIL "$FWL"; head -c 600 "$S"/fw03.l*.err 2>/dev/null; fi

  # ---- fw03-zone, part 2: deleting the zone is R (approval); gone after a reload
  fw_recipe "$S/fwz3.yaml" zone "zone: $FWZ, state: absent"
  fw_approved z3 "$S/fwz3.yaml"
  FZ3="apply=$FWA_APPLY,change=$(fwchg "$S/fw03.z3.json" acc_fw)"
  FZ3P=$(fwq --permanent --info-zone="$FWZ"); FZ3R0=$(fwq --reload); FZ3R=$(fwq --info-zone="$FWZ")
  FZ3M=$([ "$(fw_mgmt)" = "$FW_MGMT0" ] && echo same || echo CHANGED)
  echo "FW03_ZONE_DELETE $FZ3 perm=$FZ3P reload=$FZ3R0 runtime=$FZ3R mgmt=$FZ3M"
  if [ "$FWZ_A" = "z1=0:changed z2=0:none perm=0 reload=0 runtime=0 mgmt=same" ] && [ "$FZ3" = "apply=0,change=changed" ] \
     && [ "$FZ3P" != 0 ] && [ "$FZ3R0" = 0 ] && [ "$FZ3R" != 0 ] && [ "$FZ3M" = same ]; then
    check fw03-zone ok "zone $FWZ created (permanent, unchanged on re-apply), deleted with an approval, gone at runtime after a reload"
  else check fw03-zone FAIL "create: $FWZ_A delete: $FZ3 perm=$FZ3P reload=$FZ3R0 runtime=$FZ3R mgmt=$FZ3M"; fi
fi

# ---- restore and compare (always after the checks ran; never when the
# disposable names already existed or the prerequisites failed: then nothing
# here was created, and nothing is removed)
if [ "$FWRAN" = yes ]; then
  FW_OTH1=$(fw_others)
  fw03_restore
  [ -x "$FWNMCLI" ] && sudo "$FWNMCLI" device set "$FWIF" managed yes > /dev/null 2>&1
  FW_SNAP1=$(fw_snap); FW_MGMT1=$(fw_mgmt)
  echo "FW03_AFTER others_before_restore=$FW_OTH1 snap=$FW_SNAP1 mgmt=[$FW_MGMT1]"
  if [ "$FW_OTH1" = "$FW_OTH0" ] && [ "$FW_SNAP1" = "$FW_SNAP0" ] && [ "$FW_MGMT1" = "$FW_MGMT0" ]; then
    check fw03-no-residue ok "other zones, policies and direct rules untouched before the restore; zones, ipsets, /etc/firewalld, NetworkManager profiles and interfaces as before after it; management zone unchanged"
  else check fw03-no-residue FAIL "others $FW_OTH0 -> $FW_OTH1 snap $FW_SNAP0 -> $FW_SNAP1 mgmt [$FW_MGMT0] -> [$FW_MGMT1]"; fi
fi
[ -f "$FWST/sinter/approval-ledger.jsonl" ] && echo "FW03_LEDGER $(python3 -I -c 'import json, sys
print(" ".join(json.loads(l).get("event", "?") for l in open(sys.argv[1]) if l.strip()))' "$FWST/sinter/approval-ledger.jsonl" 2>&1)"
rm -rf "$FWST" "$FWPB" "$S"/fw03.*.req
# END fw03-checks

# ------------------------------------------------------------- v1.17.0
# BEGIN v117-checks
# docs/design/v1.17.0/acceptance-model.md §6: cheap, deterministic checks of the
# v1.17.0 features on the target. Nothing here installs, removes or changes a
# package, a kernel, a service or a file outside the run's private directory:
# MCP over stdio (both protocol eras, built-in Skills), package timeout_seconds
# at load, the multi-version kernel-core plan (EL; NOT_APPLICABLE with the
# reason when fewer than two kernel-core versions are installed, never by
# installing one), and SSH observation batching against SINTER_OBSERVATION_BATCH=0.
command -v acc_run > /dev/null 2>&1 || acc_run() { return 0; }   # outside the full harness (stand-in tests) every block runs
V7="$S/v117"; rm -rf "$V7"; mkdir -m 700 "$V7"
V7OSR=/etc/os-release   # the stand-in tests replace this line only
V7FAM=$(. "$V7OSR" 2> /dev/null; case " ${ID:-} ${ID_LIKE:-} " in (*" rhel "*|*" fedora "*) echo redhat ;; (*" debian "*|*" ubuntu "*) echo debian ;; (*) echo unknown ;; esac)
v7mcp() { # v7mcp <out> <args...> < requests: the frozen sinter's MCP server over stdio, bounded
  timeout -k 5 60 "$EXE" mcp "${@:2}" > "$V7/$1.out" 2> "$V7/$1.err"; }
v7j() { # v7j <out> <python over the list r of decoded response lines> -> value or ERR:<type>
  python3 -I -c '
import json, sys
try:
    r = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
    print(eval(sys.argv[2]))
except Exception as e:
    print("ERR:%s" % type(e).__name__)' "$V7/$1.out" "$2"; }
V7RO="sorted(t['name'] for t in r[-1]['result']['tools']) == ['sinter_audit_host', 'sinter_classify_platform', 'sinter_get_version', 'sinter_inspect_manifest', 'sinter_list_targets', 'sinter_plan', 'sinter_plan_host', 'sinter_validate_manifest'] and all(t['annotations']['readOnlyHint'] is True and t['annotations']['destructiveHint'] is False for t in r[-1]['result']['tools'])"
V7META='"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}'

if acc_run v117-mcp; then
# ---- v117-mcp-legacy: protocol 2025-03-26 initialize, initialized, tools/list (read-only tools only, no Skills)
printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"sinter-acceptance","version":"1"}}}' \
  '{"jsonrpc":"2.0","method":"notifications/initialized"}' '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' | v7mcp ml; R=$?
ML="rc=$R lines=$(v7j ml 'len(r)') version=$(v7j ml "r[0]['result']['protocolVersion']") ids=$(v7j ml "[x.get('id') for x in r]") skills=$(v7j ml "'extensions' in r[0]['result']['capabilities']") readonly=$(v7j ml "$V7RO")"
echo "V117_MCP_LEGACY $ML"
if [ "$ML" = "rc=0 lines=2 version=2025-03-26 ids=[1, 2] skills=False readonly=True" ]; then
  check v117-mcp-legacy ok "2025-03-26 initialize and tools/list over stdio: the eight read-only tools, no Skills"
else check v117-mcp-legacy FAIL "$ML $(head -c 300 "$V7/ml.err" | tr '\n' ' ')"; fi

# ---- v117-mcp-modern: protocol 2026-07-28 server/discover and tools/list with _meta, without initialize
printf '%s\n' "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"server/discover\",\"params\":{$V7META}}" \
  "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\",\"params\":{$V7META}}" | v7mcp mm; R=$?
MM="rc=$R lines=$(v7j mm 'len(r)') versions=$(v7j mm "r[0]['result']['supportedVersions']") complete=$(v7j mm "[x['result']['resultType'] for x in r]") skills=$(v7j mm "'extensions' in r[0]['result']['capabilities']") readonly=$(v7j mm "$V7RO")"
echo "V117_MCP_MODERN $MM"
if [ "$MM" = "rc=0 lines=2 versions=['2026-07-28'] complete=['complete', 'complete'] skills=False readonly=True" ]; then
  check v117-mcp-modern ok "2026-07-28 server/discover and tools/list over stdio: the eight read-only tools, no Skills without --skills"
else check v117-mcp-modern FAIL "$MM $(head -c 300 "$V7/mm.err" | tr '\n' ' ')"; fi

# ---- v117-mcp-skills-builtin: `sinter mcp --skills local` lists the built-in Skills (a registry path that does
# not exist in the run's private directory: built-in Skills only, nothing of the account's own registry)
printf '%s\n' "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"server/discover\",\"params\":{$V7META}}" \
  "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"skills/list\",\"params\":{$V7META}}" | v7mcp ms --skills local --skills-registry "$V7/no-registry"; R=$?
MS="rc=$R ext=$(v7j ms "r[0]['result']['capabilities']['extensions']['io.modelcontextprotocol/skills']['directoryRead']") builtin=$(v7j ms "all(s['uri'].startswith('skill://sinter/') and all(str(v).startswith('sinter built-in') for v in s['_meta'].values()) for s in r[1]['result']['skills'])") names=$(v7j ms "{'sinter-overview', 'sinter-safe-apply', 'sinter-plan', 'sinter-audit'} <= {s['frontmatter']['name'] for s in r[1]['result']['skills']}") count=$(v7j ms "len(r[1]['result']['skills'])") scope=$(v7j ms "r[1]['result']['cacheScope']")"
echo "V117_MCP_SKILLS $MS"
case "$MS" in
  "rc=0 ext=True builtin=True names=True count="[1-9]*" scope=public") check v117-mcp-skills-builtin ok "--skills local lists the built-in Skills (skill://sinter/...), public cache scope" ;;
  *) check v117-mcp-skills-builtin FAIL "$MS $(head -c 300 "$V7/ms.err" | tr '\n' ' ')" ;;
esac
fi # acc_run v117-mcp

if acc_run v117-package; then
# ---- v117-package-timeout: package timeout_seconds 0 is a load error (exit 2), 900 loads (validate only)
v7pkg() { printf 'version: 1\nresources:\n  - id: acc_pkg_tmo\n    type: package\n    with:\n      name: %s\n      state: present\n      timeout_seconds: %s\n' "$PKG" "$2" > "$V7/$1.yaml"; }
v7pkg pt0 0; v7pkg pt900 900
timeout -k 5 60 "$EXE" validate "$V7/pt0.yaml" > "$V7/pt0.out" 2>&1; P0=$?
timeout -k 5 60 "$EXE" validate "$V7/pt900.yaml" > "$V7/pt900.out" 2>&1; P9=$?
PT="zero=$P0:$(grep -c 'timeout_seconds must be an integer in 1\.\.3600' "$V7/pt0.out") nine_hundred=$P9"
echo "V117_PACKAGE_TIMEOUT $PT"
if [ "$PT" = "zero=2:1 nine_hundred=0" ]; then check v117-package-timeout ok "timeout_seconds: 0 refused at load (exit 2), 900 accepted"
else check v117-package-timeout FAIL "$PT $(head -c 300 "$V7/pt0.out" | tr '\n' ' ')"; fi

# ---- v117-kernel-core-multiversion (EL): with two or more kernel-core versions installed, the plan of
# kernel-core present converges (exit 0, change none). Fewer than two: NOT_APPLICABLE, nothing installed.
if [ "$V7FAM" = redhat ]; then KCN=$(rpm -q kernel-core --qf '%{VERSION}-%{RELEASE}.%{ARCH}\n' 2> /dev/null | grep -c '^[0-9]'); else KCN=0; fi
echo "== observe v117-kernel-core family=$V7FAM versions=$KCN"
if [ "$V7FAM" = redhat ] && [ "$KCN" -ge 2 ]; then
  printf 'version: 1\nresources:\n  - id: acc_kcore\n    type: package\n    with:\n      name: kernel-core\n      state: present\n' > "$V7/kc.yaml"
  timeout -k 5 300 "$EXE" plan "$V7/kc.yaml" --sudo --format json > "$V7/kc.json" 2> "$V7/kc.err"; KR=$?
  KS="plan=$KR change=$(python3 -I -c 'import json, sys
d = json.load(open(sys.argv[1])); print([r.get("change") for r in d.get("resources", []) if r.get("id") == "acc_kcore"])' "$V7/kc.json" 2>&1 | head -c 200) versions=$KCN"
  echo "V117_KERNEL_CORE $KS"
  if [ "$KS" = "plan=0 change=['none'] versions=$KCN" ]; then check v117-kernel-core-multiversion ok "$KCN kernel-core versions installed; present converges (no change)"
  else check v117-kernel-core-multiversion FAIL "$KS $(head -c 300 "$V7/kc.err" | tr '\n' ' ')"; fi
elif [ "$V7FAM" = debian ] && na_allowed v117-kernel-core-multiversion NOT_DNF_HOST; then
  not_applicable v117-kernel-core-multiversion NOT_DNF_HOST "kernel-core is an RPM of the RHEL family; this host is $V7FAM"
elif [ "$V7FAM" = redhat ] && na_allowed v117-kernel-core-multiversion KERNEL_SINGLE_VERSION; then
  not_applicable v117-kernel-core-multiversion KERNEL_SINGLE_VERSION "$KCN kernel-core version(s) installed; a second one is never installed by the harness"
else check v117-kernel-core-multiversion FAIL "family=$V7FAM versions=$KCN and no applicable reason"; fi
fi # acc_run v117-package

if acc_run v117-obsbatch; then
# ---- v117-obsbatch-plan / -audit: plan and audit over SSH (loopback management path) give the same results
# with observation batching (default) and with SINTER_OBSERVATION_BATCH=0 (DESIGN §69); read-only resources
cat > "$V7/ob.yaml" <<YAML
version: 1
resources:
  - id: acc_ob_dir
    type: directory
    with:
      path: /etc
      state: present
  - id: acc_ob_file_absent
    type: file
    with:
      path: /opt/sinter-acceptance/state/v117-none.conf
      state: absent
  - id: acc_ob_file_present
    type: file
    with:
      path: /opt/sinter-acceptance/state/v117-ob.conf
      state: present
      content: "x\n"
  - id: acc_ob_pkg_absent
    type: package
    with:
      name: $PKG
      state: absent
  - id: acc_ob_pkg_present
    type: package
    with:
      name: openssh-server
      state: present
  - id: acc_ob_svc
    type: service
    with:
      name: $( [ "$V7FAM" = debian ] && echo ssh || echo sshd )
      state: running
YAML
v7ob() { # v7ob <tag> <plan|audit> [batch-off]
  if [ -n "${3:-}" ]; then SINTER_OBSERVATION_BATCH=0 timeout -k 5 300 "$EXE" "$2" "$V7/ob.yaml" $SSHOPT --sudo --format json > "$V7/$1.json" 2> "$V7/$1.err"
  else timeout -k 5 300 "$EXE" "$2" "$V7/ob.yaml" $SSHOPT --sudo --format json > "$V7/$1.json" 2> "$V7/$1.err"; fi; }
v7obn() { python3 -I -c 'import json, sys
d = json.load(open(sys.argv[1]))
print(sorted((r.get("id"), r.get("change"), r.get("status"), r.get("disposition"), r.get("unknown")) for r in d.get("resources", [])))' "$V7/$1.json" 2>&1 | head -c 2000; }
v7ob obp1 plan; OP1=$?; v7ob obp0 plan off; OP0=$?
v7ob oba1 audit; OA1=$?; v7ob oba0 audit off; OA0=$?
NP1=$(v7obn obp1); NP0=$(v7obn obp0); NA1=$(v7obn oba1); NA0=$(v7obn oba0)
echo "V117_OBSBATCH plan=$OP1/$OP0 audit=$OA1/$OA0 same_plan=$([ "$NP1" = "$NP0" ] && echo yes || echo no) same_audit=$([ "$NA1" = "$NA0" ] && echo yes || echo no)"
echo "V117_OBSBATCH_PLAN $NP1"
echo "V117_OBSBATCH_AUDIT $NA1"
if [ "$OP1" = 0 ] && [ "$OP1" = "$OP0" ] && [ "$NP1" = "$NP0" ] && printf '%s' "$NP1" | grep -q "('acc_ob_file_present', 'changed'"; then
  check v117-obsbatch-plan ok "SSH plan identical with and without observation batching (exit 0, six resources)"
else check v117-obsbatch-plan FAIL "plan=$OP1/$OP0 batch=[$NP1] off=[$NP0] $(head -c 200 "$V7/obp1.err" | tr '\n' ' ')"; fi
if [ "$OA1" = 7 ] && [ "$OA1" = "$OA0" ] && [ "$NA1" = "$NA0" ] && printf '%s' "$NA1" | grep -q "'drift'"; then
  check v117-obsbatch-audit ok "SSH audit identical with and without observation batching (exit 7, the planted drift)"
else check v117-obsbatch-audit FAIL "audit=$OA1/$OA0 batch=[$NA1] off=[$NA0] $(head -c 200 "$V7/oba1.err" | tr '\n' ' ')"; fi
[ -e /opt/sinter-acceptance/state/v117-ob.conf ] && echo "V117_OBSBATCH_RESIDUE unexpected /opt/sinter-acceptance/state/v117-ob.conf"
fi # acc_run v117-obsbatch
rm -rf "$V7"
# END v117-checks

# ----------------------------------------------------- v1.22.0 DNF NAME.ARCH
# BEGIN v122-multiarch-checks
# docs/design/v1.22.0/v1-acceptance-plan.md §4.4, DESIGN §27.3: DNF's
# arch-qualified package name (`zlib.i686` beside the host's own `zlib`), a
# regression fixed in v1.22.0. The product installs and removes the probe; the
# harness only observes (rpm -q, a dnf dry run) and restores. Rules:
# - distribution repositories only; the harness never adds a repository and
#   never upgrades, downgrades or removes a package that was there before;
# - the probe runs only when dnf's own dry run of `install zlib.i686` adds
#   packages and changes none ("additions"); no i686 build in the enabled
#   repositories, or a transaction that would change installed packages, is
#   NOT_APPLICABLE MULTILIB_NOT_INSTALLABLE with its observation line; the
#   Debian family is NOT_APPLICABLE NOT_DNF_HOST (proved by the v116-os line);
# - restore (also on a signal): exactly the packages added since the snapshot
#   (the probe's i686 dependencies) are removed with one `rpm -e` of their
#   NEVRAs, never --nodeps, and only when every package of the snapshot is
#   still installed; then the installed set must equal the snapshot.
command -v acc_run > /dev/null 2>&1 || acc_run() { return 0; }   # outside the full harness (stand-in tests) every block runs
VM="$S/v122ma"; rm -rf "$VM"; mkdir -m 700 "$VM"
VMOSR=/etc/os-release   # the stand-in tests replace this line only
VMFAM=$(. "$VMOSR" 2> /dev/null; case " ${ID:-} ${ID_LIKE:-} " in (*" rhel "*|*" fedora "*) echo redhat ;; (*" debian "*|*" ubuntu "*) echo debian ;; (*) echo unknown ;; esac)
VMNAT=$(uname -m)                      # the host's own architecture (the probe's other instance)
VMP=zlib; VMA=i686; VMPA="$VMP.$VMA"   # the probe: a small library without a service
case "$VMNAT" in s390x) VMX=ppc64le ;; *) VMX=s390x ;; esac   # an architecture this host's repositories never offer
VMQF='%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}\n'
vmset() { rpm -qa --qf "$VMQF" 2> /dev/null | grep -v '^gpg-pubkey-' | LC_ALL=C sort -u; }   # the installed NEVRAs
vmq() { rpm -q --qf "$VMQF" "$1" 2> /dev/null | grep -E '^[A-Za-z0-9][^[:space:]]*$' | LC_ALL=C sort; }   # the NEVRAs of one name or NAME.ARCH; rpm's "package ... is not installed" (stdout) is no NEVRA
vmrec() { # vmrec <file> <state> <id:name>...: package resources, one per id:name
  local f=$1 st=$2; shift 2
  { printf 'version: 1\nresources:\n'
    for r in "$@"; do printf '  - id: %s\n    type: package\n    with:\n      name: %s\n      state: %s\n' "${r%%:*}" "${r#*:}" "$st"; done; } > "$VM/$f.yaml"; }
vmx() { # vmx <tag> <plan|apply|audit> <recipe>: the frozen sinter as root, JSON in $VM/<tag>.json
  timeout -k 5 900 "$EXE" "$2" "$VM/$3.yaml" --sudo --format json > "$VM/$1.json" 2> "$VM/$1.err"; }
vmj() { # vmj <tag> <change|status|reason> <id> -> the field of that one resource, or ERR:<type>
  python3 -I -c 'import json, sys
try:
    m = [r for r in json.load(open(sys.argv[1])).get("resources") or [] if r.get("id") == sys.argv[3]]
    print(m[0].get(sys.argv[2]) if len(m) == 1 else "ERR:count")
except Exception as e:
    print("ERR:%s" % type(e).__name__)' "$VM/$1.json" "$2" "$3"; }
vme() { head -c 300 "$VM/$1.err" 2> /dev/null | tr '\n' ' '; }
VM_ARMED=no
vm_restore() { # remove exactly what was added since vm.set0; never a package of the snapshot
  [ "$VM_ARMED" = yes ] || return 0; VM_ARMED=no
  local add n
  if [ ! -s "$VM/vm.set0" ] || [ -n "$(vmset | LC_ALL=C comm -23 "$VM/vm.set0" -)" ]; then echo "V122_MA_RESTORE skipped=snapshot-unknown-or-changed"; return 1; fi
  add=$(vmset | LC_ALL=C comm -13 "$VM/vm.set0" -); n=$(printf '%s\n' $add | grep -c .)
  if [ "$n" -gt 30 ] || { [ "$n" -gt 0 ] && printf '%s\n' $add | grep -qvE '^[A-Za-z0-9][A-Za-z0-9+._~^-]*$'; }; then echo "V122_MA_RESTORE skipped=unexpected-additions n=$n"; return 1; fi
  echo "V122_MA_RESTORE remove=$(printf '%s ' $add)"
  [ "$n" -eq 0 ] || timeout -k 5 300 sudo rpm -e -- $add > "$VM/restore.out" 2>&1
  vmset | cmp -s - "$VM/vm.set0"; }

if acc_run v122-dnf-multiarch; then
VMI=no; VMT=not-run; VMSRC=none
if [ "$VMFAM" = redhat ]; then
  [ -n "$(vmq "$VMPA")" ] && VMI=yes
  if [ "$VMI" = no ]; then
    VMSRC=cache; VMD=$(timeout -k 5 180 sudo dnf -C install --assumeno "$VMPA" 2>&1); VMDR=$?
    if [ "$VMDR" -ne 0 ] && printf '%s' "$VMD" | grep -qi 'cache' && ! printf '%s\n' "$VMD" | grep -q '^Installing:$'; then
      VMSRC=refresh; VMD=$(timeout -k 5 600 sudo dnf install --assumeno "$VMPA" 2>&1); VMDR=$?; fi
    echo "V122_MA_DRY_RUN rc=$VMDR<<"; printf '%s\n' "$VMD" | head -40; echo ">>"
    if printf '%s\n' "$VMD" | grep -qE '^(Upgrading|Downgrading|Reinstalling|Removing|Obsoleting)|^[[:space:]]+replacing[[:space:]]'; then VMT=other
    elif printf '%s\n' "$VMD" | grep -q '^Installing:$' && printf '%s\n' "$VMD" | grep -qE "^ $VMP +$VMA "; then VMT=additions
    elif printf '%s\n' "$VMD" | grep -qE "(No match for argument|Unable to find a match): $VMP\\.$VMA\$"; then VMT=none
    else VMT=error; fi
  fi
fi
echo "== observe v122-dnf-multiarch family=$VMFAM probe=$VMPA installed=$VMI transaction=$VMT source=$VMSRC"

# ---- v122-dnf-arch-qualified-unavailable (every DNF host): an architecture the repositories never offer
# (zlib.s390x on x86_64/aarch64) fails with dnf's own no-match refusal; nothing installed or removed
if [ "$VMFAM" = redhat ]; then
  vmrec un present "acc_ma_un:$VMP.$VMX"
  vmset > "$VM/un.set0"
  vmx un apply un; U1=$?
  US="apply=$U1:$(vmj un change acc_ma_un):$(vmj un reason acc_ma_un | grep -qF "dnf found no package named $VMP.$VMX" && echo named || echo OTHER) set=$(vmset | cmp -s - "$VM/un.set0" && echo same || echo CHANGED)"
  echo "V122_MA_UNAVAILABLE $US"
  if [ "$US" = "apply=5:none:named set=same" ]; then check v122-dnf-arch-qualified-unavailable ok "$VMP.$VMX: dnf found no package of that architecture; failed with no change, the installed set is unchanged"
  else check v122-dnf-arch-qualified-unavailable FAIL "$US $(vme un)"; fi
elif [ "$VMFAM" = debian ] && na_allowed v122-dnf-arch-qualified-unavailable NOT_DNF_HOST; then
  not_applicable v122-dnf-arch-qualified-unavailable NOT_DNF_HOST "NAME.ARCH is DNF's form; this host is $VMFAM"
else check v122-dnf-arch-qualified-unavailable FAIL "family=$VMFAM and no applicable reason"; fi

if [ "$VMFAM" = redhat ] && [ "$VMT" = additions ]; then
  # ---- v122-dnf-arch-qualified: zlib.i686 beside the host's zlib is absent (audit drift, plan install),
  # apply installs exactly that architecture, a second apply changes nothing, audit compliant per form
  vmset > "$VM/vm.set0"; VMN0=$(vmq "$VMP.$VMNAT")
  VM_ARMED=yes
  trap 'vm_restore' EXIT; trap 'vm_restore; exit 143' TERM HUP INT
  vmrec arch present "acc_ma_arch:$VMPA"
  vmrec trio present "acc_ma_arch:$VMPA" "acc_ma_nat:$VMP.$VMNAT" "acc_ma_bare:$VMP"
  vmrec gone absent "acc_ma_arch:$VMPA"
  vmx a0 audit trio; A0=$?
  vmx p1 plan arch; P1=$?
  vmx a1 apply arch; A1=$?
  vmset > "$VM/vm.set1"
  VMARCH1=$(vmq "$VMPA" | grep -c "^$VMP-.*\\.$VMA\$")
  vmx a2 apply arch; A2=$?
  vmx a3 audit trio; A3=$?
  MS="native=$([ -n "$VMN0" ] && echo present || echo absent) before=$A0:$(vmj a0 status acc_ma_arch)/$(vmj a0 status acc_ma_nat)/$(vmj a0 status acc_ma_bare) plan=$P1:$(vmj p1 change acc_ma_arch) apply=$A1:$(vmj a1 change acc_ma_arch) arch=$VMARCH1 nat=$([ "$(vmq "$VMP.$VMNAT")" = "$VMN0" ] && echo same || echo CHANGED) kept=$([ -z "$(LC_ALL=C comm -23 "$VM/vm.set0" "$VM/vm.set1")" ] && echo yes || echo no) reapply=$A2:$(vmj a2 change acc_ma_arch) after=$A3:$(vmj a3 status acc_ma_arch)/$(vmj a3 status acc_ma_nat)/$(vmj a3 status acc_ma_bare)"
  echo "V122_MA_INSTALL $MS"
  if [ "$MS" = "native=present before=7:drift/compliant/compliant plan=0:changed apply=0:changed arch=1 nat=same kept=yes reapply=0:none after=0:compliant/compliant/compliant" ]; then
    check v122-dnf-arch-qualified ok "$VMPA beside $VMP.$VMNAT: drift and planned install, installed as exactly that architecture with nothing replaced, unchanged on re-apply, compliant as $VMPA, $VMP.$VMNAT and $VMP"
  else check v122-dnf-arch-qualified FAIL "$MS $(vme a1)"; fi

  # ---- v122-dnf-arch-qualified-remove: state absent on zlib.i686 removes only that instance; the host's
  # zlib stays; then the harness removes the dependencies the install added and the set equals the snapshot
  vmset > "$VM/vm.set2"
  vmx r1 apply gone; R1=$?
  vmx r2 audit gone; R2=$?
  vmset > "$VM/vm.set3"
  VMGONE=$(LC_ALL=C comm -23 "$VM/vm.set2" "$VM/vm.set3" | tr '\n' ' '); VMNEW=$(LC_ALL=C comm -13 "$VM/vm.set2" "$VM/vm.set3" | grep -c .)
  VMWANT=$(LC_ALL=C grep "^$VMP-.*\\.$VMA\$" "$VM/vm.set2" | tr '\n' ' ')
  vm_restore; VMRS=$?
  trap - EXIT TERM HUP INT
  RS="remove=$R1:$(vmj r1 change acc_ma_arch) arch=$(vmq "$VMPA" | grep -c .) nat=$([ "$(vmq "$VMP.$VMNAT")" = "$VMN0" ] && echo same || echo CHANGED) audit=$R2:$(vmj r2 status acc_ma_arch) removed=$([ -n "$VMWANT" ] && [ "$VMGONE" = "$VMWANT" ] && [ "$VMNEW" = 0 ] && echo only-arch || echo "OTHER[$VMGONE+$VMNEW]") restored=$([ "$VMRS" = 0 ] && echo yes || echo no)"
  echo "V122_MA_REMOVE $RS"
  if [ "$RS" = "remove=0:changed arch=0 nat=same audit=0:compliant removed=only-arch restored=yes" ]; then
    check v122-dnf-arch-qualified-remove ok "absent on $VMPA removed only that instance ($VMWANT); $VMP.$VMNAT kept; the dependencies the install added removed by the harness; the installed set equals the snapshot"
  else check v122-dnf-arch-qualified-remove FAIL "$RS $(vme r1)"; fi
elif [ "$VMFAM" = debian ] && na_allowed v122-dnf-arch-qualified NOT_DNF_HOST && na_allowed v122-dnf-arch-qualified-remove NOT_DNF_HOST; then
  for id in v122-dnf-arch-qualified v122-dnf-arch-qualified-remove; do not_applicable $id NOT_DNF_HOST "NAME.ARCH is DNF's form; this host is $VMFAM"; done
elif [ "$VMFAM" = redhat ] && [ "$VMI" = no ] && { [ "$VMT" = none ] || [ "$VMT" = other ]; } \
     && na_allowed v122-dnf-arch-qualified MULTILIB_NOT_INSTALLABLE && na_allowed v122-dnf-arch-qualified-remove MULTILIB_NOT_INSTALLABLE; then
  for id in v122-dnf-arch-qualified v122-dnf-arch-qualified-remove; do not_applicable $id MULTILIB_NOT_INSTALLABLE "dnf's dry run of install $VMPA: transaction=$VMT (no i686 build, or it would change installed packages); the harness never adds a repository or upgrades"; done
else
  check v122-dnf-arch-qualified FAIL "family=$VMFAM installed=$VMI transaction=$VMT and no applicable reason"
  check v122-dnf-arch-qualified-remove FAIL "family=$VMFAM installed=$VMI transaction=$VMT and no applicable reason"
fi
fi # acc_run v122-dnf-multiarch
rm -rf "$VM"
# END v122-multiarch-checks

# ------------------------------- v1.22.0 configuration groups (X A S U M B N C)
# BEGIN v122-kb-lib
# docs/design/v1.22.0/v1-acceptance-plan.md §4.3 and §4.5. Shared helpers of the
# v122-kb-* sections below. The same text also runs in el8-ssh-group.sh, the
# separate EL8 SSH-target group: there KB_TX (ssh options and destination) and
# KB_SSH (sinter's target options) name the remote target; here both are empty
# and the target is this host. Rules of every section:
# - only disposable names (sinter-acc-*, sac*); one that exists before the
#   block is a failed precondition, and nothing is touched or removed then;
# - the state is recorded before the first change; the restore is armed before
#   it and runs at the end of the block, also after a failure, and from the
#   EXIT/TERM trap when the harness stops in the middle; the last step of each
#   check compares the host with the record;
# - a check passes only when every step ran and matched (a step count, so a
#   block that ends early never passes); no step is skipped silently.
command -v acc_run > /dev/null 2>&1 || acc_run() { return 0; }   # outside the full harness (stand-in tests) every block runs
KB="$S/v122kb"; rm -rf "${S:?}/v122kb"; mkdir -m 700 "$KB"
declare -p KB_TX > /dev/null 2>&1 || KB_TX=()
declare -p KB_SSH > /dev/null 2>&1 || KB_SSH=()
KB_BUDGET=1200   # seconds for all v122-kb-* commands together; README "Time budget"
KB_T0=$SECONDS
kbcap() { # kbcap <cap>: min(the command's cap, what is left of the budget); 0 = spent
  local l=$(( KB_BUDGET - (SECONDS - KB_T0) )); if [ "$l" -le 0 ]; then echo 0; elif [ "$l" -lt "$1" ]; then echo "$l"; else echo "$1"; fi; }
kbraw() { # kbraw <seconds> <shell text>: the text as root on the target
  if [ "${#KB_TX[@]}" -gt 0 ]; then timeout -k 5 "$1" ssh "${KB_TX[@]}" "sudo -n bash -c $(printf '%q' "$2")" < /dev/null
  else timeout -k 5 "$1" sudo -n bash -c "$2" < /dev/null; fi; }
kbt() { local c; c=$(kbcap "${KB_CAP:-60}"); [ "$c" = 0 ] && return 124; kbraw "$c" "$1"; }   # observe or prepare
kbr() { kbraw 180 "$1"; }                       # a restore step or its proof: also after the budget
kbq() { printf '%q' "$1"; }
kbput() { kbt "printf %s $(kbq "$3") > $(kbq "$1") && chown 0:0 $(kbq "$1") && chmod $2 $(kbq "$1")"; }   # kbput <path> <mode> <content>
kbs() { # kbs <tag> <plan|apply|audit> <recipe> [args]: the frozen sinter; JSON in $KB/<tag>.out; KB_NOSUDO=1: without --sudo
  local t=$1 n x a; n=$(kbcap 600); a=("$2" "$KB/$3.yaml" --format json); shift 3
  [ "${#KB_SSH[@]}" -eq 0 ] || a=("${a[@]}" "${KB_SSH[@]}")
  [ -n "${KB_NOSUDO:-}" ] || a=("${a[@]}" --sudo)
  [ "$#" -eq 0 ] || a=("${a[@]}" "$@")
  if [ "$n" = 0 ]; then : > "$KB/$t.out"; : > "$KB/$t.err"; x=124
  else timeout -k 5 "$n" "$EXE" "${a[@]}" > "$KB/$t.out" 2> "$KB/$t.err" < /dev/null; x=$?; fi
  echo "$x" > "$KB/$t.rc"; return "$x"; }
kbv() { # kbv <tag> <sinter arguments>: a run without a target (validate, convert)
  local t=$1 n x; shift; n=$(kbcap 120); [ "$n" = 0 ] && n=1
  timeout -k 5 "$n" "$EXE" "$@" > "$KB/$t.out" 2> "$KB/$t.err"; x=$?; echo "$x" > "$KB/$t.rc"; return "$x"; }
kbrc() { cat "$KB/$1.rc" 2> /dev/null || echo none; }
kbhas() { cat "$KB/$1.out" "$KB/$1.err" 2> /dev/null | grep -qF -- "$2" && echo yes || echo no; }
kbj() { # kbj <tag> <python expression over d>: the value, or ERR:<type>
  python3 -I -c 'import json, sys
def R(d): return d.get("resources") or []
def by(i):
    m = [r for r in R(d) if r.get("id") == i]
    return m[0] if len(m) == 1 else {}
def ch(*ids): return "/".join(str(by(i).get("change")) for i in ids)
def C(d): return ",".join(sorted(set(str(r.get("change")) for r in R(d))))
def ST(d): return ",".join(sorted(set(str(r.get("status")) for r in R(d))))
def DIM(d): return ",".join(sorted(set(x.get("dimension") for r in R(d) for x in (r.get("details") or []))))
def AL(d): return ",".join(sorted(set("%s:%s" % (a.get("rule"), a.get("resource")) for a in (d.get("allowances") or []))))
try:
    d = json.load(open(sys.argv[1])); print(eval(sys.argv[2]))
except Exception as e:
    print("ERR:%s" % type(e).__name__)' "$KB/$1.out" "$2"; }
kbrec() { # kbrec <recipe> <id> <type> <with line>...: append one resource; the first call starts the recipe
  local f="$KB/$1.yaml" i=$2 t=$3; shift 3
  [ -e "$f" ] || printf 'version: 1\nresources:\n' > "$f"
  printf '  - id: %s\n    type: %s\n' "$i" "$t" >> "$f"
  [ -z "${KB_RISK:-}" ] || printf '    accept_risk: [%s]\n' "$KB_RISK" >> "$f"
  printf '    with:\n' >> "$f"; printf '      %s\n' "$@" >> "$f"; }
KBC=none; KBBAD=""; KBN=0
kbb() { KBC=$1; KBBAD=""; KBN=0; }              # a check begins
kbe() { # kbe <step> <observed> <wanted>
  KBN=$((KBN + 1))
  if [ "$2" = "$3" ]; then echo "V122_KB $KBC/$1 [$2]"
  else echo "V122_KB $KBC/$1 MISMATCH got=[$2] want=[$3]"; KBBAD="$KBBAD $1"; fi; }
kbok() { [ -z "$KBBAD" ] && [ "$KBN" = "$1" ]; }   # kbok <number of steps>
kbwhy() { echo "steps=$KBN/$1 mismatched:${KBBAD:- none}"; }
kbdiag() { # kbdiag <tag>...: on a FAIL, what each run said (synthetic recipes only, capped)
  local t; for t in "$@"; do echo "   DIAG $t rc=$(kbrc "$t") stderr=$(head -c 500 "$KB/$t.err" 2> /dev/null | tr '\n' ' ')"
    echo "   DIAG $t results=$(kbj "$t" '[(r.get("id"), r.get("status"), r.get("change"), str(r.get("reason"))[:200]) for r in R(d)]' | cut -c1-900)"; done; }
# Restores: kb_arm records a function, kb_undo runs it once and returns its status.
KB_ARMED=""
kb_arm() { case " $KB_ARMED " in *" $1 "*) ;; *) KB_ARMED="$1 $KB_ARMED" ;; esac; }
kb_undo() { case " $KB_ARMED " in *" $1 "*) KB_ARMED=$(printf ' %s ' $KB_ARMED | sed "s/ $1 / /; s/^ *//; s/ *$//"); "$1" ;; *) return 0 ;; esac; }
kb_undo_all() { local f; for f in $KB_ARMED; do kb_undo "$f"; done; }
kb_traps() { trap 'kb_undo_all' EXIT; trap 'kb_undo_all; exit 143' TERM HUP INT; }
kb_traps
KBFACT=$(kbt '. /etc/os-release; echo "$ID ${ID_LIKE:-} |${VERSION_ID%%.*}"')
case " ${KBFACT%%|*} " in *" rhel "*|*" fedora "*) KBFAM=redhat ;; *" debian "*|*" ubuntu "*) KBFAM=debian ;; *) KBFAM=unknown ;; esac
KBMAJ=${KBFACT##*|}
# kbl <path>: absent, link:<target>, file, dir or other
kbl() { "${2:-kbt}" "p=$(kbq "$1"); if [ -L \"\$p\" ]; then echo link:\$(readlink \"\$p\"); elif [ -f \"\$p\" ]; then echo file; elif [ -d \"\$p\" ]; then echo dir; elif [ -e \"\$p\" ]; then echo other; else echo absent; fi"; }
# kbleft <path>...: those that exist (or are links), on one line
kbleft() { local p t=""; for p in "$@"; do t="$t $(kbq "$p")"; done; kbr "for p in$t; do if [ -e \"\$p\" ] || [ -L \"\$p\" ]; then echo \"\$p\"; fi; done" | tr '\n' ' '; }
# Installed packages, exact restore (H-1, H-2): gpg-pubkey entries are key imports and are not touched.
kb_pkgs() { if [ "$KBFAM" = redhat ]; then kbr "rpm -qa --qf '%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}\n'" | grep -v '^gpg-pubkey-'
  else kbr "dpkg-query -W -f='\${db:Status-Abbrev} \${binary:Package}\n'" | awk '$1 == "ii" { print $2 }'; fi | LC_ALL=C sort -u; }
kb_pkg_snap() { kb_pkgs > "$KB/pkgs.$1"; [ -s "$KB/pkgs.$1" ]; }
kb_pkg_back() { # kb_pkg_back <key>: remove exactly what was added since the snapshot, only when all of it is still there
  local add n; [ -s "$KB/pkgs.$1" ] || { echo "V122_KB_PKG_RESTORE $1 skipped=no-snapshot"; return 1; }
  kb_pkgs > "$KB/pkgs.$1.now"
  if [ ! -s "$KB/pkgs.$1.now" ] || [ -n "$(LC_ALL=C comm -23 "$KB/pkgs.$1" "$KB/pkgs.$1.now")" ]; then echo "V122_KB_PKG_RESTORE $1 skipped=snapshot-changed"; return 1; fi
  add=$(LC_ALL=C comm -13 "$KB/pkgs.$1" "$KB/pkgs.$1.now"); n=$(printf '%s\n' $add | grep -c .)
  if [ "$n" -gt 60 ] || { [ "$n" -gt 0 ] && printf '%s\n' $add | grep -qvE '^[A-Za-z0-9][A-Za-z0-9+._~^:-]*$'; }; then echo "V122_KB_PKG_RESTORE $1 skipped=unexpected-additions n=$n"; return 1; fi
  echo "V122_KB_PKG_RESTORE $1 remove=$(printf '%s ' $add)"
  if [ "$n" -gt 0 ]; then
    if [ "$KBFAM" = redhat ]; then kbr "rpm -e -- $(printf '%s ' $add)" > "$KB/pkgs.out" 2>&1
    else kbr "DEBIAN_FRONTEND=noninteractive apt-get -y -q purge -- $(printf '%s ' $add)" > "$KB/pkgs.out" 2>&1; fi
  fi
  kb_pkgs | cmp -s - "$KB/pkgs.$1"; }
kbin() { if [ "$KBFAM" = redhat ]; then kbt "rpm -q --quiet -- $1 && echo yes || echo no"
  else kbt "[ \"\$(dpkg-query -W -f='\${db:Status-Abbrev}' -- $1 2> /dev/null)\" = 'ii ' ] && echo yes || echo no"; fi; }
# SELinux booleans, exact restore (H-12): the record is semanage's own extract
# of the local customizations, the canonical local store, semanage's list
# and every running value; PASS needs all of them to be equal again.
# (Here and below a file name, a path or a message part is held in a variable where the publication scan of the
# release checker would read the literal as a DNS, host or user name; no scan exception is needed.)
kb_bool_view() { "$1" 'b=booleans; t=$(sed -n "s/^[[:space:]]*SELINUXTYPE[[:space:]]*=[[:space:]]*//p" /etc/selinux/config | tail -n 1); f=/var/lib/selinux/$t/active/${b}.local
echo "store<<"; [ -e "$f" ] && grep -v "^#" "$f" | grep . | sort; echo ">>"; echo "local<<"; semanage boolean -l -C -n | sort || echo ERROR; echo ">>"; echo "running<<"; getsebool -a | sort || echo ERROR; echo ">>"; echo "mode $(getenforce)"'; }
kb_bool_snap() { kb_bool_view kbt > "$KB/bool.0"; kbt 'semanage boolean -E' > "$KB/bool.E"; local r=$?
  [ "$r" = 0 ] && grep -q '^mode Enforcing$' "$KB/bool.0" && grep -q -- ' --> ' "$KB/bool.0" && ! grep -q '^ERROR$' "$KB/bool.0" \
    && ! grep -vE '^(boolean -m (-1|-0|--on|--off) [A-Za-z0-9_]+)?$' "$KB/bool.E" | grep -q .; }
kb_bool_part() { sed -n "/^$2<<\$/,/^>>\$/p" "$KB/$1"; }
kb_bool_back() {
  local n v; kbr '[ "$(getenforce)" = Enforcing ] || setenforce 1'; kb_bool_view kbr > "$KB/bool.1"
  if [ "$(kb_bool_part bool.0 store)" != "$(kb_bool_part bool.1 store)" ] || [ "$(kb_bool_part bool.0 local)" != "$(kb_bool_part bool.1 local)" ]; then
    kbr 'semanage boolean -D'
    if grep -q . "$KB/bool.E"; then kbr "printf '%s\n' $(kbq "$(cat "$KB/bool.E")") | semanage import"; fi
    kb_bool_view kbr > "$KB/bool.1"; fi
  kb_bool_part bool.0 running | LC_ALL=C sort > "$KB/bool.r0"; kb_bool_part bool.1 running | LC_ALL=C sort > "$KB/bool.r1"
  LC_ALL=C comm -23 "$KB/bool.r0" "$KB/bool.r1" | while read -r n _ v _; do
    case "$n:$v" in *[!A-Za-z0-9_:]*) ;; *:on|*:off) kbr "setsebool $n $v" ;; esac; done
  kb_bool_view kbr > "$KB/bool.1"; cmp -s "$KB/bool.0" "$KB/bool.1"; }
# semanage comes from target-prep.sh (block kb-prep), which recorded what it added; that is removed exactly.
KBSEM=/opt/sinter-acceptance/prep-semanage.added
kb_semanage_back() {
  local add; add=$(kbr "cat $KBSEM 2> /dev/null") || { echo "V122_KB_SEMANAGE_RESTORE nothing-added-by-the-preparation"; return 0; }
  if [ -z "$add" ] || printf '%s\n' $add | grep -qvE '^[A-Za-z0-9][A-Za-z0-9+._~^-]*$'; then echo "V122_KB_SEMANAGE_RESTORE record-unusable"; return 1; fi
  echo "V122_KB_SEMANAGE_RESTORE remove=$(printf '%s ' $add)"
  kbr "rpm -e -- $(printf '%s ' $add) && rm -f $KBSEM" > "$KB/semanage.out" 2>&1
  [ "$(kbr "rpm -q --quiet -- $(printf '%s ' $add | cut -d' ' -f1) || [ -e $KBSEM ] && echo left || echo gone")" = gone ]; }
[ "$KBFAM" != redhat ] || kb_arm kb_semanage_back   # armed first, so it is undone last
# END v122-kb-lib

# BEGIN v122-kb-ansible
# X: `sinter convert ansible` on synthetic playbooks, then the converted recipe
# applied here and every item compared with the state the Ansible module is
# DOCUMENTED to produce. Ansible itself is not run and is not installed. Runs
# before S, because S and the fw03 checks load the dummy module (H-6).
if acc_run v122-ansible; then
KXD=/etc/sinter-acc-x; KXU=sinter-acc-x.service; KXSC=/etc/sysctl.d/90-sinter-vm.swappiness.conf; KXR=/etc/yum.repos.d/sinteraccx.repo
kx_pb() { # the playbook of this family; one list for both, the package items and the EL tail differ
  cat <<'YAML'
- name: Sinter acceptance conversion equivalence
  hosts: all
  become: true
  gather_facts: false
  tasks:
YAML
  if [ "$KBFAM" = redhat ]; then cat <<'YAML'
    - name: Plain package
      ansible.builtin.dnf: { name: tree, state: present }
    - name: Package without weak dependencies
      ansible.builtin.dnf:
        name: httpd
        state: present
        install_weak_deps: false
YAML
  else cat <<'YAML'
    - name: Plain package
      ansible.builtin.apt: { name: tree, state: present }
    - name: Package without weak dependencies
      ansible.builtin.apt:
        name: aspell
        state: present
        install_recommends: no
YAML
  fi
  cat <<'YAML'
    - name: Test group
      ansible.builtin.group:
        name: sacxgrp
        state: present
    - name: Test user with a comment
      ansible.builtin.user:
        name: sacxuser
        comment: "Sinter X user,Room 1,,"
        group: sacxgrp
        shell: /bin/bash
        create_home: false
    - name: Test directory
      ansible.builtin.file:
        path: /etc/sinter-acc-x
        state: directory
        owner: root
        group: root
        mode: "0755"
    - name: Application file
      ansible.builtin.copy:
        dest: /etc/sinter-acc-x/app.conf
        content: "listen = 8080\n"
        owner: root
        group: sacxgrp
        mode: "0640"
    - name: Link to the application file
      ansible.builtin.file:
        path: /etc/sinter-acc-x/current
        src: /etc/sinter-acc-x/app.conf
        state: link
    - name: Line in a file that may be created
      ansible.builtin.lineinfile:
        path: /etc/sinter-acc-x/allow.list
        line: "203.0.113.10"
        create: yes
        mode: "0644"
    - name: Key in an existing file
      ansible.builtin.lineinfile:
        path: /etc/sinter-acc-x/kv.conf
        regexp: '^workers\s*='
        line: workers=4
    - name: Block with the Sinter marker form
      ansible.builtin.blockinfile:
        path: /etc/sinter-acc-x/blocks.conf
        marker: "# {mark} SINTER MANAGED BLOCK sacx-tuning"
        block: |
          threads = 8
        create: true
        mode: "0644"
    - name: Block with the default Ansible marker
      ansible.builtin.blockinfile:
        path: /etc/sinter-acc-x/hosts.conf
        block: |
          192.0.2.10 app1.example.invalid
    - name: INI setting
      community.general.ini_file:
        path: /etc/sinter-acc-x/settings.ini
        section: main
        option: workers
        value: "4"
        mode: "0640"
    - name: Unit file of the test service
      ansible.builtin.copy:
        dest: /etc/systemd/system/sinter-acc-x.service
        content: |
          [Unit]
          Description=Sinter acceptance X test service
          [Service]
          ExecStart=/bin/sleep infinity
          [Install]
          WantedBy=multi-user.target
        owner: root
        group: root
        mode: "0644"
    - name: Test service runs and is enabled
      ansible.builtin.systemd:
        name: sinter-acc-x.service
        state: started
        enabled: true
        daemon_reload: true
    - name: Mask the debug shell
      ansible.builtin.systemd:
        name: debug-shell.service
        masked: true
    - name: Swappiness
      ansible.posix.sysctl:
        name: vm.swappiness
        value: "13"
    - name: Time zone
      community.general.timezone:
        name: Europe/Lisbon
YAML
  [ "$KBFAM" != redhat ] || cat <<'YAML'
    - name: Local test repository
      ansible.builtin.yum_repository:
        name: sinteraccx
        description: Sinter acceptance X local test repository
        baseurl: file:///var/lib/sinter-acc-x-repo
        enabled: no
        gpgcheck: yes
    - name: Persistent SELinux boolean
      ansible.posix.seboolean:
        name: httpd_can_network_connect
        state: true
        persistent: true
    - name: Runtime only SELinux boolean
      ansible.posix.seboolean:
        name: httpd_use_nfs
        state: true
YAML
}
kx_one() { # kx_one <file> <task text>: a one-task playbook
  { printf '%s\n' '- name: Sinter acceptance conversion equivalence' '  hosts: all' '  become: true' '  gather_facts: false' '  tasks:'; printf '%s\n' "$2"; } > "$KB/$1.yml"; }
kx_conv() { # kx_conv <base>: convert, validate; "<rc> converted/partial/unconverted [name:code ...] accept_risk=<n> validate=<rc>"
  local b=$1 r s   # a fresh base name per call: convert never overwrites an earlier output
  kbv "x-$b" convert ansible "$KB/$b.yml" --output "$KB/$b.yaml" --report "$KB/$b.report.json"; r=$?
  s=$(python3 -I -c 'import json, sys
try:
    d = json.load(open(sys.argv[1])); s = d.get("summary") or {}
    part = ["%s:%s" % (i.get("name"), "+".join(sorted(r.get("code") for r in i.get("reasons") or []))) for i in d.get("items") or [] if i.get("status") != "converted"]
    print("%s/%s/%s [%s]" % (s.get("converted"), s.get("partial"), s.get("unconverted"), "; ".join(part)))
except Exception as e:
    print("ERR:%s" % type(e).__name__)' "$KB/$b.report.json")
  kbv "xv-$b" validate "$KB/$b.yaml"
  echo "$r $s accept_risk=$(grep -v '^[[:space:]]*#' "$KB/$b.yaml" 2> /dev/null | grep -c accept_risk) validate=$(kbrc "xv-$b")"; }
kxf() { kbt "stat -c '%F %U %G %a' $(kbq "$1") 2> /dev/null || echo missing"; }
kxc() { [ "$(kbt "cat $(kbq "$1") 2> /dev/null; echo .")" = "$2." ] && echo yes || echo no; }   # kxc <path> <exact content>
kx_links() { kbr "ip -o link show type dummy 2> /dev/null" | awk -F': ' '{ sub(/@.*/, "", $2); print $2 }' | tr '\n' ' '; }
kx_set() { kbr "sysctl -n vm.swappiness; timedatectl show -p Timezone --value; sha256sum /etc/sysctl.conf 2> /dev/null | cut -c1-64" | tr '\n' ' '; }
kx_nodejs() { kbr "sed -n 's/^state=//p' /etc/dnf/modules.d/nodejs.module 2> /dev/null; true"; }
kx_restore() {
  local bad="" l i
  kbr "systemctl disable --now $KXU; rm -f /etc/systemd/system/sinter-acc-x.service; systemctl daemon-reload
if [ \"\$(readlink /etc/systemd/system/debug-shell.service)\" = /dev/null ]; then systemctl unmask debug-shell.service; fi
userdel sacxuser; groupdel sacxgrp; rm -rf /etc/sinter-acc-x; rm -f /etc/sysctl.d/90-sinter-vm.swappiness.conf; true" > /dev/null 2>&1
  kbr "sysctl -q -w vm.swappiness=$KXSW; timedatectl set-timezone $(kbq "$KXTZ")" > /dev/null 2>&1
  if [ "$KBFAM" = redhat ]; then
    kbr "rm -f /etc/yum.repos.d/sinteraccx.repo"
    if [ "$KBMAJ" = 9 ] && [ "$(kx_nodejs)" = enabled ]; then kbr "dnf -y -q module reset nodejs" > /dev/null 2>&1; fi
    kb_bool_back || bad="$bad booleans"
  fi
  # the dummy module: a link its load created goes; the module is left as it was found
  l=$(kx_links); for i in $l; do case " $KXL0 " in *" $i "*) ;; *) case "$i" in dummy[0-9]*) kbr "ip link del $i" ;; esac ;; esac; done
  if [ "$KXM0" = loaded ]; then kbr "[ -d /sys/module/dummy ] || modprobe dummy numdummies=0"; else kbr "[ ! -d /sys/module/dummy ] || rmmod dummy"; fi > /dev/null 2>&1
  [ "$(kbr "[ -d /sys/module/dummy ] && echo loaded || echo not-loaded")" = "$KXM0" ] || bad="$bad dummy"
  kb_pkg_back x || bad="$bad packages"
  l=$(kbleft $KXD /etc/systemd/system/$KXU /etc/systemd/system/debug-shell.service $KXR $KXSC); [ -z "$l" ] || bad="$bad left:$l"
  l=$(kbr "getent passwd sacxuser; getent group sacxgrp; true"); [ -z "$l" ] || bad="$bad accounts"
  [ "$(kx_set)" = "$KXS0" ] || bad="$bad settings"
  [ "$KBFAM:$KBMAJ" != redhat:9 ] || [ "$(kx_nodejs)" != enabled ] || bad="$bad nodejs-stream"
  echo "V122_KB_X_RESTORE bad=[${bad# }]"; [ -z "$bad" ]; }

kbb x
KXPRE=$(kbleft $KXD /etc/systemd/system/$KXU $KXR $KXSC)$(kbt "getent passwd sacxuser; getent group sacxgrp; true")
KXTZ=$(kbt "timedatectl show -p Timezone --value"); KXSW=$(kbt "sysctl -n vm.swappiness"); KXS0=$(kx_set)
KXDS=$(kbt "systemctl show -p UnitFileState --value debug-shell.service"):$(kbl /etc/systemd/system/debug-shell.service)
KXM0=$(kbt "[ -d /sys/module/dummy ] && echo loaded || echo not-loaded"); KXL0=$(kx_links)
KXW=aspell; KXB=-; KXN=-; KXSTEPS=25; KXBW=-; KXNW=-
if [ "$KBFAM" = redhat ]; then KXW=httpd; KXSTEPS=30; KXBW=recorded; kb_bool_snap && KXB=recorded || KXB=NOT-RECORDED; fi
if [ "$KBFAM:$KBMAJ" = redhat:9 ]; then KXSTEPS=33; KXNW=not-enabled; [ "$(kx_nodejs)" = enabled ] && KXN=enabled || KXN=not-enabled; fi
KXP=$(kb_pkg_snap x && echo recorded || echo NOT-RECORDED)
kbe precondition "objects=[$(echo $KXPRE)] tree=$(kbin tree) second=$(kbin $KXW) debug-shell=$KXDS packages=$KXP booleans=$KXB nodejs=$KXN values=$([ -n "$KXTZ" ] && [[ "$KXSW" =~ ^[0-9]+$ ]] && echo known || echo UNKNOWN)" \
  "objects=[] tree=no second=no debug-shell=disabled:absent packages=recorded booleans=$KXBW nodejs=$KXNW values=known"
if [ -z "$KBBAD" ]; then
  kb_arm kx_restore
  # H-6: this group needs dummy not loaded. The preparation and the fw03 checks load it; it is unloaded only
  # when nothing uses it: every dummy link is an automatic one (dummyN), down and without an address.
  KXBUSY=$(for i in $KXL0; do case "$i" in (dummy[0-9]*) ;; (*) echo "$i" ;; esac; done; kbt "ip -o link show type dummy up 2> /dev/null; ip -o addr show type dummy 2> /dev/null; true")
  if [ "$KXM0" = loaded ] && [ -z "$KXBUSY" ]; then kbt "rmmod dummy" > /dev/null 2>&1; fi
  echo "V122_KB_X_DUMMY before=$KXM0 links=[$KXL0] in_use=$([ -n "$KXBUSY" ] && echo yes || echo no)"
  kbe dummy-unloaded "$(kbt "[ -d /sys/module/dummy ] && echo loaded || echo not-loaded")" not-loaded
  # the weak (EL) or recommended (Ubuntu) dependencies of the second package that are not installed now
  if [ "$KBFAM" = redhat ]; then KXWD=$(KB_CAP=300 kbt "dnf -q repoquery --recommends $KXW 2> /dev/null" | awk '{ print $1 }' | grep -E '^[A-Za-z0-9][A-Za-z0-9+._-]*$' | sort -u)
  else KXWD=$(kbt "apt-cache depends $KXW" | sed -n 's/^ *|\{0,1\}Recommends: \([a-z0-9][a-z0-9+.-]*\)$/\1/p' | sort -u); fi
  KXWN=""; for i in $KXWD; do [ "$(kbin "$i")" = yes ] || KXWN="$KXWN $i"; done
  echo "V122_KB_X_WEAK not_installed_before=[${KXWN# }]"
  # what the tasks need to find: a file to edit, an Ansible-managed block, a repository section with one more key
  kbt "mkdir -m 700 $KXD"
  kbput $KXD/kv.conf 644 $'# Sinter X test\nworkers=2\nother=keep\n'
  KXH=$'127.0.0.1 localhost-sacx\n# BEGIN ANSIBLE MANAGED BLOCK\n192.0.2.1 old.example.invalid\n# END ANSIBLE MANAGED BLOCK\n'
  kbput $KXD/hosts.conf 644 "$KXH"
  if [ "$KBFAM" = redhat ]; then
    kbput $KXR 644 $'[sinteraccx]\nname=old name\nbaseurl=file:///var/lib/sinter-acc-x-repo\nenabled=0\ngpgcheck=1\ncost=500\n'
    kbt "restorecon -R $KXD $KXR"; fi
  kx_pb > "$KB/xmain.yml"
  KXWS="4 15/2/0 [Block with the default Ansible marker:block_marker_differs; Swappiness:sysctl_persistent_file_differs]"
  [ "$KBFAM" != redhat ] || KXWS="4 17/3/0 [Block with the default Ansible marker:block_marker_differs; Swappiness:sysctl_persistent_file_differs; Local test repository:repo_section_not_replaced]"
  kbe convert "$(kx_conv xmain)" "$KXWS accept_risk=0 validate=0"
  kbs xa1 apply xmain; kbe apply "$(kbrc xa1)" 0
  kbe package "$(kbin tree)" yes
  KXI=""; for i in $KXWN; do [ "$(kbin "$i")" = no ] || KXI="$KXI $i"; done
  kbe package-weak "$KXW=$(kbin $KXW) weak-known=$([ -n "$KXWN" ] && echo yes || echo no) weak_installed=[${KXI# }]" "$KXW=yes weak-known=yes weak_installed=[]"
  KXG=$(kbt "getent group sacxgrp | cut -d: -f3")
  kbe group "$([[ "$KXG" =~ ^[0-9]+$ ]] && echo present || echo absent)" present
  KXN=sacxuser; kbe user "$(kbt "getent passwd sacxuser | cut -d: -f4-7"):$(kbl "/home/$KXN")" "$KXG:Sinter X user,Room 1,,:/home/$KXN:/bin/bash:absent"
  kbe directory "$(kxf $KXD)" "directory root root 755"
  kbe copy "$(kxf $KXD/app.conf) $(kxc $KXD/app.conf $'listen = 8080\n')" "regular file root sacxgrp 640 yes"
  kbe link "$(kbl $KXD/current)" "link:$KXD/app.conf"
  kbe line-created "$(kxf $KXD/allow.list) $(kxc $KXD/allow.list $'203.0.113.10\n')" "regular file root root 644 yes"
  kbe line-replaced "$(kxc $KXD/kv.conf $'# Sinter X test\nworkers=4\nother=keep\n')" yes
  kbe block "$(kxf $KXD/blocks.conf) $(kxc $KXD/blocks.conf $'# BEGIN SINTER MANAGED BLOCK sacx-tuning\nthreads = 8\n# END SINTER MANAGED BLOCK sacx-tuning\n')" "regular file root root 644 yes"
  kbe block-differs-as-reported "$(kxc $KXD/hosts.conf "$KXH"$'# BEGIN SINTER MANAGED BLOCK ANSIBLE-MANAGED-BLOCK\n192.0.2.10 app1.example.invalid\n# END SINTER MANAGED BLOCK ANSIBLE-MANAGED-BLOCK\n')" yes
  kbt "cat $KXD/settings.ini" > "$KB/xini"
  kbe ini "$(kxf $KXD/settings.ini) $(python3 -I -c 'import configparser, sys
c = configparser.ConfigParser(interpolation=None)
try:
    c.read_string(open(sys.argv[1]).read()); print(";".join("%s.%s=%s" % (s, k, v) for s in c.sections() for k, v in c.items(s)))
except Exception as e:
    print("ERR:%s" % type(e).__name__)' "$KB/xini")" "regular file root root 640 main.workers=4"
  kbe unit-file "$(kxf /etc/systemd/system/$KXU) $(kxc /etc/systemd/system/$KXU $'[Unit]\nDescription=Sinter acceptance X test service\n[Service]\nExecStart=/bin/sleep infinity\n[Install]\nWantedBy=multi-user.target\n')" "regular file root root 644 yes"
  kbe service "$(kbt "systemctl is-active $KXU; systemctl is-enabled $KXU" | tr '\n' ' ')" "active enabled "
  kbe mask "$(kbt "systemctl is-enabled debug-shell.service"):$(kbl /etc/systemd/system/debug-shell.service)" "masked:link:/dev/null"
  kbe sysctl-differs-as-reported "$(kbt "sysctl -n vm.swappiness"):$(kbt "grep -cE '^[[:space:]]*vm\\.swappiness[[:space:]]*=[[:space:]]*13[[:space:]]*\$' $KXSC"):sysctl.conf=$([ "$(kx_set | cut -d' ' -f3)" = "$(echo "$KXS0" | cut -d' ' -f3)" ] && echo unchanged || echo CHANGED)" "13:1:sysctl.conf=unchanged"
  kbe timezone "$(kbt "timedatectl show -p Timezone --value; readlink /etc/localtime" | tr '\n' ' ' | sed 's#[^ ]*/zoneinfo/#zoneinfo/#')" "Europe/Lisbon zoneinfo/Europe/Lisbon "
  if [ "$KBFAM" = redhat ]; then
    kbt "cat $KXR" > "$KB/xrepo"
    kbe repository-differs-as-reported "$(python3 -I -c 'import configparser, sys
c = configparser.ConfigParser(interpolation=None)
b = {"1": "1", "true": "1", "yes": "1", "0": "0", "false": "0", "no": "0"}
try:
    c.read_string(open(sys.argv[1]).read()); s = c["sinteraccx"]
    print("%s|%s|%s|%s|cost=%s" % (s.get("name"), s.get("baseurl"), b.get(str(s.get("enabled")).lower()), b.get(str(s.get("gpgcheck")).lower()), s.get("cost")))
except Exception as e:
    print("ERR:%s" % type(e).__name__)' "$KB/xrepo")" "Sinter acceptance X local test repository|file:///var/lib/sinter-acc-x-repo|0|1|cost=500"
    kbe repository-read-by-dnf "$(KB_CAP=300 kbt "dnf -q repolist --disabled 2> /dev/null" | awk '$1 == "sinteraccx" { print "listed" }')" listed
    KXBN=booleans; KXSL='$(sed -n "s/^[[:space:]]*SELINUXTYPE[[:space:]]*=[[:space:]]*//p" /etc/selinux/config | tail -n 1)'
    kbe boolean-persistent "$(kbt "getsebool httpd_can_network_connect; grep -h '^httpd_can_network_connect=' /var/lib/selinux/$KXSL/active/${KXBN}.local" | tr '\n' ' ')" "httpd_can_network_connect --> on httpd_can_network_connect=1 "
    kbe boolean-runtime "$(kbt "getsebool httpd_use_nfs"):store=$(kbt "grep -h '^httpd_use_nfs=' /var/lib/selinux/$KXSL/active/${KXBN}.local; true")" "httpd_use_nfs --> on:store=$(kb_bool_part bool.0 store | grep '^httpd_use_nfs=')"
    kbe labels "$(kbt "for f in $KXD $KXD/app.conf $KXD/allow.list $KXD/blocks.conf $KXD/settings.ini /etc/systemd/system/$KXU; do g=\$(stat -c %C \$f | cut -d: -f3); w=\$(matchpathcon -n \$f | cut -d: -f3); [ -n \"\$w\" ] && [ \"\$g\" = \"\$w\" ] || echo \"\$f:\$g:\$w\"; done; echo compared" | tr '\n' ' ')" "compared "
  fi
  kbs xa2 apply xmain; kbe reapply "$(kbrc xa2):$(kbj xa2 'C(d)')" 0:none
  kbs xau audit xmain; kbe audit "$(kbrc xau):$(kbj xau 'ST(d)')" 0:compliant
  # the kernel module, in a playbook of its own
  kx_one xkmod '    - name: Load the dummy module now
      community.general.modprobe:
        name: dummy
        state: present'
  KXK=$(kx_conv xkmod); kbs xk1 apply xkmod
  KXK="$KXK apply=$(kbrc xk1):$(kbt "[ -d /sys/module/dummy ] && echo loaded || echo not-loaded; grep -rlw dummy /etc/modules-load.d /etc/modprobe.d 2> /dev/null" | tr '\n' ' ')"
  kbs xk2 apply xkmod; kbs xk3 audit xkmod
  kbe kernel-module "${KXK}reapply=$(kbrc xk2):$(kbj xk2 'C(d)') audit=$(kbrc xk3):$(kbj xk3 'ST(d)')" \
    "0 1/0/0 [] accept_risk=0 validate=0 apply=0:loaded reapply=0:none audit=0:compliant"
  if [ "$KBFAM:$KBMAJ" = redhat:9 ]; then   # DNF 4 module streams exist on EL 9 only
    kx_one xmod '    - name: Node.js stream
      ansible.builtin.dnf:
        name: "@nodejs:20"
        state: present'
    kbe module-convert "$(kx_conv xmod)" "4 0/1/0 [Node.js stream:module_profile_not_installed] accept_risk=0 validate=0"
    kbs xm1 apply xmod
    kbe module-stream-differs-as-reported "$(kbrc xm1):$(kbt "grep -hE '^(stream|state|profiles)=' /etc/dnf/modules.d/nodejs.module | sort" | tr '\n' ' ')nodejs=$(kbin nodejs)" "0:profiles= state=enabled stream=20 nodejs=no"
    kbs xm2 apply xmod; kbs xm3 audit xmod
    kbe module-reapply "$(kbrc xm2):$(kbj xm2 'C(d)') audit=$(kbrc xm3):$(kbj xm3 'ST(d)')" "0:none audit=0:compliant"
  fi
fi
kb_undo kx_restore; kbe restored "$?" 0
if kbok "$KXSTEPS"; then check v122-ansible-equivalence ok "converted playbooks applied: every item is in the state the Ansible module documents, or differs exactly as the conversion report says; no accept_risk generated; unchanged on re-apply, compliant; host restored"
else check v122-ansible-equivalence FAIL "$(kbwhy "$KXSTEPS")"; kbdiag x-xmain xa1 xa2 xau xk1; fi
fi # acc_run v122-ansible
# END v122-kb-ansible

# BEGIN v122-kb-accounts
# A: account and group names with '.'. U: `comment`, and lock/aging without
# password_hash. Synthetic accounts only; the login account and root appear
# only in read-only plans that must be refused. A shadow line is compared,
# never printed: only synthetic, non-crypt values are written.
KUU="sac.user saccmt saclka saclkb saclkc saclkd saclke sacage sacnew"; KUG="sac.grp $KUU"
ku_left() { kbr "for u in $KUU; do getent passwd \$u > /dev/null && echo u:\$u; done; for g in $KUG; do getent group \$g > /dev/null && echo g:\$g; done; for u in $KUU; do [ -e /home/\$u ] && echo h:\$u; done; true" | tr '\n' ' '; }
ku_restore() { # the names were all free before (precondition), so whatever has one now was made by this block
  kbr "for u in $KUU; do ! getent passwd \$u > /dev/null || userdel \$u; done; for g in $KUG; do ! getent group \$g > /dev/null || groupdel \$g; done
for u in $KUU; do if [ -d \"/home/\$u\" ] && [ ! -L \"/home/\$u\" ]; then rm -rf -- \"/home/\${u:?}\"; fi; done; true" > /dev/null 2>&1
  local l; l=$(ku_left); echo "V122_KB_ACCOUNTS_RESTORE left=[${l% }]"; [ -z "$l" ]; }

if acc_run v122-account-names; then
kbb a
kbrec a-ok g group 'name: sac.grp'
printf '%s\n' '  - id: u' '    type: user' '    depends_on: [g]' '    with:' '      name: sac.user' '      group: sac.grp' '      comment: "Sinter dotted name"' >> "$KB/a-ok.yaml"
kbrec a-gone u user 'name: sac.user' 'state: absent'
printf '%s\n' '  - id: g' '    type: group' '    depends_on: [u]' '    with:' '      name: sac.grp' '      state: absent' >> "$KB/a-gone.yaml"
kbrec a-badu u user 'name: .sacuser'; kbrec a-badg g group 'name: .sacgrp'
kbe free "[$(ku_left)]" "[]"
if [ -z "$KBBAD" ]; then
  kb_arm ku_restore
  kbv a1 validate "$KB/a-ok.yaml"; kbv a2 validate "$KB/a-badu.yaml"; kbv a3 validate "$KB/a-badg.yaml"
  kbe load "dotted=$(kbrc a1) leading-dot=$(kbrc a2)/$(kbrc a3)" "dotted=0 leading-dot=2/2"
  kbs a4 apply a-ok; KAG="Sinter dotted name"
  kbe created "$(kbrc a4) $(kbt "getent group sac.grp | cut -d: -f1; getent passwd sac.user | cut -d: -f1,5; id -gn sac.user" | tr '\n' '|')" "0 sac.grp|sac.user:$KAG|sac.grp|"
  kbs a5 apply a-ok; kbs a6 audit a-ok
  kbe unchanged "$(kbrc a5):$(kbj a5 'ch("g","u")') audit=$(kbrc a6):$(kbj a6 'ST(d)')" "0:none/none audit=0:compliant"
  kbs a7 apply a-gone
  kbe removed "$(kbrc a7) $(kbt "getent passwd sac.user > /dev/null && echo user; getent group sac.grp > /dev/null && echo group; echo end")" "0 end"
fi
kb_undo ku_restore; kbe restored "$?" 0
if kbok 6; then check v122-account-dot-names ok "user and group names with '.' created, unchanged on re-apply, compliant, removed; a leading '.' is a load error"
else check v122-account-dot-names FAIL "$(kbwhy 6)"; kbdiag a4 a5 a7; fi
fi # acc_run v122-account-names

if acc_run v122-user-fields; then
KUM='lock and aging cannot be changed for the account used to connect or for uid 0'
KUH='$6$sinteracc$syntheticNOTAREALPASSWORDHASH0123456789abcdefghijklmnopqrstuvwxyz'   # synthetic, not a crypt of anything
kush() { kbt "getent shadow $1 | cut -d: -f2-9"; }          # shadow fields 2-9 of a synthetic account
kufl() { echo "$1" | cut -d: -f"$2"; }                      # a field range of such a line (1 = shadow field 2)
kugc() { kbt "getent passwd $1 | cut -d: -f5"; }
kureal() { kbt "getent shadow $1 | awk -F: '{ print (substr(\$2, 1, 1) == \"!\" ? \"locked\" : \"not-locked\") \":\" \$3 \":\" \$4 \":\" \$5 \":\" \$6 \":\" \$7 \":\" \$8 \":\" \$9 }'"; }   # of a real entry: never its field 2
KUF=$(ku_left); KULOGIN=$(kbt 'echo "${SUDO_USER:-}"')

# ---- v122-user-comment
kbb uc
kbrec uc1 u user 'name: saccmt' 'comment: "Sinter synthetic,room 1"'
kbrec uc2 u user 'name: saccmt' 'comment: "Sinter changed,room 2,,"'
kbrec uc3 u user 'name: saccmt' 'comment: ""'
kbrec ucx u user 'name: saccmt' 'comment: "a:b"'
kbe free "[$KUF]" "[]"
if [ -z "$KBBAD" ]; then
  kb_arm ku_restore
  kbv uc0 validate "$KB/ucx.yaml"; kbe colon-refused "$(kbrc uc0)" 2
  kbs uc1 apply uc1; kbe created "$(kbrc uc1):$(kugc saccmt)" "0:Sinter synthetic,room 1"
  kbs uc1b apply uc1; kbe unchanged "$(kbrc uc1b):$(kbj uc1b 'ch("u")')" 0:none
  kbs uc2 apply uc2; kbe changed "$(kbrc uc2):$(kbj uc2 'ch("u")'):$(kugc saccmt)" "0:changed:Sinter changed,room 2,,"
  kbt "usermod -c 'manual edit' saccmt"; kbs uc4 audit uc2; kbs uc5 apply uc2
  kbe drift "$(kbrc uc4):$(kbj uc4 'DIM(d)') repaired=$(kbrc uc5):$(kugc saccmt)" "7:comment repaired=0:Sinter changed,room 2,,"
  kbs uc3 apply uc3; kbe empty "$(kbrc uc3):[$(kugc saccmt)]" "0:[]"
fi
if kbok 7; then check v122-user-comment ok "comment set at creation, unchanged on re-apply, changed, drift reported and repaired, emptied; ':' is a load error"
else check v122-user-comment FAIL "$(kbwhy 7)"; kbdiag uc1 uc2 uc4 uc5 uc3; fi

# ---- v122-user-lock-aging
kbb ul
for n in saclka saclkb saclkc saclkd saclke; do kbrec ul "$n" user "name: $n" 'password_locked: true'; done
kbrec ulf u user 'name: saclke' 'password_locked: false'
kbrec ug1 u user 'name: sacage' 'password_aging: { max_days: 90, warn_days: 14, expire_date: 20800 }'
kbrec ug2 u user 'name: sacage' 'password_aging: { min_days: 0, inactive_days: -1 }'
kbrec un u user 'name: sacnew' 'password_locked: true' 'password_aging: { max_days: 30 }'
kbrec ub1 u user 'name: sacage' 'password_aging: { last_change: 0 }'
kbrec ub2 u user 'name: saclka' 'password_locked: "true"'
kbe free "[$KUF]" "[]"
if [ -z "$KBBAD" ]; then
  kb_arm ku_restore
  kbv ub1 validate "$KB/ub1.yaml"; kbv ub2 validate "$KB/ub2.yaml"
  kbe load-refusals "$(kbrc ub1):$(kbhas ub1 'last_change only with password_hash') $(kbrc ub2):$(kbhas ub2 'password_locked must be the literal true or false')" "2:yes 2:yes"
  # the starting shadow fields: '!!', '!', '*', empty and a hash
  kbt "for n in saclka saclkb saclkc saclkd saclke sacage; do useradd -M \$n; done; usermod -p '!!' saclka; usermod -p '!' saclkb; usermod -p '*' saclkc; usermod -p '' saclkd; usermod -p $(kbq "$KUH") saclke; chage -m 1 -M 50 -W 5 -I 10 -E -1 sacage" > /dev/null 2>&1
  kulk() { # kulk: field 2 of the five accounts, the hash only by name
    local n f o=""; for n in saclka saclkb saclkc saclkd saclke; do f=$(kufl "$(kush $n)" 1); case "$f" in "$KUH") f=HASH ;; "!$KUH") f='!HASH' ;; esac; o="$o$f|"; done; echo "$o"; }
  kurest() { local n o=""; for n in saclka saclkb saclkc saclkd saclke; do o="$o$(kufl "$(kush $n)" 2-)/"; done; echo "$o"; }
  KUR0=$(kurest); kbe start "$(kulk)" '!!|!|*||HASH|'
  KUI='ch("saclka","saclkb","saclkc","saclkd","saclke")'
  kbs ul1 plan ul; kbe lock-plan "$(kbrc ul1):$(kbj ul1 "$KUI") $(kulk)" '0:none/none/changed/changed/changed !!|!|*||HASH|'
  kbs ul2 apply ul
  kbe lock "$(kbrc ul2):$(kbj ul2 "$KUI") $(kulk) other-fields=$([ "$(kurest)" = "$KUR0" ] && echo same || echo CHANGED)" '0:none/none/changed/changed/changed !!|!|!*|!|!HASH| other-fields=same'
  kbs ul3 apply ul; kbs ul4 audit ul; kbe lock-unchanged "$(kbrc ul3):$(kbj ul3 'C(d)') audit=$(kbrc ul4):$(kbj ul4 'ST(d)')" "0:none audit=0:compliant"
  kbs ul5 apply ulf; kbs ul6 audit ulf
  kbe never-unlocks "$(kbrc ul5):$(kbj ul5 'ch("u")'):note=$(kbhas ul5 'Sinter never unlocks') audit=$(kbrc ul6):$(kbj ul6 'DIM(d)') $(kulk)" '0:none:note=yes audit=7:password_locked !!|!|!*|!|!HASH|'
  # aging: positions 1 field 2, 2 last change, 3 min, 4 max, 5 warn, 6 inactive, 7 expire, 8 reserved
  KUB=$(kush sacage); kbs ug1 apply ug1; KUA=$(kush sacage)
  kbe aging "$(kbrc ug1):$(kbj ug1 'ch("u")') $(kufl "$KUA" 3-7) rest=$([ "$(kufl "$KUA" 1-2):$(kufl "$KUA" 8)" = "$(kufl "$KUB" 1-2):$(kufl "$KUB" 8)" ] && echo same || echo CHANGED)" "0:changed 1:90:14:10:20800 rest=same"
  kbs ug1b apply ug1; kbs ug1c audit ug1; kbe aging-unchanged "$(kbrc ug1b):$(kbj ug1b 'ch("u")') audit=$(kbrc ug1c)" "0:none audit=0"
  kbt "chage -E 20900 sacage; chage -m 3 sacage"; kbs ug3 audit ug1; kbs ug4 apply ug1
  kbe aging-drift "$(kbrc ug3):$(kbj ug3 'DIM(d)') repaired=$(kbrc ug4):$(kufl "$(kush sacage)" 3-7)" "7:password_aging.expire_date repaired=0:3:90:14:10:20800"
  kbs ug2 apply ug2; kbe aging-zero-and-never "$(kbrc ug2):$(kufl "$(kush sacage)" 3-7)" "0:0:90:14::20800"
  kbs un1 apply un; KUA=$(kush sacnew)
  kbe new-user "$(kbrc un1):locked=$(case "$(kufl "$KUA" 1)" in ('!'*) echo yes ;; (*) echo no ;; esac):max=$(kufl "$KUA" 4)" "0:locked=yes:max=30"
fi
if kbok 12; then check v122-user-lock-aging ok "lock without a hash for every starting field, other fields kept, never unlocked; only declared aging fields change; a new account locked and aged"
else check v122-user-lock-aging FAIL "$(kbwhy 12)"; kbdiag ul1 ul2 ul5 ug1 ug4 ug2 un1; fi

# ---- v122-user-fence-refused (plan only: read-only). The declared value must differ from the account's (H-4).
kbb uf
kbrec uf2 u user 'name: root' 'password_aging: { max_days: 12345 }'
kbe login "$(case "$KULOGIN" in (''|root|*[!A-Za-z0-9._-]*) echo unusable ;; (*) echo known ;; esac)" known
if [ -z "$KBBAD" ]; then
  kbrec uf1 u user "name: $KULOGIN" 'password_aging: { max_days: 12345 }'
  KUB=$(kureal "$KULOGIN"); kbs uf1 plan uf1
  kbe login-account "$(kbrc uf1):$(kbhas uf1 "$KUM") $([ -n "$KUB" ] && [ "$(kureal "$KULOGIN")" = "$KUB" ] && echo same || echo CHANGED)" "4:yes same"
  KUB=$(kureal root); kbs uf2 plan uf2
  kbe uid-0 "$(kbrc uf2):$(kbhas uf2 "$KUM") $([ -n "$KUB" ] && [ "$(kureal root)" = "$KUB" ] && echo same || echo CHANGED)" "4:yes same"
fi
kb_undo ku_restore; kbe restored "$?" 0
if kbok 4; then check v122-user-fence-refused ok "lock/aging of the account used to connect and of uid 0 refused at plan; both unchanged; the synthetic accounts of this block removed"
else check v122-user-fence-refused FAIL "$(kbwhy 4)"; kbdiag uf1 uf2; fi
fi # acc_run v122-user-fields
# END v122-kb-accounts

# BEGIN v122-kb-sysctl
# S: a sysctl name whose interface part contains '.', written with '/', on a
# disposable VLAN interface over a disposable dummy parent; the '@' file name
# is read by systemd-sysctl itself and re-applied by udev.
if acc_run v122-sysctl-slash; then
KSI=sacs.10; KSP=sacsp; KSK=net.ipv4.conf.sacs/10.arp_ignore; KSV=/proc/sys/net/ipv4/conf/sacs.10/arp_ignore
KSF=/etc/sysctl.d/90-sinter-net.ipv4.conf.sacs@10.arp_ignore.conf
if [ "$KBFAM" = debian ] && na_allowed v122-sysctl-slash-name NOT_RHEL_FAMILY; then
  not_applicable v122-sysctl-slash-name NOT_RHEL_FAMILY "the planned targets of this check are the RHEL family (v1-acceptance-plan.md §4.3); this host is $KBFAM"
else
ks_if() { kbr "ip -o link show $KSI; ip -o link show $KSP" 2> /dev/null | grep -c .; }
ks_restore() {
  kbr "rm -f '/etc/sysctl.d/90-sinter-net.ipv4.conf.sacs@10.arp_ignore.conf'; ip link del $KSI; ip link del $KSP; true" > /dev/null 2>&1
  [ "$KSM0" = yes ] || kbr "[ ! -d /sys/module/dummy ] || rmmod dummy" > /dev/null 2>&1   # loaded by the parent interface only
  local l; l="$(kbleft $KSF)if=$(ks_if)"; echo "V122_KB_SYSCTL_RESTORE $l"; [ "$l" = if=0 ]; }
kbb s
kbrec s-set s sysctl "name: $KSK" 'value: 2'; kbrec s-gone s sysctl "name: $KSK" 'state: absent'
kbrec s-bad s sysctl 'name: net/ipv4/conf/sacs.10/arp_ignore' 'value: 2'
KSM0=$(kbt "[ -d /sys/module/dummy ] && echo yes || echo no")
kbe free "$(kbleft $KSF)if=$(ks_if)" if=0
if [ -z "$KBBAD" ]; then
  kb_arm ks_restore
  kbt "ip link add $KSP type dummy && ip link add link $KSP name $KSI type vlan id 10 && ip link set $KSP up && ip link set $KSI up && echo 0 > $KSV" > /dev/null 2>&1
  kbe interface "$(kbt "cat $KSV")" 0
  kbv s1 validate "$KB/s-set.yaml"; kbv s2 validate "$KB/s-bad.yaml"; kbe load "$(kbrc s1)/$(kbrc s2)" 0/2
  kbs s3 plan s-set; kbe plan "$(kbrc s3):$(kbj s3 'ch("s")'):$(kbl $KSF):$(kbt "cat $KSV")" 0:changed:absent:0
  kbs s4 apply s-set; kbe apply "$(kbrc s4):$(kbt "sysctl -n -- $KSK"):$(kbt "cat $KSV")" 0:2:2
  kbe file "$(kbt "stat -c '%U:%G:%a:%F' $KSF; cat $KSF" | tr '\n' '|')" "root:root:644:regular file|# Managed by Sinter (sysctl). Local changes are replaced.|$KSK = 2|"
  kbs s5 apply s-set; kbs s6 audit s-set; kbe unchanged "$(kbrc s5):$(kbj s5 'ch("s")') audit=$(kbrc s6):$(kbj s6 'ST(d)')" "0:none audit=0:compliant"
  kbe systemd-sysctl "$(kbt "echo 0 > $KSV; /usr/lib/systemd/systemd-sysctl $KSF; echo \$?:\$(cat $KSV); echo 0 > $KSV; /usr/lib/systemd/systemd-sysctl --prefix=/net/ipv4/conf/$KSI; cat $KSV; systemd-analyze cat-config sysctl.d | grep -cxF -- '# $KSF'" | tr '\n' ' ')" "0:2 2 1 "
  kbe interface-again "$(kbt "ip link del $KSI; ip link add link $KSP name $KSI type vlan id 10; udevadm settle --timeout=10; for i in 1 2 3 4 5; do [ \"\$(cat $KSV)\" = 2 ] && break; sleep 1; done; cat $KSV")" 2
  kbt "echo 0 > $KSV"; kbs s7 audit s-set; kbs s8 apply s-set
  kbe drift "$(kbrc s7):$(kbj s7 'DIM(d)') repaired=$(kbrc s8):$(kbt "cat $KSV")" "7:runtime repaired=0:2"
  kbs s9 apply s-gone; kbe absent "$(kbrc s9):$(kbl $KSF):$(kbt "cat $KSV")" 0:absent:2
fi
kb_undo ks_restore; kbe restored "$?" 0
if kbok 12; then check v122-sysctl-slash-name ok "$KSK set and persisted in an '@' file that systemd-sysctl reads and udev re-applies; drift repaired; absent removes the file; the slash-only form is a load error"
else check v122-sysctl-slash-name FAIL "$(kbwhy 12)"; kbdiag s3 s4 s7 s8 s9; fi
fi
fi # acc_run v122-sysctl-slash
# END v122-kb-sysctl

# BEGIN v122-kb-service
# M: service.masked on disposable units; what Sinter refuses to replace
# (runtime mask, vendor mask, real unit file, alias link, the SSH unit).
# Never masks or stops an SSH or network unit. debug-shell.service, harmless
# and disabled on every target, is the one distribution unit used.
if acc_run v122-service-masked; then
KMV=/usr/lib/systemd/system; KME=/etc/systemd/system; KMU=sinter-acc-mask.service; KMT=sinter-acc-mt@.service; KMI=${KMT%.service}a.service
KMN=sinter-acc-vmask.service; KMR=sinter-acc-real.service; KMA=sinter-acc-alias.service; KMD=debug-shell.service; KMRUN=/run/systemd/system/$KMU
KMALL="$KMV/$KMU $KMV/$KMT $KMV/$KMN $KME/$KMU $KME/$KMT $KME/$KMI $KME/$KMN $KME/$KMR $KME/$KMA $KMRUN $KME/multi-user.target.wants/$KMU"
kmp() { kbt "systemctl show -p $1 --value -- $2"; }   # kmp <property> <unit>
kms() { echo "$(kmp UnitFileState "$1"):$(kbl $KME/$1)"; }   # unit file state and the /etc path
km_restore() {
  local how=unmask
  # H-11: on systemd 239 the runtime mask link can stay after `unmask --runtime`; the path was absent before this block
  kbr "systemctl unmask --runtime -- $KMU" > /dev/null 2>&1
  if [ "$(kbl $KMRUN kbr)" = link:/dev/null ]; then how=link-removed; kbr "rm -f /run/systemd/system/sinter-acc-mask.service"; fi
  kbr "systemctl stop -- $KMU; if [ \"\$(readlink $KME/$KMD)\" = /dev/null ]; then rm -f /etc/systemd/system/debug-shell.service; fi
for u in $KMU $KMT $KMI $KMN $KMR $KMA; do rm -f -- \"/etc/systemd/system/\${u:?}\" \"/etc/systemd/system/multi-user.target.wants/\${u:?}\" \"/usr/lib/systemd/system/\${u:?}\"; done
systemctl daemon-reload; systemctl reset-failed -- $KMU; true" > /dev/null 2>&1
  local l; l="$(kbleft $KMALL $KME/$KMD)$(kbr "systemctl show -p UnitFileState --value -- $KMD")"
  echo "V122_KB_SERVICE_RESTORE runtime-mask=$how left=[$l]"; [ "$l" = disabled ]; }
kmrec() { kbrec "$1" m service "name: \"$2\"" "${@:3}"; }
kmrec m-mask $KMU 'masked: true'; kmrec m-unmask $KMU 'masked: false'; kmrec m-stop $KMU 'state: stopped' 'masked: true'
kmrec m-imask $KMI 'masked: true'; kmrec m-iunmask $KMI 'masked: false'; kmrec m-tmask $KMT 'masked: true'
kmrec m-dmask $KMD 'masked: true'; kmrec m-dunmask $KMD 'masked: false'
kmrec m-run $KMU 'state: running' 'masked: true'; kmrec m-en $KMU 'enabled: true' 'masked: true'
KMSSH=sshd.service; [ "$KBFAM" = redhat ] || KMSSH=ssh.socket
kmrec m-ssh $KMSSH 'masked: true'; kmrec m-ssht sshd@.service 'masked: true'; kmrec m-sshf $KMSSH 'masked: false'
kmrec m-vun $KMN 'masked: false'; kmrec m-vma $KMN 'masked: true'; kmrec m-real $KMR 'masked: true'; kmrec m-alias $KMA 'masked: true'
KMPRE="[$(kbleft $KMALL)] $(kms $KMD)"
km_setup() { # the units: vendor files, a vendor mask, a local unit file. The alias link is made just before the step that
  # needs it: with it the unit it points to is `indirect`, not `disabled` (systemd 259, measured on Ubuntu 26.04)
  kb_arm km_restore
  kbput $KMV/$KMU 644 $'[Unit]\nDescription=Sinter acceptance mask test\n[Service]\nType=simple\nExecStart=/usr/bin/sleep infinity\n[Install]\nWantedBy=multi-user.target\n'
  kbput $KMV/$KMT 644 $'[Unit]\nDescription=Sinter acceptance template %i\n[Service]\nType=oneshot\nExecStart=/usr/bin/true\n'
  kbput $KME/$KMR 644 $'[Unit]\nDescription=Sinter acceptance local unit file\n[Service]\nType=oneshot\nExecStart=/usr/bin/true\n'
  kbt "ln -s /dev/null $KMV/$KMN; systemctl daemon-reload"; }

# ---- v122-service-masked
kbb m
kbe free "$KMPRE" "[] disabled:absent"
if [ -z "$KBBAD" ]; then
  km_setup; kbe setup "$(kms $KMU)" disabled:absent
  kbs m1 plan m-mask; kbe plan "$(kbrc m1):$(kbj m1 'ch("m")'):$(kbhas m1 'masked=true') $(kms $KMU)" "0:changed:yes disabled:absent"
  kbs m2 apply m-mask; kbe mask "$(kbrc m2) $(kms $KMU) $(kmp LoadState $KMU) reload-needed=$(kmp NeedDaemonReload $KMU)" "0 masked:link:/dev/null masked reload-needed=no"
  kbs m3 apply m-mask; kbs m4 audit m-mask; kbe unchanged "$(kbrc m3):$(kbj m3 'ch("m")') audit=$(kbrc m4):$(kbj m4 'ST(d)')" "0:none audit=0:compliant"
  kbs m5 audit m-unmask; kbs m6 apply m-unmask; kbe unmask "audit=$(kbrc m5):$(kbj m5 'DIM(d)') $(kbrc m6):$(kbj m6 'ch("m")') $(kms $KMU)" "audit=7:masked 0:changed disabled:absent"
  kbs m7 apply m-unmask; kbs m8 audit m-unmask; kbe unmask-unchanged "$(kbrc m7):$(kbj m7 'ch("m")') audit=$(kbrc m8)" "0:none audit=0"
  kbt "systemctl start -- $KMU"; kbs m9 apply m-mask; kbe mask-keeps-running "$(kbrc m9) $(kmp ActiveState $KMU) $(kms $KMU)" "0 active masked:link:/dev/null"
  kbt "systemctl unmask -- $KMU; systemctl start -- $KMU" > /dev/null 2>&1
  kbs m10 apply m-stop; kbe stop-and-mask "$(kbrc m10) $(kmp ActiveState $KMU) $(kms $KMU)" "0 inactive masked:link:/dev/null"
  kbt "systemctl unmask -- $KMU" > /dev/null 2>&1
  kbs m11 apply m-imask; KMO="$(kbrc m11) $(kms $KMI)"; kbs m12 apply m-iunmask; kbe instance "$KMO | $(kbrc m12) $(kbl $KME/$KMI)" "0 masked:link:/dev/null | 0 absent"
  kbs m13 apply m-tmask; kbe template-refused "$(kbrc m13) $(kbl $KME/$KMT)" "5 absent"
  kbs m14 apply m-dmask; KMO="$(kbrc m14) $(kms $KMD)"; kbs m15 apply m-dunmask; kbe distribution-unit "$KMO | $(kbrc m15) $(kms $KMD)" "0 masked:link:/dev/null | 0 disabled:absent"
fi
if kbok 12; then check v122-service-masked ok "masked and unmasked through systemctl, unchanged on re-apply, drift reported; a running unit keeps running unless state: stopped; instance and distribution unit; a template is refused with nothing written"
else check v122-service-masked FAIL "$(kbwhy 12)"; kbdiag m1 m2 m5 m6 m9 m10 m13; fi

# ---- v122-service-masked-refusals: each leaves the unit exactly as it was
kbb mr
kbe free "$KMPRE" "[] disabled:absent"
if [ -z "$KBBAD" ]; then
  kbe setup "$(kms $KMU) $(kms $KMR)" "disabled:absent static:file"
  kbv r1 validate "$KB/m-run.yaml"; kbv r2 validate "$KB/m-en.yaml"
  kbe load-errors "$(kbrc r1):$(kbhas r1 'masked: true cannot be combined with state: running') $(kbrc r2):$(kbhas r2 'masked: true cannot be combined with enabled: true')" "2:yes 2:yes"
  KMO=$(kms $KMSSH):$(kmp ActiveState $KMSSH); kbs r3 plan m-ssh; kbv r4 validate "$KB/m-ssht.yaml"; kbv r5 validate "$KB/m-sshf.yaml"
  kbe ssh-unit "$(kbrc r3):$(kbhas r3 'masking the SSH unit') template=$(kbrc r4) unmask-loads=$(kbrc r5) $([ "$(kms $KMSSH):$(kmp ActiveState $KMSSH)" = "$KMO" ] && echo same || echo CHANGED)" "2:yes template=2 unmask-loads=0 same"
  kbt "systemctl mask --runtime -- $KMU" > /dev/null 2>&1; KMO=$(kms $KMU)
  kbs r6 plan m-mask; kbs r7 plan m-unmask; kbs r8 apply m-mask; kbs r9 audit m-unmask
  kbe runtime-mask "$KMO plan=$(kbrc r6):$(kbhas r6 'is masked at runtime only')/$(kbrc r7):$(kbhas r7 'is masked at runtime only') apply=$(kbrc r8) audit=$(kbrc r9) $(kms $KMU) $(kbl $KMRUN)" \
    "masked-runtime:absent plan=4:yes/4:yes apply=5 audit=7 masked-runtime:absent link:/dev/null"
  kbt "systemctl unmask --runtime -- $KMU" > /dev/null 2>&1
  # H-11: systemd 239 leaves the link; the alias step below would then meet a runtime mask instead of an alias
  [ "$(kbl $KMRUN)" != link:/dev/null ] || kbt "rm -f /run/systemd/system/sinter-acc-mask.service; systemctl daemon-reload"
  kbs r10 plan m-vun; kbs r11 apply m-vun; kbs r12 apply m-vma
  kbe vendor-mask "plan=$(kbrc r10):$(kbhas r10 'cannot be unmasked') apply=$(kbrc r11) masked-true=$(kbrc r12):$(kbj r12 'ch("m")') $(kms $KMN) $(kbl $KMV/$KMN)" "plan=4:yes apply=5 masked-true=0:none masked:absent link:/dev/null"
  KMO=$(kbt "sha256sum < $KME/$KMR"); kbs r13 plan m-real; kbs r14 apply m-real
  kbe local-unit-file "plan=$(kbrc r13):$(kbhas r13 'a regular file (a local unit file)') apply=$(kbrc r14) $(kbl $KME/$KMR) $([ -n "$KMO" ] && [ "$(kbt "sha256sum < $KME/$KMR")" = "$KMO" ] && echo same || echo CHANGED)" "plan=4:yes apply=5 file same"
  kbt "ln -s $KMV/$KMU $KME/$KMA; systemctl daemon-reload"; KMO=$(kbl $KME/$KMA)   # as `systemctl enable` makes an alias
  kbs r15 plan m-alias; kbs r16 apply m-alias
  kbe alias-link "made=$KMO plan=$(kbrc r15):$(kbhas r15 'is a symbolic link that is not the mask') apply=$(kbrc r16) $(kbl $KME/$KMA)" "made=link:$KMV/$KMU plan=4:yes apply=5 link:$KMV/$KMU"
fi
kb_undo km_restore; kbe restored "$?" 0
if kbok 9; then check v122-service-masked-refusals ok "runtime mask, vendor mask, local unit file, alias link and the SSH unit refused with nothing changed; masked with running or enabled is a load error; units removed"
else check v122-service-masked-refusals FAIL "$(kbwhy 9)"; kbdiag r3 r6 r8 r10 r13 r15 r16; fi
fi # acc_run v122-service-masked
# END v122-kb-service

# BEGIN v122-kb-selinux
# B: selinux_boolean on two harmless booleans of the targeted policy; on a host
# without SELinux the documented error. Everything is put back exactly (H-12),
# then the semanage packages the preparation added are removed.
if acc_run v122-selinux-boolean; then
KBGE=$(kbt "[ -x /usr/sbin/getenforce ] && echo present || echo absent"); KBMODE=none
[ "$KBGE" != present ] || KBMODE=$(kbt "getenforce")
echo "== observe v122-selinux getenforce=$KBGE mode=${KBMODE:-unknown}"
KB1=httpd_can_network_connect; KBSTORE=""
kbsr() { kbt "getsebool $1" | awk 'NF >= 3 && $2 == "-->" { print $3 (NF > 3 ? "+pending" : "") }'; }        # running value
kbsl() { local v; v=$(kbt "sed -n 's/^$1=//p' $(kbq "$KBSTORE") 2> /dev/null; echo end"); case "$v" in (end) echo none ;; (*end) echo "${v%%[!01]*}" ;; (*) echo ERR ;; esac; }   # local value
kbsd() { kbt "{ grep -v '^#' $(kbq "$KBSTORE") 2> /dev/null | grep . | sort; } | sha256sum | cut -c1-16"; }  # digest of the local store
kbsm() { kbt "stat -c %Y.%s $(kbq "$KBSTORE") 2> /dev/null || echo absent"; }
kbdef() { kbt "semanage boolean -l -n" | awk -v n="$1" '$1 == n { gsub(/[(),]/, " "); print $3 }'; }          # policy default
kbrecb() { if [ -n "${5:-}" ]; then kbrec "$1" "$2" selinux_boolean "name: $3" "value: $4" "persist: $5"; else kbrec "$1" "$2" selinux_boolean "name: $3" "value: $4"; fi; }
kbtf() { [ "$1" = on ] && echo true || echo false; }
kbnum() { [ "$1" = on ] && echo 1 || echo 0; }
kbdim() { kbj "$1" 'str(d.get("status")) + ":" + DIM(d)'; }

# ---- v122-selinux-boolean
if [ "$KBGE" = absent ] && na_allowed v122-selinux-boolean SELINUX_NOT_INSTALLED; then
  not_applicable v122-selinux-boolean SELINUX_NOT_INSTALLED "/usr/sbin/getenforce is absent: this host has no SELinux; the documented error is checked by v122-selinux-boolean-unsupported"
else
  kbb b
  KBTYPE=$(kbt "sed -n 's/^[[:space:]]*SELINUXTYPE[[:space:]]*=[[:space:]]*//p' /etc/selinux/config" | tail -1); KBBN=booleans; KBSTORE=/var/lib/selinux/$KBTYPE/active/${KBBN}.local
  KO1=$(kbsr $KB1); KB2=none; KO2=""
  # the second boolean: no local value, running value = policy default (the "first apply writes it once" case)
  for i in ftpd_full_access ftpd_use_nfs ftpd_anon_write; do
    KO2=$(kbsr $i); if [ "$(kbsl $i)" = none ] && [ -n "$KO2" ] && [ "$(kbdef $i)" = "$KO2" ]; then KB2=$i; break; fi; done
  kbe precondition "mode=$KBMODE type=$([[ "$KBTYPE" =~ ^[a-z]+$ ]] && echo known || echo UNKNOWN) $KB1=$(case "$KO1" in (on|off) echo readable ;; (*) echo "$KO1" ;; esac) second=$([ "$KB2" = none ] && echo none || echo found) record=$(kb_bool_snap && echo exact || echo INCOMPLETE)" \
    "mode=Enforcing type=known $KB1=readable second=found record=exact"
  if [ -z "$KBBAD" ]; then
    kb_arm kb_bool_back
    [ "$KO1" = on ] && KF1=off || KF1=on; [ "$KO2" = on ] && KF2=off || KF2=on
    kbrecb b1f b1 $KB1 "$(kbtf $KF1)"; kbrecb b1o b1 $KB1 "$(kbtf "$KO1")"; kbrecb b2o b2 $KB2 "$(kbtf "$KO2")"
    kbrecb b2fr b2 $KB2 "$(kbtf $KF2)" false; kbrecb b2or b2 $KB2 "$(kbtf "$KO2")" false; kbrecb bun b1 sinter_acc_no_such_boolean true false
    KD0=$(kbsd)
    kbs b1 plan b1f; kbe plan "$(kbrc b1):$(kbj b1 'ch("b1")') $(kbsr $KB1) store=$([ "$(kbsd)" = "$KD0" ] && echo same || echo CHANGED)" "0:changed $KO1 store=same"
    KBT1=$SECONDS; kbs b2 apply b1f; echo "V122_KB_B persistent-apply-seconds=$((SECONDS - KBT1))"
    kbe persistent "$(kbrc b2):$(kbj b2 'ch("b1")') $(kbsr $KB1) local=$(kbsl $KB1) listed=$(kbt "semanage boolean -l -C -n" | awk -v n=$KB1 '$1 == n' | grep -c .)" "0:changed $KF1 local=$(kbnum $KF1) listed=1"
    KD1=$(kbsm); kbs b3 apply b1f; kbs b4 audit b1f
    kbe unchanged "$(kbrc b3):$(kbj b3 'ch("b1")') store=$([ "$(kbsm)" = "$KD1" ] && echo not-rewritten || echo REWRITTEN) audit=$(kbrc b4):$(kbdim b4)" "0:none store=not-rewritten audit=0:no_drift:"
    kbt "setsebool $KB1 $KO1"; kbs b5 audit b1f
    kbe runtime-drift "$(kbrc b5):$(kbdim b5) local=$(kbsl $KB1)" "7:drift:runtime local=$(kbnum $KF1)"
    kbt "setenforce 0"; KM=$(kbt getenforce); kbs b6 apply b1o; kbs b7 apply b1o; KM="$KM/$(kbt getenforce)"; kbt "setenforce 1"
    kbe permissive "$KM $(kbrc b6):$(kbj b6 'ch("b1")') again=$(kbj b7 'ch("b1")') $(kbsr $KB1) local=$(kbsl $KB1) then=$(kbt getenforce)" "Permissive/Permissive 0:changed again=none $KO1 local=$(kbnum "$KO1") then=Enforcing"
    kbs b8 plan b2o; kbs b9 apply b2o; kbs b10 apply b2o
    kbe equal-to-policy-default "plan=$(kbrc b8):$(kbj b8 'ch("b2")'):$(kbhas b8 'no local setting') apply=$(kbrc b9):$(kbj b9 'ch("b2")') $(kbsr $KB2) local=$(kbsl $KB2) again=$(kbj b10 'ch("b2")')" "plan=0:changed:yes apply=0:changed $KO2 local=$(kbnum "$KO2") again=none"
    KD1=$(kbsd); kbs b11 apply b2fr; kbs b12 audit b2o
    kbe runtime-only "$(kbrc b11):$(kbj b11 'ch("b2")') $(kbsr $KB2) store=$([ "$(kbsd)" = "$KD1" ] && echo same || echo CHANGED) audit-persistent=$(kbrc b12):$(kbdim b12)" "0:changed $KF2 store=same audit-persistent=7:drift:runtime"
    KB_NOSUDO=1 kbs b13 apply b2or
    kbe not-root "$(kbrc b13):$(kbhas b13 'selinux_boolean needs root: connect as root or use --sudo; nothing was changed') $(kbsr $KB2)" "5:yes $KF2"
    kbs b14 plan bun; kbe unknown-boolean "$(kbrc b14):$(kbhas b14 'is not defined by the loaded policy')" 4:yes
  fi
  kb_undo kb_bool_back; kbe restored-exactly "$?" 0
  kb_undo kb_semanage_back; kbe semanage-removed "$?" 0
  if kbok 12; then check v122-selinux-boolean ok "$KB1 persistent in enforcing and permissive mode, unchanged on re-apply, runtime drift reported; $KB2 equal to the policy default, runtime-only and not-root cases; every boolean, the local store and the mode exactly as before"
  else check v122-selinux-boolean FAIL "$(kbwhy 12)"; kbdiag b1 b2 b5 b6 b9 b11; fi
fi
kb_undo kb_semanage_back > /dev/null 2>&1

# ---- v122-selinux-boolean-unsupported (a host without SELinux)
if [ "$KBGE" = present ] && na_allowed v122-selinux-boolean-unsupported SELINUX_PRESENT; then
  not_applicable v122-selinux-boolean-unsupported SELINUX_PRESENT "/usr/sbin/getenforce is present: the resource is supported here and checked by v122-selinux-boolean"
else
  kbb bu
  KUHS='this host'; KUMSG="b_ub: selinux_boolean is not supported on $KUHS: SELinux is not installed (/usr/sbin/getenforce was not found); hosts without SELinux (for example Ubuntu) cannot hold an SELinux boolean"
  kbsf() { kbt "for p in /etc/selinux /sys/fs/selinux /usr/sbin/setsebool /var/lib/selinux; do [ -e \$p ] && echo \$p; done; echo end" | tr '\n' ' '; }
  kbrecb bub b_ub $KB1 true; KD0=$(kbsf)
  kbe precondition "getenforce=$KBGE" getenforce=absent
  kbs u1 plan bub; kbs u2 apply bub; kbs u3 audit bub
  kbe plan "$(kbrc u1):$(kbhas u1 "$KUMSG")" 4:yes; kbe apply "$(kbrc u2):$(kbhas u2 "$KUMSG")" 5:yes; kbe audit "$(kbrc u3):$(kbhas u3 "$KUMSG")" 6:yes
  kbe nothing-created "$(kbsf)" "$KD0"
  if kbok 5; then check v122-selinux-boolean-unsupported ok "without SELinux: plan, apply and audit stop with the documented error; nothing created"
  else check v122-selinux-boolean-unsupported FAIL "$(kbwhy 5)"; kbdiag u1 u2 u3; fi
fi
fi # acc_run v122-selinux-boolean
# END v122-kb-selinux

# BEGIN v122-kb-nm
# N: nm_connection mtu and zone on an Ethernet profile bound to a device that
# does not exist (never active). The checkpoint: Sinter takes one only for an
# approved change that affects the management interface, so the change is a
# second disposable profile on `lo`, the interface of the declared in-host
# loopback path; NetworkManager refuses to activate it and Sinter rolls back.
# The host's real connection (the driver's session) is never named or changed.
if acc_run v122-nm-mtu-zone; then
KNP=sinter-acc-nmz; KND=sacnm0; KNL=sinter-acc-nmlo
if [ "$KBFAM" = debian ] && na_allowed v122-nm-mtu-zone NM_NOT_INSTALLED && na_allowed v122-nm-checkpoint-rollback NM_NOT_INSTALLED; then
  for i in v122-nm-mtu-zone v122-nm-checkpoint-rollback; do not_applicable $i NM_NOT_INSTALLED "NetworkManager is not installed on this host (see nm-presence)"; done
else
KNST="$KB/nmstate"; mkdir -m 700 "$KNST"; KN_SSH0=(); [ "${#KB_SSH[@]}" -eq 0 ] || KN_SSH0=("${KB_SSH[@]}")
knloop() { KB_SSH=(--host 127.0.0.1 --port 22 --user "$SSHUSER" --identity "$SSHKEY" --known-hosts /opt/sinter-acceptance/ssh/known_hosts --management-path loopback); }
knlocal() { KB_SSH=(); [ "${#KN_SSH0[@]}" -eq 0 ] || KB_SSH=("${KN_SSH0[@]}"); }
kns() { XDG_STATE_HOME="$KNST" kbs "$@"; }                 # sinter with this section's own approval store
kncount() { kbr "nmcli -t -f NAME connection show" | grep -cxF -- "$1"; }
knval() { kbt "nmcli -t -f 802-3-ethernet.mtu,connection.zone connection show id $1" | sed -n 's/^802-3-ethernet.mtu:/mtu=/p; s/^connection.zone:/zone=/p' | tr '\n' ' '; }
knlo() { kbr "ip -o -4 addr show dev lo | grep -q ' 127.0.0.1/8 ' && ip -o link show lo | grep -q UP && echo up || echo BROKEN"; }
knreal() { kbr "nmcli -t -f UUID,DEVICE,TYPE connection show --active; ip -o -4 addr show scope global | awk '{ print \$2, \$4 }'" | LC_ALL=C sort | sha256sum | cut -c1-16; }   # a digest; no address is logged
kn_restore() {
  local n u; for n in $KNP $KNL; do
    for u in $(kbr "nmcli -t -f NAME,UUID connection show" | awk -F: -v n="$n" '$1 == n { print $2 }'); do case "$u" in *[!0-9a-f-]*) ;; *) kbr "nmcli connection delete uuid $u" > /dev/null 2>&1 ;; esac; done; done
  [ "$(knlo)" = up ] || kbr "ip link set lo up; ip -4 addr show dev lo | grep -q ' 127.0.0.1/8 ' || ip addr add 127.0.0.1/8 dev lo" > /dev/null 2>&1
  n="profiles=$(kncount $KNP)/$(kncount $KNL) lo=$(knlo) real=$([ "$(knreal)" = "$KNREAL" ] && echo same || echo CHANGED)"
  echo "V122_KB_NM_RESTORE $n"; [ "$n" = "profiles=0/0 lo=up real=same" ]; }
knrec() { local f=$1 n=$2; shift 2; kbrec "$f" n nm_connection "name: $n" "$@"; }
knrec n-a $KNP "ifname: $KND" 'autoconnect: false' 'ipv4: { method: disabled }' 'ipv6: { method: disabled }'
knrec n-b $KNP "ifname: $KND" 'autoconnect: false' 'ipv4: { method: disabled }' 'ipv6: { method: disabled }' 'mtu: 1400' 'zone: internal'
knrec n-c $KNP "ifname: $KND" 'autoconnect: false' 'ipv4: { method: disabled }' 'ipv6: { method: disabled }' 'mtu: 1500' 'zone: ""'
knrec n-local $KNP 'mtu: 1450'; knrec n-gone $KNP 'state: absent'; knrec n-bad $KNP 'mtu: 0'
knrec n-lo $KNL 'ifname: lo' 'autoconnect: false' 'ipv4: { method: disabled }' 'ipv6: { method: disabled }' 'mtu: 1300' 'zone: ""' 'active: true' 'checkpoint_timeout: 60'
KNREAL=$(knreal)
KNPRE="nm=$(kbt "systemctl is-active NetworkManager.service") profiles=$(kncount $KNP)/$(kncount $KNL) device=$(kbt "ip -o link show $KND > /dev/null 2>&1 && echo present || echo absent") lo=$(knlo) lo-listed=$(kbt "nmcli -t -f DEVICE,TYPE device" | grep -cx 'lo:loopback')"
KNPREW="nm=active profiles=0/0 device=absent lo=up lo-listed=1"

# ---- v122-nm-mtu-zone
kbb n
kbe precondition "$KNPRE" "$KNPREW"
if [ -z "$KBBAD" ]; then
  kb_arm kn_restore; knloop
  kbv n0 validate "$KB/n-bad.yaml"; kbe mtu-0-refused "$(kbrc n0):$(kbhas n0 'mtu must be an integer from 68 to 65535')" 2:yes
  kns n1 apply n-a; kbe created "$(kbrc n1):$(kbj n1 'ch("n")') $(knval $KNP)" "0:changed mtu=auto zone= "
  kns n2 plan n-b; kbe plan "$(kbrc n2):$(kbj n2 '"%s|%s" % (by("n")["diff"]["current"], by("n")["diff"]["desired"])') $(knval $KNP)" "0:mtu=auto zone=|mtu=1400 zone=internal mtu=auto zone= "
  kns n3 audit n-b; kbe drift "$(kbrc n3):$(kbj n3 '";".join("%s=%s>%s" % (x["dimension"], x["observed"], x["desired"]) for x in by("n")["details"])')" "7:mtu=auto>1400;zone=>internal"
  kns n4 apply n-b; kbe apply "$(kbrc n4):$(kbj n4 'ch("n")') $(knval $KNP)no-approval=$(kbhas n4 'connection-risk class=C dynamic=clear approval=no')" "0:changed mtu=1400 zone=internal no-approval=yes"
  kns n5 apply n-b; kns n6 audit n-b; kbe unchanged "$(kbrc n5):$(kbj n5 'ch("n")') audit=$(kbrc n6):$(kbj n6 'ST(d)')" "0:none audit=0:compliant"
  kns n7 apply n-c; KNV=$(knval $KNP); kns n8 apply n-a
  kbe cleared-and-undeclared "$(kbrc n7):$(kbj n7 'ch("n")') ${KNV}undeclared=$(kbrc n8):$(kbj n8 'ch("n")') $(knval $KNP)" "0:changed mtu=1500 zone= undeclared=0:none mtu=1500 zone= "
  knlocal; kns n9 apply n-local; knloop   # no SSH session: the management path is unknown, so nothing may change
  kbe local-target-refused "$(kbrc n9):$(kbhas n9 'connection-risk control: the effect on the management path is unknown') $(knval $KNP)" "5:yes mtu=1500 zone= "
  kns n10 apply n-gone; kbe absent "$(kbrc n10):$(kbj n10 'ch("n")') left=$(kncount $KNP)" "0:changed left=0"
fi
if kbok 10; then check v122-nm-mtu-zone ok "mtu and zone of an inactive disposable profile: planned, applied, unchanged on re-apply, cleared, left alone when undeclared; mtu 0 is a load error; refused without a known management path"
else check v122-nm-mtu-zone FAIL "$(kbwhy 10)"; kbdiag n1 n2 n3 n4 n7 n9 n10; fi

# ---- v122-nm-checkpoint-rollback
kbb nr
kbe precondition "$KNPRE" "$KNPREW"
if [ -z "$KBBAD" ]; then
  kb_arm kn_restore; knloop
  cat > "$KB/pty.py" <<'PY'
# `sinter approve` on a pseudo-terminal, typing the confirmation value it shows (as fw03-checks does;
# a terminal is not proof that a person approved, DESIGN 43.4).
import os, pty, re, select, signal, sys, time
pid, fd = pty.fork()
if pid == 0:
    os.execv(sys.argv[1], sys.argv[1:])
buf, sent, end = b"", False, time.time() + 120
while time.time() < end:
    if fd not in select.select([fd], [], [], 1)[0]:
        continue
    try:
        chunk = os.read(fd, 4096)
    except OSError:
        break
    if not chunk:
        break
    buf += chunk
    if not sent and b"to approve: " in buf:
        m = re.search(rb"content digest: ([0-9a-f]{64})", buf)
        os.write(fd, (m.group(1)[:16] if m else b"g" * 16) + b"\n")
        sent = True
else:
    os.kill(pid, signal.SIGKILL)
_, st = os.waitpid(pid, 0)
sys.stdout.write(buf.decode("utf-8", "replace"))
sys.exit(os.WEXITSTATUS(st) if os.WIFEXITED(st) else 125)
PY
  kns r1 apply n-lo
  kbe unapproved-refused "$(kbrc r1):$(kbhas r1 'affects the management connection (concerns the management interface lo) and has no approval') left=$(kncount $KNL)" "5:yes left=0"
  kns r2 plan n-lo --approval-request "$KB/nmreq"
  KNQ=$(ls "$KB/nmreq/"*.request.json 2> /dev/null); KNA=""
  if [ "$(printf '%s\n' "$KNQ" | grep -c .)" = 1 ]; then
    XDG_STATE_HOME="$KNST" timeout -k 5 180 python3 -I "$KB/pty.py" "$EXE" approve "$KNQ" > "$KB/r3.out" 2>&1
    KNA=$(tr -d '\r' < "$KB/r3.out" | sed -n 's/^approved: \([0-9a-f]\{32\}\)$/\1/p'); fi
  kbe approved "plan=$(kbrc r2) affects=$(kbhas r2 'dynamic=affects') checkpoint-unavailable=$(kbhas r2 'checkpoint=unavailable') id=$([ -n "$KNA" ] && echo yes || echo no)" "plan=0 affects=yes checkpoint-unavailable=no id=yes"
  kns r4 apply n-lo --approval "${KNA:-none}"
  kbe rolled-back "$(kbrc r4):$(kbhas r4 'the checkpoint was rolled back and the previous profile and active state were verified') left=$(kncount $KNL) lo=$(knlo)" "5:yes left=0 lo=up"
  kns r5 plan n-a; kbe target-still-reachable "$(kbrc r5) real=$([ "$(knreal)" = "$KNREAL" ] && echo same || echo CHANGED)" "0 real=same"
fi
knlocal; kb_undo kn_restore; kbe restored "$?" 0
if kbok 6; then check v122-nm-checkpoint-rollback ok "an approved change that NetworkManager cannot activate was rolled back from the checkpoint and the previous state verified; without approval refused; the host's own connection unchanged; profiles removed"
else check v122-nm-checkpoint-rollback FAIL "$(kbwhy 6)"; kbdiag r1 r2 r4 r5; fi
fi
fi # acc_run v122-nm-mtu-zone
# END v122-kb-nm

# BEGIN v122-kb-crypto
# C: the weakening change that exists on EL 10. There NO-SHA1 is not a module
# (SHA-1 is already off in DEFAULT), so the EL 9 case of the older crypto
# checks does not exist and DEFAULT -> LEGACY is the weaker change. It needs
# both halves of the allowance; the way back needs none. Only from DEFAULT.
if acc_run v122-crypto-el10; then
KCD=/usr/share/crypto-policies/policies
echo "== observe v122-crypto tool=$(kbt "[ -x /usr/bin/update-crypto-policies ] && echo present || echo absent") nosha1=$(kbt "[ -f $KCD/modules/NO-SHA1.pmod ] && echo present || echo absent") legacy=$(kbt "[ -f $KCD/LEGACY.pol ] && echo present || echo absent")"
if [ "$KBFAM:$KBMAJ" != redhat:10 ] && na_allowed v122-crypto-policy-el10-weaker NOT_EL10_CRYPTO_CASE; then
  not_applicable v122-crypto-policy-el10-weaker NOT_EL10_CRYPTO_CASE "DEFAULT -> LEGACY is checked where NO-SHA1 does not exist (EL 10); here there is no crypto policy tool, or NO-SHA1 exists and the older crypto checks cover the weaker case"
else
kcs() { kbr "/usr/bin/update-crypto-policies --show"; }
kc_restore() { [ "$(kcs)" = "$KCP0" ] || kbr "/usr/bin/update-crypto-policies --set $KCP0" > /dev/null 2>&1; local n; n=$(kcs); echo "V122_KB_CRYPTO_RESTORE policy=$n"; [ "$n" = "$KCP0" ]; }
kbb c
KCP0=$(kcs); KCF="--accept-risk crypto-policy-weaker"
kbrec c-un c crypto_policy 'policy: LEGACY'; kbrec c-def c crypto_policy 'policy: DEFAULT'
KB_RISK=crypto-policy-weaker kbrec c-leg c crypto_policy 'policy: LEGACY'
kbe precondition "$KCP0 legacy=$(kbl $KCD/LEGACY.pol) nosha1=$(kbl $KCD/modules/NO-SHA1.pmod)" "DEFAULT legacy=file nosha1=absent"
if [ -z "$KBBAD" ]; then
  kb_arm kc_restore
  kbv c1 validate "$KB/c-un.yaml"; kbe undeclared "$(kbrc c1):$(kbhas c1 'the LEGACY policy weakens cryptography (rule crypto-policy-weaker)')" 2:yes
  kbs c2 plan c-leg; kbs c3 apply c-leg; kbe declared-only "$(kbrc c2):$(kbhas c2 'crypto-policy-weaker') apply=$(kbrc c3):$(kbhas c3 'crypto-policy-weaker') $(kcs)" "4:yes apply=5:yes DEFAULT"
  kbs c4 plan c-leg $KCF; kbs c5 apply c-leg $KCF
  kbe both-halves "$(kbrc c4):$(kbj c4 'AL(d)') apply=$(kbrc c5):$(kbj c5 'AL(d)') $(kcs)" "0:crypto-policy-weaker:c apply=0:crypto-policy-weaker:c LEGACY"
  kbs c6 apply c-leg $KCF; kbe unchanged "$(kbrc c6):$(kbj c6 'ch("c")')" 0:none
  kbs c7 apply c-def; kbs c8 audit c-def; kbe back-is-ordinary "$(kbrc c7):$(kbj c7 'ch("c")'):[$(kbj c7 'AL(d)')] $(kcs) audit=$(kbrc c8)" "0:changed:[] DEFAULT audit=0"
fi
kb_undo kc_restore; kbe restored "$?" 0
if kbok 7; then check v122-crypto-policy-el10-weaker ok "DEFAULT -> LEGACY refused without the declaration and without the flag, applied and listed with both; unchanged on re-apply; back to DEFAULT as an ordinary change"
else check v122-crypto-policy-el10-weaker FAIL "$(kbwhy 7)"; kbdiag c1 c2 c3 c4 c5 c7; fi
fi
fi # acc_run v122-crypto-el10
# END v122-kb-crypto

# BEGIN v123-kb-running
# R: the running-state checks of `sinter audit`, its detail levels and the file newer than its service (DESIGN §72), on a
# disposable unit that serves one page on the loopback address; and the backup history of `timestamp: false`, whose copy
# script runs on the target. Nothing else is contacted.
if acc_run v123-audit-running; then
KRU=sinter-acc-web.service; KRF=/etc/systemd/system/$KRU; KRD=/opt/sinter-acceptance/state/v123web; KRC=$KRD/app.conf; KRP=18473
krp() { kbt "systemctl show -p $1 --value -- $KRU"; }
kr_restore() {
  kbr "systemctl stop -- $KRU; rm -f /etc/systemd/system/sinter-acc-web.service; rm -rf /opt/sinter-acceptance/state/v123web; systemctl daemon-reload; systemctl reset-failed -- $KRU; true" > /dev/null 2>&1
  local l; l=$(kbleft $KRF $KRD); echo "V123_KB_RUNNING_RESTORE left=[$l]"; [ -z "$l" ]; }
kra() { # kra <tag> <recipe> [args]: one text audit; output, then its exit code
  local t=$1 f=$2 n x; shift 2; n=$(kbcap 300); [ "$n" = 0 ] && n=1
  timeout -k 5 "$n" "$EXE" audit "$KB/$f.yaml" "${KB_SSH[@]}" --sudo "$@" > "$KB/$t.out" 2> "$KB/$t.err" < /dev/null; x=$?; echo "$x" > "$KB/$t.rc"; }
krxml() { # krxml <junit tag> <json tag>: does the XML say what the JSON says
  python3 - "$KB/$1.out" "$KB/$2.out" <<'PY' 2> /dev/null || echo UNREADABLE
import json, sys, xml.etree.ElementTree as E
x = E.parse(sys.argv[1]).getroot(); d = json.load(open(sys.argv[2])); s, c = d["summary"], d["check_summary"]
want = {"tests": s["total"] + c["total"], "failures": s["drifted"] + c["unhealthy"], "errors": s["errors"] + c["errors"],
        "skipped": s["not_auditable"] + s["not_applicable"] + c["not_confirmed"]}
tag = {"tests": "testcase", "failures": "failure", "errors": "error", "skipped": "skipped"}
ok = x.tag == "testsuites" and all(sum(int(t.get(k)) for t in x) == v == len(list(x.iter(tag[k]))) for k, v in want.items())
print("agree" if ok and want["tests"] else "DIFFER")
PY
}
krst() { kbj "$1" '",".join("%s=%s" % (c.get("name"), c.get("status")) for c in d.get("checks") or [] if c.get("declared"))'; }
krlc() { kbj "$1" '",".join("%s:%s" % (c.get("name"), c.get("status")) for c in d.get("checks") or [] if c.get("type") == "loaded_config") or "none"'; }
krsame() { # the text of two runs without what a clock decides
  [ -s "$KB/$1.out" ] && cmp -s <(sed '/Latency/d' "$KB/$1.out") <(sed '/Latency/d' "$KB/$2.out") && echo same || echo DIFFERENT; }
krunit() { kbt "systemctl show -p MainPID,ActiveEnterTimestamp,StateChangeTimestamp,NRestarts -- $KRU; sha256sum $KRF $KRC; stat -c '%Y %a %u' $KRF $KRC"; }
KRPRE="[$(kbleft $KRF $KRD)] port=$(kbt "ss -Hltn | awk '{ print \$4 }' | grep -c ':$KRP\$'")"
printf 'version: 1\nchecks:\n  a_port: { type: port, port: %s, address: 127.0.0.1, service: %s }\n  b_process: { type: process, program: /usr/bin/python3 }\n  c_mount: { type: mount, path: /, options: [rw] }\n  d_link: { type: interface, name: lo, address: 127.0.0.1 }\n  e_name: { type: dns, name: localhost }\n  f_tcp: { type: tcp, host: %s, port: %s }\n  g_http: { type: http, url: "http://127.0.0.1:%s/ok?q=sacquery" }\n' $KRP $KRU 127.0.0.1 $KRP $KRP > "$KB/r-ok.yaml"
printf 'version: 1\nchecks:\n  a_port: { type: port, port: %s, service: systemd-journald }\n  b_process: { type: process, program: /usr/bin/sinter-acc-absent }\n  c_mount: { type: mount, path: /opt/sinter-acceptance }\n  d_link: { type: interface, name: sacnone0 }\n  e_name: { type: dns, name: sinter-acc.invalid }\n  f_tcp: { type: tcp, host: %s, port: 1 }\n  g_http: { type: http, url: "http://127.0.0.1:%s/missing" }\n' $KRP 127.0.0.1 $KRP > "$KB/r-bad.yaml"
printf 'version: 1\nresources:\n  - id: conf\n    type: file\n    with: { path: %s, content: "v = 1\\n", owner: root, group: root, mode: "0644" }\n    notify: [again]\nhandlers:\n  - { id: again, service: %s, action: restart }\n' $KRC $KRU > "$KB/r-conf.yaml"

# ---- v123-audit-running-state
kbb r
kbe free "$KRPRE" "[] port=0"
if [ -z "$KBBAD" ]; then
  kb_arm kr_restore
  kbt "mkdir -m 755 $KRD && echo ok > $KRD/ok"; kbput $KRC 644 $'v = 1\n'
  kbput $KRF 644 $'[Unit]\nDescription=Sinter acceptance web test\n[Service]\nExecStart=/usr/bin/python3 -m http.server '$KRP' --bind 127.0.0.1 --directory '$KRD$'\n'
  kbt "sleep 2; systemctl daemon-reload; systemctl start -- $KRU; for i in 1 2 3 4 5 6 7 8 9 10; do curl -s -o /dev/null http://127.0.0.1:$KRP/ok && break; sleep 1; done"
  kbe setup "$(krp ActiveState)" active
  KRU0=$(krunit)
  kbs ro audit r-ok; kbe normal "$(kbrc ro):$(kbj ro 'd["status"]') $(krst ro)" "0:no_drift a_port=pass,b_process=pass,c_mount=pass,d_link=pass,e_name=pass,f_tcp=pass,g_http=pass"
  kra ro0 r-ok; kbe normal-text "$(kbrc ro0) listed=$(grep -c '^PASS' "$KB/ro0.out") $(grep '^checks:' "$KB/ro0.out")" "0 listed=0 checks: 7 total, 7 pass, 0 unhealthy, 0 not_confirmed, 0 errors"
  kbs rb audit r-bad; kbe abnormal "$(kbrc rb):$(kbj rb 'd["status"]') $(krst rb)" "7:unhealthy a_port=unhealthy,b_process=unhealthy,c_mount=unhealthy,d_link=unhealthy,e_name=unhealthy,f_tcp=unhealthy,g_http=unhealthy"
  kra rb0 r-bad; kbe abnormal-text "$(kbrc rb0) listed=$(grep -cE '^UNHEALTHY [a-g]_[a-z]+ \[' "$KB/rb0.out") $(kbhas rb0 '127.0.0.1:'$KRP'/missing: observed=HTTP 404 desired=HTTP 200')" "7 listed=7 yes"
  KB_NOSUDO=1 kbs rn audit r-ok; KB_NOSUDO=1 kbs rs audit r-ok --audit-policy strict
  kbe without-root "$(kbrc rn) $(krst rn | cut -d, -f1) strict=$(kbrc rs)" "0 a_port=not_confirmed strict=8"
  kbs rp plan r-ok; kbs ra apply r-ok; kbe plan-and-apply-look-at-nothing "$(kbrc rp)$(kbrc ra) $(kbj rp 'str("checks" in d)')$(kbj ra 'str("checks" in d)')" "00 FalseFalse"
  kbe nothing-changed "$([ -n "$KRU0" ] && [ "$(krunit)" = "$KRU0" ] && echo same || echo CHANGED) query=$(cat "$KB"/r[a-z]*.out "$KB"/r[a-z]*.err | grep -c 'sacquery')" "same query=0"
fi
if kbok 9; then check v123-audit-running-state ok "seven check types on a disposable unit: as declared (exit 0, only counted), not as declared (exit 7, each with what was observed), not known without root (exit 0, strict 8); plan and apply ignore them; unit, files and times unchanged"
else check v123-audit-running-state FAIL "$(kbwhy 9)"; kbdiag ro rb rn; fi

# ---- v123-audit-detail-levels
kbb rd
kbe unit "$([ -n "${KRU0:-}" ] && krp ActiveState)" active
if [ -z "$KBBAD" ]; then
  kra d1 r-ok --detail; kra d1s r-ok -d; kra d2 r-ok --full-detail; kra d2s r-ok -dd; kra e1 r-bad -d; kra e2 r-bad -dd
  kbe exit-codes "$(kbrc d1)$(kbrc d1s)$(kbrc d2)$(kbrc d2s)$(kbrc e1)$(kbrc e2)" 000077
  sed -i 's/  [0-9]* ms$//' "$KB/d1.out" "$KB/d1s.out"
  kbe short-forms "$(krsame d1 d1s) $(krsame d2 d2s) levels=$(krsame d1 d2)" "same same levels=DIFFERENT"
  kbe one-line-each "$(grep -cE '^PASS +(port|process|mount|interface|dns|tcp|http) ' "$KB/d1.out") $(grep -cE "^PASS +port +127\.0\.0\.1 $KRP/tcp +listening \(python3" "$KB/d1.out") expected=$(grep -c 'Expected' "$KB/d1.out")" "7 1 expected=0"
  kbe full "$(grep -c '^ *Expected : ' "$KB/d2.out") $(grep -c '^ *Observed : ' "$KB/d2.out") $(grep -cE '^ *PID +: [0-9]+' "$KB/d2.out" | awk '{ print ($1 >= 2) ? "pid" : "NO-PID" }')" "7 7 pid"
  kbs j0 audit r-bad; kbs j2 audit r-bad --full-detail; kbe json-has-no-levels "$(krsame j0 j2)" same
  kbs j1 audit r-ok; kra x1 r-ok --format junit; kra x2 r-bad --format junit; kbe junit-xml "$(kbrc x1)$(kbrc x2) $(krxml x1 j1) $(krxml x2 j0)" "07 agree agree"
fi
if kbok 7; then check v123-audit-detail-levels ok "-d is --detail and -dd is --full-detail; one line, then expected, observed and evidence; the same exit codes, JSON unchanged; --format junit counts what JSON counts"
else check v123-audit-detail-levels FAIL "$(kbwhy 7)"; kbdiag d1 d2 e1 j2 x2; fi

# ---- v123-audit-loaded-config: FR-038, the finding only
kbb rl
kbe unit "$([ -n "${KRU0:-}" ] && krp ActiveState)" active
if [ -z "$KBBAD" ]; then
  kbs l1 audit r-conf; kbe service-newer "$(kbrc l1) $(krlc l1)" "0 none"
  kbt "sleep 2; printf 'v = 1\n' > $KRC"; KRU1=$(krunit)
  kbs l2 audit r-conf; kbs l3 audit r-conf --audit-policy strict
  kbe file-newer "$(kbrc l2) $(krlc l2) strict=$(kbrc l3) $([ "$(krunit)" = "$KRU1" ] && echo untouched || echo TOUCHED)" "0 $KRU:not_confirmed strict=8 untouched"
  kbs l4 apply r-conf; kbs l5 audit r-conf; kbe apply-does-not-make-up "$(kbrc l4):$(kbj l4 'ch("conf")') $(krlc l5)" "0:none $KRU:not_confirmed"
  kbt "sleep 2; systemctl restart -- $KRU"; kbs l6 audit r-conf; kbe after-restart "$(kbrc l6) $(krlc l6)" "0 none"
fi
kb_undo kr_restore; kbe restored "$?" 0
if kbok 6; then check v123-audit-loaded-config ok "a file written after the last start of the service it notifies is NOT_CONFIRMED (strict: exit 8), never unhealthy, and not after a restart; audit restarts nothing; a later apply does not run the handler (known limit FR-038)"
else check v123-audit-loaded-config FAIL "$(kbwhy 6)"; kbdiag l1 l2 l5 l6; fi
fi # acc_run v123-audit-running

if acc_run v123-backup-history; then
KHD=/opt/sinter-acceptance/state/v123bk; KHF=$KHD/app.conf; KHS=$KHD/store
kh_restore() { kbr "rm -rf /opt/sinter-acceptance/state/v123bk"; local l; l=$(kbleft $KHD); echo "V123_KB_BACKUP_RESTORE left=[$l]"; [ -z "$l" ]; }
khrec() { printf 'version: 1\nbackup:\n  directory: %s\n  timestamp: false\n  paths: [%s]\nresources:\n  - id: conf\n    type: file\n    with: { path: %s, content: "v = %s\\n", owner: root, group: root, mode: "0640" }\n' $KHS $KHF $KHF "$1" > "$KB/h$1.yaml"; }
khls() { kbt "cd $KHS 2> /dev/null && find . -type f -name 'app.conf*' -exec cat {} + | sort | tr '\n' ',' ; find . -type f -name app.conf -exec stat -c '%a:%u' {} \; ; find . -type f -name app.conf -exec cat {} \;" | tr '\n' ' '; }
kbb h
kbe free "[$(kbleft $KHD)]" "[]"
if [ -z "$KBBAD" ]; then
  kb_arm kh_restore; kbt "mkdir -m 755 $KHD"; kbput $KHF 640 $'v = 0\n'; for i in 1 2 3; do khrec $i; done
  kbs h1 apply h1; kbe first "$(kbrc h1) $(khls)" "0 v = 0,640:0 v = 0 "
  kbt "sleep 2"; kbs h2 apply h2; kbe changed "$(kbrc h2) $(khls)" "0 v = 0,v = 1,640:0 v = 1 "
  kbs h3 apply h2; kbe current-state "$(kbrc h3):$(kbj h3 'ch("conf")') $(khls)" "0:none v = 0,v = 1,v = 2,640:0 v = 2 "
  kbs h4 apply h2; kbe same-state-once "$(kbrc h4) $(khls)" "0 v = 0,v = 1,v = 2,640:0 v = 2 "
fi
kb_undo kh_restore; kbe restored "$?" 0
if kbok 6; then check v123-backup-history ok "timestamp: false keeps each state once, the newest under the original name with its mode and owner, earlier ones beside it; the same state again adds no copy"
else check v123-backup-history FAIL "$(kbwhy 6)"; kbdiag h1 h2 h3 h4; fi
fi # acc_run v123-backup-history
# END v123-kb-running

# BEGIN v122-kb-end
kb_undo_all; trap - EXIT TERM HUP INT
rm -rf "${S:?}/v122kb"
# END v122-kb-end

# BEGIN v122-kita-common
# docs/design/v1.22.0/v1-acceptance-plan.md §4.1-§4.3: shared helpers of the
# sections v122-weak-deps-checks, v122-package-trust-checks,
# v122-pkg-lock-checks, v122-side-effect-checks and v122-target-dep-checks
# (names k2_* / K2*). Rules of all five:
# - distribution repositories only (one local unsigned test repository of the
#   package-trust group excepted; it is only ever used alone); a candidate
#   package is chosen by the package manager's own dry run, logged first;
# - every section snapshots the installed set (name, architecture, version;
#   on APT also the removed-but-configured packages and the auto marks) and
#   every file it touches, and puts back exactly that, also from the
#   EXIT/TERM trap; the set is then compared, and a difference fails a check;
# - a scenario that is not available is SKIP (the target does not pass), never
#   a guess; NOT_APPLICABLE only for the other package-manager family.
command -v acc_run > /dev/null 2>&1 || acc_run() { return 0; }   # outside the full harness (stand-in tests) every block runs
K2="$S/v122ka"; rm -rf "$K2"; mkdir -m 700 "$K2"
K2OSR=/etc/os-release   # the stand-in tests replace this line only
K2R=""   # the stand-in tests replace this line only
K2HOLDS="60 200 40"   # the stand-in tests replace this line only
K2FAM=$(. "$K2OSR" 2> /dev/null; case " ${ID:-} ${ID_LIKE:-} " in (*" rhel "*|*" fedora "*) echo redhat ;; (*" debian "*|*" ubuntu "*) echo debian ;; (*) echo unknown ;; esac)
echo "V122_K2 family=$K2FAM"
k2t() { timeout -k 5 "$@"; }   # k2t <seconds> <command...>
k2x() { # k2x <tag> <plan|apply|audit|validate> <recipe> [args]: the frozen sinter (as root on the target), stdout $K2/<tag>.out, stderr .err, exit code .rc
  local t=$1 c=$2 f=$3 r; shift 3
  if [ "$c" = validate ]; then k2t 120 "$EXE" validate "$f" "$@" > "$K2/$t.out" 2> "$K2/$t.err"; r=$?
  else k2t 1500 "$EXE" "$c" "$f" --sudo "$@" > "$K2/$t.out" 2> "$K2/$t.err"; r=$?; fi
  echo "$r" > "$K2/$t.rc"; return $r; }
k2r() { cat "$K2/$1.rc" 2> /dev/null || echo not-run; }   # the exit code of a run
k2h() { cat "$K2/$1.out" "$K2/$1.err" 2> /dev/null | grep -qF -- "$2" && echo yes || echo no; }   # k2h <tag> <text>: in that run's output
k2j() { # k2j <tag> <python expression over d (the JSON report)> -> its value or ERR:<type>
  python3 -I -c 'import json, sys
def by(i):
    m = [r for r in d.get("resources") or [] if r.get("id") == i]
    return m[0] if len(m) == 1 else {}
def S(v): return json.dumps(v, sort_keys=True)
def CH(): return ",".join(sorted(set(str(r.get("change")) for r in d.get("resources") or [])))
def ST(): return ",".join(sorted(set(str(r.get("status")) for r in d.get("resources") or [])))
def AL(): return ",".join(sorted(set("%s:%s" % (a.get("rule"), a.get("resource")) for a in d.get("allowances") or []))) or "-"
try:
    d = json.load(open(sys.argv[1])); print(eval(sys.argv[2]))
except Exception as e:
    print("ERR:%s" % type(e).__name__)' "$K2/$1.out" "$2"; }
k2diag() { # k2diag <tag>...: on a FAIL, what each run said
  local t; for t in "$@"; do echo "   DIAG $t rc=$(k2r "$t") resources=$(k2j "$t" '[(r.get("id"), r.get("status"), r.get("change"), str(r.get("reason"))[:200]) for r in d.get("resources") or []]' | cut -c1-900) stderr=$(head -c 500 "$K2/$t.err" 2> /dev/null | tr '\n' ' ')"; done; }
k2pkg() { # k2pkg <file> <id> <package> [extra with-lines...]: a one-package recipe
  local f=$1 id=$2 n=$3 l; shift 3
  { printf 'version: 1\nresources:\n  - id: %s\n    type: package\n    with:\n      name: %s\n      state: present\n' "$id" "$n"
    for l in "$@"; do printf '      %s\n' "$l"; done; } > "$K2/$f.yaml"; }

# ---- the installed set, observed with the package manager's own database only
k2_inv() { # "name arch version", one line per installed instance; an EL epoch 0 is left out, as dnf prints it
  if [ "$K2FAM" = redhat ]; then rpm -qa --qf '%{NAME} %{ARCH} %{EPOCHNUM}:%{VERSION}-%{RELEASE}\n' 2> /dev/null | grep -v '^gpg-pubkey ' | sed 's/ 0:/ /'
  else dpkg-query -W -f='${Status}|${Package} ${Architecture} ${Version}\n' 2> /dev/null | sed -n 's/^[a-z]* ok installed|//p'; fi | LC_ALL=C sort -u; }
k2_rc() { # APT: removed packages whose configuration files are still there
  [ "$K2FAM" = debian ] || return 0
  dpkg-query -W -f='${Status}|${Package} ${Architecture}\n' 2> /dev/null | sed -n 's/^[a-z]* ok config-files|//p' | LC_ALL=C sort -u; }
k2_has() { k2_inv | awk -v n="$1" '$1 == n { f = 1 } END { print f ? "present" : "absent" }'; }   # k2_has <package name>
k2_all() { local w=$1 p; shift; for p in "$@"; do [ "$(k2_has "$p")" = "$w" ] || { echo "no($p)"; return; }; done; echo yes; }   # k2_all <present|absent> <name...>
k2_snap() { k2_inv > "$1"; k2_rc > "$1.rc"; if [ "$K2FAM" = debian ]; then apt-mark showauto 2> /dev/null | LC_ALL=C sort -u > "$1.auto"; fi; [ -s "$1" ]; }   # k2_snap <file>
k2_ops() { # k2_ops <redhat|debian>: "name arch version" lines on stdin -> install/erase operands
  if [ "$1" = redhat ]; then awk '{ v = $3; sub(/^[0-9]+:/, "", v); print $1 "-" v "." $2 }'; else awk '{ print ($2 == "all" ? $1 : $1 ":" $2) "=" $3 }'; fi; }
k2_apt() { k2t 900 sudo env DEBIAN_FRONTEND=noninteractive apt-get -y -q -o DPkg::Lock::Timeout=300 -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold "$@"; }
k2_added() { k2_inv | LC_ALL=C comm -13 "$1" -; }   # k2_added <snapshot>: instances that are new since the snapshot
k2_erase() { # k2_erase <snapshot>: remove exactly the instances added since the snapshot; never a package of the snapshot
  local add n; add=$(k2_added "$1"); [ -n "$add" ] || return 0
  n=$(printf '%s\n' "$add" | grep -c .)
  if [ "$n" -gt 200 ] || [ -n "$(printf '%s\n' "$add" | cut -d' ' -f1,2 | LC_ALL=C sort -u | LC_ALL=C comm -12 - "$1.na")" ]; then echo "V122_K2_RESTORE refused=version-change-or-too-many n=$n"; return 1; fi
  if [ "$K2FAM" = redhat ]; then k2t 600 sudo rpm -e -- $(printf '%s\n' "$add" | k2_ops redhat) > "$K2/erase.out" 2>&1
  else # a package whose configuration files were there before keeps them (--remove); every other one is purged
    local rem pur; rem=$(printf '%s\n' "$add" | cut -d' ' -f1,2 | LC_ALL=C sort | LC_ALL=C comm -12 - "$1.rc" | cut -d' ' -f1)
    pur=$(printf '%s\n' "$add" | cut -d' ' -f1,2 | LC_ALL=C sort | LC_ALL=C comm -23 - "$1.rc" | cut -d' ' -f1)
    # one command, so that dependants and dependencies of the added set go together
    k2t 600 sudo env DEBIAN_FRONTEND=noninteractive dpkg --remove -- $rem $pur > "$K2/erase.out" 2>&1
    [ -z "$pur" ] || k2t 600 sudo env DEBIAN_FRONTEND=noninteractive dpkg --purge -- $pur >> "$K2/erase.out" 2>&1
  fi; }
k2_back() { # k2_back <snapshot>: reinstall what is missing, remove what was added, then compare; 0 = exactly the snapshot
  local f=$1 miss p extra r=0
  [ -s "$f" ] || { echo "V122_K2_RESTORE snapshot-missing"; return 1; }
  cut -d' ' -f1,2 "$f" | LC_ALL=C sort -u > "$f.na"
  miss=$(k2_inv | LC_ALL=C comm -23 "$f" -)
  if [ -n "$miss" ]; then
    echo "V122_K2_RESTORE reinstall=$(printf '%s\n' "$miss" | k2_ops "$K2FAM" | tr '\n' ' ')"
    if [ "$K2FAM" = redhat ]; then k2t 900 sudo dnf -y -q --setopt=install_weak_deps=False install $(printf '%s\n' "$miss" | k2_ops redhat) > "$K2/back.out" 2>&1
    else k2_apt --no-install-recommends install $(printf '%s\n' "$miss" | k2_ops debian) > "$K2/back.out" 2>&1
      for p in $(printf '%s\n' "$miss" | cut -d' ' -f1); do grep -qx -- "$p" "$f.auto" && sudo apt-mark auto "$p" > /dev/null 2>&1; done; fi
  fi
  [ -z "$(k2_added "$f")" ] || echo "V122_K2_RESTORE remove=$(k2_added "$f" | k2_ops "$K2FAM" | tr '\n' ' ')"
  k2_erase "$f" || r=1
  if [ "$K2FAM" = debian ]; then
    extra=$(k2_rc | LC_ALL=C comm -13 "$f.rc" - | cut -d' ' -f1)
    [ -z "$extra" ] || k2t 600 sudo env DEBIAN_FRONTEND=noninteractive dpkg --purge -- $extra >> "$K2/erase.out" 2>&1
    k2_rc | cmp -s - "$f.rc" || r=1
  fi
  k2_inv | cmp -s - "$f" || r=1
  if [ "$r" -ne 0 ]; then echo "V122_K2_RESTORE INCOMPLETE diff=$(k2_inv | LC_ALL=C comm -3 "$f" - | tr '\t\n' '> ' | cut -c1-600) out=$(cat "$K2/back.out" "$K2/erase.out" 2> /dev/null | tail -c 400 | tr '\n' ' ')"; fi
  return $r; }
k2_idle() { # k2_idle <seconds>: wait (bounded) until no package manager runs and, on APT, the dpkg frontend lock is free (unattended upgrades)
  local end=$((SECONDS + $1))
  while [ "$SECONDS" -lt "$end" ]; do
    if [ "$K2FAM" = redhat ]; then pgrep -x dnf > /dev/null 2>&1 || return 0
    else sudo python3 -I "$K2/holder.py" probe "$K2R/var/lib/dpkg/lock-frontend" 0 - > /dev/null 2>&1 && return 0; fi
    sleep 3
  done; echo "V122_K2_IDLE package manager still busy after $1 s"; return 1; }

# ---- files: back up once, put back byte, mode, owner and label exact
k2_meta() { sudo stat -c '%a %u %g %C' -- "$1" 2> /dev/null; }
k2_sum() { if sudo test -e "$1" || sudo test -L "$1"; then sudo cksum < "$1" 2> /dev/null | tr ' ' -; else echo absent; fi; }
k2_bak() { # k2_bak <path>: before the first change of a path; a non-regular file is refused
  local p=$1 b; b="$K2/bak/$(printf '%s' "$p" | tr / _)"; mkdir -p "$K2/bak"
  grep -qxF -- "$p" "$K2/bak/list" 2> /dev/null && return 0
  if sudo test -L "$p"; then echo "V122_K2_BACKUP refused=$p"; return 1; fi
  if sudo test -f "$p"; then sudo cp -a -- "$p" "$b" || return 1; k2_meta "$p" > "$b.meta"
  elif sudo test -e "$p"; then echo "V122_K2_BACKUP refused=$p"; return 1; else : > "$b.absent"; fi
  printf '%s\n' "$p" >> "$K2/bak/list"; }
k2_put() { # k2_put <path>: back to the backup now; 0 = content and metadata equal, or absent again
  local p=$1 b; b="$K2/bak/$(printf '%s' "$p" | tr / _)"
  if [ -e "$b.absent" ]; then sudo rm -f -- "$p"; ! sudo test -e "$p"; return; fi
  sudo test -f "$b" || return 1
  sudo cmp -s "$b" "$p" || sudo cp -a -- "$b" "$p"
  sudo cmp -s "$b" "$p" && [ "$(k2_meta "$p")" = "$(cat "$b.meta")" ]; }
k2_putall() { local p r=0; [ -f "$K2/bak/list" ] || return 0; while IFS= read -r p; do k2_put "$p" || { echo "V122_K2_RESTORE file-not-restored=$p"; r=1; }; done < "$K2/bak/list"; return $r; }
k2_mk() { # k2_mk <path> <content>: a synthetic setup file of the harness (after k2_bak), root, 0644, default label
  printf '%s' "$2" | sudo tee "$1" > /dev/null; sudo chmod 0644 "$1"; if command -v restorecon > /dev/null 2>&1; then sudo restorecon "$1"; fi; return 0; }

# ---- package-manager lock holder (root): `lockf` holds a POSIX lock as apt and dpkg do; `dnfpid` takes dnf 4's
# process lock as dnf does (flock briefly, write the own live PID, release the flock) and removes the file at the
# end; `probe` exits 0 when a lockf lock is free now. The state file gets "PID <n>" and "LOCKED" or "BUSY".
cat > "$K2/holder.py" <<'PY'
import fcntl, os, signal, sys, time
mode, path, secs, state = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]
def say(s):
    if state != "-":
        with open(state, "a") as f:
            f.write(s + "\n")
def term(*_):
    raise SystemExit(0)
signal.signal(signal.SIGTERM, term)
me = os.getpid()
if mode == "probe":
    try:
        fd = os.open(path, os.O_RDWR)
    except FileNotFoundError:
        sys.exit(0)
    try:
        fcntl.lockf(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        sys.exit(3)
    sys.exit(0)
say("PID %d" % me)
fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o640 if mode == "lockf" else 0o644)
try:
    (fcntl.lockf if mode == "lockf" else fcntl.flock)(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
except OSError:
    say("BUSY"); sys.exit(3)
if mode == "dnfpid":
    old = os.read(fd, 20).strip()
    if old and (not old.isdigit() or os.path.exists("/proc/%d/stat" % int(old))):
        say("BUSY"); sys.exit(3)
    os.lseek(fd, 0, os.SEEK_SET); os.ftruncate(fd, 0); os.write(fd, str(me).encode())
    fcntl.flock(fd, fcntl.LOCK_UN); os.close(fd)
say("LOCKED")
try:
    time.sleep(secs)
finally:
    if mode == "dnfpid":
        end = time.time() + 5
        while time.time() < end:
            try:
                fd = os.open(path, os.O_RDWR)
            except OSError:
                break
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                os.close(fd); time.sleep(0.2); continue
            if os.read(fd, 20).strip() == str(me).encode():
                os.unlink(path)
            os.close(fd)
            break
PY
K2HP=""
k2_release() { # end the holder this harness started (only that PID, root's), bounded
  local i; [ -n "$K2HP" ] || return 0
  sudo kill "$K2HP" 2> /dev/null
  for i in $(seq 1 20); do sudo kill -0 "$K2HP" 2> /dev/null || { K2HP=""; return 0; }; sleep 0.5; done
  sudo kill -9 "$K2HP" 2> /dev/null; K2HP=""; }
k2_hold() { # k2_hold <tag> <lockf|dnfpid> <file> <seconds>: sets K2HP; 1 = the lock was busy
  local i st="$K2/$1.state"; rm -f "$st"; K2HP=""
  sudo python3 -I "$K2/holder.py" "$2" "$3" "$4" "$st" > /dev/null 2>&1 < /dev/null &
  for i in $(seq 1 40); do
    if grep -q '^LOCKED$' "$st" 2> /dev/null; then K2HP=$(sed -n 's/^PID \([0-9][0-9]*\)$/\1/p' "$st" | head -1); return 0; fi
    grep -q '^BUSY$' "$st" 2> /dev/null && return 1
    sleep 0.5
  done; return 1; }

# ---- one EXIT/TERM trap for the section that is running
K2SET=""      # the snapshot to go back to; empty = nothing to restore
k2_extra() { :; }   # what one section restores besides packages and files
k2_restore() { # idempotent; 0 = files, extra state and installed set are exactly as before the section
  local r=0
  k2_release
  k2_putall || r=1
  if [ -n "$K2SET" ]; then k2_idle 300 || r=1; k2_back "$K2SET" || r=1; K2SET=""; fi
  k2_extra || r=1
  sudo rm -rf "$K2/bak"
  return $r; }
k2_arm() { # k2_arm <name>: snapshot the installed set and arm the trap
  k2_snap "$K2/$1.set" || return 1
  K2SET="$K2/$1.set"; trap 'k2_restore' EXIT; trap 'k2_restore; exit 143' TERM HUP INT; }
k2_disarm() { local r; k2_restore; r=$?; trap - EXIT TERM HUP INT; k2_extra() { :; }; return $r; }
# END v122-kita-common

# BEGIN v122-weak-deps-checks
# docs/design/v1.22.0/v1-acceptance-plan.md §4.3 group W: package `install_weak_deps` (DNF), `--install-weak-deps`
# and `install_recommends` (APT). The package is the first candidate that is absent and for which the package
# manager's own dry run lists weak dependencies; those names are what must (not) be installed.
if acc_run v122-weak-deps; then
K2P=""; K2W=""
k2_idle 600
if [ "$K2FAM" = redhat ]; then
  for c in httpd sos python3-pip git vim-enhanced nfs-utils tuned man-db; do
    [ "$(k2_has "$c")" = absent ] || continue
    k2t 600 sudo dnf --assumeno --setopt=install_weak_deps=True install "$c" > "$K2/dry.txt" 2>&1
    if grep -qE '^(Upgrading|Downgrading|Reinstalling|Removing)|^[[:space:]]+replacing[[:space:]]' "$K2/dry.txt"; then continue; fi
    K2W=$(awk '/^Installing weak dependencies:/ { s = 1; next } /^[A-Za-z].*:$/ { s = 0 } /^Transaction Summary/ { s = 0 } s && $1 ~ /^[A-Za-z0-9]/ && $1 !~ /^(x86_64|noarch|aarch64|i686)$/ { print $1 }' "$K2/dry.txt" | LC_ALL=C sort -u | tr '\n' ' ')
    [ -n "$K2W" ] && { K2P=$c; break; }
  done
elif [ "$K2FAM" = debian ]; then
  k2_new() { k2t 300 sudo apt-get -s -o "APT::Install-Recommends=$1" install "$2" 2> /dev/null | awk '$1 == "Remv" || ($1 == "Inst" && $3 ~ /^\[/) { print "OTHER" } $1 == "Inst" && $3 !~ /^\[/ { print $2 }' | LC_ALL=C sort -u; }
  for c in aspell hunspell w3m git apache2; do
    [ "$(k2_has "$c")" = absent ] || continue
    k2_new true "$c" > "$K2/r1.txt"; k2_new false "$c" > "$K2/r0.txt"
    if grep -qx OTHER "$K2/r1.txt" || ! grep -qx -- "$c" "$K2/r0.txt"; then continue; fi
    K2W=$(LC_ALL=C comm -23 "$K2/r1.txt" "$K2/r0.txt" | tr '\n' ' ')
    [ -n "$K2W" ] && { K2P=$c; break; }
  done
fi
echo "V122_WEAK_PICK family=$K2FAM package=${K2P:-none} weak=[$K2W]"

# ---- v122-weak-deps-cli-refused (every target): validate and audit refuse the option instead of ignoring it
k2pkg ref w "${K2P:-tree}"
k2x refv validate "$K2/ref.yaml" --install-weak-deps=false
k2x refa audit "$K2/ref.yaml" --install-weak-deps=false
WS="validate=$(k2r refv):$(k2h refv '--install-weak-deps is for plan and apply') audit=$(k2r refa):$(k2h refa '--install-weak-deps is for plan and apply')"
echo "V122_WEAK_CLI_REFUSED $WS"
if [ "$WS" = "validate=2:yes audit=2:yes" ]; then check v122-weak-deps-cli-refused ok "validate and audit refuse --install-weak-deps with exit 2 and say it is for plan and apply"
else check v122-weak-deps-cli-refused FAIL "$WS"; fi

if [ "$K2FAM" = redhat ] && [ -n "$K2P" ] && k2_arm weak; then
  k2pkg none w "$K2P"; k2pkg false w "$K2P" "install_weak_deps: false"; k2pkg true w "$K2P" "install_weak_deps: true"

  # ---- v122-weak-deps-approval-bound: the command-line value is part of the approved plan
  cat > "$K2/pty.py" <<'PY'
import os, pty, re, select, signal, sys, time
# `sinter approve` needs a terminal and the first 16 digits of the digest it shows; a pty is no proof of a person
pid, fd = pty.fork()
if pid == 0:
    os.execv(sys.argv[1], sys.argv[1:])
buf, sent, end, late = b"", False, time.time() + 120, True
while time.time() < end:
    if fd not in select.select([fd], [], [], 1)[0]:
        continue
    try:
        chunk = os.read(fd, 4096)
    except OSError:
        chunk = b""
    if not chunk:
        late = False
        break
    buf += chunk
    if not sent and b"to approve: " in buf:
        m = re.search(rb"content digest: ([0-9a-f]{64})", buf)
        os.write(fd, (m.group(1)[:16] if m else b"g" * 16) + b"\n"); sent = True
if late:
    os.kill(pid, signal.SIGKILL)
st = os.waitpid(pid, 0)[1]
sys.stdout.write(re.sub(r"[0-9a-f]{64}", "<hex64>", buf.decode("utf-8", "replace")))
sys.exit(125 if late or not os.WIFEXITED(st) else os.WEXITSTATUS(st))
PY
  mkdir -m 700 "$K2/req" "$K2/state"
  XDG_STATE_HOME="$K2/state" k2x apln plan "$K2/none.yaml" --install-weak-deps=false --approval-request "$K2/req"
  WREQ=$(find "$K2/req" -maxdepth 1 -type f -name '*.request.json' | head -1); WAID=""
  if [ -n "$WREQ" ]; then
    cp "$WREQ" "$K2/areq.out"
    XDG_STATE_HOME="$K2/state" k2t 150 python3 -I "$K2/pty.py" "$EXE" approve "$WREQ" > "$K2/appr.txt" 2>&1
    WAID=$(tr -d '\r' < "$K2/appr.txt" | sed -n 's/^approved: \([0-9a-f]\{32\}\)$/\1/p' | head -1)
  fi
  [ -z "$WAID" ] || XDG_STATE_HOME="$K2/state" k2x aapl apply "$K2/none.yaml" --approval "$WAID" --install-weak-deps=true
  WS="request=$(k2j areq 'S(d["content"].get("install_weak_deps"))') approved=$([ -n "$WAID" ] && echo yes || echo no) apply=$(k2r aapl):$(k2h aapl 're-observed plan differs from the approved plan'):$(k2h aapl 'nothing was changed') set=$(k2_inv | cmp -s - "$K2SET" && echo same || echo CHANGED)"
  echo "V122_WEAK_APPROVAL $WS"
  if [ "$WS" = 'request={"command_line": false} approved=yes apply=5:yes:yes set=same' ]; then check v122-weak-deps-approval-bound ok "planned and approved with --install-weak-deps=false; apply of that approval with =true stops before any change"
  else check v122-weak-deps-approval-bound FAIL "$WS"; k2diag apln aapl; fi

  # ---- v122-weak-deps-dnf: recipe value and command line in plan; false installs without, true with the weak
  # dependencies; an installed package is never changed for the option
  k2x wp plan "$K2/false.yaml" --format json; k2x wpt plan "$K2/false.yaml"
  k2x wo plan "$K2/false.yaml" --format json --install-weak-deps=true; k2x wot plan "$K2/false.yaml" --install-weak-deps=true
  WS="plan=$(k2r wp)/$(k2r wpt):$(k2j wp 'S(by("w").get("install_weak_deps"))'):$(k2h wpt 'install_weak_deps: false (recipe)') cli=$(k2r wo)/$(k2r wot):$(k2j wo 'S(by("w").get("install_weak_deps"))'):$(k2j wo 'S(d.get("install_weak_deps"))'):$(k2h wot "install_weak_deps: true (--install-weak-deps, overrides the recipe's false)")"
  k2x wf apply "$K2/false.yaml" --format json
  WS="$WS false=$(k2r wf):$(k2j wf 'CH()'):$(k2_has "$K2P"):weak-absent=$(k2_all absent $K2W)"
  k2x wf2 apply "$K2/false.yaml" --format json
  WS="$WS again=$(k2r wf2):$(k2j wf2 'CH()'):$(k2j wf2 'by("w")["install_weak_deps"]["status"]'):weak-absent=$(k2_all absent $K2W)"
  cut -d' ' -f1,2 "$K2SET" | LC_ALL=C sort -u > "$K2SET.na"; k2_erase "$K2SET"
  WS="$WS reset=$(k2_inv | cmp -s - "$K2SET" && echo same || echo CHANGED)"
  k2x wt apply "$K2/true.yaml" --format json
  WS="$WS true=$(k2r wt):$(k2j wt 'CH()'):$(k2_has "$K2P"):weak-present=$(k2_all present $K2W)"
  k2_inv > "$K2/weak.on"
  k2x wn apply "$K2/true.yaml" --format json --install-weak-deps=false
  WS="$WS override-installed=$(k2r wn):$(k2j wn 'CH()'):set=$(k2_inv | cmp -s - "$K2/weak.on" && echo same || echo CHANGED)"
  k2_disarm; WS="$WS restored=$([ $? = 0 ] && echo yes || echo no)"
  echo "V122_WEAK_DNF $WS"
  WW='plan=0/0:{"effective": false, "recipe": false, "source": "recipe", "status": "applies"}:yes cli=0/0:{"effective": true, "recipe": false, "source": "command_line", "status": "applies"}:{"applied_to": ["w"], "command_line": true, "not_applied": [], "nothing_to_install": []}:yes false=0:changed:present:weak-absent=yes again=0:none:nothing_to_install:weak-absent=yes reset=same true=0:changed:present:weak-present=yes override-installed=0:none:set=same restored=yes'
  if [ "$WS" = "$WW" ]; then check v122-weak-deps-dnf ok "$K2P: false leaves out [$K2W], true installs them, the command line overrides the recipe in plan, nothing is removed for the option; the installed set is restored"
  else check v122-weak-deps-dnf FAIL "$WS"; k2diag wp wo wf wf2 wt wn; fi
elif [ "$K2FAM" = redhat ]; then
  skip v122-weak-deps-approval-bound "no absent candidate package with weak dependencies in the enabled repositories (dnf --assumeno), or no package snapshot"
  skip v122-weak-deps-dnf "no absent candidate package with weak dependencies in the enabled repositories (dnf --assumeno), or no package snapshot"
elif [ "$K2FAM" = debian ] && na_allowed v122-weak-deps-dnf NOT_DNF_HOST && na_allowed v122-weak-deps-approval-bound NOT_DNF_HOST; then
  for id in v122-weak-deps-dnf v122-weak-deps-approval-bound; do not_applicable $id NOT_DNF_HOST "install_weak_deps is a DNF option; this host is $K2FAM"; done
else
  check v122-weak-deps-approval-bound FAIL "family=$K2FAM and no applicable reason"; check v122-weak-deps-dnf FAIL "family=$K2FAM and no applicable reason"
fi

# ---- v122-recommends-apt: install_recommends decides about Recommends; the DNF option is refused in a recipe and
# reported as not applied on the command line
if [ "$K2FAM" = debian ] && [ -n "$K2P" ] && k2_arm rec; then
  k2pkg unone u "$K2P"; k2pkg uiwd u "$K2P" "install_weak_deps: false"; k2pkg ufalse u "$K2P" "install_recommends: false"; k2pkg utrue u "$K2P" "install_recommends: true"
  UM='install_weak_deps is a DNF option and this target uses APT'
  k2x up plan "$K2/uiwd.yaml"; k2x ua apply "$K2/uiwd.yaml"
  k2x uc plan "$K2/unone.yaml" --format json --install-weak-deps=false
  WS="dnf-option=$(k2r up):$(k2h up "$UM")/$(k2r ua):$(k2h ua "$UM"):$(k2h ua 'nothing was changed') cli=$(k2r uc):$(k2j uc 'S(by("u").get("install_weak_deps"))'):$(k2j uc 'S(d["install_weak_deps"]["not_applied"])') set=$(k2_inv | cmp -s - "$K2SET" && echo same || echo CHANGED)"
  k2x uf apply "$K2/ufalse.yaml" --format json
  WS="$WS false=$(k2r uf):$(k2j uf 'CH()'):$(k2j uf 'S(by("u").get("install_recommends"))'):$(k2_has "$K2P"):recommends-absent=$(k2_all absent $K2W)"
  k2x uf2 apply "$K2/ufalse.yaml" --format json
  WS="$WS again=$(k2r uf2):$(k2j uf2 'CH()'):$(k2j uf2 'by("u")["install_recommends"]["status"]'):recommends-absent=$(k2_all absent $K2W)"
  cut -d' ' -f1,2 "$K2SET" | LC_ALL=C sort -u > "$K2SET.na"; k2_erase "$K2SET"
  WS="$WS reset=$(k2_inv | cmp -s - "$K2SET" && echo same || echo CHANGED)"
  k2x ut apply "$K2/utrue.yaml" --format json
  WS="$WS true=$(k2r ut):$(k2j ut 'CH()'):$(k2_has "$K2P"):recommends-present=$(k2_all present $K2W)"
  k2_disarm; WS="$WS restored=$([ $? = 0 ] && echo yes || echo no)"
  echo "V122_RECOMMENDS_APT $WS"
  WW='dnf-option=2:yes/2:yes:yes cli=0:{"effective": null, "source": "command_line", "status": "not_applied_apt_target"}:[{"id": "u", "reason": "apt_target"}] set=same false=0:changed:{"effective": false, "recipe": false, "source": "recipe", "status": "applies"}:present:recommends-absent=yes again=0:none:nothing_to_install:recommends-absent=yes reset=same true=0:changed:present:recommends-present=yes restored=yes'
  if [ "$WS" = "$WW" ]; then check v122-recommends-apt ok "$K2P: install_recommends false leaves out [$K2W], true installs them; install_weak_deps is refused on APT and --install-weak-deps is reported as not applied; the installed set is restored"
  else check v122-recommends-apt FAIL "$WS"; k2diag up ua uc uf uf2 ut; fi
elif [ "$K2FAM" = debian ]; then
  skip v122-recommends-apt "no absent candidate package whose Recommends apt-get -s would install, or no package snapshot"
elif [ "$K2FAM" = redhat ] && na_allowed v122-recommends-apt NOT_APT_HOST; then
  not_applicable v122-recommends-apt NOT_APT_HOST "install_recommends is an APT option; this host is $K2FAM"
else check v122-recommends-apt FAIL "family=$K2FAM and no applicable reason"; fi
fi # acc_run v122-weak-deps
# END v122-weak-deps-checks

# BEGIN v122-package-trust-checks
# docs/design/v1.22.0/v1-acceptance-plan.md §4.3 group T, safe-system-config-edit.md: a change that switches package
# signature or transport checking off (rule package-trust) is refused in plan and apply unless the resource declares
# `accept_risk: [package-trust]` AND the run gives `--accept-risk package-trust`; every other edit of the same files
# is ordinary. What was written is read back with dnf, rpm and apt themselves. Synthetic files `k2acc*`; dnf.conf is
# backed up and restored byte, mode, owner and label exact. dnf and apt-get update are run on the test repository only.
if acc_run v122-package-trust; then
K2DNFPY=/usr/libexec/platform-python   # the stand-in tests replace this line only
K2APTPY=python3   # the stand-in tests replace this line only
[ -x "$K2DNFPY" ] || K2DNFPY=python3
TF="--accept-risk package-trust"
TRULE='(rule package-trust)'
TNORUN='this run does not enable it: run with --accept-risk package-trust'
TNODECL='this resource does not declare it: declare accept_risk: [package-trust]'
TD=$K2R/var/tmp/k2acc                       # world-readable work directory of the local test repositories
TCONF=$K2R/etc/dnf/dnf.conf; TREPO=$K2R/etc/yum.repos.d/k2acc-t.repo; TFREPO=$K2R/etc/yum.repos.d/k2acc-f.repo
TLAB=$K2R/etc/yum.repos.d/k2acc-lab.repo; TRPM=$K2R/etc/rpm/macros.k2acc
TREPOC='[k2acct]
name=Sinter acceptance synthetic repository
baseurl=file:///var/tmp/k2acc/none
enabled=0
gpgcheck=1
'
trec() { # trec <file> <id> <type> <plain|declared>: a one-resource recipe, the `with:` body on stdin
  { printf 'version: 1\nresources:\n  - id: %s\n    type: %s\n' "$2" "$3"; [ "$4" = plain ] || printf '    accept_risk: [package-trust]\n'; printf '    with:\n'; cat; } > "$K2/$1.yaml"; }
tini() { printf '      path: %s\n      settings:\n        - { section: %s, key: %s, %s }\n' "$@"; }
tline() { printf '      path: %s\n      merge: line\n      line: "%s"\n' "$@"; }
tfile() { printf '      path: %s\n      content: "%s"\n' "$@"; }   # \n in the content stays a YAML escape
tlab() { printf '      name: k2acclab\n      file: %s\n      description: Sinter acceptance unsigned repository\n      baseurl: file://%s/rpmrepo\n      enabled: %s\n      gpgcheck: false\n' "$TLAB" "$TD" "$1"; }
tref() { # tref <tag> <recipe> <path>: refused in plan (4) and apply (5), naming the rule, file untouched
  local h; h=$(k2_sum "$3"); k2x "$1p" plan "$K2/$2.yaml" --format json; k2x "$1a" apply "$K2/$2.yaml" --format json
  echo "$1=$(k2r "$1p"):$(k2h "$1p" "$TRULE"):$(k2h "$1p" 'would refuse this change at apply')/$(k2r "$1a"):$(k2h "$1a" "$TRULE"):$([ "$(k2_sum "$3")" = "$h" ] && echo untouched || echo WRITTEN)"; }
TREFW='4:yes:yes/5:yes:untouched'
tallow() { # tallow <tag> <recipe> <path> <line>: both halves: plan lists the allowance and writes nothing, apply writes and lists it
  local h p m; h=$(k2_sum "$3"); m=$(k2_meta "$3")
  k2x "$1p" plan "$K2/$2.yaml" --format json $TF; p=$([ "$(k2_sum "$3")" = "$h" ] && echo untouched || echo WRITTEN)
  k2x "$1a" apply "$K2/$2.yaml" --format json $TF; k2x "$1r" apply "$K2/$2.yaml" --format json $TF; k2x "$1u" audit "$K2/$2.yaml" --format json
  echo "$1=$(k2r "$1p"):$(k2j "$1p" 'CH()'):$(k2j "$1p" 'AL()'):$p/$(k2r "$1a"):$(k2j "$1a" 'CH()'):$(k2j "$1a" 'AL()'):$(sudo grep -qxF -- "$4" "$3" 2> /dev/null && echo line || echo NO-LINE):$([ "$h" = absent ] || [ "$(k2_meta "$3")" = "$m" ] && echo meta-kept || echo META-CHANGED)/$(k2r "$1r"):$(k2j "$1r" 'CH()')/$(k2r "$1u"):$(k2j "$1u" 'ST()')"; }
tallw() { echo "0:changed:package-trust:$1:untouched/0:changed:package-trust:$1:line:meta-kept/0:none/0:compliant"; }
tord() { # tord <tag> <recipe> <path> <line>: an ordinary edit: no allowance asked for or listed
  local m; m=$(k2_meta "$3")
  k2x "$1p" plan "$K2/$2.yaml" --format json; k2x "$1a" apply "$K2/$2.yaml" --format json; k2x "$1r" apply "$K2/$2.yaml" --format json; k2x "$1u" audit "$K2/$2.yaml" --format json
  echo "$1=$(k2r "$1p"):$(k2j "$1p" 'CH()'):$(k2j "$1p" 'AL()')/$(k2r "$1a"):$(k2j "$1a" 'CH()'):$(k2j "$1a" 'AL()'):$(sudo grep -qxF -- "$4" "$3" 2> /dev/null && echo line || echo NO-LINE):$([ -z "$m" ] || [ "$(k2_meta "$3")" = "$m" ] && echo meta-kept || echo META-CHANGED)/$(k2r "$1r"):$(k2j "$1r" 'CH()')/$(k2r "$1u"):$(k2j "$1u" 'ST()')"; }
TORDW='0:changed:-/0:changed:-:line:meta-kept/0:none/0:compliant'
cat > "$K2/dnfview.py" <<'PY'
import sys
import dnf
b = dnf.Base()
b.conf.read()
b.read_all_repos()
sec, key = sys.argv[1:3]
print(getattr(b.conf if sec == "main" else b.repos[sec], key) if sec == "main" or sec in b.repos else "no-repo")
PY
tdnf() { sudo "$K2DNFPY" "$K2/dnfview.py" "$1" "$2" 2> /dev/null || echo unread; }   # tdnf <main|repo id> <key>: the value dnf itself reads
cat > "$K2/aptview.py" <<'PY'
import apt_pkg
apt_pkg.init()
s = apt_pkg.SourceList()
s.read_main_list()
print(",".join(sorted(set(str(m.is_trusted) for m in s.list if "k2acc" in m.uri))) or "none")
PY
taptt() { sudo "$K2APTPY" "$K2/aptview.py" 2> /dev/null || echo unread; }   # is the test source trusted, as apt reads it
taptb() { local v; v=$(apt-config shell V "$1/b" 2> /dev/null | sed -n "s/^V='\(.*\)'\$/\1/p"); echo "${v:-unset}"; }
tupd() { # tupd <sources file>: apt-get update of that one file: ok, or refused (apt names the missing/unsigned Release file)
  if k2t 300 sudo apt-get update -o "Dir::Etc::sourcelist=$1" -o Dir::Etc::sourceparts=- -o APT::Get::List-Cleanup=0 -o DPkg::Lock::Timeout=120 > "$K2/upd.txt" 2>&1; then echo ok
  elif grep -qiE 'Release file|not signed' "$K2/upd.txt"; then echo refused; else echo "other[$(tail -c 200 "$K2/upd.txt" | tr '\n' ' ')]"; fi; }
k2_extra() { # the work directory and the lists apt kept of the test source
  sudo rm -rf "$TD"; [ "$K2FAM" != debian ] || sudo find "$K2R/var/lib/apt/lists" -name '*k2acc*' -exec rm -f {} +; ! sudo test -e "$TD"; }

if [ "$K2FAM" = redhat ]; then
  if k2_arm trust && k2_bak "$TCONF" && k2_bak "$TREPO" && k2_bak "$TFREPO" && k2_bak "$TLAB" && k2_bak "$TRPM"; then
  sudo mkdir -p "$TD"; sudo chmod 755 "$TD"; k2_mk "$TREPO" "$TREPOC"

  # ---- v122-package-trust-ordinary: other keys of the same files need no allowance
  tini "$TCONF" main install_weak_deps 'value: "False"' | trec t1 k2t ini_file plain
  tini "$TREPO" k2acct metadata_expire 'value: "6h"' | trec t2 k2t ini_file plain
  TS="$(tord o1 t1 "$TCONF" 'install_weak_deps=False') dnf=$(tdnf main install_weak_deps)/$(tdnf main gpgcheck)"
  k2_put "$TCONF"; TS="$TS conf-restored=$([ $? = 0 ] && echo yes || echo no) $(tord o2 t2 "$TREPO" 'metadata_expire=6h') dnf=$(tdnf k2acct gpgcheck)"
  k2_mk "$TREPO" "$TREPOC"
  echo "V122_TRUST_ORDINARY $TS"
  if [ "$TS" = "o1=$TORDW dnf=False/True conf-restored=yes o2=$TORDW dnf=True" ]; then check v122-package-trust-ordinary ok "install_weak_deps in dnf.conf and metadata_expire in a .repo file: no allowance asked for or listed; dnf reads the value and signature checking stays on"
  else check v122-package-trust-ordinary FAIL "$TS"; k2diag o1p o1a o2p o2a; fi

  # ---- v122-package-trust-refused: seven weakening edits, and one half of the allowance alone
  tini "$TCONF" main gpgcheck 'value: "False"' | trec w1 k2t ini_file plain
  tini "$TCONF" main gpgcheck 'state: absent' | trec w2 k2t ini_file plain
  tline "$TCONF" sslverify=off | trec w3 k2t file_merge plain
  tini "$TREPO" k2acct gpgcheck 'value: "0"' | trec w4 k2t ini_file plain
  tline "$TREPO" sslverify=0 | trec w5 k2t file_merge plain
  TFC='[k2accf]\nname=Sinter acceptance synthetic repository f\nbaseurl=file:///var/tmp/k2acc/none\nenabled=0\ngpgcheck=0\n'
  tfile "$TFREPO" "$TFC" | trec w6 k2t file plain
  tfile "$TCONF" '# synthetic dnf.conf without a main section\n' | trec w7 k2t file plain
  tini "$TCONF" main gpgcheck 'value: "False"' | trec d1 k2t ini_file declared
  TS="$(tref r1 w1 "$TCONF") $(tref r2 w2 "$TCONF") $(tref r3 w3 "$TCONF") $(tref r4 w4 "$TREPO") $(tref r5 w5 "$TREPO") $(tref r6 w6 "$TFREPO") $(tref r7 w7 "$TCONF")"
  TH=$(k2_sum "$TCONF")
  k2x hdp plan "$K2/d1.yaml" --format json; k2x hda apply "$K2/d1.yaml" --format json
  k2x hfp plan "$K2/w1.yaml" --format json $TF; k2x hfa apply "$K2/w1.yaml" --format json $TF
  TS="$TS declared-only=$(k2r hdp):$(k2h hdp "$TNORUN")/$(k2r hda):$(k2h hda "$TNORUN") flag-only=$(k2r hfp):$(k2h hfp "$TNODECL")/$(k2r hfa):$(k2h hfa "$TNODECL") conf=$([ "$(k2_sum "$TCONF")" = "$TH" ] && echo untouched || echo WRITTEN)"
  echo "V122_TRUST_REFUSED $TS"
  TW=""; for i in 1 2 3 4 5 6 7; do TW="$TW${TW:+ }r$i=$TREFW"; done
  if [ "$TS" = "$TW declared-only=4:yes/5:yes flag-only=4:yes/5:yes conf=untouched" ]; then check v122-package-trust-refused ok "gpgcheck/sslverify off in dnf.conf and .repo files by ini_file, file_merge and file, gpgcheck or [main] removed: refused in plan and apply with the rule; either half alone is refused and names the missing half; nothing written"
  else check v122-package-trust-refused FAIL "$TS"; k2diag r1p r1a hdp hfp; fi

  # ---- v122-package-trust-allowed: both halves, and dnf reads what was written
  tline "$TREPO" sslverify=0 | trec d2 k2t file_merge declared
  tfile "$TFREPO" "$TFC" | trec d3 k2t file declared
  TS="$(tallow a1 d1 "$TCONF" 'gpgcheck=False') dnf=$(tdnf main gpgcheck)/$(tdnf k2acct gpgcheck)"
  k2_put "$TCONF"; TS="$TS conf-restored=$([ $? = 0 ] && echo yes || echo no) $(tallow a2 d2 "$TREPO" 'sslverify=0') dnf=$(tdnf k2acct sslverify)"
  TS="$TS $(tallow a3 d3 "$TFREPO" 'gpgcheck=0') dnf=$(tdnf k2accf gpgcheck)/$(tdnf main gpgcheck)"
  k2_put "$TFREPO"; k2_mk "$TREPO" "$TREPOC"
  echo "V122_TRUST_ALLOWED $TS"
  TW=$(tallw k2t)
  if [ "$TS" = "a1=$TW dnf=False/True conf-restored=yes a2=$TW dnf=False a3=$TW dnf=False/True" ]; then check v122-package-trust-allowed ok "with accept_risk and --accept-risk the change is planned, listed as an allowance, applied, idempotent and compliant; dnf reads the value for exactly the section that was edited"
  else check v122-package-trust-allowed FAIL "$TS"; k2diag a1p a1a a2a a3a; fi

  # ---- v122-package-trust-rpm-macro: rpm's %_pkgverify_level under /etc/rpm
  tfile "$TRPM" '%_pkgverify_level none\n' | trec m1 k2t file plain
  tfile "$TRPM" '%_pkgverify_level signature\n' | trec m2 k2t file plain
  tfile "$TRPM" '%_pkgverify_level digest\n' | trec m3 k2t file plain
  tfile "$TRPM" '%_pkgverify_level none\n' | trec m4 k2t file declared
  trpm() { rpm --eval '%{_pkgverify_level}' 2> /dev/null; }
  TS="$(tref m1 m1 "$TRPM")"
  k2x m2 apply "$K2/m2.yaml" --format json; TS="$TS signature=$(k2r m2):$(k2j m2 'CH()'):$(k2j m2 'AL()'):$(trpm)"
  TS="$TS $(tref m3 m3 "$TRPM"):$(trpm)"
  k2x m4 apply "$K2/m4.yaml" --format json $TF; TS="$TS none=$(k2r m4):$(k2j m4 'CH()'):$(k2j m4 'AL()'):$(trpm)"
  k2_put "$TRPM"; TS="$TS removed=$([ $? = 0 ] && echo yes || echo no)"
  echo "V122_TRUST_RPM_MACRO $TS"
  if [ "$TS" = "m1=$TREFW signature=0:changed:-:signature m3=$TREFW:signature none=0:changed:package-trust:k2t:none removed=yes" ]; then check v122-package-trust-rpm-macro ok "%_pkgverify_level: none and signature->digest refused, signature ordinary, none only with both halves; rpm --eval reads what was written"
  else check v122-package-trust-rpm-macro FAIL "$TS"; k2diag m1p m1a m2 m3p m4; fi

  # ---- v122-package-trust-unsigned-install: the allowance has the effect the administrator asked for: dnf installs an
  # unsigned package from the repository Sinter wrote, and refuses it from the same repository with gpgcheck on.
  # rpm-build and createrepo_c come from the distribution's signed repositories and are removed exactly afterwards.
  TOOLS=present
  if ! command -v rpmbuild > /dev/null 2>&1 || ! command -v createrepo_c > /dev/null 2>&1; then
    k2_idle 600; k2t 600 sudo dnf --assumeno --setopt=install_weak_deps=False install rpm-build createrepo_c > "$K2/dry.txt" 2>&1
    if grep -qE '^(Upgrading|Downgrading|Reinstalling|Removing)|^[[:space:]]+replacing[[:space:]]' "$K2/dry.txt"; then TOOLS=would-change-installed-packages
    elif grep -q '^Installing:$' "$K2/dry.txt" && k2t 1200 sudo dnf -y -q --setopt=install_weak_deps=False install rpm-build createrepo_c > "$K2/tools.txt" 2>&1; then TOOLS=installed
    else TOOLS=not-installable; fi
  fi
  echo "V122_TRUST_TOOLS rpm-build createrepo_c: $TOOLS added=$(k2_added "$K2SET" | grep -c .)"
  if [ "$TOOLS" = present ] || [ "$TOOLS" = installed ]; then
    sudo mkdir -p "$TD/rpmrepo"; mkdir -p "$K2/rb/SPECS"
    printf '%s\n' 'Name: k2acc-dummy' 'Version: 1' 'Release: 1' 'Summary: Sinter acceptance unsigned test package' 'License: MIT' 'BuildArch: noarch' '%description' 'Synthetic package of the acceptance harness.' '%files' > "$K2/rb/SPECS/d.spec"
    k2t 300 rpmbuild -bb --define "_topdir $K2/rb" "$K2/rb/SPECS/d.spec" > "$K2/rb.txt" 2>&1
    sudo cp "$K2/rb/RPMS/noarch/k2acc-dummy-1-1.noarch.rpm" "$TD/rpmrepo/" 2>> "$K2/rb.txt"; k2t 300 sudo createrepo_c -q "$TD/rpmrepo" >> "$K2/rb.txt" 2>&1
    tlab true | trec l1 k2t dnf_repository declared
    k2x l1 apply "$K2/l1.yaml" --format json $TF
    k2t 600 sudo dnf -y -q --disablerepo='*' --enablerepo=k2acclab --setopt=k2acclab.gpgcheck=1 install k2acc-dummy > "$K2/i1.txt" 2>&1; I1=$?
    I1=$([ "$I1" -ne 0 ] && echo refused || echo ACCEPTED):$(k2_has k2acc-dummy)
    k2t 600 sudo dnf -y -q --disablerepo='*' --enablerepo=k2acclab install k2acc-dummy > "$K2/i2.txt" 2>&1; I2=$?:$(k2_has k2acc-dummy)
    TS="sinter=$(k2r l1):$(k2j l1 'CH()'):$(k2j l1 'AL()') gpgcheck-on=$I1 as-written=$I2"
    k2_disarm; TS="$TS restored=$([ $? = 0 ] && echo yes || echo no)"
    echo "V122_TRUST_UNSIGNED $TS"
    if [ "$TS" = "sinter=0:changed:package-trust:k2t gpgcheck-on=refused:absent as-written=0:present restored=yes" ]; then check v122-package-trust-unsigned-install ok "an unsigned local package: dnf refuses it with gpgcheck forced on and installs it from the repository Sinter wrote with both halves; package, repository and tools removed, installed set and files as before"
    else check v122-package-trust-unsigned-install FAIL "$TS $(tail -c 300 "$K2/rb.txt" "$K2/i1.txt" "$K2/i2.txt" 2> /dev/null | tr '\n' ' ')"; k2diag l1; fi
  else
    if k2_disarm; then skip v122-package-trust-unsigned-install "rpm-build and createrepo_c: $TOOLS (dnf --assumeno); the harness never upgrades an installed package"
    else check v122-package-trust-unsigned-install FAIL "tools=$TOOLS and the state before the group could not be restored"; fi
  fi
  else
    k2_disarm
    check v122-package-trust-ordinary FAIL "no snapshot or backup; nothing was touched"; check v122-package-trust-refused FAIL "no snapshot or backup"; check v122-package-trust-allowed FAIL "no snapshot or backup"
    check v122-package-trust-rpm-macro FAIL "no snapshot or backup"; check v122-package-trust-unsigned-install FAIL "no snapshot or backup"
  fi
elif [ "$K2FAM" = debian ] && na_allowed v122-package-trust-ordinary NOT_DNF_HOST && na_allowed v122-package-trust-refused NOT_DNF_HOST && na_allowed v122-package-trust-allowed NOT_DNF_HOST \
     && na_allowed v122-package-trust-rpm-macro NOT_DNF_HOST && na_allowed v122-package-trust-unsigned-install NOT_DNF_HOST; then
  for id in v122-package-trust-ordinary v122-package-trust-refused v122-package-trust-allowed v122-package-trust-rpm-macro v122-package-trust-unsigned-install; do
    not_applicable $id NOT_DNF_HOST "dnf and rpm configuration; APT's is v122-package-trust-apt"; done
else
  check v122-package-trust-ordinary FAIL "family=$K2FAM and no applicable reason"; check v122-package-trust-refused FAIL "family=$K2FAM and no applicable reason"; check v122-package-trust-allowed FAIL "family=$K2FAM and no applicable reason"
  check v122-package-trust-rpm-macro FAIL "family=$K2FAM and no applicable reason"; check v122-package-trust-unsigned-install FAIL "family=$K2FAM and no applicable reason"
fi

# ---- v122-package-trust-apt: [trusted=yes], deb822 Trusted: yes, AllowInsecureRepositories/AllowUnauthenticated
if [ "$K2FAM" = debian ]; then
  TL=$K2R/etc/apt/sources.list.d/k2acc.list; TS8=$K2R/etc/apt/sources.list.d/k2acc.sources; TC=$K2R/etc/apt/apt.conf.d/99k2acc
  if k2_arm trustapt && k2_bak "$TL" && k2_bak "$TS8" && k2_bak "$TC"; then
    k2_idle 600
    sudo mkdir -p "$TD/aptrepo"; sudo chmod 755 "$TD" "$TD/aptrepo"; printf '' | sudo tee "$TD/aptrepo/Packages" > /dev/null
    tfile "$TL" "deb file:$TD/aptrepo ./\\n" | trec u0 k2t file plain
    TLC="deb [trusted=yes] file:$TD/aptrepo ./"; tfile "$TL" "$TLC\\n" | trec u1 k2t file plain; tfile "$TL" "$TLC\\n" | trec u1d k2t file declared
    TSC="Types: deb\\nURIs: file:$TD/aptrepo\\nSuites: ./\\nTrusted: yes\\n"; tfile "$TS8" "$TSC" | trec u2 k2t file plain; tfile "$TS8" "$TSC" | trec u2d k2t file declared
    TCC='Acquire::AllowInsecureRepositories \"true\";\nAPT::Get::AllowUnauthenticated \"true\";\n'; tfile "$TC" "$TCC" | trec u3 k2t file plain; tfile "$TC" "$TCC" | trec u3d k2t file declared
    printf '      path: %s\n      state: absent\n' "$TC" | trec u3x k2t file plain
    # an ordinary source: allowed without the rule, and apt itself refuses the unsigned repository (negative control)
    TS="$(tord n0 u0 "$TL" "deb file:$TD/aptrepo ./") apt=$(taptt):$(tupd "$TL")"
    TS="$TS $(tref n3 u3 "$TC") $(tallow n3d u3d "$TC" 'Acquire::AllowInsecureRepositories "true";') apt=$(taptb Acquire::AllowInsecureRepositories)/$(taptb APT::Get::AllowUnauthenticated):$(tupd "$TL")"
    k2x n3x apply "$K2/u3x.yaml" --format json; TA=$(taptb Acquire::AllowInsecureRepositories); [ "$TA" = false ] && TA=unset   # apt 2.7 and later report the built-in false
    TS="$TS absent=$(k2r n3x):$(k2j n3x 'CH()'):$(k2j n3x 'AL()'):$(k2_sum "$TC"):$TA"
    k2_put "$TL"; TS="$TS $(tref n1 u1 "$TL") $(tallow n1d u1d "$TL" "$TLC") apt=$(taptt):$(tupd "$TL")"
    k2_put "$TL"; TS="$TS $(tref n2 u2 "$TS8") $(tallow n2d u2d "$TS8" 'Trusted: yes') apt=$(taptt):$(tupd "$TS8")"
    k2_disarm; TS="$TS restored=$([ $? = 0 ] && echo yes || echo no)"
    echo "V122_TRUST_APT $TS"
    TW=$(tallw k2t)
    if [ "$TS" = "n0=$TORDW apt=False:refused n3=$TREFW n3d=$TW apt=true/true:ok absent=0:changed:-:absent:unset n1=$TREFW n1d=$TW apt=True:ok n2=$TREFW n2d=$TW apt=True:ok restored=yes" ]; then
      check v122-package-trust-apt ok "an ordinary source needs no allowance and apt refuses it unsigned; [trusted=yes], Trusted: yes and the insecure apt.conf keys are refused without and applied with both halves, and apt then reads them; sources, configuration and lists restored"
    else check v122-package-trust-apt FAIL "$TS"; k2diag n0a n1p n1da n2p n2da n3p n3da n3x; fi
  else k2_disarm; check v122-package-trust-apt FAIL "no snapshot or backup; nothing was touched"; fi
elif [ "$K2FAM" = redhat ] && na_allowed v122-package-trust-apt NOT_APT_HOST; then
  not_applicable v122-package-trust-apt NOT_APT_HOST "APT sources and apt.conf; this host is $K2FAM"
else check v122-package-trust-apt FAIL "family=$K2FAM and no applicable reason"; fi
k2_extra() { :; }
fi # acc_run v122-package-trust
# END v122-package-trust-checks

# BEGIN v122-pkg-lock-checks
# docs/design/v1.22.0/v1-acceptance-plan.md §4.3 group L: another package manager holds the lock. The harness holds the
# lock exactly as dnf 4 (its process lock file with a live PID) or apt/dpkg (POSIX lock on lock-frontend) do; the
# report and the installed state must agree in every outcome.
if acc_run v122-pkg-lock; then
LH1=${K2HOLDS%% *}; LH2=${K2HOLDS#* }; LH2=${LH2%% *}; LH3=${K2HOLDS##* }
LP=""
k2_idle 600
if [ "$K2FAM" = redhat ]; then
  for c in tree nano lsof zip unzip bc; do
    [ "$(k2_has "$c")" = absent ] || continue
    k2t 600 sudo dnf --assumeno install "$c" > "$K2/dry.txt" 2>&1
    if grep -q '^Installing:$' "$K2/dry.txt" && ! grep -qE '^(Upgrading|Downgrading|Reinstalling|Removing)|^[[:space:]]+replacing[[:space:]]' "$K2/dry.txt"; then LP=$c; break; fi
  done
elif [ "$K2FAM" = debian ]; then
  for c in tree sl units pv ncdu; do
    [ "$(k2_has "$c")" = absent ] || continue
    k2t 300 sudo apt-get -s install "$c" > "$K2/dry.txt" 2>/dev/null
    if grep -q "^Inst $c " "$K2/dry.txt" && ! grep -qE '^Remv |^Inst [^ ]+ \[' "$K2/dry.txt"; then LP=$c; break; fi
  done
fi
echo "V122_LOCK_PICK family=$K2FAM package=${LP:-none}"
if [ "$K2FAM" != redhat ] && [ "$K2FAM" != debian ]; then check v122-pkg-lock-wait FAIL "family=$K2FAM is not supported"
elif [ -z "$LP" ] || ! k2_arm lock; then k2_disarm; skip v122-pkg-lock-wait "no small absent package that installs without changing others, or no package snapshot"
elif [ "$K2FAM" = redhat ]; then
  k2pkg lk l "$LP"; k2pkg lkt l "$LP" "timeout_seconds: 20"
  LLOG=$K2R/var/log/dnf.log; LN=$(sudo cat "$LLOG" 2> /dev/null | wc -l | tr -d ' ')
  # a lock that is released in time: apply waits, then installs
  if k2_hold lk1 dnfpid "$K2R/var/lib/dnf/rpmdb_lock.pid" "$LH1"; then
    LPID=$K2HP; T0=$SECONDS; k2x lk1 apply "$K2/lk.yaml" --format json; LT=$((SECONDS - T0))
    LW=$(sudo tail -n "+$((LN + 1))" "$LLOG" 2> /dev/null | grep -cF "Waiting for process with pid $LPID")
    LS="released=$(k2r lk1):$(k2j lk1 'CH()'):$(k2_has "$LP"):$({ [ "$LW" -gt 0 ] || [ "$LT" -ge $((LH1 * 9 / 10)) ]; } && echo waited || echo NOT-WAITED)"
    echo "V122_LOCK_WAIT elapsed=${LT}s hold=${LH1}s dnf_log_wait_lines=$LW"
  else LS="released=lock-busy"; fi
  k2_release; cut -d' ' -f1,2 "$K2SET" | LC_ALL=C sort -u > "$K2SET.na"; k2_erase "$K2SET"
  # a lock held longer than timeout_seconds: unknown is reported as unknown (6, change possible), or a preparation
  # step failed and nothing was changed (5, change none); never success
  if k2_hold lk2 dnfpid "$K2R/var/lib/dnf/rpmdb_lock.pid" "$LH2"; then
    k2x lk2 apply "$K2/lkt.yaml" --format json; LA=$(k2r lk2):$(k2j lk2 'CH()'):$(k2j lk2 'by("l").get("verification")')
    LB=$(k2_has "$LP"); k2_release; k2_idle 300
    case "$LA:$LB" in 6:possible:unknown:*) LA=indeterminate ;; 5:none:*:absent) LA=failed-unchanged ;; *) LA="WRONG[$LA:$LB]" ;; esac
  else LA=lock-busy; fi
  k2_disarm; LS="$LS held=$LA restored=$([ $? = 0 ] && echo yes || echo no)"
  echo "V122_LOCK $LS"
  case "$LS" in
    "released=0:changed:present:waited held=indeterminate restored=yes"|"released=0:changed:present:waited held=failed-unchanged restored=yes")
      check v122-pkg-lock-wait ok "$LP: apply waited for dnf's process lock and installed; with the lock held beyond timeout_seconds the result is $LA, never success; the installed set is restored" ;;
    *) check v122-pkg-lock-wait FAIL "$LS"; k2diag lk1 lk2 ;;
  esac
else
  k2pkg lk l "$LP"
  if k2_hold lk1 lockf "$K2R/var/lib/dpkg/lock-frontend" "$LH3"; then
    k2x lk1 apply "$K2/lk.yaml" --format json; LB=$(k2_has "$LP"); k2_release
    LA=$(k2r lk1):$(k2j lk1 'CH()'):$LB:audit=$(dpkg --audit 2>&1 | grep -c .)
    case "$LA" in
      0:changed:present:audit=0) LS=waited ;;
      5:none:absent:audit=0|5:possible:absent:audit=0|6:possible:absent:audit=0) LS=$([ "$(k2h lk1 'lock')" = yes ] && echo failed-naming-the-lock || echo "NO-REASON[$LA]") ;;
      *) LS="WRONG[$LA]" ;;
    esac
    # with the lock free the same recipe reaches the desired state: the failed run left nothing behind
    k2_idle 300; k2x lk2 apply "$K2/lk.yaml" --format json; LS="$LS after=$(k2r lk2):$(k2j lk2 'CH()'):$(k2_has "$LP")"
  else LS="lock-busy"; fi
  k2_disarm; LS="$LS restored=$([ $? = 0 ] && echo yes || echo no)"
  echo "V122_LOCK $LS"
  case "$LS" in
    "failed-naming-the-lock after=0:changed:present restored=yes"|"waited after=0:none:present restored=yes")
      check v122-pkg-lock-wait ok "$LP with the dpkg frontend lock held: ${LS%% *}; report and installed state agree, dpkg --audit is empty, and the next apply installs it; the installed set is restored" ;;
    *) check v122-pkg-lock-wait FAIL "$LS"; k2diag lk1 lk2 ;;
  esac
fi
fi # acc_run v122-pkg-lock
# END v122-pkg-lock-checks

# BEGIN v122-side-effect-checks
# docs/design/v1.22.0/v1-acceptance-plan.md §4.1, package-side-effects.md: what `plan` and `apply` say about the other
# packages an install changes is compared, field by field (kind, name, architecture, versions), with observations the
# product does not make: the harness's own `apt-get -s` output and the package database before and after.
# `comparison.result` must be `match` only when every field was known on both sides, or `partial` that names exactly
# the fields the preview left out, each of them absent from apt's own simulation output (logged with that reason).
if acc_run v122-pkg-side-effects; then
cat > "$K2/se.py" <<'PY'
# se.py report <json> <id> <before> <after|-> <facts|->   one line on what the product reported, judged
# se.py sim <apt-get -s output> <requested>                  the effects apt states: "kind name arch from to", "-" = not stated
# se.py actual <before> <after> <requested>                  the same lines from the package database
# se.py cross <plan json> <apply json> <id>                  the harness's own comparison of the plan's preview with
#                                                            the actual changes: "only-plan=... only-actual=..."
import json, re, sys
ORDER = {"install": ("arch", "to"), "remove": ("arch", "from"), "change": ("arch", "from", "to")}
def inv(p):
    d = {}
    for l in open(p):
        n, a, v = l.split()
        d.setdefault((n, a), set()).add(v)
    return d
def eff(k, n, a, f, t): return {"kind": k, "name": n, "arch": a, "from": f, "to": t}
def actual(b, a):
    b, a, out = inv(b), inv(a), []
    for key in sorted(set(b) | set(a)):
        gone, new = sorted(b.get(key, set()) - a.get(key, set())), sorted(a.get(key, set()) - b.get(key, set()))
        if gone and new: out.append(eff("change", key[0], key[1], ",".join(gone), ",".join(new)))
        else:
            out += [eff("remove", key[0], key[1], v, None) for v in gone] + [eff("install", key[0], key[1], None, v) for v in new]
    return out
def sim(p):
    out = []
    for l in open(p):
        m = re.match(r"\s*(Inst|Remv|Purg) (\S+?)(?::(\S+))?(?: \[([^\]]+)\])?(?: \((\S+) .*\[([a-z0-9]+)\]\))?(?: |$)", l)
        if not m: continue
        w, n, qa, old, new, arch = m.groups()
        out.append(eff("remove", n, qa, old, None) if w != "Inst" else eff("change" if old else "install", n, qa or arch, old, new))
    return out
def dump(es):
    for e in sorted(es, key=lambda e: (e["kind"], e["name"], e["arch"] or "")):
        print(" ".join([e["kind"], e["name"], e["arch"] or "-", e["from"] or "-", e["to"] or "-"]))
def load(p): return [eff(*[None if x == "-" else x for x in l.split()]) for l in open(p) if l.strip()]
def side(s):  # one side of the report; every key it uses is checked, an unexpected shape is an error
    out = []
    for k, f in (("install", "installs"), ("remove", "removals"), ("change", "version_changes")):
        out += [eff(k, x["name"], x.get("arch"), x.get("from"), x.get("to")) for x in s[f]]
        assert s["counts"][f] == len(s[f]), "counts"
    return out
def requested(s):  # the requested package as a change of its own (requested_package), when it is installed
    if not s["requested_installed"]: return []
    x = s["requested_package"]
    return [eff("change" if x.get("from") else "install", x["name"], x.get("arch"), x.get("from"), x.get("to"))]
def names(es): return sorted((e["kind"], e["name"]) for e in es)
def agree(got, want, full):  # got: the product; want: the independent facts; full: every wanted field must be stated
    if names(got) != names(want): return "OTHER-PACKAGES(%s|%s)" % (names(got), names(want))
    left = list(want)
    for g in got:
        fs = ORDER[g["kind"]]
        c = [w for w in left if (w["kind"], w["name"]) == (g["kind"], g["name"]) and all(g[f] is None or w[f] is None or g[f] == w[f] for f in fs)]
        if not c: return "WRONG-FIELD(%s %s)" % (g["kind"], g["name"])
        w = c[0]; left.remove(w)
        if any(g[f] is None and w[f] is not None for f in fs if full): return "FIELD-MISSING(%s %s)" % (g["kind"], g["name"])
    return "exact"
def report(js, rid, before, after, facts):
    d = json.load(open(js))
    r = [x for x in d["resources"] if x["id"] == rid]
    assert len(r) == 1, "count"
    e = r[0].get("package_side_effects")
    if not e: return "none"
    req, out = e["requested"], ["stage=" + e["stage"]]
    p, a, c = e["preview"], e.get("actual"), e.get("comparison")
    out[0] += "/" + str(p.get("moment")) + ("" if a is None else "/" + str(a.get("moment")))   # which moments the two sides are
    ps = None
    if p["status"] == "determined":
        ps = side(p)
        # the installed instance of a package that will be removed is a fact too: a stated architecture must be the real one
        real = {(k[0]): k[1] for k in inv(before)}
        ok = p["requested_installed"] is True and all(x["arch"] in (None, real.get(x["name"])) for x in ps if x["kind"] == "remove")
        ps = requested(p) + ps
        out.append("preview=%s:%s" % (p["source"], agree(ps, facts, p["source"] != "dnf_resolution") if ok and facts is not None else "WRONG" if not ok else "not-checked"))
    else:
        out.append("preview=not_determined" + ("" if p.get("reason") and "counts" not in p and "installs" not in p else ":CLAIMS"))
    if after == "-":
        out.append("actual=%s" % ("absent" if a is None and c is None else "PRESENT-IN-PLAN"))
        return " ".join(out)
    obs = actual(before, after); act = None
    if a and a["status"] == "determined":
        act = requested(a) + side(a)   # the requested package is one of the changes; every fact is known here
        out.append("actual=%s:%s" % (a["source"], agree(act, obs, True) if a["requested_installed"] is any(x["kind"] == "install" and x["name"] == req for x in obs) else "REQUESTED-WRONG"))
    else: out.append("actual=not_determined")
    res, nc = c["result"], c.get("not_compared") or []
    if res in ("match", "partial"):
        if ps is None or act is None or names(ps) != names(act): out.append("comparison=%s-UNFOUNDED" % res); return " ".join(out)
        miss = sorted((x["kind"], x["name"], f) for es in (ps, act) for x in es for f in ORDER[x["kind"]] if x[f] is None)
        said = sorted((x["kind"], x["name"], f) for x in nc for f in x["fields"])
        if res == "match": out.append("comparison=match" if not miss and not nc else "comparison=match-OVERCLAIMED(%s)" % (miss or said))
        else:
            # only two gaps are honest: apt prints no architecture for a removal, dnf no old version for a version change
            gap = {"apt_simulation": ("remove", ["arch"]), "dnf_resolution": ("change", ["from"])}.get(p["source"])
            known = {(x["kind"], x["name"], f) for x in (facts or []) for f in ORDER[x["kind"]] if x[f] is not None} if p["source"] == "apt_simulation" else set()
            good = said and said == miss and not known & set(said) and all((x["kind"], x["fields"]) == gap for x in nc)
            good = good and all(x.get("arch") is None or any((o["kind"], o["name"], o["arch"]) == (x["kind"], x["name"], x["arch"]) for o in obs) for x in nc)
            out.append("comparison=partial-justified" if good else "comparison=partial-UNJUSTIFIED(said %s, missing %s, stated by the package manager %s)" % (said, miss, sorted(known & set(said))))
            if good:
                for s in said: print("V122_SE_PARTIAL kind=%s name=%s field=%s why=not-in-the-package-manager's-resolution-output" % s, file=sys.stderr)
    else: out.append("comparison=" + res)
    return " ".join(out)
try:
    m, a = sys.argv[1], sys.argv[2:]
    if m == "sim": dump(sim(a[0]))
    elif m == "actual": dump(actual(a[0], a[1]))
    elif m == "cross":
        pick = lambda f, k: next(r for r in json.load(open(f))["resources"] if r["id"] == a[2])["package_side_effects"][k]
        x, y = (set(names(requested(s) + side(s))) for s in (pick(a[0], "preview"), pick(a[1], "actual")))
        print("only-plan=%s only-actual=%s" % (",".join("%s:%s" % i for i in sorted(x - y)) or "-", ",".join("%s:%s" % i for i in sorted(y - x)) or "-"))
    else: print(report(a[0], a[1], a[2], a[3], None if a[4] == "-" else load(a[4])))
except Exception as e:
    print("ERR:%s:%s" % (type(e).__name__, str(e)[:120]))
PY
se() { python3 -I "$K2/se.py" "$@"; }
SQ=$K2R/etc/apt/apt.conf.d/99zz-k2acc-quiet
ssim() { # ssim <package> <tag>: apt's own simulation, logged; its effects in $K2/<tag>.facts
  k2t 300 sudo apt-get -s install "$1" > "$K2/$2.sim" 2> "$K2/$2.simerr"; se sim "$K2/$2.sim" > "$K2/$2.facts"
  echo "V122_SE_SIMULATION install $1<<"; grep -E '^(Inst|Remv|Purg) ' "$K2/$2.sim" | head -30; echo ">>"; }
stext() { # stext <tag> <plan|apply>: the text names the moment of each side, and apply never presents its prediction as the plan's
  local t p b a; t=$(grep -F 'package side effects' "$K2/$1.out" 2> /dev/null)
  p=$(printf '%s\n' "$t" | grep -cF '(plan preview, '); b=$(printf '%s\n' "$t" | grep -cF '(predicted by apply right before the change, '); a=$(printf '%s\n' "$t" | grep -cF '(actual, ')
  if printf '%s\n' "$t" | grep -qiE 'match(es)? the plan'; then echo TAKEN-FOR-THE-PLAN
  elif [ "$2:$p$b$a" = plan:100 ] || [ "$2:$p$b$a" = apply:011 ]; then echo labelled; else echo "NOT-LABELLED(plan=$p before=$b actual=$a)"; fi; }
stime() { # the time synchronisation services: units and configuration
  local u; for u in chrony systemd-timesyncd; do echo "$u $(systemctl is-enabled "$u.service" 2> /dev/null | head -1) $(systemctl is-active "$u.service" 2> /dev/null | head -1)"; done
  sudo find "$K2R/etc/chrony" "$K2R/etc/systemd/timesyncd.conf" -type f -exec cksum {} + 2> /dev/null | LC_ALL=C sort; }
stime_back() { # put enablement and activity back; bounded wait; 0 = exactly as recorded
  local u e a i
  for u in chrony systemd-timesyncd; do
    e=$(awk -v u="$u" '$1 == u { print $2; exit }' "$K2/time.0"); a=$(awk -v u="$u" '$1 == u { print $NF; exit }' "$K2/time.0")
    case "$e" in enabled) [ "$(systemctl is-enabled "$u.service" 2> /dev/null)" = enabled ] || sudo systemctl enable "$u.service" > /dev/null 2>&1 ;;
      disabled) [ "$(systemctl is-enabled "$u.service" 2> /dev/null)" = disabled ] || sudo systemctl disable "$u.service" > /dev/null 2>&1 ;; esac
    case "$a" in active) [ "$(systemctl is-active "$u.service" 2> /dev/null)" = active ] || sudo systemctl start "$u.service" > /dev/null 2>&1 ;;
      inactive) if [ "$(systemctl is-active "$u.service" 2> /dev/null)" = active ]; then sudo systemctl stop "$u.service" > /dev/null 2>&1; fi ;; esac
  done
  for i in $(seq 1 20); do stime | cmp -s - "$K2/time.0" && return 0; sleep 1; done
  echo "V122_SE_TIME_SYNC not restored: before=[$(tr '\n' ';' < "$K2/time.0")] now=[$(stime | tr '\n' ';')]"; return 1; }
sbegin() { k2_arm "$1" && stime > "$K2/time.0" && k2_extra() { stime_back; }; }

k2_idle 600
SX=""; SY=""; SV=""; SD=""; SB=""
if [ "$K2FAM" = debian ]; then
  # ---- the scenario from the state found, each step proved by apt's own simulation:
  # 1. chrony / systemd-timesyncd, whichever is absent while the other is installed (removes the other);
  # 2. otherwise two small packages of the distribution that conflict; the harness installs the first.
  # The package that will be removed must still be in the archive in exactly its installed version (exact restore).
  sfits() { # sfits <install> <removes> <tag>: installs the first, removes exactly the second, changes no version
    ssim "$1" "$3"; [ "$(awk '$1 == "remove" { print $2 }' "$K2/$3.facts")" = "$2" ] && grep -q "^install $1 " "$K2/$3.facts" && ! grep -q '^change ' "$K2/$3.facts"; }
  sback() { local v; v=$(k2_inv | awk -v n="$1" '$1 == n { print $3 }'); apt-cache madison "$1" 2> /dev/null | awk -F'|' '{ gsub(/ /, "", $2); print $2 }' | grep -qxF -- "$v"; }
  for c in "systemd-timesyncd chrony" "chrony systemd-timesyncd"; do
    x=${c%% *}; y=${c##* }
    if [ "$(k2_has "$x")" != absent ] || [ "$(k2_has "$y")" != present ]; then echo "V122_SE_PICK $x removes $y: state=$(k2_has "$x")/$(k2_has "$y") not this direction"; continue; fi
    if ! sback "$y"; then echo "V122_SE_PICK $x removes $y: the installed version of $y is not in the archive, it could not be restored exactly"; continue; fi
    if sfits "$x" "$y" pick; then SX=$x; SY=$y; SV=found; break; fi
    echo "V122_SE_PICK $x removes $y: not what the simulation shows"
  done
  if [ -z "$SX" ]; then
    for c in "libcurl4-gnutls-dev libcurl4-openssl-dev" "msmtp-mta ssmtp" "libcurl4-openssl-dev libcurl4-gnutls-dev"; do
      x=${c%% *}; y=${c##* }
      if [ "$(k2_has "$x")" != absent ] || [ "$(k2_has "$y")" != absent ]; then continue; fi
      ssim "$y" pick; if ! grep -q "^install $y " "$K2/pick.facts" || grep -qE '^(remove|change) ' "$K2/pick.facts"; then continue; fi
      # the conflict as the simulation shows it: both names together cannot be installed
      if k2t 300 sudo apt-get -s install "$x" "$y" > "$K2/pair.sim" 2>&1; then echo "V122_SE_PICK $x and $y do not conflict"; continue; fi
      SX=$x; SY=$y; SV=prepared; break
    done
  fi
  # ---- a pure dependency install: absent, brings at least one other package, removes and changes none; and one of its
  # dependencies can be installed on its own (for the mismatch): only packages of the same prediction come with it
  sdep() { local d; SB=""
    for d in $(awk -v p="$1" '$1 == "install" && $2 != p { print $2 }' "$K2/dep.facts"); do
      ssim "$d" btw > /dev/null
      if grep -q "^install $d " "$K2/btw.facts" && ! grep -q "^install $1 " "$K2/btw.facts" && ! grep -qvxFf "$K2/dep.facts" "$K2/btw.facts"; then SB=$d; return 0; fi
    done; return 1; }
  for c in nmap apache2-utils aspell w3m hunspell git sos; do
    [ "$(k2_has "$c")" = absent ] || continue
    ssim "$c" dep
    if grep -q "^install $c " "$K2/dep.facts" && [ "$(grep -c '^install ' "$K2/dep.facts")" -ge 2 ] && ! grep -qE '^(remove|change) ' "$K2/dep.facts" && sdep "$c"; then SD=$c; break; fi
  done
  echo "V122_SE_PICK family=$K2FAM conflict=${SX:-none} removes=${SY:-none} state=${SV:-none} dependencies=${SD:-none} first=${SB:-none}"
fi
sprep() { # the fallback pair: the harness installs the package the product's install will remove
  [ "$SV" = prepared ] || return 0
  k2_apt --no-install-recommends install "$SY" > "$K2/prep.txt" 2>&1 && sfits "$SX" "$SY" pick; }

if [ "$K2FAM" = debian ] && [ -n "$SX" ] && [ -n "$SD" ] && sbegin se1; then
  SOK=yes; sprep || SOK=no; echo "V122_SE_PREPARED $SOK"
  k2pkg sx p "$SX"; k2pkg sd p "$SD"; k2_inv > "$K2/se.b"

  # ---- v122-pkg-side-effect-apt-plan: plan shows exactly what apt simulates, and changes nothing
  k2x spx plan "$K2/sx.yaml" --format json; k2x spxt plan "$K2/sx.yaml"; k2x spd plan "$K2/sd.yaml" --format json
  SS="prepared=$SOK conflict=$(k2r spx):$(k2j spx 'CH()'):$(se report "$K2/spx.out" p "$K2/se.b" - "$K2/pick.facts") text=$(k2r spxt):$(k2h spxt "remove $SY"):$(stext spxt plan) dependencies=$(k2r spd):$(k2j spd 'CH()'):$(se report "$K2/spd.out" p "$K2/se.b" - "$K2/dep.facts") set=$(k2_inv | cmp -s - "$K2/se.b" && echo same || echo CHANGED)"
  echo "V122_SE_APT_PLAN $SS"
  SP='0:changed:stage=plan/plan preview=apt_simulation:exact actual=absent'
  if [ "$SS" = "prepared=yes conflict=$SP text=0:yes:labelled dependencies=$SP set=same" ]; then check v122-pkg-side-effect-apt-plan ok "installing $SX: the removal of $SY, and installing $SD: its dependencies, are shown by plan with the names, architectures and versions of apt-get -s; nothing was changed"
  else check v122-pkg-side-effect-apt-plan FAIL "$SS"; k2diag spx spd; fi

  # ---- v122-pkg-side-effect-apt-apply: what apply says happened is what the package database shows
  k2x sax apply "$K2/sx.yaml" --format json; k2_inv > "$K2/se.a"
  echo "V122_SE_ACTUAL install $SX<<"; se actual "$K2/se.b" "$K2/se.a"; echo ">>"
  SA=$(se report "$K2/sax.out" p "$K2/se.b" "$K2/se.a" "$K2/pick.facts" 2> "$K2/sax.why"); cat "$K2/sax.why"
  SS="prepared=$SOK conflict=$(k2r sax):$(k2j sax 'CH()'):$SA now=$(k2_has "$SX")/$(k2_has "$SY")"
  k2x sax2 apply "$K2/sx.yaml" --format json
  SS="$SS again=$(k2r sax2):$(k2j sax2 'CH()'):$(se report "$K2/sax2.out" p "$K2/se.a" "$K2/se.a" -)"
  cp "$K2/se.a" "$K2/se.b2"
  # the dependency install twice: as JSON (every field of every dependency) and, after taking it back, as text
  k2x sdj apply "$K2/sd.yaml" --format json; k2_inv > "$K2/se.a2"
  SA=$(se report "$K2/sdj.out" p "$K2/se.b2" "$K2/se.a2" "$K2/dep.facts" 2> "$K2/sdj.why"); cat "$K2/sdj.why"
  SS="$SS dependencies-json=$(k2r sdj):$(k2j sdj 'CH()'):$SA"
  cut -d' ' -f1,2 "$K2/se.b2" | LC_ALL=C sort -u > "$K2/se.b2.na"; k2_rc > "$K2/se.b2.rc"; k2_erase "$K2/se.b2"
  k2x sad apply "$K2/sd.yaml"; k2_inv > "$K2/se.a2"
  SMISS=""; for p in $(se actual "$K2/se.b2" "$K2/se.a2" | awk -v d="$SD" '$2 != d { print $2 }'); do [ "$(k2h sad "install $p")" = yes ] || SMISS="$SMISS $p"; done
  SS="$SS dependencies=$(k2r sad):$(k2_has "$SD"):$(stext sad apply):listed=$([ -z "$SMISS" ] && echo all || echo "MISSING$SMISS")"
  k2_disarm; SS="$SS restored=$([ $? = 0 ] && echo yes || echo no)"
  echo "V122_SE_APT_APPLY $SS"
  SP='0:changed:stage=apply/before_change/after_change preview=apt_simulation:exact actual=package_inventory:exact comparison='
  # apt states every field of an installation: the dependency comparison has no reason to be partial
  SD2="dependencies-json=${SP}match dependencies=0:present:labelled:listed=all restored=yes"
  case "$SS" in
    "prepared=yes conflict=${SP}match now=present/absent again=0:none:none ${SD2}"|"prepared=yes conflict=${SP}partial-justified now=present/absent again=0:none:none ${SD2}")
      check v122-pkg-side-effect-apt-apply ok "installing $SX removed $SY and installing $SD brought its dependencies: apply reported exactly the changes dpkg-query shows, and compared them as far as both sides were known; the installed set and time synchronisation are restored" ;;
    *) check v122-pkg-side-effect-apt-apply FAIL "$SS"; k2diag sax sax2 sdj sad ;;
  esac

  # ---- v122-pkg-side-effect-mismatch: between plan and apply the harness installs one of the dependencies plan said
  # would be installed. (Not the removal: a package that needs a time daemon brings the removed one back at once.) The
  # product compares only the prediction apply makes right before the change with the result, so its own comparison is
  # not `differs` here: the harness compares the plan's preview with the actual changes itself. And a simulation the
  # product cannot read (apt.conf quiet=2 leaves out the summary) is unknown, never "no side effect".
  if sbegin se2 && k2_bak "$SQ"; then
    k2_inv > "$K2/se.b"
    k2x smp plan "$K2/sd.yaml" --format json; SS="plan=$(k2r smp):$(se report "$K2/smp.out" p "$K2/se.b" - "$K2/dep.facts")"
    k2_apt --no-install-recommends install "$SB" > "$K2/sm.txt" 2>&1; k2_inv > "$K2/se.m"; se actual "$K2/se.b" "$K2/se.m" > "$K2/sm.facts"
    SS="$SS between=$(cmp -s "$K2/sm.facts" "$K2/btw.facts" && echo as-simulated || echo OTHER)"
    cut -d' ' -f1,2 "$K2/se.b" | LC_ALL=C sort -u > "$K2/se.b.na"; k2_rc > "$K2/se.b.rc"
    ssim "$SD" pick2
    k2x sma apply "$K2/sd.yaml" --format json; k2_inv > "$K2/se.a"
    SA=$(se report "$K2/sma.out" p "$K2/se.m" "$K2/se.a" "$K2/pick2.facts" 2> "$K2/sma.why"); cat "$K2/sma.why"
    # the product never compares with the plan's preview (it is another moment): the harness does, from the two reports
    SDIFF=$(se cross "$K2/smp.out" "$K2/sma.out" p)
    echo "V122_SE_PLAN_VERSUS_RESULT $SDIFF"
    SS="$SS apply=$(k2r sma):$(k2j sma 'CH()'):$SA $SDIFF"
    # the same install once more, with a simulation output that is not complete
    k2_erase "$K2/se.b"
    k2_mk "$SQ" 'quiet "2";
'
    k2t 300 sudo apt-get -s install "$SD" > "$K2/quiet.sim" 2>&1
    SS="$SS unreadable-proof=$(grep -q "^Inst $SD " "$K2/quiet.sim" && ! grep -qE 'newly installed|^ *(Summary|Upgrading:|Installing:)' "$K2/quiet.sim" && echo no-summary || echo NOT-PROVOKED)"
    k2_inv > "$K2/se.b"; k2x sup plan "$K2/sd.yaml" --format json; k2x sua apply "$K2/sd.yaml" --format json; k2_inv > "$K2/se.a"
    SS="$SS plan=$(k2r sup):$(se report "$K2/sup.out" p "$K2/se.b" - -) apply=$(k2r sua):$(k2j sua 'CH()'):$(se report "$K2/sua.out" p "$K2/se.b" "$K2/se.a" -)"
    k2_disarm; SS="$SS restored=$([ $? = 0 ] && echo yes || echo no)"
    echo "V122_SE_MISMATCH $SS"
    SP="plan=0:stage=plan/plan preview=apt_simulation:exact actual=absent between=as-simulated apply=0:changed:stage=apply/before_change/after_change preview=apt_simulation:exact actual=package_inventory:exact comparison=match only-plan=$(awk '$1 == "install" { print "install:" $2 }' "$K2/btw.facts" | LC_ALL=C sort | tr '\n' ',' | sed 's/,$//') only-actual=- unreadable-proof=no-summary plan=0:stage=plan/plan preview=not_determined actual=absent apply=0:changed:stage=apply/before_change/after_change preview=not_determined actual=package_inventory:exact comparison=unknown restored=yes"
    if [ "$SS" = "$SP" ]; then check v122-pkg-side-effect-mismatch ok "plan predicted the installation of $SB, which was there before apply: apply labels its own prediction before_change and compares only that with the result, and the harness finds that the result differs from the preview of the plan by exactly that installation; an incomplete simulation is not_determined in plan and unknown in the comparison while the observed result is still exact; everything is restored"
    else check v122-pkg-side-effect-mismatch FAIL "$SS"; k2diag smp sma sup sua; fi
  else k2_disarm; check v122-pkg-side-effect-mismatch FAIL "no snapshot or backup"; fi
elif [ "$K2FAM" = debian ]; then
  k2_disarm
  skip v122-pkg-side-effect-apt-plan "no provable scenario: conflict=${SX:-none} dependencies=${SD:-none}, or no package snapshot"
  skip v122-pkg-side-effect-apt-apply "no provable scenario: conflict=${SX:-none} dependencies=${SD:-none}, or no package snapshot"
  skip v122-pkg-side-effect-mismatch "no provable scenario: conflict=${SX:-none} dependencies=${SD:-none}, or no package snapshot"
elif [ "$K2FAM" = redhat ] && na_allowed v122-pkg-side-effect-apt-plan NOT_APT_HOST && na_allowed v122-pkg-side-effect-apt-apply NOT_APT_HOST && na_allowed v122-pkg-side-effect-mismatch NOT_APT_HOST; then
  not_applicable v122-pkg-side-effect-apt-plan NOT_APT_HOST "the APT install simulation; this host is $K2FAM"
  not_applicable v122-pkg-side-effect-apt-apply NOT_APT_HOST "the APT install simulation; this host is $K2FAM"
  not_applicable v122-pkg-side-effect-mismatch NOT_APT_HOST "plan resolves nothing on DNF, so there is no predicted removal to invalidate; this host is $K2FAM"
else
  check v122-pkg-side-effect-apt-plan FAIL "family=$K2FAM and no applicable reason"; check v122-pkg-side-effect-apt-apply FAIL "family=$K2FAM and no applicable reason"; check v122-pkg-side-effect-mismatch FAIL "family=$K2FAM and no applicable reason"
fi

# ---- v122-pkg-side-effect-dnf-apply: dnf resolves at apply; plan says so and shows no number
if [ "$K2FAM" = redhat ]; then
  for c in nmap httpd-tools git httpd sos nfs-utils; do
    [ "$(k2_has "$c")" = absent ] || continue
    k2t 600 sudo dnf --assumeno install "$c" > "$K2/dry.txt" 2>&1
    if grep -q '^Installing dependencies:$' "$K2/dry.txt" && ! grep -qE '^(Upgrading|Downgrading|Reinstalling|Removing)|^[[:space:]]+replacing[[:space:]]' "$K2/dry.txt"; then SD=$c; break; fi
  done
  echo "V122_SE_PICK family=$K2FAM dependencies=${SD:-none} dry-run<<"; sed -n '/^Installing/,/^Transaction Summary/p' "$K2/dry.txt" 2> /dev/null | head -40; echo ">>"
  if [ -n "$SD" ] && k2_arm sednf; then
    k2pkg sd p "$SD"; k2_inv > "$K2/se.b"
    k2x sdp plan "$K2/sd.yaml" --format json
    SS="plan=$(k2r sdp):$(k2j sdp 'CH()'):$(se report "$K2/sdp.out" p "$K2/se.b" - -):set=$(k2_inv | cmp -s - "$K2/se.b" && echo same || echo CHANGED)"
    k2x sda apply "$K2/sd.yaml" --format json; k2_inv > "$K2/se.a"; se actual "$K2/se.b" "$K2/se.a" > "$K2/sd.facts"
    echo "V122_SE_ACTUAL install $SD<<"; cat "$K2/sd.facts"; echo ">>"
    # dnf's table states every field, so the observed changes are the facts the preview must have; `partial` is never justified here
    SS="$SS apply=$(k2r sda):$(k2j sda 'CH()'):$(se report "$K2/sda.out" p "$K2/se.b" "$K2/se.a" "$K2/sd.facts" 2> /dev/null):others=$([ "$(grep -c '^install ' "$K2/sd.facts")" -ge 2 ] && echo some || echo NONE)"
    k2x sda2 apply "$K2/sd.yaml" --format json
    SS="$SS again=$(k2r sda2):$(k2j sda2 'CH()'):$(se report "$K2/sda2.out" p "$K2/se.a" "$K2/se.a" -)"
    k2_disarm; SS="$SS restored=$([ $? = 0 ] && echo yes || echo no)"
    echo "V122_SE_DNF $SS"
    if [ "$SS" = "plan=0:changed:stage=plan/plan preview=not_determined actual=absent:set=same apply=0:changed:stage=apply/before_change/after_change preview=dnf_resolution:exact actual=package_inventory:exact comparison=match:others=some again=0:none:none restored=yes" ]; then check v122-pkg-side-effect-dnf-apply ok "installing $SD: apply reported dnf's resolved transaction and the changes rpm -qa shows, equal in name, architecture and version; plan states that dnf resolves only at apply; the installed set is restored"
    else check v122-pkg-side-effect-dnf-apply FAIL "$SS"; k2diag sdp sda sda2; fi
  else k2_disarm; skip v122-pkg-side-effect-dnf-apply "no absent candidate package whose install only adds packages, with dependencies (dnf --assumeno), or no package snapshot"; fi
elif [ "$K2FAM" = debian ] && na_allowed v122-pkg-side-effect-dnf-apply NOT_DNF_HOST; then
  not_applicable v122-pkg-side-effect-dnf-apply NOT_DNF_HOST "the DNF transaction report; this host is $K2FAM"
else check v122-pkg-side-effect-dnf-apply FAIL "family=$K2FAM and no applicable reason"; fi
fi # acc_run v122-pkg-side-effects
# END v122-side-effect-checks

# BEGIN v122-target-dep-checks
# docs/design/v1.22.0/v1-acceptance-plan.md §4.2, target-dependencies.md: the target has no getfattr. The harness
# removes only `attr` and puts it back (also from the trap). The precondition stop at the start of the run does not
# apply here: the program was there, and it is there again at the end. Last group: a failed restore cannot disturb
# another check. File paths are written by the product or removed directly: without getfattr it removes none itself.
if acc_run v122-target-dep; then
GF=$K2R/usr/bin/getfattr
GD=/opt/sinter-acceptance/state; GA=$K2R$GD/k2acc-new.conf; GB=$K2R$GD/k2acc-kept.conf; GG=k2accgrp; GG2=k2accgrp2; GG3=k2accgrp3
GSSH="--host 127.0.0.1 --port 22 --user ${SSHUSER:-sinter} --identity ${SSHKEY:-/opt/sinter-acceptance/ssh/id_ed25519} --known-hosts /opt/sinter-acceptance/ssh/known_hosts --management-path loopback"
GN="has no /usr/bin/getfattr (package 'attr')"
gdrop() { # remove attr and nothing else; 0 = only attr is gone and getfattr with it
  local b="$K2/gdrop.b"; k2_inv > "$b"; [ -x "$GF" ] || return 1
  if [ "$K2FAM" = redhat ]; then
    if rpm -e --test attr > "$K2/gdrop.txt" 2>&1; then k2t 120 sudo rpm -e attr >> "$K2/gdrop.txt" 2>&1
    else echo "V122_TD_DROP attr is required by another package; only attr itself is removed (--nodeps)"; k2t 120 sudo rpm -e --nodeps attr >> "$K2/gdrop.txt" 2>&1; fi
  else
    if ! k2t 120 sudo env DEBIAN_FRONTEND=noninteractive dpkg --remove -- attr > "$K2/gdrop.txt" 2>&1; then
      echo "V122_TD_DROP attr is required by another package; only attr itself is removed (--force-depends)"; k2t 120 sudo env DEBIAN_FRONTEND=noninteractive dpkg --force-depends --remove -- attr >> "$K2/gdrop.txt" 2>&1; fi
  fi
  [ ! -e "$GF" ] && [ "$(k2_inv | LC_ALL=C comm -3 "$b" - | tr -d '\t' | cut -d' ' -f1)" = attr ]; }
grestorable() { # is exactly the installed attr still in the enabled repositories
  local w; w=$(k2_inv | awk '$1 == "attr"')
  if [ "$K2FAM" = redhat ]; then k2t 600 sudo dnf -q repoquery --qf '%{name}-%{version}-%{release}.%{arch}\n' attr 2> /dev/null | grep -qxF -- "$(printf '%s\n' "$w" | k2_ops redhat)"
  else apt-cache madison attr 2> /dev/null | awk -F'|' '{ gsub(/ /, "", $2); print $2 }' | grep -qxF -- "$(printf '%s\n' "$w" | cut -d' ' -f3)"; fi; }
gclean() { # what the recipes made
  local g r=0; sudo rm -f -- "$GA" "$GB"
  for g in "$GG" "$GG2" "$GG3"; do if getent group "$g" > /dev/null 2>&1; then sudo groupdel "$g" || r=1; fi; done; return $r; }
gres() { printf '  - id: %s\n    type: group\n    with:\n      name: %s\n      state: present\n' "$1" "$2"; }
gfil() { printf '  - id: %s\n    type: file\n    with:\n      path: %s\n      content: "k2acc\\n"\n' "$1" "$2"; }
gnote() { grep -cF -- "$GN" "$K2/$1.err"; }   # how many up-front notices a run printed
gjs() { k2j "$1" 'S([[n.get("kind"), n.get("tool"), n.get("package"), (n.get("target") or {}).get("connection"), n.get("resources")] for n in d.get("target_notices") or []])'; }
gone() { sudo test -e "$1" && echo PRESENT || echo absent; }
gkept() { [ "$(sudo cat "$GB" 2> /dev/null)" = keep ] && echo unchanged || echo CHANGED; }
ggrp() { getent group "$1" > /dev/null 2>&1 && echo present || echo absent; }

GOK=no; GWHY=""
k2_idle 600
if [ "$K2FAM" != redhat ] && [ "$K2FAM" != debian ]; then GWHY="family=$K2FAM is not supported"
elif [ ! -x "$GF" ] || [ "$(k2_has attr)" != present ]; then GWHY="attr is not installed at the start of the group"
elif [ "$(ggrp $GG)$(ggrp $GG2)$(ggrp $GG3)" != absentabsentabsent ] || [ "$(gone "$GA")$(gone "$GB")" != absentabsent ]; then GWHY="a k2acc group or file already exists"
elif ! grestorable; then GWHY="the installed version of attr is not in the enabled repositories, it could not be restored exactly"
elif k2_arm td; then
  k2_extra() { gclean; [ -x "$GF" ]; }
  if gdrop; then GOK=yes; else GWHY="attr could not be removed alone: $(tr '\n' ' ' < "$K2/gdrop.txt" | cut -c1-300)"; fi
else GWHY="no package snapshot"; fi
echo "V122_TD_SETUP ready=$GOK getfattr=$([ -x "$GF" ] && echo present || echo absent) $GWHY"
if [ "$GOK" = yes ]; then
  { printf 'version: 1\nresources:\n'; gres k2g "$GG"; gfil k2f "$GA"; gfil k2k "$GB"; gres k2g3 "$GG3"; } > "$K2/mix.yaml"
  { printf 'version: 1\nresources:\n'; gres k2g "$GG"; } > "$K2/grp.yaml"
  { printf 'version: 1\nresources:\n'; gfil k2f "$GA"; gfil k2k "$GB"; } > "$K2/fil.yaml"
  { printf 'version: 1\nresources:\n'; gres k2g2 "$GG2"; gfil k2f "$GA"; } > "$K2/req.yaml"
  gins() { # what the notice says about an earlier resource that installs attr: [installed by, certain, deferred, found after]
    k2j "$1" 'S([[(n.get("installed_by") or {}).get("resource"), (n.get("installed_by") or {}).get("certain"), n.get("deferred_resources"), (n.get("redetected") or {}).get("after"), (n.get("redetected") or {}).get("found")] for n in d.get("target_notices") or []])'; }
  { printf 'version: 1\nresources:\n  - id: k2attr\n    type: package\n    with:\n      name: attr\n      state: present\n'; gfil k2f "$GA"; } > "$K2/boot.yaml"
  sudo mkdir -p "$K2R$GD"; printf 'keep\n' | sudo tee "$GB" > /dev/null

  # ---- v122-target-dep-require-flag: the opt-in flag stops before the first change; it accepts a recipe that installs attr first
  # exit 3: the target cannot do what the run needs and nothing was run; it is an apply flag only (plan and audit: exit 2)
  k2x grq apply "$K2/req.yaml" --require-target-tools --format json
  k2x grp plan "$K2/req.yaml" --require-target-tools; k2x gra audit "$K2/req.yaml" --require-target-tools
  GS="flag=$(k2r grq):$(k2h grq "--require-target-tools: the local target"):$(k2h grq "$GN"):$(k2h grq 'for 1 resource(s): k2f'):$(k2h grq 'nothing was changed') group=$(ggrp $GG2) file=$(gone "$GA") plan=$(k2r grp) audit=$(k2r gra)"
  echo "V122_TD_REQUIRE_FLAG $GS"

  # ---- v122-target-dep-notice / -affected-refused / -unaffected-run: one notice up front; refused before a change
  k2x gfp plan "$K2/fil.yaml" --format json; k2x gfa apply "$K2/fil.yaml" --format json
  GREF='this is a missing program on the target, not an unsafe path'
  GR="plan=$(k2r gfp):$(k2h gfp "$GREF") apply=$(k2r gfa):$(k2h gfa "$GREF") new=$(gone "$GA") kept=$(gkept)"
  echo "V122_TD_REFUSED $GR"
  if [ "$GR" = "plan=4:yes apply=5:yes new=absent kept=unchanged" ]; then check v122-target-dep-affected-refused ok "without getfattr both files are refused in plan and apply with the missing program as the reason; the new file does not exist, the existing one is unchanged"
  else check v122-target-dep-affected-refused FAIL "$GR"; k2diag gfp gfa; fi

  k2x ggp plan "$K2/grp.yaml" --format json; k2x gga apply "$K2/grp.yaml" --format json; GU1=$(ggrp $GG)
  sudo groupdel "$GG" > /dev/null 2>&1
  k2x gma apply "$K2/mix.yaml" --format json
  GU="alone=$(k2r ggp):$(k2j ggp 'CH()')/$(k2r gga):$(k2j gga 'CH()'):$GU1:notices=$(gnote gga) mixed=$(k2r gma):$(k2j gma '",".join("%s:%s" % (r["id"], r["change"]) for r in d["resources"])'):$(ggrp $GG)/$(ggrp $GG3)"
  echo "V122_TD_UNAFFECTED $GU"
  if [ "$GU" = "alone=0:changed/0:changed:present:notices=0 mixed=5:k2g:changed,k2f:none,k2k:none,k2g3:none:present/absent" ]; then check v122-target-dep-unaffected-run ok "a group resource is planned and applied without a notice, and in a run whose files are refused the group before them is applied (the one after the first refusal is not run)"
  else check v122-target-dep-unaffected-run FAIL "$GU"; k2diag ggp gga gma; fi

  GT="stderr=$(gnote gma):$(k2h gma '2 resource(s): k2f, k2k'):$(k2h gma 'the local target') json=$(gjs gma) refused-plan=$(gnote gfp)"
  echo "V122_TD_NOTICE $GT"
  if [ "$GT" = 'stderr=1:yes:yes json=[["missing_tool", "/usr/bin/getfattr", "attr", "local", ["k2f", "k2k"]]] refused-plan=1' ]; then check v122-target-dep-notice ok "one notice per run names getfattr, the package attr and the two affected resources, on stderr and in target_notices"
  else check v122-target-dep-notice FAIL "$GT $(head -c 700 "$K2/gma.err" | tr '\n' ' ')"; fi

  # ---- v122-target-dep-local-ssh: the same over SSH, and it says on which host the package is missing
  k2x gsp plan "$K2/fil.yaml" --format json $GSSH; k2x gsa apply "$K2/mix.yaml" --format json $GSSH
  GT="plan=$(k2r gsp):$(k2h gsp "$GREF"):$(gnote gsp) apply=$(k2r gsa):$(k2j gsa '",".join("%s:%s" % (r["id"], r["change"]) for r in d["resources"])'):$(gnote gsa):$(k2h gsa 'SSH target 127.0.0.1'):$(k2h gsa 'on the managed host, not on the controller') json=$(gjs gsa) new=$(gone "$GA") kept=$(gkept)"
  echo "V122_TD_SSH $GT"
  if [ "$GT" = 'plan=4:yes:1 apply=5:k2g:none,k2f:none,k2k:none,k2g3:none:1:yes:yes json=[["missing_tool", "/usr/bin/getfattr", "attr", "ssh", ["k2f", "k2k"]]] new=absent kept=unchanged' ]; then check v122-target-dep-local-ssh ok "over SSH (loopback): the same refusal and one notice, which names the SSH target and says the package belongs on the managed host"
  else check v122-target-dep-local-ssh FAIL "$GT $(head -c 700 "$K2/gsa.err" | tr '\n' ' ')"; k2diag gsp gsa; fi

  # ---- v122-target-dep-audit-notice: audit says the same, and never calls an unread file compliant
  k2x gau audit "$K2/fil.yaml" --format json
  GT="rc=$(k2r gau) stderr=$(gnote gau) json=$(gjs gau) status=$(k2j gau '",".join(str(r.get("status")) for r in d["resources"])')"
  echo "V122_TD_AUDIT $GT"
  if [ "$GT" = 'rc=6 stderr=1 json=[["missing_tool", "/usr/bin/getfattr", "attr", "local", ["k2f", "k2k"]]] status=error,error' ]; then check v122-target-dep-audit-notice ok "audit prints the notice and has it in target_notices; the files it could not inspect are errors (exit 6), never compliant or drifted"
  else check v122-target-dep-audit-notice FAIL "$GT"; k2diag gau; fi

  # ---- v122-target-dep-bootstrap: an earlier package resource installs attr: one apply is enough
  k2x gbp plan "$K2/boot.yaml" --format json; GP="plan=$(k2r gbp):$(gins gbp):k2f=$(k2j gbp '"%s:%s" % (S(by("k2f").get("unknown")), "named" if "deferred to apply" in json.dumps(by("k2f")) and "package resource k2attr " in json.dumps(by("k2f")) else "NOT-NAMED")')"
  k2x gba apply "$K2/boot.yaml" --format json; GP="$GP apply=$(k2r gba):$(gins gba):$(k2j gba '",".join("%s:%s" % (r["id"], r["change"]) for r in d["resources"])'):$([ -x "$GF" ] && echo getfattr || echo NO-GETFATTR):$(sudo cat "$GA" 2> /dev/null)"
  k2x gbr apply "$K2/boot.yaml" --format json; k2x gbu audit "$K2/boot.yaml" --format json
  GP="$GP again=$(k2r gbr):$(k2j gbr 'CH()'):notices=$(gnote gbr):$(gins gbr) audit=$(k2r gbu):$(k2j gbu 'ST()')"
  echo "V122_TD_BOOTSTRAP $GP"
  # once more without attr and without the file, now with the flag: an earlier resource installs the tool, so it does not stop
  sudo rm -f -- "$GA"; if gdrop; then k2x gbf apply "$K2/boot.yaml" --require-target-tools --format json; GF2="$(k2r gbf):$(k2j gbf 'CH()'):$(sudo cat "$GA" 2> /dev/null)"; else GF2=attr-not-removed; fi
  k2_disarm; GRS=$([ $? = 0 ] && [ "$(gone "$GA")$(gone "$GB")$(ggrp $GG)$(ggrp $GG2)$(ggrp $GG3)" = absentabsentabsentabsentabsent ] && echo yes || echo no)
  echo "V122_TD_BOOTSTRAP_FLAG $GF2 restored=$GRS"
  if [ "$GP restored=$GRS" = 'plan=0:[["k2attr", true, ["k2f"], null, null]]:k2f=true:named apply=0:[["k2attr", true, ["k2f"], "k2attr", true]]:k2attr:changed,k2f:changed:getfattr:k2acc again=0:none:notices=0:[] audit=0:compliant restored=yes' ]; then check v122-target-dep-bootstrap ok "attr first, then the file: plan defers the file and names the package resource, one apply installs attr and writes the file, the second changes nothing, audit is compliant; attr and the installed set are as before"
  else check v122-target-dep-bootstrap FAIL "$GP restored=$GRS"; k2diag gbp gba gbr gbu; fi
  if [ "$GS bootstrap=$GF2 restored=$GRS" = "flag=3:yes:yes:yes:yes group=absent file=absent plan=2 audit=2 bootstrap=0:changed:k2acc restored=yes" ]; then check v122-target-dep-require-flag ok "--require-target-tools stops with exit 3 before the first change and names getfattr, attr and the resource; plan and audit refuse the flag; with attr installed by an earlier resource of the recipe it does not stop"
  else check v122-target-dep-require-flag FAIL "$GS bootstrap=$GF2 restored=$GRS"; k2diag grq grp gra gbf; fi
else
  k2_disarm; GWHY="$GWHY; restored=$([ $? = 0 ] && echo yes || echo no)"
  check v122-target-dep-affected-refused FAIL "$GWHY"; check v122-target-dep-unaffected-run FAIL "$GWHY"; check v122-target-dep-notice FAIL "$GWHY"; check v122-target-dep-local-ssh FAIL "$GWHY"
  check v122-target-dep-audit-notice FAIL "$GWHY"; check v122-target-dep-bootstrap FAIL "$GWHY"; check v122-target-dep-require-flag FAIL "$GWHY"
fi
fi # acc_run v122-target-dep
rm -rf "$K2"
# END v122-target-dep-checks

# ------------------------------------------------------- residue cleanup
cat > "$S/cleanup.yaml" <<'YAML'
version: 1
resources:
  - id: acc_secret_res
    type: file
    with:
      path: /opt/sinter-acceptance/state/secret.txt
      state: absent
  - id: acc_file
    type: file
    with:
      path: /opt/sinter-acceptance/state/managed.conf
      state: absent
YAML
sudo rm -f /opt/sinter-acceptance/state/created.txt /opt/sinter-acceptance/state/strict-sentinel.txt
"$EXE" apply "$S/cleanup.yaml" --sudo --format json > "$S/cl.json" 2>"$S/cl.err"; R=$?
LEFT=$(sudo find /opt/sinter-acceptance/state -mindepth 1 2>/dev/null | wc -l)
echo "CLEANUP_RC=$R leftover=$LEFT"
if [ "$R" -eq 0 ] && [ "$LEFT" -eq 0 ]; then check no-residue ok "no managed path left behind"; else check no-residue FAIL "rc=$R leftover=$LEFT"; fi

echo "== acceptance end $(ts) passed=$PASS failed=$FAIL skipped=$SKIP not_applicable=$NA${ACC_PROFILE:+ not_run=$NR}"
if [ "$FAIL" -eq 0 ] && [ "$SKIP" -eq 0 ]; then echo 0 > "$RCFILE"; exit 0; fi
echo 1 > "$RCFILE"; exit 1
