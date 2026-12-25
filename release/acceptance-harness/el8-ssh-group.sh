#!/bin/bash
# EL8 SSH-target group (docs/design/v1.22.0/v1-acceptance-plan.md §5; Owner
# decision: EL 8 as an SSH target is a formal verification target of its own,
# never part of the 8-target matrix). It runs on an EL 9 controller VM and
# drives one disposable Rocky Linux / AlmaLinux / RHEL 8 VM over SSH.
#
#   el8-ssh-group.sh <rocky8|alma8|rhel8> <tarball> <tarball sha256> <sinter sha256> <version line>
#
# Environment (all required):
#   SINTER_EL8_HOST, SINTER_EL8_PORT, SINTER_EL8_USER   the target; a non-root user with `sudo -n`
#   SINTER_EL8_IDENTITY     private key file (used by ssh and sinter, never read or printed here)
#   SINTER_EL8_KNOWN_HOSTS  known_hosts with the target's host key, obtained over a trusted path
#                           BEFORE this run. The key is never learned here (no first-use trust).
#   SINTER_EL8_IMAGE_KIND   kvm-cloud-qcow2 | hyperv-converted-vhdx | other: which image the VM comes
#                           from; recorded only (their provenance differs, §5)
#   SINTER_EL8_OUT          output directory; must not exist
#
# Its own markers (`== el8-ssh ...`), its own ids (el8-ssh-expected-ids.txt)
# and its own verdict (el8-ssh-verdict.py -> el8-result.json): raw-verdict.py
# and the matrix manifest cannot read this log as a target of the matrix, and
# el8-ssh-verdict.py refuses a matrix log. The user and service checks are the
# text of acceptance-target.sh (sections v122-kb-*), run over SSH.
set -u
usage() { echo "el8-ssh-group.sh: $1" >&2; exit 2; }
[ "$#" -eq 5 ] || usage "five arguments are needed (label, tarball, tarball sha256, sinter sha256, version line)"
LABEL=$1; TARBALL=$2; EXP_ART=$3; EXP_EXE=$4; EXP_VER=$5
case "$LABEL" in rocky8) WANTID=rocky ;; alma8) WANTID=almalinux ;; rhel8) WANTID=rhel ;; *) usage "the label is rocky8, alma8 or rhel8; the matrix labels are not for this group" ;; esac
for v in SINTER_EL8_HOST SINTER_EL8_PORT SINTER_EL8_USER SINTER_EL8_IDENTITY SINTER_EL8_KNOWN_HOSTS SINTER_EL8_IMAGE_KIND SINTER_EL8_OUT; do
  [ -n "${!v:-}" ] || usage "$v is not set"; done
T_HOST=$SINTER_EL8_HOST; T_PORT=$SINTER_EL8_PORT; T_USER=$SINTER_EL8_USER; T_ID=$SINTER_EL8_IDENTITY; T_KH=$SINTER_EL8_KNOWN_HOSTS; OUT=$SINTER_EL8_OUT
[[ "$T_HOST" =~ ^[A-Za-z0-9][A-Za-z0-9.:-]*$ ]] || usage "SINTER_EL8_HOST is not a plain host name or address"
[[ "$T_PORT" =~ ^[0-9]{1,5}$ ]] || usage "SINTER_EL8_PORT is not a port number"
[[ "$T_USER" =~ ^[a-z_][a-z0-9_-]*$ ]] && [ "$T_USER" != root ] || usage "SINTER_EL8_USER must be a plain non-root user name"
case "$SINTER_EL8_IMAGE_KIND" in kvm-cloud-qcow2|hyperv-converted-vhdx|other) ;; *) usage "SINTER_EL8_IMAGE_KIND is unknown" ;; esac
case "$T_ID$T_KH$OUT" in *[[:space:]]*) usage "the paths must not contain white space" ;; esac
[ -f "$T_ID" ] && [ -f "$T_KH" ] || usage "the identity or the known_hosts file does not exist"
[ ! -e "$OUT" ] && [ ! -L "$OUT" ] || usage "the output directory exists already"
HERE=$(cd "$(dirname "$0")" && pwd)
KIT="$HERE/acceptance-target.sh"
# The pinned key must be there before any connection.
KHNAME=$T_HOST; [ "$T_PORT" = 22 ] || KHNAME="[$T_HOST]:$T_PORT"
ssh-keygen -F "$KHNAME" -f "$T_KH" > /dev/null 2>&1 || usage "no pinned host key for the target in SINTER_EL8_KNOWN_HOSTS (host keys are never accepted on first use)"
mkdir -m 700 "$OUT" || exit 2
ts() { date -u +%Y-%m-%dT%H:%M:%SZ; }
exec > "$OUT/raw.log" 2>&1
E8P=0; E8F=0; E8M=0
echo "== el8-ssh start $(ts) label=$LABEL image=$SINTER_EL8_IMAGE_KIND"
# check <id> <ok|FAIL> <detail>: the sections of acceptance-target.sh say v122-<name>; here every id is el8ssh-<name>
check() { local i=el8ssh-${1#v122-}; i=${i/el8ssh-el8ssh-/el8ssh-}
  if [ "$2" = ok ]; then E8P=$((E8P + 1)); echo "== el8-ssh check $i ok"; else E8F=$((E8F + 1)); echo "== el8-ssh check $i FAIL"; fi; echo "   $3"; }
missing() { E8M=$((E8M + 1)); echo "== el8-ssh check $1 PRECONDITION_MISSING"; echo "   $2"; }
na_allowed() { return 1; }                      # nothing is NOT_APPLICABLE in this group
not_applicable() { check "$1" FAIL "NOT_APPLICABLE is not used in this group ($2)"; }
finish() { # finish [reason]: the end line and the verdict
  ! command -v kb_undo_all > /dev/null || { kb_undo_all; trap - EXIT TERM HUP INT; }   # before the end line, so that the log is complete
  [ -z "${1:-}" ] || echo "== el8-ssh precondition MISSING $1"
  echo "== el8-ssh end $(ts) passed=$E8P failed=$E8F precondition_missing=$E8M"
  python3 -I "$HERE/el8-ssh-verdict.py" "$OUT/raw.log" "$HERE/el8-ssh-expected-ids.txt" "$OUT/el8-result.json" > "$OUT/verdict.txt"; exit $?; }

# ---- the frozen artifact and the controller
[ "$(sha256sum "$TARBALL" | cut -c1-64)" = "$EXP_ART" ] || finish "tarball-digest"
S="$OUT/work"; mkdir -m 700 "$S" "$S/pkg"; tar -xzf "$TARBALL" -C "$S/pkg" || finish "tarball-unpack"
EXE=$(find "$S/pkg" -type f -name sinter -perm -u+x)
[ "$(printf '%s\n' "$EXE" | grep -c .)" = 1 ] && [ "$(sha256sum "$EXE" | cut -c1-64)" = "$EXP_EXE" ] || finish "executable-digest"
[ "$("$EXE" --version)" = "$EXP_VER" ] || finish "executable-version"
CFACT=$(. /etc/os-release; echo "$ID ${VERSION_ID%%.*} $(uname -m)")
echo "== el8-ssh controller $CFACT kit=$(sha256sum "$KIT" | cut -c1-64) entry=$(sha256sum "$0" | cut -c1-64)"
case "$CFACT" in "rocky 9 x86_64"|"almalinux 9 x86_64"|"rhel 9 x86_64") ;; *) finish "controller-not-el9" ;; esac

# ---- the transport: the pinned key only, for ssh and for sinter
KB_TX=(-F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes -o "UserKnownHostsFile=$T_KH" -o GlobalKnownHostsFile=/dev/null -o IdentitiesOnly=yes
  -o ConnectTimeout=20 -o ServerAliveInterval=15 -o ServerAliveCountMax=8 -i "$T_ID" -p "$T_PORT" "$T_USER@$T_HOST")
KB_SSH=(--host "$T_HOST" --port "$T_PORT" --user "$T_USER" --identity "$T_ID" --known-hosts "$T_KH")
acc_run() { case "$1" in v122-user-fields|v122-service-masked) return 0 ;; esac; return 1; }
part() { sed -n "/^# BEGIN $1\$/,/^# END $1\$/p" "$KIT"; }
for p in v122-kb-lib v122-kb-accounts v122-kb-service; do
  [ "$(part $p | grep -cE "^# (BEGIN|END) $p\$")" = 2 ] || finish "kit-section-$p"; part $p > "$S/$p.sh"; done
. "$S/v122-kb-lib.sh"
KB_BUDGET=3600   # this group's own budget; every command is bounded by it (restores have their own cap)

# ---- the target is what the label says
TFACT=$(kbt '. /etc/os-release; v=$(dnf --version 2> /dev/null | head -n 1); echo "$ID ${VERSION_ID%%.*} $(uname -m) dnf${v%%.*} $(getenforce) virt=$(systemd-detect-virt) release=$VERSION_ID"')
echo "== el8-ssh target ${TFACT:-unreachable}"
case "$TFACT" in "$WANTID 8 x86_64 dnf4 Enforcing virt="*) ;; *) finish "target-identity-or-connection" ;; esac
KP=/usr/libexec/platform-python
e8quiet() { kbt 'for i in $(seq 1 60); do systemctl is-active --quiet dnf-makecache.service dnf-automatic.service packagekit.service || exit 0; sleep 5; done; exit 1'; }
KB_CAP=330 e8quiet || finish "package-manager-busy"
E8TM=$(kbt 'for t in dnf-makecache.timer dnf-automatic.timer; do ! systemctl is-active --quiet $t || echo $t; done' | tr '\n' ' ')   # no package work underneath the run; started again at the end
e8timers() { case "$E8TM" in "") ;; *) kbr "systemctl $1 $E8TM" > /dev/null 2>&1 ;; esac; }
e8timers stop
E8DIR=/etc/sinter-acc-el8; E8REPO=/etc/yum.repos.d/sinteraccel8.repo
e8left() { echo "$(kbleft $E8DIR $E8DIR.conf $E8REPO)$(kbr "getent group sacg8a; getent group sacg8b; true")"; }
[ -z "$(e8left)" ] || { e8timers start; finish "a disposable name exists on the target"; }

# ---- preparation: attr absent, so that the target-dependency checks have their case (recorded; put back at the end)
E8ATTR=absent; E8MADE=""   # attr before the run; attr installed by this script for the multiarch checks
e8_restore() {
  local bad="" l
  kbr "rm -rf /etc/sinter-acc-el8; rm -f /etc/sinter-acc-el8.conf /etc/yum.repos.d/sinteraccel8.repo; for g in sacg8a sacg8b; do ! getent group \$g > /dev/null || groupdel \$g; done" > /dev/null 2>&1
  kb_pkg_back "$E8BASE" || bad="$bad packages"
  [ "$(kbr "sha256sum /etc/dnf/dnf.conf | cut -c1-64")" = "$E8CONF" ] || bad="$bad dnf.conf"
  l=$(e8left); [ -z "$l" ] || bad="$bad left:$l"
  # after the comparison: what the preparation took away, added or stopped
  [ "$E8ATTR$E8MADE" != absentattr ] || kbr "rpm -e -- attr" > /dev/null 2>&1
  [ "$E8ATTR" = absent ] || kbr "[ -x /usr/bin/getfattr ] || dnf -y -q install attr" > /dev/null 2>&1
  [ "$E8ATTR" = absent ] || [ "$(kbl /usr/bin/getfattr kbr)" = file ] || bad="$bad attr"
  e8timers start
  echo "== el8-ssh restore bad=[${bad# }]"; [ -z "$bad" ]; }
E8BASE=el8; E8CONF=$(kbt "sha256sum /etc/dnf/dnf.conf | cut -c1-64")
kb_arm e8_restore   # before the first change
if [ "$(kbin attr)" = yes ]; then E8ATTR=installed; kbt "rpm -e -- attr" > /dev/null 2>&1; fi
echo "== el8-ssh prep attr before=$E8ATTR getfattr-now=$(kbl /usr/bin/getfattr)"
# attr needs its own version of libattr: on an older image its installation updates libattr (2.4.48 -> 2.6.0 measured on
# Rocky 8.10), and an update cannot be taken back exactly. So libattr is made current before the package set is recorded.
E8LA=$(kbt "rpm -q libattr"); KB_CAP=600 kbt "dnf -y -q upgrade libattr" > /dev/null 2>&1; echo "== el8-ssh prep libattr rc=$? before=[$E8LA] now=[$(kbt "rpm -q libattr")]"
kb_pkg_snap $E8BASE && [ -n "$E8CONF" ] || finish "package-list"
e8set() { kb_pkgs | cmp -s - "$KB/pkgs.$1" && echo same || echo CHANGED; }

# ================================================================ target dependency (attr) over SSH
E8N1="has no /usr/bin/getfattr (package 'attr')"
E8N2='this is a missing program on the target, not an unsafe path'
if [ "$(kbl /usr/bin/getfattr)" != absent ]; then
  for i in el8ssh-target-dep-notice el8ssh-target-dep-bootstrap; do missing $i "getfattr could not be taken away with a plain rpm -e attr (another package needs it), so the case does not exist on this image"; done
else
  kbrec td1 f file "path: $E8DIR.conf" 'content: "x = 1\n"' 'mode: "0644"'
  kbrec td2 g group 'name: sacg8a'; printf '%s\n' '  - id: f' '    type: file' '    with:' "      path: $E8DIR.conf" '      content: "x = 1\n"' '      mode: "0644"' >> "$KB/td2.yaml"
  kbrec td3 tools package 'name: attr' 'state: present'; printf '%s\n' '  - id: d' '    type: directory' '    with:' "      path: $E8DIR" '      mode: "0755"' >> "$KB/td3.yaml"
  kbb tn
  kbs t1 plan td1; kbe plan "$(kbrc t1):$(kbhas t1 "$E8N1"):$(kbhas t1 "$E8N2"):$(kbhas t1 'SSH target'):$(kbhas t1 'on the managed host, not on the controller')" 4:yes:yes:yes:yes
  kbs t2 apply td1; kbe apply "$(kbrc t2):$(kbhas t2 "$E8N1"):$(kbl $E8DIR.conf)" 5:yes:absent
  kbs t3 audit td1; kbe audit "$(kbhas t3 "$E8N1"):$(kbj t3 'd["target_notices"][0]["resources"]')" "yes:['f']"
  kbs t4 apply td2 --require-target-tools; kbe strict-flag "$(kbrc t4):$(kbhas t4 "$E8N1"):$(kbhas t4 'nothing was changed'):$(kbt "getent group sacg8a > /dev/null && echo group-made || echo no-change"):$(kbl $E8DIR.conf)" 3:yes:yes:no-change:absent
  kbe installed-set "$(e8set $E8BASE)" same
  if kbok 5; then check el8ssh-target-dep-notice ok "getfattr missing on the SSH target: named with its package in plan, apply and audit; refused before any change; --require-target-tools stops before the first change"
  else check el8ssh-target-dep-notice FAIL "$(kbwhy 5)"; kbdiag t1 t2 t3 t4; fi
  kbb tb
  kbs t5 plan td3; kbe plan "$(kbrc t5):$(kbj t5 'ch("tools")'):$(kbj t5 '"deferred to apply" in json.dumps(by("d")) and "package resource tools" in json.dumps(by("d"))'):$(kbl $E8DIR)" 0:changed:True:absent
  kbs t6 apply td3; kbe apply "$(kbrc t6):$(kbj t6 'ch("tools","d")') $(kbl /usr/bin/getfattr) $(kbl $E8DIR)" "0:changed/changed file dir"
  kbs t7 apply td3; kbs t8 audit td3; kbe unchanged "$(kbrc t7):$(kbj t7 'C(d)') audit=$(kbrc t8):$(kbj t8 'ST(d)')" "0:none audit=0:compliant"
  kbs t9 apply td3 --require-target-tools; kbe strict-flag "$(kbrc t9)" 0
  if kbok 4; then check el8ssh-target-dep-bootstrap ok "a recipe that installs attr first: the later path resource is deferred at plan, applied after the installation; unchanged on re-apply, compliant"
  else check el8ssh-target-dep-bootstrap FAIL "$(kbwhy 4)"; kbdiag t5 t6 t7; fi
fi
# the later checks need getfattr (a documented prerequisite); when the bootstrap failed it is installed as preparation
if [ "$(kbl /usr/bin/getfattr)" != file ]; then echo "== el8-ssh prep attr installed-by=harness"; KB_CAP=600 kbt "dnf -y -q install attr" > /dev/null 2>&1; fi
[ "$(kbl /usr/bin/getfattr)" = file ] || finish "getfattr"

# ================================================================ users and services: the text of acceptance-target.sh
. "$S/v122-kb-accounts.sh"
. "$S/v122-kb-service.sh"

# ================================================================ weak dependencies and the side-effect report (DNF 4.7)
cat > "$KB/pty.py" <<'PY'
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
E8ST="$KB/state"; mkdir -m 700 "$E8ST"
kb_pkg_snap w
E8W=$(KB_CAP=300 kbt "dnf --assumeno --setopt=install_weak_deps=True install -- httpd 2> /dev/null" \
  | awk '/^Installing weak dependencies:/ { s = 1; next } /^[A-Za-z].*:$/ { s = 0 } /^Transaction Summary/ { s = 0 } s && $1 ~ /^[a-z0-9][A-Za-z0-9+._-]*$/ && $2 ~ /^(x86_64|noarch)$/ { print $1 }' | sort -u)
e8weak() { local i n=0 t=0; for i in $E8W; do t=$((t + 1)); [ "$(kbin "$i")" = yes ] && n=$((n + 1)); done; if [ "$n" = 0 ]; then echo absent; elif [ "$n" = "$t" ]; then echo installed; else echo "partly($n/$t)"; fi; }
echo "== el8-ssh observe weak-dependencies package=httpd names=[$(echo $E8W)]"
kbrec wf w package 'name: httpd' 'state: present' 'install_weak_deps: false'
kbrec wt w package 'name: httpd' 'state: present' 'install_weak_deps: true'
kbrec wn w package 'name: httpd' 'state: present'
E8PRE="httpd=$(kbin httpd) weak-known=$([ -n "$E8W" ] && echo yes || echo no) weak=$(e8weak)"; E8PREW="httpd=no weak-known=yes weak=absent"
kbb wa
kbe precondition "$E8PRE" "$E8PREW"
if [ -z "$KBBAD" ]; then
  XDG_STATE_HOME="$E8ST" kbs w1 plan wn --install-weak-deps=false --approval-request "$KB/wreq"
  E8Q=$(ls "$KB/wreq/"*.request.json 2> /dev/null); E8A=""
  if [ "$(printf '%s\n' "$E8Q" | grep -c .)" = 1 ]; then
    XDG_STATE_HOME="$E8ST" timeout -k 5 180 python3 -I "$KB/pty.py" "$EXE" approve --mode strict "$E8Q" > "$KB/w2.out" 2>&1
    E8A=$(tr -d '\r' < "$KB/w2.out" | sed -n 's/^approved: \([0-9a-f]\{32\}\)$/\1/p'); fi
  kbe approved "$(kbrc w1):$([ -n "$E8A" ] && echo yes || echo no)" 0:yes
  XDG_STATE_HOME="$E8ST" kbs w3 apply wn --approval "${E8A:-none}" --install-weak-deps=true
  kbe another-value-refused "$(kbrc w3):$(kbhas w3 'the re-observed plan differs from the approved plan'):$(kbhas w3 'nothing was changed') $(e8set w)" "5:yes:yes same"
fi
if kbok 3; then check el8ssh-weak-deps-approval ok "the approval binds the weak-dependency choice: another value at apply stops before any change"
else check el8ssh-weak-deps-approval FAIL "$(kbwhy 3)"; kbdiag w1 w3; fi

kbb we; E8SIDE="not-run"
kbe precondition "$E8PRE" "$E8PREW"
if [ -z "$KBBAD" ]; then
  E8I='by("w").get("install_weak_deps")'; E8J='",".join("%s=%s" % (k, ('"$E8I"' or {}).get(k)) for k in ("effective", "recipe", "source", "status"))'
  kbs w4 plan wf; kbe plan "$(kbrc w4):$(kbj w4 "$E8J") $(e8set w)" "0:effective=False,recipe=False,source=recipe,status=applies same"
  E8SP=$(kbj w4 'by("w")["package_side_effects"]["preview"]["status"]')
  kbs w5 plan wf --install-weak-deps=true; kbe command-line-wins "$(kbrc w5):$(kbj w5 "$E8J")" "0:effective=True,recipe=False,source=command_line,status=applies"
  kbs w6 apply wf; kbe without "$(kbrc w6):$(kbj w6 'ch("w")') httpd=$(kbin httpd) weak=$(e8weak)" "0:changed httpd=yes weak=absent"
  # the report against the installed set itself (name, version, architecture; the requested package is reported apart)
  E8REAL=$(kb_pkgs | LC_ALL=C comm -13 "$KB/pkgs.w" - | grep -v '^httpd-[0-9]' | tr '\n' ' ')
  E8SIDE="plan=$E8SP apply=$(kbj w6 'by("w")["package_side_effects"]["preview"]["source"]') compare=$(kbj w6 'by("w")["package_side_effects"]["comparison"]["result"]') installs=$([ -n "$E8REAL" ] && [ "$(kbj w6 '"\n".join("%s-%s.%s" % (x["name"], x["to"].split(":")[-1], x["arch"]) for x in by("w")["package_side_effects"]["actual"]["installs"])' | LC_ALL=C sort | tr '\n' ' ')" = "$E8REAL" ] && echo as-installed || echo DIFFERENT) removals=$(kbj w6 'len(by("w")["package_side_effects"]["actual"].get("removals") or [])')"
  kbs w7 apply wf; kbe unchanged "$(kbrc w7):$(kbj w7 'ch("w")'):$(kbj w7 "($E8I or {}).get('status')") weak=$(e8weak)" "0:none:nothing_to_install weak=absent"
  E8SIDE="$E8SIDE again=$(kbj w7 'by("w").get("package_side_effects")')"
  kb_pkg_back w; kbe back "$?" 0
  kbs w8 apply wt; kbe with "$(kbrc w8):$(kbj w8 'ch("w")') httpd=$(kbin httpd) weak=$(e8weak)" "0:changed httpd=yes weak=installed"
  kbs w9 apply wt --install-weak-deps=false; kbe nothing-removed "$(kbrc w9):$(kbj w9 'ch("w")') weak=$(e8weak)" "0:none weak=installed"
fi
kb_pkg_back w; kbe restored "$?" 0
if kbok 9; then check el8ssh-weak-deps ok "install_weak_deps false, true and from the command line: shown at plan, obeyed by DNF 4.7, nothing removed later; packages put back"
else check el8ssh-weak-deps FAIL "$(kbwhy 9)"; kbdiag w4 w5 w6 w7 w8 w9; fi
if [ "$E8SIDE" = "plan=not_determined apply=dnf_resolution compare=match installs=as-installed removals=0 again=None" ]; then
  check el8ssh-side-effect-report ok "plan says that DNF decides at apply; apply shows the transaction before and the packages really added after it, both the same; no report on re-apply"
else check el8ssh-side-effect-report FAIL "$E8SIDE"; kbdiag w4 w6; fi

# ================================================================ package-trust (DNF 4.7)
e8dnf() { kbt "$KP -c 'import dnf; b = dnf.Base(); b.conf.read(); b.read_all_repos(); print(b.repos[\"sinteraccel8\"].gpgcheck, b.conf.gpgcheck)'"; }   # as dnf itself reads it
E8H() { kbt "sha256sum /etc/dnf/dnf.conf $E8REPO | cut -c1-64" | tr '\n' ' '; }
E8T0=$'[sinteraccel8]\nname=Sinter acceptance EL8 repository\nbaseurl=file:///var/lib/sinter-acc-el8-none\nenabled=0\ngpgcheck=1\n'
kbput $E8REPO 644 "$E8T0"; kbt "restorecon $E8REPO"
kbrec p-main t ini_file 'path: /etc/dnf/dnf.conf' 'settings:' '  - { section: main, key: gpgcheck, value: "False" }'
kbrec p-repo t ini_file "path: $E8REPO" 'settings:' '  - { section: sinteraccel8, key: gpgcheck, value: "0" }'
KB_RISK=package-trust kbrec p-decl t ini_file "path: $E8REPO" 'settings:' '  - { section: sinteraccel8, key: gpgcheck, value: "0" }'
E8F1="--accept-risk package-trust"; E8R='(rule package-trust)'
kbb tr; E8H0=$(E8H)
kbe baseline "$(e8dnf)" "True True"
kbs p1 plan p-main; kbs p2 apply p-main; kbe dnf-conf "$(kbrc p1):$(kbhas p1 "$E8R"):$(kbhas p1 'would refuse this change at apply') $(kbrc p2):$(kbhas p2 "$E8R")" "4:yes:yes 5:yes"
kbs p3 plan p-repo; kbs p4 apply p-repo; kbe repository "$(kbrc p3):$(kbhas p3 "$E8R") $(kbrc p4):$(kbhas p4 "$E8R")" "4:yes 5:yes"
kbs p5 plan p-decl; kbs p6 apply p-decl; kbe declared-only "$(kbrc p5)/$(kbrc p6):$(kbhas p6 'this run does not enable it: run with --accept-risk package-trust')" 4/5:yes
kbs p7 plan p-repo $E8F1; kbs p8 apply p-repo $E8F1; kbe flag-only "$(kbrc p7)/$(kbrc p8):$(kbhas p8 'this resource does not declare it: declare accept_risk: [package-trust]')" 4/5:yes
kbe files "$([ -n "$E8H0" ] && [ "$(E8H)" = "$E8H0" ] && echo unchanged || echo CHANGED) $(e8dnf)" "unchanged True True"
if kbok 6; then check el8ssh-package-trust-refused ok "turning gpgcheck off is refused at plan and apply without both halves of the allowance; both files unchanged and read by dnf as before"
else check el8ssh-package-trust-refused FAIL "$(kbwhy 6)"; kbdiag p1 p2 p3 p4 p5 p6 p7 p8; fi
kbb ta
kbs q1 plan p-decl $E8F1; kbe plan "$(kbrc q1):$(kbj q1 'AL(d)') $(e8dnf)" "0:package-trust:t True True"
kbs q2 apply p-decl $E8F1; kbe apply "$(kbrc q2):$(kbj q2 'AL(d)') $(e8dnf)" "0:package-trust:t False True"
kbs q3 apply p-decl $E8F1; kbs q4 audit p-decl; kbe unchanged "$(kbrc q3):$(kbj q3 'C(d)') audit=$(kbrc q4):$(kbj q4 'ST(d)')" "0:none audit=0:compliant"
if kbok 3; then check el8ssh-package-trust-allowed ok "with both halves: listed at plan and apply, dnf reads the repository's gpgcheck as off and [main] unchanged; unchanged on re-apply"
else check el8ssh-package-trust-allowed FAIL "$(kbwhy 3)"; kbdiag q1 q2 q3 q4; fi
kbt "rm -f /etc/yum.repos.d/sinteraccel8.repo"

# ================================================================ multiarch
# Everything before this line is put back first; then the environment is aligned: on an older image the installed
# x86_64 glibc/libstdc++ is older than the i686 build dnf picks, the RPM transaction fails with file conflicts and
# plain dnf fails in the same way (measured on Rocky 8.10). Preparation only, with dnf and the repositories the
# image came with; Sinter does not do it, no repository is added, nothing is downgraded.
kb_undo e8_restore; E8R1=$?
e8timers stop; kb_arm e8_restore   # the trap stays covered while the packages are aligned
if [ "$(kbl /usr/bin/getfattr)" != file ]; then E8MADE=attr; echo "== el8-ssh prep attr installed-by=harness-for-multiarch"; KB_CAP=600 kbt "dnf -y -q install attr" > /dev/null 2>&1; fi
E8FOREIGN=$(kbt 'for f in /etc/yum.repos.d/*.repo; do [ "$f" = /etc/yum.repos.d/redhat.repo ] || rpm -qf -- "$f" > /dev/null 2>&1 || echo "$f"; done' | grep -c .)
echo "== el8-ssh prep repositories enabled=[$(kbt "dnf -q repolist --enabled" | awk 'NR > 1 { print $1 }' | tr '\n' ' ')] files-of-no-package=$E8FOREIGN"
E8AL="glibc libgcc libstdc++ zlib"
if [ "$E8FOREIGN" = 0 ]; then
  kb_pkg_snap align0
  KB_CAP=1200 kbt "dnf -y -q upgrade -- \$(rpm -qa --qf '%{NAME}\n' 'glibc*' libgcc libstdc++ zlib | sort -u)" > "$KB/align.out" 2>&1; echo "== el8-ssh prep multiarch-align rc=$?"
  kb_pkgs | LC_ALL=C comm -3 "$KB/pkgs.align0" - | tr '\t' '+' | sed 's/^/   ALIGN /'
fi
E8AO=yes; for i in $E8AL; do   # proof: the installed x86_64 version is the version of the i686 build dnf would pick
  a=$(kbt "rpm -q --qf '%|EPOCH?{%{EPOCH}}:{0}|:%{VERSION}-%{RELEASE}\n' $i.x86_64"); b=$(KB_CAP=300 kbt "dnf -q repoquery --available --latest-limit=1 --qf '%{epoch}:%{version}-%{release}' $i.i686" | grep -E '^[0-9]+:')
  echo "== el8-ssh observe align $i x86_64=[$a] i686-candidate=[$b]"; { [ -n "$a" ] && [ "$a" = "$b" ]; } || E8AO=no; done
[ "$E8FOREIGN" = 0 ] || E8AO=no
E8BASE=multi; E8R2=0; kb_pkg_snap multi || E8AO=no
kb_arm e8_restore
if [ "$E8AO" != yes ]; then
  for i in el8ssh-multiarch el8ssh-multiarch-remove el8ssh-multiarch-mixed; do missing $i "the installed x86_64 packages could not be proven to have the version of the i686 candidates in the image's own repositories"; done
else
  e8q() { kbt "rpm -q --qf '%{VERSION}-%{RELEASE}\n' $1.$2" | grep -v 'not installed' | tr '\n' ' '; }
  e8m() { local f=$1 i; shift; printf 'version: 1\nresources:\n' > "$KB/$f.yaml"; for i in "$@"; do printf '  - id: %s\n    type: package\n    with:\n      name: %s\n      state: %s\n' "${i%%=*}" "$(echo "$i" | cut -d= -f2)" "${i##*=}" >> "$KB/$f.yaml"; done; }
  e8m ma a=zlib.i686=present; e8m mt a=zlib.i686=present n=zlib.x86_64=present b=zlib=present; e8m mg a=zlib.i686=absent n=zlib.x86_64=present
  e8m mu a=zlib.s390x=present; e8m mm g64=glibc.x86_64=present g32=glibc.i686=present s64=libstdc++.x86_64=present s32=libstdc++.i686=present
  E8Z=$(e8q zlib x86_64)
  kbb ma
  kbs m1 audit mt; kbs m2 plan ma; kbe before "$(kbrc m1):$(kbj m1 '"/".join(by(i)["status"] for i in ("a", "n", "b"))') plan=$(kbrc m2):$(kbj m2 'ch("a")') $(e8set multi)" "7:drift/compliant/compliant plan=0:changed same"
  kbs m3 apply ma; kbe apply "$(kbrc m3):$(kbj m3 'ch("a")') i686=[$(e8q zlib i686)] x86_64=[$(e8q zlib x86_64)] kept=$([ -z "$(kb_pkgs | LC_ALL=C comm -23 "$KB/pkgs.multi" -)" ] && echo yes || echo no)" "0:changed i686=[$E8Z] x86_64=[$E8Z] kept=yes"
  kbs m4 apply ma; kbs m5 audit mt; kbe unchanged "$(kbrc m4):$(kbj m4 'ch("a")') audit=$(kbrc m5):$(kbj m5 'ST(d)')" "0:none audit=0:compliant"
  kb_pkg_snap mu; kbs m6 apply mu; kbe architecture-not-offered "$(kbrc m6):$(kbj m6 'ch("a")'):$(kbj m6 '"dnf found no package named zlib.s390x" in str(by("a").get("reason"))') $(e8set mu)" "5:none:True same"
  if kbok 4; then check el8ssh-multiarch ok "zlib.i686 installed beside zlib.x86_64 with nothing replaced; unchanged on re-apply; compliant in all three name forms; an architecture the repositories do not offer changes nothing"
  else check el8ssh-multiarch FAIL "$(kbwhy 4)"; kbdiag m1 m2 m3 m4 m5 m6; fi
  kbb mr
  kbs m7 apply mg; kbs m8 audit mg
  kbe removed "$(kbrc m7):$(kbj m7 'ch("a","n")') i686=[$(e8q zlib i686)] x86_64=[$(e8q zlib x86_64)] audit=$(kbrc m8):$(kbj m8 'ST(d)') gone=[$(kb_pkgs | LC_ALL=C comm -23 "$KB/pkgs.mu" - | sed -E 's/-[^-]+-[^-]+\./\./' | tr '\n' ' ')]" "0:changed/none i686=[] x86_64=[$E8Z] audit=0:compliant gone=[zlib.i686 ]"
  kb_pkg_back multi; kbe restored "$?" 0
  if kbok 2; then check el8ssh-multiarch-remove ok "absent on zlib.i686 removes only that instance; zlib.x86_64 kept; packages put back"
  else check el8ssh-multiarch-remove FAIL "$(kbwhy 2)"; kbdiag m7 m8; fi
  kbb mm; E8G=$(e8q glibc x86_64); E8C=$(e8q libstdc++ x86_64)
  kbs m9 apply mm
  kbe apply "$(kbrc m9):$(kbj m9 'ch("g64","g32","s64","s32")') glibc=[$(e8q glibc i686)|$(e8q glibc x86_64)] libstdc++=[$(e8q libstdc++ i686)|$(e8q libstdc++ x86_64)] kept=$([ -z "$(kb_pkgs | LC_ALL=C comm -23 "$KB/pkgs.multi" -)" ] && echo yes || echo no)" \
    "0:none/changed/none/changed glibc=[$E8G|$E8G] libstdc++=[$E8C|$E8C] kept=yes"
  kb_pkg_snap mm; kbs m10 apply mm; kbs m11 audit mm
  kbe unchanged "$(kbrc m10):$(kbj m10 'C(d)') $(e8set mm) audit=$(kbrc m11):$(kbj m11 'ST(d)')" "0:none same audit=0:compliant"
  if kbok 2; then check el8ssh-multiarch-mixed ok "glibc and libstdc++ of both architectures in one recipe: installed at one version each, unchanged on re-apply, compliant"
  else check el8ssh-multiarch-mixed FAIL "$(kbwhy 2)"; kbdiag m9 m10 m11; fi
fi
kb_undo e8_restore; E8R2=$?
if [ "$E8R1:$E8R2" = 0:0 ]; then check el8ssh-restored ok "packages, dnf.conf and disposable names as recorded before (and, for multiarch, as after the alignment, which stays)"
else check el8ssh-restored FAIL "before-multiarch=$E8R1 after=$E8R2"; fi
kb_undo_all
rm -rf "${S:?}/v122kb" "${S:?}/pkg"
finish
