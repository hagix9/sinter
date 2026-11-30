#!/usr/bin/env bash
# Rocky Linux 9 x86_64 disposable builder: a quiet package-manager window,
# swap, build prerequisites, pinned Rust. Derived from the v1.5.0
# builder-prepare.sh; remediation item B-2 (the quiet window) is new.
# P4-R5 (v1.9.0, 2026-11-02; tools/make-builder-scripts-r5.py): B-3 the DNF
# metadata step is refreshed, classified and retried in a bounded way; B-4 a
# swap file left by an earlier run is checked before it is used.
# P4-R5 limited remediation (2026-11-03; tools/make-builder-scripts-r5l.py):
# MEDIUM-2 an existing swap file is never re-made (states A..D below);
# MEDIUM-1 dnf's error lines are shown only through dnf_redact; each
# makecache attempt is bounded and a retry starts only if it can end inside
# the prepare limit with time left for the install and rustup.
# Run as the builder login user (passwordless sudo -n) after
# RELV_HOST_CONFIRM=<short host name>. Idempotent.
# Local revision 1 (Sinter v1.17.0, release/local-gate): the host check takes
# the per-run marker (relv-host-lib.sh local revision 1); rustup-init is the
# x86_64-unknown-linux-gnu binary checked against its published .sha256 and
# RELV_RUSTUP_INIT_SHA256 (not the unpinned sh.rustup.rs script); `file` and
# `binutils` (file, readelf, nm, objdump, strings for the build record and the
# inspection) are installed explicitly; RELV_TIMEOUT_FACTOR scales the dnf
# metadata attempt limit and the prepare budget for an emulated builder.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=relv-host-lib.sh
. "$here/relv-host-lib.sh"

# MEDIUM-1 (P4-R5 limited remediation, 2026-11-03): what dnf, a repository
# file or the diagnosis shows goes through dnf_redact. A URL is shown as
# scheme://host[:port]/path with its userinfo, query and fragment masked
# (<userinfo>@, ?<query:N>, #<fragment>); a URL that cannot be split safely
# (a second "://", "@" after the host, "%" in the host part, a host or port
# of other characters, no scheme) is withheld whole (<url-withheld>), and a
# path of other characters is withheld (/<path-withheld>). Bytes outside
# printable ASCII are shown as "^" (never a URL separator). Pure bash
# patterns: no awk, no regex.
dnf_url() { # $1 the scheme, $2 what follows "://" (no separator in it)
  local s=$1 r=$2 a u="" q="" f="" n t
  case $s in [A-Za-z]*) ;; *) printf '%s' '<url-withheld>'; return ;; esac
  case $r in *://*) printf '%s' '<url-withheld>'; return ;; esac
  a=${r%%[/?#]*}
  r=${r#"$a"}
  case $r in *@*) printf '%s' '<url-withheld>'; return ;; esac
  case $a in *%*) printf '%s' '<url-withheld>'; return ;; esac
  case $a in *@*) u='<userinfo>@'; a=${a##*@} ;; esac
  case $a in '' | :* | *:*:* | *[!A-Za-z0-9.:-]*) printf '%s' '<url-withheld>'; return ;; esac
  case $a in *:*) case ${a#*:} in '' | *[!0-9]*) printf '%s' '<url-withheld>'; return ;; esac ;; esac
  case $r in *'#'*) f='#<fragment>'; r=${r%%'#'*} ;; esac
  case $r in
    *'?'*)
      t=${r#*'?'}; r=${r%%'?'*}; n=0
      if [ -n "$t" ]; then
        n=1
        while :; do case $t in *'&'*) t=${t#*'&'}; n=$((n + 1)) ;; *) break ;; esac; done
      fi
      q="?<query:$n>" ;;
  esac
  case $r in *[!A-Za-z0-9._~/\$+-]*) r='/<path-withheld>' ;; esac
  printf '%s' "$s://$u$a$r$q$f"
}
dnf_redact() { # stdin to stdout, line by line
  local l o p s r u
  while IFS= read -r l || [ -n "$l" ]; do
    l=$(printf '%s' "$l" | LC_ALL=C tr -c '\t -~' '^')
    o=""
    while :; do
      case $l in *://*) ;; *) break ;; esac
      p=${l%%://*}
      s=${p##*[!A-Za-z0-9+.-]}
      o=$o${p%"$s"}
      r=${l#*://}
      u=${r%%[[:space:]\"\'\<\>]*}
      l=${r#"$u"}
      o=$o$(dnf_url "$s" "$u")
    done
    printf '%s\n' "$o$l"
  done
}

RUST_TOOLCHAIN=1.98.1
relv_log "== builder-prepare start"
relv_require_host build nonroot
relv_hex64 "${RELV_RUSTUP_INIT_SHA256:-}" || relv_die 64 "RELV_RUSTUP_INIT_SHA256 must be the expected SHA-256 of rustup-init"
F=$(relv_factor)
relv_log "timeout factor $F"
sudo -n true > /dev/null 2>&1 || relv_die 3 "passwordless sudo -n is not available to $(id -un)"

# B-2: dnf-automatic applied updates right after boot on the v1.6.0 builder,
# and an update stopped halfway broke GRUB on an earlier one. Stop the timers
# and wait for three quiet checks in a row; a running transaction is never
# interrupted (exit 6 after RELV_QUIET_LIMIT seconds instead).
relv_quiesce_packages

swap="$RELV_ROOT/swapfile"
# B-4 (MEDIUM-2): v1.8.0 and P4-R4 left /swapfile, inactive after the stop
# (P4-R4 re-made it: "mkswap: /swapfile: warning: wiping old swap signature").
# A absent: made (fallocate 4 GiB, mode 600, mkswap, swapon).
# B a regular file of root, mode 600, 1 link, 4 GiB, active: kept as it is.
# C the same, inactive: swapon only if blkid -p (as root) finds a swap
#   signature (rc 0, TYPE swap); never re-made (no fallocate, no mkswap).
# D anything else (a symlink, not a regular file, another owner, mode, link
#   count or size, no or another signature, blkid or swapon failing, an
#   active swap of that name without the file): exit 3, nothing changed.
swap_active() { # true when $swap is an active swap; exit 3 when unknown
  local l
  l=$(swapon --show=NAME --noheadings --raw) || relv_die 3 "swapon --show failed: the swap state is unknown (nothing changed)"
  printf '%s\n' "$l" | grep -qxF -- "$swap"
}
if [ -e "$swap" ] || [ -L "$swap" ]; then
  [ ! -L "$swap" ] && [ -f "$swap" ] || relv_die 3 "$swap exists and is not a regular file (nothing changed)"
  st=$(stat -c '%u %a %h %s' "$swap") || relv_die 3 "$swap cannot be inspected (nothing changed)"
  [ "$st" = "0 600 1 4294967296" ] || relv_die 3 "$swap exists as uid/mode/links/size $st, not 0 600 1 4294967296 (nothing changed)"
  if swap_active; then
    relv_log "existing $swap is active (root, 600, 4 GiB): kept as it is (no fallocate, mkswap or swapon)"
  else
    r=0
    sig=$(sudo -n blkid -p -o value -s TYPE "$swap" 2> /dev/null) || r=$?
    case $r:$sig in
      0:swap) ;;
      2:) relv_die 3 "existing $swap has no swap signature (blkid rc 2): never re-made (nothing changed)" ;;
      *) relv_die 3 "the swap signature of $swap is not confirmed (blkid rc $r): never re-made (nothing changed)" ;;
    esac
    sudo -n swapon "$swap" || relv_die 3 "swapon of the existing $swap failed: never re-made (nothing else changed)"
    relv_log "existing $swap reused: inactive with a swap signature, swapon only (not re-made)"
  fi
else
  ! swap_active || relv_die 3 "$swap is an active swap but does not exist (nothing changed)"
  sudo -n fallocate -l 4G "$swap"
  sudo -n chmod 600 "$swap"
  sudo -n mkswap "$swap" > /dev/null
  sudo -n swapon "$swap"
  relv_log "$swap made (4 GiB, mode 600, mkswap, swapon)"
fi
swapon --show
# B-3: P4-R4 stopped here with "Failed to download metadata for repo
# 'appstream' ... all mirrors were already tried without success". The
# metadata is fetched again first (makecache --refresh: the repomd.xml is
# downloaded whatever the cache holds) and each failure is classified from
# dnf's output. Only METADATA (a mirror without the files its repomd.xml
# names) and NETWORK (a connection that broke) are tried again: at most 3
# attempts, 60 s and 120 s apart. makecache only writes the dnf cache, so a
# repeat is safe. DNS, TLS, LOCK and OTHER stop at once. Never dnf clean.
dnf_class() { # the class of a failed dnf run, from its output in file $1
  if grep -qE 'Could not resolve host|Curl error \(6\)' "$1"; then echo DNS
  elif grep -qE 'Curl error \((35|51|58|60)\)|SSL|certificate' "$1"; then echo TLS
  elif grep -qE 'Curl error \((7|28|52|56)\)|Connection refused|timed out' "$1"; then echo NETWORK
  elif grep -qE 'Failed to download metadata|all mirrors were already tried|Cannot download repomd' "$1"; then echo METADATA
  elif grep -qiE 'waiting for process|lock' "$1"; then echo LOCK
  else echo OTHER; fi
}
dnf_show() { # the error lines of a failed dnf run (masked, at most 5, cut)
  grep -E '^(Error|Curl error|Status code)|Failed to download|all mirrors|Could not resolve' "$1" | dnf_redact | head -5 | cut -c1-400 || true
}
tries=3 backoff=${RELV_DNF_BACKOFF:-60}
printf '%s' "$backoff" | grep -Eq '^[0-9]+$' || backoff=60
# Each makecache attempt ends within 240 s (timeout; KILL 10 s later). A
# retry starts only if its wait and its attempt can end inside the 1200 s the
# driver gives this script (TMO_PREPARE, its remote timeout) with 300 s left
# for the install and rustup (v1.8.0 needed about 60 s for both). An attempt
# that ran out of time (rc 124 / 137) is TIMEOUT: not tried again. All three
# limits are multiplied by RELV_TIMEOUT_FACTOR (local revision 1).
mc_max=$((240 * F)) prep_limit=$((1200 * F)) reserve=$((300 * F))
o=$(mktemp)
n=1
while :; do
  r=0
  sudo -n timeout -k 10 "$mc_max" dnf -y makecache --refresh > "$o" 2>&1 || r=$?
  if [ "$r" = 0 ]; then
    relv_log "DNF-METADATA attempt=$n result=refreshed"
    break
  fi
  case $r in 124 | 137) c=TIMEOUT ;; *) c=$(dnf_class "$o") ;; esac
  relv_log "DNF-METADATA attempt=$n result=failed class=$c"
  dnf_show "$o"
  case $c in
    METADATA | NETWORK) ;;
    *) rm -f "$o"; relv_die 5 "dnf metadata refresh failed (class=$c, not tried again)" ;;
  esac
  [ "$n" -lt "$tries" ] || { rm -f "$o"; relv_die 5 "dnf metadata refresh failed (class=$c) after $n attempts"; }
  [ $((SECONDS + backoff * n + mc_max + 10 + reserve)) -le "$prep_limit" ] || {
    rm -f "$o"
    relv_die 5 "dnf metadata refresh failed (class=$c) after $n attempts: attempt $((n + 1)) could not end inside the ${prep_limit}s prepare limit with ${reserve}s left (not started)"
  }
  sleep $((backoff * n))
  n=$((n + 1))
done
if ! sudo -n dnf install -y -q gcc openssl-devel pkgconf git-core openssl file binutils > "$o" 2>&1; then
  c=$(dnf_class "$o")
  relv_log "DNF-INSTALL result=failed class=$c"
  dnf_show "$o"
  rm -f "$o"
  relv_die 5 "dnf install failed (class=$c)"
fi
rm -f "$o"
rpm -q gcc openssl-devel pkgconf git-core openssl-libs openssl file binutils || relv_die 5 "build prerequisites missing"

d=$(mktemp -d)
u=https://static.rust-lang.org/rustup/dist/x86_64-unknown-linux-gnu
curl --proto =https --tlsv1.2 -sSf "$u/rustup-init" -o "$d/rustup-init" || relv_die 5 "rustup-init download failed"
curl --proto =https --tlsv1.2 -sSf "$u/rustup-init.sha256" -o "$d/rustup-init.sha256" || relv_die 5 "rustup-init.sha256 download failed"
pub=$(cut -d' ' -f1 "$d/rustup-init.sha256")
got=$(sha256sum "$d/rustup-init" | cut -d' ' -f1)
relv_log "rustup-init sha256 got=$got published=$pub expected=$RELV_RUSTUP_INIT_SHA256"
[ "$got" = "$pub" ] && [ "$got" = "$RELV_RUSTUP_INIT_SHA256" ] || relv_die 5 "rustup-init digest mismatch"
chmod 700 "$d/rustup-init"
"$d/rustup-init" -y -q --profile minimal --default-toolchain "$RUST_TOOLCHAIN" > /dev/null 2>&1 || relv_die 5 "rustup failed"
rm -rf "$d"
# shellcheck disable=SC1091
. "$HOME/.cargo/env"
rustc --version
cargo --version
relv_log "== builder-prepare end"
