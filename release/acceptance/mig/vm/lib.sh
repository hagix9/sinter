# Shared helpers (sourced; root in the VM).
P=snmige; W=/root/$P; D=/srv/${P}2e; BAD=/srv/${P}2e-bad
S=/var/tmp/snmige2e-build/target/debug/sinter
CONN=(--host localhost -u root -i $W/ctl_key --known-hosts $W/kh --no-ssh-config)
TAILC=$(tail -c 9 $W/col.pub | head -c 8)
# col NAME [discover args...]: run discover under a pty answering yes + the
# recipient tail; record exit code, output (no secrets are ever printed).
col() {
  local name=$1; shift
  local cmd="$S discover $(printf '%q ' "${CONN[@]}" "$@"); echo SINTER_EXIT=\$?"
  printf 'yes\n%s\n' "${ANSWER_TAIL:-$TAILC}" | script -qc "$cmd" /dev/null > $W/out-$name.txt 2>&1
  local rc=$(tr -d '\r' < $W/out-$name.txt | sed -n 's/^SINTER_EXIT=\([0-9]*\)$/\1/p' | tail -1)
  echo "-- case $name: rc=$rc"
  sed -e 's/\r$//' $W/out-$name.txt | grep -v '^$' | sed 's/^/   | /' | head -${LINES_MAX:-40}
  return 0
}
# nocol NAME [discover args...]: no tty (expects refusal before reading).
nocol() {
  local name=$1; shift
  $S discover "${CONN[@]}" "$@" > $W/out-$name.txt 2>&1 < /dev/null; local rc=$?
  echo "-- case $name: rc=$rc"; sed 's/^/   | /' $W/out-$name.txt | head -${LINES_MAX:-20}
}
RCPT=(--recipient "$(cat $W/col.pub)")
# R3: the synthetic sudo invoker (NOPASSWD only through the test drop-in).
SU=${P}su; DROPIN=/etc/sudoers.d/91-snmige-e2e
CONN_SU=(--host localhost -u $SU -i $W/ctl_key --known-hosts $W/kh --no-ssh-config --sudo)
