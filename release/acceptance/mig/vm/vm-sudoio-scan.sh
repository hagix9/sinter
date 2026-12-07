# sudo I/O log scan (the inline check of e2e-r3): counts only, values never printed.
set -u; P=snmige; W=/root/$P
CAN=$(cat $W/canary.txt); HK=$(sed -n 3p /etc/ssh/ssh_host_ed25519_key); H=$(getent -s files shadow ${P}u1 | cut -d: -f2); K=$(sed -n 3p /home/${P}u1/.ssh/id_ed25519)
if [ -d /var/log/sudo-io ]; then
  n=0; c=0; h=0; x=0; k=0
  while IFS= read -r f; do n=$((n+1)); t=$(zcat -f -- "$f" 2>/dev/null)
    printf '%s' "$t" | grep -qF -- "$CAN" && c=$((c+1)); printf '%s' "$t" | grep -qF -- "$HK" && h=$((h+1))
    printf '%s' "$t" | grep -qF -- "$H" && x=$((x+1)); printf '%s' "$t" | grep -qF -- "$K" && k=$((k+1)); done < <(find /var/log/sudo-io -type f)
  echo "sudo-io files=$n canary=$c hostkey=$h hash=$x privkey=$k"
else echo "sudo-io absent"; fi
unset CAN HK H K t
