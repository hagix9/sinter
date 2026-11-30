#!/usr/bin/env python3
# ============================================================================
# Sinter local acceptance — pin a fresh guest's SSH host keys from the
# hypervisor's serial console log (out of band), checked against an ssh-keyscan
# of the forwarded port (in band). v1.17.0, acceptance-model.md §4.2 item 3.
#
# Trusted keys come only from the serial log of THIS instance:
#   * cloud-init's console blocks `-----BEGIN SSH HOST KEY FINGERPRINTS-----`
#     and `-----BEGIN SSH HOST KEY KEYS-----` (first boot of a new instance),
#   * the driver's own block `SINTER-HOSTKEYS-BEGIN <nonce>` ... `END <nonce>`
#     written to the console by the per-run provisioning script, where <nonce>
#     is generated per run on the controller (a log of another run cannot
#     satisfy it).
# When both are present they must name the same keys. Every key ssh-keyscan
# returns must be a trusted key, and an Ed25519 key must be among them.
# Anything else is HOLD (exit 2): no fingerprint in the log, a conflict, an
# unknown or missing scanned key. Only on success the known_hosts file is
# written (exclusively), holding the trusted keys for <host-entry>.
#
# Usage: hostkey-pin.py <serial.log> <keyscan.txt> <nonce> <known_hosts out> <host-entry>
# ============================================================================
import base64
import hashlib
import os
import re
import sys

KEYTYPES = ("ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "ssh-rsa")


def fp(b64):
    return "SHA256:" + base64.b64encode(hashlib.sha256(base64.b64decode(b64, validate=True)).digest()).decode().rstrip("=")


def strip_prefix(line):
    # cloud-init writes these blocks through syslog-style console lines ("<14>... ec2: ...") or plain
    line = line.rstrip("\r\n")
    m = re.search(r"(?:^|\s)ec2:\s?(.*)$", line)
    return m.group(1) if m else line.strip()


def block(lines, begin, end):
    """The lines of every begin..end block (all occurrences), or None when no complete block exists."""
    out, cur, found = [], None, False
    for l in lines:
        # a marker may follow other console output on the same line (a getty prompt written just before it)
        if l == begin or l.endswith(" " + begin):
            cur = []
        elif (l == end or l.endswith(" " + end)) and cur is not None:
            out += cur; cur = None; found = True
        elif cur is not None:
            cur.append(l)
    return out if found else None


def keys_of(lines):
    ks = set()
    for l in lines:
        parts = l.split()
        if len(parts) >= 2 and parts[0] in KEYTYPES:
            try:
                fp(parts[1])
            except (ValueError, base64.binascii.Error):
                return None
            ks.add((parts[0], parts[1]))
    return ks


def hold(reason):
    print("HOLD=%s" % reason)
    return 2


def main():
    if len(sys.argv) != 6:
        print("usage: hostkey-pin.py <serial.log> <keyscan.txt> <nonce> <known_hosts out> <host-entry>", file=sys.stderr)
        return 64
    serial_p, scan_p, nonce, out_p, entry = sys.argv[1:6]
    if not re.fullmatch(r"[A-Za-z0-9]{16,64}", nonce):
        return hold("nonce malformed")
    if not re.fullmatch(r"\[127\.0\.0\.1\]:\d{2,5}|[A-Za-z0-9.-]+", entry):
        return hold("host entry malformed")
    try:
        raw = open(serial_p, "rb").read().decode("utf-8", "replace")
        scan = open(scan_p, encoding="utf-8", errors="replace").read()
    except OSError as e:
        return hold("cannot read input (%s)" % type(e).__name__)
    lines = [strip_prefix(l) for l in raw.splitlines()]

    ci_fp_lines = block(lines, "-----BEGIN SSH HOST KEY FINGERPRINTS-----", "-----END SSH HOST KEY FINGERPRINTS-----")
    ci_key_lines = block(lines, "-----BEGIN SSH HOST KEY KEYS-----", "-----END SSH HOST KEY KEYS-----")
    own_lines = block(lines, "SINTER-HOSTKEYS-BEGIN %s" % nonce, "SINTER-HOSTKEYS-END %s" % nonce)

    ci_fps = None
    if ci_fp_lines is not None:
        ci_fps = set(re.findall(r"\b(SHA256:[A-Za-z0-9+/]{43})\b", "\n".join(ci_fp_lines)))
    ci_keys = keys_of(ci_key_lines) if ci_key_lines is not None else None
    own_keys = keys_of(own_lines) if own_lines is not None else None
    if ci_keys is None and ci_key_lines is not None or own_keys is None and own_lines is not None:
        return hold("malformed key line in the serial log")

    sources, trusted = [], None
    if ci_keys:
        sources.append("cloud-init")
        trusted = set(ci_keys)
        if ci_fps is not None and ci_fps != {fp(b) for _, b in ci_keys}:
            return hold("cloud-init fingerprints and keys differ")
    elif ci_fps:
        sources.append("cloud-init-fingerprints")
    if own_keys:
        sources.append("sinter-console")
        if trusted is not None and own_keys != trusted:
            return hold("cloud-init and console keys differ")
        if trusted is None and ci_fps and {fp(b) for _, b in own_keys} != ci_fps:
            return hold("cloud-init fingerprints and console keys differ")
        trusted = set(own_keys)
    if not trusted:
        return hold("no host key or fingerprint for this instance in the serial log")
    if not any(t == "ssh-ed25519" for t, _ in trusted):
        return hold("no ed25519 host key in the serial log")

    scanned = set()
    for l in scan.splitlines():
        parts = l.split()
        if len(parts) >= 3 and not l.startswith("#"):
            scanned.add((parts[1], parts[2]))
    if not scanned:
        return hold("ssh-keyscan returned no key")
    unknown = {fp(b) for t, b in scanned if (t, b) not in trusted}
    if unknown:
        return hold("scanned key not in the serial log: %s" % " ".join(sorted(unknown)))
    if not any(t == "ssh-ed25519" for t, _ in scanned):
        return hold("ssh-keyscan returned no ed25519 key")

    try:
        fd = os.open(out_p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except OSError as e:
        return hold("known_hosts not created exclusively (%s)" % type(e).__name__)
    with os.fdopen(fd, "w") as fh:
        for t, b in sorted(trusted):
            fh.write("%s %s %s\n" % (entry, t, b))
    print("PIN=ok sources=%s fingerprints=%s" % ("+".join(sources), ",".join(sorted(fp(b) for _, b in trusted))))
    return 0


if __name__ == "__main__":
    sys.exit(main())
