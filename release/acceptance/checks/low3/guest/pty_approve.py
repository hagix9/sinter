#!/usr/bin/env python3
"""Drive `sinter approve <request>` (local approval) on a pseudo-terminal.

`sinter approve` needs a terminal on stdin and stdout and asks for the first
16 hex digits of the content digest it shows (src/main.rs:5727-5822; the
prompt text "to approve: " and the line "content digest: <64 hex>" are at
:5812-5813). This answers with the shown prefix, the same mechanism as
kit 14 (release/acceptance-harness/acceptance-target.sh:2439-2466). A
terminal is not proof that a person approved (DESIGN §43.4).

  pty_approve.py [--answer wrong] SINTER approve REQUEST [--expires N]

The transcript is printed with every 64-hex run replaced by <hex64> (the
content digest and the keyed variables digest are never written to the
evidence). The approval id (32 hex, "approved: <id>") is kept. Exit: the
child's exit code, 125 when it did not exit normally or timed out.
"""
import os
import re
import select
import signal
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from low3_helpers import redact  # noqa: E402

PROMPT = b"to approve: "
DIGEST = re.compile(rb"content digest: ([0-9a-f]{64})")


def answer_for(buf, wrong):
    m = DIGEST.search(buf)
    return (b"g" * 16 if wrong or not m else m.group(1)[:16]) + b"\n"


def main(argv):
    wrong = False
    if argv[:2] == ["--answer", "wrong"]:
        wrong, argv = True, argv[2:]
    if not argv:
        print(__doc__, file=sys.stderr)
        return 2
    import pty
    pid, fd = pty.fork()
    if pid == 0:
        os.execv(argv[0], argv)
    buf, sent, end = b"", False, time.time() + 120
    timed_out = True
    while time.time() < end:
        r, _, _ = select.select([fd], [], [], 1)
        if fd not in r:
            continue
        try:
            chunk = os.read(fd, 4096)
        except OSError:
            timed_out = False
            break
        if not chunk:
            timed_out = False
            break
        buf += chunk
        if not sent and PROMPT in buf:
            os.write(fd, answer_for(buf, wrong))
            sent = True
    if timed_out:
        os.kill(pid, signal.SIGKILL)
    _, st = os.waitpid(pid, 0)
    sys.stdout.write(redact(buf.decode("utf-8", "replace")))
    if timed_out:
        print("\nPTY_APPROVE: timed out after 120 s")
        return 125
    return os.WEXITSTATUS(st) if os.WIFEXITED(st) else 125


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
