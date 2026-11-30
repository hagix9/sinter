#!/usr/bin/env python3
"""b9-inspect.py -- the B-9 judgement of builder-inspect.sh for Sinter v1.13.0 (B-9 Option 2).  Read-only.
Gate revision 3 (Stage 4): docstring only (audit L-3, class B wording); the code is the one of revision 2.

  B9_EXACT_HOME=.. B9_EXACT_RUSTUP_HOME=.. B9_EXACT_CARGO_HOME=.. B9_EXACT_BUILD_DIR=.. python3 -I b9-inspect.py EXECUTABLE

The four values come from the environment (never from argv, never printed).  Derived from b9_classify.py of the v1.9.0
B-9 exception design (sha256 da00041c...; elf(), symbols(), sec_of(), scan() and the class B proof are taken over
unchanged); the differences are:
  * exact check: each of the four values must occur 0 times in the raw bytes of the executable;
  * the builder's own home (OWN) is no longer an allowed class;
  * class A (/home/fa... immediates of FakeTarget) is no longer an allowed class: any /home/<x> match fails;
  * the only allowed class is B: /root/ in .rodata where /root is a separate 5-byte OBJECT constant (.symtab, size 5,
    bytes "/root", no OBJECT symbol of another size covering its address); the "/" that follows is only the next byte
    of the file: which constant or object it belongs to is not checked; at most 1 site;
  * every problem is collected (not only the first) and reported by offset, section and length only.
The scan is the one of builder-inspect.sh: runs of 0x20-0x7e and TAB of length >= 4 over the whole file (GNU `strings -a`),
regex (/home/[A-Za-z0-9._-]+|/root/|/Users/[A-Za-z0-9._-]+); /Users/ anywhere in the raw bytes fails.
A missing or unreadable executable, a file that is not ELF64 LE x86-64, no section headers, or no single .symtab/.strtab
cannot be classified: exit 2.  Output (values never printed):
  B9-EXACT raw HOME=<n> RUSTUP_HOME=<n> CARGO_HOME=<n> BUILD_DIR=<n>
  B9-SCAN matches=<n> distinct=<n> B=<n>
  B9-PROBLEM <reason>                      (zero or more)
  B9-INSPECT PASS B=<0|1> matches=<n>      exit 0
  B9-INSPECT FAIL problems=<n>             exit 1
  B9-INSPECT ERROR <reason>                exit 2
"""
import os, re, struct, sys

NAMES = ("HOME", "RUSTUP_HOME", "CARGO_HOME", "BUILD_DIR")


class Refused(Exception):
    pass


def refuse(msg):
    raise Refused(msg)


RX = re.compile(rb"(/home/[A-Za-z0-9._-]+|/root/|/Users/[A-Za-z0-9._-]+)")


def elf(b):
    if b[:4] != b"\x7fELF" or b[4] != 2 or b[5] != 1 or struct.unpack_from("<H", b, 18)[0] != 0x3E:
        refuse("the executable is not an ELF64 little-endian x86-64 file")
    e_shoff, = struct.unpack_from("<Q", b, 0x28)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", b, 0x3A)
    if not e_shoff or e_shentsize != 64 or not e_shnum or e_shoff + 64 * e_shnum > len(b):
        refuse("the executable has no readable section headers")
    secs = []
    for i in range(e_shnum):
        nm, typ, flags, addr, off, size = struct.unpack_from("<IIQQQQ", b, e_shoff + i * 64)
        secs.append({"nmi": nm, "type": typ, "flags": flags, "addr": addr, "off": off, "size": size})
    so = secs[e_shstrndx]["off"]
    for s in secs:
        s["name"] = b[so + s["nmi"]: b.index(b"\0", so + s["nmi"])].decode("ascii", "replace")
    return secs


def symbols(b, secs):
    st = [s for s in secs if s["type"] == 2]          # SHT_SYMTAB
    if len(st) != 1:
        refuse("the executable has no single .symtab (the classes cannot be proven without symbols)")
    st = st[0]; strtab = [s for s in secs if s["name"] == ".strtab"]
    if len(strtab) != 1:
        refuse("the executable has no single .strtab")
    so = strtab[0]["off"]; out = []
    for i in range(st["size"] // 24):
        nm, info, other, shndx, val, size = struct.unpack_from("<IBBHQQ", b, st["off"] + 24 * i)
        if size:
            out.append((info & 0xF, val, size, b[so + nm: b.index(b"\0", so + nm)]))
    return out


def sec_of(secs, off):
    for s in secs:
        if s["type"] != 8 and s["size"] and s["off"] <= off < s["off"] + s["size"]:
            return s
    return None


def scan(b, secs):
    out = []
    for m in re.finditer(rb"[\x20-\x7e\t]{4,}", b):
        for x in RX.finditer(m.group()):
            o = m.start() + x.start(); s = sec_of(secs, o)
            out.append({"off": o, "match": x.group(), "sec": s["name"] if s else None,
                        "vaddr": (s["addr"] + o - s["off"]) if s else None})
    return out


def exact_values():
    vals = []
    for n in NAMES:
        v = os.environ.get("B9_EXACT_" + n, "")
        if not v.startswith("/") or v == "/" or "=" in v or any(ord(c) < 0x20 or ord(c) == 0x7f for c in v):
            refuse("B9_EXACT_%s is missing or not a usable absolute path" % n)
        vals.append((n, v.encode("utf-8", "surrogateescape")))
    return vals


def judge(b, vals):
    secs = elf(b); syms = symbols(b, secs)
    objs = dict(((v, z), n) for t, v, z, n in syms if t == 1)
    problems = []
    exact = [(n, b.count(v)) for n, v in vals]
    for n, c in exact:
        if c:
            problems.append("the actual %s value occurs %d time(s) in the raw bytes" % (n, c))
    if b.find(b"/Users/") != -1:
        problems.append("the executable contains /Users/ (raw bytes, %d time(s))" % b.count(b"/Users/"))
    cands = scan(b, secs); bsites = []
    for c in cands:
        m, o = c["match"], c["off"]
        if m == b"/root/":
            if c["sec"] != ".rodata":
                problems.append("a /root/ detection at file offset 0x%x is not in .rodata" % o); continue
            if objs.get((c["vaddr"], 5)) is None or b[o:o + 5] != b"/root":
                problems.append("the /root/ detection at 0x%x is not a separate 5-byte /root constant (OBJECT symbol of size 5)" % o); continue
            if any(v <= c["vaddr"] < v + z and z != 5 for (v, z) in objs):
                problems.append("the /root constant at 0x%x is part of a larger object" % o); continue
            bsites.append(o); continue
        if m.startswith(b"/home/fa") and len(m) <= 10:
            problems.append("a /home/fa... detection at 0x%x (%s, %d bytes): class A (FakeTarget) is not allowed in v1.13.0" % (o, c["sec"], len(m)))
            continue
        problems.append("an unexplained B-9 detection at file offset 0x%x (%s, %d bytes; value withheld)" % (o, c["sec"], len(m)))
    if len(bsites) > 1:
        problems.append("more than one /root/ boundary site (%d)" % len(bsites))
    return exact, cands, bsites, problems


def main():
    if sys.version_info < (3, 6):
        print("B9-INSPECT ERROR python 3.6 or later is needed"); return 2
    if len(sys.argv) != 2:
        print("B9-INSPECT ERROR usage: b9-inspect.py EXECUTABLE (values in B9_EXACT_*)"); return 2
    try:
        vals = exact_values()
        p = sys.argv[1]
        if os.path.islink(p) or not os.path.isfile(p):
            refuse("the executable is missing or not a regular file")
        with open(p, "rb") as f:
            b = f.read()
        exact, cands, bsites, problems = judge(b, vals)
    except Refused as e:
        print("B9-INSPECT ERROR " + str(e)); return 2
    except (OSError, ValueError, KeyError, IndexError, struct.error) as e:
        print("B9-INSPECT ERROR the executable cannot be read or parsed (%s)" % type(e).__name__); return 2
    print("B9-EXACT raw " + " ".join("%s=%d" % (n, c) for n, c in exact))
    print("B9-SCAN matches=%d distinct=%d B=%d" % (len(cands), len(set(c["match"] for c in cands)), len(bsites)))
    for x in problems:
        print("B9-PROBLEM " + x)
    if problems:
        print("B9-INSPECT FAIL problems=%d" % len(problems)); return 1
    print("B9-INSPECT PASS B=%d matches=%d" % (len(bsites), len(cands)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
