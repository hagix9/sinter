#!/usr/bin/env python3
"""Minimal reader of an x86-64 ELF executable for gen_sbom.py finalize (#87 M-02).

Reads, from the bytes of the executable itself (no readelf, so the release SBOM
does not depend on the builder's own record): DT_NEEDED, DT_RPATH/DT_RUNPATH,
the versions required from each library (.gnu.version_r), and the defined
symbols of .symtab with their bytes. Anything malformed raises ElfError.
"""
import struct


class ElfError(Exception):
    pass


def _cstr(b, off):
    end = b.find(b"\0", off)
    if off < 0 or off >= len(b) or end < 0:
        raise ElfError("string offset out of range")
    return b[off:end].decode("utf-8", "replace")


class Elf:
    def __init__(self, data):
        self.b = b = data
        if len(b) < 64 or b[:4] != b"\x7fELF":
            raise ElfError("not an ELF file")
        if b[4] != 2 or b[5] != 1:
            raise ElfError("not a 64-bit little-endian ELF")
        (self.e_type, self.e_machine, _, _, _, shoff, _, _, _, _, shentsize, shnum,
         shstrndx) = struct.unpack_from("<HHIQQQIHHHHHH", b, 16)
        if self.e_machine != 0x3E:
            raise ElfError("not an x86-64 ELF")
        if shentsize != 64 or shnum == 0 or shoff + shnum * 64 > len(b):
            raise ElfError("bad section header table")
        self.sh = []
        for i in range(shnum):
            name, typ, flags, addr, off, size, link, info, align, entsize = struct.unpack_from(
                "<IIQQQQIIQQ", b, shoff + i * 64)
            if typ != 8 and off + size > len(b):  # SHT_NOBITS has no file bytes
                raise ElfError("section %d out of range" % i)
            self.sh.append({"name_off": name, "type": typ, "addr": addr, "off": off, "size": size,
                            "link": link, "info": info, "entsize": entsize})
        if shstrndx >= shnum:
            raise ElfError("bad section name table index")
        names = self.data(self.sh[shstrndx])
        for s in self.sh:
            s["name"] = _cstr(names, s["name_off"])

    def data(self, s):
        return self.b[s["off"]:s["off"] + s["size"]]

    def section(self, name):
        found = [s for s in self.sh if s["name"] == name]
        if len(found) != 1:
            raise ElfError("expected exactly one %s section, found %d" % (name, len(found)))
        return found[0]

    def dynamic(self):
        """{'NEEDED': [...], 'RPATH': [...], 'RUNPATH': [...]} from .dynamic."""
        dyn = self.section(".dynamic")
        strs = self.data(self.sh[dyn["link"]])
        out = {"NEEDED": [], "RPATH": [], "RUNPATH": []}
        d = self.data(dyn)
        for i in range(0, len(d) - 15, 16):
            tag, val = struct.unpack_from("<qQ", d, i)
            if tag == 0:
                break
            if tag in (1, 15, 29):
                out[{1: "NEEDED", 15: "RPATH", 29: "RUNPATH"}[tag]].append(_cstr(strs, val))
        return out

    def version_needs(self):
        """{library: [version names]} from .gnu.version_r."""
        vr = self.section(".gnu.version_r")
        strs = self.data(self.sh[vr["link"]])
        d = self.data(vr)
        out, off, n = {}, 0, 0
        while True:
            if off + 16 > len(d):
                raise ElfError("truncated .gnu.version_r")
            _, cnt, file_, aux, nxt = struct.unpack_from("<HHIII", d, off)
            lib = _cstr(strs, file_)
            a = off + aux
            for _ in range(cnt):
                if a + 16 > len(d):
                    raise ElfError("truncated version entry")
                _, _, _, name, anext = struct.unpack_from("<IHHII", d, a)
                out.setdefault(lib, []).append(_cstr(strs, name))
                a += anext
                if anext == 0:
                    break
            n += 1
            if nxt == 0 or n > 4096:
                break
            off += nxt
        return out

    def symbols(self):
        """{name: (type, shndx, value, size)} of .symtab (defined and undefined)."""
        st = self.section(".symtab")
        strs = self.data(self.sh[st["link"]])
        d = self.data(st)
        out = {}
        for i in range(0, len(d) - 23, 24):
            name, info, _, shndx, value, size = struct.unpack_from("<IBBHQQ", d, i)
            if name:
                out.setdefault(_cstr(strs, name), (info & 0xF, shndx, value, size))
        return out

    def symbol_bytes(self, name):
        """The bytes of a defined function symbol."""
        sym = self.symbols().get(name)
        if not sym:
            raise ElfError("symbol %s not found" % name)
        typ, shndx, value, size = sym
        if typ != 2 or shndx == 0 or shndx >= len(self.sh):
            raise ElfError("%s is not a defined function" % name)
        s = self.sh[shndx]
        if not (s["addr"] <= value and value + size <= s["addr"] + s["size"]) or s["type"] == 8:
            raise ElfError("%s lies outside its section" % name)
        return self.b[s["off"] + value - s["addr"]:s["off"] + value - s["addr"] + size]


def version_key(v):
    """'GLIBC_2.34' -> (2, 34); anything else -> None."""
    p = v.split("_", 1)
    if len(p) != 2:
        return None
    try:
        return tuple(int(x) for x in p[1].split("."))
    except ValueError:
        return None
