#!/usr/bin/env python3
"""Compare what is about to be published with the Owner's public image ledger (read-only, fail-closed).

Version 4 (2026-12-15, site icon rules; version 3 = IMG-R1-M01, version 2 = IMG-A-M01/M02/L01). Never prints file contents, never
runs SVG/HTML, never accesses the network (external image URLs are listed, not fetched), never writes
outside --tsv/--json/--extract-dir.

Checked: raster/vector images by content; SVG files and inline SVG markup (svg elements) in any text file (embedded
data URIs, external references and active content); data: URIs of any type (base64 or not) in any file;
image references in Markdown/HTML/CSS (external URLs are findings 'external-image-ref': the reference is
approved, the remote content is never checked); zip, tar and every concatenated gzip/bzip2/xz stream,
with data after the end of an archive or stream counted as INCOMPLETE; PNG carved from binaries; Git
symlinks resolved inside the published tree (a target outside it, a directory, or a missing target is
INCOMPLETE). A file named like an archive or image whose content is not opened here is INCOMPLETE.

Exit codes
  0  the whole requested range was checked and nothing needs the Owner
  1  at least one image needs the Owner (NEW, CHANGED, SCOPE, REUSE, REVIEW)
  2  the check could not be completed for some part of the range (INCOMPLETE); stop the publication
Exit 1 and 2 both mean: stop the publication.

Usage (run with python3 -I)
  check-public-images.py --dest github-repository git  <repo> <rev-list args...>   e.g.  RC D --not --remotes=origin
  check-public-images.py --dest github-repository tree <repo> <rev>
  check-public-images.py --dest github-release    path <file-or-dir>...
  check-public-images.py --dest github-pages-docs path docs-site/dist
Options: --tsv FILE, --json FILE (every finding), --extract-dir DIR (bytes of the items that need the Owner,
for the review pack), --ledger FILE.

Verdicts
  APPROVED   SHA-256, destination and placement path all match a ledger entry that is exempt from re-review
  APPROVED_SITE_ICON
             not APPROVED, but an inline SVG whose SHA-256 is listed by an Owner site icon rule of the ledger,
             at a docs page placement the rule allows (see below); printed one by one and counted, never silent
  NEW        no ledger record for this content
  CHANGED    a recorded placement now has different content
  SCOPE      recorded content at another placement or destination (or inside an archive/binary)
  REUSE      content recorded only as existing history (old versions); reuse needs a new approval
  REVIEW     needs a human look: PDF, video, SVG with external references or active content,
             JPEG/GIF/WebP signatures inside binaries, executables with icon resources, RTF pictures,
             SVG markup that could not be delimited, image references with other URL schemes
  INCOMPLETE the content could not be checked (see reason); never counted as "no image"
The ledger cannot tell whether the *use* of an approved image changed: the publisher confirms that
separately (the 'use' column is printed for APPROVED and APPROVED_SITE_ICON items).

Site icon rules (optional ledger key "site_icon_rules", written only from an explicit Owner statement)
  A rule lets the same site-wide inline SVG icons appear on new docs pages without a review per page.
  Each rule lists the individual SHA-256 values (no ID ranges, no patterns over hashes), each with the
  ledger entries that recorded its individual Owner approval. A finding is APPROVED_SITE_ICON only when
  all of these hold: the format is inline-svg (not an SVG file, not a data URI, not inside an archive);
  the destination is github-pages-docs; the placement is <lang>/<page path>/index.html#inline-svg with
  <lang> one of the rule's languages (en, ja) and at least one lowercase page segment (no root pages, no
  404.html, no other files); the rule is valid today (UTC date, valid_from <= today <= expires). Any
  problem with a rule (unknown or missing key, malformed SHA-256 or date, a hash listed twice, a ledger
  entry that does not match the hash, format, use or destination, a rule not yet valid or expired, a
  validity over 366 days) stops the check with exit 2: a rule is never ignored. The content checks of an
  APPROVED_SITE_ICON SVG (external references, active content, embedded data URIs) still run.
"""
import argparse, base64, datetime, posixpath, bz2, io, json, lzma, os, re, stat, struct, subprocess, sys, tarfile, urllib.parse, zipfile, zlib, hashlib

MAX_FILE = 512 << 20        # a top-level file or git blob
MAX_MEMBER = 200 << 20      # one member inside an archive, or one decompressed stream
MAX_EXPANDED = 2 << 30      # all members of one top-level item together
MAX_DEPTH = 4               # nested archives / embedded images
MAX_MEMBERS = 100000

IMG_EXT = {"png", "jpg", "jpeg", "jpe", "gif", "webp", "bmp", "tif", "tiff", "ico", "cur", "icns", "heic", "heif",
           "avif", "jxl", "svg", "svgz", "apng"}
VID_EXT = {"mp4", "m4v", "mov", "webm", "avi", "mkv", "mpg", "mpeg", "wmv", "flv", "3gp"}
DOC_EXT = {"pdf"}
# image formats that are not parsed here: content that does not match a known image is INCOMPLETE, never "no image"
IMG_EXT |= {"psd", "psb", "xcf", "ai", "eps", "ps", "indd", "dng", "cr2", "cr3", "nef", "arw", "raf", "orf", "rw2", "jp2", "j2k", "jpx",
            "jxr", "hdr", "exr", "tga", "pcx", "pbm", "pgm", "ppm", "pnm", "pict", "pct", "emf", "wmf", "dds", "ktx", "ktx2"}
# containers by name: when the content is not a container this tool opens, the file is INCOMPLETE (broken or unsupported)
ARCHIVE_EXT = {"zip", "jar", "war", "ear", "apk", "aab", "ipa", "xpi", "crx", "whl", "nupkg", "vsix", "tar", "tgz", "gz", "gzip", "tbz",
               "tbz2", "bz2", "txz", "xz", "lz", "lzma", "zst", "zstd", "lz4", "7z", "rar", "cab", "rpm", "deb", "iso", "dmg", "pkg",
               "mpkg", "xar", "msi", "msix", "appx", "vhd", "vhdx", "qcow2", "vmdk", "img", "docx", "xlsx", "pptx", "odt", "ods", "odp",
               "epub", "sketch", "key", "pages", "numbers", "crate", "gem", "snap", "cpio", "sit", "sitx", "arj", "z", "pak", "svgz"}
MARKUP_EXT = {"md", "markdown", "mdx", "html", "htm", "xhtml", "css", "scss", "sass", "less", "astro", "vue", "svelte", "jsx", "tsx", "rst"}
STREAM_CAP = 1 << 30        # one compressed stream (all concatenated members) expanded in memory
UNSUPPORTED = [  # containers that may hold images but are not opened here
    (b"7z\xbc\xaf\x27\x1c", 0, "7z"), (b"Rar!\x1a\x07", 0, "rar"), (b"\x28\xb5\x2f\xfd", 0, "zstd"),
    (b"\x04\x22\x4d\x18", 0, "lz4"), (b"MSCF", 0, "cab"), (b"\xed\xab\xee\xdb", 0, "rpm"), (b"!<arch>\n", 0, "ar/deb"),
    (b"QFI\xfb", 0, "qcow2"), (b"CD001", 0x8001, "iso9660"), (b"xar!", 0, "xar/pkg"), (b"\x5d\x00\x00", 0, "lzma-alone"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", 0, "ole/msi"), (b"conectix", 0, "vhd"), (b"vhdxfile", 0, "vhdx"),
]
LFS = b"version https://git-lfs.github.com/spec/"
DATA_URI = re.compile(rb"data:image/([a-z0-9.+-]+)((?:;[a-z0-9_.-]+=[^;,\"'\s]*)*)(;base64)?,", re.I)
SVG_REF = re.compile(rb"""(?:\s(?:xlink:)?href|\ssrc)\s*=\s*(["'])(.*?)\1|url\(\s*(["']?)(.*?)\3\s*\)|@import\s+(["'])(.*?)\5""", re.I | re.S)
# The SVG open tag is written as two adjacent literals ("<" "svg") throughout: the compiled patterns and bytes
# are identical, and the source of this checker holds no SVG open tag, so a scan of a tree that contains it
# (the repository itself) finds no undelimited SVG markup here.
INLINE_SVG = re.compile(rb"<" rb"svg\b[^>]*>.*?</svg\s*>", re.I | re.S)
SVG_OPEN = re.compile(rb"<" rb"svg\b", re.I)
DATA_OTHER = re.compile(rb"data:([a-z0-9.+-]+/[a-z0-9.+-]+)?((?:;[a-z0-9_.-]+=[^;,\"'\s]*)*);base64,", re.I)
IMG_REF = re.compile(rb"""!\[[^\]\n]*\]\(\s*<?([^)\s>]+)|<(?:img|source|image|video|input)\b[^>]*?\s(?:src|srcset|poster|href|xlink:href)\s*=\s*(["'])(.*?)\2|<link\b[^>]*?\brel\s*=\s*["'][^"']*icon[^"']*["'][^>]*?\bhref\s*=\s*(["'])(.*?)\4|<meta\b[^>]*?(?:og:image|twitter:image)[^>]*?\bcontent\s*=\s*(["'])(.*?)\6|url\(\s*(["']?)((?:[a-z][a-z0-9+.-]*:)?//[^)"'\s]+)\8\s*\)""", re.I | re.S)
SVG_ACTIVE = re.compile(rb"<script\b|<foreignObject\b|\son[a-z]+\s*=|<!ENTITY[^>]*\b(?:SYSTEM|PUBLIC)\b|<iframe\b|<embed\b|<object\b", re.I)
# site icon rules (version 4): the only format, destination and placement form a rule may name
SITE_ICON_FORMAT, SITE_ICON_DEST = "inline-svg", "github-pages-docs"
SITE_ICON_FORM = "<lang>/<page path>/index.html#inline-svg"
SITE_ICON_LANGS = ("en", "ja")
SITE_ICON_PLACE = re.compile(r"(en|ja)/(?:[a-z0-9][a-z0-9._-]*/)+index\.html#inline-svg")
SITE_ICON_MAX_DAYS = 366
RULE_KEYS = {"id", "images", "format", "use", "destination", "placement", "owner_statement_ref", "valid_from", "expires"}
RULE_OWNER_ONLY = {"owner_statement"}   # the Owner's ledger only; the public subset keeps the reference


def magic(b):
    if b.startswith(b"\x89PNG\r\n\x1a\n"): return "png"
    if b.startswith(b"\xff\xd8\xff"): return "jpeg"
    if b[:6] in (b"GIF87a", b"GIF89a"): return "gif"
    if b[:4] == b"RIFF" and b[8:12] == b"WEBP": return "webp"
    if b[:2] == b"BM" and len(b) > 26 and int.from_bytes(b[2:6], "little") >= 26: return "bmp"
    if b[:4] in (b"II*\0", b"MM\0*"): return "tiff"
    if b[:4] in (b"\0\0\1\0", b"\0\0\2\0") and len(b) >= 22 and 1 <= int.from_bytes(b[4:6], "little") <= 64 and b[9] == 0: return "ico"
    if b[:4] == b"icns": return "icns"
    if b[4:8] == b"ftyp":
        brand = b[8:12]
        if brand in (b"heic", b"heix", b"mif1", b"msf1", b"heim", b"heis", b"hevc"): return "heic"
        if brand in (b"avif", b"avis"): return "avif"
        return "video"
    if b.startswith(b"\xff\x0a") or b.startswith(b"\0\0\0\x0cJXL "): return "jxl"
    if b.startswith(b"%PDF-"): return "pdf"
    if b[:4] == b"8BPS": return "psd"
    if b.startswith(b"\0\0\0\x0cjP  \r\n"): return "jp2"
    if b.startswith(b"\x1a\x45\xdf\xa3") or (b[:4] == b"RIFF" and b[8:12] in (b"AVI ", b"WAVE")) or b[:4] == b"\0\0\1\xba": return "video"
    head = b[:4096].lstrip(b"\xef\xbb\xbf \t\r\n").lower()
    if head.startswith(b"<" b"svg") or ((head.startswith(b"<?xml") or head.startswith(b"<!doctype svg") or head.startswith(b"<!--")) and b"<" b"svg" in head):
        return "svg"
    return None


class Incomplete(Exception):
    pass


class RuleError(Exception):
    pass


def _date(v, what):
    if not isinstance(v, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", v): raise RuleError("%s is not a YYYY-MM-DD date" % what)
    try: return datetime.date.fromisoformat(v)
    except ValueError: raise RuleError("%s is not a valid date" % what)


def site_icon_rules(led, today):
    """The validated site icon rules of a ledger. Any problem raises RuleError (the caller exits 2)."""
    if "site_icon_rules" not in led: return []
    rules = led["site_icon_rules"]
    if not isinstance(rules, list) or not rules: raise RuleError("site_icon_rules must be a non-empty list")
    entries = {}
    for e in led["entries"]:
        if e.get("id") in entries: raise RuleError("ledger entry id %s appears twice" % e.get("id"))
        entries[e.get("id")] = e
    out, ids, hashes = [], set(), set()
    for k, r in enumerate(rules, 1):
        if not isinstance(r, dict): raise RuleError("rule %d is not an object" % k)
        rid = r.get("id")
        name = rid if isinstance(rid, str) and re.fullmatch(r"SIR-\d{4}", rid) else "rule %d" % k
        bad = sorted(set(r) - RULE_KEYS - RULE_OWNER_ONLY)
        if bad: raise RuleError("%s: unknown key(s) %s" % (name, ", ".join(bad)))
        bad = sorted(RULE_KEYS - set(r))
        if bad: raise RuleError("%s: missing key(s) %s" % (name, ", ".join(bad)))
        if name != rid: raise RuleError("%s: id must be SIR-NNNN" % name)
        if rid in ids: raise RuleError("%s: id appears twice" % rid)
        ids.add(rid)
        if r["format"] != SITE_ICON_FORMAT: raise RuleError("%s: format must be %s" % (rid, SITE_ICON_FORMAT))
        if r["destination"] != SITE_ICON_DEST: raise RuleError("%s: destination must be %s" % (rid, SITE_ICON_DEST))
        if not isinstance(r["use"], str) or not r["use"].strip(): raise RuleError("%s: use is empty" % rid)
        ref = r["owner_statement_ref"]
        if not isinstance(ref, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{2,127}", ref): raise RuleError("%s: owner_statement_ref is not a reference id" % rid)
        if "owner_statement" in r and (not isinstance(r["owner_statement"], str) or not r["owner_statement"].strip()):
            raise RuleError("%s: owner_statement is empty" % rid)
        pl = r["placement"]
        if not isinstance(pl, dict) or set(pl) != {"form", "languages"}: raise RuleError("%s: placement must have exactly form and languages" % rid)
        if pl["form"] != SITE_ICON_FORM: raise RuleError("%s: placement form must be %s" % (rid, SITE_ICON_FORM))
        langs = pl["languages"]
        if not isinstance(langs, list) or not langs or len(set(map(str, langs))) != len(langs) or any(x not in SITE_ICON_LANGS for x in langs):
            raise RuleError("%s: placement languages must be a non-empty list of %s" % (rid, "/".join(SITE_ICON_LANGS)))
        start, end = _date(r["valid_from"], rid + " valid_from"), _date(r["expires"], rid + " expires")
        if end < start: raise RuleError("%s: expires before valid_from" % rid)
        if (end - start).days > SITE_ICON_MAX_DAYS: raise RuleError("%s: valid for more than %d days" % (rid, SITE_ICON_MAX_DAYS))
        if today < start: raise RuleError("%s: not valid before %s" % (rid, r["valid_from"]))
        if today > end: raise RuleError("%s: expired on %s" % (rid, r["expires"]))
        imgs = r["images"]
        if not isinstance(imgs, list) or not imgs: raise RuleError("%s: images must be a non-empty list" % rid)
        mine = set()
        for j, im in enumerate(imgs, 1):
            if not isinstance(im, dict) or set(im) != {"sha256", "ledger_ids"}: raise RuleError("%s: image %d must have exactly sha256 and ledger_ids" % (rid, j))
            h = im["sha256"]
            if not isinstance(h, str) or not re.fullmatch(r"[0-9a-f]{64}", h): raise RuleError("%s: image %d: malformed SHA-256" % (rid, j))
            if h in hashes: raise RuleError("%s: image %d: SHA-256 listed twice" % (rid, j))
            hashes.add(h); mine.add(h)
            lids = im["ledger_ids"]
            if not isinstance(lids, list) or not lids or len(set(map(str, lids))) != len(lids): raise RuleError("%s: image %d: ledger_ids must be a non-empty list without repeats" % (rid, j))
            for lid in lids:
                e = entries.get(lid) if isinstance(lid, str) else None
                if e is None: raise RuleError("%s: image %d: ledger entry %s not found" % (rid, j, lid))
                if (e.get("sha256") != h or e.get("format") != SITE_ICON_FORMAT or e.get("use") != r["use"] or e.get("recheck_exempt") is not True
                        or not isinstance(e.get("destinations"), list) or SITE_ICON_DEST not in e["destinations"]
                        or not isinstance(e.get("placements"), dict) or not isinstance(e["placements"].get(SITE_ICON_DEST), list) or not e["placements"][SITE_ICON_DEST]):
                    raise RuleError("%s: image %d: ledger entry %s does not record this SHA-256 as an approved %s with this use at %s" % (rid, j, lid, SITE_ICON_FORMAT, SITE_ICON_DEST))
        out.append({"id": rid, "owner_statement_ref": ref, "valid_from": r["valid_from"], "expires": r["expires"], "use": r["use"],
                    "languages": list(langs), "hashes": mine})
    return out


class Checker:
    def __init__(s, ledger, dest, extract_dir=None, rules=()):
        s.dest, s.extract_dir, s.found, s.n, s.scanned, s.seen = dest, extract_dir, [], 0, 0, set()
        s.icon = {h: r for r in rules for h in r["hashes"]}
        s.by_sha, s.by_place, s.by_src = {}, {}, {}
        for e in ledger["entries"]:
            s.by_sha.setdefault(e["sha256"], []).append(e)
            for p in e.get("placements", {}).get(dest, []): s.by_place.setdefault(p, []).append(e)
            for p in e["paths"]: s.by_src.setdefault(p, []).append(e)

    # ---- results
    def add(s, verdict, fmt, data, path, where, reason="", size=None):
        sha = hashlib.sha256(data).hexdigest() if data is not None else ""
        if sha:
            key = (sha, path, where, fmt)
            if key in s.seen: return "DUPLICATE"
            s.seen.add(key)
        es = s.by_sha.get(sha, []) if sha else []
        prev, rule = "", None
        if verdict is None:
            nested = "!" in path or "#" in path
            ok = [e for e in es if e["recheck_exempt"] and path in e.get("placements", {}).get(s.dest, [])]
            if ok: verdict = "APPROVED"
            elif s.site_icon(fmt, sha, path):
                verdict, rule = "APPROVED_SITE_ICON", s.icon[sha]
            elif any(e["recheck_exempt"] for e in es): verdict, reason = "SCOPE", reason or ("inside a container" if nested else "placement or destination not approved")
            elif es: verdict, reason = "REUSE", reason or "recorded as existing history only"
            elif not nested and (path in s.by_place or path in s.by_src):
                verdict, reason = "CHANGED", reason or "recorded placement has different content"
                prev = ",".join(e["id"] + ":" + e["sha256"] for e in s.by_place.get(path, []) or s.by_src.get(path, []))
            else: verdict, reason = "NEW", reason or "no ledger record"
        s.n += 1
        f = dict(n=s.n, verdict=verdict, reason=reason, fmt=fmt, sha256=sha, size=(len(data) if data is not None else size),
                 path=path, where=where, ledger=",".join(e["id"] for e in es), previous=prev,
                 use="; ".join(e["use"] for e in es) if verdict == "APPROVED" else (rule["use"] if rule else ""))
        if rule: f["rule"] = rule["id"]
        if s.extract_dir and data is not None and verdict not in ("APPROVED", "APPROVED_SITE_ICON", "INCOMPLETE"):
            name = "%05d-%s" % (s.n, sha[:16])
            fd = os.open(os.path.join(s.extract_dir, name), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as o: o.write(data)
            f["extracted"] = name
        s.found.append(f)
        return verdict

    def site_icon(s, fmt, sha, path):
        """An inline SVG listed by a site icon rule, on a docs page of one of the rule's languages."""
        r = s.icon.get(sha)
        return bool(r) and fmt == SITE_ICON_FORMAT and s.dest == SITE_ICON_DEST and SITE_ICON_PLACE.fullmatch(path) is not None \
            and path.split("/", 1)[0] in r["languages"]

    def incomplete(s, reason, path, where, size=None):
        s.add("INCOMPLETE", "-", None, path, where, reason, size)

    # ---- content
    def classify(s, data, path, where, depth=0, budget=None):
        budget = budget if budget is not None else [MAX_EXPANDED, MAX_MEMBERS]
        s.scanned += 1
        if depth > MAX_DEPTH: return s.incomplete("recursion limit (%d)" % MAX_DEPTH, path, where)
        name = path.rsplit("!", 1)[-1].rsplit("/", 1)[-1]
        ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
        if data.startswith(LFS) and len(data) < 1024:
            return s.incomplete("Git LFS pointer: the real content is not available here", path, where)
        m = magic(data[:4096])
        if ext == "svgz" or (data[:2] == b"\x1f\x8b" and ext == "svg"):
            try: inner = s.inflate(data, "gzip")
            except Incomplete as e: return s.incomplete("svgz: " + str(e), path, where)
            if magic(inner[:4096]) != "svg": return s.incomplete("svgz without SVG content", path, where)
            return s.svg(inner, data, path, where, depth, budget)
        if m == "svg": return s.svg(data, data, path, where, depth, budget)
        if m == "pdf": return s.add("REVIEW", "pdf", data, path, where, "PDF: every page needs a look")
        if m == "video": return s.add("REVIEW", "video", data, path, where, "video: contact sheet plus full playback")
        if m is not None:
            if s.add(None, m, data, path, where) == "APPROVED": return
            return
        if ext in IMG_EXT or ext in VID_EXT or ext in DOC_EXT:
            return s.incomplete("image/video/PDF extension but content format not recognised", path, where)
        kind = s.container_kind(data)
        if kind in ("zip", "tar", "gzip", "bzip2", "xz"): return s.archive(kind, data, path, where, depth, budget, name)
        if kind: return s.incomplete("container format not supported: " + kind, path, where)
        if ext in ARCHIVE_EXT: return s.incomplete("archive/container name (.%s) but the content is not a container this tool opens (broken or unsupported)" % ext, path, where)
        if data.lstrip()[:6].lower() == b"{\\rtf" and b"\\pict" in data:
            s.add("REVIEW", "rtf-picture", None, path, where, "RTF document with embedded pictures (not extracted)", len(data))
        s.data_uris(data, path, where, depth, budget)
        if b"\0" not in data[:8192]:
            s.inline_svgs(data, path, where, depth, budget)
            if ext in MARKUP_EXT: s.image_refs(data, path, where)
        else:
            s.pe_resources(data, path, where)
            s.carve(data, path, where)

    def svg(s, text, raw, path, where, depth, budget, fmt="svg"):
        if s.add(None, fmt, raw, path, where) in ("APPROVED", "DUPLICATE"): return
        refs = []
        for mm in SVG_REF.finditer(text):
            v = (mm.group(2) or mm.group(4) or mm.group(6) or b"").strip()
            if not v or v.startswith(b"#") or v[:5].lower() == b"data:": continue
            refs.append(v[:80].decode("utf-8", "replace"))
        if refs:
            s.add("REVIEW", "svg-external-ref", None, path, where, "SVG references outside content (not fetched): %d, e.g. %s" % (len(refs), refs[0]), len(raw))
        if SVG_ACTIVE.search(text):
            s.add("REVIEW", "svg-active-content", None, path, where, "SVG has script, event handler, foreignObject or external entity (not executed)", len(raw))
        s.data_uris(text, path, where, depth, budget)

    def data_uris(s, data, path, where, depth, budget):
        k = 0
        for mm in DATA_URI.finditer(data):
            k += 1
            start, before = mm.end(), data[mm.start() - 1:mm.start()] if mm.start() else b""
            sub = "%s#data-uri-%d" % (path, k)
            if mm.group(3):
                end = start
                while end < len(data) and (data[end:end + 1].isalnum() or data[end:end + 1] in b"+/=-_ \t\r\n%"): end += 1
                payload = re.sub(rb"\s", b"", data[start:end])
                if b"%" in payload: payload = urllib.parse.unquote_to_bytes(payload)
                try:
                    raw = base64.b64decode(payload + b"=" * (-len(payload) % 4), altchars=b"-_" if (b"-" in payload or b"_" in payload) else None, validate=True)
                except Exception:
                    s.incomplete("embedded data URI (base64) could not be decoded", sub, where); continue
            else:
                term = {b'"': b'"', b"'": b"'", b"(": b")"}.get(before)
                end = data.find(term, start) if term else -1
                if end < 0:
                    e2 = re.search(rb"[\s\"'<>)]", data[start:])
                    end = start + e2.start() if e2 else len(data)
                raw = urllib.parse.unquote_to_bytes(data[start:end].replace(b"&quot;", b'"').replace(b"&#39;", b"'").replace(b"&amp;", b"&"))
            if magic(raw[:4096]) is None:
                s.incomplete("embedded data URI with unrecognised content (image/%s)" % mm.group(1).decode(errors="replace"), sub, where); continue
            s.classify(raw, sub, where, depth + 1, budget)
        k = 0
        for mm in DATA_OTHER.finditer(data):
            mime = (mm.group(1) or b"").lower()
            if mime.startswith(b"image/"): continue
            start = end = mm.end()
            while end < len(data) and (data[end:end + 1].isalnum() or data[end:end + 1] in b"+/=-_"): end += 1
            payload = data[start:end]
            if len(payload) < 8: continue  # a code template such as "data:...;base64," + value: nothing embedded here
            k += 1
            sub = "%s#data-%d" % (path, k)
            try: raw = base64.b64decode(payload + b"=" * (-len(payload) % 4), altchars=b"-_" if (b"-" in payload or b"_" in payload) else None, validate=True)
            except Exception:
                s.incomplete("embedded data URI (%s, base64) could not be decoded" % (mime.decode(errors="replace") or "no type"), sub, where); continue
            s.classify(raw, sub, where, depth + 1, budget)

    def inline_svgs(s, data, path, where, depth, budget):
        found = 0
        for mm in INLINE_SVG.finditer(data):
            found += 1
            frag = mm.group(0)
            s.svg(frag, frag, path + "#inline-svg", where, depth + 1, budget, fmt="inline-svg")
        opened = len(SVG_OPEN.findall(data))
        if opened > found + len(re.findall(rb"<" rb"svg\b[^>]*>(?:(?!</svg).)*<" rb"svg\b", data, re.I | re.S)):
            s.add("REVIEW", "inline-svg-unparsed", None, path + "#inline-svg", where, "SVG markup that could not be delimited (%d opened, %d parsed)" % (opened, found), len(data))

    def image_refs(s, data, path, where):
        for mm in IMG_REF.finditer(data):
            groups = [mm.group(i) for i in (1, 3, 5, 7, 9)]
            val = next((g for g in groups if g), b"")
            urls = [u.strip().split()[0] for u in val.split(b",") if u.strip()] if b"srcset" in mm.group(0)[:200].lower() else [val.strip()]
            for u in urls:
                if not u or u.startswith(b"#") or u[:5].lower() == b"data:": continue
                low = u.lower()
                if low.startswith((b"http://", b"https://", b"//")):
                    s.add(None, "external-image-ref", u, "%s#external:%s" % (path, u.decode("utf-8", "replace")), where,
                          "external image reference (not fetched; the content behind the URL can change)")
                elif re.match(rb"[a-z][a-z0-9+.-]*:", low):
                    s.add("REVIEW", "image-ref-scheme", None, path, where, "image reference with scheme %s (not followed)" % u[:40].decode("utf-8", "replace"), 0)

    def pe_resources(s, data, path, where):
        if data[:2] != b"MZ" or len(data) < 0x40: return
        try:
            pe = struct.unpack_from("<I", data, 0x3C)[0]
            if data[pe:pe + 4] != b"PE\0\0": return
            nsec, optsize = struct.unpack_from("<H", data, pe + 6)[0], struct.unpack_from("<H", data, pe + 20)[0]
            sec = pe + 24 + optsize
            for i in range(nsec):
                nm, vsz, va, rsz, raw = struct.unpack_from("<8sIIII", data, sec + 40 * i)
                if nm.rstrip(b"\0") != b".rsrc": continue
                named, ids = struct.unpack_from("<HH", data, raw + 12)
                types = [struct.unpack_from("<I", data, raw + 16 + 8 * j)[0] for j in range(named + ids)]
                icon = [t for t in types if t in (2, 3, 14)]  # RT_BITMAP, RT_ICON, RT_GROUP_ICON
                if icon or named:
                    s.add("REVIEW", "pe-resources", None, path, where, "executable has bitmap/icon or named resources (types %s)" % sorted(set(types)), len(data))
        except struct.error:
            s.incomplete("executable header could not be parsed", path, where)

    def carve(s, data, path, where):
        for mm in re.finditer(rb"\x89PNG\r\n\x1a\n", data):
            i, j = mm.start(), mm.start() + 8
            ok = False
            while j + 12 <= len(data):
                ln = struct.unpack_from(">I", data, j)[0]; typ = data[j + 4:j + 8]
                if ln > MAX_MEMBER or j + 12 + ln > len(data) or zlib.crc32(data[j + 4:j + 8 + ln]) != struct.unpack_from(">I", data, j + 8 + ln)[0]: break
                j += 12 + ln
                if typ == b"IEND": ok = True; break
            if ok: s.add(None, "png", data[i:j], "%s#offset-%d" % (path, i), where, "image embedded in a binary")
        for rx, fmt in ((rb"\xff\xd8\xff[\xe0\xe1](?:..)(?:JFIF|Exif)\0", "jpeg"), (rb"GIF8[79]a", "gif"), (rb"RIFF....WEBPVP8", "webp")):
            for mm in re.finditer(rx, data, re.S):
                s.add("REVIEW", "embedded-" + fmt, None, "%s#offset-%d" % (path, mm.start()), where, "image signature inside a binary (not carved)", 0)

    @staticmethod
    def container_kind(data):
        if data[:4] in (b"PK\x03\x04", b"PK\x05\x06"): return "zip"
        if data[:2] == b"\x1f\x8b": return "gzip"
        if data[:3] == b"BZh": return "bzip2"
        if data[:6] == b"\xfd7zXZ\0": return "xz"
        if data[257:262] == b"ustar": return "tar"
        for sig, off, nm in UNSUPPORTED:
            if data[off:off + len(sig)] == sig: return nm
        return None

    SIG = {"gzip": b"\x1f\x8b", "bzip2": b"BZh", "xz": b"\xfd7zXZ\0"}

    @staticmethod
    def inflate(data, kind, cap=MAX_MEMBER):
        """Every concatenated stream is expanded (the output is their concatenation, as gzip/bzip2/xz define it).
        Anything after the last stream other than zero padding makes the stream INCOMPLETE."""
        out, total, buf, streams = [], 0, data, 0
        while True:
            if kind == "gzip": d = zlib.decompressobj(16 + zlib.MAX_WBITS)
            elif kind == "bzip2": d = bz2.BZ2Decompressor()
            else: d = lzma.LZMADecompressor()
            try: chunk = d.decompress(buf, cap - total + 1)
            except Exception as e: raise Incomplete("broken %s stream (%s)" % (kind, type(e).__name__))
            total += len(chunk); out.append(chunk)
            if total > cap: raise Incomplete("decompressed size over %d MiB" % (cap >> 20))
            if not d.eof: raise Incomplete("broken or truncated %s stream" % kind)
            streams += 1
            rest = d.unused_data
            if not rest or rest.strip(b"\0") == b"": break
            if not rest.startswith(Checker.SIG[kind]): raise Incomplete("data after the end of the %s stream (%d bytes, not checked)" % (kind, len(rest)))
            buf = rest
            if streams > MAX_MEMBERS: raise Incomplete("too many concatenated %s streams" % kind)
        return b"".join(out)

    def archive(s, kind, data, path, where, depth, budget, name=""):
        def take(n, member):
            budget[0] -= n; budget[1] -= 1
            if budget[0] < 0: raise Incomplete("total expanded size over %d MiB" % (MAX_EXPANDED >> 20))
            if budget[1] < 0: raise Incomplete("more than %d archive members" % MAX_MEMBERS)
        try:
            if kind == "zip":
                e = data.rfind(b"PK\x05\x06")
                if e < 0 or e + 22 > len(data): raise zipfile.BadZipFile("no end record")
                clen = struct.unpack_from("<H", data, e + 20)[0]
                if e + 22 + clen != len(data): raise Incomplete("data after the end of the zip archive (%d bytes, not checked)" % (len(data) - e - 22 - clen))
                if clen: s.classify(data[e + 22:], path + "!(zip comment)", where, depth + 1, budget)
                with zipfile.ZipFile(io.BytesIO(data)) as z:
                    for i in z.infolist():
                        sub = path + "!" + i.filename
                        if i.is_dir(): continue
                        if i.flag_bits & 1: s.incomplete("encrypted archive member", sub, where); continue
                        if stat.S_ISLNK(i.external_attr >> 16): s.incomplete("link inside archive", sub, where); continue
                        if i.file_size > MAX_MEMBER: s.incomplete("archive member over %d MiB" % (MAX_MEMBER >> 20), sub, where, i.file_size); continue
                        take(i.file_size, sub)
                        try:
                            with z.open(i) as fh: b = fh.read(MAX_MEMBER + 1)
                        except NotImplementedError: s.incomplete("unsupported zip compression method", sub, where); continue
                        if len(b) > MAX_MEMBER: s.incomplete("archive member over %d MiB" % (MAX_MEMBER >> 20), sub, where); continue
                        s.classify(b, sub, where, depth + 1, budget)
                return
            if kind in ("gzip", "bzip2", "xz"):
                inner = s.inflate(data, kind, min(STREAM_CAP, max(budget[0], 0)))
                take(len(inner), path)
                low = name.lower()
                if inner[257:262] != b"ustar" and not (".tar." in low or low.endswith((".tgz", ".tbz", ".tbz2", ".txz", ".crate", ".gem"))):
                    return s.classify(inner, path + "!(" + kind + ")", where, depth + 1, budget)
                data = inner
            t = tarfile.open(fileobj=io.BytesIO(data), mode="r:")
            with t:
                for i in t:
                    sub = path + "!" + i.name
                    if i.isdir(): continue
                    if i.issym() or i.islnk(): s.incomplete("link inside archive", sub, where); continue
                    if not i.isreg(): s.incomplete("special file inside archive", sub, where); continue
                    if i.size > MAX_MEMBER: s.incomplete("archive member over %d MiB" % (MAX_MEMBER >> 20), sub, where, i.size); continue
                    take(i.size, sub)
                    s.classify(t.extractfile(i).read(), sub, where, depth + 1, budget)
                end = t.offset
            if data[end:].strip(b"\0"):
                raise Incomplete("data after the end of the tar archive (%d bytes, not checked)" % len(data[end:].rstrip(b"\0")))
        except Incomplete as e:
            s.incomplete(str(e), path, where)
        except (zipfile.BadZipFile, tarfile.TarError, EOFError, OSError, lzma.LZMAError, zlib.error, ValueError, KeyError) as e:
            s.incomplete("broken %s archive (%s)" % (kind, type(e).__name__), path, where)


class Git:
    def __init__(s, repo):
        s.repo = repo
        s.p = subprocess.Popen(["git", "-C", repo, "cat-file", "--batch"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)

    def run(s, *a):
        r = subprocess.run(["git", "-C", s.repo, "-c", "core.quotePath=false", *a], capture_output=True)
        if r.returncode: raise Incomplete("git %s failed (rc %d)" % (a[0], r.returncode))
        return r.stdout

    def blob(s, oid):
        s.p.stdin.write(oid.encode() + b"\n"); s.p.stdin.flush()
        head = s.p.stdout.readline().split()
        if len(head) != 3 or head[1] != b"blob": raise Incomplete("git object %s could not be read" % oid[:12])
        n = int(head[2]); left = n; parts = []
        while left:
            b = s.p.stdout.read(min(left, 1 << 20))
            if not b: raise Incomplete("git object %s truncated" % oid[:12])
            if n <= MAX_FILE: parts.append(b)
            left -= len(b)
        s.p.stdout.read(1)
        if n > MAX_FILE: raise Incomplete("file over %d MiB" % (MAX_FILE >> 20))
        return b"".join(parts)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--ledger", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "public-image-ledger.json"))
    ap.add_argument("--dest", required=True); ap.add_argument("--tsv"); ap.add_argument("--json"); ap.add_argument("--extract-dir")
    ap.add_argument("mode", choices=["git", "tree", "path"]); ap.add_argument("args", nargs=argparse.REMAINDER)
    o = ap.parse_args()
    if not o.args: print("missing arguments for mode " + o.mode, file=sys.stderr); return 2
    led = json.load(open(o.ledger, encoding="utf-8"))
    if o.dest not in led["destinations"]: print("unknown destination: " + o.dest, file=sys.stderr); return 2
    if o.extract_dir:
        if not os.path.isdir(o.extract_dir) or os.path.islink(o.extract_dir): print("--extract-dir must be an existing directory", file=sys.stderr); return 2
    try: rules = site_icon_rules(led, datetime.datetime.now(datetime.timezone.utc).date())
    except RuleError as e: print("site icon rule cannot be used, the check cannot be done: %s" % e, file=sys.stderr); return 2
    c = Checker(led, o.dest, o.extract_dir, rules)
    scope = {"mode": o.mode, "args": o.args}
    if o.mode in ("git", "tree"):
        g = Git(o.args[0])
        try:
            if o.mode == "git":
                spec = o.args[1:]
                if not spec or any(a.startswith("-") and a not in ("--not",) and not a.startswith("--remotes=") and not a.startswith("--branches") and not a.startswith("--tags") for a in spec):
                    print("git mode takes revisions, ^rev, --not, --remotes=, --branches, --tags only", file=sys.stderr); return 2
                revs = g.run("rev-list", *spec).decode().split()
                scope["commits"] = len(revs)
                items = []
                for cm in revs:
                    raw = g.run("diff-tree", "-r", "-m", "--root", "--no-commit-id", "--raw", "--no-abbrev", "-z", cm).split(b"\0")
                    k = 0
                    while k < len(raw) - 1:
                        meta = raw[k].decode().lstrip(":").split(); st = meta[4][0]
                        npaths = 2 if st in "RC" else 1
                        path = raw[k + npaths].decode("utf-8", "surrogateescape"); k += 1 + npaths
                        if st == "D": continue
                        items.append((meta[1], meta[3], path, cm))
            else:
                raw = g.run("ls-tree", "-r", "-z", "--full-tree", o.args[1]).split(b"\0")
                items = []
                for line in raw:
                    if not line: continue
                    meta, path = line.split(b"\t", 1); m = meta.decode().split()
                    items.append((m[0], m[2], path.decode("utf-8", "surrogateescape"), o.args[1]))
            trees = {}
            def lookup(cm, p):
                if cm not in trees:
                    t = {}
                    for line in g.run("ls-tree", "-r", "-z", "--full-tree", cm).split(b"\0"):
                        if not line: continue
                        meta, q = line.split(b"\t", 1); m = meta.decode().split()
                        t[q.decode("utf-8", "surrogateescape")] = (m[0], m[2])
                    trees[cm] = t
                return trees[cm].get(p), any(k.startswith(p + "/") for k in trees[cm]) if p not in trees[cm] else False
            def follow(cm, link, oid):
                """A symlink publishes its target under the link's own path. The target is checked only inside this tree."""
                cur, hops = link, 0
                while True:
                    try: tgt = g.blob(oid).decode("utf-8", "surrogateescape")
                    except Incomplete as e: return c.incomplete("symlink: " + str(e), link, cm[:12])
                    if tgt.startswith("/"): return c.incomplete("symlink to an absolute path outside the published tree (%s): not followed" % tgt[:60], link, cm[:12])
                    nxt = posixpath.normpath(posixpath.join(posixpath.dirname(cur), tgt))
                    if nxt == ".." or nxt.startswith("../"): return c.incomplete("symlink pointing outside the published tree (%s): not followed" % tgt[:60], link, cm[:12])
                    ent, isdir = lookup(cm, nxt)
                    if isdir: return c.incomplete("symlink to a directory (%s): content under the link path is not checked" % nxt[:60], link, cm[:12])
                    if not ent: return c.incomplete("symlink target not found in the tree (%s)" % nxt[:60], link, cm[:12])
                    if ent[0] == "120000":
                        hops += 1
                        if hops > 8: return c.incomplete("symlink chain too long", link, cm[:12])
                        cur, oid = nxt, ent[1]; continue
                    if ent[0] == "160000": return c.incomplete("symlink into a submodule (%s)" % nxt[:60], link, cm[:12])
                    try: data = g.blob(ent[1])
                    except Incomplete as e: return c.incomplete(str(e), link, cm[:12])
                    return c.classify(data, link, cm[:12])
            seen = set()
            for mode, oid, path, cm in items:
                if (oid, path) in seen: continue
                seen.add((oid, path))
                if mode == "160000": c.incomplete("submodule (gitlink): content not in this repository", path, cm[:12]); continue
                if mode == "120000":
                    try: follow(cm, path, oid)
                    except Incomplete as e: c.incomplete("symlink: " + str(e), path, cm[:12])
                    continue
                try: data = g.blob(oid)
                except Incomplete as e: c.incomplete(str(e), path, cm[:12]); continue
                c.classify(data, path, cm[:12])
        except Incomplete as e:
            c.incomplete(str(e), "(range)", " ".join(o.args[1:]))
    else:
        for root in o.args:
            if not os.path.lexists(root): c.incomplete("path does not exist", root, root); continue
            if os.path.islink(root): c.incomplete("symbolic link: not followed", root, root); continue
            if os.path.isfile(root): files = [(root, os.path.basename(root))]
            elif os.path.isdir(root):
                files = []
                def err(e, root=root): c.incomplete("directory could not be read (%s)" % type(e).__name__, getattr(e, "filename", root) or root, root)
                for d, dn, fn in os.walk(root, onerror=err, followlinks=False):
                    for x in list(dn):
                        if os.path.islink(os.path.join(d, x)): c.incomplete("symbolic link: not followed", os.path.relpath(os.path.join(d, x), root), root); dn.remove(x)
                    for f in fn: files.append((os.path.join(d, f), os.path.relpath(os.path.join(d, f), root)))
            else:
                c.incomplete("not a regular file or directory", root, root); continue
            for full, rel in files:
                try: st = os.lstat(full)
                except OSError as e: c.incomplete("cannot stat (%s)" % type(e).__name__, rel, root); continue
                if stat.S_ISLNK(st.st_mode): c.incomplete("symbolic link: not followed", rel, root); continue
                if not stat.S_ISREG(st.st_mode): c.incomplete("not a regular file", rel, root); continue
                if st.st_size > MAX_FILE: c.incomplete("file over %d MiB" % (MAX_FILE >> 20), rel, root, st.st_size); continue
                try:
                    with open(full, "rb") as fh: data = fh.read()
                except OSError as e: c.incomplete("cannot read (%s)" % type(e).__name__, rel, root); continue
                c.classify(data, rel, root)
    need = [x for x in c.found if x["verdict"] not in ("APPROVED", "APPROVED_SITE_ICON", "INCOMPLETE")]
    inc = [x for x in c.found if x["verdict"] == "INCOMPLETE"]
    icons = [x for x in c.found if x["verdict"] == "APPROVED_SITE_ICON"]
    summary = {"tool": "check-public-images/4", "destination": o.dest, "scope": scope, "items_scanned": c.scanned, "findings": len(c.found),
               "approved": sum(1 for x in c.found if x["verdict"] == "APPROVED"), "approved_site_icon": len(icons),
               "needs_owner": len(need), "incomplete": len(inc),
               "site_icon_rules": [{"id": r["id"], "owner_statement_ref": r["owner_statement_ref"], "valid_from": r["valid_from"], "expires": r["expires"],
                                    "languages": r["languages"], "images": len(r["hashes"])} for r in rules]}
    for v in ("NEW", "CHANGED", "SCOPE", "REUSE", "REVIEW"): summary[v] = sum(1 for x in need if x["verdict"] == v)
    rc = 2 if inc else (1 if need else 0)
    summary["exit"] = rc
    summary["result"] = ["CHECKED_NOTHING_FOR_OWNER", "OWNER_REVIEW_REQUIRED_STOP", "CHECK_INCOMPLETE_STOP"][rc]
    cols = ("n", "verdict", "reason", "fmt", "sha256", "size", "path", "where", "ledger", "previous", "use", "extracted", "rule")
    if o.tsv:
        with open(o.tsv, "w", encoding="utf-8") as f:
            f.write("\t".join(cols) + "\n")
            for x in c.found: f.write("\t".join(str(x.get(k, "")) for k in cols) + "\n")
    if o.json:
        with open(o.json, "w", encoding="utf-8") as f: json.dump({"summary": summary, "findings": c.found}, f, ensure_ascii=False, indent=1)
    print(json.dumps(summary, ensure_ascii=False))
    for x in c.found:
        if x["verdict"] == "APPROVED": print("APPROVED\t%s\t%s\t%s\tuse: %s (publisher confirms the use is unchanged)" % (x["fmt"], x["sha256"][:16], x["path"], x["use"]))
    for r in rules:
        print("SITE_ICON_RULE\t%s\tOwner ref %s\tvalid %s..%s\t%s\t%d SHA-256\tmatched %d" % (r["id"], r["owner_statement_ref"], r["valid_from"], r["expires"],
              ",".join(r["languages"]), len(r["hashes"]), sum(1 for x in icons if x["rule"] == r["id"])))
    for x in icons:
        print("APPROVED_SITE_ICON\t%s\t%s\t%s\trule %s\tuse: %s (publisher confirms the use is unchanged)" % (x["fmt"], x["sha256"][:16], x["path"], x["rule"], x["use"]))
    for x in inc + need: print("%s\t%s\t%s\t%s\t%s\t%s" % (x["verdict"], x["fmt"], x["sha256"][:16], x["path"], x["where"], x["reason"]))
    return rc


if __name__ == "__main__":
    try: sys.exit(main())
    except Exception as e:  # anything unexpected is a failed check, never "no image"
        print("check failed: %s" % type(e).__name__, file=sys.stderr); sys.exit(2)
