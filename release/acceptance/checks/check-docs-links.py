#!/usr/bin/env python3
"""Check internal links of a built docs-site (Astro `dist/`) offline.

    check-docs-links.py <dist-dir> [--base /]

For every `href`/`src` in every HTML file that points inside the site
(absolute path or relative, no scheme), the target file must exist
(`x/` -> `x/index.html`, `x` -> `x`, `x.html` or `x/index.html`), and a
`#fragment` must match an `id` (or `name`) in the target page. External
links (with a scheme or `//`) are counted, never fetched: this script makes
no network access. Exit 0 when every internal link resolves, 1 otherwise,
2 on usage errors. Output names the page and the broken link only.
"""
import html.parser
import os
import sys
import urllib.parse


class Page(html.parser.HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links = []
        self.ids = set()

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        for k in ("id", "name"):
            if a.get(k):
                self.ids.add(a[k])
        for k in ("href", "src"):
            v = a.get(k)
            if v is not None and not (tag == "link" and a.get("rel") in ("preconnect", "dns-prefetch")):
                self.links.append(v)


def parse(path, cache):
    if path not in cache:
        p = Page()
        with open(path, encoding="utf-8", errors="replace") as f:
            p.feed(f.read())
        cache[path] = p
    return cache[path]


def resolve(dist, page_rel, url, base):
    u = urllib.parse.urlsplit(url)
    path = urllib.parse.unquote(u.path)
    if path == "":
        target = page_rel
    elif path.startswith("/"):
        if not path.startswith(base):
            return None, u.fragment
        target = path[len(base):]
    else:
        target = os.path.normpath(os.path.join(os.path.dirname(page_rel), path))
    cands = []
    full = os.path.join(dist, target)
    if target.endswith("/") or target == "":
        cands.append(os.path.join(full, "index.html"))
    else:
        cands += [full, full + ".html", os.path.join(full, "index.html")]
    for c in cands:
        if os.path.isfile(c):
            return c, u.fragment
    return None, u.fragment


def main(argv):
    if len(argv) < 2 or argv[1] in ("-h", "--help"):
        print(__doc__)
        return 2
    dist = os.path.abspath(argv[1])
    base = "/"
    if "--base" in argv:
        base = argv[argv.index("--base") + 1]
        if not base.endswith("/"):
            base += "/"
    if not os.path.isdir(dist):
        print("not a directory", file=sys.stderr)
        return 2
    cache = {}
    pages = external = internal = 0
    broken = []
    for root, _dirs, files in os.walk(dist):
        for name in sorted(files):
            if not name.endswith(".html"):
                continue
            pages += 1
            full = os.path.join(root, name)
            rel = os.path.relpath(full, dist)
            for url in parse(full, cache).links:
                if url.startswith(("mailto:", "tel:", "data:", "javascript:")):
                    continue
                sp = urllib.parse.urlsplit(url)
                if sp.scheme or url.startswith("//"):
                    external += 1
                    continue
                internal += 1
                target, frag = resolve(dist, rel, url, base)
                if target is None:
                    broken.append((rel, url, "missing target"))
                    continue
                if frag and target.endswith(".html"):
                    if urllib.parse.unquote(frag) not in parse(target, cache).ids:
                        broken.append((rel, url, "missing anchor"))
    for rel, url, why in broken:
        print(f"BROKEN {why}: {rel} -> {url}")
    print(f"pages {pages}; internal links {internal}; external links {external} (not fetched); broken {len(broken)}")
    return 1 if broken else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
