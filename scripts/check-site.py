#!/usr/bin/env python3
"""Checks the static website in site/ (no network, standard library only).

- every local link, image, stylesheet, icon and CSS url() points to a file that exists; links to pages use clean
  URLs (/how-it-works is site/how-it-works.html, / is site/index.html), the way Cloudflare Pages serves them
- every #anchor points to an id on the page it names, also across pages (/docs#commands)
- every page has the same header navigation and footer, and marks its own nav item as the current page
- every image has alt text and width/height (no layout shift); no inline style attributes (the CSP forbids them)
- no scripts, no inline event handlers, no plain-http links (the CSP in site/_headers allows none)
- the stylesheet's file name carries a fingerprint of its content (styles-....css) and every page links to that name, so a
  browser never mixes a new page with an older stylesheet; after changing the styles, run this with --rename-styles
- external links go only to the hosts listed below
- a page's canonical address is its own address on costorah.com (the older personal.costorah.com shows the same pages)
"""
import hashlib
import pathlib
import re
import sys
from html.parser import HTMLParser
from urllib.parse import urlparse

SITE = pathlib.Path(__file__).resolve().parent.parent / "site"
ALLOWED_HOSTS = {"app.costorah.com", "github.com", "x.com",
                 "www.usenix.org", "arstechnica.com"}  # the sources of two facts on Home
HOME = "https://costorah.com/"
# pages every visitor should be able to reach from the header
NAV_PAGES = ["/how-it-works", "/technology", "/follow-a-session", "/security", "/install", "/plans", "/docs"]

RENAME_HINT = "run python3 scripts/check-site.py --rename-styles"

problems = []

styles = sorted(SITE.glob("styles*.css"))
if len(styles) != 1:
    sys.exit(f"site check: expected one stylesheet, found {[f.name for f in styles]}")
fingerprint = hashlib.sha256(styles[0].read_bytes().replace(b"\r\n", b"\n")).hexdigest()[:10]
styles_name = f"styles-{fingerprint}.css"
if "--rename-styles" in sys.argv[1:]:
    styles = [styles[0].rename(SITE / styles_name)]
    for page in SITE.glob("*.html"):
        old = page.read_bytes()
        new = re.sub(rb'href="/styles[^"]*\.css[^"]*"', f'href="/{styles_name}"'.encode(), old)
        if new != old:
            page.write_bytes(new)


class Page(HTMLParser):
    def __init__(self, name):
        super().__init__()
        self.name = name
        self.ids, self.refs = set(), []
        self.stack = []  # open header/nav/footer elements
        self.nav, self.footer, self.current = [], [], []
        self.canonical = 0

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag in ("header", "nav", "footer"):
            self.stack.append(tag)
        if "id" in a:
            if a["id"] in self.ids:
                problems.append(f"{self.name}: id {a['id']} is used twice")
            self.ids.add(a["id"])
        if tag == "script":
            problems.append(f"{self.name}: a <script> tag: the site is meant to need no JavaScript")
        if "style" in a:
            problems.append(f"{self.name}: inline style attribute on <{tag}> (the CSP blocks it)")
        for name in a:
            if name.startswith("on"):
                problems.append(f"{self.name}: inline event handler {name} on <{tag}>")
        if tag == "img":
            if a.get("alt") is None:
                problems.append(f"{self.name}: <img src={a.get('src')}> has no alt text")
            if not (a.get("width") and a.get("height")):
                problems.append(f"{self.name}: <img src={a.get('src')}> has no width/height")
        if tag == "link" and a.get("rel") == "canonical":
            own = self.name.removesuffix(".html")
            want = HOME + ("" if own == "index" else own)
            if a.get("href") != want:
                problems.append(f"{self.name}: the canonical address is {a.get('href')}, not {want}")
            self.canonical += 1
            return
        for name in ("href", "src"):
            if a.get(name):
                self.refs.append((tag, a[name]))
        if tag == "a" and a.get("href"):
            if "nav" in self.stack:
                self.nav.append(a["href"])
                if a.get("aria-current") == "page":
                    self.current.append(a["href"])
            if "footer" in self.stack:
                self.footer.append(a["href"])

    def handle_endtag(self, tag):
        if tag in ("header", "nav", "footer") and tag in self.stack:
            while self.stack and self.stack.pop() != tag:
                pass


def page_file(path):
    """The file Cloudflare Pages serves for a clean URL path, or None."""
    if path in ("", "/"):
        return SITE / "index.html"
    rel = path.lstrip("/")
    for cand in (SITE / rel, SITE / f"{rel}.html", SITE / rel / "index.html"):
        if cand.is_file():
            return cand
    return None


def check_ref(page, ref):
    u = urlparse(ref)
    if u.scheme == "http":
        problems.append(f"{page.name}: plain-http link {ref}")
        return
    if u.scheme == "https":
        if u.hostname not in ALLOWED_HOSTS:
            problems.append(f"{page.name}: link to a host that is not allowed: {ref}")
        return
    if u.scheme:
        problems.append(f"{page.name}: unexpected link scheme {ref}")
        return
    if not u.path:  # "#anchor" on this page
        if u.fragment and u.fragment not in page.ids:
            problems.append(f"{page.name}: anchor #{u.fragment} has no matching id")
        return
    if not u.path.startswith("/"):
        problems.append(f"{page.name}: relative link {ref}; use a path from the site root so it works on every page")
        return
    if ".." in u.path.split("/"):
        problems.append(f"{page.name}: {ref} points outside site/")
        return
    target = page_file(u.path)
    if target is None:
        problems.append(f"{page.name}: {ref} does not exist")
        return
    if target.suffix == ".html" and u.path.endswith(".html"):
        problems.append(f"{page.name}: {ref} links to a .html file; use the clean URL {u.path[:-5]}")
    if u.fragment:
        other = pages.get(target.name)
        if other is None or u.fragment not in other.ids:
            problems.append(f"{page.name}: {ref} has no matching id on {target.name}")


pages = {}
for html in sorted(SITE.glob("*.html")):
    p = Page(html.name)
    p.feed(html.read_text(encoding="utf-8"))
    pages[html.name] = p

for p in pages.values():
    for _tag, ref in p.refs:
        check_ref(p, ref)

# Browsers keep the stylesheet for hours. Its fingerprint is in the file name, not after a "?": while a new version is
# going live, an older copy of the site answers "?v=new" with the old styles, and the browser would keep those.
for p in pages.values():
    sheets = [ref for tag, ref in p.refs if tag == "link" and urlparse(ref).path.endswith(".css")]
    if sheets != [f"/{styles_name}"]:
        problems.append(f"{p.name}: links to {sheets}, expected /{styles_name}; {RENAME_HINT}")
if [f.name for f in styles] != [styles_name]:
    problems.append(f"stylesheets are {[f.name for f in styles]}, expected only {styles_name}; {RENAME_HINT}")

# the same header navigation and footer everywhere
if "index.html" in pages:
    home = pages["index.html"]
    if home.nav != NAV_PAGES:
        problems.append(f"index.html: header navigation is {home.nav}, expected {NAV_PAGES}")
    for p in pages.values():
        if p.nav != home.nav:
            problems.append(f"{p.name}: header navigation differs from index.html")
        if p.footer != home.footer:
            problems.append(f"{p.name}: footer differs from index.html")
        own = "/" + p.name[:-5]
        if own in NAV_PAGES and p.current != [own]:
            problems.append(f"{p.name}: its own nav item should be marked aria-current=page")
        if own not in NAV_PAGES and p.current:
            problems.append(f"{p.name}: marks {p.current} as the current page")
    for path in NAV_PAGES:
        if page_file(path) is None:
            problems.append(f"navigation links to {path}, which does not exist")

for css in sorted(SITE.glob("*.css")):
    for ref in re.findall(r"url\(\s*['\"]?([^'\")]+)", css.read_text(encoding="utf-8")):
        if not ref.startswith("data:") and not (SITE / ref).exists():
            problems.append(f"{css.name}: url({ref}) does not exist")

for required, why in (("index.html", "the home page"), ("404.html", "the page for unknown addresses"),
                      ("_headers", "security headers for Cloudflare Pages")):
    if not (SITE / required).exists():
        problems.append(f"site/{required} is missing ({why})")

for p in problems:
    print("site check:", p)
print(f"site check: {len(pages)} page(s), {len(problems)} problem(s)")
sys.exit(1 if problems else 0)
