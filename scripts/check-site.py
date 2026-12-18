#!/usr/bin/env python3
"""Checks the static website in site/ (no network, standard library only).

- every local link, image, stylesheet, icon and CSS url() points to a file that exists
- every #anchor points to an id on the page
- every image has alt text and width/height (no layout shift)
- no scripts, no inline event handlers, no plain-http links (the CSP in site/_headers allows none)
- external links go only to the hosts listed below
"""
import pathlib
import re
import sys
from html.parser import HTMLParser
from urllib.parse import urlparse

SITE = pathlib.Path(__file__).resolve().parent.parent / "site"
ALLOWED_HOSTS = {"app.costorah.com", "costorah.com", "github.com"}

problems = []


class Page(HTMLParser):
    def __init__(self):
        super().__init__()
        self.ids, self.anchors, self.refs = set(), [], []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if "id" in a:
            self.ids.add(a["id"])
        if tag == "script":
            problems.append("a <script> tag: the page is meant to need no JavaScript")
        for name in a:
            if name.startswith("on"):
                problems.append(f"inline event handler {name} on <{tag}>")
        if tag == "img":
            if not (a.get("alt") is not None):
                problems.append(f"<img src={a.get('src')}> has no alt text")
            if not (a.get("width") and a.get("height")):
                problems.append(f"<img src={a.get('src')}> has no width/height")
        for name in ("href", "src"):
            if a.get(name):
                self.refs.append((tag, a[name]))


def check_ref(page, tag, ref):
    if ref.startswith("#"):
        if ref != "#" and ref[1:] not in page.ids:
            problems.append(f"{page_name}: anchor {ref} has no matching id")
        return
    u = urlparse(ref)
    if u.scheme == "http":
        problems.append(f"{page_name}: plain-http link {ref}")
    elif u.scheme == "https":
        if u.hostname not in ALLOWED_HOSTS:
            problems.append(f"{page_name}: link to a host that is not allowed: {ref}")
    elif u.scheme:
        problems.append(f"{page_name}: unexpected link scheme {ref}")
    else:
        target = (SITE / u.path).resolve()
        if SITE.resolve() not in target.parents and target != SITE.resolve():
            problems.append(f"{page_name}: {ref} points outside site/")
        elif not target.exists():
            problems.append(f"{page_name}: {ref} does not exist")


for html in sorted(SITE.glob("*.html")):
    page_name = html.name
    page = Page()
    page.feed(html.read_text(encoding="utf-8"))
    for tag, ref in page.refs:
        check_ref(page, tag, ref)

for css in sorted(SITE.glob("*.css")):
    for ref in re.findall(r"url\(\s*['\"]?([^'\")]+)", css.read_text(encoding="utf-8")):
        if not ref.startswith("data:") and not (SITE / ref).exists():
            problems.append(f"{css.name}: url({ref}) does not exist")

if not (SITE / "index.html").exists():
    problems.append("site/index.html is missing")
if not (SITE / "_headers").exists():
    problems.append("site/_headers is missing (security headers for Cloudflare Pages)")

for p in problems:
    print("site check:", p)
print(f"site check: {len(problems)} problem(s)")
sys.exit(1 if problems else 0)
