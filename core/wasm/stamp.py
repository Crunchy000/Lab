#!/usr/bin/env python3
"""Cache-bust the staged site (GitHub Pages serves everything with
max-age=600, so a browser can mix a new index.html with old modules).

Every relative reference to a .js or .css file gets ?v=<version> (the
commit), and every .wasm and .p3b gets ?v=<hash of its bytes>, so the
large interpreters are fetched again only when they change.

  python3 stamp.py _site <version>
"""
import hashlib
import pathlib
import re
import sys

site, version = pathlib.Path(sys.argv[1]), sys.argv[2][:12]
binv = {p.name: hashlib.sha256(p.read_bytes()).hexdigest()[:12]
        for p in site.iterdir() if p.suffix in (".wasm", ".p3b")}

code = re.compile(r"""(["'])(\./(?:[\w-]+/)*[\w-]+\.(?:js|css))\1""")
page = re.compile(r"""((?:src|href)=")((?!https?:|//)(?:[\w-]+/)*[\w-]+\.(?:js|css))(")""")
binary = re.compile(r"""(["'])([\w-]+\.(?:wasm|p3b))\1""")

for p in list(site.rglob("*.js")) + list(site.glob("*.html")):
    s = p.read_text()
    t = code.sub(lambda m: f"{m[1]}{m[2]}?v={version}{m[1]}", s)
    t = page.sub(lambda m: f"{m[1]}{m[2]}?v={version}{m[3]}", t)
    t = binary.sub(lambda m: f"{m[1]}{m[2]}?v={binv[m[2]]}{m[1]}" if m[2] in binv else m[0], t)
    if t != s:
        p.write_text(t)
        print(f"stamped {p.relative_to(site)}")
