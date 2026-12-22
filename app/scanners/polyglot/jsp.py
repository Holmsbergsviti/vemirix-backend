"""
JSP pages as Java.

A JSP page is Java in disguise: `<% ... %>` scriptlets are method bodies and
`<%= expr %>` is `out.print(expr)`. Old Java web apps keep most of their logic
there -- request parameters read, SQL built, commands run -- so a scanner that
reads only `.java` files sees the servlets and misses the pages.

`as_java` keeps the code and blanks everything else (markup, directives,
comments) to spaces, line for line, so findings point at the page's own line
numbers and the Java rules and taint tracking apply unchanged.
"""
from __future__ import annotations

import re

EXTENSIONS = frozenset({".jsp", ".jspf"})

_TAG = re.compile(r"<%(--|@|!|=)?(.*?)(--)?%>", re.S)


def _blank(text: str) -> str:
    return re.sub(r"[^\n]", " ", text)


def as_java(text: str) -> str:
    out: list[str] = []
    pos = 0
    for m in _TAG.finditer(text):
        out.append(_blank(text[pos:m.start()]))
        kind, body = m.group(1), m.group(2)
        if kind in ("--", "@"):
            out.append(_blank(m.group(0)))       # comment or directive
        elif kind == "=":
            # `<%= name %>` prints the value into the page unescaped.
            expr = " ".join(body.split()).rstrip(";")
            out.append(f"out.print({expr});" + "\n" * body.count("\n"))
        else:
            out.append("  " + (" " if kind else "") + body + "  ")  # scriptlet or declaration
        pos = m.end()
    out.append(_blank(text[pos:]))
    return "".join(out)
