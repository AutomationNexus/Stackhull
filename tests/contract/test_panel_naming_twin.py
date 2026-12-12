"""The panel keeps its own copies of the names; they must equal the package's, so the two sides cannot drift."""

from __future__ import annotations

import re
from pathlib import Path

from stackhull.core import naming

NAMING_TS = Path(__file__).resolve().parents[2] / "frontend" / "src" / "lib" / "naming.ts"

# A single-quoted string, or a template literal whose substitutions are names already read.
_STRING = re.compile(r"^'([^']*)'$")
_TEMPLATE = re.compile(r"^`([^`]*)`$")
_SUBST = re.compile(r"\$\{([A-Z][A-Z0-9_]*)\}")


def _value(expr: str, seen: dict[str, str]) -> str:
    expr = expr.strip()
    if m := _STRING.match(expr):
        return m.group(1)
    if m := _TEMPLATE.match(expr):
        return _SUBST.sub(lambda s: seen[s.group(1)], m.group(1))
    if expr in seen:
        return seen[expr]
    raise AssertionError(f"naming.ts: cannot read the value of {expr!r}")


def _constants(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for m in re.finditer(r"(?m)^export const ([A-Z][A-Z0-9_]*) = (.+)$", text):
        name, expr = m.group(1), m.group(2)
        if expr.strip().startswith("{"):
            continue  # the STORAGE object, read below
        out[name] = _value(expr, out)
    return out


def _storage(text: str, seen: dict[str, str]) -> dict[str, str]:
    block = re.search(r"export const STORAGE = \{\n(.*?)\n\} as const", text, re.S)
    assert block, "naming.ts exports a STORAGE object"
    out: dict[str, str] = {}
    for line in block.group(1).splitlines():
        if m := re.match(r"\s*(\w+): (.+?),?$", line):
            out[m.group(1)] = _value(m.group(2), seen)
    return out


def test_the_panel_and_the_package_share_every_name():
    text = NAMING_TS.read_text(encoding="utf-8")
    consts = _constants(text)
    assert set(consts) == {"TAG", "PREFIX", "CSRF_COOKIE", "SIGNIN_PRODUCT", "DNS_OWNER"}
    assert consts["TAG"] == naming.TAG
    assert consts["PREFIX"] == naming.PREFIX
    assert consts["CSRF_COOKIE"] == naming.COOKIE_CSRF
    assert consts["SIGNIN_PRODUCT"] == naming.SIGNIN_PRODUCT
    assert consts["DNS_OWNER"] == naming.DNS_OWNER

    storage = _storage(text, consts)
    assert set(storage) == {"theme", "nav", "appsView"}
    assert storage["theme"] == f"{naming.TAG}.theme"
    assert storage["nav"] == f"{naming.TAG}.nav"
    assert storage["appsView"] == f"{naming.TAG}.dashboard.apps-view"
