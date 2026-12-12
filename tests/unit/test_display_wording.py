"""Operator-facing text names the product StackHull and the predecessor by its package line only.

The predecessor is the ``cognitivesystems`` package's 1.x line, so display text never applies this
product's name and a version to it ("StackHull v1 ..."), and the retired two-letter tag never stands
for the product in text a person reads.

Only display surfaces are scanned:

* bundled manifest strings (parsed YAML values: checklist titles, notes, reasons) - a YAML comment is
  not part of a scalar, so comments can never match;
* Python string literals that are not docstrings (docstrings and comments are excluded);
* doc prose and the packaged release notes, outside fenced code blocks;
* panel sources, outside ``//`` and ``/* ... */`` comments (only the two generated API files are
  excluded: they are derived from the backend strings this scan already reads; the other ``api``
  modules are hand-written and scanned).

The product name is written StackHull. The earlier spelling ``Stackhull`` stays only where the value
is written and later matched (ownership markers, record notes, rule markers, the authenticator issuer,
a client identity), where it lands in a rendered app file (changing it would mark installed apps for a
redeploy), or where prose quotes one of those values.

Exact-match marker strings that must keep the tag (the managed-entry ``(CS)`` suffix and the
crossseed block sentinel) or the earlier spelling are listed with a reason each: every one is a parsed
or rendered value, not prose. Allow-listed substrings are removed before the check, so a new prose tag
or spelling on the same line still fails.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterator
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
PKG = ROOT / "src" / "stackhull"
APPS = PKG / "apps"
DOCS = ROOT / "docs"
PANEL = ROOT / "frontend" / "src"
NOTES = PKG / "updates" / "release_notes.md"

TAG = re.compile(r"(?<![A-Za-z0-9_\-./])CS(?![A-Za-z0-9_\-])")
OLD_NAME = re.compile(r"Stack[hH]ull v1")
OLD_SPELLING = re.compile(r"Stackhull")  # case-sensitive: lowercase ``stackhull`` is the technical name

# (path relative to the repo, substring on the line or in the literal) -> why the tag may stay.
ALLOWED: dict[tuple[str, str], str] = {
    ("README.md", "<Provider> (CS)"): "the managed-entry name suffix shown in servarr UIs; a parsed marker",
    ("docs/apps.md", "`Lidarr (CS)`"): "the same managed-entry name",
    ("docs/apps.md", "`SABnzbd (CS)`"): "the same managed-entry name",
    ("docs/apps.md", "<App> (CS)"): "the same managed-entry name",
    ("docs/capabilities.md", "<Provider> (CS)"): "the same managed-entry name",
    ("src/stackhull/apps/profilarr/hooks.py", "(CS)"): "the managed-entry suffix; an exact-match parse",
    ("src/stackhull/apps/prowlarr/hooks.py", "(CS)"): "the managed-entry suffix; an exact-match parse",
    ("src/stackhull/links/markers.py", "(CS)"): "the one place the managed-entry suffix is written; every read accepts it",
    ("src/stackhull/links/crossseed.py", "CS MANAGED"): "the config.js block sentinel the splitter parses",
    ("src/stackhull/links/servarr.py", "(CS)"): "the managed-entry suffix; an exact-match parse",
    ("src/stackhull/migrate/v1_probes.py", "(CS)"): "the managed-entry suffix; an exact-match parse",
    # the earlier spelling: values another app or record is matched on, and text rendered into app files
    ("src/stackhull/links/markers.py", "Stackhull"): "the spelling ownership markers are written with; read back by name",
    ("src/stackhull/dns/model.py", "managed by Stackhull"): "the DNS record owner note; parsed back to claim a record",
    ("src/stackhull/dns/model.py", "Stackhull"): "the read-both spelling tuple for owner notes",
    ("src/stackhull/dns/lan.py", "! Stackhull-BEGIN lan-rewrites (managed by Stackhull)"):
        "the AdGuard rule block start marker; found again in the user rules",
    ("src/stackhull/dns/lan.py", "! Stackhull-END lan-rewrites"): "the AdGuard rule block end marker",
    ("src/stackhull/core/totp.py", "Stackhull"): "the authenticator issuer; a change orphans enrolled authenticators",
    ("src/stackhull/apps/jellyfin/hooks.py", 'MediaBrowser Client="Stackhull"'): "the client identity Jellyfin keys on",
    ("src/stackhull/apps/jellyfin/app.yml", "API key named Stackhull"): "the exact key name the hook looks up",
    ("src/stackhull/links/homepage.py", "Stackhull"): "the Homepage title, rendered into settings.yaml",
    ("src/stackhull/links/observe.py", "# Managed by Stackhull: rewritten when the link syncs, removed"):
        "header rendered into linked app files",
    ("src/stackhull/links/observe.py", "// Managed by Stackhull: rewritten when the link syncs, reset"):
        "header rendered into the Alloy config",
    ("src/stackhull/links/observe.py", "// only Stackhull's own containers"): "comment rendered into the Alloy config",
    ("src/stackhull/render/port_filter.py", "# Stackhull port filter"): "header of the rendered port filter script",
    ("src/stackhull/core/unit.py", "Description=Stackhull manager"): "the host unit text, compared exactly",
    ("docs/apps.md", "**Stackhull overview**"): "names the rendered Grafana dashboard",
    ("docs/apps.md", "in the folder Stackhull"): "names the rendered Grafana folder",
    ("docs/apps.md", "`Stackhull` under Dashboard > Advanced > API Keys"): "the exact Jellyfin key name",
    ("docs/operator/dns.md", "(`managed by Stackhull [<source>]`)"): "quotes the owner note as written",
    ("docs/operator/dns.md", "spelled either `Stackhull` or `StackHull`"): "says both spellings are read",
    ("docs/operator/dns.md", "`! Stackhull-BEGIN lan-rewrites ...`"): "quotes the AdGuard start marker",
    ("docs/operator/dns.md", "`! Stackhull-END lan-rewrites`"): "quotes the AdGuard end marker",
}

Hit = tuple[str, str, str]  # (path, location, text)


def _allowed(rel: str) -> tuple[str, ...]:
    return tuple(sub for (path, sub) in ALLOWED if path == rel)


def _check(rel: str, where: str, text: str) -> list[Hit]:
    rest = text
    for sub in _allowed(rel):
        rest = rest.replace(sub, "")
    if TAG.search(rest) or OLD_NAME.search(rest) or OLD_SPELLING.search(rest):
        return [(rel, where, " ".join(text.split())[:160])]
    return []


def _scalars(value: object, trail: str) -> Iterator[tuple[str, str]]:
    if isinstance(value, str):
        yield trail, value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield from _scalars(item, f"{trail}.{key}" if trail else str(key))
    elif isinstance(value, list):
        for i, item in enumerate(value):
            yield from _scalars(item, f"{trail}[{i}]")


def manifest_rows() -> list[Hit]:
    rows: list[Hit] = []
    for path in sorted(APPS.glob("*/app*.yml")):
        rel = path.relative_to(ROOT).as_posix()
        for key, value in _scalars(yaml.safe_load(path.read_text(encoding="utf-8")), ""):
            rows += _check(rel, key, value)
    return rows


def _docstrings(tree: ast.Module) -> set[int]:
    ids: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Module | ast.ClassDef | ast.FunctionDef | ast.AsyncFunctionDef):
            body = node.body
            if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant) \
                    and isinstance(body[0].value.value, str):
                ids.add(id(body[0].value))
    return ids


def _python_literals() -> Iterator[tuple[str, int, str]]:
    """Yield ``(module path, line, literal)`` for every string constant that is not a docstring."""
    for path in sorted(PKG.rglob("*.py")):
        rel = path.relative_to(ROOT).as_posix()
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        docs = _docstrings(tree)
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in docs:
                yield rel, node.lineno, node.value


def python_rows() -> list[Hit]:
    rows: list[Hit] = []
    for rel, line, literal in _python_literals():
        match = TAG.search(literal) or OLD_NAME.search(literal) or OLD_SPELLING.search(literal)
        where = str(line + literal[: match.start()].count("\n")) if match else str(line)
        rows += _check(rel, where, literal)
    return rows


def _prose_lines(text: str) -> Iterator[tuple[int, str]]:
    """Yield ``(line number, line)`` outside Markdown fenced code blocks."""
    fenced = False
    for number, line in enumerate(text.splitlines(), 1):
        if line.strip().startswith(("```", "~~~")):
            fenced = not fenced
            continue
        if not fenced:
            yield number, line


def markdown_rows() -> list[Hit]:
    rows: list[Hit] = []
    files = [ROOT / "README.md", NOTES, *sorted(DOCS.rglob("*.md"))]
    for path in files:
        rel = path.relative_to(ROOT).as_posix()
        for number, line in _prose_lines(path.read_text(encoding="utf-8")):
            rows += _check(rel, str(number), line)
    return rows


def _strip_js_comments(text: str) -> Iterator[tuple[int, str]]:
    in_block = False
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw
        if in_block:
            end = line.find("*/")
            if end == -1:
                continue
            line, in_block = line[end + 2:], False
        while True:
            start = line.find("/*")
            if start == -1:
                break
            end = line.find("*/", start + 2)
            if end == -1:
                line, in_block = line[:start], True
                break
            line = line[:start] + line[end + 2:]
        if line.lstrip().startswith("//"):
            continue
        yield number, re.sub(r"(?<=\s)//.*$", "", line)


GENERATED_API_FILES = frozenset({"api/types.ts", "api/schema.json"})  # derived from the backend schema


def _panel_source(path: Path) -> bool:
    """Return True for a panel source the display scan reads: not a test, not one of the generated API files."""
    if path.suffix not in {".ts", ".tsx"} or ".test." in path.name or path.name.endswith(".d.ts"):
        return False
    return path.relative_to(PANEL).as_posix() not in GENERATED_API_FILES


def panel_rows() -> list[Hit]:
    rows: list[Hit] = []
    for path in sorted(PANEL.rglob("*")):
        if not _panel_source(path):
            continue
        rel = path.relative_to(ROOT).as_posix()
        for number, line in _strip_js_comments(path.read_text(encoding="utf-8")):
            rows += _check(rel, str(number), line)
    return rows


def scan() -> list[Hit]:
    return [*manifest_rows(), *python_rows(), *markdown_rows(), *panel_rows()]


def test_no_displayed_text_uses_the_retired_tag_or_the_old_product_name():
    bad = [f"{path}:{where} {text}" for path, where, text in scan()]
    assert not bad, ("display text must say StackHull (not Stackhull) and name the predecessor by its package:\n"
                     + "\n".join(bad))


def test_the_scan_reads_every_display_surface():
    """Guard against a vacuous pass: each surface is really parsed, and a known marker is reached."""
    titles = " ".join(value for _key, value in _scalars(
        yaml.safe_load((APPS / "uptime-kuma" / "app.yml").read_text(encoding="utf-8")), ""))
    assert "Installed page" in titles  # the manifest surface parses its checklist titles
    assert any("(CS)" in literal for _rel, _line, literal in _python_literals())  # the AST surface
    assert any("<Provider> (CS)" in line for _n, line in _prose_lines(
        (ROOT / "README.md").read_text(encoding="utf-8")))  # the doc surface
    assert any("The predecessor (cognitivesystems" in line for _n, line in _strip_js_comments(
        (PANEL / "pages" / "setup" / "Wizard.tsx").read_text(encoding="utf-8")))  # the panel surface
    scanned = {p.relative_to(PANEL).as_posix() for p in PANEL.rglob("*") if _panel_source(p)}
    assert "api/client.ts" in scanned and "api/types.ts" not in scanned  # only the generated files are skipped


def test_the_allow_list_has_reasons_and_still_matches():
    for (rel, sub), why in ALLOWED.items():
        assert why.strip(), (rel, sub)
        assert TAG.search(sub) or OLD_SPELLING.search(sub), (rel, sub)
        text = (ROOT / rel).read_text(encoding="utf-8")
        assert sub in text, f"allow-list entry no longer on the page: {rel}: {sub!r}"
