"""The panel draws a kind-specific icon for every kind the server can put on the attention list."""

from __future__ import annotations

import ast
import importlib
import re
from pathlib import Path

from stackhull.lifecycle import attention

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "src"
MODEL = ROOT / "frontend" / "src" / "pages" / "attention" / "model.ts"
ATTENTION = "stackhull.lifecycle.attention"


def _module_name(path: Path) -> str:
    parts = path.relative_to(SRC).with_suffix("").parts
    return ".".join(parts[:-1] if parts[-1] == "__init__" else parts)


def _names_for(tree: ast.Module, module: str) -> tuple[set[str], dict[str, str]]:
    """How ``module`` refers to the attention module, and which bare names stand for ``register`` and ``Item``.

    A plain ``import stackhull.lifecycle.attention`` is recorded as the dotted name itself.
    """
    modules: set[str] = set()
    bare: dict[str, str] = {}
    if module == ATTENTION:
        bare.update(register="register", Item="Item")
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                if a.name == ATTENTION:
                    modules.add(a.asname or ATTENTION)
        elif isinstance(node, ast.ImportFrom) and node.module == "stackhull.lifecycle":
            modules.update(a.asname or a.name for a in node.names if a.name == "attention")
        elif isinstance(node, ast.ImportFrom) and node.module == ATTENTION:
            bare.update({a.asname or a.name: a.name for a in node.names if a.name in ("register", "Item")})
    return modules, bare


def _called(call: ast.Call, modules: set[str], bare: dict[str, str]) -> str | None:
    f = call.func
    if isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name) and f.value.id in modules:
        return f.attr if f.attr in ("register", "Item") else None
    if isinstance(f, ast.Attribute) and isinstance(f.value, ast.Attribute) and f.attr in ("register", "Item"):
        return f.attr if ast.unparse(f.value) == ATTENTION else None
    return bare.get(f.id) if isinstance(f, ast.Name) else None


def _literal(call: ast.Call, position: int, keyword: str) -> str | None:
    node = call.args[position] if len(call.args) > position else None
    node = next((k.value for k in call.keywords if k.arg == keyword), node)
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def _server_kinds() -> set[str]:
    """Every registered source name and every literal item kind, read from the source and from the live registry.

    The source is parsed rather than searched, so an aliased or bare import, a call inside a function and a
    commented-out line are all read for what they are. Every module that registers is imported as well, so a
    source registered in a loop is in ``attention._SOURCES``.
    """
    kinds: set[str] = {"source.error"}  # ``collect`` adds this one itself
    registering: set[str] = set()
    for path in sorted((SRC / "stackhull").rglob("*.py")):
        module = _module_name(path)
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        modules, bare = _names_for(tree, module)
        if not modules and not bare:
            continue
        registers = False
        for call in (n for n in ast.walk(tree) if isinstance(n, ast.Call)):
            what = _called(call, modules, bare)
            if what == "register":
                registers = True
                kinds.add(_literal(call, 0, "name") or "")
            elif what == "Item":
                kind = _literal(call, 1, "kind")
                assert kind, f"{path.relative_to(ROOT)}:{call.lineno} builds an attention item whose kind is not a literal"
                kinds.add(kind)
        if registers:
            registering.add(module)
            importlib.import_module(module)
    kinds.discard("")
    # Only sources the scanned modules registered: another test may have left a stand-in in the registry.
    return kinds | {name for name, fn in attention._SOURCES.items() if fn.__module__ in registering}


def _panel_kinds() -> list[str]:
    text = re.sub(r"//[^\n]*", "", MODEL.read_text(encoding="utf-8"))  # a commented-out entry is no icon
    table = re.search(r"KIND_ICONS\b[^=]*=\s*new Map<[^>]*>\(\[(.*?)\]\)", text, re.DOTALL)
    assert table, f"the kind-to-icon table is not where this test looks for it in {MODEL.relative_to(ROOT)}"
    return re.findall(r"\[\s*'([^']+)'\s*,", table.group(1))


def test_every_attention_kind_the_server_can_send_has_a_panel_icon():
    server = _server_kinds()
    assert "exposure.rolled_back" in server, "the source scan missed a kind registered outside the attention module"
    panel = set(_panel_kinds())
    assert panel, "no kinds were read from the panel's icon table"
    missing = sorted(server - panel)
    assert not missing, f"attention kinds the server sends with no icon in {MODEL.relative_to(ROOT)}: {missing}"


def test_the_panel_icon_table_names_each_kind_once():
    # A JavaScript Map keeps the last of two entries for one key, so a repeated kind silently changes its icon.
    kinds = _panel_kinds()
    repeated = sorted({k for k in kinds if kinds.count(k) > 1})
    assert not repeated, f"kinds listed more than once in {MODEL.relative_to(ROOT)}: {repeated}"
