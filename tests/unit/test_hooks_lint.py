"""Hooks may import only the allowlist: stdlib names, the lifecycle hook API and the naming module."""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
ALLOWED = {
    "json", "re", "base64", "hashlib", "hmac", "secrets", "xml.etree.ElementTree", "configparser",
    "dataclasses", "typing", "datetime", "__future__", "stackhull.lifecycle.hooks", "stackhull.core.naming",
}  # fmt: skip


def violations(path: Path) -> list[str]:
    """Return the forbidden imports of one ``hooks.py``."""
    found = []
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            names = [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom):
            names = [("." * node.level) + (node.module or "")]
            if names[0] == "stackhull.core":
                # ``from stackhull.core import naming`` names the submodule in the imported symbol, not in
                # ``node.module``; check the expanded name so both spellings meet the same allowlist.
                names = [f"stackhull.core.{alias.name}" for alias in node.names]
        else:
            continue
        sibling = f"stackhull.apps.{path.parent.name}"  # the app's own helper module, e.g. profilarr/pcd.py
        found += [n for n in names if n not in ALLOWED and not n.startswith("stackhull.links.")
                  and n != sibling and not n.startswith(sibling + ".")]
    return found


def bundled():
    return sorted((ROOT / "src" / "stackhull" / "apps").glob("*/hooks.py")) + sorted(
        (ROOT / "tests" / "fixtures" / "apps").glob("hookdemo/hooks.py")
    )


@pytest.mark.parametrize("path", bundled() or [None], ids=lambda p: p.parent.name if p else "none")
def test_hooks_import_no_forbidden_modules(path):
    if path is None:
        pytest.skip("no bundled hooks.py yet")
    assert violations(path) == []


def test_badhooks_fixture_fails_the_lint():
    assert violations(ROOT / "tests" / "fixtures" / "apps" / "badhooks" / "hooks.py") == ["subprocess"]


@pytest.mark.parametrize("source, expected", [
    ("from stackhull.core import naming\n", []),
    ("import stackhull.core.naming\n", []),
    ("from stackhull.core import paths\n", ["stackhull.core.paths"]),
    ("from stackhull.core import naming, paths\n", ["stackhull.core.paths"]),
])
def test_core_submodule_imports_are_checked_by_their_expanded_name(tmp_path, source, expected):
    """``from stackhull.core import naming`` imports the submodule, so the allowlist must see the submodule."""
    hooks = tmp_path / "apps" / "demo" / "hooks.py"
    hooks.parent.mkdir(parents=True)
    hooks.write_text(source, encoding="utf-8")
    assert violations(hooks) == expected
