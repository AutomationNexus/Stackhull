"""Every literal job/activity actor in the package is one ``core.jobs.ACTORS`` accepts.

``jobs.actor`` and ``activity.actor`` are a closed set (``ACTORS`` and the tables' CHECK constraints);
a literal outside it only fails when that call really runs, which a seam-replaced unit test never
does (host B run 2: ``run_backup(..., actor="migration")``). This scans the source instead: every
string passed as an ``actor=`` keyword, every module-level ``ACTOR = "..."`` and every ``actor``
parameter's string default.
"""

from __future__ import annotations

import ast
from pathlib import Path

from stackhull.core.jobs import ACTORS

PKG = Path(__file__).resolve().parents[2] / "src" / "stackhull"  # this checkout's source
# (path relative to the package, literal) -> why it can never reach jobs/activity. Keep it empty.
ALLOWED: dict[tuple[str, str], str] = {}


def _str(node: ast.AST | None) -> str | None:
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def actor_literals(tree: ast.Module) -> list[tuple[int, str, str]]:
    """Return ``(line, form, literal)`` for every actor literal in one module."""
    out = []
    for node in tree.body:  # module-level ACTOR = "..." (and ACTOR: str = "...")
        is_actor = (
            isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "ACTOR" for t in node.targets)
        ) or (isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.target.id == "ACTOR")
        if is_actor and (s := _str(node.value)) is not None:
            out.append((node.lineno, "ACTOR =", s))
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            for kw in node.keywords:
                if kw.arg == "actor" and (s := _str(kw.value)) is not None:
                    out.append((kw.value.lineno, "actor=", s))
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            a = node.args
            pos = [*a.posonlyargs, *a.args]
            pairs = list(zip(pos[len(pos) - len(a.defaults):], a.defaults, strict=False)) + list(
                zip(a.kwonlyargs, a.kw_defaults, strict=False)
            )
            for arg, default in pairs:
                if arg.arg == "actor" and (s := _str(default)) is not None:
                    out.append((default.lineno, "actor default", s))
    return out


def scan() -> list[tuple[str, int, str, str]]:
    found = []
    for path in sorted(PKG.rglob("*.py")):
        rel = path.relative_to(PKG).as_posix()
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        found += [(rel, line, form, s) for line, form, s in actor_literals(tree)]
    return found


def test_every_actor_literal_is_a_valid_job_actor():
    found = scan()
    bad = [f"{rel}:{line} {form} {s!r}" for rel, line, form, s in found
           if s not in ACTORS and (rel, s) not in ALLOWED]  # fmt: skip
    assert not bad, f"actor literals outside core.jobs.ACTORS {ACTORS}: {bad}"


def test_the_scan_sees_every_form():
    """Guard against a vacuous pass: the scan finds the known sites of each form."""
    found = {(rel, form, s) for rel, _, form, s in scan()}
    assert ("migrate/steps/s02_network.py", "ACTOR =", "system") in found
    assert ("migrate/steps/s00_preconditions.py", "actor=", "system") in found
    assert ("backups/run.py", "actor default", "operator") in found
    assert len({rel for rel, _, _ in found}) > 30


def test_the_allow_list_has_reasons_and_is_still_needed():
    found = {(rel, s) for rel, _, _, s in scan()}
    for key, why in ALLOWED.items():
        assert why.strip(), key
        assert key in found, f"stale allow-list entry {key}"


def test_the_scanner_catches_each_form():
    src = (
        'ACTOR = "bot"\n'
        'def f(actor="cli"):\n'
        '    g(actor="migration")\n'
        '    g(actor=ACTOR)\n'
        'h = lambda *, actor="x": 0\n'
    )
    got = sorted((form, s) for _, form, s in actor_literals(ast.parse(src)))
    assert got == [("ACTOR =", "bot"), ("actor default", "cli"), ("actor default", "x"), ("actor=", "migration")]
