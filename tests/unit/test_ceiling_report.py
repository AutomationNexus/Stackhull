"""Tests for ``tools/ceiling_report.py``: offline, fixture registry data.

The logic tests use a duck-typed fake registry, so they never depend on the
catalog. One integration test calls the real ``Registry.load()``: it reads only
the packaged ``app.yml`` files (no Docker, no host state, no network), which is
why the real bundled manifests are the fixture there.
"""

from __future__ import annotations

import importlib.util
import json
import shutil
import sys
import tomllib
from pathlib import Path
from types import SimpleNamespace

from stackhull.apps.registry import Registry

ROOT = Path(__file__).resolve().parents[2]
TOOL = ROOT / "tools" / "ceiling_report.py"


def _load_tool():
    spec = importlib.util.spec_from_file_location("ceiling_report_under_test", TOOL)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # dataclasses resolve the class's module through sys.modules
    spec.loader.exec_module(module)
    return module


ceiling_report = _load_tool()


def _update(*, ceiling=None, exempt=None, scheme="semver", series=r"^v?\d+\.\d+\.\d+$",
            blocks=(), release_notes=None, notes=None):
    return SimpleNamespace(
        scheme=scheme,
        series=series,
        ceiling=ceiling,
        ceiling_exempt=exempt,
        blocks=[SimpleNamespace(from_below=bound) for bound in blocks],
        release_notes=release_notes,
        notes=notes,
    )


def _container(tag, update):
    return SimpleNamespace(tag=tag, update=update)


def _manifest(app_id, containers, *, generation=0):
    return SimpleNamespace(id=app_id, generation=generation, all_containers=containers)


class FakeRegistry:
    """The three registry methods the report uses; generations as ``{app: {N: manifest}}``."""

    def __init__(self, manifests, generations=None):
        self._manifests = {manifest.id: manifest for manifest in manifests}
        self._generations = generations or {}

    def all(self):
        return tuple(self._manifests[app_id] for app_id in sorted(self._manifests))

    def generations_of(self, app_id):
        return (0, *sorted(self._generations.get(app_id, {})))

    def get_generation(self, app_id, generation):
        return self._manifests[app_id] if generation == 0 else self._generations[app_id][generation]


def _one_row(container, app_id="alpha"):
    [row] = ceiling_report.report(FakeRegistry([_manifest(app_id, {"main": container})]))
    return row


def test_a_pin_inside_the_ceiling_shows_the_window_up_to_the_block():
    row = _one_row(_container("v1.2.3", _update(ceiling="1.2", blocks=["2.0.0"])))
    assert row.pin == "v1.2.3"
    assert row.ceiling == "1.2"
    assert row.pin_within_ceiling is True
    assert row.untested_window == "above 1.2 and below 2.0.0"


def test_a_pin_above_the_ceiling_is_flagged():
    row = _one_row(_container("v1.3.0", _update(ceiling="1.2")))
    assert row.pin_within_ceiling is False
    assert row.untested_window == "above 1.2"


def test_a_floating_one_part_pin_is_read_from_its_leading_numbers():
    series = r"^(14|\d+\.\d+\.\d+)$"
    row = _one_row(_container("14", _update(ceiling="14", series=series, blocks=["15.0.0"])))
    assert row.pin_within_ceiling is True
    assert row.untested_window == "above 14 and below 15.0.0"


def test_a_bound_that_only_extends_the_ceiling_is_not_an_upper_edge():
    # the engine compares the ceiling's first n parts: 1.2.5 is inside a 1.2 ceiling
    row = _one_row(_container("v1.2.3", _update(ceiling="1.2", blocks=["1.2.5"])))
    assert row.untested_window == "above 1.2"


def test_the_nearest_bound_above_the_ceiling_wins():
    row = _one_row(_container("v1.2.3", _update(ceiling="1.2", blocks=["1.2.5", "2.0.0"])))
    assert row.untested_window == "above 1.2 and below 2.0.0"


def test_an_exempt_container_shows_the_reason_instead_of_a_ceiling():
    row = _one_row(_container("v2.0.0", _update(exempt="rolling browser build")))
    assert row.ceiling is None
    assert row.ceiling_exempt == "rolling browser build"
    assert row.pin_within_ceiling is None
    assert row.untested_window is None


def test_a_container_without_an_update_block_is_not_gated():
    row = _one_row(_container("edge-alpine-slim", None))
    assert row.scheme is None
    assert row.ceiling is None and row.ceiling_exempt is None
    assert row.pin_within_ceiling is None and row.untested_window is None


def test_every_generation_of_an_app_is_reported():
    first = _manifest("alpha", {"main": _container("v1.0.0", _update(ceiling="1.0"))})
    second = _manifest("alpha", {"main": _container("v2.0.0", _update(ceiling="2.0"))}, generation=2)
    rows = ceiling_report.report(FakeRegistry([first], {"alpha": {2: second}}))
    assert [(row.generation, row.pin) for row in rows] == [(0, "v1.0.0"), (2, "v2.0.0")]


def test_the_table_labels_every_column_and_marks_exemptions():
    registry = FakeRegistry([
        _manifest("alpha", {"main": _container("v1.2.3", _update(ceiling="1.2"))}),
        _manifest("browser", {"main": _container("v2.0.0", _update(exempt="rolling build"))}),
    ])
    table = ceiling_report.render_table(ceiling_report.report(registry))
    assert "pin<=ceiling" in table
    assert "exempt: rolling build" in table
    assert "yes" in table


def test_json_carries_the_full_row():
    row = _one_row(_container("v1.2.3", _update(ceiling="1.2", release_notes="https://example.com/releases/tag/v{version}")))
    [data] = json.loads(ceiling_report.render_json([row]))
    assert data["pin_within_ceiling"] is True
    assert data["untested_window"] == "above 1.2"
    assert data["release_notes"] == "https://example.com/releases/tag/v{version}"


def test_main_prints_json_and_exits_zero(capsys):
    registry = FakeRegistry([_manifest("alpha", {"main": _container("v1.2.3", _update(ceiling="1.2"))})])
    assert ceiling_report.main(["--json"], registry=registry) == 0
    [data] = json.loads(capsys.readouterr().out)
    assert data["app"] == "alpha"


def test_an_unloadable_registry_exits_2_with_a_clear_message(tmp_path, capsys):
    broken = tmp_path / "broken"
    broken.mkdir()
    (broken / "app.yml").write_text("id: broken\n", encoding="utf-8")
    assert ceiling_report.main(["--root", str(tmp_path)]) == 2
    assert "cannot load the app registry" in capsys.readouterr().err


def test_root_loads_a_partial_catalog(tmp_path, capsys):
    shutil.copytree(ROOT / "src" / "stackhull" / "apps" / "chrome", tmp_path / "chrome")
    assert ceiling_report.main(["--root", str(tmp_path), "--json"]) == 0
    rows = json.loads(capsys.readouterr().out)
    assert [row["app"] for row in rows] == ["chrome"]
    assert rows[0]["ceiling_exempt"]


def test_the_real_bundled_catalog_is_reported_from_repo_data():
    rows = ceiling_report.report(Registry.load())
    assert rows
    chrome = next(row for row in rows if row.app == "chrome" and row.container == "main")
    assert chrome.ceiling is None and chrome.ceiling_exempt
    for row in rows:  # every container that has an update series is gated by a ceiling or an exemption
        if row.scheme is not None and row.ceiling is None:
            assert row.ceiling_exempt is not None, row


def test_the_tool_stays_outside_the_package():
    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    build = pyproject["tool"]["hatch"]["build"]
    assert build["targets"]["wheel"]["packages"] == ["src/stackhull"]
    assert "tools" not in [entry.rstrip("/") for entry in build["targets"]["sdist"]["include"]]
    imported = [path for path in (ROOT / "src").rglob("*.py")
                if "ceiling_report" in path.read_text(encoding="utf-8")]
    assert imported == []
