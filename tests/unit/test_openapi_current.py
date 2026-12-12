"""The committed OpenAPI schema matches the live app."""

from __future__ import annotations

import json

from stackhull.api import openapi
from stackhull.api.app import api_routes


def test_schema_json_is_current():
    assert openapi.SCHEMA_PATH.read_text(encoding="utf-8") == openapi.render(), (
        f"schema.json is stale; run: {openapi.FIX}"
    )


def test_check_exits_0_when_current_and_1_when_stale(tmp_path, monkeypatch, capsys):
    assert openapi.main(["--check"]) == 0
    stale = tmp_path / "schema.json"
    stale.write_text("{}\n", encoding="utf-8")
    monkeypatch.setattr(openapi, "SCHEMA_PATH", stale)
    assert openapi.main(["--check"]) == 1
    assert openapi.FIX in capsys.readouterr().err
    assert openapi.main(["--write"]) == 0  # fixes it
    assert openapi.main(["--check"]) == 0
    assert stale.read_bytes().endswith(b"}\n") and b"\r" not in stale.read_bytes()


def test_a_missing_file_is_stale(tmp_path, monkeypatch):
    monkeypatch.setattr(openapi, "SCHEMA_PATH", tmp_path / "absent.json")
    assert openapi.main(["--check"]) == 1


def test_the_schema_does_not_depend_on_the_package_version(monkeypatch):
    # A promote bumps pyproject.toml; the committed schema must stay current anyway.
    import stackhull.api.app as app_mod

    before = openapi.render()
    monkeypatch.setattr(app_mod, "__version__", "9.9.9", raising=False)
    assert openapi.render() == before
    assert json.loads(before)["info"]["version"] == openapi.SCHEMA_VERSION


def test_every_api_route_is_in_the_schema():
    paths = json.loads(openapi.render())["paths"]
    for route in api_routes():
        assert route.path in paths, route.path
