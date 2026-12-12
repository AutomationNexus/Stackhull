"""The third-party notices file exists, names every runtime npm dependency and is packaged."""

from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
_NAME_CHAR = r"A-Za-z0-9_/@-"


def _names_package(text: str, dep: str) -> bool:
    """True when ``dep`` appears as a whole package name, so ``react`` does not match ``react-router``."""
    return re.search(rf"(?<![{_NAME_CHAR}]){re.escape(dep)}(?![{_NAME_CHAR}])", text) is not None


def test_notices_name_every_runtime_dependency_and_licence():
    text = (ROOT / "NOTICES").read_text(encoding="utf-8")
    deps = json.loads((ROOT / "frontend" / "package.json").read_text(encoding="utf-8"))["dependencies"]
    missing = [d for d in deps if not _names_package(text, d)]
    assert not missing, missing
    for needle in ("SIL Open Font License", "ISC License", "Apache License 2.0", "MIT License", "Lucide"):
        assert needle in text


def test_notices_travel_in_the_wheel_metadata_and_the_sdist():
    cfg = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert "NOTICES" in cfg["project"]["license-files"]
    assert "NOTICES" in cfg["tool"]["hatch"]["build"]["targets"]["sdist"]["include"]
