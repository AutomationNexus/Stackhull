"""Every bundled icon is listed in ``ICONS.md`` with its source, and no SVG can run script or load anything."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

APPS = Path(__file__).resolve().parents[2] / "src" / "stackhull" / "apps"
ICONS = sorted(p for p in APPS.glob("*/icon.*") if p.suffix in {".svg", ".png"})
LIST = (APPS / "ICONS.md").read_text(encoding="utf-8")


def test_there_are_bundled_icons():
    assert len(ICONS) >= 10


@pytest.mark.parametrize("path", ICONS, ids=lambda p: p.parent.name)
def test_an_icon_is_listed_with_a_source_and_is_small(path):
    rel = f"{path.parent.name}/{path.name}"
    rows = [ln for ln in LIST.splitlines() if ln.startswith("|") and f" {rel} " in ln]
    assert len(rows) == 1 and "https://" in rows[0], rel
    assert path.stat().st_size < 256 * 1024


ELEMENTS = {"svg", "g", "path", "circle", "ellipse", "rect", "line", "polyline", "polygon", "defs", "linearGradient",
            "radialGradient", "stop", "clipPath", "mask", "use", "title", "desc", "symbol"}  # fmt: skip
ATTRS = {
    "id", "d", "x", "y", "x1", "y1", "x2", "y2", "cx", "cy", "r", "rx", "ry", "fx", "fy", "width", "height", "points",
    "transform", "viewBox", "preserveAspectRatio", "version", "fill", "fill-rule", "clip-rule", "fill-opacity", "stroke",
    "stroke-width", "stroke-opacity", "stroke-miterlimit", "stroke-linecap", "stroke-linejoin", "stroke-dasharray",
    "stop-color", "stop-opacity", "opacity", "offset", "gradientUnits", "gradientTransform", "spreadMethod", "clip-path",
    "clipPathUnits", "mask", "maskUnits", "href", "xmlns", "xmlns:xlink",
}  # fmt: skip
XLINK = "{http://www.w3.org/1999/xlink}href"
SPACE = "{http://www.w3.org/XML/1998/namespace}space"


@pytest.mark.parametrize("path", [p for p in ICONS if p.suffix == ".svg"], ids=lambda p: p.parent.name)
def test_an_svg_parses_and_uses_only_allowlisted_shapes_and_attributes(path):
    _check(path)


def _check(path):
    text = path.read_text(encoding="utf-8")
    assert not re.search(r"<!DOCTYPE|<!ENTITY", text, re.I)  # refuse before any parser expands anything
    assert "data:" not in text.lower()
    root = ET.fromstring(text)
    assert root.tag == "{http://www.w3.org/2000/svg}svg"
    for el in root.iter():
        tag = el.tag.split("}")[-1]
        assert el.tag.startswith("{http://www.w3.org/2000/svg}") and tag in ELEMENTS, f"{path.parent.name}: <{tag}>"
        for name, val in el.attrib.items():
            assert name in ATTRS or name in {XLINK, SPACE}, f"{path.parent.name}: {tag}@{name}"
            if name in {"href", XLINK}:
                assert val.startswith("#"), f"{path.parent.name}: href {val}"
            for ref in re.findall(r"url\(\s*([^)]*)\)", val):
                assert re.match(r"""["']?#""", ref.strip()), f"{path.parent.name}: url({ref})"


@pytest.mark.parametrize(
    "bad",
    [
        '<svg xmlns="http://www.w3.org/2000/svg"><style>a{}</style></svg>',
        '<svg xmlns="http://www.w3.org/2000/svg"><rect style="fill:red"/></svg>',
        '<svg xmlns="http://www.w3.org/2000/svg"><script/></svg>',
        '<svg xmlns="http://www.w3.org/2000/svg"><rect onload="x()"/></svg>',
        '<svg xmlns="http://www.w3.org/2000/svg"><use href="https://x/y.svg#a"/></svg>',
        '<svg xmlns="http://www.w3.org/2000/svg"><rect fill="url(https://x/y)"/></svg>',
        '<svg xmlns="http://www.w3.org/2000/svg"><animate/></svg>',
    ],
)
def test_the_allowlist_would_refuse_these(bad, tmp_path):
    f = tmp_path / "icon.svg"
    f.write_text(bad, encoding="utf-8")
    with pytest.raises(AssertionError):
        _check(f)


def test_the_list_names_no_missing_file():
    for ln in LIST.splitlines():
        m = re.match(r"\| (\S+) \| (\S+/icon\.\w+) \|", ln)
        if m:
            assert (APPS / m.group(2)).is_file(), m.group(2)
