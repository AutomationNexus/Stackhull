"""App icons (naming rule, route headers, size cap, bundled-only) and the 15-minute update schedule."""

from __future__ import annotations

import pytest
from _panel_helpers import install

from stackhull.api.routers import app_settings

SVG = b'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1 1"><rect width="1" height="1"/></svg>'
PNG = b"\x89PNG\r\n\x1a\n" + b"0" * 32


@pytest.fixture
def icons(papi, tmp_path):
    """Point the registry's icon root at a temp tree: ``plain`` has an svg, ``login`` a png."""
    root = tmp_path / "icons"
    (root / "plain").mkdir(parents=True)
    (root / "plain" / "icon.svg").write_bytes(SVG)
    (root / "login").mkdir()
    (root / "login" / "icon.png").write_bytes(PNG)
    papi.rt.registry.icon_root = root
    papi.rt.registry.source_of = lambda app_id: "bundled"  # the fixture apps stand in for bundled ones
    return root


def test_an_svg_icon_is_served_so_it_cannot_run_script(papi, icons):
    r = papi.client().get("/api/apps/plain/icon")
    assert r.status_code == 200 and r.content == SVG
    assert r.headers["content-type"].startswith("image/svg+xml")
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["content-security-policy"] == "default-src 'none'; style-src 'unsafe-inline'"
    assert "max-age" in r.headers["cache-control"]


def test_a_png_icon_has_its_own_content_type(papi, icons):
    r = papi.client().get("/api/apps/login/icon")
    assert r.status_code == 200 and r.content == PNG
    assert r.headers["content-type"] == "image/png" and r.headers["x-content-type-options"] == "nosniff"


def test_missing_unknown_and_oversized_icons_are_404(papi, icons):
    c = papi.client()
    assert c.get("/api/apps/gpuvpn/icon").status_code == 404  # no file
    assert c.get("/api/apps/nope/icon").status_code == 404
    (icons / "plain" / "icon.svg").write_bytes(b"x" * (app_settings.ICON_MAX + 1))
    assert c.get("/api/apps/plain/icon").status_code == 404


def test_the_icon_route_needs_a_session(papi, icons):
    assert papi.client(token=False).get("/api/apps/plain/icon").status_code == 401


def test_a_non_bundled_app_never_serves_an_icon(papi, icons):
    papi.rt.registry.source_of = lambda app_id: "fixture"
    assert papi.client().get("/api/apps/plain/icon").status_code == 404
    assert papi.rt.registry.icon_file("plain") is None


def test_the_apps_payload_says_whether_an_icon_exists(papi, icons):
    install(papi.rt, "plain")
    c = papi.client()
    listed = {a["id"]: a["has_icon"] for a in c.get("/api/apps").json()["apps"]}
    assert listed["plain"] is True and listed["login"] is True and listed["gpuvpn"] is False
    assert c.get("/api/apps/plain").json()["has_icon"] is True
    assert c.get("/api/apps/gpuvpn").json()["has_icon"] is False


def test_the_bundled_catalog_has_real_icons_and_a_placeholder_for_the_rest(bundled):
    assert bundled.registry.icon_file("heimdall")[1] == "svg"
    assert bundled.registry.icon_file("betterdesk") is None  # no published logo: the panel letters it (ICONS.md)


@pytest.mark.parametrize(("value", "code"), [("15m", 200), ("90m", 200), ("6h", 200), ("14m", 422), ("8d", 422), ("5", 422)])
def test_the_update_schedule_accepts_fifteen_minutes_and_up(papi, value, code):
    r = papi.client().put("/api/settings/updates", json={"schedule": value})
    assert r.status_code == code, r.text
    if code == 200:
        assert papi.client().get("/api/settings/updates").json()["values"]["schedule"] == value
