"""``update.release_notes`` link templates (validation, the shipped catalog, API substitution)."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest
from pydantic import ValidationError

import stackhull.apps as apps_pkg
from stackhull.api.routers import updates as router
from stackhull.apps.manifest import ContainerSpec, load_manifest

BASE = {"image": "example.com/team/app", "tag": "6.13.9", "runs_as": "image"}
SERIES = r"^v?\d+\.\d+\.\d+$"


def spec(notes):
    return ContainerSpec.model_validate({**BASE, "update": {"series": SERIES, "release_notes": notes}})


def test_unset_by_default():
    assert ContainerSpec.model_validate({**BASE, "update": {"series": SERIES}}).update.release_notes is None


@pytest.mark.parametrize("url", [
    "https://example.com/releases/tag/{tag}",
    "https://example.com/releases/tag/v{version}",
    "https://example.com/{tag}/notes?v={version}",
])
def test_valid_templates(url):
    assert spec(url).update.release_notes == url


@pytest.mark.parametrize("url", [
    "javascript:alert('{tag}')",
    "http://example.com/releases/tag/{tag}",
    "https://example.com/releases/tag/{other}",
    "https://example.com/releases/tag/{tag}/{name}",
    "https://example.com/releases/latest",  # no placeholder
    "https://example.com/rel eases/{tag}",
    "https://example.com/\x07{tag}",  # control character
    "https://example.com/caf\u00e9/{tag}",  # not ASCII
    "https://user:pw@example.com/{tag}",
    "https://user@example.com/{tag}",
    "https://{tag}.example.com/notes",
    "https://example.com/{tag}{",
    "https://example.com/" + "a" * 200 + "/{tag}",
    "",
])
def test_rejected_templates(url):
    with pytest.raises(ValidationError):
        spec(url)


def test_exactly_200_chars_is_allowed():
    url = "https://example.com/{tag}"
    url += "a" * (200 - len(url))
    assert len(url) == 200 and spec(url).update.release_notes == url


def _catalog_updates():
    root = Path(apps_pkg.__file__).parent
    for path in sorted(root.glob("*/app.y*ml")):
        m = load_manifest(path)
        for key, c in m.all_containers.items():
            if c.update is not None:
                yield path.parent.name, key, c.update


def test_every_catalog_release_notes_template_validates():
    found = [(a, k, u.release_notes) for a, k, u in _catalog_updates() if u.release_notes]
    assert len(found) >= 25  # the verified apps; an unverified one stays unset
    for _app, _key, url in found:
        assert url.startswith("https://github.com/")
        ContainerSpec.model_validate({**BASE, "update": {"series": SERIES, "release_notes": url}})


def _row(**over):
    return {"app_id": "a", "container": "main", "available_tag": "v2.1.0", "available_version": "2.1.0", **over}


def _patch(monkeypatch, template):
    update = None if template is False else SimpleNamespace(release_notes=template)
    m = SimpleNamespace(all_containers={"main": SimpleNamespace(update=update)})
    monkeypatch.setattr(router, "manifest_for", lambda rt, app_id: m)


def test_url_substitutes_tag_and_version(monkeypatch):
    _patch(monkeypatch, "https://example.com/r/{tag}?n={version}")
    assert router.release_notes_url(None, _row()) == "https://example.com/r/v2.1.0?n=2.1.0"


def test_url_encodes_the_values(monkeypatch):
    _patch(monkeypatch, "https://example.com/r/{tag}")
    out = router.release_notes_url(None, _row(available_tag="1.0/../x y#z?q=1&r"))
    assert out == "https://example.com/r/1.0%2F..%2Fx%20y%23z%3Fq%3D1%26r"


def test_url_is_none_without_an_offer_or_template(monkeypatch):
    _patch(monkeypatch, "https://example.com/r/{tag}")
    assert router.release_notes_url(None, _row(available_tag=None, available_version=None)) is None
    _patch(monkeypatch, None)
    assert router.release_notes_url(None, _row()) is None
    _patch(monkeypatch, False)
    assert router.release_notes_url(None, _row()) is None


def test_url_is_none_when_a_needed_value_is_missing(monkeypatch):
    _patch(monkeypatch, "https://example.com/r/{version}")
    assert router.release_notes_url(None, _row(available_version=None)) is None


def test_url_is_none_when_the_manifest_is_gone(monkeypatch):
    def boom(rt, app_id):
        raise ValueError("unknown app")

    monkeypatch.setattr(router, "manifest_for", boom)
    assert router.release_notes_url(None, _row()) is None


def test_better_ccflare_link_uses_the_v_prefixed_release_tag(monkeypatch):
    # the image tag is 3.6.23; the upstream GitHub release tag is v3.6.23
    root = Path(apps_pkg.__file__).parent
    m = load_manifest(next(root.glob("better-ccflare/app.y*ml")))
    monkeypatch.setattr(router, "manifest_for", lambda rt, app_id: m)
    row = _row(app_id="better-ccflare", available_tag="3.6.24", available_version="3.6.24")
    assert router.release_notes_url(None, row) == "https://github.com/tombii/better-ccflare/releases/tag/v3.6.24"
