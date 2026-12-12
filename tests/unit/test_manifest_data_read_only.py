"""WP-27c: ``data {read_only}`` renders ``:ro``; the default renders as before."""

from __future__ import annotations

from pathlib import Path

from stackhull.apps.manifest import DataMount, load_manifest

BUNDLED = Path(__file__).parents[2] / "src" / "stackhull" / "apps"


def _data(app_id):
    m = load_manifest(BUNDLED / app_id / "app.yml")
    return [x for x in m.containers.main.mounts if x.kind == "data"]


def test_default_is_read_write_and_both_forms_validate():
    assert DataMount(kind="data", target="/d").read_only is False
    assert DataMount(kind="data", target="/d", read_only=True).read_only is True


def test_stash_mounts_data_read_only_and_sonarr_does_not():
    assert _data("stash")[0].read_only is True and _data("plex")[0].read_only is False


def _data_volume(app_id):
    import yaml

    doc = yaml.safe_load((Path(__file__).parents[1] / "golden" / app_id / "compose.yml").read_text(encoding="utf-8"))
    vols = next(iter(doc["services"].values()))["volumes"]
    return next(v for v in vols if v["target"] == "/homeserver/data")


def test_the_render_marks_only_the_asked_mount_read_only():
    assert _data_volume("stash")["read_only"] is True
    assert _data_volume("plex")["read_only"] is False
