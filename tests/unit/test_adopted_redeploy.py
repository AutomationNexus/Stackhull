"""An adopted app keeps its v1 name aliases on every later deploy; the v1-line overrides end at the update."""

from __future__ import annotations

import pytest
import yaml
from _lifecycle_helpers import StubCtx
from _render_helpers import digest
from test_cutover_v1_image import bundled, cut_over, main_of

from stackhull.apps.manifest import V1_LABEL
from stackhull.apps.registry import Registry
from stackhull.lifecycle import options, records
from stackhull.lifecycle.redeploy import redeploy_app
from stackhull.render.compose import adopted, v1_image_fields


def aliases(upd):
    nets = upd.main()["networks"]
    return next(iter(nets.values()))["aliases"]


@pytest.fixture
def adopted_web(upd, tmp_path):
    return cut_over(upd, tmp_path, "{ runs_as: v1 }")


# --- the derivation ------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(("refs", "want"), [
    ({"main": {"digest": "d"}}, False),
    ({"main": {"digest": "d", "adopted": True}}, True),
    ({"main": {"digest": "d"}, "side": {"digest": "e", "v1": True}}, True),  # an older cutover row
])  # fmt: skip
def test_adopted_comes_from_the_deployment_row(refs, want):
    assert adopted(refs) is want


def test_the_adopted_mark_alone_adds_only_the_aliases():
    m = bundled("sonarr")
    refs = {"main": {"repo": m.containers.main.image, "tag": "4", "digest": digest("main"), "adopted": True}}
    fields = v1_image_fields(m, refs)
    assert fields == {"adopted_v1": True, "repos": {}, "v1_user": None, "v1_line": False}
    c = main_of(m, **fields)
    assert "Sonarr" in next(iter(c["networks"].values()))["aliases"] and V1_LABEL not in c["labels"]
    assert "Sonarr" not in next(iter(main_of(m)["networks"].values()))["aliases"]


# --- the lifecycle -------------------------------------------------------------------------------------------------


def test_a_redeploy_after_the_cutover_keeps_the_v1_aliases(adopted_web):
    rt = adopted_web.rt
    rev = records.active_deployment(rt.db, "web").rev
    for _ in range(2):  # the fixture's redeploy already ran once; a second one changes nothing
        assert aliases(adopted_web) == ["web", "Web"]
        ref = records.active_deployment(rt.db, "web").image_refs["main"]
        assert (ref["v1"], ref["adopted"]) == (True, True)
        assert adopted_web.main()["labels"][V1_LABEL] == "true" and adopted_web.main()["user"] == "0:0"
        redeploy_app(StubCtx(rt), "web")
    assert records.active_deployment(rt.db, "web").rev == rev  # same render: the deployment is reused


def test_the_options_dry_render_matches_the_adopted_deployment(adopted_web):
    rt = adopted_web.rt
    assert options.has_pending(rt, rt.registry.get("web")) is False  # no spurious "redeploy pending"


def test_the_update_drops_the_overrides_and_keeps_the_aliases(adopted_web):
    rt = adopted_web.rt
    assert adopted_web.run().status == "succeeded"
    c = adopted_web.main()
    assert V1_LABEL not in c["labels"] and c["user"] == adopted_web.media and aliases(adopted_web) == ["web", "Web"]
    ref = records.active_deployment(rt.db, "web").image_refs["main"]
    assert ref.get("v1") is None and ref["adopted"] is True
    redeploy_app(StubCtx(rt), "web")  # off the v1 image, still an adopted app
    assert aliases(adopted_web) == ["web", "Web"] and V1_LABEL not in adopted_web.main()["labels"]
    assert options.has_pending(rt, rt.registry.get("web")) is False


def test_a_failed_update_keeps_the_aliases(adopted_web):
    adopted_web.script_gate("probe failed", True)
    assert adopted_web.run().status == "failed"
    assert aliases(adopted_web) == ["web", "Web"] and adopted_web.main()["labels"][V1_LABEL] == "true"


def test_a_fresh_install_never_gets_the_v1_aliases(upd, tmp_path):
    rt = upd.rt
    yml = tmp_path / "apps" / "web" / "app.yml"
    yml.write_text(yml.read_text(encoding="utf-8") + "v1: { container_names: [Web] }\n", encoding="utf-8")
    rt.registry = Registry.load(tmp_path / "apps")
    redeploy_app(StubCtx(rt), "web")
    svc = yaml.safe_load((upd.stack / "compose.yml").read_text(encoding="utf-8"))["services"]["web"]
    assert next(iter(svc["networks"].values()))["aliases"] == ["web"]
    assert "adopted" not in records.active_deployment(rt.db, "web").image_refs["main"]


def test_a_reinstall_after_removal_is_not_adopted(adopted_web):
    rt = adopted_web.rt
    records.mark_removed(rt.db, "web")  # an uninstall or a migration rollback supersedes the row
    redeploy_app(StubCtx(rt), "web", installing=True)
    assert aliases(adopted_web) == ["web"] and "adopted" not in records.active_deployment(rt.db, "web").image_refs["main"]
