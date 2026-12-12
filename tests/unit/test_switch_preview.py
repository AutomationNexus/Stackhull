"""WP-220b: the switch preview (D28-D31) and the hash a confirm repeats."""

from __future__ import annotations

import pytest
from _switch_helpers import install_desk, install_solver, link, running, switch_catalog, without_recipe

from stackhull.lifecycle import records, switch, switch_preview, switch_state

FIELDS = {"from_app", "to_app", "group", "title", "carries", "drops", "files", "ports", "forwards", "dns",
          "relinks", "keep_days", "rollback_note", "warnings", "preview_hash"}  # fmt: skip


@pytest.fixture
def env(bundled, tmp_path, monkeypatch):
    box = switch_catalog(bundled, tmp_path, monkeypatch)
    box.rt = bundled
    return box


def desk(env, **kw):
    install_desk(env.rt, **kw)
    running(env, "betterdesk")
    return switch_preview.build(env.rt, "betterdesk", "cortendesk")


def test_betterdesk_to_cortendesk_shows_every_field(env):
    p = desk(env).as_dict()
    assert set(p) == FIELDS
    assert (p["from_app"], p["to_app"], p["group"], p["title"]) == (
        "betterdesk", "cortendesk", "remote-desktop", "Remote desktop server")
    assert p["carries"] == ["server key pair"]
    assert "device list (devices re-register)" in p["drops"] and "console accounts" in p["drops"]
    assert [(f["src"], f["required"], f["present"]) for f in p["files"]] == [
        ("server/id_ed25519", True, True), ("server/id_ed25519.pub", True, True)]
    assert p["ports"] == {"released": ["21118/tcp", "21119/tcp", "21122/tcp"], "new": [],
                          "shared": ["21115/tcp", "21116/tcp", "21116/udp", "21117/tcp"]}  # fmt: skip
    new = p["forwards"]["new"]
    assert [(f["port"], f["proto"]) for f in new] == [(21115, "tcp"), (21116, "tcp"), (21116, "udp"), (21117, "tcp")]
    assert {f["state"] for f in new} == {"open"}  # every forward of `to` starts unverified (D28)
    assert all(f["on_router"] for f in new) and {f["need"] for f in new} == {"required"}
    assert [(f["port"], f["proto"]) for f in p["forwards"]["no_longer_needed"]] == [
        (21118, "tcp"), (21119, "tcp"), (21122, "tcp")]
    dns = p["dns"]
    assert dns["group_name"] == {"name": "desk.example.com", "from_app": "betterdesk", "to_app": "cortendesk"}
    assert dns["names_added"] == ["cortendesk.example.com"]
    assert dns["aliases_added"] == ["betterdesk.example.com"]  # from's own name is kept as an alias (D31)
    assert dns["names_dropped"] == [] and dns["aliases_kept"] == []
    assert p["relinks"] == [] and p["keep_days"] == 7
    assert "betterdesk" in p["rollback_note"] and "finalized" in p["rollback_note"]
    assert p["warnings"] == []
    assert len(p["preview_hash"]) == 64


def test_the_preview_never_shows_option_values(env):
    p = desk(env, options={"admin_note": "synthetic-option-value"})
    assert "synthetic-option-value" not in str(p.as_dict())


def test_flaresolverr_to_byparr_on_a_fixture_recipe(env):
    install_solver(env.rt)
    running(env, "flaresolverr")
    link(env.rt, "jackett", "flaresolverr", "other-cap")
    p = switch_preview.build(env.rt, "flaresolverr", "byparr").as_dict()
    assert (p["group"], p["title"], p["carries"], p["drops"], p["files"]) == (
        "cf-solver", "Cloudflare solver", ["solver settings"], ["browser sessions"], [])
    assert p["ports"] == {"released": [], "new": [], "shared": []}
    assert p["forwards"] == {"new": [], "no_longer_needed": []}  # both internal: no forward
    assert p["dns"]["group_name"] is None and p["dns"]["names_added"] == [] and p["dns"]["names_dropped"] == []
    assert p["relinks"] == [{"consumer": "jackett", "capability": "other-cap", "to_provides": False},
                            {"consumer": "prowlarr", "capability": "cf-solver", "to_provides": True}]  # fmt: skip
    assert p["warnings"] == []


def test_a_stopped_or_unhealthy_from_and_a_missing_key_are_warnings(env):
    src = install_desk(env.rt)
    assert any("is not running" in w for w in switch_preview.build(env.rt, "betterdesk", "cortendesk").warnings)
    running(env, "betterdesk", status="Up 3 minutes (unhealthy)")
    assert any("is unhealthy" in w for w in switch_preview.build(env.rt, "betterdesk", "cortendesk").warnings)
    running(env, "betterdesk")
    (src / "server" / "id_ed25519").unlink()
    p = switch_preview.build(env.rt, "betterdesk", "cortendesk")
    assert p.files[0]["present"] is False and p.files[1]["present"] is True
    assert [w for w in p.warnings if "server/id_ed25519 in its config" in w]


def test_a_repeat_with_an_expired_window_is_a_warning(env):
    desk(env)
    sid = switch_state.create(env.rt.db, group="remote-desktop", from_app="betterdesk", to_app="cortendesk")
    switch_state.set_state(env.rt.db, sid, "parked", window_end="2026-01-01T00:00:00Z")
    w = switch_preview.build(env.rt, "betterdesk", "cortendesk").warnings
    assert any("already has a switch" in x and "window expired 2026-01-01T00:00:00Z" in x for x in w)


def test_the_hash_follows_the_installed_state(env):
    first = desk(env).preview_hash
    assert switch_preview.build(env.rt, "betterdesk", "cortendesk").preview_hash == first  # stable
    assert switch.preview_hash(env.rt, "betterdesk", "cortendesk") == first  # phase 0 hashes the same preview
    assert switch_preview.build(env.rt, "betterdesk", "cortendesk", keep_days=8).preview_hash != first
    rec = records.get_app(env.rt.db, "betterdesk")
    records.upsert_app(env.rt.db, "betterdesk", options={"pcd_state": "x"}, exposure=rec.exposure,
                       auth_mode=rec.auth_mode)  # fmt: skip
    assert switch_preview.build(env.rt, "betterdesk", "cortendesk").preview_hash == first  # the manager's own option
    records.upsert_app(env.rt.db, "betterdesk", options={"note": "changed"}, exposure=rec.exposure,
                       auth_mode=rec.auth_mode)  # fmt: skip
    changed = switch_preview.build(env.rt, "betterdesk", "cortendesk").preview_hash
    assert changed != first
    records.upsert_app(env.rt.db, "flaresolverr", options={}, exposure="internal", auth_mode="none")
    records.mark_installed(env.rt.db, "flaresolverr", 1)  # another app installed
    assert switch_preview.build(env.rt, "betterdesk", "cortendesk").preview_hash != changed


def test_no_recipe_raises_and_phase_0_hash_is_empty(env, tmp_path):
    without_recipe(env.rt, tmp_path, "betterdesk", "cortendesk")
    install_desk(env.rt)
    with pytest.raises(ValueError, match="no recipe"):
        switch_preview.build(env.rt, "cortendesk", "betterdesk")
    assert switch.preview_hash(env.rt, "cortendesk", "betterdesk") == ""
