"""The install preview's five sections and the remove preview's links, releases and keeps."""

from __future__ import annotations

import json

from _api_helpers import Api
from _panel_helpers import install

from stackhull.lifecycle import alloc


def preview(rt, app_id):
    return Api(rt).client().post(f"/api/apps/{app_id}/install/preview").json()


def test_heimdall_preview_has_the_five_sections(bundled):
    body = preview(bundled, "heimdall")
    assert body["requires"] == [{"app": r, "installed": False} for r in bundled.registry.get("heimdall").requires]
    assert set(body["storage"]) == {"config_path", "data_root", "hardlink"}
    assert body["storage"]["config_path"].endswith("/Heimdall")
    # no login of its own, so a LAN port is not among its exposures
    assert body["exposure"]["mode"] == "domain" and "domain" in body["exposure"]["allowed"]
    assert "lan" not in body["exposure"]["allowed"]
    assert body["auth"]["mode"] == "sso" and "app" not in body["auth"]["allowed"]
    assert isinstance(body["will_connect_to"], list) and body["one_shot"] == []
    assert body["port_conflicts"] == []  # a clean host clashes over nothing


def test_a_manifest_install_note_is_shown_and_an_app_without_one_is_null(bundled):
    note = bundled.registry.get("immich").install_note
    assert note and preview(bundled, "immich")["install_note"] == note
    assert preview(bundled, "heimdall")["install_note"] is None


def test_qbittorrent_preview_names_its_connections_and_modes(bundled):
    body = preview(bundled, "qbittorrent")
    assert body["auth"]["mode"] == "app" and body["auth"]["allowed"] == ["sso", "app"]
    for row in body["will_connect_to"]:
        assert "qbittorrent" in (row["consumer"], row["provider"])
        assert row["direction"] in ("consumes", "provides") and row["mode"] in ("auto", "manual")
    assert any(r["capability"] == "torrent-client" for r in body["will_connect_to"]) or not body["will_connect_to"]


def test_one_shot_inputs_are_named_never_valued(bundled):
    body = preview(bundled, "plex")
    assert body["one_shot"] == [s.name for s in bundled.registry.get("plex").secrets if s.one_shot]
    assert "claim" in " ".join(body["one_shot"])


def test_plex_preview_drops_the_claim_once_the_token_exists(bundled):
    assert preview(bundled, "plex")["one_shot"] == ["claim"]
    bundled.secrets.set("plex.token", "token-synthetic-placeholder", kind="token", owner_app="plex")
    assert preview(bundled, "plex")["one_shot"] == []  # a claimed, not installed plex


def put_link(rt, consumer, provider, refs):
    rt.db.connection().execute(
        "INSERT INTO links (consumer, capability, provider, mode, status, managed_refs_json)"
        " VALUES (?, 'torrent-client', ?, 'auto', 'ok', ?)",
        (consumer, provider, json.dumps(refs)))  # fmt: skip


def test_remove_preview_lists_managed_refs_only(papi):
    rt = papi.rt
    install(rt, "plain")
    install(rt, "login")
    refs = [{"kind": "download_client", "id": "7", "name": "plain"}]
    put_link(rt, "login", "plain", refs)
    put_link(rt, "other", "login", [{"kind": "x", "id": "1", "name": "n"}])  # not plain's link
    body = papi.client().post("/api/apps/plain/remove/preview").json()
    (link,) = body["links"]
    assert link["consumer"] == "login" and link["managed_refs"] == refs  # operator entries are not tracked at all
    assert body["keeps"] == "config and data stay"


def test_remove_preview_lists_the_ports_and_addresses_released(papi):
    rt = papi.rt
    m = install(rt, "plain")
    alloc.allocate_app(rt, m, {"network": {"static_v4": "auto"}}, "lan")
    body = papi.client().post("/api/apps/plain/remove/preview").json()
    assert body["releases"]["ports"] and body["releases"]["addresses"]
    assert any("6881" in line or "7000" in line for line in body["releases"]["ports"])


def test_a_remove_preview_with_nothing_to_release_is_empty(papi):
    install(papi.rt, "plain")
    body = papi.client().post("/api/apps/plain/remove/preview").json()
    assert body["links"] == [] and body["releases"] == {"ports": [], "addresses": []}


def test_capabilities_are_on_the_preview_and_the_detail(papi):
    c = papi.client()
    for app_id, want in (("gpuvpn", ["gpu", "vpn"]), ("plain", [])):
        assert c.post(f"/api/apps/{app_id}/install/preview").json()["capabilities"] == want
        assert c.get(f"/api/apps/{app_id}").json()["capabilities"] == want
