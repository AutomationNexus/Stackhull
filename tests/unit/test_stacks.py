"""The app stacks table, its agreement with the manifest ``group`` and the registry checks."""

from __future__ import annotations

import typing

import pytest

import stackhull.apps.registry as registry_mod
from stackhull.apps.manifest import AppManifest, ManifestError, parse_manifest
from stackhull.apps.registry import Registry, RegistryError
from stackhull.apps.stacks import STACK_IDS, STACKS, Stack

# Every bundled app and its stack; traefik is built in.
EXPECTED = {
    "arr": ["bazarr", "jackett", "lidarr", "maintainerr", "profilarr", "prowlarr", "radarr", "seerr", "sonarr", "whisparr"],
    "media": ["audiobookshelf", "jellyfin", "plex", "stash", "tautulli", "threadfin", "wizarr"],
    "downloads": ["autobrr", "byparr", "cleanuparr", "crossseed", "flaresolverr", "qbittorrent", "sabnzbd", "trawl"],
    "mail": ["snappymail", "stalwart"],
    "files": ["immich", "paperless", "sftpgo"],
    "network": ["adguard", "better-ccflare", "wg-easy"],
    "remote": ["betterdesk", "chrome", "cortendesk", "firefox", "rustdesk"],
    "security": ["vaultwarden"],
    "manage": ["code-server", "heimdall", "homepage", "portainer"],
    "observe": ["alloy", "grafana", "loki", "ntfy", "prometheus", "uptime-kuma"],
    "builtin": ["traefik"],
}


def _group_values() -> tuple[str, ...]:
    return typing.get_args(AppManifest.model_fields["group"].annotation)


def test_the_table_agrees_with_the_group_literal():
    assert set(_group_values()) == {*STACK_IDS, "builtin", "custom"}
    assert len(_group_values()) == len(set(_group_values()))
    assert set(STACK_IDS) == set(STACKS)


def test_stack_ids_follow_the_order_field():
    orders = [STACKS[s].order for s in STACK_IDS]
    assert orders == sorted(orders) and len(set(orders)) == len(orders)
    assert STACK_IDS == (
        "arr", "media", "downloads", "mail", "files", "network", "remote", "security", "manage", "observe")  # fmt: skip


def test_the_observe_stack_is_the_tenth_with_metrics_logs_and_alerts():
    stack = STACKS["observe"]
    assert (stack.title, stack.order, stack.core) == (
        "Observe", 10, ("prometheus", "grafana", "loki", "alloy", "ntfy"))
    assert STACK_IDS[-1] == "observe"
    assert [m.id for m in Registry.load().all() if m.group == "observe"] == [
        "alloy", "grafana", "loki", "ntfy", "prometheus", "uptime-kuma"]


def test_every_stack_has_a_title_and_a_one_line_blurb():
    for sid, stack in STACKS.items():
        assert stack.title.strip() == stack.title and stack.title, sid
        assert stack.blurb.strip() == stack.blurb and stack.blurb and "\n" not in stack.blurb, sid
    assert len({s.title for s in STACKS.values()}) == len(STACKS)


def test_the_wave_one_cores():
    assert {s: STACKS[s].core for s in STACK_IDS} == {
        "arr": ("sonarr", "radarr", "prowlarr"), "media": ("plex",), "downloads": ("qbittorrent", "flaresolverr"),
        "mail": ("stalwart", "snappymail"), "files": ("sftpgo",), "network": ("adguard",), "remote": (),
        "security": ("vaultwarden",), "manage": ("heimdall",), "observe": ("prometheus", "grafana", "loki", "alloy", "ntfy"),
    }  # fmt: skip


def test_each_bundled_app_is_in_its_stack():
    reg = Registry.load()
    got: dict[str, list[str]] = {}
    for m in reg.all():
        got.setdefault(m.group, []).append(m.id)
    assert got == EXPECTED
    assert sorted(a for apps in EXPECTED.values() for a in apps) == [m.id for m in reg.all()]


def test_a_later_generation_stays_in_its_apps_stack():
    reg = Registry.load()
    for m in reg.all():
        for n in reg.generations_of(m.id):
            assert reg.get_generation(m.id, n).group == m.group, (m.id, n)


def test_every_core_app_is_a_member_of_its_stack():
    reg = Registry.load()
    for sid, stack in STACKS.items():
        for core in stack.core:
            assert reg.get(core).group == sid, (sid, core)


def test_a_manifest_refuses_a_retired_group_value():
    base = """
id: demo
name: Demo
group: GROUP
manifest_version: 1
containers:
  main: { image: example/demo, runs_as: image, web_port: 80 }
exposure: { default: lan, allowed: [lan] }
health: { docker: { container: main } }
"""
    parse_manifest(base.replace("GROUP", "manage"))
    for old in ("infra", "maildocs"):
        with pytest.raises(ManifestError, match="group"):
            parse_manifest(base.replace("GROUP", old))


def test_registry_refuses_an_unknown_stack(monkeypatch):
    monkeypatch.setattr(registry_mod, "STACKS", {s: v for s, v in STACKS.items() if s != "mail"})
    with pytest.raises(RegistryError) as exc:
        Registry.load()
    assert "stalwart: group 'mail' is not a known stack" in exc.value.errors
    assert "snappymail: group 'mail' is not a known stack" in exc.value.errors


def test_registry_refuses_a_core_app_outside_its_stack(monkeypatch):
    table = {**STACKS, "arr": Stack("Arr automation", "x", 1, ("sonarr", "plex"))}
    monkeypatch.setattr(registry_mod, "STACKS", table)
    with pytest.raises(RegistryError) as exc:
        Registry.load()
    assert exc.value.errors == ["stack 'arr': core app 'plex' is not a member (its group is 'media')"]


def test_registry_refuses_an_unknown_core_app(monkeypatch):
    table = {**STACKS, "remote": Stack("Remote access", "x", 7, ("ghost",))}
    monkeypatch.setattr(registry_mod, "STACKS", table)
    with pytest.raises(RegistryError) as exc:
        Registry.load()
    assert exc.value.errors == ["stack 'remote': core app 'ghost' is unknown"]


def test_registry_refuses_an_empty_stack(monkeypatch):
    table = {**STACKS, "ghost": Stack("Ghost", "x", 11, ())}
    monkeypatch.setattr(registry_mod, "STACKS", table)
    with pytest.raises(RegistryError) as exc:
        Registry.load()
    assert exc.value.errors == ["stack 'ghost': no app belongs to it"]


def test_a_part_of_the_catalog_is_not_held_to_the_whole_table(tmp_path):
    d = tmp_path / "solo"
    d.mkdir()
    (d / "app.yml").write_text(
        "id: solo\nname: Solo\ngroup: manage\nmanifest_version: 1\n"
        "containers:\n  main: { image: example/solo, runs_as: image, web_port: 80 }\n"
        "exposure: { default: lan, allowed: [lan] }\nhealth: { docker: { container: main } }\n",
        encoding="utf-8",
    )
    assert [m.id for m in Registry.load(tmp_path).all()] == ["solo"]  # heimdall and the other stacks are absent


def test_a_part_of_the_catalog_still_needs_a_known_stack(tmp_path, monkeypatch):
    monkeypatch.setattr(registry_mod, "STACKS", {s: v for s, v in STACKS.items() if s != "manage"})
    d = tmp_path / "solo"
    d.mkdir()
    (d / "app.yml").write_text(
        "id: solo\nname: Solo\ngroup: manage\nmanifest_version: 1\n"
        "containers:\n  main: { image: example/solo, runs_as: image, web_port: 80 }\n"
        "exposure: { default: lan, allowed: [lan] }\nhealth: { docker: { container: main } }\n",
        encoding="utf-8",
    )
    with pytest.raises(RegistryError, match="solo: group 'manage' is not a known stack"):
        Registry.load(tmp_path)
