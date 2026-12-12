"""The v1 container-name table (APPS.md)."""

from __future__ import annotations

import pytest

from stackhull.apps.registry import Registry
from stackhull.migrate import v1_names
from stackhull.migrate.v1_names import (
    LEFTOVERS,
    OUT_OF_SET,
    PROVIDER_RANK,
    V1_NAMES,
    classify,
)

MEDIA = "Plex Tautulli Seerr Wizarr Sonarr Radarr Prowlarr Bazarr Whisparr Profilarr Maintainerr Jackett Stash Threadfin".split()
DOWNLOADS = "Qbittorrent CrossSeed Autobrr FlareSolverr Byparr Trawl".split()
INFRA = "AdGuard WG-Easy Portainer Heimdall Chrome Firefox BetterDesk_console".split()
MAIL = "Stalwart SnappyMail Paperless_webserver Vaultwarden Code-Server SFTPGo".split()


def test_all_33_apps_and_traefik_map():
    names = MEDIA + DOWNLOADS + INFRA + MAIL
    assert len(names) == 33 and set(V1_NAMES) == set(names) | {"Traefik"}
    assert len(set(V1_NAMES.values())) == 34


@pytest.mark.parametrize(
    "name,expect",
    [
        ("Sonarr", ("app", "sonarr")),
        ("sonarr", ("app", "sonarr")),
        ("/CrossSeed", ("app", "crossseed")),
        ("WG-Easy", ("app", "wg-easy")),
        ("Paperless_tika", ("sidecar", "paperless")),
        ("BetterDesk_server", ("sidecar", "betterdesk")),
        ("Rarrnomore", ("out_of_set", None)),
        ("Redis", ("leftover", None)),
        ("Traefik_cert_dumper", ("leftover", None)),
        ("Whatever", ("unknown", None)),
    ],
)
def test_classify_in_project(name, expect):
    assert classify(name, "cognitivesystems") == expect


def test_foreign_is_outside_the_project():
    assert classify("Sonarr", None) == ("foreign", None)
    assert classify("Sonarr", "other") == ("foreign", None)


def test_lists():
    assert OUT_OF_SET == {
        "rarrnomore",
        "crontabui",
        "mariadb",
        "mysql",
        "mongodb",
        "mqtt-broker",
        "ollama",
        "openwebui",
    }
    assert LEFTOVERS == {"redis", "traefik_cert_dumper"}
    assert (
        PROVIDER_RANK["qbittorrent"]
        < PROVIDER_RANK["sonarr"]
        < PROVIDER_RANK["prowlarr"]
        < PROVIDER_RANK["crossseed"]
    )


def test_agrees_with_every_registry_manifest():
    for m in Registry.load().all():
        v1 = m.v1
        if v1 is None:
            continue
        for n in v1.container_names:
            assert V1_NAMES[n] == m.id
        for n in (name for names in v1.sidecars.values() for name in names):
            assert v1_names.SIDECARS[n] == m.id
