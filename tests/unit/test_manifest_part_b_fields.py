"""WP-29b: mem_limit, sidecar health, v1.sidecars, the [sso] lock, and the chrome/firefox/betterdesk packs."""

from __future__ import annotations

import sys
import textwrap
from pathlib import Path

import pytest
import yaml
from _render_helpers import settings as make_settings

from stackhull.apps.manifest import ManifestError, load_manifest, parse_manifest
from stackhull.migrate.v1_names import SIDECARS, classify
from stackhull.render.traefik import AppEdge, render_edge

sys.path.insert(0, str(Path(__file__).parents[1] / "golden"))
import test_render_goldens as goldens  # noqa: E402

BUNDLED = goldens.BUNDLED

BASE = """
id: demo
name: Demo
group: manage
manifest_version: 1
containers:
  main:
    image: lscr.io/linuxserver/demo
    runs_as: lsio
    web_port: 80
    mounts:
      - { kind: config, subpath: config, target: /config }
exposure: { default: domain, allowed: [internal, lan, domain] }
health: { http: { container: main, port: 80, path: /, expect: [200] }, timeout: 120 }
"""


def make(**over):
    data = yaml.safe_load(textwrap.dedent(BASE))
    data.update(over)
    return data


def bad(data, needle):
    with pytest.raises(ManifestError) as exc:
        parse_manifest(yaml.safe_dump(data), "demo/app.yml")
    assert needle in str(exc.value)


def side(**over):
    return {"side": {"image": "example.com/side", "runs_as": "uid", **over}}


def compose(case):
    return yaml.safe_load(goldens.render_case(case)["compose.yml"])["services"]


def aliases(svc):
    return svc["networks"]["stackhull"]["aliases"]


# -- schema ------------------------------------------------------------------


@pytest.mark.parametrize("value", ["2048m", "1g", "512mb", "100000b"])
def test_mem_limit_accepts_sizes(value):
    parse_manifest(yaml.safe_dump(make(sidecars=side(mem_limit=value))))


@pytest.mark.parametrize("value", ["0m", "-1g", "2 GB", "lots", "1.5g"])
def test_mem_limit_refuses_bad_sizes(value):
    bad(make(sidecars=side(mem_limit=value)), "mem_limit")


def test_a_sidecar_is_hardened_and_never_read_only_by_default():
    """cap_drop ALL + no-new-privileges for every sidecar; read_only only when asked."""
    s = parse_manifest(yaml.safe_dump(make(sidecars=side()))).sidecars["side"]
    assert s.hardened is True and s.read_only is False


def test_a_sidecar_that_adds_a_capability_says_it_is_not_hardened():
    bad(make(sidecars=side(cap_add=["NET_ADMIN"])), "cap_add needs hardened: false")
    s = parse_manifest(yaml.safe_dump(make(sidecars=side(hardened=False, cap_add=["NET_ADMIN"])))).sidecars["side"]
    assert s.hardened is False and s.cap_add == ("NET_ADMIN",)


def test_read_only_goes_with_the_hardened_default():
    parse_manifest(yaml.safe_dump(make(sidecars=side(read_only=True))))
    bad(make(sidecars=side(read_only=True, hardened=False)), "read_only goes with the hardened default")


def test_sidecar_health_must_aim_at_the_sidecar():
    ok = {"http": {"container": "side", "port": 80, "path": "/", "expect": [200]}}
    parse_manifest(yaml.safe_dump(make(sidecars=side(health=ok))))
    bad(make(sidecars=side(health={"tcp": {"container": "main", "port": 80}})), "must aim at 'side'")


def test_sidecar_health_refuses_its_own_timeout():
    probe = {"tcp": {"container": "side", "port": 80}, "timeout": 30}
    bad(make(sidecars=side(health=probe)), "timeout")


def test_v1_sidecars_must_name_a_sidecar():
    ok = make(sidecars=side(), v1={"container_names": ["Demo"], "sidecars": {"side": ["Demo_side"]}})
    parse_manifest(yaml.safe_dump(ok))
    bad(make(sidecars=side(), v1={"sidecars": {"ghost": ["Demo_ghost"]}}), "unknown sidecar")


def test_app_in_allowed_needs_own_login():
    bad(make(auth={"default": "sso", "allowed": ["sso", "app"]}, login_check="hook"), "own_login")


# -- chrome and firefox ------------------------------------------------------


@pytest.mark.parametrize("app", ["chrome", "firefox"])
def test_browsers_are_locked_to_sso(app):
    m = load_manifest(BUNDLED / app / "app.yml")
    assert m.auth_allowed == ("sso",)
    assert m.auth.default == "sso" and not m.own_login
    assert "lan" not in m.exposure.allowed
    assert not (BUNDLED / app / "hooks.py").exists()


@pytest.mark.parametrize("app", ["chrome", "firefox"])
def test_browsers_render_shm_and_mem_limit(app):
    svc = compose(app)[app]
    assert svc["shm_size"] == "1gb" and svc["mem_limit"] == "2048m"


@pytest.mark.parametrize("app", ["chrome", "firefox"])
def test_browsers_edge_is_https_skip_verify_behind_sso(app):
    m = load_manifest(BUNDLED / app / "app.yml")
    out = render_edge(make_settings(), [AppEdge(m, "domain", "sso")], ("172.30.0.1", 8800))
    text = next(v for k, v in out.files.items() if k.endswith(f"{app}.yml"))
    http = yaml.safe_load(text)["http"]
    lb = http["services"][f"app-{app}"]["loadBalancer"]
    assert lb["servers"] == [{"url": f"https://{app}:3001"}]
    assert lb["serversTransport"].endswith("@file")
    assert next(iter(http["serversTransports"].values())) == {"insecureSkipVerify": True}
    assert "cs-sso@file" in str(http["routers"])


def test_browser_sqlite_is_declared_and_caches_excluded():
    chrome = load_manifest(BUNDLED / "chrome" / "app.yml")
    assert chrome.snapshot.sqlite and not chrome.snapshot.stop
    assert any("Cache" in g for g in chrome.snapshot.exclude)
    firefox = load_manifest(BUNDLED / "firefox" / "app.yml")
    assert tuple(firefox.snapshot.sqlite) == ("config/**/*.sqlite",)
    assert any("cache2" in g for g in firefox.snapshot.exclude)


# -- betterdesk --------------------------------------------------------------


def test_betterdesk_server_publishes_the_seven_host_ports():
    svcs = compose("betterdesk")
    ports = svcs["betterdesk-server"]["ports"]
    assert {(p["target"], p["protocol"]) for p in ports} == {
        (21115, "tcp"), (21116, "tcp"), (21116, "udp"), (21117, "tcp"),
        (21118, "tcp"), (21119, "tcp"), (21122, "tcp"),
    }
    assert all(str(p["published"]) == str(p["target"]) for p in ports)
    # the console publishes nothing on its own: the client API and the web console stay behind the edge until an
    # operator binds a port for them
    assert "ports" not in svcs["betterdesk"]


def test_betterdesk_console_names_the_server_by_its_alias():
    svcs = compose("betterdesk")
    env = svcs["betterdesk"]["environment"]
    assert env["BETTERDESK_API_URL"] == "http://betterdesk-server:21114/api"
    assert env["WS_HBBS_HOST"] == env["WS_HBBR_HOST"] == "betterdesk-server"
    assert aliases(svcs["betterdesk-server"]) == ["betterdesk-server"]
    assert svcs["betterdesk"]["depends_on"] == {"betterdesk-server": {"condition": "service_started"}}


def test_betterdesk_both_containers_get_the_admin_credentials():
    svcs = compose("betterdesk")
    for name in ("betterdesk", "betterdesk-server"):
        env = svcs[name]["environment"]
        assert env["ADMIN_USERNAME"] == "admin"
        assert env["ADMIN_PASSWORD"] == "${CS_SECRET__ADMIN_PASSWORD:?missing}"
    assert svcs["betterdesk-server"]["environment"]["RELAY_SERVERS"] == "betterdesk.example.com"


def test_betterdesk_stops_for_backups_and_has_its_own_login():
    m = load_manifest(BUNDLED / "betterdesk" / "app.yml")
    assert m.snapshot.stop is True
    assert m.own_login and m.auth.default == "app" and m.login_check is not None


def test_no_file_under_betterdesk_uses_the_underscore_service_name():
    for p in (BUNDLED / "betterdesk").rglob("*"):
        if p.is_file() and p.suffix in (".yml", ".py", ".j2"):
            assert "betterdesk_server" not in p.read_text(encoding="utf-8")


def test_adopted_betterdesk_keeps_both_v1_names_as_aliases(monkeypatch):
    real = yaml.safe_load

    def adopted(text, *a, **k):
        data = real(text, *a, **k)
        if isinstance(data, dict) and "adopted_v1" in data:
            data["adopted_v1"] = True
        return data

    monkeypatch.setattr(goldens.yaml, "safe_load", adopted)
    svcs = real(goldens.render_case("betterdesk")["compose.yml"])["services"]
    main, server = aliases(svcs["betterdesk"]), aliases(svcs["betterdesk-server"])
    assert "BetterDesk_console" in main and "BetterDesk_server" not in main
    assert "BetterDesk_server" in server and "BetterDesk_console" not in server


def test_legacy_name_mapping_covers_both_betterdesk_v1_names_and_matches_the_manifest():
    assert classify("BetterDesk_console", "cognitivesystems") == ("app", "betterdesk")
    assert classify("BetterDesk_server", "cognitivesystems") == ("sidecar", "betterdesk")
    m = load_manifest(BUNDLED / "betterdesk" / "app.yml")
    assert tuple(m.v1.container_names) == ("BetterDesk_console",)
    assert {n for names in m.v1.sidecars.values() for n in names} == {
        n for n, app in SIDECARS.items() if app == "betterdesk"
    }


# -- image_healthcheck (ADR-053) ------------------------------------------------


def test_image_healthcheck_defaults_to_keep_and_renders_nothing():
    svcs = compose("betterdesk")
    assert "healthcheck" not in svcs["betterdesk"]


def test_betterdesk_server_disables_the_image_healthcheck():
    assert compose("betterdesk")["betterdesk-server"]["healthcheck"] == {"disable": True}


def test_image_healthcheck_refuses_a_value_other_than_keep_or_disable():
    bad(make(sidecars=side(image_healthcheck="maybe")), "image_healthcheck")


def test_image_healthcheck_disable_conflicts_with_a_docker_probe_on_the_container():
    probe = {"docker": {"container": "side"}}
    data = make(sidecars=side(image_healthcheck="disable"))
    data["health"] = probe | {"timeout": 120}
    bad(data, "image_healthcheck: disable conflicts")
