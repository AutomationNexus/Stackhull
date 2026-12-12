"""WP-267: the metrics exporters of the Arrs, SABnzbd and qBittorrent (sidecar link networks, provide container)."""

from __future__ import annotations

import hashlib
import re
from pathlib import Path, PurePosixPath

import pytest
import yaml

from stackhull.apps import linknet, vpn
from stackhull.apps.manifest import (
    AppManifest, ManifestError, PortSpec, load_manifest, parse_manifest,
)
from stackhull.apps.registry import SIDECAR_LINK_NETWORK_ALLOWED, Registry
from stackhull.core.paths import StatePaths
from stackhull.core.settings import Settings
from stackhull.lifecycle.alloc import desired_binds
from stackhull.links.capabilities import Capability, alias_of, parse_provides
from stackhull.links.observe import scrape
from stackhull.render.compose import RenderContext, render_app

BUNDLED = Path(__file__).parents[2] / "src" / "stackhull" / "apps"
STATE = StatePaths(PurePosixPath("/var/lib/stackhull"))  # type: ignore[arg-type]
NETWORK = {
    "v4_subnet": "172.30.0.0/24", "v4_gateway": "172.30.0.1",
    "v6_subnet": "2001:db8:30::/64", "v6_gateway": "2001:db8:30::1",
}  # fmt: skip
SETTINGS = {"network": NETWORK, "edge": {"domain": "example.com"}}
WG = {"enabled": True, "provider": "mullvad", "type": "wireguard", "wireguard_addresses": ["10.64.0.2/32"]}
SECRETS = frozenset({"wireguard_private_key", "wireguard_preshared_key", "openvpn_user", "openvpn_password"})
EXPORTERS = {
    # app: (exporter image, tag, the exporter's port, the app's own port)
    "sonarr": ("ghcr.io/onedr0p/exportarr", "v2.3.0", 9707, 8989),
    "radarr": ("ghcr.io/onedr0p/exportarr", "v2.3.0", 9707, 7878),
    "lidarr": ("ghcr.io/onedr0p/exportarr", "v2.3.0", 9707, 8686),
    "prowlarr": ("ghcr.io/onedr0p/exportarr", "v2.3.0", 9707, 9696),
    "sabnzbd": ("ghcr.io/onedr0p/exportarr", "v2.3.0", 9707, 8080),
    "qbittorrent": ("ghcr.io/martabal/qbittorrent-exporter", "v2.0.4", 8090, 8080),
}


def manifest(app_id: str = "sonarr") -> AppManifest:
    return load_manifest(BUNDLED / app_id / "app.yml")


def rerender(m: AppManifest) -> AppManifest:
    """Validate the manifest again after a test changed one field (the parse path, exactly as the loader)."""
    return parse_manifest(yaml.safe_dump(m.model_dump(mode="json", by_alias=True)), "test/app.yml")


def render(app_id: str, *, vpn_group=None, secrets=SECRETS) -> dict:
    m = manifest(app_id)
    settings = Settings.model_validate(SETTINGS)
    options = {"vpn": vpn_group} if vpn_group is not None else {}
    ctx = RenderContext(
        settings=settings, state=STATE, rev=1, options=options,
        digests={k: "sha256:" + hashlib.sha256(k.encode()).hexdigest() for k in m.all_containers},
        binds=desired_binds(m, options, "internal", settings), vpn_secrets=secrets,
    )  # fmt: skip
    return yaml.safe_load(render_app(m, ctx, {}).compose_yaml.decode("utf-8"))


# --- the manifests ---------------------------------------------------------------------------


@pytest.mark.parametrize("app_id", list(EXPORTERS))
def test_every_exporter_is_a_pinned_sidecar_on_the_observe_link_network(app_id):
    image, tag, port, own_port = EXPORTERS[app_id]
    m = manifest(app_id)
    exp = m.sidecars["exporter"]
    assert (exp.image, exp.tag, exp.runs_as, exp.link_networks) == (image, tag, "uid", ("observe",))
    assert exp.on_default_network and not exp.ports and exp.network_mode is None  # never a host port, never a namespace
    update = exp.update
    assert update is not None and update.scheme == "semver"
    assert re.fullmatch(update.series, tag) and re.fullmatch(update.series, tag.rsplit(".", 1)[0] + ".9")
    assert not re.fullmatch(update.series, "v3.0.0")  # the major stays pinned: v3 can rename metrics
    provide = next(p for p in m.provides if str(p.capability) == "metrics")
    assert (provide.container, provide.port, str(provide.path), provide.scrape_interval) == (
        "exporter", port, "/metrics", 60)
    assert exp.env["URL" if app_id != "qbittorrent" else "QBITTORRENT_BASE_URL"] == f"http://{app_id}:{own_port}"


@pytest.mark.parametrize("app_id", ["sonarr", "radarr", "lidarr", "prowlarr"])
def test_an_exportarr_runs_its_apps_subcommand_and_listens_on_9707(app_id):
    exp = manifest(app_id).sidecars["exporter"]
    assert exp.command == (app_id,) and exp.env["PORT"] == "9707"
    assert exp.env["URL"] == f"http://{app_id}:{EXPORTERS[app_id][3]}"


def test_sabnzbd_exportarr_uses_its_own_subcommand():
    exp = manifest("sabnzbd").sidecars["exporter"]
    assert exp.command == ("sabnzbd",) and exp.env == {"URL": "http://sabnzbd:8080", "PORT": "9707"}


def test_qbittorrent_exporter_carries_the_cookie_name_5_2_changed():
    exp = manifest("qbittorrent").sidecars["exporter"]
    assert exp.health is None  # D47: a non-essential sidecar carries no probe
    # qBittorrent 5.2+ names the session cookie after the WebUI port (the hook pins it to 8080); with the exporter's
    # default "SID" every call is a 403 and /metrics answers 503 (both halves proved in the WP-267 smoke)
    assert exp.env == {
        "QBITTORRENT_BASE_URL": "http://qbittorrent:8080", "QBITTORRENT_COOKIE_NAME": "QBT_SID_8080",
        "EXPORTER_PORT": "8090",
    }  # fmt: skip


def test_exportarr_sidecars_have_no_health_probe():
    # exportarr answers 200 on every HTTP path, so a probe would report healthy while the app's API is unreachable
    for app_id in ("sonarr", "radarr", "lidarr", "prowlarr", "sabnzbd", "qbittorrent"):
        assert manifest(app_id).sidecars["exporter"].health is None


def test_lidarr_has_no_album_metric_switch_because_exportarr_has_none():
    # the spec asked for DISABLE_ALBUM_METRICS; exportarr v2.3.0's ``lidarr --help`` has no such flag and the collector
    # emits lidarr_albums_missing_total only, so the env var would be dead weight
    assert "DISABLE_ALBUM_METRICS" not in manifest("lidarr").sidecars["exporter"].env


def test_the_api_keys_reach_the_exporter_under_its_own_env_names():
    for app_id in ("sonarr", "radarr", "lidarr", "prowlarr", "sabnzbd"):
        secrets = {s.name: s for s in manifest(app_id).secrets}
        assert secrets["api_key"].env_in("exporter") == "APIKEY"
        # the Arrs take their key from an env var; SABnzbd reads it from its own config file
        assert secrets["api_key"].env_in("main") == (None if app_id == "sabnzbd" else f"{app_id.upper()}__AUTH__APIKEY")
        assert secrets["api_key"].env_in("somewhere") is None
    qbit = {s.name: s for s in manifest("qbittorrent").secrets}
    assert qbit["webui_username"].env_in("exporter") == "QBITTORRENT_USERNAME"
    assert qbit["webui_password"].env_in("exporter") == "QBITTORRENT_PASSWORD"
    assert qbit["webui_username"].env_in("main") is None  # qBittorrent reads its login from its own conf


def test_whisparr_has_no_exporter():
    assert "exporter" not in manifest("whisparr").sidecars  # exportarr has no whisparr subcommand


def test_no_exporter_publishes_a_port_or_gets_an_exposure_or_a_route():
    for app_id, (*_, port, __) in EXPORTERS.items():
        m = manifest(app_id)
        exp = m.sidecars["exporter"]
        assert not exp.ports and exp.web_port is None  # no host port (the render tests below confirm it)
        assert exp.network_mode is None  # an exposure is a main-container concept: a sidecar gets no Traefik router
        # the metrics provide is on the exporter's own port, so no main port (LAN or otherwise) can carry it
        assert port not in vpn.main_ports(m) and port not in vpn.main_ports(m, shared=True)
        assert all(r.port != port for r in m.routes.tcp)


# --- the provide container rules ---------------------------------------------------------------


def test_the_metrics_provide_resolves_to_the_exporter_alias():
    entries = {e.capability: e for e in parse_provides(manifest("sonarr"))}
    assert entries["metrics"].container == "exporter" and entries["arr:tv"].container is None
    assert (alias_of("sonarr", "exporter"), alias_of("sonarr", None)) == ("sonarr-exporter", "sonarr")


def test_the_scrape_job_targets_the_exporter_alias_with_the_provides_interval():
    job = yaml.safe_load(scrape("sonarr", "sonarr-exporter:9707", "/metrics", interval=60))["scrape_configs"][0]
    assert (job["job_name"], job["scrape_interval"], job["metrics_path"]) == ("sonarr", "60s", "/metrics")
    assert job["static_configs"][0]["targets"] == ["sonarr-exporter:9707"]
    # a provide without an interval writes no key: every existing job keeps the global 30 s
    assert "scrape_interval" not in yaml.safe_load(scrape("sonarr", "sonarr:8989", "/x"))["scrape_configs"][0]


def _with_provide(**update) -> AppManifest:
    m = manifest()
    return m.model_copy(update={"provides": (*m.provides, m.provides[0].model_copy(update=update))})


def test_a_provide_container_must_name_a_sidecar_with_a_port():
    with pytest.raises(ManifestError, match="provides.metrics.container: 'nope' is not a sidecar of this app"):
        rerender(_with_provide(capability=Capability.METRICS, container="nope", port=1, path="/m"))
    with pytest.raises(ManifestError, match="the provide needs a port"):
        rerender(_with_provide(capability=Capability.METRICS, container="exporter", port=None, path="/m"))
    with pytest.raises(ManifestError, match=r"provides.arr:tv.scrape_interval: for a metrics provide only"):
        rerender(_with_provide(scrape_interval=60))


def _with_secret(**update) -> AppManifest:
    m = manifest()
    return m.model_copy(update={"secrets": (*m.secrets, m.secrets[0].model_copy(update={"name": "other", **update}))})


def test_container_env_names_a_sidecar_the_secret_does_not_already_serve():
    with pytest.raises(ManifestError, match="secrets.other.container_env: unknown sidecar 'nope'"):
        rerender(_with_secret(container_env={"nope": "X"}))
    with pytest.raises(ManifestError, match="secrets.other.container_env: 'exporter' is already in containers"):
        rerender(_with_secret(containers=("exporter",), container_env={"exporter": "X"}))
    with pytest.raises(ManifestError, match="container_env: 'main' must be a sidecar key"):
        rerender(_with_secret(container_env={"main": "X"}))


def test_a_sidecar_link_network_is_allowlisted_per_app_and_sidecar():
    assert {app for app, key in SIDECAR_LINK_NETWORK_ALLOWED if key == "exporter"} == set(EXPORTERS)
    apps = {m.id: m for m in Registry.load().all()}
    assert list(Registry._cross_references(apps)) == []  # the bundled set passes its own allowlists
    m = manifest()
    m = m.model_copy(update={"sidecars": {**m.sidecars,
                                         "helper": m.sidecars["exporter"].model_copy(update={"env": {}, "command": ()})}})
    problems = list(Registry._cross_references({**apps, "sonarr": m}))
    assert "sonarr: containers.helper.link_networks is not allowed" in problems
    m = manifest()
    m = m.model_copy(update={"containers": m.containers.model_copy(
        update={"main": m.containers.main.model_copy(update={"link_networks": ("observe",)})})})
    problems = list(Registry._cross_references({**apps, "sonarr": m}))
    assert "sonarr: containers.main.link_networks is not allowed" in problems


def test_linknet_counts_a_sidecars_networks_as_declared_and_as_a_member():
    m = manifest("sonarr")
    assert linknet.declared(m) == ("observe",)  # link networks only; the Stackhull network is implicit
    assert linknet.container_networks(m, "exporter", "internal") == {linknet.CS, "observe"}
    assert linknet.container_networks(m, "main", "internal") == {linknet.CS}


def test_the_reach_check_judges_the_provide_container_not_main():
    apps = {m.id: m for m in Registry.load().all()}
    assert "prometheus: consumes 'metrics' from sonarr" not in "".join(Registry._cross_references(apps))
    m = manifest()
    m = m.model_copy(update={"sidecars": {**m.sidecars,
                                         "exporter": m.sidecars["exporter"].model_copy(update={"link_networks": ()})}})
    problems = list(Registry._cross_references({**apps, "sonarr": m}))
    assert ("prometheus: consumes 'metrics' from sonarr, but the two share no network "
            "(stack networks / link_networks)") in problems


def test_a_sidecar_link_network_still_publishes_no_port_and_takes_no_device():
    m = manifest()
    port = PortSpec(container=9707, default_host=9707)
    m = m.model_copy(update={"sidecars": {**m.sidecars,
                                         "exporter": m.sidecars["exporter"].model_copy(update={"ports": (port,)})}})
    with pytest.raises(ManifestError, match="sidecars.exporter: a sidecar on a link network publishes no port"):
        rerender(m)


# --- render ------------------------------------------------------------------------------------


def test_the_exporter_sits_on_the_cs_and_observe_networks_and_main_is_unchanged():
    plain = render("sonarr")
    exp, main = plain["services"]["sonarr-exporter"], plain["services"]["sonarr"]
    assert set(exp["networks"]) == {"stackhull", "cs-observe"}
    assert exp["networks"]["stackhull"]["aliases"] == ["sonarr-exporter"]
    assert exp["networks"]["cs-observe"]["aliases"] == ["sonarr-exporter"]
    assert not exp.get("ports") and "network_mode" not in exp
    assert exp["environment"]["APIKEY"] == "${CS_SECRET__API_KEY:?missing}"
    assert exp["environment"]["URL"] == "http://sonarr:8989"
    assert main["environment"]["SONARR__AUTH__APIKEY"] == "${CS_SECRET__API_KEY:?missing}"
    assert "APIKEY" not in main["environment"]
    assert set(main["networks"]) == {"stackhull"}
    assert main["depends_on"] == {"sonarr-exporter": {"condition": "service_started"}}


def test_a_vpn_apps_exporter_stays_on_cs_and_observe_and_never_joins_the_sidecar_network():
    routed = render("sonarr", vpn_group=WG)
    exp = routed["services"]["sonarr-exporter"]
    assert set(exp["networks"]) == {"stackhull", "cs-observe"}
    assert "network_mode" not in exp and not exp.get("ports")
    # main lives in the shared gluetun's namespace; gluetun carries the "sonarr" alias the exporter calls
    assert routed["services"]["sonarr"]["network_mode"] == "container:cs-vpn-gluetun"
    assert "cs-sonarr-vpn" not in routed["networks"]  # no per-app VPN sidecar network was made
    assert "cs-observe" in routed["networks"]


def test_a_non_allowlisted_sidecar_keeps_its_networks_and_is_isolated_as_before():
    services = render("paperless")["services"]
    assert set(services["paperless-gotenberg"]["networks"]) == {"stackhull"}
    assert services["paperless-gotenberg"]["networks"]["stackhull"]["aliases"] == ["paperless-gotenberg"]


def test_the_sidecar_vpn_list_excludes_link_sidecars_only():
    m = manifest("sonarr")
    assert set(m.all_containers) == {"main", "exporter"} and m.vpn_sidecars == {}
    paperless = manifest("paperless")
    assert set(paperless.vpn_sidecars) == set(paperless.sidecars)
    assert vpn.sidecar_network("sonarr") not in render("sonarr", vpn_group=WG)["networks"]


def test_only_the_exporters_are_nonessential():
    # WP-275 (D47): a crash-looping exporter (an old-form API key, WP-274) must never fail its app's health gate,
    # update, rotation or other links. Every other bundled sidecar stays essential: widening this is a review.
    found = {
        (p.parent.name, key)
        for p in sorted(BUNDLED.glob("*/app.yml"))
        for key, spec in load_manifest(p).sidecars.items()
        if not spec.essential
    }
    assert found == {(a, "exporter") for a in EXPORTERS}
