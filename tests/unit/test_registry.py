"""Registry discovery, cross-references, graph and cycles (temporary apps dir)."""

from __future__ import annotations

import pytest

from stackhull.apps.manifest import parse_manifest
from stackhull.apps.registry import DependencyCycleError, Registry, RegistryError
from stackhull.links.capabilities import Capability

TEMPLATE = """
id: {id}
name: {id}
group: manage
manifest_version: 1
containers:
  main:
    image: example/{id}
    runs_as: image
    web_port: 80
    mounts_from: {mounts_from}
exposure: {{ default: lan, allowed: [lan] }}
health: {{ docker: {{ container: main }} }}
requires: {requires}
provides: {provides}
consumes: {consumes}
"""


def write(root, id, requires=(), mounts_from=(), provides=(), consumes=(), dirname=None):
    """Write a minimal manifest for ``id`` under ``root``."""
    d = root / (dirname or id)
    d.mkdir(parents=True, exist_ok=True)
    mf = [{"app": a, "subpath": "x", "target": f"/m/{a}"} for a in mounts_from]
    (d / "app.yml").write_text(
        TEMPLATE.format(
            id=id,
            requires=list(requires),
            mounts_from=mf,
            provides=list(provides),
            consumes=[{"capability": c, "need": "optional"} for c in consumes],
        ),
        encoding="utf-8",
    )


def test_discovery_skips_private_and_loose_files(tmp_path):
    write(tmp_path, "alpha")
    (tmp_path / "_hidden").mkdir()
    (tmp_path / ".git").mkdir()
    (tmp_path / "empty").mkdir()
    (tmp_path / "notes.txt").write_text("x")
    assert [m.id for m in Registry.load(tmp_path).all()] == ["alpha"]


def test_directory_name_must_equal_id(tmp_path):
    write(tmp_path, "alpha", dirname="beta")
    with pytest.raises(RegistryError, match="must equal its directory name"):
        Registry.load(tmp_path)


def test_errors_from_two_broken_files_reported_together(tmp_path):
    for name in ("one", "two"):
        d = tmp_path / name
        d.mkdir()
        (d / "app.yml").write_text(f"id: {name}\nbogus: 1\n")
    with pytest.raises(RegistryError) as exc:
        Registry.load(tmp_path)
    msg = str(exc.value)
    assert "one/app.yml" in msg and "two/app.yml" in msg and "bogus" in msg


def test_requires_unknown_app_fails(tmp_path):
    write(tmp_path, "alpha", requires=["ghost"])
    with pytest.raises(RegistryError, match="requires unknown app 'ghost'"):
        Registry.load(tmp_path)


def test_mounts_from_unknown_app_fails(tmp_path):
    write(tmp_path, "alpha", mounts_from=["ghost"])
    with pytest.raises(RegistryError, match="mounts_from names unknown app"):
        Registry.load(tmp_path)


def test_mounts_from_implies_dependency(tmp_path):
    write(tmp_path, "alpha")
    write(tmp_path, "beta", mounts_from=["alpha"])
    r = Registry.load(tmp_path)
    assert r.dependencies("beta") == ("alpha",)
    assert r.install_order(["beta"]) == ["alpha", "beta"]
    assert r.dependents("alpha") == ("beta",)


def test_cycle_detected_with_path(tmp_path):
    write(tmp_path, "a", requires=["b"])
    write(tmp_path, "b", requires=["a"])
    with pytest.raises(DependencyCycleError, match="a -> b -> a"):
        Registry.load(tmp_path)


def test_cycle_only_through_mounts_from(tmp_path):
    write(tmp_path, "a", mounts_from=["c"])
    write(tmp_path, "b", requires=["a"])
    write(tmp_path, "c", requires=["b"])
    with pytest.raises(DependencyCycleError, match="a -> c -> b -> a"):
        Registry.load(tmp_path)


def test_install_order_deterministic_dependencies_first(tmp_path):
    write(tmp_path, "zed", requires=["mid"])
    write(tmp_path, "mid", requires=["base"])
    write(tmp_path, "base")
    write(tmp_path, "other")
    r = Registry.load(tmp_path)
    assert r.install_order(["zed"]) == ["base", "mid", "zed"]
    assert r.install_order(["zed", "other"]) == ["base", "other", "mid", "zed"]
    assert r.install_order(["other", "zed"]) == r.install_order(["zed", "other"])
    assert r.dependencies("zed") == ("base", "mid")
    assert r.dependencies("base") == ()


def test_dependents(tmp_path):
    write(tmp_path, "base")
    write(tmp_path, "x", requires=["base"])
    write(tmp_path, "y", requires=["base"])
    r = Registry.load(tmp_path)
    assert r.dependents("base") == ("x", "y")
    assert r.dependents("x") == ()


def test_providers_and_consumers(tmp_path):
    write(tmp_path, "svc", provides=["cf-solver"])
    write(tmp_path, "cli", consumes=["cf-solver", "media-server"])
    r = Registry.load(tmp_path)
    assert r.providers_of(Capability.CF_SOLVER) == ("svc",)
    assert r.providers_of(Capability.MEDIA_SERVER) == ()
    assert r.consumers_of(Capability.CF_SOLVER) == ("cli",)
    assert r.consumers_of(Capability.MEDIA_SERVER) == ("cli",)


def test_unknown_app_lookup(tmp_path):
    write(tmp_path, "alpha")
    r = Registry.load(tmp_path)
    assert r.get("alpha").id == "alpha"
    with pytest.raises(RegistryError, match="unknown app"):
        r.get("nope")
    with pytest.raises(RegistryError):
        r.install_order(["nope"])


# WP-261d (ADR-093): the link-network allowlist and the reachability check
LINKED = """
id: {id}
name: {id}
group: observe
manifest_version: 1
containers:
  main:
    image: example/{id}
    runs_as: image
    web_port: 80
{net}
exposure: {{ default: internal, allowed: [internal, domain] }}
health: {{ docker: {{ container: main }} }}
provides: {provides}
consumes: {consumes}
"""


def write_linked(root, id, net="", provides=(), consumes=(), group="observe"):
    (root / id).mkdir(parents=True, exist_ok=True)
    (root / id / "app.yml").write_text(LINKED.format(
        id=id, net=net, provides=list(provides),
        consumes=[{"capability": c, "need": "optional"} for c in consumes]).replace(
            "group: observe", f"group: {group}"), encoding="utf-8")  # fmt: skip


OBSERVE_ONLY = "    link_networks: [observe]\n    on_default_network: false"


def test_the_link_network_allowlist_rejects_an_app_outside_it(tmp_path):
    write_linked(tmp_path, "intruder", net="    link_networks: [observe]")
    with pytest.raises(RegistryError, match=r"intruder: containers.main.link_networks is not allowed$"):
        Registry.load(tmp_path)


def test_leaving_the_cs_network_is_allowlisted_too(tmp_path):
    write_linked(tmp_path, "intruder", net=OBSERVE_ONLY)
    with pytest.raises(RegistryError, match="intruder: containers.main.link_networks is not allowed"):
        Registry.load(tmp_path)


def test_a_custom_provider_contributes_no_cross_stack_join(tmp_path):
    """D50: off the Stackhull network, the consumer shares nothing with a custom provider (a custom app cannot be linked)."""
    write_linked(tmp_path, "alloy", net=OBSERVE_ONLY, consumes=["log-store"])
    write_linked(tmp_path, "store", group="custom",
                 provides=[{"capability": "log-store", "port": 3100, "path": "/"}])
    consumer = parse_manifest((tmp_path / "alloy" / "app.yml").read_text(encoding="utf-8"), "alloy/app.yml")
    provider = parse_manifest((tmp_path / "store" / "app.yml").read_text(encoding="utf-8"), "store/app.yml")
    problems = list(Registry._cross_references({"alloy": consumer, "store": provider}))
    assert ("alloy: consumes 'log-store' from store, but the two share no network "
            "(stack networks / link_networks)") in problems


def test_a_cross_stack_pair_passes_without_a_declared_link_network(tmp_path):
    """D50: the consumer joins the provider's stack net while linked, so no link network is needed."""
    write_linked(tmp_path, "alloy", net=OBSERVE_ONLY, consumes=["log-store"])
    write_linked(tmp_path, "store", group="files",
                 provides=[{"capability": "log-store", "port": 3100, "path": "/"}])
    assert {m.id for m in Registry.load(tmp_path).all()} == {"alloy", "store"}


def test_a_provider_on_the_shared_link_network_passes(tmp_path):
    write_linked(tmp_path, "alloy", net=OBSERVE_ONLY, consumes=["log-store"])
    write_linked(tmp_path, "loki", net=OBSERVE_ONLY, provides=[{"capability": "log-store", "port": 3100, "path": "/"}])
    assert {m.id for m in Registry.load(tmp_path).all()} == {"alloy", "loki"}


def test_the_builtin_app_is_reachable_from_an_app_off_the_cs_network(tmp_path):
    """D50: Traefik (group builtin, the core stack) joins every stack network, so any consumer reaches it."""
    write_linked(tmp_path, "alloy", net=OBSERVE_ONLY, consumes=["metrics"])
    write_linked(tmp_path, "edge", group="builtin",
                 provides=[{"capability": "metrics", "port": 8082, "path": "/metrics"}])
    assert {m.id for m in Registry.load(tmp_path).all()} == {"alloy", "edge"}


def test_the_real_catalog_passes_the_link_network_checks():
    reg = Registry.load()
    assert {m.id for m in reg.all() if m.containers.main.link_networks} == {
        "traefik", "loki", "alloy", "prometheus", "grafana", "ntfy", "uptime-kuma", "homepage"}
    assert {m.id for m in reg.all() if not m.containers.main.on_default_network} == {"loki", "alloy", "prometheus"}


def test_only_the_four_arrs_mark_a_strict_api_key_format():
    # WP-274: exportarr parses the key strictly only in its arr subcommands; SABnzbd's exporter takes any key
    assert {m.id for m in Registry.load().all() if any(s.format == "api_key_alnum" for s in m.secrets)} == {
        "lidarr", "prowlarr", "radarr", "sonarr"}


def test_check_packs_does_not_mutate(tmp_path):
    base, pack = tmp_path / "base", tmp_path / "pack"
    write(base, "alpha")
    write(pack, "pk", requires=("alpha",))
    write(pack, "orphan", requires=("ghost",))
    registry = Registry.load(base)
    pk = parse_manifest((pack / "pk" / "app.yml").read_text(encoding="utf-8"), "pk/app.yml")
    orphan = parse_manifest((pack / "orphan" / "app.yml").read_text(encoding="utf-8"), "orphan/app.yml")
    alpha = registry.get("alpha")
    before = registry.all()
    merged = registry.check_packs({"pk": pk})
    assert set(merged) == {"alpha", "pk"} and registry.all() == before
    with pytest.raises(RegistryError, match="unknown app"):
        registry.get("pk")
    with pytest.raises(RegistryError, match="ghost"):
        registry.check_packs({"orphan": orphan})
    with pytest.raises(RegistryError, match="taken"):
        registry.check_packs({"alpha": alpha})
    assert registry.all() == before and registry.source_of("alpha") == "bundled"
    registry.set_packs({"pk": pk}, {"pk": pack / "pk"})  # set_packs runs the same check, then swaps
    assert registry.source_of("pk") == "pack" and set(registry.check_packs({})) == {"alpha"}
