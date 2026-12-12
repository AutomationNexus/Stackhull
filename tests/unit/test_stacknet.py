"""The pure per-stack network model and the Docker connect/disconnect primitives."""

from __future__ import annotations

import ipaddress
from pathlib import Path
from types import SimpleNamespace

import pytest

from stackhull.apps import linknet, stacknet
from stackhull.apps.manifest import load_manifest
from stackhull.apps.stacks import STACK_IDS
from stackhull.docker.controller import Docker, DockerError
from stackhull.docker.fake import FakeDocker
from stackhull.links import kept

BUNDLED = Path(__file__).parents[2] / "src" / "stackhull" / "apps"


def _manifest(group=None):
    return SimpleNamespace(group=group) if group is not None else SimpleNamespace()


def _row(consumer, provider, *, mode="auto", status="ok"):
    return {"consumer": consumer, "provider": provider, "mode": mode, "status": status}


def _lower(subnet):
    return str(next(ipaddress.ip_network(subnet).subnets(prefixlen_diff=1)))


# -- stack_of / name / labels / is_ours --------------------------------------------------------------


@pytest.mark.parametrize("stack", STACK_IDS)
def test_stack_of_is_the_group_for_every_stack_id(stack):
    assert stacknet.stack_of(_manifest(stack)) == stack


def test_the_builtin_app_is_on_the_core_stack_not_cs_builtin():
    # Traefik (group: builtin) lives on the core network and joins every stack network: there is no cs-builtin
    traefik = load_manifest(BUNDLED / "traefik" / "app.yml")
    assert stacknet.stack_of(traefik) == stacknet.CORE
    assert stacknet.stack_of(_manifest("builtin")) == stacknet.CORE
    assert stacknet.name(stacknet.CORE) == stacknet.CORE


def test_stack_of_never_raises_without_a_group():
    assert stacknet.stack_of(None) == "custom"
    assert stacknet.stack_of(SimpleNamespace()) == "custom"
    assert stacknet.stack_of(_manifest("custom")) == "custom"


def test_name_prefixes_a_stack_and_keeps_core():
    assert [stacknet.name(s) for s in ("arr", "observe", "custom")] == ["cs-arr", "cs-observe", "cs-custom"]
    assert stacknet.name(stacknet.CORE) == stacknet.CORE  # the caller supplies the StackHull network's real name
    assert stacknet.name("arr", prefix="x-") == "x-arr"


def test_labels_and_is_ours():
    lab = stacknet.labels("arr")
    assert lab == {"io.stackhull.managed": "true", "io.stackhull.network": "stack:arr"}
    assert stacknet.is_ours({"Labels": lab}, "arr")
    assert not stacknet.is_ours({"Labels": {**lab, "io.stackhull.network": "stack:media"}}, "arr")
    assert not stacknet.is_ours({"Labels": {}}, "arr")
    assert not stacknet.is_ours(None, "arr")


def test_is_ours_accepts_the_legacy_link_label_on_the_observe_stack():
    # cs-observe IS the observe stack net; a network made earlier still carries the old link label,
    # and the migration recreates it with the stack label. One network, either label.
    legacy = {"Labels": {linknet.MANAGED_LABEL: "true", linknet.NETWORK_LABEL: "link:observe"}}
    assert stacknet.is_ours(legacy, "observe")
    assert stacknet.is_ours({"Labels": stacknet.labels("observe")}, "observe")
    # the legacy label is accepted for that stack only, and an unmanaged network is never ours
    assert not stacknet.is_ours(legacy, "arr")
    assert not stacknet.is_ours({"Labels": {linknet.NETWORK_LABEL: "link:observe"}}, "observe")


# -- spec --------------------------------------------------------------------------------------------


@pytest.mark.parametrize("mode,v6,gw_mode", [
    ("ula", "fd00:1234:5678::/80", "nat"), ("nat66", "2001:db8:1:2::/80", "nat"),
    ("routed", "2001:db8:1:2::/80", "routed")])
def test_spec_is_a_plain_dual_stack_bridge(mode, v6, gw_mode):
    got = stacknet.spec("arr", v4_subnet="10.90.1.0/24", v6_subnet=v6, v6_mode=mode)
    assert got["driver"] == "bridge" and got["internal"] is False and got["enable_ipv6"] is True
    assert got["labels"] == stacknet.labels("arr")
    # the core network (net.network.network_spec) carries the v6 gateway mode too: routed must not become NAT
    assert got["options"] == {"com.docker.network.bridge.gateway_mode_ipv6": gw_mode}
    assert got["ipam"] == [
        {"subnet": "10.90.1.0/24", "gateway": "10.90.1.1", "ip_range": "10.90.1.0/25"},
        {"subnet": v6, "gateway": str(ipaddress.ip_network(v6)[1]), "ip_range": _lower(v6)},
    ]


def test_spec_with_v6_off_has_only_the_v4_pool():
    got = stacknet.spec("media", v4_subnet="10.91.0.0/24", v6_subnet=None, v6_mode="off")
    assert got["enable_ipv6"] is False and got["options"] == {}
    assert got["ipam"] == [{"subnet": "10.91.0.0/24", "gateway": "10.91.0.1", "ip_range": "10.91.0.0/25"}]


def test_spec_accepts_a_network_object_and_needs_a_v6_subnet_when_v6_is_on():
    v4 = ipaddress.ip_network("10.90.1.0/24")
    assert stacknet.spec("arr", v4_subnet=v4, v6_subnet=None, v6_mode="off")["ipam"][0]["subnet"] == str(v4)
    with pytest.raises(ValueError, match="needs a v6 subnet"):
        stacknet.spec("arr", v4_subnet=v4, v6_subnet=None, v6_mode="ula")


# -- memberships -------------------------------------------------------------------------------------

APPS = {"sonarr": _manifest("arr"), "homepage": _manifest("manage"), "plex": _manifest("media")}


def test_memberships_without_links_are_empty():
    assert stacknet.memberships(APPS, []) == {
        "sonarr": frozenset(), "homepage": frozenset(), "plex": frozenset()}


def test_an_active_cross_stack_link_joins_the_providers_stack():
    assert stacknet.memberships(APPS, [_row("homepage", "sonarr")])["homepage"] == frozenset({"arr"})


def test_a_link_in_off_joins_nothing():
    assert stacknet.memberships(APPS, [_row("homepage", "sonarr", mode="off")])["homepage"] == frozenset()


@pytest.mark.parametrize("status", ["ok", "checklist", "pending", "error", "conflict", "exists-unmanaged"])
def test_any_intent_to_link_joins_the_providers_stack(status):
    # pending is every new row's status and stays for a manual link: that is when the first hook needs the provider
    got = stacknet.memberships(APPS, [_row("homepage", "sonarr", status=status)])["homepage"]
    assert got == frozenset({"arr"})


def test_a_manual_pending_link_joins():
    got = stacknet.memberships(APPS, [_row("homepage", "sonarr", mode="manual", status="pending")])["homepage"]
    assert got == frozenset({"arr"})


def test_an_inactive_link_joins_nothing():
    assert stacknet.memberships(APPS, [_row("homepage", "sonarr", status="inactive")])["homepage"] == frozenset()


def test_a_row_kept_only_to_report_leftovers_joins_nothing():
    row = {**_row("homepage", "sonarr", status="error"), "last_error": f"refused; {kept.text('homepage')}"}
    assert stacknet.memberships(APPS, [row])["homepage"] == frozenset()
    other = {**_row("homepage", "sonarr", status="error"), "last_error": "sonarr returned 500"}
    assert stacknet.memberships(APPS, [other])["homepage"] == frozenset({"arr"})  # an ordinary error still joins


def test_no_row_joins_nothing():
    assert stacknet.memberships(APPS, [])["homepage"] == frozenset()


def test_a_link_to_the_builtin_app_joins_nothing():
    # Traefik is on the core network and joins every stack net itself: there is no cs-builtin for a consumer to join
    apps = {**APPS, "traefik": _manifest("builtin")}
    assert stacknet.memberships(apps, [_row("homepage", "traefik")])["homepage"] == frozenset()


def test_maintainerr_joins_cs_media_by_the_tautulli_link_alone():
    # only the media-stats row is needed (Plex not linked); media-server would have pulled it there by accident
    apps = {a: load_manifest(BUNDLED / a / "app.yml") for a in ("maintainerr", "tautulli", "plex")}
    got = stacknet.memberships(apps, [_row("maintainerr", "tautulli")])
    assert got["maintainerr"] == frozenset({"media"}) and got["tautulli"] == frozenset()


def test_a_provider_in_the_consumers_own_stack_adds_no_join():
    apps = {"homepage": _manifest("manage"), "other": _manifest("manage")}
    assert stacknet.memberships(apps, [_row("homepage", "other")])["homepage"] == frozenset()


def test_a_removed_provider_joins_nothing():
    assert stacknet.memberships(APPS, [_row("homepage", "gone")])["homepage"] == frozenset()


def test_a_custom_provider_or_consumer_joins_nothing():
    apps = {"homepage": _manifest("manage"), "mine": _manifest("custom"), "sonarr": _manifest("arr")}
    assert stacknet.memberships(apps, [_row("homepage", "mine")])["homepage"] == frozenset()
    assert stacknet.memberships(apps, [_row("mine", "sonarr")])["mine"] == frozenset()


def test_a_row_for_an_unknown_consumer_is_ignored():
    assert stacknet.memberships(APPS, [_row("gone", "sonarr")]) == {
        "sonarr": frozenset(), "homepage": frozenset(), "plex": frozenset()}


# -- FakeDocker network_connect / network_disconnect -------------------------------------------------


def test_fake_connect_adds_the_endpoint_with_aliases_and_addresses():
    fake = FakeDocker()
    fake.add_network("cs-arr", subnets=["10.90.1.0/24"], enable_ipv6=True)
    fake.add_container("cs-sonarr")
    fake.network_connect("cs-arr", "cs-sonarr", aliases=["sonarr"], ipv4="10.90.1.5", ipv6="fd00::5")
    endpoint = fake.inspect_container("cs-sonarr")["NetworkSettings"]["Networks"]["cs-arr"]
    assert endpoint["Aliases"] == ["sonarr"]
    assert endpoint["IPAddress"] == "10.90.1.5" and endpoint["GlobalIPv6Address"] == "fd00::5"
    entry = next(iter(fake.network_inspect("cs-arr")["Containers"].values()))
    assert (entry["Name"], entry["IPv4Address"], entry["IPv6Address"]) == ("cs-sonarr", "10.90.1.5", "fd00::5")


def test_fake_connect_defaults_the_alias_to_the_container_name():
    fake = FakeDocker()
    fake.add_network("cs-arr", subnets=["10.90.1.0/24"])
    fake.add_container("cs-sonarr")
    fake.network_connect("cs-arr", "cs-sonarr")
    assert fake.inspect_container("cs-sonarr")["NetworkSettings"]["Networks"]["cs-arr"]["Aliases"] == ["cs-sonarr"]


def test_fake_connect_errors_on_an_unknown_container_or_network_or_a_second_attach():
    fake = FakeDocker()
    fake.add_network("cs-arr", subnets=["10.90.1.0/24"])
    fake.add_container("cs-sonarr")
    with pytest.raises(DockerError):
        fake.network_connect("cs-arr", "ghost")
    with pytest.raises(DockerError):
        fake.network_connect("cs-nope", "cs-sonarr")
    fake.network_connect("cs-arr", "cs-sonarr")
    with pytest.raises(DockerError, match="already exists"):
        fake.network_connect("cs-arr", "cs-sonarr")
    assert fake.calls[-1].method == "network_connect"


def test_fake_disconnect_removes_the_endpoint_and_errors_when_not_attached():
    fake = FakeDocker()
    fake.add_network("cs-arr", subnets=["10.90.1.0/24"])
    fake.add_container("cs-sonarr")
    fake.network_connect("cs-arr", "cs-sonarr")
    fake.network_disconnect("cs-arr", "cs-sonarr")
    assert "cs-arr" not in fake.inspect_container("cs-sonarr")["NetworkSettings"]["Networks"]
    assert fake.network_inspect("cs-arr")["Containers"] == {}
    with pytest.raises(DockerError, match="not connected"):
        fake.network_disconnect("cs-arr", "cs-sonarr")
    with pytest.raises(DockerError):
        fake.network_disconnect("cs-nope", "cs-sonarr")
    with pytest.raises(DockerError):
        fake.network_disconnect("cs-arr", "ghost")


# -- the real controller's request shape -------------------------------------------------------------


class _Api:
    def __init__(self):
        self.posts, self.disconnects = [], []

    def _url(self, pathfmt, *args):
        return pathfmt.format(*args)

    def _post_json(self, url, data):
        self.posts.append((url, data))
        return object()

    def _raise_for_status(self, res):
        pass

    def disconnect_container_from_network(self, container, net_id, force=False):
        self.disconnects.append((container, net_id, force))


class _Sdk:
    def __init__(self):
        self.api = _Api()


def test_the_real_network_connect_posts_the_endpoint_config():
    sdk = _Sdk()
    Docker(client=sdk).network_connect("cs-arr", "cs-sonarr", aliases=("sonarr",),
                                       ipv4="10.90.1.5", ipv6="fd00::5", gw_priority=2)  # fmt: skip
    assert sdk.api.posts == [("/networks/cs-arr/connect", {
        "Container": "cs-sonarr",
        "EndpointConfig": {"Aliases": ["sonarr"],
                           "IPAMConfig": {"IPv4Address": "10.90.1.5", "IPv6Address": "fd00::5"},
                           "GwPriority": 2},
    })]


def test_the_real_network_connect_omits_unset_endpoint_fields():
    sdk = _Sdk()
    Docker(client=sdk).network_connect("cs-arr", "cs-sonarr")
    assert sdk.api.posts == [("/networks/cs-arr/connect", {"Container": "cs-sonarr", "EndpointConfig": {}})]


def test_the_real_network_disconnect_calls_the_sdk():
    sdk = _Sdk()
    Docker(client=sdk).network_disconnect("cs-arr", "cs-sonarr", force=True)
    assert sdk.api.disconnects == [("cs-sonarr", "cs-arr", True)]
