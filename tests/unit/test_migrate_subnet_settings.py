"""Step 9, the trusted-networks assert (synthetic RFC 1918 and 2001:db8 networks)."""

from __future__ import annotations

import pytest
import yaml
from _edge_helpers import edge_world

from stackhull.migrate.apply import StepError
from stackhull.migrate.steps import s09_subnet_settings as s9

REQ = ["172.30.0.0/16", "2001:db8:30::/64"]


def write_traefik(x, ips, second=None):
    d = x.rt.paths.root / "traefik"
    d.mkdir(parents=True, exist_ok=True)
    points = {"web": {"forwardedHeaders": {"trustedIPs": ips}}, "websecure": {"forwardedHeaders": {"trustedIPs": second or ips}}}
    (d / "static.yml").write_text(yaml.safe_dump({"entryPoints": points}), encoding="utf-8")


def write_stalwart(x, tmp_path, nets, skip=None):
    cfg = tmp_path / "stal"
    (cfg / "etc").mkdir(parents=True, exist_ok=True)
    rows = "".join(f'server.listener.{n}.proxy.trusted-networks = {nets!r}\n'.replace("'", '"') for n in s9.LISTENERS if n != skip)
    (cfg / "etc" / "config.toml").write_text(rows, encoding="utf-8")
    x.env.plan["apps"].append({"app_id": "stalwart", "config_mounts": {"/opt/stalwart": str(cfg)}})


@pytest.fixture
def x(life, tmp_path, monkeypatch):
    w = edge_world(life, tmp_path, monkeypatch)
    monkeypatch.setattr(s9, "trusted_cidrs", lambda settings: REQ)
    w.env.plan["v1_values"] = {"trusted_proxy_cidrs": ["172.30.0.0/24"], "stalwart_trusted_networks": ["172.30.0.0/24"]}
    return w


def test_both_lists_covering_v1_and_the_required_networks_pass(x, tmp_path):
    write_traefik(x, [*REQ, "10.0.0.0/8"])
    write_stalwart(x, tmp_path, [*REQ])
    s9.do(x.env)
    facts = x.led.data["facts"]["subnet_settings"]
    assert facts["traefik_trusted_ips"]["found"] and facts["stalwart_trusted_networks"]["networks"] == sorted(REQ)
    assert "10.0.0.0/8" in facts["traefik_trusted_ips"]["added"] + facts["traefik_trusted_ips"]["networks"]


def test_a_v1_network_that_the_traefik_render_dropped_fails(x, tmp_path):
    x.env.plan["v1_values"]["trusted_proxy_cidrs"] = ["192.168.50.0/24"]
    write_traefik(x, REQ)
    write_stalwart(x, tmp_path, REQ)
    with pytest.raises(StepError) as ei:
        s9.do(x.env)
    assert ei.value.code == "traefik_trusted_ips"


def test_a_required_network_missing_from_traefik_fails(x, tmp_path):
    write_traefik(x, REQ[:1])
    write_stalwart(x, tmp_path, REQ)
    with pytest.raises(StepError) as ei:
        s9.do(x.env)
    assert ei.value.code == "traefik_trusted_ips"


def test_one_entrypoint_missing_a_network_counts_as_missing(x, tmp_path):
    write_traefik(x, REQ, second=REQ[:1])
    write_stalwart(x, tmp_path, REQ)
    with pytest.raises(StepError):
        s9.do(x.env)


def test_stalwart_with_one_listener_short_fails(x, tmp_path):
    write_traefik(x, REQ)
    write_stalwart(x, tmp_path, REQ, skip="imaptls")
    with pytest.raises(StepError) as ei:
        s9.do(x.env)
    assert ei.value.code == "stalwart_trusted_networks"


def test_a_missing_file_fails_only_when_v1_trusted_something(x, tmp_path):
    write_traefik(x, REQ)
    with pytest.raises(StepError) as ei:
        s9.do(x.env)  # v1 trusted a network in Stalwart, and there is no config.toml
    assert ei.value.code == "stalwart_trusted_networks"
    x.env.plan["v1_values"]["stalwart_trusted_networks"] = []
    s9.do(x.env)
    assert x.led.data["facts"]["subnet_settings"]["stalwart_trusted_networks"] == {"found": False}


def test_a_stalwart_stopped_in_v1_with_its_own_config_is_skipped(x, tmp_path):
    write_traefik(x, REQ)
    write_stalwart(x, tmp_path, ["172.30.0.0/24"])  # v1's own, unedited: none of the required networks
    x.env.plan["apps"][-1]["was_running"] = False
    s9.do(x.env)  # step 5 skipped it, nothing reaches it
    assert x.led.data["facts"]["subnet_settings"]["stalwart_trusted_networks"] == {"found": False, "skipped": "stopped in v1"}


@pytest.mark.parametrize("was_running", [True, False])
def test_a_cut_over_stalwart_without_the_cidrs_still_fails(x, tmp_path, was_running):
    write_traefik(x, REQ)
    write_stalwart(x, tmp_path, ["172.30.0.0/24"])
    x.env.plan["apps"][-1]["was_running"] = was_running
    if not was_running:
        x.led.set_app("stalwart", "configured")  # the ledger wins over the plan
    with pytest.raises(StepError) as ei:
        s9.do(x.env)
    assert ei.value.code == "stalwart_trusted_networks"


@pytest.mark.parametrize(("ledger", "was_running", "checked"), [
    ("skipped", False, False),  # stopped in v1: step 5 skipped it and nothing reaches it
    ("skipped", True, True),  # no manifest, still running in v1 behind the new edge: the check is the guard
    (None, True, True),  # never in step 5's ledger but running in v1: still behind the new edge
    ("configured", False, True),  # cut over: the ledger wins over the plan
])  # fmt: skip
def test_a_stalwart_left_in_v1_is_checked_only_while_it_runs(x, tmp_path, ledger, was_running, checked):
    """The ledger's ``skipped`` alone does not skip the check; a stopped stalwart does."""
    write_traefik(x, REQ)
    write_stalwart(x, tmp_path, ["172.30.0.0/24"])  # v1's own, unedited: none of the required networks
    x.env.plan["apps"][-1]["was_running"] = was_running
    if ledger:
        x.led.set_app("stalwart", ledger)
    assert s9.stalwart_checked(x.env) is checked
    if checked:
        with pytest.raises(StepError) as ei:
            s9.do(x.env)
        assert ei.value.code == "stalwart_trusted_networks"
    else:
        s9.do(x.env)
        assert x.led.data["facts"]["subnet_settings"]["stalwart_trusted_networks"]["skipped"] == "stopped in v1"
