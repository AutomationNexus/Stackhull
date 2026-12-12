"""The per-app cutover (step 5) against the fake daemon."""

from __future__ import annotations

import os

import pytest
import yaml
from _cutover_helpers import build_world

from stackhull.lifecycle import records, stackfiles
from stackhull.migrate import cutover
from stackhull.core.jobs import JobCancelled
from stackhull.migrate.apply import StepError
from stackhull.migrate.steps import s05_cutover


def w(life, tmp_path, monkeypatch, **kw):
    return build_world(life, tmp_path, monkeypatch, **kw)


def svc(x):
    doc = yaml.safe_load((x.rt.paths.stacks / "alpha" / "compose.yml").read_text("utf-8"))
    return doc["services"]["alpha"]


def v1_calls(docker):
    return [c for c in docker.calls if c.method.startswith("v1_")]


def test_happy_path_cuts_over_and_configures(life, tmp_path, monkeypatch):
    x = w(life, tmp_path, monkeypatch, hooks=True)
    scopes = []
    real_locked = x.ctx.locked
    monkeypatch.setattr(x.ctx, "locked", lambda *names: (scopes.append(tuple(names)), real_locked(*names))[1])
    cutover.cutover(x.env, x.app)
    assert ("app:alpha",) in scopes  # the bring-up is serialized with alpha's own jobs
    assert x.led.data["apps"]["alpha"]["state"] == "configured"
    assert [c.method for c in v1_calls(x.docker)] == ["v1_stop", "v1_remove"]
    assert "Alpha" not in x.docker.containers
    assert "cs-alpha" in x.docker.containers
    assert records.get_app(x.rt.db, "alpha").installed
    assert x.marker.read_text().split() == ["adopt", "configure"]


def test_the_cutover_records_the_active_baseline(life, tmp_path, monkeypatch):
    """configure() harvests after its hook, so the baseline is what the cutover left on disk."""
    x = w(life, tmp_path, monkeypatch, hooks=True)
    cutover.cutover(x.env, x.app)
    dep = records.active_deployment(x.rt.db, "alpha")
    rows = {r.path for r in records.deployment_files(x.rt.db, dep.id)}
    assert {".env", "compose.yml"} <= rows
    assert stackfiles.file_drift(x.rt, "alpha", dep) == []


def test_adopt_failure_leaves_zero_v1_calls(life, tmp_path, monkeypatch):
    x = w(life, tmp_path, monkeypatch, hooks=True, fail=("adopt",))
    with pytest.raises(StepError) as e:
        cutover.cutover(x.env, x.app)
    assert e.value.code == "adopt"
    assert v1_calls(x.docker) == []
    assert x.docker.containers["Alpha"].status == "running"
    assert x.led.data["apps"]["alpha"]["state"] == "failed"


def test_unpinned_image_refused_before_anything(life, tmp_path, monkeypatch):
    x = w(life, tmp_path, monkeypatch)
    x.app["image_pinned"] = False
    with pytest.raises(StepError) as e:
        cutover.cutover(x.env, x.app)
    assert e.value.code == "image_unpinned"
    assert v1_calls(x.docker) == []


def test_no_restore_path_refused_before_any_stop(life, tmp_path, monkeypatch):
    x = w(life, tmp_path, monkeypatch)
    (x.led.run_dir / "v1" / "index.json").unlink()
    with pytest.raises(StepError) as e:
        cutover.cutover(x.env, x.app)
    assert e.value.code == "no_restore_path"
    assert v1_calls(x.docker) == []


def test_mount_sources_refusal_before_any_stop(life, tmp_path, monkeypatch):
    x = w(life, tmp_path, monkeypatch)
    x.app["mount_sources"] = {"main:/config": "/srv/v1/old"}
    with pytest.raises(StepError) as e:
        cutover.cutover(x.env, x.app)
    assert e.value.code == "mount_sources"
    assert v1_calls(x.docker) == []


def test_config_mount_is_exact_v1_path(life, tmp_path, monkeypatch):
    x = w(life, tmp_path, monkeypatch)
    src = "/mnt/old/alpha-config"
    x.app["mount_sources"] = {"main:/config": src}
    # the operator's v1 source exists on the host; the POSIX path is not creatable on Windows
    monkeypatch.setattr("stackhull.lifecycle.redeploy._stat", lambda _p: os.stat(tmp_path))
    cutover.cutover(x.env, x.app)
    rec = records.get_app(x.rt.db, "alpha")
    assert rec.options["mount_sources"] == {"main:/config": src}
    assert {"source": src, "target": "/config"} in [{k: v[k] for k in ("source", "target")} for v in svc(x)["volumes"]]


def test_static_ips_and_ports_become_network_options(life, tmp_path, monkeypatch):
    x = w(life, tmp_path, monkeypatch, ports=("192.168.1.5:8080->80/tcp", "[2001:db8::5]:8080->80/tcp"))
    opts = cutover.network_options(x.env, x.app)
    assert opts["static_v4"] == "172.30.0.50" and opts["static_v6"] == "2001:db8:30::50"
    (bind,) = opts["binds"]
    assert bind["family"] == "both" and bind["host_ip_v4"] == "192.168.1.5" and bind["host_port"] == 8080


def test_wildcard_ports_carry_no_host_ip(life, tmp_path, monkeypatch):
    x = w(life, tmp_path, monkeypatch, ports=("0.0.0.0:8080->80/tcp",))
    (bind,) = cutover.network_options(x.env, x.app)["binds"]
    assert "host_ip_v4" not in bind and bind["family"] == "v4"


def test_health_failure_restores_v1_main_then_sidecar(life, tmp_path, monkeypatch):
    x = w(life, tmp_path, monkeypatch, sidecar=True, health=500)
    monkeypatch.setattr("stackhull.lifecycle.health.time.sleep", lambda s: None, raising=False)
    with pytest.raises(Exception):  # noqa: B017 - the gate error type is not part of this test
        cutover.cutover(x.env, x.app)
    ups = [c for c in x.docker.calls if c.method == "v1_scoped_up_no_deps"]
    assert [c.args["service"] for c in ups] == ["alpha", "alphaside"]
    assert x.docker.containers["Alpha"].status == "running"
    assert x.docker.containers["AlphaSide"].status == "running"
    assert "cs-alpha" not in x.docker.containers
    assert x.led.data["apps"]["alpha"]["state"] == "failed"
    assert not records.get_app(x.rt.db, "alpha").installed


def test_restore_waits_out_a_starting_healthcheck(life, tmp_path, monkeypatch):
    x = w(life, tmp_path, monkeypatch)
    x.docker.set_health("Alpha", "starting")
    monkeypatch.setattr(cutover.time, "sleep", lambda s: x.docker.set_health("Alpha", "healthy"))
    assert cutover.restore(x.env, x.app, cutover.targets(x.env, x.app))


def test_restore_reports_a_healthcheck_still_starting_at_the_deadline(life, tmp_path, monkeypatch):
    x = w(life, tmp_path, monkeypatch)
    x.docker.set_health("Alpha", "starting")
    monkeypatch.setattr(cutover, "RESTORE_WAIT", 0.0)
    assert not cutover.restore(x.env, x.app, cutover.targets(x.env, x.app))


def test_configure_failure_leaves_app_up_and_resume_runs_configure_only(life, tmp_path, monkeypatch):
    x = w(life, tmp_path, monkeypatch, hooks=True, fail=("configure",))
    with pytest.raises(StepError) as e:
        cutover.cutover(x.env, x.app)
    assert e.value.code == "configure"
    assert x.led.data["apps"]["alpha"]["state"] == "healthy"
    assert "cs-alpha" in x.docker.containers
    (tmp_path / "fail-configure").unlink()
    before = len(x.docker.calls)
    cutover.cutover(x.env, x.app)
    assert x.led.data["apps"]["alpha"]["state"] == "configured"
    assert all(not c.method.startswith(("v1_", "compose_")) for c in x.docker.calls[before:])


def test_interrupted_cutover_is_undone(life, tmp_path, monkeypatch):
    x = w(life, tmp_path, monkeypatch)
    x.docker.v1_stop("Alpha")
    x.docker.v1_remove("Alpha")
    x.led.set_app("alpha", "v1_removed")
    cutover.undo_open(x.env, x.app)
    assert x.docker.containers["Alpha"].status == "running"
    assert x.led.data["apps"]["alpha"] == {**x.led.data["apps"]["alpha"], "state": "failed", "error": "interrupted"}


def test_undo_open_ignores_apps_in_other_states(life, tmp_path, monkeypatch):
    x = w(life, tmp_path, monkeypatch)
    x.led.set_app("alpha", "configured")
    before = list(x.docker.calls)
    cutover.undo_open(x.env, x.app)
    assert x.docker.calls == before


def test_ledger_and_log_carry_no_secret(life, tmp_path, monkeypatch):
    x = w(life, tmp_path, monkeypatch, hooks=True)
    x.rt.secrets.set("qbittorrent.webui_password", "FAKE-SECRET-do-not-use", kind="password")
    cutover.cutover(x.env, x.app)
    blob = x.ctx.text + "".join(p.read_text("utf-8", "replace") for p in x.led.run_dir.rglob("*.json"))
    assert "FAKE-SECRET-do-not-use" not in blob


def test_static_ips_preserved(life, tmp_path, monkeypatch):
    x = w(life, tmp_path, monkeypatch)
    cutover.cutover(x.env, x.app)
    net = svc(x)["networks"]["cognitivesystems"]
    assert (net["ipv4_address"], net["ipv6_address"]) == ("172.30.0.50", "2001:db8:30::50")


def test_published_ports_identical(life, tmp_path, monkeypatch):
    x = w(life, tmp_path, monkeypatch, ports=("192.168.1.5:8080->80/tcp",))
    cutover.cutover(x.env, x.app)
    assert {"host_ip": "192.168.1.5", "protocol": "tcp", "published": "8080", "target": 80} in svc(x)["ports"]


def test_data_root_mounted_whole(life, tmp_path, monkeypatch):
    x = w(life, tmp_path, monkeypatch, data=True)
    cutover.cutover(x.env, x.app)
    assert {"source": "/srv/cs/data", "target": "/data"} in [{k: v[k] for k in ("source", "target")} for v in svc(x)["volumes"]]


def test_same_digest_and_v1_name_alias(life, tmp_path, monkeypatch):
    from _cutover_helpers import DIGEST

    x = w(life, tmp_path, monkeypatch)
    cutover.cutover(x.env, x.app)
    assert x.docker.containers["cs-alpha"].image.endswith("@" + DIGEST)
    assert "Alpha" in svc(x)["networks"]["cognitivesystems"]["aliases"]


def test_qbit_save_paths_unchanged(life, tmp_path, monkeypatch):
    x = w(life, tmp_path, monkeypatch)
    conf = tmp_path / "v1cfg" / "alpha" / "qBittorrent.conf"
    conf.write_bytes(b"[Preferences]" + bytes([10]) + b"Downloads" + bytes([92]) + b"SavePath=/data/torrents/" + bytes([10]))
    before = conf.read_bytes()
    cutover.cutover(x.env, x.app)
    assert conf.read_bytes() == before


def test_digest_mismatch_restores_v1(life, tmp_path, monkeypatch):
    x = w(life, tmp_path, monkeypatch)
    monkeypatch.setattr(cutover, "health_gate", lambda ctx, m: x.docker.containers["cs-alpha"].__setattr__("image", "example.com/alpha@sha256:" + "ee" * 32))
    with pytest.raises(StepError) as e:
        cutover.cutover(x.env, x.app)
    assert e.value.code == "digest_mismatch"
    assert x.docker.containers["Alpha"].status == "running"


def test_one_app_at_a_time_and_skips(life, tmp_path, monkeypatch):
    x = w(life, tmp_path, monkeypatch, hooks=True)
    ghost = dict(x.app, app_id="ghost", v1_container="Ghost", manifest="missing")
    off = dict(x.app, app_id="off", v1_container="Off", was_running=False)
    edge = dict(x.app, app_id="traefik", v1_container="Traefik")
    x.env.plan.update(apps=[ghost, off, edge, x.app], order=["ghost", "off", "traefik", "alpha"])
    s05_cutover.do(x.env)
    assert [a for a, s in x.led.data["apps"].items() if s["state"] == "skipped"] == ["ghost", "off"]
    assert x.led.data["apps"]["alpha"]["state"] == "configured"
    assert "traefik" not in x.led.data["apps"]
    assert len(x.led.data["checklist"]) == 2
    assert x.led.data["facts"]["cutover"] == {"apps": 1}
    s05_cutover.do(x.env)  # a resumed run touches no configured app
    assert [c.method for c in v1_calls(x.docker)] == ["v1_stop", "v1_remove"]


def test_cancel_before_an_app_makes_no_v1_call(life, tmp_path, monkeypatch):
    x = w(life, tmp_path, monkeypatch)
    x.ctx.steps.append("stop")
    x.ctx.cancel_on = "stop"
    with pytest.raises(JobCancelled):
        s05_cutover.do(x.env)
    assert v1_calls(x.docker) == []


def test_step_undo_restores_an_interrupted_app(life, tmp_path, monkeypatch):
    x = w(life, tmp_path, monkeypatch)
    x.docker.v1_stop("Alpha")
    x.led.set_app("alpha", "v1_stopped")
    s05_cutover.undo(x.env)
    assert x.docker.containers["Alpha"].status == "running"
    assert x.led.data["apps"]["alpha"]["error"] == "interrupted"


# a v1 sidecar keeps its v1 image at cutover (an upgrade could migrate its data past the rollback)
def _mf(**sides):
    from types import SimpleNamespace as N

    return N(v1=N(sidecars={k: (v1,) for k, (v1, _) in sides.items()}),
             all_containers={"main": N(image="example.com/alpha"), **{k: N(image=img) for k, (_, img) in sides.items()}})  # fmt: skip


def _side(name, ref, pinned=True):
    return {"v1_container": name, "image": ref, "image_pinned": pinned}


def test_pins_map_a_v1_sidecar_to_its_manifest_key():
    d = "sha256:" + "5d" * 32
    app = {"sidecars": [_side("BetterDesk_server", f"ghcr.io/unitronix/betterdesk-server@{d}")]}
    m = _mf(server=("BetterDesk_server", "ghcr.io/unitronix/betterdesk-server"))
    assert cutover.pins(app, m, "sha256:main") == {
        "main": {"repo": "example.com/alpha", "digest": "sha256:main"},
        "server": {"repo": "ghcr.io/unitronix/betterdesk-server", "digest": d}}  # fmt: skip


def test_pins_normalise_docker_hub_refs():
    d = "sha256:" + "6e" * 32
    app = {"sidecars": [_side("Paperless_gotenberg", f"gotenberg/gotenberg@{d}"), _side("Paperless_redis", f"redis@{d}")]}
    m = _mf(gotenberg=("Paperless_gotenberg", "docker.io/gotenberg/gotenberg"), redis=("Paperless_redis", "docker.io/library/redis"))
    assert cutover.pins(app, m, "sha256:m") == {
        "main": {"repo": "example.com/alpha", "digest": "sha256:m"},
        "gotenberg": {"repo": "docker.io/gotenberg/gotenberg", "digest": d},
        "redis": {"repo": "docker.io/library/redis", "digest": d}}  # fmt: skip


@pytest.mark.parametrize("side", [
    _side("AlphaSide", "example.com/alphaside@sha256:" + "5d" * 32, pinned=False),  # unpinned on v1
    _side("Unmapped", "example.com/alphaside@sha256:" + "5d" * 32),  # no manifest key for this v1 name
    _side("AlphaSide", "example.com/alphaside:latest"),  # no digest at all
])  # fmt: skip
def test_pins_leave_other_sidecars_on_the_manifest_image(side):
    m = _mf(side=("AlphaSide", "example.com/alphaside"))
    assert cutover.pins({"sidecars": [side]}, m, "sha256:m") == {"main": {"repo": "example.com/alpha", "digest": "sha256:m"}}


def test_cutover_runs_the_sidecar_on_its_v1_digest(life, tmp_path, monkeypatch):
    from _cutover_helpers import DIGEST, SIDE_DIGEST

    x = w(life, tmp_path, monkeypatch, sidecar=True, manifest_sidecar=True)
    cutover.cutover(x.env, x.app)
    assert x.docker.containers["cs-alpha"].image.endswith("@" + DIGEST)
    assert x.docker.containers["cs-alpha-side"].image == "example.com/alphaside@" + SIDE_DIGEST


def test_sidecar_digest_mismatch_restores_v1(life, tmp_path, monkeypatch):
    x = w(life, tmp_path, monkeypatch, sidecar=True, manifest_sidecar=True)
    monkeypatch.setattr(cutover, "health_gate", lambda ctx, m: x.docker.containers["cs-alpha-side"].__setattr__("image", "example.com/alphaside@sha256:" + "ee" * 32))
    with pytest.raises(StepError) as e:
        cutover.cutover(x.env, x.app)
    assert e.value.code == "digest_mismatch"
    assert x.docker.containers["AlphaSide"].status == "running"


# v1's repository (when it is not the manifest's) and, opted in, v1's user stay until the first update
def test_pins_keep_v1s_repository_for_main_and_a_sidecar_when_it_differs():
    d = "sha256:" + "7f" * 32
    app = {"image": f"ghcr.io/jorenn92/maintainerr@{d}", "sidecars": [_side("AlphaSide", f"example.org/old/side@{d}")]}
    m = _mf(side=("AlphaSide", "example.com/alphaside"))
    m.all_containers["main"].image = "ghcr.io/maintainerr/maintainerr"
    assert cutover.pins(app, m, d) == {"main": {"repo": "ghcr.io/jorenn92/maintainerr", "digest": d},
                                       "side": {"repo": "example.org/old/side", "digest": d}}  # fmt: skip


@pytest.mark.parametrize("v1", ["traefik", "docker.io/library/traefik", "library/traefik:3.1", "index.docker.io/library/traefik"])
def test_pins_treat_docker_hub_prefixes_as_the_same_repository(v1):
    m = _mf()
    m.all_containers["main"].image = "docker.io/library/traefik"
    assert cutover.pins({"image": f"{v1}@sha256:m"}, m, "sha256:m")["main"]["repo"] == "docker.io/library/traefik"


def test_cutover_runs_v1s_repository_and_the_check_compares_the_full_ref(life, tmp_path, monkeypatch):
    from _cutover_helpers import DIGEST

    x = w(life, tmp_path, monkeypatch)
    old = f"example.org/oldorg/alpha@{DIGEST}"
    x.app["image"] = old
    cutover.cutover(x.env, x.app)
    assert svc(x)["image"] == old and x.docker.containers["cs-alpha"].image == old
    ref = records.active_deployment(x.rt.db, "alpha").image_refs["main"]
    assert (ref["repo"], ref["digest"], ref["v1"]) == ("example.org/oldorg/alpha", DIGEST, True)


def test_a_same_digest_under_another_repository_is_a_mismatch(life, tmp_path, monkeypatch):
    from _cutover_helpers import DIGEST

    x = w(life, tmp_path, monkeypatch)
    x.app["image"] = f"example.org/oldorg/alpha@{DIGEST}"
    monkeypatch.setattr(cutover, "health_gate", lambda ctx, m: x.docker.containers["cs-alpha"].__setattr__("image", f"example.com/alpha@{DIGEST}"))
    with pytest.raises(StepError) as e:
        cutover.cutover(x.env, x.app)
    assert e.value.code == "digest_mismatch"


@pytest.mark.parametrize(("user", "want"), [("0:0", "0:0"), ("", None)])
def test_runs_as_v1_records_and_renders_v1s_user(life, tmp_path, monkeypatch, user, want):
    import json

    from stackhull.apps.registry import Registry

    x = w(life, tmp_path, monkeypatch)
    mf = tmp_path / "apps" / "alpha" / "app.yml"
    mf.write_text(mf.read_text("utf-8").replace("v1: { container_names: [Alpha] }", "v1: { container_names: [Alpha], cutover: { runs_as: v1 } }"), encoding="utf-8")
    x.rt.registry = Registry.load(tmp_path / "apps")
    doc = x.led.run_dir / "v1" / "inspect" / "container-Alpha.json"
    doc.write_text(json.dumps({"Config": {"User": user, **json.loads(doc.read_text("utf-8"))["Config"]}}), encoding="utf-8")
    cutover.cutover(x.env, x.app)
    assert svc(x).get("user") == want
    assert records.active_deployment(x.rt.db, "alpha").image_refs["main"]["v1_user"] == user
    assert "until its first update" in x.ctx.text
