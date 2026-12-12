"""WP-128: the apps that read v1's dumped certificates become ``certs.consumers`` in step 4, and rollback undoes it.

Synthetic names only (example.com, RFC 1918, 2001:db8).
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from _cutover_helpers import build_world
from _lifecycle_helpers import write_app
from test_migrate_certs import acme
from v1_fixture import acme_file, add_app, build_v1

from stackhull.apps.registry import Registry
from stackhull.certs import store, swap
from stackhull.docker.fake import throwaway_bundle
from stackhull.migrate import rollback
from stackhull.migrate.dryrun import Probes, render_text, run_dry_run
from stackhull.migrate.readonly import ReadOnlyDocker
from stackhull.migrate.steps import s04_certs

# ------------------------------------------------------------------ the dry-run's detection


def v1_host(tmp_path, *, dumper=True, plex_status="running"):
    """A v1 host whose dumper writes ``shared/certificates/ssl``; Plex and Stalwart mount it, SFTPGo mounts ``shared``."""
    fx = build_v1(tmp_path, containers=False)
    c = fx.config_root
    ssl = c / "shared" / "certificates" / "ssl"
    ssl.mkdir(parents=True)
    for n in ("Plex", "Stalwart", "SFTPGo", "Sonarr"):
        (c / n).mkdir()
    acme = c / "Traefik" / "lets_encrypt_ssl.json"
    add_app(fx, "Traefik", port=443, mounts=((acme, "/lets_encrypt_ssl.json"),))
    if dumper:
        add_app(fx, "Traefik_cert_dumper", mounts=((acme, "/traefik/lets_encrypt_ssl.json"), (ssl, "/output")))
    add_app(fx, "Plex", status=plex_status, mounts=((c / "Plex", "/config"), (ssl, "/ssl")))
    add_app(fx, "Stalwart", mounts=((c / "Stalwart", "/opt/stalwart"), (ssl, "/opt/certs")))
    add_app(fx, "SFTPGo", mounts=((c / "SFTPGo", "/var/lib/sftpgo"), (c / "shared", "/shared")))
    add_app(fx, "Sonarr", mounts=((c / "Sonarr", "/config"), (ssl, "/ssl")))  # reads it, but has no certs capability
    return fx


def dry(fx, tmp_path):
    return run_dry_run(fx.state_path, ReadOnlyDocker(fx.docker), fx.env, Registry.load(),
                       state_dir=tmp_path / "mgr" / "state", probes=Probes(statvfs=None))  # fmt: skip


def test_the_dry_run_lists_every_app_that_mounted_the_dumper_output(tmp_path):
    rep = dry(v1_host(tmp_path), tmp_path)
    assert rep.plan.edge["cert_consumers"] == ["plex", "sftpgo", "stalwart"]
    sec = rep.sections[4]
    assert sec.data["cert_consumers"] == ["plex", "sftpgo", "stalwart"]
    text = "\n".join(render_text(rep.to_dict()))
    assert "cert consumers (v1 mounted the cert dumper's output): plex, sftpgo, stalwart" in text


def test_no_dumper_means_no_cert_consumer(tmp_path):
    rep = dry(v1_host(tmp_path, dumper=False), tmp_path)
    assert rep.plan.edge["cert_consumers"] == []
    assert "cert consumers (v1 mounted the cert dumper's output): none" in rep.sections[4].lines


def test_an_app_stopped_in_v1_is_not_a_consumer(tmp_path):
    rep = dry(v1_host(tmp_path, plex_status="exited"), tmp_path)
    assert rep.plan.edge["cert_consumers"] == ["sftpgo", "stalwart"]


# ------------------------------------------------------------------ step 4 and its undo


class _Store:
    """The runtime's settings store, reduced to ``update``: patch one group (the real ``rt.settings`` reloads)."""

    def __init__(self, rt):
        self.rt = rt

    def update(self, group, patch, *, actor):
        s = self.rt.settings
        self.rt.settings = s.model_copy(update={group: getattr(s, group).model_copy(update=patch)})


@pytest.fixture
def world(life, tmp_path, monkeypatch):
    monkeypatch.setattr(store, "chown", lambda *a: None)
    if os.name == "nt":  # symlinks need a privilege here; a file holding the target is enough
        monkeypatch.setattr(store.os, "symlink", lambda src, dst: Path(dst).write_text(src))
    root = tmp_path / "apps"
    write_app(root, "beta", mounts=[{"kind": "certs", "target": "/opt/certs"}])
    mf = root / "beta" / "app.yml"
    mf.write_text(mf.read_text("utf-8") + "capabilities: [certs]\ncerts: { pfx: false, verify_ports: [] }\n", encoding="utf-8")
    x = build_world(life, tmp_path, monkeypatch)
    x.rt.store = _Store(x.rt)
    (tmp_path / "le").mkdir()
    x.acme = tmp_path / "le" / "acme.json"
    x.docker.add_container("traefik", image="example.com/traefik:1", project="cognitivesystems", service="traefik",
                           inspect_extra={"Mounts": [{"Source": str(tmp_path / "le")}]})  # fmt: skip
    x.env.report["plan"]["edge"]["cert_consumers"] = ["alpha", "beta", "ghost"]  # alpha: no capability; ghost: unknown
    return x


def consumers(x):
    return list(x.rt.settings.certs.consumers)


def test_step_4_opts_the_planned_consumers_in_after_the_import(world):
    acme(world.acme, throwaway_bundle(["example.com", "*.example.com"]))
    s04_certs.STEP.do(world.env)
    assert consumers(world) == ["beta"]
    assert world.led.data["facts"]["cert_consumers"] == {"added": ["beta"]}
    assert swap.cert_for(world.rt, world.rt.registry.get("beta")) == "default"  # step 5 renders the certs mount
    assert swap.cert_for(world.rt, world.rt.registry.get("alpha")) is None
    assert any("beta opted in as cert consumers" in line for line in world.ctx.lines)


def test_without_an_imported_certificate_nothing_is_opted_in(world):
    s04_certs.STEP.do(world.env)  # no acme.json: a checklist item
    assert consumers(world) == []
    assert "cert_consumers" not in world.led.data["facts"]


def test_a_rerun_keeps_the_fact_and_the_setting(world):
    acme(world.acme, throwaway_bundle(["example.com", "*.example.com"]))
    s04_certs.STEP.do(world.env)
    s04_certs.STEP.undo(world.env)  # the driver's undo before a retry of an interrupted step
    assert consumers(world) == []
    s04_certs.STEP.do(world.env)
    s04_certs.STEP.do(world.env)
    assert consumers(world) == ["beta"]
    assert world.led.data["facts"]["cert_consumers"] == {"added": ["beta"]}


def test_rollback_removes_only_what_step_4_added(world):
    world.rt.store.update("certs", {"consumers": []}, actor="operator")
    acme(world.acme, throwaway_bundle(["example.com", "*.example.com"]))
    s04_certs.STEP.do(world.env)
    rollback._undo(world.env, "s4")  # the rollback walk's dispatch
    assert consumers(world) == []
    assert any("beta no longer cert consumers" in line for line in world.ctx.lines)


def test_an_operator_consumer_survives_the_undo(world):
    acme(world.acme, throwaway_bundle(["example.com", "*.example.com"]))
    s04_certs.STEP.do(world.env)
    s04_certs.STEP.undo(world.env)
    world.rt.store.update("certs", {"consumers": ["beta"]}, actor="operator")  # the operator's own choice
    world.led.data["facts"].pop("cert_consumers")
    s04_certs.STEP.do(world.env)
    assert world.led.data["facts"]["cert_consumers"] == {"added": []}
    s04_certs.STEP.undo(world.env)
    assert consumers(world) == ["beta"]


def test_the_v1_fixture_dumper_without_mounts_plans_no_consumer(tmp_path):
    fx = build_v1(tmp_path)
    acme_file(fx.config_root / "Traefik" / "lets_encrypt_ssl.json", fx.canaries)
    assert dry(fx, tmp_path).plan.edge["cert_consumers"] == []
