"""The built-in Traefik manifest, ``kind: state`` mounts, ``command`` and the pin rule."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest
from _api_helpers import make_api
from _render_helpers import ROOT, ctx
from _render_helpers import settings as make_settings

from stackhull.apps.manifest import ManifestError, load_manifest, parse_manifest
from stackhull.docker.images import HELPER_IMAGES, pin_parts
from stackhull.lifecycle.redeploy import LifecycleError, _builtin_digest
from stackhull.render.compose import render_app

TRAEFIK = ROOT / "src/stackhull/apps/traefik/app.yml"
BASE = """
id: demo
name: Demo
group: {group}
manifest_version: 1
containers:
  main:
    image: example.com/demo
    tag: "1"
    runs_as: image
    web_port: 80
    mounts: [{mount}]
exposure: {{ default: lan, allowed: [lan] }}
health: {{ tcp: {{ container: main, port: 80 }} }}
"""


def demo(mount, group="builtin"):
    return parse_manifest(BASE.format(group=group, mount=mount))


def test_traefik_manifest_loads_and_matches_its_pin():
    m = load_manifest(TRAEFIK)
    repo, tag, pin_digest = pin_parts("traefik")
    spec = m.containers.main
    assert (m.group, m.id, spec.runs_as) == ("builtin", "traefik", "image")
    assert (spec.image, spec.tag) == (repo, tag)
    assert pin_digest.startswith("sha256:")
    assert HELPER_IMAGES["traefik"].owner_wp == "WP-14"
    assert spec.command == ("--configFile=/etc/traefik/static.yml",)
    assert [(p.container, p.default_host) for p in spec.ports] == [(80, 80), (443, 443)]
    assert [(x.subpath, x.target, x.read_only) for x in spec.mounts] == [
        ("traefik", "/etc/traefik", True),
        ("certs", "/certs", True),
    ]
    probe = m.health.http
    assert (probe.port, probe.path) == (8082, "/ping")
    assert m.exposure.allowed == ("lan",) and m.auth_allowed == ("sso",)
    assert not m.own_login and not m.auto_update.default


def test_builtin_digest_comes_from_the_pin_and_must_match():
    m = load_manifest(TRAEFIK)
    spec = m.containers.main
    assert _builtin_digest(m, "main", spec) == pin_parts("traefik")[2]
    with pytest.raises(LifecycleError, match="does not match"):
        _builtin_digest(m, "main", spec.model_copy(update={"tag": "v3.0.0"}))
    other = m.model_copy(update={"id": "nopin"})
    with pytest.raises(LifecycleError, match="no pinned image"):
        _builtin_digest(other, "main", spec)


def test_state_mount_valid_for_builtin_only():
    ok = demo("{ kind: state, subpath: traefik, target: /etc/traefik }")
    assert ok.containers.main.mounts[0].kind == "state"
    with pytest.raises(ManifestError, match="state mounts need group: builtin"):
        demo("{ kind: state, subpath: traefik, target: /x }", group="manage")


@pytest.mark.parametrize("sub", ["secrets", "cs.db", "local-token", "stacks", "traefik/dynamic"])
def test_state_mount_rejects_other_subpaths(sub):
    with pytest.raises(ManifestError, match="subpath"):
        demo(f"{{ kind: state, subpath: {sub}, target: /x }}")


def test_state_mount_is_always_read_only():
    with pytest.raises(ManifestError, match="read_only"):
        demo("{ kind: state, subpath: certs, target: /x, read_only: false }")
    assert demo("{ kind: state, subpath: certs, target: /x, read_only: true }")


def test_command_must_be_a_list_of_non_empty_strings():
    text = TRAEFIK.read_text(encoding="utf-8")
    for bad in ('command: [""]', "command: []", "command: nope"):
        old = 'command: ["--configFile=/etc/traefik/static.yml"]'
        with pytest.raises(ManifestError, match="command"):
            parse_manifest(text.replace(old, bad))


def test_compose_has_command_state_mounts_and_no_docker_socket():
    m = load_manifest(TRAEFIK)
    result = render_app(m, ctx(exposure="lan"), {})
    text = result.compose_yaml.decode()
    assert "docker.sock" not in text and "DOCKER_HOST" not in text
    svc = __import__("yaml").safe_load(text)["services"]["traefik"]
    assert svc["command"] == ["--configFile=/etc/traefik/static.yml"]
    binds = {v["target"]: v for v in svc["volumes"]}
    assert binds["/etc/traefik"]["source"] == "/var/lib/stackhull/traefik"
    assert binds["/certs"]["source"] == "/var/lib/stackhull/certs"
    assert all(binds[t]["read_only"] and not binds[t]["bind"]["create_host_path"]
               for t in ("/etc/traefik", "/certs"))


def _remove_api(cli, tmp_path):
    dest = tmp_path / "apps" / "traefik"
    dest.mkdir(parents=True)
    shutil.copy(TRAEFIK, dest / "app.yml")
    return make_api(cli)


def test_remove_traefik_is_refused_as_builtin_app(cli, tmp_path):
    api = _remove_api(cli, tmp_path)
    c = api.client()
    for path in ("/api/apps/traefik/remove", "/api/apps/traefik/remove/preview"):
        r = c.post(path)
        assert r.status_code == 409, path
        assert r.json()["code"] == "builtin_app"


def test_settings_default_panel_host():
    assert make_settings().edge.panel_host == "cs"
    assert Path(TRAEFIK).is_file()
