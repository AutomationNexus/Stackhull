import logging
import os
import subprocess
import sys

import pytest
import yaml
from _render_helpers import (
    ROOT,
    SETTINGS,
    ctx,
    digest,
    heimdall,
    manifest,
    manifest_text,
    settings,
    templates,
)

from stackhull.apps.manifest import parse_manifest
from stackhull.docker.controller import ProjectName
from stackhull.render.compose import AppAddress, RenderError, render_app


def render(**over):
    tpl = over.pop("templates", templates())
    m = over.pop("manifest", None) or manifest()
    return render_app(m, ctx(**over), tpl)


def doc(**over):
    return yaml.safe_load(render(**over).compose_yaml)


def test_services_names_labels_and_digests():
    d = doc()
    assert set(d["services"]) == {"goldenfix", "goldenfix-worker", "goldenfix-redis"}
    main = d["services"]["goldenfix"]
    assert main["container_name"] == "cs-goldenfix"
    assert main["image"].count("@") == 1 and main["image"].endswith(digest("main"))
    assert main["labels"]["io.stackhull.rev"] == "1"
    assert main["labels"]["io.stackhull.service"] == "goldenfix"
    worker = d["services"]["goldenfix-worker"]
    assert worker["networks"]["stackhull"]["aliases"] == ["goldenfix-worker"]
    assert d["networks"] == {"stackhull": {"external": True, "name": "stackhull"}}
    assert main["depends_on"]["goldenfix-redis"] == {"condition": "service_started"}
    assert "healthcheck" not in main


def test_runs_as_variants():
    s = doc()["services"]
    assert s["goldenfix"]["environment"]["PUID"] == "911" and "user" not in s["goldenfix"]
    assert s["goldenfix-worker"]["user"] == "911:911"
    assert "PUID" not in s["goldenfix-worker"]["environment"]
    assert "user" not in s["goldenfix-redis"] and "environment" not in s["goldenfix-redis"]


def test_sidecars_drop_every_capability_and_refuse_privilege_gain():
    """Sidecars are hardened by default; main keeps what its image needs."""
    s = doc()["services"]
    for side in ("goldenfix-worker", "goldenfix-redis"):
        assert s[side]["cap_drop"] == ["ALL"]
        assert s[side]["security_opt"] == ["no-new-privileges:true"]
        assert "read_only" not in s[side]  # opt-in: only an image known to write nothing outside its mounts
    # main gets no-new-privileges and a pids limit, never cap_drop
    assert "cap_drop" not in s["goldenfix"] and s["goldenfix"]["security_opt"] == ["no-new-privileges:true"]


def test_a_sidecar_can_opt_out_of_the_hardened_default_with_a_reason():
    m = parse_manifest(manifest_text().replace(
        "    runs_as: image\n",
        "    runs_as: image\n    hardened: false  # its entrypoint needs setuid to drop from root\n"))
    s = yaml.safe_load(render(manifest=m).compose_yaml)["services"]
    assert "cap_drop" not in s["goldenfix-redis"] and "security_opt" not in s["goldenfix-redis"]
    assert s["goldenfix-worker"]["cap_drop"] == ["ALL"]


def test_a_sidecar_can_ask_for_a_read_only_root():
    m = parse_manifest(manifest_text().replace(
        "    runs_as: image\n", "    runs_as: image\n    read_only: true\n"))
    s = yaml.safe_load(render(manifest=m).compose_yaml)["services"]
    assert s["goldenfix-redis"]["read_only"] is True
    assert s["goldenfix-redis"]["cap_drop"] == ["ALL"]  # read_only is an addition, not a replacement
    assert "read_only" not in s["goldenfix-worker"]


def test_adopted_v1_alias():
    r = render_app(heimdall(), ctx(adopted_v1=True, digests={"main": digest("m")}), {})
    d = yaml.safe_load(r.compose_yaml)
    aliases = d["services"]["heimdall"]["networks"]["stackhull"]["aliases"]
    assert aliases == ["heimdall", "Heimdall"]


def test_project_passes_project_name_and_config_dirs():
    r = render()
    assert str(ProjectName(r.project)) == "cs-goldenfix"
    assert r.config_dirs == ("/srv/cs/config/GoldenFix", "/srv/cs/config/GoldenFix/config")


def test_mount_sources_override_and_validation():
    r = render(options={"greeting": "hi", "mount_sources": {"main:/config": "/mnt/old/goldenfix"}})
    # an override is operator-owned: exposed apart from the managed dirs, which it never joins
    assert r.override_config_dirs == ("/mnt/old/goldenfix",)
    assert r.config_dirs == r.managed_config_dirs == ("/srv/cs/config/GoldenFix",)
    for bad in ("/", "rel/path", "/mnt/a/../b", "/srv/cs/config/x", "/srv/cs"):
        with pytest.raises(RenderError):
            render(options={"greeting": "hi", "mount_sources": {"main:/config": bad}})
    with pytest.raises(RenderError):
        render(options={"greeting": "hi", "mount_sources": {"main:/nope": "/mnt/x"}})


def test_mounts_from_confined_to_provider_config():
    with pytest.raises(RenderError):
        render(app_names={"goldenprov": "../Other"})
    with pytest.raises(RenderError):
        render(app_names={})
    m = parse_manifest(manifest_text().replace("subpath: BT_backup", "subpath: a/b"))
    sources = [v["source"] for v in doc(manifest=m)["services"]["goldenfix"]["volumes"]]
    assert "/srv/cs/config/GoldenProv/a/b" in sources


def test_extra_hosts():
    assert doc()["services"]["goldenfix"]["extra_hosts"] == [
        "host.example=172.30.0.1",
        "host.example=2001:db8:30::1",
        "prov.example=172.30.0.20",
        "prov.example=2001:db8:30::20",
    ]
    d = doc(
        settings=settings(network={**SETTINGS["network"], "v6_mode": "off"}),
        app_addresses={"goldenprov": AppAddress("172.30.0.20")},
    )
    assert d["services"]["goldenfix"]["extra_hosts"] == [
        "host.example=172.30.0.1",
        "prov.example=172.30.0.20",
    ]


def test_dollar_escaped_and_only_secret_refs_interpolate():
    r = render()
    env = yaml.safe_load(r.compose_yaml)["services"]["goldenfix"]["environment"]
    assert env["PRICE"] == "cost $$5 $${HOME}"
    refs = [ln for ln in r.compose_yaml.decode().splitlines() if "${" in ln and "$${" not in ln]
    assert len(refs) == 3  # api_key and db_pass on main, db_pass on worker
    assert all("${CS_SECRET__" in ln and ":?missing}" in ln for ln in refs)


def test_secret_only_for_listed_containers():
    s = doc()["services"]
    assert "GOLDEN_API_KEY" in s["goldenfix"]["environment"]
    assert "GOLDEN_API_KEY" not in s["goldenfix-worker"]["environment"]
    assert "GOLDEN_DB_PASS" in s["goldenfix-worker"]["environment"]


def test_env_vars_names_only():
    assert render().env_vars == {
        "CS_SECRET__API_KEY": "goldenfix.api_key",
        "CS_SECRET__DB_PASS": "goldenfix.db_pass",
    }


def test_compose_never_contains_secret_values(state_dir, caplog):
    from stackhull.core.db import Database
    from stackhull.core.secrets import SecretStore
    from stackhull.render.stack import write_stack

    sentinel = "SENTINEL-do-not-leak-0123456789"
    db = Database(state_dir.db)
    db.migrate()
    store = SecretStore(state_dir, db)
    for n in ("api_key", "db_pass", "token"):
        store.set(f"goldenfix.{n}", f"{sentinel}-{n}", kind="token")
    m = manifest()
    r = render_app(m, ctx(), templates())
    with caplog.at_level(logging.DEBUG):
        write_stack(r, m, store, state_dir, files_gid=0)
    compose = (state_dir.stacks / "goldenfix" / "compose.yml").read_text()
    for blob in (compose, repr(r), r.render_hash, caplog.text):
        assert sentinel not in blob
    db.close()


def test_render_hash_ignores_rev():
    a, b = render(), render(rev=9)
    assert a.render_hash == b.render_hash
    assert a.compose_yaml != b.compose_yaml  # only the rev label differs


def test_render_hash_ignores_secret_values(state_dir):
    from stackhull.core.db import Database
    from stackhull.core.secrets import SecretStore
    from stackhull.render.stack import write_stack

    db = Database(state_dir.db)
    db.migrate()
    store = SecretStore(state_dir, db)
    m = manifest()
    r = render_app(m, ctx(), templates())
    compose = state_dir.stacks / "goldenfix" / "compose.yml"
    seen = []
    for tag in ("first", "second"):
        for n in ("api_key", "db_pass", "token"):
            store.set(f"goldenfix.{n}", f"value-{tag}-{n}-0123456789", kind="token")
        write_stack(r, m, store, state_dir, files_gid=0)
        seen.append(compose.read_bytes())
    assert seen[0] == seen[1] == r.compose_yaml
    assert r.render_hash == render_app(m, ctx(), templates()).render_hash
    db.close()


def test_render_hash_sensitivity():
    base = render().render_hash
    assert render(digests={**ctx().digests, "main": digest("other")}).render_hash != base
    media = {"puid": 1000}
    assert render(settings=settings(media=media)).render_hash != base
    assert render(options={"greeting": "yo"}).render_hash != base
    assert render(templates={**templates(), "entrypoint.sh": "changed"}).render_hash != base
    m = parse_manifest(manifest_text().replace("manifest_version: 2", "manifest_version: 3"))
    assert render(manifest=m).render_hash != base


def test_deterministic_including_subprocess():
    code = (
        "import sys; sys.path.insert(0, 'tests/unit');"
        "from _render_helpers import *;"
        "from stackhull.render.compose import render_app;"
        "sys.stdout.buffer.write(render_app(manifest(), ctx(), templates()).compose_yaml)"
    )
    env = {**os.environ, "PYTHONHASHSEED": "12345", "PYTHONPATH": str(ROOT / "src")}
    out = subprocess.run(
        [sys.executable, "-c", code], capture_output=True, env=env, cwd=ROOT, check=True
    ).stdout
    assert out.replace(b"\r\n", b"\n") == render().compose_yaml == render().compose_yaml
    assert b"\r" not in render().compose_yaml


@pytest.mark.parametrize(
    "over",
    [
        {"digests": {"main": digest("m")}},
        {"digests": {"main": "sha256:abc", "worker": digest("w"), "redis": digest("r")}},
        {"options": {"gpu": True}},
        {"options": {"vpn": True}},
        {"app_addresses": {}},
        {"rev": 0},
    ],
)
def test_render_errors(over):
    with pytest.raises(RenderError):
        render(**over)


def test_render_errors_from_manifest_shape():
    text = manifest_text()
    cases = [
        text.replace("      GREETING:", "      PUID: '1'\n      GREETING:"),
    ]
    for t in cases:
        with pytest.raises(RenderError):
            render(manifest=parse_manifest(t))


@pytest.mark.parametrize("case", ["heimdall", "heimdall-adopted", "goldenfix"])
def test_no_privileged_or_host_namespaces(case):
    text = (ROOT / "tests/golden/expected" / case / "compose.yml").read_text(encoding="utf-8")
    for svc in yaml.safe_load(text)["services"].values():
        for key in ("privileged", "pid", "ipc", "cap_add", "sysctls", "network_mode"):
            assert key not in svc
        assert all("docker.sock" not in v["source"] for v in svc["volumes"])


def test_config_dir_is_the_main_containers_first_config_mount():
    from stackhull.render.compose import config_dir

    assert config_dir(manifest(), "/srv/cfg") == "/srv/cfg/GoldenFix/config"
    assert config_dir(heimdall(), "/srv/cfg") == "/srv/cfg/Heimdall/config"  # the subpath is kept
    over = {"mount_sources": {"main:/config": "/mnt/old/goldenfix"}}
    assert config_dir(manifest(), "/srv/cfg", over) == "/mnt/old/goldenfix"
    assert config_dir(manifest(), "/srv/cfg", {"mount_sources": {"main:/other": "/x"}}) == "/srv/cfg/GoldenFix/config"


def test_extra_hosts_gateway_stays_core_on_a_stack_network_and_an_unshared_target_raises():
    """``gateway`` is the core gateway even for a segmented app; a target not passed by the caller raises."""
    d = doc(stack_net="cs-arr", app_addresses={"goldenprov": AppAddress("172.30.9.20")})
    assert d["services"]["goldenfix"]["extra_hosts"][:1] == ["host.example=172.30.0.1"]
    assert "prov.example=172.30.9.20" in d["services"]["goldenfix"]["extra_hosts"]
    with pytest.raises(RenderError, match="needs a static address"):
        render(stack_net="cs-arr", app_addresses={})
