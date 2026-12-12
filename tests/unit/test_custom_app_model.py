"""WP-35a: the custom definition, its manifest, the registry integration and the refusals for everyone else."""

from __future__ import annotations

import logging
from types import SimpleNamespace

import pytest
import yaml
from _custom_helpers import add_row, definition, drop_row
from pydantic import ValidationError
from test_manifest import main_with, make, ok

from stackhull.apps import custom, registry
from stackhull.apps.registry import Registry, RegistryError
from stackhull.core.db import Database
from stackhull.core.settings import Settings


@pytest.fixture
def rt(state_dir):
    db = Database(state_dir.db)
    db.migrate()
    yield SimpleNamespace(db=db, registry=Registry.load(), settings=Settings())
    db.close()


@pytest.mark.parametrize("slug", ["a", "x1", "my-app", "9lives", "a" * 25])
def test_good_slugs(slug):
    assert definition(slug=slug).id == f"custom-{slug}"


@pytest.mark.parametrize("slug", ["", "-a", "a-", "a--b", "A", "a_b", "a b", "a" * 26, "../x"])
def test_bad_slugs(slug):
    with pytest.raises(ValidationError):
        definition(slug=slug)


@pytest.mark.parametrize("field", ["hooks", "links", "sidecars", "capabilities", "mounts_from", "extra_hosts", "routes"])
def test_what_the_form_cannot_say_is_refused(field):
    with pytest.raises(ValidationError):
        definition(**{field: []})


def test_env_rules():
    with pytest.raises(ValidationError, match="differ only by case"):
        definition(env=[{"name": "A", "value": "1"}, {"name": "A", "value": "2"}])
    with pytest.raises(ValidationError, match="plain value"):
        definition(env=[{"name": "A"}])
    with pytest.raises(ValidationError, match="template"):
        definition(env=[{"name": "A", "value": "{{ x }}"}])
    with pytest.raises(ValidationError):
        definition(env=[{"name": "COMPOSE_FILE", "value": "x"}])
    for bad in ("it" + chr(39) + "s", "a\nb", "a\rb", ""):
        with pytest.raises(ValidationError, match="secret value"):
            definition(env=[{"name": "S", "secret": True, "value": bad}])


def test_secret_values_are_split_out_and_never_stored():
    d = definition(env=[{"name": "P", "value": "1"}, {"name": "S_KEY", "secret": True, "value": "hunter2"}])
    stored, given = custom.split_secrets(d)
    assert given == {"custom-demo.s_key": "hunter2"}
    assert "hunter2" not in custom.dump(stored)
    m = custom.to_manifest(d)
    assert m.containers.main.env == {"P": "1"}
    assert [(s.name, s.env, s.rotatable, s.harvest) for s in m.secrets] == [("s_key", "S_KEY", False, "none")]
    assert custom.definition_hash(stored) != custom.definition_hash(definition())


def test_a_secret_may_be_left_without_a_value_for_a_later_edit():
    assert definition(env=[{"name": "S", "secret": True}]).env[0].value is None


def test_conversion_picks_the_probe_and_exposure():
    m = custom.to_manifest(definition(health_path="/up"))
    assert m.health.http.path == "/up" and m.group == "custom" and m.exposure.allowed == ("internal", "lan", "domain")
    assert custom.to_manifest(definition()).health.tcp.port == 8080
    n = custom.to_manifest(definition(web_port=None))
    assert n.health.running.seconds == 30 and n.exposure.allowed == ("internal", "lan")
    h = custom.to_manifest(definition(network_mode="host"))
    assert h.exposure.allowed == ("internal",) and h.containers.main.network_mode == "host"


@pytest.mark.parametrize("over,msg", [
    ({"network_mode": "host", "ports": [{"container": 1}]}, "publishes nothing"),
    ({"network_mode": "host", "exposure": "lan"}, "host networking"),
    ({"web_port": None, "exposure": "domain"}, "needs a web port"),
    ({"web_port": None, "health_path": "/"}, "needs a web port"),
    ({"auth": "app"}, "own login"),
    ({"own_login": True}, "own login"),
    ({"login_check": {"path": "/", "expect": [200]}}, "own login"),
    ({"ports": [{"container": 1}, {"container": 1}]}, "duplicate"),
    ({"mounts": [{"kind": "data", "target": "/a"}, {"kind": "config", "target": "/a"}]}, "duplicate mount target"),
    ({"cap_add": ["not a cap"]}, "capability"),
])
def test_cross_rules(over, msg):
    with pytest.raises(ValidationError, match=msg):
        definition(**over)


def test_cap_add_is_normalised_and_the_login_check_is_kept():
    d = definition(cap_add=["cap_net_admin", "NET_ADMIN", "sys_time"], own_login=True,
                   login_check={"path": "/login", "expect": [200]}, auth="app")
    assert d.cap_add == ("NET_ADMIN", "SYS_TIME") and custom.to_manifest(d).login_check.path == "/login"


# --- registry integration -------------------------------------------------------------------------------


def test_a_custom_app_appears_after_refresh_and_disappears_with_its_row(rt):
    reg = rt.registry
    bundled = reg.all()[0].id
    assert "custom-demo" not in {m.id for m in reg.all()}
    add_row(rt, definition())
    assert reg.get("custom-demo").group == "custom" and reg.source_of("custom-demo") == "custom"
    assert reg.source_of(bundled) == "bundled"
    drop_row(rt, "custom-demo")
    with pytest.raises(RegistryError):
        reg.get("custom-demo")


def test_a_bad_row_is_skipped_with_a_log_line_and_the_others_load(rt, caplog):
    add_row(rt, definition(slug="good"))
    with rt.db.transaction() as conn:
        conn.execute("INSERT INTO custom_apps VALUES ('custom-bad','custom-bad','{\"slug\":\"x\"}','[]','h','t','t')")
    with caplog.at_level(logging.WARNING):
        custom.refresh(rt)
    assert [m.id for m in rt.registry.all() if m.group == "custom"] == ["custom-good"]
    assert "custom-bad" in caplog.text and "no longer valid" in caplog.text


def test_set_custom_swaps_one_state_and_never_mutates_the_old_mapping(rt):
    reg = rt.registry
    old_state, old_apps = reg._state, dict(reg._apps)
    reg.set_custom({"custom-demo": custom.to_manifest(definition())})
    assert reg._state is not old_state and old_state[0] == old_apps  # readers of the old mapping saw no change
    reg.set_custom({})
    assert set(reg._apps) == set(old_apps)


@pytest.mark.parametrize("read", [
    lambda r: r.all(), lambda r: r.dependencies("custom-demo"), lambda r: r.dependents("custom-demo"),
    lambda r: r.install_order(["custom-demo"]),
])
def test_a_reader_never_mixes_two_states_when_a_delete_swaps_in_between(rt, monkeypatch, read):
    reg = rt.registry
    reg.set_custom({"custom-demo": custom.to_manifest(definition())})
    swapped = []

    def racing(index):  # the custom app is deleted right after the first read (another request)
        def get(self):
            value = self._state[index]
            if not swapped:
                swapped.append(1)
                self.set_custom({})
            return value
        return property(get)

    monkeypatch.setattr(type(reg), "_apps", racing(0))
    monkeypatch.setattr(type(reg), "_edges", racing(1))
    read(reg)  # the snapshot it started with, never a KeyError half way


def test_set_custom_refuses_a_non_custom_manifest_or_a_taken_id_and_changes_nothing(rt):
    before = rt.registry._state
    bundled = rt.registry.all()[0]
    with pytest.raises(RegistryError):
        rt.registry.set_custom({bundled.id: bundled})
    clash = custom.to_manifest(definition()).model_copy(update={"id": bundled.id})
    with pytest.raises(RegistryError):
        rt.registry.set_custom({bundled.id: clash})
    assert rt.registry._state is before


# --- nobody else may use the custom-only settings ----------------------------------------------------------


@pytest.mark.parametrize("main", [
    {"privileged": True}, {"network_mode": "host"},
    {"mounts": [{"kind": "host", "source": "/srv/x", "target": "/x"}]},
])
def test_a_bundled_or_fixture_manifest_cannot_declare_the_custom_only_settings(main, tmp_path):
    with pytest.raises(Exception, match="need group: custom"):  # noqa: B017
        ok(make(containers=main_with(**main)))
    d = tmp_path / "evil"
    d.mkdir()
    (d / "app.yml").write_text(yaml.safe_dump(make(id="evil", containers=main_with(**main))), encoding="utf-8")
    with pytest.raises(RegistryError, match="need group: custom"):
        Registry.load(tmp_path)


def test_group_custom_is_reserved_for_the_operator(tmp_path):
    data = make(id="sneaky", group="custom")
    d = tmp_path / "sneaky"
    d.mkdir()
    (d / "app.yml").write_text(yaml.safe_dump(data), encoding="utf-8")
    with pytest.raises(RegistryError, match="reserved"):
        Registry.load(tmp_path)
    with pytest.raises(RegistryError, match="reserved"):  # the dev fixture path is closed too
        Registry([]).with_fixtures({"sneaky": ok(data)}, {})


@pytest.mark.parametrize("main", [
    {"docker_socket": True}, {"sysctls": {"net.ipv4.ip_forward": "1"}}, {"docker_api": "read"},
])
def test_a_custom_app_still_cannot_use_docker_socket_or_sysctls_or_docker_api(main, rt):
    m = ok(make(id="custom-x", name="custom-x", group="custom", containers=main_with(**main)))
    with pytest.raises(RegistryError, match="not allowed"):
        rt.registry.set_custom({m.id: m})


def test_a_custom_app_cannot_ride_the_docker_api_allowlist_by_name(rt, monkeypatch):
    """ADR-091: the allowlist names bundled apps; a custom app that takes one's id is still refused."""
    monkeypatch.setattr(registry, "DOCKER_API_ALLOWED", frozenset({("custom-x", "main")}))
    m = ok(make(id="custom-x", name="custom-x", group="custom", containers=main_with(docker_api="read")))
    with pytest.raises(RegistryError, match="docker_api is not allowed"):
        rt.registry.set_custom({m.id: m})
