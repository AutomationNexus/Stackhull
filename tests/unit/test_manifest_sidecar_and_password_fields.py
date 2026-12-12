"""The generic model additions a follows sidecar and a per-container password needed."""

from __future__ import annotations

import textwrap

import pytest
import yaml

from stackhull.apps.manifest import AppManifest, ManifestError, SecretSpec, parse_manifest

BASE = """
id: demo
name: Demo
group: files
manifest_version: 1
containers:
  main:
    image: example.com/demo
    tag: 1.0.0
    runs_as: uid
    web_port: 80
    update: {scheme: semver, series: '^\\d+\\.\\d+\\.\\d+$'}
exposure: {default: lan, allowed: [lan]}
health: {http: {container: main, port: 80, path: /, expect: [200]}, timeout: 30}
"""


def make(**over) -> AppManifest:
    return parse_manifest(yaml.safe_dump({**yaml.safe_load(textwrap.dedent(BASE)), **over}), "demo/app.yml")


def bad(data, needle):
    with pytest.raises(ManifestError) as exc:
        parse_manifest(yaml.safe_dump({**yaml.safe_load(textwrap.dedent(BASE)), **data}), "demo/app.yml")
    assert needle in str(exc.value)


# -- env_by_container ---------------------------------------------------------


def test_one_secret_value_can_have_a_name_per_container():
    s = SecretSpec.model_validate({"name": "db_password", "kind": "password", "harvest": "preseed",
                                   "env": "DB_PASSWORD", "containers": ["main", "database"],
                                   "env_by_container": {"database": "POSTGRES_PASSWORD"}})  # fmt: skip
    assert s.env == "DB_PASSWORD" and s.env_by_container == {"database": "POSTGRES_PASSWORD"}


def test_env_by_container_must_name_a_container_the_secret_is_given_to():
    with pytest.raises(ValueError, match="env_by_container names container"):
        SecretSpec.model_validate({"name": "db_password", "kind": "password", "env": "DB_PASSWORD",
                                   "containers": ["main"], "env_by_container": {"database": "POSTGRES_PASSWORD"}})  # fmt: skip


def test_env_by_container_rejects_a_bad_variable_name():
    with pytest.raises(ValueError, match="environment variable"):
        SecretSpec.model_validate({"name": "db_password", "kind": "password", "env_by_container": {"database": "not a name"}})  # fmt: skip


# -- follows ------------------------------------------------------------------


def sidecar(**over):
    return {"ml": {"image": "example.com/ml", "tag": "1.0.0", "runs_as": "uid",
                   "update": {"scheme": "semver", "series": r"^\d+\.\d+\.\d+$"}, **over}}


def test_a_follows_sidecar_is_accepted():
    m = make(sidecars=sidecar(follows="main"))
    assert m.all_containers["ml"].follows == "main"


def test_follows_must_name_a_known_container():
    bad({"sidecars": sidecar(follows="nope")}, "unknown container")


def test_main_and_a_sidecar_itself_cannot_be_followed():
    bad({"sidecars": sidecar(follows="ml")}, "cannot follow itself")
    base = yaml.safe_load(textwrap.dedent(BASE))
    base["sidecars"] = sidecar()
    base["containers"]["main"]["follows"] = "ml"
    with pytest.raises(ManifestError) as exc:
        parse_manifest(yaml.safe_dump(base), "demo/app.yml")
    assert "main cannot follow another container" in str(exc.value)


def test_follows_needs_an_update_block_so_a_redeploy_keeps_the_running_tag():
    s = sidecar(follows="main")
    del s["ml"]["update"]
    bad({"sidecars": s}, "needs an update block")


def follower(name, tag="1.0.0", follows="main", **over):
    return {"image": f"example.com/{name}", "tag": tag, "runs_as": "uid",
            "update": {"scheme": "semver", "series": r"^\d+\.\d+\.\d+$"}, "follows": follows, **over}  # fmt: skip


def test_a_follows_chain_is_one_level_only():
    # a follows b and b follows main: the single update pass would make the result order-dependent
    bad({"sidecars": {"a": follower("a", follows="b"), "b": follower("b")}}, "one level only")


def test_two_containers_cannot_follow_each_other():
    bad({"sidecars": {"a": follower("a", follows="b"), "b": follower("b", follows="a")}},
        "cannot follow each other")  # fmt: skip


def test_a_followers_tag_must_equal_the_tag_of_the_container_it_follows():
    bad({"sidecars": {"ml": follower("ml", tag="2.0.0")}}, "must equal")


# -- format (WP-274) ----------------------------------------------------------


def test_a_strict_format_needs_an_api_key():
    with pytest.raises(ValueError, match="needs kind: api_key"):
        SecretSpec.model_validate({"name": "pw", "kind": "password", "format": "api_key_alnum"})


def test_a_strict_format_is_optional_and_defaults_off():
    assert SecretSpec.model_validate({"name": "key", "kind": "api_key"}).format is None
    s = SecretSpec.model_validate({"name": "key", "kind": "api_key", "harvest": "preseed", "format": "api_key_alnum"})
    assert s.format == "api_key_alnum"


# -- install_note -------------------------------------------------------------

NOTE = "Immich needs about 2 GB of RAM, more while it indexes photos; machine learning is heavy on small hosts."


def test_install_note_is_carried():
    assert make(install_note=NOTE).install_note == NOTE


@pytest.mark.parametrize("value", ["", "x" * 301])
def test_install_note_is_bounded(value):
    bad({"install_note": value}, "install_note")


def test_install_note_refuses_a_control_character():
    bad({"install_note": "two\nlines"}, "printable text")


@pytest.mark.parametrize("extra", [{"harvest": "readback"}, {"harvest": "preseed", "rotatable": False},
                                   {"harvest": "preseed", "one_shot": True}])  # fmt: skip
def test_a_strict_format_needs_a_secret_the_operator_can_rotate(extra):
    # WP-274 review: the link's checklist step says "rotate it"; a spec rotate refuses would make it a dead end
    with pytest.raises(ValueError, match="preseed, rotatable"):
        SecretSpec.model_validate({"name": "key", "kind": "api_key", "format": "api_key_alnum", **extra})


# -- essential (WP-275, D47) -----------------------------------------------------


def test_a_sidecar_is_essential_unless_it_says_so():
    assert make(sidecars=sidecar()).sidecars["ml"].essential is True
    assert make(sidecars=sidecar(essential=False)).sidecars["ml"].essential is False


def test_a_nonessential_sidecar_may_not_declare_a_probe_it_would_never_be_judged_by():
    probe = {"http": {"container": "ml", "port": 9000, "path": "/healthz", "expect": [200]}}
    bad({"sidecars": sidecar(essential=False, health=probe)}, "essential: false")
    assert make(sidecars=sidecar(health=probe)).sidecars["ml"].health is not None
