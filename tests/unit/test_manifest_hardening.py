"""The manifest fields behind the container hardening defaults and ``service_healthy`` ordering."""

from __future__ import annotations

import textwrap

import pytest
import yaml

from stackhull.apps.manifest import DEFAULT_PIDS_LIMIT, ManifestError, parse_manifest

BASE = """
id: demo
name: Demo
group: manage
manifest_version: 1
containers:
  main:
    image: example.com/demo
    runs_as: image
    web_port: 80
exposure: { default: internal, allowed: [internal] }
health: { http: { container: main, port: 80, path: /, expect: [200] }, timeout: 120 }
"""


def make(main=None, sidecar=None):
    data = yaml.safe_load(textwrap.dedent(BASE))
    data["containers"]["main"].update(main or {})
    if sidecar is not None:
        data["sidecars"] = {"side": {"image": "example.com/side", "runs_as": "image", **sidecar}}
    return data


def parse(data):
    return parse_manifest(yaml.safe_dump(data), "demo/app.yml")


def bad(data, needle):
    with pytest.raises(ManifestError) as exc:
        parse(data)
    assert needle in str(exc.value)


def test_the_defaults_are_the_safe_values():
    m = parse(make(sidecar={}))
    for spec in (m.containers.main, m.sidecars["side"]):
        assert spec.no_new_privileges is True and spec.pids_limit == DEFAULT_PIDS_LIMIT == 1024
        assert spec.hardening_note is None
    assert m.sidecars["side"].wait_healthy is False


@pytest.mark.parametrize("value", [0, 1, 63, 1048577, -1])
def test_pids_limit_bounds_are_refused(value):
    bad(make({"pids_limit": value, "hardening_note": "x"}), "pids_limit must be null or between 64 and 1048576")


@pytest.mark.parametrize("value", [64, 4096, 1048576])
def test_pids_limit_inside_the_bounds_is_accepted(value):
    assert parse(make({"pids_limit": value})).containers.main.pids_limit == value


def test_an_opt_out_needs_a_hardening_note():
    bad(make({"no_new_privileges": False}), "needs a hardening_note")
    bad(make({"pids_limit": None}), "needs a hardening_note")
    bad(make({"pids_limit": None, "hardening_note": "   "}), "needs a hardening_note")


def test_an_opt_out_with_a_note_is_accepted():
    main = parse(make({"no_new_privileges": False, "pids_limit": None, "hardening_note": "smoke: s6 setuid failed"}))
    assert main.containers.main.no_new_privileges is False and main.containers.main.pids_limit is None


def test_a_custom_integer_alone_needs_no_note():
    assert parse(make({"pids_limit": 2048})).containers.main.hardening_note is None


def test_no_new_privileges_false_on_a_hardened_sidecar_is_refused():
    bad(make(sidecar={"no_new_privileges": False, "hardening_note": "x"}), "needs hardened: false")
    ok = parse(make(sidecar={"no_new_privileges": False, "hardened": False, "hardening_note": "x"}))
    assert ok.sidecars["side"].no_new_privileges is False


def test_wait_healthy_with_a_disabled_image_healthcheck_is_refused():
    bad(make(sidecar={"wait_healthy": True, "image_healthcheck": "disable"}), "wait_healthy needs the image's HEALTHCHECK")
    assert parse(make(sidecar={"wait_healthy": True})).sidecars["side"].wait_healthy is True
