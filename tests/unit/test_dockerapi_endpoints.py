"""The socket proxy's allow regex is per app — a base read set plus a closed set of container endpoints."""

from __future__ import annotations

import re

import pytest

from stackhull.apps import dockerapi
from stackhull.apps.registry import DOCKER_API_ALLOWED, DOCKER_API_ENDPOINTS

ID = "a" * 64


def matches(path, endpoints=("stats",)):
    return re.fullmatch(dockerapi.allow_get(endpoints), path) is not None


def test_an_app_with_no_extras_gets_the_base_read_set_alone():
    assert dockerapi.allow_get(()) == (
        r"^(?:/v[0-9]+\.[0-9]+)?(?:/_ping|/containers/json|/networks)"
        r"(\?[A-Za-z0-9%=&._~:+,-]*)?$"
    )


def test_the_endpoint_names_are_a_closed_vocabulary():
    assert dockerapi.CONTAINER_ENDPOINTS == frozenset({"json", "logs", "stats"})
    with pytest.raises(ValueError, match="unknown Docker API container endpoint"):
        dockerapi.allow_get(("exec",))


def test_the_map_stays_inside_the_allowlist_and_the_vocabulary():
    assert set(DOCKER_API_ENDPOINTS) <= set(DOCKER_API_ALLOWED)
    for endpoints in DOCKER_API_ENDPOINTS.values():
        assert set(endpoints) <= dockerapi.CONTAINER_ENDPOINTS
        assert isinstance(endpoints, tuple) and len(endpoints) == len(set(endpoints))  # deterministic, no repeat


def test_homepage_gets_stats_only_while_alloy_keeps_inspect_and_logs():
    assert dockerapi.endpoints_for("homepage") == ("stats",)
    assert dockerapi.endpoints_for("alloy") == ("json", "logs")
    assert dockerapi.endpoints_for("some-other-app") == ()
    assert dockerapi.endpoints_for("homepage", "worker") == ()  # only the main container


def test_homepages_regex_forwards_the_container_list_and_one_containers_stats():
    for path in ("/_ping", "/networks", "/containers/json", "/containers/json?all=1",
                 "/v1.44/containers/json?all=1&filters=%7B%7D", f"/containers/{ID}/stats?stream=false",
                 f"/containers/{ID}/stats"):  # fmt: skip
        assert matches(path), path


def test_homepages_regex_refuses_inspect_exec_logs_and_every_write():
    for path in (f"/containers/{ID}/json", f"/containers/{ID}/logs?stdout=1",
                 f"/containers/{ID}/exec", f"/exec/{ID}/start", f"/containers/{ID}/stats/", "/containers/",
                 f"/containers/{ID[:-1]}/stats", "/images/json", "/version", f"/containers/{ID}/json?size=1"):  # fmt: skip
        assert not matches(path), path


def test_the_regex_anchors_a_query_string_so_a_path_cannot_hide_in_it():
    assert matches("/containers/json?filters=%7B%22n%22%3A%5B%5D%7D")
    for path in ("/containers/json?x=/containers/json", "/containers/json?x=$(id)", f"/containers/json?x=/{ID}/json"):
        assert not matches(path), path


def test_the_version_prefix_is_optional_and_only_a_version():
    assert matches("/v1.44/_ping") and matches("/_ping")
    assert not matches("/v1.44.1/_ping") and not matches("/vX/_ping")
