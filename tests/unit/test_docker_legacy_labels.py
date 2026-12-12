"""Docker labels are immutable, so an adopted container or network keeps the predecessor's namespace.

Every read accepts either namespace; every write keeps ours. These tests pin the helpers and both controllers
(the real one merges a second, legacy-twin query by container id, because Docker's label filter is an AND).
"""

from __future__ import annotations

import docker.errors
import pytest

from stackhull.docker.controller import (
    LEGACY_MANAGED_LABEL,
    MANAGED_LABEL,
    Docker,
    UnmanagedRefused,
    label_filter_variants,
    label_matches,
    label_value,
    legacy_label,
    managed_labels,
)
from stackhull.docker.fake import FakeDocker

APP = "io.stackhull.app"
LEGACY_APP = "io.cognitivesystems.app"
NETWORK = "io.stackhull.network"


# -- the helpers ------------------------------------------------------------------------------------------------------


def test_the_managed_check_accepts_either_namespace_and_nothing_else():
    assert managed_labels({MANAGED_LABEL: "true"})
    assert managed_labels({LEGACY_MANAGED_LABEL: "true"})
    assert not managed_labels({MANAGED_LABEL: "false"})
    assert not managed_labels({})


def test_a_wanted_label_matches_its_legacy_twin():
    legacy = {LEGACY_MANAGED_LABEL: "true", LEGACY_APP: "sonarr"}
    assert label_matches({MANAGED_LABEL: "true", APP: "sonarr"}, legacy)
    assert not label_matches({APP: "radarr"}, legacy)
    assert not label_matches({MANAGED_LABEL: "true"}, {MANAGED_LABEL: "false"})


def test_a_label_value_reads_ours_first_then_the_legacy_twin():
    assert label_value({APP: "sonarr"}, APP) == "sonarr"
    assert label_value({LEGACY_APP: "sonarr"}, APP) == "sonarr"
    assert label_value({APP: "sonarr", LEGACY_APP: "radarr"}, APP) == "sonarr"  # ours wins when both exist
    assert label_value({}, APP) is None


def test_the_twin_only_exists_inside_our_namespace():
    assert legacy_label(APP) == LEGACY_APP
    assert legacy_label(MANAGED_LABEL) == LEGACY_MANAGED_LABEL
    assert legacy_label("com.docker.compose.project") is None
    assert legacy_label(LEGACY_APP) is None


def test_the_filter_variants_are_ours_then_the_twins_and_one_query_when_they_coincide():
    assert label_filter_variants({MANAGED_LABEL: "true", APP: "x"}) == [
        {MANAGED_LABEL: "true", APP: "x"},
        {LEGACY_MANAGED_LABEL: "true", LEGACY_APP: "x"},
    ]
    assert label_filter_variants({"com.docker.compose.project": "cs-x"}) == [
        {"com.docker.compose.project": "cs-x"},
    ]


# -- the real controller ----------------------------------------------------------------------------------------------


class _Row:
    def __init__(self, name, labels):
        self.name, self.id, self.labels, self.status = name, "id-" + name, dict(labels), "running"
        self.stopped = False
        self.attrs = {"State": {"Status": "running", "StartedAt": "t0"},
                      "Config": {"Image": "img:1", "Labels": self.labels}}  # fmt: skip

    def stop(self, timeout=30):
        self.stopped = True


class _Containers:
    """Docker's own semantics: every ``k=v`` label filter is an AND over one exact key."""

    def __init__(self, rows):
        self.rows, self.queries = rows, []

    def list(self, all=True, filters=None):
        self.queries.append(filters)
        wanted = [w.split("=", 1) for w in (filters or {}).get("label", [])]
        return [c for c in self.rows if not [w for w in wanted if c.labels.get(w[0]) != w[1]]]

    def get(self, name):
        for c in self.rows:
            if name in (c.name, c.id):
                return c
        raise docker.errors.NotFound("gone")


class _Client:
    def __init__(self, rows):
        self.containers = _Containers(rows)


def _docker(*rows):
    client = _Client(list(rows))
    return Docker(client=client), client.containers


def test_a_legacy_labelled_container_is_found_by_our_label_filter():
    mine = _Row("cs-mine", {MANAGED_LABEL: "true"})
    legacy = _Row("cs-legacy", {LEGACY_MANAGED_LABEL: "true"})
    foreign = _Row("cs-foreign", {"com.docker.compose.project": "other"})
    d, queries = _docker(mine, legacy, foreign)
    assert {c.name for c in d.list_containers({MANAGED_LABEL: "true"})} == {"cs-mine", "cs-legacy"}
    assert queries.queries == [{"label": ["io.stackhull.managed=true"]},
                                {"label": ["io.cognitivesystems.managed=true"]}]  # fmt: skip


def test_the_legacy_twin_filter_carries_every_requested_label_not_only_the_managed_one():
    sonarr = _Row("cs-sonarr", {LEGACY_MANAGED_LABEL: "true", LEGACY_APP: "sonarr"})
    radarr = _Row("cs-radarr", {LEGACY_MANAGED_LABEL: "true", LEGACY_APP: "radarr"})
    d, queries = _docker(sonarr, radarr)
    assert [c.name for c in d.list_containers({MANAGED_LABEL: "true", APP: "sonarr"})] == ["cs-sonarr"]
    assert queries.queries[1] == {"label": ["io.cognitivesystems.managed=true",
                                            "io.cognitivesystems.app=sonarr"]}  # fmt: skip


def test_a_container_found_by_both_queries_is_listed_once():
    both = _Row("cs-both", {MANAGED_LABEL: "true", LEGACY_MANAGED_LABEL: "true"})
    d, queries = _docker(both)
    assert [c.name for c in d.list_containers({MANAGED_LABEL: "true"})] == ["cs-both"]
    assert len(queries.queries) == 2


def test_a_legacy_only_container_can_be_stopped_and_an_unmanaged_one_still_cannot():
    legacy = _Row("cs-legacy", {LEGACY_MANAGED_LABEL: "true"})
    foreign = _Row("cs-foreign", {})
    d, _ = _docker(legacy, foreign)
    d.stop_container("cs-legacy")
    assert legacy.stopped
    with pytest.raises(UnmanagedRefused):
        d.stop_container("cs-foreign")


# -- the fake, same behaviour -----------------------------------------------------------------------------------------


def test_the_fake_lists_stops_and_removes_legacy_labelled_objects():
    fake = FakeDocker()
    fake.add_network("cs-legacy", subnets=["172.31.9.0/24"],
                     labels={LEGACY_MANAGED_LABEL: "true", "io.cognitivesystems.network": "stack:x"})  # fmt: skip
    fake.start_helper("cs-legacy", "img:1")
    c = fake.containers["cs-legacy"]
    c.labels.clear()
    c.labels.update({LEGACY_MANAGED_LABEL: "true", LEGACY_APP: "x"})  # what an adopted container carries
    assert [row.name for row in fake.list_containers({MANAGED_LABEL: "true", APP: "x"})] == ["cs-legacy"]
    fake.stop_container("cs-legacy")
    fake.remove_container("cs-legacy")
    fake.network_remove("cs-legacy")
    assert "cs-legacy" not in fake.containers and "cs-legacy" not in fake.networks


def test_the_fake_still_refuses_an_unmanaged_container():
    fake = FakeDocker()
    fake.start_helper("cs-x", "img:1")
    fake.containers["cs-x"].labels.clear()
    with pytest.raises(UnmanagedRefused):
        fake.stop_container("cs-x")
