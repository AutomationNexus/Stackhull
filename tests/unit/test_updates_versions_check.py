"""The version check finds newer tags inside the pinned series (fake registry, no network)."""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from stackhull import notify
from stackhull.apps.manifest import ContainerSpec
from stackhull.apps.registry import Registry
from stackhull.core.jobs import JobRunner
from stackhull.docker.registry_client import HeadResult, RegistryError, TagList
from stackhull.lifecycle import records
from stackhull.updates import check, series

OLD = "sha256:" + "11" * 32
REPO = "example.com/team/app"
OTHER = "example.com/team/other"
SERIES = r"^v?\d+\.\d+\.\d+$"
VERSION_COLUMNS = ("available_tag", "available_version", "bump", "blocked_reason",
                   "skipped_tag", "held_tag", "tags_checked_at", "tags_error")


class FakeClient:
    """``head_manifest`` always matches the pinned digest; ``list_tags`` answers from ``listings``."""

    def __init__(self, listings):
        self.listings, self.listed = listings, []

    def head_manifest(self, ref):
        return HeadResult(OLD, "application/vnd.oci.image.index.v1+json")

    def list_tags(self, repo):
        self.listed.append(repo)
        got = self.listings[repo]
        if isinstance(got, Exception):
            raise got
        return got if isinstance(got, TagList) else TagList(got, False)


def container(tag="6.13.9", **update):
    return ContainerSpec.model_validate(
        {"image": REPO, "tag": tag, "runs_as": "image", "update": {"series": SERIES, **update}})


@pytest.fixture
def rt(life, tmp_path):
    (tmp_path / "apps").mkdir()
    rt = life.build()
    rt.runner = JobRunner(rt)
    rt.specs = {}
    rt.registry = SimpleNamespace(get=lambda a: SimpleNamespace(all_containers=rt.specs[a]))
    yield rt
    rt.runner.stop(timeout=5)


@pytest.fixture
def events(monkeypatch):
    got = []
    monkeypatch.setattr(notify, "SINKS", [lambda event, data: got.append((event, data))])
    return got


def deploy(rt, app_id, spec, tag="6.13.9", repo=REPO):
    records.upsert_app(rt.db, app_id, options={}, exposure="lan", auth_mode="app")
    records.mark_installed(rt.db, app_id, 1)
    dep = records.insert_deployment(
        rt.db, app_id, image_refs={"main": {"repo": repo, "tag": tag, "digest": OLD}}, render_hash="h")
    records.activate(rt.db, dep)
    rt.specs[app_id] = {"main": spec}


def row(rt, app_id="a"):
    cur = rt.db.connection().execute("SELECT * FROM updates WHERE app_id=? AND container='main'", (app_id,))
    return dict(cur.fetchone())


def test_minor_offered_and_notified_once(rt, events):
    deploy(rt, "a", container())
    client = FakeClient({REPO: ["6.13.9", "6.13.10", "6.14.0", "latest"]})
    check.check_app(rt, "a", client=client)
    r = row(rt)
    assert (r["available_tag"], r["available_version"], r["bump"]) == ("6.14.0", "6.14.0", "minor")
    assert r["tags_error"] is None and r["tags_checked_at"]
    sent = [d for e, d in events if e == "update_available"]
    assert sent[0]["tag"] == "6.14.0" and sent[0]["bump"] == "minor"
    check.check_app(rt, "a", client=client)  # the same offer is not announced twice
    assert len([e for e in events if e[0] == "update_available"]) == 1


def test_patch_and_major_classes(rt):
    deploy(rt, "a", container())
    check.check_app(rt, "a", client=FakeClient({REPO: ["6.13.10"]}))
    assert row(rt)["bump"] == "patch"
    check.check_app(rt, "a", client=FakeClient({REPO: ["6.13.10", "7.0.0"]}))
    assert (row(rt)["available_tag"], row(rt)["bump"]) == ("7.0.0", "major")


def test_lsio_rebuild_is_a_patch(rt):
    spec = ContainerSpec.model_validate({"image": REPO, "tag": "1.2.3-ls373", "runs_as": "image",
                                         "update": {"scheme": "lsio", "series": r"^\d+\.\d+\.\d+-ls\d+$"}})
    deploy(rt, "a", spec, tag="1.2.3-ls373")
    check.check_app(rt, "a", client=FakeClient({REPO: ["1.2.3-ls373", "1.2.3-ls374"]}))
    r = row(rt)
    assert (r["available_tag"], r["available_version"], r["bump"]) == ("1.2.3-ls374", "1.2.3", "patch")


def test_block_selects_newest_below_and_reports(rt):
    deploy(rt, "a", container("14.0.1", blocks=[{"from_below": "15.0.0", "reason": "config rewrite"}]),
           tag="14.0.1")
    check.check_app(rt, "a", client=FakeClient({REPO: ["14.0.1", "14.0.5", "14.1.0", "15.0.0", "15.2.0"]}))
    r = row(rt)
    assert r["available_tag"] == "14.1.0" and r["bump"] == "minor"
    assert r["blocked_reason"] == "15.0.0+: config rewrite"


def test_block_with_nothing_below_offers_nothing(rt):
    deploy(rt, "a", container("14.0.1", blocks=[{"from_below": "15.0.0", "reason": "r"}]), tag="14.0.1")
    check.check_app(rt, "a", client=FakeClient({REPO: ["14.0.1", "15.0.0"]}))
    r = row(rt)
    assert r["available_tag"] is None and r["blocked_reason"] == "15.0.0+: r"


def test_stalwart_g1_is_offered_a_patch_but_never_2_0_0_and_shows_the_reason(rt):
    """The bundled generation-1 manifest only blocks 2.0.0 now; 1.2.x is offered (StackHull runs the role step)."""
    spec = Registry.load().get_generation("stalwart", 1).containers.main
    deploy(rt, "a", spec, tag="v1.1.1", repo=spec.image)  # the R2 path: a 1.1.1 host is offered 1.2.x, never 2.0.0
    check.check_app(rt, "a", client=FakeClient({spec.image: ["v1.1.1", "v1.2.3", "v2.0.0"]}))
    r = row(rt)
    assert r["available_tag"] == "v1.2.3" and r["blocked_reason"].startswith("2.0.0+")
    deploy(rt, "a", spec, tag="v1.2.3", repo=spec.image)
    check.check_app(rt, "a", client=FakeClient({spec.image: ["v1.2.3", "v1.2.4", "v2.0.0"]}))
    r = row(rt)
    assert (r["available_tag"], r["bump"]) == ("v1.2.4", "patch")
    assert r["blocked_reason"].startswith("2.0.0+")
    check.check_app(rt, "a", client=FakeClient({spec.image: ["v1.2.3", "v2.0.0"]}))
    r = row(rt)
    assert r["available_tag"] is None and r["bump"] is None  # nothing below the bound: no offer at all
    assert r["blocked_reason"].startswith("2.0.0+")


def test_skip_honoured_and_cleared_by_newer(rt):
    deploy(rt, "a", container())
    check.check_app(rt, "a", client=FakeClient({REPO: ["6.14.0"]}))
    with rt.db.transaction() as conn:
        conn.execute("UPDATE updates SET skipped_tag = '6.14.0'")
    check.check_app(rt, "a", client=FakeClient({REPO: ["6.14.0"]}))
    r = row(rt)
    assert r["available_tag"] is None and r["skipped_tag"] == "6.14.0"
    check.check_app(rt, "a", client=FakeClient({REPO: ["6.14.0", "6.14.1"]}))
    r = row(rt)
    assert r["available_tag"] == "6.14.1" and r["skipped_tag"] is None


def test_one_listing_per_repo(rt):
    deploy(rt, "a", container())
    deploy(rt, "b", container())
    client = FakeClient({REPO: ["6.14.0"]})
    run = series.TagRun(client)
    check.check_app(rt, "a", client=client, tag_run=run)
    check.check_app(rt, "b", client=client, tag_run=run)
    assert client.listed == [REPO]
    assert row(rt, "b")["available_tag"] == "6.14.0"


def test_budget_defers_repos(rt):
    deploy(rt, "a", container())
    deploy(rt, "b", container(), repo=OTHER)
    client = FakeClient({REPO: ["6.14.0"], OTHER: ["6.14.0"]})
    run = series.TagRun(client, budget=1)
    check.check_app(rt, "a", client=client, tag_run=run)
    check.check_app(rt, "b", client=client, tag_run=run)
    assert row(rt, "a")["available_tag"] == "6.14.0"
    b = row(rt, "b")
    assert b["available_tag"] is None and b["tags_checked_at"] is None and b["tags_error"] is None


def test_rate_limited_keeps_old_values(rt):
    deploy(rt, "a", container())
    check.check_app(rt, "a", client=FakeClient({REPO: ["6.14.0"]}))
    before = row(rt)
    check.check_app(rt, "a", client=FakeClient({REPO: RegistryError("rate_limited", "429")}))
    r = row(rt)
    assert r["tags_error"] == "rate_limited"
    assert (r["available_tag"], r["tags_checked_at"]) == (before["available_tag"], before["tags_checked_at"])


def test_truncated_keeps_result_and_flags_it(rt):
    deploy(rt, "a", container())
    check.check_app(rt, "a", client=FakeClient({REPO: TagList(["6.14.0"], True)}))
    r = row(rt)
    assert r["available_tag"] == "6.14.0" and r["tags_error"] == "truncated"


def test_truncated_listing_still_offers_the_catalog_pin(rt):
    """A huge repo's cut listing must not hide a pin this build moved (prowlarr's 3.1.0.5799, 2026-12-07)."""
    deploy(rt, "a", container("6.14.0"), tag="6.13.4")
    check.check_app(rt, "a", client=FakeClient({REPO: TagList(["6.13.5"], True)}))
    r = row(rt)
    assert r["available_tag"] == "6.14.0" and r["tags_error"] == "truncated"


def test_never_lower(rt):
    deploy(rt, "a", container("6.13.9"))
    check.check_app(rt, "a", client=FakeClient({REPO: ["6.12.0", "6.13.8", "6.13.9"]}))
    assert row(rt)["available_tag"] is None


def test_running_tag_above_manifest_pin_wins(rt):
    deploy(rt, "a", container("6.13.9"), tag="6.14.2")
    check.check_app(rt, "a", client=FakeClient({REPO: ["6.14.1", "6.14.3"]}))
    assert row(rt)["available_tag"] == "6.14.3"


def test_no_update_block_is_unchanged(rt):
    deploy(rt, "a", ContainerSpec.model_validate({"image": REPO, "tag": "6.13.9", "runs_as": "image"}))
    client = FakeClient({})
    check.check_app(rt, "a", client=client)
    r = row(rt)
    assert client.listed == []
    assert all(r[k] is None for k in VERSION_COLUMNS)
    assert r["last_result"] == "up_to_date"


class DigestClient(FakeClient):
    """``head_manifest`` answers ``digests`` (ref -> digest), else a digest no deployment runs."""

    def __init__(self, listings, digests):
        super().__init__(listings)
        self.digests, self.heads = digests, []

    def head_manifest(self, ref):
        self.heads.append(ref)
        return HeadResult(self.digests.get(ref, "sha256:" + "22" * 32), "application/vnd.oci.image.index.v1+json")


def identify_heads(client):
    return [h for h in client.heads if not h.endswith(":latest")]


def test_a_floating_tag_is_identified_by_at_most_five_heads_newest_first(rt):
    """The newest four releases above the pin, then the pin itself; unmatched, the offer is manual."""
    deploy(rt, "a", container("6.13.9"), tag="latest")
    client = DigestClient({REPO: [f"6.13.{n}" for n in range(5, 17)] + ["6.13"]}, {f"{REPO}:latest": OLD})
    check.check_app(rt, "a", client=client)
    assert identify_heads(client) == [f"{REPO}:6.13.{n}" for n in (16, 15, 14, 13, 9)]
    r = row(rt)
    assert (r["tag"], r["available_tag"], r["bump"]) == ("latest", "6.13.16", "track_manual")


def test_with_few_releases_above_the_pin_the_nearest_below_fill_the_heads(rt):
    deploy(rt, "a", container("6.13.9"), tag="latest")
    client = DigestClient({REPO: [f"6.13.{n}" for n in range(3, 11)]}, {f"{REPO}:latest": OLD})
    check.check_app(rt, "a", client=client)
    assert identify_heads(client) == [f"{REPO}:6.13.{n}" for n in (10, 9, 8, 7, 6)]


def test_a_floating_tag_on_the_pin_is_found_behind_eight_newer_releases(rt):
    """The pin is HEADed even with 8 newer releases, so the running digest equal to the pin's is the pin."""
    deploy(rt, "a", container("6.13.9"), tag="latest")
    client = DigestClient({REPO: [f"6.13.{n}" for n in range(9, 18)]}, {f"{REPO}:latest": OLD, f"{REPO}:6.13.9": OLD})
    check.check_app(rt, "a", client=client)
    assert identify_heads(client)[-1] == f"{REPO}:6.13.9"
    r = row(rt)
    assert (r["tag"], r["available_tag"], r["bump"]) == ("6.13.9", "6.13.17", "patch")  # the pin: a redeploy relabels



def move_running_digest(rt, app_id, digest):
    refs = {"main": {"repo": REPO, "tag": "latest", "digest": digest}}
    with rt.db.transaction() as conn:
        conn.execute("UPDATE deployments SET image_refs_json = ? WHERE app_id = ?", (json.dumps(refs), app_id))


@pytest.mark.parametrize("matched", [True, False])
def test_a_second_check_on_the_same_digest_sends_no_identification_head(rt, matched):
    """The row keeps the answer (the release, or ``unidentified``) until the running digest changes."""
    deploy(rt, "a", container("6.13.10"), tag="latest")
    digests = {f"{REPO}:latest": OLD, **({f"{REPO}:6.13.9": OLD} if matched else {})}  # below the pin
    client = DigestClient({REPO: ["6.13.9", "6.13.10", "6.13.11"]}, digests)
    check.check_app(rt, "a", client=client)
    first = row(rt)
    assert identify_heads(client)
    assert (first["tag"], first["tags_error"]) == (("6.13.9", None) if matched else ("latest", "unidentified"))
    client.heads.clear()
    check.check_app(rt, "a", client=client)
    assert identify_heads(client) == [] and client.heads == [f"{REPO}:latest"]
    cols = ("tag", "available_tag", "bump", "tags_error")
    assert {k: row(rt)[k] for k in cols} == {k: first[k] for k in cols}
    move_running_digest(rt, "a", "sha256:" + "33" * 32)  # a new running digest is identified afresh
    client.heads.clear()
    check.check_app(rt, "a", client=client)
    assert identify_heads(client) == [f"{REPO}:6.13.{n}" for n in (11, 10, 9)]


def test_a_rate_limited_identification_is_retried_next_run(rt):
    deploy(rt, "a", container("6.13.9"), tag="latest")
    client = DigestClient({REPO: ["6.13.9", "6.13.10"]}, {f"{REPO}:latest": OLD})
    real = client.head_manifest

    def limited(ref):
        if ref.endswith(":6.13.10"):
            client.heads.append(ref)
            raise RegistryError("rate_limited", "429")
        return real(ref)

    client.head_manifest = limited
    check.check_app(rt, "a", client=client)
    assert row(rt)["tags_error"] is None  # not settled: no cache mark
    client.head_manifest = real
    client.heads.clear()
    check.check_app(rt, "a", client=client)
    assert identify_heads(client) == [f"{REPO}:6.13.10", f"{REPO}:6.13.9"]
    assert row(rt)["tags_error"] == "unidentified"
