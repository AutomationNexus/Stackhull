"""Image cleanup keep set, candidates, and apply (with the Docker fake)."""

from __future__ import annotations

import pytest

from stackhull.core import activity, jobs, locks
from stackhull.docker.controller import DockerError, ImageSummary
from stackhull.docker.fake import FakeDocker
from stackhull.docker.images import HELPER_IMAGES
from stackhull.lifecycle import cleanup, records

REPO_A, REPO_B = "example.com/a", "example.com/b"


def dg(c: str) -> str:
    return "sha256:" + c * 64


def put(docker, key, repo, digest, *, tags=(), size=100, id_=None):
    """Add an image whose digest ref is ``repo@digest`` (``key`` is the ref a container names)."""
    docker.add_image(key, ImageSummary(id_ or dg(key[-1]) + "-id", tuple(tags), (f"{repo}@{digest}",), "amd64", size))
    return docker.images[key].id


def deploy(rt, app, status, digest, repo=REPO_A):
    records.upsert_app(rt.db, app, options={}, exposure="lan", auth_mode="app")
    records.mark_installed(rt.db, app, 1)
    dep = records.insert_deployment(rt.db, app, image_refs={"main": {"repo": repo, "tag": "1", "digest": digest}},
                                    render_hash="h", status=status)  # fmt: skip
    return dep


class Spy(FakeDocker):
    """Records the locks held when an image is removed."""

    def __init__(self):
        super().__init__()
        self.held = []

    def remove_image(self, image_id):
        self.held.append(locks.held())
        return super().remove_image(image_id)


@pytest.fixture
def world(cli):
    rt = cli.build(apps={"a": {}, "b": {}}, docker=Spy())
    d = rt.docker
    # app a: old (candidate), previous and current (kept)
    deploy(rt, "a", "superseded", dg("1"))
    deploy(rt, "a", "superseded", dg("2"))
    deploy(rt, "a", "active", dg("3"))
    ids = {n: put(d, f"{REPO_A}@{dg(n)}", REPO_A, dg(n), id_=f"id-{n}") for n in "123"}
    deploy(rt, "b", "active", dg("9"), REPO_B)
    ids["9"] = put(d, f"{REPO_B}@{dg('9')}", REPO_B, dg("9"), id_="id-9")
    return rt, d, ids


def cands(rt):
    return {c["digest"]: c for c in cleanup.preview(rt)["candidates"]}


def test_active_and_previous_deployment_digests_are_kept_an_older_one_is_a_candidate(world):
    rt, d, ids = world
    out = cleanup.preview(rt)
    assert [c["digest"] for c in out["candidates"]] == [dg("1")]
    assert out["candidates"][0] == {"repo": REPO_A, "tag": "", "digest": dg("1"), "size": 100,
                                    "reason": "old image of a StackHull repository"}  # fmt: skip
    assert {k["app"]: k["digests"] for k in out["kept_rollback"]} == {"a": [dg("2"), dg("3")], "b": [dg("9")]}
    assert out["expires_in"] == 600


def test_helper_pins_and_images_of_stopped_containers_are_kept(world):
    rt, d, ids = world
    lego = HELPER_IMAGES["lego"].ref
    put(d, "lego", lego.split(":")[0], lego.partition("@")[2], id_="id-lego")
    put(d, f"{REPO_B}@{dg('7')}", REPO_B, dg("7"), id_="id-7")  # a stopped container uses it
    put(d, f"{REPO_B}@{dg('8')}", REPO_B, dg("8"), id_="id-8")  # nothing uses it
    d.add_container("old", image=f"{REPO_B}@{dg('7')}", status="exited")
    assert set(cands(rt)) == {dg("1"), dg("8")}


def test_every_ref_protected_image_refs_returns_is_kept_even_without_a_deployment_row(world, monkeypatch):
    rt, d, ids = world
    put(d, "ledger", REPO_B, dg("6"), id_="id-6")  # in no deployment row (the migration ledger)
    assert dg("6") in cands(rt)
    monkeypatch.setattr(cleanup, "protected_image_refs", lambda r: {f"{REPO_B}@{dg('6')}"})
    assert dg("6") not in cands(rt)


def test_images_of_repositories_cs_does_not_use_are_left_alone_and_never_deleted(world):
    rt, d, ids = world
    put(d, "x", "docker.io/other/thing", dg("5"), id_="id-5")
    put(d, "y", "lscr.io/linuxserver/unlisted", dg("4"), id_="id-4")
    d.add_image("dangling", ImageSummary("id-dangling", (), (), "amd64", 7))
    out = cleanup.preview(rt)
    assert out["left_alone"] == 2
    assert {c["digest"] for c in out["candidates"]} == {dg("1"), "id-dangling"}
    assert [c for c in out["candidates"] if c["reason"] == "dangling"][0]["size"] == 7
    job = rt.runner.run_inline(cleanup.KIND, {"preview_id": out["preview_id"]}, actor="operator")
    assert job.status == "succeeded"
    assert {"id-5", "id-4"} <= {i.id for i in d.list_images()}
    assert {c.args["image_id"] for c in d.calls if c.method == "remove_image"} == {"id-1", "id-dangling"}


def test_apply_deletes_only_previewed_still_candidates_skips_a_conflict_and_never_forces(world):
    rt, d, ids = world
    put(d, "c1", REPO_A, dg("c"), id_="id-c", size=30)
    put(d, "c2", REPO_A, dg("d"), id_="id-d", size=40)
    put(d, "c3", REPO_A, dg("e"), id_="id-e", size=50)
    pid = cleanup.preview(rt)["preview_id"]
    put(d, "late", REPO_A, dg("f"), id_="id-f")  # appeared after the preview: not previewed, not deleted
    d.add_container("now-used", image="c3", status="exited")  # c3 is in use now: no longer a candidate
    d.fail_next("remove_image", DockerError(409, "conflict"))  # the first removal (id-1) conflicts
    job = rt.runner.run_inline(cleanup.KIND, {"preview_id": pid}, actor="operator")
    assert job.status == "succeeded"
    removes = [c for c in d.calls if c.method == "remove_image"]
    assert [c.args["image_id"] for c in removes] == ["id-1", "id-c", "id-d"]
    assert all(set(c.args) == {"image_id"} for c in removes)  # no force argument, ever
    left = {i.id for i in d.list_images()}
    assert {"id-1", "id-e", "id-f"} <= left and not {"id-c", "id-d"} & left
    row = activity.list_recent(rt.db, action=cleanup.KIND)[0]
    assert row.detail == {"deleted": 2, "skipped_conflict": 1, "no_longer_candidate": 1, "left_alone": 0,
                             "freed_bytes": 70, "cancelled": False}  # fmt: skip


def test_an_unknown_or_expired_preview_is_refused(world):
    rt, d, ids = world
    now = [1000.0]
    rt.cleanup_previews = cleanup.PreviewStore(lambda: now[0])
    pid = cleanup.preview(rt)["preview_id"]
    now[0] += cleanup.PREVIEW_TTL - 1
    assert rt.cleanup_previews.peek(pid)
    now[0] += 1
    assert not rt.cleanup_previews.peek(pid)
    job = rt.runner.run_inline(cleanup.KIND, {"preview_id": pid}, actor="operator")
    assert job.status == "failed" and "unknown or expired" in job.error
    assert not [c for c in d.calls if c.method == "remove_image"]


def test_apply_takes_every_app_lock_in_sorted_order(world):
    rt, d, ids = world
    assert jobs._KINDS[cleanup.KIND].locks({}, rt) == ["app:a", "app:b"]
    cleanup_pid = cleanup.preview(rt)["preview_id"]
    rt.runner.run_inline(cleanup.KIND, {"preview_id": cleanup_pid}, actor="operator")
    assert d.held == [("app:a", "app:b")]


def test_apply_also_locks_an_app_that_is_still_being_installed(cli):
    """An install holds ``app:<id>`` before the app is installed; cleanup must wait for it, not delete its pull."""
    rt = cli.build(apps={"a": {}, "b": {}, "c": {}}, docker=Spy())
    deploy(rt, "b", "active", dg("9"), REPO_B)  # only b is installed; a and c may be installing
    assert jobs._KINDS[cleanup.KIND].locks({}, rt) == ["app:a", "app:b", "app:c"]


def test_a_cancelled_job_stops_between_images_and_records_it(world):
    rt, d, ids = world
    put(d, "c1", REPO_A, dg("c"), id_="id-c")
    pid = cleanup.preview(rt)["preview_id"]
    first = d.remove_image

    def remove_then_cancel(image_id):
        first(image_id)
        for job_id in list(rt.runner._running):
            rt.runner.cancel(job_id)

    d.remove_image = remove_then_cancel
    job = rt.runner.run_inline(cleanup.KIND, {"preview_id": pid}, actor="operator")
    assert job.status == "cancelled"
    assert len([c for c in d.calls if c.method == "remove_image"]) == 1
    detail = activity.list_recent(rt.db, action=cleanup.KIND)[0].detail
    assert detail["deleted"] == 1 and detail["cancelled"] is True


def test_no_volume_network_or_container_call_is_made(world):
    rt, d, ids = world
    d.add_container("stopped", image="other", status="exited")
    before = len(d.calls)
    pid = cleanup.preview(rt)["preview_id"]
    rt.runner.run_inline(cleanup.KIND, {"preview_id": pid}, actor="operator")
    used = {c.method for c in d.calls[before:]}
    assert used <= {"list_images", "list_containers", "inspect_image", "remove_image"}, used
