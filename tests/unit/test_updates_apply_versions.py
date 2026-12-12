"""WP-208: apply a newer tag (snapshot, rollback), the auto policy, and never downgrade (apply and redeploy)."""

from __future__ import annotations

import hashlib
import json

import pytest
from _lifecycle_helpers import StubCtx
from _update_helpers import NEW, NEWER, OLD, PIN, SIDE_NEW

from stackhull.apps.registry import Registry
from stackhull.docker.registry_client import RegistryError
from stackhull.lifecycle import alloc, options, records, redeploy
from stackhull.lifecycle.redeploy import redeploy_app
from stackhull.updates import apply, check

SERIES = r"{series: '^\d+\.\d+\.\d+$'}"
BLOCKED = r"{series: '^\d+\.\d+\.\d+$', blocks: [{from_below: '1.3.0', reason: 'config format changed'}]}"
V = {"update": SERIES}


def digest(ref):
    return "sha256:" + hashlib.sha256(ref.encode()).hexdigest()


def main_ref(upd):
    return records.active_deployment(upd.rt.db, "web").image_refs["main"]


def row(upd):
    return dict(upd.rt.db.connection().execute("SELECT * FROM updates WHERE container = 'main'").fetchone())


def pulls(upd):
    return [c.args["ref"] for c in upd.rt.docker.calls if c.method == "pull_image"]


def label(upd):
    return upd.rt.docker.inspect_container("cs-web")["Config"]["Labels"]["io.stackhull.tag"]


def set_row(upd, **cols):
    with upd.rt.db.transaction() as conn:
        for k, v in cols.items():  # test-only column names, never user input
            conn.execute(f"UPDATE updates SET {k} = ? WHERE app_id = 'web' AND container = 'main'", (v,))


def repin(upd, tag, image=None):
    """Move the catalog pin of main (the manifest's tag, and its repository) as a catalog update would."""
    app_yml = upd.apps / "web" / "app.yml"
    text = app_yml.read_text(encoding="utf-8")
    old = next(line for line in text.splitlines() if line.startswith("    tag: "))
    text = text.replace(old, f'    tag: "{tag}"', 1)
    if image:
        text = text.replace("    image: example.com/web\n", f"    image: {image}\n", 1)
    app_yml.write_text(text, encoding="utf-8")
    upd.rt.registry = Registry.load(upd.apps)


def resolves(upd, monkeypatch):
    calls, real = [], upd.rt.images.resolve
    monkeypatch.setattr(upd.rt.images, "resolve", lambda image, tag: calls.append((image, tag)) or real(image, tag))
    return calls


def unresolvable(upd, monkeypatch, *missing):
    """Make ``rt.images.resolve`` answer not_found for the given ``(image, tag)`` pairs."""
    real = upd.rt.images.resolve

    def fake(image, tag):
        if (image, tag) in missing:
            raise RegistryError("not_found", f"{image}:{tag} not found")
        return real(image, tag)

    monkeypatch.setattr(upd.rt.images, "resolve", fake)


def floating(upd, running, tags):
    """Run main on the floating ``latest`` (its digest ``running``), then check with ``tags`` listed."""
    dep = records.active_deployment(upd.rt.db, "web")
    refs = {**dep.image_refs, "main": {"repo": "example.com/web", "tag": "latest", "digest": running}}
    with upd.rt.db.transaction() as conn:
        conn.execute("UPDATE deployments SET image_refs_json = ?, render_hash = 'floating' WHERE id = ?",
                     (json.dumps(refs), dep.id))  # the stack as a floating deploy rendered it
    upd.reg.answers["example.com/web:latest"] = running
    upd.reg.tags["example.com/web"] = tags
    for tag in tags:
        upd.reg.answers.setdefault(f"example.com/web:{tag}", digest(f"example.com/web:{tag}"))
    check.check_app(upd.rt, "web", client=upd.reg)


@pytest.mark.parametrize("upd", [V, {**V, "tags": ["1.2.3", "1.3.0"]}], indirect=True)
def test_a_patch_or_minor_auto_applies_and_the_ref_gets_the_new_tag_and_digest(upd):
    to = row(upd)["available_tag"]
    assert to in ("1.2.4", "1.3.0") and row(upd)["bump"] in ("patch", "minor")
    assert apply._candidates(upd.rt) == ["web"]
    upd.reg.answers[f"example.com/web:{to}"] = NEW
    rec = upd.run(manual=False, actor="scheduler")
    assert rec.status == "succeeded", rec.error
    assert pulls(upd) == [f"example.com/web@{NEW}"]
    assert main_ref(upd) == {"repo": "example.com/web", "tag": to, "digest": NEW}
    r = row(upd)
    assert (r["tag"], r["current_digest"], r["available_tag"], r["available_version"], r["bump"]) == (
        to, NEW, None, None, None)
    assert r["last_result"] == "up_to_date"
    assert label(upd) == to
    (snap,) = upd.snaps()
    assert upd.read_snap(snap)["image_refs"]["main"] == {"repo": "example.com/web", "tag": "1.2.3", "digest": PIN}


@pytest.mark.parametrize("upd", [{**V, "tags": ["1.2.3", "2.0.0"]}], indirect=True)
def test_a_major_never_auto_applies_and_a_manual_apply_needs_allow_major(upd):
    assert (row(upd)["available_tag"], row(upd)["bump"]) == ("2.0.0", "major")
    assert apply._candidates(upd.rt) == []
    upd.reg.answers["example.com/web:2.0.0"] = NEW
    assert upd.run(manual=False, actor="scheduler").status == "succeeded"
    assert pulls(upd) == [] and main_ref(upd)["tag"] == "1.2.3"
    rec = upd.run(manual=True)
    assert rec.status == "failed" and "major_requires_allow" in rec.error
    assert pulls(upd) == [] and main_ref(upd)["tag"] == "1.2.3" and upd.snaps() == []
    rec = upd.run(manual=False, actor="scheduler", allow_major=True)  # never from the schedule
    assert rec.status == "succeeded" and pulls(upd) == []
    rec = upd.run(manual=True, allow_major=True)
    assert rec.status == "succeeded", rec.error
    assert main_ref(upd) == {"repo": "example.com/web", "tag": "2.0.0", "digest": NEW}


@pytest.mark.parametrize("upd", [{**V, "tags": ["1.2.3", "2.0.0"]}], indirect=True)
def test_a_scheduled_major_skip_and_a_manual_refusal_are_recorded_for_the_updates_page(upd):
    from stackhull.core import activity

    upd.reg.answers["example.com/web:2.0.0"] = NEW
    assert upd.run(manual=False, actor="scheduler").status == "succeeded"
    (skipped,) = activity.list_recent(upd.rt.db, action="update.skipped")
    assert skipped.target == "web" and skipped.detail["container"] == "main"
    assert skipped.detail["reason"].startswith("major_requires_allow")
    assert upd.run(manual=False, actor="scheduler").status == "succeeded"  # unchanged: no second row
    assert len(activity.list_recent(upd.rt.db, action="update.skipped")) == 1
    set_row(upd, available_tag="3.0.0")  # a changed offer is a new note
    assert upd.run(manual=False, actor="scheduler").status == "succeeded"
    assert len(activity.list_recent(upd.rt.db, action="update.skipped")) == 2
    assert upd.run(manual=True).status == "failed"
    (refused,) = activity.list_recent(upd.rt.db, action="update.refused")
    assert refused.detail["error"] == "major_requires_allow"


@pytest.mark.parametrize("upd", [{"update": BLOCKED, "tags": ["1.2.3", "1.2.4", "1.3.0"]}], indirect=True)
def test_a_block_is_never_jumped_and_a_stale_offer_past_it_is_refused(upd):
    r = row(upd)
    assert r["available_tag"] == "1.2.4" and r["blocked_reason"].startswith("1.3.0+")
    upd.reg.answers["example.com/web:1.3.0"] = NEW
    set_row(upd, available_tag="1.3.0")  # an offer stored before the block was added to the catalog
    rec = upd.run(manual=True, allow_major=True)
    assert rec.status == "failed" and "blocked" in rec.error
    assert pulls(upd) == [] and main_ref(upd)["tag"] == "1.2.3"


@pytest.mark.parametrize("upd", [V], indirect=True)
@pytest.mark.parametrize("column", ["held_tag", "skipped_tag"])
def test_a_held_offer_waits_for_a_manual_apply_and_a_skipped_one_is_never_applied(upd, column):
    """R3: a manual apply overrides a hold (a rollback's), never a skip."""
    upd.reg.answers["example.com/web:1.2.4"] = NEW
    set_row(upd, **{column: "1.2.4"})
    if column == "held_tag":
        assert apply._candidates(upd.rt) == []
    assert upd.run(manual=False, actor="scheduler").status == "succeeded"
    assert pulls(upd) == [] and main_ref(upd)["tag"] == "1.2.3"
    assert upd.run(manual=True).status == "succeeded"
    if column == "held_tag":
        assert main_ref(upd) == {"repo": "example.com/web", "tag": "1.2.4", "digest": NEW}
        assert row(upd)["held_tag"] is None
    else:
        assert pulls(upd) == [] and main_ref(upd) == {"repo": "example.com/web", "tag": "1.2.3", "digest": PIN}


@pytest.mark.parametrize("upd", [V], indirect=True)
def test_a_failed_version_update_rolls_back_the_old_tag_and_digest(upd):
    upd.reg.answers["example.com/web:1.2.4"] = NEW
    upd.script_gate("probe failed", True)
    rec = upd.run(manual=True)
    assert rec.status == "failed" and "rolled back" in rec.error
    assert main_ref(upd) == {"repo": "example.com/web", "tag": "1.2.3", "digest": PIN}
    assert upd.rt.docker.inspect_container("cs-web")["Config"]["Image"].endswith(PIN)
    assert label(upd) == "1.2.3"
    r = row(upd)
    assert (r["tag"], r["available_tag"], r["last_result"]) == ("1.2.3", "1.2.4", "error:health")
    assert [x["status"] for x in upd.deployments()] == ["active", "rolled_back"]


@pytest.mark.parametrize("upd", [V], indirect=True)
def test_a_manual_rollback_restores_the_old_tag(upd):
    upd.reg.answers["example.com/web:1.2.4"] = NEW
    assert upd.run(manual=True).status == "succeeded"
    rec = upd.rt.runner.run_inline(apply.ROLLBACK, {"app": "web", "actor": "operator"}, app_id="web",
                                   actor="operator")  # fmt: skip
    assert rec.status == "succeeded", rec.error
    assert main_ref(upd) == {"repo": "example.com/web", "tag": "1.2.3", "digest": PIN}
    r = row(upd)
    assert (r["tag"], r["held_digest"], r["held_tag"]) == ("1.2.3", NEW, "1.2.4")
    assert (r["available_tag"], r["available_version"], r["bump"]) == (None, None, None)
    check.check_app(upd.rt, "web", client=upd.reg)  # the next check offers it again
    assert row(upd)["available_tag"] == "1.2.4" and apply._candidates(upd.rt) == []
    upd.rt.docker.calls.clear()
    assert upd.run(manual=False, actor="scheduler").status == "succeeded"
    assert pulls(upd) == []  # the rolled-back tag is held
    rec = upd.run(manual=True)  # R3: re-applied by hand
    assert rec.status == "succeeded", rec.error
    assert pulls(upd) == [f"example.com/web@{NEW}"]
    assert main_ref(upd) == {"repo": "example.com/web", "tag": "1.2.4", "digest": NEW}
    r = row(upd)
    assert (r["tag"], r["held_tag"], r["held_digest"], r["available_tag"]) == ("1.2.4", None, None, None)


@pytest.mark.parametrize("upd", [V], indirect=True)
def test_a_manual_update_takes_the_rolled_back_tag_before_the_next_check(upd):
    """R3 without waiting for a check: a rollback clears ``available_tag``, so a manual apply reads ``held_tag``."""
    upd.reg.answers["example.com/web:1.2.4"] = NEW
    assert upd.run(manual=True).status == "succeeded"
    rec = upd.rt.runner.run_inline(apply.ROLLBACK, {"app": "web", "actor": "operator"}, app_id="web",
                                   actor="operator")  # fmt: skip
    assert rec.status == "succeeded", rec.error
    assert (row(upd)["available_tag"], row(upd)["held_tag"]) == (None, "1.2.4")  # no check ran after the rollback
    upd.rt.docker.calls.clear()
    assert upd.run(manual=False, actor="scheduler").status == "succeeded"
    assert pulls(upd) == []  # still held from the schedule
    rec = upd.run(manual=True)
    assert rec.status == "succeeded", rec.error
    assert pulls(upd) == [f"example.com/web@{NEW}"]
    r = row(upd)
    assert (r["tag"], r["held_tag"], r["held_digest"]) == ("1.2.4", None, None)


@pytest.mark.parametrize("upd", [V], indirect=True)
def test_a_hold_above_the_applied_tag_survives_it(upd):
    upd.reg.answers["example.com/web:1.2.4"] = NEW
    set_row(upd, held_tag="1.3.0")  # rolled back from 1.3.0 earlier; 1.2.4 is below that hold
    assert upd.run(manual=True).status == "succeeded"
    assert (main_ref(upd)["tag"], row(upd)["held_tag"]) == ("1.2.4", "1.3.0")


@pytest.mark.parametrize("upd", [V], indirect=True)
def test_a_target_older_than_the_running_version_is_refused(upd):
    upd.reg.answers["example.com/web:1.2.2"] = NEW
    set_row(upd, available_tag="1.2.2")
    rec = upd.run(manual=True, allow_major=True)
    assert rec.status == "failed" and "downgrade_refused" in rec.error
    assert pulls(upd) == [] and upd.snaps() == [] and main_ref(upd)["tag"] == "1.2.3"


@pytest.mark.parametrize("upd", [V], indirect=True)
def test_after_a_version_update_nothing_is_pending(upd):
    """B1: the dry render (options._hash) labels the running tag as the deploy render does."""
    upd.reg.answers["example.com/web:1.2.4"] = NEW
    assert upd.run(manual=True).status == "succeeded"
    assert options.has_pending(upd.rt, upd.rt.registry.get("web")) is False


@pytest.mark.parametrize("upd", [V], indirect=True)
def test_a_redeploy_with_an_older_catalog_pin_keeps_the_running_newer_ref(upd, monkeypatch):
    upd.reg.answers["example.com/web:1.2.4"] = NEW
    assert upd.run(manual=True).status == "succeeded"
    calls, ctx = resolves(upd, monkeypatch), StubCtx(upd.rt)
    redeploy_app(ctx, "web")  # the manifest still pins 1.2.3
    assert main_ref(upd) == {"repo": "example.com/web", "tag": "1.2.4", "digest": NEW}
    assert any("keeping the running 1.2.4" in line for line in ctx.lines) and calls == []
    assert label(upd) == "1.2.4"


@pytest.mark.parametrize("upd", [V], indirect=True)
def test_a_redeploy_with_a_newer_pin_keeps_the_ref_and_resolves_nothing(upd, monkeypatch):
    """S1: a pin move reaches the app only through the update path."""
    repin(upd, "1.2.5")
    calls, before = resolves(upd, monkeypatch), len(upd.deployments())
    redeploy_app(StubCtx(upd.rt), "web")
    assert main_ref(upd) == {"repo": "example.com/web", "tag": "1.2.3", "digest": PIN}
    assert calls == [] and len(upd.deployments()) == before
    assert upd.rt.docker.inspect_container("cs-web")["Config"]["Image"].endswith(PIN)


@pytest.mark.parametrize("upd", [V], indirect=True)
def test_a_rotation_render_with_a_repinned_catalog_keeps_the_image(upd, monkeypatch):
    """S4: rotate._apply re-renders through _prepare with no new digests: the image stays."""
    repin(upd, "1.2.5")
    rt, calls = upd.rt, resolves(upd, monkeypatch)
    m, app, active = rt.registry.get("web"), records.get_app(rt.db, "web"), records.active_deployment(rt.db, "web")
    _sw, dep_id = redeploy._prepare(StubCtx(rt), m, app, active, alloc.allocate_app(rt, m, app.options, app.exposure),
                                    secrets=rt.secrets)  # fmt: skip
    assert dep_id is None and calls == []  # the same render: no new deployment row, no image move
    assert main_ref(upd)["digest"] == PIN


@pytest.mark.parametrize("upd", [V], indirect=True)
def test_a_pin_equal_to_the_running_tag_keeps_todays_behaviour(upd, monkeypatch):
    calls, ctx, before = resolves(upd, monkeypatch), StubCtx(upd.rt), upd.deployments()
    redeploy_app(ctx, "web")
    assert upd.deployments() == before and calls == []
    assert not any("keeping" in line for line in ctx.lines)


@pytest.mark.parametrize("upd", [{**V, "tags": ["1.2.3", "1.2.4", "1.2.5"]}], indirect=True)
def test_a_check_offers_a_pin_above_the_running_version(upd):
    repin(upd, "1.2.5")
    redeploy_app(StubCtx(upd.rt), "web")
    check.check_app(upd.rt, "web", client=upd.reg)
    assert (row(upd)["available_tag"], row(upd)["bump"]) == ("1.2.5", "patch")
    upd.reg.answers["example.com/web:1.2.5"] = NEW
    assert upd.run(manual=False, actor="scheduler").status == "succeeded"
    assert main_ref(upd) == {"repo": "example.com/web", "tag": "1.2.5", "digest": NEW}


@pytest.mark.parametrize("upd", [V], indirect=True)
@pytest.mark.parametrize(("applied", "pin", "want"), [(True, "1.2.3", "1.2.4"), (False, "1.2.5", "1.2.3")])
def test_a_repository_change_resolves_the_running_tag_in_the_new_repository(upd, applied, pin, want):
    """S3/R2: the running tag stays (a newer pin is an update); the digest is resolved in the new repository."""
    if applied:
        upd.reg.answers["example.com/web:1.2.4"] = NEW
        assert upd.run(manual=True).status == "succeeded"
    repin(upd, pin, image="example.com/web2")
    redeploy_app(StubCtx(upd.rt), "web")
    assert main_ref(upd) == {"repo": "example.com/web2", "tag": want, "digest": digest(f"example.com/web2:{want}")}


@pytest.mark.parametrize("upd", [V], indirect=True)
def test_a_repository_change_without_the_running_tag_falls_back_to_a_pin_not_below_it(upd, monkeypatch):
    unresolvable(upd, monkeypatch, ("example.com/web2", "1.2.3"))
    repin(upd, "1.2.5", image="example.com/web2")
    ctx = StubCtx(upd.rt)
    redeploy_app(ctx, "web")
    assert main_ref(upd) == {"repo": "example.com/web2", "tag": "1.2.5", "digest": digest("example.com/web2:1.2.5")}
    assert any("has no 1.2.3 (not_found); using the pin 1.2.5" in line for line in ctx.lines)


@pytest.mark.parametrize("upd", [V], indirect=True)
def test_a_repository_change_never_downgrades_to_an_older_pin(upd, monkeypatch):
    upd.reg.answers["example.com/web:1.2.4"] = NEW
    assert upd.run(manual=True).status == "succeeded"
    unresolvable(upd, monkeypatch, ("example.com/web2", "1.2.4"))
    repin(upd, "1.2.3", image="example.com/web2")
    with pytest.raises(redeploy.LifecycleError, match="nothing is downgraded"):
        redeploy_app(StubCtx(upd.rt), "web")
    assert main_ref(upd) == {"repo": "example.com/web", "tag": "1.2.4", "digest": NEW}


@pytest.mark.parametrize("upd", [V], indirect=True)
@pytest.mark.parametrize("missing", [False, True])
def test_a_repository_change_keeps_a_floating_tag_else_takes_the_pin(upd, monkeypatch, missing):
    floating(upd, NEWER, ["1.2.3"])  # unmatched: the running release is unknown
    if missing:
        unresolvable(upd, monkeypatch, ("example.com/web2", "latest"))
    repin(upd, "1.2.3", image="example.com/web2")
    redeploy_app(StubCtx(upd.rt), "web")
    want = "1.2.3" if missing else "latest"
    assert main_ref(upd) == {"repo": "example.com/web2", "tag": want, "digest": digest(f"example.com/web2:{want}")}


@pytest.mark.parametrize("upd", [V], indirect=True)
@pytest.mark.parametrize(("missing", "want"), [((), "1.2.4"), ((("example.com/web2", "1.2.4"),), "latest"),
                                               ((("example.com/web2", "1.2.4"), ("example.com/web2", "latest")),
                                                "1.2.5")])
def test_a_repository_change_resolves_an_identified_floating_tags_release_first(upd, monkeypatch, missing, want):
    """N3: the identified release, then the floating tag, then the pin (not below the identified release)."""
    upd.reg.answers["example.com/web:1.2.4"] = NEW
    floating(upd, NEW, ["1.2.3", "1.2.4"])  # running latest is 1.2.4, above the pin
    assert row(upd)["tag"] == "1.2.4"
    unresolvable(upd, monkeypatch, *missing)
    repin(upd, "1.2.5", image="example.com/web2")
    redeploy_app(StubCtx(upd.rt), "web")
    assert main_ref(upd) == {"repo": "example.com/web2", "tag": want, "digest": digest(f"example.com/web2:{want}")}


@pytest.mark.parametrize("upd", [V], indirect=True)
def test_a_repository_change_never_takes_a_pin_below_an_identified_floating_tags_release(upd, monkeypatch):
    upd.reg.answers["example.com/web:1.2.4"] = NEW
    floating(upd, NEW, ["1.2.3", "1.2.4"])
    unresolvable(upd, monkeypatch, ("example.com/web2", "1.2.4"), ("example.com/web2", "latest"))
    repin(upd, "1.2.3", image="example.com/web2")
    with pytest.raises(redeploy.LifecycleError, match="nothing is downgraded"):
        redeploy_app(StubCtx(upd.rt), "web")
    assert main_ref(upd) == {"repo": "example.com/web", "tag": "latest", "digest": NEW}


def test_the_repository_comparison_normalises_the_registry_host():
    assert redeploy._same_repo("docker.io/team/app", "team/app")
    assert redeploy._same_repo("index.docker.io/library/nginx", "nginx")
    assert redeploy._same_repo("example.com/web", "example.com/web")
    assert not redeploy._same_repo("example.com/web", "example.com/web2")
    assert not redeploy._same_repo("example.com/web", "example.com:5000/web")
    assert not redeploy._same_repo(None, "nginx")


@pytest.mark.parametrize("upd", [{**V, "sidecar": True}], indirect=True)
@pytest.mark.parametrize("stale", ["1.2.2", "1.3.0"])
def test_a_scheduled_run_skips_a_stale_offer_and_still_applies_the_others(upd, stale):
    """S2: a downgrade or blocked offer skips main on a schedule; the sidecar's digest update applies."""
    if stale == "1.3.0":  # a block added to the catalog after the check stored the offer
        app_yml = upd.apps / "web" / "app.yml"
        text = app_yml.read_text(encoding="utf-8")
        app_yml.write_text(text.replace("update: {series:", "update: {blocks: [{from_below: '1.3.0', reason: x}], "
                                                            "series:", 1), encoding="utf-8")  # fmt: skip
        upd.rt.registry = Registry.load(upd.apps)
    upd.reg.answers["example.com/db:1"] = SIDE_NEW
    upd.reg.answers[f"example.com/web:{stale}"] = NEW
    set_row(upd, available_tag=stale, bump="patch")
    ctx_rec = upd.run(manual=False, actor="scheduler")
    assert ctx_rec.status == "succeeded", ctx_rec.error
    assert pulls(upd) == [f"example.com/db@{SIDE_NEW}"]
    assert main_ref(upd) == {"repo": "example.com/web", "tag": "1.2.3", "digest": PIN}
    upd.rt.docker.calls.clear()
    rec = upd.run(manual=True, allow_major=True)  # a manual run still refuses
    assert rec.status == "failed" and ("downgrade_refused" if stale == "1.2.2" else "blocked") in rec.error
    assert pulls(upd) == []


@pytest.mark.parametrize("upd", [{**V, "sidecar": True, "tags": ["1.2.3", "2.0.0"]}], indirect=True)
def test_a_manual_major_without_allow_major_refuses_the_whole_job(upd):
    """S5: a clear refusal, even though the sidecar has a digest update."""
    upd.reg.answers["example.com/db:1"] = SIDE_NEW
    upd.reg.answers["example.com/web:2.0.0"] = NEW
    rec = upd.run(manual=True)
    assert rec.status == "failed" and "major_requires_allow" in rec.error
    assert pulls(upd) == [] and upd.snaps() == []


def test_without_an_update_block_a_pin_change_keeps_todays_ref(upd):
    repin(upd, "2")
    redeploy_app(StubCtx(upd.rt), "web")
    assert main_ref(upd) == {"repo": "example.com/web", "tag": "2", "digest": OLD}  # unchanged rule (WP-210 repins)
    assert row(upd)["available_tag"] is None


@pytest.mark.parametrize("upd", [V], indirect=True)
def test_a_scheduled_skip_still_applies_the_running_tags_digest_update(upd):
    """N6: a stale offer skips the version move only; the same tag's new digest still applies."""
    upd.reg.answers["example.com/web:1.2.3"] = NEW  # 1.2.3 rebuilt
    upd.reg.answers["example.com/web:1.2.2"] = NEWER
    set_row(upd, available_tag="1.2.2", bump="patch")  # a stale offer below the running version
    rec = upd.run(manual=False, actor="scheduler")
    assert rec.status == "succeeded", rec.error
    assert pulls(upd) == [f"example.com/web@{NEW}"]
    assert main_ref(upd) == {"repo": "example.com/web", "tag": "1.2.3", "digest": NEW}


# R1/R4: a floating running tag (``latest``) joins the catalog pin's track, never downward


@pytest.mark.parametrize("upd", [V], indirect=True)
def test_a_floating_tag_on_the_pins_digest_is_the_pin_and_a_redeploy_labels_it(upd, monkeypatch):
    floating(upd, PIN, ["1.2.3"])
    r = row(upd)
    assert (r["tag"], r["available_tag"], r["bump"], r["tags_error"]) == ("1.2.3", None, None, None)
    assert apply._candidates(upd.rt) == []
    calls, ctx = resolves(upd, monkeypatch), StubCtx(upd.rt)
    redeploy_app(ctx, "web")
    assert main_ref(upd) == {"repo": "example.com/web", "tag": "1.2.3", "digest": PIN}  # no image change
    assert calls == [] and any("the running latest is 1.2.3 (same digest)" in line for line in ctx.lines)
    assert label(upd) == "1.2.3"


@pytest.mark.parametrize("upd", [V], indirect=True)
def test_a_floating_tag_on_the_pin_behind_eight_newer_releases_is_still_relabelled(upd, monkeypatch):
    """S1: the pin is always among the identification HEADs."""
    floating(upd, PIN, ["1.2.3"] + [f"1.2.{n}" for n in range(4, 12)])
    assert (row(upd)["tag"], row(upd)["available_tag"], row(upd)["bump"]) == ("1.2.3", "1.2.11", "patch")
    calls = resolves(upd, monkeypatch)
    redeploy_app(StubCtx(upd.rt), "web")
    assert main_ref(upd) == {"repo": "example.com/web", "tag": "1.2.3", "digest": PIN} and calls == []
    assert label(upd) == "1.2.3"


@pytest.mark.parametrize("upd", [V], indirect=True)
def test_a_floating_tag_on_the_pin_gets_the_normal_offer_from_the_pin(upd):
    upd.reg.answers["example.com/web:1.2.4"] = NEW
    floating(upd, PIN, ["1.2.3", "1.2.4"])
    r = row(upd)
    assert (r["tag"], r["available_tag"], r["bump"]) == ("1.2.3", "1.2.4", "patch")
    assert apply._candidates(upd.rt) == ["web"]
    rec = upd.run(manual=False, actor="scheduler")
    assert rec.status == "succeeded", rec.error
    assert main_ref(upd) == {"repo": "example.com/web", "tag": "1.2.4", "digest": NEW}


@pytest.mark.parametrize("upd", [V, {"update": BLOCKED}], indirect=True)
def test_a_floating_tag_on_a_release_above_the_pin_is_kept_and_never_moved_down(upd, monkeypatch):
    """R4/S3: prod's ``latest`` already past the catalog pin (or past a block) keeps its image; the row knows it."""
    upd.reg.answers["example.com/web:1.3.0"] = NEW
    floating(upd, NEW, ["1.2.3", "1.2.4", "1.3.0"])
    r = row(upd)
    assert (r["tag"], r["available_tag"], r["bump"], r["tags_error"]) == ("1.3.0", None, None, "series_mismatch")
    assert apply._candidates(upd.rt) == []
    for manual in (False, True):
        assert upd.run(manual=manual, actor="operator").status == "succeeded"
    assert pulls(upd) == []
    calls = resolves(upd, monkeypatch)
    redeploy_app(StubCtx(upd.rt), "web")  # labelled as the release it is, the digest unchanged
    assert main_ref(upd) == {"repo": "example.com/web", "tag": "1.3.0", "digest": NEW} and calls == []


@pytest.mark.parametrize("upd", [V], indirect=True)
@pytest.mark.parametrize(("tags", "want"), [(["1.2.3"], "1.2.3"), (["1.2.2", "1.2.3", "1.2.4"], "1.2.4")])
def test_an_unmatched_floating_tag_gets_a_manual_only_track_offer(upd, tags, want):
    """R1/R4: the pin itself counts; with no digest match the schedule never applies it, a manual apply does."""
    floating(upd, NEWER, tags)
    r = row(upd)
    assert (r["tag"], r["available_tag"], r["bump"]) == ("latest", want, "track_manual")
    assert apply._candidates(upd.rt) == []
    assert upd.run(manual=False, actor="scheduler").status == "succeeded"
    assert pulls(upd) == []
    rec = upd.run(manual=True)  # WP-205 R1: no floor is known, so a plain manual apply is refused
    assert rec.status == "failed" and "unverified_version" in rec.error and pulls(upd) == []
    rec = upd.run(manual=True, allow_major=True)  # the explicit confirmation
    assert rec.status == "succeeded", rec.error
    got = upd.reg.answers[f"example.com/web:{want}"]
    assert pulls(upd) == [f"example.com/web@{got}"]
    assert main_ref(upd) == {"repo": "example.com/web", "tag": want, "digest": got}
    assert (row(upd)["tag"], row(upd)["bump"]) == (want, None)


@pytest.mark.parametrize("upd", [V], indirect=True)
def test_a_floating_tag_matched_below_the_pin_moves_onto_the_track_automatically(upd):
    upd.reg.answers["example.com/web:1.2.2"] = OLD
    upd.reg.answers["example.com/web:1.2.4"] = NEW
    floating(upd, OLD, ["1.2.2", "1.2.3", "1.2.4"])
    r = row(upd)
    assert (r["tag"], r["available_tag"], r["bump"]) == ("1.2.2", "1.2.4", "track")
    assert apply._candidates(upd.rt) == ["web"]
    rec = upd.run(manual=False, actor="scheduler")
    assert rec.status == "succeeded", rec.error
    assert main_ref(upd) == {"repo": "example.com/web", "tag": "1.2.4", "digest": NEW}


@pytest.mark.parametrize("upd", [{"update": BLOCKED}], indirect=True)
def test_a_track_offer_stops_short_of_a_block_and_a_stale_one_past_it_is_refused(upd):
    upd.reg.answers["example.com/web:1.3.0"] = NEW
    floating(upd, NEWER, ["1.2.3", "1.3.0"])
    r = row(upd)
    assert (r["available_tag"], r["bump"]) == ("1.2.3", "track_manual")
    assert r["blocked_reason"].startswith("1.3.0+")
    set_row(upd, available_tag="1.3.0")
    rec = upd.run(manual=True, allow_major=True)
    assert rec.status == "failed" and "blocked" in rec.error
    assert pulls(upd) == [] and main_ref(upd)["tag"] == "latest"


# R5: a floating tag's same-tag digest move is never automatic


@pytest.mark.parametrize(("upd", "top", "refused"), [({"update": BLOCKED}, "1.3.0", "blocked"),
                                                     (V, "2.0.0", "major_requires_allow")], indirect=["upd"])
def test_a_floating_tag_moving_to_a_release_above_the_pin_is_never_auto_applied(upd, top, refused):
    upd.reg.answers[f"example.com/web:{top}"] = NEW
    floating(upd, PIN, ["1.2.3", top])  # running latest is the pin
    upd.reg.answers["example.com/web:latest"] = NEW  # then latest moves to the new release
    check.check_app(upd.rt, "web", client=upd.reg)
    r = row(upd)
    assert (r["tag"], r["current_digest"], r["available_digest"]) == ("1.2.3", PIN, NEW)
    assert (r["available_tag"], r["bump"]) == ((None, None) if top == "1.3.0" else ("2.0.0", "major"))
    assert apply._candidates(upd.rt) == []
    assert upd.run(manual=False, actor="scheduler").status == "succeeded"
    assert pulls(upd) == [] and main_ref(upd)["digest"] == PIN
    rec = upd.run(manual=True)
    assert rec.status == "failed" and refused in rec.error and pulls(upd) == []


@pytest.mark.parametrize("upd", [V], indirect=True)
def test_a_manual_digest_move_of_a_floating_tag_onto_a_release_at_the_pin_applies(upd):
    floating(upd, NEWER, ["1.2.3"])  # unmatched
    upd.reg.answers["example.com/web:latest"] = PIN  # latest now is the pin's image
    check.check_app(upd.rt, "web", client=upd.reg)
    assert upd.run(manual=False, actor="scheduler").status == "succeeded" and pulls(upd) == []
    rec = upd.run(manual=True, allow_major=True)  # the track offer is unverified: confirmed (WP-205 R1)
    assert rec.status == "succeeded", rec.error
    assert main_ref(upd) == {"repo": "example.com/web", "tag": "1.2.3", "digest": PIN}  # labelled as the release
    assert row(upd)["tag"] == "1.2.3"


@pytest.mark.parametrize("upd", [V], indirect=True)
def test_a_floating_tag_identified_above_the_pin_never_moves_down_to_an_older_release(upd):
    """S3: running latest is 2.0.0 (pin 1.2.3); latest moving to 1.5.0 is a downgrade, refused by hand too."""
    upd.reg.answers["example.com/web:2.0.0"] = NEWER
    upd.reg.answers["example.com/web:1.5.0"] = NEW
    floating(upd, NEWER, ["1.2.3", "1.5.0", "2.0.0"])
    assert (row(upd)["tag"], row(upd)["available_tag"]) == ("2.0.0", None)
    upd.reg.answers["example.com/web:latest"] = NEW
    check.check_app(upd.rt, "web", client=upd.reg)
    assert (row(upd)["tag"], row(upd)["available_digest"]) == ("2.0.0", NEW)
    assert apply._candidates(upd.rt) == []
    rec = upd.run(manual=True, allow_major=True)
    assert rec.status == "failed" and "downgrade_refused" in rec.error
    assert pulls(upd) == [] and main_ref(upd)["digest"] == NEWER


@pytest.mark.parametrize("upd", [V], indirect=True)
@pytest.mark.parametrize("skipped", [False, True])
def test_an_unidentified_floating_tag_never_moves_by_digest_below_the_pin(upd, skipped):
    """S3: with the running release unknown, the pin is the floor: its track offer applies, 1.2.2's digest never."""
    upd.reg.answers["example.com/web:1.2.2"] = NEW
    floating(upd, NEWER, ["1.2.2", "1.2.3"])  # unmatched
    upd.reg.answers["example.com/web:latest"] = NEW  # latest now is 1.2.2's image
    check.check_app(upd.rt, "web", client=upd.reg)
    if skipped:  # without the track offer only the digest move is left
        set_row(upd, skipped_tag="1.2.3")
    rec = upd.run(manual=True, allow_major=not skipped)  # the track offer is unverified: confirmed (WP-205 R1)
    if skipped:
        assert rec.status == "failed" and "downgrade_refused" in rec.error and pulls(upd) == []
    else:
        assert rec.status == "succeeded", rec.error
        assert main_ref(upd) == {"repo": "example.com/web", "tag": "1.2.3", "digest": PIN}


@pytest.mark.parametrize("upd", [V], indirect=True)
def test_a_floating_tags_new_digest_that_matches_no_release_is_refused_as_unidentified(upd):
    """N1: a manual digest move needs to know what it moves to."""
    floating(upd, NEWER, ["1.2.3"])
    upd.reg.answers["example.com/web:latest"] = NEW  # a build no listed release has
    check.check_app(upd.rt, "web", client=upd.reg)
    set_row(upd, skipped_tag="1.2.3")  # only the digest move is left
    rec = upd.run(manual=True, allow_major=True)
    assert rec.status == "failed" and "unidentified" in rec.error and pulls(upd) == []


@pytest.mark.parametrize("upd", [V], indirect=True)
def test_a_pinned_tags_same_tag_digest_refresh_still_auto_applies(upd):
    upd.reg.answers["example.com/web:1.2.3"] = NEW  # an lsio-style rebuild under the same tag
    upd.reg.tags["example.com/web"] = ["1.2.3"]
    check.check_app(upd.rt, "web", client=upd.reg)
    assert apply._candidates(upd.rt) == ["web"]
    assert upd.run(manual=False, actor="scheduler").status == "succeeded"
    assert main_ref(upd) == {"repo": "example.com/web", "tag": "1.2.3", "digest": NEW}


def test_without_an_update_block_a_digest_update_still_auto_applies(upd):
    assert apply._candidates(upd.rt) == ["web"]  # the fixture's check saw web:1 on a new digest
    assert upd.run(manual=False, actor="scheduler").status == "succeeded"
    assert pulls(upd) == [f"example.com/web@{NEW}"] and main_ref(upd)["tag"] == "1"


@pytest.mark.parametrize("upd", [V], indirect=True)
def test_an_identified_floating_tags_digest_move_is_manual_only_in_the_app_badge(upd):
    from stackhull.lifecycle import status

    floating(upd, PIN, ["1.2.3"])  # latest matched the pin: updates.tag is now the release, the deployed tag stays latest
    assert row(upd)["tag"] == "1.2.3"
    set_row(upd, available_digest=NEW, available_tag=None, bump=None)
    assert status._manual_only(upd.rt, {"web"}) == {"web"}  # floating_tag is not patched
    set_row(upd, available_tag="1.2.4", bump="patch")
    assert status._manual_only(upd.rt, {"web"}) == set()  # a version offer applies by itself
