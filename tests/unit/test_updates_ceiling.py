"""WP-349a: the tested-ceiling engine (dormant: no bundled manifest sets a ceiling yet)."""

from __future__ import annotations

import textwrap

import pytest
import yaml

from stackhull.apps.manifest import AppManifest, ManifestError, parse_manifest
from stackhull.updates import versions

BASE = r"""
id: demo
name: Demo
group: files
manifest_version: 1
containers:
  main:
    image: example.com/demo
    tag: 1.2.3
    runs_as: uid
    web_port: 80
    update: {scheme: semver, series: '^\d+\.\d+\.\d+$'}
exposure: {default: lan, allowed: [lan]}
health: {http: {container: main, port: 80, path: /, expect: [200]}, timeout: 30}
"""
SEMVER = r"^\d+\.\d+\.\d+$"


def make(main_update=None, tag=None, **over) -> AppManifest:
    doc = {**yaml.safe_load(textwrap.dedent(BASE)), **over}
    if main_update is not None:
        doc["containers"]["main"]["update"] = {"scheme": "semver", "series": SEMVER, **main_update}
    if tag is not None:
        doc["containers"]["main"]["tag"] = tag
    return parse_manifest(yaml.safe_dump(doc), "demo/app.yml")


def bad(match, **kw):
    with pytest.raises((ManifestError, ValueError), match=match):
        make(**kw)


# -- parse_ceiling / within_ceiling (test 4) ---------------------------------


@pytest.mark.parametrize("text,want", [("1", (1,)), ("1.2", (1, 2)), ("1.2.3", (1, 2, 3)),
                                       ("1.2.3.1000", (1, 2, 3, 1000)), ("2026.10", (2026, 10))])
def test_parse_ceiling_valid(text, want):
    assert versions.parse_ceiling(text, "semver") == want


@pytest.mark.parametrize("text", ["", "1.x", "v1.2", "1.2.3.4.5", "-1", "1..2", " 1.2"])
def test_parse_ceiling_invalid(text):
    assert versions.parse_ceiling(text, "semver") is None


def _within(tag, scheme, ceiling):
    v = versions.parse(tag, scheme, r".*")
    assert v is not None, tag
    return versions.within_ceiling(v, versions.parse_ceiling(ceiling, scheme))


@pytest.mark.parametrize("tag,scheme,ceiling,ok", [
    ("2.45.9-alpine", "semver", "2.45", True),
    ("2.46.0-alpine", "semver", "2.45", False),
    ("v1.6.9-ls999", "lsio", "1.6", True),
    ("v1.7.0-ls1", "lsio", "1.6", False),
    ("4.0.99.9999-ls1", "lsio", "4.0", True),
    ("4.1.0.1001-ls1", "lsio", "4.0", False),
    ("12.4.20261026-211555", "semver", "12.4", True),
    ("12.5.20261101-000000", "semver", "12.4", False),
    ("v2026.10.1", "calver", "2026.10", True),
    ("v2026.11.0", "calver", "2026.10", False),
    ("0.25.8", "build", "0.25", True),
    ("0.26.0", "build", "0.25", False),
    ("14.2.1", "semver", "14", True),
    ("15.0.0", "semver", "14", False),
    ("1.2.3", "semver", "1.2.3", True),
    ("1.2.4", "semver", "1.2.3", False),
])
def test_within_ceiling_per_scheme(tag, scheme, ceiling, ok):
    assert _within(tag, scheme, ceiling) is ok


# -- manifest (test 5) -------------------------------------------------------


def test_dormant_default_has_no_ceiling():
    spec = make().containers.main.update
    assert spec.ceiling is None and spec.ceiling_exempt is None


def test_ceiling_accepted_at_or_above_the_pin():
    assert make({"ceiling": "1.2"}).containers.main.update.ceiling == "1.2"
    assert make({"ceiling": "2"}).containers.main.update.ceiling == "2"


def test_ceiling_and_exempt_are_exclusive():
    bad("mutually exclusive", main_update={"ceiling": "1.2", "ceiling_exempt": "rolling"})


def test_exempt_alone_is_accepted_and_its_reason_is_bounded():
    assert make({"ceiling_exempt": "rolling browser"}).containers.main.update.ceiling_exempt
    bad("ceiling_exempt", main_update={"ceiling_exempt": ""})
    bad("ceiling_exempt", main_update={"ceiling_exempt": "x" * 161})


@pytest.mark.parametrize("ceiling", ["1.x", "v1.2", "1.2.3.4.5", "", "-1", "1.2\n", " 1.2", "١.٢"])
def test_an_unparsable_ceiling_is_rejected(ceiling):
    bad("ceiling", main_update={"ceiling": ceiling})


@pytest.mark.parametrize("text", ["1.2\n", "١.٢", "1.2\r", "1_0.2"])
def test_parse_ceiling_is_strict_about_digits_and_line_ends(text):  # WP-349a audit nit
    assert versions.parse_ceiling(text, "semver") is None


def test_a_ceiling_on_a_pin_that_reads_as_no_version_is_rejected():  # WP-349a audit nit: it used to fail open
    bad("version", main_update={"series": r"^[a-z]+$", "ceiling": "1"}, tag="latest")


def test_a_pin_above_the_ceiling_is_rejected():
    bad("above update.ceiling", main_update={"ceiling": "1.1"})
    bad("above update.ceiling", main_update={"ceiling": "1.2.2"})


def test_a_one_part_pin_is_compared_by_its_leading_numbers():
    flo = {"scheme": "semver", "series": r"^\d+(?:\.\d+\.\d+)?$"}
    assert make({**flo, "ceiling": "14"}, tag="14")
    with pytest.raises((ManifestError, ValueError), match="above update.ceiling"):
        make({**flo, "ceiling": "13"}, tag="14")


def _follower(ceiling, tag="1.2.3"):
    upd = {"scheme": "semver", "series": SEMVER}
    if ceiling:
        upd["ceiling"] = ceiling
    return {"image": "example.com/ml", "tag": tag, "runs_as": "uid", "update": upd, "follows": "main"}


def test_a_follower_must_share_its_mains_ceiling():
    ok = make({"ceiling": "1.2"}, sidecars={"ml": _follower("1.2")})
    assert ok.sidecars["ml"].update.ceiling == "1.2"
    bad("update.ceiling", main_update={"ceiling": "1.2"}, sidecars={"ml": _follower("1.3")})
    bad("update.ceiling", main_update={"ceiling": "1.2"}, sidecars={"ml": _follower(None)})


def test_followers_compare_their_ceiling_as_numbers_not_text():  # WP-349a audit nit
    ok = make({"ceiling": "1.2"}, sidecars={"ml": _follower("01.2")})
    assert ok.sidecars["ml"].update.ceiling == "01.2"


# -- series.pick (tests 1-3, 9) ----------------------------------------------

from stackhull.apps.manifest import UpdateSpec  # noqa: E402
from stackhull.updates import series  # noqa: E402


def spec(ceiling=None, **kw):
    return UpdateSpec.model_validate({"series": r"^v?\d+\.\d+\.\d+$", "ceiling": ceiling, **kw})


def test_pick_splits_at_the_ceiling():
    got = series.pick(["v1.1.1", "v1.2.0", "v1.2.3", "v1.3.0"], ["v1.1.1"], spec("1.2"))
    assert (got.tag, got.bump) == ("v1.2.3", "minor")
    assert (got.untested_tag, got.untested_version, got.untested_bump) == ("v1.3.0", "1.3.0", "minor")


def test_incident_replay_nothing_validated_and_the_minor_is_untested():
    got = series.pick(["v1.1.1", "v1.2.0"], ["v1.1.1"], spec("1.1"))
    assert got.tag is None
    assert (got.untested_tag, got.untested_bump) == ("v1.2.0", "minor")


def test_a_block_ends_the_untested_range():
    sp = spec("1.2", blocks=[{"from_below": "2.0.0", "reason": "rewrite"}])
    got = series.pick(["v1.1.1", "v1.2.3", "v1.5.0", "v2.0.0"], ["v1.1.1"], sp)
    assert (got.tag, got.untested_tag) == ("v1.2.3", "v1.5.0")
    assert got.blocked == "2.0.0+: rewrite"
    only = series.pick(["v1.2.3", "v2.0.0"], ["v1.2.3"], sp)
    assert only.tag is None and only.untested_tag is None and only.blocked  # never untested at a block


def test_a_host_above_the_ceiling_is_not_downgraded_and_sees_newer_as_untested():
    got = series.pick(["v1.2.3", "v1.3.0", "v1.3.1"], ["v1.3.0"], spec("1.2"))
    assert got.tag is None and got.untested_tag == "v1.3.1"
    assert series.pick(["v1.2.3", "v1.3.0"], ["v1.3.0"], spec("1.2")) == series.Candidate()


def test_dormant_without_a_ceiling_pick_is_unchanged():
    got = series.pick(["v1.1.1", "v1.2.3", "v1.3.0"], ["v1.1.1"], spec())
    assert (got.tag, got.untested_tag) == ("v1.3.0", None)


def test_track_pick_splits_at_the_ceiling():
    pin = versions.parse("1.2.3", "semver", r"^v?\d+\.\d+\.\d+$")
    got = series._track_pick(["1.2.3", "1.2.9", "1.3.0"], pin, None, spec("1.2"))
    assert (got.tag, got.bump, got.untested_tag, got.untested_bump) == ("1.2.9", "track_manual", "1.3.0", "track_manual")


# -- _store_series (test 6) --------------------------------------------------

import test_updates_versions_check as vc  # noqa: E402
from test_updates_versions_check import FakeClient, check, deploy, row, rt  # noqa: E402,F401


def _spec(ceiling="1.2", **kw):
    return vc.ContainerSpec.model_validate({"image": vc.REPO, "tag": "1.1.1", "runs_as": "image",
                                            "update": {"series": vc.SERIES, "ceiling": ceiling, **kw}})


def test_store_writes_untested_columns_and_keeps_the_stamp_for_the_same_tag(rt):  # noqa: F811
    deploy(rt, "a", _spec(), tag="1.1.1")
    check.check_app(rt, "a", client=FakeClient({vc.REPO: ["1.1.1", "1.2.3", "1.3.0"]}))
    r = row(rt)
    assert (r["available_tag"], r["untested_tag"], r["untested_version"], r["untested_bump"]) == (
        "1.2.3", "1.3.0", "1.3.0", "minor")
    first = r["untested_since"]
    assert first
    with rt.db.transaction() as conn:
        conn.execute("UPDATE updates SET untested_since = '2026-01-01T00:00:00Z'")
    check.check_app(rt, "a", client=FakeClient({vc.REPO: ["1.1.1", "1.2.3", "1.3.0"]}))
    assert row(rt)["untested_since"] == "2026-01-01T00:00:00Z"  # same tag: the age is kept
    check.check_app(rt, "a", client=FakeClient({vc.REPO: ["1.1.1", "1.2.3", "1.3.0", "1.4.0"]}))
    r = row(rt)
    assert r["untested_tag"] == "1.4.0" and r["untested_since"] != "2026-01-01T00:00:00Z"
    check.check_app(rt, "a", client=FakeClient({vc.REPO: ["1.1.1", "1.2.3"]}))
    r = row(rt)
    assert (r["untested_tag"], r["untested_version"], r["untested_bump"], r["untested_since"]) == (None,) * 4


def test_a_skipped_validated_offer_does_not_hide_the_untested_one(rt):  # noqa: F811
    deploy(rt, "a", _spec(), tag="1.1.1")
    client = FakeClient({vc.REPO: ["1.1.1", "1.2.3", "1.3.0"]})
    check.check_app(rt, "a", client=client)
    with rt.db.transaction() as conn:
        conn.execute("UPDATE updates SET skipped_tag = '1.2.3'")
    check.check_app(rt, "a", client=client)
    r = row(rt)
    assert r["available_tag"] is None and r["skipped_tag"] == "1.2.3" and r["untested_tag"] == "1.3.0"


def test_incident_replay_with_the_real_stalwart_g1_manifest(rt):  # noqa: F811  (349b test 2: the bundled ceiling)
    reg = vc.Registry.load().get_generation("stalwart", 1).containers.main
    assert reg.update.ceiling == "1.2"  # 349b writes the ceiling; the 1.2 pin sits inside it
    deploy(rt, "a", reg, tag="v1.1.1", repo=reg.image)
    check.check_app(rt, "a", client=FakeClient({reg.image: ["v1.1.1", "v1.2.3", "v1.3.0", "v2.0.0"]}))
    r = row(rt)
    assert (r["available_tag"], r["untested_tag"]) == ("v1.2.3", "v1.3.0")  # validated offer + untested line
    assert r["blocked_reason"].startswith("2.0.0+")  # v2.0.0 is the known break


def test_the_real_stalwart_g0_manifest_keeps_its_block_under_a_ceiling(rt):  # noqa: F811  (349b test 2)
    reg = vc.Registry.load().get("stalwart").containers.main
    assert reg.update.ceiling == "0.15"
    deploy(rt, "a", reg, tag="v0.15.5", repo=reg.image)
    check.check_app(rt, "a", client=FakeClient({reg.image: ["v0.15.5", "v0.16.0"]}))
    r = row(rt)
    assert r["available_tag"] is None and r["untested_tag"] is None  # v0.16.0 is blocked, never untested
    assert r["blocked_reason"].startswith("0.16.0+")


# -- migration 2150 (test 13) ------------------------------------------------


def test_migration_2150_adds_four_nullable_columns_idempotently(tmp_path):
    from stackhull.core.db import Database

    db = Database(tmp_path / "cs.db")
    assert 2150 in db.migrate()
    assert db.migrate() == []  # idempotent
    cols = {r["name"] for r in db.connection().execute("PRAGMA table_info(updates)")}
    assert {"untested_tag", "untested_version", "untested_bump", "untested_since"} <= cols


# -- apply: the authority (tests 7-12) ---------------------------------------

from _update_helpers import NEW, NEWER, PIN, SIDE_NEW  # noqa: E402
from test_updates_apply_versions import floating, main_ref, pulls, set_row  # noqa: E402
from test_updates_apply_versions import row as arow  # noqa: E402

from stackhull.core import activity  # noqa: E402
from stackhull.updates import apply  # noqa: E402

CEIL = r"{series: '^\d+\.\d+\.\d+$', ceiling: '1.2'}"
UNTESTED = {"update": CEIL, "tags": ["1.2.3", "1.3.0"]}


def acts(upd, action):
    return activity.list_recent(upd.rt.db, action=action)


@pytest.mark.parametrize("upd", [UNTESTED], indirect=True)
def test_an_acknowledged_untested_move_applies_and_is_recorded(upd):
    r = arow(upd)
    assert (r["available_tag"], r["untested_tag"]) == (None, "1.3.0")
    assert apply.gated_offers(upd.rt) == [{"app": "web", "container": "main", "tag": "1.3.0", "reason": "untested"}]
    assert apply._candidates(upd.rt) == []  # apply_all never queues it
    upd.reg.answers["example.com/web:1.3.0"] = NEW
    assert upd.run(manual=True).status == "succeeded" and pulls(upd) == []  # no flag: nothing moves
    rec = upd.run(manual=True, allow_untested=True)
    assert rec.status == "succeeded", rec.error
    assert main_ref(upd) == {"repo": "example.com/web", "tag": "1.3.0", "digest": NEW}
    (applied,) = acts(upd, "update.applied")
    assert applied.detail["untested"] == [{"container": "main", "from": "1.2.3", "to": "1.3.0", "ceiling": "1.2"}]
    assert arow(upd)["untested_tag"] is None and apply.gated_offers(upd.rt) == []


@pytest.mark.parametrize("upd", [UNTESTED], indirect=True)
def test_a_schedule_never_carries_allow_untested(upd):
    upd.reg.answers["example.com/web:1.3.0"] = NEW
    assert upd.run(manual=False, actor="scheduler", allow_untested=True).status == "succeeded"
    assert pulls(upd) == [] and main_ref(upd)["tag"] == "1.2.3"
    sent = []
    upd.rt.runner.submit = lambda kind, params, **kw: sent.append(params) or 1
    apply.apply_update(upd.rt, "web", actor="scheduler", manual=False, allow_untested=True)
    apply.apply_update(upd.rt, "web", actor="operator", manual=True, allow_untested=True)
    assert "allow_untested" not in sent[0] and sent[1]["allow_untested"] is True


@pytest.mark.parametrize("upd", [{"update": CEIL, "tags": ["1.2.3", "1.2.4"]}], indirect=True)
def test_a_stale_row_above_the_ceiling_is_refused_by_hand_and_skipped_by_the_schedule(upd):
    set_row(upd, available_tag="1.3.0", bump="minor")  # as stored by the release before the ceiling
    upd.reg.answers["example.com/web:1.3.0"] = NEW
    r = {**dict(upd.rt.db.connection().execute("SELECT * FROM updates").fetchone())}
    assert apply.auto_offer(upd.rt, r) is False
    assert apply._candidates(upd.rt) == []
    assert upd.run(manual=False, actor="scheduler").status == "succeeded"
    assert pulls(upd) == [] and main_ref(upd)["tag"] == "1.2.3"
    (skip,) = acts(upd, "update.skipped")
    assert skip.detail["reason"].startswith("untested_requires_allow") and skip.detail["tag"] == "1.3.0"
    assert upd.run(manual=False, actor="scheduler").status == "succeeded"
    assert len(acts(upd, "update.skipped")) == 1  # de-duplicated
    rec = upd.run(manual=True)
    assert rec.status == "failed" and "untested_requires_allow" in rec.error and pulls(upd) == []
    (refused,) = acts(upd, "update.refused")
    assert refused.detail["error"] == "untested_requires_allow"
    assert upd.run(manual=True, allow_untested=True).status == "succeeded"  # acknowledged: applies
    assert main_ref(upd)["tag"] == "1.3.0"


@pytest.mark.parametrize("upd", [{"update": CEIL, "tags": ["1.2.3", "1.2.4"]}], indirect=True)
def test_auto_offer_is_true_inside_the_ceiling(upd):
    r = dict(upd.rt.db.connection().execute("SELECT * FROM updates").fetchone())
    assert r["available_tag"] == "1.2.4" and apply.auto_offer(upd.rt, r) is True


@pytest.mark.parametrize("upd", [{"update": CEIL, "tags": ["1.2.3", "2.0.0"]}], indirect=True)
def test_a_major_above_the_ceiling_names_both_flags(upd):
    set_row(upd, available_tag="2.0.0", bump="major")
    rec = upd.run(manual=True)
    assert rec.status == "failed" and "allow_untested and allow_major" in rec.error
    rec = upd.run(manual=True, allow_untested=True)  # untested acknowledged, the major still needs its own flag
    assert rec.status == "failed" and "major_requires_allow" in rec.error


BLOCKED_CEIL = (r"{series: '^\d+\.\d+\.\d+$', ceiling: '1.2', "
                r"blocks: [{from_below: '1.5.0', reason: 'config format changed'}]}")


@pytest.mark.parametrize("upd", [{"update": BLOCKED_CEIL, "tags": ["1.2.3", "1.4.0", "1.5.0"]}], indirect=True)
def test_a_block_beats_the_acknowledgement(upd):
    assert arow(upd)["untested_tag"] == "1.4.0"
    set_row(upd, available_tag="1.5.0", bump="minor")
    rec = upd.run(manual=True, allow_untested=True, allow_major=True)
    assert rec.status == "failed" and "blocked" in rec.error and pulls(upd) == []


@pytest.mark.parametrize("upd", [{"update": CEIL}], indirect=True)
def test_a_floating_digest_move_above_the_ceiling_needs_the_acknowledgement(upd):
    upd.reg.answers["example.com/web:1.3.0"] = NEW
    floating(upd, PIN, ["1.2.3", "1.3.0"])  # running latest is the pin
    upd.reg.answers["example.com/web:latest"] = NEW  # then latest moves to 1.3.0
    check.check_app(upd.rt, "web", client=upd.reg)
    rec = upd.run(manual=True)
    assert rec.status == "failed" and "untested_requires_allow" in rec.error and pulls(upd) == []
    assert upd.run(manual=True, allow_untested=True).status == "succeeded"
    assert main_ref(upd)["tag"] == "1.3.0"


@pytest.mark.parametrize("upd", [{"update": CEIL}], indirect=True)
def test_an_unmatched_floating_tag_needs_the_acknowledgement_for_the_untested_target(upd):
    floating(upd, NEWER, ["1.2.3", "1.3.0"])
    r = arow(upd)
    assert (r["available_tag"], r["untested_tag"], r["untested_bump"]) == ("1.2.3", "1.3.0", "track_manual")
    rec = upd.run(manual=True, allow_major=True)  # confirms the unverified floor, applies the validated pin
    assert rec.status == "succeeded" and main_ref(upd)["tag"] == "1.2.3"


FOLLOWS = {"update": CEIL, "tags": ["1.2.3", "1.3.0"], "follows": True, "follow_update": {"ceiling": "1.2"}}


@pytest.mark.parametrize("upd", [FOLLOWS], indirect=True)
def test_an_acknowledgement_on_the_main_container_moves_its_follower_too(upd):
    upd.reg.answers["example.com/web:1.3.0"] = NEW
    upd.reg.answers["example.com/ml:1.3.0"] = SIDE_NEW
    rec = upd.run(manual=True, allow_untested=True)
    assert rec.status == "succeeded", rec.error
    refs = apply.records.active_deployment(upd.rt.db, "web").image_refs
    assert (refs["main"]["tag"], refs["ml"]["tag"]) == ("1.3.0", "1.3.0")
    (applied,) = acts(upd, "update.applied")
    assert [d["container"] for d in applied.detail["untested"]] == ["main"]


# -- 349b: the three fixes carried from the 349a audit -----------------------

import json  # noqa: E402


def _run_on(upd, tag, digest):
    """Make the stack run ``tag`` (its digest ``digest``) as an earlier apply or a floating move would have."""
    dep = apply.records.active_deployment(upd.rt.db, "web")
    refs = {**dep.image_refs, "main": {"repo": "example.com/web", "tag": tag, "digest": digest}}
    with upd.rt.db.transaction() as conn:
        conn.execute("UPDATE deployments SET image_refs_json = ? WHERE id = ?", (json.dumps(refs), dep.id))
    set_row(upd, tag=tag)


@pytest.mark.parametrize("upd", [UNTESTED], indirect=True)
def test_a_stale_untested_offer_at_or_below_the_running_release_is_never_adopted(upd):  # carried fix 2
    assert arow(upd)["untested_tag"] == "1.3.0"
    _run_on(upd, "1.4.0", PIN)  # the host moved past the stored untested offer (a floating digest move)
    upd.reg.answers["example.com/web:1.4.0"] = PIN
    rec = upd.run(manual=True, allow_untested=True)
    assert rec.status == "succeeded", rec.error  # not downgrade_refused
    assert pulls(upd) == [] and main_ref(upd)["tag"] == "1.4.0" and acts(upd, "update.refused") == []


@pytest.mark.parametrize("upd", [UNTESTED], indirect=True)
def test_applying_a_release_at_or_above_the_untested_offer_clears_the_untested_columns(upd):  # carried fix 2
    set_row(upd, available_tag="1.4.0", bump="minor")  # a newer offer than the stored untested 1.3.0
    assert arow(upd)["untested_tag"] == "1.3.0"
    upd.reg.answers["example.com/web:1.4.0"] = NEW
    rec = upd.run(manual=True, allow_untested=True)
    assert rec.status == "succeeded", rec.error
    assert main_ref(upd)["tag"] == "1.4.0"
    r = arow(upd)
    assert (r["untested_tag"], r["untested_version"], r["untested_bump"], r["untested_since"]) == (None,) * 4
    assert upd.run(manual=True, allow_untested=True).status == "succeeded"  # and the next run does not refuse


@pytest.mark.parametrize("upd", [UNTESTED], indirect=True)
def test_a_lower_untested_offer_survives_a_lower_apply(upd):
    set_row(upd, available_tag="1.2.4", bump="patch", untested_tag="1.3.0")  # the applied 1.2.4 is below 1.3.0
    upd.reg.answers["example.com/web:1.2.4"] = NEW
    assert upd.run(manual=True).status == "succeeded" and main_ref(upd)["tag"] == "1.2.4"
    assert arow(upd)["untested_tag"] == "1.3.0"


@pytest.mark.parametrize("upd", [{"update": CEIL}], indirect=True)
def test_a_floating_digest_move_to_a_major_above_the_ceiling_names_both_flags(upd):  # carried fix 3
    upd.reg.answers["example.com/web:2.0.0"] = NEW
    floating(upd, PIN, ["1.2.3", "2.0.0"])
    upd.reg.answers["example.com/web:latest"] = NEW  # latest moves to 2.0.0
    check.check_app(upd.rt, "web", client=upd.reg)
    rec = upd.run(manual=True)
    assert rec.status == "failed" and "untested_requires_allow" in rec.error and pulls(upd) == []
    assert "allow_untested and allow_major" in rec.error


@pytest.mark.parametrize("upd", [{"update": CEIL}], indirect=True)
def test_an_unmatched_floating_tag_to_a_major_above_the_ceiling_names_both_flags(upd):  # carried fix 3
    floating(upd, NEWER, ["1.2.3"])
    set_row(upd, available_tag="2.0.0", bump="track_manual")  # an offer stored by the release before the ceiling
    rec = upd.run(manual=True)
    assert rec.status == "failed" and "untested_requires_allow" in rec.error and pulls(upd) == []
    assert "allow_untested and allow_major" in rec.error
