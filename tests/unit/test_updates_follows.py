"""A ``follows`` sidecar (Immich's machine learning) moves with its server, never on its own offer."""

from __future__ import annotations

import pytest
from _lifecycle_helpers import StubCtx
from _update_helpers import NEW, SIDE_NEW

from stackhull.docker.registry_client import RegistryError
from stackhull.updates import apply

SERIES = r"{series: '^\d+\.\d+\.\d+$'}"
CASES = {"update": SERIES, "follows": True, "tags": ["1.2.3", "1.2.4"]}
FLAT = {"update": SERIES, "follows": True, "tags": ["1.2.3"]}  # the server's series offers nothing newer
TWO = {"update": SERIES, "follows": ["ml", "mla"], "tags": ["1.2.3", "1.2.4"]}  # two followers of main
BLOCKED = {"update": SERIES, "follows": True, "tags": ["1.2.3", "1.2.4"],
           "follow_update": {"blocks": [{"from_below": "1.2.4", "reason": "review test"}]}}  # fmt: skip
NARROW = {"update": SERIES, "follows": True, "tags": ["1.2.3", "1.2.4"],
          "follow_update": {"series": r"^1\.2\.3$"}}  # fmt: skip


def select(upd, *, manual=True):
    ctx = StubCtx(upd.rt)
    ctx.job_id, ctx.emitted = 1, set()
    return apply._Update(ctx, "web", manual=manual, actor="operator")._select()


@pytest.mark.parametrize("upd", [CASES], indirect=True)
def test_the_sidecar_moves_to_the_servers_new_release(upd):
    upd.reg.answers["example.com/web:1.2.4"] = NEW
    upd.reg.answers["example.com/ml:1.2.4"] = SIDE_NEW
    sel, failed = select(upd)
    assert not failed
    assert sel["main"][1] == "1.2.4"
    (repo, tag, _pinned, digest) = sel["ml"]
    assert (repo, tag, digest) == ("example.com/ml", "1.2.4", SIDE_NEW)


@pytest.mark.parametrize("upd", [FLAT], indirect=True)
def test_the_sidecar_is_never_moved_on_its_own_offer(upd):
    # web's series has no newer release, so the server stays; ml's own series offers 1.2.4, which is ignored
    upd.reg.answers["example.com/ml:1.2.4"] = SIDE_NEW
    sel, failed = select(upd)
    assert not failed
    assert sel == {}


@pytest.mark.parametrize("upd", [CASES], indirect=True)
def test_a_failed_sidecar_check_drops_the_server_too(upd):
    upd.reg.answers["example.com/web:1.2.4"] = NEW
    upd.reg.answers["example.com/ml:1.2.4"] = RegistryError("network", "registry unreachable")
    sel, failed = select(upd)
    assert sel == {}  # the pair never drifts: neither moves
    assert any("ml" in f for f in failed)


@pytest.mark.parametrize("upd", [CASES], indirect=True)
def test_a_hand_held_sidecar_drops_the_server_too(upd):
    upd.reg.answers["example.com/web:1.2.4"] = NEW
    upd.reg.answers["example.com/ml:1.2.4"] = SIDE_NEW
    with upd.rt.db.transaction() as conn:  # the operator rolled ml back to this digest by hand
        conn.execute("UPDATE updates SET held_digest = ? WHERE app_id = 'web' AND container = 'ml'", (SIDE_NEW,))
    sel, failed = select(upd, manual=False)
    assert sel == {}
    assert not failed


@pytest.mark.parametrize("upd", [CASES], indirect=True)
def test_a_manual_update_moves_the_pair_together_even_past_a_hand_held_sidecar(upd):
    # a manual update is per app (there is no per-container one) and, as for every container, "only a manual update
    # applies" a digest rolled back by hand: the server and the sidecar both move, so they still never drift
    upd.reg.answers["example.com/web:1.2.4"] = NEW
    upd.reg.answers["example.com/ml:1.2.4"] = SIDE_NEW
    with upd.rt.db.transaction() as conn:
        conn.execute("UPDATE updates SET held_digest = ? WHERE app_id = 'web' AND container = 'ml'", (SIDE_NEW,))
    sel, failed = select(upd, manual=True)
    assert not failed
    assert (sel["main"][1], sel["ml"][1]) == ("1.2.4", "1.2.4")


@pytest.mark.parametrize("upd", [TWO], indirect=True)
def test_one_failing_follower_drops_the_server_and_every_follower(upd):
    # A (ml) succeeds into sel first; B (mla) then fails. Dropping only the server would apply A alone, behind
    # main — the drift this feature exists to prevent, so every follower goes too.
    upd.reg.answers["example.com/web:1.2.4"] = NEW
    upd.reg.answers["example.com/ml:1.2.4"] = SIDE_NEW
    upd.reg.answers["example.com/mla:1.2.4"] = RegistryError("network", "registry unreachable")
    sel, failed = select(upd)
    assert sel == {}
    assert any("mla" in f for f in failed)


@pytest.mark.parametrize("upd", [BLOCKED], indirect=True)
def test_a_follower_block_keeps_the_container_it_follows_behind(upd):
    # ml's own update block refuses 1.2.4: it is never forced onto a blocked release, so main stays too
    upd.reg.answers["example.com/web:1.2.4"] = NEW
    upd.reg.answers["example.com/ml:1.2.4"] = SIDE_NEW
    sel, failed = select(upd)
    assert sel == {}
    assert not failed


@pytest.mark.parametrize("upd", [NARROW], indirect=True)
def test_a_follower_outside_its_series_keeps_the_container_it_follows_behind(upd):
    upd.reg.answers["example.com/web:1.2.4"] = NEW
    upd.reg.answers["example.com/ml:1.2.4"] = SIDE_NEW
    sel, failed = select(upd)
    assert sel == {}
    assert not failed
