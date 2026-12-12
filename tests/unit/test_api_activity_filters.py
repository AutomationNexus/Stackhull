"""Activity filters and cursor paging."""

from __future__ import annotations

import base64

import pytest
from _api_helpers import make_api


@pytest.fixture
def api(cli):
    a = make_api(cli)
    db = a.rt.db
    rows = [("operator", "app.install", "web"), ("scheduler", "app.remove", "web"),
            ("operator", "settings.update", "network"), ("operator", "app.install", "alpha"),
            ("operator", "appx.other", "x"), ("operator", "a_b.c%", "y")]  # fmt: skip
    with db.transaction() as conn:  # explicit stamps: the table is append-only, so insert them directly
        for n, (actor, action, target) in enumerate(rows, 1):
            ts = "2026-01-01T00:00:00Z" if n % 2 else "2026-02-01T00:00:00Z"
            conn.execute(
                "INSERT INTO activity(ts, actor, action, target, detail_json) VALUES (?,?,?,?,'{}')",
                (ts, actor, action, target),
            )
    return a


def ask(api, **params):
    r = api.client().get("/api/activity", params=params)
    return r


def actions(r):
    return [i["action"] for i in r.json()["items"]]


def test_exact_prefix_actor_and_target_filters(api):
    assert actions(ask(api, action="app.install")) == ["app.install", "app.install"]
    assert actions(ask(api, action="app.*")) == ["app.install", "app.remove", "app.install"]
    assert actions(ask(api, actor="scheduler")) == ["app.remove"]
    assert actions(ask(api, target="web", actor="operator")) == ["app.install"]
    assert actions(ask(api, action="a_b.*")) == ["a_b.c%"]  # LIKE wildcards are literal
    assert ask(api, action="app.%").status_code == 422
    assert ask(api, action="*").status_code == 422


def test_since_is_inclusive_and_until_exclusive(api):
    assert len(ask(api, since="2026-02-01T00:00:00Z", until="2026-03-01").json()["items"]) == 3
    assert len(ask(api, until="2026-02-01T00:00:00Z").json()["items"]) == 3
    assert len(ask(api, since="2026-01-01", until="2026-02-01T00:00:00+00:00").json()["items"]) == 3
    assert ask(api, since="yesterday").status_code == 422


def test_cursor_pages_through_everything_once(api):
    seen, cursor = [], None
    for _ in range(10):
        r = ask(api, limit=2, **({"cursor": cursor} if cursor else {}))
        body = r.json()
        seen += [i["id"] for i in body["items"]]
        cursor = body["next_cursor"]
        if cursor is None:
            break
    assert seen == sorted(seen, reverse=True) and len(seen) == len(set(seen)) == 9
    assert ask(api, limit=9).json()["next_cursor"] is None
    assert ask(api, cursor="!!!").status_code == 422


def test_limit_default_and_cap(api):
    assert ask(api, limit=200).status_code == 200
    assert ask(api, limit=201).status_code == 422
    assert ask(api, limit=0).status_code == 422
    assert len(ask(api).json()["items"]) == 9


def test_out_of_range_cursor_and_times_are_422_not_500(api):
    big = base64.urlsafe_b64encode(b"id:" + b"9" * 30).decode().rstrip("=")
    assert ask(api, cursor=big).status_code == 422  # past SQLite's integer range
    assert ask(api, since="0001-01-01T00:00:00+01:00").status_code == 422  # before year 1 in UTC
    assert ask(api, since="0005-01-01T00:00:00Z").json() == ask(api).json()  # stamped 0005-..., not 5-...


def test_exclude_actor_repeats_and_combines_with_the_other_filters(api):
    every = ask(api, limit=200).json()["items"]
    keep = [i["action"] for i in every if i["actor"] != "scheduler"]
    assert "app.remove" not in keep and len(keep) < len(every)
    assert actions(ask(api, limit=200, exclude_actor=["scheduler"])) == keep
    assert actions(ask(api, limit=200, exclude_actor=["scheduler", "operator", "system"])) == []
    assert actions(ask(api, exclude_actor="scheduler", action="app.*", target="web")) == ["app.install"]
    assert len(ask(api, limit=200, exclude_actor="nobody").json()["items"]) == len(every)
