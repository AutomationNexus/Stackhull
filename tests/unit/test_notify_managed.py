"""The managed ``ntfy-local`` channel (``notify/managed.py``) and where the lifecycle calls it."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest
from _lifecycle_helpers import make_runtime
from _links_helpers import LinkCtx
from _render_helpers import SETTINGS

from stackhull.core import activity
from stackhull.core.settings import Settings
from stackhull.lifecycle import edge, records
from stackhull.links import reconcile
from stackhull.notify import channels, managed, ntfy, transport
from stackhull.notify.events import EVENTS

BUNDLED = Path(__file__).parents[2] / "src" / "stackhull" / "apps"
TOKEN = "tk_" + "t" * 29
DEFAULT_EVENTS = tuple(sorted(n for n, spec in EVENTS.items() if spec.default_on))
CH = managed.CHANNEL


@pytest.fixture
def rt(state_dir):
    """A runtime holding the bundled catalog, ntfy installed on the domain with its token (example.com is the domain)."""
    rt = make_runtime(state_dir, BUNDLED)
    records.upsert_app(rt.db, "ntfy", options={}, exposure="domain", auth_mode="app")
    records.mark_installed(rt.db, "ntfy", 1)
    rt.secrets.set("ntfy.token", TOKEN, kind="token", owner_app="ntfy")
    return rt


def expose(rt, exposure):
    records.upsert_app(rt.db, "ntfy", options={}, exposure=exposure, auth_mode="app")


def lines(rt):
    return [r.detail for r in activity.list_recent(rt.db, 50, action=managed.ACTION)]


def secrets_of(rt):
    return channels.secret_values(rt.secrets, channels.get(rt.db, CH))


def test_the_domain_exposure_creates_the_channel_with_the_https_url_the_topic_the_token_and_the_default_events(rt):
    assert managed.sync_ntfy(rt) == f"{CH} created"
    ch = channels.get(rt.db, CH)
    assert (ch.kind, ch.config["server"], ch.enabled) == ("ntfy", "https://ntfy.example.com", True)
    assert ch.events == DEFAULT_EVENTS and DEFAULT_EVENTS
    assert secrets_of(rt) == {"topic": "cs-alerts", "token": TOKEN}
    assert lines(rt) == [{"change": "created", "server": "https://ntfy.example.com"}]


def test_the_server_is_never_cleartext_and_the_channel_is_never_tokenless(rt):
    managed.sync_ntfy(rt)
    ch = channels.get(rt.db, CH)
    assert ch.config["server"].startswith("https://") and "token" in ch.secrets and "topic" in ch.secrets


def test_the_channel_sends_to_the_app_over_https_with_the_bearer_token(rt, monkeypatch):
    managed.sync_ntfy(rt)
    sent = []
    monkeypatch.setattr(transport, "post", lambda url, data, headers, timeout: sent.append((url, headers)) or "ok")
    ntfy.send(channels.get(rt.db, CH), secrets_of(rt), transport.Message("t", "b"))
    assert sent == [("https://ntfy.example.com/cs-alerts", {
        **sent[0][1], "Authorization": f"Bearer {TOKEN}"})]  # fmt: skip
    assert sent[0][1]["Authorization"].startswith("Bearer tk_")


def test_a_second_sync_changes_nothing_and_says_nothing(rt):
    managed.sync_ntfy(rt)
    before = (channels.get(rt.db, CH), len(lines(rt)))
    assert managed.sync_ntfy(rt) == f"{CH} is current"
    assert (channels.get(rt.db, CH), len(lines(rt))) == before


@pytest.mark.parametrize("exposure", ["lan", "internal"])
def test_an_exposure_off_the_domain_gives_no_channel_and_one_line_saying_why(rt, exposure):
    expose(rt, exposure)
    assert "not on the domain" in managed.sync_ntfy(rt)
    assert channels.get(rt.db, CH) is None
    managed.sync_ntfy(rt)
    assert lines(rt) == [{"change": "none", "why": f"ntfy is exposed on {exposure}, not on the domain"}]  # once


def test_no_domain_gives_no_channel(rt):
    rt.settings = Settings.model_validate({**SETTINGS, "edge": {}})
    assert "no domain" in managed.sync_ntfy(rt)
    assert channels.get(rt.db, CH) is None and lines(rt)[0]["change"] == "none"


def test_leaving_the_domain_removes_the_channel_and_its_secrets(rt):
    managed.sync_ntfy(rt)
    expose(rt, "lan")
    assert managed.sync_ntfy(rt).startswith(f"{CH} removed")
    assert channels.get(rt.db, CH) is None
    assert not rt.secrets.exists(channels.secret_name(CH, "token")) and not rt.secrets.exists(channels.secret_name(CH, "topic"))
    assert [d["change"] for d in lines(rt)] == ["removed", "created"]  # newest first


def test_coming_back_to_the_domain_creates_it_again(rt):
    managed.sync_ntfy(rt)
    expose(rt, "lan")
    managed.sync_ntfy(rt)
    expose(rt, "domain")
    assert managed.sync_ntfy(rt) == f"{CH} created" and channels.get(rt.db, CH) is not None


def test_an_app_that_is_not_installed_has_no_channel_and_leaves_no_line(rt):
    records.mark_removed(rt.db, "ntfy")
    assert "not installed" in managed.sync_ntfy(rt)
    assert channels.get(rt.db, CH) is None and lines(rt) == []


def test_an_app_that_was_removed_takes_a_leftover_channel_with_it(rt):
    managed.sync_ntfy(rt)
    records.mark_removed(rt.db, "ntfy")
    assert managed.sync_ntfy(rt).startswith(f"{CH} removed")
    assert channels.get(rt.db, CH) is None


def test_removal_deletes_the_channel_and_says_so_once(rt):
    managed.sync_ntfy(rt)
    assert managed.drop_ntfy(rt).startswith(f"{CH} removed")
    assert channels.get(rt.db, CH) is None and not rt.secrets.exists(channels.secret_name(CH, "token"))
    assert lines(rt)[0] == {"change": "removed", "why": "ntfy was removed"}
    assert managed.drop_ntfy(rt) == f"no {CH} channel (ntfy was removed)"  # nothing left: no second line
    assert [d["change"] for d in lines(rt)].count("removed") == 1


def test_a_token_that_does_not_exist_yet_never_makes_a_tokenless_channel(rt):
    rt.secrets.delete("ntfy.token")
    assert "no publish token" in managed.sync_ntfy(rt)
    assert channels.get(rt.db, CH) is None


def test_a_rotated_token_reaches_the_channel_at_the_next_sync(rt):
    managed.sync_ntfy(rt)
    rt.secrets.set("ntfy.token", "tk_" + "n" * 29, kind="token", owner_app="ntfy")
    assert managed.sync_ntfy(rt) == f"{CH} restored"
    assert secrets_of(rt)["token"] == "tk_" + "n" * 29


def test_an_operator_edited_server_is_restored(rt):
    managed.sync_ntfy(rt)
    channels.save(rt.db, rt.secrets, CH, "ntfy", {"server": "https://elsewhere.example.org"}, DEFAULT_EVENTS)
    assert managed.sync_ntfy(rt) == f"{CH} restored"
    assert channels.get(rt.db, CH).config["server"] == "https://ntfy.example.com"
    assert lines(rt)[0]["change"] == "restored"


def test_an_operator_edited_topic_or_token_is_restored(rt):
    managed.sync_ntfy(rt)
    channels.save(rt.db, rt.secrets, CH, "ntfy", {"server": "https://ntfy.example.com"}, DEFAULT_EVENTS,
                  secret_values={"topic": "other", "token": "x" * 12})  # fmt: skip
    managed.sync_ntfy(rt)
    assert secrets_of(rt) == {"topic": "cs-alerts", "token": TOKEN}


def test_an_operator_who_changed_the_kind_gets_the_ntfy_channel_back(rt):
    managed.sync_ntfy(rt)
    channels.save(rt.db, rt.secrets, CH, "discord", {}, DEFAULT_EVENTS, secret_values={"webhook": "https://x.example/w"})
    managed.sync_ntfy(rt)
    ch = channels.get(rt.db, CH)
    assert ch.kind == "ntfy" and secrets_of(rt) == {"topic": "cs-alerts", "token": TOKEN}


def test_a_deleted_channel_is_created_again(rt):
    managed.sync_ntfy(rt)
    channels.delete(rt.db, rt.secrets, CH)
    assert managed.sync_ntfy(rt) == f"{CH} created" and channels.get(rt.db, CH) is not None


def test_the_operators_mute_and_event_choice_survive_every_sync(rt):
    managed.sync_ntfy(rt)
    channels.save(rt.db, rt.secrets, CH, "ntfy", {"server": "https://ntfy.example.com"}, ["backup_failed"], enabled=False)
    assert managed.sync_ntfy(rt) == f"{CH} is current"
    ch = channels.get(rt.db, CH)
    assert ch.enabled is False and ch.events == ("backup_failed",)
    rt.secrets.set("ntfy.token", "tk_" + "n" * 29, kind="token", owner_app="ntfy")  # a restore keeps them too
    managed.sync_ntfy(rt)
    ch = channels.get(rt.db, CH)
    assert ch.enabled is False and ch.events == ("backup_failed",) and secrets_of(rt)["token"] == "tk_" + "n" * 29


def test_a_failure_is_logged_and_never_raised(rt, monkeypatch, caplog):
    def boom(*a, **k):
        raise RuntimeError("disk on fire")

    monkeypatch.setattr(channels, "save", boom)
    assert managed.sync_ntfy(rt) == f"{CH} not synced: RuntimeError"
    assert "disk on fire" in caplog.text
    monkeypatch.setattr(channels, "delete", boom)
    assert managed.drop_ntfy(rt) == f"{CH} not removed: RuntimeError"


def test_a_runtime_that_is_not_there_never_raises_either():
    assert managed.sync_ntfy(SimpleNamespace()).endswith("AttributeError")
    assert managed.drop_ntfy(SimpleNamespace()).endswith("AttributeError")


# -- where the lifecycle calls it ---------------------------------------------------------------------------------------


def test_the_install_step_creates_the_channel_for_ntfy_only(rt):
    ctx = LinkCtx(rt)
    reconcile.on_app_installed(ctx, "grafana")
    assert channels.get(rt.db, CH) is None
    reconcile.on_app_installed(ctx, "ntfy")
    assert channels.get(rt.db, CH) is not None and f"{CH} created" in ctx.lines


def test_the_update_hook_restores_the_channel(rt):
    ctx = LinkCtx(rt)
    reconcile.on_app_updated(ctx, "ntfy")
    assert channels.get(rt.db, CH) is not None


def test_the_removal_step_drops_the_channel_before_the_app_goes(rt):
    ctx = LinkCtx(rt)
    reconcile.on_app_installed(ctx, "ntfy")
    reconcile.on_app_removing(ctx, "grafana")
    assert channels.get(rt.db, CH) is not None  # another app's removal leaves it
    reconcile.on_app_removing(ctx, "ntfy")
    assert channels.get(rt.db, CH) is None


@pytest.mark.parametrize(("scope", "syncs"), [({}, True), ({"app": "ntfy"}, True), ({"provider": "ntfy"}, True),
                                              ({"app": "grafana"}, False), ({"link_id": 1}, False),
                                              ({"capability": "alert-sink"}, False)])  # fmt: skip
def test_a_links_sync_job_keeps_the_channel_when_it_covers_everything_or_ntfy(rt, scope, syncs, monkeypatch):
    monkeypatch.setattr(reconcile, "sync", lambda ctx, params, **kw: SimpleNamespace(results=[], writes_total=0))
    reconcile._job(LinkCtx(rt), scope)
    assert (channels.get(rt.db, CH) is not None) is syncs


def test_the_nightly_sync_restores_a_deleted_channel(rt):
    reconcile._job(LinkCtx(rt), {})
    channels.delete(rt.db, rt.secrets, CH)
    reconcile._job(LinkCtx(rt), {})
    assert channels.get(rt.db, CH) is not None


@pytest.fixture
def edge_stubs(monkeypatch):
    monkeypatch.setattr(edge, "redeploy_app", lambda ctx, app_id: None)
    monkeypatch.setattr(edge, "apply_edge", lambda ctx: None)
    monkeypatch.setattr(edge, "check_app_edge", lambda *a, **k: [])  # the stubs write no files and publish no ports


def test_an_exposure_change_follows_the_channel(rt, edge_stubs):
    ctx = LinkCtx(rt)
    managed.sync_ntfy(rt)
    edge.set_app_edge(ctx, "ntfy", exposure="lan")
    assert channels.get(rt.db, CH) is None
    edge.set_app_edge(ctx, "ntfy", exposure="domain")
    assert channels.get(rt.db, CH) is not None and channels.get(rt.db, CH).config["server"] == "https://ntfy.example.com"


def test_an_auth_change_or_another_app_never_touches_the_channel(rt, edge_stubs):
    ctx = LinkCtx(rt)
    records.upsert_app(rt.db, "grafana", options={}, exposure="lan", auth_mode="app")
    records.mark_installed(rt.db, "grafana", 1)
    edge.set_app_edge(ctx, "grafana", exposure="domain")
    assert channels.get(rt.db, CH) is None


def test_a_new_domain_gives_the_channel_even_with_no_link_to_sync(rt, monkeypatch):
    monkeypatch.setattr(edge, "apply_edge", lambda ctx: "applied")
    ctx = LinkCtx(rt)
    assert edge._apply_job(ctx, {}) == "applied" and channels.get(rt.db, CH) is None  # no domain change: no sync
    assert edge._apply_job(ctx, {"links": True}) == "applied"
    assert channels.get(rt.db, CH) is not None and f"{CH} created" in ctx.lines
