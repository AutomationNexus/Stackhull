"""Channel rows, secret names and write-only secret handling."""

from __future__ import annotations

import pytest

from stackhull.core.db import Database
from stackhull.core.secrets import SecretStore
from stackhull.notify import channels
from stackhull.notify.channels import ChannelError


@pytest.fixture
def env(state_dir):
    db = Database(state_dir.db)
    db.migrate()
    yield db, SecretStore(state_dir, db)
    db.close()


def test_save_stores_secrets_by_name_only(env):
    db, store = env
    ch = channels.save(db, store, "tg-1", "telegram", {"chat_id": "-100"}, ["cert_failed"],
                       secret_values={"token": "999999:TEST-not-real"})  # fmt: skip
    assert ch.secrets == {"token": "notify.tg-1.token"}
    raw = db.connection().execute("SELECT config_json, events_json FROM notify_channels").fetchone()
    assert "TEST-not-real" not in raw["config_json"] + raw["events_json"]
    assert store.get("notify.tg-1.token").reveal() == "999999:TEST-not-real"
    assert {m.name: m.kind for m in store.list()} == {"notify.tg-1.token": "token"}
    assert channels.secret_values(store, ch) == {"token": "999999:TEST-not-real"}


def test_omitted_secret_keeps_value_and_smtp_password_kind(env):
    db, store = env
    cfg = {"host": "mail.example.com", "from": "a@example.com", "to": "b@example.com", "username": "u"}
    channels.save(db, store, "mail", "smtp", cfg, [], secret_values={"password": "TEST-pw-not-real"})
    ch = channels.save(db, store, "mail", "smtp", cfg, ["job_failed"], enabled=False)
    assert store.get("notify.mail.password").reveal() == "TEST-pw-not-real"
    assert store.list()[0].kind == "password" and not ch.enabled and ch.events == ("job_failed",)


def test_delete_removes_secrets(env):
    db, store = env
    channels.save(db, store, "n1", "ntfy", {}, [], secret_values={"topic": "TEST-topic-x", "token": "TEST-tok-yyy"})
    assert channels.delete(db, store, "n1") is True
    assert channels.get(db, "n1") is None and store.list() == []
    assert channels.delete(db, store, "n1") is False


@pytest.mark.parametrize("args,kw", [
    (("Bad_Id", "ntfy", {}, []), {"secret_values": {"topic": "TEST-topic-x"}}),
    (("x", "carrier-pigeon", {}, []), {}),
    (("x", "ntfy", {}, []), {}),  # topic missing
    (("x", "ntfy", {"server": "ftp://h"}, []), {"secret_values": {"topic": "TEST-topic-x"}}),
    (("x", "telegram", {}, []), {"secret_values": {"token": "1:TEST-tok"}}),  # chat_id missing
    (("x", "smtp", {"host": "h", "from": "a", "to": "b", "security": "none", "username": "u"}, []), {}),
    (("x", "smtp", {"host": "h", "from": "a", "to": "b", "port": True}, []), {}),
    (("x", "discord", {}, ["BAD EVENT"]), {"secret_values": {"webhook": "https://h.example.com/x"}}),
    (("x", "discord", {}, []), {"secret_values": {"nope": "TEST-value-x"}}),
])
def test_invalid_channels_are_refused(env, args, kw):
    db, store = env
    with pytest.raises(ChannelError):
        channels.save(db, store, *args, **kw)
    assert channels.all_channels(db) == []


def test_kind_change_keeps_no_old_secret(env):
    """ntfy and Telegram both name a field ``token``: the ntfy access token must not become the bot token."""
    db, store = env
    channels.save(db, store, "c", "ntfy", {}, [], secret_values={"topic": "TEST-topic-x", "token": "TEST-tok-yyy"})
    with pytest.raises(ChannelError):
        channels.save(db, store, "c", "telegram", {"chat_id": "-100"}, [])
    assert channels.get(db, "c").kind == "ntfy"
    ch = channels.save(db, store, "c", "telegram", {"chat_id": "-100"}, [], secret_values={"token": "1:TEST-bot"})
    assert channels.secret_values(store, ch) == {"token": "1:TEST-bot"}
    assert [m.name for m in store.list()] == ["notify.c.token"]


def test_ntfy_token_needs_https(env):
    db, store = env
    with pytest.raises(ChannelError):
        channels.save(db, store, "n", "ntfy", {"server": "http://ntfy.example.com"}, [],
                      secret_values={"topic": "TEST-topic-x", "token": "TEST-tok-yyy"})  # fmt: skip
    channels.save(db, store, "n", "ntfy", {"server": "http://ntfy.example.com"}, [],
                  secret_values={"topic": "TEST-topic-x"})  # fmt: skip
    with pytest.raises(ChannelError):
        channels.save(db, store, "n", "ntfy", {"server": "http://ntfy.example.com"}, [],
                      secret_values={"token": "TEST-tok-yyy"})  # fmt: skip
    assert channels.get(db, "n").secrets == {"topic": "notify.n.topic"}


def test_missing_required_secret_at_send_time(env):
    db, store = env
    ch = channels.save(db, store, "d", "discord", {}, [], secret_values={"webhook": "https://h.example.com/xyz"})
    store.delete("notify.d.webhook")
    with pytest.raises(ChannelError):
        channels.secret_values(store, ch)


def test_record_result_is_class_and_status_only(env):
    db, store = env
    channels.save(db, store, "d", "discord", {}, [], secret_values={"webhook": "https://h.example.com/xyz"})
    channels.record_result(db, "d", "2026-10-17T00:00:00+00:00", False, "http_error", 503)
    assert channels.get(db, "d").last_result == {
        "ts": "2026-10-17T00:00:00+00:00", "ok": False, "error_class": "http_error", "status": 503}


def test_events_are_limited_to_the_catalogue(tmp_path):
    from stackhull.notify import events

    assert "not_an_event" not in events.EVENTS and "cert_failed" in events.EVENTS
