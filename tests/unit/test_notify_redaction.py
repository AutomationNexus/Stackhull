"""A failing send leaves no token in logs, activity rows, the SendResult or the job log.

Also: event payloads carry allowlisted fields only .
"""

from __future__ import annotations

import logging
import urllib.error
import urllib.request

import pytest

from stackhull.core import activity
from stackhull.core.db import Database
from stackhull.notify import channels, discord, telegram
from stackhull.notify.transport import Message

TG_TOKEN = "123456:TEST-token-not-real"
DISCORD_HOOK = "https://discord.example.com/api/webhooks/42/TEST-webhook-token-not-real"
MSG = Message("t", "b")


@pytest.mark.parametrize("make", [
    lambda url: urllib.error.URLError(f"cannot reach {url}"),
    lambda url: urllib.error.HTTPError(url, 401, f"unauthorized {url}", {}, None),
    lambda url: OSError(f"boom at {url}"),
])
def test_failed_sends_leak_no_token(monkeypatch, caplog, state_dir, make):
    def boom(self, req, *a, **k):
        raise make(req.full_url)

    monkeypatch.setattr(urllib.request.OpenerDirector, "open", boom)
    db = Database(state_dir.db)
    db.migrate()
    caplog.set_level(logging.DEBUG)
    results = [
        telegram.send(channels.Channel("t", "telegram", {"chat_id": "1"}, {}, ()), {"token": TG_TOKEN}, MSG),
        discord.send(channels.Channel("d", "discord", {}, {}, ()), {"webhook": DISCORD_HOOK}, MSG),
    ]
    activity.record(db, actor="system", action="notify.failed", target="t",
                    detail={"error_class": results[0].error_class})  # fmt: skip
    assert all(not r.ok and r.error_class for r in results)
    rows = db.connection().execute("SELECT detail_json, action, target FROM activity").fetchall()
    seen = repr(results) + caplog.text + repr([tuple(r) for r in rows])
    db.close()
    for secret in (TG_TOKEN, "TEST-webhook-token-not-real", "TEST-token-not-real"):
        assert secret not in seen


def test_a_failing_send_during_a_job_leaves_no_token_in_the_job_log(monkeypatch, caplog, rt, kinds):
    """The job emits; the dispatcher sends with the real senders and fails; no token reaches any record."""
    from stackhull import notify
    from stackhull.core.jobs import JobRunner
    from stackhull.core.secrets import SecretStore
    from stackhull.notify import dispatch

    def boom(self, req, *a, **k):
        raise urllib.error.URLError(f"cannot reach {req.full_url}")

    monkeypatch.setattr(urllib.request.OpenerDirector, "open", boom)
    store = SecretStore(rt.paths, rt.db)
    rt.secrets, rt.settings = store, type("S", (), {"edge": type("E", (), {"domain": "", "panel_host": "cs"})()})()
    channels.save(rt.db, store, "tg", "telegram", {"chat_id": "1"}, ["job_failed"], secret_values={"token": TG_TOKEN})
    channels.save(rt.db, store, "dc", "discord", {}, ["job_failed"], secret_values={"webhook": DISCORD_HOOK})
    d = dispatch.Dispatcher(rt, clock=lambda: 0.0, threaded=False)
    monkeypatch.setattr(notify, "SINKS", [d.sink])
    runner = JobRunner(rt)

    def fn(ctx, params):
        ctx.log(f"about to fail with {TG_TOKEN} and {DISCORD_HOOK}")
        notify.emit("job_failed", job_id=ctx.job_id)

    kinds.register_kind("t.emit", fn, locks=lambda p, r: [])
    caplog.set_level(logging.DEBUG)
    try:
        rec = runner.run_inline("t.emit", {}, actor="operator")
        d.step()
        job_log = runner.log_path(rec.id).read_text(encoding="utf-8")
    finally:
        runner.stop(timeout=5)
    rows = rt.db.connection().execute("SELECT detail_json, action, target FROM activity").fetchall()
    last = rt.db.connection().execute("SELECT last_result_json FROM notify_channels").fetchall()
    seen = job_log + caplog.text + repr([tuple(r) for r in rows]) + repr([tuple(r) for r in last])
    assert "notify" not in job_log or "cannot reach" not in job_log
    for secret in (TG_TOKEN, "TEST-webhook-token-not-real", "TEST-token-not-real"):
        assert secret not in seen
    assert all(c["last_result_json"] for c in rt.db.connection().execute("SELECT * FROM notify_channels"))


def test_payload_contains_no_secret_values():
    """Only allowlisted fields reach a message, whatever the caller passes."""
    from stackhull.notify import events

    secret = "TEST-secret-value-not-real"
    for name, spec in events.EVENTS.items():
        data = {k: f"v-{k}" for k in spec.fields}
        data.update(token=secret, password=secret, webhook=secret, message=secret, stderr=secret,
                    authorization=secret, env={"KEY": secret}, extra=secret)  # fmt: skip
        out = events.payload(name, data)
        assert set(out) <= set(spec.fields), name
        msg = events.build(name, data)
        assert secret not in msg.title + msg.body, name
