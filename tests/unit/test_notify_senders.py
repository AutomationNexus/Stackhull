"""The four native senders against a stubbed HTTP client and a fake SMTP server."""

from __future__ import annotations

import http.server
import json
import smtplib
import threading
import urllib.error
import urllib.request

import pytest

from stackhull.notify import discord, ntfy, smtp, telegram, transport
from stackhull.notify.channels import Channel
from stackhull.notify.transport import Message, SendResult

MSG = Message("Update applied: web", "app: web\njob_id: 7", "warning", "https://cs.example.com/")


def chan(kind, **cfg):
    return Channel("c1", kind, cfg, {}, ())


class Rec:
    """Replaces ``transport.post``; records the request the sender built."""

    def __init__(self, monkeypatch, result=SendResult(True, None, 200)):
        self.calls, self.result = [], result
        monkeypatch.setattr(transport, "post", self)

    def __call__(self, url, data, headers, timeout):
        self.calls.append((url, data, headers, timeout))
        return self.result


def test_ntfy_request(monkeypatch):
    rec = Rec(monkeypatch)
    res = ntfy.send(chan("ntfy", server="https://ntfy.example.com/"), {"topic": "<secret>", "token": "<tok>"}, MSG)
    url, data, headers, timeout = rec.calls[0]
    assert res.ok and url == "https://ntfy.example.com/%3Csecret%3E" and timeout == 10
    assert data == MSG.body.encode()
    assert headers["Priority"] == "4" and headers["Authorization"] == "Bearer <tok>"
    assert headers["Title"] == MSG.title and headers["Click"] == MSG.url


def test_ntfy_default_server_and_no_token(monkeypatch):
    rec = Rec(monkeypatch)
    ntfy.send(chan("ntfy"), {"topic": "<secret>"}, Message("t", "b", "error"))
    assert rec.calls[0][0] == "https://ntfy.sh/%3Csecret%3E"
    assert "Authorization" not in rec.calls[0][2] and rec.calls[0][2]["Priority"] == "5"


def test_ntfy_token_never_over_http(monkeypatch):
    rec = Rec(monkeypatch)
    res = ntfy.send(chan("ntfy", server="http://ntfy.example.com"), {"topic": "<secret>", "token": "<tok>"}, MSG)
    assert res == SendResult(False, "config") and rec.calls == []


def test_discord_request_and_no_mentions(monkeypatch):
    rec = Rec(monkeypatch)
    hook = "https://discord.example.com/api/webhooks/1/<secret>"
    discord.send(chan("discord"), {"webhook": hook}, Message("@everyone", "x" * 5000))
    url, data, headers, _ = rec.calls[0]
    body = json.loads(data)
    assert url == hook and headers["Content-Type"] == "application/json"
    assert body["allowed_mentions"] == {"parse": []}
    assert len(body["content"]) == 2000


def test_telegram_request(monkeypatch):
    rec = Rec(monkeypatch)
    telegram.send(chan("telegram", chat_id="-100"), {"token": "123:<secret>"}, MSG)
    url, data, _, _ = rec.calls[0]
    body = json.loads(data)
    assert url == "https://api.telegram.org/bot123:%3Csecret%3E/sendMessage"
    assert body["chat_id"] == "-100" and body["disable_web_page_preview"] is True
    assert "parse_mode" not in body


@pytest.mark.parametrize("mod,kind,sec,cfg", [
    (ntfy, "ntfy", {"topic": "tt"}, {}),
    (discord, "discord", {"webhook": "https://h.example.com/x"}, {}),
    (telegram, "telegram", {"token": "1:tt"}, {"chat_id": "5"}),
])
@pytest.mark.parametrize("failure,expected", [
    (TimeoutError(), ("timeout", None)),
    (urllib.error.URLError(TimeoutError()), ("timeout", None)),
    (urllib.error.HTTPError("https://h", 404, "nope", {}, None), ("http_error", 404)),
    (urllib.error.HTTPError("https://h", 503, "down", {}, None), ("http_error", 503)),
    (urllib.error.URLError(ConnectionRefusedError()), ("connection", None)),
])
def test_http_senders_fail_with_error_class(monkeypatch, mod, kind, sec, cfg, failure, expected):
    def boom(self, *a, **k):
        raise failure

    monkeypatch.setattr(urllib.request.OpenerDirector, "open", boom)
    res = mod.send(chan(kind, **cfg), sec, MSG)
    assert (res.ok, res.error_class, res.status) == (False, *expected)


def test_http_senders_without_secret_are_config_errors():
    assert ntfy.send(chan("ntfy"), {}, MSG).error_class == "config"
    assert discord.send(chan("discord"), {}, MSG).error_class == "config"
    assert telegram.send(chan("telegram"), {"token": "1:x"}, MSG).error_class == "config"


class _Stub(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        code = int(self.path.strip("/") or 200)
        self.send_response(code)
        if code == 302:
            self.send_header("Location", "http://127.0.0.1:1/elsewhere")
        self.end_headers()

    def log_message(self, *a):
        pass


@pytest.fixture
def stub():
    srv = http.server.HTTPServer(("127.0.0.1", 0), _Stub)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_port}"
    srv.shutdown()
    srv.server_close()


def test_transport_against_local_server(stub):
    assert transport.post(f"{stub}/200", b"x", {}, 3) == SendResult(True, None, 200)
    assert transport.post(f"{stub}/403", b"x", {}, 3) == SendResult(False, "http_error", 403)
    assert transport.post(f"{stub}/500", b"x", {}, 3) == SendResult(False, "http_error", 500)
    assert transport.post(f"{stub}/302", b"x", {}, 3) == SendResult(False, "http_error", 302)  # not followed
    assert transport.post("file:///etc/passwd", b"x", {}, 3).error_class == "config"


def test_ntfy_end_to_end_with_local_server(stub):
    assert ntfy.send(chan("ntfy", server=stub), {"topic": "200"}, MSG).ok


# -- SMTP ------------------------------------------------------------------------------------


class FakeSMTP:
    instances: list = []
    fail: Exception | None = None

    def __init__(self, host, port, timeout=None, context=None):
        self.args = (host, port, timeout, context)
        self.calls, self.sent = [], None
        FakeSMTP.instances.append(self)

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def starttls(self, context=None):
        self.calls.append(("starttls", context))

    def login(self, user, password):
        self.calls.append(("login", user, password))
        if FakeSMTP.fail:
            raise FakeSMTP.fail

    def send_message(self, msg):
        self.sent = msg
        if FakeSMTP.fail and not isinstance(FakeSMTP.fail, smtplib.SMTPAuthenticationError):
            raise FakeSMTP.fail


@pytest.fixture
def fake_smtp(monkeypatch):
    FakeSMTP.instances, FakeSMTP.fail = [], None
    monkeypatch.setattr(smtplib, "SMTP", FakeSMTP)
    monkeypatch.setattr(smtplib, "SMTP_SSL", FakeSMTP)
    return FakeSMTP


BASE = {"host": "mail.example.com", "from": "cs@example.com", "to": "me@example.com, you@example.com"}


def test_smtp_starttls_uses_default_context(fake_smtp):
    import ssl

    res = smtp.send(chan("smtp", **BASE, security="starttls", username="u"), {"password": "<pw>"}, MSG)
    inst = fake_smtp.instances[0]
    assert res.ok and inst.args[:3] == ("mail.example.com", 587, 15)
    name, ctx = inst.calls[0]
    assert name == "starttls" and isinstance(ctx, ssl.SSLContext) and ctx.verify_mode == ssl.CERT_REQUIRED
    assert inst.calls[1] == ("login", "u", "<pw>")
    assert inst.sent["To"] == "me@example.com, you@example.com" and inst.sent["Subject"] == MSG.title


def test_smtp_tls_uses_default_context(fake_smtp):
    import ssl

    res = smtp.send(chan("smtp", **BASE, security="tls", port=465), {}, MSG)
    inst = fake_smtp.instances[0]
    assert res.ok and inst.args[1] == 465
    assert isinstance(inst.args[3], ssl.SSLContext) and inst.args[3].check_hostname is True
    assert not any(c[0] == "login" for c in inst.calls)


def test_smtp_none_with_username_is_rejected(fake_smtp):
    res = smtp.send(chan("smtp", **BASE, security="none", username="u"), {"password": "<pw>"}, MSG)
    assert (res.ok, res.error_class) == (False, "config") and not fake_smtp.instances


def test_smtp_none_without_username_sends(fake_smtp):
    assert smtp.send(chan("smtp", **BASE, security="none"), {}, MSG).ok


@pytest.mark.parametrize("exc,expected", [
    (TimeoutError(), ("timeout", None)),
    (ConnectionRefusedError(), ("connection", None)),
    (smtplib.SMTPAuthenticationError(535, b"bad credentials <pw>"), ("auth", None)),
    (smtplib.SMTPResponseException(550, "mailbox <pw>"), ("smtp_error", 550)),
])
def test_smtp_failures_have_error_class(fake_smtp, exc, expected):
    fake_smtp.fail = exc
    res = smtp.send(chan("smtp", **BASE, security="starttls", username="u"), {"password": "<pw>"}, MSG)
    assert (res.ok, res.error_class, res.status) == (False, *expected)
