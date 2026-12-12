r"""Uptime Kuma 2.x, spoken over its Socket.IO API by plain HTTP long polling (WP-261i).

Kuma has no REST call for its first-run admin: the browser sends a ``setup`` event on its socket. This is the
smallest client that can do the same (ask ``needSetup``, ``claim`` the first admin, ``login``) with the hook's own
``ctx.http``: Engine.IO v4 over ``transport=polling`` carries one packet per request, so it needs no websocket
library and adds no dependency.

The wire format (Engine.IO v4 + Socket.IO v5, default namespace), as read from the pinned tag's
``server/server.js`` and the Socket.IO protocol docs:

* ``GET  /socket.io/?EIO=4&transport=polling``               -> ``0{"sid": ...}``  (the Engine.IO open packet)
* ``POST ...&sid=<sid>`` with ``40``                         -> the Socket.IO CONNECT; the next GET carries ``40{...}``
* ``POST ...&sid=<sid>`` with ``42<id>["event", args...]``    -> an event with an acknowledgement id
* ``GET  ...&sid=<sid>``                                      -> packets joined by ``\\x1e``; ``43<id>[answer]`` is the ack

No password is ever written to a log line or an exception: the caller hands the value to ``ctx.remember`` first.
"""

from __future__ import annotations

import json

PATH = "/socket.io/?EIO=4&transport=polling"
SEP = "\x1e"
POLLS = 8  # GETs to wait for one answer: Kuma sends its welcome events in a burst, the ack is among the first


class KumaError(Exception):
    """Kuma answered something this client does not understand, or refused; the message never holds a secret."""


class _Socket:
    def __init__(self, ctx, *, auth):
        self._ctx, self._auth, self._sid, self._next = ctx, auth, None, 0
        self._seen = []  # packets a GET carried that the caller had not asked for (e.g. loginRequired after the connect)

    def _send(self, method, body=None):
        path = PATH + (f"&sid={self._sid}" if self._sid else "")
        # auth=True: a read-only exchange (a probe, a login) is allowed in a check mode; the claim passes False
        r = self._ctx.http.request(method, path, data=body, auth=self._auth,
                                   headers={"Content-Type": "text/plain;charset=UTF-8"} if body is not None else None)
        if r.status != 200:
            raise KumaError(f"Uptime Kuma answered {r.status} on its socket")
        return r.text

    def open(self):
        text = self._send("GET")
        if not text.startswith("0{"):
            raise KumaError("Uptime Kuma did not open an Engine.IO session")
        try:
            self._sid = json.loads(text[1:])["sid"]
        except (ValueError, KeyError, TypeError):
            raise KumaError("Uptime Kuma sent no session id") from None
        self._send("POST", "40")  # the Socket.IO CONNECT of the default namespace
        for _ in range(POLLS):
            packets = self._send("GET").split(SEP)
            if (at := next((i for i, p in enumerate(packets) if p.startswith("40")), None)) is not None:
                self._seen.extend(packets[at + 1:])
                return
        raise KumaError("Uptime Kuma did not accept the socket connection")

    def wait_event(self, names):
        """Return the first of ``names`` Kuma emits on this connection, or None (its own events, never a secret)."""
        for _ in range(POLLS):
            for packet in self._seen:
                for name in names:
                    if packet.startswith(f'42["{name}"'):
                        return name
            self._seen = self._send("GET").split(SEP)
        return None

    def emit(self, event, *args):
        self._next += 1
        ack = str(self._next)
        self._send("POST", f"42{ack}{json.dumps([event, *args])}")
        for _ in range(POLLS):
            for packet in self._send("GET").split(SEP):
                if packet.startswith(f"43{ack}["):
                    try:
                        return json.loads(packet[2 + len(ack):])[0]
                    except (ValueError, IndexError):
                        raise KumaError("Uptime Kuma sent an unreadable answer") from None
        raise KumaError(f"Uptime Kuma did not answer {event}")

    def close(self):
        try:
            self._send("POST", "1")  # the Engine.IO close; a failure only leaves the session to time out
        except Exception:  # nothing depends on it
            pass


def need_setup(ctx):
    """Return True while Kuma has no admin (anyone who reaches it may create one)."""
    sock = _Socket(ctx, auth=True)
    sock.open()
    try:
        return bool(sock.emit("needSetup"))
    finally:
        sock.close()


def claim(ctx, username, password):
    """Create Kuma's first admin with its own ``setup`` event; raise ``KumaError`` when Kuma refuses."""
    sock = _Socket(ctx, auth=False)
    sock.open()
    try:
        # needSetup first: its answer proves the server registered its handlers before ``setup`` is sent
        if not sock.emit("needSetup"):
            raise KumaError("Uptime Kuma already has an admin")
        answer = sock.emit("setup", username, password)
    finally:
        sock.close()
    if not isinstance(answer, dict) or answer.get("ok") is not True:
        reason = answer.get("msg") if isinstance(answer, dict) else None
        raise KumaError(f"Uptime Kuma refused the setup ({reason if isinstance(reason, str) else 'no reason'})")


def login(ctx, username, password):
    """Log in over the same socket; return Kuma's answer ``{ok, msg|token}`` and never raise on a refusal."""
    sock = _Socket(ctx, auth=True)
    sock.open()
    try:
        answer = sock.emit("login", {"username": username, "password": password})
    finally:
        sock.close()
    if not isinstance(answer, dict):
        raise KumaError("Uptime Kuma sent no login answer")
    return answer


def login_required(ctx):
    """Return Kuma's own answer to a new connection: True (``loginRequired``), False (``autoLogin``: auth is off).

    The server emits one of the two on every socket (``server/server.js``: ``disableAuth``); neither is ``None``.
    """
    sock = _Socket(ctx, auth=True)
    sock.open()
    try:
        seen = sock.wait_event(("loginRequired", "autoLogin"))
    finally:
        sock.close()
    return None if seen is None else seen == "loginRequired"
