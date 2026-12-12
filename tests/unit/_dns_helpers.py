"""The fake Cloudflare zone and the DNS runtime set-up shared by the DNS tests.

Only documentation addresses (192.0.2.0/24, 198.51.100.0/24, 2001:db8::/32) and example.com.
"""

from __future__ import annotations

import io
import json
import urllib.error
import urllib.parse

from _forward_helpers import A6, Host, bind, with_domain
from _panel_helpers import install

from stackhull.dns import reconcile
from stackhull.dns.cloudflare import TOKEN_SECRET, CloudflareClient
from stackhull.net import forward

TOKEN = "synthetic-token-0123456789"
V4, Z = "192.0.2.50", "example.com"
PANEL = f"cs.{Z}"


def readonly_content(type_, data):
    """Cloudflare's read-only ``content`` for a structured record, built from its ``data`` (never sent by us)."""
    if not isinstance(data, dict):
        return None
    if type_ == "SRV":  # Cloudflare's SRV content carries the priority too (unlike our write form)
        return f"{data['priority']} {data['weight']} {data['port']} {data['target']}"
    if type_ == "CAA":
        return f'{data["flags"]} {data["tag"]} "{data["value"]}"'
    if type_ == "TLSA":
        return f'{data["usage"]} {data["selector"]} {data["matching_type"]} {data["certificate"]}'
    return None


class Resp:
    def __init__(self, payload, status=200):
        self.status, self._body = status, json.dumps(payload).encode()

    def read(self, n=-1):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class Zone:
    """An in-memory zone: answers the client's GET/POST/PATCH/DELETE calls and records them."""

    def __init__(self, *records):
        self.records = {r["id"]: dict(r) for r in records}
        self.calls, self.fail, self.n = [], set(), 0
        self.on_write = None
        self.token_status = "active"
        self.dnssec = "disabled"  # the zone's DNSSEC status; None makes the read fail

    def add(self, i, type_, name, content, comment=None, ttl=300, **extra):
        self.records[i] = {"id": i, "type": type_, "name": name, "content": content, "ttl": ttl, "comment": comment,
                           **extra}  # fmt: skip

    def writes(self):
        return [c for c in self.calls if c[0] != "GET"]

    def __call__(self, req, timeout=None):
        method, url = req.get_method(), urllib.parse.urlparse(req.full_url)
        body = json.loads(req.data) if req.data else None
        self.calls.append((method, url.path, body))
        if method != "GET" and self.on_write:
            self.on_write()
        if body and (method, body.get("name")) in self.fail:
            err = json.dumps({"success": False, "errors": [{"code": 81057, "message": f"bad {body['name']}"}]})
            raise urllib.error.HTTPError(req.full_url, 400, "bad", {}, io.BytesIO(err.encode()))
        parts = url.path.split("/")
        if url.path.endswith("/user/tokens/verify"):
            return Resp({"success": True, "result": {"status": self.token_status}})
        if url.path.endswith("/dnssec"):
            if self.dnssec is None:
                err = json.dumps({"success": False, "errors": [{"code": 1001, "message": "dnssec read failed"}]})
                raise urllib.error.HTTPError(req.full_url, 500, "bad", {}, io.BytesIO(err.encode()))
            return Resp({"success": True, "result": {"status": self.dnssec}})
        if url.path.endswith("/zones"):
            name = urllib.parse.parse_qs(url.query).get("name", [""])[0]
            return Resp({"success": True, "result": [{"id": "z1" if name == Z else f"z-{name}"}]})
        if method == "GET":
            return Resp({"success": True, "result": list(self.records.values()), "result_info": {"total_pages": 1}})
        if method == "POST":
            self.n += 1
            rec = {"id": f"n{self.n}", **body}
            if "content" not in rec and (extra := readonly_content(rec.get("type"), rec.get("data"))):
                rec["content"] = extra  # Cloudflare returns the read-only content beside the data
            self.records[rec["id"]] = rec
            return Resp({"success": True, "result": rec})
        rid = parts[-1]
        if method == "PATCH":
            self.records[rid].update(body)
            extra = readonly_content(body.get("type") or self.records[rid].get("type"), body.get("data"))
            if extra is not None:
                self.records[rid]["content"] = extra
            return Resp({"success": True, "result": self.records[rid]})
        self.records.pop(rid)
        return Resp({"success": True, "result": {"id": rid}})


def tag(source):
    return f"managed by Stackhull [{source}]"


def setup(rt, mode="auto"):
    """The panel on the domain (traefik on 443), the host's v6 ``A6`` and DNS in ``mode``."""
    with_domain(rt)
    install(rt, "traefik", exposure="domain")
    bind(rt, "traefik", "main", 443)
    rt.host = Host(v6=[A6])
    rt.store.update("dns", {"mode": mode}, actor="operator")
    return rt


def client(zone):
    return CloudflareClient(TOKEN, opener=zone, backoff=0)


def proven(rt, ok=True):
    return type("P", (forward.Prober,), {"inside": lambda self, *a: ok or None})(rt, rt.host)


def go(rt, zone, *, ok=True, fetch=None, **kw):
    return reconcile.run(rt, client=client(zone), prober=proven(rt, ok), fetch=fetch or (lambda url: f"ip={V4}\n"),
                         **kw)  # fmt: skip


def contents(zone, name=PANEL):
    return sorted((r["type"], r["content"]) for r in zone.records.values() if r["name"] == name)


def wire(monkeypatch, rt, zone, *, ok=True):
    """Route every client the code builds itself (API, CLI) to ``zone``: token stored, v4 and the probe faked."""
    from stackhull.api.routers import dns as dns_router
    from stackhull.dns import facts

    rt.secrets.set(TOKEN_SECRET, TOKEN, kind="token")
    make = lambda token: CloudflareClient(token, opener=zone, backoff=0)  # noqa: E731
    monkeypatch.setattr(reconcile, "CloudflareClient", make)
    monkeypatch.setattr(dns_router, "CloudflareClient", make)
    monkeypatch.setattr(facts, "_fetch_trace", lambda url: f"ip={V4}\n")
    monkeypatch.setattr(forward.Prober, "inside", lambda self, *a: ok or None)
