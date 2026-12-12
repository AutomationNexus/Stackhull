"""A minimal Cloudflare DNS client over urllib (no new dependency). Never logs or reprs the token."""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from stackhull.certs.lego import TOKEN_SECRET  # the secret this client's token is read from
from stackhull.dns.model import Record, comment_for, fqdn, normalize_content, parse_comment
from stackhull.core import naming

__all__ = ["API_BASE", "TOKEN_SECRET", "CloudflareClient", "CloudflareError", "LiveRecord"]

API_BASE = "https://api.cloudflare.com/client/v4"
_PROXIABLE = ("A", "AAAA", "CNAME")
_PAGE = 100
_RETRY_STATUS = (429, 500, 502, 503, 504)
_STRUCTURED = ("SRV", "CAA", "TLSA")
MAX_BODY = 8 * 1024 * 1024  # one page of 100 records is far below this; more is not Cloudflare


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Follow no redirect: the API never redirects, and a hop would carry the token elsewhere."""

    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None  # urllib then raises the 3xx as an HTTPError, which ``_once`` refuses


_OPENER = urllib.request.build_opener(_NoRedirect)


class CloudflareError(Exception):
    """A Cloudflare API failure; carries CF's own message, never headers or the request body."""

    def __init__(self, status: int, code: int | None, message: str) -> None:
        super().__init__(f"cloudflare {status} (code {code}): {message}")
        self.status, self.code, self.message = status, code, message


@dataclass(frozen=True)
class LiveRecord:
    """A live record with its Cloudflare id and raw comment."""

    record: Record
    id: str
    comment: str | None


def to_payload(record: Record, *, proxied: bool | None = None, create: bool = False) -> dict[str, Any]:
    """Build the Cloudflare JSON body: the owner comment always, a proxied state only where one is known.

    A create never proxies (StackHull publishes DNS-only records). An update carries the live ``proxied``
    value when it is known, so a TTL or comment drift never silently turns the orange cloud off; with no
    known value the key is omitted, which leaves the record's current state alone.
    """
    body: dict[str, Any] = {
        "type": record.type, "name": record.name, "ttl": record.ttl, "comment": comment_for(record),
    }
    if record.type in _STRUCTURED and record.data is not None:
        body["data"] = record.data
    else:
        body["content"] = record.content
    if record.type == "MX" and record.priority is not None:
        body["priority"] = record.priority
    if record.type in _PROXIABLE:
        if create:
            body["proxied"] = False
        elif proxied is not None:
            body["proxied"] = proxied
    return body


def _from_data(type_: str, data: Any) -> tuple[str, dict[str, Any]] | None:
    """Return ``(content, data)`` rebuilt from an SRV, CAA or TLSA ``data`` object, or ``None``.

    The structured fields are the truth: the content text follows them, so a diff never depends on how
    Cloudflare formats the content of these types. Cloudflare's own SRV ``content`` also carries the
    priority and is rebuilt here in the same ``"<priority> <weight> <port> <target>"`` form.
    """
    if not isinstance(data, dict):
        return None
    try:
        if type_ == "SRV":
            p, w, port = int(data["priority"]), int(data["weight"]), int(data["port"])
            target = str(data["target"]).strip().lower().rstrip(".")
            return f"{p} {w} {port} {target}", {"priority": p, "weight": w, "port": port, "target": target}
        if type_ == "CAA":
            flags, tag, value = int(data["flags"]), str(data["tag"]).lower(), str(data["value"])
            return f'{flags} {tag} "{value}"', {"flags": flags, "tag": tag, "value": value}
        if type_ == "TLSA":
            u, s, m = int(data["usage"]), int(data["selector"]), int(data["matching_type"])
            cert = str(data["certificate"]).strip().lower()
            return f"{u} {s} {m} {cert}", {"usage": u, "selector": s, "matching_type": m, "certificate": cert}
    except (KeyError, TypeError, ValueError):
        return None
    return None


def from_json(item: dict[str, Any]) -> LiveRecord:
    """Convert a Cloudflare record object to a ``LiveRecord``; the owner follows the comment."""
    type_ = item["type"]
    comment = item.get("comment")
    src = parse_comment(comment)
    content, data = item.get("content") or "", (item.get("data") or None) if type_ in _STRUCTURED else None
    if (rebuilt := _from_data(type_, data)) is not None:
        content, data = rebuilt
    proxied = item.get("proxied")
    rec = Record(
        type=type_, name=fqdn(item["name"]),
        content=normalize_content(type_, content),
        ttl=int(item.get("ttl") or 1), priority=item.get("priority"),
        data=data, proxied=bool(proxied) if type_ in _PROXIABLE and proxied is not None else None,
        owner=naming.DNS_OWNER if src else "foreign", source=src or f"foreign:{item.get('id', '')}",
    )
    return LiveRecord(record=rec, id=item["id"], comment=comment)


def _capped(resp: Any) -> bytes:
    """Read a reply body, refusing one over ``MAX_BODY``."""
    body = resp.read(MAX_BODY + 1)
    if len(body) > MAX_BODY:
        raise CloudflareError(0, None, "reply too large")
    return body


class CloudflareClient:
    """Zone and record calls against the Cloudflare v4 API; the opener is injectable."""

    def __init__(
        self, token: str, *, base: str = API_BASE,
        opener: Callable[..., Any] | None = None, timeout: float = 20, backoff: float = 1.0,
    ) -> None:
        self._token = token
        self._base = base.rstrip("/")
        self._open = opener or _OPENER.open
        self._timeout = timeout
        self._backoff = backoff

    def __repr__(self) -> str:
        """Mask the token."""
        return "CloudflareClient(token=***)"

    def _call(self, method: str, path: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
        req = urllib.request.Request(  # nosec B310 - fixed https base
            self._base + path, method=method,
            data=None if body is None else json.dumps(body).encode(),
            headers={"Authorization": f"Bearer {self._token}", "Content-Type": "application/json"},
        )
        status, payload = self._once(req)
        # a POST is retried only on 429 (not processed); after a 5xx it may have landed, and a retry
        # would create a duplicate record
        if status == 429 or (status in _RETRY_STATUS and method != "POST"):
            time.sleep(self._backoff)
            status, payload = self._once(req)
        if status >= 400 or not payload.get("success", True):
            errs = payload.get("errors") or [{}]
            raise CloudflareError(
                status, errs[0].get("code"), str(errs[0].get("message") or "request failed")
            )
        return payload

    def _once(self, req: urllib.request.Request) -> tuple[int, dict[str, Any]]:
        try:
            with self._open(req, timeout=self._timeout) as resp:
                status = int(getattr(resp, "status", 200))
                if 300 <= status < 400:
                    raise CloudflareError(status, None, "redirect refused")
                return status, json.loads(_capped(resp) or b"{}")
        except urllib.error.HTTPError as exc:
            if 300 <= exc.code < 400:
                raise CloudflareError(exc.code, None, "redirect refused") from None
            try:
                return exc.code, json.loads(_capped(exc) or b"{}")
            except ValueError:
                return exc.code, {}
        except (urllib.error.URLError, OSError, ValueError) as exc:
            raise CloudflareError(0, None, f"transport error: {type(exc).__name__}") from None

    def verify_token(self) -> dict[str, Any]:
        """Return the token verify result."""
        return self._call("GET", "/user/tokens/verify").get("result") or {}

    def zone_id(self, name: str) -> str | None:
        """Return the zone id for a name, or ``None``."""
        q = urllib.parse.urlencode({"name": fqdn(name)})
        result = self._call("GET", f"/zones?{q}").get("result") or []
        return result[0]["id"] if result else None

    def list_records(self, zone_id: str) -> list[LiveRecord]:
        """Return every record of the zone, all pages."""
        out: list[LiveRecord] = []
        page = 1
        while True:
            payload = self._call("GET", f"/zones/{zone_id}/dns_records?per_page={_PAGE}&page={page}")
            out.extend(from_json(i) for i in payload.get("result") or [])
            total = int((payload.get("result_info") or {}).get("total_pages") or 1)
            if page >= total:
                return out
            page += 1

    def create(self, zone_id: str, record: Record) -> LiveRecord:
        """Create a record with the owner comment; StackHull records are DNS-only (never proxied)."""
        return from_json(self._call("POST", f"/zones/{zone_id}/dns_records",
                                    to_payload(record, create=True))["result"])  # fmt: skip

    def update(self, zone_id: str, record_id: str, record: Record, *, tag: bool = True,
               proxied: bool | None = None) -> LiveRecord:  # fmt: skip
        """PATCH a record in place; ``tag=False`` leaves its comment as it is (a foreign record stays foreign).

        ``proxied`` is the live value: when known it is sent back unchanged, so an update never silently
        turns Cloudflare proxying off.
        """
        path = f"/zones/{zone_id}/dns_records/{record_id}"
        body = to_payload(record, proxied=proxied)
        if not tag:
            body.pop("comment")
        return from_json(self._call("PATCH", path, body)["result"])

    def set_comment(self, zone_id: str, record_id: str, comment: str) -> LiveRecord:
        """PATCH only the record's comment; every other field is left exactly as Cloudflare has it."""
        path = f"/zones/{zone_id}/dns_records/{record_id}"
        return from_json(self._call("PATCH", path, {"comment": comment})["result"])

    def delete(self, zone_id: str, record_id: str) -> None:
        """Delete a record."""
        self._call("DELETE", f"/zones/{zone_id}/dns_records/{record_id}")

    def dnssec_status(self, zone_id: str) -> str | None:
        """Return the zone's DNSSEC status text."""
        return (self._call("GET", f"/zones/{zone_id}/dnssec").get("result") or {}).get("status")
