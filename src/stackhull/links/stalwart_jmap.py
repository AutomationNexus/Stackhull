"""Stalwart 1.x management client: JMAP ``x:<Object>/{get,set,query}`` calls.

Notes
-----
Stalwart 0.16 and later drop ``config.toml`` and the REST ``/api/*`` endpoints; settings are JMAP objects
(``urn:stalwart:jmap`` capability, ``POST /jmap/``). Method and object names are taken from the 1.x object
reference pages (``stalw.art/docs/ref/object/{domain,network-listener,certificate,mta-sts,http,system-settings,
account}``): ``x:Domain``, ``x:NetworkListener``, ``x:Certificate``, ``x:Account`` (collections) and
``x:MtaSts``, ``x:Http``, ``x:SystemSettings`` (singletons, id ``singleton``). Shapes the docs do not pin down
are listed here (the ``dnsZoneFile`` text format,
Basic auth on JMAP, an unauthenticated session answering 401).

Every ``set`` helper reads first and sends nothing when the server already matches; it returns a ``JmapPlan``
whose ``changes`` are short, secret-free lines for the job log. Requests go through an injected ``transport``
with the signature of ``hookctx``'s own (``method, url, headers, body, timeout`` -> ``status, headers, body``),
so a hook can hand in its bridge-bound sender and a test the in-process fake; the default speaks plain
``http.client``. No password, ``Authorization`` value or response body ever reaches an exception or a log line.
"""

from __future__ import annotations

import base64
import http.client
import json
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

CORE = "urn:ietf:params:jmap:core"
STALWART = "urn:stalwart:jmap"
SINGLETON = "singleton"
MAX_REDIRECTS = 3
# the forwarded-header answer (both the 0.x migration's answers file and the JMAP Http singleton use it)
FORWARDED_IP_SOURCE = "xForwardedFor"
FORWARDED_HOPS = 1
LISTENERS = {  # name -> (port, protocol, implicitTls, useTls): the six listeners StackHull manages
    "smtp": (25, "smtp", False, True),
    "submissions": (465, "smtp", True, True),
    "submission": (587, "smtp", False, True),
    "imap": (143, "imap", False, True),
    "imaps": (993, "imap", True, True),
    "http": (8080, "http", False, False),
}

Transport = Callable[[str, str, dict[str, str], "bytes | None", float], "tuple[int, list[tuple[str, str]], bytes]"]


class JmapError(Exception):
    """Base of every error this module raises; its text never holds a secret."""


class JmapRefused(JmapError):
    """The server answered 401/403: the credentials (or the account's permissions) are not accepted."""


class JmapUnavailable(JmapError):
    """Transport failure, a 5xx, an unreadable answer, or a server without the Stalwart JMAP capability."""


class JmapMethodError(JmapError):
    """A method-level error: ``type`` and ``description`` as the server gave them (scrubbed)."""

    def __init__(self, type: str, description: str = "") -> None:
        super().__init__(f"{type}: {description}" if description else type)
        self.type, self.description = type, description


@dataclass
class JmapPlan:
    """What a ``set`` helper did (or, for ``apply=False``, would do): ``changes`` are log-safe lines."""

    changes: list[str] = field(default_factory=list)
    ids: dict[str, str] = field(default_factory=dict)  # a created object's id, by the same label as in changes

    @property
    def changed(self) -> bool:
        """True when anything was (or would be) sent."""
        return bool(self.changes)

    def merge(self, other: JmapPlan) -> JmapPlan:
        """Fold ``other`` into this plan and return it."""
        self.changes += other.changes
        self.ids.update(other.ids)
        return self


def as_set(value: Any) -> set[str]:
    """Read a JMAP ``Set<T>`` (``{"a": true}``) as a python set; a list is accepted too."""
    if isinstance(value, Mapping):
        return {k for k, v in value.items() if v}
    return set(value or ())


def to_set(values: Iterable[str]) -> dict[str, bool]:
    """Encode values as a JMAP ``Set<T>`` map."""
    return {v: True for v in sorted(set(values))}


def _default_transport(method: str, url: str, headers: dict[str, str], body: bytes | None,
                       timeout: float) -> tuple[int, list[tuple[str, str]], bytes]:  # fmt: skip
    u = urlsplit(url)
    cls = http.client.HTTPSConnection if u.scheme == "https" else http.client.HTTPConnection
    conn = cls(u.hostname, u.port, timeout=timeout)
    try:  # redirects are never followed here; StalwartJmap follows its own
        conn.request(method, u.path + (f"?{u.query}" if u.query else ""), body=body, headers=headers)
        resp = conn.getresponse()
        return resp.status, resp.getheaders(), resp.read(8 * 1024 * 1024)
    finally:
        conn.close()


class StalwartJmap:
    """One Stalwart server's management API, authenticated as ``user`` (HTTP Basic, unverified on 1.1.1)."""

    def __init__(self, base_url: str, user: str, password: str, *, timeout: float = 15.0,
                 transport: Transport | None = None) -> None:  # fmt: skip
        self.base = base_url.rstrip("/")
        self.timeout = timeout
        self._send = transport or _default_transport
        self._secrets = [s for s in (password, base64.b64encode(f"{user}:{password}".encode()).decode()) if s]
        self._auth = "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()
        self._session: dict[str, Any] | None = None
        self.requests = 0  # HTTP requests sent (tests assert "no set call" through the fake, this is a cheap probe)

    # ---- redaction -------------------------------------------------------------------------------------

    def scrub(self, text: Any) -> str:
        """Return ``text`` with the password and the Basic credential blanked out."""
        out = str(text)
        for s in self._secrets:
            out = out.replace(s, "***")
        return out

    # ---- transport -------------------------------------------------------------------------------------

    def _request(self, method: str, path: str, payload: Any = None) -> Any:
        url = self.base + path
        body = json.dumps(payload).encode() if payload is not None else None
        for _ in range(MAX_REDIRECTS + 1):
            headers = {"Authorization": self._auth, "Accept": "application/json"}
            if body is not None:
                headers["Content-Type"] = "application/json"
            self.requests += 1
            try:
                status, raw, data = self._send(method, url, headers, body, self.timeout)
            except (OSError, http.client.HTTPException) as exc:  # the class only: the text may quote the request
                raise JmapUnavailable(f"stalwart unreachable ({type(exc).__name__})") from None
            hdrs = {k.lower(): v for k, v in raw}
            if status in (301, 302, 303, 307, 308) and hdrs.get("location"):
                loc = urlsplit(hdrs["location"])  # only the path: the public URL is not the bridge address
                url = self.base + loc.path + (f"?{loc.query}" if loc.query else "")
                continue
            break
        else:
            raise JmapUnavailable("stalwart redirected too many times")
        if status in (401, 403):
            raise JmapRefused(f"stalwart refused the credentials (http {status})")
        if status >= 500:
            raise JmapUnavailable(f"stalwart error (http {status})")
        try:
            doc = json.loads(data) if data else {}
        except ValueError:
            raise JmapUnavailable(f"stalwart answered http {status} with unreadable json") from None
        if status >= 400:  # an RFC 7807 problem document: type and detail only
            kind = doc.get("type", f"http {status}") if isinstance(doc, dict) else f"http {status}"
            detail = doc.get("detail", "") if isinstance(doc, dict) else ""
            raise JmapMethodError(self.scrub(kind), self.scrub(detail))
        return doc

    # ---- session ---------------------------------------------------------------------------------------

    def session(self) -> dict[str, Any]:
        """Discover (once) the session at ``/.well-known/jmap`` and check the Stalwart capability."""
        if self._session is None:
            doc = self._request("GET", "/.well-known/jmap")
            caps = doc.get("capabilities") if isinstance(doc, dict) else None
            if not isinstance(caps, dict) or CORE not in caps:
                raise JmapUnavailable("the server did not answer like a JMAP session")
            # 1.1.1 lists it per account (``primaryAccounts`` / ``accountCapabilities``), not in ``capabilities``
            accounts = doc.get("accounts") if isinstance(doc.get("accounts"), dict) else {}
            per_account = any(STALWART in ((a or {}).get("accountCapabilities") or {}) for a in accounts.values())
            if STALWART not in caps and STALWART not in (doc.get("primaryAccounts") or {}) and not per_account:
                raise JmapUnavailable(f"the server lacks the {STALWART} capability (not Stalwart 1.x?)")
            self._session = doc
        return self._session

    def _api_path(self) -> str:
        url = urlsplit(self.session().get("apiUrl") or "/jmap/")
        return (url.path or "/jmap/") + (f"?{url.query}" if url.query else "")

    def call(self, *calls: tuple[str, Mapping[str, Any]]) -> list[dict[str, Any]]:
        """Send one batch of ``(method, args)`` calls; return each call's args, raising on a method error.

        Call ids are ``c0``, ``c1``...; a later call may reference an earlier one with a ``#arg`` result
        reference (RFC 8620 section 3.7).
        """
        doc = self._request("POST", self._api_path(), {
            "using": [CORE, STALWART],
            "methodCalls": [[name, dict(args), f"c{i}"] for i, (name, args) in enumerate(calls)],
        })
        out: list[dict[str, Any]] = []
        responses = doc.get("methodResponses") if isinstance(doc, dict) else None
        if not isinstance(responses, list):
            raise JmapUnavailable("the JMAP answer has no methodResponses")
        for item in responses:
            name, args = item[0], item[1] if len(item) > 1 and isinstance(item[1], dict) else {}
            if name == "error":
                raise JmapMethodError(self.scrub(args.get("type", "error")), self.scrub(args.get("description", "")))
            out.append(args)
        if len(out) != len(calls):
            raise JmapUnavailable("the JMAP answer has the wrong number of responses")
        return out

    # ---- generic object access -------------------------------------------------------------------------

    def get(self, obj: str, ids: list[str] | None = None) -> list[dict[str, Any]]:
        """Return the objects of ``x:<obj>`` (all of them for ``ids=None``, via query + back-reference)."""
        if ids is not None:
            return self.call((f"x:{obj}/get", {"ids": ids}))[0].get("list", [])
        res = self.call((f"x:{obj}/query", {}), (f"x:{obj}/get", {"#ids": {
            "resultOf": "c0", "name": f"x:{obj}/query", "path": "/ids"}}))
        return res[1].get("list", [])

    def singleton(self, obj: str) -> dict[str, Any]:
        """Return a singleton object (``MtaSts``, ``Http``, ``SystemSettings``)."""
        items = self.get(obj, [SINGLETON])
        return items[0] if items else {}

    def _set(self, obj: str, args: dict[str, Any]) -> dict[str, Any]:
        res = self.call((f"x:{obj}/set", args))[0]
        for key in ("notCreated", "notUpdated", "notDestroyed"):
            for err in (res.get(key) or {}).values():
                raise JmapMethodError(self.scrub(err.get("type", key)), self.scrub(err.get("description", "")))
        return res

    def _create(self, obj: str, values: Mapping[str, Any]) -> str:
        res = self._set(obj, {"create": {"new": dict(values)}})
        return str((res.get("created") or {}).get("new", {}).get("id", ""))

    def _plan_update(self, obj: str, oid: str, current: Mapping[str, Any], want: Mapping[str, Any],
                     label: str, plan: JmapPlan, apply: bool) -> None:  # fmt: skip
        diff = {k: v for k, v in want.items() if _norm(current.get(k)) != _norm(v)}
        if not diff:
            return
        plan.changes.append(f"{label}: set {', '.join(sorted(diff))}")
        if apply:
            self._set(obj, {"update": {oid: diff}})

    def update_object(self, obj: str, current: Mapping[str, Any], want: Mapping[str, Any], label: str, *,
                      apply: bool = True) -> JmapPlan:  # fmt: skip
        """Update the fields of one read object that differ from ``want`` (a refused patch raises)."""
        plan = JmapPlan()
        self._plan_update(obj, str(current["id"]), current, want, label, plan, apply)
        return plan

    def set_singleton(self, obj: str, want: Mapping[str, Any], *, label: str | None = None,
                      apply: bool = True) -> JmapPlan:  # fmt: skip
        """Update the fields of a singleton that differ from ``want`` (nothing is sent when none do).

        ``label`` names the plan line when the restart-line convention needs a different word than the object.
        """
        plan = JmapPlan()
        self._plan_update(obj, SINGLETON, self.singleton(obj), want, label or obj, plan, apply)
        return plan

    # ---- Exchange (1.2+, UNVERIFIED shape until a real host proves it) ---------------------------------

    def exchange_readable(self) -> bool | None:
        """Say whether ``x:Exchange`` can be read: True, False when the role forbids it, None when unknown.

        An image without the object (1.1.x), or any other answer, is None: a probe of the role-permission state.
        """
        try:
            self.singleton("Exchange")
        except JmapMethodError as exc:
            return False if exc.type == "forbidden" else None
        return True

    def exchange_state(self) -> bool | None:
        """Return the Exchange service's ``enable`` flag, or None when it cannot be read (forbidden, absent)."""
        try:
            obj = self.singleton("Exchange")
        except JmapMethodError:
            return None
        val = obj.get("enable") if isinstance(obj, dict) else None
        return val if isinstance(val, bool) else None

    def set_exchange(self, enable: bool, *, apply: bool = True) -> JmapPlan:
        """Turn the Exchange (ActiveSync) service on or off; nothing is sent when it already is so."""
        return self.set_singleton("Exchange", {"enable": bool(enable)}, apply=apply)

    # ---- domains ---------------------------------------------------------------------------------------

    def domain(self, name: str) -> dict[str, Any] | None:
        """Return the ``Domain`` named ``name`` (exact match), or None."""
        return next((d for d in self.get("Domain") if d.get("name") == name), None)

    def dns_zone_file(self, name: str) -> str | None:
        """Return the server-built zone file text of a domain (DKIM TXT lines live in it), or None."""
        dom = self.domain(name)
        return None if dom is None else str(dom.get("dnsZoneFile") or "")

    def ensure_domain(self, name: str, *, apply: bool = True) -> JmapPlan:
        """Create the domain when missing; ``plan.ids[name]`` is its id (empty when only planned)."""
        plan, dom = JmapPlan(), self.domain(name)
        if dom is not None:
            plan.ids[name] = str(dom["id"])
            return plan
        plan.changes.append(f"domain {name}: create")
        if apply:
            plan.ids[name] = self._create("Domain", {"name": name})
        return plan

    # ---- MTA-STS, HTTP, default certificate (singletons) -----------------------------------------------

    def set_mta_sts(self, mode: str, mx_hosts: Iterable[str] = (), max_age_ms: int | None = None,
                    *, apply: bool = True) -> JmapPlan:  # fmt: skip
        """Set the ``MtaSts`` singleton: ``mode`` testing/enforce/disable, ``mxHosts`` (empty = system MX)."""
        want: dict[str, Any] = {"mode": mode, "mxHosts": to_set(mx_hosts)}
        if max_age_ms is not None:
            want["maxAge"] = max_age_ms  # a Duration, milliseconds (default 604800000); the unit is unverified
        return self.set_singleton("MtaSts", want, apply=apply)

    def set_http(self, client_ip_source: str = FORWARDED_IP_SOURCE, hops: int = FORWARDED_HOPS, *,
                 apply: bool = True) -> JmapPlan:  # fmt: skip
        """Set ``Http.clientIpSource`` / ``forwardedHops`` (the replacement of ``use-x-forwarded``)."""
        return self.set_singleton("Http", {"clientIpSource": client_ip_source, "forwardedHops": hops}, apply=apply)

    def set_hostname(self, host: str, *, default_domain_id: str | None = None, apply: bool = True) -> JmapPlan:
        """Set ``SystemSettings.defaultHostname``: the server host Stalwart advertises in Autodiscover (EAS).

        The field is ``defaultHostname`` (``hostname`` is rejected as an invalid property); the plan line reads
        ``system settings`` so it joins ``BOUND_AT_START`` and a running server restarts to bind it. A fresh 1.2
        store seeds a placeholder ``defaultDomainId`` that references no ``Domain`` (``p333333333333`` on 1.2.3)
        and validates this singleton's required ``defaultDomainId``, so ``default_domain_id`` rides the same update
        unless the stored value resolves to an existing Domain; a resolving one is never overwritten.
        """
        want: dict[str, Any] = {"defaultHostname": host}
        if default_domain_id is not None:
            current = self.singleton("SystemSettings").get("defaultDomainId")
            if not current or str(current) not in {str(d.get("id")) for d in self.get("Domain")}:
                want["defaultDomainId"] = default_domain_id
        return self.set_singleton("SystemSettings", want, label="system settings", apply=apply)

    # ---- listeners -------------------------------------------------------------------------------------

    def listeners(self) -> dict[str, dict[str, Any]]:
        """Return the ``NetworkListener`` objects by name."""
        return {str(x.get("name")): x for x in self.get("NetworkListener")}

    def set_listener(self, name: str, bind: Iterable[str], protocol: str, *, implicit_tls: bool, use_tls: bool = True,
                     proxy_trusted: Iterable[str] = (), apply: bool = True) -> JmapPlan:  # fmt: skip
        """Create the listener ``name`` or update the fields that differ.

        ``bind`` are ``host:port`` socket addresses; ``proxy_trusted`` fills ``overrideProxyTrustedNetworks``
        (PROXY protocol from those networks only; empty = no PROXY).
        """
        want = {"name": name, "bind": to_set(bind), "protocol": protocol, "implicitTls": implicit_tls,
                "useTls": use_tls, "overrideProxyTrustedNetworks": to_set(proxy_trusted)}  # fmt: skip
        plan, have = JmapPlan(), self.listeners().get(name)
        if have is None:
            plan.changes.append(f"listener {name}: create")
            if apply:
                plan.ids[name] = self._create("NetworkListener", want)
            return plan
        self._plan_update("NetworkListener", str(have["id"]), have, want, f"listener {name}", plan, apply)
        plan.ids[name] = str(have["id"])
        return plan

    # ---- certificates ----------------------------------------------------------------------------------

    def set_certificate(self, cert_path: str, key_path: str, *, make_default: bool = True,
                        apply: bool = True) -> JmapPlan:  # fmt: skip
        """Ensure a ``Certificate`` that reads ``cert_path``/``key_path`` from disk, and make it the default.

        Whether Stalwart re-reads the files on its own is unverified; StackHull restarts the app after a renewal.
        """
        want = {"certificate": {"@type": "File", "filePath": cert_path},
                "privateKey": {"@type": "File", "filePath": key_path}}  # fmt: skip
        plan = JmapPlan()
        have = next((c for c in self.get("Certificate") if _norm(c.get("certificate")) == _norm(want["certificate"])), None)
        if have is None:
            plan.changes.append("certificate: create from file")
            cid = self._create("Certificate", want) if apply else ""
        else:
            cid = str(have["id"])
            if "privateKey" in have:  # the server may hide a secret; compare only what it shows
                self._plan_update("Certificate", cid, have, {"privateKey": want["privateKey"]}, "certificate", plan, apply)
        plan.ids["certificate"] = cid
        if make_default and (cid or not apply):
            current = self.singleton("SystemSettings")
            if not cid or current.get("defaultCertificateId") != cid:
                plan.changes.append("system settings: set defaultCertificateId")
                if apply:
                    self._set("SystemSettings", {"update": {SINGLETON: {"defaultCertificateId": cid}}})
        return plan

    # ---- accounts --------------------------------------------------------------------------------------

    def account(self, name: str, domain_id: str) -> dict[str, Any] | None:
        """Return the account ``name`` of a domain, or None."""
        return next((a for a in self.get("Account") if a.get("name") == name and a.get("domainId") == domain_id), None)

    def ensure_account(self, name: str, domain_id: str, password: str, *, admin: bool = False,
                       apply: bool = True) -> JmapPlan:  # fmt: skip
        """Create the account with ``password`` when missing; an existing account is left alone.

        A stored secret can not be read back to compare, so an existing account is never re-keyed here; call
        ``set_password`` for that.
        """
        label, plan, have = f"account {name}", JmapPlan(), self.account(name, domain_id)
        if have is not None:
            plan.ids[label] = str(have["id"])
            return plan
        plan.changes.append(f"{label}: create{' (admin)' if admin else ''}")
        if apply:
            plan.ids[label] = self._create("Account", {
                "@type": "User", "name": name, "domainId": domain_id,
                "roles": {"@type": "Admin" if admin else "User"},
                "credentials": {"0": {"@type": "Password", "secret": password}},
            })
        return plan

    def set_password(self, account_id: str, password: str, *, apply: bool = True) -> JmapPlan:
        """Replace the account's credentials with one password (always sent: the old secret is unreadable)."""
        plan = JmapPlan([f"account {account_id}: set password"])
        if apply:
            self._set("Account", {"update": {account_id: {"credentials": {"0": {"@type": "Password",
                                                                                   "secret": password}}}}})
        return plan


def _norm(value: Any) -> Any:
    """Compare JMAP values loosely: a Set is a map of true values, an absent field equals an empty one."""
    if isinstance(value, Mapping):
        if value and all(v is True for v in value.values()):
            return frozenset(value)
        return {k: _norm(v) for k, v in value.items()}
    if value is None or value == []:
        return {}
    return value
