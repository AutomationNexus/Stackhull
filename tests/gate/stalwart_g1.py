#!/usr/bin/env python3
"""Stalwart 1.x management reads/writes over JMAP for the gate scripts: standalone, stdlib only.

The generation-1 equivalent of the 0.15 ``/api/principal`` and ``config.toml`` reads in ``m4_gate.sh``. The admin
password is read from a 0600 file (never argv, never printed); every answer is a short line without a secret.

    stalwart_g1.py --url http://BRIDGE_ADDRESS:8080 --user cs-admin@example.com --pwfile FILE OP [ARGS]

OP: ``session`` (prints OK or NO), ``listeners`` (the names, one per line), ``dkim DOMAIN`` (the selectors of the
domain's zone file), ``accounts`` (the account names, local part only), ``account-create NAME DOMAIN PWFILE``,
``account-delete NAME DOMAIN``, ``exchange`` (prints ``enable true|false``, ``unreadable`` for a JMAP method error or an empty answer, or
``NO <class>`` for a transport error or a 401). Exit code 0 on success, 1 on a refusal or a transport failure.
"""

from __future__ import annotations

import argparse
import base64
import http.client
import json
import re
import sys
from urllib.parse import urlsplit

CORE, STALWART = "urn:ietf:params:jmap:core", "urn:stalwart:jmap"
DOMAINKEY = re.compile(r"(?m)^\s*([A-Za-z0-9_-]+)\._domainkey\b")


class MethodError(OSError):
    """A JMAP method-level error (the request itself was served)."""


class Client:
    """One Basic-auth JMAP client against the bridge address of the 1.x container."""

    def __init__(self, url: str, user: str, password: str) -> None:
        self.url = urlsplit(url)
        self.auth = "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()

    def request(self, method: str, path: str, payload: object = None) -> dict:
        """Send one request; raise ``OSError`` for anything but a 2xx answer (the text never holds the request)."""
        conn = http.client.HTTPConnection(self.url.hostname, self.url.port or 80, timeout=20)
        try:
            body = None if payload is None else json.dumps(payload).encode()
            hdrs = {"Authorization": self.auth, "Accept": "application/json"}
            if body is not None:
                hdrs["Content-Type"] = "application/json"
            conn.request(method, path, body, hdrs)
            resp = conn.getresponse()
            data = resp.read()
            if resp.status in (301, 302, 303, 307, 308) and resp.getheader("location"):
                return self.request(method, urlsplit(resp.getheader("location")).path, payload)
            if not 200 <= resp.status < 300:
                raise OSError(f"http {resp.status}")
            return json.loads(data) if data else {}
        finally:
            conn.close()

    def call(self, *calls: tuple[str, dict]) -> list[dict]:
        """Send one JMAP batch and return each response's arguments; a method error raises ``OSError``."""
        doc = self.request("POST", "/jmap/", {
            "using": [CORE, STALWART],
            "methodCalls": [[n, a, f"c{i}"] for i, (n, a) in enumerate(calls)],
        })
        out = []
        for item in doc.get("methodResponses", []):
            if item[0] == "error":
                raise MethodError(str(item[1].get("type", "error")))
            out.append(item[1])
        return out

    def objects(self, kind: str) -> list[dict]:
        """Return every ``x:<kind>`` object."""
        res = self.call((f"x:{kind}/query", {}),
                        (f"x:{kind}/get", {"#ids": {"resultOf": "c0", "name": f"x:{kind}/query", "path": "/ids"}}))
        return res[1].get("list", [])


def main(argv: list[str]) -> int:
    """Run one op; print its answer; return the exit code."""
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", required=True)
    ap.add_argument("--user", required=True)
    ap.add_argument("--pwfile", required=True)
    ap.add_argument("op")
    ap.add_argument("args", nargs="*")
    a = ap.parse_args(argv)
    with open(a.pwfile, encoding="utf-8") as fh:
        c = Client(a.url, a.user, fh.read().strip())
    try:
        if a.op == "session":
            doc = c.request("GET", "/.well-known/jmap")
            print("OK" if STALWART in (doc.get("primaryAccounts") or {}) or STALWART in doc.get("capabilities", {}) else "NO")
        elif a.op == "listeners":
            print("\n".join(sorted(str(x.get("name")) for x in c.objects("NetworkListener"))))
        elif a.op == "exchange":  # the 348b shape (links/stalwart_jmap.py exchange_state): x:Exchange/get on the singleton
            try:
                got = c.call(("x:Exchange/get", {"ids": ["singleton"]}))
                items = got[0].get("list", []) if got else []
            except MethodError:  # forbidden or absent: the same "cannot read" the CS side maps to None
                items = []  # transport errors and a 401 are NOT swallowed: they print "NO <class>" below
            val = items[0].get("enable") if items and isinstance(items[0], dict) else None
            print(f"enable {str(val).lower()}" if isinstance(val, bool) else "unreadable")
            return 0 if isinstance(val, bool) else 1
        elif a.op == "accounts":
            print("\n".join(sorted(str(x.get("name")).split("@")[0] for x in c.objects("Account"))))
        elif a.op == "dkim":
            dom = next((d for d in c.objects("Domain") if d.get("name") == a.args[0]), None)
            print("\n".join(sorted(set(DOMAINKEY.findall(str((dom or {}).get("dnsZoneFile") or ""))))))
        elif a.op == "account-create":
            name, domain, pwfile = a.args
            dom = next((d for d in c.objects("Domain") if d.get("name") == domain), None)
            if dom is None:
                dom_id = c.call(("x:Domain/set", {"create": {"new": {"name": domain}}}))[0]["created"]["new"]["id"]
            else:
                dom_id = dom["id"]
            with open(pwfile, encoding="utf-8") as fh:
                secret = fh.read().strip()
            res = c.call(("x:Account/set", {"create": {"new": {
                "@type": "User", "name": name, "domainId": dom_id, "roles": {"@type": "User"},
                "credentials": {"0": {"@type": "Password", "secret": secret}}}}}))[0]
            if res.get("notCreated"):
                print("NO")
                return 1
            print("OK")
        elif a.op == "account-delete":
            name, domain = a.args
            dom = next((d for d in c.objects("Domain") if d.get("name") == domain), None)
            acc = next((x for x in c.objects("Account")
                        if x.get("name") == name and dom and x.get("domainId") == dom["id"]), None)
            if acc is not None:
                c.call(("x:Account/set", {"destroy": [acc["id"]]}))
            print("OK")
        else:
            print(f"unknown op {a.op}", file=sys.stderr)
            return 2
    except (OSError, KeyError, ValueError) as exc:  # the class only: the text may quote the request
        print(f"NO {type(exc).__name__}")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
