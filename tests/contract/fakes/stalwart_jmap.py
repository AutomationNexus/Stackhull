"""An in-process Stalwart 1.x management API for the contract tests: session + JMAP ``x:<Object>/{get,set,query}``.

Modelled on the 1.x object reference (``x:Domain``, ``x:NetworkListener``, ``x:Certificate``, ``x:Account``
collections; ``x:MtaSts``, ``x:Http``, ``x:SystemSettings`` singletons); NOT captured from the pinned image
(the gate run proves the unverified shapes: ``dnsZoneFile`` text, Basic auth on JMAP). ``writes`` counts every
``/set`` call; ``mode`` injects failures (``"401"``, ``"403"``, ``"5xx"``, ``"method-error"``).

the 1.2 shapes (``x:Exchange`` singleton, the default ``Role`` objects and the per-role permission currency)
are modelled on the upstream 1.2.0 release notes, NOT captured from the image: each is UNVERIFIED until a gate step
proves it. ``admin_roles_current=False`` makes ``x:Exchange/get|set`` answer a method-level ``forbidden`` (what a
1.1.1-made administrator role does); ``user_roles_current`` has no JMAP effect on that probe (it models the user and
group roles the probe cannot see); ``migrate_roles()`` makes all three current; ``pre_exchange`` is a 1.1.1 image.
"""

from __future__ import annotations

import json
from urllib.parse import urlsplit

COLLECTIONS = ("Domain", "NetworkListener", "Certificate", "Account", "Role")
TYPED = ("certificateManagement", "dnsManagement", "dkimManagement")  # Domain fields that are typed objects
SINGLETONS = ("MtaSts", "Http", "SystemSettings", "Exchange")
# 1.2.3's SystemSettings patch surface (registry schema): any other property answers an invalidPatch, which is how
# a wrong field name (e.g. ``hostname`` for ``defaultHostname``) fails on a real server
SYSTEM_SETTINGS_FIELDS = ("defaultHostname", "defaultDomainId", "defaultCertificateId", "maxConnections",
                          "maxBufferedMemory", "proxyTrustedNetworks", "mailExchangers", "services",
                          "providerInfo", "includeSecrets")
ROLE_PERMISSION = "sysMailRule*"  # one of the four families 1.2 adds to the default roles
SECRET_FIELDS = {"Account": ("credentials",)}  # accepted on write, never returned (like a real password)
ZONE_TEMPLATE = (  # a guess at the zone-file text; the real format is unverified
    "{name}. 3600 IN MX 10 mail.{name}.\n"
    "202611e._domainkey.{name}. 3600 IN TXT \"v=DKIM1; k=ed25519; p=FAKEPUBLICKEY\"\n"
)


class FakeStalwartJmap:
    """One Stalwart: state per object type, an admin login, and a failure ``mode``."""

    def __init__(self, user="admin", password="pw", *, public_host="mail.example.com", roles_current=True):
        self.user, self.password, self.public_host = user, password, public_host
        self.data = {k: {} for k in COLLECTIONS}
        self.roles = {"user": roles_current, "group": roles_current, "admin": roles_current}
        self.pre_exchange, self.migrations, self.set_calls = False, 0, {}
        self.data["Role"]["r1"] = {"id": "r1", "name": "User", "enabledPermissions": self._role_permissions()}
        self.single = {
            "MtaSts": {"mode": "testing", "mxHosts": {}, "maxAge": 604800000},
            "Http": {"clientIpSource": "peer", "forwardedHops": 0},
            "SystemSettings": {"defaultCertificateId": None, "proxyTrustedNetworks": {}},
            "Exchange": {"enable": False, "maxRequestSize": 52428800, "maxObjectSize": 262144, "maxDevices": 16,
                         "maxHeartbeat": 3540},  # the heartbeat unit is UNVERIFIED
        }
        self.mode, self.next_id = None, 1
        self.writes, self.requests = 0, []

    # ---- test helpers ----------------------------------------------------------------------------------

    def add(self, obj, **fields):
        """An operator-made object (no write is counted); returns its id."""
        oid = f"a{self.next_id}"
        self.next_id += 1
        self.data[obj][oid] = {**fields, "id": oid}
        return oid

    @property
    def roles_current(self):
        return all(self.roles.values())

    @roles_current.setter
    def roles_current(self, value):
        self.roles = dict.fromkeys(self.roles, bool(value))
        self._sync_role()

    @property
    def admin_roles_current(self):
        return self.roles["admin"]

    @admin_roles_current.setter
    def admin_roles_current(self, value):
        self.roles["admin"] = bool(value)

    @property
    def user_roles_current(self):
        return self.roles["user"]

    @user_roles_current.setter
    def user_roles_current(self, value):
        self.roles["user"] = bool(value)
        self._sync_role()

    def _role_permissions(self):
        return {"sysEmailSend": True, **({ROLE_PERMISSION: True} if self.roles["user"] else {})}

    def _sync_role(self):
        self.data["Role"]["r1"]["enabledPermissions"] = self._role_permissions()

    def migrate_roles(self):
        """What upstream's one-shot ``STALWART_UPDATE_ROLE_PERMISSIONS=true`` start does: all default roles current."""
        self.migrations += 1
        self.roles_current = True

    def named(self, obj, name):
        """Return the stored object of ``obj`` called ``name`` (or None)."""
        return next((o for o in self.data[obj].values() if o.get("name") == name), None)

    # ---- HTTP ------------------------------------------------------------------------------------------

    def transport(self, method, url, headers, body, timeout):
        """The ``StalwartJmap`` transport: the same as ``handle`` with a full URL."""
        u = urlsplit(url)
        return self.handle(method, u.path + (f"?{u.query}" if u.query else ""), headers, body)

    def handle(self, method, path, headers, body):
        import base64

        self.requests.append((method, path))
        route = urlsplit(path).path
        if self.mode == "5xx":
            return self._r(503, {"type": "unavailable", "detail": "pw"})
        if self.mode in ("401", "403"):
            return self._r(int(self.mode), {"type": "forbidden"})
        want = "Basic " + base64.b64encode(f"{self.user}:{self.password}".encode()).decode()
        if headers.get("Authorization") != want:
            return self._r(401, {"type": "about:blank", "detail": "bad login"})
        if method == "GET" and route == "/.well-known/jmap":
            return 307, [("Location", f"https://{self.public_host}/jmap/session")], b""
        if method == "GET" and route == "/jmap/session":
            return self._r(200, {
                # 1.1.1 (proven on the pinned image): the Stalwart capability is per account, not session-wide
                "capabilities": {"urn:ietf:params:jmap:core": {}},
                "apiUrl": f"https://{self.public_host}/jmap/",
                "accounts": {"d333333": {"accountCapabilities": {"urn:stalwart:jmap": {}}, "isPersonal": True}},
                "primaryAccounts": {"urn:stalwart:jmap": "d333333"},
            })
        if method == "POST" and route == "/jmap/":
            doc = json.loads(body)
            if "urn:stalwart:jmap" not in doc.get("using", ()):
                return self._r(400, {"type": "urn:ietf:params:jmap:error:unknownCapability", "detail": "using"})
            return self._r(200, {"methodResponses": self._batch(doc["methodCalls"])})
        return self._r(404, {"type": "notFound"})

    # ---- JMAP ------------------------------------------------------------------------------------------

    def _batch(self, calls):
        out, results = [], {}
        for name, args, cid in calls:
            if self.mode == "method-error":
                out.append(["error", {"type": "forbidden", "description": f"no permission for {self.password}"}, cid])
                continue
            args = self._resolve(args, results)
            obj, _, op = name.removeprefix("x:").partition("/")
            if obj not in self.data and obj not in self.single or op not in ("get", "set", "query"):
                out.append(["error", {"type": "unknownMethod", "description": name}, cid])
                continue
            if obj == "Exchange" and self.pre_exchange:  # a 1.1.1 image has no such object
                out.append(["error", {"type": "unknownMethod", "description": name}, cid])
                continue
            if obj == "Exchange" and not self.admin_roles_current:  # the administrator role lacks sysExchange*
                out.append(["error", {"type": "forbidden", "description": "sysExchangeGet"}, cid])
                continue
            res = getattr(self, "_" + op)(obj, args)
            results[cid] = (name, res)
            out.append([name, res, cid])
        return out

    @staticmethod
    def _resolve(args, results):
        args = dict(args)
        for key in [k for k in args if k.startswith("#")]:
            ref = args.pop(key)
            name, res = results[ref["resultOf"]]
            assert name == ref["name"], "result reference names the wrong method"
            args[key[1:]] = res[ref["path"].lstrip("/")]
        return args

    def _view(self, obj, item):
        return {k: v for k, v in item.items() if k not in SECRET_FIELDS.get(obj, ())}

    def _get(self, obj, args):
        if obj in self.single:
            ids = args.get("ids") or ["singleton"]
            ok = [{"id": "singleton", **self.single[obj]}] if ids == ["singleton"] else []
            return {"list": ok, "notFound": [] if ok else ids}
        items = self.data[obj]
        ids = args.get("ids")
        found = [self._decorate(obj, self._view(obj, items[i])) for i in (ids if ids is not None else items) if i in items]
        return {"list": found, "notFound": [i for i in (ids or []) if i not in items]}

    def _decorate(self, obj, item):
        if obj == "Domain":
            item = {**item, "dnsZoneFile": ZONE_TEMPLATE.format(name=item["name"])}
        return item

    def _query(self, obj, args):
        if obj in self.single:
            return {"ids": ["singleton"]}
        ids = list(self.data[obj])
        text = (args.get("filter") or {}).get("name") or (args.get("filter") or {}).get("text")
        if text:
            ids = [i for i in ids if text in str(self.data[obj][i].get("name", ""))]
        return {"ids": ids, "total": len(ids)}

    def _set(self, obj, args):
        self.writes += 1
        self.set_calls[obj] = self.set_calls.get(obj, 0) + 1
        res = {"created": {}, "updated": {}, "destroyed": [], "notCreated": {}, "notUpdated": {}, "notDestroyed": {}}
        if obj in self.single:
            for key in args.get("create", {}):
                res["notCreated"][key] = {"type": "singleton"}
            for oid, patch in args.get("update", {}).items():
                bad = [k for k in patch if obj == "SystemSettings" and k not in SYSTEM_SETTINGS_FIELDS]
                if oid != "singleton":
                    res["notUpdated"][oid] = {"type": "notFound"}
                elif bad:
                    res["notUpdated"][oid] = {"type": "invalidPatch", "properties": bad}
                else:
                    self.single[obj].update(patch)
                    res["updated"][oid] = None
            return res
        items = self.data[obj]
        for key, value in args.get("create", {}).items():
            err = self._invalid(obj, value)
            if err:
                res["notCreated"][key] = err
                continue
            oid = f"a{self.next_id}"
            self.next_id += 1
            items[oid] = {**value, "id": oid}
            res["created"][key] = {"id": oid}
        for oid, patch in args.get("update", {}).items():
            bad = [k for k in TYPED if obj == "Domain" and k in patch and not isinstance(patch[k], dict)]
            if oid in items and bad:  # 1.1.1 (proven on the pinned image): these take {"@type": ...} objects
                res["notUpdated"][oid] = {"type": "invalidPatch", "properties": bad}
            elif oid in items:
                items[oid].update(patch)
                res["updated"][oid] = None
            else:
                res["notUpdated"][oid] = {"type": "notFound"}
        for oid in args.get("destroy", []):
            if items.pop(oid, None) is None:
                res["notDestroyed"][oid] = {"type": "notFound"}
            else:
                res["destroyed"].append(oid)
        return res

    def _invalid(self, obj, value):
        if obj == "Account" and value.get("domainId") not in self.data["Domain"]:
            return {"type": "invalidProperties", "description": "domainId"}
        if obj in ("Domain", "NetworkListener", "Account") and not value.get("name"):
            return {"type": "invalidProperties", "description": "name"}
        if obj == "NetworkListener" and not value.get("bind"):
            return {"type": "invalidProperties", "description": "bind"}
        return None

    @staticmethod
    def _r(status, payload):
        return status, [("Content-Type", "application/json")], json.dumps(payload).encode()
