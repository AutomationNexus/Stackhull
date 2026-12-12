"""A fresh Stalwart 1.x for the bootstrap tests: only the recovery admin exists, while the helper runs.

While a ``*-bootstrap`` container exists in the fake Docker only the recovery login is accepted; afterwards only
accounts created through JMAP can log in (``cs-admin@<zone>`` with the password it was created with).
"""

from __future__ import annotations

import base64

from fakes.stalwart_jmap import FakeStalwartJmap


class FreshStalwart(FakeStalwartJmap):
    """Recovery admin first, created accounts after; ``helper_requests`` counts calls made while the helper ran."""

    def __init__(self, docker, *, password_env="STALWART_RECOVERY_ADMIN"):
        super().__init__("nobody", "nobody")
        self.docker, self.password_env = docker, password_env
        self.logins: dict[str, str] = {}
        self.helper_requests = 0
        self.main_requests = 0

    def _helper(self):
        return next((c for n, c in self.docker.containers.items() if n.endswith("-bootstrap")), None)

    def _set(self, obj, args):
        before = set(self.data["Account"])
        res = super()._set(obj, args)
        if obj == "Account":
            for oid in set(self.data["Account"]) - before:
                acct = self.data["Account"][oid]
                domain = self.data["Domain"][acct["domainId"]]["name"]
                self.logins[f"{acct['name']}@{domain}"] = acct["credentials"]["0"]["secret"]
        return res

    def handle(self, method, path, headers, body):
        helper = self._helper()
        sent = headers.get("Authorization", "")
        if helper is not None:
            self.helper_requests += 1
            if "STALWART_UPDATE_ROLE_PERMISSIONS=true" in helper.env and not self.roles_current:
                self.migrate_roles()  # upstream migrates the default roles on this start, then serves as usual
            value = next((e.split("=", 1)[1] for e in helper.env if e.startswith(self.password_env + "=")), "")
            self.user, _, self.password = value.partition(":")
        else:
            self.main_requests += 1
            match = next((u for u, p in self.logins.items()
                          if sent == "Basic " + base64.b64encode(f"{u}:{p}".encode()).decode()), None)
            self.user, self.password = (match, self.logins[match]) if match else ("nobody", "nobody")
        return super().handle(method, path, headers, body)
