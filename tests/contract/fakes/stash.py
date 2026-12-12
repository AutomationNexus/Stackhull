"""An in-process Stash for the contract tests: ``POST /graphql`` with ``systemStatus`` and ``setup``.

Modelled on Stash v0.31.1's GraphQL schema (``systemStatus.status`` is SETUP until ``setup`` runs, which then writes
``config.yml``; v0.32.0 adds ``initialUsername`` / ``initialPassword`` to the input); NOT captured from the
pinned image. ``setups`` holds every setup input received.
"""

from __future__ import annotations

import json

import yaml


class FakeStash:
    """One Stash: ``configured`` flips on setup, and the config file is written under ``cfg_dir``."""

    OWN_HASH = "$2a$04$stashownsaltstashownsaltOwnHashOwnHashOwnHashOwnHashO"  # what Stash makes of the sent password

    def __init__(self, cfg_file, configured=False, fail_setup=False):
        self.cfg_file, self.configured, self.fail_setup = cfg_file, configured, fail_setup
        self.setups, self.requests = [], []

    def handle(self, method, path, headers, body):
        self.requests.append((method, path))
        if method != "POST" or path != "/graphql":
            return self._r(404, {})
        if self.cfg_file.is_file() and (yaml.safe_load(self.cfg_file.read_text(encoding="utf-8")) or {}).get("password"):
            return self._r(401, {})  # a login is set: Stash's API refuses an unauthenticated request
        req = json.loads(body)
        q = req["query"]
        if "systemStatus" in q:
            return self._r(200, {"data": {"systemStatus": {"status": "OK" if self.configured else "SETUP"}}})
        if "setup(" in q:
            if self.fail_setup or self.configured:
                return self._r(200, {"errors": [{"message": "refused"}], "data": None})
            inp = req["variables"]["input"]
            self.setups.append(inp)
            self.configured = True
            self.cfg_file.parent.mkdir(parents=True, exist_ok=True)
            cfg = {"host": "0.0.0.0", "port": 9999, "stashes": inp["stashes"]}
            if inp.get("initialUsername") and inp.get("initialPassword"):  # Manager.Setup: SetString + SetPassword
                cfg.update(username=inp["initialUsername"], password=self.OWN_HASH)  # its own bcrypt, not StackHull's
            self.cfg_file.write_text(yaml.safe_dump(cfg), encoding="utf-8")
            return self._r(200, {"data": {"setup": True}})
        return self._r(400, {})

    @staticmethod
    def _r(status, payload):
        return status, [("Content-Type", "application/json")], json.dumps(payload).encode()
