"""Builders for the API tests: an app over a real runtime and a client per listener."""

from __future__ import annotations

from _cli_helpers import configure
from fastapi.testclient import TestClient

from stackhull.api.app import create_app
from stackhull.core.localtoken import ensure_local_token, read_local_token

LOOPBACK = "http://127.0.0.1:8800"
BRIDGE = "http://172.30.0.1:8800"  # the gateway configure() gives the network
PEER = ("127.0.0.1", 50000)


class Api:
    """An app on a configured runtime; ``client(...)`` makes a client for one listener/peer."""

    def __init__(self, rt) -> None:
        self.rt = rt
        ensure_local_token(rt.paths)
        self.token = read_local_token(rt.paths)
        self.app = create_app(rt)

    def client(self, base=LOOPBACK, peer=PEER, token=True) -> TestClient:
        """``token``: True = the real one, a string = that one, False = none."""
        secret = self.token if token is True else token
        headers = {"Authorization": f"Bearer {secret}"} if secret else {}
        return TestClient(
            self.app, base_url=base, client=peer, headers=headers, raise_server_exceptions=False
        )


def make_api(cli, *, network=True, **build) -> Api:
    """Build a runtime through the ``cli`` fixture; ``network=False`` leaves it unconfigured."""
    rt = cli.build(**build)
    if network:
        configure(rt)
    return Api(rt)


def testclient_transport(tc: TestClient):
    """A LocalClient transport that calls the app in-process (the body arrives whole)."""

    def send(method, path, body, headers, timeout):
        r = tc.request(method, path, content=body, headers=dict(headers))
        return r.status_code, r.content.splitlines(keepends=True)

    return send
