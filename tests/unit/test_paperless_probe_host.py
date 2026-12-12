"""Paperless is behind Django's ALLOWED_HOSTS, so StackHull probes it with the one Host it accepts."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from stackhull.apps.manifest import LoginCheck
from stackhull.apps.registry import Registry

HOST = "localhost:8000"  # PAPERLESS_URL's host plus this one; anything else is a 400


def test_the_health_probe_sends_the_host_paperless_accepts():
    m = Registry.load().get("paperless")
    probe = m.health.probe()
    assert probe.path == "/" and probe.expect == (200, "3xx")
    assert probe.host == HOST


def test_the_login_check_sends_it_too():
    m = Registry.load().get("paperless")
    assert m.login_check.host == HOST
    assert m.login_check.location == "/accounts/login/"


def test_a_login_check_host_cannot_be_blank():
    with pytest.raises(ValueError):
        LoginCheck(path="/", expect=(302,), host=" ")


@pytest.mark.parametrize("bad", ["a b", "a\r\nX-Injected: 1", "caf\u00e9.example.com", "tab\there", ""])
def test_the_host_header_is_printable_ascii_without_spaces(bad):
    with pytest.raises(ValidationError):
        LoginCheck(path="/", expect=[200], host=bad)


def test_a_custom_app_cannot_set_the_login_check_host():
    from _custom_helpers import definition

    with pytest.raises(ValidationError, match="Host header"):
        definition(own_login=True, auth="app", login_check={"path": "/", "expect": [200], "host": "localhost"})
