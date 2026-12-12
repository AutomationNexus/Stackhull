"""Stalwart's numbered-array keys (``key.0000``) and its v1 certificate default."""

from __future__ import annotations

import tomllib

import pytest

from stackhull.apps.stalwart import hooks
from stackhull.links.formats import toml_del, toml_get, toml_set

V4, V6 = "172.30.0.0/24", "2001:db8:30::/64"
# A v1 Stalwart etc/config.toml in exactly its own form: flat, sorted dotted keys, no [table] headers.
V1_CONFIG = """\
authentication.fallback-admin.secret = "$6$v1example$notarealhash"
authentication.fallback-admin.user = "admin"
certificate.traefik.cert = "%{file:/data/certs/example.com/cert.pem}%"
certificate.traefik.default = true
certificate.traefik.private-key = "%{file:/data/certs/example.com/key.pem}%"
config.local-keys.0000 = "store.*"
config.local-keys.0001 = "server.*"
server.hostname = "mail.example.com"
server.http.use-x-forwarded = true
server.listener.imaptls.bind = "[::]:993"
server.listener.imaptls.protocol = "imap"
server.listener.imaptls.proxy.override = true
server.listener.imaptls.proxy.trusted-networks.0000 = "2001:db8:1:2::/80"
server.listener.smtp.bind = "[::]:25"
server.listener.smtp.protocol = "smtp"
server.listener.smtp.proxy.override = true
server.listener.smtp.proxy.trusted-networks.0000 = "2001:db8:1:2::/80"
server.listener.submissions.bind = "[::]:465"
server.listener.submissions.protocol = "smtp"
server.listener.submissions.proxy.override = true
server.listener.submissions.proxy.trusted-networks.0000 = "2001:db8:1:2::/80"
server.listener.submissions.proxy.trusted-networks.0001 = "10.0.0.0/8"
"""


# -- formats.py: the numbered form


def test_a_numbered_table_reads_as_a_list_in_index_order():
    text = 'k.0001 = "b"\nk.0000 = "a"\nk.0010 = "c"\n'
    assert toml_get(text, "k") == ["a", "b", "c"]
    assert toml_get(text, "k.0001") == "b"
    assert toml_get('k.a = "x"\n', "k") == {"a": "x"}  # a named table stays a dict


def test_setting_a_list_over_the_numbered_form_keeps_that_form():
    text = 'a = 1\nk.0000 = "x"\nk.0001 = "y"\nz = 2\n'
    out = toml_set(text, "k", ["p", "q", "r"])
    assert out == 'a = 1\nk.0000 = "p"\nk.0001 = "q"\nk.0002 = "r"\nz = 2\n'
    assert toml_set(out, "k", ["p", "q", "r"]) == out
    assert toml_set(text, "k", ["x", "y"]) == text  # already equal: untouched


def test_a_scalar_over_a_sub_table_and_a_sub_key_over_a_scalar_replace_cleanly():
    out = toml_set('k.0000 = "x"\nk.a = "y"\n', "k", "flat")
    assert out == 'k = "flat"\n' and tomllib.loads(out) == {"k": "flat"}
    out = toml_set('k = "flat"\nm = true\n', "k.sub", "v")
    assert tomllib.loads(out) == {"k": {"sub": "v"}, "m": True} and out.startswith('k.sub = "v"\n')


def test_the_numbered_form_inside_a_table_keeps_its_relative_keys():
    text = '[server.proxy]\nnets.0000 = "x"\n\n[other]\nq = 1\n'
    out = toml_set(text, "server.proxy.nets", ["a", "b"])
    assert out == '[server.proxy]\nnets.0000 = "a"\nnets.0001 = "b"\n\n[other]\nq = 1\n'


def test_a_key_that_is_a_table_header_fails_closed():
    with pytest.raises(ValueError, match="table"):
        toml_set('[k]\na = 1\n', "k", "x")
    with pytest.raises(ValueError, match="table"):
        toml_del('[k.sub]\na = 1\n', "k")


def test_toml_del_removes_the_numbered_children():
    text = 'k.0000 = "x"\nk.0001 = "y"\nkeep = 1\n'
    assert toml_del(text, "k") == "keep = 1\n"
    assert toml_del("keep = 1\n", "k") == "keep = 1\n"


def test_an_inline_table_ancestor_still_fails_closed():
    with pytest.raises(ValueError):
        toml_set("a = { b = 1, c = 2 }\n", "a.b", "x")


# -- Stalwart's ``_managed`` on the real v1 file


def defaults(doc):
    return sorted(i for i, c in doc["certificate"].items() if c.get("default") is True)


@pytest.mark.parametrize("certs", [True, False])
def test_managed_on_the_v1_config_parses_and_is_idempotent(certs):
    out = hooks._managed(V1_CONFIG, [V4, V6], certs)
    doc = tomllib.loads(out)
    for listener in hooks.PROXY_LISTENERS:
        assert toml_get(out, f"server.listener.{listener}.proxy.trusted-networks") == [V4, V6]
        assert f"server.listener.{listener}.proxy.trusted-networks.0000 = \"{V4}\"" in out
        assert f"server.listener.{listener}.proxy.trusted-networks = " not in out
    assert "2001:db8:1:2::/80" not in out and "10.0.0.0/8" not in out
    assert doc["authentication"]["fallback-admin"]["secret"] == "%{env:CS_FALLBACK_ADMIN_HASH}%"
    assert doc["config"]["local-keys"] == {"0000": "store.*", "0001": "server.*"}  # untouched
    assert hooks._managed(out, [V4, V6], certs) == out
    if certs:
        assert defaults(doc) == ["cs"] and "cert" in doc["certificate"]["traefik"]
    else:
        assert defaults(doc) == ["traefik"] and "cs" not in doc["certificate"]


def test_adopt_notes_name_the_removed_default_and_the_replaced_secret():
    files = type("F", (), {"read": lambda self, root, rel: V1_CONFIG.encode()})()
    settings = type("S", (), {"domain": "", "mta_sts_mode": "testing"})()
    ctx = type("C", (), {"files": files, "settings": settings})()
    notes = hooks.adopt(ctx, None).notes
    assert any("certificate.traefik.default is removed" in n for n in notes)
    assert any("fallback-admin.secret is replaced" in n for n in notes)
