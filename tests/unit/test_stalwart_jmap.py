"""The Stalwart 1.x JMAP client against the in-process fake."""

from __future__ import annotations

import base64
import logging
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent / "contract"))
from fakes.stalwart_jmap import FakeStalwartJmap  # noqa: E402

from stackhull.links.stalwart_jmap import (  # noqa: E402
    JmapMethodError,
    JmapPlan,
    JmapRefused,
    JmapUnavailable,
    StalwartJmap,
)

PW = "s3cr3t-pw-value"


def make(fake=None, password=PW):
    fake = fake or FakeStalwartJmap("admin", PW)
    return fake, StalwartJmap("http://stalwart.invalid:8080", "admin", password, transport=fake.transport)


def test_session_discovery_follows_the_redirect_and_uses_the_api_path():
    fake, jmap = make()
    assert jmap.session()["primaryAccounts"]["urn:stalwart:jmap"]
    jmap.domain("example.com")
    assert ("GET", "/jmap/session") in fake.requests and ("POST", "/jmap/") in fake.requests
    n = len(fake.requests)
    jmap.session()
    assert len(fake.requests) == n  # cached


def test_a_server_without_the_stalwart_capability_is_unavailable():
    fake, jmap = make()
    fake.handle = lambda m, p, h, b: (200, [], b'{"capabilities": {"urn:ietf:params:jmap:core": {}}}')
    with pytest.raises(JmapUnavailable, match="capability"):
        jmap.session()


@pytest.mark.parametrize("where", ["capabilities", "primaryAccounts", "accountCapabilities"])
def test_the_stalwart_capability_is_found_session_wide_or_per_account(where):
    """1.1.1 lists ``urn:stalwart:jmap`` only per account (proven on the pinned image, on a clone run)."""
    fake, jmap = make()
    doc = {"capabilities": {"urn:ietf:params:jmap:core": {}}, "accounts": {}, "primaryAccounts": {}}
    if where == "capabilities":
        doc["capabilities"]["urn:stalwart:jmap"] = {}
    elif where == "primaryAccounts":
        doc["primaryAccounts"]["urn:stalwart:jmap"] = "d1"
    else:
        doc["accounts"]["d1"] = {"accountCapabilities": {"urn:stalwart:jmap": {}}}
    fake.handle = lambda m, p, h, b: (200, [], __import__("json").dumps(doc).encode())
    assert jmap.session() == doc


def test_a_refused_domain_patch_raises_instead_of_passing_silently():
    fake, jmap = make()
    fake.add("Domain", name="example.com")
    dom = jmap.domain("example.com")
    with pytest.raises(JmapMethodError, match="invalidPatch"):
        jmap.update_object("Domain", dom, {"certificateManagement": "Manual"}, "domain example.com")
    plan = jmap.update_object("Domain", dom, {"certificateManagement": {"@type": "Manual"}}, "domain example.com")
    assert plan.changes == ["domain example.com: set certificateManagement"]
    again = jmap.update_object("Domain", jmap.domain("example.com"), {"certificateManagement": {"@type": "Manual"}}, "d")
    assert not again.changed


def test_domain_read_returns_the_zone_file_with_the_dkim_line():
    fake, jmap = make()
    fake.add("Domain", name="example.com")
    assert "_domainkey.example.com." in jmap.dns_zone_file("example.com")
    assert jmap.dns_zone_file("other.example.com") is None


def _converge(jmap, did):
    plan = jmap.ensure_domain("example.com")
    plan.merge(jmap.set_mta_sts("enforce", ["mail.example.com"], 604800000))
    plan.merge(jmap.set_http())
    plan.merge(jmap.set_hostname("mail.example.com"))
    plan.merge(jmap.set_listener("smtp", ["[::]:25"], "smtp", implicit_tls=False, proxy_trusted=["10.0.0.0/8"]))
    plan.merge(jmap.set_listener("imaps", ["[::]:993"], "imap", implicit_tls=True))
    plan.merge(jmap.set_certificate("/opt/certs/current/fullchain.pem", "/opt/certs/current/privkey.pem"))
    plan.merge(jmap.ensure_account("alice", did, PW))
    return plan


def test_set_helpers_are_idempotent_second_run_sends_no_set_call():
    fake, jmap = make()
    did = jmap.ensure_domain("example.com").ids["example.com"]
    first = _converge(jmap, did)
    assert first.changed and "listener smtp: create" in first.changes
    writes = fake.writes
    second = _converge(jmap, did)
    assert isinstance(second, JmapPlan) and second.changes == []
    assert fake.writes == writes  # no /set call at all
    assert fake.single["MtaSts"]["mode"] == "enforce" and fake.single["Http"]["forwardedHops"] == 1
    assert fake.single["SystemSettings"]["defaultHostname"] == "mail.example.com"
    cert = next(iter(fake.data["Certificate"].values()))
    assert fake.single["SystemSettings"]["defaultCertificateId"] == cert["id"]
    assert cert["certificate"] == {"@type": "File", "filePath": "/opt/certs/current/fullchain.pem"}


def test_set_hostname_replaces_an_unresolved_placeholder_default_domain():
    # Seen on a real host: a fresh 1.2.3 store seeds a placeholder id that references no Domain
    fake, jmap = make()
    did = jmap.ensure_domain("example.com").ids["example.com"]
    fake.single["SystemSettings"]["defaultDomainId"] = "p333333333333"
    plan = jmap.set_hostname("mail.example.com", default_domain_id=did)
    assert fake.set_calls["SystemSettings"] == 1  # one update carrying both keys
    assert fake.single["SystemSettings"]["defaultHostname"] == "mail.example.com"
    assert fake.single["SystemSettings"]["defaultDomainId"] == did
    assert plan.changes == ["system settings: set defaultDomainId, defaultHostname"]


@pytest.mark.parametrize("current", [None, ""])
def test_set_hostname_adds_the_default_domain_when_the_store_has_none(current):
    fake, jmap = make()
    did = jmap.ensure_domain("example.com").ids["example.com"]
    if current is None:
        assert "defaultDomainId" not in fake.single["SystemSettings"]  # the field is absent
    else:
        fake.single["SystemSettings"]["defaultDomainId"] = current
    plan = jmap.set_hostname("mail.example.com", default_domain_id=did)
    assert fake.set_calls["SystemSettings"] == 1  # one update carrying both keys
    assert fake.single["SystemSettings"]["defaultHostname"] == "mail.example.com"
    assert fake.single["SystemSettings"]["defaultDomainId"] == did
    assert plan.changes == ["system settings: set defaultDomainId, defaultHostname"]


def test_set_hostname_leaves_an_existing_default_domain_alone():
    fake, jmap = make()
    did = jmap.ensure_domain("example.com").ids["example.com"]
    other = fake.add("Domain", name="other.example.com")  # a real Domain: the stored value resolves
    fake.single["SystemSettings"]["defaultDomainId"] = other
    plan = jmap.set_hostname("mail.example.com", default_domain_id=did)
    assert fake.single["SystemSettings"]["defaultDomainId"] == other  # never overwritten
    assert fake.single["SystemSettings"]["defaultHostname"] == "mail.example.com"
    assert plan.changes == ["system settings: set defaultHostname"]


def test_a_changed_field_sends_only_that_update_and_a_dry_run_sends_nothing():
    fake, jmap = make()
    jmap.set_listener("smtp", ["[::]:25"], "smtp", implicit_tls=False)
    writes = fake.writes
    plan = jmap.set_listener("smtp", ["[::]:25"], "smtp", implicit_tls=False, proxy_trusted=["10.0.0.0/8"], apply=False)
    assert plan.changes == ["listener smtp: set overrideProxyTrustedNetworks"] and fake.writes == writes
    jmap.set_listener("smtp", ["[::]:25"], "smtp", implicit_tls=False, proxy_trusted=["10.0.0.0/8"])
    assert fake.writes == writes + 1
    assert next(iter(fake.data["NetworkListener"].values()))["overrideProxyTrustedNetworks"] == {"10.0.0.0/8": True}


def test_accounts_create_set_password_and_never_read_the_secret_back():
    fake, jmap = make()
    did = jmap.ensure_domain("example.com").ids["example.com"]
    plan = jmap.ensure_account("cs-admin", did, "pw-one", admin=True)
    assert plan.changes == ["account cs-admin: create (admin)"]
    acc = jmap.account("cs-admin", did)
    assert acc["roles"] == {"@type": "Admin"} and "credentials" not in acc
    assert fake.data["Account"][acc["id"]]["credentials"]["0"]["secret"] == "pw-one"
    plan = jmap.set_password(acc["id"], "pw-two")
    assert "pw-two" not in repr(plan) and fake.data["Account"][acc["id"]]["credentials"]["0"]["secret"] == "pw-two"
    assert not jmap.ensure_account("cs-admin", did, "pw-three").changed  # an existing account is left alone


def test_401_maps_to_refused_for_a_wrong_password_and_for_a_forced_mode():
    _, jmap = make(password="wrong")
    with pytest.raises(JmapRefused):
        jmap.session()
    for mode in ("401", "403"):
        fake, jmap = make()
        fake.mode = mode
        with pytest.raises(JmapRefused):
            jmap.domain("example.com")


def test_5xx_and_transport_errors_map_to_unavailable():
    fake, jmap = make()
    fake.mode = "5xx"
    with pytest.raises(JmapUnavailable):
        jmap.domain("example.com")

    def boom(*a):
        raise ConnectionRefusedError(f"cannot reach with {PW}")

    jmap = StalwartJmap("http://stalwart.invalid:8080", "admin", PW, transport=boom)
    with pytest.raises(JmapUnavailable) as err:
        jmap.session()
    assert PW not in str(err.value) and "ConnectionRefusedError" in str(err.value)


def test_method_error_and_not_created_map_to_method_error():
    fake, jmap = make()
    fake.mode = "method-error"
    with pytest.raises(JmapMethodError) as err:
        jmap.domain("example.com")
    assert err.value.type == "forbidden"
    fake.mode = None
    with pytest.raises(JmapMethodError) as err:
        jmap.ensure_account("bob", "no-such-domain", "pw")  # the fake rejects an unknown domainId
    assert err.value.type == "invalidProperties"


def test_no_password_or_authorization_value_in_any_text_or_log(caplog):
    caplog.set_level(logging.DEBUG)
    fake, jmap = make()
    seen = []
    fake.mode = "method-error"  # the fake echoes the password in the error description
    with pytest.raises(JmapMethodError) as err:
        jmap.domain("example.com")
    seen += [str(err.value), err.value.description, repr(err.value)]
    for mode, exc in (("5xx", JmapUnavailable), ("401", JmapRefused)):  # 5xx body echoes it too
        fake.mode = mode
        with pytest.raises(exc) as e:
            jmap.domain("example.com")
        seen.append(str(e.value))
    basic = base64.b64encode(f"admin:{PW}".encode()).decode()
    for text in [*seen, caplog.text]:
        assert PW not in text and basic not in text and "Authorization" not in text
    assert jmap.scrub(f"x {PW} y {basic}") == "x *** y ***"
