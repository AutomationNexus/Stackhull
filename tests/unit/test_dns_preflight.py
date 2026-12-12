"""WP-15a2: the DNS preflight (injected resolver, interfaces and fetcher; no network)."""

from __future__ import annotations

from pathlib import Path

import pytest
from _cert_helpers import cert_runtime

from stackhull.certs import store
from stackhull.certs.preflight import TOKEN_SECRET, dns_preflight

NAMES = ("cs.example.com",)
V6 = "2001:db8::10"


@pytest.fixture
def rt(life, tmp_path, monkeypatch):
    return cert_runtime(life, tmp_path, monkeypatch)


def run(rt, answers, names=NAMES, interfaces=(), fetch=None):
    return dns_preflight(
        rt, names, resolver=lambda n: answers.get(n, []), interfaces=lambda: set(interfaces),
        fetch=fetch or (lambda addr, name, token: None),
    )


def by(results, status):
    return [r for r in results if r.status == status]


def test_a_public_a_record_is_ok_and_says_it_cannot_be_verified_behind_nat(rt):
    res = run(rt, {NAMES[0]: ["93.184.216.34"]}, fetch=lambda a, n, t: t)
    dns = [r for r in res if r.id == "certs.dns"]
    assert [r.status for r in dns] == ["ok"] and "NAT" in dns[0].hint
    assert not by(res, "fail")


def test_no_record_fails_and_names_the_host(rt):
    res = run(rt, {})
    assert by(res, "fail")[0].id == "certs.dns" and NAMES[0] in by(res, "fail")[0].summary


def test_a_private_a_record_warns_about_split_horizon(rt):
    res = run(rt, {NAMES[0]: ["192.168.1.10"]})
    assert [r.id for r in by(res, "warn") if r.id == "certs.dns"] and not by(res, "fail")


def test_aaaa_warns_when_not_on_an_interface_or_when_v6_is_off_and_is_ok_when_present(rt):
    assert "not on a host interface" in by(run(rt, {NAMES[0]: [V6]}), "warn")[0].summary
    assert run(rt, {NAMES[0]: [V6]}, interfaces=[V6])[0].status == "ok"
    rt.settings = rt.settings.model_copy(update={"network": rt.settings.network.model_copy(update={"v6_mode": "off"})})
    assert "IPv6 is off" in by(run(rt, {NAMES[0]: [V6]}, interfaces=[V6]), "warn")[0].summary


def test_http01_with_another_http_port_fails(rt):
    rt.settings = rt.settings.model_copy(update={"edge": rt.settings.edge.model_copy(update={"http_port": 8080})})
    assert "certs.http_port" in [r.id for r in by(run(rt, {NAMES[0]: ["93.184.216.34"]}), "fail")]


def test_the_self_probe_leaves_the_challenge_path_owned_by_lego(rt, monkeypatch):
    # A root-owned .well-known/acme-challenge makes real lego fail: "permission denied" (orch review #260).
    owners = []
    monkeypatch.setattr(store, "chown", lambda p, uid, gid: owners.append((Path(p).name, uid, gid)))
    run(rt, {NAMES[0]: ["93.184.216.34"]}, fetch=lambda a, n, t: t)
    assert {(".well-known", 65534, 65534), ("acme-challenge", 65534, 65534)} <= set(owners)
    assert not list((rt.paths.root / "acme" / "webroot" / ".well-known" / "acme-challenge").iterdir())


def test_dns01_needs_the_token_secret_and_http01_does_not(rt):
    certs = rt.settings.certs.model_copy(update={"challenge": "dns01_cloudflare"})
    rt.settings = rt.settings.model_copy(update={"certs": certs})
    answers = {NAMES[0]: ["93.184.216.34"]}
    assert "certs.token" in [r.id for r in by(run(rt, answers), "fail")]
    token = next(r for r in by(run(rt, answers), "fail") if r.id == "certs.token")
    assert "Zone:Read" in token.hint and "DNS:Edit" in token.hint  # lego needs both (WP-22a)
    rt.secrets.set(TOKEN_SECRET, "cf-test-token-0123456789-abcdef", kind="token")
    assert not by(run(rt, answers), "fail")


def test_a_wildcard_probes_a_random_label_and_no_email_or_challenge_fails(rt):
    seen = []
    certs = rt.settings.certs.model_copy(update={"challenge": None, "email": None})
    rt.settings = rt.settings.model_copy(update={"certs": certs})
    res = dns_preflight(rt, ("example.com", "*.example.com"),
                        resolver=lambda n: seen.append(n) or ["93.184.216.34"], interfaces=lambda: set())
    assert seen[0] == "example.com" and seen[1].startswith("cs-probe-") and seen[1].endswith(".example.com")
    assert {"certs.challenge", "certs.email"} <= {r.id for r in by(res, "fail")}


def test_the_self_probe_writes_a_token_fetches_per_address_and_deletes_it(rt):
    fetched = []

    def fetch(addr, name, token):
        fetched.append((addr, name))
        assert (rt.paths.root / "acme" / "webroot" / ".well-known" / "acme-challenge" / token).read_text() == token
        return token if addr == "93.184.216.34" else None

    res = run(rt, {NAMES[0]: ["93.184.216.34", "93.184.216.35"]}, fetch=fetch)
    probes = [r for r in res if r.id == "certs.self_probe"]
    assert [r.status for r in probes] == ["ok", "warn"] and len(fetched) == 2
    assert not list((rt.paths.root / "acme" / "webroot" / ".well-known" / "acme-challenge").iterdir())
