"""WP-189: v1's ACME settings carry over, a failed issue keeps a valid certificate active, and doctor names the gap.

Synthetic names only (example.com, RFC 1918, 2001:db8). The email below is a fixture, never a real address.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest
from _cert_helpers import add_app, cert_runtime
from _cutover_helpers import build_world
from test_migrate_certs import _Store, acme

from stackhull.certs import store
from stackhull.certs.renewal_check import check_cert_renewal
from stackhull.certs.store import repair_status, serving
from stackhull.core.checks import CheckContext
from stackhull.core.db import Database, load_migrations
from stackhull.core.settings import CertsSettings
from stackhull.docker.fake import throwaway_bundle
from stackhull.migrate import cert_settings, rollback, v1_acme
from stackhull.migrate.steps import s04_certs

EMAIL = "acme-fixture@example.com"
TOKEN = "cf-test-token-0123456789-abcdef"  # obviously fake  # noqa: S105
WILDCARD = ["--entryPoints.websecure.http.tls.certResolver=wildcard",
            f"--certificatesresolvers.wildcard.acme.email={EMAIL}",
            "--certificatesresolvers.wildcard.acme.dnschallenge=true",
            "--certificatesresolvers.wildcard.acme.dnschallenge.provider=cloudflare",
            "--certificatesresolvers.wildcard.acme.storage=/le/acme.json"]  # fmt: skip
FUTURE = (datetime.now(UTC) + timedelta(days=60)).strftime("%Y-%m-%dT%H:%M:%SZ")
PAST = (datetime.now(UTC) - timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")


def info(*args, cmd=(), mounts=()):
    return {"Args": list(args), "Config": {"Cmd": list(cmd)}, "Mounts": list(mounts)}


# ------------------------------------------------------------------ A: reading v1's resolver


def test_a_cloudflare_dns_resolver_maps_to_dns01_cloudflare_with_its_email():
    got = v1_acme.derive(info(*WILDCARD))
    assert (got.resolver, got.kind, got.challenge, got.email, got.reason) == (
        "wildcard", "dns:cloudflare", "dns01_cloudflare", EMAIL, None)
    assert got.summary()["email"] is True and EMAIL not in json.dumps(got.summary())


def test_http_maps_to_http01_tls_and_other_dns_providers_have_no_equivalent():
    http = v1_acme.derive(info("--certificatesresolvers.le.acme.httpchallenge.entrypoint=web",
                               f"--certificatesresolvers.le.acme.email={EMAIL}"))  # fmt: skip
    assert (http.kind, http.challenge) == ("http", "http01")
    tls = v1_acme.derive(info(cmd=["--certificatesresolvers.websecure.acme.tlschallenge=true"]))
    assert (tls.kind, tls.challenge, tls.email) == ("tls", None, None) and "TLS-ALPN-01" in tls.reason
    r53 = v1_acme.derive(info("--certificatesresolvers.le.acme.dnschallenge.provider=route53"))
    assert (r53.challenge, r53.reason) == (None, "the route53 DNS provider has no Stackhull equivalent")


def test_the_resolver_choice_prefers_the_certificates_then_websecures_else_refuses_to_guess():
    two = info("--certificatesresolvers.a.acme.httpchallenge=true", "--certificatesresolvers.b.acme.tlschallenge=true")
    assert v1_acme.derive(two).reason == "2 ACME resolvers and none is websecure's"
    assert v1_acme.derive(two, prefer="B").resolver == "b"
    ep = info(*two["Args"], "--entrypoints.websecure.http.tls.certresolver=a")
    assert v1_acme.derive(ep).resolver == "a"


def test_no_container_no_resolver_and_a_malformed_email():
    assert v1_acme.derive(None).reason == "no v1 Traefik container"
    assert v1_acme.derive(info("--providers.docker=true")).reason == "no ACME resolver in v1 Traefik's static config"
    bad = v1_acme.derive(info("--certificatesresolvers.le.acme.httpchallenge=true",
                              "--certificatesresolvers.le.acme.email=not-an-email"))  # fmt: skip
    assert bad.email is None and bad.challenge == "http01"


def test_a_yaml_static_config_through_the_mounts(tmp_path):
    (tmp_path / "traefik.yml").write_text(
        "entryPoints: {websecure: {http: {tls: {certResolver: Wildcard}}}}\n"
        f"certificatesResolvers:\n  Wildcard:\n    acme:\n      email: {EMAIL}\n"
        "      dnsChallenge: {provider: cloudflare}\n  Other:\n    acme: {tlsChallenge: {}}\n", encoding="utf-8")
    got = v1_acme.derive(info(mounts=[{"Source": str(tmp_path), "Destination": "/etc/traefik"}]))
    assert (got.resolver, got.challenge, got.email) == ("wildcard", "dns01_cloudflare", EMAIL)


# ------------------------------------------------------------------ A: the plan and the checklist


def test_the_plan_sets_only_keys_still_at_their_default():
    acme_ = v1_acme.derive(info(*WILDCARD))
    full = cert_settings.plan(CertsSettings(), acme_, ("example.com", "*.example.com"), "example.com", False)
    assert full == {"challenge": "dns01_cloudflare", "email": EMAIL, "staging": False, "wildcard": True}
    mine = CertsSettings(challenge="http01", email="ops@example.com", staging=True)
    assert cert_settings.plan(mine, acme_, ("example.com", "*.example.com"), "example.com", False) == {"staging": False}
    assert "wildcard" not in cert_settings.plan(CertsSettings(), acme_, ("example.com",), "example.com", False)
    assert set(cert_settings.plan(CertsSettings(), acme_, None, "example.com", None)) == {"challenge", "email"}


def test_missing_names_each_gap_and_where_to_fix_it():
    lines = cert_settings.missing(CertsSettings(), token_set=False)
    assert len(lines) == 2 and all("Networking → Domain & certs" in x for x in lines)
    dns = cert_settings.missing(CertsSettings(challenge="dns01_cloudflare", email=EMAIL), token_set=False)
    assert dns == ["certificates: DNS-01 needs the Cloudflare token (cloudflare.dns_token); store it under "
                   "Networking → Domain & certs"]  # fmt: skip
    assert cert_settings.missing(CertsSettings(challenge="dns01_cloudflare", email=EMAIL), token_set=True) == []


# ------------------------------------------------------------------ A: step 4 and its undo


@pytest.fixture
def world(life, tmp_path, monkeypatch):
    monkeypatch.setattr(store, "chown", lambda *a: None)
    if os.name == "nt":  # symlinks need a privilege here; a file holding the target is enough
        monkeypatch.setattr(store.os, "symlink", lambda src, dst: Path(dst).write_text(src))
    x = build_world(life, tmp_path, monkeypatch)
    x.rt.store = _Store(x.rt)
    (tmp_path / "le").mkdir()
    x.acme = tmp_path / "le" / "acme.json"
    x.docker.add_container("traefik", image="example.com/traefik:1", project="stackhull", service="traefik",
                           inspect_extra={"Args": WILDCARD, "Mounts": [{"Source": str(tmp_path / "le")}]})  # fmt: skip
    return x


def certs(x):
    return x.rt.settings.certs


def test_step_4_carries_the_resolver_and_never_writes_the_email_anywhere(world):
    acme(world.acme, throwaway_bundle(["example.com", "*.example.com"]))
    s04_certs.STEP.do(world.env)
    c = certs(world)
    assert (c.challenge, c.email, c.wildcard, c.staging) == ("dns01_cloudflare", EMAIL, True, False)
    fact = world.led.data["facts"]["cert_settings"]
    assert fact["v1"]["resolver"] == "wildcard" and fact["v1"]["email"] is True
    assert set(fact["set"]) == {"challenge", "email", "staging", "wildcard"}
    assert any("email=set" in line for line in world.ctx.lines)
    assert EMAIL not in "\n".join(world.ctx.lines) + json.dumps(world.led.data)
    assert any("cloudflare.dns_token" in line for line in world.led.data["checklist"])  # no token stored yet


def test_an_operators_choice_is_kept_and_no_token_item_once_it_is_stored(world):
    world.rt.store.update("certs", {"challenge": "http01", "email": "ops@example.com"}, actor="operator")
    world.rt.secrets.set("cloudflare.dns_token", TOKEN, kind="token")
    acme(world.acme, throwaway_bundle(["example.com", "*.example.com"]))
    s04_certs.STEP.do(world.env)
    c = certs(world)
    assert (c.challenge, c.email, c.wildcard, c.staging) == ("http01", "ops@example.com", False, False)
    assert not [line for line in world.led.data["checklist"] if "renew" in line or "token" in line]
    assert TOKEN not in json.dumps(world.led.data)


def test_rollback_resets_only_the_keys_step_4_set_and_the_operator_did_not_change(world):
    acme(world.acme, throwaway_bundle(["example.com", "*.example.com"]))
    s04_certs.STEP.do(world.env)
    world.rt.store.update("certs", {"email": "ops@example.com"}, actor="operator")
    rollback._undo(world.env, "s4")  # the rollback walk's dispatch
    c = certs(world)
    assert (c.challenge, c.email, c.wildcard, c.staging) == (None, "ops@example.com", False, True)
    assert any("reset the carried ACME settings" in line for line in world.ctx.lines)


def test_a_rerun_after_the_undo_carries_again(world):
    acme(world.acme, throwaway_bundle(["example.com", "*.example.com"]))
    s04_certs.STEP.do(world.env)
    s04_certs.STEP.undo(world.env)
    s04_certs.STEP.do(world.env)
    s04_certs.STEP.do(world.env)
    assert certs(world).challenge == "dns01_cloudflare"
    assert set(world.led.data["facts"]["cert_settings"]["set"]) == {"challenge", "email", "staging", "wildcard"}


def test_a_tls_alpn_v1_without_acme_json_checklists_the_challenge(world):
    world.docker.containers["traefik"].inspect_extra["Args"] = ["--certificatesresolvers.ws.acme.tlschallenge=true"]
    s04_certs.STEP.do(world.env)
    c = certs(world)
    assert (c.challenge, c.email, c.staging) == (None, None, True)
    assert any("no ACME challenge is set" in line for line in world.led.data["checklist"])
    assert any("TLS-ALPN-01 has no Stackhull equivalent" in line for line in world.ctx.lines)


# ------------------------------------------------------------------ A: the dry-run


def _acme_rows(**kw):
    return [{"resolver": "wildcard", "main": "example.com", "sans": ["*.example.com"], "staging": False,
             "not_after": FUTURE, **kw}]  # fmt: skip


def test_the_dry_run_shows_the_derived_values_and_the_email_only_as_set():
    data, lines, warns = cert_settings.dry_run(info(*WILDCARD), [], _acme_rows(), "example.com")
    assert data["derived"] == {"challenge": "dns01_cloudflare", "email": "set", "staging": False, "wildcard": True}
    assert lines[0] == "v1 ACME resolver: wildcard (challenge dns:cloudflare)"
    assert "challenge=dns01_cloudflare, email=set, wildcard=True, staging=False" in lines[1]
    assert warns == [] and EMAIL not in json.dumps(data) + "".join(lines)


def test_the_dry_run_warns_about_what_cannot_be_derived():
    data, lines, warns = cert_settings.dry_run(info("--certificatesresolvers.ws.acme.tlschallenge=true"), [],
                                               _acme_rows(staging=True), "example.com")  # fmt: skip
    assert "challenge=not derived, email=not found, wildcard=False, staging=unchanged" in lines[1]
    assert len(warns) == 2 and "TLS-ALPN-01" in warns[0] and "Networking → Domain & certs" in warns[1]
    assert data["derived"] == {}


# ------------------------------------------------------------------ B: a valid certificate stays active


def test_serving_needs_a_version_and_a_future_expiry():
    assert serving({"version": 1, "not_after": FUTURE})
    assert not serving({"version": 1, "not_after": PAST})
    assert not serving({"version": 0, "not_after": FUTURE})
    assert not serving({"version": 1, "not_after": None}) and not serving(None)
    assert not serving({"version": 1, "not_after": "garbage"})


def _row(db, name, status, version, not_after, staging=0):
    with db.transaction() as conn:
        conn.execute("INSERT INTO certs(name, domains_json, version, status, not_after, last_error, updated_at,"
                     " staging) VALUES (?,?,?,?,?,?,?,?)", (name, json.dumps(["cs.example.com"]), version, status,
                                                           not_after, "PreflightError: x", "2026-11-01T00:00:00Z",
                                                           staging))  # fmt: skip


def _status(db):
    return {r["name"]: (r["status"], r["last_error"]) for r in db.connection().execute("SELECT * FROM certs")}


def test_repair_status_restores_only_failed_rows_that_still_serve(tmp_path):
    db = Database(tmp_path / "cs.db")
    db.migrate()
    _row(db, "default", "failed", 1, FUTURE)
    _row(db, "expired", "failed", 1, PAST)
    _row(db, "never", "failed", 0, None)
    assert repair_status(db) == ["default"]
    got = _status(db)
    assert got["default"] == ("active", "PreflightError: x")  # the error stays for the UI and `cs cert status`
    assert got["expired"][0] == got["never"][0] == "failed"
    assert repair_status(db) == []
    db.close()


def test_migration_1890_repairs_a_stuck_row_on_upgrade(tmp_path):
    db = Database(tmp_path / "old.db")
    db.migrate([m for m in load_migrations() if m[0] < 1890])
    _row(db, "default", "failed", 1, FUTURE)
    _row(db, "expired", "failed", 1, PAST)
    assert db.migrate() == [1890, 1900, 1920, 1960, 1980, 2000, 2010, 2020, 2030, 2040, 2050, 2051, 2060, 2061, 2062, 2063, 2070, 2080, 2090, 2100, 2110, 2120, 2130, 2140, 2150, 2160, 2170, 2180]
    got = _status(db)
    assert got["default"] == ("active", "PreflightError: x") and got["expired"][0] == "failed"
    db.close()


# ------------------------------------------------------------------ C: doctor's certs.renewal


@pytest.fixture
def crt(life, tmp_path, monkeypatch):
    return cert_runtime(life, tmp_path, monkeypatch)


def doctor(rt):
    return check_cert_renewal(CheckContext(settings=rt.settings, docker=None, paths=None, listen_port=0, host=None,
                                           secrets=rt.secrets, db=rt.db))  # fmt: skip


def _certs(rt, **kw):
    rt.settings = rt.settings.model_copy(update={"certs": rt.settings.certs.model_copy(update=kw)})


def test_doctor_is_silent_without_a_certificate_in_use(crt):
    assert doctor(crt) is None
    _row(crt.db, "default", "active", 1, FUTURE)
    assert doctor(crt) is None  # neither the edge installed nor a consumer


def test_doctor_warns_with_key_names_when_the_certificate_in_use_cannot_renew(crt):
    _row(crt.db, "default", "active", 1, FUTURE)
    add_app(crt, "traefik")
    _certs(crt, challenge=None, email=None)
    got = doctor(crt)
    assert got.status == "warn" and "default: certs.challenge, certs.email" in got.summary
    assert "Networking → Domain & certs" in got.hint
    _certs(crt, challenge="dns01_cloudflare", email=EMAIL)
    got = doctor(crt)
    assert got.status == "warn" and got.data["missing"] == {"default": ["cloudflare.dns_token"]}
    assert EMAIL not in got.summary + got.hint + json.dumps(got.data)


def test_doctor_is_ok_once_everything_is_set_and_never_shows_the_token(crt):
    _row(crt.db, "default", "active", 1, FUTURE)
    _certs(crt, challenge="dns01_cloudflare", email=EMAIL, consumers=["plexlike"])
    crt.secrets.set("cloudflare.dns_token", TOKEN, kind="token")
    got = doctor(crt)
    assert got.status == "ok" and got.data == {"certs": ["default"], "missing": {}}
    assert TOKEN not in got.summary + json.dumps(got.data)


# ------------------------------------------------------------------ review round (#659)


def test_r1_a_staging_certificate_is_never_serving_and_stays_failed(tmp_path):
    assert not serving({"version": 1, "not_after": FUTURE, "staging": 1})
    db = Database(tmp_path / "cs.db")
    db.migrate()
    _row(db, "default", "failed", 1, FUTURE, staging=1)
    assert repair_status(db) == [] and _status(db)["default"][0] == "failed"
    db.close()
    old = Database(tmp_path / "old.db")
    old.migrate([m for m in load_migrations() if m[0] < 1890])
    _row(old, "default", "failed", 1, FUTURE, staging=1)
    _row(old, "prod", "failed", 1, FUTURE)
    old.migrate()
    got = _status(old)
    assert got["default"][0] == "failed" and got["prod"][0] == "active"
    old.close()


def test_r4_the_email_is_hidden_from_the_repr_and_the_ledger_holds_a_salted_hmac(world):
    got = v1_acme.derive(info(*WILDCARD))
    assert EMAIL not in repr(got) and EMAIL not in str(got)
    acme(world.acme, throwaway_bundle(["example.com", "*.example.com"]))
    s04_certs.STEP.do(world.env)
    fact = world.led.data["facts"]["cert_settings"]
    salt = fact["salt"]
    assert len(salt) == 32 and fact["set"]["email"] == hmac.new(
        salt.encode(), EMAIL.encode(), hashlib.sha256).hexdigest()[:16]
    assert fact["set"]["email"] != hashlib.sha256(EMAIL.encode()).hexdigest()[:16]
    s04_certs.STEP.do(world.env)  # a rerun keeps the salt, so the undo still matches
    assert world.led.data["facts"]["cert_settings"]["salt"] == salt


def _yaml_mount(tmp_path, text, name="traefik.yml", sub="etc-traefik"):
    d = tmp_path / sub
    d.mkdir(exist_ok=True)
    (d / name).write_text(text, encoding="utf-8")
    return [{"Source": str(d), "Destination": "/etc/traefik"}]


def test_r6_the_static_file_wins_over_the_flags_like_traefik(tmp_path):
    mounts = _yaml_mount(tmp_path, f"certificatesResolvers:\n  le:\n    acme:\n      email: {EMAIL}\n"
                                   "      httpChallenge: {entryPoint: web}\n")  # fmt: skip
    got = v1_acme.derive(info(*WILDCARD, mounts=mounts))
    assert (got.resolver, got.challenge, got.email) == ("le", "http01", EMAIL)


def test_r6_a_toml_static_file_is_named_not_read_and_a_null_tls_challenge_is_tls(tmp_path):
    toml = _yaml_mount(tmp_path, "[certificatesResolvers.le.acme]\n", name="traefik.toml")
    assert v1_acme.derive(info(*WILDCARD, mounts=toml)).reason == "v1 Traefik's TOML static config is not read"
    null = _yaml_mount(tmp_path, "certificatesResolvers:\n  ws:\n    acme:\n      tlsChallenge:\n", sub="null")
    got = v1_acme.derive(info(mounts=null))
    assert (got.resolver, got.kind, got.challenge) == ("ws", "tls", None) and "TLS-ALPN-01" in got.reason


def test_r2_a_carry_failure_checklists_and_never_fails_step_4(world, monkeypatch):
    def boom(*a, **k):
        raise RuntimeError(EMAIL)  # even an exception carrying a value never reaches the log

    monkeypatch.setattr(cert_settings, "carry", boom)
    acme(world.acme, throwaway_bundle(["example.com", "*.example.com"]))
    s04_certs.STEP.do(world.env)
    assert world.led.data["facts"]["certs"]["imported"] == 1
    assert cert_settings.NOT_CARRIED in world.led.data["checklist"]
    assert any("were not carried (RuntimeError)" in line for line in world.ctx.lines)
    assert EMAIL not in "\n".join(world.ctx.lines) + json.dumps(world.led.data)


def test_r7_the_ledger_fact_is_written_before_the_settings(world):
    seen, real = [], world.rt.store.update

    def update(group, patch, actor=None):
        seen.append(set((world.led.data["facts"].get("cert_settings") or {}).get("set") or {}))
        return real(group, patch, actor=actor)

    world.rt.store.update = update
    acme(world.acme, throwaway_bundle(["example.com", "*.example.com"]))
    s04_certs.STEP.do(world.env)
    assert seen and seen[0] >= {"challenge", "email", "staging", "wildcard"}


def test_r5_an_expired_import_carries_no_wildcard_or_staging(world):
    def best(when):
        return SimpleNamespace(not_after=when, sans=("example.com", "*.example.com"), staging=False)

    got = cert_settings.carry(world.env, info(*WILDCARD), best(PAST), "example.com")
    assert set(got) == {"challenge", "email"}
    cert_settings.undo(world.env)
    got = cert_settings.carry(world.env, info(*WILDCARD), best(FUTURE), "example.com")
    assert set(got) == {"challenge", "email", "staging", "wildcard"}


def test_r5_the_dry_run_skips_expired_certificates_and_shows_kept_settings():
    old = _acme_rows(not_after=PAST)
    data, lines, _ = cert_settings.dry_run(info(*WILDCARD), [], old, "example.com")
    assert data["derived"] == {"challenge": "dns01_cloudflare", "email": "set"}
    mine = CertsSettings(challenge="http01", email="ops@example.com", staging=False)
    data, lines, warns = cert_settings.dry_run(info(*WILDCARD), [], _acme_rows(), "example.com", current=mine)
    assert data["derived"] == {}  # http01 is not dns01_cloudflare: no wildcard either
    assert "challenge=kept (http01), email=kept (already set), wildcard=False, staging=kept (False)" in lines[1]
    assert warns == [] and "ops@example.com" not in "".join(lines)


def test_r8_doctor_is_silent_for_a_certificate_that_would_never_be_issued(crt):
    _row(crt.db, "named", "active", 1, FUTURE)  # a named certificate with no base domain and no app
    add_app(crt, "traefik")
    _certs(crt, challenge=None, email=None)
    assert doctor(crt) is None
    crt.settings = crt.settings.model_copy(update={"edge": crt.settings.edge.model_copy(update={"domain": ""})})
    _row(crt.db, "default", "active", 1, FUTURE)
    assert doctor(crt) is None  # default without edge.domain is never issued either
