"""Jellyfin, the media stack's second ``media-server`` provider, and the ``ProvideAuth.value`` it needs."""

from __future__ import annotations

import re
from types import SimpleNamespace

import pytest
from _links_helpers import LinkCtx, healthy, link_runtime, rows
from pydantic import ValidationError

from stackhull.apps.manifest import SECRET_SLOT, ProvideAuth
from stackhull.apps.registry import Registry
from stackhull.links import reconcile
from stackhull.links.reconcile import sync
from stackhull.updates import versions

M = Registry.load().get("jellyfin")
MAIN = M.containers.main
SERIES = MAIN.update.series

# jellyfin/jellyfin's real registry tag list read on 2026-11-29 (800 tags over 8 pages): the five releases under
# this app's series, and the shapes the series must keep out (the floating ``12``/``12.4``, the arch-suffixed
# builds, the old 10.x long form, the nightly stamps and the moving words).
REAL_RELEASES = ["12.0.20260908-012347", "12.1.20260915-010956", "12.2.20261005-225228",
                 "12.3.20261023-013714", "12.4.20261026-211555"]
REAL_REJECTS = ["latest", "unstable", "12", "12.4", "12.4-arm64.20261026-211555",
                "12.4-amd64.20261026-211555", "10.11.11.20260606-153911", "2026102610",
                "2026102610-arm64", "20240303.2-unstable"]


# -- the manifest facts ----------------------------------------------------------------------------


def test_it_is_the_media_stacks_second_media_server():
    assert (M.group, M.own_login, M.login_policy) == ("media", True, True)
    assert [str(p.capability) for p in M.provides] == ["media-server"]
    assert M.capabilities == ("gpu", "vpn")  # Plex's set: no ``certs`` (it serves plain http behind the edge)


def test_the_pin_is_the_newest_release_of_the_series():
    assert MAIN.image == "docker.io/jellyfin/jellyfin"
    assert re.fullmatch(SERIES, MAIN.tag) and MAIN.tag in REAL_RELEASES
    assert MAIN.update.scheme == "semver"
    assert MAIN.update.notes is not None and MAIN.update.notes.repo == "jellyfin/jellyfin"
    # the upstream release tag is ``v12.4``, which ``{tag}``/``{version}`` cannot build from this image tag
    assert MAIN.update.release_notes is None


def test_the_container_runs_as_the_operator_uid_on_jellyfins_three_mounts():
    assert MAIN.runs_as == "uid" and MAIN.web_port == 8096
    # 7359 (UDP, client auto-discovery) is always bound; 1900 (SSDP) is a multicast bind and is not published
    assert MAIN.listens == (7359,)
    assert [(m.kind, m.subpath, m.target) for m in MAIN.mounts if m.kind == "config"] == [
        ("config", "config", "/config"), ("config", "cache", "/cache")]
    assert [(m.kind, m.target) for m in MAIN.mounts if m.kind != "config"] == [("data", "/homeserver/data")]


def test_it_starts_behind_the_cs_sign_in_and_moves_to_its_own_login():
    assert M.auth.default == "app" and M.auth.allowed == ("app", "sso+bypass")
    # clients must find and log in to the server during the window; the content APIs and the admin UI stay behind
    assert M.auth.bypass_paths == ("/System/Info/Public", "/Users")
    assert M.install_auth_mode == "sso+bypass" == M.sso_mode
    assert M.login_check is not None and (M.login_check.path, M.login_check.expect) == ("/Items", (401,))
    assert not M.first_visitor_admin  # the hook closes the wizard: nobody else gets to make the admin


def test_the_health_check_waits_for_the_slow_cold_start():
    assert M.health.http is not None and M.health.http.path == "/health" and M.health.http.expect == (200,)
    assert M.health.timeout == 300  # the setup process answers /health before the API is ready


def test_the_admin_password_is_preseeded_and_the_key_is_read_back():
    secrets = {s.name: s for s in M.secrets}
    assert set(secrets) == {"admin_password", "api_key"}
    assert (secrets["admin_password"].kind, secrets["admin_password"].harvest) == ("password", "preseed")
    assert secrets["admin_password"].rotatable is False  # the hook cannot rotate another admin's password
    assert (secrets["api_key"].kind, secrets["api_key"].harvest) == ("api_key", "readback")


def test_the_snapshot_keeps_the_db_and_drops_cache_logs_and_metadata():
    assert M.snapshot.exclude == ("cache", "config/log", "config/metadata")
    assert M.snapshot.sqlite == ("config/data/jellyfin.db",)


# -- the update parser against the series ----------------------------------------------------------


def test_the_series_matches_exactly_the_real_releases():
    assert [t for t in REAL_RELEASES + REAL_REJECTS if re.fullmatch(SERIES, t)] == REAL_RELEASES


def test_the_parser_reads_a_release_and_drops_every_other_shape():
    for tag in REAL_RELEASES:
        assert versions.parse(tag, "semver", SERIES) is not None, tag
    for tag in REAL_REJECTS:
        assert versions.parse(tag, "semver", SERIES) is None, tag


def test_a_newer_build_is_found_and_the_major_is_pinned():
    found = versions.newest(REAL_RELEASES + REAL_REJECTS, "12.3.20261023-013714", "semver", SERIES)
    assert found is not None and found.tag == "12.4.20261026-211555"
    # the series is the 12.x major: 13.x and the four-part 10.x long form are not releases for this app
    assert versions.newest(["13.0.20261201-000000", "10.11.11.20260606-153911"],
                           MAIN.tag, "semver", SERIES) is None
    assert versions.parse("13.0.20261201-000000", "semver", SERIES) is None
    assert versions.parse("12.5.20261101-120000", "semver", SERIES) is not None  # the next build of the series


def test_the_pin_is_the_newest_of_the_real_releases():
    assert versions.newest(REAL_RELEASES + REAL_REJECTS, MAIN.tag, "semver", SERIES) is None


# -- the media-server link -------------------------------------------------------------------------


def test_the_provides_entry_says_how_jellyfin_takes_its_key():
    (entry,) = [p for p in M.provides if str(p.capability) == "media-server"]
    assert (entry.port, entry.path, entry.auth.header, entry.auth.secret) == (8096, "/System/Info", "Authorization",
                                                                             "api_key")  # fmt: skip
    assert entry.auth.value == f'MediaBrowser Token="{SECRET_SLOT}"'
    assert entry.auth.header_value("abc123") == 'MediaBrowser Token="abc123"'
    assert not re.fullmatch(r"[A-Za-z][A-Za-z0-9-]*", entry.auth.value or "")  # not a ``scheme``


# -- ProvideAuth.value (the template a provider's key needs) ---------------------------------------


def auth(**kw):
    return ProvideAuth(header="Authorization", secret="api_key", **kw)


def test_value_is_the_whole_header_value_with_one_secret_slot():
    a = auth(value=f'MediaBrowser Token="{SECRET_SLOT}"')
    assert a.header_value("k") == 'MediaBrowser Token="k"'
    assert a.scheme is None


def test_value_and_scheme_are_exclusive():
    with pytest.raises(ValidationError, match="exclusive"):
        auth(value=f"Token {SECRET_SLOT}", scheme="MediaBrowser")


@pytest.mark.parametrize("template", ["MediaBrowser Token", f"{SECRET_SLOT} {SECRET_SLOT}",
                                      f"X {SECRET_SLOT} {{other}}"])  # fmt: skip
def test_value_must_carry_the_slot_exactly_once(template):
    with pytest.raises(ValidationError, match="value must"):
        auth(value=template)


def test_value_must_be_printable_ascii():
    with pytest.raises(ValidationError, match="printable ASCII"):
        auth(value=f"Token {SECRET_SLOT}\n")
    with pytest.raises(ValidationError, match="printable ASCII"):
        auth(value="Token {secret}é")


def test_the_other_two_forms_still_work():
    assert auth(scheme="Bearer").header_value("k") == "Bearer k"
    assert auth().header_value("k") == "k"


def test_test_link_sends_the_templated_header_and_stays_read_only(state_dir, tmp_path, monkeypatch):
    """The consumer-side check of a provider whose key needs ``MediaBrowser Token="..."``."""
    rt = link_runtime(state_dir, tmp_path, "linkapi", "linkvalue")
    healthy(monkeypatch, reconcile)
    sync(LinkCtx(rt))
    link = next(r for r in rows(rt) if r["consumer"] == "linkapi")["id"]

    class Http:
        writes = 0

        def get(self, path, **kw):
            assert kw["headers"] == {"Authorization": 'MediaBrowser Token="linkvalue-api_key-value"'}
            assert path == "/Items"
            return SimpleNamespace(status=200)

    real = reconcile.build_context

    def build(*a, **k):
        ctx = real(*a, **k)
        ctx.provider = SimpleNamespace(secret=ctx.provider.secret, http=Http())
        return ctx

    monkeypatch.setattr(reconcile, "build_context", build)
    out = reconcile.test_link(rt, link)
    assert out == {"ok": True, "message": "linkvalue answered 200", "writes": 0, "checked": True}
    rt.db.close()
