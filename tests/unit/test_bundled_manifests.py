"""The real bundled manifest set."""

from __future__ import annotations

from stackhull.apps.registry import Registry
from stackhull.apps.switch import GROUPS, members
from stackhull.links.capabilities import Capability

# Capabilities whose first provider ships in a later WP: {capability: "WP-nn"}. Empty: Loki shipped the last.
_PROVIDERS_PENDING: dict[Capability, str] = {}


def test_every_bundled_manifest_validates():
    reg = Registry.load()
    ids = [m.id for m in reg.all()]
    assert "heimdall" in ids
    heimdall = reg.get("heimdall")
    assert heimdall.manifest_version == 1
    assert heimdall.health.http is not None


def test_every_consumes_has_bundled_provider():
    reg = Registry.load()
    missing = {
        (m.id, c.capability.value)
        for m in reg.all()
        for c in m.consumes
        if not reg.providers_of(c.capability) and c.capability not in _PROVIDERS_PENDING
    }
    assert not missing, f"consumes without a bundled provider: {sorted(missing)}"


def test_pending_providers_not_stale():
    reg = Registry.load()
    stale = [
        f"{cap.value} ({wp})"
        for cap, wp in _PROVIDERS_PENDING.items()
        if reg.providers_of(cap)
    ]
    assert not stale, f"remove from _PROVIDERS_PENDING: {stale}"


def test_prefer_entries_provide_the_capability():
    reg = Registry.load()
    bundled = {m.id for m in reg.all()}
    for m in reg.all():
        for c in m.consumes:
            for app in c.prefer or ():
                if app in bundled:
                    assert app in reg.providers_of(c.capability), (m.id, app)
                else:
                    assert c.capability in _PROVIDERS_PENDING, (m.id, app)


def test_the_media_stack_is_complete():
    reg = Registry.load()
    media = {m.id for m in reg.all() if m.group == "media"}
    assert media == {"audiobookshelf", "jellyfin", "plex", "stash", "tautulli", "threadfin", "wizarr"}


def test_the_own_login_pack_declares_logins():
    """The pack's apps have their own login, so ``app`` is allowed and ``login_check`` is declared."""
    reg = Registry.load()
    pack = ("stalwart", "paperless", "code-server", "snappymail", "vaultwarden", "sftpgo")
    for app_id in pack:
        m = reg.get(app_id)
        assert m.own_login is True, app_id
        assert "app" in m.auth_allowed and m.login_check is not None, app_id
    for app_id in ("snappymail", "vaultwarden", "sftpgo"):  # no explicit ``auth.allowed``: the default
        assert reg.get(app_id).auth_allowed == ("sso", "app"), app_id  # one SSO mode


# Apps that set ``own_login`` with no probe of the login (no ``login_check``, no staged ``setup_check``), each with why.
_OWN_LOGIN_WITHOUT_PROBE = {
    "plex": "the sign-in is the plex.tv account claim; Plex has no local password for a probe to try",
    "rustdesk": "no web UI: own_login is its client password, which StackHull never claims",
}


def test_an_app_sets_own_login_only_when_it_has_a_login_to_check():
    """``own_login`` means the app serves a sign-in page. An API-key-only daemon has none: it must not claim one."""
    reg = Registry.load()
    claims = sorted(
        m.id for m in reg.all()
        if m.own_login and m.login_check is None and m.setup_check is None and m.id not in _OWN_LOGIN_WITHOUT_PROBE
    )  # fmt: skip
    assert not claims, f"own_login: true without a login_check or setup_check (and no recorded reason): {claims}"
    crossseed = reg.get("crossseed")  # the API-key-only daemon: no page, no session, internal only
    assert crossseed.own_login is False and crossseed.auth_allowed == ("sso",) and crossseed.auth.default == "sso"


# The env an app's manifest sets must be one the image reads: a settings class that ignores unknown names makes a
# copied-over key silently do nothing. Per app, the names verified in the pinned upstream source; extend it with a
# verified key, never to make the test pass.
_UPSTREAM_ENV = {
    "byparr": {"LOG_LEVEL"},  # v3.1.1 src/consts.py: log_level, port, proxy_*, block_media, ... (extra="ignore")
}


def test_the_env_an_app_declares_is_one_its_image_reads():
    reg = Registry.load()
    for app_id, known in _UPSTREAM_ENV.items():
        m = reg.get(app_id)
        declared = set(m.containers.main.env)
        assert declared <= known, f"{app_id}: env the image does not read: {sorted(declared - known)}"


def test_the_staged_signin_apps_declare_their_first_install_and_setup_check():
    """Seerr, Wizarr and Autobrr have no login until their setup is finished, so a first install stages them."""
    reg = Registry.load()
    assert {m.id for m in reg.all() if m.install_auth is not None} == {"autobrr", "seerr", "wizarr"}
    for app_id in ("autobrr", "seerr", "wizarr"):
        m = reg.get(app_id)
        assert (m.auth.default, m.install_auth_mode) == ("app", "sso"), app_id
        assert set(m.auth_allowed) == {"app", "sso"}, app_id
        assert m.setup_check is not None and m.staged_signin is True and m.has_login_toggle is True, app_id
    assert reg.get("seerr").setup_check == "hook"
    assert reg.get("autobrr").setup_check == "hook"
    assert (reg.get("wizarr").setup_check.path, reg.get("wizarr").setup_check.location) == ("/setup/", "/settings/")
    assert reg.get("plex").install_auth is None and reg.get("plex").setup_check is None  # untouched


def test_every_bundled_switch_group_is_known():
    for m in Registry.load().all():
        if m.switch is not None:
            assert m.switch.group in GROUPS, m.id


def test_the_remote_desktop_group_lists_every_member_with_key_pair_only_recipes():
    reg = Registry.load()
    assert set(members(reg, "remote-desktop")) == {"betterdesk", "cortendesk", "rustdesk"}
    # Every recipe carries the server key pair, required, and never a peer database
    for target in ("cortendesk", "rustdesk"):
        for source, r in reg.get(target).switch.from_.items():
            assert r.hook is False, (source, target)
            assert [f.src.rsplit("/", 1)[-1] for f in r.files] == ["id_ed25519", "id_ed25519.pub"], (source, target)
            assert all(f.required and f.kind == "file" for f in r.files), (source, target)
    assert set(reg.get("rustdesk").switch.from_) == {"betterdesk", "cortendesk"}
    assert set(reg.get("cortendesk").switch.from_) == {"betterdesk", "rustdesk"}
