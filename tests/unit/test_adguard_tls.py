"""WP-170: adguard's DoT/DoQ through AdGuard's TLS API (GET status, merge, POST configure), non-fatal, never foreign."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from stackhull.apps.manifest import load_manifest
from stackhull.core import activity
from stackhull.core.checks import CheckContext
from stackhull.lifecycle import records
from stackhull.lifecycle.hookctx import Response
from stackhull.lifecycle.hooks import HookRevoked, RenewResult, ScopeError
from stackhull.links import formats

APP_DIR = Path(__file__).parents[2] / "src" / "stackhull" / "apps" / "adguard"
PASSWORD = "adguard-admin-password-value"
DOMAIN = "example.com"
HOST = "adguard.example.com"  # the app host DoT/DoQ clients put a label in front of (WP-357)
CHAIN = "/opt/certs/current/fullchain.pem"
KEY = "/opt/certs/current/privkey.pem"


def _load_hooks():
    spec = importlib.util.spec_from_file_location(
        "wp170_adguard_hooks", APP_DIR / "hooks.py"
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


hooks = _load_hooks()


@pytest.fixture(autouse=True)
def _doh_step_off(monkeypatch):
    """This module covers the DoT/DoQ half of ``configure``; the DoH half has its own tests."""
    monkeypatch.setattr(hooks, "_doh_logged", lambda ctx: None)


# a v0.107 ``GET /control/tls/status`` of a fresh AdGuard (TLS off), plus a field Stackhull never sets
FRESH = {
    "enabled": False,
    "server_name": "",
    "force_https": False,
    "port_https": 443,
    "port_dns_over_tls": 853,
    "port_dns_over_quic": 853,
    "port_dnscrypt": 0,
    "dnscrypt_config_file": "",
    "certificate_chain": "",
    "private_key": "",
    "certificate_path": "",
    "private_key_path": "",
    "private_key_saved": False,
    "serve_plain_dns": True,
    "future_field": "kept",
}
STATUS = (
    "valid_cert",
    "valid_chain",
    "valid_key",
    "valid_pair",
    "dns_names",
    "not_after",
    "warning_validation",
)


class FakeAdGuard:
    """``/control/login`` and ``/control/tls/*`` as AdGuardHome v0.107 answers them (internal/home/tls.go).

    ``loadable`` are the files AdGuard can read. Like the real ``handleTLSConfigure``, every configure runs the
    load first, even for a disabled config: a path that does not load answers 200 with ``valid_pair`` false and
    the request echoed, and applies nothing. A config with no path and no PEM loads (nothing to read) and applies.
    """

    def __init__(
        self,
        tls=None,
        names=("*.example.com", "example.com", "*.adguard.example.com"),
        loadable=(CHAIN, KEY),
    ):
        self.tls = dict(FRESH if tls is None else tls)
        self.names, self.loadable = list(names), set(loadable)
        self.posts: list[dict] = []
        self.calls: list[tuple[str, str]] = []
        self.logged_in = False
        self.fail_status = None
        self.down = False
        self.login_503 = 0

    def _load(self, conf):
        """Return (loaded, valid): whether the configure may apply, and whether a cert/key pair is valid."""
        paths = [
            p for p in (conf.get("certificate_path"), conf.get("private_key_path")) if p
        ]
        if any(p not in self.loadable for p in paths):
            return False, False
        return True, bool(conf.get("certificate_chain") or conf.get("certificate_path"))

    def _answer(self, conf, valid):
        st = {
            "valid_cert": valid,
            "valid_chain": valid,
            "valid_key": valid,
            "valid_pair": valid,
            "dns_names": self.names if valid else None,
            "not_after": "2027-02-01T00:00:00Z" if valid else None,
            "warning_validation": "" if valid else "reading cert file: no such file",
        }
        return Response(200, {}, json.dumps({**conf, **st}).encode())

    def handle(self, method, path, body):
        if self.down:
            raise ConnectionRefusedError("connection refused")
        self.calls.append((method, path))
        if path == "/":
            return Response(302, {"location": "/login.html"}, b"")
        if path == "/control/login":
            if self.login_503:
                self.login_503 -= 1
                return Response(503, {}, b"")
            self.logged_in = body == {"name": "admin", "password": PASSWORD}
            return Response(200 if self.logged_in else 403, {}, b"")
        if not self.logged_in:
            return Response(401, {}, b"")
        if self.fail_status and path.startswith("/control/tls/"):
            return Response(self.fail_status, {}, f"boom {PASSWORD}".encode())
        if path == "/control/tls/status" and method == "GET":
            return self._answer(self.tls, self._load(self.tls)[1])
        if path == "/control/tls/configure" and method == "POST":
            self.posts.append(body)
            loaded, valid = self._load(body)
            if loaded:
                self.tls = {k: v for k, v in body.items() if k not in STATUS}
            return self._answer(body, valid)
        return Response(404, {}, b"")


class FakeHttp:
    def __init__(self, agh):
        self.agh, self.headers = agh, {}

    def get(self, path):
        return self.agh.handle("GET", path, None)

    def post(self, path, json=None):
        return self.agh.handle("POST", path, json)


class FakeDocker:
    def __init__(self, mounted=True, running=True):
        self.mounted, self.running, self.restarts = mounted, running, []

    def inspect(self, name):
        mounts = [{"Destination": "/opt/adguardhome/conf"}] + (
            [{"Destination": "/opt/certs"}] if self.mounted else []
        )
        return {"State": {"Running": self.running}, "Mounts": mounts}

    def restart(self, name):
        self.restarts.append(name)
        return SimpleNamespace(started_before="t0", started_after="t1")


class FakeFiles:
    def __init__(self, files=None):
        self.files = dict(files or {})

    def read(self, root, rel):
        return self.files.get(rel)

    def write(self, root, rel, data):
        self.files[rel] = data.encode() if isinstance(data, str) else data

    def remove(self, root, rel):
        self.files.pop(rel, None)


def make_ctx(
    agh=None,
    *,
    exposure="domain",
    domain=DOMAIN,
    mounted=True,
    running=True,
    files=None,
    password=PASSWORD,
    host=HOST,
):
    logs, progress = [], []
    ctx = SimpleNamespace(
        app=SimpleNamespace(id="adguard", exposure=exposure, options={}, host=host),
        settings=SimpleNamespace(domain=domain),
        http=FakeHttp(agh or FakeAdGuard()),
        docker=FakeDocker(mounted, running),
        files=FakeFiles(files),
        activity=SimpleNamespace(
            log=lambda action, detail: logs.append((action, detail))
        ),
        progress=progress.append,
        secrets=SimpleNamespace(
            get=lambda name: SimpleNamespace(reveal=lambda: password),
            kept=lambda name: False,
        ),
        remember=lambda v: None,
        scrub=lambda text: text.replace(PASSWORD, "<redacted>"),
    )
    ctx.logs, ctx.lines = logs, progress
    return ctx


@pytest.fixture(autouse=True)
def _no_sleep(monkeypatch):
    monkeypatch.setattr(formats, "_sleep", lambda s: None)


WANT = {
    "enabled": True,
    "server_name": HOST,
    "force_https": False,
    "port_https": 0,
    "port_dns_over_tls": 853,
    "port_dns_over_quic": 853,
    "certificate_path": CHAIN,
    "private_key_path": KEY,
    "certificate_chain": "",
    "private_key": "",
    "private_key_saved": False,
}
CS_ON = {**FRESH, **WANT}
CS_YAML = f"tls:\n  enabled: true\n  certificate_path: {CHAIN}\n  private_key_path: {KEY}\n".encode()

# the v1 production shape (2026-11-14, values replaced): TLS on, a 3-label server name, 443/853/853 and no
# certificate or key at all. Its DoH switch is the yaml key http.doh.insecure_enabled (true there); it is no TLS
# API field, and Stackhull never posts it.
V1_NO_CERT = {
    **FRESH,
    "enabled": True,
    "server_name": "adguard.example.com",
    "port_https": 443,
    "port_dns_over_tls": 853,
    "port_dns_over_quic": 853,
}
V1_NO_CERT_YAML = (
    b"http:\n  address: 0.0.0.0:3000\n  doh:\n    insecure_enabled: true\ndns:\n  allowed_clients:\n    - phone\n"
    b"tls:\n  enabled: true\n  server_name: adguard.example.com\n  port_https: 443\n  certificate_chain: ''\n"
    b"  private_key: ''\n  certificate_path: ''\n  private_key_path: ''\n"
)


def test_the_manifest_loads_with_853_opt_in_the_certs_mount_and_no_verify_ports():
    m = load_manifest(APP_DIR / "app.yml")
    ports = {(p.container, p.proto): p.default_host for p in m.containers.main.ports}
    assert (
        ports[(853, "tcp")] is None
        and ports[(853, "udp")] is None
        and ports[(53, "udp")] is None
    )
    assert (
        "certs" in m.capabilities
        and m.certs.pfx is False
        and tuple(m.certs.verify_ports) == ()
    )
    certs = [x for x in m.containers.main.mounts if x.kind == "certs"]
    assert [x.target for x in certs] == ["/opt/certs"]  # read-only by kind (render)
    assert (
        m.containers.main.mounts[0].target == "/opt/adguardhome/conf"
    )  # still the config dir
    items = {c.id: c.title for c in m.checklist}
    assert "853/tcp" in items["dot-doq"] and "wildcard" in items["dot-doq"]
    assert (
        "<clientid>.adguard.<domain>" in items["dot-doq-clients"]
        and "https://adguard.<domain>/dns-query/<clientid>"
        in items["dot-doq-clients"]
        and "allowed clients" in items["dot-doq-clients"]
    )


def test_configure_posts_the_cs_fields_and_keeps_every_other_field():
    agh = FakeAdGuard()
    ctx = make_ctx(agh)
    hooks.configure(ctx)
    (body,) = agh.posts
    assert {k: body[k] for k in WANT} == WANT
    # GET-then-merge: AdGuard's own fields are echoed back, status fields are not
    assert (
        body["serve_plain_dns"] is True
        and body["port_dnscrypt"] == 0
        and body["future_field"] == "kept"
    )
    assert not set(body) & hooks.STATUS_KEYS
    assert (
        "adguard.tls",
        {
            "ok": True,
            "enabled": True,
            "server_name": HOST,
            "not_after": "2027-02-01T00:00:00Z",
            "clientid_names": True,
        },
    ) in ctx.logs
    assert all(PASSWORD not in line for line in ctx.lines)


def test_an_already_applied_setup_is_not_posted_again():
    agh = FakeAdGuard(tls=CS_ON)
    ctx = make_ctx(agh)
    hooks.configure(ctx)
    assert agh.posts == [] and ctx.logs[-1][1]["ok"] is True


@pytest.mark.parametrize(
    "kw",
    [
        {"exposure": "lan"},
        {"exposure": "internal"},
        {"domain": None},
        {"mounted": False},
    ],
)
def test_configure_does_nothing_without_the_cert_mount_or_off_domain_exposure(kw):
    agh = FakeAdGuard()
    ctx = make_ctx(agh, **kw)
    hooks.configure(ctx)
    assert agh.posts == [] and ctx.logs == [] and agh.calls == []  # not even a login


def test_an_adopted_adguard_that_is_no_consumer_is_never_logged_into():
    # prod shape, v1 password not recorded yet: no login, no marker, no row (so no doctor warning)
    agh = FakeAdGuard(tls=V1_NO_CERT)
    ctx = make_ctx(
        agh,
        mounted=False,
        files={hooks.CONF: V1_NO_CERT_YAML},
        password="not-recorded-yet",
    )
    hooks.configure(ctx)
    assert (
        agh.calls == [] and ctx.logs == [] and hooks.TLS_FAILED not in ctx.files.files
    )


def test_the_fake_models_the_real_configure_a_path_that_does_not_load_changes_nothing():
    agh = FakeAdGuard(tls=CS_ON, loadable=())
    agh.logged_in = True
    got = agh.handle(
        "POST", "/control/tls/configure", {**CS_ON, "enabled": False}
    ).json()
    assert (
        got["valid_pair"] is False and agh.tls["enabled"] is True
    )  # 200, echoed, not applied


def test_a_cs_owned_setup_is_released_with_its_paths_cleared_when_the_mount_is_gone():
    agh = FakeAdGuard(tls=CS_ON, loadable=())  # the files went with the mount
    ctx = make_ctx(agh, mounted=False, files={hooks.CONF: CS_YAML})
    hooks.configure(ctx)
    (body,) = agh.posts
    assert {k: body[k] for k in hooks.RELEASED} == hooks.RELEASED and body[
        "future_field"
    ] == "kept"
    assert agh.tls["enabled"] is False and agh.tls["certificate_path"] == ""
    assert ctx.logs == [("adguard.tls", {"ok": True, "enabled": False})]


def test_a_release_adguard_did_not_apply_is_reported_as_not_applied():
    agh = FakeAdGuard(tls=CS_ON, loadable=())
    real = agh.handle

    def ignore_configure(method, path, body):
        if path == "/control/tls/configure":
            agh.posts.append(body)
            return Response(
                200, {}, json.dumps({**body, "valid_pair": False}).encode()
            )  # echoed, nothing applied
        return real(method, path, body)

    agh.handle = ignore_configure
    ctx = make_ctx(agh, mounted=False, files={hooks.CONF: CS_YAML})
    hooks.configure(ctx)
    action, detail = ctx.logs[-1]
    assert (
        detail["ok"] is False
        and detail["release"] is True
        and "did not apply" in detail["error"]
    )
    assert hooks.TLS_FAILED in ctx.files.files


def test_tls_on_with_no_certificate_is_taken_over_with_the_app_host():
    agh = FakeAdGuard(tls=V1_NO_CERT)
    ctx = make_ctx(agh)
    hooks.configure(ctx)
    (body,) = agh.posts
    assert {
        k: body[k] for k in WANT
    } == WANT  # server_name is adguard.example.com: the nested *.adguard.example.com carries the client names
    assert "allow_unencrypted_doh" not in body
    assert "adguard: TLS had no certificate; Stackhull now provides it" in ctx.lines
    assert ctx.logs[-1][1]["ok"] is True and ctx.logs[-1][1]["took_over"] is True


def test_cs_files_with_another_server_name_are_still_cs_owned():
    agh = FakeAdGuard(tls={**CS_ON, "server_name": "dns.example.com"})
    hooks.configure(make_ctx(agh))
    assert agh.posts[0]["server_name"] == HOST


def test_adopt_does_not_flag_the_no_certificate_v1_shape():
    assert (
        len(hooks.adopt(make_ctx(files={hooks.CONF: V1_NO_CERT_YAML}), None).checklist)
        == 1
    )


@pytest.mark.parametrize(
    "foreign",
    [
        {"enabled": True, "certificate_path": "/opt/adguardhome/conf/cert.pem"},
        {
            "enabled": True,
            "server_name": "dns.example.net",
            "certificate_path": "/opt/adguardhome/conf/cert.pem",
        },
        {"enabled": True, "certificate_chain": "LS0tLS1CRUdJTg=="},
        # off, but a certificate of its own is saved
        {"enabled": False, "certificate_path": "/opt/adguardhome/conf/cert.pem"},
        {"enabled": False, "certificate_chain": "LS0tLS1CRUdJTg=="},
        # a key of its own with no certificate is not "no certificate at all"
        {"enabled": True, "private_key_path": "/opt/adguardhome/conf/key.pem"},
        {"enabled": True, "private_key_saved": True},
        {"enabled": False, "private_key": "LS0tLS1CRUdJTg=="},
        # a path that climbs out of /opt/certs is not Stackhull's
        {
            "enabled": True,
            "certificate_path": "/opt/certs/../etc/cert.pem",
            "private_key_path": KEY,
        },
        {
            "enabled": True,
            "certificate_path": CHAIN,
            "private_key_path": "/opt/certs/./../k.pem",
        },
    ],
)
def test_a_foreign_tls_setup_is_never_overwritten_and_is_reported(foreign):
    agh = FakeAdGuard(tls={**FRESH, "server_name": DOMAIN, **foreign}, loadable=())
    ctx = make_ctx(agh)
    hooks.configure(ctx)  # never raises
    assert agh.posts == []
    action, detail = ctx.logs[-1]
    assert (
        action == "adguard.tls" and detail["ok"] is False and detail["foreign"] is True
    )
    assert hooks.TLS_FAILED in ctx.files.files


@pytest.mark.parametrize(
    "tls,owner",
    [
        ({"enabled": False}, "cs"),
        ({"enabled": True, "certificate_path": CHAIN, "private_key_path": KEY}, "cs"),
        ({"enabled": True}, "none"),
        ({"enabled": True, "certificate_path": "/opt/certs//current/x.pem"}, "foreign"),
        ({"enabled": True, "certificate_path": "/opt/certsx/current/x.pem"}, "foreign"),
    ],
)
def test_owner_rules(tls, owner):
    assert hooks._owner({**FRESH, **tls}) == owner


@pytest.mark.parametrize("break_it", ["status_500", "not_loaded", "login"])
def test_a_failure_is_logged_and_marked_never_raised(break_it):
    agh = FakeAdGuard(loadable=() if break_it == "not_loaded" else (CHAIN, KEY))
    if break_it == "status_500":
        agh.fail_status = 500
    ctx = make_ctx(agh, password="wrong" if break_it == "login" else PASSWORD)
    hooks.configure(ctx)
    action, detail = ctx.logs[-1]
    assert (
        action == "adguard.tls" and detail["ok"] is False and detail["foreign"] is False
    )
    assert b"DoT/DoQ were not set" in ctx.files.files[hooks.TLS_FAILED]
    assert any("the next configure retries" in line for line in ctx.lines)


def test_an_error_body_is_scrubbed_before_the_marker_and_the_row():
    agh = FakeAdGuard(tls=V1_NO_CERT)
    real = agh.handle
    agh.handle = lambda m, p, b: (
        Response(400, {}, f"bad request {PASSWORD}".encode())
        if p == "/control/tls/configure"
        else real(m, p, b)
    )
    ctx = make_ctx(agh)
    hooks.configure(ctx)
    marker = ctx.files.files[hooks.TLS_FAILED].decode()
    assert "400" in marker and PASSWORD not in marker and "<redacted>" in marker
    assert PASSWORD not in ctx.logs[-1][1]["error"] and all(
        PASSWORD not in line for line in ctx.lines
    )


def test_a_later_success_clears_the_failure_marker():
    ctx = make_ctx(files={hooks.TLS_FAILED: b"DoT/DoQ were not set: x"})
    hooks.configure(ctx)
    assert hooks.TLS_FAILED not in ctx.files.files and ctx.logs[-1][1]["ok"] is True


@pytest.mark.parametrize("exc", [HookRevoked, ScopeError])
def test_hook_revoked_and_scope_errors_are_re_raised_not_marked(exc):
    ctx = make_ctx()

    def boom(*a, **k):
        raise exc("x")

    ctx.http.post = boom
    with pytest.raises(exc):
        hooks.configure(ctx)
    assert ctx.logs == [] and hooks.TLS_FAILED not in ctx.files.files


def test_a_certificate_without_the_wildcard_is_flagged():
    ctx = make_ctx(FakeAdGuard(names=("adguard.example.com", "*.example.com")))
    hooks.configure(ctx)
    assert ctx.logs[-1][1]["clientid_names"] is False
    assert any("*.adguard.example.com" in line for line in ctx.lines)


def test_an_upgrade_keeps_the_old_naming_until_the_certificate_carries_the_nested_name():
    # a certificate issued before WP-357 lacks *.adguard.example.com: switching server_name to the app host
    # now would break DoT/DoQ for both schemes, so the hook keeps the apex until the reissue (on_cert_renew)
    agh = FakeAdGuard(names=("example.com", "*.example.com"))
    ctx = make_ctx(agh)
    hooks.configure(ctx)
    assert agh.posts[0]["server_name"] == HOST and agh.posts[-1]["server_name"] == DOMAIN
    assert ctx.logs[-1][1]["server_name"] == HOST and ctx.logs[-1][1]["clientid_names"] is False
    assert any(
        "old <clientid>.example.com naming until the certificate reissues" in line
        for line in ctx.lines
    )


def test_a_host_outside_the_zone_falls_back_to_the_apex_parent():
    # a routes.http.host override outside the zone keeps the old apex parent rather than a foreign name
    ctx = make_ctx(host="dns.other.net")
    hooks.configure(ctx)
    assert (
        ctx.logs[-1][1]["server_name"] == DOMAIN
        and ctx.logs[-1][1]["clientid_names"] is True
    )


def test_renewal_restarts_adguard_and_re_applies_the_settings():
    agh = FakeAdGuard()
    ctx = make_ctx(agh)
    res = hooks.on_cert_renew(ctx, SimpleNamespace(container_paths={}))
    assert res == RenewResult(True, "t0", "t1") and ctx.docker.restarts == [
        "cs-adguard"
    ]
    (body,) = agh.posts
    assert {k: body[k] for k in WANT} == WANT and ctx.logs[-1][1]["ok"] is True


def test_renewal_login_waits_out_503s_then_logs_in():
    agh = FakeAdGuard()
    agh.login_503 = 3
    ctx = make_ctx(agh)
    hooks.on_cert_renew(ctx, SimpleNamespace())
    assert (
        agh.calls.count(("POST", "/control/login")) == 4
        and ctx.logs[-1][1]["ok"] is True
    )


def test_renewal_fails_the_step_when_adguard_does_not_come_back(monkeypatch):
    monkeypatch.setattr(hooks, "UP_WAIT", 0.0)
    agh = FakeAdGuard()
    agh.down = True
    ctx = make_ctx(agh)
    with pytest.raises(RuntimeError, match="did not answer HTTP"):
        hooks.on_cert_renew(ctx, SimpleNamespace())
    assert (
        ctx.docker.restarts == ["cs-adguard"] and ctx.logs == []
    )  # not "TLS not applied": the app is down


def test_renewal_leaves_a_stopped_adguard_stopped():
    agh = FakeAdGuard()
    ctx = make_ctx(agh, running=False)
    assert hooks.on_cert_renew(ctx, SimpleNamespace()) == RenewResult(restarted=False)
    assert ctx.docker.restarts == [] and agh.calls == []


def test_a_failed_re_apply_on_renewal_does_not_fail_the_swap():
    agh = FakeAdGuard(loadable=())
    ctx = make_ctx(agh)
    assert hooks.on_cert_renew(ctx, SimpleNamespace()).restarted is True
    assert ctx.logs[-1][1]["ok"] is False


def test_adopt_notes_a_v1_tls_setup_and_writes_nothing():
    conf = b"http:\n  address: 0.0.0.0:3000\ntls:\n  enabled: true\n  certificate_path: /opt/adguardhome/conf/c.pem\n"
    ctx = make_ctx(files={hooks.CONF: conf})
    res = hooks.adopt(ctx, None)
    assert len(res.checklist) == 2 and "leaves it" in res.checklist[1]
    plain = make_ctx(files={hooks.CONF: b"http:\n  address: 0.0.0.0:3000\n"})
    assert len(hooks.adopt(plain, None).checklist) == 1


# the doctor side ---------------------------------------------------------------------------------------------


@pytest.fixture
def doctor(state_dir):
    from _lifecycle_helpers import make_runtime

    from stackhull.certs import adguard_tls as check

    rt = make_runtime(state_dir, APP_DIR.parent)
    box = SimpleNamespace(exposure="domain", consumers=["adguard"])

    def run(detail=None):
        records.upsert_app(
            rt.db, "adguard", options={}, exposure=box.exposure, auth_mode="app"
        )
        if detail is not None:
            activity.record(
                rt.db,
                actor="system",
                action=check.ACTION,
                target="adguard",
                detail=detail,
            )
        settings = SimpleNamespace(certs=SimpleNamespace(consumers=box.consumers))
        return check.check_adguard_tls(
            CheckContext(
                settings=settings,
                docker=None,
                paths=None,
                listen_port=0,
                host=None,
                db=rt.db,
                registry=None,
            )
        )

    box.run = run
    yield box
    rt.db.close()


def test_doctor_is_silent_until_the_hook_logged(doctor):
    assert doctor.run() is None


@pytest.mark.parametrize(
    "detail,status,word",
    [
        (
            {
                "ok": False,
                "foreign": False,
                "error": "AdGuard's TLS status returned 500",
            },
            "warn",
            "could not set",
        ),
        (
            {"ok": False, "foreign": True, "error": "AdGuard already serves TLS"},
            "warn",
            "already serves TLS",
        ),
        (
            {
                "ok": True,
                "enabled": True,
                "server_name": DOMAIN,
                "clientid_names": False,
            },
            "warn",
            "*.example.com",
        ),
        (
            {
                "ok": True,
                "enabled": True,
                "server_name": DOMAIN,
                "clientid_names": True,
            },
            "ok",
            "anyone who reaches 853",
        ),
        ({"ok": True, "enabled": False}, "ok", "off"),
    ],
)
def test_doctor_reports_the_newest_row(doctor, detail, status, word):
    res = doctor.run(detail)
    assert res.id == "apps.adguard_tls" and res.status == status and word in res.summary


@pytest.mark.parametrize("change", [{"consumers": []}, {"exposure": "lan"}])
def test_doctor_drops_an_old_row_once_adguard_is_no_consumer_or_off_domain(
    doctor, change
):
    doctor.run(
        {"ok": True, "enabled": True, "server_name": DOMAIN, "clientid_names": True}
    )
    for k, v in change.items():
        setattr(doctor, k, v)
    assert doctor.run() is None


def test_doctor_still_reports_a_failed_release(doctor):
    doctor.consumers = []
    res = doctor.run(
        {
            "ok": False,
            "foreign": False,
            "release": True,
            "error": "switching DoT/DoQ off failed: x",
        }
    )
    assert res.status == "warn" and "switching DoT/DoQ off failed" in res.summary
