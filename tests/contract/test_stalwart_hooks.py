"""Stalwart's ``configure`` / ``adopt`` hooks and the pure ``trusted_networks``."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from stackhull.render.files import open_subnets

from _links_helpers import LinkCtx

from stackhull.apps.manifest import load_manifest
from stackhull.core import activity
from stackhull.docker.controller import MANAGED_LABEL
from stackhull.lifecycle import hookctx
from stackhull.lifecycle.hooks import V1App
from stackhull.links.formats import toml_get, trusted_networks

BUNDLED = Path(__file__).parents[2] / "src" / "stackhull" / "apps"
FIRST_BOOT = "storage.data = " + chr(34) + "rocksdb" + chr(34) + chr(10)
V4, V6 = "172.30.0.0/24", "2001:db8:30::/64"
V4_OPEN = tuple(open_subnets(V4, "172.30.0.1"))  # a network's own gateway is never trusted
V6_OPEN = tuple(open_subnets(V6, "2001:db8:30::1"))
V015_FIRST_BOOT = """\
[server.listener.smtp]
bind = "[::]:25"
protocol = "smtp"

[server.listener.submissions]
bind = "[::]:465"
protocol = "smtp"
tls.implicit = true

[server.listener.imaptls]
bind = "[::]:993"
protocol = "imap"
tls.implicit = true

[storage]
data = "rocksdb"
blob = "rocksdb"

[store.rocksdb]
type = "rocksdb"
path = "/opt/stalwart/data"

[directory.internal]
type = "internal"
store = "rocksdb"

[tracer.log]
type = "log"
level = "info"

[authentication.fallback-admin]
user = "admin"
secret = "placeholder-not-a-real-secret"
"""
CERTS = {"Mounts": [{"Destination": "/opt/certs", "Source": "/x"}]}


def phase(env, name, *a, **kw):
    return hookctx.run_phase(LinkCtx(env.rt), "stalwart", name, *a, **kw)


def cfg(env):
    return env.dir("stalwart") / "etc" / "config.toml"


def put(env, text=FIRST_BOOT):
    cfg(env).parent.mkdir(parents=True, exist_ok=True)
    cfg(env).write_text(text, encoding="utf-8")


def text(env):
    return cfg(env).read_text(encoding="utf-8")


def stops(env):
    return len([c for c in env.rt.docker.calls if c.method == "stop_container"])


def with_certs(env):
    env.rt.docker.add_container(
        "cs-stalwart", project="cs-stalwart", service="main", labels={MANAGED_LABEL: "true"}, inspect_extra=CERTS
    )


def test_trusted_networks_puts_v4_before_v6():
    f = trusted_networks
    assert f([V6, V4]) == [V4, V6] and f([V4]) == [V4] and f([]) == []


def test_manifest_shape():
    m = load_manifest(BUNDLED / "stalwart" / "app.yml")
    assert m.containers.main.runs_as == "uid" and not m.containers.main.cap_add and not m.containers.main.sysctls
    assert [(r.entrypoint, r.port, r.tls, r.proxy_protocol) for r in m.routes.tcp] == [
        ("smtp", 25, "none", 2), ("smtps", 465, "passthrough", 2), ("imaps", 993, "passthrough", 2)
    ]
    assert all(r.host_sni == "*" for r in m.routes.tcp) and 443 not in {r.port for r in m.routes.tcp}
    assert m.certs.verify_ports == (465, 993) and m.snapshot.stop is True and m.auto_update.default is False
    assert [s.name for s in m.secrets] == ["admin_password", "admin_password_hash"]
    assert m.secrets[1].env == "CS_FALLBACK_ADMIN_HASH" and m.secrets[1].algo == "argon2id"
    assert m.login_check.expect == (401,) and [p.capability for p in m.provides] == ["mail-server"]


def test_configure_writes_the_managed_keys_with_one_stop(pilot):
    env = pilot("stalwart")
    put(env)
    with_certs(env)
    assert phase(env, "configure", mode="reconcile").ok and stops(env) == 1
    out = text(env)
    for lid in ("smtp", "submissions", "imaptls"):
        assert toml_get(out, f"server.listener.{lid}.proxy.trusted-networks") == [*V4_OPEN, *V6_OPEN]
    for lid in ("imap", "submission"):  # 143 and 587 take no PROXY header
        assert toml_get(out, f"server.listener.{lid}.proxy.trusted-networks") is None
    assert toml_get(out, "authentication.fallback-admin.user") == "admin"
    assert toml_get(out, "authentication.fallback-admin.secret") == "%{env:CS_FALLBACK_ADMIN_HASH}%"
    assert toml_get(out, "certificate.cs.cert") == "%{file:/opt/certs/current/fullchain.pem}%"
    assert toml_get(out, "certificate.cs.private-key") == "%{file:/opt/certs/current/privkey.pem}%"
    assert toml_get(out, "certificate.cs.default") is True
    assert toml_get(out, "server.http.use-x-forwarded") is True and toml_get(out, "storage.data") == "rocksdb"


def test_a_second_run_is_a_noop(pilot):
    env = pilot("stalwart")
    put(env)
    with_certs(env)
    assert phase(env, "configure", mode="reconcile").ok
    again = phase(env, "configure", mode="reconcile")
    assert again.ok and stops(env) == 1 and not again.files_changed


def test_no_certs_mount_removes_the_certificate_keys(pilot):
    env = pilot("stalwart")
    put(env)
    with_certs(env)
    assert phase(env, "configure", mode="reconcile").ok
    env.rt.docker.add_container("cs-stalwart", project="cs-stalwart", service="main", labels={MANAGED_LABEL: "true"})
    assert phase(env, "configure", mode="reconcile").ok
    assert toml_get(text(env), "certificate.cs.cert") is None
    assert toml_get(text(env), "certificate.cs.default") is None
    assert toml_get(text(env), "authentication.fallback-admin.user") == "admin"


def test_no_secret_value_reaches_config_toml(pilot):
    env = pilot("stalwart")
    put(env)
    with_certs(env)
    assert phase(env, "configure", mode="reconcile").ok
    for name in ("admin_password", "admin_password_hash"):
        assert env.key("stalwart", name) not in text(env)


def test_a_missing_config_is_an_operator_message(pilot):
    env = pilot("stalwart")
    res = phase(env, "configure", mode="reconcile")
    assert not res.ok and "Stalwart has not written etc/config.toml" in str(res.error)
    assert stops(env) == 0


def test_an_array_of_tables_fails_with_a_message_and_no_stop(pilot):
    env = pilot("stalwart")
    put(env, "[[server]]\nhostname = \"x\"\n")
    res = phase(env, "configure", mode="reconcile")
    assert not res.ok and "cannot be edited" in str(res.error)
    assert stops(env) == 0 and text(env).startswith("[[server]]")


def test_configure_edits_the_v015_first_boot_file_with_table_headers(pilot):
    env = pilot("stalwart")
    put(env, V015_FIRST_BOOT)
    with_certs(env)
    assert phase(env, "configure", mode="reconcile").ok and stops(env) == 1
    out = text(env)
    for lid in ("smtp", "submissions", "imaptls"):  # new keys land inside their own [server.listener.<id>] table
        assert toml_get(out, f"server.listener.{lid}.proxy.trusted-networks") == [*V4_OPEN, *V6_OPEN]
    assert toml_get(out, "authentication.fallback-admin.user") == "admin"
    assert toml_get(out, "authentication.fallback-admin.secret") == "%{env:CS_FALLBACK_ADMIN_HASH}%"
    assert out.count("[authentication.fallback-admin]") == 1 and "fallback-admin.secret" not in out
    assert toml_get(out, "certificate.cs.default") is True and toml_get(out, "storage.data") == "rocksdb"
    assert out.index("server.http.use-x-forwarded") < out.index("[server.listener.smtp]")  # a root key stays in the root
    again = phase(env, "configure", mode="reconcile")
    assert again.ok and stops(env) == 1 and not again.files_changed


def test_adopt_is_read_only_and_returns_four_notes(pilot):
    env = pilot("stalwart")
    env.rt.settings = env.rt.settings.model_copy(update={"edge": env.rt.settings.edge.model_copy(
        update={"domain": None})})  # without a domain there is no MTA-STS note  # fmt: skip
    put(env, 'authentication.fallback-admin.user = "admin"\n')
    before = text(env)
    res = phase(env, "adopt", V1App("Stalwart", "/old", {}, "sha256:0"), mode="adopt")
    assert res.ok and text(env) == before and stops(env) == 0
    notes = res.value.notes
    assert len(notes) == 4
    assert "PROXY" in notes[0] and "IPv6 /80" in notes[1] and "143 and 587" in notes[2] and "Credentials" in notes[3]


# the MTA-STS policy keys and the read-only DKIM read

ZONE = "example.com"
MANAGED_ADMIN = 'authentication.fallback-admin.user = "admin"\nauthentication.fallback-admin.secret = "%{env:CS_FALLBACK_ADMIN_HASH}%"\n'


def with_zone(env, zone=ZONE, dns_mode="review"):
    edge = env.rt.settings.edge.model_copy(update={"domain": zone})
    dns = env.rt.settings.dns.model_copy(update={"mode": dns_mode})
    env.rt.settings = env.rt.settings.model_copy(update={"edge": edge, "dns": dns})


def test_dns_off_leaves_the_mta_sts_keys_untouched(pilot):  # nothing changes until the opt-in
    env = pilot("stalwart")
    with_zone(env, dns_mode="off")
    v1 = 'session.mta-sts.mx = ["mx.example.net"]\nsession.mta-sts.mode = "enforce"\n'
    put(env, FIRST_BOOT + v1)
    with_certs(env)
    assert phase(env, "configure", mode="reconcile").ok
    out = text(env)
    assert toml_get(out, "session.mta-sts.mx") == ["mx.example.net"] and toml_get(out, "session.mta-sts.mode") == "enforce"
    assert toml_get(out, "session.mta-sts.max-age") is None
    assert not activity.list_recent(env.rt.db, 5, action="hook.stalwart.mta_sts", target="stalwart")
    res = phase(env, "adopt", V1App("Stalwart", "/old", {}, "sha256:0"), mode="adopt")
    assert res.ok and not any("MTA-STS" in n for n in res.value.notes)


@pytest.mark.parametrize("mode", ["review", "auto"])
def test_dns_review_and_auto_write_the_mta_sts_keys(pilot, mode):
    env = pilot("stalwart")
    with_zone(env, dns_mode=mode)
    put(env, FIRST_BOOT)
    with_certs(env)
    assert phase(env, "configure", mode="reconcile").ok
    out = text(env)
    assert toml_get(out, "session.mta-sts.mx") == [f"mail.{ZONE}"]
    assert toml_get(out, "session.mta-sts.mode") == "testing" and toml_get(out, "session.mta-sts.max-age") == "7d"
    assert activity.list_recent(env.rt.db, 5, action="hook.stalwart.mta_sts", target="stalwart")


def test_configure_sets_the_mta_sts_policy_and_is_idempotent(pilot):
    env = pilot("stalwart")
    with_zone(env)
    put(env, V015_FIRST_BOOT)
    with_certs(env)
    assert phase(env, "configure", mode="reconcile").ok and stops(env) == 1
    out = text(env)
    assert toml_get(out, "session.mta-sts.mode") == "testing"  # the default of settings.dns.mta_sts_mode
    assert toml_get(out, "session.mta-sts.mx") == [f"mail.{ZONE}"]
    assert toml_get(out, "session.mta-sts.max-age") == "7d"
    again = phase(env, "configure", mode="reconcile")
    assert again.ok and stops(env) == 1 and not again.files_changed and text(env) == out


def test_configure_replaces_a_v1_mta_sts_mx(pilot):
    env = pilot("stalwart")
    with_zone(env)
    put(env, FIRST_BOOT + 'session.mta-sts.mx = ["mx.example.net"]\nsession.mta-sts.mode = "testing"\n')
    with_certs(env)
    assert phase(env, "configure", mode="reconcile").ok
    out = text(env)
    assert toml_get(out, "session.mta-sts.mx") == [f"mail.{ZONE}"] and toml_get(out, "session.mta-sts.mode") == "testing"


def test_configure_writes_the_mode_setting(pilot):
    env = pilot("stalwart")
    with_zone(env)
    dns = env.rt.settings.dns.model_copy(update={"mta_sts_mode": "enforce"})
    env.rt.settings = env.rt.settings.model_copy(update={"dns": dns})
    put(env, V015_FIRST_BOOT)
    with_certs(env)
    assert phase(env, "configure", mode="reconcile").ok
    assert toml_get(text(env), "session.mta-sts.mode") == "enforce"
    again = phase(env, "configure", mode="reconcile")
    assert again.ok and not again.files_changed


def test_no_domain_leaves_the_mta_sts_keys_alone(pilot):
    env = pilot("stalwart")
    with_zone(env, None)
    put(env)
    with_certs(env)
    assert phase(env, "configure", mode="reconcile").ok
    assert toml_get(text(env), "session.mta-sts.mx") is None


def test_adopt_notes_the_mta_sts_mx_change(pilot):
    env = pilot("stalwart")
    with_zone(env)
    put(env, 'authentication.fallback-admin.user = "admin"\nsession.mta-sts.mx = ["mx.example.net"]\n')
    before = text(env)
    res = phase(env, "adopt", V1App("Stalwart", "/old", {}, "sha256:0"), mode="adopt")
    assert res.ok and text(env) == before
    assert res.value.notes[-1] == f"the MTA-STS policy mx becomes mail.{ZONE} (mode testing, max-age 7d)"


class _Secret:
    def __init__(self, value):
        self.value = value

    def reveal(self):
        return self.value


class _DkimCtx:
    def __init__(self, cfg_text, *, password="synthetic-pw", status=200, payload=None, fail=None):
        from stackhull.core.secrets import SecretNotFound

        self._cfg, self._pw, self.calls = cfg_text, password, []
        self._status, self._payload, self._fail, self._nf = status, payload, fail, SecretNotFound
        self.secrets, self.files, self.http = self, self, self

    def get(self, name, headers=None, **kw):
        if headers is None:  # ctx.secrets.get(name)
            if self._pw is None:
                raise self._nf(name)
            return _Secret(self._pw)
        self.calls.append((name, headers))
        if self._fail:
            raise self._fail
        import json as _json

        body = _json.dumps(self._payload).encode()
        return hookctx.Response(self._status, {}, body)

    def read(self, kind, path):
        return None if self._cfg is None else self._cfg.encode()


def dkim_hook(env):
    return hookctx.loader_for(env.rt.registry).function("stalwart", "dkim_records")


def test_dkim_records_reads_stalwart_records_as_the_fallback_admin(pilot):
    fn = dkim_hook(pilot("stalwart"))
    data = [{"type": "TXT", "name": "s1._domainkey.example.com.", "content": "v=DKIM1; p=c3ludGg", "x": 1}]
    ctx = _DkimCtx(MANAGED_ADMIN, payload={"data": data})
    assert fn(ctx, ZONE) == {"data": [{"type": "TXT", "name": "s1._domainkey.example.com.",
                                       "content": "v=DKIM1; p=c3ludGg"}]}  # fmt: skip
    (path, headers), = ctx.calls
    assert path == "/api/dns/records/example.com" and headers["Authorization"].startswith("Basic ")


def test_dkim_records_failures_are_reasons_without_values(pilot):
    fn = dkim_hook(pilot("stalwart"))
    assert fn(_DkimCtx(MANAGED_ADMIN, password=None), ZONE) == {"reason": "no admin stored"}
    assert fn(_DkimCtx('authentication.fallback-admin.user = "x"\n'), ZONE) == {"reason": "fallback admin not managed"}
    assert fn(_DkimCtx(None), ZONE) == {"reason": "config unreadable"}
    assert fn(_DkimCtx(MANAGED_ADMIN), "x/../y") == {"reason": "bad zone"}
    assert fn(_DkimCtx(MANAGED_ADMIN, status=401, payload={}), ZONE) == {"reason": "http 401"}
    assert fn(_DkimCtx(MANAGED_ADMIN, payload={"error": "x"}), ZONE) == {"reason": "unexpected shape"}
    assert fn(_DkimCtx(MANAGED_ADMIN, payload={"data": ["x"]}), ZONE) == {"reason": "unexpected shape"}
    assert fn(_DkimCtx(MANAGED_ADMIN, fail=OSError("synthetic-pw leaked?")), ZONE) == {"reason": "request failed"}


def test_dkim_records_is_a_read_only_check_phase():
    from stackhull.lifecycle.hooks import PHASES

    assert PHASES["dkim_records"] == (("zone",), 30)


# generation 1 (Stalwart 1.x) over JMAP, against the fake

from fakes.stalwart_jmap import FakeStalwartJmap  # noqa: E402

from stackhull.apps.generations import set_generation  # noqa: E402
from stackhull.links.stalwart_jmap import LISTENERS, StalwartJmap  # noqa: E402


def g1(env, monkeypatch, *, zone=ZONE, dns_mode="review", certs=True, password=None):
    """A generation-1 host: the row is written, the fake answers on the bridge, ``cs-admin@<zone>`` can log in."""
    with_zone(env, zone, dns_mode)
    set_generation(env.rt.db, "stalwart", 1)
    if certs:
        with_certs(env)
    pw = password or env.key("stalwart", "admin_password")
    fake = FakeStalwartJmap(f"cs-admin@{zone}", pw)
    fake.add("Domain", name=zone)
    seed_marker(env, "1.2.4\n")  # the role step is done on this host for the newest release that adds permissions
    monkeypatch.setattr(hookctx, "_transport", fake.transport)
    return fake


def seed_marker(env, text):
    """Write the role-permission marker where the hook's ``config`` root is (the g1 ``etc`` mount)."""
    path = env.dir("stalwart") / "g1" / "etc" / "cs-role-permissions"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def listener(fake, name):
    return fake.named("NetworkListener", name)


def test_g1_configure_sets_the_listeners_once(pilot, monkeypatch):
    env = pilot("stalwart")
    fake = g1(env, monkeypatch)
    res = phase(env, "configure", mode="reconcile")
    assert res.ok and stops(env) == 0 and res.files_changed == 0
    for name, (port, protocol, implicit, _use_tls) in LISTENERS.items():
        got = listener(fake, name)
        assert got["bind"] == {f"[::]:{port}": True} and got["protocol"] == protocol and got["implicitTls"] is implicit
    for name in ("smtp", "submissions", "imaps"):
        assert set(listener(fake, name)["overrideProxyTrustedNetworks"]) == {*V4_OPEN, *V6_OPEN}
    for name in ("imap", "submission", "http"):  # 143, 587 and 8080 take no PROXY header
        assert not listener(fake, name)["overrideProxyTrustedNetworks"]
    assert fake.single["Http"]["clientIpSource"] == "xForwardedFor"
    assert fake.single["SystemSettings"]["defaultHostname"] == f"mail.{ZONE}"  # Autodiscover's EAS host, never the container id
    writes = fake.writes
    again = phase(env, "configure", mode="reconcile")
    assert again.ok and fake.writes == writes and again.writes == 0 and not again.files_changed


def test_g1_configure_turns_stalwart_acme_off_and_points_at_the_cs_certificate(pilot, monkeypatch):
    env = pilot("stalwart")
    fake = g1(env, monkeypatch)
    assert phase(env, "configure", mode="reconcile").ok
    dom = fake.named("Domain", ZONE)
    assert dom["certificateManagement"] == {"@type": "Manual"} and dom["dnsManagement"] == {"@type": "Manual"}
    (cid, cert), = fake.data["Certificate"].items()
    assert cert["certificate"] == {"@type": "File", "filePath": "/opt/certs/current/fullchain.pem"}
    assert cert["privateKey"] == {"@type": "File", "filePath": "/opt/certs/current/privkey.pem"}
    assert fake.single["SystemSettings"]["defaultCertificateId"] == cid


def test_g1_configure_without_the_certs_mount_adds_no_certificate(pilot, monkeypatch):
    env = pilot("stalwart")
    fake = g1(env, monkeypatch, certs=False)
    assert phase(env, "configure", mode="reconcile").ok and not fake.data["Certificate"]


@pytest.mark.parametrize("mode", ["testing", "enforce"])
def test_g1_mta_sts_follows_the_setting(pilot, monkeypatch, mode):
    env = pilot("stalwart")
    fake = g1(env, monkeypatch)
    dns = env.rt.settings.dns.model_copy(update={"mta_sts_mode": mode})
    env.rt.settings = env.rt.settings.model_copy(update={"dns": dns})
    assert phase(env, "configure", mode="reconcile").ok
    sts = fake.single["MtaSts"]
    assert sts["mode"] == mode and set(sts["mxHosts"]) == {f"mail.{ZONE}"} and sts["maxAge"] == 7 * 86400 * 1000
    row = activity.list_recent(env.rt.db, 5, action="hook.stalwart.mta_sts", target="stalwart")
    assert row and row[0].detail["mode"] == mode


def test_g1_dns_off_leaves_mta_sts_alone(pilot, monkeypatch):
    env = pilot("stalwart")
    fake = g1(env, monkeypatch, dns_mode="off")
    before = dict(fake.single["MtaSts"])
    assert phase(env, "configure", mode="reconcile").ok and fake.single["MtaSts"] == before
    assert not activity.list_recent(env.rt.db, 5, action="hook.stalwart.mta_sts", target="stalwart")


def test_g1_dry_run_sends_no_set(pilot, monkeypatch):
    env = pilot("stalwart")
    fake = g1(env, monkeypatch)
    assert phase(env, "configure", mode="reconcile", dry_run=True).ok
    assert fake.writes == 0 and not fake.data["NetworkListener"]


def test_g1_configure_failures_are_operator_messages_without_the_password(pilot, monkeypatch):
    env = pilot("stalwart")
    fake = g1(env, monkeypatch)
    pw = env.key("stalwart", "admin_password")
    fake.password = "something-else"
    res = phase(env, "configure", mode="reconcile")
    assert not res.ok and "refused" in str(res.error) and pw not in str(res.error)
    fake.password, fake.mode = pw, "5xx"
    res = phase(env, "configure", mode="reconcile")
    assert not res.ok and "management API failed" in str(res.error) and pw not in str(res.error)


def test_g1_configure_without_a_domain_does_nothing(pilot, monkeypatch):
    env = pilot("stalwart")
    fake = g1(env, monkeypatch)
    with_zone(env, None)
    assert phase(env, "configure", mode="reconcile").ok and fake.writes == 0 and not fake.requests


def test_g1_verify_accepted_and_refused(pilot, monkeypatch):
    env = pilot("stalwart")
    fake = g1(env, monkeypatch)
    ok = phase(env, "verify_credentials", mode="verify")
    assert ok.ok and ok.value["admin_password"].state == "accepted"
    fake.password = "something-else"
    bad = phase(env, "verify_credentials", mode="verify")
    assert bad.ok and bad.value["admin_password"].state == "rejected"
    fake.password, fake.mode = env.key("stalwart", "admin_password"), "5xx"
    assert phase(env, "verify_credentials", mode="verify").value["admin_password"].state == "unknown"


def test_g1_dkim_records_returns_the_zone_file(pilot, monkeypatch):
    env = pilot("stalwart")
    fake = g1(env, monkeypatch)
    res = phase(env, "dkim_records", ZONE, mode="check")
    assert res.ok and "_domainkey" in res.value["zone_file"] and fake.writes == 0
    fake.password = "something-else"
    assert phase(env, "dkim_records", ZONE, mode="check").value == {"reason": "http 401"}
    fake.password, fake.mode = env.key("stalwart", "admin_password"), "5xx"
    assert phase(env, "dkim_records", ZONE, mode="check").value == {"reason": "request failed"}


# a fresh generation-1 install bootstraps through a one-shot recovery container

from fakes.stalwart_bootstrap import FreshStalwart  # noqa: E402

from stackhull.apps.generations import installed_generation, pin_fresh_generation  # noqa: E402
from stackhull.core.settings import SettingsStore  # noqa: E402

MOUNTS = {"Mounts": [
    {"Source": "/srv/cfg/Stalwart/g1/etc", "Destination": "/etc/stalwart", "RW": True},
    {"Source": "/srv/cfg/Stalwart/g1/data", "Destination": "/var/lib/stalwart", "RW": True},
    {"Source": "/srv/certs", "Destination": "/opt/certs", "RW": False},
], "HostConfig": {"GroupAdd": ["911"]}}


def fresh(env, monkeypatch):
    """A just-installed generation-1 host: main is up on the StackHull network, the store has no account yet."""
    with_zone(env)
    set_generation(env.rt.db, "stalwart", 1)
    docker, net = env.rt.docker, env.rt.settings.network.name
    if net not in docker.networks:
        docker.add_network(net, subnets=["172.30.0.0/24"])
    docker.add_container("cs-stalwart", image="example.com/stalwart:1", project="cs-stalwart", service="main",
                         labels={MANAGED_LABEL: "true"}, networks=[net], inspect_extra=MOUNTS)
    fake = FreshStalwart(docker)
    monkeypatch.setattr(hookctx, "_transport", fake.transport)
    return fake


def helper_calls(env):
    return [c for c in env.rt.docker.calls if c.method == "start_helper"]


def test_pre_install_writes_the_store_config_only_for_generation_one(pilot):
    env = pilot("stalwart")
    assert phase(env, "pre_install").ok
    assert not (env.dir("stalwart") / "config.json").exists()  # generation 0: nothing
    set_generation(env.rt.db, "stalwart", 1)
    assert phase(env, "pre_install").ok
    written = [p for p in env.cfg.rglob("config.json")]
    assert len(written) == 1 and "RocksDb" in written[0].read_text(encoding="utf-8")


def test_a_fresh_g1_install_bootstraps_once_and_leaves_no_helper(pilot, monkeypatch):
    env = pilot("stalwart")
    seen = []
    real = StalwartJmap.set_hostname

    def spy(self, host, **kw):
        seen.append((host, kw.get("default_domain_id"), kw.get("apply")))
        return real(self, host, **kw)

    monkeypatch.setattr(StalwartJmap, "set_hostname", spy)
    fake = fresh(env, monkeypatch)
    # a fresh 1.2.3 store seeds an unresolved placeholder defaultDomainId (seen on a real host)
    fake.single["SystemSettings"]["defaultDomainId"] = "p333333333333"
    res = phase(env, "configure", mode="install")
    assert res.ok, res.message
    (call,) = helper_calls(env)
    assert call.args["env"] == ["STALWART_RECOVERY_ADMIN"] and call.args["image"].startswith("sha256:")
    assert ("/srv/certs", "/opt/certs", True) in call.args["mounts"]
    assert call.args["group_add"] == ["911"]  # main's groups: the image user reads the 0750 cert store
    assert call.args["labels"] == {"io.stackhull.helper": "stalwart"}
    docker = env.rt.docker
    assert not [n for n in docker.containers if n.endswith("-bootstrap")]  # removed again
    assert docker.containers["cs-stalwart"].status == "running"  # the normal container is back
    assert fake.helper_requests and fake.main_requests  # the helper did the setup, the app answered after
    pw = env.key("stalwart", "admin_password")
    assert fake.logins == {f"cs-admin@{ZONE}": pw}
    acct = fake.named("Account", "cs-admin")
    assert acct["roles"] == {"@type": "Admin"} and fake.named("Domain", ZONE)
    for name, (port, *_rest) in LISTENERS.items():
        assert listener(fake, name)["bind"] == {f"[::]:{port}": True}
    assert fake.single["Http"]["clientIpSource"] == "xForwardedFor"
    # a fresh 1.2 store has an absent or unresolved placeholder defaultDomainId, and its
    # SystemSettings patch validates that required field
    did = fake.named("Domain", ZONE)["id"]
    assert seen and all(host == f"mail.{ZONE}" and dom == did and apply for host, dom, apply in seen)
    assert fake.single["SystemSettings"]["defaultDomainId"] == did


def test_the_bootstrap_leaks_neither_the_variable_nor_the_password(pilot, monkeypatch, caplog):
    """The recovery password and ``STALWART_RECOVERY_ADMIN=`` reach no log, activity row, db row or call record."""
    import json
    import secrets

    from stackhull.core import activity

    known = "known-recovery-password-for-the-test"
    monkeypatch.setattr(secrets, "token_urlsafe", lambda n=32: known)
    env = pilot("stalwart")
    fresh(env, monkeypatch)
    ctx = LinkCtx(env.rt)
    res = hookctx.run_phase(ctx, "stalwart", "configure", mode="install")
    assert res.ok, res.message
    db = env.rt.db
    blobs = [*ctx.lines, caplog.text, res.message or ""]
    blobs += [json.dumps(r.detail) + r.action for r in activity.list_recent(db, 500)]
    for table in ("deployments", "apps", "jobs", "app_generations"):
        blobs.append(json.dumps([tuple(r) for r in db.connection().execute(f"SELECT * FROM {table}")]))  # noqa: S608  # nosec B608
    blobs += [str(c.args) for c in env.rt.docker.calls]
    for blob in blobs:
        assert known not in blob and "STALWART_RECOVERY_ADMIN=" not in blob
    (call,) = helper_calls(env)
    assert call.args["env"] == ["STALWART_RECOVERY_ADMIN"]  # a key of the call; the value is not recorded
    assert not [n for n in env.rt.docker.containers if n.endswith("-bootstrap")]


def test_a_second_run_with_a_working_admin_does_nothing(pilot, monkeypatch):
    env = pilot("stalwart")
    fake = fresh(env, monkeypatch)
    assert phase(env, "configure", mode="install").ok
    writes = fake.writes
    again = phase(env, "configure", mode="install")
    assert again.ok and len(helper_calls(env)) == 1 and fake.writes == writes


def test_a_failure_in_the_setup_removes_the_helper_and_restarts_the_app(pilot, monkeypatch):
    env = pilot("stalwart")
    fake = fresh(env, monkeypatch)
    fake.mode = "5xx"
    res = phase(env, "configure", mode="install")
    assert not res.ok
    docker = env.rt.docker
    assert not [n for n in docker.containers if n.endswith("-bootstrap")]
    assert docker.containers["cs-stalwart"].status == "running"


def test_a_leftover_helper_of_a_dead_run_is_replaced(pilot, monkeypatch):
    env = pilot("stalwart")
    fresh(env, monkeypatch)
    env.rt.docker.add_container("cs-stalwart-bootstrap", labels={MANAGED_LABEL: "true"})
    assert phase(env, "configure", mode="install").ok
    assert not [n for n in env.rt.docker.containers if n.endswith("-bootstrap")]


def test_dry_run_and_other_modes_do_not_bootstrap(pilot, monkeypatch):
    env = pilot("stalwart")
    fake = fresh(env, monkeypatch)
    assert phase(env, "configure", mode="install", dry_run=True).ok
    res = phase(env, "configure", mode="reconcile")  # a later run never re-creates the admin
    assert not res.ok and not helper_calls(env) and fake.writes == 0


def test_generation_zero_install_never_bootstraps(pilot):
    env = pilot("stalwart")
    put(env)
    assert phase(env, "configure", mode="install").ok
    assert not helper_calls(env) and installed_generation(env.rt.db, "stalwart") == 0


def test_a_fresh_install_pins_g1_once_and_an_installed_host_stays_g0(state_dir):
    from stackhull.apps.registry import Registry
    from stackhull.core.db import Database

    db = Database(state_dir.db)
    db.migrate()
    rt = SimpleNamespace(db=db, registry=Registry.load())
    rt.settings = SettingsStore(db).load()
    pin_fresh_generation(rt, "stalwart")
    assert installed_generation(db, "stalwart") == 1  # no setting: a fresh install is 1.1.1
    set_generation(db, "stalwart", 0)
    pin_fresh_generation(rt, "stalwart")
    assert installed_generation(db, "stalwart") == 0  # a row is never overwritten
    db.close()


def test_the_hook_view_and_the_manifest_agree_on_a_pending_fresh_pick(state_dir):
    from stackhull.apps.generations import generation_for, manifest_for
    from stackhull.apps.registry import Registry
    from stackhull.core.db import Database

    db = Database(state_dir.db)
    db.migrate()
    rt = SimpleNamespace(db=db, registry=Registry.load())
    rt.settings = SettingsStore(db).load()
    # never installed, no row yet: both already say generation 1
    assert generation_for(rt, "stalwart") == 1 == hookctx._generation(rt, "stalwart")
    assert manifest_for(rt, "stalwart").containers.main.runs_as == "image"
    set_generation(db, "stalwart", 0)  # a recorded row wins over the fresh pick
    assert generation_for(rt, "stalwart") == 0 == hookctx._generation(rt, "stalwart")
    db.close()


# the restore does not depend on the hook's context, and a dead run leaves nothing behind

from stackhull.lifecycle.hooks import HookRevoked  # noqa: E402


def test_a_revoked_hook_still_leaves_the_app_running_and_no_helper(pilot, monkeypatch):
    env = pilot("stalwart")
    fresh(env, monkeypatch)
    real = hookctx._transport

    def revoked(*a, **kw):  # the hook's time ends once the helper is running
        if any(n.endswith("-bootstrap") for n in env.rt.docker.containers):
            raise HookRevoked("the hook ran out of time")
        return real(*a, **kw)

    monkeypatch.setattr(hookctx, "_transport", revoked)
    res = phase(env, "configure", mode="install")
    assert not res.ok
    docker = env.rt.docker
    assert not [n for n in docker.containers if n.endswith("-bootstrap")]
    assert docker.containers["cs-stalwart"].status == "running"
    drops = [c for c in docker.calls if c.method == "remove_container" and c.args["name"].endswith("-bootstrap")]
    assert drops and all(c.args["force"] is True for c in drops)  # a running helper is removed by force


def test_too_little_time_stops_nothing(pilot, monkeypatch):
    env = pilot("stalwart")
    fake = fresh(env, monkeypatch)
    mod = hookctx.loader_for(env.rt.registry).module("stalwart")
    monkeypatch.setattr(mod, "MIN_BOOTSTRAP", 1e9)
    res = phase(env, "configure", mode="install")
    assert not res.ok and "too little time" in res.message
    assert not helper_calls(env) and stops(env) == 0 and fake.writes == 0
    assert env.rt.docker.containers["cs-stalwart"].status == "running"


def test_a_fresh_install_without_a_domain_says_so(pilot, monkeypatch):
    env = pilot("stalwart")
    fresh(env, monkeypatch)
    with_zone(env, zone="")
    res = phase(env, "configure", mode="install")
    assert not res.ok and "mail domain" in res.message
    assert not helper_calls(env)


def test_the_startup_sweep_removes_a_leftover_helper_and_starts_the_app(pilot, monkeypatch):
    from stackhull.lifecycle.helper_sweep import sweep_helpers

    env = pilot("stalwart")
    fresh(env, monkeypatch)
    docker = env.rt.docker
    docker.stop_container("cs-stalwart")
    docker.add_container("cs-stalwart-bootstrap", labels={MANAGED_LABEL: "true", hookctx.HELPER_LABEL: "stalwart"})
    docker.add_container("cs-other", labels={MANAGED_LABEL: "true"})
    assert sweep_helpers(env.rt) == ["cs-stalwart-bootstrap"]
    assert "cs-stalwart-bootstrap" not in docker.containers and "cs-other" in docker.containers
    assert docker.containers["cs-stalwart"].status == "running"
    assert sweep_helpers(env.rt) == []  # nothing left: a second start changes nothing


def test_wait_ready_treats_a_half_answered_request_as_not_ready(monkeypatch):
    import http.client

    monkeypatch.setattr(hookctx.time, "sleep", lambda s: None)
    ctx = SimpleNamespace(live=lambda: None, remaining=lambda: 100.0)
    answers = [http.client.BadStatusLine("x"), http.client.RemoteDisconnected("x"), "ok"]
    client = hookctx.Http(ctx, lambda: "http://127.0.0.1:1")

    def get(path):
        item = answers.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    client.get = get
    client.wait_ready("/", 60.0)
    assert not answers
    answers[:] = [http.client.BadStatusLine("x")] * 50
    monkeypatch.setattr(hookctx.time, "monotonic", iter(range(0, 1000, 40)).__next__)
    with pytest.raises(OSError):
        client.wait_ready("/", 60.0)  # past the deadline a half answer is reported as an OSError


def restarts(env):
    return len([c for c in env.rt.docker.calls if c.method == "restart_container"])


def test_g1_configure_restarts_stalwart_only_when_a_listener_or_the_certificate_changed(pilot, monkeypatch):
    """1.1.1 binds listeners at start: a JMAP listener/certificate change waits for a restart (seen on a clone run)."""
    env = pilot("stalwart")
    fake = g1(env, monkeypatch)
    res = phase(env, "configure", mode="reconcile")
    assert res.ok and restarts(env) == 1
    assert phase(env, "configure", mode="reconcile").ok and restarts(env) == 1  # nothing changed: no restart
    fake.single["MtaSts"]["mode"] = "none"  # a change a running 1.1.1 takes live
    assert phase(env, "configure", mode="reconcile").ok and restarts(env) == 1
    listener(fake, "imaps")["implicitTls"] = False
    assert phase(env, "configure", mode="reconcile").ok and restarts(env) == 2
    fake.single["SystemSettings"]["defaultHostname"] = "retired-host"  # bound at start like the listeners
    assert phase(env, "configure", mode="reconcile").ok and restarts(env) == 3
