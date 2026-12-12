"""Migration steps 1-3 (freeze, network adoption, secrets, keys, registry auths)."""

from __future__ import annotations

import base64
import json
import subprocess
from contextlib import contextmanager
from datetime import UTC, datetime

import pytest
from v1_fixture import build_v1

from stackhull.apps.registry import Registry
from stackhull.core.jobs import JobCancelled
from stackhull.core.paths import StatePaths
from stackhull.core.secrets import SecretStore
from stackhull.core.settings import SettingsStore
from stackhull.core.systemd import Systemd
from stackhull.migrate import apply as A
from stackhull.migrate.apply import Env, Seams, StepError, run_apply
from stackhull.migrate.dryrun import Probes, run_dry_run
from stackhull.migrate.ledger import Ledger
from stackhull.migrate.readonly import ReadOnlyDocker
from stackhull.migrate.steps import s01_freeze as S1
from stackhull.migrate.steps import s02_network as S2
from stackhull.migrate.steps import s03_secrets as S3

FAKE = "FAKE-SECRET-do-not-use"
TIMER, UPD, DASH = "cognitivesystems-update.timer", "cognitivesystems-update.service", "cognitivesystems-dashboard.service"
UNITS = [
    {"name": TIMER, "active": "active", "enabled": "enabled"},
    {"name": UPD, "active": "inactive", "enabled": "static"},
    {"name": DASH, "active": "active", "enabled": "enabled"},
]  # fmt: skip


class Ctx:
    """A job context stand-in."""

    def __init__(self):
        self.logs, self.cancelled = [], False

    def log(self, msg):
        self.logs.append(msg)

    def step(self, name):
        pass

    def progress(self, pct, note=None):
        pass

    def check_cancel(self):
        if self.cancelled:
            raise JobCancelled("cancelled")

    @contextmanager
    def locked(self, *names):
        yield


class Rt:
    """The runtime parts the steps use, over real stores in a temp dir."""

    def __init__(self, root, docker, db):
        self.paths = StatePaths(root)
        self.paths.secrets.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.docker, self.db = docker, db
        self.store, self.secrets = SettingsStore(db), SecretStore(self.paths, db)

    @property
    def settings(self):
        return self.store.load()


class Sd:
    """A recording ``systemctl``: ``active`` names answer ``is-active`` 0, ``fail`` verbs+units exit 1."""

    def __init__(self, active=(), fail=()):
        self.calls, self.active, self.fail = [], set(active), set(fail)

    def __call__(self, argv):
        self.calls.append(argv[1:])
        verb, unit = argv[1], argv[-1]
        bad = (verb, unit) in self.fail or (verb == "is-active" and unit not in self.active)
        return subprocess.CompletedProcess(argv, 1 if bad else 0, "", "")

    def verbs(self, verb):
        return [c[-1] for c in self.calls if c[0] == verb]


@pytest.fixture
def db(tmp_path, fresh_db):
    d = fresh_db(tmp_path / "cs.db")
    yield d
    d.close()


@pytest.fixture
def fx(tmp_path):
    return build_v1(tmp_path, extras=True)


@pytest.fixture
def report(fx, tmp_path):
    rep = run_dry_run(fx.state_path, ReadOnlyDocker(fx.docker), fx.env, Registry.load(),
                      state_dir=tmp_path / "mgr" / "state", probes=Probes(statvfs=None))  # fmt: skip
    doc = rep.to_dict()
    doc["blockers"] = []
    doc["generated_at"] = datetime.now(UTC).isoformat()
    doc["plan"]["units"], doc["plan"]["dashboard"] = UNITS, {"kind": "unit", "unit": DASH}
    doc["plan"]["settings"] |= {"config_root": "/srv/v1/config", "data_root": "/srv/v1/storage/data"}  # POSIX only
    return doc


@pytest.fixture
def rt(tmp_path, fx, db):
    (tmp_path / "state").mkdir()
    return Rt(tmp_path / "state", fx.docker, db)


def make_env(rt, fx, report, sd=None, **seams):
    led = Ledger.create(rt.paths.root, report["id"])
    return Env(rt, Ctx(), report, led, Systemd(run=sd or Sd()), fx.env, Seams(**seams))


def blob(env):
    """Everything an operator could read afterwards: the job log and every ledger file."""
    files = (p.read_text("utf-8", "replace") for p in env.ledger.run_dir.rglob("*") if p.is_file())
    return "\n".join([*env.ctx.logs, *files])


# ------------------------------------------------------------------ registration


def test_steps_1_to_3_follow_step_0():
    from stackhull.migrate import steps  # noqa: F401

    assert [s.id for s in A.STEPS] == ["s0", "s1", "s2", "s3", "s4", "s7a", "s5", "s6", "s7b", "s8", "s9", "s10", "s11"]
    assert [s.undo is not None for s in A.STEPS] == [False, True, False, False, True, False, True, True, False, True, False, True, False]


# ------------------------------------------------------------------ step 1


def test_freeze_disables_the_timer_and_dashboard_and_undo_restores_them(rt, fx, report):
    sd = Sd(active={UPD})
    env = make_env(rt, fx, report, sd)
    S1.do(env)
    assert sorted(sd.verbs("disable")) == sorted([TIMER, DASH])
    assert sd.verbs("stop") == [UPD]  # an update in flight is stopped, never started again
    assert all("--now" in c for c in sd.calls if c[0] == "disable")
    assert sorted(f["name"] for f in env.ledger.data["facts"]["frozen"]) == sorted([TIMER, DASH])
    sd.calls.clear()
    S1.undo(env)
    assert sorted(sd.verbs("enable")) == sorted([TIMER, DASH])
    assert UPD not in [c[-1] for c in sd.calls]


def test_undo_only_restores_what_was_up(rt, fx, report):
    report["plan"]["units"] = [{**u, "enabled": "disabled", "active": "active" if u["name"] == TIMER else "inactive"}
                               for u in UNITS]  # fmt: skip
    sd = Sd()
    env = make_env(rt, fx, report, sd)
    S1.do(env)
    sd.calls.clear()
    S1.undo(env)
    assert sd.verbs("enable") == [] and sd.verbs("start") == [TIMER]


def test_a_disabled_timer_is_frozen_and_never_enabled_by_the_undo(rt, fx, report):
    """The unit-file listing adds host B's disabled timer and static service; the undo leaves them off."""
    report["plan"]["units"] = [{"name": TIMER, "active": "inactive", "enabled": "disabled"},
                               {"name": UPD, "active": "inactive", "enabled": "static"}]  # fmt: skip
    report["plan"]["dashboard"] = {"kind": "none"}
    sd = Sd()
    env = make_env(rt, fx, report, sd)
    S1.do(env)
    assert sd.verbs("disable") == [TIMER] and sd.verbs("stop") == []
    assert env.ledger.data["facts"]["frozen"] == [{"name": TIMER, "enabled": False, "active": False}]
    sd.calls.clear()
    S1.undo(env)
    assert sd.calls == []


def test_a_failed_systemctl_fails_the_step_and_the_run_undoes_it(rt, fx, report, monkeypatch):
    monkeypatch.setattr(A, "STEPS", [S1.STEP])
    sd = Sd(fail={("disable", DASH)})
    with pytest.raises(Exception, match="systemctl"):
        run_apply(rt, Ctx(), report, systemd=Systemd(run=sd), host=fx.env, seams=Seams())
    led = Ledger.newest(rt.paths.root)
    assert led.state == "stopped" and led.step("s1")["state"] == "reverted"
    assert TIMER in sd.verbs("enable")  # the timer frozen before the failure is back


# ------------------------------------------------------------------ step 2


def add_macvlan(fx, report, *, gateway=True):
    fx.docker._make_network("lan", "macvlan", False, [{"subnet": "192.0.2.0/24", "gateway": "192.0.2.1"}],
                            {}, {"parent": "eth0"})  # fmt: skip
    if not gateway:
        fx.docker.networks["lan"]["IPAM"]["Config"][0].pop("Gateway")
    report["plan"]["apps"][0]["extra_networks"] = ["lan", "bridge"]


def test_the_network_is_adopted_never_created(rt, fx, report):
    add_macvlan(fx, report)
    env = make_env(rt, fx, report)
    S2.do(env)
    net = rt.settings.network
    assert net.adopted and net.name == "cognitivesystems" and str(net.v4_subnet) == "172.30.0.0/24"
    assert [(e.name, e.driver, e.parent) for e in net.extra_networks] == [("lan", "macvlan", "eth0")]
    assert not {"network_create", "network_remove"} & {c.method for c in fx.docker.calls}
    assert str(rt.settings.paths.config_root) == "/srv/v1/config" and rt.settings.edge.domain == "example.com"
    assert env.ledger.data["facts"]["network"]["adopted"] is True


def test_step_2_notes_the_prior_settings_once_and_a_rerun_keeps_the_first(rt, fx, report):
    add_macvlan(fx, report)
    env = make_env(rt, fx, report)
    before = (rt.settings.network.adopted, str(rt.settings.paths.config_root), rt.settings.edge.domain)
    S2.do(env)
    prior = env.ledger.data["facts"]["prior_settings"]
    assert prior["network"]["adopted"] is before[0] and prior["paths"]["config_root"] == before[1]
    assert prior["edge"]["domain"] == before[2]
    S2.do(env)  # settings changed now, the note must not
    assert env.ledger.data["facts"]["prior_settings"] == prior


def test_rollback_after_a_stop_at_step_3_resets_the_adopted_network(rt, fx, report):
    """s0-s2 done, s3 failed; the rollback leaves no gateway for the manager to listen on."""
    from stackhull.core.runtime import bridge_endpoint
    from stackhull.migrate.rollback import run_rollback

    add_macvlan(fx, report)
    before = rt.store.get("network").model_dump(mode="json")
    assert bridge_endpoint(rt, 8800) is None
    env = make_env(rt, fx, report)
    for sid in ("s0", "s1"):
        env.ledger.set_step(sid, "done")
    S2.do(env)
    env.ledger.set_step("s2", "done")
    env.ledger.set_step("s3", "failed", "login_failed")
    env.ledger.set_state("stopped")
    assert bridge_endpoint(rt, 8800) == ("172.30.0.1", 8800)  # the adopted v1 bridge
    led = run_rollback(rt, Ctx(), systemd=Systemd(run=Sd()), host=fx.env, report=report)
    assert led.state == "rolled_back" and led.step("s2")["state"] == "reverted"
    assert rt.store.get("network").model_dump(mode="json") == before
    assert bridge_endpoint(rt, 8800) is None and rt.settings.edge.domain is None


def test_an_extra_network_without_a_gateway_still_adopts(rt, fx, report):
    add_macvlan(fx, report, gateway=False)
    S2.do(make_env(rt, fx, report))
    assert [e.name for e in rt.settings.network.extra_networks] == ["lan"]


def test_an_extra_network_that_cannot_be_modelled_becomes_a_checklist_item(rt, fx, report):
    fx.docker._make_network("odd", "macvlan", False, [], {}, {})  # a macvlan with no parent is invalid
    report["plan"]["apps"][0]["extra_networks"] = ["odd", "gone"]
    env = make_env(rt, fx, report)
    S2.do(env)
    assert rt.settings.network.extra_networks == []
    assert len(env.ledger.data["checklist"]) == 2


def test_a_mismatching_network_stops_with_a_code_and_changes_nothing(rt, fx, report):
    del fx.docker.networks["cognitivesystems"]
    env = make_env(rt, fx, report)
    with pytest.raises(StepError) as exc:
        S2.do(env)
    assert exc.value.code == "network_assert" and not rt.settings.network.adopted
    assert not {"network_create"} & {c.method for c in fx.docker.calls}


# ------------------------------------------------------------------ step 3


def b64(user, password):
    return base64.b64encode(f"{user}:{password}".encode()).decode()


def test_state_secrets_and_app_keys_are_imported_with_the_right_kinds(rt, fx, report):
    env = make_env(rt, fx, report, qbit_login=lambda u, p: True)
    S3.do(env)
    sec = rt.secrets
    assert sec.get("crossseed.api_key").reveal() == fx.keys["crossseed"]  # the app's own config wins
    assert sec.get("sonarr.api_key").reveal() == fx.keys["sonarr"]
    assert sec.get("plex.token").reveal() == fx.keys["plex"] and not sec.exists("plex.api_key")
    assert sec.get("cloudflare.dns_token").reveal() == fx.state["cf_dns_token"]
    assert not sec.exists("qbittorrent.api_key")  # that config holds a hash, not a key
    kinds = {m.name: m.kind for m in sec.list()}
    assert kinds["cloudflare.dns_token"] == "token" and kinds["plex.token"] == "token"
    assert kinds["sonarr.api_key"] == "api_key"


def test_a_rerun_never_overwrites_a_secret(rt, fx, report):
    rt.secrets.set("sonarr.api_key", FAKE, kind="api_key")
    S3.do(make_env(rt, fx, report, qbit_login=lambda u, p: True))
    assert rt.secrets.get("sonarr.api_key").reveal() == FAKE


def test_qbittorrent_is_verified_offline_then_logged_into_once(rt, fx, report):
    calls = []
    env = make_env(rt, fx, report, qbit_login=lambda u, p: calls.append((u, p)) or True)
    S3.do(env)
    assert len(calls) == 1 and calls[0][1] == fx.pw
    assert rt.secrets.get("qbittorrent.webui_password").reveal() == fx.pw
    assert rt.secrets.exists("qbittorrent.webui_username")
    assert env.ledger.data["facts"]["secrets"]["qbittorrent"] == "verified"


def test_a_qbittorrent_login_failure_stops_step_3(rt, fx, report, monkeypatch):
    monkeypatch.setattr(A, "STEPS", [S3.STEP])
    (fx.env.docker_config).write_text(json.dumps({"auths": {"registry.example.com": {"auth": b64("ci", FAKE)}}}), "utf-8")
    calls = []
    ctx = Ctx()
    with pytest.raises(StepError) as exc:
        run_apply(rt, ctx, report, systemd=Systemd(run=Sd()), host=fx.env,
                  seams=Seams(qbit_login=lambda u, p: calls.append(1) or False))  # fmt: skip
    led = Ledger.newest(rt.paths.root)
    assert exc.value.code == "qbit_login" and len(calls) == 1
    assert led.state == "stopped" and led.step("s3")["error"] == "qbit_login"
    assert not rt.secrets.exists("qbittorrent.webui_password")
    assert not rt.secrets.exists("registry.registry.example.com")  # nothing after the failure ran


def test_a_qbittorrent_with_no_matching_password_is_a_checklist_item(rt, fx, report):
    for a in report["plan"]["apps"]:
        if a["app_id"] in ("crossseed", "sonarr", "radarr"):
            a["config_mounts"] = {}
    env = make_env(rt, fx, report, qbit_login=lambda u, p: pytest.fail("no login without a match"))
    S3.do(env)
    assert any("webui_password --current" in i for i in env.ledger.data["checklist"])
    assert not rt.secrets.exists("qbittorrent.webui_password")


class Conn:
    """Records where the s3 login connects; answers 204."""

    made: list = []

    def __init__(self, host, port, timeout=None):
        self.host, self.port, self.headers = host, port, {}
        Conn.made.append(self)

    def request(self, method, url, body, headers):
        self.headers = headers

    def getresponse(self):
        return type("R", (), {"status": 204, "read": lambda self: b""})()

    def close(self):
        pass


TORRENT_ONLY = ["0.0.0.0:42069->42069/tcp", "0.0.0.0:42069->42069/udp", ":::42069->42069/tcp",
                "[::]:42069->42069/udp"]  # what a real v1 host publishes: the WebUI is not


def qbit_login_target(rt, fx, report, monkeypatch, ports, conf_port=None):
    """Run step 3's real qBittorrent login and return the single connection it made."""
    app = next(a for a in report["plan"]["apps"] if a["app_id"] == "qbittorrent")
    app["ports"] = ports
    if conf_port is not None:
        conf = next(p for d in S3._dirs(app) for p in d.rglob("qBittorrent.conf"))
        conf.write_text(conf.read_text("utf-8").replace("[Preferences]\n", f"[Preferences]\nWebUI\\Port={conf_port}\n"),
                        "utf-8")  # fmt: skip
    nets = {"NetworkSettings": {"Networks": {"stackhull": {"IPAddress": "192.0.2.10"}}}}
    monkeypatch.setattr(rt.docker, "inspect_container", lambda name: nets, raising=False)
    monkeypatch.setattr(S3.http.client, "HTTPConnection", Conn)
    Conn.made = []
    env = make_env(rt, fx, report)
    assert S3.adopt_qbit(env) == "verified"
    assert len(Conn.made) == 1  # one login only
    return Conn.made[0]


def test_qbit_login_skips_the_published_torrent_ports_for_the_container_webui(rt, fx, report, monkeypatch):
    c = qbit_login_target(rt, fx, report, monkeypatch, TORRENT_ONLY)
    assert (c.host, c.port) == ("192.0.2.10", 8080)
    assert c.headers["Referer"] == "http://192.0.2.10:8080"


@pytest.mark.parametrize(("extra", "want", "referer"), [
    ([":::18080->8080/tcp", "*:18080->8080/tcp"], ("127.0.0.1", 18080), "http://127.0.0.1:18080"),
    (["[2001:db8::7]:18081->8080/tcp", "198.51.100.7:18081->8080/tcp"], ("198.51.100.7", 18081), None),
    (["2001:db8::7:18082->8080/tcp", "*:18083->8080/udp"], ("2001:db8::7", 18082), "http://[2001:db8::7]:18082"),
])  # fmt: skip
def test_qbit_login_uses_a_published_webui_mapping(rt, fx, report, monkeypatch, extra, want, referer):
    c = qbit_login_target(rt, fx, report, monkeypatch, [*TORRENT_ONLY, *extra])
    assert (c.host, c.port) == want
    assert referer is None or c.headers["Referer"] == referer


@pytest.mark.parametrize(("extra", "want"), [
    (["*:8080->8080/tcp"], ("192.0.2.10", 9090)),  # 8080 is not this WebUI
    (["*:19090->9090/tcp"], ("127.0.0.1", 19090)),
])  # fmt: skip
def test_qbit_login_follows_a_custom_webui_port(rt, fx, report, monkeypatch, extra, want):
    c = qbit_login_target(rt, fx, report, monkeypatch, [*TORRENT_ONLY, *extra], conf_port=9090)
    assert (c.host, c.port) == want


@pytest.mark.parametrize(("raw", "want"), [("9090", 9090), ("", 8080), ("abc", 8080), ("0", 8080), ("70000", 8080)])
def test_the_webui_port_falls_back_to_the_default_unless_numeric(raw, want):
    assert S3.webui_port(S3.ConfEditor(f"[Preferences]\nWebUI\\Port={raw}\n")) == want


def test_an_unreachable_qbit_names_no_secret(rt, fx, report, monkeypatch):
    monkeypatch.setattr(rt.docker, "inspect_container", lambda name: {}, raising=False)
    app = next(a for a in report["plan"]["apps"] if a["app_id"] == "qbittorrent")
    app["ports"] = TORRENT_ONLY
    with pytest.raises(StepError) as exc:
        S3.adopt_qbit(make_env(rt, fx, report))
    assert exc.value.code == "qbit_unreachable" and fx.pw not in str(exc.value)


@pytest.mark.parametrize(("value", "want"), [("right", "stored"), ("wrong", "no_match")])
def test_a_password_stored_with_current_is_kept_only_when_it_verifies(rt, fx, report, value, want):
    for a in report["plan"]["apps"]:
        if a["app_id"] in ("crossseed", "sonarr", "radarr"):
            a["config_mounts"] = {}
    rt.secrets.set("qbittorrent.webui_password", fx.pw if value == "right" else "not-it", kind="password")
    env = make_env(rt, fx, report, qbit_login=lambda u, p: pytest.fail("no login for a stored value"))
    assert S3.adopt_qbit(env) == want
    assert bool(env.ledger.data["checklist"]) is (want == "no_match")
    assert rt.secrets.exists("qbittorrent.webui_username") is (want == "stored")


def test_registry_auths_are_imported_and_written_to_the_docker_config(rt, fx, report):
    fx.env.docker_config.write_text(json.dumps({"auths": {"registry.example.com": {"auth": b64("ci", FAKE)}}}), "utf-8")
    env = make_env(rt, fx, report, qbit_login=lambda u, p: True)
    S3.do(env)
    assert rt.secrets.get("registry.registry.example.com").reveal() == FAKE
    [entry] = rt.settings.registries.entries
    assert (entry.host, entry.username, entry.secret) == ("registry.example.com", "ci", "registry.registry.example.com")
    written = (rt.paths.docker_config / "config.json").read_text("utf-8")
    assert "registry.example.com" in written
    assert env.ledger.data["checklist"] == []


def test_two_registry_hosts_mapping_to_one_secret_name_stop_the_step_before_any_write(rt, fx, report):
    other = FAKE + "-other"
    auths = {"a:5000": {"auth": b64("ci", FAKE)}, "a_5000": {"auth": b64("ci2", other)}}
    fx.env.docker_config.write_text(json.dumps({"auths": auths}), "utf-8")
    env = make_env(rt, fx, report, qbit_login=lambda u, p: True)
    with pytest.raises(StepError) as exc:
        S3.do(env)
    assert exc.value.code == "registry_name_collision"
    assert "a:5000" in str(exc.value) and "a_5000" in str(exc.value) and "registry.a_5000" in str(exc.value)
    assert not rt.secrets.exists("registry.a_5000") and rt.settings.registries.entries == []
    text = blob(env) + str(exc.value)
    assert "a_5000" in text and FAKE not in text and other not in text


def test_a_registry_host_mapping_to_a_saved_entry_s_secret_name_is_refused(rt, fx, report):
    rt.store.update("registries", {"entries": [{"host": "a:5000", "username": "ci", "secret": "registry.a_5000"}]},
                    actor="operator")  # fmt: skip
    rt.secrets.set("registry.a_5000", FAKE, kind="registry")
    fx.env.docker_config.write_text(json.dumps({"auths": {"a_5000": {"auth": b64("ci2", FAKE + "-other")}}}), "utf-8")
    with pytest.raises(StepError, match="registries a:5000 and a_5000"):
        S3.do(make_env(rt, fx, report, qbit_login=lambda u, p: True))
    assert rt.secrets.get("registry.a_5000").reveal() == FAKE and len(rt.settings.registries.entries) == 1


def test_a_credential_helper_becomes_a_checklist_item(rt, fx, report):
    fx.env.docker_config.write_text(json.dumps({"credsStore": "desktop", "auths": {"registry.example.com": {}}}), "utf-8")
    env = make_env(rt, fx, report, qbit_login=lambda u, p: True)
    S3.do(env)
    assert S3.RELOGIN in env.ledger.data["checklist"]
    assert rt.settings.registries.entries == []


def test_no_secret_value_reaches_the_log_or_the_ledger(rt, fx, report):
    fx.env.docker_config.write_text(json.dumps({"auths": {"registry.example.com": {"auth": b64("ci", FAKE)}}}), "utf-8")
    env = make_env(rt, fx, report, qbit_login=lambda u, p: True)
    S3.do(env)
    S2.do(env)
    text = blob(env)
    values = [FAKE, fx.pw, *fx.keys.values(), fx.state["cf_dns_token"], *fx.canaries.all]
    assert text and not [v for v in values if v in text]
    assert rt.secrets.get("registry.registry.example.com").reveal() == FAKE  # and they did land in the store


def test_the_v1_env_files_are_not_a_secret_source(rt, fx, report):
    (fx.root / "install" / "Sonarr" / ".env").write_text(f"CF_DNS_API_TOKEN={FAKE}\n", "utf-8")
    S3.do(make_env(rt, fx, report, qbit_login=lambda u, p: True))
    assert FAKE not in [rt.secrets.get(n).reveal() for n in ("cloudflare.dns_token",)]


def test_a_qbittorrent_stopped_in_v1_is_not_logged_into(rt, fx, report):
    """Step 5 skips a stopped qbittorrent, so step 3 never makes the live login."""
    next(a for a in report["plan"]["apps"] if a["app_id"] == "qbittorrent")["was_running"] = False
    env = make_env(rt, fx, report, qbit_login=lambda u, p: pytest.fail("no login for a stopped qbittorrent"))
    S3.do(env)
    assert env.ledger.data["facts"]["secrets"]["qbittorrent"] == "stopped"
    assert "qbittorrent: stopped in v1, not migrated; credentials not checked" in env.ctx.logs
    assert not rt.secrets.exists("qbittorrent.webui_password")
    assert not any("webui_password --current" in i for i in env.ledger.data["checklist"])


@pytest.mark.parametrize("was_running", [True, False])
def test_only_a_running_qbittorrent_gets_the_live_login_that_can_stop_step_3(rt, fx, report, monkeypatch, was_running):
    """Nothing answers a stopped qbittorrent, so only a running one can raise ``qbit_unreachable``."""
    monkeypatch.setattr(rt.docker, "inspect_container", lambda name: {}, raising=False)  # no container address
    app = next(a for a in report["plan"]["apps"] if a["app_id"] == "qbittorrent")
    app["ports"], app["was_running"] = TORRENT_ONLY, was_running  # and no published WebUI: the real login has no target
    env = make_env(rt, fx, report)
    if was_running:
        with pytest.raises(StepError) as exc:
            S3.do(env)
        assert exc.value.code == "qbit_unreachable"
        return
    S3.do(env)  # offline data is not adopted either: step 5 never cuts it over
    assert env.ledger.data["facts"]["secrets"]["qbittorrent"] == "stopped"
    assert not rt.secrets.exists("qbittorrent.webui_password") and not rt.secrets.exists("qbittorrent.webui_username")
