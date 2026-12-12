"""``--current`` records v1's qBittorrent WebUI credentials before the first apply.

No migration run exists yet; the newest stored dry-run report's plan lists qbittorrent. The value is checked offline
against v1's ``qBittorrent.conf`` and stored without a rotation; step 3 then keeps it and step 5's login works.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from types import SimpleNamespace

import pytest
from _api_helpers import Api
from _panel_helpers import install
from v1_fixture import build_v1

from stackhull.apps.qbittorrent import hooks as qbit_hooks
from stackhull.apps.registry import Registry
from stackhull.core import activity
from stackhull.links import reconcile
from stackhull.links.harvest import ConfEditor, qbit_pbkdf2, qbit_verify
from stackhull.migrate import v1_probes
from stackhull.migrate.apply import Env, Seams
from stackhull.migrate.dryrun import Probes, run_dry_run
from stackhull.migrate.ledger import Ledger, migration_root
from stackhull.migrate.readonly import ReadOnlyDocker
from stackhull.migrate.reports import store_report
from stackhull.migrate.steps import s03_secrets as S3

RIGHT = "right-one"


def put(rt, value, action="current", name="webui_password", app="qbittorrent"):
    return Api(rt).client().put(f"/api/apps/{app}/secrets/{name}", json={"value": value, "action": action})


def report_doc(rep_id, apps):
    return {"id": rep_id, "generated_at": "2026-01-01T00:00:00Z", "v1_version": "1", "plan_hash": "h",
            "blockers": [], "plan": {"apps": apps}}  # fmt: skip


def v1_qbit(tmp_path, user=None):
    v1 = tmp_path / "v1-qbit"
    (v1 / "qBittorrent").mkdir(parents=True)
    lines = ["[Preferences]", f"WebUI\\Password_PBKDF2={qbit_pbkdf2(RIGHT)}"]
    if user is not None:
        lines.append(f"WebUI\\Username={user}")
    (v1 / "qBittorrent" / "qBittorrent.conf").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return {"app_id": "qbittorrent", "config_mounts": {"/config": str(v1)}}


@pytest.fixture
def early(bundled, tmp_path, monkeypatch):
    """No migration run; the newest stored dry-run report lists a not-installed qbittorrent (user ``qbadmin``)."""
    store_report(bundled.db, report_doc("rep-1", [v1_qbit(tmp_path, user="qbadmin"),
                                                  {"app_id": "sonarr", "config_mounts": {}}]), "cli")  # fmt: skip
    monkeypatch.setattr(reconcile, "on_secret_rotated", lambda *a: None)
    return bundled


# --------------------------------------------------------------------------- the password
def test_current_before_the_first_apply_is_verified_offline_and_stored(early):
    r = put(early, RIGHT)
    assert r.status_code == 200 and r.json() == {"app": "qbittorrent", "secret": "webui_password",
                                                  "action": "current", "job_id": None}  # fmt: skip
    assert early.secrets.get("qbittorrent.webui_password").reveal() == RIGHT
    rows = activity.list_recent(early.db, action="secret.set", target="qbittorrent")
    assert [r.detail for r in rows] == [{"name": "webui_password", "action": "current"}]
    assert RIGHT not in json.dumps([r.detail for r in rows])
    assert not migration_root(early.paths.root).exists()  # no run made
    assert early.db.connection().execute("SELECT COUNT(*) FROM jobs").fetchone()[0] == 0  # no rotation, no redeploy


def test_a_wrong_value_is_refused_and_not_echoed(early):
    r = put(early, "wrong-one")
    assert r.status_code == 422 and "wrong-one" not in r.text and "not qBittorrent's current" in r.text
    assert not early.secrets.exists("qbittorrent.webui_password")


def test_no_stored_report_is_409(bundled):
    r = put(bundled, RIGHT)
    assert (r.status_code, r.json()["code"]) == (409, "conflict")
    assert not bundled.secrets.exists("qbittorrent.webui_password")


def test_the_newest_report_must_list_the_app(early, tmp_path):
    store_report(early.db, report_doc("rep-2", [{"app_id": "sonarr", "config_mounts": {}}]), "cli")
    r = put(early, RIGHT)
    assert (r.status_code, r.json()["code"]) == (409, "conflict")
    assert not early.secrets.exists("qbittorrent.webui_password")


@pytest.mark.parametrize("state", ["finalized", "rolled_back"])
def test_a_closed_run_still_refuses(early, state):
    Ledger.create(early.paths.root, "rep-1").set_state(state)
    r = put(early, RIGHT)
    assert (r.status_code, r.json()["code"]) == (409, "conflict")
    assert not early.secrets.exists("qbittorrent.webui_password")


def test_an_unreadable_ledger_counts_as_a_run(early):
    run = migration_root(early.paths.root) / "20260101T000000000000Z-abcd"
    run.mkdir(parents=True)
    (run / "ledger.json").write_text("{not json", encoding="utf-8")
    r = put(early, RIGHT)
    assert (r.status_code, r.json()["code"]) == (409, "conflict")


def test_reset_still_needs_the_app_installed(early):
    r = put(early, RIGHT, action="reset")
    assert (r.status_code, r.json()["code"]) == (409, "conflict")
    assert not early.secrets.exists("qbittorrent.webui_password")


def test_a_secret_with_no_offline_check_stays_refused(early):
    """Every other secret of a planned app reaches ``_verify_current`` unchecked, so it waits for a run."""
    r = put(early, "some-key-value", name="api_key", app="sonarr")
    assert (r.status_code, r.json()["code"]) == (409, "conflict")
    assert not early.secrets.exists("sonarr.api_key")


def test_an_installed_app_keeps_todays_path(early, monkeypatch, tmp_path):
    install(early, "qbittorrent")
    from stackhull.api.routers import credentials

    monkeypatch.setattr(credentials, "config_dir", lambda *a, **k: str(tmp_path / "missing"))
    r = put(early, RIGHT)
    assert r.status_code == 422 and "not readable" in r.text  # its StackHull config, not v1's


# --------------------------------------------------------------------------- the username rule
def test_the_username_must_equal_v1s_webui_username(early):
    bad = put(early, "admin", name="webui_username")
    assert bad.status_code == 422 and "username" in bad.text and "qbadmin" not in bad.text
    assert not early.secrets.exists("qbittorrent.webui_username")
    assert put(early, "qbadmin", name="webui_username").status_code == 200
    assert early.secrets.get("qbittorrent.webui_username").reveal() == "qbadmin"


def test_a_conf_without_a_username_means_qbittorrents_default(bundled, tmp_path, monkeypatch):
    store_report(bundled.db, report_doc("rep-1", [v1_qbit(tmp_path)]), "cli")
    monkeypatch.setattr(reconcile, "on_secret_rotated", lambda *a: None)
    assert put(bundled, "qbadmin", name="webui_username").status_code == 422
    assert put(bundled, "admin", name="webui_username").status_code == 200


def test_the_username_rule_also_holds_while_a_run_is_unfinalized(early):
    Ledger.create(early.paths.root, "rep-1").set_state("stopped")
    assert put(early, "someone-else", name="webui_username").status_code == 422
    assert put(early, "qbadmin", name="webui_username").status_code == 200


# --------------------------------------------------------------------------- step 3, then step 5's login
class Ctx:
    def __init__(self):
        self.logs = []

    def log(self, msg):
        self.logs.append(msg)


class FakeQbit:
    """qBittorrent's login over v1's conf: 204 for the conf's user and a password matching its hash, else 401."""

    def __init__(self, conf_text):
        conf = ConfEditor(conf_text)
        self.user, self.hash = conf.get(r"WebUI\Username") or "admin", conf.get(r"WebUI\Password_PBKDF2")
        self.logins = []

    def request(self, method, url, headers=None, auth=False, data=""):
        from urllib.parse import parse_qs

        form = {k: v[0] for k, v in parse_qs(data).items()}
        ok = form.get("username") == self.user and qbit_verify(form.get("password", ""), self.hash)
        self.logins.append(ok)
        return SimpleNamespace(status=204 if ok else 401, text="")

    def get(self, url):
        return SimpleNamespace(status=200, text="v5.0.0")


def test_a_value_stored_before_the_apply_survives_step_3_and_logs_in_at_step_5(bundled, tmp_path, monkeypatch):
    """The 2026-11-09 gate run: the dry-run says no_match; ``--current`` before the apply; no 401 at s5."""
    monkeypatch.setattr(reconcile, "on_secret_rotated", lambda *a: None)
    fx = build_v1(tmp_path / "src", extras=True)
    rep = run_dry_run(fx.state_path, ReadOnlyDocker(fx.docker), fx.env, Registry.load(),
                      state_dir=tmp_path / "mgr" / "state", probes=Probes(statvfs=None)).to_dict()  # fmt: skip
    for a in rep["plan"]["apps"]:  # no candidate source: the dry-run's no_match case
        if a["app_id"] in ("crossseed", "sonarr", "radarr"):
            a["config_mounts"] = {}
    rep["blockers"], rep["generated_at"] = [], datetime.now(UTC).isoformat()
    doc = store_report(bundled.db, rep, "cli")

    assert put(bundled, fx.pw).status_code == 200  # before any run exists
    assert put(bundled, "admin", name="webui_username").status_code == 200  # the fixture conf has no username

    led = Ledger.create(bundled.paths.root, doc["id"])  # the apply starts its run from that report
    env = Env(bundled, Ctx(), doc, led, seams=Seams(qbit_login=lambda u, p: pytest.fail("no candidate to log in")))
    assert S3.adopt_qbit(env) == "stored"
    assert led.data["checklist"] == []
    assert bundled.secrets.get("qbittorrent.webui_password").reveal() == fx.pw

    qbit = next(a for a in doc["plan"]["apps"] if a["app_id"] == "qbittorrent")
    fake = FakeQbit(v1_probes.read_text(S3._dirs(qbit), v1_probes.QBIT_CONF))
    view = SimpleNamespace(get=lambda n: bundled.secrets.get(f"qbittorrent.{n}"))
    qbit_hooks.health(SimpleNamespace(secrets=view, http=fake))  # step 5's health hook: raises on a 401
    assert fake.logins == [True]
