"""``apps.adguard_doh`` warns when AdGuard's plain-HTTP DoH is off or its probe did not answer."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from stackhull.core import activity
from stackhull.core.checks import CheckContext
from stackhull.lifecycle import records

APP_DIR = Path(__file__).parents[2] / "src" / "stackhull" / "apps" / "adguard"


@pytest.fixture
def doctor(state_dir):
    from _lifecycle_helpers import make_runtime

    from stackhull.certs import adguard_tls as check

    rt = make_runtime(state_dir, APP_DIR.parent)
    box = SimpleNamespace(exposure="domain")

    def run(detail=None):
        records.upsert_app(rt.db, "adguard", options={}, exposure=box.exposure, auth_mode="app")
        if box.installed:
            records.mark_installed(rt.db, "adguard", 1)
        else:
            records.mark_removed(rt.db, "adguard")
        if detail is not None:
            activity.record(rt.db, actor="system", action=check.DOH_ACTION, target="adguard", detail=detail)
        return check.check_adguard_doh(
            CheckContext(
                settings=SimpleNamespace(),
                docker=None,
                paths=None,
                listen_port=0,
                host=None,
                db=rt.db,
                registry=None,
            )
        )

    box.installed = True
    box.run = run
    yield box
    rt.db.close()


def test_silent_until_the_hook_logged_a_row(doctor):
    assert doctor.run() is None


def test_warns_when_doh_is_off(doctor):
    res = doctor.run({"insecure_enabled": False})
    assert res.id == "apps.adguard_doh" and res.status == "warn" and "404" in res.summary


def test_quiet_when_doh_answers(doctor):
    res = doctor.run({"insecure_enabled": True, "doh_answers": True, "probe_status": 200})
    assert res.id == "apps.adguard_doh" and res.status == "ok"
    assert "DoH answers on /dns-query" in res.summary


@pytest.mark.parametrize("probe_status", [404, 500, None])
def test_warns_when_the_probe_did_not_answer(doctor, probe_status):
    res = doctor.run({"insecure_enabled": True, "doh_answers": False, "probe_status": probe_status})
    assert res.status == "warn" and "/dns-query answers" in res.summary


def test_warns_when_the_config_could_not_be_read(doctor):
    res = doctor.run({"insecure_enabled": None, "error": "AdGuardHome.yaml is missing"})
    assert res.status == "warn" and "could not be read" in res.summary


def test_quiet_when_doh_is_enabled_but_the_app_was_not_running(doctor):
    res = doctor.run({"insecure_enabled": True, "doh_answers": None, "probe_status": None})
    assert res.status == "ok" and "not probed" in res.summary


def test_silent_for_a_non_domain_app(doctor):
    doctor.exposure = "lan"
    assert doctor.run({"insecure_enabled": False}) is None


def test_silent_for_a_removed_app_with_a_stale_row(doctor):
    doctor.installed = False
    assert doctor.run({"insecure_enabled": False}) is None
