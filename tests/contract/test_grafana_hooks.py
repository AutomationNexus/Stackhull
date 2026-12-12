"""Grafana's provisioned datasource per linked ``metrics-store`` / ``log-store`` provider, through the engine."""

from __future__ import annotations

import json
import os
import stat

import pytest
import yaml
from _observe_helpers import NTFY_TOKEN, observe_env

from stackhull.links import reconcile
from stackhull.links.reconcile import sync

PROM = "datasources/cs-prometheus.yml"
LOKI = "datasources/cs-lokiprov.yml"


@pytest.fixture
def env(state_dir, tmp_path, monkeypatch):
    e = observe_env(state_dir, tmp_path, monkeypatch, "prometheus", "grafana", "lokiprov")
    e.file = lambda rel: e.stack("grafana", rel)
    e.doc = lambda rel: yaml.safe_load(e.file(rel).read_text(encoding="utf-8"))
    e.row = lambda cap: next(r for r in e.rt.db.connection().execute("SELECT * FROM links") if r["capability"] == cap)
    return e


def link(env):
    return {r.capability: r for r in sync(env.ctx()).results if r.consumer == "grafana"}


def test_a_metrics_store_link_provisions_the_default_prometheus_datasource(env):
    assert link(env)["metrics-store"].status == "ok"
    assert env.doc(PROM) == {"apiVersion": 1, "datasources": [{
        "name": "Prometheus", "type": "prometheus", "uid": "cs-prometheus", "access": "proxy",
        "url": "http://prometheus:9090", "isDefault": True, "editable": False}]}  # fmt: skip
    assert env.file(PROM).read_text(encoding="utf-8").startswith("# Managed by Stackhull")


def test_a_log_store_link_provisions_a_loki_datasource_that_is_not_the_default(env):
    assert link(env)["log-store"].status == "ok"
    assert env.doc(LOKI) == {"apiVersion": 1, "datasources": [{
        "name": "Lokiprov", "type": "loki", "uid": "cs-lokiprov", "access": "proxy",
        "url": "http://lokiprov:3100", "isDefault": False, "editable": False}]}  # fmt: skip


def test_the_links_record_the_datasource_uid_and_keep_the_files_across_a_render(env):
    link(env)
    assert json.loads(env.row("metrics-store")["managed_refs_json"]) == [
        {"kind": "datasource", "id": "cs-prometheus", "name": "Prometheus"}]
    assert json.loads(env.row("log-store")["managed_refs_json"]) == [
        {"kind": "datasource", "id": "cs-lokiprov", "name": "Lokiprov"}]
    assert env.hook_files("grafana").read_text(encoding="utf-8").splitlines() == [LOKI, PROM]


def test_a_changed_file_restarts_grafana_once_and_a_second_sync_does_not(env):
    link(env)
    assert env.restarts == ["grafana"]  # two links, one restart
    link(env)
    assert env.restarts == ["grafana"]


def test_an_unlink_writes_the_delete_file_and_restarts_grafana_itself(env):
    link(env)
    row = env.row("metrics-store")
    assert reconcile.unlink(env.ctx(), row) is None
    assert env.doc(PROM) == {"apiVersion": 1, "deleteDatasources": [{"name": "Prometheus", "orgId": 1}]}
    assert env.docker_restarts() == ["cs-grafana"]  # the reconciler restarts nothing after an unlink
    assert reconcile.unlink(env.ctx(), row) is None
    assert env.docker_restarts() == ["cs-grafana"]  # the delete file is already there: nothing changed


def test_a_relink_after_an_unlink_replaces_the_delete_file_with_the_datasource(env):
    link(env)
    reconcile.unlink(env.ctx(), env.row("metrics-store"))
    link(env)
    assert env.doc(PROM)["datasources"][0]["uid"] == "cs-prometheus" and "deleteDatasources" not in env.doc(PROM)
    assert env.restarts == ["grafana", "grafana"]


def test_the_log_store_unlink_deletes_the_loki_datasource_only(env):
    link(env)
    assert reconcile.unlink(env.ctx(), env.row("log-store")) is None
    assert env.doc(LOKI) == {"apiVersion": 1, "deleteDatasources": [{"name": "Lokiprov", "orgId": 1}]}
    assert "datasources" in env.doc(PROM)


def test_an_unlink_leaves_a_stopped_grafana_alone(env):
    link(env)
    env.rt.docker.stop_container("cs-grafana")
    assert reconcile.unlink(env.ctx(), env.row("metrics-store")) is None
    assert "deleteDatasources" in env.doc(PROM) and env.docker_restarts() == []


def test_no_file_holds_a_secret_value(env):
    link(env)
    secret = env.rt.secrets.get("grafana.admin_password").reveal()
    files = [p for p in (env.rt.paths.stacks / "grafana").rglob("*") if p.is_file()]
    assert files and not [p for p in files if secret in p.read_text(encoding="utf-8")]


# -- the alert-sink link provisions a contact point, never a policy ------------------------------------------

CONTACT = "alerting/cs-ntfy.yml"


@pytest.fixture
def sink(state_dir, tmp_path, monkeypatch):
    """Grafana with the real bundled ntfy as the only other app (no ntfy to prometheus link: Prometheus is absent)."""
    e = observe_env(state_dir, tmp_path, monkeypatch, "grafana", "ntfy")
    e.file = lambda rel: e.stack("grafana", rel)
    e.doc = lambda rel: yaml.safe_load(e.file(rel).read_text(encoding="utf-8"))
    e.row = lambda: next(iter(e.rt.db.connection().execute("SELECT * FROM links WHERE capability = 'alert-sink'")))
    return e


def grafana_restarts(env):
    """ntfy's own configure restarts ntfy the first time (it writes ``server.yml``): only Grafana's restarts count."""
    return [c for c in env.docker_restarts() if c == "cs-grafana"]


def sink_link(env):
    return {r.capability: r for r in sync(env.ctx()).results if r.consumer == "grafana"}["alert-sink"]


def test_the_alert_sink_link_provisions_a_webhook_contact_point_with_the_bearer_credential(sink):
    assert sink_link(sink).status == "ok"
    assert sink.doc(CONTACT) == {"apiVersion": 1, "contactPoints": [{"orgId": 1, "name": "ntfy", "receivers": [{
        "uid": "cs-ntfy", "type": "webhook", "disableResolveMessage": False, "settings": {
            "url": "http://ntfy:80/cs-grafana?template=grafana", "httpMethod": "POST",
            "authorization_scheme": "Bearer", "authorization_credentials": NTFY_TOKEN}}]}]}  # fmt: skip
    assert sink.file(CONTACT).read_text(encoding="utf-8").startswith("# Managed by Stackhull")


def test_the_contact_point_file_is_tracked_as_a_hook_file_and_kept_across_a_render(sink):
    sink_link(sink)
    assert sink.hook_files("grafana").read_text(encoding="utf-8").splitlines() == [CONTACT]


def test_the_link_records_the_contact_point_uid(sink):
    sink_link(sink)
    assert json.loads(sink.row()["managed_refs_json"]) == [{"kind": "contact-point", "id": "cs-ntfy", "name": "ntfy"}]


def test_a_changed_contact_point_restarts_grafana_once_and_a_second_sync_does_not(sink):
    sink_link(sink)
    assert sink.restarts == ["grafana"]
    sink_link(sink)
    assert sink.restarts == ["grafana"]


def test_a_rotated_token_reaches_the_contact_point_at_the_next_sync(sink):
    sink_link(sink)
    sink.rt.secrets.set("ntfy.token", "tk_" + "b" * 29, kind="token", owner_app="ntfy")
    assert sink_link(sink).status == "ok"
    assert sink.doc(CONTACT)["contactPoints"][0]["receivers"][0]["settings"]["authorization_credentials"] == "tk_" + "b" * 29
    assert sink.restarts == ["grafana", "grafana"]


def test_no_policy_is_ever_written(sink):
    sink_link(sink)
    reconcile.unlink(sink.ctx(), sink.row())
    files = [p for p in (sink.rt.paths.stacks / "grafana").rglob("*") if p.is_file()]
    assert [p.name for p in files if "alerting" in p.parts] == ["cs-ntfy.yml"]
    assert not [p for p in files if "policies" in p.read_text(encoding="utf-8")]


def test_the_alert_sink_unlink_writes_the_delete_form_and_restarts_grafana_itself(sink):
    sink_link(sink)
    assert reconcile.unlink(sink.ctx(), sink.row()) is None
    assert sink.doc(CONTACT) == {"apiVersion": 1, "deleteContactPoints": [{"orgId": 1, "uid": "cs-ntfy"}]}
    assert NTFY_TOKEN not in sink.file(CONTACT).read_text(encoding="utf-8")
    assert grafana_restarts(sink) == ["cs-grafana"]
    assert reconcile.unlink(sink.ctx(), sink.row()) is None
    assert grafana_restarts(sink) == ["cs-grafana"]  # already deleted: nothing changed


def test_an_alert_sink_unlink_leaves_a_stopped_grafana_alone(sink):
    sink_link(sink)
    sink.rt.docker.stop_container("cs-grafana")
    assert reconcile.unlink(sink.ctx(), sink.row()) is None
    assert "deleteContactPoints" in sink.doc(CONTACT) and grafana_restarts(sink) == []


def test_a_relink_replaces_the_delete_form_with_the_contact_point(sink):
    sink_link(sink)
    reconcile.unlink(sink.ctx(), sink.row())
    sink_link(sink)
    assert "contactPoints" in sink.doc(CONTACT) and "deleteContactPoints" not in sink.doc(CONTACT)


def test_the_contact_point_file_holds_the_credential_but_no_other_file_does(sink):
    sink_link(sink)
    others = [p for p in (sink.rt.paths.stacks / "grafana").rglob("*") if p.is_file() and p != sink.file(CONTACT)]
    assert others and not [p for p in others if NTFY_TOKEN in p.read_text(encoding="utf-8")]
    assert NTFY_TOKEN in sink.file(CONTACT).read_text(encoding="utf-8")


def test_the_contact_point_file_is_written_with_the_secret_mode(sink):
    sink_link(sink)
    if os.name != "nt":  # POSIX modes
        assert stat.S_IMODE(sink.file(CONTACT).stat().st_mode) == 0o640  # the secret mode: the container group reads it


@pytest.fixture
def other(state_dir, tmp_path, monkeypatch):
    def make(provider):
        e = observe_env(state_dir, tmp_path, monkeypatch, "grafana", provider)
        e.file = lambda rel: e.stack("grafana", rel)
        return e

    return make


def receiver_of(env, provider):
    doc = yaml.safe_load(env.file(f"alerting/cs-{provider}.yml").read_text(encoding="utf-8"))
    return doc["contactPoints"][0]["receivers"][0]


def test_a_sink_with_no_credential_gets_a_contact_point_without_one(other):
    env = other("opensink")
    assert sink_link(env).status == "ok"
    assert receiver_of(env, "opensink")["settings"] == {
        "url": "http://opensink:8080/cs-grafana?template=grafana", "httpMethod": "POST"}


def test_a_sink_behind_a_path_prefix_gets_the_topic_below_it(other):
    env = other("pathsink")
    assert sink_link(env).status == "ok"
    assert receiver_of(env, "pathsink")["settings"]["url"] == "http://pathsink:8080/push/cs-grafana?template=grafana"


@pytest.mark.parametrize(("provider", "why"), [("keysink", "X-Api-Key"), ("baresink", "without a scheme")])
def test_a_credential_grafana_cannot_send_fails_the_link_and_writes_nothing(other, provider, why):
    env = other(provider)
    res = sink_link(env)
    assert res.status == "error" and why in res.error
    assert not env.file(f"alerting/cs-{provider}.yml").exists()


def test_a_sink_without_its_credential_fails_the_link_and_writes_nothing(other):
    env = other("pathsink")  # ntfy's own configure would make a missing token again, so a throwaway sink stands in
    env.rt.secrets.delete("pathsink.token")
    res = sink_link(env)
    assert res.status == "error" and "Pathsink has no token yet" in res.error
    assert not env.file("alerting/cs-pathsink.yml").exists()
