"""Manifest ``settings`` / ``settings_extra_env``, the options groups, the API round trip and the CLI."""

from __future__ import annotations

import json

import pytest
import yaml
from _panel_helpers import install
from test_cli_client import Fake, data, jdoc, run_with
from test_manifest_part_b_fields import bad, make

from stackhull.apps.manifest import parse_manifest
from stackhull.cli.commands import app_settings
from stackhull.lifecycle import options

SETTING = {"key": "level", "env": "LOG_LEVEL", "type": "enum", "choices": ["info", "debug"], "default": "info",
           "label": "Level"}


def with_settings(*items, **extra):
    d = make()
    d["settings"] = list(items)
    d.update(extra)
    return d


# -- manifest -----------------------------------------------------------------------------


def test_a_valid_settings_block_parses_and_defaults_apply():
    m = parse_manifest(yaml.safe_dump(with_settings(SETTING)), "demo/app.yml")
    assert m.settings[0].container == "main" and m.settings[0].max_length == 256 and not m.settings_extra_env.enabled
    assert m.settings[0].render(True) == "true" and m.settings[0].render(7) == "7"


@pytest.mark.parametrize(("over", "msg"), [
    ({"choices": None}, "enum needs unique choices"),
    ({"type": "int", "default": None, "choices": None, "min": 5, "max": 1}, "min is above max"),
    ({"type": "int", "default": None, "choices": ["a"]}, "choices are for an enum only"),
    ({"min": 1}, "min and max are for an int only"),
    ({"default": "nope"}, "default must be one of"),
    ({"type": "bool", "choices": None, "default": "yes"}, "must be true or false"),
    ({"type": "int", "choices": None, "default": 99, "max": 10}, "at most 10"),
    ({"type": "string", "choices": None, "default": "a\nb"}, "printable"),
    ({"env": "lower"}, "invalid environment variable name"),
    ({"env": "COMPOSE_X"}, "not allowed"),
    ({"key": "Bad-Key"}, "key"),
    ({"container": "ghost"}, "unknown container"),
    ({"env": "PUID"}, "generated for an lsio container"),
])
def test_setting_rules(over, msg):
    bad(with_settings({**SETTING, **over}), msg)


def test_collisions_and_duplicates_are_refused():
    d = with_settings({**SETTING, "env": "FIXED"})
    d["containers"]["main"]["env"] = {"FIXED": "1"}
    bad(d, "already set by the container's env or a secret")
    d = with_settings({**SETTING, "env": "S_ENV"})
    d["secrets"] = [{"name": "k", "kind": "api_key", "env": "S_ENV"}]
    bad(d, "already set by the container's env or a secret")
    bad(with_settings(SETTING, {**SETTING, "env": "OTHER"}), "duplicate key")
    bad(with_settings(SETTING, {**SETTING, "key": "other"}), "is set by another setting")
    bad(with_settings(SETTING, settings_extra_env={"enabled": True, "container": "ghost"}), "unknown container")


# -- options, API ---------------------------------------------------------------------------


def errors(r):
    assert r.status_code == 422, r.text
    return {".".join(e["loc"]): e["msg"] for e in r.json()["detail"]["errors"]}


def stored(rt, app_id="tuned"):
    row = rt.db.connection().execute("SELECT options_json FROM apps WHERE id = ?", (app_id,)).fetchone()
    return json.loads(row[0])


@pytest.fixture
def tuned(papi):
    install(papi.rt, "tuned")
    return papi


def test_get_shows_the_schema_and_a_round_trip_stores_values(tuned):
    c = tuned.client()
    got = c.get("/api/apps/tuned/options").json()
    assert [s["key"] for s in got["settings_schema"]] == ["strategy", "retries", "debug", "note"]
    assert got["extra_env_enabled"]
    r = c.put("/api/apps/tuned/options", json={"settings": {"strategy": "round_robin", "retries": 4}})
    assert r.status_code == 200 and r.json()["options"]["settings"] == {"strategy": "round_robin", "retries": 4}
    r = c.put("/api/apps/tuned/options", json={"settings": {"retries": None, "debug": True}})  # null resets
    assert stored(tuned.rt)["settings"] == {"strategy": "round_robin", "debug": True}
    assert r.json()["changed"] == ["settings"]


def test_settings_validation(tuned):
    c = tuned.client()

    def put(body):
        return errors(c.put("/api/apps/tuned/options", json=body))

    assert "unknown setting" in put({"settings": {"nope": 1}})["settings.nope"]
    assert "at most 10" in put({"settings": {"retries": 11}})["settings.retries"]
    assert "at least 0" in put({"settings": {"retries": -1}})["settings.retries"]
    assert "whole number" in put({"settings": {"retries": True}})["settings.retries"]
    assert "whole number" in put({"settings": {"retries": "3"}})["settings.retries"]
    assert "one of" in put({"settings": {"strategy": "x"}})["settings.strategy"]
    assert "true or false" in put({"settings": {"debug": "yes"}})["settings.debug"]
    assert "at most 8" in put({"settings": {"note": "123456789"}})["settings.note"]
    assert "printable" in put({"settings": {"note": "a\nb"}})["settings.note"]
    assert "must be an object" in put({"settings": []})["settings"]
    install(tuned.rt, "plain")
    assert "declares no settings" in errors(c.put("/api/apps/plain/options", json={"settings": {"a": 1}}))["settings"]
    assert "does not take extra" in errors(c.put("/api/apps/plain/options", json={"extra_env": []}))["extra_env"]
    assert "settings" not in stored(tuned.rt)


def test_extra_env_rules(tuned):
    c = tuned.client()

    def put(*entries):
        return errors(c.put("/api/apps/tuned/options", json={"extra_env": list(entries)}))

    for name in ("PATH", "HOME", "PUID", "PGID", "UMASK", "TZ", "LD_PRELOAD", "DOCKER_HOST", "CS_X", "COMPOSE_FILE",
                 "NODE_OPTIONS", "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "BASH_ENV", "ENV", "PERL5OPT", "RUBYOPT", "GCONV_PATH",
                 "HOSTALIASES", "NVIDIA_VISIBLE_DEVICES", "NVIDIA_DRIVER_CAPABILITIES", "PYTHONPATH", "PYTHONSTARTUP",
                 "SSL_CERT_FILE", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY", "FTP_PROXY"):
        assert "managed by StackHull" in put({"name": name, "value": "x"})["extra_env.0.name"], name
    for name in ("LB_STRATEGY", "TUNED_KEY"):  # a declared setting env, a secret env
        assert "already set by the manifest" in put({"name": name, "value": "x"})["extra_env.0.name"]
    assert "environment variable name" in put({"name": "lower", "value": "x"})["extra_env.0.name"]
    for name in ("FOO\n", "PATH\n"):  # a trailing newline is not a name
        assert "environment variable name" in put({"name": name, "value": "x"})["extra_env.0.name"], repr(name)
    long = "N" * 120  # tuned.extra_env_ + 120 > 128
    assert "at most" in put({"name": long, "secret": True, "value": "x"})["extra_env.0.name"]
    assert "extra_env" not in stored(tuned.rt)
    assert "listed twice" in put({"name": "A", "value": "1"}, {"name": "A", "value": "2"})["extra_env.1.name"]
    assert "printable" in put({"name": "A", "value": "a\nb"})["extra_env.0.value"]
    assert "printable" in put({"name": "A", "value": "a\0b"})["extra_env.0.value"]
    assert "at most 4096" in put({"name": "A", "value": "x" * 4097})["extra_env.0.value"]
    assert "value is required" in put({"name": "A"})["extra_env.0.value"]
    assert "value is required" in put({"name": "A", "secret": True})["extra_env.0.value"]  # nothing stored to keep
    assert "single quote" in put({"name": "A", "secret": True, "value": "it's"})["extra_env.0.value"]
    assert "unknown field" in put({"name": "A", "value": "1", "x": 1})["extra_env.0.x"]
    assert "at most 50" in put(*({"name": f"V{i}", "value": "1"} for i in range(51)))["extra_env"]
    assert "extra_env" not in stored(tuned.rt)


def test_a_secret_extra_never_reaches_views_db_or_activity(tuned):
    body = {"extra_env": [{"name": "API_TOKEN", "secret": True, "value": "synthetic-secret-value"},
                          {"name": "PLAIN_ONE", "value": "visible"}]}
    m = tuned.rt.registry.get("tuned")
    assert options.needs_reauth(tuned.rt, m, body) is True  # a new secret value needs a recent login
    assert options.needs_reauth(tuned.rt, m, {"extra_env": [{"name": "API_TOKEN", "secret": True}]}) is True  # any change
    assert options.needs_reauth(tuned.rt, m, {"extra_env": []}) is False  # nothing stored, nothing changed
    assert not tuned.rt.secrets.exists("tuned.extra_env_api_token")
    r = tuned.client().put("/api/apps/tuned/options", json=body)  # the local token passes the re-auth gate
    assert r.status_code == 200, r.text
    assert "synthetic-secret-value" not in r.text
    assert r.json()["options"]["extra_env"] == [
        {"name": "API_TOKEN", "secret": True, "value": {"set": True}},
        {"name": "PLAIN_ONE", "secret": False, "value": "visible"}]
    assert tuned.rt.secrets.get("tuned.extra_env_api_token").reveal() == "synthetic-secret-value"
    conn = tuned.rt.db.connection()
    assert "synthetic-secret-value" not in json.dumps(stored(tuned.rt))
    assert stored(tuned.rt)["extra_env"][0] == {"name": "API_TOKEN", "secret": True}
    dump = json.dumps([list(row) for row in conn.execute("SELECT * FROM activity").fetchall()])
    assert "synthetic-secret-value" not in dump and "API_TOKEN" in dump
    assert "synthetic-secret-value" not in json.dumps(tuned.client().get("/api/apps/tuned/options").json())
    # a later save that leaves the value out keeps it; dropping the entry deletes the secret
    keep = [{"name": "API_TOKEN", "secret": True}, {"name": "PLAIN_ONE", "value": "visible"}]
    assert options.needs_reauth(tuned.rt, m, {"extra_env": keep}) is False  # unchanged
    assert options.needs_reauth(tuned.rt, m, {"extra_env": [keep[0], {"name": "PLAIN_ONE", "value": "other"}]}) is True
    assert tuned.client().put("/api/apps/tuned/options", json={"extra_env": keep}).status_code == 200
    assert tuned.rt.secrets.exists("tuned.extra_env_api_token")
    assert tuned.client().put("/api/apps/tuned/options", json={"extra_env": []}).status_code == 200
    assert not tuned.rt.secrets.exists("tuned.extra_env_api_token")


def test_a_secret_turned_plain_deletes_the_secret(tuned):
    c = tuned.client()
    c.put("/api/apps/tuned/options", json={"extra_env": [{"name": "T", "secret": True, "value": "s3"}]})
    c.put("/api/apps/tuned/options", json={"extra_env": [{"name": "T", "secret": False, "value": "now-plain"}]})
    assert not tuned.rt.secrets.exists("tuned.extra_env_t")
    assert stored(tuned.rt)["extra_env"] == [{"name": "T", "secret": False, "value": "now-plain"}]


def test_a_saved_setting_marks_the_app_pending(tuned):
    from test_api_app_options import activate

    activate(tuned.rt, "tuned")
    r = tuned.client().put("/api/apps/tuned/options", json={"settings": {"strategy": "round_robin"}})
    assert r.status_code == 200 and r.json()["pending_redeploy"] is True


# -- CLI ------------------------------------------------------------------------------------

SCHEMA = [{"key": "retries", "env": "RETRIES", "type": "int", "default": None},
          {"key": "debug", "env": "DEBUG_ON", "type": "bool", "default": False},
          {"key": "level", "env": "LOG_LEVEL", "type": "enum", "default": "info"}]
OPTS = "/api/apps/tuned/options"


def opts(**options):
    return {"app": "tuned", "options": options, "settings_schema": SCHEMA, "extra_env_enabled": True}


def fake(**options):
    return Fake({("GET", OPTS): [jdoc(opts(**options))],
                 ("PUT", OPTS): [jdoc({"changed": ["settings"], "pending_redeploy": True, "warnings": []})],
                 ("POST", "/api/apps/tuned/redeploy"): [jdoc({"job_id": 7}, 202)],
                 ("GET", "/api/jobs/7/events"): [(200, data({"type": "status", "status": "succeeded"}))],
                 ("GET", "/api/jobs/7"): [jdoc({"id": 7, "status": "succeeded", "error": None})]})


def put_body(t):
    return json.loads(next(c[3] for c in t.calls if c[0] == "PUT"))


def test_cli_lists_values_and_marks_defaults(cli, capsys):
    t = fake(settings={"retries": 3}, extra_env=[{"name": "A", "secret": False, "value": "1"},
                                                  {"name": "B", "secret": True, "value": {"set": True}}])
    assert run_with(cli, t, "app", "settings", "tuned") == 0
    out = capsys.readouterr().out
    assert "retries" in out and "3" in out and "false (default)" in out and "info (default)" in out
    assert "extra A" in out and "(secret, set)" in out and t.paths("PUT") == []


def test_cli_set_reset_and_env_build_one_put_and_follow_the_redeploy(cli, capsys):
    t = fake(extra_env=[{"name": "KEEP", "secret": True, "value": {"set": True}}])
    argv = ("app", "settings", "tuned", "--set", "retries=5", "--set", "debug=yes", "--reset", "level",
            "--env", "NEW=v", "--unset-env", "GONE")
    assert run_with(cli, t, *argv) == 0
    body = put_body(t)
    assert body["settings"] == {"retries": 5, "debug": True, "level": None}
    assert body["extra_env"] == [{"name": "KEEP", "secret": True}, {"name": "NEW", "secret": False, "value": "v"}]
    assert t.paths("POST") == ["/api/apps/tuned/redeploy"] and "job 7 succeeded" in capsys.readouterr().out


def test_cli_secret_env_and_usage_errors(cli, capsys):
    t = fake()
    assert run_with(cli, t, "app", "settings", "tuned", "--env", "TOK=s", "--secret") == 0
    assert put_body(t)["extra_env"] == [{"name": "TOK", "secret": True, "value": "s"}]
    for argv in (["--set", "retries=x"], ["--set", "debug=maybe"], ["--set", "nope=1"], ["--set", "novalue"],
                 ["--reset", "nope"]):
        t = fake()
        assert run_with(cli, t, "app", "settings", "tuned", *argv) == 2 and t.paths("PUT") == []
    capsys.readouterr()


def test_coerce_and_parse():
    assert app_settings.coerce({"key": "k", "type": "int"}, "12") == 12
    assert app_settings.coerce({"key": "k", "type": "string"}, "a=b") == "a=b"
    assert app_settings._pair("A=b=c", "--env") == ("A", "b=c")
