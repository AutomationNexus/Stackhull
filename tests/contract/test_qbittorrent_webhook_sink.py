"""Qbittorrent <- webhook sinks (sinks.json, webhooks.env, the script and AutoRun)."""

from __future__ import annotations

import importlib.util
import json
import os
import pathlib
import shutil
import sys

import pytest
from _links_helpers import LinkCtx, healthy, install, rows
from fakes.qbittorrent import FakeQbit
from fakes.servarr import Net
from _lifecycle_helpers import make_runtime

from stackhull.docker.controller import MANAGED_LABEL
from stackhull.lifecycle import hookctx
from stackhull.links import reconcile
from stackhull.links.reconcile import sync, unlink

from goldens_util import GOLDENS


def _contract_conftest():
    """Load this directory's conftest by path, whichever ``conftest`` module pytest imported last."""
    # a bare `from conftest import` binds to tests/unit's conftest when node ids from several
    # test dirs run in one session
    spec = importlib.util.spec_from_file_location("_contract_conftest", pathlib.Path(__file__).with_name("conftest.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


_cc = _contract_conftest()
BUNDLED, config_dirs, patch_config_dir = _cc.BUNDLED, _cc.config_dirs, _cc.patch_config_dir

PROGRAM = '/scripts/ext_webhooks.sh "%F" "%L" "%N" "%T" "%I" "%Z"'
@pytest.fixture
def env(state_dir, tmp_path, monkeypatch):
    """qbittorrent, crossseed and a synthetic second sink (a copy with its own id and payload)."""
    root = tmp_path / "apps"
    for app in ("qbittorrent", "crossseed"):
        shutil.copytree(BUNDLED / app, root / app)
    shutil.copytree(BUNDLED / "crossseed", root / "sinkbox")
    manifest = root / "sinkbox" / "app.yml"
    text = manifest.read_text(encoding="utf-8")
    text = (text.replace("id: crossseed", "id: sinkbox").replace("name: CrossSeed", "name: SinkBox")
                .replace("port: 2468", "port: 2470")
                .replace('webhook: { fields: { infoHash: "$5" } }',
                         'webhook: { fields: { source_path: "$1", category: "$2" }, require: ["$2"] }'))
    manifest.write_text(text, encoding="utf-8")
    rt = make_runtime(state_dir, root)
    cfg = tmp_path / "cfg"
    patch_config_dir(monkeypatch, cfg)
    dir_of = config_dirs(rt, cfg)
    for app in ("qbittorrent", "crossseed", "sinkbox"):
        install(rt, app)
        dir_of(app).mkdir(parents=True, exist_ok=True)
        rt.docker.add_container(f"cs-{app}", project=f"cs-{app}", service="main", labels={MANAGED_LABEL: "true"})
    key = lambda a, n: rt.secrets.get(f"{a}.{n}").reveal()  # noqa: E731
    qb = FakeQbit((key("qbittorrent", "webui_username"), key("qbittorrent", "webui_password")))
    net = Net(qbittorrent=qb)
    monkeypatch.setattr(hookctx, "_transport", net.transport)
    monkeypatch.setattr(hookctx, "_bridge", lambda _rt, app_id, port: (lambda: f"http://{app_id}"))
    healthy(monkeypatch, reconcile)
    restarts = []
    monkeypatch.setattr(reconcile, "_restart", lambda st, consumer: restarts.append(consumer))
    yield type("Env", (), dict(rt=rt, qb=qb, key=key, restarts=restarts, files=rt.paths.stacks / "qbittorrent" / "files",
                               config=dir_of("qbittorrent")))
    rt.db.close()


def run(env, provider):
    return sync(LinkCtx(env.rt), {"provider": provider})


def read(env, name):
    return (env.files / name).read_text(encoding="utf-8")


def sinks(env):
    return json.loads(read(env, "sinks.json"))


def test_one_sink_then_two_then_unlink_back_to_none(env):
    assert [r.status for r in run(env, "sinkbox").results] == ["ok"]
    assert [s["id"] for s in sinks(env)] == ["sinkbox"]
    assert sinks(env)[0] == {"id": "sinkbox", "alias": "sinkbox", "port": 2470, "path": "/api/webhook",
                             "header": "X-Api-Key", "scheme": None,
                             "fields": {"source_path": "$1", "category": "$2"}, "require": ["$2"]}  # fmt: skip
    assert read(env, "webhooks.env") == f"CS_SINK_SINKBOX_KEY='{env.key('sinkbox', 'api_key')}'\n"
    assert env.qb.prefs == {"autorun_enabled": True, "autorun_program": PROGRAM}
    assert [r.status for r in run(env, "crossseed").results] == ["ok"]
    assert [s["id"] for s in sinks(env)] == ["crossseed", "sinkbox"]  # sorted by id
    assert read(env, "webhooks.env").splitlines() == [
        f"CS_SINK_CROSSSEED_KEY='{env.key('crossseed', 'api_key')}'",
        f"CS_SINK_SINKBOX_KEY='{env.key('sinkbox', 'api_key')}'",
    ]
    script = read(env, "ext_webhooks.sh")
    assert "http://crossseed:2468/api/webhook" in script and "http://sinkbox:2470/api/webhook" in script
    for name in ("sinkbox", "crossseed"):
        assert env.key(name, "api_key") not in script and env.key(name, "api_key") not in read(env, "sinks.json")
    link = {r["provider"]: r for r in rows(env.rt)}
    unlink(LinkCtx(env.rt), link["sinkbox"])
    assert [s["id"] for s in sinks(env)] == ["crossseed"] and "SINKBOX" not in read(env, "webhooks.env")
    assert env.qb.prefs["autorun_enabled"] is True  # one sink is left
    unlink(LinkCtx(env.rt), link["crossseed"])
    assert sinks(env) == [] and read(env, "webhooks.env") == ""
    assert env.qb.prefs["autorun_enabled"] is False and "curl" not in read(env, "ext_webhooks.sh")


def test_the_script_golden_and_the_sink_files(env):
    run(env, "crossseed")
    run(env, "sinkbox")
    gold = GOLDENS.parent.parent / "golden" / "qbittorrent-sinks"
    got = {n: read(env, n) for n in ("ext_webhooks.sh", "sinks.json")}
    got["webhooks.env"] = "".join(f"{x.split('=', 1)[0]}='<key>'\n" for x in read(env, "webhooks.env").splitlines())
    for name, text in got.items():
        if os.environ.get("HULL_UPDATE_GOLDENS") == "1":
            assert not os.environ.get("CI"), "HULL_UPDATE_GOLDENS is refused when CI is set"
            gold.mkdir(exist_ok=True)
            (gold / name).write_text(text, encoding="utf-8", newline="\n")
        else:
            assert (gold / name).read_text(encoding="utf-8") == text, name


@pytest.mark.skipif(sys.platform != "linux", reason="POSIX modes and owners")
def test_webhooks_env_mode_0640_root_media_group(env):
    run(env, "sinkbox")
    st = {n: (env.files / n).stat() for n in ("webhooks.env", "sinks.json", "ext_webhooks.sh")}
    assert oct(st["webhooks.env"].st_mode & 0o777) == "0o640" and oct(st["sinks.json"].st_mode & 0o777) == "0o640"
    assert oct(st["ext_webhooks.sh"].st_mode & 0o777) == "0o750"
    if os.geteuid() == 0:
        assert {(s.st_uid, s.st_gid) for s in st.values()} == {(0, env.rt.settings.media.pgid)}


def test_a_bad_key_is_a_link_error_and_writes_nothing(env):
    env.rt.secrets.set("crossseed.api_key", "bad'key", kind="api_key", owner_app="crossseed")
    (res,) = run(env, "crossseed").results
    assert res.status == "error" and "rotate the sink's API key" in res.error and "bad'key" not in res.error
    assert not env.files.exists() and env.qb.prefs["autorun_enabled"] is False


def test_an_unknown_sink_id_is_a_link_error():
    from stackhull.apps.qbittorrent import hooks

    class P:
        id, name, alias, port, provides, webhook = "newsink", "New", "newsink", 1, None, None

    with pytest.raises(hooks.LinkFailed, match="does not declare the webhook fields"):
        hooks.link_webhook_sink(object(), P())


def test_a_sink_that_declares_no_fields_is_a_link_error():
    from stackhull.apps.qbittorrent import hooks
    from stackhull.apps.manifest import ProvideWebhook

    class P:
        id, name, alias, port, provides, webhook = "newsink", "New", "newsink", 1, None, ProvideWebhook(fields={})

    with pytest.raises(hooks.LinkFailed, match="does not declare the webhook fields"):
        hooks.link_webhook_sink(object(), P())


def _seed_fieldless_row(env, sink_id, port):
    """A ``sinks.json`` row as older releases wrote it: no ``fields`` and no ``require``."""
    env.files.mkdir(parents=True, exist_ok=True)
    row = {"id": sink_id, "alias": sink_id, "port": port, "path": "/api/webhook", "header": "X-Api-Key", "scheme": None}
    (env.files / "sinks.json").write_text(json.dumps([row], indent=2) + "\n", encoding="utf-8")


def test_a_row_without_fields_is_kept_but_never_called_until_its_own_sync(env):
    _seed_fieldless_row(env, "sinkbox", 2470)
    assert [r.status for r in run(env, "crossseed").results] == ["ok"]
    script = read(env, "ext_webhooks.sh")
    assert "http://crossseed:2468/api/webhook" in script
    assert "sinkbox" not in script  # no body-less GET for the old row
    kept = {s["id"]: s for s in sinks(env)}
    assert set(kept) == {"crossseed", "sinkbox"} and "fields" not in kept["sinkbox"]
    assert [r.status for r in run(env, "sinkbox").results] == ["ok"]  # the sink's own sync heals the row
    healed = {s["id"]: s for s in sinks(env)}["sinkbox"]
    assert healed["fields"] == {"source_path": "$1", "category": "$2"} and healed["require"] == ["$2"]
    script = read(env, "ext_webhooks.sh")
    assert '"http://sinkbox:2470/api/webhook"' in script and '--data-urlencode "source_path=$1"' in script


def test_the_sync_log_names_a_row_without_fields(env):
    _seed_fieldless_row(env, "sinkbox", 2470)
    ctx = LinkCtx(env.rt)
    sync(ctx, {"provider": "crossseed"})
    named = [x for x in ctx.lines if "webhook sink sinkbox has no form fields" in x]
    assert len(named) == 1 and "sync its link" in named[0]


def test_unlinking_a_sink_removes_its_failure_record(env):
    from stackhull.apps.webhook_delivery_check import DELIVERY_DIR

    run(env, "crossseed")
    run(env, "sinkbox")
    delivery = env.config / DELIVERY_DIR
    delivery.mkdir(parents=True, exist_ok=True)
    (delivery / "sinkbox.failed").write_text("1700000000 22\n", encoding="utf-8")
    (delivery / "crossseed.failed").write_text("1700000000 7\n", encoding="utf-8")
    link = {r["provider"]: r for r in rows(env.rt)}
    unlink(LinkCtx(env.rt), link["sinkbox"])
    assert not (delivery / "sinkbox.failed").exists() and (delivery / "crossseed.failed").exists()
    unlink(LinkCtx(env.rt), link["crossseed"])  # no file left to remove for a later unlink: still fine
    assert sorted(p.name for p in delivery.iterdir()) == []


def test_unlinking_a_sink_without_a_failure_record_is_fine(env):
    run(env, "sinkbox")
    link = {r["provider"]: r for r in rows(env.rt)}
    unlink(LinkCtx(env.rt), link["sinkbox"])
    assert sinks(env) == []


def test_autorun_empty_ours_and_v1_program(env):
    run(env, "sinkbox")
    assert env.qb.prefs["autorun_program"] == PROGRAM
    env.qb.prefs.update(autorun_enabled=True, autorun_program='/scripts/ext_webhooks.sh "%F" "%L"')  # v1's hand-set one
    run(env, "crossseed")
    assert env.qb.prefs["autorun_program"] == PROGRAM  # rewritten to ours on the first sync


def test_a_foreign_program_is_a_conflict_until_takeover(env):
    env.qb.prefs.update(autorun_enabled=False, autorun_program="/usr/local/bin/mine.sh %F")
    (res,) = run(env, "sinkbox").results
    assert res.status == "conflict" and env.qb.prefs["autorun_program"] == "/usr/local/bin/mine.sh %F"
    assert not (env.files / "sinks.json").exists()
    (res,) = sync(LinkCtx(env.rt), {"provider": "sinkbox"}, takeover=True).results
    assert res.status == "ok" and env.qb.prefs["autorun_program"] == PROGRAM


def test_a_second_run_writes_nothing_and_qbittorrent_is_never_restarted(env):
    run(env, "sinkbox")
    run(env, "crossseed")
    before = (env.qb.writes, {n: (env.files / n).stat().st_mtime_ns for n in os.listdir(env.files)})
    again = [run(env, "sinkbox"), run(env, "crossseed")]
    assert all(r.writes_total == 0 for r in again)
    assert (env.qb.writes, {n: (env.files / n).stat().st_mtime_ns for n in os.listdir(env.files)}) == before
    assert env.restarts == []


def test_a_rotated_key_rewrites_only_the_env_file(env):
    run(env, "crossseed")
    script, listing = read(env, "ext_webhooks.sh"), read(env, "sinks.json")
    env.rt.secrets.set("crossseed.api_key", "rotated-key-123", kind="api_key", owner_app="crossseed")
    sync(LinkCtx(env.rt), {"provider": "crossseed"}, force_secrets=True)
    assert read(env, "webhooks.env") == "CS_SINK_CROSSSEED_KEY='rotated-key-123'\n"
    assert (read(env, "ext_webhooks.sh"), read(env, "sinks.json")) == (script, listing)
    assert env.restarts == []
