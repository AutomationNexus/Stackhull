"""WP-215e: the ``stalwart.upgrade`` job against the fake controller: the happy path, a fault in every phase,
the exact rollback before the cutover (the 0.15 dir hash tree is unchanged) and the restore after it."""

from __future__ import annotations

import contextlib
import json
import os
import tomllib
from pathlib import Path
from types import SimpleNamespace

import pytest

from stackhull.apps import generations
from stackhull.apps import stalwart_upgrade as su
from stackhull.apps.registry import Registry
from stackhull.apps.stalwart_upgrade import job, steps
from stackhull.apps.stalwart_upgrade import preflight as pf
from stackhull.backups import restore as restore_mod
from stackhull.backups import run as backup_run
from stackhull.core.db import Database
from stackhull.core.jobs import JobCancelled
from stackhull.docker.fake import FakeDocker
from stackhull.docker.images import helper_image, pin_parts
from stackhull.lifecycle import records, redeploy
from stackhull.links import reconcile

SNAP = "20261121T000000Z-stalwart-upgrade"
ADMIN_PW = "0.15-admin-password-value"
SETTINGS = {"signature.rsa.selector": "rsa-2026", "signature.ed.selector": "ed-2026", "server.hostname": "mail"}
PRINCIPALS = [{"type": "individual", "name": "alice"}, {"type": "individual", "name": "bob@example.com"},
              {"type": "domain", "name": "example.com"}]  # fmt: skip
EXPECT = {"accounts": ["alice", "bob"], "dkim": ["ed-2026", "rsa-2026"]}


@pytest.fixture(scope="module")
def bundled():
    return Registry.load()


class Ctx:
    """The slice of ``JobContext`` the job uses: log, steps, locks (recorded), shield, cancel."""

    def __init__(self, rt):
        self.runtime, self.job_id, self.lines, self.steps, self.held = rt, 7, [], [], []
        self.cancel_on: str | None = None
        self._shield = 0

    def log(self, line):
        self.lines.append(line)

    def step(self, name):
        self.steps.append(name)
        self.check_cancel()

    def check_cancel(self):
        if self.cancel_on and self.cancel_on in self.steps and not self._shield:
            self.cancel_on = None
            raise JobCancelled()

    @contextlib.contextmanager
    def locked(self, *names):
        self.held.append(names)
        yield

    @contextlib.contextmanager
    def shielded(self):
        self._shield += 1
        try:
            yield
        finally:
            self._shield -= 1

    @property
    def text(self):
        return "\n".join(self.lines)


class Images:
    def resolve(self, image, tag):
        pinned = [pin_parts(n)[2] for n in pf.PINS if pin_parts(n)[0] == image]
        return SimpleNamespace(digest=pinned[0] if pinned else "sha256:" + "1" * 64)


class Secrets:
    def get(self, name):
        assert name == "stalwart.admin_password"
        return SimpleNamespace(reveal=lambda: ADMIN_PW)


STUB = Path(__file__).parents[1] / "fixtures" / "stalwart_upgrade" / "migrate_v016_stub.py"


class Question:
    """One question the migrate tool asks of its answers; only the forwarded-header form is modelled."""

    def __init__(self, kind, name, *, use_forwarded=False):
        self.kind, self.name, self.use_forwarded = kind, name, use_forwarded


class Missing:
    """The tool's marker for an unanswered question."""

    def __init__(self, question):
        self.question = question

    def __repr__(self):
        return f"Missing({self.question.kind} {self.question.name})"


class Answers:
    """The migrate tool's answers file: ``validate`` is the forwarded-header question of the pinned tool."""

    def __init__(self, data):
        self.data = data

    @classmethod
    def loads(cls, text):
        return cls(tomllib.loads(text))

    def _answer(self, question):
        if question.kind != "http_forwarded":
            return None
        return (self.data.get("instance") or {}).get("http_forwarded", {}).get(question.name)

    def validate(self, questions):
        out = []
        for q in questions:
            got = self._answer(q)
            if got is None or (q.use_forwarded and (got.get("source") != "xForwardedFor" or got.get("hops") != 1)):
                out.append(Missing(q))
        return out


def test_the_migration_answers_cover_the_forwarded_header_listener():
    """``stalwart-migrate:1.0.8`` (stalwartlabs/stalwart, prompts.toml) asks which source and hop count its
    ``x:Http`` listener trusts; an unanswered question stops P3."""
    repo, tag, digest = pin_parts("stalwart-migrate")
    assert (repo, tag) == ("docker.io/stalwartlabs/stalwart-migrate", "1.0.8") and digest
    questions = [Question("http_forwarded", "x:Http", use_forwarded=True)]
    assert Answers.loads(steps.ANSWERS).validate(questions) == []
    data = tomllib.loads(steps.ANSWERS)  # the answer joins the file without changing the others
    assert data["version"] == 1 and data["global"]["changed_defaults"] == {"policy": "recommended"}
    assert data["instance"]["http_forwarded"]["x:Http"] == {"source": "xForwardedFor", "hops": 1}


def _stub_module():
    import importlib.util

    spec = importlib.util.spec_from_file_location("migrate_v016_stub", STUB)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class FakeMod:
    """The vendored script's surface: the real parser, a convert that writes its two outputs."""

    def __init__(self, rc=0, unmigrated=None):
        self.rc, self.real, self.unmigrated = rc, _stub_module(), unmigrated

    def build_parser(self):
        return self.real.build_parser()

    def cmd_convert(self, args):
        Path(args.config).write_text(json.dumps({"@type": "RocksDb", "path": "/var/lib/stalwart/data"}))
        Path(args.output).write_text("{}")
        if self.unmigrated is not None:  # the pinned tool writes this file only when something was not mapped
            Path(args.unmigrated_output).write_text(self.unmigrated)
        return self.rc


@pytest.fixture
def env(state_dir, bundled, tmp_path, monkeypatch):
    db = Database(state_dir.db)
    db.migrate()
    cfg = tmp_path / "cfg"
    live = cfg / "Stalwart"
    (live / "etc").mkdir(parents=True)
    (live / "etc" / "config.toml").write_text("[server]\nhostname = 'mail'\n")
    (live / "data").mkdir()
    (live / "data" / "000001.sst").write_bytes(b"\x01" * 4096)
    (live / "data" / "CURRENT").write_text("MANIFEST-000001\n")
    settings = SimpleNamespace(edge=SimpleNamespace(domain="example.com"),
                               paths=SimpleNamespace(config_root=str(cfg)))  # fmt: skip
    records.upsert_app(db, "stalwart", options={}, exposure="domain", auth_mode="app")
    records.mark_installed(db, "stalwart", 1)
    dep = records.insert_deployment(db, "stalwart", image_refs={"main": {"repo": "stalwartlabs/stalwart", "tag": "v0.15.5", "digest": "sha256:" + "a" * 64}},
                                    render_hash="h")  # fmt: skip
    records.activate(db, dep)
    docker = FakeDocker()
    docker.add_network("cs-net", subnets=["172.30.0.0/24"])
    certs = tmp_path / "certs"
    docker.add_container(steps.MAIN, inspect_extra={"Mounts": [{"Source": str(certs), "Destination": "/opt/certs"}]})
    rt = SimpleNamespace(db=db, registry=bundled, settings=settings, paths=state_dir, images=Images(), docker=docker,
                         secrets=Secrets())  # fmt: skip
    box = SimpleNamespace(rt=rt, live=live, calls=[], faults={}, problems=[], mod=FakeMod(), migrate_rc=0, kw=[])

    def fault(name):
        if name in box.faults:
            raise box.faults.pop(name)

    def rec(name):
        def fn(ctx, app_id, **kw):
            box.calls.append((name, app_id, generations.installed_generation(db, app_id)))
            box.kw.append((name, kw))
            fault(name)
        return fn

    def snapshot(ctx, app_id, *, label, pinned, actor="operator"):
        box.calls.append(("snapshot", label, pinned))
        fault("snapshot")
        return SNAP

    def dump(url, password, out, script):
        assert script == steps.Dirs.at(live, cfg).script and su.sha_ok(script.read_bytes())
        box.calls.append(("dump", url, password == ADMIN_PW))
        fault("dump")
        (out / "settings.json").write_text(json.dumps(SETTINGS))
        (out / "principals.json").write_text(json.dumps(PRINCIPALS))
        return steps.expectations(out)

    def restore(ctx, p):
        box.calls.append(("restore", p["set"], p["app"], generations.installed_generation(db, "stalwart")))
        fault("restore")
        shutil_rm = __import__("shutil").rmtree
        shutil_rm(live / "g1", ignore_errors=True)  # the swap puts the snapshot (no g1) in place

    orig = docker.run_oneshot

    def oneshot(image_ref, argv, **kw):
        res = orig(image_ref, argv, **kw)
        if image_ref == helper_image("stalwart-migrate"):
            etc = next(m.source for m in kw["mounts"] if m.target == "/etc/stalwart-v1")
            pre = Path(etc, "config.json")  # the real tool reads --target and fails if it is missing
            box.target_pre = json.loads(pre.read_text()) if pre.is_file() else None
        if image_ref == helper_image("stalwart-migrate") and box.migrate_rc:
            return res.__class__(box.migrate_rc, getattr(box, "migrate_out", ""), "", False)
        return res

    monkeypatch.setattr(docker, "run_oneshot", oneshot)
    monkeypatch.setattr(pf, "_machine", lambda: "aarch64")
    monkeypatch.setattr(pf, "_free", lambda path: 10**12)
    monkeypatch.setattr(pf.ledger, "is_unfinalized", lambda root: False)
    monkeypatch.setattr(backup_run, "snapshot_app", snapshot)
    monkeypatch.setattr(redeploy, "stop_app", rec("stop"))
    monkeypatch.setattr(redeploy, "start_app", rec("start"))
    monkeypatch.setattr(redeploy, "redeploy_app", rec("redeploy"))
    monkeypatch.setattr(restore_mod, "_job", restore)
    monkeypatch.setattr(reconcile, "sync", lambda ctx, scope, **kw: SimpleNamespace(results=[]))
    monkeypatch.setattr(steps, "_dump_015", dump)
    monkeypatch.setattr(steps, "_wait_ready", lambda url, wait=0: box.calls.append(("ready", url)))
    monkeypatch.setattr(steps, "_verify_g1", lambda *a: list(box.problems))
    monkeypatch.setattr(su, "MIGRATE_V016_SHA256", __import__("hashlib").sha256(STUB.read_bytes()).hexdigest())
    monkeypatch.setattr(su, "_download", lambda url, timeout=0: STUB.read_bytes())
    monkeypatch.setattr(steps.su, "load_migrate_v016", lambda path: box.mod)
    monkeypatch.setattr(steps, "container_ip", lambda rt, name: ("cs-net", "10.0.0.5" if name == steps.MAIN else "10.0.0.9"))
    monkeypatch.setattr(steps, "container_ip_net", lambda rt: "cs-net")
    yield box
    db.close()


def run(env, ctx, action="upgrade"):
    """Run ``app.generation_upgrade`` (stalwart, to 1) as the runner would: an operator job row, then its outcome."""
    from stackhull.apps.generation_upgrade import job as gjob
    from stackhull.core.db import now_iso

    params = {"app": "stalwart", "to_generation": 1, "action": action}
    with env.rt.db.transaction() as conn:
        ctx.job_id = conn.execute(
            "INSERT INTO jobs(kind, app_id, params_json, status, created_at, started_at, actor, log_path) "
            "VALUES (?,?,?,?,?,?,?,?)",
            (su.KIND, "stalwart", json.dumps(params), "running", now_iso(), now_iso(), "operator", "/logs/x.log"),
        ).lastrowid
    status = "failed"
    try:
        gjob._job(ctx, params)
        status = "succeeded"
    finally:
        with env.rt.db.transaction() as conn:
            conn.execute("UPDATE jobs SET status = ? WHERE id = ?", (status, ctx.job_id))


def go(env, **params):
    ctx = Ctx(env.rt)
    try:
        run(env, ctx, **params)
    except BaseException as exc:  # returned to the test
        return ctx, exc
    return ctx, None


def names(env):
    return [c[0] for c in env.calls]


def docker_calls(env, method):
    return [c.args for c in env.rt.docker.calls if c.method == method]


def test_the_happy_path_runs_every_phase_in_order_and_records_the_row(env):
    before = steps.tree_hash(env.live, content=True)
    ctx, exc = go(env)
    assert exc is None, ctx.text
    assert names(env) == ["snapshot", "dump", "stop", "ready", "redeploy"]
    assert ("snapshot", su.LABEL, True) in env.calls
    assert env.calls[-1] == ("redeploy", "stalwart", 1)  # the cutover renders generation 1
    assert generations.installed_generation(env.rt.db, "stalwart") == 1
    row = su.latest(env.rt.db)
    assert row["state"] == "done" and row["snapshot_id"] == SNAP and row["counts"] == {"accounts": 2, "dkim": 2}
    assert "2 account(s)" in row["verdict"] and "2 DKIM" in row["verdict"]
    assert "alice" not in json.dumps(row) and "rsa-2026" not in json.dumps(row)  # N9: counts, not names
    assert row["images"]["main"]["tag"] == "v0.15.5"  # B1: the refs the rollback pins
    assert env.kw[-1][1]["images"]["main"]["tag"] == "v1.2.4" and env.kw[-1][1]["installing"] is True
    assert ctx.held == [job.LOCKS]
    # the 0.15 dir is untouched apart from the new g1 store next to it; the work dir (secrets) is gone
    g1 = env.live / "g1"
    assert json.loads((g1 / "etc" / "config.json").read_text())["path"] == "/var/lib/stalwart/"
    import shutil

    shutil.rmtree(g1)
    assert steps.tree_hash(env.live, content=True) == before
    assert not steps.Dirs.at(env.live, env.rt.settings.paths.config_root).work.exists()


UNMIGRATED = (
    "# Unmigrated v0.15 settings\n\n"
    "These v0.15 settings were not migrated by the script and must be\n"
    "reviewed manually.\n\n"
    "Total unmigrated keys: 7 across 2 prefixes.\n\n"
    "  directory.ldap  4 keys\n"
    "  session.auth    3 keys\n"
    "  note: password=hunter2-value\n"  # not a prefix row: never logged
)


def test_the_unmapped_0_15_settings_are_in_the_job_log_before_the_work_dir_is_dropped(env, monkeypatch):
    env.mod = FakeMod(unmigrated=UNMIGRATED)
    ctx, seen = Ctx(env.rt), []
    real_drop = steps.drop_work

    def drop(d):
        seen.append(((d.dump / steps.UNMIGRATED_FILE).is_file(), "not migrated: directory.ldap (4 key(s))" in ctx.text))
        real_drop(d)

    monkeypatch.setattr(steps, "drop_work", drop)
    run(env, ctx)
    assert seen == [(True, True)]  # the list was already logged while the converter's file still existed
    assert "7 v0.15 setting key(s) in 2 group(s) were not migrated" in ctx.text
    assert "not migrated: session.auth (3 key(s))" in ctx.text
    assert "hunter2-value" not in ctx.text  # prefixes and counts only: a stray line is never copied
    assert not steps.Dirs.at(env.live, env.rt.settings.paths.config_root).work.exists()  # the file is gone, the log stays


def test_a_conversion_with_nothing_unmapped_logs_no_list(env):
    ctx, exc = go(env)
    assert exc is None, ctx.text
    assert "not migrated" not in ctx.text


def test_a_long_unmapped_list_is_capped_in_the_log(tmp_path):
    rows = "".join(f"  group.g{i:03d}  1 keys\n" for i in range(steps.UNMIGRATED_MAX + 5))
    (tmp_path / steps.UNMIGRATED_FILE).write_text("# Unmigrated v0.15 settings\n\n" + rows)
    ctx = Ctx(SimpleNamespace())
    assert steps.log_unmigrated(ctx, SimpleNamespace(dump=tmp_path)) == steps.UNMIGRATED_MAX + 5
    assert sum("convert: not migrated:" in line for line in ctx.lines) == steps.UNMIGRATED_MAX
    assert "and 5 more group(s)" in ctx.text


def test_the_recovery_admin_is_only_in_the_one_shot_containers_d33(env):
    ctx, exc = go(env)
    assert exc is None, ctx.text
    (helper,) = docker_calls(env, "start_helper")
    assert helper["name"] == steps.RECOVERY and helper["image"] == helper_image("stalwart-016")
    assert helper["user"] == steps.UID and "@sha256:" in helper["image"]  # N5
    assert helper["env"] == ["STALWART_RECOVERY_ADMIN", "STALWART_RECOVERY_MODE"]
    cli = [a for a in docker_calls(env, "run_oneshot") if a["image_ref"] == helper_image("stalwart-cli")]
    assert cli[0]["env"] == ["HOME", "STALWART_PASSWORD", "STALWART_URL", "STALWART_USER"]
    assert cli[0]["argv"] == ["apply", "--file", "/work/export.json"]
    mig = [a for a in docker_calls(env, "run_oneshot") if a["image_ref"] == helper_image("stalwart-migrate")]
    assert env.target_pre == {"@type": "RocksDb", "path": "/var/lib/stalwart-v1/"}  # --target exists before the run
    assert mig[0]["env"] == ["HOME"] and "--final" in mig[0]["argv"] and mig[0]["user"] == "2000:2000"
    assert all(read_only for _s, t, read_only in mig[0]["mounts"] if t in ("/etc/stalwart", "/var/lib/stalwart"))
    assert steps.RECOVERY in [a["name"] for a in docker_calls(env, "remove_container")]
    assert ADMIN_PW not in ctx.text
    # the 0.16 container ran on the copy, never on the 0.15 dir
    assert all(str(env.live) not in s for s, _t, _ro in helper["mounts"])


PRE = [("snapshot", "snapshot"), ("dump", "dump"), ("stop", "stop"), ("convert", None), ("cli", None),
       ("migrate", None), ("cancel", None)]  # fmt: skip


@pytest.mark.parametrize("where,fault", PRE)
def test_a_fault_before_the_cutover_rolls_back_exactly(env, where, fault):
    before = steps.tree_hash(env.live, content=True)
    if fault:
        env.faults[fault] = RuntimeError(f"boom in {where}")
    if where == "convert":
        env.mod.rc = 1
    if where == "cli":
        env.rt.docker.script_oneshot(helper_image("stalwart-cli"), "", exit_code=1)
    if where == "migrate":
        env.migrate_rc = 2
    ctx = Ctx(env.rt)
    if where == "cancel":
        ctx.cancel_on = "P3 0.16 -> 1.x (stalwart-migrate)"
    with pytest.raises(BaseException):  # noqa: B017 - the phase's own error (or the cancel) re-raises
        run(env, ctx)
    assert steps.tree_hash(env.live, content=True) == before, f"0.15 dir changed after a fault in {where}"
    assert not steps.Dirs.at(env.live, env.rt.settings.paths.config_root).work.exists() and not (env.live / "g1").exists()
    assert names(env)[-1] == "start" and env.calls[-1][2] == 0  # 0.15.5 again, generation 0
    assert "restore" not in names(env) and "redeploy" not in names(env)
    row = su.latest(env.rt.db)
    stopped = where not in ("snapshot", "dump", "stop")
    assert row["state"] == "rolled_back"
    assert ("the 0.15 dir is unchanged" if stopped else "0.15.5 was not stopped yet") in row["verdict"]
    assert "rolling back exactly" in ctx.text


def test_a_failed_cli_apply_logs_its_redacted_output_tail(env):
    secret = "s3cr3t-value-never-logged"
    __import__("stackhull.core.redaction", fromlist=["x"]).register_secret_value(secret)
    out = "\n".join(f"line {i}" for i in range(40)) + f"\nerror: invalid value for key x ({secret})\n"
    env.rt.docker.script_oneshot(helper_image("stalwart-cli"), out, exit_code=1)
    ctx = Ctx(env.rt)
    with pytest.raises(BaseException):  # noqa: B017 - the UpgradeError re-raises after the rollback
        run(env, ctx)
    assert "stalwart-cli: error: invalid value for key x" in ctx.text and secret not in ctx.text
    assert "stalwart-cli: line 10\n" not in ctx.text and "stalwart-cli: line 11\n" in ctx.text  # the last 30 only


def test_a_failed_migrate_logs_its_output_and_gets_a_writable_home(env):
    env.migrate_rc, env.migrate_out = 1, "reading source\nerror: unsupported key foo.bar\n"
    ctx = Ctx(env.rt)
    with pytest.raises(BaseException):  # noqa: B017 - the UpgradeError re-raises after the rollback
        run(env, ctx)
    assert "stalwart-migrate: error: unsupported key foo.bar" in ctx.text
    (mig,) = [a for a in docker_calls(env, "run_oneshot") if a["image_ref"] == helper_image("stalwart-migrate")]
    assert mig["env"] == ["HOME"]


def test_the_cli_apply_gets_a_writable_work_dir_as_home(env):
    """The CLI writes a cache under $HOME; the oneshot rootfs is read-only (os error 30 on the clone)."""
    ctx, exc = go(env)
    assert exc is None, ctx.text
    cli = [a for a in docker_calls(env, "run_oneshot") if a["image_ref"] == helper_image("stalwart-cli")]
    assert len(cli) == 1
    assert cli[0]["mounts"] == [(cli[0]["mounts"][0][0], "/work", False)]
    assert "HOME" in cli[0]["env"]  # names only in the fake; the value is /work in steps.apply_016


@pytest.mark.parametrize("where", ["cutover", "verify"])
def test_a_fault_after_the_cutover_restores_the_snapshot_and_says_mail_is_lost(env, where):
    if where == "cutover":
        env.faults["redeploy"] = RuntimeError("the 1.1.1 gate failed")
    else:
        env.problems = ["accounts: 1 on 1.x, 2 on 0.15 (1 account(s) missing, 0 unexpected)"]
    ctx, exc = go(env)
    assert exc is not None
    seq = names(env)
    assert seq[-3:] == ["stop", "restore", "redeploy"]
    assert ("restore", SNAP, "stalwart", 0) in env.calls  # the generation is back to 0 before the restore
    assert env.calls[-1] == ("redeploy", "stalwart", 0)
    assert env.kw[-1][1]["images"]["main"]["tag"] == "v0.15.5"  # B1: the recorded 0.15.5 ref, not the running 1.1.1
    assert generations.installed_generation(env.rt.db, "stalwart") == 0
    assert "mail received on Stalwart 1.x since the cutover is lost" in ctx.text
    row = su.latest(env.rt.db)
    assert row["state"] == "rolled_back" and "lost" in row["verdict"]
    assert not steps.Dirs.at(env.live, env.rt.settings.paths.config_root).work.exists()


def _role_step(env, monkeypatch, result=None, boom=None):
    """Record the role-permission step the job runs after its verify (the real hook is in the contract tests)."""
    from stackhull.lifecycle.hooks import HookResult

    seen = []

    def fake(jctx, app_id, phase, *args, **kw):
        seen.append((app_id, phase, args, kw.get("mode"), list(env.calls)))
        if boom:
            raise boom
        return result or HookResult(True, "ok")

    monkeypatch.setattr(job, "run_phase", fake)
    return seen


@pytest.mark.parametrize("linked", [False, True], ids=["no-snappymail", "snappymail-linked"])
def test_the_upgrade_runs_the_role_step_once_after_the_verify(env, monkeypatch, linked):
    ok = [SimpleNamespace(consumer="snappymail", provider="stalwart", status="ok")] if linked else []
    monkeypatch.setattr(reconcile, "sync", lambda ctx, scope, **kw: SimpleNamespace(results=ok))
    seen = _role_step(env, monkeypatch)
    ctx, exc = go(env)
    assert exc is None, ctx.text
    assert [(a, p, args, mode) for a, p, args, mode, _ in seen] == [("stalwart", "post_update", ({},), "update")]
    assert su.latest(env.rt.db)["state"] == "done" and "role-permission step did not run" not in ctx.text
    assert not steps.Dirs.at(env.live, env.rt.settings.paths.config_root).work.exists()


@pytest.mark.parametrize("how", ["failed", "timeout", "raises"])
@pytest.mark.parametrize("linked", [False, True], ids=["no-snappymail", "snappymail-linked"])
def test_a_role_step_that_fails_is_a_warning_and_never_a_rollback(env, monkeypatch, linked, how):
    from stackhull.lifecycle.hooks import HookResult

    ok = [SimpleNamespace(consumer="snappymail", provider="stalwart", status="ok")] if linked else []
    monkeypatch.setattr(reconcile, "sync", lambda ctx, scope, **kw: SimpleNamespace(results=ok))
    if how == "raises":
        _role_step(env, monkeypatch, boom=RuntimeError("synthetic"))
    else:
        _role_step(env, monkeypatch, result=HookResult(False, how, "role migration needs a manual fix"))
    ctx, exc = go(env)
    assert exc is None, ctx.text
    assert "warning: the role-permission step did not run" in ctx.text
    assert "restore" not in names(env) and names(env)[-1] == "redeploy"  # _after never ran: the cutover stands
    row = su.latest(env.rt.db)
    assert row["state"] == "done" and generations.installed_generation(env.rt.db, "stalwart") == 1


def test_no_role_step_runs_when_the_verify_fails(env, monkeypatch):
    env.problems = ["no TLS on 465"]
    seen = _role_step(env, monkeypatch)
    ctx, exc = go(env)
    assert exc is not None and seen == []


def test_a_failed_restore_leaves_restore_needed(env):
    env.problems = ["no TLS on 465"]
    env.faults["restore"] = RuntimeError("archive sha256 mismatch")
    _ctx, exc = go(env)
    assert exc is not None
    row = su.latest(env.rt.db)
    assert row["state"] == "restore_needed" and SNAP in row["verdict"]


def test_an_operator_rollback_after_a_done_upgrade_goes_through_the_restore(env):
    _ctx, exc = go(env)
    assert exc is None
    env.calls.clear()
    ctx, exc = go(env, action="rollback")
    assert exc is None, ctx.text
    assert names(env) == ["stop", "restore", "redeploy"]
    assert "mail received on Stalwart 1.x since the cutover is lost" in ctx.text
    assert su.latest(env.rt.db)["state"] == "rolled_back"


def test_a_rollback_without_a_cutover_is_refused(env):
    _ctx, exc = go(env, action="rollback")
    assert isinstance(exc, job.Refused) and exc.code == "nothing_to_roll_back"
    env.migrate_rc = 2
    go(env)
    _ctx, exc = go(env, action="rollback")
    assert isinstance(exc, job.Refused) and exc.code == "nothing_to_roll_back"  # rolled_back already


def test_a_refused_preflight_changes_nothing(env, monkeypatch):
    monkeypatch.setattr(pf.ledger, "is_unfinalized", lambda root: True)  # a framework check (WP-233a)
    _ctx, exc = go(env)
    assert isinstance(exc, job.Refused) and exc.code == "migration_unfinalized" and "fix:" in str(exc)
    assert env.calls == [] and su.latest(env.rt.db) is None and env.rt.docker.calls == []


def test_the_kind_is_registered_single_flight():
    from stackhull.apps.generation_upgrade import job as _gu_job  # noqa: F401  (registers the kind)
    from stackhull.core import jobs

    assert su.KIND == "app.generation_upgrade" and su.RETIRED_KIND not in jobs._KINDS  # WP-233a: retired
    k = jobs._KINDS[su.KIND]
    assert k.single_flight is True
    assert k.locks({"app": "stalwart", "to_generation": 1}, None) == []  # taken inside the job (app:stalwart, network)


def test_a_finalized_upgrade_is_not_rolled_back(env):
    _ctx, exc = go(env)
    assert exc is None
    from stackhull.apps.generation_upgrade import state

    assert state.mark_finalized(env.rt.db, su.latest(env.rt.db)["id"])
    env.calls.clear()
    _ctx, exc = go(env, action="rollback")
    assert isinstance(exc, job.Refused) and exc.code == "finalized" and env.calls == []


def test_the_work_dir_must_sit_under_the_config_root_s1(env, tmp_path):
    root = env.rt.settings.paths.config_root
    d = steps.Dirs.at(env.live, root)
    assert d.work.parent == Path(root).resolve() and d.work.name == steps.WORK_NAME
    with pytest.raises(steps.UpgradeError):
        steps.Dirs.at("", root)  # N3: no data dir, no layout
    outside = tmp_path / "elsewhere"
    outside.mkdir()
    try:
        os.symlink(outside, Path(root) / steps.WORK_NAME, target_is_directory=True)
    except OSError:
        pytest.skip("no symlink privilege")
    with pytest.raises(steps.UpgradeError):
        steps.Dirs.at(env.live, root)
    _ctx, exc = go(env)
    assert isinstance(exc, job.Refused) and exc.code == "data_dir" and env.calls == []


def test_a_stale_work_dir_and_g1_are_wiped_at_the_start_s1(env):
    d = steps.Dirs.at(env.live, env.rt.settings.paths.config_root)
    (d.work / "dump").mkdir(parents=True)
    (d.work / "dump" / "settings.json").write_text("{\"stale\": true}")
    (d.g1 / "data").mkdir(parents=True)
    (d.g1 / "data" / "OLD").write_text("x")
    ctx, exc = go(env)
    assert exc is None, ctx.text
    assert not (d.g1 / "data" / "OLD").exists() and not d.work.exists()


def test_the_recovery_password_lives_only_in_the_helper_env_s3(env, monkeypatch):
    from stackhull.api.routers import stalwart as router

    seen = []
    real = env.rt.docker.start_helper

    def capture(name, image, **kw):
        seen.append(dict(kw["env"]))
        return real(name, image, **kw)

    monkeypatch.setattr(env.rt.docker, "start_helper", capture)
    ctx, exc = go(env)
    assert exc is None, ctx.text
    (helper_env,) = seen
    user, password = helper_env[steps.RECOVERY_ENV].split(":", 1)
    assert user == steps.RECOVERY_USER and len(password) >= 32
    api = router.Preflight.model_validate(router.upgrade_preflight(env.rt)).model_dump_json()
    row = json.dumps(su.latest(env.rt.db))
    calls = repr(env.rt.docker.calls)
    for where, text in (("job log", ctx.text), ("row", row), ("API", api), ("controller calls", calls)):
        assert password not in text, where
    for where, text in (("job log", ctx.text), ("row", row), ("API", api)):
        assert steps.RECOVERY_ENV not in text, where
    # the one-shot CLI got it as its env (D33), recorded by name only
    cli = [a for a in docker_calls(env, "run_oneshot") if a["image_ref"] == helper_image("stalwart-cli")]
    assert "STALWART_PASSWORD" in cli[0]["env"] and steps.RECOVERY not in env.rt.docker.containers


def test_the_verdict_and_the_problems_are_redacted_s4(env):
    from stackhull.core import redaction

    leaked = "s4-secret-value-in-a-problem"
    redaction.register_secret_value(leaked)
    env.problems = [f"the 1.x API said {leaked}"]
    ctx, exc = go(env)
    assert exc is not None
    row = su.latest(env.rt.db)
    assert leaked not in row["verdict"] and leaked not in ctx.text and leaked not in str(exc)
    su.update(env.rt.db, row["id"], verdict=f"direct {leaked}")
    assert leaked not in su.latest(env.rt.db)["verdict"]


def test_the_generation_and_tag_are_checked_again_under_the_locks_s6(env, monkeypatch):
    real = pf.preflight

    def moved(rt):
        rep = real(rt)
        generations.set_generation(rt.db, "stalwart", 1)  # another job won the race after P0
        return rep

    monkeypatch.setattr(pf, "preflight", moved)
    ctx, exc = go(env)
    assert isinstance(exc, job.Refused) and exc.code == "generation"
    assert ctx.held == [job.LOCKS] and env.calls == [] and su.latest(env.rt.db) is None


def test_a_0_15_dir_changed_while_stopped_is_not_restarted_s5(env, monkeypatch):
    def scribble(ctx, d):
        (d.live / "data" / "000002.sst").write_bytes(b"written while stopped")
        raise steps.UpgradeError("boom in convert")

    monkeypatch.setattr(steps, "convert_dump", scribble)
    ctx, exc = go(env)
    assert isinstance(exc, steps.UpgradeError)
    assert "start" not in names(env) and "restore" not in names(env)
    row = su.latest(env.rt.db)
    assert row["state"] == "restore_needed" and "CHANGED" in row["verdict"] and SNAP in row["verdict"]
    assert job.rollback_target(env.rt)["id"] == row["id"]  # the operator rollback restores the snapshot


def test_the_proof_is_taken_after_the_stop_s5(env, monkeypatch):
    real_stop, order = redeploy.stop_app, []
    monkeypatch.setattr(redeploy, "stop_app", lambda ctx, app_id, **kw: (order.append("stop"), real_stop(ctx, app_id, **kw)))
    real_hash = steps.tree_hash
    monkeypatch.setattr(steps, "tree_hash", lambda path, **kw: (order.append("hash"), real_hash(path, **kw))[1])
    env.migrate_rc = 2
    go(env)
    assert order[:2] == ["stop", "hash"] and order.count("hash") == 2  # after the stop, again before the start


def _stuck(env, phase, **cols):
    row = su.create(env.rt.db, 99)  # job 99 is gone (no jobs row: the runner marked it interrupted or it never ran)
    su.update(env.rt.db, row, phase=phase, **cols)
    return row


def test_a_running_row_of_a_live_job_is_not_rolled_back_s7(env, monkeypatch):
    _stuck(env, "verify", snapshot_id=SNAP, images={"main": {"repo": "r", "tag": "v0.15.5", "digest": "sha256:" + "a" * 64}})
    monkeypatch.setattr(job, "_alive", lambda db, job_id: True)
    _ctx, exc = go(env, action="rollback")
    assert isinstance(exc, job.Refused) and exc.code == "running" and env.calls == []


def test_a_stuck_row_after_the_cutover_rolls_back_through_the_restore_s7(env):
    assert job._alive(env.rt.db, 99) is False
    images = {"main": {"repo": "stalwartlabs/stalwart", "tag": "v0.15.5", "digest": "sha256:" + "a" * 64}}
    row = _stuck(env, "verify", snapshot_id=SNAP, images=images)
    ctx, exc = go(env, action="rollback")
    assert exc is None, ctx.text
    assert names(env) == ["stop", "restore", "redeploy"] and env.kw[-1][1]["images"] == images
    assert su.get(env.rt.db, row)["state"] == "rolled_back"


def test_a_stuck_row_before_the_cutover_cleans_up_exactly_s7(env):
    row = _stuck(env, "convert")
    d = steps.Dirs.at(env.live, env.rt.settings.paths.config_root)
    (d.work / "dump").mkdir(parents=True)
    (d.g1 / "data").mkdir(parents=True)
    ctx, exc = go(env, action="rollback")
    assert exc is None, ctx.text
    assert names(env) == ["start"] and not d.work.exists() and not d.g1.exists()
    got = su.get(env.rt.db, row)
    assert got["state"] == "rolled_back" and "died before the cutover" in got["verdict"]


def test_a_helper_pin_without_a_digest_refuses_before_the_container_n5(env, monkeypatch):
    from stackhull.docker import images

    table = dict(images.HELPER_IMAGES)
    table["stalwart-016"] = SimpleNamespace(ref="stalwartlabs/stalwart:v0.16.27")
    monkeypatch.setattr(images, "HELPER_IMAGES", table)
    ctx, exc = go(env)
    assert isinstance(exc, steps.UpgradeError) and "digest-pinned" in str(exc)
    assert docker_calls(env, "start_helper") == [] and su.latest(env.rt.db)["state"] == "rolled_back"


def test_a_leftover_recovery_helper_is_swept_at_startup_n6():
    from stackhull.docker.controller import MANAGED_LABEL
    from stackhull.lifecycle.helper_sweep import sweep_helpers
    from stackhull.lifecycle.hookctx import HELPER_LABEL

    assert steps.HELPER_LABELS == {HELPER_LABEL: "stalwart"}  # the label the existing startup sweep looks for
    docker = FakeDocker()
    docker.add_container(steps.MAIN, labels={MANAGED_LABEL: "true"})
    docker.stop_container(steps.MAIN)
    docker.start_helper(steps.RECOVERY, helper_image("stalwart-016"), labels=steps.HELPER_LABELS,
                        env={steps.RECOVERY_ENV: "recovery:x"}, user=steps.UID)  # fmt: skip
    assert sweep_helpers(SimpleNamespace(docker=docker)) == [steps.RECOVERY]
    assert steps.RECOVERY not in docker.containers and docker.containers[steps.MAIN].status == "running"


def test_a_missing_cert_mount_is_a_p5_problem_when_a_certificate_exists_n8(env, monkeypatch):
    monkeypatch.setattr(steps, "_cert_expected", lambda rt: True)
    monkeypatch.setattr(env.rt.docker, "inspect_container", lambda name: {"Mounts": []})
    ctx, exc = go(env)
    assert isinstance(exc, steps.UpgradeError) and "/opt/certs" in str(exc)
    assert names(env)[-3:] == ["stop", "restore", "redeploy"]  # after the cutover: through the restore


def test_a_host_without_an_issued_certificate_does_not_require_the_mount(env, monkeypatch):
    """The 2026-12-07 gate host never issued a certificate: that must not roll the upgrade back."""
    monkeypatch.setattr(steps, "_cert_expected", lambda rt: False)
    monkeypatch.setattr(env.rt.docker, "inspect_container", lambda name: {"Mounts": []})
    ctx, exc = go(env)
    assert exc is None, ctx.text
    assert generations.installed_generation(env.rt.db, "stalwart") == 1


def test_p5_problems_are_counts_only_and_names_go_to_the_log_only(monkeypatch):
    class FakeJmap:
        def __init__(self, *a):
            pass

        def session(self):
            return {}

        def get(self, _kind):
            return [{"name": "admin"}, {"name": "alice"}]

        def dns_zone_file(self, _zone):
            return "other._domainkey IN TXT x\n"

        def listeners(self):
            from stackhull.links.stalwart_jmap import LISTENERS

            return list(LISTENERS)

    import stackhull.links.stalwart_jmap as jm

    monkeypatch.setattr(jm, "StalwartJmap", FakeJmap)
    monkeypatch.setattr(steps, "_served", lambda *a: b"x")
    logged: list[str] = []
    problems = steps._verify_g1(None, "http://10.0.0.1:8080", "example.com", "pw",
                                {"accounts": ["alice", "bobsecret"], "dkim": ["selsecret"]}, None, logged.append)
    text = " ".join(problems)
    assert "bobsecret" not in text and "selsecret" not in text and "other" not in text
    assert "1 account(s) missing" in text and "1 DKIM selector(s) missing" in text
    assert "bobsecret" in " ".join(logged) and "selsecret" in " ".join(logged)


def test_a_redeploy_landing_during_the_restore_is_caught_before_the_redeploy(env, monkeypatch):
    env.problems = ["no TLS on 465"]
    real = restore_mod._job

    def restore_then_redeploy_lands(ctx, p):
        real(ctx, p)
        generations.set_generation(env.rt.db, "stalwart", 1)

    monkeypatch.setattr(restore_mod, "_job", restore_then_redeploy_lands)
    _ctx, exc = go(env)
    assert exc is not None and "since the restore started" in str(exc)
    assert "redeploy" not in names(env)[-1:]
    assert su.latest(env.rt.db)["state"] == "restore_needed"


def test_dkim_selectors_the_migration_adds_are_logged_but_not_a_problem(monkeypatch):
    """A 0.15 store with no DKIM configured makes the migration generate fresh selectors (the 2026-12-07 gate)."""

    class FakeJmap:
        def __init__(self, *a):
            pass

        def session(self):
            return {}

        def get(self, _kind):
            return []

        def dns_zone_file(self, _zone):
            return "v1-rsa-20261207._domainkey IN TXT x\n"

        def listeners(self):
            from stackhull.links.stalwart_jmap import LISTENERS

            return list(LISTENERS)

    import stackhull.links.stalwart_jmap as jm

    monkeypatch.setattr(jm, "StalwartJmap", FakeJmap)
    monkeypatch.setattr(steps, "_served", lambda *a: b"x")
    logged: list[str] = []
    problems = steps._verify_g1(None, "http://10.0.0.1:8080", "example.com", "pw",
                                {"accounts": [], "dkim": []}, None, logged.append)
    assert not any("DKIM" in p for p in problems)
    assert any("added by the migration" in line for line in logged)


def test_dkim_selectors_are_counted_when_the_signature_id_holds_the_domain(tmp_path):
    """0.15's own ids are ``rsa-<domain>``/``ed25519-<domain>`` (dots in the id): the WP-215g clone run counted 0."""
    (tmp_path / "settings.json").write_text(json.dumps({
        "signature.rsa-example.com.selector": "202405r", "signature.ed25519-example.com.selector": "202405e",
        "signature.rsa-example.com.domain": "example.com"}), encoding="utf-8")  # fmt: skip
    (tmp_path / "principals.json").write_text("[]", encoding="utf-8")
    assert steps.expectations(tmp_path)["dkim"] == ["202405e", "202405r"]


def test_the_served_probe_sends_a_proxy_v2_local_header_first_then_a_plain_hello():
    """465/993 trust PROXY v2 from the Stackhull networks: 1.1.1 resets a bare hello there (proven on the pinned image)."""
    import socket
    import threading

    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(2)
    seen: list[bytes] = []

    def serve():
        for _ in range(2):
            conn, _a = srv.accept()
            with conn:
                conn.settimeout(5)
                got = b""
                while len(got) < 17 and (chunk := conn.recv(4096)):
                    got += chunk
                seen.append(got)

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    assert steps._served("127.0.0.1", srv.getsockname()[1], "mail.example.com") is None  # no TLS server at all
    t.join(10)
    srv.close()
    assert seen[0].startswith(steps.PROXY_V2_LOCAL) and seen[0][16:17] == b"\x16"  # header, then the TLS hello
    assert seen[1][:1] == b"\x16"  # the second try is a plain hello
    assert len(steps.PROXY_V2_LOCAL) == 16 and steps.PROXY_V2_LOCAL[12] == 0x20  # v2, LOCAL, no address block


def test_the_rollback_redeploy_wants_0155_running_even_when_its_render_is_unchanged(env, monkeypatch):
    """A cancel at the P4 step left the 0.15.5 render as it was, and `stopped` from P1 made the redeploy a no-op."""
    from stackhull.lifecycle import records, redeploy

    seen: list[bool] = []
    inner = redeploy.redeploy_app

    def spy(ctx, app_id, **kw):
        seen.append(records.wants_running(env.rt.db, app_id))
        return inner(ctx, app_id, **kw)

    monkeypatch.setattr(redeploy, "redeploy_app", spy)
    env.faults["redeploy"] = RuntimeError("cancelled at the cutover")
    records.set_desired_state(env.rt.db, "stalwart", "stopped")
    _ctx, exc = go(env)
    assert exc is not None and su.latest(env.rt.db)["state"] == "rolled_back"
    assert seen[-1] is True  # the rollback's redeploy brings the container back
