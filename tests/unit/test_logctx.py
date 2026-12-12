"""Job, kind, app and request id on every daemon log line."""

from __future__ import annotations

import logging
import os
import re
import sys
import threading

import pytest
from _api_helpers import make_api
from _hook_helpers import make_ctx
from _jobs_helpers import no_locks
from fastapi import APIRouter
from pydantic import BaseModel

from stackhull.core import logctx, logsetup, redaction
from stackhull.core.logsetup import FORMAT, configure_logging
from stackhull.docker import controller
from stackhull.lifecycle.hooks import run_hook

SECRET = "s3cr3t-value-xyz"
NAMES = ("", "uvicorn", "uvicorn.error", "uvicorn.access")
log = logging.getLogger("stackhull.test_logctx")


@pytest.fixture(autouse=True)
def _restore_logging(monkeypatch):
    saved = {n: (list(lg.handlers), lg.level, lg.propagate) for n in NAMES for lg in [logging.getLogger(n)]}
    last_resort = logging.lastResort
    monkeypatch.delenv("CS_LOG_LEVEL", raising=False)
    monkeypatch.delenv("JOURNAL_STREAM", raising=False)
    redaction.register_secret_value(SECRET)
    yield
    for n, (handlers, lvl, prop) in saved.items():
        lg = logging.getLogger(n)
        lg.handlers[:] = handlers
        lg.setLevel(lvl)
        lg.propagate = prop
    logging.lastResort = last_resort
    redaction.reset()


# 1. a job function's lines carry job, kind and app
def test_job_function_lines_carry_the_group(kinds, runner, capsys):
    configure_logging(journald=False)
    kinds.register_kind("t.ctx", lambda ctx, p: log.info("inside %s", ctx.job_id), locks=no_locks)
    rec = runner.run_inline("t.ctx", {}, app_id="sonarr", actor="operator")
    err = capsys.readouterr().err
    assert f"INFO stackhull.test_logctx [job={rec.id} kind=t.ctx app=sonarr]: inside {rec.id}" in err


# 2. vars are unset afterwards, also on failure, and never shared between workers
def test_vars_are_unset_after_success_and_failure(kinds, runner, capsys):
    configure_logging(journald=False)

    def boom(ctx, p):
        raise RuntimeError("nope")

    kinds.register_kind("t.ok", lambda ctx, p: None, locks=no_locks)
    kinds.register_kind("t.boom", boom, locks=no_locks)
    runner.run_inline("t.ok", {}, app_id="web", actor="operator")
    log.info("after ok")
    runner.run_inline("t.boom", {}, app_id="web", actor="operator")
    log.info("after boom")
    err = capsys.readouterr().err
    assert "INFO stackhull.test_logctx: after ok" in err
    assert "INFO stackhull.test_logctx: after boom" in err
    assert "failed" in err and "[job=" in err  # the failure line itself is in the context
    assert all(logctx.current(n) is None for n in logctx.FIELDS)


def test_two_workers_never_see_each_others_values(kinds, runner, capsys):
    configure_logging(journald=False)
    barrier = threading.Barrier(2, timeout=10)

    def fn(ctx, p):
        barrier.wait()
        log.info("mine %s", p["n"])

    kinds.register_kind("t.two", fn, locks=no_locks)
    threads = [
        threading.Thread(target=runner.run_inline, args=("t.two", {"n": n}),
                         kwargs={"app_id": f"app{n}", "actor": "operator"})
        for n in (1, 2)
    ]  # fmt: skip
    for t in threads:
        t.start()
    for t in threads:
        t.join(15)
    err = capsys.readouterr().err
    for n in (1, 2):
        assert re.search(rf"\[job=\d+ kind=t\.two app=app{n}\]: mine {n}\b", err)


# 3. hook thread and pump thread keep the job's context
def test_hook_thread_keeps_the_job_context(capsys):
    configure_logging(journald=False)
    ctx, _ = make_ctx()
    with logctx.scope(job=7, kind="app.install", app="web"):
        res = run_hook(ctx, lambda c: log.info("in hook"), timeout=5)
    assert res.ok
    assert "stackhull.test_logctx [job=7 kind=app.install app=web]: in hook" in capsys.readouterr().err


def test_pump_thread_keeps_the_job_context(capsys):
    configure_logging(level="DEBUG", journald=False)

    def bad(line):
        raise RuntimeError("callback broke")

    with logctx.scope(job=9, kind="app.update", app="web"):
        controller._spawn([sys.executable, "-c", "print('x')"], dict(os.environ), 20, on_line=bad)
    err = capsys.readouterr().err
    assert "stackhull.docker.controller [job=9 kind=app.update app=web]: on_line callback failed" in err


# 4 + 5. the request id
class Out(BaseModel):
    ok: bool


@pytest.fixture
def probe(cli, tmp_path, monkeypatch):
    from stackhull.api import app as app_mod

    monkeypatch.setattr(app_mod, "STATIC_DIR", tmp_path / "no-spa")
    api = make_api(cli)
    router = APIRouter(prefix="/api/_probe")

    def sync_route() -> Out:  # a plain def route runs in anyio's threadpool
        log.info("from sync route")
        return Out(ok=True)

    async def async_route() -> Out:
        log.info("from async route")
        return Out(ok=True)

    def boom() -> Out:
        raise RuntimeError("kaboom")

    router.add_api_route("/sync", sync_route, response_model=Out)
    router.add_api_route("/async", async_route, response_model=Out)
    router.add_api_route("/boom", boom, response_model=Out)
    api.app.include_router(router)
    return api.client()


def test_request_lines_carry_req_and_the_response_header(probe, capsys):
    configure_logging(journald=False)
    r1 = probe.get("/api/_probe/sync")
    r2 = probe.get("/api/_probe/async")
    err = capsys.readouterr().err
    id1, id2 = r1.headers["x-request-id"], r2.headers["x-request-id"]
    assert re.fullmatch(r"[0-9a-f]{16}", id1) and re.fullmatch(r"[0-9a-f]{16}", id2) and id1 != id2
    assert f"stackhull.test_logctx [req={id1}]: from sync route" in err
    assert f"stackhull.test_logctx [req={id2}]: from async route" in err


def test_inbound_request_id_is_not_echoed_or_used(probe, capsys):
    configure_logging(journald=False)
    r = probe.get("/api/_probe/sync", headers={"X-Request-Id": "evil\nINFO fake"})
    err = capsys.readouterr().err
    assert re.fullmatch(r"[0-9a-f]{16}", r.headers["x-request-id"])
    assert "evil" not in r.headers["x-request-id"] and "evil" not in err
    assert "\nINFO fake" not in err


def test_unhandled_error_line_and_500_carry_the_request_id(probe, capsys):
    configure_logging(journald=False)
    r = probe.get("/api/_probe/boom")
    err = capsys.readouterr().err
    assert r.status_code == 500
    rid = r.headers["x-request-id"]
    error_id = r.json()["detail"]["error_id"]  # the error-id contract is untouched
    assert f"ERROR stackhull.api.errors [req={rid}]: unhandled RuntimeError error_id={error_id}" in err


# 6. no context: byte-identical
def test_no_context_line_is_byte_identical(capsys):
    configure_logging(journald=False)
    log.warning("plain %s", "line")
    got = capsys.readouterr().err
    record = logging.LogRecord("stackhull.test_logctx", logging.WARNING, __file__, 1, "plain %s", ("line",), None)
    assert got == logging.Formatter(FORMAT).format(record) + "\n"


def test_journald_prefix_is_first_on_every_line(capsys):
    configure_logging(journald=True)
    with logctx.scope(job=3, kind="k"):
        log.error("one\ntwo")
    lines = capsys.readouterr().err.splitlines()
    assert lines[0].startswith("<3>ERROR stackhull.test_logctx [job=3 kind=k]: one")
    assert lines[1] == "<3>two"
    log.error("a\nb")
    assert all(ln.startswith("<3>") for ln in capsys.readouterr().err.splitlines())


def test_record_that_skipped_the_filter_still_formats():
    fmt = logsetup._formatter(False)
    record = logging.LogRecord("n", logging.INFO, __file__, 1, "msg", None, None)
    assert fmt.format(record) == "INFO n: msg"


# 7. redaction and cleaning
def test_context_values_are_redacted_cleaned_and_cut(capsys):
    configure_logging(journald=False)
    with logctx.scope(app=f"x{SECRET}"):
        log.info("hi")
    with logctx.scope(app="a]b\nc" + "z" * 200):
        log.info("clean")
    err = capsys.readouterr().err
    assert SECRET not in err and "app=x****" in err
    line = next(ln for ln in err.splitlines() if "clean" in ln)
    assert "[app=a_b_c" in line and line.count("]") == 1
    assert len(line.split("app=")[1].split("]")[0]) == logctx.MAX_VALUE


# 8. lastResort has the filter
def test_last_resort_gets_the_group(capsys):
    configure_logging(journald=False)
    with logctx.scope(job=5):
        record = log.makeRecord(log.name, logging.WARNING, __file__, 1, "backstop", (), None)
        logging.lastResort.handle(record)
    assert "WARNING stackhull.test_logctx [job=5]: backstop" in capsys.readouterr().err


# helpers
def test_in_context_copies_at_call_time_not_run_time():
    seen = []
    with logctx.scope(job=1):
        fn = logctx.in_context(lambda: seen.append(logctx.current("job")))
    with logctx.scope(job=2):
        t = threading.Thread(target=fn)
        t.start()
        t.join()
    assert seen == [1]


def test_bind_rejects_unknown_fields():
    with pytest.raises(ValueError):
        logctx.bind(nope=1)
