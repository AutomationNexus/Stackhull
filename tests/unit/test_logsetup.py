"""One redacting logging setup, journald priorities, and the rate-limited per-request warnings."""

from __future__ import annotations

import logging

import pytest
from _api_helpers import make_api

from stackhull.core import logsetup, redaction
from stackhull.core.logsetup import configure_logging, warn_limited

SECRET = "s3cr3t-value-xyz"
NAMES = ("", "uvicorn", "uvicorn.error", "uvicorn.access")


@pytest.fixture(autouse=True)
def _restore_logging(monkeypatch):
    saved = {n: (list(lg.handlers), lg.level, lg.propagate) for n in NAMES for lg in [logging.getLogger(n)]}
    last_resort = logging.lastResort
    monkeypatch.delenv("CS_LOG_LEVEL", raising=False)
    monkeypatch.delenv("JOURNAL_STREAM", raising=False)
    redaction.register_secret_value(SECRET)
    logsetup.reset_limits()
    yield
    for n, (handlers, lvl, prop) in saved.items():
        lg = logging.getLogger(n)
        lg.handlers[:] = handlers
        lg.setLevel(lvl)
        lg.propagate = prop
    logging.lastResort = last_resort
    redaction.reset()
    logsetup.reset_limits()


def _boom(log):
    try:
        raise RuntimeError(f"failed with {SECRET}")
    except RuntimeError:
        log.exception("job failed: %s", SECRET)


def test_exception_is_levelled_named_and_redacted(capsys):
    configure_logging(journald=False)
    _boom(logging.getLogger("stackhull.x"))
    err = capsys.readouterr().err
    assert err.startswith("ERROR stackhull.x: ")
    assert "Traceback" in err and "****" in err
    assert SECRET not in err


def test_info_is_emitted_by_default(capsys):
    configure_logging(journald=False)
    logging.getLogger("stackhull.x").info("hello")
    assert "INFO stackhull.x: hello" in capsys.readouterr().err


def test_journald_prefixes_every_line(capsys, monkeypatch):
    import os

    configure_logging(journald=True)
    _boom(logging.getLogger("stackhull.x"))
    lines = capsys.readouterr().err.splitlines()
    assert len(lines) > 3 and all(line.startswith("<3>") for line in lines)
    logging.getLogger("stackhull.x").info("i")
    assert capsys.readouterr().err.startswith("<6>INFO ")
    configure_logging(journald=None)  # JOURNAL_STREAM unset: a terminal never sees <6>
    logging.getLogger("stackhull.x").warning("w")
    assert capsys.readouterr().err.startswith("WARNING ")
    st = os.fstat(2)
    monkeypatch.setenv("JOURNAL_STREAM", f"{st.st_dev}:{st.st_ino}")
    configure_logging(journald=None)
    logging.getLogger("stackhull.x").warning("w")
    assert capsys.readouterr().err.startswith("<4>WARNING ")


def test_last_resort_redacts(capsys):
    configure_logging(journald=False)
    logging.getLogger().handlers.clear()  # something later strips the root handlers
    logging.getLogger("stackhull.x").warning("leak %s", SECRET)
    err = capsys.readouterr().err
    assert "WARNING stackhull.x: leak ****" in err and SECRET not in err


def test_idempotent_single_root_handler():
    configure_logging()
    configure_logging()
    assert len(logging.getLogger().handlers) == 1
    assert all(not logging.getLogger(n).handlers for n in NAMES[1:])


def test_secret_registered_later_is_masked(capsys):
    configure_logging(journald=False)
    redaction.register_secret_value("registered-after-setup")
    logging.getLogger("stackhull.x").warning("v=registered-after-setup")
    assert "registered-after-setup" not in capsys.readouterr().err


def test_level_override(monkeypatch, capsys):
    monkeypatch.setenv("CS_LOG_LEVEL", "DEBUG")
    configure_logging(level="WARNING")
    assert logging.getLogger().level == logging.DEBUG
    monkeypatch.setenv("CS_LOG_LEVEL", "bogus")
    configure_logging(journald=False)
    assert logging.getLogger().level == logging.INFO
    assert "invalid CS_LOG_LEVEL" in capsys.readouterr().err
    monkeypatch.delenv("CS_LOG_LEVEL")
    configure_logging(level="WARNING")
    assert logging.getLogger().level == logging.WARNING


def test_warn_limited_window_and_bounded(monkeypatch, caplog):
    now = [1000.0]
    monkeypatch.setattr(logsetup, "_clock", lambda: now[0])
    log = logging.getLogger("stackhull.rl")
    with caplog.at_level("WARNING", logger="stackhull.rl"):
        for _ in range(5):
            warn_limited(log, "k", "bad %s", "x")
        assert [r.getMessage() for r in caplog.records] == ["bad x"]
        warn_limited(log, "other", "bad %s", "y")
        now[0] += 61
        warn_limited(log, "k", "bad %s", "x")
    assert caplog.records[-1].getMessage() == "bad x (4 similar suppressed)"
    for i in range(logsetup.MAX_KEYS + 50):
        warn_limited(log, f"flood-{i}", "m")
    assert len(logsetup._seen) <= logsetup.MAX_KEYS


def test_bad_host_warning_is_rate_limited(cli, caplog):
    api = make_api(cli)
    client = api.client(token=False)
    with caplog.at_level("WARNING"):
        for _ in range(3):
            assert client.get("/api/health", headers={"Host": "evil.example.org"}).status_code == 400
    assert sum("rejected Host" in r.getMessage() for r in caplog.records) == 1


def test_unauthenticated_warning_is_rate_limited(cli, caplog):
    api = make_api(cli)
    client = api.client(token=False)
    with caplog.at_level("WARNING"):
        for _ in range(3):
            assert client.get("/api/jobs").status_code == 401
    assert sum("rejected API request" in r.getMessage() for r in caplog.records) == 1


def test_journald_redacts_a_secret_spanning_lines_and_unicode_separators(capsys):
    redaction.register_secret_value("line-one\nline-two-SECRET")
    redaction.register_secret_value("sep arated-secret")
    configure_logging(journald=True)
    log = logging.getLogger("stackhull.x")
    log.warning("a line-one\nline-two-SECRET b")
    log.warning("c sep arated-secret d")
    err = capsys.readouterr().err
    assert "SECRET" not in err and "arated-secret" not in err
    assert all(line.startswith("<4>") for line in err.split("\n") if line)


def test_a_bad_format_string_does_not_print_raw_args(capsys):
    configure_logging(journald=False)
    logging.getLogger("stackhull.x").warning("no placeholder", SECRET)
    assert SECRET not in capsys.readouterr().err


def test_invalid_level_uses_the_callers_level_and_warns_once(monkeypatch, capsys):
    monkeypatch.setattr(logsetup, "_warned_level", False)
    monkeypatch.setenv("CS_LOG_LEVEL", "bogus")
    configure_logging(level="WARNING", journald=False)
    assert logging.getLogger().level == logging.WARNING
    configure_logging(level="WARNING", journald=False)
    assert capsys.readouterr().err.count("invalid CS_LOG_LEVEL") == 1


def test_handler_follows_the_current_stderr(capsys):
    configure_logging(journald=False)
    logging.getLogger("stackhull.x").warning("later")
    assert "later" in capsys.readouterr().err
    assert logging.getLogger("urllib3").level == logging.ERROR


def test_main_configures_logging_at_warning(monkeypatch):
    from stackhull import cli

    calls = []
    monkeypatch.setattr(cli, "configure_logging", lambda **kw: calls.append(kw))
    cli.main(["--help"])
    assert calls == [{"level": "WARNING"}]


def test_serve_configures_logging_before_building_the_uvicorn_config(monkeypatch):
    from stackhull.api import listeners

    events = []
    monkeypatch.setattr(logsetup, "configure_logging", lambda **kw: events.append("configure"))
    real_config = listeners.uvicorn.Config

    def config(*a, **kw):
        events.append(("config", kw))
        return real_config(*a, **kw)

    monkeypatch.setattr(listeners.uvicorn, "Config", config)

    class Sock:
        def close(self):
            pass

    class Srv:
        def __init__(self, config, opts):
            pass

        def run(self, sockets):
            pass

    assert listeners.serve(18999, sock_factory=lambda h, p: Sock(), server_factory=Srv) == 0
    assert events[0] == "configure" and events[1][0] == "config" and events[1][1]["log_config"] is None


def test_a_format_bug_writes_one_fixed_line_without_the_arguments(capsys):
    configure_logging(journald=False)
    log = logging.getLogger("stackhull.fmt")
    for _ in range(3):  # one call site, a bad format: the argument must not reach stderr; rate-limited
        log.info("%d", SECRET)
    err = capsys.readouterr().err
    lines = [line for line in err.splitlines() if line]
    assert len(lines) == 1, err
    assert "stackhull.fmt" in lines[0] and "test_logsetup.py:" in lines[0]
    assert SECRET not in err and "Traceback" not in err and "%d" not in err


def test_a_record_is_redacted_exactly_once(monkeypatch):
    configure_logging(journald=True)
    redaction.install_log_redaction()
    calls = []
    real = redaction.redact
    monkeypatch.setattr(redaction, "redact", lambda text: calls.append(1) or real(text))
    handler = logging.getLogger().handlers[0]
    handler.format(logging.LogRecord("n", logging.INFO, "p", 1, "v=%s", (SECRET,), None))
    assert len(calls) == 1


def _handler_with(formatter):
    handler = logging.StreamHandler()
    handler.setFormatter(formatter)
    logging.getLogger().handlers[:] = [handler]
    return handler


def _record():
    return logging.LogRecord("n", logging.INFO, "p", 1, "v=%s", (SECRET,), None)


def test_a_self_referencing_inner_terminates_and_is_wrapped():
    loop = logging.Formatter("%(message)s")
    loop.inner = loop
    handler = _handler_with(loop)
    redaction.install_log_redaction()
    assert isinstance(handler.formatter, redaction.RedactingFormatter)
    assert SECRET not in handler.format(_record())


def test_a_mock_formatter_terminates():
    from unittest.mock import MagicMock

    handler = _handler_with(MagicMock())
    redaction.install_log_redaction()
    assert isinstance(handler.formatter, redaction.RedactingFormatter)


def test_a_look_alike_holding_a_redactor_but_formatting_alone_is_wrapped():
    class LookAlike(logging.Formatter):
        def __init__(self):
            super().__init__("%(message)s")
            self.inner = redaction.RedactingFormatter()

    handler = _handler_with(LookAlike())
    redaction.install_log_redaction()
    assert SECRET not in handler.format(_record())


def test_the_real_chain_is_not_wrapped_twice():
    configure_logging(journald=True)
    handler = logging.getLogger().handlers[0]
    before = handler.formatter
    redaction.install_log_redaction()
    assert handler.formatter is before


def test_the_dropped_message_line_has_a_priority_only_under_journald(capsys):
    log = logging.getLogger("stackhull.fmt2")
    configure_logging(journald=True)
    log.info("%d", SECRET)
    assert capsys.readouterr().err.startswith("<4>logging error in stackhull.fmt2 at test_logsetup.py:")
    logsetup.reset_limits()
    configure_logging(journald=False)
    log.info("%d", SECRET)
    assert capsys.readouterr().err.startswith("logging error in ")


def test_warn_limited_names_the_caller(caplog):
    with caplog.at_level("WARNING", logger="stackhull.rl2"):
        warn_limited(logging.getLogger("stackhull.rl2"), "caller-key", "m")
    assert caplog.records[0].filename == "test_logsetup.py"


# -- DEBUG never logs WebSocket frames; journald only when fd 2 is the journal ----------------------


def test_debug_level_keeps_websocket_frame_loggers_at_info(monkeypatch):
    monkeypatch.setenv("CS_LOG_LEVEL", "DEBUG")
    configure_logging()
    assert logging.getLogger().isEnabledFor(logging.DEBUG)
    assert logging.getLogger("stackhull.x").isEnabledFor(logging.DEBUG)
    for name in ("uvicorn.error", "websockets", "websockets.server", "websockets.client", "websockets.protocol"):
        assert not logging.getLogger(name).isEnabledFor(logging.DEBUG), name
    assert logging.getLogger("uvicorn.error").isEnabledFor(logging.INFO)


def test_a_level_above_info_still_wins_for_the_frame_loggers(monkeypatch):
    monkeypatch.setenv("CS_LOG_LEVEL", "ERROR")
    configure_logging()
    assert not logging.getLogger("uvicorn.error").isEnabledFor(logging.WARNING)


def test_journald_needs_journal_stream_to_match_fd_2(monkeypatch):
    import os

    st = os.fstat(2)
    monkeypatch.setenv("JOURNAL_STREAM", f"{st.st_dev}:{st.st_ino}")
    assert logsetup._stderr_is_journal() is True
    monkeypatch.setenv("JOURNAL_STREAM", f"{st.st_dev}:{st.st_ino + 1}")
    assert logsetup._stderr_is_journal() is False
    for bad in ("", "garbage", "1:", ":2", "a:b", "1:2:3"):
        monkeypatch.setenv("JOURNAL_STREAM", bad)
        assert logsetup._stderr_is_journal() is False, bad

def test_uvicorn_access_masks_the_grep_value_only(capsys):
    configure_logging(journald=False)
    configure_logging(journald=False)  # idempotent: one filter
    access = logging.getLogger("uvicorn.access")
    assert len([f for f in access.filters if isinstance(f, logsetup._GrepMask)]) == 1
    path = "/api/system/logs?source=daemon&grep=NotASecret42&follow=1"
    access.info('%s - "%s %s HTTP/%s" %d', "127.0.0.1:5", "GET", path, "1.1", 200)
    err = capsys.readouterr().err
    assert "NotASecret42" not in err and "source=daemon" in err and "follow=1" in err and "grep=****" in err
    access.info("odd %s", "shape")  # an unexpected args shape is left alone
    assert "odd shape" in capsys.readouterr().err


@pytest.mark.parametrize("key", ["grep", "%67rep", "gr%65p", "GREP".lower()])
def test_access_mask_covers_encoded_grep_keys(key, capsys):
    configure_logging(journald=False)
    path = f"/api/system/logs?a=1&{key}=hunter-two&b=2"
    logging.getLogger("uvicorn.access").info('%s - "%s %s HTTP/%s" %d', "c", "GET", path, "1.1", 200)
    err = capsys.readouterr().err
    assert "hunter-two" not in err and "a=1" in err and "b=2" in err
