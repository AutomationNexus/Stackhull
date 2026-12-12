"""``cs app settings <app> --exposure`` shows the move's risks, asks, and queues the ``edge.set_app`` job."""

from __future__ import annotations

import json

import pytest
from _cli_helpers import configure

from stackhull.apps.registry import Registry
from stackhull.cli import commands
from stackhull.lifecycle import records

ASK = "stackhull.cli.commands.app_settings.ask"


@pytest.fixture
def world(cli):
    """The CLI over the bundled catalog; the shared test settings carry a domain."""
    rt = cli.build(apps={})
    rt.registry = Registry.load()
    configure(rt)
    yield cli


def install(world, app_id, exposure, auth=None):
    m = world.rt.registry.get(app_id)
    records.upsert_app(world.rt.db, app_id, options={}, exposure=exposure, auth_mode=auth or m.auth.default)
    records.mark_installed(world.rt.db, app_id, 1)


def jobs(world):
    q = "SELECT kind, app_id, params_json FROM jobs ORDER BY id"
    return [(r["kind"], r["app_id"], json.loads(r["params_json"]))
            for r in world.rt.db.connection().execute(q)]  # fmt: skip


def terminal(monkeypatch, answer):
    asked: list[str] = []
    monkeypatch.setattr(commands._common, "interactive", lambda: True)
    monkeypatch.setattr(ASK, lambda prompt: asked.append(prompt) or answer)
    return asked


def test_off_a_terminal_a_risky_move_is_refused_with_its_sentence_and_the_flag(world, capsys):
    install(world, "seerr", "internal", auth="app")
    assert world.run("app", "settings", "seerr", "--exposure", "domain") == 2
    err = capsys.readouterr().err
    assert "Anyone on the internet who opens Seerr" in err
    assert "pass --yes-risk to accept it" in err and "your domain" in err
    assert jobs(world) == []


def test_the_flag_acknowledges_the_risk_and_queues_the_move(world, capsys):
    install(world, "seerr", "internal", auth="app")
    assert world.run("app", "settings", "seerr", "--exposure", "domain", "--yes-risk", "--no-wait") == 0
    assert "Anyone on the internet who opens Seerr" in capsys.readouterr().err  # the warning is still printed
    assert jobs(world) == [("edge.set_app", "seerr", {"app": "seerr", "exposure": "domain", "acknowledge": ["seerr"]})]


def test_on_a_terminal_it_asks_and_a_yes_moves_the_app(world, monkeypatch):
    install(world, "seerr", "internal", auth="app")
    asked = terminal(monkeypatch, True)
    assert world.run("app", "settings", "seerr", "--exposure", "domain", "--no-wait") == 0
    assert asked == ["Move seerr to your domain anyway? [y/N] "]
    assert jobs(world)[0][0] == "edge.set_app"


def test_on_a_terminal_a_no_sends_nothing(world, monkeypatch, capsys):
    install(world, "seerr", "internal", auth="app")
    terminal(monkeypatch, False)
    assert world.run("app", "settings", "seerr", "--exposure", "domain") == 2
    assert "cancelled" in capsys.readouterr().err and jobs(world) == []


def test_a_move_to_internal_names_internal_and_asks_for_the_closed_ports(world, capsys):
    """The lead-in noun follows the exposure; the sentence is the closed ports' own."""
    install(world, "plex", "lan")
    assert world.run("app", "settings", "plex", "--exposure", "internal") == 2
    err = capsys.readouterr().err
    assert "host ports 64209/tcp on internal" in err
    assert "moving plex to internal has the risk above: pass --yes-risk to accept it" in err
    assert jobs(world) == []
    assert world.run("app", "settings", "plex", "--exposure", "internal", "--yes-risk", "--no-wait") == 0
    assert jobs(world) == [("edge.set_app", "plex", {"app": "plex", "exposure": "internal", "acknowledge": ["plex"]})]


def test_a_move_with_no_risk_needs_no_acknowledgement(world):
    install(world, "sonarr", "domain")
    assert world.run("app", "settings", "sonarr", "--exposure", "lan", "--no-wait") == 0
    assert jobs(world) == [("edge.set_app", "sonarr", {"app": "sonarr", "exposure": "lan", "acknowledge": []})]


def test_a_refused_exposure_prints_the_policy_sentence(world, capsys):
    """Heimdall has no login of its own, and its manifest now lists only internal and domain."""
    install(world, "heimdall", "domain")
    assert world.run("app", "settings", "heimdall", "--exposure", "lan", "--yes-risk") == 2
    err = capsys.readouterr().err
    assert "heimdall: exposure 'lan' is not allowed (allowed: internal, domain)" in err
    assert jobs(world) == []


def test_a_not_allowed_exposure_is_refused_with_the_allowed_list(world, capsys):
    """Prometheus allows internal and domain: ``lan`` never reaches the server, and nothing is queued."""
    install(world, "prometheus", "internal")
    assert world.run("app", "settings", "prometheus", "--exposure", "lan") == 2
    err = capsys.readouterr().err
    assert "prometheus: exposure 'lan' is not allowed (allowed: internal, domain)" in err
    assert jobs(world) == []


def test_the_exposure_the_app_is_on_is_no_move(world, capsys):
    install(world, "sonarr", "domain")
    assert world.run("app", "settings", "sonarr", "--exposure", "domain") == 0
    assert "sonarr is already on domain" in capsys.readouterr().out and jobs(world) == []


def test_without_the_flag_the_command_still_lists_the_settings(world, capsys):
    install(world, "sonarr", "domain")
    assert world.run("app", "settings", "sonarr") == 0
    assert "this app declares no settings" in capsys.readouterr().out


def test_an_unknown_app_is_an_error_not_a_traceback(world, capsys):
    assert world.run("app", "settings", "nope", "--exposure", "lan") != 0
    assert jobs(world) == []
