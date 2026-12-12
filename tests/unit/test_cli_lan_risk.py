"""``cs install`` shows the risks of a new install and acknowledges them only on a yes or ``--yes-risk``.

The CLI goes through the local API, which refuses a risky LAN install with no acknowledgement (a 422); the CLI is
the other half: it prints the same sentences, asks on a terminal, and sends ``acknowledge`` only after that.
"""

from __future__ import annotations

import json

import pytest
from _cli_helpers import configure
from _lifecycle_helpers import serve
from test_cli_client import Fake, jdoc, run_with

from stackhull.cli import commands
from stackhull.lifecycle import install, redeploy

ASK = "stackhull.cli.commands.apps.ask"


@pytest.fixture
def world(cli, monkeypatch):
    """Two fake apps (``web`` requires ``base``); both are on a LAN port with no login of their own."""
    srv, port = serve()
    monkeypatch.setattr(redeploy, "ensure_app_config_dirs", lambda *a, **k: [])
    monkeypatch.setattr(redeploy, "write_docker_config", lambda *a: None)
    monkeypatch.setattr(install, "run_checks", lambda ctx, phase: [])
    rt = cli.build(apps={"base": {"port": port, "own_login": False},
                       "web": {"port": port, "own_login": False, "requires": ["base"]}})
    configure(rt)
    yield cli
    srv.shutdown()


def jobs(world):
    return world.rt.db.connection().execute("SELECT COUNT(*) FROM jobs").fetchone()[0]


def terminal(monkeypatch, answer):
    """Pretend stdin and stdout are a terminal; the question is answered ``answer`` and recorded in the list returned."""
    asked: list[str] = []
    monkeypatch.setattr(commands._common, "interactive", lambda: True)
    monkeypatch.setattr(ASK, lambda prompt: asked.append(prompt) or answer)
    return asked


def test_off_a_terminal_a_risky_install_is_refused_with_the_sentence_and_the_flag_to_pass(world, capsys):
    assert world.run("install", "base") == 2
    err = capsys.readouterr().err
    assert "Base has no login of its own, and a LAN port skips the StackHull sign-in" in err
    assert "pass --yes-risk to accept it" in err and "on the LAN" in err
    assert jobs(world) == 0  # refused before anything was sent


def test_the_flag_acknowledges_it_and_the_warning_is_still_printed(world, capsys):
    assert world.run("install", "base", "--yes-risk") == 0
    out = capsys.readouterr()
    assert "Base has no login of its own" in out.err and "health gate passed" in out.out


def test_on_a_terminal_it_asks_and_a_yes_installs(world, monkeypatch, capsys):
    asked = terminal(monkeypatch, True)
    assert world.run("install", "base") == 0
    assert asked == ["Install base on the LAN anyway? [y/N] "]
    assert "Base has no login of its own" in capsys.readouterr().err  # the sentence came before the question


def test_on_a_terminal_a_no_stops_before_anything_is_sent(world, monkeypatch, capsys):
    asked = terminal(monkeypatch, False)
    assert world.run("install", "base") == 2
    assert len(asked) == 1 and "cancelled" in capsys.readouterr().err
    assert jobs(world) == 0


def test_an_installed_app_is_not_asked_again(world, monkeypatch):
    assert world.run("install", "base", "--yes-risk") == 0
    asked = terminal(monkeypatch, False)  # a no would stop it, if it were asked
    assert world.run("install", "base") == 0
    assert asked == []


def test_a_yes_covers_what_was_shown_and_the_server_names_a_requires_that_was_not(world, monkeypatch, capsys):
    """``web`` was shown and accepted; ``base`` (its requires) was not: the server's 422 says so, and the flag covers it."""
    terminal(monkeypatch, True)
    assert world.run("install", "web", "--yes") == 2  # a 422 is a usage error to the CLI
    err = capsys.readouterr().err
    assert "Acknowledge the risk first." in err and "Base has no login of its own" in err
    assert jobs(world) == 0
    assert world.run("install", "web", "--yes", "--yes-risk") == 0


def test_the_flag_without_a_requires_or_a_risk_sends_what_is_needed_only(cli):
    cli.build()
    preview = {"missing_requires": [], "one_shot": [], "installed": False, "exposure": {"lan_risks": [], "lan_risk_messages": {}}}
    routes = {("POST", "/api/apps/plex/install/preview"): [jdoc(preview)],
              ("POST", "/api/apps/plex/install"): [jdoc({"job_id": 1}, 202)]}  # fmt: skip
    t = Fake(routes)
    assert run_with(cli, t, "install", "plex", "--no-wait") == 0
    body = t.calls[-1][3]
    assert "acknowledge" not in (json.loads(body) if isinstance(body, str | bytes) else body)  # nothing risky: nothing sent


def test_a_risk_in_the_preview_is_acknowledged_by_name(cli):
    cli.build()
    note = "Plex has no login of its own, and a LAN port skips the StackHull sign-in: anyone on your network can open it."
    preview = {"missing_requires": [], "one_shot": [], "installed": False,
               "exposure": {"lan_risks": ["no_login"], "lan_risk_messages": {"no_login": note}}}  # fmt: skip
    t = Fake({("POST", "/api/apps/plex/install/preview"): [jdoc(preview)], ("POST", "/api/apps/plex/install"): [jdoc({"job_id": 1}, 202)]})
    assert run_with(cli, t, "install", "plex", "--no-wait", "--yes-risk") == 0
    body = t.calls[-1][3]
    assert (json.loads(body) if isinstance(body, str | bytes) else body)["acknowledge"] == ["plex"]


# -- an internal landing that closes the host ports the app published ---------------------

INTERNAL_NOTE = ("Web would stop publishing host ports 39000/tcp on internal, where it is reachable only inside "
                 "its stack.")
INTERNAL_PREVIEW = {"missing_requires": [], "one_shot": [], "installed": False,
                    "exposure": {"mode": "internal", "lan_risks": ["internal_ports_closed"], "lan_risk_messages": {},
                                 "risk_messages": {"internal_ports_closed": INTERNAL_NOTE}}}  # fmt: skip


def internal(cli):
    cli.build()
    return Fake({("POST", "/api/apps/web/install/preview"): [jdoc(INTERNAL_PREVIEW)],
                 ("POST", "/api/apps/web/install"): [jdoc({"job_id": 1}, 202)]})  # fmt: skip


def test_an_internal_risk_names_the_placement_and_the_flag_off_a_terminal(cli, capsys):
    t = internal(cli)
    assert run_with(cli, t, "install", "web", "--no-wait") == 2
    err = capsys.readouterr().err
    assert INTERNAL_NOTE in err and "on the LAN" not in err  # the placement's own words, not the LAN pick's
    assert "installing web on internal has the risk above: pass --yes-risk to accept it" in err
    assert t.paths("POST") == ["/api/apps/web/install/preview"]  # refused before any request that changes anything


def test_the_flag_acknowledges_the_closed_ports(cli):
    t = internal(cli)
    assert run_with(cli, t, "install", "web", "--no-wait", "--yes-risk") == 0
    body = t.calls[-1][3]
    assert (json.loads(body) if isinstance(body, str | bytes) else body)["acknowledge"] == ["web"]


def test_on_a_terminal_the_closed_ports_are_printed_before_the_prompt(cli, monkeypatch, capsys):
    t = internal(cli)
    asked = terminal(monkeypatch, True)
    assert run_with(cli, t, "install", "web", "--no-wait") == 0
    assert asked == ["Install web on internal anyway? [y/N] "]
    assert INTERNAL_NOTE in capsys.readouterr().err  # the sentence came before the question


# -- the flag's new name, and a domain with no SSO in front ------------------------------

DOMAIN_NOTE = "Anyone on the internet who opens Seerr before you finish its setup becomes its admin. Finish setup right after install."
LAN_NOTE = "Seerr: the first visitor to open it on your network sets it up and becomes its admin, so set it up right after the install."
DOMAIN_PREVIEW = {"missing_requires": [], "one_shot": [], "installed": False,
                  "exposure": {"mode": "domain", "lan_risks": ["first_visitor_admin"],
                               "lan_risk_messages": {"first_visitor_admin": LAN_NOTE},
                               "domain_risk_messages": {"first_visitor_admin": DOMAIN_NOTE}}}  # fmt: skip


def seerr(cli):
    cli.build()
    return Fake({("POST", "/api/apps/seerr/install/preview"): [jdoc(DOMAIN_PREVIEW)],
                 ("POST", "/api/apps/seerr/install"): [jdoc({"job_id": 1}, 202)]})  # fmt: skip


def test_the_old_flag_name_is_an_alias_of_yes_risk(world, capsys):
    assert world.run("install", "base", "--yes-lan-risk") == 0
    assert "Base has no login of its own" in capsys.readouterr().err


def test_both_flag_names_set_the_one_option():
    from stackhull.cli.parser import build_parser

    parsed = [build_parser().parse_args(["install", "plex", flag]) for flag in ("--yes-risk", "--yes-lan-risk")]
    assert [p.yes_risk for p in parsed] == [True, True]
    assert build_parser().parse_args(["install", "plex"]).yes_risk is False


def test_a_domain_risk_prints_the_domain_sentence_and_names_the_flag_off_a_terminal(cli, capsys):
    t = seerr(cli)
    assert run_with(cli, t, "install", "seerr", "--no-wait") == 2
    err = capsys.readouterr().err
    assert DOMAIN_NOTE in err and LAN_NOTE not in err  # the sentence of the placement it has, not the LAN's
    assert "installing seerr on your domain has the risk above: pass --yes-risk to accept it" in err
    assert t.paths("POST") == ["/api/apps/seerr/install/preview"]  # refused before any request that changes anything


def test_a_domain_risk_asks_on_a_terminal_and_a_yes_sends_the_acknowledgement(cli, monkeypatch):
    t = seerr(cli)
    asked = terminal(monkeypatch, True)
    assert run_with(cli, t, "install", "seerr", "--no-wait") == 0
    assert asked == ["Install seerr on your domain anyway? [y/N] "]
    body = t.calls[-1][3]
    assert (json.loads(body) if isinstance(body, str | bytes) else body)["acknowledge"] == ["seerr"]


def test_the_new_flag_acknowledges_a_domain_risk(cli):
    t = seerr(cli)
    assert run_with(cli, t, "install", "seerr", "--no-wait", "--yes-risk") == 0
    body = t.calls[-1][3]
    assert (json.loads(body) if isinstance(body, str | bytes) else body)["acknowledge"] == ["seerr"]
