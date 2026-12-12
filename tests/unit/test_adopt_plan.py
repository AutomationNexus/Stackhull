"""The adopt plan, the dry-run default and the typed-phrase gates."""

from __future__ import annotations

import json

import pytest

from _adopt_helpers import build
from stackhull.adopt import plan
from stackhull.adopt.apply import AdoptError
from stackhull.adopt.detect import probe
from stackhull.adopt.ledger import Ledger
from stackhull.cli.commands import adoption
from stackhull.cli.parser import build_parser

STEPS = ["quiesce", "snapshot", "rename-state", "rename-etc", "install-unit", "start", "verify", "finalize"]


def _args(*argv: str):
    return build_parser().parse_args(["adopt", *argv])


def test_plan_lists_the_steps_and_the_facts(tmp_path):
    host = build(tmp_path)
    payload = plan.build(probe(host.layout))
    assert payload["ok"] and payload["blockers"] == []
    assert [s["id"] for s in payload["steps"]] == STEPS
    assert payload["source"]["version"] == "1.10.1"
    assert payload["source"]["apps"] == ["radarr", "sonarr"]
    json.dumps(payload)  # JSON-ready
    text = "\n".join(plan.render(payload))
    assert "cognitivesystems 1.10.1 on port 8800" in text
    assert "sonarr" in text and "radarr" in text
    assert "containers and networks keep their ids" in text
    assert "Dry run: nothing was changed" in text


def test_plan_renders_blockers(tmp_path):
    host = build(tmp_path, version="1.8.0")
    payload = plan.build(probe(host.layout))
    assert not payload["ok"]
    text = "\n".join(plan.render(payload))
    assert "Blockers:" in text and "1.9.1" in text


def test_dry_run_is_the_default_and_exits_2_on_blockers(tmp_path, monkeypatch, capsys):
    result = probe(build(tmp_path, version="1.8.0").layout)
    monkeypatch.setattr(adoption, "probe", lambda layout: result)
    assert adoption.adopt(_args()) == 2
    assert "Blockers:" in capsys.readouterr().out


def test_dry_run_json_is_machine_readable(tmp_path, monkeypatch, capsys):
    result = probe(build(tmp_path).layout)
    monkeypatch.setattr(adoption, "probe", lambda layout: result)
    assert adoption.adopt(_args("--dry-run", "--json")) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["source"]["version"] == "1.10.1"


def test_dry_run_warns_about_an_unfinished_run(tmp_path, monkeypatch, capsys):
    result = probe(build(tmp_path).layout)
    monkeypatch.setattr(adoption, "probe", lambda layout: result)
    led = Ledger.create(tmp_path, source={"port": 8800, "state": str(tmp_path), "apps": []})
    monkeypatch.setattr(adoption.Ledger, "newest", staticmethod(lambda root=None: led))
    adoption.adopt(_args("--dry-run"))
    captured = capsys.readouterr()
    assert "unfinished adoption" in captured.out + captured.err


def test_apply_refuses_yes_without_the_phrase(monkeypatch):
    called = []
    monkeypatch.setattr(adoption, "apply", lambda **kwargs: called.append(kwargs))
    assert adoption.adopt(_args("--apply", "--yes")) == 2
    assert called == []


def test_apply_runs_with_the_typed_phrase(monkeypatch):
    called = []
    monkeypatch.setattr(adoption, "apply", lambda **kwargs: called.append(kwargs))
    assert adoption.adopt(_args("--apply", "--confirm", "adopt cognitivesystems")) == 0
    assert called and called[0]["layout"].unit_name == "cognitivesystems.service"


@pytest.mark.parametrize(
    ("argv", "phrase", "attr"),
    [
        (["--rollback"], "roll back adoption", "rollback"),
        (["--purge-old"], "purge the old install", "purge"),
    ],
)
def test_rollback_and_purge_need_their_phrases(monkeypatch, argv, phrase, attr):
    called = []
    monkeypatch.setattr(adoption, attr, lambda **kwargs: called.append(kwargs))
    assert adoption.adopt(_args(*argv, "--yes")) == 2
    assert called == []
    assert adoption.adopt(_args(*argv, "--confirm", phrase)) == 0
    assert len(called) == 1


def test_apply_reports_a_refusal_with_exit_1(monkeypatch):
    def boom(**kwargs):
        raise AdoptError("cannot adopt this host")

    monkeypatch.setattr(adoption, "apply", boom)
    assert adoption.adopt(_args("--apply", "--confirm", "adopt cognitivesystems")) == 1


def test_two_modes_are_a_usage_error():
    with pytest.raises(SystemExit) as exc:
        _args("--apply", "--resume")
    assert exc.value.code == 2
