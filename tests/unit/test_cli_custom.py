"""``cs custom`` list, show, preview, add, edit and rm through the local API."""

from __future__ import annotations

import json

import pytest
from test_cli_client import Fake, jdoc, run_with

from stackhull import cli as cli_pkg
from stackhull.cli import commands
from stackhull.cli.client import LocalClient

BASE = "/api/custom-apps"
SECRET = "custom-test-value-1"
YAML = "slug: demo\nimage: example/demo\ntag: '1.0'\nweb_port: 8080\n"
GUARDED = YAML + "privileged: true\ncap_add: [net_admin]\n"


@pytest.fixture
def api(cli):
    """A real runtime and API; ``api.run(*argv)`` records every request as ``(method, path, body)``."""
    cli.build()
    cli.calls = []

    def run(*argv):
        inner = cli.client()._transport

        def transport(method, path, body, headers, timeout):
            cli.calls.append((method, path, json.loads(body) if body else None))
            return inner(method, path, body, headers, timeout)

        client = LocalClient(8800, cli.api.token, transport=transport)
        return cli_pkg.main(list(argv), runtime_factory=lambda: cli.rt, client_factory=lambda: client)

    cli.run = run
    return cli


def write(tmp_path, text, name="def.yml"):
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return str(path)


def rows(rt):
    return [dict(r) for r in rt.db.connection().execute("SELECT * FROM custom_apps")]


def writes(calls):
    return [(m, p) for m, p, _ in calls if not (m == "GET" or p == f"{BASE}/preview")]


def terminal(monkeypatch, *answers):
    """Pretend to be on a terminal whose operator types ``answers`` in turn (EOF after them)."""
    it = iter(answers)

    def reply(prompt=""):
        print(prompt, end="")
        try:
            return next(it)
        except StopIteration:
            raise EOFError from None

    monkeypatch.setattr(commands._common, "interactive", lambda: True)
    monkeypatch.setattr("builtins.input", reply)


# -- definition files ---------------------------------------------------------------------


def test_preview_of_a_yaml_and_a_json_file_prints_the_same_compose_and_writes_nothing(api, tmp_path, capsys):
    assert api.run("custom", "preview", "--file", write(tmp_path, YAML)) == 0
    from_yaml = capsys.readouterr().out
    as_json = {"slug": "demo", "image": "example/demo", "tag": "1.0", "web_port": 8080}
    assert api.run("custom", "preview", "--file", write(tmp_path, json.dumps(as_json), "def.json")) == 0
    assert capsys.readouterr().out == from_yaml
    assert "image: example/demo:1.0" in from_yaml
    assert rows(api.rt) == [] and writes(api.calls) == []


def test_preview_json_is_the_servers_document(api, tmp_path, capsys):
    assert api.run("custom", "preview", "--file", write(tmp_path, GUARDED), "--json") == 0
    printed = json.loads(capsys.readouterr().out)
    sent = api.calls[-1][2]
    assert printed == api.client().post(f"{BASE}/preview", sent)
    assert [g["id"] for g in printed["guardrails"]] == ["privileged", "cap_add"]  # the server's order, untouched


def test_preview_prints_the_guardrails_sorted_on_stderr(api, tmp_path, capsys):
    assert api.run("custom", "preview", "--file", write(tmp_path, GUARDED)) == 0
    err = capsys.readouterr().err
    assert err.index("guardrail cap_add: NET_ADMIN") < err.index("guardrail privileged: privileged: true")


@pytest.mark.parametrize(("text", "named"), [
    ("slug: demo\nimage: example/demo\nruns_as: root\n", "runs_as"),
    ("slug: Not_A_Slug\nimage: example/demo\n", "slug"),
    ("slug: demo\n", "image"),
    ("slug: demo\nimage: example/demo\nacknowledge: [privileged]\n", "acknowledge"),
    ("slug: demo\nimage: example/demo\nhooks: {}\n", "hooks"),
    ("- slug: demo\n", "a mapping of fields"),
    ("slug: demo\nimage: [unclosed\n", "not valid YAML at line"),
])  # fmt: skip
@pytest.mark.parametrize("verb", ["preview", "add", "edit"])
def test_an_invalid_file_is_a_usage_error_naming_the_field_and_sends_nothing(cli, tmp_path, capsys, text, named, verb):
    fake = Fake({})
    argv = ["custom", verb, *(["custom-demo"] if verb == "edit" else []), "--file", write(tmp_path, text)]
    assert run_with(cli, fake, *argv) == 2
    err = capsys.readouterr().err
    assert named in err and "Traceback" not in err and "internal error" not in err
    assert fake.calls == []


def test_an_unreadable_file_and_bad_json_are_usage_errors(cli, tmp_path, capsys):
    fake = Fake({})
    assert run_with(cli, fake, "custom", "preview", "--file", str(tmp_path / "missing.yml")) == 2
    assert "cannot read it" in capsys.readouterr().err
    assert run_with(cli, fake, "custom", "preview", "--file", write(tmp_path, "{nope", "d.json")) == 2
    assert "not valid JSON: line 1 column 2" in capsys.readouterr().err
    assert fake.calls == []


def test_a_bad_secret_value_is_never_printed(cli, tmp_path, capsys):
    bad = SECRET + "'quoted"
    text = f"slug: demo\nimage: example/demo\nenv:\n  - name: TOKEN\n    secret: true\n    value: \"{bad}\"\n"
    assert run_with(cli, Fake({}), "custom", "preview", "--file", write(tmp_path, text)) == 2
    out, err = capsys.readouterr()
    assert "env.0.value" in err and SECRET not in out + err


# -- add, list, show ----------------------------------------------------------------------


def test_add_then_list_and_show_and_a_secret_value_never_comes_back(api, tmp_path, capsys):
    text = YAML + f"env:\n  - name: MODE\n    value: fast\n  - name: TOKEN\n    secret: true\n    value: {SECRET}\n"
    assert api.run("custom", "add", "--file", write(tmp_path, text)) == 0
    assert "custom-demo added" in capsys.readouterr().out
    assert [r["id"] for r in rows(api.rt)] == ["custom-demo"]
    assert api.run("custom", "list") == 0
    assert api.run("custom", "list", "--json") == 0
    assert api.run("custom", "show", "custom-demo") == 0
    assert api.run("custom", "show", "custom-demo", "--json") == 0
    out, err = capsys.readouterr()
    assert "custom-demo" in out and "env: MODE=fast" in out and "env: TOKEN (secret, set)" in out
    assert SECRET not in out + err
    assert api.calls[0][1] == f"{BASE}/preview"
    assert [SECRET in json.dumps(b) for m, p, b in api.calls if m != "GET"] == [True, True]  # preview + POST only
    assert api.rt.secrets.get("custom-demo.token").reveal() == SECRET


def test_list_and_show_json_are_the_servers_documents(api, tmp_path, capsys):
    assert api.run("custom", "add", "--file", write(tmp_path, YAML)) == 0
    capsys.readouterr()
    assert api.run("custom", "list", "--json") == 0
    assert json.loads(capsys.readouterr().out) == api.client().get(BASE)
    assert api.run("custom", "show", "custom-demo", "--json") == 0
    assert json.loads(capsys.readouterr().out) == api.client().get(f"{BASE}/custom-demo")


def test_show_an_unknown_id_is_a_usage_error(api, capsys):
    assert api.run("custom", "show", "custom-nope") == 2
    assert "unknown app 'custom-nope'" in capsys.readouterr().err


# -- guardrails ------------------------------------------------------


def test_a_triggered_guardrail_without_acknowledge_refuses_before_any_write(api, tmp_path, capsys):
    assert api.run("custom", "add", "--file", write(tmp_path, GUARDED)) == 2
    err = capsys.readouterr().err
    assert "guardrail cap_add:" in err and "guardrail privileged:" in err
    assert "missing: cap_add, privileged" in err
    assert writes(api.calls) == [] and rows(api.rt) == []


def test_yes_does_not_satisfy_an_acknowledgement(api, tmp_path, capsys):
    path = write(tmp_path, GUARDED)
    assert api.run("custom", "add", "--file", path, "--yes") == 2  # no such flag: argparse refuses, nothing is sent
    assert "unrecognized arguments: --yes" in capsys.readouterr().err
    assert api.run("custom", "add", "--file", path, "--acknowledge", "privileged", "--yes") == 2
    assert api.calls == [] and rows(api.rt) == []


def test_one_acknowledgement_per_guardrail_and_a_partial_set_refuses(api, tmp_path, capsys):
    path = write(tmp_path, GUARDED)
    assert api.run("custom", "add", "--file", path, "--acknowledge", "privileged") == 2
    assert "missing: cap_add" in capsys.readouterr().err
    assert api.run("custom", "add", "--file", path, "--acknowledge", "privileged,cap_add") == 2  # one id per flag
    assert writes(api.calls) == [] and rows(api.rt) == []
    assert api.run("custom", "add", "--file", path, "--acknowledge", "privileged", "--acknowledge", "cap_add",
                   "--acknowledge", "docker_sock") == 0  # fmt: skip
    assert "acknowledged: cap_add, privileged" in capsys.readouterr().out
    [(_, _, body)] = [c for c in api.calls if c[:2] == ("POST", BASE)]
    assert body["acknowledge"] == ["cap_add", "privileged"]  # only what triggered, sorted
    assert json.loads(rows(api.rt)[0]["acknowledged_json"])["ids"] == ["privileged", "cap_add"]


def test_on_a_terminal_each_id_is_typed(api, tmp_path, capsys, monkeypatch):
    terminal(monkeypatch, "cap_add", "privileged")
    assert api.run("custom", "add", "--file", write(tmp_path, GUARDED)) == 0
    out = capsys.readouterr().out
    assert "Type cap_add to acknowledge" in out and "Type privileged to acknowledge" in out
    assert len(rows(api.rt)) == 1


@pytest.mark.parametrize("answers", [("cap_add", "y"), ("yes",), ("cap_add",), ()])
def test_on_a_terminal_anything_but_the_id_writes_nothing(api, tmp_path, capsys, monkeypatch, answers):
    terminal(monkeypatch, *answers)
    assert api.run("custom", "add", "--file", write(tmp_path, GUARDED)) == 1
    assert "was not acknowledged; nothing was changed" in capsys.readouterr().err
    assert writes(api.calls) == [] and rows(api.rt) == []


def test_a_servers_409_names_the_missing_ids(cli, tmp_path, capsys):
    preview = {"id": "custom-demo", "compose": "x\n", "env_vars": {}, "guardrails": [], "warnings": []}
    g = [{"id": i, "detail": "d", "risk": "r"} for i in ("privileged", "cap_add")]
    refused = {"code": "guardrail_confirmation_required", "message": "custom-demo needs 2 guardrail(s) confirmed",
               "detail": {"guardrails": g}}  # fmt: skip
    fake = Fake({("POST", f"{BASE}/preview"): [jdoc(preview)], ("POST", BASE): [jdoc(refused, 409)]})
    assert run_with(cli, fake, "custom", "add", "--file", write(tmp_path, YAML)) == 1
    assert "not acknowledged: cap_add, privileged" in capsys.readouterr().err


# -- edit ----------------------------------------------------------------------------------


def test_edit_of_the_tag_shows_exactly_that_hunk(api, tmp_path, capsys):
    assert api.run("custom", "add", "--file", write(tmp_path, YAML)) == 0
    capsys.readouterr()
    assert api.run("custom", "edit", "custom-demo", "--file", write(tmp_path, YAML.replace("'1.0'", "'1.1'"))) == 0
    out = capsys.readouterr().out.splitlines()
    changed = [line[0] + line[1:].strip() for line in out if line[:1] in "+-" and not line.startswith(("+++", "---"))]
    # the tag reaches three lines of the one service: the image, its tag label and the render hash over both
    assert [c.split(":")[0] for c in changed] == [
        "-image", "+image", "-io.stackhull.render-hash", "+io.stackhull.render-hash",
        "-io.stackhull.tag", "+io.stackhull.tag",
    ]  # fmt: skip
    assert changed[:2] == ["-image: example/demo:1.0", "+image: example/demo:1.1"]
    assert changed[4:] == ["-io.stackhull.tag: '1.0'", "+io.stackhull.tag: '1.1'"]
    assert sum(line.startswith("@@") for line in out) == 1
    assert out[-1] == "custom-demo updated"
    assert json.loads(rows(api.rt)[0]["definition_json"])["tag"] == "1.1"
    assert writes(api.calls)[-1] == ("PUT", f"{BASE}/custom-demo")


def test_edit_rebuilds_the_stored_definition_without_any_secret_value(api, tmp_path, capsys):
    text = YAML + f"env:\n  - name: TOKEN\n    secret: true\n    value: {SECRET}\n"
    assert api.run("custom", "add", "--file", write(tmp_path, text)) == 0
    api.calls.clear()
    kept = YAML + "env:\n  - name: TOKEN\n    secret: true\n"  # no value: the stored one is kept
    assert api.run("custom", "edit", "custom-demo", "--file", write(tmp_path, kept)) == 0
    out, err = capsys.readouterr()
    assert "the rendered compose is unchanged" in out and SECRET not in out + err
    assert SECRET not in json.dumps(api.calls)  # no request or answer body of the edit carried it
    stored = api.calls[1][2]
    assert stored["env"] == [{"name": "TOKEN", "secret": True, "value": None}]
    assert api.rt.secrets.get("custom-demo.token").reveal() == SECRET


def test_edit_needs_its_acknowledgements_too(api, tmp_path, capsys):
    assert api.run("custom", "add", "--file", write(tmp_path, YAML)) == 0
    assert api.run("custom", "edit", "custom-demo", "--file", write(tmp_path, YAML + "privileged: true\n")) == 2
    out, err = capsys.readouterr()
    assert "+    privileged: true" in out and "missing: privileged" in err
    assert ("PUT", f"{BASE}/custom-demo") not in writes(api.calls)
    assert json.loads(rows(api.rt)[0]["definition_json"])["privileged"] is False


def test_edit_refuses_another_slug_and_an_unknown_id(api, tmp_path, capsys):
    assert api.run("custom", "add", "--file", write(tmp_path, YAML)) == 0
    other = write(tmp_path, YAML.replace("slug: demo", "slug: other"))
    assert api.run("custom", "edit", "custom-demo", "--file", other) == 2
    assert "the slug of a custom app is fixed" in capsys.readouterr().err
    assert api.run("custom", "edit", "custom-other", "--file", other) == 2
    assert "unknown app 'custom-other'" in capsys.readouterr().err
    assert ("PUT", f"{BASE}/custom-demo") not in writes(api.calls)


# -- rm ---------------------------------------------------------------------


def test_rm_off_a_terminal_needs_yes(api, tmp_path, capsys):
    assert api.run("custom", "add", "--file", write(tmp_path, YAML)) == 0
    assert api.run("custom", "rm", "custom-demo") == 2
    assert "rm custom-demo is destructive: pass --yes to confirm" in capsys.readouterr().err
    assert len(rows(api.rt)) == 1 and ("DELETE", f"{BASE}/custom-demo") not in writes(api.calls)
    assert api.run("custom", "rm", "custom-demo", "--yes") == 0
    assert "custom-demo removed" in capsys.readouterr().out
    assert rows(api.rt) == []


@pytest.mark.parametrize(("answer", "code", "left"), [("y", 0, 0), ("YES", 0, 0), ("n", 2, 1), ("", 2, 1)])
def test_rm_on_a_terminal_asks(api, tmp_path, capsys, monkeypatch, answer, code, left):
    assert api.run("custom", "add", "--file", write(tmp_path, YAML)) == 0
    terminal(monkeypatch, answer)
    assert api.run("custom", "rm", "custom-demo") == code
    assert "Delete the custom app custom-demo and its secrets? [y/N]" in capsys.readouterr().out
    assert len(rows(api.rt)) == left


def test_rm_an_unknown_id_is_a_usage_error(api, capsys):
    assert api.run("custom", "rm", "custom-nope", "--yes") == 2
    assert "unknown app 'custom-nope'" in capsys.readouterr().err
