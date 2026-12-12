"""``shm_size`` and the exec-form ``command`` render; ``{{ }}`` in ``command`` is refused."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest
import yaml
from test_manifest_part_b_fields import bad, make

from stackhull.apps.manifest import load_manifest, parse_manifest

sys.path.insert(0, str(Path(__file__).parents[1] / "golden"))
import test_render_media as media  # noqa: E402


def with_command(command):
    data = make()
    data["containers"]["main"]["command"] = command
    return data


def services(app_id):
    return yaml.safe_load(media.render(app_id).compose_yaml)["services"]


def test_shm_size_renders_on_the_browser_solvers():
    assert services("byparr")["byparr"]["shm_size"] == "2gb"
    assert services("trawl")["trawl"]["shm_size"] == "2gb"
    assert "shm_size" not in services("flaresolverr")["flaresolverr"]


def test_command_renders_as_a_literal_exec_form_list():
    svc = services("trawl")["trawl-redis"]
    assert svc["command"] == ["redis-server", "--save", "", "--appendonly", "no"]


def test_an_empty_argument_is_allowed_but_not_an_empty_program():
    assert parse_manifest(yaml.safe_dump(with_command(["redis-server", "--save", ""])), "demo/app.yml")
    bad(with_command(["", "x"]), "program")


@pytest.mark.parametrize("arg", ["{{ app.fqdn }}", "--host={{ secrets.k }}", "{% if x %}a{% endif %}"])
def test_a_template_in_command_is_rejected(arg):
    bad(with_command(["server", arg]), "no {{ }} or {% %} templates")


def test_an_empty_command_list_is_rejected():
    bad(with_command([]), "command")


def test_the_solver_manifests_provide_cf_solver_except_trawl():
    app = Path(media.BUNDLED)
    provides = {a: [str(p.capability) for p in load_manifest(app / a / "app.yml").provides]
                for a in ("flaresolverr", "byparr", "trawl")}  # fmt: skip
    assert provides == {"flaresolverr": ["cf-solver"], "byparr": ["cf-solver"], "trawl": []}
