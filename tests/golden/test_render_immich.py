"""Golden tests for Immich (WP-271): the four containers, the one password under its two names, and the pairing.

The server, database, cache and machine learning are one composition: an update of the server moves the machine
learning container in the same transaction (``follows``), the data root holds the media folder, and the one database
password reaches the server as ``DB_PASSWORD`` and Postgres as ``POSTGRES_PASSWORD``.
"""

import difflib
import os
from pathlib import Path, PurePosixPath

import pytest
import yaml

from stackhull.apps.manifest import load_manifest
from stackhull.core.paths import StatePaths
from stackhull.core.settings import Settings
from stackhull.lifecycle.alloc import desired_binds
from stackhull.render.compose import RenderContext, render_app, secret_function

HERE = Path(__file__).parent
BUNDLED = Path(__file__).parents[2] / "src" / "stackhull" / "apps"
STATE = StatePaths(PurePosixPath("/var/lib/stackhull"))  # type: ignore[arg-type]
DIGEST = "sha256:" + "a" * 64
SETTINGS = Settings.model_validate({
    "network": {
        "v4_subnet": "172.30.0.0/24", "v4_gateway": "172.30.0.1",
        "v6_subnet": "2001:db8:30::/64", "v6_gateway": "2001:db8:30::1",
    },
    "edge": {"domain": "example.com"},
})  # fmt: skip


def manifest():
    return load_manifest(BUNDLED / "immich" / "app.yml")


def compose() -> bytes:
    m = manifest()
    ctx = RenderContext(
        settings=SETTINGS, state=STATE, digests=dict.fromkeys(m.all_containers, DIGEST), rev=1,
        options={}, binds=desired_binds(m, {}, "domain", SETTINGS), addresses={},
        exposure="domain", cert="default",
    )  # fmt: skip
    return render_app(m, ctx, {}).compose_yaml


def test_golden():
    got, want_file = compose(), HERE / "immich" / "compose.yml"
    if os.environ.get("HULL_UPDATE_GOLDENS") == "1":
        assert not os.environ.get("CI"), "HULL_UPDATE_GOLDENS is refused when CI is set"
        want_file.parent.mkdir(exist_ok=True)
        want_file.write_bytes(got)
        return
    want = want_file.read_bytes()
    if want != got:
        diff = difflib.unified_diff(want.decode().splitlines(), got.decode().splitlines(), "immich", "actual", lineterm="")
        pytest.fail("\n".join(diff))


def services():
    return yaml.safe_load(compose())["services"]


def test_four_containers_with_their_names_and_aliases():
    svc = services()
    want = {"immich": "cs-immich", "immich-database": "cs-immich-database",
            "immich-ml": "cs-immich-ml", "immich-redis": "cs-immich-redis"}  # fmt: skip
    assert {key: s["container_name"] for key, s in svc.items()} == want
    # each container answers on its own name on the shared network, which is what the server's env URLs use
    assert {key: s["networks"]["stackhull"]["aliases"] for key, s in svc.items()} == {k: [k] for k in want}


def test_one_password_reaches_both_sides_under_their_own_names():
    svc = services()
    # one value, rendered as the same placeholder: the server's DB_PASSWORD and Postgres's POSTGRES_PASSWORD
    ref = "${CS_SECRET__DB_PASSWORD:?missing}"
    assert svc["immich"]["environment"]["DB_PASSWORD"] == ref
    assert svc["immich-database"]["environment"]["POSTGRES_PASSWORD"] == ref
    # and no second secret appeared: the mapping reuses one value, it does not mint another
    text = compose().decode()
    assert text.count(ref) >= 2
    assert "CS_SECRET__POSTGRES_PASSWORD" not in text


def test_machine_learning_follows_the_server():
    m = manifest()
    main_tag = m.all_containers["main"].tag
    assert m.all_containers["ml"].follows == "main"
    assert m.all_containers["ml"].tag == main_tag
    svc = yaml.safe_load(compose().decode())
    assert svc["services"]["immich-ml"]["labels"]["io.stackhull.tag"] == main_tag


def test_bound_containers_run_as_the_media_user_and_postgres_as_its_image():
    svc = services()
    for key in ("immich", "immich-redis", "immich-ml"):
        assert svc[key]["user"] == "911:911", key
    # the Postgres entrypoint starts as root, chowns PGDATA and drops to postgres: the StackHull dir is not its to own
    assert "user" not in svc["immich-database"]


def test_media_lives_under_the_data_root():
    vols = {b["target"]: b for b in services()["immich"]["volumes"] if b["type"] == "bind"}
    data = vols["/homeserver/data"]
    assert data["source"] == str(SETTINGS.paths.data_root)
    assert services()["immich"]["environment"]["IMMICH_MEDIA_LOCATION"] == "/homeserver/data/immich"
    cfg = {b["target"]: b["source"] for b in services()["immich-database"]["volumes"] if b["type"] == "bind"}
    assert cfg["/var/lib/postgresql/data"] == f"{SETTINGS.paths.config_root}/Immich/postgres"


def test_postgres_gets_shared_memory():
    assert services()["immich-database"]["shm_size"] == "128mb"


def test_secret_function_names_every_secret():
    m = manifest()
    names = {secret_function(m, lambda n: f"<secret:{n}>")(n) for n in ("db_password", "admin_password", "api_key")}
    assert names == {"<secret:db_password>", "<secret:admin_password>", "<secret:api_key>"}
