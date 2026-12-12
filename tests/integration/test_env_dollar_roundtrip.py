"""A bcrypt hash (full of ``$``) written to ``.env`` single-quoted survives ``docker compose config``.

The wg-easy golden reads ``INIT_PASSWORD`` from a secret; a ``$2a$12$...`` value must come back unchanged
(or with each ``$`` doubled, Compose's re-escape), never interpolated.
Needs Linux and Docker, run with ``CS_TEST_DOCKER=1``.
"""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import pytest

from stackhull.core.auth import bcrypt_hash

EXPECTED = Path(__file__).parents[1] / "golden" / "expected" / "wg-easy"

pytestmark = [pytest.mark.linux, pytest.mark.docker]


@pytest.mark.skipif(os.environ.get("CS_TEST_DOCKER") != "1", reason="needs Docker (CS_TEST_DOCKER=1)")
def test_bcrypt_hash_roundtrips_through_compose_config(tmp_path):
    digest = bcrypt_hash("synthetic-test-password")
    assert "$" in digest
    (tmp_path / "compose.yml").write_bytes((EXPECTED / "compose.yml").read_bytes())
    lines = "".join(f"{n.split('=')[0]}='{digest}'\n" for n in (EXPECTED / "env.vars").read_text().split())
    (tmp_path / ".env").write_text(lines)
    (tmp_path / ".env").chmod(0o600)
    out = subprocess.run(  # noqa: S603 - stdout holds the hash: parsed here, never printed
        ["docker", "compose", "--project-directory", str(tmp_path), "config", "--format", "json"],  # noqa: S607
        capture_output=True,
        check=True,
        timeout=60,
    ).stdout
    env = json.loads(out)["services"]["wg-easy"]["environment"]
    assert env["INIT_PASSWORD"] in {digest, digest.replace("$", "$$")}
